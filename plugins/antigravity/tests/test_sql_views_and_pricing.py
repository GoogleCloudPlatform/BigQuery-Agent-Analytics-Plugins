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

"""Unit tests for Antigravity BigQuery views, model pricing, value queries,
Looker Studio blueprint, and configuration examples.
"""

from __future__ import annotations

from datetime import datetime, timedelta
import functools
import itertools
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.dont_write_bytecode = True

_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
_SCRIPTS_DIR = str(_PLUGIN_ROOT / "scripts")
if _SCRIPTS_DIR not in sys.path:
  sys.path.insert(0, _SCRIPTS_DIR)

import config  # noqa: E402
import hook_entrypoint  # noqa: E402
import schema  # noqa: E402
import state  # noqa: E402
import transcript  # noqa: E402

_VIEWS_DIR = _PLUGIN_ROOT / "sql" / "views"
_MODEL_PRICING_SQL = _PLUGIN_ROOT / "sql" / "model_pricing.sql"
_VALUE_QUERIES_SQL = _PLUGIN_ROOT / "sql" / "value_queries.sql"
_LOOKER_README = _PLUGIN_ROOT / "dashboards" / "looker_studio" / "README.md"
_EXAMPLES_DIR = _PLUGIN_ROOT / "examples"

_EXPECTED_VIEW_FILES: tuple[str, ...] = (
    "v_antigravity_events_dedup.sql",
    "v_antigravity_daily_usage_by_project.sql",
    "v_antigravity_daily_usage_by_model.sql",
    "v_antigravity_daily_usage_by_user.sql",
    "v_antigravity_tool_health.sql",
)

_EXPECTED_DEDUP_CONVENIENCE_COLUMNS: tuple[str, ...] = (
    "event_date",
    "agy_project",
    "model",
    "tool_name",
    "exit_code",
    "step_index",
    "prompt_token_count",
    "uncached_input_token_count",
    "cached_content_token_count",
    "cache_creation_input_token_count",
    "candidates_token_count",
    "total_token_count",
    "total_latency_ms",
    "privacy_mode",
    "plugin_version",
    "is_hook_fallback",
)

# Token field names belonging to plugins/claude_code_mod (must never appear in
# Antigravity SQL).
_FORBIDDEN_CLAUDE_MOD_TOKENS: tuple[str, ...] = (
    "cache_read_input_tokens",
    "cache_creation_input_tokens",
    "$.usage_metadata.input_tokens",
    "$.usage_metadata.output_tokens",
    "$.usage_metadata.total_tokens",
    "$.input_tokens",
    "bigquery-agent-analytics-mod",
)

_CTE_DEF_RE = re.compile(
    r"(?:\bWITH\b|\),)\s*([A-Za-z_][A-Za-z0-9_]*)\s+AS\s*\(",
    re.IGNORECASE,
)
_AS_ALIAS_RE = re.compile(
    r"\bAS\s+([A-Za-z_][A-Za-z0-9_]*)\b(?!\s*\()",
    re.IGNORECASE,
)
_STRING_LITERAL_RE = re.compile(r"'(?:\\.|''|[^'\\])*'")
_BLOCK_COMMENT_RE = re.compile(r"/\*[\s\S]*?\*/")
_LINE_COMMENT_RE = re.compile(r"--[^\n]*")


def _strip_sql_comments_and_strings(sql: str) -> str:
  """Removes SQL comments and single-quoted string literals for safe parsing."""
  cleaned = _BLOCK_COMMENT_RE.sub(" ", sql)
  cleaned = _LINE_COMMENT_RE.sub(" ", cleaned)
  return _STRING_LITERAL_RE.sub("''", cleaned)


def _split_sql_statements(sql: str) -> list[str]:
  """Splits a SQL file into non-empty statements (quote-aware comment & ';' lexing)."""
  parts: list[str] = []
  buf: list[str] = []
  quote_char: str | None = None
  n = len(sql)
  idx = 0
  while idx < n:
    ch = sql[idx]
    if quote_char is not None:
      buf.append(ch)
      if ch == quote_char and idx + 1 < n and sql[idx + 1] == quote_char:
        buf.append(sql[idx + 1])
        idx += 2
        continue
      if ch == "\\" and idx + 1 < n:
        buf.append(sql[idx + 1])
        idx += 2
        continue
      if ch == quote_char:
        quote_char = None
      idx += 1
      continue

    if ch == "-" and idx + 1 < n and sql[idx + 1] == "-":
      idx += 2
      while idx < n and sql[idx] != "\n":
        idx += 1
      buf.append(" ")
      continue
    if ch == "/" and idx + 1 < n and sql[idx + 1] == "*":
      end = sql.find("*/", idx + 2)
      idx = n if end == -1 else end + 2
      buf.append(" ")
      continue
    if ch in ("'", '"'):
      quote_char = ch
      buf.append(ch)
      idx += 1
      continue
    if ch == ";":
      stmt = "".join(buf).strip()
      if stmt:
        parts.append(stmt)
      buf = []
      idx += 1
      continue
    buf.append(ch)
    idx += 1
  tail = "".join(buf).strip()
  if tail:
    parts.append(tail)
  return parts


def _extract_cte_body(sql: str, cte_name: str) -> str:
  """Extracts the parenthesized SQL body of a named CTE (quote/comment-aware)."""
  match = re.search(rf"\b{re.escape(cte_name)}\s+AS\s*\(", sql, re.IGNORECASE)
  if match is None:
    raise AssertionError(f"CTE {cte_name!r} not found")
  start = match.end()
  depth = 1
  quote_char: str | None = None
  n = len(sql)
  idx = start
  while idx < n:
    ch = sql[idx]
    if quote_char is not None:
      if ch == quote_char and idx + 1 < n and sql[idx + 1] == quote_char:
        idx += 2
        continue
      if ch == "\\" and idx + 1 < n:
        idx += 2
        continue
      if ch == quote_char:
        quote_char = None
      idx += 1
      continue

    if ch == "-" and idx + 1 < n and sql[idx + 1] == "-":
      idx += 2
      while idx < n and sql[idx] != "\n":
        idx += 1
      continue
    if ch == "/" and idx + 1 < n and sql[idx + 1] == "*":
      end = sql.find("*/", idx + 2)
      idx = n if end == -1 else end + 2
      continue
    if ch in ("'", '"'):
      quote_char = ch
      idx += 1
      continue
    if ch == "(":
      depth += 1
    elif ch == ")":
      depth -= 1
      if depth == 0:
        return sql[start:idx]
    idx += 1
  raise AssertionError(f"Unclosed CTE {cte_name!r}")


def _extract_markdown_section(text: str, heading: str) -> str:
  """Extracts a markdown heading section, ignoring headings inside code fences."""
  lines = text.splitlines(keepends=True)
  in_fence = False
  fence_char = ""
  found_level: int | None = None
  collected: list[str] = []
  for line in lines:
    stripped = line.lstrip()
    fence_match = re.match(r"^(`{3,}|~{3,})", stripped)
    if fence_match:
      ch = fence_match.group(1)[0]
      if not in_fence:
        in_fence = True
        fence_char = ch
      elif ch == fence_char:
        in_fence = False
        fence_char = ""
      if found_level is not None:
        collected.append(line)
      continue
    if not in_fence:
      hdr_match = re.match(r"^(#{1,6})\s+(.*?)\s*$", line)
      if hdr_match:
        level = len(hdr_match.group(1))
        title = hdr_match.group(2)
        if found_level is None:
          if title == heading:
            found_level = level
          continue
        if level <= found_level:
          break
    if found_level is not None:
      collected.append(line)
  if found_level is None:
    raise AssertionError(f"Markdown heading {heading!r} not found")
  return "".join(collected)


def _strip_sql_comments_preserving_strings(sql: str) -> str:
  """Removes SQL comments while keeping string literals intact."""
  out: list[str] = []
  quote_char: str | None = None
  n = len(sql)
  idx = 0
  while idx < n:
    ch = sql[idx]
    if quote_char is not None:
      out.append(ch)
      if ch == quote_char and idx + 1 < n and sql[idx + 1] == quote_char:
        out.append(sql[idx + 1])
        idx += 2
        continue
      if ch == "\\" and idx + 1 < n:
        out.append(sql[idx + 1])
        idx += 2
        continue
      if ch == quote_char:
        quote_char = None
      idx += 1
      continue
    if ch == "-" and idx + 1 < n and sql[idx + 1] == "-":
      idx += 2
      while idx < n and sql[idx] != "\n":
        idx += 1
      out.append(" ")
      continue
    if ch == "/" and idx + 1 < n and sql[idx + 1] == "*":
      end = sql.find("*/", idx + 2)
      idx = n if end == -1 else end + 2
      out.append(" ")
      continue
    if ch in ("'", '"', "`"):
      quote_char = ch
      out.append(ch)
      idx += 1
      continue
    out.append(ch)
    idx += 1
  return "".join(out)


def _split_top_level_args(text: str) -> list[str]:
  """Splits comma-separated SQL expressions at paren depth 0."""
  args: list[str] = []
  buf: list[str] = []
  depth = 0
  quote_char: str | None = None
  n = len(text)
  idx = 0
  while idx < n:
    ch = text[idx]
    if quote_char is not None:
      buf.append(ch)
      if ch == quote_char and idx + 1 < n and text[idx + 1] == quote_char:
        buf.append(text[idx + 1])
        idx += 2
        continue
      if ch == "\\" and idx + 1 < n:
        buf.append(text[idx + 1])
        idx += 2
        continue
      if ch == quote_char:
        quote_char = None
      idx += 1
      continue
    if ch in ("'", '"', "`"):
      quote_char = ch
      buf.append(ch)
      idx += 1
      continue
    if ch == "(":
      depth += 1
    elif ch == ")":
      depth -= 1
    elif ch == "," and depth == 0:
      args.append("".join(buf).strip())
      buf = []
      idx += 1
      continue
    buf.append(ch)
    idx += 1
  tail = "".join(buf).strip()
  if tail:
    args.append(tail)
  return args


_SQL_QUOTE_OR_PAREN_RE = re.compile(
    r"'(?:''|\\.|[^'\\])*(?:'|$)"
    r'|"(?:""|\\.|[^"\\])*(?:"|$)'
    r"|`(?:``|\\.|[^`\\])*(?:`|$)"
    r"|[()]",
    re.DOTALL,
)


@functools.lru_cache(maxsize=64)
def _sql_call_token_re(func_name: str) -> re.Pattern[str]:
  return re.compile(
      r"'(?:''|\\.|[^'\\])*(?:'|$)"
      r'|"(?:""|\\.|[^"\\])*(?:"|$)'
      r"|`(?:``|\\.|[^`\\])*(?:`|$)"
      rf"|(?P<call>\b{re.escape(func_name)}\s*\()",
      re.IGNORECASE | re.DOTALL,
  )


def _replace_sql_call(sql: str, func_name: str, replacer) -> str:
  """Replaces all occurrences of `func_name(...)` outside SQL strings."""
  token_re = _sql_call_token_re(func_name)
  current = sql
  pos = 0
  while True:
    # Scan quote-aware for the next match outside string literals.
    match_span: tuple[int, int] | None = None
    for m in token_re.finditer(current, pos):
      if m.group("call") is not None:
        i = m.start()
        if i == 0 or not (current[i - 1].isalnum() or current[i - 1] == "_"):
          match_span = (i, m.end())
          break
    if match_span is None:
      return current
    start, open_end = match_span
    depth = 1
    close_end: int | None = None
    for pm in _SQL_QUOTE_OR_PAREN_RE.finditer(current, open_end):
      tok = pm.group(0)
      if tok == "(":
        depth += 1
      elif tok == ")":
        depth -= 1
        if depth == 0:
          close_end = pm.end()
          break
    if close_end is None:
      raise AssertionError(f"Unclosed {func_name}( call in SQL")
    inner = current[open_end : close_end - 1]
    args = _split_top_level_args(inner)
    replacement = replacer(args)
    current = current[:start] + replacement + current[close_end:]
    pos = start


def _find_top_level_keyword(sql: str, keyword: str, start: int = 0) -> int | None:
  """Finds a SQL keyword at paren depth 0 outside string literals."""
  pat = re.compile(rf"\b{re.escape(keyword)}\b", re.IGNORECASE)
  in_quote: str | None = None
  depth = 0
  i = start
  n = len(sql)
  while i < n:
    ch = sql[i]
    if in_quote is not None:
      if ch == in_quote and i + 1 < n and sql[i + 1] == in_quote:
        i += 2
        continue
      if ch == "\\" and i + 1 < n:
        i += 2
        continue
      if ch == in_quote:
        in_quote = None
      i += 1
      continue
    if ch in ("'", '"', "`"):
      in_quote = ch
      i += 1
      continue
    if ch == "(":
      depth += 1
    elif ch == ")":
      depth -= 1
    elif depth == 0:
      m = pat.match(sql, i)
      if m is not None and (i == 0 or not (sql[i - 1].isalnum() or sql[i - 1] == "_")):
        return m.start()
    i += 1
  return None


def _rewrite_qualify_in_cte(cte_body: str) -> str:
  """Rewrites BigQuery `SELECT ... FROM ... QUALIFY <pred>` to a SQLite subquery."""
  qualify_idx = _find_top_level_keyword(cte_body, "QUALIFY")
  if qualify_idx is None:
    return cte_body
  select_idx = _find_top_level_keyword(cte_body, "SELECT")
  from_idx = _find_top_level_keyword(cte_body, "FROM", start=(select_idx or 0) + 6)
  if select_idx is None or from_idx is None:
    raise AssertionError("Cannot parse SELECT/FROM for QUALIFY rewrite")
  select_exprs = cte_body[select_idx + len("SELECT") : from_idx].strip()
  from_clause = cte_body[from_idx:qualify_idx].strip()
  qualify_pred = cte_body[qualify_idx + len("QUALIFY") :].strip()

  outer_cols: list[str] = []
  for expr in _split_top_level_args(select_exprs):
    as_m = re.search(r"\bAS\s+([A-Za-z_][A-Za-z0-9_]*)\s*$", expr, re.IGNORECASE)
    if as_m is not None:
      outer_cols.append(as_m.group(1))
    else:
      ident_m = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", expr)
      if ident_m is None:
        raise AssertionError(f"Cannot derive output column name from {expr!r}")
      outer_cols.append(ident_m.group(1))

  cols_csv = ", ".join(outer_cols)
  return (
      f"SELECT {cols_csv} FROM (\n"
      f"  SELECT {select_exprs}, ({qualify_pred}) AS _qualify_keep\n"
      f"  {from_clause}\n"
      f") WHERE _qualify_keep"
  )


@functools.lru_cache(maxsize=128)
def _transpile_bq_query_to_sqlite(cleaned_query: str) -> str:
  """Mechanically translates a comment-stripped BigQuery SELECT/WITH query to SQLite."""
  query = cleaned_query.strip().rstrip(";").strip()
  query = query.replace("`{PROJECT}.{DATASET}.{TABLE}`", "agent_events")
  query = query.replace(
      "`{PROJECT}.{RAW_DATASET}.v_antigravity_events_dedup`",
      "v_antigravity_events_dedup",
  )
  query = query.replace(
      "`{PROJECT}.{DATASET}.v_antigravity_tool_health`",
      "v_antigravity_tool_health",
  )

  # Rewrite QUALIFY inside each named CTE body.
  for cte_name in _CTE_DEF_RE.findall(query):
    body = _extract_cte_body(query, cte_name)
    rewritten = _rewrite_qualify_in_cte(body)
    if rewritten != body:
      query = query.replace(body, rewritten, 1)

  query = re.sub(
      r"\bAPPROX_QUANTILES\(([^,]+),\s*100\)\s*\[\s*SAFE_OFFSET\(\s*(\d+)\s*\)\s*\]",
      r"bq_approx_quantile(\1, \2)",
      query,
      flags=re.IGNORECASE,
  )
  query = _replace_sql_call(
      query,
      "SAFE_CAST",
      lambda args: "bq_safe_cast_int64(" + re.sub(r"\s+AS\s+INT64\s*$", "", args[0], flags=re.IGNORECASE) + ")",
  )
  query = _replace_sql_call(
      query,
      "TIMESTAMP_DIFF",
      _transpile_timestamp_diff,
  )
  query = _replace_sql_call(
      query,
      "COUNTIF",
      lambda args: f"SUM(CASE WHEN ({args[0]}) THEN 1 ELSE 0 END)",
  )
  query = _replace_sql_call(
      query,
      "IF",
      lambda args: f"IIF({args[0]}, {args[1]}, {args[2]})",
  )
  query = _replace_sql_call(
      query,
      "JSON_VALUE",
      lambda args: f"bq_json_value({args[0]}, {args[1]})",
  )
  query = _replace_sql_call(
      query,
      "TO_JSON_STRING",
      lambda args: f"bq_to_json_string({args[0]})",
  )
  query = _replace_sql_call(
      query,
      "SAFE_DIVIDE",
      lambda args: f"bq_safe_divide({args[0]}, {args[1]})",
  )
  return query


@functools.lru_cache(maxsize=128)
def _transpile_bq_view_to_sqlite(view_sql: str) -> str:
  """Mechanically translates a checked-in BigQuery view SQL file to SQLite."""
  cleaned = _strip_sql_comments_preserving_strings(view_sql)
  as_match = re.search(r"\bAS\s+(?=WITH\b|SELECT\b)", cleaned, re.IGNORECASE)
  if as_match is None:
    raise AssertionError("Could not locate view AS SELECT/WITH body")
  return _transpile_bq_query_to_sqlite(cleaned[as_match.end() :])


def _bq_json_value(raw_json: object, path: object) -> str | None:
  if raw_json is None or not isinstance(path, str) or not path.startswith("$."):
    return None
  try:
    cur: object = json.loads(raw_json) if isinstance(raw_json, str) else raw_json
  except Exception:
    return None
  for seg in path[2:].split("."):
    idx_m = re.match(r"^([A-Za-z0-9_]+)\[(\d+)\]$", seg)
    if idx_m is not None:
      key, arr_idx = idx_m.group(1), int(idx_m.group(2))
      if not isinstance(cur, dict) or key not in cur:
        return None
      arr = cur[key]
      if not isinstance(arr, list) or arr_idx >= len(arr):
        return None
      cur = arr[arr_idx]
    else:
      if not isinstance(cur, dict) or seg not in cur:
        return None
      cur = cur[seg]
  if cur is None or isinstance(cur, (dict, list)):
    return None
  if isinstance(cur, bool):
    return "true" if cur else "false"
  return str(cur)


_BQ_INT64_HEX_RE = re.compile(r"([+-]?)0[xX]([0-9a-fA-F]+)[ \t\n\v\f\r]*")
_BQ_INT64_DEC_RE = re.compile(r"[ \t\n\v\f\r]*([+-]?)([0-9]+)[ \t\n\v\f\r]*")


def _bq_safe_cast_int64(val: object) -> int | None:
  """Emulates BigQuery SAFE_CAST(x AS INT64) for a NULL, INT64, or STRING x.

  A string follows the GoogleSQL rules: after any leading spaces, an optional
  sign and a 0x or 0X prefix select hex digits; otherwise it needs an optional
  sign and ASCII decimal digits. Only ASCII whitespace may surround the number,
  and only spaces may precede a hex number. A malformed string or a value
  outside the INT64 range is NULL. Other types raise instead of guessing (for
  example, BigQuery rounds a FLOAT64).
  """
  if val is None:
    return None
  if isinstance(val, bool) or not isinstance(val, (int, str)):
    raise TypeError(f"Unsupported SAFE_CAST input: {type(val).__name__}")
  if isinstance(val, int):
    num = val
  else:
    text = val.lstrip(" ")
    m_num = _BQ_INT64_HEX_RE.fullmatch(text)
    base = 16
    if m_num is None:
      m_num = _BQ_INT64_DEC_RE.fullmatch(text)
      base = 10
    if m_num is None:
      return None
    digits = m_num.group(2).lstrip("0") or "0"
    if len(digits) > 19:  # Out of range; also avoids int()'s digit limit.
      return None
    num = int(m_num.group(1) + digits, base)
  return num if -(2**63) <= num < 2**63 else None


_TIMESTAMP_DIFF_DIVISORS_US: dict[str, int] = {
    "MICROSECOND": 1,
    "MILLISECOND": 1_000,
    "SECOND": 1_000_000,
    "MINUTE": 60 * 1_000_000,
    "HOUR": 3600 * 1_000_000,
    "DAY": 86_400 * 1_000_000,
}


def _transpile_timestamp_diff(args: list[str]) -> str:
  if len(args) != 3:
    raise AssertionError(f"TIMESTAMP_DIFF expects 3 arguments, got {args!r}")
  unit = args[2].strip().upper()
  if unit not in _TIMESTAMP_DIFF_DIVISORS_US:
    raise AssertionError(f"Unsupported TIMESTAMP_DIFF unit: {args[2]!r}")
  return f"bq_timestamp_diff({args[0]}, {args[1]}, '{unit}')"


def _bq_timestamp_diff(
    a: object, b: object, unit: object = "MICROSECOND"
) -> int | None:
  if not isinstance(a, str) or not isinstance(b, str) or not isinstance(unit, str):
    return None
  divisor = _TIMESTAMP_DIFF_DIVISORS_US.get(unit.strip().upper())
  if divisor is None:
    raise ValueError(f"Unsupported TIMESTAMP_DIFF unit: {unit!r}")
  dt_a = schema.parse_iso_timestamp(a)
  dt_b = schema.parse_iso_timestamp(b)
  if dt_a is None or dt_b is None:
    return None
  delta = dt_a - dt_b
  total_us = (delta.days * 86_400 + delta.seconds) * 1_000_000 + delta.microseconds
  if total_us < 0:
    return -(abs(total_us) // divisor)
  return total_us // divisor


def _bq_safe_divide(num: object, den: object) -> float | None:
  if num is None or den is None:
    return None
  try:
    f_num = float(num)
    f_den = float(den)
  except (ValueError, TypeError):
    return None
  if f_den == 0.0:
    return None
  return f_num / f_den


class _BqApproxQuantileAgg:
  """SQLite aggregate approximating BigQuery APPROX_QUANTILES(x, 100)[SAFE_OFFSET(k)]."""

  def __init__(self) -> None:
    self.vals: list[float] = []
    self.pct: int = 50

  def step(self, val: object, pct: object) -> None:
    if pct is not None:
      self.pct = int(pct)
    if val is not None:
      self.vals.append(float(val))

  def finalize(self) -> float | None:
    if not self.vals:
      return None
    self.vals.sort()
    idx = min(len(self.vals) - 1, int((self.pct / 100.0) * (len(self.vals) - 1)))
    return self.vals[idx]


def _open_sqlite_with_agent_events(rows: list[dict[str, object]]) -> sqlite3.Connection:
  conn = sqlite3.connect(":memory:")
  conn.row_factory = sqlite3.Row
  conn.create_function("bq_json_value", 2, _bq_json_value)
  conn.create_function(
      "bq_to_json_string",
      1,
      lambda v: v if isinstance(v, str) else (json.dumps(v) if v is not None else None),
  )
  conn.create_function("bq_safe_cast_int64", 1, _bq_safe_cast_int64)
  conn.create_function("bq_timestamp_diff", 3, _bq_timestamp_diff)
  conn.create_function("bq_safe_divide", 2, _bq_safe_divide)
  conn.create_function(
      "GREATEST",
      2,
      lambda a, b: None if (a is None or b is None) else max(a, b),
  )
  conn.create_aggregate("bq_approx_quantile", 2, _BqApproxQuantileAgg)

  col_defs = ", ".join(
      f"{col} INTEGER" if col == "is_truncated" else f"{col} TEXT"
      for col in schema.AGENT_EVENTS_COLUMNS
  )
  conn.execute(f"CREATE TABLE agent_events ({col_defs})")
  placeholders = ", ".join("?" for _ in schema.AGENT_EVENTS_COLUMNS)
  insert_sql = f"INSERT INTO agent_events ({', '.join(schema.AGENT_EVENTS_COLUMNS)}) VALUES ({placeholders})"
  for row in rows:
    values = []
    for col in schema.AGENT_EVENTS_COLUMNS:
      val = row.get(col)
      if col == "timestamp" and isinstance(val, str) and schema.parse_iso_timestamp(val) is not None:
        val = schema.iso_timestamp(val)
      elif col == "content_parts" and not isinstance(val, (str, type(None))):
        val = json.dumps(val)
      elif col == "is_truncated" and val is not None:
        val = 1 if bool(val) else 0
      values.append(val)
    conn.execute(insert_sql, values)
  return conn


def _eval_views_in_sqlite(
    rows: list[dict[str, object]],
    *,
    dedup_sql: str | None = None,
    by_model_sql: str | None = None,
    tool_health_sql: str | None = None,
    q3_sql: str | None = None,
) -> dict[str, list[dict[str, object]]]:
  """Evaluates the checked-in dedup + model/user/tool rollup views on real rows."""
  conn = _open_sqlite_with_agent_events(rows)
  try:
    dedup_src = (
        dedup_sql
        if dedup_sql is not None
        else (_VIEWS_DIR / "v_antigravity_events_dedup.sql").read_text(encoding="utf-8")
    )
    by_model_src = (
        by_model_sql
        if by_model_sql is not None
        else (_VIEWS_DIR / "v_antigravity_daily_usage_by_model.sql").read_text(
            encoding="utf-8"
        )
    )
    by_user_src = (_VIEWS_DIR / "v_antigravity_daily_usage_by_user.sql").read_text(
        encoding="utf-8"
    )
    tool_health_src = (
        tool_health_sql
        if tool_health_sql is not None
        else (_VIEWS_DIR / "v_antigravity_tool_health.sql").read_text(encoding="utf-8")
    )
    dedup_query = _transpile_bq_view_to_sqlite(dedup_src)
    conn.execute(f"CREATE TEMP TABLE v_antigravity_events_dedup AS {dedup_query}")
    dedup_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM v_antigravity_events_dedup ORDER BY timestamp ASC, COALESCE(event_id, '') ASC"
        ).fetchall()
    ]
    by_model_query = _transpile_bq_view_to_sqlite(by_model_src)
    by_model_rows = [dict(r) for r in conn.execute(by_model_query).fetchall()]
    by_user_query = _transpile_bq_view_to_sqlite(by_user_src)
    by_user_rows = [dict(r) for r in conn.execute(by_user_query).fetchall()]
    tool_health_query = _transpile_bq_view_to_sqlite(tool_health_src)
    conn.execute(f"CREATE TEMP TABLE v_antigravity_tool_health AS {tool_health_query}")
    tool_health_rows = [
        dict(r)
        for r in conn.execute(
            "SELECT * FROM v_antigravity_tool_health ORDER BY tool_name ASC"
        ).fetchall()
    ]
    q3_raw = (
        q3_sql
        if q3_sql is not None
        else _split_sql_statements(_VALUE_QUERIES_SQL.read_text(encoding="utf-8"))[2]
    )
    q3_clean = _strip_sql_comments_preserving_strings(q3_raw)
    q3_clean = q3_clean.replace("DATE(@start)", "'2026-12-01'").replace("DATE(@end)", "'2026-12-10'")
    q3_query = _transpile_bq_query_to_sqlite(q3_clean)
    q3_rows = [dict(r) for r in conn.execute(q3_query).fetchall()]
    return {
        "dedup": dedup_rows,
        "by_model": by_model_rows,
        "by_user": by_user_rows,
        "tool_health": tool_health_rows,
        "query3_tool_health": q3_rows,
    }
  finally:
    conn.close()


def _eval_sample_query3_rows(rows: list[dict[str, object]]) -> list[tuple[object, object]]:
  """Runs the shipped Sample Query 3 on raw rows and returns its per-row output.

  The query keeps every CTE as shipped. Only its time filter is dropped, and
  the final percentile rollup is swapped for the `(model_name, elapsed_ms)`
  rows of `llm_latency_cte`, sorted by elapsed_ms (NULL first), then model.
  """
  sample_sql = (_PLUGIN_ROOT / "sql" / "sample_queries.sql").read_text(encoding="utf-8")
  q3_start = sample_sql.index("-- 3. Model response latency percentiles")
  q4_start = sample_sql.index("-- 4. Tool usage")
  q3_sql = _strip_sql_comments_preserving_strings(sample_sql[q3_start:q4_start])
  q3_sql, n_filters = re.subn(r"AND\s+timestamp\s+BETWEEN\s+@start\s+AND\s+@end", "", q3_sql)
  if n_filters != 1:
    raise AssertionError(f"Expected one Query 3 time filter, found {n_filters}")
  final_sel_idx = q3_sql.rindex("\nSELECT\n")
  q3_sql = (
      q3_sql[:final_sel_idx]
      + "\nSELECT model_name, elapsed_ms FROM llm_latency_cte"
      + " ORDER BY elapsed_ms ASC, model_name ASC"
  )
  conn = _open_sqlite_with_agent_events(rows)
  try:
    out = conn.execute(_transpile_bq_query_to_sqlite(q3_sql)).fetchall()
  finally:
    conn.close()
  return [(r[0], r[1]) for r in out]


def _eval_sample_query3(rows: list[dict[str, object]]) -> list[object]:
  """Returns the elapsed_ms of each Sample Query 3 latency row (NULL first)."""
  return [elapsed for _model, elapsed in _eval_sample_query3_rows(rows)]


def _eval_sample_query(rows: list[dict[str, object]], start: str, end: str | None) -> list[dict[str, object]]:
  """Runs the shipped sample query between the comments `start` and `end` on raw rows, without its time filter."""
  sample_sql = (_PLUGIN_ROOT / "sql" / "sample_queries.sql").read_text(encoding="utf-8")
  q_sql = _strip_sql_comments_preserving_strings(sample_sql[sample_sql.index(start) : None if end is None else sample_sql.index(end)])
  q_sql, n_filters = re.subn(r"timestamp\s+BETWEEN\s+@start\s+AND\s+@end", "TRUE", q_sql)
  if n_filters != 1:
    raise AssertionError(f"Expected one time filter after {start!r}, found {n_filters}")
  conn = _open_sqlite_with_agent_events(rows)
  try:
    # A turn has one trace ID, so any aggregate gives it.
    cur = conn.execute(_transpile_bq_query_to_sqlite(q_sql.replace("ANY_VALUE(", "MIN(")))
    return [dict(zip([col[0] for col in cur.description], row)) for row in cur.fetchall()]
  finally:
    conn.close()


def _find_over_windows(sql_code: str) -> list[str]:
  """Extracts parenthesized window specs after OVER (...) in comment/string-stripped SQL."""
  windows: list[str] = []
  over_re = re.compile(r"\bOVER\s*\(", re.IGNORECASE)
  pos = 0
  n = len(sql_code)
  while True:
    m = over_re.search(sql_code, pos)
    if m is None:
      return windows
    depth = 1
    idx = m.end()
    while idx < n and depth > 0:
      if sql_code[idx] == "(":
        depth += 1
      elif sql_code[idx] == ")":
        depth -= 1
      idx += 1
    if depth != 0:
      raise AssertionError("Unclosed OVER ( window clause")
    windows.append(sql_code[m.end() : idx - 1])
    pos = idx


def _all_sql_files() -> list[Path]:
  return [
      *[_VIEWS_DIR / name for name in _EXPECTED_VIEW_FILES],
      _MODEL_PRICING_SQL,
      _VALUE_QUERIES_SQL,
  ]


class TestSqlViewsAndPricing(unittest.TestCase):
  """Contract and hygiene tests for Antigravity BigQuery views and queries."""

  def test_all_expected_sql_files_exist_with_apache_license(self) -> None:
    for path in _all_sql_files():
      self.assertTrue(path.is_file(), f"Missing SQL file: {path}")
      lines = path.read_text(encoding="utf-8").splitlines()
      header = "\n".join(lines[:25])
      self.assertIn("Copyright", header, f"Missing Copyright header in {path.name}")
      self.assertIn(
          "Licensed under the Apache License, Version 2.0",
          header,
          f"Missing Apache-2.0 header in {path.name}",
      )

  def test_zero_claude_code_mod_token_field_leakage(self) -> None:
    for path in _all_sql_files():
      text = path.read_text(encoding="utf-8")
      for forbidden in _FORBIDDEN_CLAUDE_MOD_TOKENS:
        self.assertNotIn(
            forbidden,
            text,
            f"Found forbidden claude_code_mod token/plugin ref {forbidden!r} in {path.name}",
        )

  def test_all_ctes_end_with_cte_and_never_shadow_columns(self) -> None:
    base_cols = {c.lower() for c in schema.AGENT_EVENTS_COLUMNS}
    convenience_cols = {c.lower() for c in _EXPECTED_DEDUP_CONVENIENCE_COLUMNS}
    for path in _all_sql_files():
      raw_sql = path.read_text(encoding="utf-8")
      code_only = _strip_sql_comments_and_strings(raw_sql)
      ctes = _CTE_DEF_RE.findall(code_only)
      self.assertTrue(
          ctes, f"Expected at least one named CTE in {path.name}"
      )
      aliases = {a.lower() for a in _AS_ALIAS_RE.findall(code_only)}
      forbidden_shadows = base_cols | convenience_cols | aliases
      for cte in ctes:
        self.assertTrue(
            cte.endswith("_cte"),
            f"CTE {cte!r} in {path.name} must end with '_cte'",
        )
        self.assertNotIn(
            cte.lower(),
            forbidden_shadows,
            f"CTE {cte!r} in {path.name} shadows a column or alias name",
        )

  def test_dedup_view_contract_and_token_safety(self) -> None:
    path = _VIEWS_DIR / "v_antigravity_events_dedup.sql"
    text = path.read_text(encoding="utf-8")
    code = _strip_sql_comments_and_strings(text)

    self.assertIn(
        "CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_events_dedup`",
        text,
    )
    self.assertIn(
        "JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'",
        text,
    )
    # Header comment accurately distinguishes hook fallback correlation fields
    # (`step_index` / `call_index`) from transcript `PLANNER_RESPONSE` rows
    # (`call_index_inferred`).
    dedup_comment_norm = " ".join(
        line.lstrip().lstrip("-").strip()
        for line in text.splitlines()
        if line.lstrip().startswith("--")
    )
    self.assertIn(
        "Current hook fallback writers populate `step_index` and/or `call_index` on `PostInvocation` fallback rows",
        dedup_comment_norm,
    )
    self.assertIn(
        "transcript `PLANNER_RESPONSE` rows carry `step_index`, `call_index`, and `call_index_inferred` (`false` when confirmed) when resolved",
        dedup_comment_norm,
    )
    self.assertNotIn("current hook writers populate confirmed", dedup_comment_norm.lower())
    # Step 1: event_id deduplication with legacy-normalized usage_metadata token
    # totals ranked strictly ahead of explicit schema field presence, model
    # presence, user_id attribution, and serialized attributes length so
    # partial re-imports never drop cached tokens or beat metered rows.
    step1_sql = _extract_cte_body(text, "event_id_deduped_cte")
    self.assertIn("QUALIFY NULLIF(event_id, '') IS NULL", step1_sql)
    self.assertRegex(
        step1_sql,
        r"ROW_NUMBER\(\)\s+OVER\s*\(\s*PARTITION BY event_id\s+ORDER BY\s+timestamp ASC",
    )
    norm_total_present_pos = step1_sql.find(
        "IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC"
    )
    norm_total_desc_pos = step1_sql.find("_norm_total_token_count DESC NULLS LAST")
    cached_present_pos = step1_sql.find(
        "IF(raw_cached_content_token_count IS NOT NULL, 0, 1) ASC"
    )
    cached_desc_pos = step1_sql.find("raw_cached_content_token_count DESC NULLS LAST")
    candidates_desc_pos = step1_sql.find("raw_candidates_token_count DESC NULLS LAST")
    norm_prompt_present_pos = step1_sql.find(
        "IF(_norm_prompt_token_count IS NOT NULL, 0, 1) ASC"
    )
    norm_prompt_desc_pos = step1_sql.find("_norm_prompt_token_count DESC NULLS LAST")
    uncached_present_pos = step1_sql.find(
        "IF(raw_uncached_input_token_count IS NOT NULL, 0, 1) ASC"
    )
    model_named_pos = step1_sql.find(
        "WHEN NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)') IS NOT NULL THEN 0"
    )
    model_sentinel_pos = step1_sql.find(
        "WHEN NULLIF(JSON_VALUE(attributes, '$.model'), '') IS NOT NULL THEN 1"
    )
    total_ms_present_pos = step1_sql.find(
        "IF(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NOT NULL, 0, 1) ASC"
    )
    latency_pos = step1_sql.find("IF(latency_ms IS NOT NULL, 0, 1) ASC")
    user_id_named_pos = step1_sql.find(
        "WHEN user_id IS NOT NULL AND user_id != '' AND user_id != '(unknown)' THEN 0"
    )
    user_id_sentinel_pos = step1_sql.find(
        "WHEN user_id IS NOT NULL AND user_id != '' THEN 1"
    )
    attr_len_pos = step1_sql.find(
        "LENGTH(COALESCE(TO_JSON_STRING(attributes), '')) DESC"
    )
    for label, pos in (
        ("_norm_total_token_count presence", norm_total_present_pos),
        ("_norm_total_token_count DESC", norm_total_desc_pos),
        ("raw_cached_content_token_count presence", cached_present_pos),
        ("raw_cached_content_token_count DESC", cached_desc_pos),
        ("raw_candidates_token_count DESC", candidates_desc_pos),
        ("_norm_prompt_token_count presence", norm_prompt_present_pos),
        ("_norm_prompt_token_count DESC", norm_prompt_desc_pos),
        ("raw_uncached_input_token_count presence", uncached_present_pos),
        ("attributed model branch", model_named_pos),
        ("sentinel model branch", model_sentinel_pos),
        ("integer total_ms presence", total_ms_present_pos),
        ("latency presence", latency_pos),
        ("attributed user_id branch", user_id_named_pos),
        ("sentinel user_id branch", user_id_sentinel_pos),
        ("attributes length", attr_len_pos),
    ):
      self.assertGreaterEqual(pos, 0, f"Missing {label} tie-breaker in Step 1")
    self.assertLess(norm_total_present_pos, norm_total_desc_pos)
    self.assertLess(norm_total_desc_pos, cached_present_pos)
    self.assertLess(cached_present_pos, cached_desc_pos)
    self.assertLess(cached_desc_pos, candidates_desc_pos)
    self.assertLess(candidates_desc_pos, norm_prompt_present_pos)
    self.assertLess(norm_prompt_present_pos, norm_prompt_desc_pos)
    self.assertLess(norm_prompt_desc_pos, uncached_present_pos)
    self.assertLess(uncached_present_pos, model_named_pos)
    self.assertLess(model_named_pos, model_sentinel_pos)
    self.assertLess(model_sentinel_pos, total_ms_present_pos)
    self.assertLess(total_ms_present_pos, latency_pos)
    self.assertLess(latency_pos, user_id_named_pos)
    self.assertLess(user_id_named_pos, user_id_sentinel_pos)
    self.assertLess(user_id_sentinel_pos, attr_len_pos)
    self.assertIn("COALESCE(TO_JSON_STRING(attributes), '') DESC", step1_sql)
    self.assertIn("COALESCE(TO_JSON_STRING(content), '') DESC", step1_sql)
    content_desc_pos = step1_sql.find("COALESCE(TO_JSON_STRING(content), '') DESC")
    user_id_nonnull_pos = step1_sql.find("IF(user_id IS NOT NULL, 0, 1) ASC")
    user_id_asc_pos = step1_sql.find("COALESCE(user_id, '') ASC")
    total_ms_desc_pos = step1_sql.find(
        "COALESCE(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64), -1) DESC"
    )
    self.assertGreaterEqual(user_id_nonnull_pos, 0, "Missing deterministic user_id null-order tie-breaker in Step 1")
    self.assertGreaterEqual(user_id_asc_pos, 0, "Missing deterministic COALESCE(user_id, '') ASC tie-breaker in Step 1")
    self.assertGreaterEqual(total_ms_desc_pos, 0, "Missing deterministic latency_ms.total_ms tie-breaker in Step 1")
    self.assertLess(content_desc_pos, user_id_nonnull_pos)
    self.assertLess(user_id_nonnull_pos, user_id_asc_pos)
    self.assertLess(user_id_asc_pos, total_ms_desc_pos)
    self.assertNotRegex(step1_sql, r"\bevent_id\s+ASC\b")

    # Step 2: TOOL_COMPLETED step_index + transcript_pending deduplication
    # inside tool_deduped_cte with null-safe event_type guard, non-pending (0)
    # before pending (1) ASC, and deterministic usage + event_id tie-breaks.
    step2_sql = _extract_cte_body(text, "tool_deduped_cte")
    step2_code = _strip_sql_comments_and_strings(step2_sql)
    self.assertIn("TOOL_COMPLETED", step2_sql)
    self.assertIn("$.step_index", step2_sql)
    self.assertIn("$.transcript_pending", step2_sql)
    self.assertRegex(
        step2_sql,
        r"QUALIFY\s+event_type\s+IS\s+NULL\s+OR\s+event_type\s*!=\s*'TOOL_COMPLETED'",
    )
    self.assertRegex(
        step2_code,
        r"OR\s+NULLIF\(session_id,\s*''\)\s+IS\s+NULL\s+OR\s+NULLIF\(JSON_VALUE\(attributes,\s*''\),\s*''\)\s+IS\s+NULL",
    )
    self.assertRegex(
        step2_sql,
        r"PARTITION BY session_id,\s*event_type,\s*JSON_VALUE\(attributes,\s*'\$\.step_index'\)",
    )
    self.assertRegex(
        step2_sql,
        r"WHEN\s+COALESCE\(JSON_VALUE\(attributes,\s*'\$\.transcript_pending'\),\s*'false'\)\s*=\s*'true'\s+THEN\s+1\s+ELSE\s+0\s+END\s+ASC",
    )
    self.assertIn(
        "IF(JSON_VALUE(attributes, '$.usage_metadata.total_token_count') IS NOT NULL, 0, 1) ASC",
        step2_sql,
    )
    self.assertRegex(step2_sql, r"\bevent_id\s+ASC\b")

    # Step 3: PostInvocation hook-only fallback LLM_RESPONSE 1-to-1 causal
    # two-pass correlation inside indexed_events_cte + hook_fallback_edges_cte +
    # hook_fallback_pass1_ranked_cte + hook_fallback_pass1_matched_cte +
    # hook_fallback_pass2_ranked_cte + hook_fallback_pass2_candidates_cte +
    # hook_fallback_pass2_matched_cte + matched_hook_fallbacks_cte +
    # canonical_events_cte: suppressed ONLY via explicit shared per-call ID
    # (_call_index or _step_index), partitioned by (session_id, invocation_id).
    # Pass 1 locks mutual-best exact affinity (step_rank/exec_rank/model_rank
    # ahead of time_diff_us); Pass 2 pairs remaining unmatched rows by mutual
    # ordinal rank (time_diff_us ahead of step_rank/exec_rank/model_rank).
    indexed_sql = _extract_cte_body(text, "indexed_events_cte")
    counts_sql = _extract_cte_body(text, "indexed_events_counts_cte")
    edges_sql = _extract_cte_body(text, "hook_fallback_edges_cte")
    p1_ranked_sql = _extract_cte_body(text, "hook_fallback_pass1_ranked_cte")
    p1_matched_sql = _extract_cte_body(text, "hook_fallback_pass1_matched_cte")
    p2_unmatched_sql = _extract_cte_body(text, "hook_fallback_pass2_unmatched_cte")
    p2_ranked_sql = _extract_cte_body(text, "hook_fallback_pass2_ranked_cte")
    p2_cand_sql = _extract_cte_body(text, "hook_fallback_pass2_candidates_cte")
    p2_matched_sql = _extract_cte_body(text, "hook_fallback_pass2_matched_cte")
    matched_sql = _extract_cte_body(text, "matched_hook_fallbacks_cte")
    step3_sql = _extract_cte_body(text, "canonical_events_cte")
    self.assertRegex(
        indexed_sql,
        r"ROW_NUMBER\(\)\s+OVER\s*\(\s*PARTITION BY session_id,\s*invocation_id\b",
    )
    step_idx_pos = indexed_sql.find(
        "SAFE_CAST(JSON_VALUE(attributes, '$.step_index') AS INT64) ASC"
    )
    event_id_pos = indexed_sql.find("COALESCE(event_id, '') ASC")
    self.assertGreaterEqual(step_idx_pos, 0)
    self.assertGreaterEqual(event_id_pos, 0)
    self.assertLess(step_idx_pos, event_id_pos)
    self.assertIn("COALESCE(JSON_VALUE(attributes, '$.source'), '') = 'hook'", indexed_sql)
    self.assertIn("JSON_VALUE(attributes, '$.step_type') IS NULL", indexed_sql)
    for usage_field in (
        "prompt_token_count",
        "uncached_input_token_count",
        "cached_content_token_count",
        "cache_creation_input_token_count",
        "candidates_token_count",
        "total_token_count",
    ):
      self.assertIn(
          f"JSON_VALUE(attributes, '$.usage_metadata.{usage_field}') IS NULL",
          indexed_sql,
          f"Step 3 indexed_events_cte must guard $.usage_metadata.{usage_field} IS NULL",
      )
    self.assertIn("AS _hook_step_count", counts_sql)
    self.assertIn("AS _transcript_step_count", counts_sql)
    self.assertIn("AS _hook_call_count", counts_sql)
    self.assertIn("AS _transcript_call_count", counts_sql)
    self.assertIn("NULLIF(h.session_id, '') IS NOT NULL", edges_sql)
    self.assertIn("NULLIF(h.invocation_id, '') IS NOT NULL", edges_sql)
    self.assertIn("h.session_id = t.session_id", edges_sql)
    self.assertIn("h.invocation_id = t.invocation_id", edges_sql)
    self.assertIn("TIMESTAMP_DIFF(h.timestamp, t.timestamp, MICROSECOND) >= 0", edges_sql)
    self.assertIn("h._hook_step_count = 1", edges_sql)
    self.assertIn("t._transcript_step_count = 1", edges_sql)
    self.assertIn("h._is_transcript_pending", edges_sql)
    self.assertIn("h._hook_call_count = 1", edges_sql)
    self.assertIn("t._transcript_call_count = 1", edges_sql)
    self.assertIn("h._execution_id = t._execution_id", edges_sql)
    self.assertIn("h._call_index = t._call_index", edges_sql)
    self.assertIn("h._step_index = t._step_index", edges_sql)
    self.assertIn("t._call_index_confirmed", edges_sql)
    self.assertNotIn("JSON_VALUE(h.content", edges_sql)
    self.assertNotIn("_content_text", edges_sql)
    self.assertNotIn("_content_bytes", edges_sql)
    self.assertIn("AS step_rank", edges_sql)
    self.assertIn("AS exec_rank", edges_sql)
    self.assertIn("AS model_rank", edges_sql)
    self.assertIn("AS h_deg", edges_sql)
    self.assertIn("AS t_deg", edges_sql)
    self.assertIn(
        "WHERE h_deg = 1 OR t_deg = 1 OR step_rank = 0 OR exec_rank = 0 OR model_rank = 0",
        p1_ranked_sql,
    )
    for rn_alias in ("p1_h_rn", "p1_t_rn"):
      win_order = p1_ranked_sql.split(f") AS {rn_alias}", 1)[0].rsplit("ORDER BY", 1)[1]
      lf_pos = win_order.find("IF(h_deg = 1 OR t_deg = 1, 0, 1) ASC")
      st_pos = win_order.find("step_rank ASC")
      ex_pos = win_order.find("exec_rank ASC")
      md_pos = win_order.find("model_rank ASC")
      td_pos = win_order.find("time_diff_us ASC")
      self.assertGreaterEqual(lf_pos, 0)
      self.assertLess(lf_pos, st_pos)
      self.assertLess(st_pos, ex_pos)
      self.assertLess(ex_pos, md_pos)
      self.assertLess(md_pos, td_pos)
    self.assertIn("WHERE p1_h_rn = 1 AND p1_t_rn = 1", p1_matched_sql)
    self.assertIn("AS p2_h_deg", p2_unmatched_sql)
    self.assertIn("AS p2_t_deg", p2_unmatched_sql)
    self.assertIn("PARTITION BY e.session_id, e.invocation_id, e.hook_row_seq", p2_ranked_sql)
    self.assertIn("PARTITION BY e.session_id, e.invocation_id, e.transcript_row_seq", p2_ranked_sql)
    for rn_alias in ("h_cand_rn", "t_cand_rn"):
      win_order = p2_ranked_sql.split(f") AS {rn_alias}", 1)[0].rsplit("ORDER BY", 1)[1]
      lf_pos = win_order.find("IF(e.p2_h_deg = 1 OR e.p2_t_deg = 1, 0, 1) ASC")
      td_pos = win_order.find("e.time_diff_us ASC")
      st_pos = win_order.find("e.step_rank ASC")
      ex_pos = win_order.find("e.exec_rank ASC")
      md_pos = win_order.find("e.model_rank ASC")
      self.assertGreaterEqual(lf_pos, 0)
      self.assertLess(lf_pos, td_pos)
      self.assertLess(td_pos, st_pos)
      self.assertLess(st_pos, ex_pos)
      self.assertLess(ex_pos, md_pos)
    self.assertIn("WHERE h_cand_rn = t_cand_rn", p2_cand_sql)
    self.assertIn("PARTITION BY session_id, invocation_id, hook_row_seq", p2_cand_sql)
    self.assertIn("PARTITION BY session_id, invocation_id, transcript_row_seq", p2_matched_sql)
    self.assertIn("FROM hook_fallback_pass1_matched_cte", matched_sql)
    self.assertIn("UNION ALL", matched_sql)
    self.assertIn("FROM hook_fallback_pass2_matched_cte", matched_sql)
    self.assertIn("LEFT JOIN matched_hook_fallbacks_cte AS m", step3_sql)
    self.assertIn("ON e.session_id = m.session_id", step3_sql)
    self.assertIn("AND e.invocation_id = m.invocation_id", step3_sql)
    self.assertIn("AND e._row_seq = m.hook_row_seq", step3_sql)
    self.assertIn("WHERE m.hook_row_seq IS NULL", step3_sql)
    self.assertNotIn("LOGICAL_OR(", code)
    # `_is_hook_fallback` in indexed_events_cte must verify event_type, source,
    # step_type, and all 6 usage_metadata token fields, and final SELECT must
    # project `_is_hook_fallback AS is_hook_fallback` without drifting.
    hook_fallback_match = re.search(
        r"COALESCE\(([\s\S]*?),\s*FALSE\s*\)\s+AS\s+_is_hook_fallback\b", indexed_sql
    )
    self.assertIsNotNone(hook_fallback_match, "Missing _is_hook_fallback expression")
    hook_fallback_expr = hook_fallback_match.group(1)
    self.assertIn("event_type = 'LLM_RESPONSE'", hook_fallback_expr)
    self.assertIn("COALESCE(JSON_VALUE(attributes, '$.source'), '') = 'hook'", hook_fallback_expr)
    self.assertIn("JSON_VALUE(attributes, '$.step_type') IS NULL", hook_fallback_expr)
    for usage_tok in (
        "prompt_token_count",
        "uncached_input_token_count",
        "cached_content_token_count",
        "cache_creation_input_token_count",
        "candidates_token_count",
        "total_token_count",
    ):
      self.assertIn(
          f"JSON_VALUE(attributes, '$.usage_metadata.{usage_tok}') IS NULL",
          hook_fallback_expr,
          f"_is_hook_fallback must check $.usage_metadata.{usage_tok} IS NULL",
      )
    self.assertRegex(code, r"\b_is_hook_fallback\s+AS\s+is_hook_fallback\b")
    # Exposes all 17 base columns plus 16 typed convenience columns.
    for col in schema.AGENT_EVENTS_COLUMNS:
      self.assertRegex(
          code,
          rf"\b{re.escape(col)}\b",
          f"Base column {col!r} missing from v_antigravity_events_dedup.sql",
      )
    for col in _EXPECTED_DEDUP_CONVENIENCE_COLUMNS:
      self.assertRegex(
          code,
          rf"\bAS\s+{re.escape(col)}\b",
          f"Convenience column alias {col!r} missing from v_antigravity_events_dedup.sql",
      )
    # Token fallback safety: current rows (uncached_input_token_count IS NOT NULL)
    # keep raw_prompt_token_count and raw_uncached_input_token_count, while
    # legacy rows omitting uncached_input_token_count treat raw_prompt_token_count
    # as uncached-only and add cached_content_token_count into prompt & total.
    self.assertIn("$.usage_metadata.prompt_token_count", text)
    self.assertIn("$.usage_metadata.uncached_input_token_count", text)
    self.assertIn("$.usage_metadata.cached_content_token_count", text)
    self.assertIn("$.usage_metadata.cache_creation_input_token_count", text)
    self.assertIn("$.usage_metadata.candidates_token_count", text)
    self.assertIn("$.usage_metadata.total_token_count", text)
    self.assertNotIn(
        "GREATEST(",
        code,
        "Legacy rows stored uncached-only in prompt_token_count; do not subtract cached from prompt",
    )
    self.assertRegex(
        code,
        r"WHEN\s+raw_uncached_input_token_count\s+IS\s+NOT\s+NULL\s+THEN\s+"
        r"COALESCE\(\s*raw_prompt_token_count,\s*raw_uncached_input_token_count\s*\+\s*COALESCE\(raw_cached_content_token_count,\s*0\)\s*\)\s+"
        r"WHEN\s+raw_prompt_token_count\s+IS\s+NOT\s+NULL\s+OR\s+raw_cached_content_token_count\s+IS\s+NOT\s+NULL\s+THEN\s+"
        r"COALESCE\(raw_prompt_token_count,\s*0\)\s*\+\s*COALESCE\(raw_cached_content_token_count,\s*0\)",
    )
    self.assertRegex(
        code,
        r"WHEN\s+raw_uncached_input_token_count\s+IS\s+NOT\s+NULL\s+THEN\s+raw_uncached_input_token_count\s+"
        r"ELSE\s+raw_prompt_token_count\s+END\s+AS\s+_norm_uncached_input_token_count",
    )
    self.assertRegex(
        code,
        r"_norm_uncached_input_token_count\s+AS\s+uncached_input_token_count",
    )
    self.assertRegex(
        code,
        r"COALESCE\(raw_prompt_token_count,\s*0\)\s*\+\s*COALESCE\(raw_cached_content_token_count,\s*0\)\s*\+\s*"
        r"COALESCE\(raw_cache_creation_input_token_count,\s*0\)\s*\+\s*COALESCE\(raw_candidates_token_count,\s*0\)",
    )

  def test_rollup_views_depend_on_dedup_view_and_define_expected_metrics(self) -> None:
    expected_contracts = {
        "v_antigravity_daily_usage_by_project.sql": (
            "v_antigravity_daily_usage_by_project",
            (
                "active_users",
                "sessions",
                "turns",
                "llm_calls",
                "tool_calls",
                "tool_failures",
                "tool_error_rate_pct",
                "nonzero_exit_codes",
                "prompt_token_count",
                "uncached_input_token_count",
                "cached_content_token_count",
                "cache_creation_input_token_count",
                "candidates_token_count",
                "total_token_count",
                "cache_hit_share",
                "avg_turn_latency_ms",
                "truncated_rows",
                "privacy_modes",
            ),
        ),
        "v_antigravity_daily_usage_by_model.sql": (
            "v_antigravity_daily_usage_by_model",
            (
                "model",
                "sessions",
                "active_users",
                "llm_calls",
                "prompt_token_count",
                "uncached_input_token_count",
                "cached_content_token_count",
                "cache_creation_input_token_count",
                "candidates_token_count",
                "total_token_count",
                "cache_hit_share",
            ),
        ),
        "v_antigravity_daily_usage_by_user.sql": (
            "v_antigravity_daily_usage_by_user",
            (
                "user_id",
                "agy_project",
                "sessions",
                "turns",
                "llm_calls",
                "tool_calls",
                "tool_failures",
                "prompt_token_count",
                "uncached_input_token_count",
                "cached_content_token_count",
                "cache_creation_input_token_count",
                "candidates_token_count",
                "total_token_count",
                "cache_hit_share",
            ),
        ),
        "v_antigravity_tool_health.sql": (
            "v_antigravity_tool_health",
            (
                "tool_name",
                "calls",
                "failures",
                "fail_rate_pct",
                "nonzero_exit_codes",
                "total_latency_ms",
                "timed_calls",
                "p50_latency_ms",
                "p95_latency_ms",
                "avg_latency_ms",
            ),
        ),
    }
    for filename, (view_name, required_cols) in expected_contracts.items():
      text = (_VIEWS_DIR / filename).read_text(encoding="utf-8")
      self.assertIn(
          f"CREATE OR REPLACE VIEW `{{PROJECT}}.{{DATASET}}.{view_name}`",
          text,
      )
      self.assertIn(
          "`{PROJECT}.{RAW_DATASET}.v_antigravity_events_dedup`",
          text,
          f"{filename} must read v_antigravity_events_dedup via {{RAW_DATASET}}",
      )
      for col in required_cols:
        self.assertRegex(
            text,
            rf"\b{re.escape(col)}\b",
            f"Expected column {col!r} in {filename}",
        )

    # Project and user rollup views must include LLM_ERROR rows in EVERY token
    # sum and cache_hit_share while keeping llm_calls = LLM_RESPONSE count.
    token_cols = (
        "prompt_token_count",
        "uncached_input_token_count",
        "cached_content_token_count",
        "cache_creation_input_token_count",
        "candidates_token_count",
        "total_token_count",
    )
    for filename in (
        "v_antigravity_daily_usage_by_project.sql",
        "v_antigravity_daily_usage_by_user.sql",
    ):
      text = (_VIEWS_DIR / filename).read_text(encoding="utf-8")
      self.assertIn("COUNTIF(event_type = 'LLM_RESPONSE') AS llm_calls", text, filename)
      self.assertIn("COUNTIF(event_type = 'LLM_ERROR') AS llm_errors", text, filename)
      for col in token_cols:
        self.assertRegex(
            text,
            rf"SUM\(IF\(event_type\s+IN\s*\('LLM_RESPONSE',\s*'LLM_ERROR'\),\s*COALESCE\({col},\s*0\),\s*0\)\)\s+AS\s+{col}",
            f"{filename} must include LLM_ERROR tokens in {col}",
        )
      self.assertIn("AS cache_hit_share", text, f"Missing cache_hit_share in {filename}")
      cache_hit_expr = text.split("AS cache_hit_share", 1)[0].rsplit("ROUND(", 1)[1]
      self.assertRegex(
          cache_hit_expr,
          r"SUM\(IF\(event_type\s+IN\s*\('LLM_RESPONSE',\s*'LLM_ERROR'\),\s*COALESCE\(cached_content_token_count,\s*0\),\s*0\)\)",
          f"{filename} cache_hit_share numerator must include LLM_ERROR",
      )
      self.assertRegex(
          cache_hit_expr,
          r"SUM\(IF\(event_type\s+IN\s*\('LLM_RESPONSE',\s*'LLM_ERROR'\),\s*COALESCE\(prompt_token_count,\s*0\),\s*0\)\)",
          f"{filename} cache_hit_share denominator must include LLM_ERROR",
      )

    # Model rollup view filters both LLM_RESPONSE and LLM_ERROR, excludes
    # unattributed hook-only fallbacks lacking model + usage, and excludes
    # '(unknown)' / empty user_id from active_users.
    by_model_text = (_VIEWS_DIR / "v_antigravity_daily_usage_by_model.sql").read_text(
        encoding="utf-8"
    )
    by_model_code = _strip_sql_comments_preserving_strings(by_model_text)
    self.assertIn("WHERE event_type IN ('LLM_RESPONSE', 'LLM_ERROR')", by_model_code)
    self.assertIn(
        "NOT (COALESCE(is_hook_fallback, FALSE) AND NULLIF(NULLIF(model, ''), '(unknown)') IS NULL)",
        by_model_code,
    )
    self.assertIn("COUNTIF(event_type = 'LLM_RESPONSE') AS llm_calls", by_model_code)
    self.assertIn("COUNTIF(event_type = 'LLM_ERROR') AS llm_errors", by_model_code)

    # Active users in project and model rollup views must exclude NULL, empty,
    # and '(unknown)' user_id values (never bare COUNT(DISTINCT user_id)).
    for filename in (
        "v_antigravity_daily_usage_by_project.sql",
        "v_antigravity_daily_usage_by_model.sql",
    ):
      text = (_VIEWS_DIR / filename).read_text(encoding="utf-8")
      self.assertNotRegex(
          text,
          r"COUNT\(\s*DISTINCT\s+user_id\s*\)",
          f"{filename} must exclude '(unknown)' / empty user_id from active_users",
      )
      self.assertRegex(
          text,
          r"COUNT\(\s*DISTINCT\s+IF\(\s*user_id\s+IS\s+NOT\s+NULL\s+AND\s+user_id\s*!=\s*''\s+AND\s+user_id\s*!=\s*'\(unknown\)',\s*user_id,\s*NULL\s*\)\s*\)\s+AS\s+active_users",
          f"{filename} active_users must filter NULL, '', and '(unknown)'",
      )

    # Tool health view must expose SUM(latency_total_ms) and COUNT(latency_total_ms)
    # so multi-day weighted averages exclude untimed tool calls.
    tool_health_text = (_VIEWS_DIR / "v_antigravity_tool_health.sql").read_text(
        encoding="utf-8"
    )
    self.assertIn("SUM(latency_total_ms) AS total_latency_ms", tool_health_text)
    self.assertIn("COUNT(latency_total_ms) AS timed_calls", tool_health_text)
    self.assertIn("ROUND(AVG(latency_total_ms), 1) AS avg_latency_ms", tool_health_text)

  def test_model_pricing_contract_dedup_and_estimated_labels(self) -> None:
    text = _MODEL_PRICING_SQL.read_text(encoding="utf-8")
    code = _strip_sql_comments_and_strings(text)
    stmts = _split_sql_statements(text)
    self.assertEqual(len(stmts), 3, "Expected TABLE + MERGE + VIEW in model_pricing.sql")

    # Pricing table DDL and seed MERGE must be strictly non-destructive so
    # re-running deployment never wipes or overwrites custom user rates.
    self.assertIn(
        "CREATE TABLE IF NOT EXISTS `{PROJECT}.{DATASET}.antigravity_model_pricing`",
        text,
    )
    self.assertNotIn(
        "CREATE OR REPLACE TABLE",
        code,
        "model_pricing.sql must use CREATE TABLE IF NOT EXISTS, never CREATE OR REPLACE TABLE",
    )
    self.assertNotRegex(
        code,
        r"\bWHEN\s+MATCHED\b",
        "model_pricing.sql MERGE must be insert-only (no WHEN MATCHED UPDATE)",
    )
    self.assertRegex(code, r"\bWHEN\s+NOT\s+MATCHED\s+THEN\s+INSERT\b")
    for col in (
        "model_pattern",
        "uncached_input_per_1m_usd",
        "cached_input_per_1m_usd",
        "cache_write_per_1m_usd",
        "output_per_1m_usd",
        "effective_date",
        "notes",
    ):
      self.assertRegex(text, rf"\b{col}\b")

    self.assertIn("MERGE `{PROJECT}.{DATASET}.antigravity_model_pricing`", text)
    self.assertIn("placeholder", text.lower())
    self.assertIn("billing agreement", text.lower())
    # Every seeded placeholder row must carry an explicit public pricing URL
    # and as_of retrieval date in its `notes` column.
    merge_sql = stmts[1]
    seeded_notes = re.findall(r"'([^']+)'\s+AS\s+notes\b", merge_sql)
    self.assertGreaterEqual(len(seeded_notes), 12)
    for note in seeded_notes:
      self.assertIn("placeholder", note.lower(), f"Missing placeholder marker in note: {note!r}")
      self.assertRegex(
          note,
          r"\bas_of=20\d{2}-\d{2}-\d{2}\b",
          f"Missing as_of=YYYY-MM-DD provenance date in note: {note!r}",
      )
      self.assertRegex(
          note,
          r"https://[a-z0-9.-]+/[a-z0-9/_-]+",
          f"Missing public pricing reference URL in note: {note!r}",
      )
    # Version-specific Claude patterns (never broad generation-spanning prefixes).
    for pattern in (
        "'claude-opus-4-5%'",
        "'claude-opus-4-1%'",
        "'claude-opus-4-0%'",
        "'claude-sonnet-4-5%'",
        "'claude-sonnet-4-0%'",
        "'claude-haiku-4-5%'",
    ):
      self.assertIn(pattern, text)
    for overly_broad in ("'claude-opus-4%'", "'claude-sonnet-4%'", "'claude-haiku-4%'"):
      self.assertNotIn(overly_broad, text)

    self.assertIn(
        "CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_daily_estimated_cost`",
        text,
    )
    self.assertIn(
        "`{PROJECT}.{DATASET}.v_antigravity_daily_usage_by_model`",
        text,
    )
    self.assertRegex(
        code,
        r"LOWER\([^)]*model\)\s+LIKE\s+LOWER\([^)]*model_pattern\)",
    )
    # Effective-date boundary, full grain (event_date, agy_project, model),
    # longest-pattern deduplication, and deterministic rate tie-breakers.
    self.assertRegex(
        code,
        r"pricing_row\.effective_date\s*<=\s*usage_row\.event_date",
    )
    self.assertRegex(
        code,
        r"QUALIFY\s+ROW_NUMBER\(\)\s+OVER\s*\(\s*PARTITION BY\s+usage_row\.event_date,\s*usage_row\.agy_project,\s*usage_row\.model\b",
    )
    self.assertRegex(code, r"LENGTH\([^)]*model_pattern\)\s+DESC")
    self.assertRegex(
        code,
        r"pricing_row\.uncached_input_per_1m_usd\s+ASC,\s*"
        r"pricing_row\.output_per_1m_usd\s+ASC,\s*"
        r"pricing_row\.cached_input_per_1m_usd\s+ASC,\s*"
        r"pricing_row\.cache_write_per_1m_usd\s+ASC",
    )

    # Mutant-killer: estimated_usd_spend must price uncached_input_token_count
    # at uncached_input_per_1m_usd (never prompt_token_count, which already
    # includes cached tokens and would double-charge cached input).
    view_sql = stmts[2]
    self.assertRegex(
        view_sql,
        r"COALESCE\(uncached_input_token_count,\s*0\)\s*\*\s*uncached_input_per_1m_usd",
    )
    self.assertNotRegex(
        view_sql,
        r"prompt_token_count\s*,?\s*0?\)?\s*\*\s*uncached_input_per_1m_usd",
    )

    # Mutant-killer: estimated_net_cache_savings_usd must NOT clamp
    # (cache_write_per_1m_usd - uncached_input_per_1m_usd) with GREATEST(0.0, ...)
    # so custom cache-write discounts accurately increase net cache savings.
    net_savings_match = re.search(
        r"AS\s+estimated_cache_savings_usd\s*,([\s\S]*?)AS\s+estimated_net_cache_savings_usd",
        view_sql,
    )
    self.assertIsNotNone(net_savings_match)
    net_savings_expr = net_savings_match.group(1)
    self.assertNotIn(
        "GREATEST(",
        net_savings_expr,
        "estimated_net_cache_savings_usd must not clamp cache_write - uncached to 0",
    )
    self.assertRegex(
        net_savings_expr,
        r"COALESCE\(cache_creation_input_token_count,\s*0\)\s*\*\s*\(cache_write_per_1m_usd\s*-\s*uncached_input_per_1m_usd\)",
    )

    # Behavioral SQLite execution of the actual v_antigravity_daily_estimated_cost
    # view SQL against premium (+$1.50/1M write -> -$1.50 net savings) and
    # discounted (+$0.50/1M write vs $2.00/1M uncached -> +$1.50 net savings)
    # cache-write fixtures, killing both inner and outer IF(... < 0, 0, ...) clamps.
    def _eval_pricing_view(cost_view_sql: str) -> dict[str, dict[str, object]]:
      conn = _open_sqlite_with_agent_events([])
      try:
        conn.execute(
            "CREATE TABLE v_antigravity_daily_usage_by_model ("
            "event_date TEXT, agy_project TEXT, model TEXT, sessions INTEGER, "
            "active_users INTEGER, llm_calls INTEGER, llm_errors INTEGER, "
            "prompt_token_count INTEGER, uncached_input_token_count INTEGER, "
            "cached_content_token_count INTEGER, cache_creation_input_token_count INTEGER, "
            "candidates_token_count INTEGER, total_token_count INTEGER, cache_hit_share REAL)"
        )
        conn.execute(
            "CREATE TABLE antigravity_model_pricing ("
            "model_pattern TEXT, uncached_input_per_1m_usd REAL, "
            "cached_input_per_1m_usd REAL, cache_write_per_1m_usd REAL, "
            "output_per_1m_usd REAL, effective_date TEXT, notes TEXT)"
        )
        conn.executemany(
            "INSERT INTO antigravity_model_pricing VALUES (?, ?, ?, ?, ?, ?, ?)",
            [
                ("custom-premium%", 2.0, 0.5, 3.5, 10.0, "2026-01-01", "premium write"),
                ("custom-discount%", 2.0, 0.5, 0.5, 10.0, "2026-01-01", "discounted write"),
            ],
        )
        conn.executemany(
            "INSERT INTO v_antigravity_daily_usage_by_model VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                ("2026-12-03", "proj-p", "custom-premium-1", 1, 1, 1, 0, 0, 0, 0, 1_000_000, 0, 1_000_000, 0.0),
                ("2026-12-03", "proj-d", "custom-discount-1", 1, 1, 1, 0, 0, 0, 0, 1_000_000, 0, 1_000_000, 0.0),
            ],
        )
        cleaned = _strip_sql_comments_preserving_strings(cost_view_sql)
        as_match = re.search(r"\bAS\s+(?=WITH\b|SELECT\b)", cleaned, re.IGNORECASE)
        self.assertIsNotNone(as_match)
        q = _transpile_bq_query_to_sqlite(cleaned[as_match.end() :])
        q = q.replace(
            "`{PROJECT}.{DATASET}.v_antigravity_daily_usage_by_model`",
            "v_antigravity_daily_usage_by_model",
        ).replace(
            "`{PROJECT}.{DATASET}.antigravity_model_pricing`",
            "antigravity_model_pricing",
        )
        rows = [dict(r) for r in conn.execute(q).fetchall()]
        return {str(r["model"]): r for r in rows}
      finally:
        conn.close()

    pricing_rows = _eval_pricing_view(view_sql)
    self.assertEqual(pricing_rows["custom-premium-1"]["estimated_net_cache_savings_usd"], -1.5)
    self.assertEqual(pricing_rows["custom-discount-1"]["estimated_net_cache_savings_usd"], 1.5)

    # Mutants: clamping write diff or full net savings via IF(... < 0, 0, ...) fails.
    mutant_clamp_diff = view_sql.replace(
        "(cache_write_per_1m_usd - uncached_input_per_1m_usd)",
        "IF((cache_write_per_1m_usd - uncached_input_per_1m_usd) < 0, 0.0, (cache_write_per_1m_usd - uncached_input_per_1m_usd))",
        1,
    )
    self.assertNotEqual(mutant_clamp_diff, view_sql)
    self.assertEqual(
        _eval_pricing_view(mutant_clamp_diff)["custom-discount-1"]["estimated_net_cache_savings_usd"],
        0.0,
    )
    mutant_clamp_net = re.sub(
        r"ROUND\(\s*\(\s*\(\s*COALESCE\(cached_content_token_count,\s*0\)[\s\S]*?\)\s*/\s*1000000\.0,\s*6\s*\)",
        "ROUND(IF((((COALESCE(cached_content_token_count, 0) * (uncached_input_per_1m_usd - cached_input_per_1m_usd)) - (COALESCE(cache_creation_input_token_count, 0) * (cache_write_per_1m_usd - uncached_input_per_1m_usd))) / 1000000.0) < 0, 0.0, ((COALESCE(cached_content_token_count, 0) * (uncached_input_per_1m_usd - cached_input_per_1m_usd)) - (COALESCE(cache_creation_input_token_count, 0) * (cache_write_per_1m_usd - uncached_input_per_1m_usd))) / 1000000.0), 6)",
        view_sql,
        count=1,
    )
    self.assertNotEqual(mutant_clamp_net, view_sql)
    self.assertEqual(
        _eval_pricing_view(mutant_clamp_net)["custom-premium-1"]["estimated_net_cache_savings_usd"],
        0.0,
    )

    # All USD output columns in the estimated cost view must be explicitly
    # prefixed `estimated_`.
    usd_aliases = [
        alias
        for alias in _AS_ALIAS_RE.findall(view_sql)
        if "usd" in alias.lower() or "spend" in alias.lower() or "saving" in alias.lower()
    ]
    self.assertIn("estimated_usd_spend", usd_aliases)
    self.assertIn("estimated_cache_savings_usd", usd_aliases)
    for alias in usd_aliases:
      self.assertTrue(
          alias.startswith("estimated_"),
          f"Cost metric alias {alias!r} must start with 'estimated_'",
      )

  def test_value_queries_contains_six_parameterized_view_queries(self) -> None:
    text = _VALUE_QUERIES_SQL.read_text(encoding="utf-8")
    stmts = _split_sql_statements(text)
    self.assertEqual(len(stmts), 6, f"Expected 6 queries, found {len(stmts)}")

    for idx, stmt in enumerate(stmts, 1):
      self.assertIn("@start", stmt, f"Query {idx} missing @start parameter")
      self.assertIn("@end", stmt, f"Query {idx} missing @end parameter")
      self.assertNotRegex(
          stmt,
          r"\bBETWEEN\s+(?:DATE\()?@start",
          f"Query {idx} must use half-open [start, end) bounds, never BETWEEN",
      )
      expected_ds = "{RAW_DATASET}" if idx in (1, 4, 5) else "{DATASET}"
      self.assertIn(
          f"{{PROJECT}}.{expected_ds}.v_antigravity_",
          stmt,
          f"Query {idx} must query canonical Antigravity views via {expected_ds}",
      )
      self.assertNotIn(
          "{TABLE}",
          stmt,
          f"Query {idx} should read canonical views rather than raw {{TABLE}}",
      )

    # Queries 1 and 5 filter raw events with half-open timestamp >= @start AND < @end.
    for idx in (1, 5):
      self.assertRegex(
          stmts[idx - 1],
          r"timestamp\s*>=\s*@start\s+AND\s+timestamp\s*<\s*@end",
          f"Query {idx} must use half-open timestamp >= @start AND timestamp < @end",
      )
    # Query 1 must exclude '(unknown)' / empty user_id from active_developers.
    self.assertNotRegex(
        stmts[0],
        r"COUNT\(\s*DISTINCT\s+user_id\s*\)",
        "Query 1 must exclude '(unknown)' / empty user_id from active_developers",
    )
    self.assertRegex(
        stmts[0],
        r"COUNT\(\s*DISTINCT\s+IF\(\s*user_id\s+IS\s+NOT\s+NULL\s+AND\s+user_id\s*!=\s*''\s+AND\s+user_id\s*!=\s*'\(unknown\)',\s*user_id,\s*NULL\s*\)\s*\)\s+AS\s+active_developers",
    )
    # Query 4 reads a symmetric 1-day lookback before @start and 1-day lookahead
    # after @end, guards empty session/invocation IDs, uses MIN(...) on
    # INVOCATION_COMPLETED timestamps to avoid adjacent-window double counting,
    # and filters turns on turn_end_timestamp >= @start AND < @end.
    self.assertRegex(
        stmts[3],
        r"timestamp\s*>=\s*TIMESTAMP_SUB\(@start,\s*INTERVAL\s+1\s+DAY\)\s+AND\s+timestamp\s*<\s*TIMESTAMP_ADD\(@end,\s*INTERVAL\s+1\s+DAY\)",
    )
    self.assertIn("NULLIF(session_id, '') IS NOT NULL", stmts[3])
    self.assertIn("NULLIF(invocation_id, '') IS NOT NULL", stmts[3])
    self.assertRegex(
        stmts[3],
        r"MIN\(IF\(event_type\s*=\s*'INVOCATION_COMPLETED',\s*timestamp,\s*NULL\)\)\s+AS\s+turn_end_timestamp",
    )
    self.assertRegex(
        stmts[3],
        r"WHERE\s+turn_end_timestamp\s*>=\s*@start\s+AND\s+turn_end_timestamp\s*<\s*@end",
    )
    # Query 4 header comments document reused-invocation timing caveats,
    # microsecond-tie behavior, and the 24-hour cross-day dedup bound, with
    # per-location pins for all five turn-start qualifiers (file header note,
    # Q4 duplicate-Stop suppression bullet, Q4 main scan-window bullet,
    # 30-hour example, and 48-hour example).
    def _norm_sql_comments(sql_block: str) -> str:
      return " ".join(
          line.lstrip().lstrip("-").strip()
          for line in sql_block.splitlines()
          if line.lstrip().startswith("--")
      )

    for anchor in ("-- 1.", "-- 4.", "WITH turn_window_events_cte"):
      self.assertEqual(
          text.count(anchor),
          1,
          f"Expected anchor {anchor!r} exactly once in value_queries.sql",
      )
    q1_idx = text.index("-- 1.")
    q4_idx = text.index("-- 4.")
    q4_cte_idx = text.index("WITH turn_window_events_cte")
    self.assertLess(q1_idx, q4_idx)
    self.assertLess(q4_idx, q4_cte_idx)

    val_comment_norm = _norm_sql_comments(text)
    header_comment_norm = _norm_sql_comments(text[:q1_idx])
    q4_comment_norm = _norm_sql_comments(text[q4_idx:q4_cte_idx])
    self.assertIn(
        "Suppresses duplicate `INVOCATION_COMPLETED` deliveries that have no intervening turn-start event",
        q4_comment_norm,
    )
    self.assertIn("merges into the preceding episode", q4_comment_norm)
    self.assertIn(
        "counted as that turn's completion while the real completion is suppressed",
        q4_comment_norm,
    )
    self.assertIn("exact same microsecond timestamp", q4_comment_norm)
    self.assertIn(
        "the next turn merges into the previous episode, its completion is dropped as a duplicate, and the merged turn reports the first completion's latency",
        q4_comment_norm,
    )
    self.assertIn("`[@start - 1 DAY, @end + 1 DAY)` scan window", header_comment_norm)
    self.assertIn("`[@start - 1 DAY, @end + 1 DAY)` scan window", q4_comment_norm)
    self.assertIn("within 24 hours of completion", header_comment_norm)
    self.assertIn("within 24 hours of completion", q4_comment_norm)
    self.assertIn(
        "a duplicate Stop or late post-Stop row with no intervening turn-start is suppressed or folded whenever the original completion still falls inside that scan window",
        header_comment_norm,
    )
    self.assertIn(
        "a duplicate Stop, late post-Stop row, or reused-`invocation_id` completion with no intervening turn-start is evaluated on its own only when the original completion falls outside that run's scan window",
        q4_comment_norm,
    )
    self.assertIn(
        "a 30-hour-late duplicate with no intervening turn-start is still suppressed in a 1-day query when the original stays inside `[@start - 1 DAY, @end + 1 DAY)`",
        q4_comment_norm,
    )
    self.assertIn(
        "a 48-hour-late one with no intervening turn-start is suppressed in a multi-day query covering both",
        q4_comment_norm,
    )
    val_comment_lower = val_comment_norm.lower()
    self.assertNotIn("more than 24 hours after the original completion", val_comment_lower)
    self.assertNotIn("more than 24 hours apart", val_comment_lower)
    # Queries 2, 3, 6 filter daily views with half-open event_date >= DATE(@start) AND < DATE(@end).
    for idx in (2, 3, 6):
      self.assertRegex(
          stmts[idx - 1],
          r"event_date\s*>=\s*DATE\(@start\)\s+AND\s+event_date\s*<\s*DATE\(@end\)",
          f"Query {idx} must use half-open event_date >= DATE(@start) AND event_date < DATE(@end)",
      )

    # Query 2 uses estimated cost view and counts llm_calls + llm_errors in
    # unpriced_llm_calls; Query 3 uses tool health weighted by timed_calls
    # (never avg_latency_ms * calls); Query 4 computes p50/p95 with SAFE_OFFSET;
    # Query 6 uses daily_usage_by_user and excludes '(unknown)' users.
    self.assertIn("v_antigravity_daily_estimated_cost", stmts[1])
    self.assertIn("estimated_usd_spend", stmts[1])
    self.assertIn("estimated_cache_savings_usd", stmts[1])
    self.assertRegex(
        stmts[1],
        r"SUM\(IF\(NOT\s+has_pricing_rate,\s*llm_calls\s*\+\s*llm_errors,\s*0\)\)\s+AS\s+unpriced_llm_calls",
    )
    self.assertIn("v_antigravity_tool_health", stmts[2])
    self.assertRegex(
        stmts[2],
        r"SAFE_DIVIDE\(\s*SUM\(total_latency_ms\),\s*SUM\(timed_calls\)\s*\)",
    )
    self.assertNotIn(
        "avg_latency_ms * calls",
        stmts[2],
        "Query 3 must weight tool avg latency by timed_calls, not calls",
    )
    self.assertIn("SAFE_OFFSET(50)", stmts[3])
    self.assertIn("SAFE_OFFSET(95)", stmts[3])
    self.assertIn("privacy_mode", stmts[4])
    self.assertIn("v_antigravity_daily_usage_by_user", stmts[5])
    self.assertRegex(
        stmts[5],
        r"user_id\s*!=\s*'\(unknown\)'",
        "Query 6 must exclude unattributed '(unknown)' rows",
    )

    # Behavioral SQLite test for Query 6: NULL, '', '(unknown)', and valid
    # user_id rows in v_antigravity_daily_usage_by_user so swapping AND -> OR
    # leaks excluded rows.
    def _run_q6(q6_bq_sql: str) -> list[dict[str, object]]:
      conn = _open_sqlite_with_agent_events([])
      try:
        conn.execute(
            "CREATE TABLE v_antigravity_daily_usage_by_user ("
            "event_date TEXT, user_id TEXT, agy_project TEXT, sessions INTEGER, "
            "turns INTEGER, llm_calls INTEGER, llm_errors INTEGER, tool_calls INTEGER, "
            "tool_failures INTEGER, prompt_token_count INTEGER, "
            "uncached_input_token_count INTEGER, cached_content_token_count INTEGER, "
            "cache_creation_input_token_count INTEGER, candidates_token_count INTEGER, "
            "total_token_count INTEGER, cache_hit_share REAL)"
        )
        conn.executemany(
            "INSERT INTO v_antigravity_daily_usage_by_user VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            [
                ("2026-12-03", None, "proj-q6", 1, 1, 1, 0, 0, 0, 10, 10, 0, 0, 5, 15, 0.0),
                ("2026-12-03", "", "proj-q6", 1, 1, 1, 0, 0, 0, 10, 10, 0, 0, 5, 15, 0.0),
                ("2026-12-03", "(unknown)", "proj-q6", 1, 1, 1, 0, 0, 0, 10, 10, 0, 0, 5, 15, 0.0),
                ("2026-12-03", "alice@example.com", "proj-q6", 1, 2, 3, 0, 1, 0, 40, 20, 20, 0, 10, 50, 0.5),
            ],
        )
        q6_clean = _strip_sql_comments_preserving_strings(q6_bq_sql)
        q6_clean = q6_clean.replace("DATE(@start)", "'2026-12-03'").replace("DATE(@end)", "'2026-12-04'")
        q6_sqlite = _transpile_bq_query_to_sqlite(q6_clean).replace(
            "`{PROJECT}.{DATASET}.v_antigravity_daily_usage_by_user`",
            "v_antigravity_daily_usage_by_user",
        )
        return [dict(r) for r in conn.execute(q6_sqlite).fetchall()]
      finally:
        conn.close()

    q6_rows = _run_q6(stmts[5])
    self.assertEqual([r["user_id"] for r in q6_rows], ["alice@example.com"])
    q6_or_mutant = stmts[5].replace(
        "    AND user_id != ''\n    AND user_id != '(unknown)'",
        "    AND (user_id != '' OR user_id != '(unknown)')",
        1,
    )
    self.assertNotEqual(q6_or_mutant, stmts[5])
    q6_or_rows = _run_q6(q6_or_mutant)
    self.assertEqual(
        {r["user_id"] for r in q6_or_rows},
        {"", "(unknown)", "alice@example.com"},
    )

    # Behavioral SQLite test for Query 4: a single turn spanning UTC midnight
    # (2026-12-03T23:59:50Z -> 2026-12-04T00:00:05Z) must be counted once in the
    # 2026-12-04 window with all Dec 3 + Dec 4 steps and full duration, and
    # zero times in the 2026-12-03 window (grouping by DATE(timestamp) fails).
    midnight_rows = [
        schema.make_row(
            event_type="USER_MESSAGE_RECEIVED",
            session_id="sess-midnight",
            invocation_id="sess-midnight:inv-1",
            user_id="dev@example.com",
            event_id="evt-mid-user",
            timestamp="2026-12-03T23:59:50.000000Z",
            content={"text_summary": "Run cross-midnight turn"},
            attributes={"source": "hook", "agy_project": "proj-mid"},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-midnight",
            invocation_id="sess-midnight:inv-1",
            user_id="dev@example.com",
            event_id="evt-mid-llm",
            timestamp="2026-12-03T23:59:52.000000Z",
            content={"content": "Calling two tools.", "content_bytes": 18},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "model": "gemini-2.5-pro",
                "agy_project": "proj-mid",
                "usage_metadata": {
                    "prompt_token_count": 40,
                    "uncached_input_token_count": 40,
                    "candidates_token_count": 15,
                    "total_token_count": 55,
                },
            },
        ),
        schema.make_row(
            event_type="TOOL_COMPLETED",
            session_id="sess-midnight",
            invocation_id="sess-midnight:inv-1",
            user_id="dev@example.com",
            event_id="evt-mid-tool1",
            timestamp="2026-12-03T23:59:55.000000Z",
            content={"tool": "read_file"},
            attributes={"tool_name": "read_file", "step_index": 2, "agy_project": "proj-mid"},
            latency_ms={"total_ms": 100},
        ),
        schema.make_row(
            event_type="TOOL_COMPLETED",
            session_id="sess-midnight",
            invocation_id="sess-midnight:inv-1",
            user_id="dev@example.com",
            event_id="evt-mid-tool2",
            timestamp="2026-12-04T00:00:02.000000Z",
            content={"tool": "run_command"},
            attributes={"tool_name": "run_command", "step_index": 3, "agy_project": "proj-mid"},
            latency_ms={"total_ms": 200},
        ),
        schema.make_row(
            event_type="INVOCATION_COMPLETED",
            session_id="sess-midnight",
            invocation_id="sess-midnight:inv-1",
            user_id="dev@example.com",
            event_id="evt-mid-done",
            timestamp="2026-12-04T00:00:05.000000Z",
            content={"termination_reason": "COMPLETED"},
            attributes={"agy_project": "proj-mid"},
            latency_ms={"total_ms": 15000},
        ),
    ]

    def _run_q4(q4_bq_sql: str, start_ts: str, lookback_ts: str, end_ts: str) -> list[dict[str, object]]:
      lookahead_ts = (
          datetime.strptime(end_ts, "%Y-%m-%dT%H:%M:%S.%fZ") + timedelta(days=1)
      ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
      conn = _open_sqlite_with_agent_events(midnight_rows)
      try:
        dedup_src = (_VIEWS_DIR / "v_antigravity_events_dedup.sql").read_text(encoding="utf-8")
        conn.execute(f"CREATE VIEW v_antigravity_events_dedup AS {_transpile_bq_view_to_sqlite(dedup_src)}")
        q4_clean = _strip_sql_comments_preserving_strings(q4_bq_sql)
        q4_clean = re.sub(
            r"TIMESTAMP_SUB\(@start,\s*INTERVAL\s+1\s+DAY\)",
            f"'{lookback_ts}'",
            q4_clean,
        )
        q4_clean = re.sub(
            r"TIMESTAMP_ADD\(@end,\s*INTERVAL\s+1\s+DAY\)",
            f"'{lookahead_ts}'",
            q4_clean,
        )
        q4_clean = q4_clean.replace("@start", f"'{start_ts}'").replace("@end", f"'{end_ts}'")
        q4_sqlite = _transpile_bq_query_to_sqlite(q4_clean)
        return [dict(r) for r in conn.execute(q4_sqlite).fetchall()]
      finally:
        conn.close()

    q4_dec4 = _run_q4(
        stmts[3],
        "2026-12-04T00:00:00.000000Z",
        "2026-12-03T00:00:00.000000Z",
        "2026-12-05T00:00:00.000000Z",
    )
    self.assertEqual(len(q4_dec4), 1)
    self.assertEqual(q4_dec4[0]["completed_turns"], 1)
    self.assertEqual(q4_dec4[0]["multi_step_turns"], 1)
    self.assertEqual(q4_dec4[0]["avg_llm_calls_per_turn"], 1.0)
    self.assertEqual(q4_dec4[0]["avg_tool_calls_per_turn"], 2.0)
    self.assertEqual(q4_dec4[0]["avg_tokens_per_turn"], 55.0)
    self.assertEqual(q4_dec4[0]["p50_turn_latency_ms"], 15000.0)
    self.assertEqual(q4_dec4[0]["p95_turn_latency_ms"], 15000.0)
    # Adjacent UTC day window must not count this turn (zero midnight double counting).
    q4_dec3 = _run_q4(
        stmts[3],
        "2026-12-03T00:00:00.000000Z",
        "2026-12-02T00:00:00.000000Z",
        "2026-12-04T00:00:00.000000Z",
    )
    self.assertEqual(q4_dec3, [])
    # Dropping the 1-day lookback (equivalent to DATE(timestamp) day grouping)
    # loses Dec 3's LLM call and first tool call.
    q4_no_lookback = re.sub(
        r"TIMESTAMP_SUB\(@start,\s*INTERVAL\s+1\s+DAY\)",
        "@start",
        stmts[3],
    )
    self.assertNotEqual(q4_no_lookback, stmts[3])
    q4_mut = _run_q4(
        q4_no_lookback,
        "2026-12-04T00:00:00.000000Z",
        "2026-12-03T00:00:00.000000Z",
        "2026-12-05T00:00:00.000000Z",
    )
    self.assertEqual(q4_mut[0]["multi_step_turns"], 0)
    self.assertEqual(q4_mut[0]["avg_llm_calls_per_turn"], 0.0)
    self.assertEqual(q4_mut[0]["avg_tool_calls_per_turn"], 1.0)
    self.assertEqual(q4_mut[0]["avg_tokens_per_turn"], 0.0)

  def test_value_query_4_multi_completion_invocation_segments_episodes_across_midnight(self) -> None:
    """Q4 suppresses consecutive duplicate Stop deliveries, folds trailing
    post-Stop late-flushed steps into the final completed episode, segments
    reused invocation_ids across UTC midnight, and excludes uncompleted turns."""
    stmts = _split_sql_statements(_VALUE_QUERIES_SQL.read_text(encoding="utf-8"))
    q4_sql = stmts[3]

    def _run_q4_rows(
        rows: list[dict[str, object]],
        start_ts: str,
        lookback_ts: str,
        end_ts: str,
    ) -> list[dict[str, object]]:
      lookahead_ts = (
          datetime.strptime(end_ts, "%Y-%m-%dT%H:%M:%S.%fZ") + timedelta(days=1)
      ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
      conn = _open_sqlite_with_agent_events(rows)
      try:
        dedup_src = (_VIEWS_DIR / "v_antigravity_events_dedup.sql").read_text(encoding="utf-8")
        conn.execute(f"CREATE VIEW v_antigravity_events_dedup AS {_transpile_bq_view_to_sqlite(dedup_src)}")
        q4_clean = _strip_sql_comments_preserving_strings(q4_sql)
        q4_clean = re.sub(
            r"TIMESTAMP_SUB\(@start,\s*INTERVAL\s+1\s+DAY\)",
            f"'{lookback_ts}'",
            q4_clean,
        )
        q4_clean = re.sub(
            r"TIMESTAMP_ADD\(@end,\s*INTERVAL\s+1\s+DAY\)",
            f"'{lookahead_ts}'",
            q4_clean,
        )
        q4_clean = q4_clean.replace("@start", f"'{start_ts}'").replace("@end", f"'{end_ts}'")
        q4_sqlite = _transpile_bq_query_to_sqlite(q4_clean)
        return [dict(r) for r in conn.execute(q4_sqlite).fetchall()]
      finally:
        conn.close()

    # 1. Reused invocation_id with real Day-1 work (23:30) and real Day-2 work (01:30).
    with self.subTest(case="reused_invocation_id_across_midnight"):
      reused_rows = [
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-reuse",
              invocation_id="sess-reuse:inv-1",
              user_id="dev@example.com",
              event_id="evt-r1-user",
              timestamp="2026-12-03T23:29:00.000000Z",
              content={"text_summary": "Day 1 turn"},
              attributes={"source": "hook", "agy_project": "proj-reuse"},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-reuse",
              invocation_id="sess-reuse:inv-1",
              user_id="dev@example.com",
              event_id="evt-r1-llm",
              timestamp="2026-12-03T23:29:10.000000Z",
              content={"content": "Day 1 reply", "content_bytes": 11},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 1,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-reuse",
                  "usage_metadata": {
                      "prompt_token_count": 80,
                      "uncached_input_token_count": 80,
                      "candidates_token_count": 20,
                      "total_token_count": 100,
                  },
              },
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-reuse",
              invocation_id="sess-reuse:inv-1",
              user_id="dev@example.com",
              event_id="evt-r1-tool1",
              timestamp="2026-12-03T23:30:00.000000Z",
              content={"tool": "read_file"},
              attributes={"tool_name": "read_file", "step_index": 2, "agy_project": "proj-reuse"},
              latency_ms={"total_ms": 120},
          ),
          # Same timestamp as evt-r1-tool1: non-completion must stay in episode 0.
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-reuse",
              invocation_id="sess-reuse:inv-1",
              user_id="dev@example.com",
              event_id="evt-r1-done",
              timestamp="2026-12-03T23:30:00.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-reuse"},
              latency_ms={"total_ms": 10000},
          ),
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-reuse",
              invocation_id="sess-reuse:inv-1",
              user_id="dev@example.com",
              event_id="evt-r2-user",
              timestamp="2026-12-04T01:29:00.000000Z",
              content={"text_summary": "Day 2 turn"},
              attributes={"source": "hook", "agy_project": "proj-reuse"},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-reuse",
              invocation_id="sess-reuse:inv-1",
              user_id="dev@example.com",
              event_id="evt-r2-llm",
              timestamp="2026-12-04T01:29:10.000000Z",
              content={"content": "Day 2 reply", "content_bytes": 11},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 3,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-reuse",
                  "usage_metadata": {
                      "prompt_token_count": 160,
                      "uncached_input_token_count": 160,
                      "candidates_token_count": 40,
                      "total_token_count": 200,
                  },
              },
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-reuse",
              invocation_id="sess-reuse:inv-1",
              user_id="dev@example.com",
              event_id="evt-r2-tool1",
              timestamp="2026-12-04T01:29:20.000000Z",
              content={"tool": "read_file"},
              attributes={"tool_name": "read_file", "step_index": 4, "agy_project": "proj-reuse"},
              latency_ms={"total_ms": 150},
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-reuse",
              invocation_id="sess-reuse:inv-1",
              user_id="dev@example.com",
              event_id="evt-r2-tool2",
              timestamp="2026-12-04T01:29:40.000000Z",
              content={"tool": "run_command"},
              attributes={"tool_name": "run_command", "step_index": 5, "agy_project": "proj-reuse"},
              latency_ms={"total_ms": 250},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-reuse",
              invocation_id="sess-reuse:inv-1",
              user_id="dev@example.com",
              event_id="evt-r2-done",
              timestamp="2026-12-04T01:30:00.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-reuse"},
              latency_ms={"total_ms": 25000},
          ),
      ]

      # Day-2 window MUST return episode #2 (never dropped by Day-1 MIN completion_ts).
      day2 = _run_q4_rows(
          reused_rows,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(day2), 1)
      self.assertEqual(day2[0]["completed_turns"], 1)
      self.assertEqual(day2[0]["multi_step_turns"], 1)
      self.assertEqual(day2[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(day2[0]["avg_tool_calls_per_turn"], 2.0)
      self.assertEqual(day2[0]["avg_tokens_per_turn"], 200.0)
      self.assertEqual(day2[0]["p50_turn_latency_ms"], 25000.0)
      self.assertEqual(day2[0]["p95_turn_latency_ms"], 25000.0)

      # Day-1 window returns episode #1 only (including same-timestamp tool call).
      day1 = _run_q4_rows(
          reused_rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-04T00:00:00.000000Z",
      )
      self.assertEqual(len(day1), 1)
      self.assertEqual(day1[0]["completed_turns"], 1)
      self.assertEqual(day1[0]["multi_step_turns"], 0)
      self.assertEqual(day1[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(day1[0]["avg_tool_calls_per_turn"], 1.0)
      self.assertEqual(day1[0]["avg_tokens_per_turn"], 100.0)
      self.assertEqual(day1[0]["p50_turn_latency_ms"], 10000.0)

      # Combined 2-day window counts both completed episodes.
      both_days = _run_q4_rows(
          reused_rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(both_days), 1)
      self.assertEqual(both_days[0]["completed_turns"], 2)
      self.assertEqual(both_days[0]["multi_step_turns"], 1)

    # 2a. Duplicate Stop deliveries on the same day (both with AGENT_RESPONSE
    #     emitted before each Stop and without) with no intervening work must
    #     collapse to 1 turn with full averages.
    with self.subTest(case="duplicate_stop_same_day_with_agent_response"):
      same_day_dup_rows = [
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-dup-same",
              invocation_id="sess-dup-same:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-same-llm",
              timestamp="2026-12-04T10:00:00.000000Z",
              content={"content": "ok", "content_bytes": 2},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 1,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-dup-same",
                  "usage_metadata": {
                      "prompt_token_count": 80,
                      "uncached_input_token_count": 80,
                      "candidates_token_count": 20,
                      "total_token_count": 100,
                  },
              },
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-dup-same",
              invocation_id="sess-dup-same:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-same-tool1",
              timestamp="2026-12-04T10:00:05.000000Z",
              content={"tool": "read_file"},
              attributes={"tool_name": "read_file", "step_index": 2, "agy_project": "proj-dup-same"},
              latency_ms={"total_ms": 100},
          ),
          schema.make_row(
              event_type="AGENT_RESPONSE",
              session_id="sess-dup-same",
              invocation_id="sess-dup-same:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-same-ar1",
              timestamp="2026-12-04T10:00:10.000000Z",
              content={"response": "ok", "response_bytes": 2},
              attributes={"agy_project": "proj-dup-same"},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-dup-same",
              invocation_id="sess-dup-same:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-same-done1",
              timestamp="2026-12-04T10:00:10.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-dup-same"},
              latency_ms={"total_ms": 5000},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-dup-same",
              invocation_id="sess-dup-same:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-same-done2",
              timestamp="2026-12-04T10:00:10.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-dup-same"},
              latency_ms={"total_ms": 5000},
          ),
          schema.make_row(
              event_type="AGENT_RESPONSE",
              session_id="sess-dup-same",
              invocation_id="sess-dup-same:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-same-ar3",
              timestamp="2026-12-04T10:00:15.000000Z",
              content={"response": "ok", "response_bytes": 2},
              attributes={"agy_project": "proj-dup-same"},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-dup-same",
              invocation_id="sess-dup-same:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-same-done3",
              timestamp="2026-12-04T10:00:15.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-dup-same"},
              latency_ms={"total_ms": 5000},
          ),
      ]
      dup_same = _run_q4_rows(
          same_day_dup_rows,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(dup_same), 1)
      self.assertEqual(dup_same[0]["completed_turns"], 1)
      self.assertEqual(dup_same[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(dup_same[0]["avg_tool_calls_per_turn"], 1.0)
      self.assertEqual(dup_same[0]["avg_tokens_per_turn"], 100.0)
      self.assertEqual(dup_same[0]["p50_turn_latency_ms"], 5000.0)

    # 2b. Duplicate Stop delivery across UTC midnight with AGENT_RESPONSE
    #     emitted before BOTH Stops and zero Day-2 work: Day 1 keeps the
    #     completed turn, Day 2 returns empty (no phantom empty turn), and the
    #     combined 2-day window reports 1 turn with full averages.
    with self.subTest(case="duplicate_stop_across_midnight_with_agent_response"):
      dup_stop_rows = [
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-dupstop",
              invocation_id="sess-dupstop:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-llm",
              timestamp="2026-12-03T23:29:10.000000Z",
              content={"content": "ok", "content_bytes": 2},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 1,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-dupstop",
                  "usage_metadata": {
                      "prompt_token_count": 80,
                      "uncached_input_token_count": 80,
                      "candidates_token_count": 20,
                      "total_token_count": 100,
                  },
              },
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-dupstop",
              invocation_id="sess-dupstop:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-tool1",
              timestamp="2026-12-03T23:29:30.000000Z",
              content={"tool": "read_file"},
              attributes={"tool_name": "read_file", "step_index": 2, "agy_project": "proj-dupstop"},
              latency_ms={"total_ms": 110},
          ),
          schema.make_row(
              event_type="AGENT_RESPONSE",
              session_id="sess-dupstop",
              invocation_id="sess-dupstop:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-ar1",
              timestamp="2026-12-03T23:30:00.000000Z",
              content={"response": "ok", "response_bytes": 2},
              attributes={"agy_project": "proj-dupstop"},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-dupstop",
              invocation_id="sess-dupstop:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-done1",
              timestamp="2026-12-03T23:30:00.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-dupstop"},
              latency_ms={"total_ms": 5000},
          ),
          schema.make_row(
              event_type="AGENT_RESPONSE",
              session_id="sess-dupstop",
              invocation_id="sess-dupstop:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-ar2",
              timestamp="2026-12-04T01:30:00.000000Z",
              content={"response": "ok", "response_bytes": 2},
              attributes={"agy_project": "proj-dupstop"},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-dupstop",
              invocation_id="sess-dupstop:inv-1",
              user_id="dev@example.com",
              event_id="evt-ds-done2",
              timestamp="2026-12-04T01:30:00.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-dupstop"},
              latency_ms={"total_ms": 5000},
          ),
      ]
      dup_day1 = _run_q4_rows(
          dup_stop_rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-04T00:00:00.000000Z",
      )
      self.assertEqual(len(dup_day1), 1)
      self.assertEqual(dup_day1[0]["completed_turns"], 1)
      self.assertEqual(dup_day1[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(dup_day1[0]["avg_tool_calls_per_turn"], 1.0)
      self.assertEqual(dup_day1[0]["avg_tokens_per_turn"], 100.0)
      dup_day2 = _run_q4_rows(
          dup_stop_rows,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(dup_day2, [])
      dup_both = _run_q4_rows(
          dup_stop_rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(dup_both), 1)
      self.assertEqual(dup_both[0]["completed_turns"], 1)
      self.assertEqual(dup_both[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(dup_both[0]["avg_tool_calls_per_turn"], 1.0)
      self.assertEqual(dup_both[0]["avg_tokens_per_turn"], 100.0)
      self.assertEqual(dup_both[0]["p50_turn_latency_ms"], 5000.0)

    # 2c. End-to-end duplicate Stop hook payload (with finalModelOutput) driven
    #     through hook_entrypoint.handle_hook -> emits AGENT_RESPONSE +
    #     INVOCATION_COMPLETED twice on the same invocation_id -> Q4 collapses
    #     to 1 completed turn with full averages.
    with self.subTest(case="duplicate_stop_end_to_end_via_hook_entrypoint"):
      with tempfile.TemporaryDirectory() as td:
        td_path = Path(td)
        ws = td_path / "ws"
        ws.mkdir()
        pd = td_path / "pd"
        pd.mkdir()
        cfg_env = {
            "HOME": td,
            "XDG_CONFIG_HOME": td,
            "USER": "devuser",
            "BQAA_CONFIG_PATH": str(td_path / "cfg.json"),
        }
        gpath = config.save_global_config(
            {
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp",
                    "dataset": "agent_analytics",
                    "agy_project": "proj-e2e-dupstop",
                    "privacy_mode": "full",
                }
            },
            env=cfg_env,
        )
        run_env = {
            **cfg_env,
            "PLUGIN_DATA": str(pd),
            "BQAA_CONFIG_PATH": str(gpath),
            "BQAA_NO_SPAWN_DRAINER": "1",
        }
        tfile = td_path / "e2e_dupstop.jsonl"
        tfile.write_text(
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "run checks",
            }) + "\n",
            encoding="utf-8",
        )
        emitted: list[dict[str, object]] = []

        def _fire(event: str, **fields: object) -> None:
          hook_entrypoint.handle_hook(
              event,
              {
                  "conversationId": "conv-e2e-dupstop",
                  "workspacePaths": [str(ws)],
                  "transcriptPath": str(tfile),
                  "executionId": "exec-e2e-dupstop",
                  **fields,
              },
              env=run_env,
              enqueue_fn=lambda _c, r: emitted.extend(r),
              drainer_fn=lambda _c: False,
          )

        _fire("SessionStart")
        _fire("PreInvocation", invocationNum=0, lastUserInput="run checks", modelName="gemini-2.5-pro")
        with tfile.open("a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 1,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "All checks passed.",
                  "model": "gemini-2.5-pro",
                  "input_tokens": 80,
                  "output_tokens": 20,
              }) + "\n"
          )
          fh.write(
              json.dumps({
                  "step_index": 2,
                  "type": "VIEW_FILE",
                  "status": "DONE",
                  "tool_name": "read_file",
              }) + "\n"
          )
        _fire("PostInvocation", invocationNum=0, modelOutput="All checks passed.", modelName="gemini-2.5-pro")
        _fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True, finalModelOutput="All checks passed.")
        time.sleep(0.02)
        _fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True, finalModelOutput="All checks passed.")

        ar_rows = [r for r in emitted if r["event_type"] == "AGENT_RESPONSE"]
        ic_rows = [r for r in emitted if r["event_type"] == "INVOCATION_COMPLETED"]
        self.assertEqual(len(ar_rows), 2, f"Expected 2 AGENT_RESPONSE rows on duplicate Stop, got {ar_rows}")
        self.assertEqual(len(ic_rows), 2, f"Expected 2 INVOCATION_COMPLETED rows on duplicate Stop, got {ic_rows}")
        self.assertEqual(ic_rows[0]["invocation_id"], ic_rows[1]["invocation_id"])
        e2e_q4 = _run_q4_rows(
            emitted,
            "2020-01-01T00:00:00.000000Z",
            "2019-12-31T00:00:00.000000Z",
            "2030-01-01T00:00:00.000000Z",
        )
        self.assertEqual(len(e2e_q4), 1)
        self.assertEqual(e2e_q4[0]["completed_turns"], 1)
        self.assertEqual(e2e_q4[0]["avg_llm_calls_per_turn"], 1.0)
        self.assertEqual(e2e_q4[0]["avg_tool_calls_per_turn"], 1.0)
        self.assertEqual(e2e_q4[0]["avg_tokens_per_turn"], 100.0)

    # 3. Post-Stop late-flushed TOOL_COMPLETED rows stamped 1s after
    #    INVOCATION_COMPLETED fold back into the final completed episode.
    for case_name, include_pre_tool, expect_tools, expect_multi in (
        ("single_late_flushed_tool_after_stop", False, 1.0, 0),
        ("pre_and_late_flushed_tool_multi_step", True, 2.0, 1),
    ):
      with self.subTest(case=case_name):
        late_rows = [
            schema.make_row(
                event_type="LLM_RESPONSE",
                session_id=f"sess-{case_name}",
                invocation_id=f"sess-{case_name}:inv-1",
                user_id="dev@example.com",
                event_id=f"evt-{case_name}-llm",
                timestamp="2026-12-04T11:00:00.000000Z",
                content={"content": "running tool", "content_bytes": 12},
                attributes={
                    "step_type": "PLANNER_RESPONSE",
                    "source": "MODEL",
                    "step_index": 1,
                    "model": "gemini-2.5-pro",
                    "agy_project": f"proj-{case_name}",
                    "usage_metadata": {
                        "prompt_token_count": 80,
                        "uncached_input_token_count": 80,
                        "candidates_token_count": 20,
                        "total_token_count": 100,
                    },
                },
            ),
            schema.make_row(
                event_type="INVOCATION_COMPLETED",
                session_id=f"sess-{case_name}",
                invocation_id=f"sess-{case_name}:inv-1",
                user_id="dev@example.com",
                event_id=f"evt-{case_name}-done",
                timestamp="2026-12-04T11:00:10.000000Z",
                content={"termination_reason": "COMPLETED"},
                attributes={"agy_project": f"proj-{case_name}"},
                latency_ms={"total_ms": 8000},
            ),
            schema.make_row(
                event_type="TOOL_COMPLETED",
                session_id=f"sess-{case_name}",
                invocation_id=f"sess-{case_name}:inv-1",
                user_id="dev@example.com",
                event_id=f"evt-{case_name}-tool-late",
                timestamp="2026-12-04T11:00:11.000000Z",
                content={"tool": "run_command"},
                attributes={
                    "tool_name": "run_command",
                    "step_index": 3,
                    "agy_project": f"proj-{case_name}",
                },
                latency_ms={"total_ms": 200},
            ),
        ]
        if include_pre_tool:
          late_rows.append(
              schema.make_row(
                  event_type="TOOL_COMPLETED",
                  session_id=f"sess-{case_name}",
                  invocation_id=f"sess-{case_name}:inv-1",
                  user_id="dev@example.com",
                  event_id=f"evt-{case_name}-tool-pre",
                  timestamp="2026-12-04T11:00:05.000000Z",
                  content={"tool": "read_file"},
                  attributes={
                      "tool_name": "read_file",
                      "step_index": 2,
                      "agy_project": f"proj-{case_name}",
                  },
                  latency_ms={"total_ms": 100},
              )
          )
        late_res = _run_q4_rows(
            late_rows,
            "2026-12-04T00:00:00.000000Z",
            "2026-12-03T00:00:00.000000Z",
            "2026-12-05T00:00:00.000000Z",
        )
        self.assertEqual(len(late_res), 1)
        self.assertEqual(late_res[0]["completed_turns"], 1)
        self.assertEqual(late_res[0]["avg_llm_calls_per_turn"], 1.0)
        self.assertEqual(late_res[0]["avg_tool_calls_per_turn"], expect_tools)
        self.assertEqual(late_res[0]["multi_step_turns"], expect_multi)
        self.assertEqual(late_res[0]["avg_tokens_per_turn"], 100.0)

    # 3b. Unfinished next turn on a reused invocation_id (USER_MESSAGE_RECEIVED
    #     + LLM + TOOLs after the previous completion, with no second IC) must
    #     NOT fold into the previous completed turn, while an earlier late-flushed
    #     TOOL_COMPLETED before that USER_MESSAGE_RECEIVED still folds cleanly.
    for case_name, include_late_turn1_tool, expect_tools, expect_multi in (
        ("unfinished_next_turn_excluded", False, 1.0, 0),
        ("late_turn1_tool_folded_unfinished_turn2_excluded", True, 2.0, 1),
    ):
      with self.subTest(case=case_name):
        reuse_unfinished_rows = [
            schema.make_row(
                event_type="USER_MESSAGE_RECEIVED",
                session_id=f"sess-{case_name}",
                invocation_id=f"sess-{case_name}:inv-1",
                user_id="dev@example.com",
                event_id=f"evt-{case_name}-t1-user",
                timestamp="2026-12-04T11:10:00.000000Z",
                content={"text_summary": "Turn 1"},
                attributes={"source": "hook", "agy_project": f"proj-{case_name}"},
            ),
            schema.make_row(
                event_type="LLM_RESPONSE",
                session_id=f"sess-{case_name}",
                invocation_id=f"sess-{case_name}:inv-1",
                user_id="dev@example.com",
                event_id=f"evt-{case_name}-t1-llm",
                timestamp="2026-12-04T11:10:05.000000Z",
                content={"content": "Turn 1 reply", "content_bytes": 12},
                attributes={
                    "step_type": "PLANNER_RESPONSE",
                    "source": "MODEL",
                    "step_index": 1,
                    "model": "gemini-2.5-pro",
                    "agy_project": f"proj-{case_name}",
                    "usage_metadata": {
                        "prompt_token_count": 80,
                        "uncached_input_token_count": 80,
                        "candidates_token_count": 20,
                        "total_token_count": 100,
                    },
                },
            ),
            schema.make_row(
                event_type="TOOL_COMPLETED",
                session_id=f"sess-{case_name}",
                invocation_id=f"sess-{case_name}:inv-1",
                user_id="dev@example.com",
                event_id=f"evt-{case_name}-t1-tool1",
                timestamp="2026-12-04T11:10:08.000000Z",
                content={"tool": "read_file"},
                attributes={"tool_name": "read_file", "step_index": 2, "agy_project": f"proj-{case_name}"},
                latency_ms={"total_ms": 100},
            ),
            schema.make_row(
                event_type="INVOCATION_COMPLETED",
                session_id=f"sess-{case_name}",
                invocation_id=f"sess-{case_name}:inv-1",
                user_id="dev@example.com",
                event_id=f"evt-{case_name}-t1-done",
                timestamp="2026-12-04T11:10:10.000000Z",
                content={"termination_reason": "COMPLETED"},
                attributes={"agy_project": f"proj-{case_name}"},
                latency_ms={"total_ms": 10000},
            ),
            schema.make_row(
                event_type="USER_MESSAGE_RECEIVED",
                session_id=f"sess-{case_name}",
                invocation_id=f"sess-{case_name}:inv-1",
                user_id="dev@example.com",
                event_id=f"evt-{case_name}-t2-user",
                timestamp="2026-12-04T11:15:00.000000Z",
                content={"text_summary": "Turn 2 unfinished"},
                attributes={"source": "hook", "agy_project": f"proj-{case_name}"},
            ),
            schema.make_row(
                event_type="LLM_RESPONSE",
                session_id=f"sess-{case_name}",
                invocation_id=f"sess-{case_name}:inv-1",
                user_id="dev@example.com",
                event_id=f"evt-{case_name}-t2-llm",
                timestamp="2026-12-04T11:15:05.000000Z",
                content={"content": "Turn 2 reply", "content_bytes": 12},
                attributes={
                    "step_type": "PLANNER_RESPONSE",
                    "source": "MODEL",
                    "step_index": 4,
                    "model": "gemini-2.5-pro",
                    "agy_project": f"proj-{case_name}",
                    "usage_metadata": {
                        "prompt_token_count": 160,
                        "uncached_input_token_count": 160,
                        "candidates_token_count": 40,
                        "total_token_count": 200,
                    },
                },
            ),
            schema.make_row(
                event_type="TOOL_COMPLETED",
                session_id=f"sess-{case_name}",
                invocation_id=f"sess-{case_name}:inv-1",
                user_id="dev@example.com",
                event_id=f"evt-{case_name}-t2-tool1",
                timestamp="2026-12-04T11:15:08.000000Z",
                content={"tool": "read_file"},
                attributes={"tool_name": "read_file", "step_index": 5, "agy_project": f"proj-{case_name}"},
                latency_ms={"total_ms": 100},
            ),
            schema.make_row(
                event_type="TOOL_COMPLETED",
                session_id=f"sess-{case_name}",
                invocation_id=f"sess-{case_name}:inv-1",
                user_id="dev@example.com",
                event_id=f"evt-{case_name}-t2-tool2",
                timestamp="2026-12-04T11:15:10.000000Z",
                content={"tool": "run_command"},
                attributes={"tool_name": "run_command", "step_index": 6, "agy_project": f"proj-{case_name}"},
                latency_ms={"total_ms": 150},
            ),
        ]
        if include_late_turn1_tool:
          reuse_unfinished_rows.append(
              schema.make_row(
                  event_type="TOOL_COMPLETED",
                  session_id=f"sess-{case_name}",
                  invocation_id=f"sess-{case_name}:inv-1",
                  user_id="dev@example.com",
                  event_id=f"evt-{case_name}-t1-tool-late",
                  timestamp="2026-12-04T11:10:11.000000Z",
                  content={"tool": "run_command"},
                  attributes={"tool_name": "run_command", "step_index": 3, "agy_project": f"proj-{case_name}"},
                  latency_ms={"total_ms": 120},
              )
          )
        unfin_res = _run_q4_rows(
            reuse_unfinished_rows,
            "2026-12-04T00:00:00.000000Z",
            "2026-12-03T00:00:00.000000Z",
            "2026-12-05T00:00:00.000000Z",
        )
        self.assertEqual(len(unfin_res), 1)
        self.assertEqual(unfin_res[0]["completed_turns"], 1)
        self.assertEqual(unfin_res[0]["multi_step_turns"], expect_multi)
        self.assertEqual(unfin_res[0]["avg_llm_calls_per_turn"], 1.0)
        self.assertEqual(unfin_res[0]["avg_tool_calls_per_turn"], expect_tools)
        self.assertEqual(unfin_res[0]["avg_tokens_per_turn"], 100.0)

    # 4. Uncompleted invocation (zero INVOCATION_COMPLETED rows) stays excluded.
    with self.subTest(case="uncompleted_invocation_excluded"):
      uncompleted_rows = [
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-uncomp",
              invocation_id="sess-uncomp:inv-1",
              user_id="dev@example.com",
              event_id="evt-uc-llm",
              timestamp="2026-12-04T12:00:00.000000Z",
              content={"content": "in flight", "content_bytes": 9},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 1,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-uncomp",
                  "usage_metadata": {
                      "prompt_token_count": 50,
                      "uncached_input_token_count": 50,
                      "candidates_token_count": 10,
                      "total_token_count": 60,
                  },
              },
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-uncomp",
              invocation_id="sess-uncomp:inv-1",
              user_id="dev@example.com",
              event_id="evt-uc-tool1",
              timestamp="2026-12-04T12:00:05.000000Z",
              content={"tool": "read_file"},
              attributes={"tool_name": "read_file", "step_index": 2, "agy_project": "proj-uncomp"},
              latency_ms={"total_ms": 100},
          ),
      ]
      self.assertEqual(
          _run_q4_rows(
              uncompleted_rows,
              "2026-12-04T00:00:00.000000Z",
              "2026-12-03T00:00:00.000000Z",
              "2026-12-05T00:00:00.000000Z",
          ),
          [],
      )

    # 5. Completion-only invocation (first row in partition has
    #    last_completion_turn_starts IS NULL) must be kept, and a second
    #    completion-only Stop with 0 turn starts must be suppressed.
    with self.subTest(case="completion_only_first_row_kept"):
      comp_only_rows = [
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-componly",
              invocation_id="sess-componly:inv-1",
              user_id="dev@example.com",
              event_id="evt-co-done1",
              timestamp="2026-12-04T13:00:00.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-componly"},
              latency_ms={"total_ms": 4000},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-componly",
              invocation_id="sess-componly:inv-1",
              user_id="dev@example.com",
              event_id="evt-co-done2",
              timestamp="2026-12-04T13:00:05.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-componly"},
              latency_ms={"total_ms": 4000},
          ),
      ]
      comp_only = _run_q4_rows(
          comp_only_rows,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(comp_only), 1)
      self.assertEqual(comp_only[0]["completed_turns"], 1)
      self.assertEqual(comp_only[0]["p50_turn_latency_ms"], 4000.0)

    # 6. Duplicate Stop after a late-flushed TOOL_COMPLETED + AGENT_RESPONSE
    #    (no intervening USER_MESSAGE_RECEIVED / INVOCATION_STARTING): C2 is
    #    suppressed and the late TOOL folds into Turn 1 -> 1 turn, 2 tools,
    #    multi_step=1, 40 tokens.
    with self.subTest(case="duplicate_stop_after_late_tool_and_agent_response"):
      s3b_rows = [
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-s3b",
              invocation_id="sess-s3b:inv-1",
              user_id="dev@example.com",
              event_id="evt-s3b-umr",
              timestamp="2026-12-04T14:00:00.000000Z",
              content={"text_summary": "run tools"},
              attributes={"source": "hook", "agy_project": "proj-s3b"},
          ),
          schema.make_row(
              event_type="INVOCATION_STARTING",
              session_id="sess-s3b",
              invocation_id="sess-s3b:inv-1",
              user_id="dev@example.com",
              event_id="evt-s3b-is",
              timestamp="2026-12-04T14:00:01.000000Z",
              content={"invocation_num": 1},
              attributes={"agy_project": "proj-s3b"},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-s3b",
              invocation_id="sess-s3b:inv-1",
              user_id="dev@example.com",
              event_id="evt-s3b-llm",
              timestamp="2026-12-04T14:00:05.000000Z",
              content={"content": "ok", "content_bytes": 2},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 1,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-s3b",
                  "usage_metadata": {
                      "prompt_token_count": 30,
                      "uncached_input_token_count": 30,
                      "candidates_token_count": 10,
                      "total_token_count": 40,
                  },
              },
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-s3b",
              invocation_id="sess-s3b:inv-1",
              user_id="dev@example.com",
              event_id="evt-s3b-tool1",
              timestamp="2026-12-04T14:00:08.000000Z",
              content={"tool": "read_file"},
              attributes={"tool_name": "read_file", "step_index": 2, "agy_project": "proj-s3b"},
              latency_ms={"total_ms": 100},
          ),
          schema.make_row(
              event_type="AGENT_RESPONSE",
              session_id="sess-s3b",
              invocation_id="sess-s3b:inv-1",
              user_id="dev@example.com",
              event_id="evt-s3b-ar1",
              timestamp="2026-12-04T14:00:10.000000Z",
              content={"response": "ok", "response_bytes": 2},
              attributes={"agy_project": "proj-s3b"},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-s3b",
              invocation_id="sess-s3b:inv-1",
              user_id="dev@example.com",
              event_id="evt-s3b-c1",
              timestamp="2026-12-04T14:00:10.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-s3b"},
              latency_ms={"total_ms": 10000},
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-s3b",
              invocation_id="sess-s3b:inv-1",
              user_id="dev@example.com",
              event_id="evt-s3b-tool2-late",
              timestamp="2026-12-04T14:00:12.000000Z",
              content={"tool": "run_command"},
              attributes={"tool_name": "run_command", "step_index": 3, "agy_project": "proj-s3b"},
              latency_ms={"total_ms": 150},
          ),
          schema.make_row(
              event_type="AGENT_RESPONSE",
              session_id="sess-s3b",
              invocation_id="sess-s3b:inv-1",
              user_id="dev@example.com",
              event_id="evt-s3b-ar2",
              timestamp="2026-12-04T14:00:15.000000Z",
              content={"response": "ok", "response_bytes": 2},
              attributes={"agy_project": "proj-s3b"},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-s3b",
              invocation_id="sess-s3b:inv-1",
              user_id="dev@example.com",
              event_id="evt-s3b-c2",
              timestamp="2026-12-04T14:00:15.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-s3b"},
              latency_ms={"total_ms": 15000},
          ),
      ]
      s3b_res = _run_q4_rows(
          s3b_rows,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(s3b_res), 1)
      self.assertEqual(s3b_res[0]["completed_turns"], 1)
      self.assertEqual(s3b_res[0]["multi_step_turns"], 1)
      self.assertEqual(s3b_res[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(s3b_res[0]["avg_tool_calls_per_turn"], 2.0)
      self.assertEqual(s3b_res[0]["avg_tokens_per_turn"], 40.0)
      self.assertEqual(s3b_res[0]["p50_turn_latency_ms"], 10000.0)

    # 7. Cross-midnight reused invocation_id with late post-Stop LLM+TOOL on
    #    Dec 3 and Turn 2 on Dec 4: adjacent UTC-day windows stay strictly
    #    additive (Dec 3 + Dec 4 == Dec 3-4) and Turn 1 is invariant before vs
    #    after Turn 2's C2 lands.
    with self.subTest(case="cross_midnight_late_post_stop_rows_additive_and_turn1_invariant"):
      s4_turn1_and_late = [
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-s4",
              invocation_id="sess-s4:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4-t1-umr",
              timestamp="2026-12-03T23:00:00.000000Z",
              content={"text_summary": "Dec 3 turn"},
              attributes={"source": "hook", "agy_project": "proj-s4"},
          ),
          schema.make_row(
              event_type="INVOCATION_STARTING",
              session_id="sess-s4",
              invocation_id="sess-s4:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4-t1-is",
              timestamp="2026-12-03T23:00:01.000000Z",
              content={"invocation_num": 1},
              attributes={"agy_project": "proj-s4"},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-s4",
              invocation_id="sess-s4:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4-t1-llm1",
              timestamp="2026-12-03T23:00:05.000000Z",
              content={"content": "t1 llm1", "content_bytes": 7},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 1,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-s4",
                  "usage_metadata": {
                      "prompt_token_count": 30,
                      "uncached_input_token_count": 30,
                      "candidates_token_count": 10,
                      "total_token_count": 40,
                  },
              },
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-s4",
              invocation_id="sess-s4:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4-t1-c1",
              timestamp="2026-12-03T23:00:10.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-s4"},
              latency_ms={"total_ms": 10000},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-s4",
              invocation_id="sess-s4:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4-t1-llm2-late",
              timestamp="2026-12-03T23:00:20.000000Z",
              content={"content": "t1 late llm", "content_bytes": 11},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 2,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-s4",
                  "usage_metadata": {
                      "prompt_token_count": 20,
                      "uncached_input_token_count": 20,
                      "candidates_token_count": 5,
                      "total_token_count": 25,
                  },
              },
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-s4",
              invocation_id="sess-s4:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4-t1-tool-late",
              timestamp="2026-12-03T23:00:21.000000Z",
              content={"tool": "read_file"},
              attributes={"tool_name": "read_file", "step_index": 3, "agy_project": "proj-s4"},
              latency_ms={"total_ms": 120},
          ),
      ]
      s4_turn2_pre_c2 = [
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-s4",
              invocation_id="sess-s4:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4-t2-umr",
              timestamp="2026-12-04T00:30:00.000000Z",
              content={"text_summary": "Dec 4 turn"},
              attributes={"source": "hook", "agy_project": "proj-s4"},
          ),
          schema.make_row(
              event_type="INVOCATION_STARTING",
              session_id="sess-s4",
              invocation_id="sess-s4:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4-t2-is",
              timestamp="2026-12-04T00:30:01.000000Z",
              content={"invocation_num": 2},
              attributes={"agy_project": "proj-s4"},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-s4",
              invocation_id="sess-s4:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4-t2-llm",
              timestamp="2026-12-04T00:30:05.000000Z",
              content={"content": "t2 llm", "content_bytes": 6},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 4,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-s4",
                  "usage_metadata": {
                      "prompt_token_count": 45,
                      "uncached_input_token_count": 45,
                      "candidates_token_count": 15,
                      "total_token_count": 60,
                  },
              },
          ),
      ]
      s4_turn2_c2 = [
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-s4",
              invocation_id="sess-s4:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4-t2-c2",
              timestamp="2026-12-04T00:30:10.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-s4"},
              latency_ms={"total_ms": 9000},
          ),
      ]
      s4_all = s4_turn1_and_late + s4_turn2_pre_c2 + s4_turn2_c2
      s4_before_c2 = s4_turn1_and_late + s4_turn2_pre_c2

      s4_dec3 = _run_q4_rows(
          s4_all,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-04T00:00:00.000000Z",
      )
      s4_dec4 = _run_q4_rows(
          s4_all,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      s4_both = _run_q4_rows(
          s4_all,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(s4_dec3), 1)
      self.assertEqual(s4_dec3[0]["completed_turns"], 1)
      self.assertEqual(s4_dec3[0]["avg_llm_calls_per_turn"], 2.0)
      self.assertEqual(s4_dec3[0]["avg_tool_calls_per_turn"], 1.0)
      self.assertEqual(s4_dec3[0]["avg_tokens_per_turn"], 65.0)

      self.assertEqual(len(s4_dec4), 1)
      self.assertEqual(s4_dec4[0]["completed_turns"], 1)
      self.assertEqual(s4_dec4[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(s4_dec4[0]["avg_tool_calls_per_turn"], 0.0)
      self.assertEqual(s4_dec4[0]["avg_tokens_per_turn"], 60.0)

      self.assertEqual(len(s4_both), 1)
      self.assertEqual(s4_both[0]["completed_turns"], 2)
      self.assertEqual(s4_both[0]["avg_llm_calls_per_turn"], 1.5)
      self.assertEqual(s4_both[0]["avg_tool_calls_per_turn"], 0.5)
      self.assertEqual(s4_both[0]["avg_tokens_per_turn"], 62.5)

      # Strict cross-day additivity (Dec 3 + Dec 4 == Dec 3-4).
      dec3_tot_tok = s4_dec3[0]["completed_turns"] * s4_dec3[0]["avg_tokens_per_turn"]
      dec4_tot_tok = s4_dec4[0]["completed_turns"] * s4_dec4[0]["avg_tokens_per_turn"]
      both_tot_tok = s4_both[0]["completed_turns"] * s4_both[0]["avg_tokens_per_turn"]
      self.assertEqual(dec3_tot_tok + dec4_tot_tok, both_tot_tok)
      dec3_tot_llm = s4_dec3[0]["completed_turns"] * s4_dec3[0]["avg_llm_calls_per_turn"]
      dec4_tot_llm = s4_dec4[0]["completed_turns"] * s4_dec4[0]["avg_llm_calls_per_turn"]
      both_tot_llm = s4_both[0]["completed_turns"] * s4_both[0]["avg_llm_calls_per_turn"]
      self.assertEqual(dec3_tot_llm + dec4_tot_llm, both_tot_llm)
      dec3_tot_tool = s4_dec3[0]["completed_turns"] * s4_dec3[0]["avg_tool_calls_per_turn"]
      dec4_tot_tool = s4_dec4[0]["completed_turns"] * s4_dec4[0]["avg_tool_calls_per_turn"]
      both_tot_tool = s4_both[0]["completed_turns"] * s4_both[0]["avg_tool_calls_per_turn"]
      self.assertEqual(dec3_tot_tool + dec4_tot_tool, both_tot_tool)

      # Turn-1 invariance before vs after C2 lands.
      s4_pre_both = _run_q4_rows(
          s4_before_c2,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(s4_pre_both, s4_dec3)

    # 8. Single turn with late post-Stop LLM on Dec 3 and redelivered Stop on
    #    Dec 4 (no turn-start between C1 and C2): Dec 3 = 65 tokens (1 turn),
    #    Dec 4 = [] (no phantom turn), Dec 3-4 = 65 tokens (1 turn).
    with self.subTest(case="cross_midnight_late_llm_before_redelivered_stop"):
      c3_rows = [
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-c3",
              invocation_id="sess-c3:inv-1",
              user_id="dev@example.com",
              event_id="evt-c3-umr",
              timestamp="2026-12-03T23:59:00.000000Z",
              content={"text_summary": "late night turn"},
              attributes={"source": "hook", "agy_project": "proj-c3"},
          ),
          schema.make_row(
              event_type="INVOCATION_STARTING",
              session_id="sess-c3",
              invocation_id="sess-c3:inv-1",
              user_id="dev@example.com",
              event_id="evt-c3-is",
              timestamp="2026-12-03T23:59:00.100000Z",
              content={"invocation_num": 1},
              attributes={"agy_project": "proj-c3"},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-c3",
              invocation_id="sess-c3:inv-1",
              user_id="dev@example.com",
              event_id="evt-c3-llm1",
              timestamp="2026-12-03T23:59:30.000000Z",
              content={"content": "first", "content_bytes": 5},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 1,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-c3",
                  "usage_metadata": {
                      "prompt_token_count": 30,
                      "uncached_input_token_count": 30,
                      "candidates_token_count": 10,
                      "total_token_count": 40,
                  },
              },
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-c3",
              invocation_id="sess-c3:inv-1",
              user_id="dev@example.com",
              event_id="evt-c3-c1",
              timestamp="2026-12-03T23:59:50.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-c3"},
              latency_ms={"total_ms": 50000},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-c3",
              invocation_id="sess-c3:inv-1",
              user_id="dev@example.com",
              event_id="evt-c3-llm2-late",
              timestamp="2026-12-03T23:59:55.000000Z",
              content={"content": "late", "content_bytes": 4},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 2,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-c3",
                  "usage_metadata": {
                      "prompt_token_count": 20,
                      "uncached_input_token_count": 20,
                      "candidates_token_count": 5,
                      "total_token_count": 25,
                  },
              },
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-c3",
              invocation_id="sess-c3:inv-1",
              user_id="dev@example.com",
              event_id="evt-c3-c2",
              timestamp="2026-12-04T00:00:30.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-c3"},
              latency_ms={"total_ms": 50000},
          ),
      ]
      c3_dec3 = _run_q4_rows(
          c3_rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-04T00:00:00.000000Z",
      )
      c3_dec4 = _run_q4_rows(
          c3_rows,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      c3_both = _run_q4_rows(
          c3_rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(c3_dec3), 1)
      self.assertEqual(c3_dec3[0]["completed_turns"], 1)
      self.assertEqual(c3_dec3[0]["avg_llm_calls_per_turn"], 2.0)
      self.assertEqual(c3_dec3[0]["avg_tokens_per_turn"], 65.0)
      self.assertEqual(c3_dec4, [])
      self.assertEqual(c3_both, c3_dec3)

    # 9. Cross-midnight late post-Stop LLM landing AFTER 00:00Z on Dec 4
    #    before redelivered Stop C2 (symmetric 1-day lookahead): Dec 3 still
    #    sees the Dec 4 00:00:05Z late LLM -> Dec 3 = 65 tok / 2 LLMs / 1 turn,
    #    Dec 4 = [], Dec 3-4 = 65 tok / 2 LLMs / 1 turn (65 + 0 == 65).
    with self.subTest(case="cross_midnight_late_llm_after_midnight_before_redelivered_stop"):
      c3_after_mid_rows = [
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-c3m",
              invocation_id="sess-c3m:inv-1",
              user_id="dev@example.com",
              event_id="evt-c3m-umr",
              timestamp="2026-12-03T23:59:00.000000Z",
              content={"text_summary": "late night turn"},
              attributes={"source": "hook", "agy_project": "proj-c3m"},
          ),
          schema.make_row(
              event_type="INVOCATION_STARTING",
              session_id="sess-c3m",
              invocation_id="sess-c3m:inv-1",
              user_id="dev@example.com",
              event_id="evt-c3m-is",
              timestamp="2026-12-03T23:59:00.100000Z",
              content={"invocation_num": 1},
              attributes={"agy_project": "proj-c3m"},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-c3m",
              invocation_id="sess-c3m:inv-1",
              user_id="dev@example.com",
              event_id="evt-c3m-llm1",
              timestamp="2026-12-03T23:59:30.000000Z",
              content={"content": "first", "content_bytes": 5},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 1,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-c3m",
                  "usage_metadata": {
                      "prompt_token_count": 30,
                      "uncached_input_token_count": 30,
                      "candidates_token_count": 10,
                      "total_token_count": 40,
                  },
              },
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-c3m",
              invocation_id="sess-c3m:inv-1",
              user_id="dev@example.com",
              event_id="evt-c3m-c1",
              timestamp="2026-12-03T23:59:50.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-c3m"},
              latency_ms={"total_ms": 50000},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-c3m",
              invocation_id="sess-c3m:inv-1",
              user_id="dev@example.com",
              event_id="evt-c3m-llm2-late-nextday",
              timestamp="2026-12-04T00:00:05.000000Z",
              content={"content": "late next day", "content_bytes": 13},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 2,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-c3m",
                  "usage_metadata": {
                      "prompt_token_count": 20,
                      "uncached_input_token_count": 20,
                      "candidates_token_count": 5,
                      "total_token_count": 25,
                  },
              },
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-c3m",
              invocation_id="sess-c3m:inv-1",
              user_id="dev@example.com",
              event_id="evt-c3m-c2",
              timestamp="2026-12-04T00:00:30.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-c3m"},
              latency_ms={"total_ms": 50000},
          ),
      ]
      c3m_dec3 = _run_q4_rows(
          c3_after_mid_rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-04T00:00:00.000000Z",
      )
      c3m_dec4 = _run_q4_rows(
          c3_after_mid_rows,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      c3m_both = _run_q4_rows(
          c3_after_mid_rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(c3m_dec3), 1)
      self.assertEqual(c3m_dec3[0]["completed_turns"], 1)
      self.assertEqual(c3m_dec3[0]["avg_llm_calls_per_turn"], 2.0)
      self.assertEqual(c3m_dec3[0]["avg_tokens_per_turn"], 65.0)
      self.assertEqual(c3m_dec4, [])
      self.assertEqual(c3m_both, c3m_dec3)

    # 10. Cross-midnight reused invocation_id where Turn 1's late post-Stop
    #     LLM+TOOL land AFTER 00:00Z on Dec 4 before Turn 2 starts at 00:30Z:
    #     Dec 3 = 65 tok / 2 LLMs / 1 tool, Dec 4 = 60 tok / 1 LLM / 0 tools,
    #     Dec 3-4 = 125 tok / 3 LLMs / 1 tool (strictly additive & Turn-1
    #     invariant before vs after C2 lands).
    with self.subTest(case="cross_midnight_late_rows_after_midnight_additive_and_turn1_invariant"):
      s4m_turn1_and_late = [
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-s4m",
              invocation_id="sess-s4m:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4m-t1-umr",
              timestamp="2026-12-03T23:59:00.000000Z",
              content={"text_summary": "Dec 3 turn"},
              attributes={"source": "hook", "agy_project": "proj-s4m"},
          ),
          schema.make_row(
              event_type="INVOCATION_STARTING",
              session_id="sess-s4m",
              invocation_id="sess-s4m:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4m-t1-is",
              timestamp="2026-12-03T23:59:01.000000Z",
              content={"invocation_num": 1},
              attributes={"agy_project": "proj-s4m"},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-s4m",
              invocation_id="sess-s4m:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4m-t1-llm1",
              timestamp="2026-12-03T23:59:30.000000Z",
              content={"content": "t1 llm1", "content_bytes": 7},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 1,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-s4m",
                  "usage_metadata": {
                      "prompt_token_count": 30,
                      "uncached_input_token_count": 30,
                      "candidates_token_count": 10,
                      "total_token_count": 40,
                  },
              },
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-s4m",
              invocation_id="sess-s4m:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4m-t1-c1",
              timestamp="2026-12-03T23:59:50.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-s4m"},
              latency_ms={"total_ms": 50000},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-s4m",
              invocation_id="sess-s4m:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4m-t1-llm2-late",
              timestamp="2026-12-04T00:00:20.000000Z",
              content={"content": "t1 late llm", "content_bytes": 11},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 2,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-s4m",
                  "usage_metadata": {
                      "prompt_token_count": 20,
                      "uncached_input_token_count": 20,
                      "candidates_token_count": 5,
                      "total_token_count": 25,
                  },
              },
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-s4m",
              invocation_id="sess-s4m:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4m-t1-tool-late",
              timestamp="2026-12-04T00:00:21.000000Z",
              content={"tool": "read_file"},
              attributes={"tool_name": "read_file", "step_index": 3, "agy_project": "proj-s4m"},
              latency_ms={"total_ms": 120},
          ),
      ]
      s4m_turn2_pre_c2 = [
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-s4m",
              invocation_id="sess-s4m:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4m-t2-umr",
              timestamp="2026-12-04T00:30:00.000000Z",
              content={"text_summary": "Dec 4 turn"},
              attributes={"source": "hook", "agy_project": "proj-s4m"},
          ),
          schema.make_row(
              event_type="INVOCATION_STARTING",
              session_id="sess-s4m",
              invocation_id="sess-s4m:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4m-t2-is",
              timestamp="2026-12-04T00:30:01.000000Z",
              content={"invocation_num": 2},
              attributes={"agy_project": "proj-s4m"},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-s4m",
              invocation_id="sess-s4m:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4m-t2-llm",
              timestamp="2026-12-04T00:30:05.000000Z",
              content={"content": "t2 llm", "content_bytes": 6},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 4,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-s4m",
                  "usage_metadata": {
                      "prompt_token_count": 45,
                      "uncached_input_token_count": 45,
                      "candidates_token_count": 15,
                      "total_token_count": 60,
                  },
              },
          ),
      ]
      s4m_turn2_c2 = [
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-s4m",
              invocation_id="sess-s4m:inv-1",
              user_id="dev@example.com",
              event_id="evt-s4m-t2-c2",
              timestamp="2026-12-04T00:30:10.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-s4m"},
              latency_ms={"total_ms": 9000},
          ),
      ]
      s4m_all = s4m_turn1_and_late + s4m_turn2_pre_c2 + s4m_turn2_c2
      s4m_before_c2 = s4m_turn1_and_late + s4m_turn2_pre_c2

      s4m_dec3 = _run_q4_rows(
          s4m_all,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-04T00:00:00.000000Z",
      )
      s4m_dec4 = _run_q4_rows(
          s4m_all,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      s4m_both = _run_q4_rows(
          s4m_all,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(s4m_dec3), 1)
      self.assertEqual(s4m_dec3[0]["completed_turns"], 1)
      self.assertEqual(s4m_dec3[0]["avg_llm_calls_per_turn"], 2.0)
      self.assertEqual(s4m_dec3[0]["avg_tool_calls_per_turn"], 1.0)
      self.assertEqual(s4m_dec3[0]["avg_tokens_per_turn"], 65.0)

      self.assertEqual(len(s4m_dec4), 1)
      self.assertEqual(s4m_dec4[0]["completed_turns"], 1)
      self.assertEqual(s4m_dec4[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(s4m_dec4[0]["avg_tool_calls_per_turn"], 0.0)
      self.assertEqual(s4m_dec4[0]["avg_tokens_per_turn"], 60.0)

      self.assertEqual(len(s4m_both), 1)
      self.assertEqual(s4m_both[0]["completed_turns"], 2)
      self.assertEqual(s4m_both[0]["avg_llm_calls_per_turn"], 1.5)
      self.assertEqual(s4m_both[0]["avg_tool_calls_per_turn"], 0.5)
      self.assertEqual(s4m_both[0]["avg_tokens_per_turn"], 62.5)

      self.assertEqual(
          s4m_dec3[0]["completed_turns"] * s4m_dec3[0]["avg_tokens_per_turn"]
          + s4m_dec4[0]["completed_turns"] * s4m_dec4[0]["avg_tokens_per_turn"],
          s4m_both[0]["completed_turns"] * s4m_both[0]["avg_tokens_per_turn"],
      )
      self.assertEqual(
          s4m_dec3[0]["completed_turns"] * s4m_dec3[0]["avg_llm_calls_per_turn"]
          + s4m_dec4[0]["completed_turns"] * s4m_dec4[0]["avg_llm_calls_per_turn"],
          s4m_both[0]["completed_turns"] * s4m_both[0]["avg_llm_calls_per_turn"],
      )
      self.assertEqual(
          s4m_dec3[0]["completed_turns"] * s4m_dec3[0]["avg_tool_calls_per_turn"]
          + s4m_dec4[0]["completed_turns"] * s4m_dec4[0]["avg_tool_calls_per_turn"],
          s4m_both[0]["completed_turns"] * s4m_both[0]["avg_tool_calls_per_turn"],
      )

      s4m_pre_both = _run_q4_rows(
          s4m_before_c2,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(s4m_pre_both, s4m_dec3)

  def test_value_query_4_causal_tiebreak_orders_equal_timestamp_rows_ahead_of_event_id(
      self,
  ) -> None:
    """Q4 orders equal-timestamp rows causally ahead of event_id across all 4
    window ORDER BY clauses so tied work rows stay in Turn 2 and 0ms turns
    complete cleanly."""
    stmts = _split_sql_statements(_VALUE_QUERIES_SQL.read_text(encoding="utf-8"))
    q4_sql = stmts[3]

    # Structural check: turn_window_events_cte defines causal event_order_rank
    # and all 4 Q4 window OVER (...) clauses use the same causal tie-break.
    base_cte = _extract_cte_body(q4_sql, "turn_window_events_cte")
    self.assertRegex(
        base_cte,
        r"WHEN\s+event_type\s*=\s*'USER_MESSAGE_RECEIVED'\s+THEN\s+0"
        r"[\s\S]*WHEN\s+event_type\s*=\s*'INVOCATION_STARTING'\s+THEN\s+1"
        r"[\s\S]*WHEN\s+event_type\s*=\s*'INVOCATION_COMPLETED'\s+THEN\s+3"
        r"[\s\S]*ELSE\s+2\s+END\s+AS\s+event_order_rank",
    )
    q4_windows = _find_over_windows(_strip_sql_comments_and_strings(q4_sql))
    self.assertEqual(len(q4_windows), 4)
    for win in q4_windows:
      self.assertRegex(
          win,
          r"ORDER\s+BY\s+timestamp\s+ASC,\s*"
          r"event_order_rank\s+ASC,\s*"
          r"CASE\s+WHEN\s+step_index\s+IS\s+NOT\s+NULL\s+THEN\s+0\s+ELSE\s+1\s+END\s+ASC,\s*"
          r"step_index\s+ASC,\s*"
          r"COALESCE\(event_id,\s*''\)\s+ASC",
      )

    def _run_q4_rows(
        q4_bq_sql: str,
        rows: list[dict[str, object]],
        start_ts: str,
        lookback_ts: str,
        end_ts: str,
    ) -> list[dict[str, object]]:
      lookahead_ts = (
          datetime.strptime(end_ts, "%Y-%m-%dT%H:%M:%S.%fZ") + timedelta(days=1)
      ).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
      conn = _open_sqlite_with_agent_events(rows)
      try:
        dedup_src = (_VIEWS_DIR / "v_antigravity_events_dedup.sql").read_text(
            encoding="utf-8"
        )
        conn.execute(
            "CREATE VIEW v_antigravity_events_dedup AS "
            + _transpile_bq_view_to_sqlite(dedup_src)
        )
        q4_clean = _strip_sql_comments_preserving_strings(q4_bq_sql)
        q4_clean = re.sub(
            r"TIMESTAMP_SUB\(@start,\s*INTERVAL\s+1\s+DAY\)",
            f"'{lookback_ts}'",
            q4_clean,
        )
        q4_clean = re.sub(
            r"TIMESTAMP_ADD\(@end,\s*INTERVAL\s+1\s+DAY\)",
            f"'{lookahead_ts}'",
            q4_clean,
        )
        q4_clean = q4_clean.replace("@start", f"'{start_ts}'").replace(
            "@end", f"'{end_ts}'"
        )
        q4_sqlite = _transpile_bq_query_to_sqlite(q4_clean)
        return [dict(r) for r in conn.execute(q4_sqlite).fetchall()]
      finally:
        conn.close()

    with self.subTest("tied_work_row_vs_user_message_stays_in_turn_2"):
      rows = [
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-tie",
              invocation_id="sess-tie:inv-reused",
              user_id="dev@example.com",
              event_id="evt-t1-user",
              timestamp="2026-12-03T10:00:00.000000Z",
              content={"text_summary": "Turn 1"},
              attributes={"source": "hook", "agy_project": "proj-tie"},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-tie",
              invocation_id="sess-tie:inv-reused",
              user_id="dev@example.com",
              event_id="evt-t1-llm",
              timestamp="2026-12-03T10:00:02.000000Z",
              content={"content": "Turn 1 answer", "content_bytes": 13},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 1,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-tie",
                  "usage_metadata": {
                      "prompt_token_count": 20,
                      "uncached_input_token_count": 20,
                      "candidates_token_count": 10,
                      "total_token_count": 30,
                  },
              },
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-tie",
              invocation_id="sess-tie:inv-reused",
              user_id="dev@example.com",
              event_id="evt-t1-done",
              timestamp="2026-12-03T10:00:05.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-tie"},
              latency_ms={"total_ms": 5000},
          ),
          # Turn 2: LLM_RESPONSE shares the EXACT same timestamp as
          # USER_MESSAGE_RECEIVED, has an earlier event_id ('evt-000-...')
          # AND a non-null step_index, while USER_MESSAGE_RECEIVED has a later
          # event_id ('evt-999-...') and NULL step_index.
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-tie",
              invocation_id="sess-tie:inv-reused",
              user_id="dev@example.com",
              event_id="evt-000-t2-llm",
              timestamp="2026-12-04T10:00:00.000000Z",
              content={"content": "Turn 2 answer", "content_bytes": 13},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 4,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-tie",
                  "usage_metadata": {
                      "prompt_token_count": 50,
                      "uncached_input_token_count": 50,
                      "candidates_token_count": 20,
                      "total_token_count": 70,
                  },
              },
          ),
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-tie",
              invocation_id="sess-tie:inv-reused",
              user_id="dev@example.com",
              event_id="evt-999-t2-user",
              timestamp="2026-12-04T10:00:00.000000Z",
              content={"text_summary": "Turn 2"},
              attributes={"source": "hook", "agy_project": "proj-tie"},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-tie",
              invocation_id="sess-tie:inv-reused",
              user_id="dev@example.com",
              event_id="evt-t2-done",
              timestamp="2026-12-04T10:00:05.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-tie"},
              latency_ms={"total_ms": 8000},
          ),
      ]
      dec3 = _run_q4_rows(
          q4_sql,
          rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-04T00:00:00.000000Z",
      )
      dec4 = _run_q4_rows(
          q4_sql,
          rows,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      both = _run_q4_rows(
          q4_sql,
          rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(dec3), 1)
      self.assertEqual(dec3[0]["completed_turns"], 1)
      self.assertEqual(dec3[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(dec3[0]["avg_tokens_per_turn"], 30.0)
      self.assertEqual(len(dec4), 1)
      self.assertEqual(dec4[0]["completed_turns"], 1)
      self.assertEqual(dec4[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(dec4[0]["avg_tokens_per_turn"], 70.0)
      self.assertEqual(len(both), 1)
      self.assertEqual(both[0]["completed_turns"], 2)
      self.assertEqual(both[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(both[0]["avg_tokens_per_turn"], 50.0)

      # Mutant check (#check-can-fail): collapsing turn-start and work rows into
      # the same tie-break rank causes Turn 1 to steal Turn 2's tied LLM row.
      q4_no_causal_rank = re.sub(
          r"CASE\s+WHEN\s+event_type\s*=\s*'USER_MESSAGE_RECEIVED'\s+THEN\s+0"
          r"[\s\S]*?END\s+AS\s+event_order_rank",
          "CASE WHEN event_type = 'INVOCATION_COMPLETED' THEN 1 ELSE 0 END AS event_order_rank",
          q4_sql,
          count=1,
      )
      self.assertNotEqual(q4_no_causal_rank, q4_sql)
      mut_dec3 = _run_q4_rows(
          q4_no_causal_rank,
          rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-04T00:00:00.000000Z",
      )
      mut_dec4 = _run_q4_rows(
          q4_no_causal_rank,
          rows,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(mut_dec3[0]["avg_llm_calls_per_turn"], 2.0)
      self.assertEqual(mut_dec3[0]["avg_tokens_per_turn"], 100.0)
      self.assertEqual(mut_dec4[0]["avg_llm_calls_per_turn"], 0.0)
      self.assertEqual(mut_dec4[0]["avg_tokens_per_turn"], 0.0)

    with self.subTest("tied_indexed_tools_vs_invocation_starting_stay_in_turn_2"):
      rows = [
          schema.make_row(
              event_type="INVOCATION_STARTING",
              session_id="sess-tie-inv",
              invocation_id="sess-tie-inv:inv-1",
              user_id="dev@example.com",
              event_id="evt-t1-start",
              timestamp="2026-12-03T11:00:00.000000Z",
              attributes={"source": "hook", "agy_project": "proj-tie-inv"},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-tie-inv",
              invocation_id="sess-tie-inv:inv-1",
              user_id="dev@example.com",
              event_id="evt-t1-done",
              timestamp="2026-12-03T11:00:05.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-tie-inv"},
              latency_ms={"total_ms": 5000},
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-tie-inv",
              invocation_id="sess-tie-inv:inv-1",
              user_id="dev@example.com",
              event_id="evt-000-tool1",
              timestamp="2026-12-04T11:00:00.000000Z",
              content={"tool": "read_file"},
              attributes={"tool_name": "read_file", "step_index": 2, "agy_project": "proj-tie-inv"},
              latency_ms={"total_ms": 100},
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-tie-inv",
              invocation_id="sess-tie-inv:inv-1",
              user_id="dev@example.com",
              event_id="evt-001-tool2",
              timestamp="2026-12-04T11:00:00.000000Z",
              content={"tool": "run_command"},
              attributes={"tool_name": "run_command", "step_index": 3, "agy_project": "proj-tie-inv"},
              latency_ms={"total_ms": 150},
          ),
          schema.make_row(
              event_type="INVOCATION_STARTING",
              session_id="sess-tie-inv",
              invocation_id="sess-tie-inv:inv-1",
              user_id="dev@example.com",
              event_id="evt-zzz-t2-start",
              timestamp="2026-12-04T11:00:00.000000Z",
              attributes={"source": "hook", "agy_project": "proj-tie-inv"},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-tie-inv",
              invocation_id="sess-tie-inv:inv-1",
              user_id="dev@example.com",
              event_id="evt-t2-done",
              timestamp="2026-12-04T11:00:04.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-tie-inv"},
              latency_ms={"total_ms": 4000},
          ),
      ]
      dec3 = _run_q4_rows(
          q4_sql,
          rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-04T00:00:00.000000Z",
      )
      dec4 = _run_q4_rows(
          q4_sql,
          rows,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(dec3[0]["completed_turns"], 1)
      self.assertEqual(dec3[0]["multi_step_turns"], 0)
      self.assertEqual(dec3[0]["avg_tool_calls_per_turn"], 0.0)
      self.assertEqual(dec4[0]["completed_turns"], 1)
      self.assertEqual(dec4[0]["multi_step_turns"], 1)
      self.assertEqual(dec4[0]["avg_tool_calls_per_turn"], 2.0)

    with self.subTest("zero_ms_single_and_reused_turns_keep_causal_order"):
      zero_ms_t1 = [
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-0ms",
              invocation_id="sess-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-000-done",
              timestamp="2026-12-03T12:00:00.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-0ms"},
              latency_ms={"total_ms": 0},
          ),
          schema.make_row(
              event_type="AGENT_RESPONSE",
              session_id="sess-0ms",
              invocation_id="sess-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-300-resp",
              timestamp="2026-12-03T12:00:00.000000Z",
              content={"text": "Done"},
              attributes={"agy_project": "proj-0ms"},
          ),
          schema.make_row(
              event_type="TOOL_COMPLETED",
              session_id="sess-0ms",
              invocation_id="sess-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-400-tool",
              timestamp="2026-12-03T12:00:00.000000Z",
              content={"tool": "read_file"},
              attributes={"tool_name": "read_file", "step_index": 1, "agy_project": "proj-0ms"},
              latency_ms={"total_ms": 0},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-0ms",
              invocation_id="sess-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-500-llm",
              timestamp="2026-12-03T12:00:00.000000Z",
              content={"content": "Quick reply", "content_bytes": 11},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 0,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-0ms",
                  "usage_metadata": {
                      "prompt_token_count": 30,
                      "uncached_input_token_count": 30,
                      "candidates_token_count": 10,
                      "total_token_count": 40,
                  },
              },
          ),
          schema.make_row(
              event_type="INVOCATION_STARTING",
              session_id="sess-0ms",
              invocation_id="sess-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-888-start",
              timestamp="2026-12-03T12:00:00.000000Z",
              attributes={"source": "hook", "agy_project": "proj-0ms"},
          ),
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-0ms",
              invocation_id="sess-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-999-user",
              timestamp="2026-12-03T12:00:00.000000Z",
              content={"text_summary": "Instant turn"},
              attributes={"source": "hook", "agy_project": "proj-0ms"},
          ),
      ]
      res_single = _run_q4_rows(
          q4_sql,
          zero_ms_t1,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-04T00:00:00.000000Z",
      )
      self.assertEqual(len(res_single), 1)
      self.assertEqual(res_single[0]["completed_turns"], 1)
      self.assertEqual(res_single[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(res_single[0]["avg_tool_calls_per_turn"], 1.0)
      self.assertEqual(res_single[0]["avg_tokens_per_turn"], 40.0)
      self.assertEqual(res_single[0]["p50_turn_latency_ms"], 0.0)

      zero_ms_t2 = [
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-0ms",
              invocation_id="sess-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-0-t2-done",
              timestamp="2026-12-04T12:00:00.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-0ms"},
              latency_ms={"total_ms": 0},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-0ms",
              invocation_id="sess-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-a-t2-llm",
              timestamp="2026-12-04T12:00:00.000000Z",
              content={"content": "Second 0ms reply", "content_bytes": 16},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 2,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-0ms",
                  "usage_metadata": {
                      "prompt_token_count": 45,
                      "uncached_input_token_count": 45,
                      "candidates_token_count": 15,
                      "total_token_count": 60,
                  },
              },
          ),
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-0ms",
              invocation_id="sess-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-z-t2-user",
              timestamp="2026-12-04T12:00:00.000000Z",
              content={"text_summary": "Second instant turn"},
              attributes={"source": "hook", "agy_project": "proj-0ms"},
          ),
      ]
      # Split per-day checks assert Turn 1 = 40 tokens and Turn 2 = 60 tokens
      # individually so cross-day episode/token attribution stays exact.
      res_t1_day = _run_q4_rows(
          q4_sql,
          zero_ms_t1 + zero_ms_t2,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-04T00:00:00.000000Z",
      )
      self.assertEqual(len(res_t1_day), 1)
      self.assertEqual(res_t1_day[0]["completed_turns"], 1)
      self.assertEqual(res_t1_day[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(res_t1_day[0]["avg_tool_calls_per_turn"], 1.0)
      self.assertEqual(res_t1_day[0]["avg_tokens_per_turn"], 40.0)

      res_t2_day = _run_q4_rows(
          q4_sql,
          zero_ms_t1 + zero_ms_t2,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(res_t2_day), 1)
      self.assertEqual(res_t2_day[0]["completed_turns"], 1)
      self.assertEqual(res_t2_day[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(res_t2_day[0]["avg_tool_calls_per_turn"], 0.0)
      self.assertEqual(res_t2_day[0]["avg_tokens_per_turn"], 60.0)

      res_two = _run_q4_rows(
          q4_sql,
          zero_ms_t1 + zero_ms_t2,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(res_two), 1)
      self.assertEqual(res_two[0]["completed_turns"], 2)
      self.assertEqual(res_two[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(res_two[0]["avg_tokens_per_turn"], 50.0)

    with self.subTest("rank_sensitive_reused_zero_ms_turn_after_normal_turn"):
      # Normal Turn 1 on Dec 3 (40 tokens) followed by a 0ms Turn 2 on Dec 4
      # on the same reused invocation_id with NULL step_index and out-of-order
      # event_ids (completion < llm < user): dropping or inverting
      # event_order_rank in Q4's ORDER BY (even while step_index stays intact)
      # suppresses Turn 2's completion and folds its 60 tokens into Dec 3
      # (100.0 / empty instead of 40.0 / 60.0).
      rank_rows = [
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-rank-0ms",
              invocation_id="sess-rank-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-t1-user",
              timestamp="2026-12-03T12:00:00.000000Z",
              content={"text_summary": "Normal Turn 1"},
              attributes={"source": "hook", "agy_project": "proj-rank-0ms"},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-rank-0ms",
              invocation_id="sess-rank-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-t1-llm",
              timestamp="2026-12-03T12:00:02.000000Z",
              content={"content": "Turn 1 reply", "content_bytes": 12},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-rank-0ms",
                  "usage_metadata": {
                      "prompt_token_count": 30,
                      "uncached_input_token_count": 30,
                      "candidates_token_count": 10,
                      "total_token_count": 40,
                  },
              },
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-rank-0ms",
              invocation_id="sess-rank-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-t1-done",
              timestamp="2026-12-03T12:00:05.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-rank-0ms"},
              latency_ms={"total_ms": 5000},
          ),
          schema.make_row(
              event_type="INVOCATION_COMPLETED",
              session_id="sess-rank-0ms",
              invocation_id="sess-rank-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-0-t2-done",
              timestamp="2026-12-04T12:00:00.000000Z",
              content={"termination_reason": "COMPLETED"},
              attributes={"agy_project": "proj-rank-0ms"},
              latency_ms={"total_ms": 0},
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-rank-0ms",
              invocation_id="sess-rank-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-a-t2-llm",
              timestamp="2026-12-04T12:00:00.000000Z",
              content={"content": "Turn 2 reply", "content_bytes": 12},
              attributes={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-rank-0ms",
                  "usage_metadata": {
                      "prompt_token_count": 45,
                      "uncached_input_token_count": 45,
                      "candidates_token_count": 15,
                      "total_token_count": 60,
                  },
              },
          ),
          schema.make_row(
              event_type="USER_MESSAGE_RECEIVED",
              session_id="sess-rank-0ms",
              invocation_id="sess-rank-0ms:inv-1",
              user_id="dev@example.com",
              event_id="evt-z-t2-user",
              timestamp="2026-12-04T12:00:00.000000Z",
              content={"text_summary": "Instant Turn 2"},
              attributes={"source": "hook", "agy_project": "proj-rank-0ms"},
          ),
      ]
      rk_d3 = _run_q4_rows(
          q4_sql,
          rank_rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-04T00:00:00.000000Z",
      )
      self.assertEqual(len(rk_d3), 1)
      self.assertEqual(rk_d3[0]["completed_turns"], 1)
      self.assertEqual(rk_d3[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(rk_d3[0]["avg_tokens_per_turn"], 40.0)

      rk_d4 = _run_q4_rows(
          q4_sql,
          rank_rows,
          "2026-12-04T00:00:00.000000Z",
          "2026-12-03T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(rk_d4), 1)
      self.assertEqual(rk_d4[0]["completed_turns"], 1)
      self.assertEqual(rk_d4[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(rk_d4[0]["avg_tokens_per_turn"], 60.0)

      rk_both = _run_q4_rows(
          q4_sql,
          rank_rows,
          "2026-12-03T00:00:00.000000Z",
          "2026-12-02T00:00:00.000000Z",
          "2026-12-05T00:00:00.000000Z",
      )
      self.assertEqual(len(rk_both), 1)
      self.assertEqual(rk_both[0]["completed_turns"], 2)
      self.assertEqual(rk_both[0]["avg_llm_calls_per_turn"], 1.0)
      self.assertEqual(rk_both[0]["avg_tokens_per_turn"], 50.0)

  def test_sql_window_over_clauses_always_partition_by(self) -> None:
    sql_files = sorted((_PLUGIN_ROOT / "sql").rglob("*.sql"))
    self.assertTrue(sql_files)
    checked_windows = 0
    for path in sql_files:
      code = _strip_sql_comments_and_strings(path.read_text(encoding="utf-8"))
      for win in _find_over_windows(code):
        checked_windows += 1
        self.assertRegex(
            win,
            r"\bPARTITION\s+BY\b",
            f"Window clause OVER ({win.strip()}) in {path.name} lacks PARTITION BY",
        )
    self.assertGreaterEqual(checked_windows, 6)
    # Negative check (#check-can-fail): an unpartitioned OVER (ORDER BY ...) fails.
    unpartitioned = _find_over_windows("SELECT ROW_NUMBER() OVER (ORDER BY timestamp ASC)")
    self.assertEqual(len(unpartitioned), 1)
    self.assertNotRegex(unpartitioned[0], r"\bPARTITION\s+BY\b")

  def test_schema_iso_timestamp_handles_arbitrary_fractional_digits(self) -> None:
    for raw, expected in (
        ("2026-12-03T10:00:00Z", "2026-12-03T10:00:00.000000Z"),
        ("2026-12-03T10:00:00.1Z", "2026-12-03T10:00:00.100000Z"),
        ("2026-12-03T10:00:00.5Z", "2026-12-03T10:00:00.500000Z"),
        ("2026-12-03T10:00:00.12Z", "2026-12-03T10:00:00.120000Z"),
        ("2026-12-03T10:00:00.123456789Z", "2026-12-03T10:00:00.123456Z"),
        ("2026-12-03T02:00:00.5-08:00", "2026-12-03T10:00:00.500000Z"),
        ("2026-12-03T10:00:00.5+0000", "2026-12-03T10:00:00.500000Z"),
    ):
      self.assertEqual(schema.iso_timestamp(raw), expected)
    self.assertEqual(
        _bq_timestamp_diff(
            "2026-12-03T10:00:00.5Z", "2026-12-03T10:00:00.1Z", "MICROSECOND"
        ),
        400_000,
    )

  def test_sqlite_translator_honors_timestamp_diff_unit(self) -> None:
    start = "2026-12-03T10:00:00.000000Z"
    end = "2026-12-04T12:03:04.567890Z"
    expected_by_unit = {
        "MICROSECOND": 93_784_567_890,
        "MILLISECOND": 93_784_567,
        "SECOND": 93_784,
        "MINUTE": 1_563,
        "HOUR": 26,
        "DAY": 1,
    }
    conn = _open_sqlite_with_agent_events([])
    try:
      for unit, expected in expected_by_unit.items():
        sql = _transpile_bq_query_to_sqlite(
            f"SELECT TIMESTAMP_DIFF('{end}', '{start}', {unit}) AS diff_val"
        )
        self.assertEqual(conn.execute(sql).fetchone()["diff_val"], expected)
      # BigQuery TIMESTAMP_DIFF truncates negative differences toward zero.
      neg_sql = _transpile_bq_query_to_sqlite(
          "SELECT TIMESTAMP_DIFF('2026-12-03T10:00:00.1Z', "
          "'2026-12-03T10:00:00.9Z', SECOND) AS diff_val"
      )
      self.assertEqual(conn.execute(neg_sql).fetchone()["diff_val"], 0)
    finally:
      conn.close()
    with self.assertRaises(AssertionError):
      _transpile_bq_query_to_sqlite(
          f"SELECT TIMESTAMP_DIFF('{end}', '{start}', NANOSECOND)"
      )


class TestExamplesAndLookerStudioDocs(unittest.TestCase):
  """Tests JSON config examples, workspace safety boundaries, and Looker docs."""

  def setUp(self) -> None:
    self._tmp = tempfile.TemporaryDirectory()
    self.root = Path(self._tmp.name)
    self.home = self.root / "home"
    self.home.mkdir(parents=True)
    self.tmpdir = self.root / "tmp"
    self.tmpdir.mkdir(parents=True)
    self.base_env = {
        "HOME": str(self.home),
        "TMPDIR": str(self.tmpdir),
        "USER": "testuser",
    }

  def tearDown(self) -> None:
    self._tmp.cleanup()

  def test_all_example_json_files_parse_cleanly(self) -> None:
    expected = (
        "bqaa.global.example.json",
        "bqaa.workspace.example.json",
        "bqaa.enterprise-metadata-only.example.json",
    )
    for name in expected:
      path = _EXAMPLES_DIR / name
      self.assertTrue(path.is_file(), f"Missing example file: {path}")
      parsed = json.loads(path.read_text(encoding="utf-8"))
      self.assertIsInstance(parsed, dict, f"{name} must be a JSON object")

  def test_workspace_example_strictly_obeys_tighten_only_security_boundary(self) -> None:
    ws_example_path = _EXAMPLES_DIR / "bqaa.workspace.example.json"
    data = json.loads(ws_example_path.read_text(encoding="utf-8"))

    # Every key must be explicitly allowed, with zero forbidden/destination keys
    # and never `"enabled": true`.
    keys = set(data.keys())
    self.assertTrue(keys, "Workspace example must not be empty")
    self.assertTrue(
        keys.issubset(config.WORKSPACE_ALLOWED_KEYS),
        f"Unexpected workspace keys: {keys - config.WORKSPACE_ALLOWED_KEYS}",
    )
    self.assertFalse(
        keys & config.WORKSPACE_FORBIDDEN_KEYS,
        f"Forbidden workspace keys found: {keys & config.WORKSPACE_FORBIDDEN_KEYS}",
    )
    self.assertFalse(
        keys & config.WORKSPACE_DESTINATION_KEYS,
        f"Destination override keys found in workspace example: {keys & config.WORKSPACE_DESTINATION_KEYS}",
    )
    self.assertNotEqual(data.get("enabled"), True)
    self.assertEqual(data.get("privacy_mode"), "metadata_only")

    # End-to-end check: alone it stays disabled; paired with enabled global
    # config it tightens privacy_mode cleanly with zero warnings.
    ws_dir = self.root / "repo"
    (ws_dir / ".agents").mkdir(parents=True)
    (ws_dir / ".agents" / "bqaa.json").write_text(
        ws_example_path.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    cfg_alone = config.resolve_config(
        workspace_paths=[str(ws_dir)], env=self.base_env
    )
    self.assertFalse(cfg_alone.enabled)
    self.assertEqual(cfg_alone.warnings, [])
    self.assertEqual(cfg_alone.privacy_mode, "metadata_only")

    global_path = config.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "example-gcp-project",
                "dataset": "agent_analytics",
                "privacy_mode": "full",
            }
        },
        env=self.base_env,
    )
    cfg_merged = config.resolve_config(
        workspace_paths=[str(ws_dir)],
        env=self.base_env,
        config_path=str(global_path),
    )
    self.assertTrue(cfg_merged.enabled)
    self.assertEqual(cfg_merged.warnings, [])
    self.assertEqual(cfg_merged.agy_project, data["agy_project"])
    self.assertEqual(cfg_merged.privacy_mode, "metadata_only")
    for tag_k, tag_v in data["tags"].items():
      self.assertEqual(cfg_merged.tags.get(tag_k), tag_v)

  def test_global_example_resolves_multi_project_rules_without_warnings(self) -> None:
    global_path = _EXAMPLES_DIR / "bqaa.global.example.json"
    data = json.loads(global_path.read_text(encoding="utf-8"))

    self.assertIn("defaults", data)
    self.assertIn("projects", data)
    self.assertGreaterEqual(len(data["projects"]), 2)
    # Omit access_token_command so config.DEFAULT_ACCESS_TOKEN_COMMAND applies
    # truthfully rather than relying on an empty-list no-op.
    self.assertNotIn("access_token_command", data["defaults"])
    self.assertIsInstance(data["defaults"].get("tags"), dict)
    self.assertEqual(data["defaults"].get("enabled"), False)

    # Unmatched workspace inherits off-by-default setting cleanly.
    cfg_default = config.resolve_config(
        workspace_paths=["/Users/dev/work/other-repo"],
        env=self.base_env,
        config_path=str(global_path),
    )
    self.assertFalse(cfg_default.enabled)
    self.assertEqual(cfg_default.warnings, [])
    self.assertEqual(
        cfg_default.access_token_command, config.DEFAULT_ACCESS_TOKEN_COMMAND
    )

    # Both configured projects resolve cleanly with merged tags and distinct settings.
    for proj_path, proj_rule in data["projects"].items():
      cfg = config.resolve_config(
          workspace_paths=[proj_path],
          env=self.base_env,
          config_path=str(global_path),
      )
      self.assertEqual(cfg.warnings, [])
      self.assertEqual(cfg.enabled, proj_rule["enabled"])
      self.assertEqual(cfg.agy_project, proj_rule["agy_project"])
      self.assertEqual(cfg.privacy_mode, proj_rule["privacy_mode"])
      for k, v in data["defaults"]["tags"].items():
        self.assertIn(k, cfg.tags)
      for k, v in proj_rule["tags"].items():
        self.assertEqual(cfg.tags[k], v)

  def test_enterprise_example_enforces_strict_metadata_only_defaults(self) -> None:
    ent_path = _EXAMPLES_DIR / "bqaa.enterprise-metadata-only.example.json"
    data = json.loads(ent_path.read_text(encoding="utf-8"))
    self.assertFalse(data.get("allow_workspace_destination_override"))
    self.assertNotIn("access_token_command", data["defaults"])
    # Safe off-by-default with obvious placeholder GCP project ID so copying
    # the template verbatim never fires accidental telemetry.
    self.assertIs(data["defaults"].get("enabled"), False)
    self.assertEqual(
        data["defaults"].get("gcp_project"), "YOUR_OBSERVABILITY_GCP_PROJECT"
    )
    self.assertEqual(config.DEFAULT_ACCESS_TOKEN_COMMAND, [])

    # Unmatched workspace stays disabled by default.
    cfg_unmatched = config.resolve_config(
        workspace_paths=["/Users/dev/work/other-repo"],
        env=self.base_env,
        config_path=str(ent_path),
    )
    self.assertEqual(cfg_unmatched.warnings, [])
    self.assertFalse(cfg_unmatched.enabled)
    self.assertEqual(cfg_unmatched.privacy_mode, "metadata_only")
    self.assertFalse(cfg_unmatched.auto_create_table)
    self.assertFalse(cfg_unmatched.record_hostname)
    self.assertFalse(cfg_unmatched.allow_workspace_destination_override)
    self.assertEqual(
        cfg_unmatched.access_token_command, config.DEFAULT_ACCESS_TOKEN_COMMAND
    )

    # Explicitly opted-in enterprise project enables strict metadata_only mode.
    cfg_opted_in = config.resolve_config(
        workspace_paths=["/Users/dev/work/prod-service"],
        env=self.base_env,
        config_path=str(ent_path),
    )
    self.assertEqual(cfg_opted_in.warnings, [])
    self.assertTrue(cfg_opted_in.enabled)
    self.assertEqual(cfg_opted_in.gcp_project, "YOUR_OBSERVABILITY_GCP_PROJECT")
    self.assertEqual(cfg_opted_in.privacy_mode, "metadata_only")
    self.assertFalse(cfg_opted_in.auto_create_table)
    self.assertFalse(cfg_opted_in.record_hostname)

    # Explicit per-workspace opt-out stays disabled.
    cfg_opt_out = config.resolve_config(
        workspace_paths=["/Users/dev/work/untracked-scratch"],
        env=self.base_env,
        config_path=str(ent_path),
    )
    self.assertEqual(cfg_opt_out.warnings, [])
    self.assertFalse(cfg_opt_out.enabled)

  def test_examples_readme_matches_runtime_auth_workspace_and_iam_contracts(self) -> None:
    readme_path = _EXAMPLES_DIR / "README.md"
    self.assertTrue(readme_path.is_file())
    text = readme_path.read_text(encoding="utf-8")

    # Auth precedence must match PR #73 empty DEFAULT_ACCESS_TOKEN_COMMAND = []
    # and document the exact order: BQAA_ACCESS_TOKEN -> access_token_command
    # -> ADC OAuth refresh -> gcloud fallback (never CLI ahead of ADC).
    self.assertEqual(config.DEFAULT_ACCESS_TOKEN_COMMAND, [])
    auth_section = _extract_markdown_section(
        text, "Authentication & Credential Precedence"
    )
    self.assertIn("defaults to `[]`", auth_section)
    self.assertIn("shlex.split", auth_section)
    self.assertIn("never executed through a shell", auth_section)
    self.assertNotRegex(
        auth_section,
        r"defaults?\s+to\s+`?\[[^\]]*gcloud",
        "examples/README.md must not claim gcloud is the default access_token_command",
    )

    def _assert_auth_order(sec: str) -> None:
      positions = [
          ("1. **`BQAA_ACCESS_TOKEN`**", sec.find("1. **`BQAA_ACCESS_TOKEN`**")),
          ("2. **`access_token_command`**", sec.find("2. **`access_token_command`**")),
          ("3. **Built-in authorized-user ADC OAuth refresh**", sec.find("3. **Built-in authorized-user ADC OAuth refresh**")),
          ("4. **`gcloud` fallback**", sec.find("4. **`gcloud` fallback**")),
      ]
      for label, pos in positions:
        self.assertGreaterEqual(pos, 0, f"Missing {label} in auth section")
      self.assertLess(positions[0][1], positions[1][1])
      self.assertLess(positions[1][1], positions[2][1])
      self.assertLess(positions[2][1], positions[3][1])

    _assert_auth_order(auth_section)
    swapped_auth = (
        auth_section
        .replace("3. **Built-in authorized-user ADC OAuth refresh**", "4. **Built-in authorized-user ADC OAuth refresh**")
        .replace("4. **`gcloud` fallback**", "3. **`gcloud` fallback**")
    )
    with self.assertRaises(AssertionError):
      _assert_auth_order(swapped_auth)

    # Impersonation JSON snippet must be valid JSON nested under "defaults" so
    # config.resolve_config actually loads access_token_command.
    auth_json_blocks = re.findall(r"```json\n([\s\S]*?)```", auth_section)
    self.assertEqual(len(auth_json_blocks), 1, "Expected one JSON snippet in auth section")
    snippet_cfg = json.loads(auth_json_blocks[0])
    self.assertIsInstance(snippet_cfg, dict)
    self.assertIn("defaults", snippet_cfg)
    self.assertIn("access_token_command", snippet_cfg["defaults"])
    self.assertNotIn("access_token_command", snippet_cfg)
    snippet_ws = self.root / "ws_impersonate_snippet"
    snippet_ws.mkdir()
    snippet_path = config.save_global_config(snippet_cfg, env=self.base_env)
    resolved_snippet = config.resolve_config(
        workspace_paths=[str(snippet_ws)],
        env=self.base_env,
        config_path=str(snippet_path),
    )
    self.assertEqual(
        resolved_snippet.access_token_command,
        snippet_cfg["defaults"]["access_token_command"],
    )

    # Workspace security boundary must list all forbidden keys and truthfully
    # describe auto_create_table as allowed (non-tighten-only) in config.py.
    ws_section = _extract_markdown_section(
        text, "Workspace Security Boundary (`.agents/bqaa.json`)"
    )
    for forbidden_key in config.WORKSPACE_FORBIDDEN_KEYS:
      self.assertIn(
          f"`{forbidden_key}`",
          ws_section,
          f"Forbidden key {forbidden_key!r} missing from examples/README.md",
      )
    self.assertIn("`auto_create_table`", ws_section)
    self.assertIn("bigquery.tables.create", ws_section)

    # Pin runtime parity: workspace-local auto_create_table=true overrides global false.
    ws_dir = self.root / "ws_autocreate"
    (ws_dir / ".agents").mkdir(parents=True)
    (ws_dir / ".agents" / "bqaa.json").write_text(
        json.dumps({"auto_create_table": True}), encoding="utf-8"
    )
    gpath = config.save_global_config(
        {"defaults": {"enabled": True, "auto_create_table": False}},
        env=self.base_env,
    )
    resolved = config.resolve_config(
        workspace_paths=[str(ws_dir)], env=self.base_env, config_path=str(gpath)
    )
    self.assertTrue(resolved.auto_create_table)

    # Consistent bigquery.datasets.get IAM across Recipes A, B, and D (never optional),
    # and safe Terraform/bq access guidance that never revokes Recipe C Authorized Views.
    recipe_a = _extract_markdown_section(
        text, "Recipe A: Strict Write-Only Ingestion (Pre-Created Table, Recommended for Teams)"
    )
    recipe_b = _extract_markdown_section(
        text, "Recipe B: Self-Service / Developer Sandbox (Auto-Create Table Enabled)"
    )
    recipe_c = _extract_markdown_section(
        text, "Recipe C: Read-Only Analysts & Looker Studio Viewers (Authorized Views)"
    )
    recipe_d = _extract_markdown_section(
        text, "Recipe D: Keyless Service Account Impersonation"
    )
    recipe_a_norm = " ".join(recipe_a.split())
    self.assertRegex(
        recipe_a_norm,
        r"4\.\s+Grant\s+`projects/\$\{PROJECT\}/roles/bqaaDatasetMetadata`\s+"
        r"\(`bigquery\.datasets\.get`\)\s+to\s+`\$\{WRITER_MEMBER\}`\s+on\s+the\s+parent\s+`\$\{DATASET\}`\s+dataset",
        "Recipe A step 4 must bind bqaaDatasetMetadata (bigquery.datasets.get) to ${WRITER_MEMBER} on the parent ${DATASET} dataset",
    )
    recipe_d_norm = " ".join(recipe_d.split())
    self.assertRegex(
        recipe_d_norm,
        r"grant\s+`projects/\$\{PROJECT\}/roles/bqaaDatasetMetadata`\s+"
        r"\(`bigquery\.datasets\.get`[^)]*\)\s+to\s+`serviceAccount:\$\{SA_EMAIL\}`\s+on\s+the\s+parent\s+`\$\{DATASET\}`\s+dataset",
        "Recipe D must bind bqaaDatasetMetadata (bigquery.datasets.get) to serviceAccount:${SA_EMAIL} on the parent ${DATASET} dataset",
    )
    for label, section in (("Recipe A", recipe_a), ("Recipe B", recipe_b), ("Recipe D", recipe_d)):
      self.assertIn(
          "bigquery.datasets.get",
          section,
          f"{label} must grant bigquery.datasets.get on the parent dataset",
      )
      self.assertNotRegex(
          section,
          r"bigquery\.datasets\.get[^\n]*optional",
          f"{label} must not mark bigquery.datasets.get as optional",
      )
      self.assertIn(
          "google_bigquery_dataset_access",
          section,
          f"{label} must recommend google_bigquery_dataset_access for dataset grants",
      )
    self.assertNotIn("google_bigquery_dataset_iam_member", recipe_b)
    self.assertNotIn("google_bigquery_dataset_iam_member", recipe_d)
    recipe_c_norm = " ".join(recipe_c.split())
    self.assertIn("google_bigquery_dataset_access", recipe_c_norm)
    self.assertIn("bigquery.datasets.update", recipe_c_norm)
    self.assertIn("bigquery.tables.getData", recipe_c_norm)
    self.assertIn("bigquery.datasets.get", recipe_c_norm)
    self.assertIn("bigquery.datasets.setIamPolicy", recipe_c_norm)
    self.assertIn("default dataset acls", recipe_c_norm.lower())
    self.assertIn("fine-grained dataset acls", recipe_c_norm.lower())
    self.assertIn('bq show --dataset_view=ACL "${PROJECT}:${RAW_DATASET}"', recipe_c_norm)
    self.assertNotIn('bq show --dataset_view=ACL "${PROJECT}:${DATASET}"', recipe_c_norm)
    self.assertIn("bq update --update_mode=UPDATE_ACL", recipe_c_norm)
    self.assertIn("enable_fine_grained_dataset_acls_option", recipe_c_norm)
    self.assertIn("INFORMATION_SCHEMA.EFFECTIVE_PROJECT_OPTIONS", recipe_c_norm)
    self.assertIn("`${PROJECT}`.`region-${REGION}`.INFORMATION_SCHEMA.EFFECTIVE_PROJECT_OPTIONS", recipe_c_norm)
    self.assertNotIn("region-{REGION}", recipe_c_norm)
    self.assertIn("`STRING`", recipe_c_norm)
    self.assertIn("LOWER(option_value) = 'true'", recipe_c_norm)
    self.assertIn("`us-central1`", recipe_c_norm)
    self.assertIn("WHERE LOWER(option_name) LIKE '%acl%'", recipe_c_norm)
    self.assertIn("case-insensitively", recipe_c_norm)
    self.assertIn(
        "either no matching project- or organization-level option is set or the option name differs in your environment",
        recipe_c_norm,
    )
    self.assertIn("BigQuery Console", recipe_c_norm)
    self.assertIn('bq show --format=prettyjson "${PROJECT}:${RAW_DATASET}"', recipe_c_norm)
    self.assertNotIn('bq show --format=prettyjson "${PROJECT}:${DATASET}"', recipe_c_norm)
    recipe_c_lower = recipe_c_norm.lower()
    self.assertNotIn("an empty result means", recipe_c_lower)
    self.assertNotIn("typically default/legacy dataset acls", recipe_c_lower)
    self.assertNotIn("no explicit project-level override", recipe_c_lower)
    self.assertNotIn("formats as lowercase", recipe_c_lower)
    examples_full_norm = " ".join(text.split())
    examples_full_lower = examples_full_norm.lower()
    self.assertIn("`[@start - 1 DAY, @end + 1 DAY)`", recipe_c_norm)
    self.assertIn("within 24 hours of completion", recipe_c_norm)
    self.assertIn("with no intervening turn-start", recipe_c_norm)
    self.assertIn("lies outside `[@start - 1 DAY, @end + 1 DAY)`", recipe_c_norm)
    self.assertNotIn(
        "more than 24 hours after the original completion", examples_full_lower
    )
    self.assertNotIn("more than 24 hours apart", examples_full_lower)
    self.assertNotRegex(recipe_c_norm.lower(), r"bq update[^`\"')]*--dataset_view")
    self.assertIn(
        "https://cloud.google.com/bigquery/docs/authorized-views#required_permissions",
        recipe_c_norm,
    )
    self.assertRegex(
        recipe_c_norm.lower(),
        r"default dataset acls(?:(?!\.\s).)*`\{bigquery\.datasets\.get, bigquery\.datasets\.update\}`(?:(?!\.\s).)*on \*\*`agent_analytics_raw`\*\*.*"
        r"\*\*both\*\* initial authorized view registration and later `create or replace view` upgrades",
    )
    self.assertRegex(
        recipe_c_norm.lower(),
        r"fine-grained dataset acls(?:(?!\.\s).)*\*\*both\*\* initial authorized view registration "
        r"\*\*and\*\* later `create or replace view` upgrades of the 4 authorized rollup views "
        r"require `roles/bigquery\.dataviewer` \+ \*\*`bigquery\.datasets\.setiampolicy`\*\*"
        r"(?:(?!\.\s).)*on \*\*`agent_analytics_raw`\*\*(?:(?!\.\s).)*`roles/bigquery\.dataeditor`(?:(?!\.\s).)*on `agent_analytics_reporting`",
    )
    self.assertIn(
        "no extra `bigquery.datasets.update` grant on `agent_analytics_reporting` is needed",
        recipe_c_norm.lower(),
    )
    self.assertNotRegex(
        recipe_c_norm.lower(),
        r"requires only `roles/bigquery\.dataviewer`(?:(?!\.\s).)*on `agent_analytics_raw`",
    )
    self.assertNotRegex(
        recipe_c_norm.lower(),
        r"grant `roles/bigquery\.dataeditor` \+ minimal custom `\{bigquery\.datasets\.update\}`(?:(?!\.\s).)*on `agent_analytics_reporting`",
    )
    self.assertNotIn(
        "fine-grained dataset acls**: initial registration uses bigquery.datasets.get + bigquery.datasets.update",
        recipe_c_norm.lower(),
    )
    self.assertIn("roles/bigquery.dataOwner", recipe_c_norm)
    self.assertIn("roles/bigquery.dataViewer", recipe_c_norm)
    self.assertIn("roles/bigquery.dataEditor", recipe_c_norm)
    self.assertIn("before* Authorized View registration", recipe_c_norm)
    self.assertIn("cannot create or replace", recipe_c_norm)
    self.assertIn("4 authorized rollup views", recipe_c_norm)
    self.assertIn("agent_analytics_raw", recipe_c_norm)
    self.assertIn("agent_analytics_reporting", recipe_c_norm)
    self.assertIn("Do **not** use", recipe_a)
    self.assertIn("datasets.setIamPolicy", recipe_a)
    self.assertIn('bq show --format=prettyjson "${PROJECT}:${DATASET}"', recipe_a)
    self.assertIn('bq show --format=prettyjson "${PROJECT}:${DATASET}"', recipe_d)
    self.assertIn("set -euo pipefail", recipe_a)
    self.assertNotIn("| bq ", recipe_a)
    recipe_a_bash = "\n".join(re.findall(r"```bash\n([\s\S]*?)```", recipe_a))
    self.assertIn('if ! bq --project_id="${PROJECT}" show --dataset', recipe_a_bash)
    if os.name != "nt":
      subprocess.run(
          ["bash", "-n", "-"],
          input=recipe_a_bash,
          text=True,
          check=True,
      )
    self.assertRegex(
        recipe_a_bash,
        r"if\s+gcloud\s+iam\s+roles\s+describe\s+bqaaEventWriter\s+--project=\"\$\{PROJECT\}\"",
        "Recipe A must check whether bqaaEventWriter already exists before creating under set -e",
    )
    self.assertRegex(
        recipe_a_bash,
        r"gcloud\s+iam\s+roles\s+update\s+bqaaEventWriter[\s\S]*?--permissions=\"bigquery\.tables\.get,bigquery\.tables\.updateData\"[\s\S]*?--quiet",
        "Recipe A must update bqaaEventWriter cleanly on upgrade",
    )
    self.assertRegex(
        recipe_a_bash,
        r"if\s+gcloud\s+iam\s+roles\s+describe\s+bqaaDatasetMetadata\s+--project=\"\$\{PROJECT\}\"",
        "Recipe A must check whether bqaaDatasetMetadata already exists before creating under set -e",
    )
    self.assertRegex(
        recipe_a_bash,
        r"gcloud\s+iam\s+roles\s+update\s+bqaaDatasetMetadata[\s\S]*?--permissions=\"bigquery\.datasets\.get\"[\s\S]*?--quiet",
        "Recipe A must update bqaaDatasetMetadata cleanly on upgrade",
    )
    self.assertRegex(
        recipe_a_bash,
        r"gcloud\s+iam\s+roles\s+create\s+bqaaDatasetMetadata[\s\S]*?--permissions=\"bigquery\.datasets\.get\"",
        "Recipe A bash fence must define custom role granting bigquery.datasets.get",
    )
    self.assertIn("datasetView=METADATA", recipe_a)
    self.assertIn("datasetView=METADATA", recipe_d)
    plugin_readme = (_PLUGIN_ROOT / "README.md").read_text(encoding="utf-8")
    self.assertIn("bigquery.datasets.get", plugin_readme)
    self.assertIn("datasetView=METADATA", plugin_readme)
    looker_readme = (_PLUGIN_ROOT / "dashboards" / "looker_studio" / "README.md").read_text(
        encoding="utf-8"
    )
    self.assertNotIn(
        "; see [`examples/README.md`](../../examples/README.md) Recipe C).",
        looker_readme,
    )
    self.assertIn(
        "; see [`examples/README.md`](../../examples/README.md) Recipe C.",
        looker_readme,
    )
    recipe_b_bash = "\n".join(re.findall(r"```bash\n([\s\S]*?)```", recipe_b))
    self.assertRegex(
        recipe_b_bash,
        r"gcloud\s+iam\s+roles\s+create\s+bqaaSandboxWriter[\s\S]*?--permissions=\"[^\"]*bigquery\.datasets\.get[^\"]*\"",
        "Recipe B bash fence must include bigquery.datasets.get in bqaaSandboxWriter",
    )

  def test_dedup_view_end_to_end_hook_fallback_continuation_and_ranking(self) -> None:
    """Executes the checked-in SQL views end-to-end in SQLite on real row shapes."""
    # 1. Confirmed 1-call transcript + hook fallback pair:
    # - Without an explicit per-call correlation ID (call_index / step_index),
    #   both full and metadata_only modes MUST keep ambiguous rows (expected_len=2)
    #   so distinct continuation calls with identical short replies never drop.
    # - With matching call_index or step_index, both LLM_RESPONSE and LLM_ERROR
    #   pairs (including inline [REDACTED] and ...[TRUNCATED]) collapse cleanly to 1.
    # - A unique pair with matching valid (call_index, step_index) also collapses
    #   when the transcript flushes AFTER the hook (undated late-flush step),
    #   whereas a non-unique duplicate hook or invalid negative index does not.
    for privacy, hook_extra_attrs, t_ts, h_ts, expected_len in (
        ("full", {}, "2026-12-03T10:00:01.000000Z", "2026-12-03T10:00:02.000000Z", 2),
        ("metadata_only", {}, "2026-12-03T10:00:01.000000Z", "2026-12-03T10:00:02.000000Z", 2),
        ("full", {"call_index": 1}, "2026-12-03T10:00:01.000000Z", "2026-12-03T10:00:02.000000Z", 1),
        ("metadata_only", {"call_index": 1}, "2026-12-03T10:00:01.000000Z", "2026-12-03T10:00:02.000000Z", 1),
        ("full", {"step_index": 1}, "2026-12-03T10:00:01.000000Z", "2026-12-03T10:00:02.000000Z", 1),
        # Late-flushed undated transcript (timestamp AFTER hook) with unique
        # valid (call_index, step_index) collapses cleanly to 1.
        ("full", {"call_index": 0, "step_index": 1}, "2026-12-03T10:00:05.000000Z", "2026-12-03T10:00:02.000000Z", 1),
        ("metadata_only", {"call_index": 0, "step_index": 1}, "2026-12-03T10:00:05.000000Z", "2026-12-03T10:00:02.000000Z", 1),
        # Invalid negative call_index must NOT bypass the causal time check.
        ("full", {"call_index": -1, "step_index": 1}, "2026-12-03T10:00:05.000000Z", "2026-12-03T10:00:02.000000Z", 2),
    ):
      with self.subTest(case="confirmed_pair", privacy=privacy, hook_extra=hook_extra_attrs, t_ts=t_ts):
        t_attrs: dict[str, object] = {
            "step_type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "step_index": 1,
            "model": "gemini-2.5-pro",
            "agy_project": "proj-a",
            "usage_metadata": {
                "prompt_token_count": 40,
                "uncached_input_token_count": 40,
                "candidates_token_count": 15,
                "total_token_count": 55,
            },
        }
        if "call_index" in hook_extra_attrs:
          t_attrs["call_index"] = hook_extra_attrs["call_index"]
          t_attrs["call_index_inferred"] = False
        transcript_row = schema.make_row(
            event_type="LLM_RESPONSE",
            session_id=f"sess-pair-{privacy}-{sorted(hook_extra_attrs.items())}",
            invocation_id=f"sess-pair-{privacy}-{sorted(hook_extra_attrs.items())}:inv-1",
            user_id="dev@example.com",
            event_id=f"evt-t-{privacy}",
            timestamp=t_ts,
            privacy_mode=privacy,
            content={"content": "Applied fix.", "content_bytes": 12},
            attributes=t_attrs,
        )
        hook_row = schema.make_row(
            event_type="LLM_RESPONSE",
            session_id=f"sess-pair-{privacy}-{sorted(hook_extra_attrs.items())}",
            invocation_id=f"sess-pair-{privacy}-{sorted(hook_extra_attrs.items())}:inv-1",
            user_id="dev@example.com",
            event_id=f"evt-h-{privacy}",
            timestamp=h_ts,
            privacy_mode=privacy,
            content={"content": "Applied fix.", "content_bytes": 12},
            attributes={
                "source": "hook",
                "model": "gemini-2.5-pro",
                "agy_project": "proj-a",
                **hook_extra_attrs,
            },
        )
        res = _eval_views_in_sqlite([transcript_row, hook_row])
        by_evt = {r["event_id"]: r for r in res["dedup"]}
        self.assertEqual(len(res["dedup"]), expected_len)
        if expected_len == 1:
          self.assertEqual(set(by_evt), {f"evt-t-{privacy}"})
          self.assertEqual(by_evt[f"evt-t-{privacy}"]["is_hook_fallback"], 0)
        else:
          self.assertEqual(set(by_evt), {f"evt-t-{privacy}", f"evt-h-{privacy}"})
        self.assertEqual(by_evt[f"evt-t-{privacy}"]["total_token_count"], 55)
        self.assertEqual(len(res["by_model"]), 1)
        self.assertEqual(res["by_model"][0]["llm_calls"], expected_len)
        self.assertEqual(res["by_model"][0]["total_token_count"], 55)

    # 1b. LLM_ERROR transcript rows + inline [REDACTED] / ...[TRUNCATED] pairs
    # collapse cleanly to 1 ONLY when sharing call_index or step_index, and stay
    # 2 distinct rows when there is no shared per-call identifier.
    for case_name, t_evt, content_txt, hook_id_attrs, exp_len in (
        ("llm_error_call_index", "LLM_ERROR", "", {"call_index": 1}, 1),
        ("llm_error_step_index", "LLM_ERROR", "", {"step_index": 1}, 1),
        ("llm_error_no_shared_id", "LLM_ERROR", "", {}, 2),
        ("redacted_call_index", "LLM_RESPONSE", "Token [REDACTED] ok", {"call_index": 1}, 1),
        ("truncated_step_index", "LLM_RESPONSE", "Long output...[TRUNCATED]", {"step_index": 1}, 1),
    ):
      with self.subTest(case=case_name):
        t_attrs = {
            "step_type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "step_index": 1,
            "model": "gemini-2.5-pro",
            "agy_project": "proj-1b",
            "usage_metadata": {
                "prompt_token_count": 40,
                "uncached_input_token_count": 40,
                "candidates_token_count": 15,
                "total_token_count": 55,
            },
        }
        if "call_index" in hook_id_attrs:
          t_attrs["call_index"] = hook_id_attrs["call_index"]
          t_attrs["call_index_inferred"] = False
        t_row = schema.make_row(
            event_type=t_evt,
            session_id=f"sess-1b-{case_name}",
            invocation_id=f"sess-1b-{case_name}:inv-1",
            user_id="dev@example.com",
            event_id=f"evt-1b-t-{case_name}",
            timestamp="2026-12-03T10:02:01.000000Z",
            content={"content": content_txt, "content_bytes": len(content_txt.encode("utf-8"))},
            attributes=t_attrs,
            status="ERROR" if t_evt == "LLM_ERROR" else "OK",
            error_message="API limit" if t_evt == "LLM_ERROR" else None,
        )
        h_row = schema.make_row(
            event_type="LLM_RESPONSE",
            session_id=f"sess-1b-{case_name}",
            invocation_id=f"sess-1b-{case_name}:inv-1",
            user_id="dev@example.com",
            event_id=f"evt-1b-h-{case_name}",
            timestamp="2026-12-03T10:02:02.000000Z",
            content={"content": content_txt or "Partial fallback.", "content_bytes": len((content_txt or "Partial fallback.").encode("utf-8"))},
            attributes={
                "source": "hook",
                "model": "gemini-2.5-pro",
                "agy_project": "proj-1b",
                **hook_id_attrs,
            },
        )
        res_1b = _eval_views_in_sqlite([t_row, h_row])
        self.assertEqual(len(res_1b["dedup"]), exp_len)
        self.assertEqual(res_1b["dedup"][0]["event_id"], f"evt-1b-t-{case_name}")
        if t_evt == "LLM_ERROR":
          self.assertEqual(res_1b["by_model"][0]["llm_errors"], 1)
          self.assertEqual(res_1b["by_model"][0]["llm_calls"], 0 if exp_len == 1 else 1)
        else:
          self.assertEqual(res_1b["by_model"][0]["llm_calls"], exp_len)

    # 2. Real 2-call continuation turn driven through hook_entrypoint.handle_hook:
    # Call 1 has a transcript PLANNER_RESPONSE, Call 2 (same invocation_id) has
    # only a PostInvocation hook fallback. Both LLM calls must survive!
    tfile = self.root / "cont_turn.jsonl"
    conv_id = "conv-cont-e2e"
    captured: list[dict] = []
    env = {
        **self.base_env,
        "BQAA_TRACE_ENABLED": "true",
        "BQAA_PROJECT_ID": "example-gcp-project",
        "BQAA_DATASET": "agent_analytics",
        "BQAA_STATE_DIR": str(self.root / "hook_state"),
        "BQAA_SPOOL_DIR": str(self.root / "hook_spool"),
        "BQAA_DRY_RUN": "1",
        "BQAA_NO_SPAWN_DRAINER": "1",
        "BQAA_PRIVACY_MODE": "full",
    }
    base = {
        "conversationId": conv_id,
        "workspacePaths": [str(self.root)],
        "transcriptPath": str(tfile),
    }
    tfile.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-03T10:05:00Z",
            "content": "Run tests",
        })
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {**base, "invocationNum": 0, "initialNumSteps": 1, "lastUserInput": "Run tests"},
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    with open(tfile, "a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 1,
              "source": "MODEL",
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "created_at": "2026-12-03T10:05:01Z",
              "model": "gemini-2.5-pro",
              "input_tokens": 40,
              "output_tokens": 15,
              "content": "Running pytest.",
              "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest"}}],
          })
          + "\n"
      )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {**base, "invocationNum": 0, "initialNumSteps": 1, "modelOutput": "Running pytest."},
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {**base, "invocationNum": 1, "initialNumSteps": 2, "lastUserInput": "Run tests"},
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    # Call 2 transcript step never flushes before PostInvocation; hook emits fallback.
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            **base,
            "invocationNum": 1,
            "initialNumSteps": 2,
            "modelName": "gemini-2.5-pro",
            "modelOutput": "All tests pass.",
        },
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {**base, "executionNum": 1, "terminationReason": "COMPLETED", "fullyIdle": True},
        env=env,
        enqueue_fn=lambda _c, r: captured.extend(r),
    )

    e2e_res = _eval_views_in_sqlite(captured)
    for row in e2e_res["dedup"]:
      if row["event_type"] != "LLM_RESPONSE":
        self.assertEqual(
            row["is_hook_fallback"],
            0,
            f"Non-LLM row {row['event_type']} must have is_hook_fallback=0",
        )
    e2e_llms = [r for r in e2e_res["dedup"] if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(e2e_llms), 2)
    self.assertEqual([r["is_hook_fallback"] for r in e2e_llms], [0, 1])
    self.assertTrue(e2e_res["by_model"])
    self.assertEqual({r["model"] for r in e2e_res["by_model"]}, {"gemini-2.5-pro"})
    self.assertEqual(sum(r["llm_calls"] for r in e2e_res["by_model"]), 2)
    self.assertEqual(sum(r["total_token_count"] for r in e2e_res["by_model"]), 55)

    # 2b. Real 2-call continuation turn in metadata_only mode with two distinct
    # 15-byte replies ("Running pytest." and "All tests pass.") driven through
    # hook_entrypoint.handle_hook: equal byte counts MUST NOT collapse Call 2!
    tfile_meta = self.root / "cont_turn_meta.jsonl"
    conv_meta = "conv-cont-meta-15b"
    captured_meta: list[dict] = []
    env_meta = {
        **env,
        "BQAA_STATE_DIR": str(self.root / "hook_state_meta"),
        "BQAA_SPOOL_DIR": str(self.root / "hook_spool_meta"),
        "BQAA_PRIVACY_MODE": "metadata_only",
    }
    base_meta = {
        "conversationId": conv_meta,
        "workspacePaths": [str(self.root)],
        "transcriptPath": str(tfile_meta),
    }
    tfile_meta.write_text(
        json.dumps({
            "step_index": 0,
            "source": "USER_EXPLICIT",
            "type": "USER_INPUT",
            "status": "DONE",
            "created_at": "2026-12-03T10:06:00Z",
            "content": "Run tests",
        })
        + "\n",
        encoding="utf-8",
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {**base_meta, "invocationNum": 0, "initialNumSteps": 1, "lastUserInput": "Run tests"},
        env=env_meta,
        enqueue_fn=lambda _c, r: captured_meta.extend(r),
    )
    with open(tfile_meta, "a", encoding="utf-8") as fh:
      fh.write(
          json.dumps({
              "step_index": 1,
              "source": "MODEL",
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "created_at": "2026-12-03T10:06:01Z",
              "model": "gemini-2.5-pro",
              "input_tokens": 40,
              "output_tokens": 15,
              "content": "Running pytest.",
              "tool_calls": [{"name": "run_command", "args": {"CommandLine": "pytest"}}],
          })
          + "\n"
      )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {**base_meta, "invocationNum": 0, "initialNumSteps": 1, "modelOutput": "Running pytest."},
        env=env_meta,
        enqueue_fn=lambda _c, r: captured_meta.extend(r),
    )
    hook_entrypoint.handle_hook(
        "PreInvocation",
        {**base_meta, "invocationNum": 1, "initialNumSteps": 2, "lastUserInput": "Run tests"},
        env=env_meta,
        enqueue_fn=lambda _c, r: captured_meta.extend(r),
    )
    hook_entrypoint.handle_hook(
        "PostInvocation",
        {
            **base_meta,
            "invocationNum": 1,
            "initialNumSteps": 2,
            "modelName": "gemini-2.5-pro",
            "modelOutput": "All tests pass.",
        },
        env=env_meta,
        enqueue_fn=lambda _c, r: captured_meta.extend(r),
    )
    hook_entrypoint.handle_hook(
        "Stop",
        {**base_meta, "executionNum": 1, "terminationReason": "COMPLETED", "fullyIdle": True},
        env=env_meta,
        enqueue_fn=lambda _c, r: captured_meta.extend(r),
    )
    meta_res = _eval_views_in_sqlite(captured_meta)
    meta_llms = [r for r in meta_res["dedup"] if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(meta_llms), 2)
    self.assertEqual([r["is_hook_fallback"] for r in meta_llms], [0, 1])
    self.assertEqual(sum(r["llm_calls"] for r in meta_res["by_model"]), 2)
    self.assertEqual(sum(r["llm_calls"] for r in meta_res["by_user"]), 2)
    self.assertEqual(sum(r["total_token_count"] for r in meta_res["by_model"]), 55)

    # 2c. Identical placeholder/redacted/truncated strings (and _metadata_only=true)
    # in different calls must NOT collapse without a per-call correlation ID.
    placeholder_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-ph",
            invocation_id="sess-ph:inv-1",
            event_id="evt-ph-t1",
            timestamp="2026-12-03T10:10:01.000000Z",
            content={"content": "[content omitted (15 bytes)]", "content_bytes": 15},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "model": "gemini-2.5-pro",
                "usage_metadata": {"total_token_count": 30, "uncached_input_token_count": 20, "candidates_token_count": 10},
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-ph",
            invocation_id="sess-ph:inv-1",
            event_id="evt-ph-h2",
            timestamp="2026-12-03T10:10:05.000000Z",
            content={"content": "[content omitted (15 bytes)]", "content_bytes": 15},
            attributes={"source": "hook", "model": "gemini-2.5-pro"},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-red",
            invocation_id="sess-red:inv-1",
            event_id="evt-red-t1",
            timestamp="2026-12-03T10:11:01.000000Z",
            content={"content": "[REDACTED:api-key]", "content_bytes": 18},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "model": "gemini-2.5-pro",
                "usage_metadata": {"total_token_count": 30, "uncached_input_token_count": 20, "candidates_token_count": 10},
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-red",
            invocation_id="sess-red:inv-1",
            event_id="evt-red-h2",
            timestamp="2026-12-03T10:11:05.000000Z",
            content={"content": "[REDACTED:api-key]", "content_bytes": 18},
            attributes={"source": "hook", "model": "gemini-2.5-pro"},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-mflag",
            invocation_id="sess-mflag:inv-1",
            event_id="evt-mf-t1",
            timestamp="2026-12-03T10:12:01.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "_metadata_only": True,
                "model": "gemini-2.5-pro",
                "usage_metadata": {"total_token_count": 30, "uncached_input_token_count": 20, "candidates_token_count": 10},
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-mflag",
            invocation_id="sess-mflag:inv-1",
            event_id="evt-mf-h2",
            timestamp="2026-12-03T10:12:05.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={"source": "hook", "_metadata_only": True, "model": "gemini-2.5-pro"},
        ),
    ]
    ph_ids = [r["event_id"] for r in _eval_views_in_sqlite(placeholder_rows)["dedup"]]
    self.assertEqual(
        ph_ids,
        ["evt-ph-t1", "evt-ph-h2", "evt-red-t1", "evt-red-h2", "evt-mf-t1", "evt-mf-h2"],
    )

    # 3. 1-to-1 pairing with explicit call_index + identical-reply continuation
    # safety + thinking-only mismatch:
    # Call 1 has transcript + duplicate hook fallback sharing call_index=1;
    # Call 2 has standalone hook fallback with identical "Done." text (no shared
    # per-call ID); Call 3 has thinking-only fallback vs empty tool-call
    # transcript without thinking.
    pair_plus_cont_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-pair-plus",
            invocation_id="sess-pair-plus:inv-1",
            event_id="evt-t1",
            timestamp="2026-12-03T11:00:01.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "call_index": 1,
                "call_index_inferred": False,
                "model": "gemini-2.5-pro",
                "usage_metadata": {"total_token_count": 30, "uncached_input_token_count": 20, "candidates_token_count": 10},
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-pair-plus",
            invocation_id="sess-pair-plus:inv-1",
            event_id="evt-h1-dup",
            timestamp="2026-12-03T11:00:01.200000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={"source": "hook", "model": "gemini-2.5-pro", "call_index": 1},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-pair-plus",
            invocation_id="sess-pair-plus:inv-1",
            event_id="evt-h2-cont",
            timestamp="2026-12-03T11:00:05.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={"source": "hook", "model": "gemini-2.5-pro"},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-think",
            invocation_id="sess-think:inv-1",
            event_id="evt-think-t1",
            timestamp="2026-12-03T11:01:00.000000Z",
            content={"content": "", "content_bytes": 0, "tool_calls": [{"name": "read_file"}]},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "model": "gemini-2.5-pro",
                "usage_metadata": {"total_token_count": 20, "uncached_input_token_count": 15, "candidates_token_count": 5},
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-think",
            invocation_id="sess-think:inv-1",
            event_id="evt-think-h2",
            timestamp="2026-12-03T11:01:03.000000Z",
            content={"content": "", "content_bytes": 0, "thinking": "Plan next.", "thinking_bytes": 10},
            attributes={"source": "hook", "model": "gemini-2.5-pro"},
        ),
    ]
    pair_plus_res = _eval_views_in_sqlite(pair_plus_cont_rows)
    kept_ids = [r["event_id"] for r in pair_plus_res["dedup"]]
    self.assertEqual(
        kept_ids,
        ["evt-t1", "evt-h2-cont", "evt-think-t1", "evt-think-h2"],
    )

    # 3b. Explicit regression: two calls in the SAME turn with IDENTICAL reply
    # text ("Done.") where Call 1 is transcript-backed and Call 2 is fallback-only
    # (no shared call_index/step_index) -> BOTH survive (llm_calls == 2), right
    # next to the true late-duplicate case (matching call_index -> collapses to 1).
    same_reply_two_calls = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-identical-2call",
            invocation_id="sess-identical-2call:inv-1",
            event_id="evt-id2-t1",
            timestamp="2026-12-03T11:10:01.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "model": "gemini-2.5-pro",
                "usage_metadata": {"total_token_count": 30, "uncached_input_token_count": 20, "candidates_token_count": 10},
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-identical-2call",
            invocation_id="sess-identical-2call:inv-1",
            event_id="evt-id2-h2",
            timestamp="2026-12-03T11:10:05.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={"source": "hook", "model": "gemini-2.5-pro"},
        ),
    ]
    same_reply_res = _eval_views_in_sqlite(same_reply_two_calls)
    self.assertEqual([r["event_id"] for r in same_reply_res["dedup"]], ["evt-id2-t1", "evt-id2-h2"])
    self.assertEqual(same_reply_res["by_model"][0]["llm_calls"], 2)

    late_dup_same_call_id = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-late-dup",
            invocation_id="sess-late-dup:inv-1",
            event_id="evt-ld-t1",
            timestamp="2026-12-03T11:11:01.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "call_index": 1,
                "call_index_inferred": False,
                "model": "gemini-2.5-pro",
                "usage_metadata": {"total_token_count": 30, "uncached_input_token_count": 20, "candidates_token_count": 10},
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-late-dup",
            invocation_id="sess-late-dup:inv-1",
            event_id="evt-ld-h1",
            timestamp="2026-12-03T11:11:02.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={"source": "hook", "model": "gemini-2.5-pro", "call_index": 1},
        ),
    ]
    late_dup_res = _eval_views_in_sqlite(late_dup_same_call_id)
    self.assertEqual([r["event_id"] for r in late_dup_res["dedup"]], ["evt-ld-t1"])
    self.assertEqual(late_dup_res["by_model"][0]["llm_calls"], 1)

    # 4. Model-less standalone fallback: survives dedup with is_hook_fallback=1,
    # excluded from v_antigravity_daily_usage_by_model (no '(unknown)' spend),
    # while still counted in v_antigravity_daily_usage_by_user.
    standalone_hook = schema.make_row(
        event_type="LLM_RESPONSE",
        session_id="sess-modelless",
        invocation_id="sess-modelless:inv-1",
        user_id="dev@example.com",
        event_id="evt-modelless-h",
        timestamp="2026-12-03T12:00:00.000000Z",
        content={"content": "Fallback only.", "content_bytes": 14},
        attributes={"source": "hook", "agy_project": "proj-b"},
    )
    standalone_res = _eval_views_in_sqlite([standalone_hook])
    self.assertEqual(len(standalone_res["dedup"]), 1)
    self.assertEqual(standalone_res["dedup"][0]["is_hook_fallback"], 1)
    self.assertIsNone(standalone_res["dedup"][0]["model"])
    self.assertEqual(standalone_res["by_model"], [])
    self.assertEqual(len(standalone_res["by_user"]), 1)
    self.assertEqual(standalone_res["by_user"][0]["llm_calls"], 1)

    # 4b. Zero-usage model-less transcript PLANNER_RESPONSE, imported
    # LLM_RESPONSE, hook+step_type LLM_RESPONSE, and non-LLM hook rows must all
    # keep is_hook_fallback=0 and stay visible in by_model as '(unknown)'.
    non_fallback_rows = [
        schema.make_row(
            event_type="USER_MESSAGE_RECEIVED",
            session_id="sess-non-fb",
            invocation_id="sess-non-fb:inv-1",
            user_id="dev@example.com",
            event_id="evt-hook-user",
            timestamp="2026-12-03T12:10:00.000000Z",
            content={"text_summary": "hi"},
            attributes={"source": "hook", "invocation_num": 0, "agy_project": "proj-c"},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-non-fb",
            invocation_id="sess-non-fb:inv-1",
            user_id="dev@example.com",
            event_id="evt-t-zero-modelless",
            timestamp="2026-12-03T12:10:01.000000Z",
            content={"content": "Unmetered.", "content_bytes": 10},
            attributes={"step_type": "PLANNER_RESPONSE", "source": "MODEL", "step_index": 1, "agy_project": "proj-c"},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-non-fb-import",
            invocation_id="sess-non-fb-import:inv-1",
            user_id="dev@example.com",
            event_id="evt-import-zero-modelless",
            timestamp="2026-12-03T12:11:00.000000Z",
            content={"content": "Imported.", "content_bytes": 9},
            attributes={"source": "import", "agy_project": "proj-c"},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-non-fb-steptype",
            invocation_id="sess-non-fb-steptype:inv-1",
            user_id="dev@example.com",
            event_id="evt-hook-steptype",
            timestamp="2026-12-03T12:12:00.000000Z",
            content={"content": "With step_type.", "content_bytes": 15},
            attributes={"source": "hook", "step_type": "PLANNER_RESPONSE", "agy_project": "proj-c"},
        ),
    ]
    non_fb_res = _eval_views_in_sqlite(non_fallback_rows)
    self.assertEqual([r["is_hook_fallback"] for r in non_fb_res["dedup"]], [0, 0, 0, 0])
    self.assertEqual(len(non_fb_res["by_model"]), 1)
    self.assertEqual(non_fb_res["by_model"][0]["model"], "(unknown)")
    self.assertEqual(non_fb_res["by_model"][0]["llm_calls"], 3)

    # 4c. Causal + mutual ordinal rank-pairing across adversarial multi-call
    # topologies with shared call_index/step_index (multi-second streaming,
    # metadata_only forward continuation, same-second reversed event_id vs
    # step_index, 3-call turns, time_diff_us ahead of exec_rank, and
    # execution_id mismatches).
    def _mk_t(
        eid: str,
        ts: str,
        step: int,
        txt: str = "Done.",
        privacy: str = "full",
        exec_id: str | None = None,
        call_index: int | None = None,
        model: str | None = "gemini-2.5-pro",
    ) -> dict[str, object]:
      attrs: dict[str, object] = {
          "step_type": "PLANNER_RESPONSE",
          "source": "MODEL",
          "step_index": step,
          "usage_metadata": {
              "total_token_count": 30,
              "uncached_input_token_count": 20,
              "candidates_token_count": 10,
          },
      }
      if model is not None:
        attrs["model"] = model
      if call_index is not None:
        attrs["call_index"] = call_index
        attrs["call_index_inferred"] = False
      if exec_id is not None:
        attrs["execution_id"] = exec_id
      return schema.make_row(
          event_type="LLM_RESPONSE",
          session_id="s-topo",
          invocation_id="s-topo:inv-1",
          event_id=eid,
          timestamp=ts,
          privacy_mode=privacy,
          content={"content": txt, "content_bytes": len(txt.encode("utf-8"))},
          attributes=attrs,
      )

    def _mk_h(
        eid: str,
        ts: str,
        txt: str = "Done.",
        privacy: str = "full",
        exec_id: str | None = None,
        call_index: int | None = None,
        step_index: int | None = None,
        model: str | None = "gemini-2.5-pro",
    ) -> dict[str, object]:
      attrs: dict[str, object] = {"source": "hook"}
      if model is not None:
        attrs["model"] = model
      if call_index is not None:
        attrs["call_index"] = call_index
      if step_index is not None:
        attrs["step_index"] = step_index
      if exec_id is not None:
        attrs["execution_id"] = exec_id
      return schema.make_row(
          event_type="LLM_RESPONSE",
          session_id="s-topo",
          invocation_id="s-topo:inv-1",
          event_id=eid,
          timestamp=ts,
          privacy_mode=privacy,
          content={"content": txt, "content_bytes": len(txt.encode("utf-8"))},
          attributes=attrs,
      )

    topo_cases: dict[str, tuple[list[dict[str, object]], list[str]]] = {
        "S1_5s_stream_2_pairs": (
            [
                _mk_t("t1", "2026-12-03T10:00:00.0Z", 1, call_index=1),
                _mk_h("h1", "2026-12-03T10:00:05.1Z", call_index=1),
                _mk_t("t2", "2026-12-03T10:00:05.3Z", 2, call_index=2),
                _mk_h("h2", "2026-12-03T10:00:06.1Z", call_index=2),
            ],
            ["t1", "t2"],
        ),
        "S2b_call1_missing_T_call2_flushed_metadata_only": (
            [
                _mk_h("h1", "2026-12-03T10:00:05.1Z", "Checked git.", "metadata_only"),
                _mk_t("t2", "2026-12-03T10:00:05.3Z", 2, "Tests green.", "metadata_only"),
            ],
            ["h1", "t2"],
        ),
        "S2b_call1_missing_T_call2_flushed_causal_same_call_id": (
            [
                _mk_h("h1", "2026-12-03T10:00:05.1Z", "Done.", "full", call_index=1),
                _mk_t("t2", "2026-12-03T10:00:05.3Z", 2, "Done.", "full", call_index=1),
            ],
            ["h1", "t2"],
        ),
        "Same_second_2_pairs_even_if_eid_reversed": (
            [
                _mk_t("z_t1", "2026-12-03T10:05:01Z", 1),
                _mk_t("a_t2", "2026-12-03T10:05:01Z", 2),
                _mk_h("h1", "2026-12-03T10:05:01.2Z", step_index=1),
                _mk_h("h2", "2026-12-03T10:05:01.8Z", step_index=2),
            ],
            ["a_t2", "z_t1"],
        ),
        "Same_second_shared_call_id_2_pairs": (
            [
                _mk_t("t1", "2026-12-03T10:05:01.0Z", 1, call_index=1),
                _mk_t("t2", "2026-12-03T10:05:01.1Z", 2, call_index=1),
                _mk_h("h1", "2026-12-03T10:05:01.2Z", call_index=1),
                _mk_h("h2", "2026-12-03T10:05:01.8Z", call_index=1),
            ],
            ["t1", "t2"],
        ),
        "Shared_call_id_time_diff_before_exec_rank": (
            [
                _mk_t("t1", "2026-12-03T10:00:00.0Z", 1, exec_id="exec-1", call_index=1, model="gemini-2.5-pro"),
                _mk_t("t2", "2026-12-03T10:00:01.0Z", 2, exec_id=None, call_index=1, model=None),
                _mk_h("h1", "2026-12-03T10:00:02.0Z", exec_id="exec-1", call_index=1, model="gemini-2.5-pro"),
                _mk_h("h2", "2026-12-03T10:00:03.0Z", exec_id=None, call_index=1, model=None),
            ],
            ["t1", "t2"],
        ),
        "1_T_2_H_continuation": (
            [
                _mk_t("t1", "2026-12-03T11:00:01.0Z", 1, call_index=1),
                _mk_h("h1", "2026-12-03T11:00:01.2Z", call_index=1),
                _mk_h("h2_cont", "2026-12-03T11:00:05.0Z"),
            ],
            ["t1", "h2_cont"],
        ),
        "2_T_1_H_second_call_fallback": (
            [
                _mk_t("t1", "2026-12-03T11:00:01.0Z", 1, call_index=1),
                _mk_t("t2", "2026-12-03T11:00:05.0Z", 2, call_index=2),
                _mk_h("h2", "2026-12-03T11:00:05.2Z", call_index=2),
            ],
            ["t1", "t2"],
        ),
        "Same_second_2_T_1_H": (
            [
                _mk_t("t1", "2026-12-03T10:05:01Z", 1),
                _mk_t("t2", "2026-12-03T10:05:01Z", 2),
                _mk_h("h1", "2026-12-03T10:05:01.2Z", step_index=1),
            ],
            ["t1", "t2"],
        ),
        "3_calls_middle_flushed_cleanly": (
            [
                _mk_t("t1", "2026-12-03T10:00:00.0Z", 1, call_index=1),
                _mk_h("h1", "2026-12-03T10:00:01.0Z", call_index=1),
                _mk_t("t2", "2026-12-03T10:00:02.0Z", 2, call_index=2),
                _mk_t("t3", "2026-12-03T10:00:04.0Z", 3, call_index=3),
                _mk_h("h3", "2026-12-03T10:00:04.2Z", call_index=3),
            ],
            ["t1", "t2", "t3"],
        ),
        "3_calls_middle_standalone_hook": (
            [
                _mk_t("t1", "2026-12-03T10:00:00.0Z", 1, call_index=1),
                _mk_h("h1", "2026-12-03T10:00:00.2Z", call_index=1),
                _mk_h("h2_standalone", "2026-12-03T10:00:02.0Z"),
                _mk_t("t3", "2026-12-03T10:00:04.0Z", 3, call_index=3),
                _mk_h("h3", "2026-12-03T10:00:04.2Z", call_index=3),
            ],
            ["t1", "h2_standalone", "t3"],
        ),
        "Execution_id_mismatch_stays_unpaired": (
            [
                _mk_t("t1", "2026-12-03T10:00:01.0Z", 1, exec_id="exec-1", call_index=1),
                _mk_h("h2", "2026-12-03T10:00:01.2Z", exec_id="exec-2", call_index=1),
            ],
            ["t1", "h2"],
        ),
        "Counterexample_B": (
            [
                _mk_t("t1", "2026-12-03T10:00:00.0Z", 1, exec_id="exec-A", call_index=1, model=None),
                _mk_t("t2", "2026-12-03T10:00:01.0Z", 2, exec_id="exec-B", call_index=1, model=None),
                _mk_h("h2", "2026-12-03T10:00:02.0Z", exec_id=None, call_index=1, model=None),
                _mk_h("h1", "2026-12-03T10:00:03.0Z", exec_id="exec-A", call_index=1, model=None),
            ],
            ["t1", "t2"],
        ),
        "Counterexample_B_same_model": (
            [
                _mk_t("t2", "2026-12-03T10:00:00.0Z", 2, exec_id="exec-B", call_index=1, model="gemini-2.5-pro"),
                _mk_t("t1", "2026-12-03T10:00:01.0Z", 1, exec_id="exec-A", call_index=1, model="gemini-2.5-pro"),
                _mk_h("h2", "2026-12-03T10:00:02.0Z", exec_id=None, call_index=1, model="gemini-2.5-pro"),
                _mk_h("h1", "2026-12-03T10:00:03.0Z", exec_id="exec-A", call_index=1, model="gemini-2.5-pro"),
            ],
            ["t2", "t1"],
        ),
        "Counterexample_A": (
            [
                _mk_t("t2", "2026-12-03T10:00:00.0Z", 1, exec_id=None, call_index=1, model=None),
                _mk_t("t1", "2026-12-03T10:00:00.0Z", 2, exec_id="exec-1", call_index=1, model=None),
                _mk_h("h1", "2026-12-03T10:00:02.0Z", exec_id="exec-1", call_index=1, model=None),
                _mk_h("h2", "2026-12-03T10:00:02.0Z", exec_id=None, call_index=1, model=None),
            ],
            ["t1", "t2"],
        ),
        "Asymmetric_3_edge_NULL_exec_path": (
            [
                _mk_t("t1", "2026-12-03T10:00:00.0Z", 1, exec_id="exec-1", call_index=1, model=None),
                _mk_t("t2", "2026-12-03T10:00:01.0Z", 2, exec_id=None, call_index=1, model=None),
                _mk_h("h1", "2026-12-03T10:00:02.0Z", exec_id="exec-1", call_index=1, model=None),
                _mk_h("h2", "2026-12-03T10:00:03.0Z", exec_id="exec-2", call_index=1, model=None),
            ],
            ["t1", "t2"],
        ),
        "Asymmetric_3_edge_NULL_model_path": (
            [
                _mk_t("t1", "2026-12-03T10:00:00.0Z", 1, call_index=1, model="gemini-2.5-pro"),
                _mk_t("t2", "2026-12-03T10:00:01.0Z", 2, call_index=1, model=None),
                _mk_h("h1", "2026-12-03T10:00:02.0Z", call_index=1, model="gemini-2.5-pro"),
                _mk_h("h2", "2026-12-03T10:00:03.0Z", call_index=1, model="gemini-2.5-flash"),
            ],
            ["t1", "t2"],
        ),
        "Mixed_step_index_same_second_null_model": (
            [
                _mk_t("t1", "2026-12-03T10:05:01Z", 1, call_index=1, model=None),
                _mk_t("t2", "2026-12-03T10:05:01Z", 2, call_index=1, model=None),
                _mk_h("h1", "2026-12-03T10:05:01.2Z", call_index=1, step_index=1, model=None),
                _mk_h("h2", "2026-12-03T10:05:01.8Z", call_index=1, step_index=None, model=None),
            ],
            ["t1", "t2"],
        ),
        "Mixed_step_index_same_second_same_model": (
            [
                _mk_t("t1", "2026-12-03T10:05:01Z", 1, call_index=1, model="gemini-2.5-pro"),
                _mk_t("t2", "2026-12-03T10:05:01Z", 2, call_index=1, model="gemini-2.5-pro"),
                _mk_h("h2", "2026-12-03T10:05:01.2Z", call_index=1, step_index=None, model="gemini-2.5-pro"),
                _mk_h("h1", "2026-12-03T10:05:01.8Z", call_index=1, step_index=1, model="gemini-2.5-pro"),
            ],
            ["t1", "t2"],
        ),
        "CE5_model": (
            [
                _mk_t("t1", "2026-12-03T10:00:00.0Z", 1, call_index=1, model="gemini-2.5-pro"),
                _mk_h("h1", "2026-12-03T10:00:01.0Z", call_index=1, model=None),
                _mk_t("t2", "2026-12-03T10:00:02.0Z", 2, call_index=1, model=None),
                _mk_h("h2", "2026-12-03T10:00:03.0Z", call_index=1, model="gemini-2.5-pro"),
            ],
            ["t1", "t2"],
        ),
        "CE1": (
            [
                _mk_t("t1", "2026-12-03T10:00:01.0Z", 1, exec_id="exec-1", call_index=1, model="gemini-2.5-pro"),
                _mk_t("t2", "2026-12-03T10:00:01.1Z", 2, exec_id=None, call_index=1, model="gemini-2.5-pro"),
                _mk_h("h1", "2026-12-03T10:00:01.2Z", exec_id=None, call_index=1, model="gemini-2.5-pro"),
                _mk_h("h2", "2026-12-03T10:00:01.8Z", exec_id="exec-2", call_index=1, model="gemini-2.5-pro"),
            ],
            ["t1", "t2"],
        ),
        "CE3_pass2_residual_deg1": (
            [
                _mk_t("t2", "2026-12-03T10:00:00.0Z", 2, exec_id=None, call_index=1, model="gemini-2.5-flash"),
                _mk_t("t1", "2026-12-03T10:00:01.0Z", 1, exec_id="exec-1", call_index=1, model=None),
                _mk_h("h1", "2026-12-03T10:00:01.2Z", exec_id="exec-1", call_index=1, model=None),
                _mk_t("t3", "2026-12-03T10:00:02.0Z", 3, exec_id=None, call_index=1, model=None),
                _mk_h("h2", "2026-12-03T10:00:02.5Z", exec_id=None, call_index=1, model=None),
                _mk_h("h3", "2026-12-03T10:00:03.5Z", exec_id=None, call_index=1, model="gemini-2.5-pro"),
            ],
            ["t2", "t1", "t3"],
        ),
    }
    for topo_name, (topo_rows, expected_ids) in topo_cases.items():
      with self.subTest(topology=topo_name):
        got_ids = [r["event_id"] for r in _eval_views_in_sqlite(topo_rows)["dedup"]]
        self.assertEqual(got_ids, expected_ids)

    # 4d. Cross-invocation, cross-session (same invocation_id + call_index),
    # empty-invocation_id, and empty-session_id rows with identical
    # model/content/call_index MUST NOT pair or collapse.
    cross_inv_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-cross-inv",
            invocation_id="sess-cross-inv:inv-1",
            event_id="evt-ci-t1",
            timestamp="2026-12-03T10:20:01.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "call_index": 1,
                "call_index_inferred": False,
                "model": "gemini-2.5-pro",
                "usage_metadata": {"total_token_count": 30, "uncached_input_token_count": 20, "candidates_token_count": 10},
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-cross-inv",
            invocation_id="sess-cross-inv:inv-2",
            event_id="evt-ci-h2",
            timestamp="2026-12-03T10:20:05.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={"source": "hook", "model": "gemini-2.5-pro", "call_index": 1},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-empty-inv",
            invocation_id="",
            event_id="evt-ei-t1",
            timestamp="2026-12-03T10:21:01.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "call_index": 1,
                "call_index_inferred": False,
                "model": "gemini-2.5-pro",
                "usage_metadata": {"total_token_count": 30, "uncached_input_token_count": 20, "candidates_token_count": 10},
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-empty-inv",
            invocation_id="",
            event_id="evt-ei-h2",
            timestamp="2026-12-03T10:21:05.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={"source": "hook", "model": "gemini-2.5-pro", "call_index": 1},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-cross-a",
            invocation_id="shared-inv-1",
            event_id="evt-cs-t1",
            timestamp="2026-12-03T10:22:01.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "call_index": 1,
                "call_index_inferred": False,
                "model": "gemini-2.5-pro",
                "usage_metadata": {"total_token_count": 30, "uncached_input_token_count": 20, "candidates_token_count": 10},
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-cross-b",
            invocation_id="shared-inv-1",
            event_id="evt-cs-h2",
            timestamp="2026-12-03T10:22:05.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={"source": "hook", "model": "gemini-2.5-pro", "call_index": 1},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="",
            invocation_id="shared-inv-empty-sess",
            event_id="evt-es-t1",
            timestamp="2026-12-03T10:23:01.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "call_index": 1,
                "call_index_inferred": False,
                "model": "gemini-2.5-pro",
                "usage_metadata": {"total_token_count": 30, "uncached_input_token_count": 20, "candidates_token_count": 10},
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="",
            invocation_id="shared-inv-empty-sess",
            event_id="evt-es-h2",
            timestamp="2026-12-03T10:23:05.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={"source": "hook", "model": "gemini-2.5-pro", "call_index": 1},
        ),
    ]
    self.assertEqual(
        [r["event_id"] for r in _eval_views_in_sqlite(cross_inv_rows)["dedup"]],
        [
            "evt-ci-t1",
            "evt-ci-h2",
            "evt-ei-t1",
            "evt-ei-h2",
            "evt-cs-t1",
            "evt-cs-h2",
            "evt-es-t1",
            "evt-es-h2",
        ],
    )

    # 4e. v_antigravity_tool_health and Query 3 must preserve NULL on untimed
    # tool calls (never coalesce NULL latency to 0) and weight multi-day
    # averages by timed_calls rather than total calls (day 1: 100ms + 1 untimed,
    # day 2: 300ms -> true avg 200ms vs buggy untimed-weighted avg 166.67ms).
    tool_health_rows = [
        schema.make_row(
            event_type="TOOL_COMPLETED",
            session_id="sess-th",
            invocation_id="sess-th:inv-1",
            event_id="evt-th-1",
            timestamp="2026-12-03T10:30:01.000000Z",
            content={"tool": "run_command"},
            attributes={"tool_name": "run_command", "step_index": 1, "agy_project": "proj-th"},
            latency_ms={"total_ms": 100},
        ),
        schema.make_row(
            event_type="TOOL_COMPLETED",
            session_id="sess-th",
            invocation_id="sess-th:inv-1",
            event_id="evt-th-2",
            timestamp="2026-12-03T10:30:02.000000Z",
            content={"tool": "run_command"},
            attributes={"tool_name": "run_command", "step_index": 2, "agy_project": "proj-th"},
            latency_ms=None,
        ),
        schema.make_row(
            event_type="TOOL_COMPLETED",
            session_id="sess-th-day2",
            invocation_id="sess-th-day2:inv-1",
            event_id="evt-th-2b",
            timestamp="2026-12-04T10:30:01.000000Z",
            content={"tool": "run_command"},
            attributes={"tool_name": "run_command", "step_index": 1, "agy_project": "proj-th"},
            latency_ms={"total_ms": 300},
        ),
        schema.make_row(
            event_type="TOOL_COMPLETED",
            session_id="sess-th",
            invocation_id="sess-th:inv-1",
            event_id="evt-th-3",
            timestamp="2026-12-03T10:30:03.000000Z",
            content={"tool": "untimed_tool"},
            attributes={"tool_name": "untimed_tool", "step_index": 3, "agy_project": "proj-th"},
            latency_ms=None,
        ),
    ]
    th_eval = _eval_views_in_sqlite(tool_health_rows)
    th_by_day_name = {(r["event_date"], r["tool_name"]): r for r in th_eval["tool_health"]}
    self.assertEqual(th_by_day_name[("2026-12-03", "run_command")]["calls"], 2)
    self.assertEqual(th_by_day_name[("2026-12-03", "run_command")]["timed_calls"], 1)
    self.assertEqual(th_by_day_name[("2026-12-03", "run_command")]["total_latency_ms"], 100)
    self.assertEqual(th_by_day_name[("2026-12-03", "run_command")]["avg_latency_ms"], 100.0)
    self.assertEqual(th_by_day_name[("2026-12-04", "run_command")]["calls"], 1)
    self.assertEqual(th_by_day_name[("2026-12-04", "run_command")]["timed_calls"], 1)
    self.assertEqual(th_by_day_name[("2026-12-04", "run_command")]["total_latency_ms"], 300)
    self.assertEqual(th_by_day_name[("2026-12-04", "run_command")]["avg_latency_ms"], 300.0)
    self.assertEqual(th_by_day_name[("2026-12-03", "untimed_tool")]["calls"], 1)
    self.assertEqual(th_by_day_name[("2026-12-03", "untimed_tool")]["timed_calls"], 0)
    self.assertIsNone(th_by_day_name[("2026-12-03", "untimed_tool")]["total_latency_ms"])
    self.assertIsNone(th_by_day_name[("2026-12-03", "untimed_tool")]["avg_latency_ms"])
    q3_by_name = {r["tool_name"]: r for r in th_eval["query3_tool_health"]}
    self.assertEqual(q3_by_name["run_command"]["weighted_avg_latency_ms"], 200.0)
    self.assertIsNone(q3_by_name["untimed_tool"]["weighted_avg_latency_ms"])

    # 4f. Empty-string event_id rows stay distinct (never collapse in Step 1),
    # and _norm_total_token_count preserves uncached + cached tokens when
    # uncached_input_token_count is present while prompt/total are NULL.
    empty_eid_1 = schema.make_row(
        event_type="LLM_RESPONSE",
        session_id="sess-empty-eid",
        invocation_id="sess-empty-eid:inv-1",
        event_id="placeholder-1",
        timestamp="2026-12-03T10:40:01.000000Z",
        content={"content": "First", "content_bytes": 5},
        attributes={"source": "MODEL", "model": "gemini-2.5-pro"},
    )
    empty_eid_1["event_id"] = ""
    empty_eid_2 = schema.make_row(
        event_type="LLM_RESPONSE",
        session_id="sess-empty-eid",
        invocation_id="sess-empty-eid:inv-2",
        event_id="placeholder-2",
        timestamp="2026-12-03T10:40:02.000000Z",
        content={"content": "Second", "content_bytes": 6},
        attributes={"source": "MODEL", "model": "gemini-2.5-pro"},
    )
    empty_eid_2["event_id"] = ""
    edge_step1_rows = [
        empty_eid_1,
        empty_eid_2,
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-partial-uncached",
            invocation_id="sess-partial-uncached:inv-1",
            event_id="evt-partial-uncached",
            timestamp="2026-12-03T10:40:03.000000Z",
            content={"content": "Third", "content_bytes": 5},
            attributes={
                "source": "MODEL",
                "model": "gemini-2.5-pro",
                "usage_metadata": {
                    "uncached_input_token_count": 10,
                    "cached_content_token_count": 1000,
                    "candidates_token_count": 5,
                },
            },
        ),
    ]
    edge_step1_eval = _eval_views_in_sqlite(edge_step1_rows)
    edge_step1_res = edge_step1_eval["dedup"]
    self.assertEqual(len(edge_step1_res), 3)
    self.assertEqual(
        [r["event_id"] for r in edge_step1_res],
        ["", "", "evt-partial-uncached"],
    )
    self.assertEqual(edge_step1_res[2]["prompt_token_count"], 1010)
    self.assertEqual(edge_step1_res[2]["total_token_count"], 1015)
    partial_by_model = _eval_views_in_sqlite([edge_step1_rows[2]])["by_model"]
    self.assertEqual(len(partial_by_model), 1)
    self.assertEqual(partial_by_model[0]["prompt_token_count"], 1010)
    self.assertEqual(partial_by_model[0]["cached_content_token_count"], 1000)
    self.assertEqual(partial_by_model[0]["total_token_count"], 1015)
    self.assertLessEqual(
        partial_by_model[0]["cached_content_token_count"]
        / partial_by_model[0]["prompt_token_count"],
        1.0,
    )

    # 5. Step 1 event_id dedup ranking: populated model + higher tokens MUST
    # beat longer serialized attributes (import/partial rows).
    ranking_rows = [
        # Pair A: long attributes without model/usage vs complete live row.
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-rank-1",
            invocation_id="sess-rank-1:inv-1",
            event_id="evt-rank-model",
            timestamp="2026-12-03T13:00:00.000000Z",
            content={"content": "Ok", "content_bytes": 2},
            attributes={"source": "import", "extra_pad": "x" * 200},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-rank-1",
            invocation_id="sess-rank-1:inv-1",
            event_id="evt-rank-model",
            timestamp="2026-12-03T13:00:00.000000Z",
            content={"content": "Ok", "content_bytes": 2},
            attributes={
                "source": "MODEL",
                "model": "gemini-2.5-pro",
                "usage_metadata": {
                    "prompt_token_count": 35,
                    "uncached_input_token_count": 35,
                    "candidates_token_count": 20,
                    "total_token_count": 55,
                },
            },
        ),
        # Pair B: partial 10-token row with long attributes vs 55-token row.
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-rank-2",
            invocation_id="sess-rank-2:inv-1",
            event_id="evt-rank-tokens",
            timestamp="2026-12-03T13:01:00.000000Z",
            content={"content": "Ok", "content_bytes": 2},
            attributes={
                "source": "MODEL",
                "model": "gemini-2.5-pro",
                "extra_pad": "y" * 200,
                "usage_metadata": {
                    "prompt_token_count": 7,
                    "uncached_input_token_count": 7,
                    "candidates_token_count": 3,
                    "total_token_count": 10,
                },
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-rank-2",
            invocation_id="sess-rank-2:inv-1",
            event_id="evt-rank-tokens",
            timestamp="2026-12-03T13:01:00.000000Z",
            content={"content": "Ok", "content_bytes": 2},
            attributes={
                "source": "MODEL",
                "model": "gemini-2.5-pro",
                "usage_metadata": {
                    "prompt_token_count": 35,
                    "uncached_input_token_count": 35,
                    "candidates_token_count": 20,
                    "total_token_count": 55,
                },
            },
        ),
        # Pair C: equal total_token_count=55, higher candidates_token_count=20
        # beats candidates_token_count=5 despite shorter attributes.
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-rank-3",
            invocation_id="sess-rank-3:inv-1",
            event_id="evt-rank-out",
            timestamp="2026-12-03T13:02:00.000000Z",
            content={"content": "Ok", "content_bytes": 2},
            attributes={
                "source": "MODEL",
                "model": "gemini-2.5-pro",
                "extra_pad": "z" * 200,
                "usage_metadata": {
                    "prompt_token_count": 50,
                    "uncached_input_token_count": 50,
                    "candidates_token_count": 5,
                    "total_token_count": 55,
                },
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-rank-3",
            invocation_id="sess-rank-3:inv-1",
            event_id="evt-rank-out",
            timestamp="2026-12-03T13:02:00.000000Z",
            content={"content": "Ok", "content_bytes": 2},
            attributes={
                "source": "MODEL",
                "model": "gemini-2.5-pro",
                "usage_metadata": {
                    "prompt_token_count": 35,
                    "uncached_input_token_count": 35,
                    "candidates_token_count": 20,
                    "total_token_count": 55,
                },
            },
        ),
    ]
    rank_res = _eval_views_in_sqlite(ranking_rows)
    by_eid = {r["event_id"]: r for r in rank_res["dedup"]}
    self.assertEqual(by_eid["evt-rank-model"]["model"], "gemini-2.5-pro")
    self.assertEqual(by_eid["evt-rank-model"]["total_token_count"], 55)
    self.assertEqual(by_eid["evt-rank-tokens"]["total_token_count"], 55)
    self.assertEqual(by_eid["evt-rank-out"]["candidates_token_count"], 20)

    # Pair D: live planner row (has model, NO tokens) vs imported row (same
    # timestamp, same event_id, NO model, HAS usage_metadata tokens). Usage
    # richness MUST beat model presence so daily usage by model keeps tokens.
    model_vs_tokens_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-rank-4",
            invocation_id="sess-rank-4:inv-1",
            event_id="evt-rank-usage-first",
            timestamp="2026-12-03T13:03:00.000000Z",
            content={"content": "Ok", "content_bytes": 2},
            attributes={"source": "MODEL", "model": "gemini-2.5-pro", "agy_project": "proj-rank"},
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-rank-4",
            invocation_id="sess-rank-4:inv-1",
            event_id="evt-rank-usage-first",
            timestamp="2026-12-03T13:03:00.000000Z",
            content={"content": "Ok", "content_bytes": 2},
            attributes={
                "source": "import",
                "agy_project": "proj-rank",
                "usage_metadata": {
                    "prompt_token_count": 35,
                    "uncached_input_token_count": 35,
                    "candidates_token_count": 20,
                    "total_token_count": 55,
                },
            },
        ),
    ]
    mvt_res = _eval_views_in_sqlite(model_vs_tokens_rows)
    self.assertEqual(len(mvt_res["dedup"]), 1)
    self.assertEqual(mvt_res["dedup"][0]["total_token_count"], 55)
    self.assertEqual(mvt_res["dedup"][0]["candidates_token_count"], 20)
    self.assertEqual(mvt_res["by_model"][0]["total_token_count"], 55)

    # Pair E: 0-token new-schema row (uncached_input_token_count=0) vs 55-token
    # legacy v0.1.0 row (no uncached_input_token_count) on identical
    # (event_id, timestamp). Token magnitude MUST beat schema-presence!
    legacy_vs_zero_new_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-rank-5",
            invocation_id="sess-rank-5:inv-1",
            event_id="evt-rank-legacy-vs-zero",
            timestamp="2026-12-03T13:04:00.000000Z",
            content={"content": "Ok", "content_bytes": 2},
            attributes={
                "source": "MODEL",
                "model": "gemini-2.5-pro",
                "agy_project": "proj-rank-legacy",
                "usage_metadata": {
                    "prompt_token_count": 0,
                    "uncached_input_token_count": 0,
                    "candidates_token_count": 0,
                    "total_token_count": 0,
                },
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-rank-5",
            invocation_id="sess-rank-5:inv-1",
            event_id="evt-rank-legacy-vs-zero",
            timestamp="2026-12-03T13:04:00.000000Z",
            content={"content": "Ok", "content_bytes": 2},
            attributes={
                "source": "MODEL",
                "model": "gemini-2.5-pro",
                "agy_project": "proj-rank-legacy",
                "usage_metadata": {
                    "prompt_token_count": 35,
                    "candidates_token_count": 20,
                    "total_token_count": 55,
                },
            },
        ),
    ]
    lvz_res = _eval_views_in_sqlite(legacy_vs_zero_new_rows)
    self.assertEqual(len(lvz_res["dedup"]), 1)
    self.assertEqual(lvz_res["dedup"][0]["total_token_count"], 55)
    self.assertEqual(lvz_res["dedup"][0]["candidates_token_count"], 20)
    self.assertEqual(lvz_res["dedup"][0]["uncached_input_token_count"], 35)
    self.assertEqual(lvz_res["by_model"][0]["total_token_count"], 55)

    # Pair F: Legacy cached row (no uncached_input_token_count, raw total=15,
    # normalized total=1015) vs partial re-import (uncached_input_token_count=10,
    # cached=0, raw/normalized total=15) MUST keep the legacy cached row in both
    # input row orderings.
    legacy_cached_row = schema.make_row(
        event_type="LLM_RESPONSE",
        session_id="sess-rank-6",
        invocation_id="sess-rank-6:inv-1",
        event_id="evt-rank-legacy-cached",
        timestamp="2026-12-03T13:05:00.000000Z",
        content={"content": "Ok", "content_bytes": 2},
        attributes={
            "source": "MODEL",
            "model": "gemini-2.5-pro",
            "agy_project": "proj-rank-legacy-cached",
            "usage_metadata": {
                "prompt_token_count": 10,
                "cached_content_token_count": 1000,
                "candidates_token_count": 5,
                "total_token_count": 15,
            },
        },
    )
    partial_reimport_row = schema.make_row(
        event_type="LLM_RESPONSE",
        session_id="sess-rank-6",
        invocation_id="sess-rank-6:inv-1",
        event_id="evt-rank-legacy-cached",
        timestamp="2026-12-03T13:05:00.000000Z",
        content={"content": "Ok", "content_bytes": 2},
        attributes={
            "source": "MODEL",
            "model": "gemini-2.5-pro",
            "agy_project": "proj-rank-legacy-cached",
            "usage_metadata": {
                "prompt_token_count": 10,
                "uncached_input_token_count": 10,
                "cached_content_token_count": 0,
                "candidates_token_count": 5,
                "total_token_count": 15,
            },
        },
    )
    for ordered_rows in (
        [legacy_cached_row, partial_reimport_row],
        [partial_reimport_row, legacy_cached_row],
    ):
      f_res = _eval_views_in_sqlite(ordered_rows)
      self.assertEqual(len(f_res["dedup"]), 1)
      self.assertEqual(f_res["dedup"][0]["total_token_count"], 1015)
      self.assertEqual(f_res["dedup"][0]["cached_content_token_count"], 1000)
      self.assertEqual(f_res["dedup"][0]["prompt_token_count"], 1010)
      self.assertEqual(f_res["dedup"][0]["uncached_input_token_count"], 10)
      self.assertEqual(f_res["by_model"][0]["total_token_count"], 1015)
      self.assertEqual(f_res["by_model"][0]["cached_content_token_count"], 1000)

    # Pair G: Non-empty attributed user_id beats NULL / "" / '(unknown)' on
    # otherwise identical duplicate rows in both row orderings.
    for anon_uid in (None, "", "(unknown)"):
      anon_row = schema.make_row(
          event_type="LLM_RESPONSE",
          session_id="sess-rank-7",
          invocation_id="sess-rank-7:inv-1",
          event_id="evt-rank-user-attr",
          timestamp="2026-12-03T13:06:00.000000Z",
          user_id=anon_uid,
          content={"content": "Ok", "content_bytes": 2},
          attributes={
              "source": "MODEL",
              "model": "gemini-2.5-pro",
              "agy_project": "proj-rank-user",
              "usage_metadata": {
                  "prompt_token_count": 10,
                  "uncached_input_token_count": 10,
                  "candidates_token_count": 5,
                  "total_token_count": 15,
              },
          },
      )
      named_row = schema.make_row(
          event_type="LLM_RESPONSE",
          session_id="sess-rank-7",
          invocation_id="sess-rank-7:inv-1",
          event_id="evt-rank-user-attr",
          timestamp="2026-12-03T13:06:00.000000Z",
          user_id="alice@example.com",
          content={"content": "Ok", "content_bytes": 2},
          attributes={
              "source": "MODEL",
              "model": "gemini-2.5-pro",
              "agy_project": "proj-rank-user",
              "usage_metadata": {
                  "prompt_token_count": 10,
                  "uncached_input_token_count": 10,
                  "candidates_token_count": 5,
                  "total_token_count": 15,
              },
          },
      )
      for ordered_rows in ([anon_row, named_row], [named_row, anon_row]):
        g_res = _eval_views_in_sqlite(ordered_rows)
        self.assertEqual(len(g_res["dedup"]), 1)
        self.assertEqual(g_res["dedup"][0]["user_id"], "alice@example.com")

    # Pair G2: Equally rich duplicate rows under distinct attributed user_ids
    # (and distinct empty/NULL tier-2 user_ids) deterministically pick the same
    # winner regardless of input row order, while richer attributes still win
    # ahead of lexicographical user_id tie-breaking.
    alice_tie_row = schema.make_row(
        event_type="LLM_RESPONSE",
        session_id="sess-rank-7b",
        invocation_id="sess-rank-7b:inv-1",
        event_id="evt-rank-user-tie",
        timestamp="2026-12-03T13:06:10.000000Z",
        user_id="alice@example.com",
        content={"content": "Ok", "content_bytes": 2},
        attributes={
            "source": "MODEL",
            "model": "gemini-2.5-pro",
            "agy_project": "proj-rank-user",
            "usage_metadata": {
                "prompt_token_count": 10,
                "uncached_input_token_count": 10,
                "candidates_token_count": 5,
                "total_token_count": 15,
            },
        },
    )
    bob_tie_row = schema.make_row(
        event_type="LLM_RESPONSE",
        session_id="sess-rank-7b",
        invocation_id="sess-rank-7b:inv-1",
        event_id="evt-rank-user-tie",
        timestamp="2026-12-03T13:06:10.000000Z",
        user_id="bob@example.com",
        content={"content": "Ok", "content_bytes": 2},
        attributes={
            "source": "MODEL",
            "model": "gemini-2.5-pro",
            "agy_project": "proj-rank-user",
            "usage_metadata": {
                "prompt_token_count": 10,
                "uncached_input_token_count": 10,
                "candidates_token_count": 5,
                "total_token_count": 15,
            },
        },
    )
    for ordered_rows in ([alice_tie_row, bob_tie_row], [bob_tie_row, alice_tie_row]):
      g2_res = _eval_views_in_sqlite(ordered_rows)
      self.assertEqual(len(g2_res["dedup"]), 1)
      self.assertEqual(g2_res["dedup"][0]["user_id"], "alice@example.com")

    empty_uid_row = dict(alice_tie_row, event_id="evt-rank-user-empty-tie", user_id="")
    null_uid_row = dict(alice_tie_row, event_id="evt-rank-user-empty-tie", user_id=None)
    for ordered_rows in ([empty_uid_row, null_uid_row], [null_uid_row, empty_uid_row]):
      g2_null_res = _eval_views_in_sqlite(ordered_rows)
      self.assertEqual(len(g2_null_res["dedup"]), 1)
      self.assertEqual(g2_null_res["dedup"][0]["user_id"], "")

    bob_richer_row = schema.make_row(
        event_type="LLM_RESPONSE",
        session_id="sess-rank-7b",
        invocation_id="sess-rank-7b:inv-1",
        event_id="evt-rank-user-richer",
        timestamp="2026-12-03T13:06:10.000000Z",
        user_id="bob@example.com",
        content={"content": "Ok", "content_bytes": 2},
        attributes={
            "source": "MODEL",
            "model": "gemini-2.5-pro",
            "agy_project": "proj-rank-user",
            "extra_context": "richer-import-metadata",
            "usage_metadata": {
                "prompt_token_count": 10,
                "uncached_input_token_count": 10,
                "candidates_token_count": 5,
                "total_token_count": 15,
            },
        },
    )
    alice_sparser_row = dict(alice_tie_row, event_id="evt-rank-user-richer")
    for ordered_rows in (
        [alice_sparser_row, bob_richer_row],
        [bob_richer_row, alice_sparser_row],
    ):
      g2_rich_res = _eval_views_in_sqlite(ordered_rows)
      self.assertEqual(len(g2_rich_res["dedup"]), 1)
      self.assertEqual(g2_rich_res["dedup"][0]["user_id"], "bob@example.com")

    # Pair H: Measured latency beats NULL latency on otherwise identical
    # duplicate rows in both row orderings.
    no_lat_row = schema.make_row(
        event_type="LLM_RESPONSE",
        session_id="sess-rank-8",
        invocation_id="sess-rank-8:inv-1",
        event_id="evt-rank-latency",
        timestamp="2026-12-03T13:07:00.000000Z",
        user_id="alice@example.com",
        latency_ms=None,
        content={"content": "Ok", "content_bytes": 2},
        attributes={
            "source": "MODEL",
            "model": "gemini-2.5-pro",
            "agy_project": "proj-rank-latency",
            "usage_metadata": {
                "prompt_token_count": 10,
                "uncached_input_token_count": 10,
                "candidates_token_count": 5,
                "total_token_count": 15,
            },
        },
    )
    measured_lat_row = schema.make_row(
        event_type="LLM_RESPONSE",
        session_id="sess-rank-8",
        invocation_id="sess-rank-8:inv-1",
        event_id="evt-rank-latency",
        timestamp="2026-12-03T13:07:00.000000Z",
        user_id="alice@example.com",
        latency_ms={"total_ms": 250},
        content={"content": "Ok", "content_bytes": 2},
        attributes={
            "source": "MODEL",
            "model": "gemini-2.5-pro",
            "agy_project": "proj-rank-latency",
            "usage_metadata": {
                "prompt_token_count": 10,
                "uncached_input_token_count": 10,
                "candidates_token_count": 5,
                "total_token_count": 15,
            },
        },
    )
    for ordered_rows in (
        [no_lat_row, measured_lat_row],
        [measured_lat_row, no_lat_row],
    ):
      h_res = _eval_views_in_sqlite(ordered_rows)
      self.assertEqual(len(h_res["dedup"]), 1)
      self.assertEqual(h_res["dedup"][0]["total_latency_ms"], 250)

    # Pair H2: Equally rich duplicate rows differing only in latency_ms.total_ms
    # deterministically select the numerically larger INT64 total_ms (100 > 99,
    # opposite of lexicographic "99" > "100") regardless of input order.
    lat_99_row = dict(
        measured_lat_row,
        event_id="evt-rank-latency-tie",
        latency_ms=json.dumps({"total_ms": 99}),
    )
    lat_100_row = dict(
        measured_lat_row,
        event_id="evt-rank-latency-tie",
        latency_ms=json.dumps({"total_ms": 100}),
    )
    for ordered_rows in ([lat_99_row, lat_100_row], [lat_100_row, lat_99_row]):
      h2_res = _eval_views_in_sqlite(ordered_rows)
      self.assertEqual(len(h2_res["dedup"]), 1)
      self.assertEqual(h2_res["dedup"][0]["total_latency_ms"], 100)

    # Pair I: A real model name ('gpt-4o') beats '(unknown)', '', and NULL on
    # otherwise identical duplicate rows in both row orderings (even though
    # '(unknown)' is longer than 'gpt-4o').
    for sentinel_model in (None, "", "(unknown)"):
      sentinel_attrs: dict[str, object] = {
          "source": "MODEL",
          "agy_project": "proj-rank-model",
          "usage_metadata": {
              "prompt_token_count": 10,
              "uncached_input_token_count": 10,
              "candidates_token_count": 5,
              "total_token_count": 15,
          },
      }
      if sentinel_model is not None:
        sentinel_attrs["model"] = sentinel_model
      sentinel_model_row = schema.make_row(
          event_type="LLM_RESPONSE",
          session_id="sess-rank-9",
          invocation_id="sess-rank-9:inv-1",
          event_id="evt-rank-model-sentinel",
          timestamp="2026-12-03T13:08:00.000000Z",
          user_id="alice@example.com",
          content={"content": "Ok", "content_bytes": 2},
          attributes=sentinel_attrs,
      )
      real_model_row = schema.make_row(
          event_type="LLM_RESPONSE",
          session_id="sess-rank-9",
          invocation_id="sess-rank-9:inv-1",
          event_id="evt-rank-model-sentinel",
          timestamp="2026-12-03T13:08:00.000000Z",
          user_id="alice@example.com",
          content={"content": "Ok", "content_bytes": 2},
          attributes={
              "source": "MODEL",
              "model": "gpt-4o",
              "agy_project": "proj-rank-model",
              "usage_metadata": {
                  "prompt_token_count": 10,
                  "uncached_input_token_count": 10,
                  "candidates_token_count": 5,
                  "total_token_count": 15,
              },
          },
      )
      for ordered_rows in (
          [sentinel_model_row, real_model_row],
          [real_model_row, sentinel_model_row],
      ):
        i_res = _eval_views_in_sqlite(ordered_rows)
        self.assertEqual(len(i_res["dedup"]), 1)
        self.assertEqual(i_res["dedup"][0]["model"], "gpt-4o")

    # Unmatched hook-only fallback with sentinel model='(unknown)' must be
    # excluded from v_antigravity_daily_usage_by_model just like NULL/''.
    unknown_fallback_hook = schema.make_row(
        event_type="LLM_RESPONSE",
        session_id="sess-unknown-fb",
        invocation_id="sess-unknown-fb:inv-1",
        event_id="evt-unknown-fb-hook",
        timestamp="2026-12-03T13:09:00.000000Z",
        content={"content": "Fallback only", "content_bytes": 13},
        attributes={
            "source": "hook",
            "model": "(unknown)",
            "agy_project": "proj-unknown-fb",
        },
    )
    ufb_res = _eval_views_in_sqlite([unknown_fallback_hook])
    self.assertEqual(len(ufb_res["dedup"]), 1)
    self.assertEqual(ufb_res["dedup"][0]["is_hook_fallback"], 1)
    self.assertEqual(ufb_res["by_model"], [])

    # 5b. Matched hook model carry-over when transcript omits model:
    # - Unambiguous match fills missing/empty transcript model while preserving
    #   transcript event_id, timestamp, step_index, and token counts.
    for missing_model in (None, "", "(unknown)"):
      t_attrs: dict[str, object] = {
          "source": "MODEL",
          "step_type": "PLANNER_RESPONSE",
          "step_index": 7,
          "call_index": 0,
          "call_index_inferred": False,
          "agy_project": "proj-model-fill",
          "usage_metadata": {
              "prompt_token_count": 8,
              "uncached_input_token_count": 8,
              "candidates_token_count": 4,
              "total_token_count": 12,
          },
      }
      if missing_model is not None:
        t_attrs["model"] = missing_model
      model_fill_pair = [
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-model-fill",
              invocation_id="sess-model-fill:inv-1",
              event_id="evt-mf-transcript",
              timestamp="2026-12-03T14:00:00.000000Z",
              content={"content": "Done.", "content_bytes": 5},
              attributes=t_attrs,
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-model-fill",
              invocation_id="sess-model-fill:inv-1",
              event_id="evt-mf-hook",
              timestamp="2026-12-03T14:00:01.000000Z",
              content={"content": "Done.", "content_bytes": 5},
              attributes={
                  "source": "hook",
                  "model": "model-a",
                  "call_index": 0,
                  "agy_project": "proj-model-fill",
              },
          ),
      ]
      mf_res = _eval_views_in_sqlite(model_fill_pair)
      self.assertEqual(len(mf_res["dedup"]), 1)
      self.assertEqual(mf_res["dedup"][0]["event_id"], "evt-mf-transcript")
      self.assertEqual(mf_res["dedup"][0]["step_index"], 7)
      self.assertEqual(mf_res["dedup"][0]["model"], "model-a")
      self.assertEqual(mf_res["dedup"][0]["total_token_count"], 12)
      self.assertEqual(
          [
              (r["model"], r["llm_calls"], r["total_token_count"])
              for r in mf_res["by_model"]
          ],
          [("model-a", 1, 12)],
      )

    # - Transcript with its own non-empty model always keeps its own model
    #   even when the hook fallback carries no model or '(unknown)'.
    for hook_missing_model in (None, "(unknown)"):
      own_model_pair = [
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-own-model",
              invocation_id="sess-own-model:inv-1",
              event_id="evt-om-transcript",
              timestamp="2026-12-03T14:01:00.000000Z",
              content={"content": "Own.", "content_bytes": 4},
              attributes={
                  "source": "MODEL",
                  "step_type": "PLANNER_RESPONSE",
                  "call_index": 0,
                  "call_index_inferred": False,
                  "model": "model-own",
                  "agy_project": "proj-own-model",
                  "usage_metadata": {
                      "prompt_token_count": 10,
                      "uncached_input_token_count": 10,
                      "candidates_token_count": 10,
                      "total_token_count": 20,
                  },
              },
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id="sess-own-model",
              invocation_id="sess-own-model:inv-1",
              event_id="evt-om-hook",
              timestamp="2026-12-03T14:01:01.000000Z",
              content={"content": "Own.", "content_bytes": 4},
              attributes={
                  "source": "hook",
                  "call_index": 0,
                  "agy_project": "proj-own-model",
                  **({"model": hook_missing_model} if hook_missing_model is not None else {}),
              },
          ),
      ]
      om_res = _eval_views_in_sqlite(own_model_pair)
      self.assertEqual(len(om_res["dedup"]), 1)
      self.assertEqual(om_res["dedup"][0]["model"], "model-own")
      self.assertEqual(
          [
              (r["model"], r["llm_calls"], r["total_token_count"])
              for r in om_res["by_model"]
          ],
          [("model-own", 1, 20)],
      )

    # - Ambiguous competing hooks with different models must NOT mis-attribute
    #   a model onto a model-less transcript.
    ambig_model_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-ambig-model",
            invocation_id="sess-ambig-model:inv-1",
            event_id="evt-am-transcript",
            timestamp="2026-12-03T14:02:00.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "source": "MODEL",
                "step_type": "PLANNER_RESPONSE",
                "call_index": 0,
                "call_index_inferred": False,
                "agy_project": "proj-ambig-model",
                "usage_metadata": {
                    "prompt_token_count": 8,
                    "uncached_input_token_count": 8,
                    "candidates_token_count": 4,
                    "total_token_count": 12,
                },
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-ambig-model",
            invocation_id="sess-ambig-model:inv-1",
            event_id="evt-am-hook-a",
            timestamp="2026-12-03T14:02:01.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "source": "hook",
                "model": "model-a",
                "call_index": 0,
                "agy_project": "proj-ambig-model",
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-ambig-model",
            invocation_id="sess-ambig-model:inv-1",
            event_id="evt-am-hook-b",
            timestamp="2026-12-03T14:02:02.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "source": "hook",
                "model": "model-b",
                "call_index": 0,
                "agy_project": "proj-ambig-model",
            },
        ),
    ]
    am_res = _eval_views_in_sqlite(ambig_model_rows)
    am_transcript = [r for r in am_res["dedup"] if r["event_id"] == "evt-am-transcript"]
    self.assertEqual(len(am_transcript), 1)
    self.assertIsNone(am_transcript[0]["model"])
    am_by_model = {r["model"]: r["total_token_count"] for r in am_res["by_model"]}
    self.assertEqual(am_by_model.get("(unknown)"), 12)

    # - Competing unmatched hook with NULL model must also block attribution.
    ambig_null_hook_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-ambig-null-hook",
            invocation_id="sess-ambig-null-hook:inv-1",
            event_id="evt-anh-transcript",
            timestamp="2026-12-03T14:00:00.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "source": "MODEL",
                "step_type": "PLANNER_RESPONSE",
                "call_index": 0,
                "call_index_inferred": False,
                "agy_project": "proj-ambig-null-hook",
                "usage_metadata": {
                    "prompt_token_count": 8,
                    "uncached_input_token_count": 8,
                    "candidates_token_count": 4,
                    "total_token_count": 12,
                },
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-ambig-null-hook",
            invocation_id="sess-ambig-null-hook:inv-1",
            event_id="evt-anh-hook-a",
            timestamp="2026-12-03T14:00:01.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "source": "hook",
                "model": "model-a",
                "call_index": 0,
                "agy_project": "proj-ambig-null-hook",
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-ambig-null-hook",
            invocation_id="sess-ambig-null-hook:inv-1",
            event_id="evt-anh-hook-null",
            timestamp="2026-12-03T14:00:02.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "source": "hook",
                "call_index": 0,
                "agy_project": "proj-ambig-null-hook",
            },
        ),
    ]
    anh_res = _eval_views_in_sqlite(ambig_null_hook_rows)
    anh_transcript = [r for r in anh_res["dedup"] if r["event_id"] == "evt-anh-transcript"]
    self.assertEqual(len(anh_transcript), 1)
    self.assertIsNone(anh_transcript[0]["model"])
    anh_by_model = {r["model"]: r["total_token_count"] for r in anh_res["by_model"]}
    self.assertEqual(anh_by_model.get("(unknown)"), 12)

    # - Pass 1 + Pass 2 cascade: once hook-b pairs with transcript-b in Pass 1,
    #   hook-a is the sole residual candidate for model-less transcript-a in Pass 2.
    cascade_model_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-cascade-model",
            invocation_id="sess-cascade-model:inv-1",
            event_id="evt-cm-t1",
            timestamp="2026-12-03T14:03:00.000000Z",
            content={"content": "One.", "content_bytes": 4},
            attributes={
                "source": "MODEL",
                "step_type": "PLANNER_RESPONSE",
                "call_index": 0,
                "call_index_inferred": False,
                "agy_project": "proj-cascade-model",
                "usage_metadata": {
                    "prompt_token_count": 8,
                    "uncached_input_token_count": 8,
                    "candidates_token_count": 4,
                    "total_token_count": 12,
                },
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-cascade-model",
            invocation_id="sess-cascade-model:inv-1",
            event_id="evt-cm-t2",
            timestamp="2026-12-03T14:03:00.500000Z",
            content={"content": "Two.", "content_bytes": 4},
            attributes={
                "source": "MODEL",
                "step_type": "PLANNER_RESPONSE",
                "call_index": 0,
                "call_index_inferred": False,
                "model": "model-b",
                "agy_project": "proj-cascade-model",
                "usage_metadata": {
                    "prompt_token_count": 20,
                    "uncached_input_token_count": 20,
                    "candidates_token_count": 10,
                    "total_token_count": 30,
                },
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-cascade-model",
            invocation_id="sess-cascade-model:inv-1",
            event_id="evt-cm-h1",
            timestamp="2026-12-03T14:03:01.000000Z",
            content={"content": "One.", "content_bytes": 4},
            attributes={
                "source": "hook",
                "model": "model-a",
                "call_index": 0,
                "agy_project": "proj-cascade-model",
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-cascade-model",
            invocation_id="sess-cascade-model:inv-1",
            event_id="evt-cm-h2",
            timestamp="2026-12-03T14:03:02.000000Z",
            content={"content": "Two.", "content_bytes": 4},
            attributes={
                "source": "hook",
                "model": "model-b",
                "call_index": 0,
                "agy_project": "proj-cascade-model",
            },
        ),
    ]
    cm_res = _eval_views_in_sqlite(cascade_model_rows)
    self.assertEqual(len(cm_res["dedup"]), 2)
    self.assertEqual(
        sorted(
            (r["model"], r["llm_calls"], r["total_token_count"])
            for r in cm_res["by_model"]
        ),
        [("model-a", 1, 12), ("model-b", 1, 30)],
    )

    # - Unmatched hook's model must not leak when the winning matched hook has
    #   no model.
    unmatched_hook_model_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-no-leak-model",
            invocation_id="sess-no-leak-model:inv-1",
            event_id="evt-nlm-t1",
            timestamp="2026-12-03T14:04:00.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "source": "MODEL",
                "step_type": "PLANNER_RESPONSE",
                "call_index": 0,
                "call_index_inferred": False,
                "agy_project": "proj-no-leak-model",
                "usage_metadata": {
                    "prompt_token_count": 8,
                    "uncached_input_token_count": 8,
                    "candidates_token_count": 4,
                    "total_token_count": 12,
                },
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-no-leak-model",
            invocation_id="sess-no-leak-model:inv-1",
            event_id="evt-nlm-h-null",
            timestamp="2026-12-03T14:04:01.000000Z",
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "source": "hook",
                "call_index": 0,
                "agy_project": "proj-no-leak-model",
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-no-leak-model",
            invocation_id="sess-no-leak-model:inv-1",
            event_id="evt-nlm-h-other",
            timestamp="2026-12-03T14:04:05.000000Z",
            content={"content": "Other.", "content_bytes": 6},
            attributes={
                "source": "hook",
                "model": "model-other",
                "call_index": 0,
                "agy_project": "proj-no-leak-model",
            },
        ),
    ]
    nlm_res = _eval_views_in_sqlite(unmatched_hook_model_rows)
    nlm_transcript = [r for r in nlm_res["dedup"] if r["event_id"] == "evt-nlm-t1"]
    self.assertEqual(len(nlm_transcript), 1)
    self.assertIsNone(nlm_transcript[0]["model"])

    # 6. Negative / mutation checks: bypassing any dedup predicate or restoring
    # the old coarse/length-first clauses MUST fail.
    dedup_sql = (_VIEWS_DIR / "v_antigravity_events_dedup.sql").read_text(encoding="utf-8")
    by_model_sql = (_VIEWS_DIR / "v_antigravity_daily_usage_by_model.sql").read_text(
        encoding="utf-8"
    )

    # 6a. Bypassing matched_hook_fallbacks_cte leaks confirmed pair duplicate.
    mutant_no_hook_dedup = dedup_sql.replace(
        "WHERE m.hook_row_seq IS NULL",
        "WHERE TRUE",
    )
    self.assertNotEqual(mutant_no_hook_dedup, dedup_sql)
    self.assertEqual(
        len(_eval_views_in_sqlite(
            [pair_plus_cont_rows[0], pair_plus_cont_rows[1]],
            dedup_sql=mutant_no_hook_dedup,
        )["dedup"]),
        2,
    )

    # 6b. Bypassing correlation matching in hook_fallback_edges_cte drops
    # the real continuation call in the 2-call turn.
    mutant_coarse_hook = re.sub(
        r"    AND \(h\._call_index IS NULL[\s\S]*?(?=\),\nhook_fallback_pass1_ranked_cte)",
        "",
        dedup_sql,
        count=1,
    )
    self.assertNotEqual(mutant_coarse_hook, dedup_sql)
    mutant_e2e = _eval_views_in_sqlite(captured, dedup_sql=mutant_coarse_hook)
    self.assertEqual(
        len([r for r in mutant_e2e["dedup"] if r["event_type"] == "LLM_RESPONSE"]),
        1,
    )

    # 6c. Putting LENGTH(attributes) ahead of tokens/model fails ranking check,
    # putting model presence ahead of _norm_total_token_count loses Pair D tokens,
    # and ranking on raw_total_token_count + raw_uncached_input_token_count fails Pair F.
    mutant_len_first = dedup_sql.replace(
        "           IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,\n",
        "           LENGTH(COALESCE(TO_JSON_STRING(attributes), '')) DESC,\n"
        "           IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,\n",
        1,
    ).replace(
        "           LENGTH(COALESCE(TO_JSON_STRING(attributes), '')) DESC,\n"
        "           COALESCE(TO_JSON_STRING(attributes), '') DESC,",
        "           COALESCE(TO_JSON_STRING(attributes), '') DESC,",
        1,
    )
    self.assertNotEqual(mutant_len_first, dedup_sql)
    mutant_rank = {
        r["event_id"]: r
        for r in _eval_views_in_sqlite(ranking_rows, dedup_sql=mutant_len_first)["dedup"]
    }
    self.assertIsNone(
        json.loads(str(mutant_rank["evt-rank-model"]["attributes"])).get("model")
    )
    self.assertEqual(mutant_rank["evt-rank-model"]["model"], "gemini-2.5-pro")
    self.assertEqual(mutant_rank["evt-rank-tokens"]["total_token_count"], 10)

    model_case_block = (
        "           CASE\n"
        "             WHEN NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)') IS NOT NULL THEN 0\n"
        "             WHEN NULLIF(JSON_VALUE(attributes, '$.model'), '') IS NOT NULL THEN 1\n"
        "             ELSE 2\n"
        "           END ASC,\n"
    )
    self.assertIn(model_case_block, dedup_sql)
    mutant_model_first = dedup_sql.replace(
        model_case_block, "", 1
    ).replace(
        "           IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,\n",
        model_case_block + "           IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,\n",
        1,
    )
    self.assertNotEqual(mutant_model_first, dedup_sql)
    self.assertEqual(mutant_model_first.count(model_case_block), 1)
    mvt_mut = _eval_views_in_sqlite(model_vs_tokens_rows, dedup_sql=mutant_model_first)
    self.assertIsNone(mvt_mut["dedup"][0]["total_token_count"])
    self.assertEqual(mvt_mut["by_model"][0]["total_token_count"], 0)

    mutant_uncached_before_total = dedup_sql.replace(
        "           IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,\n",
        "           IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,\n"
        "           IF(raw_uncached_input_token_count IS NOT NULL, 0, 1) ASC,\n",
        1,
    ).replace(
        "           _norm_prompt_token_count DESC NULLS LAST,\n"
        "           IF(raw_uncached_input_token_count IS NOT NULL, 0, 1) ASC,",
        "           _norm_prompt_token_count DESC NULLS LAST,",
        1,
    )
    self.assertNotEqual(mutant_uncached_before_total, dedup_sql)
    lvz_mut = _eval_views_in_sqlite(legacy_vs_zero_new_rows, dedup_sql=mutant_uncached_before_total)
    self.assertEqual(lvz_mut["dedup"][0]["total_token_count"], 0)
    self.assertEqual(lvz_mut["by_model"][0]["total_token_count"], 0)

    mutant_raw_total_before_norm = dedup_sql.replace(
        "           IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,\n"
        "           _norm_total_token_count DESC NULLS LAST,\n"
        "           IF(raw_cached_content_token_count IS NOT NULL, 0, 1) ASC,\n"
        "           raw_cached_content_token_count DESC NULLS LAST,\n"
        "           raw_candidates_token_count DESC NULLS LAST,\n"
        "           IF(_norm_prompt_token_count IS NOT NULL, 0, 1) ASC,\n"
        "           _norm_prompt_token_count DESC NULLS LAST,\n"
        "           IF(raw_uncached_input_token_count IS NOT NULL, 0, 1) ASC,",
        "           IF(raw_total_token_count IS NOT NULL, 0, 1) ASC,\n"
        "           raw_total_token_count DESC NULLS LAST,\n"
        "           IF(raw_uncached_input_token_count IS NOT NULL, 0, 1) ASC,\n"
        "           IF(raw_cached_content_token_count IS NOT NULL, 0, 1) ASC,\n"
        "           raw_cached_content_token_count DESC NULLS LAST,\n"
        "           raw_candidates_token_count DESC NULLS LAST,\n"
        "           IF(_norm_prompt_token_count IS NOT NULL, 0, 1) ASC,\n"
        "           _norm_prompt_token_count DESC NULLS LAST,",
        1,
    )
    self.assertNotEqual(mutant_raw_total_before_norm, dedup_sql)
    f_mut = _eval_views_in_sqlite(
        [legacy_cached_row, partial_reimport_row],
        dedup_sql=mutant_raw_total_before_norm,
    )
    self.assertEqual(f_mut["dedup"][0]["total_token_count"], 15)
    self.assertEqual(f_mut["dedup"][0]["cached_content_token_count"], 0)
    self.assertEqual(f_mut["by_model"][0]["total_token_count"], 15)
    self.assertEqual(f_mut["by_model"][0]["cached_content_token_count"], 0)

    # 6d. Bypassing is_hook_fallback filter in by_model leaks '(unknown)' spend.
    mutant_by_model = by_model_sql.replace(
        "AND NOT (COALESCE(is_hook_fallback, FALSE) AND NULLIF(NULLIF(model, ''), '(unknown)') IS NULL)",
        "",
    )
    self.assertNotEqual(mutant_by_model, by_model_sql)
    mutant_standalone = _eval_views_in_sqlite(
        [standalone_hook], by_model_sql=mutant_by_model
    )
    self.assertEqual(len(mutant_standalone["by_model"]), 1)
    self.assertEqual(mutant_standalone["by_model"][0]["model"], "(unknown)")

    # 6e. Dropping event_type, source, step_type, or source+step_type from
    # _is_hook_fallback (or final is_hook_fallback) fails the non-fallback
    # invariant (either flipping is_hook_fallback=1 or deleting valid rows).
    def _non_fb_invariant_holds(res: dict[str, list[dict[str, object]]]) -> bool:
      return (
          len(res["dedup"]) == 4
          and all(r["is_hook_fallback"] == 0 for r in res["dedup"])
          and len(res["by_model"]) == 1
          and res["by_model"][0]["model"] == "(unknown)"
          and res["by_model"][0]["llm_calls"] == 3
      )

    self.assertTrue(_non_fb_invariant_holds(non_fb_res))
    fb_mutants = [
        ("drop_event_type", dedup_sql.replace("      event_type = 'LLM_RESPONSE'\n", "      TRUE\n", 1)),
        ("drop_source", dedup_sql.replace("      AND COALESCE(JSON_VALUE(attributes, '$.source'), '') = 'hook'\n", "", 1)),
        ("drop_step_type", dedup_sql.replace("      AND JSON_VALUE(attributes, '$.step_type') IS NULL\n", "", 1)),
        (
            "drop_source_and_step_type",
            dedup_sql.replace(
                "      AND COALESCE(JSON_VALUE(attributes, '$.source'), '') = 'hook'\n"
                "      AND JSON_VALUE(attributes, '$.step_type') IS NULL\n",
                "",
                1,
            ),
        ),
        (
            "drift_final_select_drop_source_and_step_type",
            dedup_sql.replace(
                "  _is_hook_fallback AS is_hook_fallback\n",
                "  COALESCE(\n"
                "    event_type = 'LLM_RESPONSE'\n"
                "    AND raw_prompt_token_count IS NULL\n"
                "    AND raw_uncached_input_token_count IS NULL\n"
                "    AND raw_cached_content_token_count IS NULL\n"
                "    AND raw_cache_creation_input_token_count IS NULL\n"
                "    AND raw_candidates_token_count IS NULL\n"
                "    AND raw_total_token_count IS NULL,\n"
                "    FALSE\n"
                "  ) AS is_hook_fallback\n",
                1,
            ),
        ),
    ]
    for m_name, m_sql in fb_mutants:
      self.assertNotEqual(m_sql, dedup_sql, f"Mutant {m_name} failed to apply")
      self.assertFalse(
          _non_fb_invariant_holds(_eval_views_in_sqlite(non_fallback_rows, dedup_sql=m_sql)),
          f"Mutant {m_name} must fail non_fallback_rows invariant",
      )

    # 6f. Dropping _execution_id check pairs mismatched execution_ids.
    mutant_exec = dedup_sql.replace(
        "    AND (h._execution_id IS NULL OR t._execution_id IS NULL OR h._execution_id = t._execution_id)\n",
        "",
        1,
    )
    self.assertNotEqual(mutant_exec, dedup_sql)
    self.assertEqual(
        [
            r["event_id"]
            for r in _eval_views_in_sqlite(
                topo_cases["Execution_id_mismatch_stays_unpaired"][0],
                dedup_sql=mutant_exec,
            )["dedup"]
        ],
        ["t1"],
    )

    # 6g. Dropping h.session_id = t.session_id collapses cross-session pairs
    # sharing invocation_id + call_index (proves 4d fixture catches regression).
    mutant_drop_sess = dedup_sql.replace(
        "    AND h.session_id = t.session_id\n",
        "",
        1,
    )
    self.assertNotEqual(mutant_drop_sess, dedup_sql)
    self.assertNotIn(
        "evt-cs-h2",
        [
            r["event_id"]
            for r in _eval_views_in_sqlite(
                cross_inv_rows,
                dedup_sql=mutant_drop_sess,
            )["dedup"]
        ],
    )

    # 6h. Weighting Q3 average latency by calls instead of timed_calls produces
    # 166.7 ms instead of 200.0 ms on the 2-day fixture (proves 4e catches it).
    q3_orig = _split_sql_statements(_VALUE_QUERIES_SQL.read_text(encoding="utf-8"))[2]
    q3_mutant_calls = q3_orig.replace(
        "    total_latency_ms,\n    timed_calls,\n",
        "    avg_latency_ms,\n    total_latency_ms,\n    timed_calls,\n",
        1,
    ).replace(
        "SAFE_DIVIDE(SUM(total_latency_ms), SUM(timed_calls))",
        "SAFE_DIVIDE(SUM(avg_latency_ms * calls), SUM(calls))",
        1,
    )
    self.assertNotEqual(q3_mutant_calls, q3_orig)
    q3_mut_by_name = {
        r["tool_name"]: r
        for r in _eval_views_in_sqlite(tool_health_rows, q3_sql=q3_mutant_calls)[
            "query3_tool_health"
        ]
    }
    self.assertEqual(q3_mut_by_name["run_command"]["weighted_avg_latency_ms"], 166.7)

    # 6i. Disabling Pass 1 leaks fallback rows on Counterexample_A, dropping
    # Pass 1 leaf priority leaks on CE5_model & CE1, and dropping Pass 2
    # residual leaf priority leaks on CE3_pass2_residual_deg1.
    mutant_no_pass1 = dedup_sql.replace(
        "  WHERE h_deg = 1 OR t_deg = 1 OR step_rank = 0 OR exec_rank = 0 OR model_rank = 0\n",
        "  WHERE FALSE\n",
        1,
    )
    self.assertNotEqual(mutant_no_pass1, dedup_sql)
    ce_a_mut_ids = [
        r["event_id"]
        for r in _eval_views_in_sqlite(
            topo_cases["Counterexample_A"][0],
            dedup_sql=mutant_no_pass1,
        )["dedup"]
    ]
    self.assertGreater(
        len(ce_a_mut_ids),
        2,
        f"Disabling Pass 1 must leak a fallback row on Counterexample_A, got {ce_a_mut_ids}",
    )

    mutant_no_p1_deg1 = dedup_sql.replace(
        "        IF(h_deg = 1 OR t_deg = 1, 0, 1) ASC,\n",
        "",
    ).replace(
        "  WHERE h_deg = 1 OR t_deg = 1 OR step_rank = 0 OR exec_rank = 0 OR model_rank = 0\n",
        "  WHERE step_rank = 0 OR exec_rank = 0 OR model_rank = 0\n",
        1,
    )
    self.assertNotEqual(mutant_no_p1_deg1, dedup_sql)
    for ce_name in ("CE5_model", "CE1"):
      ce_mut_ids = [
          r["event_id"]
          for r in _eval_views_in_sqlite(
              topo_cases[ce_name][0],
              dedup_sql=mutant_no_p1_deg1,
          )["dedup"]
      ]
      self.assertGreater(
          len(ce_mut_ids),
          2,
          f"Dropping Pass 1 degree-1 priority must leak on {ce_name}, got {ce_mut_ids}",
      )

    mutant_no_p2_deg1 = dedup_sql.replace(
        "        IF(e.p2_h_deg = 1 OR e.p2_t_deg = 1, 0, 1) ASC,\n",
        "",
    )
    self.assertNotEqual(mutant_no_p2_deg1, dedup_sql)
    ce3_mut_ids = [
        r["event_id"]
        for r in _eval_views_in_sqlite(
            topo_cases["CE3_pass2_residual_deg1"][0],
            dedup_sql=mutant_no_p2_deg1,
        )["dedup"]
    ]
    self.assertEqual(
        ce3_mut_ids,
        ["t2", "t1", "t3", "h3"],
        f"Dropping Pass 2 residual degree-1 priority must leak h3 on CE3, got {ce3_mut_ids}",
    )

    # 6j. Restoring `QUALIFY event_id IS NULL` collapses distinct empty-string
    # event_id rows, and dropping the partial-uncached fallback in either
    # _norm_prompt_token_count or _norm_total_token_count breaks token totals.
    mutant_empty_eid = dedup_sql.replace(
        "  QUALIFY NULLIF(event_id, '') IS NULL\n",
        "  QUALIFY event_id IS NULL\n",
        1,
    )
    self.assertNotEqual(mutant_empty_eid, dedup_sql)
    self.assertEqual(
        len(_eval_views_in_sqlite(edge_step1_rows, dedup_sql=mutant_empty_eid)["dedup"]),
        2,
    )
    mutant_drop_prompt_fallback = dedup_sql.replace(
        "      WHEN raw_uncached_input_token_count IS NOT NULL THEN\n"
        "        COALESCE(\n"
        "          raw_prompt_token_count,\n"
        "          raw_uncached_input_token_count + COALESCE(raw_cached_content_token_count, 0)\n"
        "        )\n",
        "      WHEN raw_uncached_input_token_count IS NOT NULL THEN raw_prompt_token_count\n",
        1,
    )
    self.assertNotEqual(mutant_drop_prompt_fallback, dedup_sql)
    prompt_mut_eval = _eval_views_in_sqlite(
        [edge_step1_rows[2]], dedup_sql=mutant_drop_prompt_fallback
    )
    self.assertIsNone(prompt_mut_eval["dedup"][0]["prompt_token_count"])
    self.assertEqual(prompt_mut_eval["by_model"][0]["prompt_token_count"], 0)
    self.assertEqual(prompt_mut_eval["by_model"][0]["cached_content_token_count"], 1000)

    mutant_drop_cached_in_norm = dedup_sql.replace(
        "          COALESCE(\n"
        "            raw_prompt_token_count,\n"
        "            raw_uncached_input_token_count + COALESCE(raw_cached_content_token_count, 0)\n"
        "          )\n"
        "            + COALESCE(raw_cache_creation_input_token_count, 0)",
        "          COALESCE(raw_prompt_token_count, 0)\n"
        "            + COALESCE(raw_cache_creation_input_token_count, 0)",
        1,
    )
    self.assertNotEqual(mutant_drop_cached_in_norm, dedup_sql)
    self.assertEqual(
        _eval_views_in_sqlite(edge_step1_rows, dedup_sql=mutant_drop_cached_in_norm)[
            "dedup"
        ][2]["total_token_count"],
        5,
    )

    # 6k. Dropping >= 0 causal guard pairs H1 forward-in-time with T2.
    mutant_causal = dedup_sql.replace(
        "      OR TIMESTAMP_DIFF(h.timestamp, t.timestamp, MICROSECOND) >= 0\n",
        "      OR TRUE\n",
        1,
    ).replace(
        "TIMESTAMP_DIFF(h.timestamp, t.timestamp, MICROSECOND)",
        "ABS(TIMESTAMP_DIFF(h.timestamp, t.timestamp, MICROSECOND))",
    )
    self.assertNotEqual(mutant_causal, dedup_sql)
    self.assertEqual(
        [
            r["event_id"]
            for r in _eval_views_in_sqlite(
                topo_cases["S2b_call1_missing_T_call2_flushed_causal_same_call_id"][0],
                dedup_sql=mutant_causal,
            )["dedup"]
        ],
        ["t2"],
    )

    # 6l. Dropping WHERE h_cand_rn = t_cand_rn in Pass 2 causes 2-stage greedy
    # collision to drop (h2, t2) and leak h2 on same-second shared call_index
    # 2-call turns that fall through to Pass 2.
    mutant_rank_pair = dedup_sql.replace("  WHERE h_cand_rn = t_cand_rn\n", "", 1)
    self.assertNotEqual(mutant_rank_pair, dedup_sql)
    pass2_shared_call_rows = [
        _mk_t("t1", "2026-12-03T10:05:01.0Z", 1, call_index=1, model=None),
        _mk_t("t2", "2026-12-03T10:05:01.1Z", 2, call_index=1, model=None),
        _mk_h("h1", "2026-12-03T10:05:01.2Z", call_index=1, model=None),
        _mk_h("h2", "2026-12-03T10:05:01.8Z", call_index=1, model=None),
    ]
    self.assertEqual(
        [
            r["event_id"]
            for r in _eval_views_in_sqlite(
                pass2_shared_call_rows,
                dedup_sql=mutant_rank_pair,
            )["dedup"]
        ],
        ["t1", "t2", "h2"],
    )

    # 6m. Putting time_diff_us ahead of degree-1 leaf priority and exact
    # affinity in Pass 1 locks a mismatched closer pair and leaks the
    # incompatible fallback row on CE1 and Counterexample_B_same_model.
    mutant_time_before_affinity_p1 = dedup_sql.replace(
        "      ORDER BY\n"
        "        IF(h_deg = 1 OR t_deg = 1, 0, 1) ASC,\n"
        "        step_rank ASC,\n"
        "        exec_rank ASC,\n"
        "        model_rank ASC,\n"
        "        time_diff_us ASC,\n",
        "      ORDER BY\n"
        "        time_diff_us ASC,\n"
        "        IF(h_deg = 1 OR t_deg = 1, 0, 1) ASC,\n"
        "        step_rank ASC,\n"
        "        exec_rank ASC,\n"
        "        model_rank ASC,\n",
    )
    self.assertNotEqual(mutant_time_before_affinity_p1, dedup_sql)
    self.assertEqual(
        [
            r["event_id"]
            for r in _eval_views_in_sqlite(
                topo_cases["CE1"][0],
                dedup_sql=mutant_time_before_affinity_p1,
            )["dedup"]
        ],
        ["t1", "t2", "h2"],
    )
    self.assertEqual(
        [
            r["event_id"]
            for r in _eval_views_in_sqlite(
                topo_cases["Counterexample_B_same_model"][0],
                dedup_sql=mutant_time_before_affinity_p1,
            )["dedup"]
        ],
        ["t2", "t1", "h1"],
    )

    # 6n. Dropping LLM_ERROR from _is_transcript_llm leaks hook fallback paired
    # against an LLM_ERROR transcript row with shared call_index.
    mutant_drop_llm_error = dedup_sql.replace(
        "COALESCE(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), FALSE)",
        "COALESCE(event_type IN ('LLM_RESPONSE'), FALSE)",
        1,
    )
    self.assertNotEqual(mutant_drop_llm_error, dedup_sql)
    llm_error_pair = [
        schema.make_row(
            event_type="LLM_ERROR",
            session_id="sess-mut-err",
            invocation_id="sess-mut-err:inv-1",
            event_id="evt-mut-err-t",
            timestamp="2026-12-03T10:02:01.000000Z",
            content={"content": "", "content_bytes": 0},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "call_index": 1,
                "call_index_inferred": False,
                "model": "gemini-2.5-pro",
                "usage_metadata": {"total_token_count": 55},
            },
            status="ERROR",
            error_message="API limit",
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-mut-err",
            invocation_id="sess-mut-err:inv-1",
            event_id="evt-mut-err-h",
            timestamp="2026-12-03T10:02:02.000000Z",
            content={"content": "Partial fallback.", "content_bytes": 17},
            attributes={"source": "hook", "model": "gemini-2.5-pro", "call_index": 1},
        ),
    ]
    self.assertEqual(len(_eval_views_in_sqlite(llm_error_pair)["dedup"]), 1)
    self.assertEqual(
        len(_eval_views_in_sqlite(llm_error_pair, dedup_sql=mutant_drop_llm_error)["dedup"]),
        2,
    )

    # 6o. Dropping invocation_id match or NULLIF(h.invocation_id, '') guard
    # collapses cross-invocation or empty-invocation_id rows.
    mutant_no_inv_eq = dedup_sql.replace("    AND h.invocation_id = t.invocation_id\n", "", 1)
    self.assertNotEqual(mutant_no_inv_eq, dedup_sql)
    self.assertEqual(
        [r["event_id"] for r in _eval_views_in_sqlite(cross_inv_rows[:2], dedup_sql=mutant_no_inv_eq)["dedup"]],
        ["evt-ci-t1"],
    )
    mutant_no_inv_nullif = dedup_sql.replace("    AND NULLIF(h.invocation_id, '') IS NOT NULL\n", "", 1)
    self.assertNotEqual(mutant_no_inv_nullif, dedup_sql)
    self.assertEqual(
        [r["event_id"] for r in _eval_views_in_sqlite(cross_inv_rows[2:4], dedup_sql=mutant_no_inv_nullif)["dedup"]],
        ["evt-ei-t1"],
    )

    # 6p. Defaulting missing (NULL) latency to 0 in v_antigravity_tool_health.sql
    # corrupts timed_calls and weighted/avg latency.
    tool_health_sql_src = (_VIEWS_DIR / "v_antigravity_tool_health.sql").read_text(encoding="utf-8")
    mutant_zero_latency = tool_health_sql_src.replace(
        "    total_latency_ms AS latency_total_ms\n",
        "    COALESCE(total_latency_ms, 0) AS latency_total_ms\n",
        1,
    )
    self.assertNotEqual(mutant_zero_latency, tool_health_sql_src)
    th_mut = _eval_views_in_sqlite(tool_health_rows, tool_health_sql=mutant_zero_latency)
    th_mut_by_day_name = {(r["event_date"], r["tool_name"]): r for r in th_mut["tool_health"]}
    self.assertEqual(th_mut_by_day_name[("2026-12-03", "run_command")]["timed_calls"], 2)
    self.assertEqual(th_mut_by_day_name[("2026-12-03", "run_command")]["avg_latency_ms"], 50.0)
    q3_mut_by_name = {r["tool_name"]: r for r in th_mut["query3_tool_health"]}
    self.assertEqual(q3_mut_by_name["run_command"]["weighted_avg_latency_ms"], 133.3)

  def test_sql_lexer_helpers_respect_quotes_and_comments(self) -> None:
    sample = (
        "WITH demo_cte AS (\n"
        "  -- comment with ) and ;\n"
        "  /* block comment ) ; */\n"
        "  SELECT '--not-a-comment;)' AS a, \"/*not-block;)*/\" AS b\n"
        ")\n"
        "SELECT * FROM demo_cte;\n"
        "SELECT 'second;stmt' AS c;\n"
    )
    stmts = _split_sql_statements(sample)
    self.assertEqual(len(stmts), 2)
    self.assertIn("'--not-a-comment;)'", stmts[0])
    self.assertIn('"/*not-block;)*/"', stmts[0])
    self.assertIn("'second;stmt'", stmts[1])
    cte_body = _extract_cte_body(sample, "demo_cte")
    self.assertIn("'--not-a-comment;)'", cte_body)
    self.assertIn('"/*not-block;)*/"', cte_body)
    self.assertNotIn("SELECT * FROM demo_cte", cte_body)

  def test_looker_studio_blueprint_covers_all_views_pages_and_estimated_cost(self) -> None:
    self.assertTrue(_LOOKER_README.is_file())
    text = _LOOKER_README.read_text(encoding="utf-8")
    for required_view in (
        "v_antigravity_events_dedup",
        "v_antigravity_daily_usage_by_project",
        "v_antigravity_daily_usage_by_model",
        "v_antigravity_daily_usage_by_user",
        "v_antigravity_tool_health",
        "v_antigravity_daily_estimated_cost",
    ):
      self.assertIn(required_view, text)
    for page_heading in (
        "Page 1: Executive Adoption & Estimated Cost Overview",
        "Page 2: Tool Reliability, Exit Codes & Latency",
        "Page 3: Trace Health, Privacy & Governance",
    ):
      self.assertIn(page_heading, text)
    self.assertIn("Estimated USD", text)
    self.assertIn("Estimated Cache Savings", text)
    self.assertIn("Unpriced LLM Calls", text)
    self.assertIn("SUM(IF(has_pricing_rate, 0, llm_calls + llm_errors))", text)
    self.assertIn("Record Count", text)
    self.assertNotIn("COUNT(event_id)", text)
    self.assertIn("BI Engine", text)

    # Audience/dataset isolation choice, fail-fast deploy loop (no pipe masking),
    # cross-source Field ID alignment, weighted latency via timed_calls, and
    # active-developer '(unknown)' exclusion (no bare COUNT_DISTINCT(user_id)).
    deploy_section = _extract_markdown_section(text, "2. One-Minute View Deployment")
    prereq_section = _extract_markdown_section(text, "1. Prerequisites")
    deploy_norm = " ".join(deploy_section.split())
    prereq_norm = " ".join(prereq_section.split())
    self.assertIn("RAW_DATASET", deploy_section)
    self.assertIn("bigquery.datasets.update", text)
    self.assertIn("bigquery.tables.getData", text)
    self.assertIn("bigquery.datasets.get", text)
    self.assertIn("bigquery.datasets.setIamPolicy", text)
    self.assertIn("roles/bigquery.dataOwner", text)
    self.assertIn("roles/bigquery.dataViewer", text)
    self.assertIn("roles/bigquery.dataEditor", text)
    self.assertIn("Who runs view upgrades", prereq_norm)
    self.assertIn("before* Authorized View registration", prereq_norm)
    self.assertIn("default dataset acls", prereq_norm.lower())
    self.assertIn("fine-grained dataset acls", prereq_norm.lower())
    self.assertIn('bq show --dataset_view=ACL "${PROJECT}:${RAW_DATASET}"', prereq_norm)
    self.assertNotIn('bq show --dataset_view=ACL "${PROJECT}:${DATASET}"', prereq_norm)
    self.assertIn("bq update --update_mode=UPDATE_ACL", prereq_norm)
    self.assertIn("enable_fine_grained_dataset_acls_option", prereq_norm)
    self.assertIn("INFORMATION_SCHEMA.EFFECTIVE_PROJECT_OPTIONS", prereq_norm)
    self.assertIn("`${PROJECT}`.`region-${REGION}`.INFORMATION_SCHEMA.EFFECTIVE_PROJECT_OPTIONS", prereq_norm)
    self.assertNotIn("region-{REGION}", prereq_norm)
    self.assertIn("`STRING`", prereq_norm)
    self.assertIn("LOWER(option_value) = 'true'", prereq_norm)
    self.assertIn("`us-central1`", prereq_norm)
    self.assertIn("WHERE LOWER(option_name) LIKE '%acl%'", prereq_norm)
    self.assertIn("case-insensitively", prereq_norm)
    self.assertIn(
        "either no matching project- or organization-level option is set or the option name differs in your environment",
        prereq_norm,
    )
    self.assertIn("BigQuery Console", prereq_norm)
    self.assertIn('bq show --format=prettyjson "${PROJECT}:${RAW_DATASET}"', prereq_norm)
    self.assertNotIn('bq show --format=prettyjson "${PROJECT}:${DATASET}"', prereq_norm)
    prereq_lower = prereq_norm.lower()
    self.assertNotIn("an empty result means", prereq_lower)
    self.assertNotIn("typically default/legacy dataset acls", prereq_lower)
    self.assertNotIn("no explicit project-level override", prereq_lower)
    self.assertNotIn("formats as lowercase", prereq_lower)
    self.assertNotRegex(" ".join(text.split()).lower(), r"bq update[^`\"')]*--dataset_view")
    self.assertIn(
        "https://cloud.google.com/bigquery/docs/authorized-views#required_permissions",
        prereq_norm,
    )
    self.assertRegex(
        prereq_norm.lower(),
        r"default dataset acls(?:(?!\.\s).)*`\{bigquery\.datasets\.get, bigquery\.datasets\.update\}`(?:(?!\.\s).)*on \*\*`\{project\}\.\{raw_dataset\}`\*\*.*"
        r"\*\*both\*\* initial authorized view registration and later `create or replace view` upgrades",
    )
    self.assertRegex(
        prereq_norm.lower(),
        r"fine-grained dataset acls(?:(?!\.\s).)*\*\*both\*\* initial authorized view registration "
        r"\*\*and\*\* later `create or replace view` upgrades of the 4 authorized rollup views "
        r"require `roles/bigquery\.dataviewer` \+ \*\*`bigquery\.datasets\.setiampolicy`\*\*"
        r"(?:(?!\.\s).)*on \*\*`\{project\}\.\{raw_dataset\}`\*\*(?:(?!\.\s).)*`roles/bigquery\.dataeditor`(?:(?!\.\s).)*on `\{dataset\}`",
    )
    self.assertIn(
        "no extra `bigquery.datasets.update` grant on `{dataset}` is needed",
        prereq_norm.lower(),
    )
    self.assertNotRegex(
        prereq_norm.lower(),
        r"requires only `roles/bigquery\.dataviewer`(?:(?!\.\s).)*on `\{raw_dataset\}`",
    )
    self.assertNotRegex(
        prereq_norm.lower(),
        r"grant `roles/bigquery\.dataeditor` \+ minimal custom `\{bigquery\.datasets\.update\}`(?:(?!\.\s).)*on `\{dataset\}`",
    )
    self.assertNotIn(
        "initial authorized view registration still uses `bigquery.datasets.get` + `bigquery.datasets.update`",
        prereq_norm.lower(),
    )
    self.assertIn("4 authorized rollup views", prereq_norm)
    self.assertIn("4 authorized rollup views", deploy_norm)
    self.assertIn("default dataset acls", deploy_norm.lower())
    self.assertIn("fine-grained dataset acls", deploy_norm.lower())
    self.assertIn('bq show --dataset_view=ACL "${PROJECT}:${RAW_DATASET}"', deploy_norm)
    self.assertNotIn('bq show --dataset_view=ACL "${PROJECT}:${DATASET}"', deploy_norm)
    self.assertIn("bq update --update_mode=UPDATE_ACL", deploy_norm)
    self.assertIn("enable_fine_grained_dataset_acls_option", deploy_norm)
    self.assertIn("INFORMATION_SCHEMA.EFFECTIVE_PROJECT_OPTIONS", deploy_norm)
    self.assertIn("`${PROJECT}`.`region-${REGION}`.INFORMATION_SCHEMA.EFFECTIVE_PROJECT_OPTIONS", deploy_norm)
    self.assertNotIn("region-{REGION}", deploy_norm)
    self.assertIn("`STRING`", deploy_norm)
    self.assertIn("LOWER(option_value) = 'true'", deploy_norm)
    self.assertIn("`us-central1`", deploy_norm)
    self.assertIn("WHERE LOWER(option_name) LIKE '%acl%'", deploy_norm)
    self.assertIn("case-insensitively", deploy_norm)
    self.assertIn(
        "either no matching project- or organization-level option is set or the option name differs in your environment",
        deploy_norm,
    )
    self.assertIn("BigQuery Console", deploy_norm)
    self.assertIn('bq show --format=prettyjson "${PROJECT}:${RAW_DATASET}"', deploy_norm)
    self.assertNotIn('bq show --format=prettyjson "${PROJECT}:${DATASET}"', deploy_norm)
    deploy_lower = deploy_norm.lower()
    self.assertNotIn("an empty result means", deploy_lower)
    self.assertNotIn("typically default/legacy dataset acls", deploy_lower)
    self.assertNotIn("no explicit project-level override", deploy_lower)
    self.assertNotIn("formatted as lowercase", deploy_lower)
    looker_full_norm = " ".join(text.split())
    looker_full_lower = looker_full_norm.lower()
    self.assertIn("scans `[@start - 1 DAY, @end + 1 DAY)`", looker_full_norm)
    self.assertIn("within 24 hours of completion", looker_full_norm)
    self.assertIn("with no intervening turn-start", looker_full_norm)
    self.assertIn("falls outside that run's scan window", looker_full_norm)
    self.assertNotIn("more than 24 hours after the original completion", looker_full_lower)
    self.assertNotIn("more than 24 hours apart", looker_full_lower)
    self.assertIn(
        "https://cloud.google.com/bigquery/docs/authorized-views#required_permissions",
        deploy_norm,
    )
    self.assertRegex(
        deploy_norm.lower(),
        r"under \*\*default dataset acls\*\*(?:(?!\.\s).)*`\{bigquery\.datasets\.get, bigquery\.datasets\.update\}`(?:(?!\.\s).)*on \*\*`\$\{raw_dataset\}`\*\*.*"
        r"\*\*both\*\* initial authorized view registration and later `create or replace view` upgrades",
    )
    self.assertRegex(
        deploy_norm.lower(),
        r"under \*\*fine-grained dataset acls\*\*(?:(?!\.\s).)*\*\*both\*\* initial authorized view registration "
        r"\*\*and\*\* later `create or replace view` upgrades require `roles/bigquery\.dataviewer` \+ \*\*`bigquery\.datasets\.setiampolicy`\*\*"
        r"(?:(?!\.\s).)*on \*\*`\$\{raw_dataset\}`\*\*(?:(?!\.\s).)*`roles/bigquery\.dataeditor`(?:(?!\.\s).)*on `\$\{dataset\}`",
    )
    self.assertIn(
        "no extra `bigquery.datasets.update` grant on `${dataset}` is needed",
        deploy_norm.lower(),
    )
    self.assertNotRegex(
        deploy_norm.lower(),
        r"and `bigquery\.datasets\.update`\*\* on \*\*`\$\{dataset\}`\*\*",
    )
    self.assertNotRegex(
        deploy_norm.lower(),
        r"does \*\*not\*\* require `bigquery\.datasets\.update` or `bigquery\.datasets\.setiampolicy` on `\$\{raw_dataset\}`",
    )
    self.assertNotIn(
        "suffices for initial authorized view registration and—under **default dataset acls**",
        deploy_norm.lower(),
    )
    self.assertIn("agent_analytics_raw", deploy_section)
    self.assertIn("agent_analytics_reporting", deploy_section)
    self.assertIn("set -euo pipefail", deploy_section)
    self.assertIn('<<<"${rendered_sql}"', deploy_section)
    self.assertNotIn("| bq ", deploy_section)

    # Audience table and Page 3 isolation note must require every retained raw
    # row to be sanitized (not just current metadata_only ingestion) and call
    # out privacy-mode migrations and shared tables.
    audience_section = _extract_markdown_section(
        text, "First: Choose Your Audience & Dataset Isolation"
    )
    audience_norm = " ".join(audience_section.split()).lower()
    self.assertIn("every retained raw row", audience_norm)
    self.assertNotIn("or ingestion enforces `metadata_only`", audience_norm)
    self.assertIn("from `full` to `metadata_only`", audience_norm)
    self.assertIn("only sanitizes newly written rows", audience_norm)
    self.assertIn("other writers", audience_norm)

    page1_section = _extract_markdown_section(
        text, "Page 1: Executive Adoption & Estimated Cost Overview"
    )
    page2_section = _extract_markdown_section(
        text, "Page 2: Tool Reliability, Exit Codes & Latency"
    )
    page3_section = _extract_markdown_section(
        text, "Page 3: Trace Health, Privacy & Governance"
    )
    page3_norm = " ".join(
        re.sub(r"^>\s*", "", page3_section, flags=re.MULTILINE).split()
    ).lower()
    self.assertIn("every retained raw row", page3_norm)
    self.assertNotIn("or enforce `metadata_only` ingestion on the source table", page3_norm)

    normalized_text = " ".join(
        re.sub(r"^>\s*", "", text, flags=re.MULTILINE).replace("**", "").split()
    )
    self.assertIn("Resource > Manage field names and IDs", normalized_text)
    self.assertIn("Add field override", normalized_text)
    self.assertIn("New ID", normalized_text)
    self.assertIn("Before building charts", normalized_text)
    self.assertNotIn("Manage added data sources > Edit > Field ID", normalized_text)
    self.assertIn("agent_analytics_reporting", normalized_text)
    self.assertRegex(
        page2_section,
        r"`Weighted Avg Latency \(ms\)`\s*=\s*"
        r"`IF\(SUM\(timed_calls\) > 0, SUM\(total_latency_ms\) / SUM\(timed_calls\), NULL\)`",
    )
    self.assertNotIn("avg_latency_ms * calls", text)
    self.assertIn(
        "COUNT_DISTINCT(IF(user_id != '(unknown)', user_id, NULL))",
        page1_section,
    )
    self.assertNotIn("COUNT_DISTINCT(user_id)", text)
    self.assertIn("does not carry `user_id`", normalized_text)
    page1_norm = " ".join(page1_section.split())
    self.assertRegex(
        page1_norm,
        r"\*\*Daily Sessions\*\*.*?Data source:\s*`v_antigravity_daily_usage_by_project`.*?`SUM\(sessions\)`",
    )
    self.assertNotRegex(
        page1_norm,
        r"Data source:\s*`v_antigravity_daily_usage_by_user`(?:(?!\*\*Daily Sessions\*\*).)*`SUM\(sessions\)`",
    )
    by_model_header = (
        (_VIEWS_DIR / "v_antigravity_daily_usage_by_model.sql")
        .read_text(encoding="utf-8")
        .split("CREATE OR REPLACE VIEW", 1)[0]
    )
    self.assertNotIn("lacking both model and usage", by_model_header)
    self.assertIn("'(unknown)'", by_model_header)
    self.assertIn("call_index_inferred = true", by_model_header)
    dedup_header = (
        (_VIEWS_DIR / "v_antigravity_events_dedup.sql")
        .read_text(encoding="utf-8")
        .split("CREATE OR REPLACE VIEW", 1)[0]
    )
    self.assertIn("call_index_inferred = true", dedup_header)
    self.assertIn("is_hook_fallback = TRUE", dedup_header)

  def test_late_flushed_undated_planner_step_collapses_end_to_end_with_real_writer(
      self,
  ) -> None:
    """Runs real hook_entrypoint + dedup/daily views on a late undated PLANNER_RESPONSE."""
    ws = self.root / "late_undated_ws"
    ws.mkdir()
    plugin_data = self.root / "late_undated_pd"
    plugin_data.mkdir()
    gpath = config.save_global_config(
        {
            "defaults": {
                "enabled": True,
                "gcp_project": "demo-gcp",
                "dataset": "agent_analytics",
                "agy_project": "proj-late-undated",
                "privacy_mode": "full",
            }
        },
        env=self.base_env,
    )
    env = {
        **self.base_env,
        "PLUGIN_DATA": str(plugin_data),
        "BQAA_CONFIG_PATH": str(gpath),
    }
    conv_id = "conv-late-undated"
    # Exercise BOTH real PostInvocation fallback shapes:
    #   (a) stepIdx omitted (the normal Antigravity PostInvocation payload, carrying call_index only)
    #   (b) stepIdx=1 populated (carrying both call_index and step_index)
    for idx_label, post_inv_extra in (("no_step_idx", {}), ("with_step_idx", {"stepIdx": 1})):
      sub_pd = plugin_data / idx_label
      sub_pd.mkdir()
      sub_env = {**env, "PLUGIN_DATA": str(sub_pd)}
      sub_tfile = self.root / f"late_undated_{idx_label}.jsonl"
      sub_tfile.write_text(
          json.dumps({
              "step_index": 0,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "content": "Say ok",
          }) + "\n",
          encoding="utf-8",
      )
      sub_conv_id = f"{conv_id}-{idx_label}"
      emitted: list[dict[str, object]] = []

      def fire(
          event: str,
          _conv_id: str = sub_conv_id,
          _tfile: Path = sub_tfile,
          _env: dict[str, str] = sub_env,
          _out: list[dict[str, object]] = emitted,
          **fields: object,
      ) -> None:
        payload = {
            "conversationId": _conv_id,
            "workspacePaths": [str(ws)],
            "transcriptPath": str(_tfile),
            **fields,
        }
        hook_entrypoint.handle_hook(
            event,
            payload,
            env=_env,
            enqueue_fn=lambda _c, r: _out.extend(r),
            drainer_fn=lambda _c: False,
        )

      fire("SessionStart")
      fire("PreInvocation", invocationNum=1, lastUserInput="Say ok", modelName="gemini-2.5-pro")
      # PostInvocation fires BEFORE PLANNER_RESPONSE flushes -> hook fallback row.
      fire(
          "PostInvocation",
          invocationNum=1,
          modelOutput="ok",
          modelName="gemini-2.5-pro",
          **post_inv_extra,
      )
      time.sleep(0.02)
      # Undated PLANNER_RESPONSE (no created_at) flushes later at Stop with 9 tokens.
      with sub_tfile.open("a", encoding="utf-8") as fh:
        fh.write(
            json.dumps({
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "ok",
                "input_tokens": 6,
                "output_tokens": 3,
            }) + "\n"
        )
      fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

      llm_rows = [r for r in emitted if r["event_type"] == "LLM_RESPONSE"]
      self.assertEqual(
          len(llm_rows),
          2,
          f"[{idx_label}] Expected hook fallback + late transcript: {llm_rows}",
      )
      hook_rows = [r for r in llm_rows if json.loads(str(r["attributes"])).get("source") == "hook"]
      tx_rows = [r for r in llm_rows if json.loads(str(r["attributes"])).get("source") != "hook"]
      self.assertEqual(len(hook_rows), 1)
      self.assertEqual(len(tx_rows), 1)
      hook_attrs = json.loads(str(hook_rows[0]["attributes"]))
      if idx_label == "no_step_idx":
        self.assertNotIn("step_index", hook_attrs)
        self.assertEqual(hook_attrs.get("call_index"), 1)
      else:
        self.assertEqual(hook_attrs.get("step_index"), 1)
      # Confirm the late undated step actually got stamped strictly AFTER the hook row.
      self.assertGreater(str(tx_rows[0]["timestamp"]), str(hook_rows[0]["timestamp"]))

      eval_res = _eval_views_in_sqlite(emitted)
      dedup_llms = [r for r in eval_res["dedup"] if r["event_type"] == "LLM_RESPONSE"]
      self.assertEqual(len(dedup_llms), 1, f"[{idx_label}] Expected 1 dedup LLM row, got {dedup_llms}")
      self.assertEqual(dedup_llms[0]["is_hook_fallback"], 0)
      self.assertEqual(dedup_llms[0]["total_token_count"], 9)
      self.assertEqual(dedup_llms[0]["model"], "gemini-2.5-pro")
      self.assertEqual(
          [
              (r["model"], r["llm_calls"], r["total_token_count"])
              for r in eval_res["by_model"]
          ],
          [("gemini-2.5-pro", 1, 9)],
      )

    # Mismatched non-null step_index (hook step_index=99 vs late transcript step_index=1)
    # MUST NOT collapse even when transcript_pending=true and call_index matches.
    mismatch_step_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-mismatch-step-late",
            invocation_id="sess-mismatch-step-late:inv-1",
            event_id="evt-mm-h1",
            timestamp="2026-12-03T10:00:01.000000Z",
            content={"content": "ok", "content_bytes": 2},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
                "step_index": 99,
                "agy_project": "proj-mismatch-step-late",
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-mismatch-step-late",
            invocation_id="sess-mismatch-step-late:inv-1",
            event_id="evt-mm-t1",
            timestamp="2026-12-03T10:00:05.000000Z",
            content={"content": "ok", "content_bytes": 2},
            attributes={
                "source": "MODEL",
                "step_type": "PLANNER_RESPONSE",
                "call_index": 0,
                "step_index": 1,
                "agy_project": "proj-mismatch-step-late",
                "usage_metadata": {
                    "prompt_token_count": 6,
                    "uncached_input_token_count": 6,
                    "candidates_token_count": 3,
                    "total_token_count": 9,
                },
            },
        ),
    ]
    mm_res = _eval_views_in_sqlite(mismatch_step_rows)
    self.assertEqual(
        {r["event_id"] for r in mm_res["dedup"]},
        {"evt-mm-h1", "evt-mm-t1"},
    )

    # Non-unique late-match guard (= 1, never >= 1):
    # (1) Two distinct hook callbacks sharing (call_index, step_index) + 1 late transcript
    #     must NOT ambiguously collapse either hook row.
    non_unique_late_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-nonunique-late",
            invocation_id="sess-nonunique-late:inv-1",
            event_id="evt-nu-h1",
            timestamp="2026-12-03T10:00:01.000000Z",
            content={"content": "first", "content_bytes": 5},
            attributes={
                "source": "hook",
                "model": "gemini-2.5-pro",
                "call_index": 0,
                "step_index": 1,
                "agy_project": "proj-nonunique-late",
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-nonunique-late",
            invocation_id="sess-nonunique-late:inv-1",
            event_id="evt-nu-h2",
            timestamp="2026-12-03T10:00:02.000000Z",
            content={"content": "second", "content_bytes": 6},
            attributes={
                "source": "hook",
                "model": "gemini-2.5-pro",
                "call_index": 0,
                "step_index": 1,
                "agy_project": "proj-nonunique-late",
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-nonunique-late",
            invocation_id="sess-nonunique-late:inv-1",
            event_id="evt-nu-t1",
            timestamp="2026-12-03T10:00:05.000000Z",
            content={"content": "late", "content_bytes": 4},
            attributes={
                "source": "MODEL",
                "step_type": "PLANNER_RESPONSE",
                "model": "gemini-2.5-pro",
                "call_index": 0,
                "step_index": 1,
                "agy_project": "proj-nonunique-late",
                "usage_metadata": {
                    "prompt_token_count": 6,
                    "uncached_input_token_count": 6,
                    "candidates_token_count": 3,
                    "total_token_count": 9,
                },
            },
        ),
    ]
    nu_res = _eval_views_in_sqlite(non_unique_late_rows)
    self.assertEqual(
        {r["event_id"] for r in nu_res["dedup"]},
        {"evt-nu-h1", "evt-nu-h2", "evt-nu-t1"},
    )

    # (2) Two distinct stepIdx-less transcript_pending hooks sharing call_index
    #     + 1 late transcript must NOT collapse either hook row.
    nu_nostep_hooks = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-nu-nostep-h",
            invocation_id="sess-nu-nostep-h:inv-1",
            event_id="evt-nuh-h1",
            timestamp="2026-12-03T10:00:01.000000Z",
            content={"content": "first", "content_bytes": 5},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
                "agy_project": "proj-nu-nostep-h",
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-nu-nostep-h",
            invocation_id="sess-nu-nostep-h:inv-1",
            event_id="evt-nuh-h2",
            timestamp="2026-12-03T10:00:02.000000Z",
            content={"content": "second", "content_bytes": 6},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
                "agy_project": "proj-nu-nostep-h",
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-nu-nostep-h",
            invocation_id="sess-nu-nostep-h:inv-1",
            event_id="evt-nuh-t1",
            timestamp="2026-12-03T10:00:05.000000Z",
            content={"content": "late", "content_bytes": 4},
            attributes={
                "source": "MODEL",
                "step_type": "PLANNER_RESPONSE",
                "model": "gemini-2.5-pro",
                "call_index": 0,
                "step_index": 1,
                "agy_project": "proj-nu-nostep-h",
                "usage_metadata": {
                    "prompt_token_count": 6,
                    "uncached_input_token_count": 6,
                    "candidates_token_count": 3,
                    "total_token_count": 9,
                },
            },
        ),
    ]
    self.assertEqual(
        {r["event_id"] for r in _eval_views_in_sqlite(nu_nostep_hooks)["dedup"]},
        {"evt-nuh-h1", "evt-nuh-h2", "evt-nuh-t1"},
    )

    # (3) Two late transcripts (transcript_cnt = 2) alongside 1 hook MUST NOT
    #     collapse — both when hook has step_index AND when hook omits step_index.
    for case_name, hook_step, t2_step in (
        ("two_late_tx_with_step", 1, 1),
        ("two_late_tx_no_step", None, 2),
    ):
      h_attrs: dict[str, object] = {
          "source": "hook",
          "transcript_pending": True,
          "model": "gemini-2.5-pro",
          "call_index": 0,
          "agy_project": f"proj-{case_name}",
      }
      if hook_step is not None:
        h_attrs["step_index"] = hook_step
      two_tx_rows = [
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id=f"sess-{case_name}",
              invocation_id=f"sess-{case_name}:inv-1",
              event_id=f"evt-{case_name}-h1",
              timestamp="2026-12-03T10:00:01.000000Z",
              content={"content": "hook", "content_bytes": 4},
              attributes=h_attrs,
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id=f"sess-{case_name}",
              invocation_id=f"sess-{case_name}:inv-1",
              event_id=f"evt-{case_name}-t1",
              timestamp="2026-12-03T10:00:05.000000Z",
              content={"content": "late-1", "content_bytes": 6},
              attributes={
                  "source": "MODEL",
                  "step_type": "PLANNER_RESPONSE",
                  "model": "gemini-2.5-pro",
                  "call_index": 0,
                  "step_index": 1,
                  "agy_project": f"proj-{case_name}",
                  "usage_metadata": {
                      "prompt_token_count": 6,
                      "uncached_input_token_count": 6,
                      "candidates_token_count": 3,
                      "total_token_count": 9,
                  },
              },
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id=f"sess-{case_name}",
              invocation_id=f"sess-{case_name}:inv-1",
              event_id=f"evt-{case_name}-t2",
              timestamp="2026-12-03T10:00:06.000000Z",
              content={"content": "late-2", "content_bytes": 6},
              attributes={
                  "source": "MODEL",
                  "step_type": "PLANNER_RESPONSE",
                  "model": "gemini-2.5-pro",
                  "call_index": 0,
                  "step_index": t2_step,
                  "agy_project": f"proj-{case_name}",
                  "usage_metadata": {
                      "prompt_token_count": 4,
                      "uncached_input_token_count": 4,
                      "candidates_token_count": 2,
                      "total_token_count": 6,
                  },
              },
          ),
      ]
      two_tx_res = _eval_views_in_sqlite(two_tx_rows)
      self.assertEqual(
          {r["event_id"] for r in two_tx_res["dedup"]},
          {f"evt-{case_name}-h1", f"evt-{case_name}-t1", f"evt-{case_name}-t2"},
          f"[{case_name}] Expected 2 late transcripts + 1 hook to stay uncollapsed",
      )

    # (4) Mixed hooks sharing call_index=0: a stepIdx-less transcript_pending hook
    #     MUST NOT hijack a late transcript that has an exact step_index match with
    #     another hook.
    mixed_hooks_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-mixed-late",
            invocation_id="sess-mixed-late:inv-1",
            event_id="evt-mix-h-step",
            timestamp="2026-12-03T10:00:01.000000Z",
            content={"content": "step-matched", "content_bytes": 12},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
                "step_index": 1,
                "agy_project": "proj-mixed-late",
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-mixed-late",
            invocation_id="sess-mixed-late:inv-1",
            event_id="evt-mix-h-nostep",
            timestamp="2026-12-03T10:00:02.000000Z",
            content={"content": "unindexed", "content_bytes": 9},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-flash",
                "call_index": 0,
                "agy_project": "proj-mixed-late",
            },
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            session_id="sess-mixed-late",
            invocation_id="sess-mixed-late:inv-1",
            event_id="evt-mix-t1",
            timestamp="2026-12-03T10:00:05.000000Z",
            content={"content": "step-matched", "content_bytes": 12},
            attributes={
                "source": "MODEL",
                "step_type": "PLANNER_RESPONSE",
                "call_index": 0,
                "step_index": 1,
                "agy_project": "proj-mixed-late",
                "usage_metadata": {
                    "prompt_token_count": 6,
                    "uncached_input_token_count": 6,
                    "candidates_token_count": 3,
                    "total_token_count": 9,
                },
            },
        ),
    ]
    mix_res = _eval_views_in_sqlite(mixed_hooks_rows)
    self.assertEqual(
        {r["event_id"] for r in mix_res["dedup"]},
        {"evt-mix-h-nostep", "evt-mix-t1"},
    )
    mix_tx = [r for r in mix_res["dedup"] if r["event_id"] == "evt-mix-t1"][0]
    self.assertEqual(mix_tx["model"], "gemini-2.5-pro")

    # (5) Ordinary time-ordered branch (h.timestamp >= t.timestamp) MUST NOT
    #     pair rows on invalid negative step_index or call_index (-1), even when
    #     the other index matches or the peer leaves the negative index NULL.
    for neg_label, neg_t_attrs, neg_h_attrs in (
        ("neg_step_causal", {"step_index": -1}, {"step_index": -1}),
        ("neg_call_causal", {"call_index": -1}, {"call_index": -1}),
        (
            "neg_step_on_tx_with_matching_call",
            {"call_index": 0, "step_index": -1},
            {"call_index": 0},
        ),
        (
            "neg_call_on_hook_with_matching_step",
            {"step_index": 1},
            {"call_index": -1, "step_index": 1},
        ),
    ):
      neg_rows = [
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id=f"sess-{neg_label}",
              invocation_id=f"sess-{neg_label}:inv-1",
              event_id=f"evt-{neg_label}-t1",
              timestamp="2026-12-03T10:00:01.000000Z",
              content={"content": "tx", "content_bytes": 2},
              attributes={
                  "source": "MODEL",
                  "step_type": "PLANNER_RESPONSE",
                  "model": "gemini-2.5-pro",
                  "agy_project": f"proj-{neg_label}",
                  "usage_metadata": {
                      "prompt_token_count": 6,
                      "uncached_input_token_count": 6,
                      "candidates_token_count": 3,
                      "total_token_count": 9,
                  },
                  **neg_t_attrs,
              },
          ),
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id=f"sess-{neg_label}",
              invocation_id=f"sess-{neg_label}:inv-1",
              event_id=f"evt-{neg_label}-h1",
              timestamp="2026-12-03T10:00:05.000000Z",
              content={"content": "hook", "content_bytes": 4},
              attributes={
                  "source": "hook",
                  "model": "gemini-2.5-pro",
                  "agy_project": f"proj-{neg_label}",
                  **neg_h_attrs,
              },
          ),
      ]
      neg_res = _eval_views_in_sqlite(neg_rows)
      self.assertEqual(
          {r["event_id"] for r in neg_res["dedup"]},
          {f"evt-{neg_label}-t1", f"evt-{neg_label}-h1"},
          f"[{neg_label}] Negative index must not collapse in time-ordered branch",
      )

    # (6) Uniqueness windows MUST exclude invalid negative-index siblings so a
    #     valid late pair still collapses cleanly.
    for sib_label, h_valid_attrs, bad_sib_row in (
        (
            "invalid_neg_call_hook_sibling",
            {"source": "hook", "transcript_pending": True, "model": "gemini-2.5-pro", "call_index": 0, "step_index": 1, "agy_project": "proj-sib-1"},
            schema.make_row(
                event_type="LLM_RESPONSE",
                session_id="sess-sib-1",
                invocation_id="sess-sib-1:inv-1",
                event_id="evt-sib-1-hbad",
                timestamp="2026-12-03T10:00:02.000000Z",
                content={"content": "bad", "content_bytes": 3},
                attributes={"source": "hook", "transcript_pending": True, "model": "gemini-2.5-pro", "call_index": -1, "step_index": 1, "agy_project": "proj-sib-1"},
            ),
        ),
        (
            "invalid_neg_step_tx_sibling",
            {"source": "hook", "transcript_pending": True, "model": "gemini-2.5-pro", "call_index": 0, "agy_project": "proj-sib-2"},
            schema.make_row(
                event_type="LLM_RESPONSE",
                session_id="sess-sib-2",
                invocation_id="sess-sib-2:inv-1",
                event_id="evt-sib-2-tbad",
                timestamp="2026-12-03T10:00:06.000000Z",
                content={"content": "bad", "content_bytes": 3},
                attributes={
                    "source": "MODEL",
                    "step_type": "PLANNER_RESPONSE",
                    "model": "gemini-2.5-pro",
                    "call_index": 0,
                    "call_index_inferred": False,
                    "step_index": -1,
                    "agy_project": "proj-sib-2",
                    "usage_metadata": {"prompt_token_count": 1, "uncached_input_token_count": 1, "candidates_token_count": 1, "total_token_count": 2},
                },
            ),
        ),
    ):
      sid = str(bad_sib_row["session_id"])
      iid = str(bad_sib_row["invocation_id"])
      sib_rows = [
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id=sid,
              invocation_id=iid,
              event_id=f"evt-{sib_label}-hvalid",
              timestamp="2026-12-03T10:00:01.000000Z",
              content={"content": "valid", "content_bytes": 5},
              attributes=h_valid_attrs,
          ),
          bad_sib_row,
          schema.make_row(
              event_type="LLM_RESPONSE",
              session_id=sid,
              invocation_id=iid,
              event_id=f"evt-{sib_label}-tvalid",
              timestamp="2026-12-03T10:00:05.000000Z",
              content={"content": "valid", "content_bytes": 5},
              attributes={
                  "source": "MODEL",
                  "step_type": "PLANNER_RESPONSE",
                  "call_index": 0,
                  "call_index_inferred": False,
                  "step_index": 1,
                  "agy_project": str(h_valid_attrs["agy_project"]),
                  "usage_metadata": {"prompt_token_count": 6, "uncached_input_token_count": 6, "candidates_token_count": 3, "total_token_count": 9},
              },
          ),
      ]
      sib_res = _eval_views_in_sqlite(sib_rows)
      self.assertEqual(
          {r["event_id"] for r in sib_res["dedup"]},
          {str(bad_sib_row["event_id"]), f"evt-{sib_label}-tvalid"},
          f"[{sib_label}] Invalid negative-index sibling must not block valid late pair",
      )

    # (7) Two-call turn with Call 0 pending text fallback + Call 1 continuation
    #     planner step (no native call_index): Call 1 MUST NOT steal Call 0's
    #     call_index or erase Call 0 in v_antigravity_events_dedup / daily rollup
    #     across full/metadata_only modes and PostInvocation / PostToolUse /
    #     direct Stop / late Call 0 flush / ambiguous text continuation paths.
    for privacy, tail_via in (
        ("full", "post_invocation"),
        ("full", "stop_direct"),
        ("full", "post_tool_use"),
        ("full", "mixed_text_tool_post_tool_use"),
        ("full", "mixed_text_tool_stop_direct"),
        ("full", "text_only_post_tool_use"),
        ("full", "text_only_stop_direct"),
        ("full", "matching_text_inferred_stays_separate"),
        ("full", "single_call_late_flush_collapses"),
        ("full", "single_call_text_and_tool_collapses"),
        ("full", "late_call0_flush_bounded"),
        ("full", "ambiguous_text_post_invocation"),
        ("full", "ambiguous_text_post_invocation_then_late_call0"),
        ("full", "ambiguous_thinking_post_invocation"),
        ("full", "call0_flushes_during_call1_post_invocation"),
        ("metadata_only", "post_invocation"),
        ("metadata_only", "stop_direct"),
        ("metadata_only", "mixed_text_tool_post_tool_use"),
        ("metadata_only", "mixed_text_tool_stop_direct"),
        ("metadata_only", "text_only_post_tool_use"),
        ("metadata_only", "text_only_stop_direct"),
        ("metadata_only", "matching_text_inferred_stays_separate"),
        ("metadata_only", "single_call_late_flush_collapses"),
        ("metadata_only", "ambiguous_text_post_invocation"),
        ("metadata_only", "ambiguous_text_post_invocation_then_late_call0"),
        ("metadata_only", "ambiguous_thinking_post_invocation"),
        ("metadata_only", "call0_flushes_during_call1_post_invocation"),
    ):
        tc_label = f"twocall_{privacy}_{tail_via}"
        tc_pd = plugin_data / tc_label
        tc_pd.mkdir()
        tc_gpath = config.save_global_config(
            {
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp",
                    "dataset": "agent_analytics",
                    "agy_project": f"proj-{tc_label}",
                    "privacy_mode": privacy,
                }
            },
            env={**self.base_env, "BQAA_CONFIG_PATH": str(self.root / f"cfg_{tc_label}.json")},
        )
        tc_env = {
            **self.base_env,
            "PLUGIN_DATA": str(tc_pd),
            "BQAA_CONFIG_PATH": str(tc_gpath),
        }
        tc_tfile = self.root / f"{tc_label}.jsonl"
        tc_tfile.write_text(
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "check repo",
            }) + "\n",
            encoding="utf-8",
        )
        tc_emitted: list[dict[str, object]] = []

        def tc_fire(
            event: str,
            _cid: str = f"conv-{tc_label}",
            _tf: Path = tc_tfile,
            _ev: dict[str, str] = tc_env,
            _out: list[dict[str, object]] = tc_emitted,
            **fields: object,
        ) -> None:
          hook_entrypoint.handle_hook(
              event,
              {
                  "conversationId": _cid,
                  "workspacePaths": [str(ws)],
                  "transcriptPath": str(_tf),
                  "executionId": f"exec-{_cid}",
                  **fields,
              },
              env=_ev,
              enqueue_fn=lambda _c, r: _out.extend(r),
              drainer_fn=lambda _c: False,
          )

        tc_fire("SessionStart")
        tc_fire("PreInvocation", invocationNum=0, lastUserInput="check repo", modelName="gemini-2.5-pro")
        post0_extra: dict[str, object] = {}
        if tail_via == "late_call0_flush_bounded":
          post0_extra["stepIdx"] = 1
        tc_fire(
            "PostInvocation",
            invocationNum=0,
            modelOutput="Let me check.",
            modelName="gemini-2.5-pro",
            **post0_extra,
        )
        time.sleep(0.02)
        if tail_via in ("single_call_text_and_tool_collapses", "single_call_late_flush_collapses"):
          step_payload: dict[str, object] = {
              "step_index": 1,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": "Let me check.",
              "input_tokens": 10,
              "output_tokens": 4,
          }
          if tail_via == "single_call_text_and_tool_collapses":
            step_payload["tool_calls"] = [{"id": "tc-0", "name": "list_dir", "args": {}}]
          with tc_tfile.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(step_payload) + "\n")
          tc_fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
        else:
          tc_fire("PreInvocation", invocationNum=1, modelName="gemini-2.5-pro")
          call1_step: dict[str, object] = {
              "step_index": (
                  2
                  if tail_via in (
                      "late_call0_flush_bounded",
                      "ambiguous_text_post_invocation_then_late_call0",
                  )
                  else 1
              ),
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "input_tokens": 10 if tail_via == "call0_flushes_during_call1_post_invocation" else 20,
              "output_tokens": 4 if tail_via == "call0_flushes_during_call1_post_invocation" else 5,
          }
          if tail_via in (
              "ambiguous_text_post_invocation",
              "ambiguous_text_post_invocation_then_late_call0",
          ):
            call1_step["content"] = "Done checking."
          elif tail_via == "ambiguous_thinking_post_invocation":
            call1_step["content"] = ""
            call1_step["thinking"] = "Checking repository state."
          elif tail_via == "call0_flushes_during_call1_post_invocation":
            call1_step["content"] = "Let me check."
          elif tail_via in ("mixed_text_tool_post_tool_use", "mixed_text_tool_stop_direct"):
            call1_step["content"] = "Checking file."
            call1_step["tool_calls"] = [{"id": "tc-1", "name": "run_command", "args": {"cmd": "ls"}}]
          elif tail_via in ("text_only_post_tool_use", "text_only_stop_direct"):
            call1_step["content"] = "Final answer."
          elif tail_via == "matching_text_inferred_stays_separate":
            call1_step["content"] = "Let me check."
          else:
            call1_step["tool_calls"] = [{"id": "tc-1", "name": "run_command", "args": {"cmd": "ls"}}]
          with tc_tfile.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(call1_step) + "\n")
          if tail_via in ("post_tool_use", "mixed_text_tool_post_tool_use", "text_only_post_tool_use"):
            tc_fire(
                "PostToolUse",
                toolName="run_command",
                toolCallId="tc-1",
                toolStatus="DONE",
            )
          if tail_via in ("post_invocation", "late_call0_flush_bounded"):
            tc_fire("PostInvocation", invocationNum=1, modelOutput="", modelName="gemini-2.5-pro")
          elif tail_via in (
              "ambiguous_text_post_invocation",
              "ambiguous_text_post_invocation_then_late_call0",
              "call0_flushes_during_call1_post_invocation",
          ):
            tc_fire(
                "PostInvocation",
                invocationNum=1,
                modelOutput="Done checking.",
                modelName="gemini-2.5-pro",
            )
          elif tail_via == "ambiguous_thinking_post_invocation":
            tc_fire(
                "PostInvocation",
                invocationNum=1,
                modelOutput="",
                modelThinking="Checking repository state.",
                modelName="gemini-2.5-pro",
            )
          if tail_via in (
              "late_call0_flush_bounded",
              "ambiguous_text_post_invocation_then_late_call0",
          ):
            late_call0_step: dict[str, object] = {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "status": "DONE",
                "content": "Let me check.",
                "input_tokens": 10,
                "output_tokens": 4,
            }
            if tail_via == "late_call0_flush_bounded":
              late_call0_step["tool_calls"] = [{"id": "tc-0", "name": "list_dir", "args": {}}]
            with tc_tfile.open("a", encoding="utf-8") as fh:
              fh.write(json.dumps(late_call0_step) + "\n")
          tc_fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

        tc_eval = _eval_views_in_sqlite(tc_emitted)
        tc_dedup_llms = [r for r in tc_eval["dedup"] if r["event_type"] == "LLM_RESPONSE"]
        single_expected = tail_via in (
            "single_call_text_and_tool_collapses",
            "single_call_late_flush_collapses",
        )
        by_elim_expected = tail_via == "call0_flushes_during_call1_post_invocation"
        expected_calls = 1 if single_expected else (3 if by_elim_expected else 2)
        self.assertEqual(
            len(tc_dedup_llms),
            expected_calls,
            f"[{tc_label}] Expected {expected_calls} LLM call(s) after dedup, got {tc_dedup_llms}",
        )
        self.assertEqual(
            sum(r["llm_calls"] for r in tc_eval["by_model"]),
            expected_calls,
            f"[{tc_label}] Daily model rollup must count {expected_calls} call(s), got {tc_eval['by_model']}",
        )
        expected_tokens = (
            14
            if tail_via in (
                "single_call_text_and_tool_collapses",
                "single_call_late_flush_collapses",
                "call0_flushes_during_call1_post_invocation",
            )
            else (
                39
                if tail_via in (
                    "late_call0_flush_bounded",
                    "ambiguous_text_post_invocation_then_late_call0",
                )
                else 25
            )
        )
        self.assertEqual(
            sum(r["total_token_count"] for r in tc_eval["by_model"]),
            expected_tokens,
            f"[{tc_label}] Daily model rollup must keep expected tokens ({expected_tokens})",
        )
        if single_expected or tail_via in (
            "late_call0_flush_bounded",
            "ambiguous_text_post_invocation_then_late_call0",
        ):
          self.assertEqual(
              sum(r["is_hook_fallback"] for r in tc_dedup_llms),
              0,
              f"[{tc_label}] Real Call 0 transcript row must collapse Call 0 hook fallback",
          )
        elif tail_via == "call0_flushes_during_call1_post_invocation":
          # By-elimination assigns call_index=0 with call_index_inferred=True so
          # Call 1's hook fallback is never stolen and unconfirmed Call 0 hook
          # fallback stays preserved alongside the inferred MODEL row.
          self.assertEqual(
              sum(r["is_hook_fallback"] for r in tc_dedup_llms),
              2,
              f"[{tc_label}] Unconfirmed by-elimination match must preserve both hook fallbacks",
          )
        tx_emitted_llms = [
            json.loads(str(r["attributes"]))
            for r in tc_emitted
            if r["event_type"] == "LLM_RESPONSE"
            and json.loads(str(r["attributes"])).get("source") != "hook"
        ]
        if tail_via == "single_call_late_flush_collapses":
          self.assertFalse(
              any(a.get("call_index_inferred") for a in tx_emitted_llms),
              f"[{tc_label}] Unambiguous single-call late flush must not set call_index_inferred",
          )
        elif tail_via in (
            "mixed_text_tool_post_tool_use",
            "mixed_text_tool_stop_direct",
            "text_only_post_tool_use",
            "text_only_stop_direct",
            "matching_text_inferred_stays_separate",
            "call0_flushes_during_call1_post_invocation",
        ):
          self.assertEqual(
              [a.get("call_index_inferred") for a in tx_emitted_llms],
              [True],
              f"[{tc_label}] Ambiguous or by-elimination match must stamp call_index_inferred=True",
          )

  @unittest.skipIf(os.name == "nt", "executes POSIX bash README recipes")
  def test_readme_bash_recipes_execute_cleanly_with_recording_stubs(self) -> None:
    """Executes fenced Bash blocks from examples & Looker READMEs with stub CLIs."""
    repo_root = _PLUGIN_ROOT.parent.parent
    stub_dir = self.root / "bin_stubs"
    stub_dir.mkdir()
    log_file = self.root / "cli_calls.jsonl"

    # Recording stub script shared by bq and gcloud (logs argv + stdin).
    stub_body = (
        f"#!{sys.executable}\n"
        "import json, os, pathlib, sys\n"
        "tool = pathlib.Path(sys.argv[0]).name\n"
        "args = sys.argv[1:]\n"
        "stdin_data = '' if sys.stdin.isatty() else sys.stdin.read()\n"
        "rec = {'tool': tool, 'args': args, 'stdin': stdin_data}\n"
        "with open(os.environ['STUB_LOG'], 'a', encoding='utf-8') as fh:\n"
        "    fh.write(json.dumps(rec) + '\\n')\n"
        "if tool == 'bq' and 'show' in args:\n"
        "    sys.exit(int(os.environ.get('STUB_BQ_SHOW_RC', '0')))\n"
        "if tool == 'gcloud' and args[:3] == ['iam', 'roles', 'describe']:\n"
        "    sys.exit(int(os.environ.get('STUB_GCLOUD_DESCRIBE_RC', '0')))\n"
        "sys.exit(0)\n"
    )
    for name in ("bq", "gcloud"):
      p = stub_dir / name
      p.write_text(stub_body, encoding="utf-8")
      p.chmod(0o755)

    def _run_bash(script: str, *, extra_env: dict[str, str], prepend_bin: Path = stub_dir) -> tuple[subprocess.CompletedProcess[str], list[dict[str, object]]]:
      if log_file.exists():
        log_file.unlink()
      run_env = dict(os.environ)
      run_env["PATH"] = f"{prepend_bin}{os.pathsep}{stub_dir}{os.pathsep}{run_env.get('PATH', '')}"
      run_env["STUB_LOG"] = str(log_file)
      run_env["PYTHONDONTWRITEBYTECODE"] = "1"
      run_env.update(extra_env)
      script_file = self.root / "run_recipe.sh"
      script_file.write_text(script, encoding="utf-8")
      proc = subprocess.run(
          ["bash", str(script_file)],
          stdin=subprocess.DEVNULL,
          cwd=str(repo_root),
          env=run_env,
          text=True,
          capture_output=True,
          check=False,
      )
      calls: list[dict[str, object]] = []
      if log_file.exists():
        for line in log_file.read_text(encoding="utf-8").splitlines():
          if line.strip():
            calls.append(json.loads(line))
      return proc, calls

    # 1. examples/README.md Recipe A: test BOTH create and update branches.
    examples_text = (_EXAMPLES_DIR / "README.md").read_text(encoding="utf-8")
    recipe_a = _extract_markdown_section(
        examples_text,
        "Recipe A: Strict Write-Only Ingestion (Pre-Created Table, Recommended for Teams)",
    )
    recipe_a_fences = re.findall(r"```bash\n([\s\S]*?)```", recipe_a)
    self.assertEqual(len(recipe_a_fences), 1)
    recipe_a_script = recipe_a_fences[0]

    for mode, desc_rc, show_rc, expected_verb in (
        ("create", "1", "1", "create"),
        ("update", "0", "0", "update"),
    ):
      with self.subTest(recipe="A", mode=mode):
        proc, calls = _run_bash(
            recipe_a_script,
            extra_env={"STUB_GCLOUD_DESCRIBE_RC": desc_rc, "STUB_BQ_SHOW_RC": show_rc},
        )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)
        bq_mk = [c for c in calls if c["tool"] == "bq" and "mk" in c["args"]]
        self.assertEqual(len(bq_mk), 1 if mode == "create" else 0)
        bq_queries = [c for c in calls if c["tool"] == "bq" and "query" in c["args"]]
        self.assertEqual(len(bq_queries), 1)
        ddl_stdin = str(bq_queries[0]["stdin"])
        self.assertIn("CREATE TABLE IF NOT EXISTS", ddl_stdin)
        self.assertNotIn("{PROJECT}", ddl_stdin)
        self.assertNotIn("{DATASET}", ddl_stdin)
        self.assertNotIn("{TABLE}", ddl_stdin)

        writer_role_calls = [
            c for c in calls
            if c["tool"] == "gcloud"
            and c["args"][:4] == ["iam", "roles", expected_verb, "bqaaEventWriter"]
        ]
        self.assertEqual(len(writer_role_calls), 1, calls)
        writer_perms = [
            a.split("=", 1)[1] for a in writer_role_calls[0]["args"] if a.startswith("--permissions=")
        ]
        self.assertEqual(len(writer_perms), 1)
        self.assertEqual(
            set(writer_perms[0].split(",")),
            {"bigquery.tables.get", "bigquery.tables.updateData"},
        )

        meta_role_calls = [
            c for c in calls
            if c["tool"] == "gcloud"
            and c["args"][:4] == ["iam", "roles", expected_verb, "bqaaDatasetMetadata"]
        ]
        self.assertEqual(len(meta_role_calls), 1, calls)
        meta_perms = [
            a.split("=", 1)[1] for a in meta_role_calls[0]["args"] if a.startswith("--permissions=")
        ]
        self.assertEqual(meta_perms, ["bigquery.datasets.get"])

        iam_binds = [
            c for c in calls
            if c["tool"] == "bq" and "add-iam-policy-binding" in c["args"]
        ]
        self.assertEqual(len(iam_binds), 1)
        bind_args = iam_binds[0]["args"]
        self.assertIn(
            "--member=group:eng-antigravity-writers@example.com",
            bind_args,
        )
        self.assertIn(
            "--role=projects/YOUR_OBSERVABILITY_GCP_PROJECT/roles/bqaaEventWriter",
            bind_args,
        )
        self.assertIn(
            "YOUR_OBSERVABILITY_GCP_PROJECT:agent_analytics.agent_events",
            bind_args,
        )

    # 2. dashboards/looker_studio/README.md §2 deploy block:
    #    (a) Recipe C split datasets: dedup deploys to RAW_DATASET, all 4 rollups
    #        deploy to DATASET and read FROM RAW_DATASET (never DATASET).
    #    (b) Failing python3 renderer exits non-zero without calling bq query.
    looker_text = _LOOKER_README.read_text(encoding="utf-8")
    deploy_section = _extract_markdown_section(looker_text, "2. One-Minute View Deployment")
    deploy_fences = re.findall(r"```bash\n([\s\S]*?)```", deploy_section)
    self.assertEqual(len(deploy_fences), 1)
    deploy_script = deploy_fences[0]

    recipe_c_script = deploy_script.replace(
        'export RAW_DATASET="agent_analytics"',
        'export RAW_DATASET="agent_analytics_raw"',
        1,
    ).replace(
        'export DATASET="${RAW_DATASET}"',
        'export DATASET="agent_analytics_reporting"',
        1,
    )
    self.assertNotEqual(recipe_c_script, deploy_script)
    proc_c, calls_c = _run_bash(recipe_c_script, extra_env={})
    self.assertEqual(proc_c.returncode, 0, proc_c.stdout + proc_c.stderr)
    bq_q_c = [c for c in calls_c if c["tool"] == "bq" and "query" in c["args"]]
    self.assertEqual(len(bq_q_c), 6)
    for q in bq_q_c:
      sql_in = str(q["stdin"])
      self.assertTrue(sql_in.strip())
      for placeholder in ("{PROJECT}", "{RAW_DATASET}", "{DATASET}", "{TABLE}"):
        self.assertNotIn(placeholder, sql_in)
    # 1st query: dedup view into agent_analytics_raw reading agent_events.
    self.assertIn("`my-gcp-project.agent_analytics_raw.v_antigravity_events_dedup`", str(bq_q_c[0]["stdin"]))
    self.assertIn("`my-gcp-project.agent_analytics_raw.agent_events`", str(bq_q_c[0]["stdin"]))
    # Queries 2..5: all 4 distinct rollup views into agent_analytics_reporting
    # reading FROM agent_analytics_raw.v_antigravity_events_dedup.
    deployed_rollups: list[str] = []
    for rollup_q in bq_q_c[1:5]:
      sql_in = str(rollup_q["stdin"])
      m_view = re.search(
          r"CREATE OR REPLACE VIEW `my-gcp-project\.agent_analytics_reporting\.([^`]+)`",
          sql_in,
      )
      self.assertIsNotNone(m_view, f"Missing reporting view DDL in:\n{sql_in[:200]}")
      deployed_rollups.append(m_view.group(1))
      self.assertIn("FROM `my-gcp-project.agent_analytics_raw.v_antigravity_events_dedup`", sql_in)
      self.assertNotIn("FROM `my-gcp-project.agent_analytics_reporting.v_antigravity_events_dedup`", sql_in)
    self.assertEqual(
        deployed_rollups,
        [
            "v_antigravity_daily_usage_by_project",
            "v_antigravity_daily_usage_by_model",
            "v_antigravity_daily_usage_by_user",
            "v_antigravity_tool_health",
        ],
    )
    # 6th query: pricing table & cost view in agent_analytics_reporting.
    self.assertIn("`my-gcp-project.agent_analytics_reporting.antigravity_model_pricing`", str(bq_q_c[5]["stdin"]))
    self.assertIn("`my-gcp-project.agent_analytics_reporting.v_antigravity_daily_estimated_cost`", str(bq_q_c[5]["stdin"]))

    # (b) Failing python3 renderer must abort before submitting any bq query.
    fail_bin = self.root / "fail_python_bin"
    fail_bin.mkdir()
    bad_py = fail_bin / "python3"
    bad_py.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    bad_py.chmod(0o755)
    proc_fail, calls_fail = _run_bash(
        deploy_script, extra_env={}, prepend_bin=fail_bin
    )
    self.assertNotEqual(proc_fail.returncode, 0)
    self.assertEqual(
        [c for c in calls_fail if c["tool"] == "bq"],
        [],
        "Failing renderer must not invoke bq with an empty SQL payload",
    )

  def test_inferred_call_index_guard_applies_across_all_timestamp_orderings_and_modes(
      self,
  ) -> None:
    def _mk_llm_row(
        *,
        event_id: str,
        ts: str | None,
        content_obj: dict[str, object],
        attrs_obj: dict[str, object],
    ) -> dict[str, object]:
      return {
          "timestamp": ts,
          "event_id": event_id,
          "event_type": "LLM_RESPONSE",
          "agent": "demo-proj",
          "session_id": "sess-inf-ts",
          "invocation_id": "sess-inf-ts:inv-1",
          "user_id": "dev",
          "trace_id": "a" * 32,
          "span_id": event_id[:16],
          "parent_span_id": "b" * 16,
          "content": json.dumps(content_obj),
          "content_parts": [],
          "attributes": json.dumps(attrs_obj),
          "latency_ms": None,
          "status": "OK",
          "error_message": None,
          "is_truncated": False,
      }

    cases = [
        # (label, hook_ts, tx_ts, hook_content, tx_content, hook_step, tx_step, privacy_mode, expected_count)
        (
            "same_microsecond_full_diff_text",
            "2026-04-01T10:00:00.250000Z",
            "2026-04-01T10:00:00.250000Z",
            {"content": "Let me check.", "content_bytes": 13},
            {"content": "Final answer.", "content_bytes": 13},
            None,
            1,
            "full",
            2,
        ),
        (
            "same_microsecond_metadata_only",
            "2026-04-01T10:00:00.250000Z",
            "2026-04-01T10:00:00.250000Z",
            {"content_bytes": 13},
            {"content_bytes": 13},
            None,
            1,
            "metadata_only",
            2,
        ),
        (
            "second_precision_created_at_full",
            "2026-04-01T10:00:00.250000Z",
            "2026-04-01T10:00:00Z",
            {"content": "Let me check.", "content_bytes": 13},
            {"content": "Final answer.", "content_bytes": 13},
            None,
            1,
            "full",
            2,
        ),
        (
            "second_precision_created_at_metadata_only",
            "2026-04-01T10:00:00.250000Z",
            "2026-04-01T10:00:00Z",
            {"content_bytes": 13},
            {"content_bytes": 13},
            None,
            1,
            "metadata_only",
            2,
        ),
        (
            "null_hook_timestamp_full",
            None,
            "2026-04-01T10:00:00Z",
            {"content": "Let me check.", "content_bytes": 13},
            {"content": "Final answer.", "content_bytes": 13},
            None,
            1,
            "full",
            2,
        ),
        (
            "null_tx_timestamp_metadata_only",
            "2026-04-01T10:00:00.250000Z",
            None,
            {"content_bytes": 13},
            {"content_bytes": 13},
            None,
            1,
            "metadata_only",
            2,
        ),
        (
            "thinking_only_hook_same_timestamp",
            "2026-04-01T10:00:00.250000Z",
            "2026-04-01T10:00:00.250000Z",
            {"content": "", "content_bytes": 0, "thinking": "Plan step 0", "thinking_bytes": 11},
            {"content": "", "content_bytes": 0, "thinking": "Plan step 1", "thinking_bytes": 11},
            None,
            1,
            "full",
            2,
        ),
        (
            "same_timestamp_matching_content_stays_separate_on_inferred_row",
            "2026-04-01T10:00:00.250000Z",
            "2026-04-01T10:00:00.250000Z",
            {"content": "Exact same reply.", "content_bytes": 17},
            {"content": "Exact same reply.", "content_bytes": 17},
            None,
            1,
            "full",
            2,
        ),
        (
            "positive_control_exact_step_index_match_on_inferred_row",
            "2026-04-01T10:00:00.250000Z",
            "2026-04-01T10:00:00Z",
            {"content_bytes": 13},
            {"content_bytes": 13},
            1,
            1,
            "metadata_only",
            1,
        ),
    ]

    for (
        label,
        h_ts,
        t_ts,
        h_content,
        t_content,
        h_step,
        t_step,
        pm,
        expected_count,
    ) in cases:
      with self.subTest(case=label):
        writer_meta = {
            "plugin": "bigquery-agent-analytics-antigravity",
            "version": "0.1.0",
            "mode": "hook+transcript",
        }
        h_attrs: dict[str, object] = {
            "source": "hook",
            "transcript_pending": True,
            "call_index": 0,
            "model": "gemini-2.5-pro",
            "privacy_mode": pm,
            "writer": writer_meta,
        }
        if h_step is not None:
          h_attrs["step_index"] = h_step
        t_attrs: dict[str, object] = {
            "step_type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "step_index": t_step,
            "call_index": 0,
            "call_index_inferred": True,
            "model": "gemini-2.5-pro",
            "privacy_mode": pm,
            "writer": writer_meta,
            "usage_metadata": {
                "prompt_token_count": 20,
                "uncached_input_token_count": 20,
                "candidates_token_count": 5,
                "total_token_count": 25,
            },
        }
        rows = [
            _mk_llm_row(
                event_id="hook000000000001",
                ts=h_ts,
                content_obj=h_content,
                attrs_obj=h_attrs,
            ),
            _mk_llm_row(
                event_id="tx00000000000002",
                ts=t_ts,
                content_obj=t_content,
                attrs_obj=t_attrs,
            ),
        ]
        ev = _eval_views_in_sqlite(rows)
        dedup_llms = [r for r in ev["dedup"] if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(
            len(dedup_llms),
            expected_count,
            f"[{label}] expected {expected_count} dedup LLM row(s), got {dedup_llms}",
        )

  def test_post_invocation_explicit_matching_handles_step_baseline_truncation_and_whitespace(
      self,
  ) -> None:
    """Verifies PostInvocation step-baseline contradiction, truncated matches, and whitespace output."""
    ws = self.root / "ws_post_inv_edges"
    ws.mkdir()

    def _new_session(label: str, privacy: str) -> tuple[Path, list[dict[str, object]], object]:
      pd = self.root / f"pd_{label}"
      pd.mkdir()
      gpath = config.save_global_config(
          {
              "defaults": {
                  "enabled": True,
                  "gcp_project": "demo-gcp",
                  "dataset": "agent_analytics",
                  "agy_project": f"proj-{label}",
                  "privacy_mode": privacy,
              }
          },
          env={**self.base_env, "BQAA_CONFIG_PATH": str(self.root / f"cfg_{label}.json")},
      )
      env = {
          **self.base_env,
          "PLUGIN_DATA": str(pd),
          "BQAA_CONFIG_PATH": str(gpath),
      }
      tfile = self.root / f"{label}.jsonl"
      tfile.write_text(
          json.dumps({
              "step_index": 0,
              "source": "USER_EXPLICIT",
              "type": "USER_INPUT",
              "status": "DONE",
              "content": "check repo",
          }) + "\n",
          encoding="utf-8",
      )
      emitted: list[dict[str, object]] = []

      def _fire(
          event: str,
          _cid: str = f"conv-{label}",
          _tf: Path = tfile,
          _ev: dict[str, str] = env,
          _out: list[dict[str, object]] = emitted,
          **fields: object,
      ) -> None:
        hook_entrypoint.handle_hook(
            event,
            {
                "conversationId": _cid,
                "workspacePaths": [str(ws)],
                "transcriptPath": str(_tf),
                "executionId": f"exec-{_cid}",
                **fields,
            },
            env=_ev,
            enqueue_fn=lambda _c, r: _out.extend(r),
            drainer_fn=lambda _c: False,
        )

      return tfile, emitted, _fire

    for privacy in ("full", "metadata_only"):
      # 1. Three-call turn without initialNumSteps: Call 0 lags, Call 1 (step 2)
      #    resolves, Call 2 sets pre_inv_step_baseline=3, then Call 0 (step 1)
      #    flushes during Call 2 PostInvocation (even with identical text), and
      #    Call 2 (step 3) flushes at Stop -> 3 MODEL calls, 75 tokens, 0 fallbacks.
      with self.subTest(case=f"three_call_pre_baseline_late_flush_{privacy}"):
        tfile, emitted, fire = _new_session(f"3call_base_{privacy}", privacy)
        fire("SessionStart")
        fire("PreInvocation", invocationNum=0, lastUserInput="check repo", modelName="gemini-2.5-pro")
        fire("PostInvocation", invocationNum=0, modelOutput="Step zero.", modelName="gemini-2.5-pro")
        time.sleep(0.02)
        fire("PreInvocation", invocationNum=1, modelName="gemini-2.5-pro")
        with tfile.open("a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 2,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "Step one.",
                  "input_tokens": 20,
                  "output_tokens": 5,
              }) + "\n"
          )
        fire("PostInvocation", invocationNum=1, modelOutput="Step one.", modelName="gemini-2.5-pro")
        time.sleep(0.02)
        fire("PreInvocation", invocationNum=2, modelName="gemini-2.5-pro")
        with tfile.open("a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 1,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "Step zero.",
                  "input_tokens": 20,
                  "output_tokens": 5,
              }) + "\n"
          )
        fire("PostInvocation", invocationNum=2, modelOutput="Step zero.", modelName="gemini-2.5-pro")
        time.sleep(0.02)
        with tfile.open("a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 3,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "Step zero.",
                  "input_tokens": 20,
                  "output_tokens": 5,
              }) + "\n"
          )
        fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
        ev = _eval_views_in_sqlite(emitted)
        dedup_llms = [r for r in ev["dedup"] if r["event_type"] == "LLM_RESPONSE"]
        # Call 0's step 1 is matched by elimination during Call 2 (inferred=True),
        # so Call 0's hook fallback stays preserved while Calls 1 and 2 confirm
        # and collapse cleanly (75 tokens total, zero call-index inversion).
        self.assertEqual(len(dedup_llms), 4, f"[{privacy}] expected 4 rows (3 MODEL + 1 unconfirmed hook), got {dedup_llms}")
        self.assertEqual(sum(r["is_hook_fallback"] for r in dedup_llms), 1)
        self.assertEqual(sum(r["llm_calls"] for r in ev["by_model"]), 4)
        self.assertEqual(sum(r["total_token_count"] for r in ev["by_model"]), 75)
        self.assertEqual(
            sorted(
                (
                    json.loads(str(r["attributes"])).get("call_index"),
                    -1 if r["step_index"] is None else r["step_index"],
                    json.loads(str(r["attributes"])).get("call_index_inferred"),
                    r["model"],
                    r["is_hook_fallback"],
                )
                for r in dedup_llms
            ),
            [
                (0, -1, None, "gemini-2.5-pro", 1),
                (0, 1, True, "gemini-2.5-pro", 0),
                (1, 2, False, "gemini-2.5-pro", 0),
                (2, 3, False, "gemini-2.5-pro", 0),
            ],
        )

      # 2a. Transcript step with truncated_fields=["content"] matching Call 1.
      # 2b. Actually truncated hook modelOutput (marker or modelOutputTruncated=True) matching Call 1.
      for sub_name, step_content, step_trunc, hook_out, post1_extra in (
          (
              "truncated_transcript_fields",
              "Completed detailed repository audit",
              ["content"],
              "Completed detailed repository audit and verified all checks.",
              {},
          ),
          (
              "truncated_transcript_suffix_stem",
              "Completed detailed repository...[TRUNCATED]",
              ["content"],
              "Completed detailed repository audit and verified all checks.",
              {},
          ),
          (
              "truncated_hook_output_marker",
              "Completed detailed repository audit and verified all checks.",
              None,
              "Completed detailed repository audit...[TRUNCATED]",
              {},
          ),
          (
              "truncated_hook_output_flag",
              "Completed detailed repository audit and verified all checks.",
              None,
              "Completed detailed repository audit",
              {"modelOutputTruncated": True},
          ),
      ):
        with self.subTest(case=f"{sub_name}_{privacy}"):
          tfile, emitted, fire = _new_session(f"{sub_name}_{privacy}", privacy)
          fire("SessionStart")
          fire("PreInvocation", invocationNum=0, lastUserInput="check repo", modelName="gemini-2.5-pro")
          fire("PostInvocation", invocationNum=0, modelOutput="Let me check.", modelName="gemini-2.5-pro")
          time.sleep(0.02)
          fire("PreInvocation", invocationNum=1, modelName="gemini-2.5-pro")
          step_rec: dict[str, object] = {
              "step_index": 1,
              "type": "PLANNER_RESPONSE",
              "status": "DONE",
              "content": step_content,
              "input_tokens": 20,
              "output_tokens": 5,
          }
          if step_trunc is not None:
            step_rec["truncated_fields"] = step_trunc
          with tfile.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(step_rec) + "\n")
          fire("PostInvocation", invocationNum=1, modelOutput=hook_out, modelName="gemini-2.5-pro", **post1_extra)
          fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
          ev = _eval_views_in_sqlite(emitted)
          dedup_llms = [r for r in ev["dedup"] if r["event_type"] == "LLM_RESPONSE"]
          self.assertEqual(len(dedup_llms), 2, f"[{sub_name}/{privacy}] got {dedup_llms}")
          self.assertEqual(sum(r["is_hook_fallback"] for r in dedup_llms), 1)
          self.assertEqual(sum(r["llm_calls"] for r in ev["by_model"]), 2)
          self.assertEqual(sum(r["total_token_count"] for r in ev["by_model"]), 25)
          surviving_rows = sorted(
              (
                  json.loads(str(r["attributes"])).get("source"),
                  json.loads(str(r["attributes"])).get("call_index"),
                  r["step_index"],
                  json.loads(str(r["attributes"])).get("call_index_inferred"),
                  r["model"],
              )
              for r in dedup_llms
          )
          self.assertEqual(
              surviving_rows,
              [
                  ("MODEL", 1, 1, False, "gemini-2.5-pro"),
                  ("hook", 0, None, None, "gemini-2.5-pro"),
              ],
              f"[{sub_name}/{privacy}] Exact surviving row attribution mismatch: {surviving_rows}",
          )

      # 2c. Short non-truncated prefix ("OK" vs "OK, let me check.") MUST NOT match Call 1.
      with self.subTest(case=f"short_non_truncated_prefix_no_match_{privacy}"):
        tfile, emitted, fire = _new_session(f"short_pfx_{privacy}", privacy)
        fire("SessionStart")
        fire("PreInvocation", invocationNum=0, lastUserInput="check repo", modelName="gemini-2.5-pro")
        fire("PostInvocation", invocationNum=0, modelOutput="OK", modelName="gemini-2.5-pro")
        time.sleep(0.02)
        fire("PreInvocation", invocationNum=1, modelName="gemini-2.5-pro")
        with tfile.open("a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 1,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "OK",
                  "input_tokens": 10,
                  "output_tokens": 4,
              }) + "\n"
          )
        fire("PostInvocation", invocationNum=1, modelOutput="OK, let me check.", modelName="gemini-2.5-pro")
        fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
        ev = _eval_views_in_sqlite(emitted)
        dedup_llms = [r for r in ev["dedup"] if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(len(dedup_llms), 3, f"[{privacy}] got {dedup_llms}")
        self.assertEqual(sum(r["is_hook_fallback"] for r in dedup_llms), 2)
        self.assertEqual(sum(r["llm_calls"] for r in ev["by_model"]), 3)
        self.assertEqual(sum(r["total_token_count"] for r in ev["by_model"]), 14)
        model_rows = [r for r in dedup_llms if not r["is_hook_fallback"]]
        self.assertEqual(len(model_rows), 1)
        self.assertEqual(json.loads(str(model_rows[0]["attributes"])).get("call_index"), 0)
        self.assertTrue(json.loads(str(model_rows[0]["attributes"])).get("call_index_inferred"))

      # 3. Whitespace-only modelOutput="   " (and whitespace-only modelThinking="   ")
      #    contradicts Call 0's non-whitespace step -> by-elimination assigns
      #    call_index=0 with call_index_inferred=True while Call 1 stays
      #    preserved via hook fallback (14 tokens, Call 1 never stolen).
      for ws_name, post1_kw in (
          ("whitespace_only_output", {"modelOutput": "   "}),
          ("whitespace_only_thinking", {"modelOutput": "", "modelThinking": "   "}),
      ):
        with self.subTest(case=f"{ws_name}_{privacy}"):
          tfile, emitted, fire = _new_session(f"{ws_name}_{privacy}", privacy)
          fire("SessionStart")
          fire("PreInvocation", invocationNum=0, lastUserInput="check repo", modelName="gemini-2.5-pro")
          fire("PostInvocation", invocationNum=0, modelOutput="Let me check.", modelName="gemini-2.5-pro")
          time.sleep(0.02)
          fire("PreInvocation", invocationNum=1, modelName="gemini-2.5-pro")
          with tfile.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": "Let me check.",
                    "input_tokens": 10,
                    "output_tokens": 4,
                }) + "\n"
            )
          fire("PostInvocation", invocationNum=1, modelName="gemini-2.5-pro", **post1_kw)
          fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
          ev = _eval_views_in_sqlite(emitted)
          dedup_llms = [r for r in ev["dedup"] if r["event_type"] == "LLM_RESPONSE"]
          self.assertEqual(len(dedup_llms), 3, f"[{ws_name}/{privacy}] got {dedup_llms}")
          self.assertEqual(sum(r["is_hook_fallback"] for r in dedup_llms), 2)
          self.assertEqual(sum(r["llm_calls"] for r in ev["by_model"]), 3)
          self.assertEqual(sum(r["total_token_count"] for r in ev["by_model"]), 14)
          model_rows = [r for r in dedup_llms if not r["is_hook_fallback"]]
          self.assertEqual(len(model_rows), 1)
          self.assertEqual(json.loads(str(model_rows[0]["attributes"])).get("call_index"), 0)
          self.assertTrue(json.loads(str(model_rows[0]["attributes"])).get("call_index_inferred"))

      # 4. Short truncated stems (<16 chars) MUST NOT false-match Call 1 or invert
      #    call_index attribution on a subsequent Stop flush.
      for probe_name, call0_out, step1_content, call1_out, stop_step2 in (
          (
              "short_trunc_stem_a_dots",
              "a...",
              "a...",
              "all checks passed successfully.",
              None,
          ),
          (
              "short_trunc_stem_i_marker_no_inversion",
              "I...[TRUNCATED]",
              "I...[TRUNCATED]",
              "In conclusion, done.",
              "In conclusion, done.",
          ),
          (
              "short_trunc_stem_dots_only",
              "...",
              "...",
              "...done",
              None,
          ),
      ):
        with self.subTest(case=f"{probe_name}_{privacy}"):
          tfile, emitted, fire = _new_session(f"{probe_name}_{privacy}", privacy)
          fire("SessionStart")
          fire("PreInvocation", invocationNum=0, lastUserInput="check repo", modelName="gemini-2.5-pro")
          fire("PostInvocation", invocationNum=0, modelOutput=call0_out, modelName="gemini-2.5-pro")
          time.sleep(0.02)
          fire("PreInvocation", invocationNum=1, modelName="gemini-2.5-pro")
          with tfile.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    "content": step1_content,
                    "truncated_fields": ["content"],
                    "input_tokens": 10,
                    "output_tokens": 4,
                }) + "\n"
            )
          fire("PostInvocation", invocationNum=1, modelOutput=call1_out, modelName="gemini-2.5-pro")
          if stop_step2 is not None:
            time.sleep(0.02)
            with tfile.open("a", encoding="utf-8") as fh:
              fh.write(
                  json.dumps({
                      "step_index": 2,
                      "type": "PLANNER_RESPONSE",
                      "status": "DONE",
                      "content": stop_step2,
                      "input_tokens": 20,
                      "output_tokens": 5,
                  }) + "\n"
              )
          fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
          raw_llms = [
              (
                  json.loads(str(r["attributes"])).get("source"),
                  json.loads(str(r["attributes"])).get("call_index"),
                  json.loads(str(r["attributes"])).get("step_index"),
              )
              for r in emitted
              if r["event_type"] == "LLM_RESPONSE"
          ]
          self.assertIn(
              ("hook", 1, None),
              raw_llms,
              f"[{probe_name}/{privacy}] Call 1 hook fallback must not be dropped: {raw_llms}",
          )
          self.assertNotIn(
              ("MODEL", 1, 1),
              raw_llms,
              f"[{probe_name}/{privacy}] Short truncated stem must not steal call_index=1: {raw_llms}",
          )
          if stop_step2 is not None:
            self.assertNotIn(
                ("MODEL", 0, 2),
                raw_llms,
                f"[{probe_name}/{privacy}] Call 1 step_index=2 must not get inverted call_index=0: {raw_llms}",
            )

      # 5. Unrelated truncated_fields=["tool_calls"] must not treat intact
      #    content="OK" as truncated: it must not match Call 1 and must cleanly
      #    contradict Call 1 so Call 0 upgrades to MODEL while Call 1 keeps its hook fallback.
      with self.subTest(case=f"unrelated_tool_calls_truncated_field_{privacy}"):
        tfile, emitted, fire = _new_session(f"trunc_tc_{privacy}", privacy)
        fire("SessionStart")
        fire("PreInvocation", invocationNum=0, lastUserInput="check repo", modelName="gemini-2.5-pro")
        fire("PostInvocation", invocationNum=0, modelOutput="OK", modelName="gemini-2.5-pro")
        time.sleep(0.02)
        fire("PreInvocation", invocationNum=1, modelName="gemini-2.5-pro")
        with tfile.open("a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 1,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "OK",
                  "truncated_fields": ["tool_calls"],
                  "input_tokens": 10,
                  "output_tokens": 4,
              }) + "\n"
          )
        fire("PostInvocation", invocationNum=1, modelOutput="OK, let me check.", modelName="gemini-2.5-pro")
        fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
        raw_llms = [
            (
                json.loads(str(r["attributes"])).get("source"),
                json.loads(str(r["attributes"])).get("call_index"),
                json.loads(str(r["attributes"])).get("step_index"),
            )
            for r in emitted
            if r["event_type"] == "LLM_RESPONSE"
        ]
        self.assertEqual(
            raw_llms,
            [("hook", 0, None), ("MODEL", 0, 1), ("hook", 1, None)],
            f"[{privacy}] Expected Call 0 MODEL + Call 1 hook fallback, got {raw_llms}",
        )
        raw_model_attrs = [
            json.loads(str(r["attributes"]))
            for r in emitted
            if r["event_type"] == "LLM_RESPONSE"
            and json.loads(str(r["attributes"])).get("source") == "MODEL"
        ]
        self.assertEqual(
            [(a.get("call_index"), a.get("call_index_inferred")) for a in raw_model_attrs],
            [(0, True)],
            f"[{privacy}] By-elimination assignment must set call_index_inferred=True",
        )
        ev = _eval_views_in_sqlite(emitted)
        dedup_llms = [r for r in ev["dedup"] if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(len(dedup_llms), 3, f"[{privacy}] got {dedup_llms}")
        self.assertEqual(sum(r["is_hook_fallback"] for r in dedup_llms), 2)
        self.assertEqual(sum(r["llm_calls"] for r in ev["by_model"]), 3)
        self.assertEqual(sum(r["total_token_count"] for r in ev["by_model"]), 14)

  def test_historical_main_rows_without_call_index_provenance_preserve_call_history(
      self,
  ) -> None:
    """Migration replay: origin/main rows lacking call_index_inferred stay ambiguous without shared step_index."""
    writer_meta = {
        "plugin": "bigquery-agent-analytics-antigravity",
        "version": "0.1.0",
        "mode": "hook+transcript",
    }

    def _mk_legacy_row(
        *,
        event_id: str,
        ts: str,
        content_obj: dict[str, object],
        attrs_obj: dict[str, object],
    ) -> dict[str, object]:
      return {
          "timestamp": ts,
          "event_id": event_id,
          "event_type": "LLM_RESPONSE",
          "agent": "proj-legacy-migration",
          "session_id": "sess-legacy-migration",
          "invocation_id": "sess-legacy-migration:inv-1",
          "user_id": "dev@example.com",
          "trace_id": "a" * 32,
          "span_id": event_id[:16],
          "parent_span_id": "b" * 16,
          "content": json.dumps(content_obj),
          "content_parts": [],
          "attributes": json.dumps(attrs_obj),
          "latency_ms": None,
          "status": "OK",
          "error_message": None,
          "is_truncated": False,
      }

    for privacy in ("full", "metadata_only"):
      for order_label, h_ts, t_ts in (
          ("hook_before_tx", "2026-04-01T10:00:00.100000Z", "2026-04-01T10:00:01.000000Z"),
          ("hook_after_tx", "2026-04-01T10:00:01.000000Z", "2026-04-01T10:00:00.000000Z"),
      ):
        h_content = (
            {"content": "Checking.", "content_bytes": 9}
            if privacy == "full"
            else {"content_bytes": 9}
        )
        t_content = (
            {"content": "Checking.", "content_bytes": 9}
            if privacy == "full"
            else {"content_bytes": 9}
        )
        # Exact origin/main writer shape: Call 0 hook fallback (step_index absent,
        # call_index=0) + Call 1 transcript PLANNER_RESPONSE assigned oldest pending
        # call_index=0 with step_index=1 and NO call_index_inferred key in attributes.
        with self.subTest(case=f"legacy_no_shared_step_{privacy}_{order_label}"):
          h_row = _mk_legacy_row(
              event_id="leg-h0-0000000001",
              ts=h_ts,
              content_obj=h_content,
              attrs_obj={
                  "source": "hook",
                  "transcript_pending": True,
                  "call_index": 0,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-legacy-migration",
                  "privacy_mode": privacy,
                  "writer": writer_meta,
              },
          )
          t_row = _mk_legacy_row(
              event_id="leg-t1-0000000002",
              ts=t_ts,
              content_obj=t_content,
              attrs_obj={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 1,
                  "call_index": 0,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-legacy-migration",
                  "privacy_mode": privacy,
                  "writer": writer_meta,
                  "usage_metadata": {
                      "prompt_token_count": 20,
                      "uncached_input_token_count": 20,
                      "candidates_token_count": 5,
                      "total_token_count": 25,
                  },
              },
          )
          ev = _eval_views_in_sqlite([h_row, t_row])
          dedup_llms = [r for r in ev["dedup"] if r["event_type"] == "LLM_RESPONSE"]
          self.assertEqual(
              len(dedup_llms),
              2,
              f"[{privacy}/{order_label}] Historical main rows without provenance must stay 2 calls: {dedup_llms}",
          )
          self.assertEqual(sum(r["llm_calls"] for r in ev["by_model"]), 2)
          self.assertEqual(sum(r["total_token_count"] for r in ev["by_model"]), 25)

        # Positive control on historical origin/main rows: shared native step_index=1
        # STILL collapses cleanly to 1 call even without call_index_inferred.
        with self.subTest(case=f"legacy_shared_step_collapses_{privacy}_{order_label}"):
          h_row = _mk_legacy_row(
              event_id="leg-hs0-000000001",
              ts=h_ts,
              content_obj=h_content,
              attrs_obj={
                  "source": "hook",
                  "transcript_pending": True,
                  "call_index": 0,
                  "step_index": 1,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-legacy-migration",
                  "privacy_mode": privacy,
                  "writer": writer_meta,
              },
          )
          t_row = _mk_legacy_row(
              event_id="leg-ts1-000000002",
              ts=t_ts,
              content_obj=t_content,
              attrs_obj={
                  "step_type": "PLANNER_RESPONSE",
                  "source": "MODEL",
                  "step_index": 1,
                  "call_index": 0,
                  "model": "gemini-2.5-pro",
                  "agy_project": "proj-legacy-migration",
                  "privacy_mode": privacy,
                  "writer": writer_meta,
                  "usage_metadata": {
                      "prompt_token_count": 20,
                      "uncached_input_token_count": 20,
                      "candidates_token_count": 5,
                      "total_token_count": 25,
                  },
              },
          )
          ev = _eval_views_in_sqlite([h_row, t_row])
          dedup_llms = [r for r in ev["dedup"] if r["event_type"] == "LLM_RESPONSE"]
          self.assertEqual(
              len(dedup_llms),
              1,
              f"[{privacy}/{order_label}] Historical rows sharing native step_index must collapse to 1: {dedup_llms}",
          )
          self.assertEqual(dedup_llms[0]["is_hook_fallback"], 0)
          self.assertEqual(sum(r["llm_calls"] for r in ev["by_model"]), 1)

  def test_shared_step_index_overrides_guessed_call_index_without_merging_identical_replies(
      self,
  ) -> None:
    """Identical replies never confirm inferred call_index, while shared step_index overrides guessed call_index."""
    writer_meta = {
        "plugin": "bigquery-agent-analytics-antigravity",
        "version": "0.1.0",
        "mode": "hook+transcript",
    }

    def _mk_row(
        *,
        event_id: str,
        ts: str,
        content_obj: dict[str, object],
        attrs_obj: dict[str, object],
    ) -> dict[str, object]:
      return {
          "timestamp": ts,
          "event_id": event_id,
          "event_type": "LLM_RESPONSE",
          "agent": "proj-step-override",
          "session_id": "sess-step-override",
          "invocation_id": "sess-step-override:inv-1",
          "user_id": "dev@example.com",
          "trace_id": "c" * 32,
          "span_id": event_id[:16],
          "parent_span_id": "d" * 16,
          "content": json.dumps(content_obj),
          "content_parts": [],
          "attributes": json.dumps(attrs_obj),
          "latency_ms": None,
          "status": "OK",
          "error_message": None,
          "is_truncated": False,
      }

    for privacy in ("full", "metadata_only"):
      reply_content = (
          {"content": "Checking.", "content_bytes": 9}
          if privacy == "full"
          else {"content_bytes": 9}
      )
      for order_label, h0_ts, h1_ts, t1_ts in (
          (
              "hook_after_tx",
              "2026-04-01T10:00:02.500000Z",
              "2026-04-01T10:00:03.000000Z",
              "2026-04-01T10:00:02.000000Z",
          ),
          (
              "hook_before_tx",
              "2026-04-01T10:00:01.000000Z",
              "2026-04-01T10:00:02.000000Z",
              "2026-04-01T10:00:03.000000Z",
          ),
      ):
        # Case A: Two back-to-back calls both saying "Checking." where Call 1's
        # transcript has guessed call_index=0 (call_index_inferred=True) and no
        # shared step_index -> MUST remain 2 distinct calls (never merged by text).
        with self.subTest(case=f"two_calls_identical_checking_{privacy}_{order_label}"):
          rows_a = [
              _mk_row(
                  event_id="ov-h0-00000000001",
                  ts=h0_ts,
                  content_obj=reply_content,
                  attrs_obj={
                      "source": "hook",
                      "transcript_pending": True,
                      "call_index": 0,
                      "model": "gemini-2.5-pro",
                      "agy_project": "proj-step-override",
                      "privacy_mode": privacy,
                      "writer": writer_meta,
                  },
              ),
              _mk_row(
                  event_id="ov-t1-00000000002",
                  ts=t1_ts,
                  content_obj=reply_content,
                  attrs_obj={
                      "step_type": "PLANNER_RESPONSE",
                      "source": "MODEL",
                      "step_index": 1,
                      "call_index": 0,
                      "call_index_inferred": True,
                      "model": "gemini-2.5-pro",
                      "agy_project": "proj-step-override",
                      "privacy_mode": privacy,
                      "writer": writer_meta,
                      "usage_metadata": {
                          "prompt_token_count": 20,
                          "uncached_input_token_count": 20,
                          "candidates_token_count": 5,
                          "total_token_count": 25,
                      },
                  },
              ),
          ]
          ev_a = _eval_views_in_sqlite(rows_a)
          dedup_a = [r for r in ev_a["dedup"] if r["event_type"] == "LLM_RESPONSE"]
          self.assertEqual(
              len(dedup_a),
              2,
              f"[{privacy}/{order_label}] Identical 'Checking.' replies must stay 2 calls: {dedup_a}",
          )
          self.assertEqual(sum(r["llm_calls"] for r in ev_a["by_model"]), 2)

        # Case B: Call 0 hook fallback (call_index=0, step_index=None, "Checking."),
        # Call 1 hook fallback (call_index=1, step_index=2, "Checking."), and
        # Call 1 transcript (step_index=2, guessed call_index=0, call_index_inferred=True).
        # Real shared step_index=2 MUST pair Call 1 hook with Call 1 transcript,
        # leaving Call 0 hook intact -> 2 distinct calls total.
        with self.subTest(case=f"shared_step_overrides_guessed_call_{privacy}_{order_label}"):
          rows_b = [
              _mk_row(
                  event_id="ov-b-h0-000000001",
                  ts=h0_ts,
                  content_obj=reply_content,
                  attrs_obj={
                      "source": "hook",
                      "transcript_pending": True,
                      "call_index": 0,
                      "model": "gemini-2.5-pro",
                      "agy_project": "proj-step-override",
                      "privacy_mode": privacy,
                      "writer": writer_meta,
                  },
              ),
              _mk_row(
                  event_id="ov-b-h1-000000002",
                  ts=h1_ts,
                  content_obj=reply_content,
                  attrs_obj={
                      "source": "hook",
                      "transcript_pending": True,
                      "call_index": 1,
                      "step_index": 2,
                      "model": "gemini-2.5-pro",
                      "agy_project": "proj-step-override",
                      "privacy_mode": privacy,
                      "writer": writer_meta,
                  },
              ),
              _mk_row(
                  event_id="ov-b-t1-000000003",
                  ts=t1_ts,
                  content_obj=reply_content,
                  attrs_obj={
                      "step_type": "PLANNER_RESPONSE",
                      "source": "MODEL",
                      "step_index": 2,
                      "call_index": 0,
                      "call_index_inferred": True,
                      "model": "gemini-2.5-pro",
                      "agy_project": "proj-step-override",
                      "privacy_mode": privacy,
                      "writer": writer_meta,
                      "usage_metadata": {
                          "prompt_token_count": 20,
                          "uncached_input_token_count": 20,
                          "candidates_token_count": 5,
                          "total_token_count": 25,
                      },
                  },
              ),
          ]
          ev_b = _eval_views_in_sqlite(rows_b)
          dedup_b = [r for r in ev_b["dedup"] if r["event_type"] == "LLM_RESPONSE"]
          self.assertEqual(
              {r["event_id"] for r in dedup_b},
              {"ov-b-h0-000000001", "ov-b-t1-000000003"},
              f"[{privacy}/{order_label}] Shared step_index=2 must collapse Call 1 hook and keep Call 0 hook: {dedup_b}",
          )
          self.assertEqual(sum(r["is_hook_fallback"] for r in dedup_b), 1)
          self.assertEqual(sum(r["llm_calls"] for r in ev_b["by_model"]), 2)
          self.assertEqual(sum(r["total_token_count"] for r in ev_b["by_model"]), 25)

  def test_untruncated_prefix_extension_never_hands_lagged_call0_to_call1(
      self,
  ) -> None:
    """Untruncated 16+ char prefix replies must not steal Call 1 attribution when Call 0 lags."""
    ws = self.root / "ws_untrunc_prefix"
    ws.mkdir()

    for privacy in ("full", "metadata_only"):
      for case_name, call0_out, call1_out, step_key in (
          (
              "call1_extends_call0",
              "I will check the build.",
              "I will check the build. It passed.",
              "content",
          ),
          (
              "call0_extends_call1",
              "I will check the build. It passed.",
              "I will check the build.",
              "content",
          ),
          (
              "natural_ellipsis_untruncated",
              "I will check the build...",
              "I will check the build... It passed.",
              "content",
          ),
          (
              "response_key_fallback_consistency",
              "I will check the build.",
              "I will check the build. It passed.",
              "response",
          ),
      ):
        with self.subTest(case=f"{case_name}_{privacy}"):
          label = f"untrunc_{case_name}_{privacy}"
          pd = self.root / f"pd_{label}"
          pd.mkdir()
          gpath = config.save_global_config(
              {
                  "defaults": {
                      "enabled": True,
                      "gcp_project": "demo-gcp",
                      "dataset": "agent_analytics",
                      "agy_project": f"proj-{label}",
                      "privacy_mode": privacy,
                  }
              },
              env={**self.base_env, "BQAA_CONFIG_PATH": str(self.root / f"cfg_{label}.json")},
          )
          env = {
              **self.base_env,
              "PLUGIN_DATA": str(pd),
              "BQAA_CONFIG_PATH": str(gpath),
          }
          tfile = self.root / f"{label}.jsonl"
          tfile.write_text(
              json.dumps({
                  "step_index": 0,
                  "source": "USER_EXPLICIT",
                  "type": "USER_INPUT",
                  "status": "DONE",
                  "content": "run build",
              }) + "\n",
              encoding="utf-8",
          )
          emitted: list[dict[str, object]] = []

          def _fire(
              event: str,
              _cid: str = f"conv-{label}",
              _tf: Path = tfile,
              _ev: dict[str, str] = env,
              _out: list[dict[str, object]] = emitted,
              **fields: object,
          ) -> None:
            hook_entrypoint.handle_hook(
                event,
                {
                    "conversationId": _cid,
                    "workspacePaths": [str(ws)],
                    "transcriptPath": str(_tf),
                    "executionId": f"exec-{_cid}",
                    **fields,
                },
                env=_ev,
                enqueue_fn=lambda _c, r: _out.extend(r),
                drainer_fn=lambda _c: False,
            )

          _fire("SessionStart")
          _fire("PreInvocation", invocationNum=0, lastUserInput="run build", modelName="gemini-2.5-pro")
          _fire("PostInvocation", invocationNum=0, modelOutput=call0_out, modelName="gemini-2.5-pro")
          time.sleep(0.02)
          _fire("PreInvocation", invocationNum=1, modelName="gemini-2.5-pro")
          # Call 0's lagged transcript step flushes during Call 1's PostInvocation.
          with tfile.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({
                    "step_index": 1,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    step_key: call0_out,
                    "input_tokens": 10,
                    "output_tokens": 5,
                }) + "\n"
            )
          _fire("PostInvocation", invocationNum=1, modelOutput=call1_out, modelName="gemini-2.5-pro")
          time.sleep(0.02)
          # Call 1's real transcript step arrives at Stop.
          with tfile.open("a", encoding="utf-8") as fh:
            fh.write(
                json.dumps({
                    "step_index": 2,
                    "type": "PLANNER_RESPONSE",
                    "status": "DONE",
                    step_key: call1_out,
                    "input_tokens": 20,
                    "output_tokens": 8,
                }) + "\n"
            )
          _fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

          ev = _eval_views_in_sqlite(emitted)
          dedup_llms = [r for r in ev["dedup"] if r["event_type"] == "LLM_RESPONSE"]
          surviving = sorted(
              (
                  json.loads(str(r["attributes"])).get("call_index"),
                  -1 if r["step_index"] is None else r["step_index"],
                  json.loads(str(r["attributes"])).get("call_index_inferred"),
                  r["model"],
                  0 if r["total_token_count"] is None else r["total_token_count"],
                  r["is_hook_fallback"],
              )
              for r in dedup_llms
          )
          self.assertEqual(
              surviving,
              [
                  (0, -1, None, "gemini-2.5-pro", 0, 1),
                  (0, 1, True, "gemini-2.5-pro", 15, 0),
                  (1, 2, False, "gemini-2.5-pro", 28, 0),
              ],
              f"[{case_name}/{privacy}] Expected by-elimination Call 0 (inferred=True) + confirmed Call 1 (inferred=False), got {surviving}",
          )
          self.assertEqual(
              [(r["model"], r["llm_calls"], r["total_token_count"]) for r in ev["by_model"]],
              [("gemini-2.5-pro", 3, 43)],
          )

  def test_by_elimination_call_match_marks_inferred_true_on_unflagged_host_truncation(
      self,
  ) -> None:
    """When host-truncated modelOutput lacks a truncation flag, by-elimination
    stamps call_index_inferred=True (never False), whereas a direct text match
    still stamps call_index_inferred=False and collapses its hook fallback."""
    ws = self.root / "by_elim_trunc_ws"
    ws.mkdir()

    for case_name, hook_out, expect_call_idx, expect_inferred, expect_dedup_rows in (
        (
            "unflagged_host_truncation_by_elimination_is_inferred",
            "Completed detailed repository audit",
            0,
            True,
            3,
        ),
        (
            "direct_exact_match_is_confirmed",
            "Completed detailed repository audit and verified all checks.",
            1,
            False,
            2,
        ),
    ):
      with self.subTest(case=case_name):
        pd = self.root / f"pd_{case_name}"
        pd.mkdir()
        gpath = config.save_global_config(
            {
                "defaults": {
                    "enabled": True,
                    "gcp_project": "demo-gcp",
                    "dataset": "agent_analytics",
                    "agy_project": f"proj-{case_name}",
                    "privacy_mode": "full",
                }
            },
            env={**self.base_env, "BQAA_CONFIG_PATH": str(self.root / f"cfg_{case_name}.json")},
        )
        env = {
            **self.base_env,
            "PLUGIN_DATA": str(pd),
            "BQAA_CONFIG_PATH": str(gpath),
        }
        tfile = self.root / f"{case_name}.jsonl"
        tfile.write_text(
            json.dumps({
                "step_index": 0,
                "source": "USER_EXPLICIT",
                "type": "USER_INPUT",
                "status": "DONE",
                "content": "audit repo",
            }) + "\n",
            encoding="utf-8",
        )
        emitted: list[dict[str, object]] = []

        def _fire(
            event: str,
            _cid: str = f"conv-{case_name}",
            _tf: Path = tfile,
            _ev: dict[str, str] = env,
            _out: list[dict[str, object]] = emitted,
            **fields: object,
        ) -> None:
          hook_entrypoint.handle_hook(
              event,
              {
                  "conversationId": _cid,
                  "workspacePaths": [str(ws)],
                  "transcriptPath": str(_tf),
                  "executionId": f"exec-{_cid}",
                  **fields,
              },
              env=_ev,
              enqueue_fn=lambda _c, r: _out.extend(r),
              drainer_fn=lambda _c: False,
          )

        _fire("SessionStart")
        _fire("PreInvocation", invocationNum=0, lastUserInput="audit repo", modelName="gemini-2.5-pro")
        _fire("PostInvocation", invocationNum=0, modelOutput="Initial check.", modelName="gemini-2.5-pro")
        time.sleep(0.02)
        _fire("PreInvocation", invocationNum=1, modelName="gemini-2.5-pro")
        with tfile.open("a", encoding="utf-8") as fh:
          fh.write(
              json.dumps({
                  "step_index": 1,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "content": "Completed detailed repository audit and verified all checks.",
                  "input_tokens": 20,
                  "output_tokens": 5,
              }) + "\n"
          )
        _fire("PostInvocation", invocationNum=1, modelOutput=hook_out, modelName="gemini-2.5-pro")
        _fire("Stop", executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

        model_attrs = [
            json.loads(str(r["attributes"]))
            for r in emitted
            if r["event_type"] == "LLM_RESPONSE"
            and json.loads(str(r["attributes"])).get("source") == "MODEL"
        ]
        self.assertEqual(len(model_attrs), 1)
        self.assertEqual(model_attrs[0].get("call_index"), expect_call_idx)
        self.assertIs(model_attrs[0].get("call_index_inferred"), expect_inferred)

        ev = _eval_views_in_sqlite(emitted)
        dedup_llms = [r for r in ev["dedup"] if r["event_type"] == "LLM_RESPONSE"]
        self.assertEqual(len(dedup_llms), expect_dedup_rows)
        self.assertEqual(sum(r["total_token_count"] for r in ev["by_model"]), 25)

  def test_phase2_and_explicit_match_inferred_invariants(
      self,
  ) -> None:
    """Verifies inferred flags across Phase 2 cardinality paths and explicit
    strict matching: exact-cardinality Phase 2 (1-call and complete multi-call
    flush) stays confirmed (inferred=False), extra-candidate subset selection
    marks inferred=True, incompatible exact-cardinality strict drains fail
    closed, and explicit text matching confirms only the matched step."""
    # 1. Incompatible exact-cardinality strict drain fails closed ([None, None])
    #    rather than cross-assigning unconfirmed remainders.
    inferred_incompat: list[bool] = []
    pending_incompat = [0, 1]
    assigned_incompat = hook_entrypoint._planner_call_indices_for_steps(
        {"llm_call_bounds": {"1": {"text_fallback": 1}}},
        [
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "content": "Call 1 exact output.",
            },
            {
                "step_index": 2,
                "type": "PLANNER_RESPONSE",
                "tool_calls": [{"id": "tc-0", "name": "read_file", "args": {}}],
            },
        ],
        pending_incompat,
        explicit_call_num=1,
        strict_ambiguous=True,
        inferred_out=inferred_incompat,
        explicit_call_output="Call 1 exact output.",
    )
    self.assertEqual(assigned_incompat, [None, None])
    self.assertEqual(inferred_incompat, [False, False])
    self.assertEqual(pending_incompat, [0, 1])

    # 2. Explicit match under len(rem_pos) < len(rem_cands) confirms ONLY the
    #    explicitly matched step (inferred=False) and leaves extra steps None.
    inferred_exp: list[bool] = []
    pending_exp = [0, 1]
    assigned_exp = hook_entrypoint._planner_call_indices_for_steps(
        {},
        [
            {
                "step_index": 1,
                "type": "PLANNER_RESPONSE",
                "content": "Other step.",
            },
            {
                "step_index": 2,
                "type": "PLANNER_RESPONSE",
                "content": "Call 2 exact output.",
            },
        ],
        pending_exp,
        explicit_call_num=2,
        strict_ambiguous=True,
        inferred_out=inferred_exp,
        explicit_call_output="Call 2 exact output.",
    )
    self.assertEqual(assigned_exp, [None, 2])
    self.assertEqual(inferred_exp, [False, False])
    self.assertEqual(pending_exp, [0, 1])

    # 3. Exact-cardinality Phase 2 (1-call and complete multi-call chronological
    #    flush) stays confirmed (inferred=False), while extra-candidate subset
    #    selection (rem_pending < rem_cands) stamps inferred=True.
    for n_calls in (1, 2):
      with self.subTest(phase2_exact_cardinality=n_calls):
        inferred_p2: list[bool] = []
        pending_p2 = list(range(n_calls))
        steps_p2 = [
            {
                "step_index": i + 1,
                "type": "PLANNER_RESPONSE",
                "content": f"Step {i}",
            }
            for i in range(n_calls)
        ]
        assigned_p2 = hook_entrypoint._planner_call_indices_for_steps(
            {},
            steps_p2,
            pending_p2,
            strict_ambiguous=True,
            inferred_out=inferred_p2,
        )
        self.assertEqual(assigned_p2, list(range(n_calls)))
        self.assertEqual(inferred_p2, [False] * n_calls)
        self.assertEqual(pending_p2, [])

    inferred_subset: list[bool] = []
    pending_subset = [0]
    assigned_subset = hook_entrypoint._planner_call_indices_for_steps(
        {"current_call_index": 1},
        [{"step_index": 1, "type": "PLANNER_RESPONSE", "content": "Pending step."}],
        pending_subset,
        strict_ambiguous=True,
        inferred_out=inferred_subset,
    )
    self.assertEqual(assigned_subset, [0])
    self.assertEqual(inferred_subset, [True])
    self.assertEqual(pending_subset, [])

  def test_reimported_richer_copy_carries_forward_model_and_confirmed_call_identity(
      self,
  ) -> None:
    """Re-importing a richer copy with matching event_id preserves model, confirmed call_index, and hook pairing in both insertion orders."""
    for privacy in ("full", "metadata_only"):
      for variant, import_ts, import_inv, import_model in (
          (
              "same_timestamp_no_model",
              "2026-12-03T10:00:02.000000Z",
              "conv-reimp:inv-1",
              None,
          ),
          (
              "same_timestamp_unknown_sentinel",
              "2026-12-03T10:00:02.000000Z",
              "conv-reimp:inv-1",
              "(unknown)",
          ),
          (
              "earlier_timestamp_and_null_invocation",
              "2026-12-03T10:00:01.500000Z",
              None,
              None,
          ),
          (
              "divergent_import_invocation_id",
              "2026-12-03T10:00:02.000000Z",
              "conv-reimp:inv-99",
              None,
          ),
      ):
        evt_id = schema.deterministic_event_id(
            f"conv-reimp-{privacy}-{variant}", "LLM_RESPONSE", 1, "planner"
        )
        fb_id = schema.deterministic_event_id(
            f"conv-reimp-{privacy}-{variant}", "LLM_RESPONSE", "conv-reimp:inv-1:call-0", "hook_fallback"
        )
        hook_fb = schema.make_row(
            event_type="LLM_RESPONSE",
            session_id=f"conv-reimp-{privacy}-{variant}",
            invocation_id="conv-reimp:inv-1",
            event_id=fb_id,
            timestamp="2026-12-03T10:00:01.000000Z",
            privacy_mode=privacy,
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "call_index": 0,
                "model": "gemini-2.5-pro",
                "execution_id": "exec-reimp",
                "agy_project": "proj-reimp",
            },
        )
        live_tx = schema.make_row(
            event_type="LLM_RESPONSE",
            session_id=f"conv-reimp-{privacy}-{variant}",
            invocation_id="conv-reimp:inv-1",
            event_id=evt_id,
            timestamp="2026-12-03T10:00:02.000000Z",
            privacy_mode=privacy,
            content={"content": "Done.", "content_bytes": 5},
            attributes={
                "step_type": "PLANNER_RESPONSE",
                "source": "MODEL",
                "step_index": 1,
                "call_index": 0,
                "call_index_inferred": False,
                "model": "gemini-2.5-pro",
                "execution_id": "exec-reimp",
                "agy_project": "proj-reimp",
                "usage_metadata": {
                    "prompt_token_count": 10,
                    "uncached_input_token_count": 10,
                    "candidates_token_count": 5,
                    "total_token_count": 15,
                },
            },
        )
        import_attrs: dict[str, object] = {
            "step_type": "PLANNER_RESPONSE",
            "source": "MODEL",
            "step_index": 1,
            "agy_project": "proj-reimp",
            "usage_metadata": {
                "prompt_token_count": 20,
                "uncached_input_token_count": 20,
                "candidates_token_count": 15,
                "total_token_count": 35,
            },
        }
        if import_model is not None:
          import_attrs["model"] = import_model
        import_tx = schema.make_row(
            event_type="LLM_RESPONSE",
            session_id=f"conv-reimp-{privacy}-{variant}",
            invocation_id=import_inv,
            event_id=evt_id,
            timestamp=import_ts,
            privacy_mode=privacy,
            content={"content": "Done.", "content_bytes": 5},
            attributes=import_attrs,
            writer_mode="import",
        )
        for order_name, seq in (
            ("live_then_import", [hook_fb, live_tx, import_tx]),
            ("import_then_live", [import_tx, live_tx, hook_fb]),
        ):
          with self.subTest(case=f"{privacy}_{variant}_{order_name}"):
            ev = _eval_views_in_sqlite(seq)
            dedup_llms = [r for r in ev["dedup"] if r["event_type"] == "LLM_RESPONSE"]
            self.assertEqual(
                len(dedup_llms),
                1,
                f"[{privacy}/{variant}/{order_name}] Hook fallback must pair and collapse: {dedup_llms}",
            )
            row = dedup_llms[0]
            self.assertEqual(row["event_id"], evt_id)
            self.assertEqual(row["invocation_id"], "conv-reimp:inv-1")
            self.assertEqual(row["model"], "gemini-2.5-pro")
            self.assertEqual(row["step_index"], 1)
            self.assertEqual(row["total_token_count"], 35)
            self.assertEqual(row["is_hook_fallback"], 0)
            self.assertEqual(
                [(r["model"], r["llm_calls"], r["total_token_count"]) for r in ev["by_model"]],
                [("gemini-2.5-pro", 1, 35)],
            )

    # Negative control: rows with empty/NULL event_id must NEVER bleed model or
    # confirmed call_index across unrelated rows.
    empty_eid_rows = [
        {
            **schema.make_row(
                event_type="LLM_RESPONSE",
                session_id="sess-null-eid",
                invocation_id="sess-null-eid:inv-1",
                event_id="placeholder-1",
                timestamp="2026-12-03T10:00:01.000000Z",
                content={"content": "First.", "content_bytes": 6},
                attributes={
                    "step_type": "PLANNER_RESPONSE",
                    "source": "MODEL",
                    "step_index": 1,
                    "call_index": 0,
                    "call_index_inferred": False,
                    "model": "gemini-2.5-pro",
                    "agy_project": "proj-null-eid",
                    "usage_metadata": {"prompt_token_count": 5, "uncached_input_token_count": 5, "candidates_token_count": 5, "total_token_count": 10},
                },
            ),
            "event_id": "",
        },
        {
            **schema.make_row(
                event_type="LLM_RESPONSE",
                session_id="sess-null-eid",
                invocation_id="sess-null-eid:inv-1",
                event_id="placeholder-2",
                timestamp="2026-12-03T10:00:02.000000Z",
                content={"content": "Second.", "content_bytes": 7},
                attributes={
                    "step_type": "PLANNER_RESPONSE",
                    "source": "MODEL",
                    "step_index": 2,
                    "agy_project": "proj-null-eid",
                    "usage_metadata": {"prompt_token_count": 10, "uncached_input_token_count": 10, "candidates_token_count": 10, "total_token_count": 20},
                },
            ),
            "event_id": "",
        },
    ]
    ev_null = _eval_views_in_sqlite(empty_eid_rows)
    null_llms = sorted(
        [(r["step_index"], r["model"], r["total_token_count"]) for r in ev_null["dedup"] if r["event_type"] == "LLM_RESPONSE"]
    )
    self.assertEqual(null_llms, [(1, "gemini-2.5-pro", 10), (2, None, 20)])

  def test_llm_response_latency_dedup_and_sample_query_3(self) -> None:
    """Hook-populated LLM_RESPONSE latency_ms flows through dedup view & Query 3."""
    sample_sql = (_PLUGIN_ROOT / "sql" / "sample_queries.sql").read_text(
        encoding="utf-8"
    )
    self.assertIn("SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64)", sample_sql)
    self.assertIn("WHERE e.event_type = 'LLM_RESPONSE'", sample_sql)
    # Query 3 suppresses provisional hook-fallback LLM_RESPONSE twins when an
    # authoritative transcript row exists so late flushes are not double-weighted.
    q3_start = sample_sql.index("-- 3. Model response latency percentiles")
    q4_start = sample_sql.index("-- 4. Tool usage")
    q3_sql = sample_sql[q3_start:q4_start]
    self.assertIn("WHERE event_type IN ('LLM_RESPONSE', 'LLM_ERROR')", q3_sql)
    self.assertIn("fallback_event_id", q3_sql)
    self.assertIn("transcript_pending", q3_sql)
    self.assertIn("EXISTS (", q3_sql)
    self.assertIn("call_index_inferred", q3_sql)

    with tempfile.TemporaryDirectory() as tmpdir:
      root = Path(tmpdir)
      ws = root / "ws"
      ws.mkdir(parents=True, exist_ok=True)
      home_dir = root / "home"
      tmp_dir = root / "tmp"
      home_dir.mkdir(parents=True, exist_ok=True)
      tmp_dir.mkdir(parents=True, exist_ok=True)
      tx = root / "lat_sql.jsonl"
      tx.write_text(
          json.dumps({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Measure"}) + "\n",
          encoding="utf-8",
      )
      env = {
          "HOME": str(home_dir),
          "TMPDIR": str(tmp_dir),
          "USER": "dev",
          "BQAA_TRACE_ENABLED": "true",
          "BQAA_PROJECT_ID": "gcp-sql",
          "BQAA_DATASET": "agent_analytics",
          "BQAA_AGY_PROJECT": "sql-lat-proj",
          "BQAA_STATE_DIR": str(root / "state"),
          "BQAA_SPOOL_DIR": str(root / "spool"),
          "BQAA_PRIVACY_MODE": "full",
          "BQAA_NO_SPAWN_DRAINER": "1",
      }
      emitted: list[dict[str, object]] = []

      def fire(ev: str, now_ms: int, **extra: object) -> None:
        with mock.patch.object(hook_entrypoint, "_now_ms", return_value=now_ms):
          hook_entrypoint.handle_hook(
              ev,
              {
                  "conversationId": "conv-sql-lat",
                  "workspacePaths": [str(ws)],
                  "transcriptPath": str(tx),
                  **extra,
              },
              env=env,
              enqueue_fn=lambda _c, r: emitted.extend(r),
              drainer_fn=lambda _c: False,
          )

      # Call 0: late flush (fallback + authoritative row both carry 450ms; dedup collapses to 1)
      fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Measure", modelName="gemini-2.5-pro")
      fire("PostInvocation", 1_450, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="First")
      with tx.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "step_index": 1,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "model": "gemini-2.5-pro",
            "input_tokens": 20,
            "output_tokens": 10,
            "content": "First",
        }) + "\n")
      # Call 1: fast flush (820ms)
      fire("PreInvocation", 2_000, invocationNum=1, initialNumSteps=2, lastUserInput="Measure", modelName="gemini-2.5-pro")
      with tx.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps({
            "step_index": 2,
            "type": "PLANNER_RESPONSE",
            "status": "DONE",
            "model": "gemini-2.5-pro",
            "input_tokens": 30,
            "output_tokens": 15,
            "content": "Second",
        }) + "\n")
      fire("PostInvocation", 2_820, invocationNum=1, initialNumSteps=2, modelName="gemini-2.5-pro", modelOutput="Second")
      fire("Stop", 2_900, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    # Raw emitted rows have 3 LLM_RESPONSE rows (1 fallback + 2 authoritative),
    # all carrying non-NULL latency_ms JSON for standalone Query 3; dedup view
    # collapses to 2 authoritative rows preserving 450ms and 820ms.
    raw_llms = [r for r in emitted if r["event_type"] == "LLM_RESPONSE"]
    self.assertEqual(len(raw_llms), 3)
    self.assertEqual(
        sorted(json.loads(str(r["latency_ms"]))["total_ms"] for r in raw_llms),
        [450, 450, 820],
    )
    res = _eval_views_in_sqlite(emitted)
    dedup_llms = sorted(
        (r["step_index"], r["total_latency_ms"], r["is_hook_fallback"])
        for r in res["dedup"]
        if r["event_type"] == "LLM_RESPONSE"
    )
    self.assertEqual(dedup_llms, [(1, 450, 0), (2, 820, 0)])

    # Execute the shipped Query 3 SQL from sql/sample_queries.sql against the
    # raw emitted rows to prove provisional hook-fallback twins are not double-weighted.
    self.assertEqual(self._eval_verbatim_query3(emitted), [450, 820])

    # Same-timestamp duplicate event_id rows must tie-break deterministically so
    # the richer row carrying latency_ms and fallback_event_id wins.
    cfg_tb = config.ResolvedConfig(
        enabled=True,
        agy_project="sql-lat-proj",
        gcp_project="gcp-sql",
        dataset="agent_analytics",
        user_id="dev",
    )
    dup_eid = "abcdef0123456789abcdef0123456789"
    tb_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "1",
            timestamp="2026-12-03T10:10:00Z",
            content={"content": "Tie-break"},
            attributes={"source": "transcript", "step_type": "PLANNER_RESPONSE", "step_index": 1, "model": "gemini-2.5-pro"},
            latency_ms=None,
            status="OK",
            event_id=dup_eid,
            session_id="conv-q3-tiebreak",
            invocation_id="conv-q3-tiebreak:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_tb,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "1",
            timestamp="2026-12-03T10:10:00Z",
            content={"content": "Tie-break"},
            attributes={"source": "transcript", "step_type": "PLANNER_RESPONSE", "step_index": 1, "model": "gemini-2.5-pro", "fallback_event_id": "11111111111111111111111111111111"},
            latency_ms={"total_ms": 777},
            status="OK",
            event_id=dup_eid,
            session_id="conv-q3-tiebreak",
            invocation_id="conv-q3-tiebreak:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_tb,
        ),
    ]
    self.assertEqual(self._eval_verbatim_query3(tb_rows), [777])

    # Tie-break key 2: when duplicate event_id rows share the same timestamp
    # AND the same non-NULL latency_ms, the row carrying fallback_event_id MUST
    # win so the provisional hook twin ("1111...") is suppressed.
    tb_key2_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "2",
            timestamp="2026-12-03T10:10:00Z",
            content={"content": "Provisional hook twin"},
            attributes={"source": "hook", "transcript_pending": True, "model": "gemini-2.5-pro", "call_index": 0},
            latency_ms={"total_ms": 200},
            status="OK",
            event_id="11111111111111111111111111111111",
            session_id="conv-q3-tiebreak2",
            invocation_id="conv-q3-tiebreak2:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_tb,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "3",
            timestamp="2026-12-03T10:10:00Z",
            content={"content": "Tie-break key 2 without fallback_event_id"},
            attributes={"source": "transcript", "step_type": "PLANNER_RESPONSE", "step_index": 1, "model": "gemini-2.5-pro"},
            latency_ms={"total_ms": 777},
            status="OK",
            event_id=dup_eid,
            session_id="conv-q3-tiebreak2",
            invocation_id="conv-q3-tiebreak2:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_tb,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "3",
            timestamp="2026-12-03T10:10:00Z",
            content={"content": "Tie-break key 2 with fallback_event_id"},
            attributes={"source": "transcript", "step_type": "PLANNER_RESPONSE", "step_index": 1, "model": "gemini-2.5-pro", "fallback_event_id": "11111111111111111111111111111111"},
            latency_ms={"total_ms": 777},
            status="OK",
            event_id=dup_eid,
            session_id="conv-q3-tiebreak2",
            invocation_id="conv-q3-tiebreak2:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_tb,
        ),
    ]
    self.assertEqual(self._eval_verbatim_query3(tb_key2_rows), [777])

  def test_sample_query_3_tiebreak_prefers_populated_total_ms(self) -> None:
    """Same-timestamp event_id duplicates prefer a latency_ms carrying total_ms."""
    cfg_tb = config.ResolvedConfig(
        enabled=True,
        agy_project="sql-lat-proj",
        gcp_project="gcp-sql",
        dataset="agent_analytics",
        user_id="dev",
    )

    def _dup_row(
        latency_ms: dict[str, int] | None, *, with_fallback_event_id: bool
    ) -> dict[str, object]:
      attrs: dict[str, object] = {"source": "transcript", "step_type": "PLANNER_RESPONSE", "step_index": 1, "model": "gemini-2.5-pro"}
      if with_fallback_event_id:
        attrs["fallback_event_id"] = "22222222222222222222222222222222"
      return schema.make_row(
          event_type="LLM_RESPONSE",
          span_id="0" * 15 + "4",
          timestamp="2026-12-03T10:20:00Z",
          content={"content": "Total wins"},
          attributes=attrs,
          latency_ms=latency_ms,
          status="OK",
          event_id="fedcba9876543210fedcba9876543210",
          session_id="conv-q3-total",
          invocation_id="conv-q3-total:inv-1",
          trace_id="0" * 32,
          parent_span_id="0" * 16,
          cfg=cfg_tb,
      )

    # The untimed twins carry fallback_event_id, so a tie-breaker that only
    # checks `latency_ms IS NOT NULL` would rank them first on the next key.
    timed = _dup_row({"total_ms": 250}, with_fallback_event_id=False)
    ttft_only = _dup_row({"ttft_ms": 10}, with_fallback_event_id=True)
    empty_object = _dup_row(None, with_fallback_event_id=True)
    empty_object["latency_ms"] = "{}"
    null_total = _dup_row(None, with_fallback_event_id=True)
    null_total["latency_ms"] = '{"total_ms": null}'
    for name, untimed in (("ttft_only", ttft_only), ("empty_object", empty_object), ("null_total", null_total)):
      for order, rows in (("untimed_first", [untimed, timed]), ("timed_first", [timed, untimed])):
        with self.subTest(untimed=name, order=order):
          self.assertIsNotNone(untimed["latency_ms"])
          self.assertEqual(self._eval_verbatim_query3(rows), [250])
          # The dedup view keeps the same twin as Query 3.
          dedup = _eval_views_in_sqlite(rows)["dedup"]
          self.assertEqual([json.loads(str(r["latency_ms"])) for r in dedup], [{"total_ms": 250}])

  def test_timed_copy_keeps_the_hook_link_of_an_untimed_live_copy(self) -> None:
    """A copy of an event that replaces the live one keeps its hook link, so the hook row stays dropped.

    A session is imported while its live rows are in the table. The live copy
    of a reply links its hook row but has no latency, and the import's copy,
    of the same event ID and timestamp, has a latency and no link. In every
    order one reply is left. A copy with another timestamp is another reply
    after a transcript rotation: its link is not carried over, and the hook
    row stays.
    """
    cfg_cp = config.ResolvedConfig(
        enabled=True,
        agy_project="sql-copy-proj",
        gcp_project="gcp-sql",
        dataset="agent_analytics",
        user_id="dev",
    )
    hook_eid = "2" * 32

    def _reply(event_id: str, attrs: dict[str, object], total_ms: int | None, second: int = 0) -> dict[str, object]:
      return schema.make_row(
          event_type="LLM_RESPONSE",
          span_id=event_id[:16],
          timestamp=f"2026-12-03T10:20:{second:02d}Z",
          content={"content": "One reply"},
          attributes={"model": "gemini-2.5-pro", **attrs},
          latency_ms=None if total_ms is None else {"total_ms": total_ms},
          status="OK",
          event_id=event_id,
          session_id="conv-copy",
          invocation_id="conv-copy:inv-1",
          trace_id="0" * 32,
          parent_span_id="0" * 16,
          cfg=cfg_cp,
      )

    step = {"source": "transcript", "step_type": "PLANNER_RESPONSE", "step_index": 1}
    linked = _reply("f" * 32, {**step, "fallback_event_id": hook_eid}, None)
    imported = _reply("f" * 32, step, 250)
    hook = _reply(hook_eid, {"source": "hook"}, 250, second=1)
    for rows in itertools.permutations((linked, imported, hook)):
      with self.subTest(order=[r["event_id"][:1] + ("t" if r["latency_ms"] else "u") for r in rows]):
        self.assertEqual(self._eval_verbatim_query3(list(rows)), [250])
        dedup = _eval_views_in_sqlite(list(rows))["dedup"]
        self.assertEqual([(r["event_id"], json.loads(str(r["latency_ms"]))) for r in dedup], [("f" * 32, {"total_ms": 250})])

    later = _reply("f" * 32, {**step, "fallback_event_id": hook_eid}, None, second=9)
    other_hook = _reply(hook_eid, {"source": "hook"}, 300, second=8)
    for rows in itertools.permutations((imported, later, other_hook)):
      with self.subTest(rotated=[r["event_id"][:1] + ("t" if r["latency_ms"] else "u") for r in rows]):
        self.assertEqual(sorted(self._eval_verbatim_query3(list(rows))), [250, 300])
        dedup = _eval_views_in_sqlite(list(rows))["dedup"]
        self.assertEqual({r["event_id"] for r in dedup}, {"f" * 32, hook_eid})

  def test_sample_query_3_safe_cast_int64_matches_bigquery(self) -> None:
    """Query 3 and the views share one BigQuery SAFE_CAST(... AS INT64) emulator.

    A sign, a 0x hex prefix, and ASCII whitespace are allowed; underscores,
    non-ASCII digits or spaces, fractions, exponents, and values outside the
    INT64 range read as NULL.
    """
    cfg_sc = config.ResolvedConfig(
        enabled=True,
        agy_project="sql-lat-proj",
        gcp_project="gcp-sql",
        dataset="agent_analytics",
        user_id="dev",
    )
    for total_ms, expected in (
        (" 250 ", 250),
        ("\t\n250\r\f\v", 250),
        ("+7", 7),
        ("-5", -5),
        ("007", 7),
        ("0" * 30 + "7", 7),
        ("0x1F", 31),
        ("0X1f", 31),
        ("+0x1F", 31),
        ("-0x10", -16),
        ("  0x1F\t\n", 31),
        (str(2**63 - 1), 2**63 - 1),
        ("0x7fffffffffffffff", 2**63 - 1),
        ("-0x8000000000000000", -(2**63)),
        ("\t0x1F", None),
        ("\u00a0250", None),
        ("250\u3000", None),
        ("\x1c250", None),
        ("4_2", None),
        ("\u0664\u0662", None),
        ("1.5", None),
        (1.5, None),
        ("1e3", None),
        ("", None),
        (" ", None),
        ("+", None),
        ("- 5", None),
        ("+-5", None),
        ("0x", None),
        ("-0x", None),
        ("0x 1F", None),
        ("0x-1F", None),
        ("1F", None),
        ("0x8000000000000000", None),
        ("-0x8000000000000001", None),
        ("1" * 5000, None),
        (str(2**63), None),
        (str(-(2**63) - 1), None),
    ):
      with self.subTest(total_ms=repr(total_ms)[:40]):
        if isinstance(total_ms, str):
          self.assertEqual(_bq_safe_cast_int64(total_ms), expected)
        row = schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "5",
            timestamp="2026-12-03T10:30:00Z",
            content={"content": "Cast"},
            attributes={"source": "transcript", "step_type": "PLANNER_RESPONSE", "step_index": 1, "model": "gemini-2.5-pro"},
            latency_ms=None,
            status="OK",
            event_id="abcdef0123456789abcdef0123456789",
            session_id="conv-q3-cast",
            invocation_id="conv-q3-cast:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_sc,
        )
        row["latency_ms"] = json.dumps({"total_ms": total_ms})
        self.assertEqual(self._eval_verbatim_query3([row]), [expected])
    self.assertIsNone(_bq_safe_cast_int64(None))
    self.assertEqual(_bq_safe_cast_int64(-(2**63)), -(2**63))
    self.assertIsNone(_bq_safe_cast_int64(2**63))
    for bad in (1.5, True, b"7"):
      with self.subTest(bad=bad):
        with self.assertRaises(TypeError):
          _bq_safe_cast_int64(bad)

  def _eval_verbatim_query3(self, rows: list[dict[str, object]]) -> list[object]:
    return _eval_sample_query3(rows)

  def test_sample_query_3_suppresses_unindexed_cross_invocation_and_error_twins(self) -> None:
    """Verbatim Sample Query 3 dedups unindexed, cross-invocation, and LLM_ERROR twins without merging distinct calls."""
    _eval_verbatim_query3 = self._eval_verbatim_query3

    def _run_scenario(name: str, steps_fn) -> list[dict[str, object]]:
      with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        ws = root / "ws"
        ws.mkdir(parents=True, exist_ok=True)
        home_dir = root / "home"
        tmp_dir = root / "tmp"
        home_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        tx = root / f"{name}.jsonl"
        tx.write_text("", encoding="utf-8")
        env = {
            "HOME": str(home_dir),
            "TMPDIR": str(tmp_dir),
            "USER": "dev",
            "BQAA_TRACE_ENABLED": "true",
            "BQAA_PROJECT_ID": "gcp-sql",
            "BQAA_DATASET": "agent_analytics",
            "BQAA_AGY_PROJECT": "sql-lat-proj",
            "BQAA_STATE_DIR": str(root / "state"),
            "BQAA_SPOOL_DIR": str(root / "spool"),
            "BQAA_PRIVACY_MODE": "full",
            "BQAA_NO_SPAWN_DRAINER": "1",
        }
        emitted: list[dict[str, object]] = []

        def append(step: dict[str, object]) -> None:
          with tx.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(step) + "\n")

        def fire(ev: str, now_ms: int, **extra: object) -> None:
          with mock.patch.object(hook_entrypoint, "_now_ms", return_value=now_ms):
            hook_entrypoint.handle_hook(
                ev,
                {
                    "conversationId": f"conv-q3-{name}",
                    "workspacePaths": [str(ws)],
                    "transcriptPath": str(tx),
                    **extra,
                },
                env=env,
                enqueue_fn=lambda _c, r: emitted.extend(r),
                drainer_fn=lambda _c: False,
            )

        steps_fn(append, fire)
        return emitted

    # 1. Q-a unindexed: late flush at Pre(1) across inv-1 / inv-2 -> [450, 820]
    def _qa_unidx(append, fire) -> None:
      append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q"})
      fire("PreInvocation", 1_000, lastUserInput="Q", modelName="gemini-2.5-pro")
      fire("PostInvocation", 1_450, modelName="gemini-2.5-pro", modelOutput="First")
      append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "First"})
      fire("PreInvocation", 2_000, modelName="gemini-2.5-pro")
      append({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Second"})
      fire("PostInvocation", 2_820, modelName="gemini-2.5-pro", modelOutput="Second")
      fire("Stop", 2_900, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    self.assertEqual(_eval_verbatim_query3(_run_scenario("qa_unidx", _qa_unidx)), [450, 820])

    # 2. Q-b unindexed: two late-flushed sequential calls -> [300, 600]
    def _qb_unidx(append, fire) -> None:
      append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q"})
      fire("PreInvocation", 1_000, lastUserInput="Q", modelName="gemini-2.5-pro")
      fire("PostInvocation", 1_300, modelName="gemini-2.5-pro", modelOutput="Attempt 1")
      fire("PreInvocation", 2_000, modelName="gemini-2.5-pro")
      fire("PostInvocation", 2_600, modelName="gemini-2.5-pro", modelOutput="Attempt 2")
      append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Attempt 1"})
      append({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Attempt 2"})
      fire("Stop", 2_700, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    self.assertEqual(_eval_verbatim_query3(_run_scenario("qb_unidx", _qb_unidx)), [300, 600])

    # 3. Q-stop-late unindexed: both calls flush at Stop -> [420, 510]
    def _qstop_unidx(append, fire) -> None:
      append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q"})
      fire("PreInvocation", 1_000, lastUserInput="Q", modelName="gemini-2.5-pro")
      fire("PostInvocation", 1_420, modelName="gemini-2.5-pro", modelOutput="Part A")
      fire("PreInvocation", 2_000, modelName="gemini-2.5-pro")
      fire("PostInvocation", 2_510, modelName="gemini-2.5-pro", modelOutput="Part B")
      append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Part A"})
      append({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Part B"})
      fire("Stop", 2_600, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    self.assertEqual(_eval_verbatim_query3(_run_scenario("qstop_unidx", _qstop_unidx)), [420, 510])

    # 4. Q-c indexed cross-turn late flush (T1 Stop missed) -> [300, 400]
    def _qc_idx(append, fire) -> None:
      append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
      fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Q1", modelName="gemini-2.5-pro")
      fire("PostInvocation", 1_300, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="Ans 1")
      # T1 Stop missed; T2 starts, then T1 step + T2 prompt + T2 step flush
      fire("PreInvocation", 5_000, invocationNum=0, lastUserInput="Q2", modelName="gemini-2.5-pro")
      append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Ans 1"})
      append({"step_index": 2, "type": "USER_INPUT", "status": "DONE", "content": "Q2"})
      append({"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Ans 2"})
      fire("PostInvocation", 5_400, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="Ans 2")
      fire("Stop", 5_500, executionNum=2, terminationReason="COMPLETED", fullyIdle=True)

    self.assertEqual(_eval_verbatim_query3(_run_scenario("qc_idx", _qc_idx)), [300, 400])

    # 5. Authoritative LLM_ERROR twin suppresses provisional LLM_RESPONSE fallback -> []
    def _err_twin(append, fire) -> None:
      append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q"})
      fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Q", modelName="gemini-2.5-pro")
      fire("PostInvocation", 1_450, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="Error: rate limit")
      append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "ERROR", "model": "gemini-2.5-pro", "content": "", "error": "rate limit"})
      fire("Stop", 1_500, executionNum=1, terminationReason="ERROR", fullyIdle=True)

    self.assertEqual(_eval_verbatim_query3(_run_scenario("err_twin", _err_twin)), [])

    # 6. Distinct calls with identical text & latency are NEVER merged -> [400, 400]
    def _distinct_ident(append, fire) -> None:
      append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q"})
      fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Q", modelName="gemini-2.5-pro")
      append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "OK"})
      fire("PostInvocation", 1_400, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="OK")
      fire("PreInvocation", 2_000, invocationNum=1, initialNumSteps=2, modelName="gemini-2.5-pro")
      append({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "OK"})
      fire("PostInvocation", 2_400, invocationNum=1, initialNumSteps=2, modelName="gemini-2.5-pro", modelOutput="OK")
      fire("Stop", 2_500, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    self.assertEqual(_eval_verbatim_query3(_run_scenario("distinct_ident", _distinct_ident)), [400, 400])

    # 7. A second call whose start is after its Post stays untimed and keeps
    #    its own event, so call 1 keeps its 300ms -> [None, 300]
    def _untimed_unidx(append, fire) -> None:
      append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q"})
      fire("PreInvocation", 1_000, lastUserInput="Q", modelName="gemini-2.5-pro")
      fire("PostInvocation", 1_300, modelName="gemini-2.5-pro", modelOutput="OK")
      fire("PreInvocation", 2_000, modelName="gemini-2.5-pro")
      fire("PostInvocation", 1_900, modelName="gemini-2.5-pro", modelOutput="OK")
      append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "OK"})
      append({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "OK"})
      fire("Stop", 2_700, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    self.assertEqual(_eval_verbatim_query3(_run_scenario("untimed_unidx", _untimed_unidx)), [None, 300])

    # 8. An untimed retry of call 1 never brings back attempt 1's 300ms once
    #    its one step flushes -> [None, 200]
    def _untimed_retry_idx(append, fire) -> None:
      append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q"})
      fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Q", modelName="gemini-2.5-pro")
      append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Plan"})
      fire("PostInvocation", 1_200, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="Plan")
      fire("PreInvocation", 2_000, invocationNum=1, modelName="gemini-2.5-pro")
      fire("PostInvocation", 2_300, invocationNum=1, modelName="gemini-2.5-pro", modelOutput="Same")
      fire("PreInvocation", 2_500, invocationNum=1, modelName="gemini-2.5-pro")
      fire("PostInvocation", 2_400, invocationNum=1, modelName="gemini-2.5-pro", modelOutput="Same")
      append({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Same"})
      fire("Stop", 2_700, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

    self.assertEqual(_eval_verbatim_query3(_run_scenario("untimed_retry_idx", _untimed_retry_idx)), [None, 200])

  def test_dedup_view_fallback_event_id_parity_and_legacy_guard(self) -> None:
    """v_antigravity_events_dedup and Sample Query 3 agree across unindexed, cross-invocation, error, ERROR_MESSAGE, partial prior-turn drain, explicit-CTE guard, and legacy-guard cases."""
    sample_sql = (_PLUGIN_ROOT / "sql" / "sample_queries.sql").read_text(encoding="utf-8")
    q3_stmts = [
        s.strip()
        for s in sample_sql.split(";")
        if "llm_latency_event_id_deduped_cte" in s
    ]
    self.assertEqual(len(q3_stmts), 1)
    _eval_q3 = _eval_sample_query3

    def _run_case(mode: str, name: str, steps_fn) -> list[dict[str, object]]:
      with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        ws = root / "ws"
        ws.mkdir(parents=True, exist_ok=True)
        home_dir = root / "home"
        tmp_dir = root / "tmp"
        home_dir.mkdir(parents=True, exist_ok=True)
        tmp_dir.mkdir(parents=True, exist_ok=True)
        tx = root / f"{name}_{mode}.jsonl"
        tx.write_text("", encoding="utf-8")
        env = {
            "HOME": str(home_dir),
            "TMPDIR": str(tmp_dir),
            "USER": "dev",
            "BQAA_TRACE_ENABLED": "true",
            "BQAA_PROJECT_ID": "gcp-sql",
            "BQAA_DATASET": "agent_analytics",
            "BQAA_AGY_PROJECT": "sql-lat-proj",
            "BQAA_STATE_DIR": str(root / "state"),
            "BQAA_SPOOL_DIR": str(root / "spool"),
            "BQAA_PRIVACY_MODE": mode,
            "BQAA_NO_SPAWN_DRAINER": "1",
        }
        emitted: list[dict[str, object]] = []

        def append(step: dict[str, object]) -> None:
          with tx.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(step) + "\n")

        def fire(ev: str, now_ms: int, **extra: object) -> None:
          with mock.patch.object(hook_entrypoint, "_now_ms", return_value=now_ms):
            hook_entrypoint.handle_hook(
                ev,
                {
                    "conversationId": f"conv-parity-{name}-{mode}",
                    "workspacePaths": [str(ws)],
                    "transcriptPath": str(tx),
                    **extra,
                },
                env=env,
                enqueue_fn=lambda _c, r: emitted.extend(r),
                drainer_fn=lambda _c: False,
            )

        steps_fn(append, fire)
        return emitted

    for mode in ("full", "metadata_only"):
      with self.subTest(mode=mode):
        # 1. Unindexed 2-call turn crossing inv-1 -> inv-2
        def _qa(append, fire) -> None:
          append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "QA"})
          fire("PreInvocation", 1_000, lastUserInput="QA", modelName="gemini-2.5-pro")
          fire("PostInvocation", 1_250, modelName="gemini-2.5-pro", modelOutput="Draft 0")
          append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Draft 0"})
          fire("PreInvocation", 2_000, modelName="gemini-2.5-pro")
          append({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Final 1"})
          fire("PostInvocation", 2_600, modelName="gemini-2.5-pro", modelOutput="Final 1")
          fire("Stop", 2_700, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

        rows_qa = _run_case(mode, "qa", _qa)
        dedup_qa = [
            r["total_latency_ms"]
            for r in _eval_views_in_sqlite(rows_qa)["dedup"]
            if r["event_type"] == "LLM_RESPONSE"
        ]
        self.assertEqual(sorted(dedup_qa), [250, 600])
        self.assertEqual(_eval_q3(rows_qa), [250, 600])

        # 2. Indexed cross-invocation late flush (inv-1 -> inv-2)
        def _qc(append, fire) -> None:
          append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
          fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Q1", modelName="gemini-2.5-pro")
          fire("PostInvocation", 1_330, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="T1 lagged")
          fire("PreInvocation", 2_000, invocationNum=0, lastUserInput="Q2", modelName="gemini-2.5-pro")
          append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "T1 lagged"})
          append({"step_index": 2, "type": "USER_INPUT", "status": "DONE", "content": "Q2"})
          append({"step_index": 3, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "T2 reply"})
          fire("PostInvocation", 2_450, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="T2 reply")
          fire("Stop", 2_500, executionNum=2, terminationReason="COMPLETED", fullyIdle=True)

        rows_qc = _run_case(mode, "qc", _qc)
        dedup_qc = [
            r["total_latency_ms"]
            for r in _eval_views_in_sqlite(rows_qc)["dedup"]
            if r["event_type"] == "LLM_RESPONSE"
        ]
        self.assertEqual(sorted(dedup_qc), [330, 450])
        self.assertEqual(_eval_q3(rows_qc), [330, 450])

        # 3. LLM_ERROR twin suppresses provisional LLM_RESPONSE fallback in both view and Query 3
        def _qd(append, fire) -> None:
          append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Fail"})
          fire("PreInvocation", 1_000, lastUserInput="Fail", modelName="gemini-2.5-pro")
          fire("PostInvocation", 1_410, modelName="gemini-2.5-pro", modelOutput="Error: rate limit")
          append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "ERROR", "model": "gemini-2.5-pro", "content": "", "error": "rate limit"})
          fire("Stop", 1_500, executionNum=1, terminationReason="ERROR", fullyIdle=True)

        rows_qd = _run_case(mode, "qd", _qd)
        dedup_qd = [
            (r["event_type"], r["total_latency_ms"], r["is_hook_fallback"])
            for r in _eval_views_in_sqlite(rows_qd)["dedup"]
            if r["event_type"] in ("LLM_RESPONSE", "LLM_ERROR")
        ]
        self.assertEqual(dedup_qd, [("LLM_ERROR", 410, 0)])
        self.assertEqual(_eval_q3(rows_qd), [])

        # 3b. ERROR_MESSAGE explicit-call_index parity (4 indexed scenarios, both modes):
        #     the ERROR_MESSAGE of a call whose hook row gave its error as the reply
        #     links that row, so no reply is counted for the failed call. Without the
        #     link, as in rows of older writers, ERROR_MESSAGE omits
        #     call_index_inferred, so both v_antigravity_events_dedup and Sample Query 3
        #     require LOWER(call_index_inferred) = 'false' on the legacy call-index edge
        #     and agree on the kept provisional rows.
        def _reply_lats(rows: list[dict[str, object]]) -> list[object]:
          lats = sorted(
              r["total_latency_ms"]
              for r in _eval_views_in_sqlite(rows)["dedup"]
              if r["event_type"] == "LLM_RESPONSE"
          )
          self.assertEqual(_eval_q3(rows), lats)
          return lats

        def _unlinked(rows: list[dict[str, object]]) -> list[dict[str, object]]:
          out = []
          for row in rows:
            attrs = json.loads(str(row["attributes"]))
            attrs.pop("fallback_event_id", None)
            out.append({**row, "attributes": json.dumps(attrs)})
          return out

        def _em_after_planner(append, fire) -> None:
          append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Run"})
          fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Run", modelName="gemini-2.5-pro")
          append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Step 0"})
          fire("PostInvocation", 1_300, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="Step 0")
          fire("PreInvocation", 2_000, invocationNum=1, modelName="gemini-2.5-pro")
          fire("PostInvocation", 2_450, invocationNum=1, modelName="gemini-2.5-pro", modelOutput="Error: backend")
          append({"step_index": 2, "type": "ERROR_MESSAGE", "status": "ERROR", "call_index": 1, "content": "backend"})
          fire("Stop", 2_500, executionNum=1, terminationReason="ERROR", fullyIdle=True)

        rows_em_after = _run_case(mode, "em_after_planner", _em_after_planner)
        self.assertEqual(_reply_lats(rows_em_after), [300])
        self.assertEqual(_reply_lats(_unlinked(rows_em_after)), [300, 450])

        def _em_same_batch_err_first(append, fire) -> None:
          append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Run"})
          fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Run", modelName="gemini-2.5-pro")
          fire("PostInvocation", 1_300, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="Error: transient")
          fire("PreInvocation", 2_000, invocationNum=1, modelName="gemini-2.5-pro")
          append({"step_index": 1, "type": "ERROR_MESSAGE", "status": "ERROR", "call_index": 0, "content": "transient"})
          append({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "call_index": 1, "model": "gemini-2.5-pro", "content": "Recovered"})
          fire("PostInvocation", 2_600, invocationNum=1, modelName="gemini-2.5-pro", modelOutput="Recovered")
          fire("Stop", 2_700, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)

        rows_em_sb1 = _run_case(mode, "em_same_batch_err_first", _em_same_batch_err_first)
        self.assertEqual(_reply_lats(rows_em_sb1), [600])
        self.assertEqual(_reply_lats(_unlinked(rows_em_sb1)), [300, 600])

        def _em_same_batch_planner_first(append, fire) -> None:
          append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Run"})
          fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Run", modelName="gemini-2.5-pro")
          fire("PostInvocation", 1_600, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="Draft")
          fire("PreInvocation", 2_000, invocationNum=1, modelName="gemini-2.5-pro")
          fire("PostInvocation", 2_300, invocationNum=1, modelName="gemini-2.5-pro", modelOutput="Error: failed")
          append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "call_index": 0, "model": "gemini-2.5-pro", "content": "Draft"})
          append({"step_index": 2, "type": "ERROR_MESSAGE", "status": "ERROR", "call_index": 1, "content": "failed"})
          fire("Stop", 2_400, executionNum=1, terminationReason="ERROR", fullyIdle=True)

        rows_em_sb2 = _run_case(mode, "em_same_batch_planner_first", _em_same_batch_planner_first)
        self.assertEqual(_reply_lats(rows_em_sb2), [600])
        self.assertEqual(_reply_lats(_unlinked(rows_em_sb2)), [300, 600])

        def _em_explicit_call_index(append, fire) -> None:
          append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Run"})
          fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Run", modelName="gemini-2.5-pro")
          fire("PostInvocation", 1_300, invocationNum=0, modelName="gemini-2.5-pro", modelOutput="Error: boom")
          append({"step_index": 1, "type": "ERROR_MESSAGE", "status": "ERROR", "call_index": 0, "content": "boom"})
          fire("Stop", 1_400, executionNum=1, terminationReason="ERROR", fullyIdle=True)

        rows_em_ci = _run_case(mode, "em_explicit_ci", _em_explicit_call_index)
        self.assertEqual(_reply_lats(rows_em_ci), [])
        self.assertEqual(_reply_lats(_unlinked(rows_em_ci)), [300])

        # 3c. Partial prior-turn drain: Turn 1 stops with calls 0 and 1
        #     undrained and only call 0's step flushes before Turn 2 starts.
        #     Call 1's late step keeps its hook link whether the turn continues
        #     or the step flushes with Turn 2's USER_INPUT, so the view and
        #     Query 3 keep one row per call. The same holds when the early
        #     step calls tools, and when call 0 shows no step and call 1's
        #     step flushes early instead.
        def _partial_drain(append, fire, *, idle: bool, variant: str) -> None:
          t1 = {"modelName": "gemini-2.5-pro", "executionId": "exec-1"}
          t2 = {"modelName": "gemini-2.5-pro", "executionId": "exec-2"}
          stop_kw = {"fullyIdle": True} if idle else {"fullyIdle": False, "continuationActive": True}
          tools = {"tool_calls": [{"name": "bash", "id": "tc-1"}]} if variant == "tools" else {}
          append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
          fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Q1", **t1)
          fire("PostInvocation", 1_300, invocationNum=0, modelOutput="Plan A", **t1)
          fire("PreInvocation", 1_400, invocationNum=1, **t1)
          fire("PostInvocation", 1_900, invocationNum=1, modelOutput="Plan B two", **t1)
          fire("Stop", 3_000, executionNum=1, terminationReason="COMPLETED", **stop_kw)
          early = "Plan B two" if variant == "call0-stepless" else "Plan A"
          append({"step_index": 1, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": early, **tools})
          fire("PreInvocation", 5_000, invocationNum=0, lastUserInput="Q2" if idle else "Q1", **t2)
          idx = 2
          if variant != "call0-stepless":
            append({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Plan B two", **tools})
            idx = 3
          if idle:
            append({"step_index": idx, "type": "USER_INPUT", "status": "DONE", "content": "Q2"})
            idx += 1
          append({"step_index": idx, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "Turn 2 reply"})
          fire("PostInvocation", 5_600, invocationNum=0, modelOutput="Turn 2 reply", **t2)
          fire("Stop", 5_700, executionNum=2, terminationReason="COMPLETED", fullyIdle=True)

        for idle, variant in [(i, v) for i in (False, True) for v in ("plain", "tools", "call0-stepless")]:
          with self.subTest(idle=idle, variant=variant):
            rows_pd = _run_case(mode, f"partial_drain_{idle}_{variant}", functools.partial(_partial_drain, idle=idle, variant=variant))
            dedup_pd = [
                r["total_latency_ms"]
                for r in _eval_views_in_sqlite(rows_pd)["dedup"]
                if r["event_type"] == "LLM_RESPONSE"
            ]
            self.assertCountEqual(dedup_pd, [300, 500, 600])
            self.assertEqual(_eval_q3(rows_pd), [300, 500, 600])

    # 4. Legacy fallback guard: an authoritative row with fallback_event_id = eid_a MUST NOT
    #    also suppress an unrelated provisional fallback eid_b sharing call_index = 0.
    cfg_leg = config.resolve_config(
        env={
            "BQAA_TRACE_ENABLED": "true",
            "BQAA_PROJECT_ID": "gcp-sql",
            "BQAA_DATASET": "agent_analytics",
            "BQAA_AGY_PROJECT": "sql-lat-proj",
            "BQAA_PRIVACY_MODE": "full",
        },
        workspace_paths=[],
    )
    eid_a = "11111111111111111111111111111111"
    eid_b = "22222222222222222222222222222222"
    eid_auth = "33333333333333333333333333333333"
    base_kwargs = {
        "session_id": "conv-legacy-guard",
        "invocation_id": "conv-legacy-guard:inv-1",
        "trace_id": "0" * 32,
        "parent_span_id": "0" * 16,
        "cfg": cfg_leg,
    }
    legacy_guard_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "1",
            timestamp="2026-12-03T10:00:01Z",
            content={"content": "Attempt 1"},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
            },
            latency_ms={"total_ms": 200},
            status="OK",
            event_id=eid_a,
            **base_kwargs,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "2",
            timestamp="2026-12-03T10:00:02Z",
            content={"content": "Attempt 2"},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
            },
            latency_ms={"total_ms": 350},
            status="OK",
            event_id=eid_b,
            **base_kwargs,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "3",
            timestamp="2026-12-03T10:00:03Z",
            content={"content": "Attempt 1"},
            attributes={
                "source": "transcript",
                "step_type": "PLANNER_RESPONSE",
                "step_index": 1,
                "call_index": 0,
                "call_index_inferred": False,
                "model": "gemini-2.5-pro",
                "fallback_event_id": eid_a,
            },
            latency_ms={"total_ms": 200},
            status="OK",
            event_id=eid_auth,
            **base_kwargs,
        ),
    ]
    self.assertEqual(_eval_q3(legacy_guard_rows), [200, 350])
    dedup_leg_ids = {
        r["event_id"]
        for r in _eval_views_in_sqlite(legacy_guard_rows)["dedup"]
        if r["event_type"] == "LLM_RESPONSE"
    }
    self.assertEqual(dedup_leg_ids, {eid_auth, eid_b})

    # 5. Explicit-CTE cross-session guard: an authoritative row in session B carrying
    #    fallback_event_id = eid_a MUST NOT collapse session A's hook fallback row.
    cross_session_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "4",
            timestamp="2026-12-03T10:01:01Z",
            content={"content": "Session A reply"},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
            },
            latency_ms={"total_ms": 210},
            status="OK",
            event_id=eid_a,
            session_id="conv-explicit-sess-a",
            invocation_id="conv-explicit-sess-a:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "5",
            timestamp="2026-12-03T10:01:02Z",
            content={"content": "Session B reply"},
            attributes={
                "source": "transcript",
                "step_type": "PLANNER_RESPONSE",
                "step_index": 1,
                "call_index": 0,
                "call_index_inferred": False,
                "model": "gemini-2.5-pro",
                "fallback_event_id": eid_a,
            },
            latency_ms={"total_ms": 360},
            status="OK",
            event_id=eid_auth,
            session_id="conv-explicit-sess-b",
            invocation_id="conv-explicit-sess-b:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
    ]
    self.assertEqual(_eval_q3(cross_session_rows), [210, 360])
    dedup_xsession_ids = {
        r["event_id"]
        for r in _eval_views_in_sqlite(cross_session_rows)["dedup"]
        if r["event_type"] == "LLM_RESPONSE"
    }
    self.assertEqual(dedup_xsession_ids, {eid_a, eid_auth})

    # 6. Explicit-CTE non-LLM guard: a non-LLM transcript row (TOOL_COMPLETED) carrying
    #    fallback_event_id = eid_a MUST NOT collapse the provisional LLM_RESPONSE row.
    non_llm_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "6",
            timestamp="2026-12-03T10:02:01Z",
            content={"content": "Tool caller reply"},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
            },
            latency_ms={"total_ms": 240},
            status="OK",
            event_id=eid_a,
            session_id="conv-explicit-nonllm",
            invocation_id="conv-explicit-nonllm:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
        schema.make_row(
            event_type="TOOL_COMPLETED",
            span_id="0" * 15 + "7",
            timestamp="2026-12-03T10:02:02Z",
            content={"result": "ok"},
            attributes={
                "source": "transcript",
                "step_type": "RUN_COMMAND",
                "step_index": 2,
                "fallback_event_id": eid_a,
            },
            status="OK",
            event_id=eid_b,
            session_id="conv-explicit-nonllm",
            invocation_id="conv-explicit-nonllm:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
    ]
    self.assertEqual(_eval_q3(non_llm_rows), [240])
    dedup_nonllm_ids = {
        r["event_id"]
        for r in _eval_views_in_sqlite(non_llm_rows)["dedup"]
        if r["event_type"] == "LLM_RESPONSE"
    }
    self.assertEqual(dedup_nonllm_ids, {eid_a})

    # 7. Explicit-match exclusion from legacy edges: when hook eid_a is explicitly
    #    matched to transcript row eid_auth_a (even in another invocation), eid_a MUST
    #    NOT enter hook_fallback_edges_cte to compete with hook eid_b for an unlinked
    #    legacy transcript row eid_auth_b in the same invocation.
    eid_auth_b = "44444444444444444444444444444444"
    explicit_excl_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "8",
            timestamp="2026-12-03T10:03:02Z",
            content={"content": "Explicit hook A"},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-flash",
                "call_index": 0,
            },
            latency_ms={"total_ms": 150},
            status="OK",
            event_id=eid_a,
            session_id="conv-explicit-excl",
            invocation_id="conv-explicit-excl:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "9",
            timestamp="2026-12-03T10:03:05Z",
            content={"content": "Legacy hook B"},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
            },
            latency_ms={"total_ms": 320},
            status="OK",
            event_id=eid_b,
            session_id="conv-explicit-excl",
            invocation_id="conv-explicit-excl:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "a",
            timestamp="2026-12-03T10:03:01.100000Z",
            content={"content": "Legacy transcript B (no fallback_event_id, no model)"},
            attributes={
                "source": "transcript",
                "step_type": "PLANNER_RESPONSE",
                "step_index": 2,
                "call_index": 0,
                "call_index_inferred": False,
            },
            latency_ms={"total_ms": 320},
            status="OK",
            event_id=eid_auth_b,
            session_id="conv-explicit-excl",
            invocation_id="conv-explicit-excl:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "b",
            timestamp="2026-12-03T10:03:10Z",
            content={"content": "Late cross-inv transcript A"},
            attributes={
                "source": "transcript",
                "step_type": "PLANNER_RESPONSE",
                "step_index": 1,
                "call_index": 0,
                "call_index_inferred": False,
                "model": "gemini-2.5-flash",
                "fallback_event_id": eid_a,
            },
            latency_ms={"total_ms": 150},
            status="OK",
            event_id=eid_auth,
            session_id="conv-explicit-excl",
            invocation_id="conv-explicit-excl:inv-2",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
    ]
    dedup_excl = [
        r
        for r in _eval_views_in_sqlite(explicit_excl_rows)["dedup"]
        if r["event_type"] == "LLM_RESPONSE"
    ]
    self.assertEqual({r["event_id"] for r in dedup_excl}, {eid_auth, eid_auth_b})
    by_eid_excl = {r["event_id"]: r for r in dedup_excl}
    self.assertEqual(by_eid_excl[eid_auth_b]["model"], "gemini-2.5-pro")

    # 8. Transcript _fallback_event_id IS NULL guard on legacy edges: when
    #    transcript row eid_auth explicitly links hook eid_a via
    #    fallback_event_id, it MUST NOT also suppress a distinct legacy hook
    #    eid_b sharing the same (session_id, invocation_id, call_index=0).
    legacy_guard_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "c",
            timestamp="2026-12-03T10:04:01Z",
            content={"content": "Linked hook A"},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-flash",
                "call_index": 0,
            },
            latency_ms={"total_ms": 150},
            status="OK",
            event_id=eid_a,
            session_id="conv-legacy-guard",
            invocation_id="conv-legacy-guard:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "d",
            timestamp="2026-12-03T10:04:02Z",
            content={"content": "Unlinked sibling hook B"},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
            },
            latency_ms={"total_ms": 320},
            status="OK",
            event_id=eid_b,
            session_id="conv-legacy-guard",
            invocation_id="conv-legacy-guard:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 15 + "e",
            timestamp="2026-12-03T10:04:03Z",
            content={"content": "Transcript A linked only to hook A"},
            attributes={
                "source": "transcript",
                "step_type": "PLANNER_RESPONSE",
                "step_index": 1,
                "call_index": 0,
                "call_index_inferred": False,
                "model": "gemini-2.5-flash",
                "fallback_event_id": eid_a,
            },
            latency_ms={"total_ms": 150},
            status="OK",
            event_id=eid_auth,
            session_id="conv-legacy-guard",
            invocation_id="conv-legacy-guard:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
    ]
    dedup_lg = [
        r
        for r in _eval_views_in_sqlite(legacy_guard_rows)["dedup"]
        if r["event_type"] == "LLM_RESPONSE"
    ]
    self.assertEqual({r["event_id"] for r in dedup_lg}, {eid_auth, eid_b})
    self.assertEqual(_eval_q3(legacy_guard_rows), [150, 320])

    # 8b. Decisive guard for `t._fallback_event_id IS NULL`: same model AND
    #     unlinked hook eid_b timestamp AFTER eid_auth (t_b > t_auth), so
    #     without `t._fallback_event_id IS NULL` hook_fallback_edges_cte joins
    #     (eid_b, eid_auth) and falsely suppresses eid_b.
    legacy_guard_after_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 14 + "12",
            timestamp="2026-12-03T10:04:11Z",
            content={"content": "Linked hook A"},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
            },
            latency_ms={"total_ms": 150},
            status="OK",
            event_id=eid_a,
            session_id="conv-legacy-guard-after",
            invocation_id="conv-legacy-guard-after:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 14 + "13",
            timestamp="2026-12-03T10:04:12Z",
            content={"content": "Transcript A linked only to hook A"},
            attributes={
                "source": "transcript",
                "step_type": "PLANNER_RESPONSE",
                "step_index": 1,
                "call_index": 0,
                "call_index_inferred": False,
                "model": "gemini-2.5-pro",
                "fallback_event_id": eid_a,
            },
            latency_ms={"total_ms": 150},
            status="OK",
            event_id=eid_auth,
            session_id="conv-legacy-guard-after",
            invocation_id="conv-legacy-guard-after:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 14 + "14",
            timestamp="2026-12-03T10:04:15Z",
            content={"content": "Unlinked sibling hook B after transcript"},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
            },
            latency_ms={"total_ms": 320},
            status="OK",
            event_id=eid_b,
            session_id="conv-legacy-guard-after",
            invocation_id="conv-legacy-guard-after:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
    ]
    dedup_lga = [
        r
        for r in _eval_views_in_sqlite(legacy_guard_after_rows)["dedup"]
        if r["event_type"] == "LLM_RESPONSE"
    ]
    self.assertEqual({r["event_id"] for r in dedup_lga}, {eid_auth, eid_b})
    self.assertEqual(_eval_q3(legacy_guard_after_rows), [150, 320])

    # 8c. Cross-invocation explicit link where eid_b is the sole hook call in
    #     inv-2 (_hook_call_count = 1), eid_auth has model=None, and t_b < t_auth:
    #     without `t._fallback_event_id IS NULL`, the single-call pending branch
    #     would falsely suppress eid_b and copy eid_b's model onto eid_auth.
    legacy_guard_single_rows = [
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 14 + "15",
            timestamp="2026-12-03T10:04:20Z",
            content={"content": "Inv1 hook A"},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-flash",
                "call_index": 0,
            },
            latency_ms={"total_ms": 150},
            status="OK",
            event_id=eid_a,
            session_id="conv-legacy-guard-single",
            invocation_id="conv-legacy-guard-single:inv-1",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 14 + "16",
            timestamp="2026-12-03T10:04:22Z",
            content={"content": "Inv2 sole hook B"},
            attributes={
                "source": "hook",
                "transcript_pending": True,
                "model": "gemini-2.5-pro",
                "call_index": 0,
            },
            latency_ms={"total_ms": 320},
            status="OK",
            event_id=eid_b,
            session_id="conv-legacy-guard-single",
            invocation_id="conv-legacy-guard-single:inv-2",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
        schema.make_row(
            event_type="LLM_RESPONSE",
            span_id="0" * 14 + "17",
            timestamp="2026-12-03T10:04:25Z",
            content={"content": "Inv2 transcript linked to inv1 hook A"},
            attributes={
                "source": "transcript",
                "step_type": "PLANNER_RESPONSE",
                "step_index": 1,
                "call_index": 0,
                "call_index_inferred": False,
                "fallback_event_id": eid_a,
            },
            latency_ms={"total_ms": 150},
            status="OK",
            event_id=eid_auth,
            session_id="conv-legacy-guard-single",
            invocation_id="conv-legacy-guard-single:inv-2",
            trace_id="0" * 32,
            parent_span_id="0" * 16,
            cfg=cfg_leg,
        ),
    ]
    dedup_lgs = [
        r
        for r in _eval_views_in_sqlite(legacy_guard_single_rows)["dedup"]
        if r["event_type"] == "LLM_RESPONSE"
    ]
    self.assertEqual({r["event_id"] for r in dedup_lgs}, {eid_auth, eid_b})
    self.assertEqual(_eval_q3(legacy_guard_single_rows), [150, 320])

    # 9. NULL / empty event_id guard in _has_explicit_fallback_match: hook
    #    fallback rows with NULL or '' event_id alongside an unlinked
    #    transcript row (fallback_event_id IS NULL) MUST NOT falsely partition
    #    together into _has_explicit_fallback_match = 1.
    null_eid_hook = schema.make_row(
        event_type="LLM_RESPONSE",
        span_id="0" * 15 + "f",
        timestamp="2026-12-03T10:05:01Z",
        content={"content": "Null eid hook"},
        attributes={
            "source": "hook",
            "transcript_pending": True,
            "model": "gemini-2.5-pro",
            "call_index": 0,
        },
        latency_ms={"total_ms": 210},
        status="OK",
        event_id=eid_a,
        session_id="conv-null-eid",
        invocation_id="conv-null-eid:inv-1",
        trace_id="0" * 32,
        parent_span_id="0" * 16,
        cfg=cfg_leg,
    )
    null_eid_hook["event_id"] = None
    empty_eid_hook = schema.make_row(
        event_type="LLM_RESPONSE",
        span_id="0" * 14 + "10",
        timestamp="2026-12-03T10:05:02Z",
        content={"content": "Empty eid hook"},
        attributes={
            "source": "hook",
            "transcript_pending": True,
            "model": "gemini-2.5-flash",
            "call_index": 1,
        },
        latency_ms={"total_ms": 290},
        status="OK",
        event_id=eid_b,
        session_id="conv-null-eid",
        invocation_id="conv-null-eid:inv-1",
        trace_id="0" * 32,
        parent_span_id="0" * 16,
        cfg=cfg_leg,
    )
    empty_eid_hook["event_id"] = ""
    unlinked_tx_null = schema.make_row(
        event_type="LLM_RESPONSE",
        span_id="0" * 14 + "11",
        timestamp="2026-12-03T10:05:03Z",
        content={"content": "Unlinked transcript call 0"},
        attributes={
            "source": "transcript",
            "step_type": "PLANNER_RESPONSE",
            "step_index": 1,
            "call_index": 0,
            "call_index_inferred": False,
        },
        latency_ms={"total_ms": 210},
        status="OK",
        event_id=eid_auth_b,
        session_id="conv-null-eid",
        invocation_id="conv-null-eid:inv-1",
        trace_id="0" * 32,
        parent_span_id="0" * 16,
        cfg=cfg_leg,
    )
    null_eid_rows = [null_eid_hook, empty_eid_hook, unlinked_tx_null]
    dedup_null_eid = [
        r
        for r in _eval_views_in_sqlite(null_eid_rows)["dedup"]
        if r["event_type"] == "LLM_RESPONSE"
    ]
    # null_eid_hook (call 0) still joins via legacy edge and is suppressed while
    # enriching unlinked_tx_null's model; empty_eid_hook (call 1) has no
    # transcript match and MUST survive (not falsely dropped by explicit match).
    self.assertEqual(len(dedup_null_eid), 2)
    self.assertEqual({r["event_id"] for r in dedup_null_eid}, {eid_auth_b, ""})
    tx_null_out = next(r for r in dedup_null_eid if r["event_id"] == eid_auth_b)
    self.assertEqual(tx_null_out["model"], "gemini-2.5-pro")
    self.assertEqual(_eval_q3(null_eid_rows), [210, 290])

    # 10. Long conversation_id (>128 and >512 chars) multi-turn hook -> SQL
    #     dedup & Query 3 parity: distinct turns keep distinct invocation_ids
    #     and NEVER cross-suppress each other's LLM_RESPONSE rows.
    for cid_len in (135, 600):
      with self.subTest(long_cid_len=cid_len):
        with tempfile.TemporaryDirectory() as tmpdir_long:
          root_l = Path(tmpdir_long)
          ws_l = root_l / "ws"
          ws_l.mkdir()
          tx_l = root_l / "long_cid.jsonl"
          cid_l = f"conv-{'z' * cid_len}"
          env_l = {
              "BQAA_TRACE_ENABLED": "true",
              "BQAA_PROJECT_ID": "gcp-sql",
              "BQAA_DATASET": "agent_analytics",
              "BQAA_AGY_PROJECT": "sql-lat-proj",
              "BQAA_PRIVACY_MODE": "full",
              "BQAA_STATE_DIR": str(root_l / "state"),
              "BQAA_SPOOL_DIR": str(root_l / "spool"),
          }
          rows_l: list[dict[str, object]] = []

          def _fire_l(event: str, now_ms: int, **extra: object) -> None:
            payload = {
                "conversationId": cid_l,
                "workspacePaths": [str(ws_l)],
                "transcriptPath": str(tx_l),
                **extra,
            }
            with mock.patch.object(hook_entrypoint.time, "time", return_value=now_ms / 1000.0):
              hook_entrypoint.handle_hook(
                  event,
                  payload,
                  env=env_l,
                  enqueue_fn=lambda _c, batch: rows_l.extend(batch),
                  drainer_fn=lambda _c: False,
              )

          def _append_l(step: dict[str, object]) -> None:
            with tx_l.open("a", encoding="utf-8") as fh:
              fh.write(json.dumps(step) + "\n")

          _append_l({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "T1"})
          _fire_l("PreInvocation", 1_000, invocationNum=0, lastUserInput="T1", executionId="exec-lc1")
          _fire_l("PostInvocation", 1_300, invocationNum=0, executionId="exec-lc1", modelName="gemini-2.5-pro", modelOutput="OK")
          _fire_l("Stop", 1_400, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
          _append_l({"step_index": 1, "type": "USER_INPUT", "status": "DONE", "content": "T2"})
          _fire_l("PreInvocation", 5_000, invocationNum=0, lastUserInput="T2", executionId="exec-lc2")
          _append_l({"step_index": 2, "type": "PLANNER_RESPONSE", "status": "DONE", "model": "gemini-2.5-pro", "content": "OK"})
          _fire_l("PostInvocation", 5_550, invocationNum=0, executionId="exec-lc2", modelName="gemini-2.5-pro", modelOutput="OK")
          _fire_l("Stop", 5_600, executionNum=2, terminationReason="COMPLETED", fullyIdle=True)

          dedup_l = [
              r
              for r in _eval_views_in_sqlite(rows_l)["dedup"]
              if r["event_type"] == "LLM_RESPONSE"
          ]
          self.assertEqual(len(dedup_l), 2)
          self.assertEqual(sorted(r["total_latency_ms"] for r in dedup_l), [300, 550])
          self.assertEqual(len({r["invocation_id"] for r in dedup_l}), 2)
          self.assertEqual(_eval_q3(rows_l), [300, 550])

    # 10b. Hybrid live hook fallback + static import transcript.steps_to_rows
    #      for a 600-char conversation_id MUST emit identical normalized
    #      invocation_ids so v_antigravity_events_dedup and Query 3
    #      deduplicate them to 1 row. Only the static import reads the step's
    #      own timing.
    with self.subTest(long_cid_hybrid_import=600):
      cid_hyb = f"conv-{'h' * 600}"
      expected_hyb_inv = state.normalize_inv_id(f"{cid_hyb}:inv-1")
      cfg_hyb = config.resolve_config(
          env={
              "BQAA_TRACE_ENABLED": "true",
              "BQAA_PROJECT_ID": "gcp-sql",
              "BQAA_DATASET": "agent_analytics",
              "BQAA_AGY_PROJECT": "sql-lat-proj",
              "BQAA_PRIVACY_MODE": "full",
          }
      )
      live_fb_hyb = schema.make_row(
          event_type="LLM_RESPONSE",
          span_id="1" * 16,
          timestamp="2026-12-03T10:10:00Z",
          content={"content": "Hybrid reply"},
          attributes={
              "source": "hook",
              "transcript_pending": True,
              "call_index": 0,
              "model": "gemini-2.5-pro",
          },
          latency_ms={"total_ms": 420},
          status="OK",
          event_id="a" * 32,
          session_id=cid_hyb,
          invocation_id=expected_hyb_inv,
          trace_id="0" * 32,
          parent_span_id="0" * 16,
          cfg=cfg_hyb,
      )
      offline_tx_rows = transcript.steps_to_rows(
          [
              {
                  "step_index": 0,
                  "type": "USER_INPUT",
                  "status": "DONE",
                  "created_at": "2026-12-03T10:09:59Z",
                  "content": "Hybrid prompt",
              },
              {
                  "step_index": 1,
                  "type": "PLANNER_RESPONSE",
                  "status": "DONE",
                  "created_at": "2026-12-03T10:10:01Z",
                  "model": "gemini-2.5-pro",
                  "content": "Hybrid reply",
                  "latency_ms": {"total_ms": 420},
              },
          ],
          cfg_hyb,
          cid_hyb,
          planner_call_indices=[0],
          writer_mode="import",
      )
      offline_llm_rows = [r for r in offline_tx_rows if r["event_type"] == "LLM_RESPONSE"]
      self.assertEqual(len(offline_llm_rows), 1)
      self.assertEqual(offline_llm_rows[0]["invocation_id"], expected_hyb_inv)
      hyb_rows = [live_fb_hyb, *offline_tx_rows]
      dedup_hyb = [
          r
          for r in _eval_views_in_sqlite(hyb_rows)["dedup"]
          if r["event_type"] == "LLM_RESPONSE"
      ]
      self.assertEqual(len(dedup_hyb), 1)
      self.assertEqual(dedup_hyb[0]["invocation_id"], expected_hyb_inv)
      self.assertEqual(dedup_hyb[0]["total_latency_ms"], 420)
      self.assertEqual(_eval_q3(hyb_rows), [420])

  def test_sample_query_3_pairs_hook_fallbacks_like_the_dedup_view(self) -> None:
    """Sample Query 3 drops a pending hook row only for a compatible transcript row, one for one, and reports the model as the dedup view does.

    A pending hook row stands in for a transcript row of the same call only
    when their models, executions and steps agree, and for one such row
    only, even when each of two hook rows could pair with each of two
    transcript rows. A step shared with another call's confirmed row is no
    match, and a hook row that a transcript row names pairs with no other
    row. A transcript row without a model takes the model of the hook row
    that it is linked to, or of the hook row that it pairs with when every
    hook row that could pair with it has that model. Each case also holds
    for the dedup view's LLM_RESPONSE rows.
    """
    cfg = config.ResolvedConfig(
        enabled=True,
        agy_project="sql-lat-proj",
        gcp_project="gcp-sql",
        dataset="agent_analytics",
        user_id="dev",
    )
    pro, flash = "gemini-2.5-pro", "gemini-2.5-flash"
    hook = {"source": "hook", "transcript_pending": True, "model": pro, "call_index": 0}
    step = {"source": "transcript", "step_type": "PLANNER_RESPONSE", "step_index": 1, "call_index": 0, "call_index_inferred": False, "model": pro}
    model_less = {k: v for k, v in step.items() if k != "model"}

    def _row(letter: str, attrs: dict[str, object], total_ms: int | None, second: int) -> dict[str, object]:
      return schema.make_row(
          event_type="LLM_RESPONSE",
          span_id="0" * 15 + str("abcd".index(letter) + 1),
          timestamp=f"2026-12-03T10:10:0{second}Z",
          content={"content": "x"},
          attributes=attrs,
          latency_ms=None if total_ms is None else {"total_ms": total_ms},
          status="OK",
          event_id=letter * 32,
          session_id="conv-q3-pairing",
          invocation_id="conv-q3-pairing:inv-1",
          trace_id="0" * 32,
          parent_span_id="0" * 16,
          cfg=cfg,
      )

    for name, rows, want in (
        ("other_model", [_row("a", hook, 500, 1), _row("b", {**step, "model": flash}, None, 0)], [(flash, None), (pro, 500)]),
        (
            "other_execution",
            [_row("a", {**hook, "execution_id": "exec-1"}, 500, 1), _row("b", {**step, "execution_id": "exec-2"}, None, 0)],
            [(pro, None), (pro, 500)],
        ),
        ("other_step", [_row("a", {**hook, "step_index": 5}, 500, 1), _row("b", step, None, 0)], [(pro, None), (pro, 500)]),
        ("one_for_one", [_row("a", hook, 500, 1), _row("c", hook, 700, 2), _row("b", step, None, 0)], [(pro, None), (pro, 700)]),
        (
            "hook_ahead_of_two_steps",
            [_row("a", hook, 500, 0), _row("b", step, None, 1), _row("c", {**step, "step_index": 2}, None, 1)],
            [(pro, None), (pro, None), (pro, 500)],
        ),
        ("linked_model_less", [_row("a", hook, 500, 1), _row("b", {**model_less, "fallback_event_id": "a" * 32}, 500, 2)], [(pro, 500)]),
        ("paired_model_less", [_row("a", hook, 500, 1), _row("b", model_less, None, 0)], [(pro, None)]),
        (
            "model_less_between_two_models",
            [_row("a", hook, 500, 1), _row("c", {**hook, "model": flash}, 700, 2), _row("b", model_less, None, 0)],
            [(None, None), (flash, 700)],
        ),
        (
            "model_less_paired_with_the_first_of_two_models",
            [_row("a", {**hook, "model": flash}, 500, 1), _row("c", hook, 700, 2), _row("b", model_less, None, 0)],
            [(None, None), (pro, 700)],
        ),
        (
            "other_call_on_the_step",
            [_row("a", {**hook, "step_index": 1, "call_index": 1}, 500, 1), _row("b", step, None, 0)],
            [(pro, None), (pro, 500)],
        ),
        (
            "linked_hook_pairs_no_other_step",
            [
                _row("a", hook, 500, 1),
                _row("b", {**step, "fallback_event_id": "a" * 32}, 500, 2),
                _row("c", hook, 700, 3),
                _row("d", {**step, "step_index": 2}, None, 0),
            ],
            [(pro, 500), (pro, None)],
        ),
        (
            "two_hooks_each_fit_two_model_less_steps",
            [
                _row("a", hook, 500, 1),
                _row("c", hook, 700, 2),
                _row("b", model_less, None, 0),
                _row("d", {**model_less, "step_index": 2}, None, 0),
            ],
            [(pro, None), (pro, None)],
        ),
        # Compatible rows pair as before.
        ("same_model", [_row("a", {**hook, "model": flash}, 500, 1), _row("b", {**step, "model": flash}, None, 0)], [(flash, None)]),
        (
            "two_steps",
            [_row("a", hook, 500, 1), _row("b", step, None, 0), _row("c", {**step, "step_index": 2}, None, 0)],
            [(pro, None), (pro, None)],
        ),
        ("hook_ahead_of_one_step", [_row("a", hook, 500, 0), _row("b", step, None, 1)], [(pro, None)]),
    ):
      with self.subTest(case=name):
        view = [
            (r["model"], r["total_latency_ms"])
            for r in _eval_views_in_sqlite(rows)["dedup"]
            if r["event_type"] == "LLM_RESPONSE"
        ]
        self.assertEqual(sorted(_eval_sample_query3_rows(rows), key=repr), sorted(want, key=repr))
        self.assertEqual(sorted(view, key=repr), sorted(want, key=repr))

  def test_dedup_view_and_sample_query_3_count_a_failed_calls_partial_reply_once(self) -> None:
    """The dedup view and Sample Query 3 keep one row per reply when a failed call's partial reply comes ahead of a later failure.

    Call 1 fails after a partial reply at 411ms and call 2 fails at 522ms.
    Whatever the order of call 1's step and message, the timing of their
    flush and call 2's error, the turn has one LLM_RESPONSE row, call 1's
    with its 411ms, and Sample Query 3 reports that row as the view does.
    The same holds for a tool step without a call index at 522ms ahead of
    a step with its call index at 300ms in one Stop batch.
    """
    pro = "gemini-2.5-pro"

    def _run(name: str, steps_fn) -> list[dict[str, object]]:
      with tempfile.TemporaryDirectory() as tmpdir:
        root = Path(tmpdir)
        ws = root / "ws"
        ws.mkdir(parents=True, exist_ok=True)
        (root / "home").mkdir(parents=True, exist_ok=True)
        (root / "tmp").mkdir(parents=True, exist_ok=True)
        tx = root / f"{name}.jsonl"
        tx.write_text("", encoding="utf-8")
        env = {
            "HOME": str(root / "home"),
            "TMPDIR": str(root / "tmp"),
            "USER": "dev",
            "BQAA_TRACE_ENABLED": "true",
            "BQAA_PROJECT_ID": "gcp-sql",
            "BQAA_DATASET": "agent_analytics",
            "BQAA_AGY_PROJECT": "sql-lat-proj",
            "BQAA_STATE_DIR": str(root / "state"),
            "BQAA_SPOOL_DIR": str(root / "spool"),
            "BQAA_PRIVACY_MODE": "full",
            "BQAA_NO_SPAWN_DRAINER": "1",
        }
        emitted: list[dict[str, object]] = []

        def append(step: dict[str, object]) -> None:
          with tx.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(step) + "\n")

        def fire(ev: str, now_ms: int, **extra: object) -> None:
          if ev != "Stop":
            extra = {"modelName": pro, "executionId": "exec-1", **extra}
          with mock.patch.object(hook_entrypoint, "_now_ms", return_value=now_ms):
            hook_entrypoint.handle_hook(
                ev,
                {
                    "conversationId": f"conv-q3-{name}",
                    "workspacePaths": [str(ws)],
                    "transcriptPath": str(tx),
                    **extra,
                },
                env=env,
                enqueue_fn=lambda _c, r: emitted.extend(r),
                drainer_fn=lambda _c: False,
            )

        append({"step_index": 0, "type": "USER_INPUT", "status": "DONE", "content": "Q1"})
        steps_fn(append, fire)
        fire("Stop", 3_000, executionNum=1, terminationReason="COMPLETED", fullyIdle=True)
        return emitted

    def _err(idx: int, error: str, call: int | None) -> dict[str, object]:
      em: dict[str, object] = {"step_index": idx, "type": "ERROR_MESSAGE", "status": "ERROR", "error": error}
      if call is not None:
        em["call_index"] = call
      return em

    def _planner(idx: int, content: str, **extra: object) -> dict[str, object]:
      return {"step_index": idx, "type": "PLANNER_RESPONSE", "status": "DONE", "model": pro, "content": content, **extra}

    def _partial_reply(em_first: bool, err2: str, at: str, indexed: bool):
      step = 3 if em_first else 2
      call1 = [_planner(step, "Partial1"), _err(5 - step, "boom", 1 if indexed else None)]
      if em_first:
        call1.reverse()

      def steps(append, fire) -> None:
        fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Q1")
        append(_err(1, "boom", 0 if indexed else None))
        fire("PostInvocation", 1_300, invocationNum=0, error="boom")
        fire("PreInvocation", 1_400, invocationNum=1)
        fire("PostInvocation", 1_811, invocationNum=1, error="boom", modelOutput="Partial1")
        fire("PreInvocation", 2_000, invocationNum=2)
        if at == "post2":
          for s in call1:
            append(s)
        fire("PostInvocation", 2_522, invocationNum=2, error=err2)
        if at == "stop":
          for s in call1:
            append(s)
        append(_err(4, err2, 2 if indexed else None))

      return steps

    def _tool_step(em_indexed: bool):
      def steps(append, fire) -> None:
        fire("PreInvocation", 1_000, invocationNum=0, lastUserInput="Q1")
        append(_err(1, "boom", 0 if em_indexed else None))
        fire("PostInvocation", 1_300, invocationNum=0, error="boom")
        fire("PreInvocation", 1_400, invocationNum=1)
        append(_err(2, "boom", 1 if em_indexed else None))
        fire("PostInvocation", 1_700, invocationNum=1, error="boom")
        fire("PreInvocation", 2_000, invocationNum=2)
        fire("PostInvocation", 2_522, invocationNum=2, modelOutput="Calling")
        fire("PreInvocation", 2_600, invocationNum=3)
        fire("PostInvocation", 2_900, invocationNum=3, modelOutput="Final")
        append(_planner(3, "Calling", tool_calls=[{"name": "bash", "id": "tc-3"}]))
        append(_planner(4, "Final", call_index=3))

      return steps

    cases = [
        (
            f"partial-{em_first}-{err2}-{at}-{indexed}".lower(),
            _partial_reply(em_first, err2, at, indexed),
            [(pro, 411)],
        )
        for em_first in (False, True)
        for err2 in ("boom", "kaput")
        for at in ("post2", "stop")
        for indexed in (False, True)
    ]
    cases += [(f"tool-step-{em_indexed}".lower(), _tool_step(em_indexed), [(pro, 300), (pro, 522)]) for em_indexed in (False, True)]
    for name, steps_fn, want in cases:
      with self.subTest(case=name):
        rows = _run(name, steps_fn)
        view = sorted(
            ((r["model"], r["total_latency_ms"]) for r in _eval_views_in_sqlite(rows)["dedup"] if r["event_type"] == "LLM_RESPONSE"),
            key=repr,
        )
        self.assertEqual(view, want)
        self.assertEqual(sorted(_eval_sample_query3_rows(rows), key=repr), want)

  def _reply_row(self, letter: str, attrs: dict[str, object], total_ms: int | None, second: int, **extra: object) -> dict[str, object]:
    """Returns an LLM row of one call in one turn, whose event ID is `letter` repeated."""
    kw: dict[str, object] = {
        "event_type": "LLM_RESPONSE",
        "status": "OK",
        "content": {"content": "x"},
        "latency_ms": None if total_ms is None else {"total_ms": total_ms},
        **extra,
    }
    return schema.make_row(
        attributes=attrs,
        event_id=letter * 32,
        timestamp=f"2026-12-03T10:10:0{second}Z",
        session_id="conv-reply-rows",
        invocation_id="conv-reply-rows:inv-1",
        trace_id="0" * 32,
        span_id="0" * 15 + "1",
        parent_span_id="0" * 16,
        cfg=config.ResolvedConfig(enabled=True, agy_project="sql-lat-proj", gcp_project="gcp-sql", dataset="agent_analytics", user_id="dev"),
        **kw,
    )

  def test_same_time_copies_of_a_step_keep_the_live_measurement_beside_the_richer_usage(self) -> None:
    """The dedup view and Sample Query 3 both report the live measurement of a step whose import has the richer usage.

    A live step links its hook row with a latency of 300ms, or has none. The
    same step comes again from an import, with the same event ID and
    timestamp, with token counts and a latency of its own or without. In every
    order of the rows, the step counts once, with the live latency when there
    is one and else with the import's, and with the import's token counts.
    """
    pro = "gemini-2.5-pro"
    step = {"source": "MODEL", "step_type": "PLANNER_RESPONSE", "step_index": 1, "model": pro}
    usage = {"uncached_input_token_count": 12, "prompt_token_count": 12, "candidates_token_count": 3, "total_token_count": 15}
    hook = self._reply_row("a", {"source": "hook", "transcript_pending": True, "model": pro}, 300, 1)
    for live_ms, import_ms, want in ((300, None, 300), (300, 210, 300), (300, 900, 300), (0, 900, 0), (None, 210, 210), (None, None, None)):
      for rich in (True, False):
        live = self._reply_row("b", {**step, "fallback_event_id": "a" * 32}, live_ms, 2, writer_mode="hook+transcript")
        again = self._reply_row("b", {**step, **({"usage_metadata": usage} if rich else {})}, import_ms, 2, writer_mode="import")
        for order in itertools.permutations((hook, live, again)):
          with self.subTest(live_ms=live_ms, import_ms=import_ms, rich=rich, order=[json.loads(str(r["attributes"]))["writer"]["mode"] for r in order]):
            view = [r for r in _eval_views_in_sqlite(list(order))["dedup"] if r["event_type"] == "LLM_RESPONSE"]
            self.assertEqual([(r["model"], r["total_latency_ms"], r["total_token_count"]) for r in view], [(pro, want, 15 if rich else None)])
            self.assertEqual(_eval_sample_query3_rows(list(order)), [(pro, want)])

  def test_hook_row_of_a_failed_call_pairs_with_its_error_alone(self) -> None:
    """The hook's LLM_ERROR row of a failed call gives way to the transcript's LLM_ERROR row of that call and to no reply.

    The transcript row names the hook row by its event ID, or both name call
    0. A reply of call 0, as of a retry, leaves the failed call's row in
    place. Either way only the reply has a response time, and the failure
    counts as one error in the dedup view, and also in Sample Queries 5 and 7
    when the transcript row names the hook row.
    """
    pro = "gemini-2.5-pro"
    call = {"call_index": 0, "model": pro}
    step = {"source": "MODEL", "step_index": 1, "call_index_inferred": False, **call}
    error = {"event_type": "LLM_ERROR", "status": "ERROR", "error_message": "boom", "content": {"error": "boom"}}
    hook = self._reply_row("a", {"source": "hook", "transcript_pending": True, **call}, 500, 1, **error)
    linked = self._reply_row("b", {**step, "step_type": "ERROR_MESSAGE", "fallback_event_id": "a" * 32}, 500, 2, **error)
    unlinked = self._reply_row("b", {**step, "step_type": "ERROR_MESSAGE"}, None, 0, **error)
    reply = self._reply_row("c", {**step, "step_type": "PLANNER_RESPONSE", "step_index": 2}, 700, 0)
    for name, rows, errors, replies in (
        ("alone", [hook], ["a"], []),
        ("linked", [hook, linked], ["b"], []),
        ("same_call", [hook, unlinked], ["b"], []),
        ("retry_reply", [hook, reply], ["a"], [(pro, 700)]),
        ("linked_and_retry_reply", [hook, linked, reply], ["b"], [(pro, 700)]),
    ):
      with self.subTest(case=name):
        view = _eval_views_in_sqlite(rows)["dedup"]
        self.assertEqual([str(r["event_id"])[0] for r in view if r["event_type"] == "LLM_ERROR"], errors)
        self.assertEqual([(r["model"], r["total_latency_ms"]) for r in view if r["event_type"] == "LLM_RESPONSE"], replies)
        self.assertEqual(_eval_sample_query3_rows(rows), replies)
        if name != "same_call":
          # These queries read the raw rows, where only a link ties the two.
          for start, end in (("-- 5. Per-turn", "-- 6. Single-turn"), ("-- 7. Daily plugin health", None)):
            self.assertEqual([r["error_rows"] for r in _eval_sample_query(rows, start, end)], [1])

  def test_same_time_copies_of_a_step_give_the_latency_and_the_time_to_first_token_to_one_model(self) -> None:
    """The dedup view and Sample Query 3 name the same model for a step whose live and imported copies differ in what they know.

    A live copy and an import of one step share an event ID and a timestamp.
    Either one, or both, name the model and the total time, and only the
    import has a time to first token. In both orders of the rows the step
    counts once, with the live copy's total when it has one, and with the
    model of the copy that is timed or, when that one names none, the other
    copy's. The time to first token is kept beside a total of the live copy.
    """
    pro, flash = "gemini-2.5-pro", "gemini-2.5-flash"
    step = {"source": "MODEL", "step_type": "PLANNER_RESPONSE", "step_index": 1, "call_index": 0}
    for live_model, live_ms, import_model, import_ms, want in (
        (None, 300, pro, None, (pro, 300)),
        (None, 300, pro, 210, (pro, 300)),
        (pro, 300, None, 210, (pro, 300)),
        (pro, 300, flash, 210, (pro, 300)),
        (pro, None, flash, 210, (flash, 210)),
        (pro, None, None, 210, (pro, 210)),
        (None, None, pro, None, (pro, None)),
    ):
      live = self._reply_row("b", {**step, **({"model": live_model} if live_model else {})}, live_ms, 2, writer_mode="hook+transcript")
      lat = {"time_to_first_token_ms": 60, **({} if import_ms is None else {"total_ms": import_ms})}
      again = self._reply_row("b", {**step, **({"model": import_model} if import_model else {})}, None, 2, writer_mode="import", latency_ms=lat)
      for order in ((live, again), (again, live)):
        with self.subTest(live=(live_model, live_ms), imported=(import_model, import_ms), import_first=order[0] is again):
          (row,) = [r for r in _eval_views_in_sqlite(list(order))["dedup"] if r["event_type"] == "LLM_RESPONSE"]
          self.assertEqual((row["model"], row["total_latency_ms"]), want)
          self.assertEqual(json.loads(str(row["latency_ms"]))["time_to_first_token_ms"], 60)
          self.assertEqual(_eval_sample_query3_rows(list(order)), [want])
          original = _transpile_bq_query_to_sqlite
          with mock.patch.object(
              sys.modules[__name__],
              "_transpile_bq_query_to_sqlite",
              side_effect=lambda q: original(q.replace("SELECT model_name, elapsed_ms FROM", "SELECT model_name, ttft_ms FROM")),
          ):
            self.assertEqual(_eval_sample_query3_rows(list(order)), [(want[0], 60)])

  def test_step_that_only_the_live_copy_tells_to_have_failed_counts_as_that_error(self) -> None:
    """A failed call's step that the live hooks wrote as an LLM_ERROR stays one when its import, an LLM_RESPONSE with the same event ID and timestamp, comes too.

    In both orders of the rows, and whether or not the import has a time of
    its own, the dedup view and Sample Queries 5 and 7 count one error, and
    neither the view nor Sample Query 3 counts a response.
    """
    step = {"source": "MODEL", "step_type": "PLANNER_RESPONSE", "step_index": 1, "call_index": 0, "model": "gemini-2.5-pro"}
    error = {"event_type": "LLM_ERROR", "status": "ERROR", "error_message": "Error: boom"}
    live = self._reply_row("b", step, 300, 2, writer_mode="hook+transcript", **error)
    for import_ms in (None, 210):
      again = self._reply_row("b", step, import_ms, 2, writer_mode="import")
      for order in ((live, again), (again, live)):
        with self.subTest(import_ms=import_ms, import_first=order[0] is again):
          rows = list(order)
          view = [(r["event_type"], r["total_latency_ms"]) for r in _eval_views_in_sqlite(rows)["dedup"]]
          self.assertEqual(view, [("LLM_ERROR", 300)])
          self.assertEqual(_eval_sample_query3_rows(rows), [])
          for start, end in (("-- 5. Per-turn", "-- 6. Single-turn"), ("-- 7. Daily plugin health", None)):
            self.assertEqual([r["error_rows"] for r in _eval_sample_query(rows, start, end)], [1])

  def test_import_without_the_hook_link_of_a_live_error_counts_the_failure_once(self) -> None:
    """An import of a failed call's message, without the live copy's link to the hook row, counts no second error in Sample Queries 5 and 7.

    The hook's row, the live ERROR_MESSAGE row that names it and the
    message's import, which has the live row's event ID and timestamp, come
    in every order. The dedup view and both queries count one error.
    """
    call = {"call_index": 0, "model": "gemini-2.5-pro"}
    step = {"source": "MODEL", "step_type": "ERROR_MESSAGE", "step_index": 1, **call}
    error = {"event_type": "LLM_ERROR", "status": "ERROR", "error_message": "boom", "content": {"error": "boom"}}
    hook = self._reply_row("a", {"source": "hook", "transcript_pending": True, **call}, 300, 2, **error)
    live = self._reply_row("b", {**step, "fallback_event_id": "a" * 32}, 300, 2, writer_mode="hook+transcript", **error)
    again = self._reply_row("b", step, None, 2, writer_mode="import", **error)
    for order in itertools.permutations((("hook", hook), ("live", live), ("import", again))):
      with self.subTest(order=[name for name, _ in order]):
        rows = [r for _, r in order]
        self.assertEqual(sum(r["event_type"] == "LLM_ERROR" for r in _eval_views_in_sqlite(rows)["dedup"]), 1)
        for start, end in (("-- 5. Per-turn", "-- 6. Single-turn"), ("-- 7. Daily plugin health", None)):
          self.assertEqual([r["error_rows"] for r in _eval_sample_query(rows, start, end)], [1])


if __name__ == "__main__":
  unittest.main()
