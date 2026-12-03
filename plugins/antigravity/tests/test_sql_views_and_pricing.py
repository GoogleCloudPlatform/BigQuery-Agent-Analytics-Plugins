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

import json
from pathlib import Path
import re
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True

_PLUGIN_ROOT = Path(__file__).resolve().parent.parent
_SCRIPTS_DIR = str(_PLUGIN_ROOT / "scripts")
if _SCRIPTS_DIR not in sys.path:
  sys.path.insert(0, _SCRIPTS_DIR)

import config  # noqa: E402
import schema  # noqa: E402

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
    # Step 1: event_id deduplication with truly deterministic content-bearing
    # tie-breakers (never a no-op trailing `event_id ASC` inside PARTITION BY event_id).
    step1_sql = _extract_cte_body(text, "event_id_deduped_cte")
    self.assertRegex(
        step1_sql,
        r"ROW_NUMBER\(\)\s+OVER\s*\(\s*PARTITION BY event_id\s+ORDER BY\s+timestamp ASC",
    )
    self.assertIn(
        "IF(JSON_VALUE(attributes, '$.usage_metadata.total_token_count') IS NOT NULL, 0, 1) ASC",
        step1_sql,
    )
    self.assertIn(
        "SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.total_token_count') AS INT64) DESC NULLS LAST",
        step1_sql,
    )
    self.assertIn("COALESCE(TO_JSON_STRING(attributes), '') DESC", step1_sql)
    self.assertIn("COALESCE(TO_JSON_STRING(content), '') DESC", step1_sql)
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
        r"OR\s+session_id\s+IS\s+NULL\s+OR\s+JSON_VALUE\(attributes,\s*''\)\s+IS\s+NULL",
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

    # Step 3: PostInvocation hook-only fallback LLM_RESPONSE suppression when
    # an authoritative transcript LLM row exists in the same (session_id, invocation_id),
    # guarding both NULL and empty-string IDs and all 6 usage_metadata fields.
    step3_sql = _extract_cte_body(text, "canonical_events_cte")
    self.assertRegex(step3_sql, r"QUALIFY\s+NOT\s+COALESCE\(")
    self.assertIn("COALESCE(JSON_VALUE(attributes, '$.source'), '') = 'hook'", step3_sql)
    self.assertIn("JSON_VALUE(attributes, '$.step_type') IS NULL", step3_sql)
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
          step3_sql,
          f"Step 3 canonical_events_cte must guard $.usage_metadata.{usage_field} IS NULL",
      )
    self.assertIn("NULLIF(session_id, '') IS NOT NULL", step3_sql)
    self.assertIn("NULLIF(invocation_id, '') IS NOT NULL", step3_sql)
    self.assertRegex(
        step3_sql,
        r"LOGICAL_OR\([\s\S]*?'LLM_RESPONSE',\s*'LLM_ERROR'[\s\S]*?\)\s+OVER\s*\(\s*PARTITION BY session_id,\s*invocation_id\s*\)",
    )
    # `is_hook_fallback` must verify all 6 raw usage_metadata token fields are NULL.
    hook_fallback_match = re.search(
        r"COALESCE\(([\s\S]*?),\s*FALSE\s*\)\s+AS\s+is_hook_fallback\b", text
    )
    self.assertIsNotNone(hook_fallback_match, "Missing is_hook_fallback expression")
    hook_fallback_expr = hook_fallback_match.group(1)
    for raw_tok in (
        "raw_prompt_token_count",
        "raw_uncached_input_token_count",
        "raw_cached_content_token_count",
        "raw_cache_creation_input_token_count",
        "raw_candidates_token_count",
        "raw_total_token_count",
    ):
      self.assertRegex(
          hook_fallback_expr,
          rf"\b{raw_tok}\s+IS\s+NULL\b",
          f"is_hook_fallback must check {raw_tok} IS NULL",
      )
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
        r"WHEN\s+raw_uncached_input_token_count\s+IS\s+NOT\s+NULL\s+THEN\s+raw_prompt_token_count\s+"
        r"WHEN\s+raw_prompt_token_count\s+IS\s+NOT\s+NULL\s+OR\s+raw_cached_content_token_count\s+IS\s+NOT\s+NULL\s+THEN\s+"
        r"COALESCE\(raw_prompt_token_count,\s*0\)\s*\+\s*COALESCE\(raw_cached_content_token_count,\s*0\)",
    )
    self.assertRegex(
        code,
        r"WHEN\s+raw_uncached_input_token_count\s+IS\s+NOT\s+NULL\s+THEN\s+raw_uncached_input_token_count\s+"
        r"ELSE\s+raw_prompt_token_count\s+END\s+AS\s+uncached_input_token_count",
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
    self.assertIn("WHERE event_type IN ('LLM_RESPONSE', 'LLM_ERROR')", by_model_text)
    self.assertIn("NOT (COALESCE(is_hook_fallback, FALSE) AND NULLIF(model, '') IS NULL)", by_model_text)
    self.assertIn("COUNTIF(event_type = 'LLM_RESPONSE') AS llm_calls", by_model_text)
    self.assertIn("COUNTIF(event_type = 'LLM_ERROR') AS llm_errors", by_model_text)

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
    # Query 4 reads a 1-day lookback before @start, guards empty session/invocation IDs,
    # uses MIN(...) on INVOCATION_COMPLETED timestamps to avoid adjacent-window double
    # counting, and filters turns on turn_end_timestamp >= @start AND < @end.
    self.assertRegex(
        stmts[3],
        r"timestamp\s*>=\s*TIMESTAMP_SUB\(@start,\s*INTERVAL\s+1\s+DAY\)\s+AND\s+timestamp\s*<\s*@end",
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
    # and never claim gcloud is the default access_token_command.
    self.assertEqual(config.DEFAULT_ACCESS_TOKEN_COMMAND, [])
    auth_section = _extract_markdown_section(
        text, "Authentication & Credential Precedence"
    )
    self.assertIn("BQAA_ACCESS_TOKEN", auth_section)
    self.assertIn("defaults to `[]`", auth_section)
    self.assertIn("ADC OAuth refresh", auth_section)
    self.assertIn("`gcloud` fallback", auth_section)
    self.assertNotRegex(
        auth_section,
        r"defaults?\s+to\s+`?\[[^\]]*gcloud",
        "examples/README.md must not claim gcloud is the default access_token_command",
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

    # Consistent bigquery.datasets.get IAM across Recipes A, B, and D (never optional).
    recipe_a = _extract_markdown_section(
        text, "Recipe A: Strict Write-Only Ingestion (Pre-Created Table, Recommended for Teams)"
    )
    recipe_b = _extract_markdown_section(
        text, "Recipe B: Self-Service / Developer Sandbox (Auto-Create Table Enabled)"
    )
    recipe_d = _extract_markdown_section(
        text, "Recipe D: Keyless Service Account Impersonation"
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
    self.assertIn("set -euo pipefail", recipe_a)
    self.assertNotIn("| bq ", recipe_a)
    recipe_a_bash = "\n".join(re.findall(r"```bash\n([\s\S]*?)```", recipe_a))
    self.assertRegex(
        recipe_a_bash,
        r"gcloud\s+iam\s+roles\s+create\s+bqaaDatasetMetadata[\s\S]*?--permissions=\"bigquery\.datasets\.get\"",
        "Recipe A bash fence must define custom role granting bigquery.datasets.get",
    )
    recipe_b_bash = "\n".join(re.findall(r"```bash\n([\s\S]*?)```", recipe_b))
    self.assertRegex(
        recipe_b_bash,
        r"gcloud\s+iam\s+roles\s+create\s+bqaaSandboxWriter[\s\S]*?--permissions=\"[^\"]*bigquery\.datasets\.get[^\"]*\"",
        "Recipe B bash fence must include bigquery.datasets.get in bqaaSandboxWriter",
    )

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
    self.assertIn("RAW_DATASET", deploy_section)
    self.assertIn("agent_analytics_raw", deploy_section)
    self.assertIn("agent_analytics_reporting", deploy_section)
    self.assertIn("set -euo pipefail", deploy_section)
    self.assertIn('<<<"${rendered_sql}"', deploy_section)
    self.assertNotIn("| bq ", deploy_section)

    normalized_text = " ".join(
        re.sub(r"^>\s*", "", text, flags=re.MULTILINE).replace("**", "").split()
    )
    self.assertIn("Resource > Manage field names and IDs", normalized_text)
    self.assertIn("Add field override", normalized_text)
    self.assertIn("New ID", normalized_text)
    self.assertIn("Before building charts", normalized_text)
    self.assertNotIn("Manage added data sources > Edit > Field ID", normalized_text)
    self.assertIn("agent_analytics_reporting", normalized_text)
    self.assertIn(
        "IF(SUM(timed_calls) > 0, SUM(total_latency_ms) / SUM(timed_calls), NULL)",
        text,
    )
    self.assertNotIn("avg_latency_ms * calls", text)
    self.assertIn("COUNT_DISTINCT(IF(user_id != '(unknown)', user_id, NULL))", text)
    self.assertNotIn("COUNT_DISTINCT(user_id)", text)
    self.assertIn("does not carry `user_id`", normalized_text)


if __name__ == "__main__":
  unittest.main()
