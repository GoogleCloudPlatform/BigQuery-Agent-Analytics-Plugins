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
  """Splits a SQL file into non-empty statements (ignoring comments)."""
  stripped = _BLOCK_COMMENT_RE.sub(" ", sql)
  stripped = _LINE_COMMENT_RE.sub(" ", stripped)
  parts = [part.strip() for part in stripped.split(";")]
  return [part for part in parts if part]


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
    # Step 1: event_id deduplication.
    self.assertRegex(
        code,
        r"ROW_NUMBER\(\)\s+OVER\s*\(\s*PARTITION BY event_id ORDER BY timestamp ASC\s*\)\s*=\s*1",
    )
    # Step 2: TOOL_COMPLETED step_index + transcript_pending deduplication
    # with null-safe event_type guard and non-pending (0) before pending (1) ASC.
    self.assertIn("TOOL_COMPLETED", text)
    self.assertIn("$.step_index", text)
    self.assertIn("$.transcript_pending", text)
    self.assertRegex(
        code,
        r"QUALIFY\s+event_type\s+IS\s+NULL\s+OR\s+event_type\s*!=\s*''",
    )
    self.assertRegex(
        text,
        r"PARTITION BY session_id,\s*event_type,\s*JSON_VALUE\(attributes,\s*'\$\.step_index'\)",
    )
    self.assertRegex(
        text,
        r"WHEN\s+COALESCE\(JSON_VALUE\(attributes,\s*'\$\.transcript_pending'\),\s*'false'\)\s*=\s*'true'\s+THEN\s+1\s+ELSE\s+0\s+END\s+ASC",
    )
    # Exposes all 17 base columns plus 15 typed convenience columns.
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
          "`{PROJECT}.{DATASET}.v_antigravity_events_dedup`",
          text,
          f"{filename} must build on v_antigravity_events_dedup",
      )
      for col in required_cols:
        self.assertRegex(
            text,
            rf"\b{re.escape(col)}\b",
            f"Expected column {col!r} in {filename}",
        )

    # Project, model, and user rollup views must include LLM_ERROR rows in token
    # totals while preserving llm_calls as LLM_RESPONSE count and exposing llm_errors.
    for filename in (
        "v_antigravity_daily_usage_by_project.sql",
        "v_antigravity_daily_usage_by_model.sql",
        "v_antigravity_daily_usage_by_user.sql",
    ):
      text = (_VIEWS_DIR / filename).read_text(encoding="utf-8")
      self.assertIn("('LLM_RESPONSE', 'LLM_ERROR')", text, filename)
      self.assertIn("COUNTIF(event_type = 'LLM_RESPONSE') AS llm_calls", text, filename)
      self.assertIn("COUNTIF(event_type = 'LLM_ERROR') AS llm_errors", text, filename)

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
      self.assertIn(
          "{PROJECT}.{DATASET}.v_antigravity_",
          stmt,
          f"Query {idx} must query canonical Antigravity views",
      )
      self.assertNotIn(
          "{TABLE}",
          stmt,
          f"Query {idx} should read canonical views rather than raw {{TABLE}}",
      )

    # Queries 1, 4, 5 filter raw events with half-open timestamp >= @start AND < @end.
    for idx in (1, 4, 5):
      self.assertRegex(
          stmts[idx - 1],
          r"timestamp\s*>=\s*@start\s+AND\s+timestamp\s*<\s*@end",
          f"Query {idx} must use half-open timestamp >= @start AND timestamp < @end",
      )
    # Queries 2, 3, 6 filter daily views with half-open event_date >= DATE(@start) AND < DATE(@end).
    for idx in (2, 3, 6):
      self.assertRegex(
          stmts[idx - 1],
          r"event_date\s*>=\s*DATE\(@start\)\s+AND\s+event_date\s*<\s*DATE\(@end\)",
          f"Query {idx} must use half-open event_date >= DATE(@start) AND event_date < DATE(@end)",
      )

    # Query 2 uses estimated cost view and counts llm_calls + llm_errors in
    # unpriced_llm_calls; Query 3 uses tool health; Query 4 computes p50/p95
    # with SAFE_OFFSET; Query 6 uses daily_usage_by_user.
    self.assertIn("v_antigravity_daily_estimated_cost", stmts[1])
    self.assertIn("estimated_usd_spend", stmts[1])
    self.assertIn("estimated_cache_savings_usd", stmts[1])
    self.assertRegex(
        stmts[1],
        r"SUM\(IF\(NOT\s+has_pricing_rate,\s*llm_calls\s*\+\s*llm_errors,\s*0\)\)\s+AS\s+unpriced_llm_calls",
    )
    self.assertIn("v_antigravity_tool_health", stmts[2])
    self.assertIn("SAFE_OFFSET(50)", stmts[3])
    self.assertIn("SAFE_OFFSET(95)", stmts[3])
    self.assertIn("privacy_mode", stmts[4])
    self.assertIn("v_antigravity_daily_usage_by_user", stmts[5])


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

    cfg = config.resolve_config(
        workspace_paths=["/Users/dev/work/prod-service"],
        env=self.base_env,
        config_path=str(ent_path),
    )
    self.assertEqual(cfg.warnings, [])
    self.assertTrue(cfg.enabled)
    self.assertEqual(cfg.privacy_mode, "metadata_only")
    self.assertFalse(cfg.auto_create_table)
    self.assertFalse(cfg.record_hostname)
    self.assertFalse(cfg.allow_workspace_destination_override)
    self.assertEqual(cfg.access_token_command, config.DEFAULT_ACCESS_TOKEN_COMMAND)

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


if __name__ == "__main__":
  unittest.main()
