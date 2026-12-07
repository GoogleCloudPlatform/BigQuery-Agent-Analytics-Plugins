-- Copyright 2026 Google LLC
--
-- Licensed under the Apache License, Version 2.0 (the "License");
-- you may not use this file except in compliance with the License.
-- You may obtain a copy of the License at
--
--     http://www.apache.org/licenses/LICENSE-2.0
--
-- Unless required by applicable law or agreed to in writing, software
-- distributed under the License is distributed on an "AS IS" BASIS,
-- WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
-- See the License for the specific language governing permissions and
-- limitations under the License.

-- Configurable model pricing table and estimated daily spend / prompt-cache
-- savings view for the Antigravity BigQuery Agent Analytics plugin.
--
-- IMPORTANT:
--   - All seeded USD rates below are ILLUSTRATIVE PLACEHOLDER LIST RATES.
--     Update them to match your billing agreement, region, and negotiated
--     discounts before using spend figures in finance or chargeback reports.
--   - All dollar metrics exposed by `v_antigravity_daily_estimated_cost` are
--     ESTIMATED USD spend and ESTIMATED cache savings, not billing invoices.
--   - Token coverage caveat: estimates cover uncached input, cached input,
--     optional cache-creation (cache write), and output (`candidates_token_count`)
--     tokens. Reasoning/thinking tokens are not separately exported by the
--     current plugin writer.
--   - Re-running this script is non-destructive (`CREATE TABLE IF NOT EXISTS`
--     plus insert-only `MERGE`): customized rows already in the table are
--     preserved. To update a rate over time, insert a new row with a newer
--     `effective_date` and avoid duplicate `(model_pattern, effective_date)` rows.
--
-- Deploy `sql/views/v_antigravity_events_dedup.sql` and
-- `sql/views/v_antigravity_daily_usage_by_model.sql` before running this file.
-- Replace {PROJECT} and {DATASET} before running with
-- `bq query --use_legacy_sql=false`.

-- 1. Configurable model pricing table (non-destructive if already present).
CREATE TABLE IF NOT EXISTS `{PROJECT}.{DATASET}.antigravity_model_pricing` (
  model_pattern STRING NOT NULL OPTIONS (
    description = "Case-insensitive SQL LIKE pattern matched against LOWER(model), e.g. 'gemini-2.5-pro%'."
  ),
  uncached_input_per_1m_usd FLOAT64 NOT NULL OPTIONS (
    description = "Configured estimated USD per 1M uncached input tokens."
  ),
  cached_input_per_1m_usd FLOAT64 NOT NULL OPTIONS (
    description = "Configured estimated USD per 1M cached input (prompt-cache read) tokens."
  ),
  cache_write_per_1m_usd FLOAT64 NOT NULL OPTIONS (
    description = "Configured estimated USD per 1M cache-creation (prompt-cache write) tokens."
  ),
  output_per_1m_usd FLOAT64 NOT NULL OPTIONS (
    description = "Configured estimated USD per 1M output (candidate) tokens."
  ),
  effective_date DATE NOT NULL OPTIONS (
    description = "UTC date from which this rate applies (matched when effective_date <= event_date)."
  ),
  notes STRING OPTIONS (
    description = "Provenance note or contract reference for this pricing entry."
  )
)
OPTIONS (
  description = "Configurable per-model token rates for estimated Antigravity USD spend and prompt-cache savings. Replace illustrative placeholder rows with your actual billing agreement rates."
);

-- 2. Seed illustrative placeholder list rates (non-destructive insert-only MERGE).
--    Existing `(model_pattern, effective_date)` rows are never overwritten.
--    To change a rate over time, insert a row with a newer `effective_date`.
MERGE `{PROJECT}.{DATASET}.antigravity_model_pricing` AS target
USING (
  SELECT
    'gemini-2.5-pro%' AS model_pattern,
    1.25 AS uncached_input_per_1m_usd,
    0.3125 AS cached_input_per_1m_usd,
    0.0 AS cache_write_per_1m_usd,
    10.00 AS output_per_1m_usd,
    DATE '2025-01-01' AS effective_date,
    'Illustrative placeholder list rate (as_of=2026-12-03, ref: https://ai.google.dev/pricing) - update to match your billing agreement' AS notes
  UNION ALL
  SELECT
    'gemini-2.5-flash-lite%' AS model_pattern,
    0.10 AS uncached_input_per_1m_usd,
    0.025 AS cached_input_per_1m_usd,
    0.0 AS cache_write_per_1m_usd,
    0.40 AS output_per_1m_usd,
    DATE '2025-01-01' AS effective_date,
    'Illustrative placeholder list rate (as_of=2026-12-03, ref: https://ai.google.dev/pricing) - update to match your billing agreement' AS notes
  UNION ALL
  SELECT
    'gemini-2.5-flash%' AS model_pattern,
    0.30 AS uncached_input_per_1m_usd,
    0.075 AS cached_input_per_1m_usd,
    0.0 AS cache_write_per_1m_usd,
    2.50 AS output_per_1m_usd,
    DATE '2025-01-01' AS effective_date,
    'Illustrative placeholder list rate (as_of=2026-12-03, ref: https://ai.google.dev/pricing) - update to match your billing agreement' AS notes
  UNION ALL
  SELECT
    'gemini-2.0-flash%' AS model_pattern,
    0.10 AS uncached_input_per_1m_usd,
    0.025 AS cached_input_per_1m_usd,
    0.0 AS cache_write_per_1m_usd,
    0.40 AS output_per_1m_usd,
    DATE '2025-01-01' AS effective_date,
    'Illustrative placeholder list rate (as_of=2026-12-03, ref: https://ai.google.dev/pricing) - update to match your billing agreement' AS notes
  UNION ALL
  SELECT
    'claude-opus-4-5%' AS model_pattern,
    5.00 AS uncached_input_per_1m_usd,
    0.50 AS cached_input_per_1m_usd,
    6.25 AS cache_write_per_1m_usd,
    25.00 AS output_per_1m_usd,
    DATE '2025-01-01' AS effective_date,
    'Illustrative placeholder list rate (as_of=2026-12-03, ref: https://platform.claude.com/docs/pricing) - update to match your billing agreement' AS notes
  UNION ALL
  SELECT
    'claude-opus-4-1%' AS model_pattern,
    15.00 AS uncached_input_per_1m_usd,
    1.50 AS cached_input_per_1m_usd,
    18.75 AS cache_write_per_1m_usd,
    75.00 AS output_per_1m_usd,
    DATE '2025-01-01' AS effective_date,
    'Illustrative placeholder list rate (as_of=2026-12-03, ref: https://platform.claude.com/docs/pricing) - update to match your billing agreement' AS notes
  UNION ALL
  SELECT
    'claude-opus-4-0%' AS model_pattern,
    15.00 AS uncached_input_per_1m_usd,
    1.50 AS cached_input_per_1m_usd,
    18.75 AS cache_write_per_1m_usd,
    75.00 AS output_per_1m_usd,
    DATE '2025-01-01' AS effective_date,
    'Illustrative placeholder list rate (as_of=2026-12-03, ref: https://platform.claude.com/docs/pricing) - update to match your billing agreement' AS notes
  UNION ALL
  SELECT
    'claude-sonnet-4-5%' AS model_pattern,
    3.00 AS uncached_input_per_1m_usd,
    0.30 AS cached_input_per_1m_usd,
    3.75 AS cache_write_per_1m_usd,
    15.00 AS output_per_1m_usd,
    DATE '2025-01-01' AS effective_date,
    'Illustrative placeholder list rate (as_of=2026-12-03, ref: https://platform.claude.com/docs/pricing) - update to match your billing agreement' AS notes
  UNION ALL
  SELECT
    'claude-sonnet-4-0%' AS model_pattern,
    3.00 AS uncached_input_per_1m_usd,
    0.30 AS cached_input_per_1m_usd,
    3.75 AS cache_write_per_1m_usd,
    15.00 AS output_per_1m_usd,
    DATE '2025-01-01' AS effective_date,
    'Illustrative placeholder list rate (as_of=2026-12-03, ref: https://platform.claude.com/docs/pricing) - update to match your billing agreement' AS notes
  UNION ALL
  SELECT
    'claude-haiku-4-5%' AS model_pattern,
    1.00 AS uncached_input_per_1m_usd,
    0.10 AS cached_input_per_1m_usd,
    1.25 AS cache_write_per_1m_usd,
    5.00 AS output_per_1m_usd,
    DATE '2025-01-01' AS effective_date,
    'Illustrative placeholder list rate (as_of=2026-12-03, ref: https://platform.claude.com/docs/pricing) - update to match your billing agreement' AS notes
  UNION ALL
  SELECT
    'gpt-4o-mini%' AS model_pattern,
    0.15 AS uncached_input_per_1m_usd,
    0.075 AS cached_input_per_1m_usd,
    0.0 AS cache_write_per_1m_usd,
    0.60 AS output_per_1m_usd,
    DATE '2025-01-01' AS effective_date,
    'Illustrative placeholder list rate (as_of=2026-12-03, ref: https://platform.openai.com/docs/pricing) - update to match your billing agreement' AS notes
  UNION ALL
  SELECT
    'gpt-4o%' AS model_pattern,
    2.50 AS uncached_input_per_1m_usd,
    1.25 AS cached_input_per_1m_usd,
    0.0 AS cache_write_per_1m_usd,
    10.00 AS output_per_1m_usd,
    DATE '2025-01-01' AS effective_date,
    'Illustrative placeholder list rate (as_of=2026-12-03, ref: https://platform.openai.com/docs/pricing) - update to match your billing agreement' AS notes
) AS seed_rates
ON LOWER(target.model_pattern) = LOWER(seed_rates.model_pattern)
  AND target.effective_date = seed_rates.effective_date
WHEN NOT MATCHED THEN
  INSERT (
    model_pattern,
    uncached_input_per_1m_usd,
    cached_input_per_1m_usd,
    cache_write_per_1m_usd,
    output_per_1m_usd,
    effective_date,
    notes
  )
  VALUES (
    seed_rates.model_pattern,
    seed_rates.uncached_input_per_1m_usd,
    seed_rates.cached_input_per_1m_usd,
    seed_rates.cache_write_per_1m_usd,
    seed_rates.output_per_1m_usd,
    seed_rates.effective_date,
    seed_rates.notes
  );

-- 3. Estimated daily USD spend and prompt-cache savings view.
--    Uses exact-match + longest-pattern-wins + latest-effective-date
--    deduplication via QUALIFY ROW_NUMBER() so overlapping LIKE patterns
--    (e.g. 'gemini-2.5-flash-lite%' vs 'gemini-2.5-flash%') never double-count.
CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_daily_estimated_cost`
OPTIONS (
  description = 'Daily estimated USD spend and estimated prompt-cache savings per (event_date, agy_project, model), joining v_antigravity_daily_usage_by_model with antigravity_model_pricing using longest-pattern deduplication. Figures are estimates, not invoices.'
)
AS
WITH matched_pricing_cte AS (
  SELECT
    usage_row.event_date,
    usage_row.agy_project,
    usage_row.model,
    usage_row.sessions,
    usage_row.active_users,
    usage_row.llm_calls,
    usage_row.llm_errors,
    usage_row.prompt_token_count,
    usage_row.uncached_input_token_count,
    usage_row.cached_content_token_count,
    usage_row.cache_creation_input_token_count,
    usage_row.candidates_token_count,
    usage_row.total_token_count,
    usage_row.cache_hit_share,
    pricing_row.model_pattern AS matched_model_pattern,
    pricing_row.effective_date AS pricing_effective_date,
    pricing_row.uncached_input_per_1m_usd,
    pricing_row.cached_input_per_1m_usd,
    pricing_row.cache_write_per_1m_usd,
    pricing_row.output_per_1m_usd
  FROM `{PROJECT}.{DATASET}.v_antigravity_daily_usage_by_model` AS usage_row
  LEFT JOIN `{PROJECT}.{DATASET}.antigravity_model_pricing` AS pricing_row
    ON LOWER(usage_row.model) LIKE LOWER(pricing_row.model_pattern)
    AND pricing_row.effective_date <= usage_row.event_date
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY usage_row.event_date, usage_row.agy_project, usage_row.model
    ORDER BY
      CASE WHEN pricing_row.model_pattern IS NOT NULL THEN 0 ELSE 1 END ASC,
      CASE WHEN LOWER(usage_row.model) = LOWER(pricing_row.model_pattern) THEN 0 ELSE 1 END ASC,
      LENGTH(REPLACE(REPLACE(pricing_row.model_pattern, '%', ''), '_', '')) DESC,
      LENGTH(pricing_row.model_pattern) DESC,
      pricing_row.effective_date DESC,
      pricing_row.model_pattern ASC,
      pricing_row.uncached_input_per_1m_usd ASC,
      pricing_row.output_per_1m_usd ASC,
      pricing_row.cached_input_per_1m_usd ASC,
      pricing_row.cache_write_per_1m_usd ASC
  ) = 1
)
SELECT
  event_date,
  agy_project,
  model,
  sessions,
  active_users,
  llm_calls,
  llm_errors,
  prompt_token_count,
  uncached_input_token_count,
  cached_content_token_count,
  cache_creation_input_token_count,
  candidates_token_count,
  total_token_count,
  cache_hit_share,
  matched_model_pattern,
  pricing_effective_date,
  matched_model_pattern IS NOT NULL AS has_pricing_rate,
  IF(
    matched_model_pattern IS NULL,
    NULL,
    ROUND((COALESCE(uncached_input_token_count, 0) * uncached_input_per_1m_usd) / 1000000.0, 6)
  ) AS estimated_uncached_input_usd,
  IF(
    matched_model_pattern IS NULL,
    NULL,
    ROUND((COALESCE(cached_content_token_count, 0) * cached_input_per_1m_usd) / 1000000.0, 6)
  ) AS estimated_cached_input_usd,
  IF(
    matched_model_pattern IS NULL,
    NULL,
    ROUND((COALESCE(cache_creation_input_token_count, 0) * cache_write_per_1m_usd) / 1000000.0, 6)
  ) AS estimated_cache_write_usd,
  IF(
    matched_model_pattern IS NULL,
    NULL,
    ROUND((COALESCE(candidates_token_count, 0) * output_per_1m_usd) / 1000000.0, 6)
  ) AS estimated_output_usd,
  IF(
    matched_model_pattern IS NULL,
    NULL,
    ROUND(
      (
        (COALESCE(uncached_input_token_count, 0) * uncached_input_per_1m_usd)
        + (COALESCE(cached_content_token_count, 0) * cached_input_per_1m_usd)
        + (COALESCE(cache_creation_input_token_count, 0) * cache_write_per_1m_usd)
        + (COALESCE(candidates_token_count, 0) * output_per_1m_usd)
      ) / 1000000.0,
      6
    )
  ) AS estimated_usd_spend,
  IF(
    matched_model_pattern IS NULL,
    NULL,
    ROUND(
      GREATEST(
        0.0,
        (
          COALESCE(cached_content_token_count, 0)
          * (uncached_input_per_1m_usd - cached_input_per_1m_usd)
        ) / 1000000.0
      ),
      6
    )
  ) AS estimated_cache_savings_usd,
  IF(
    matched_model_pattern IS NULL,
    NULL,
    ROUND(
      (
        (
          COALESCE(cached_content_token_count, 0)
          * (uncached_input_per_1m_usd - cached_input_per_1m_usd)
        )
        - (
          COALESCE(cache_creation_input_token_count, 0)
          * (cache_write_per_1m_usd - uncached_input_per_1m_usd)
        )
      ) / 1000000.0,
      6
    )
  ) AS estimated_net_cache_savings_usd
FROM matched_pricing_cte;
