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

-- Daily Antigravity LLM usage and token totals rolled up by
-- (event_date, agy_project, model) from deduplicated LLM_RESPONSE and
-- LLM_ERROR rows (preserving usage_metadata reported on errored LLM calls, and
-- excluding hook-only fallback rows whose model is missing, empty, or the
-- '(unknown)' sentinel so they never surface as unpriced '(unknown)' spend;
-- unsuppressed `is_hook_fallback = TRUE` rows with a populated model—including
-- unconfirmed `call_index_inferred = true` pairs retained by
-- `v_antigravity_events_dedup`—remain counted in `llm_calls` for auditability
-- while contributing no extra tokens when usage metadata is absent on hook
-- fallbacks).
--
-- Deploy `v_antigravity_events_dedup.sql` before deploying this view.
-- Replace {PROJECT}, {RAW_DATASET} (same as {DATASET} for single-dataset
-- setups, or your raw dataset for separate Authorized Views isolation), and
-- {DATASET} before running with `bq query --use_legacy_sql=false`.

CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_daily_usage_by_model`
OPTIONS (
  description = 'Daily Antigravity LLM_RESPONSE and LLM_ERROR volume, token counts (including cache_creation_input_token_count), and prompt-cache hit share per (event_date, agy_project, model).'
)
AS
WITH llm_events_cte AS (
  SELECT
    event_date,
    agy_project,
    COALESCE(NULLIF(model, ''), '(unknown)') AS model_label,
    event_type,
    session_id,
    user_id,
    prompt_token_count,
    uncached_input_token_count,
    cached_content_token_count,
    cache_creation_input_token_count,
    candidates_token_count,
    total_token_count
  FROM `{PROJECT}.{RAW_DATASET}.v_antigravity_events_dedup`
  WHERE event_type IN ('LLM_RESPONSE', 'LLM_ERROR')
    AND NOT (COALESCE(is_hook_fallback, FALSE) AND NULLIF(NULLIF(model, ''), '(unknown)') IS NULL)
)
SELECT
  event_date,
  agy_project,
  model_label AS model,
  COUNT(DISTINCT session_id) AS sessions,
  COUNT(
    DISTINCT IF(
      user_id IS NOT NULL AND user_id != '' AND user_id != '(unknown)',
      user_id,
      NULL
    )
  ) AS active_users,
  COUNTIF(event_type = 'LLM_RESPONSE') AS llm_calls,
  COUNTIF(event_type = 'LLM_ERROR') AS llm_errors,
  SUM(COALESCE(prompt_token_count, 0)) AS prompt_token_count,
  SUM(COALESCE(uncached_input_token_count, 0)) AS uncached_input_token_count,
  SUM(COALESCE(cached_content_token_count, 0)) AS cached_content_token_count,
  SUM(COALESCE(cache_creation_input_token_count, 0)) AS cache_creation_input_token_count,
  SUM(COALESCE(candidates_token_count, 0)) AS candidates_token_count,
  SUM(COALESCE(total_token_count, 0)) AS total_token_count,
  ROUND(
    SAFE_DIVIDE(
      SUM(COALESCE(cached_content_token_count, 0)),
      SUM(COALESCE(prompt_token_count, 0))
    ),
    4
  ) AS cache_hit_share
FROM llm_events_cte
GROUP BY event_date, agy_project, model;
