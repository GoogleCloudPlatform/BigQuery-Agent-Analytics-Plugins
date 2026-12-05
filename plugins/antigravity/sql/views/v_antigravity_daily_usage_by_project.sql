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

-- Daily Antigravity usage, tool reliability, token totals, cache hit share,
-- latency, truncation, and privacy modes rolled up by (event_date, agy_project).
--
-- Deploy `v_antigravity_events_dedup.sql` before deploying this view.
-- Replace {PROJECT}, {RAW_DATASET} (same as {DATASET} for single-dataset
-- setups, or your raw dataset for separate Authorized Views isolation), and
-- {DATASET} before running with `bq query --use_legacy_sql=false`.

CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_daily_usage_by_project`
OPTIONS (
  description = 'Daily Antigravity adoption, tool reliability, token volume, cache hit share, latency, truncation, and privacy modes per (event_date, agy_project).'
)
AS
WITH dedup_events_cte AS (
  SELECT
    event_date,
    agy_project,
    user_id,
    session_id,
    event_type,
    status,
    exit_code,
    prompt_token_count,
    uncached_input_token_count,
    cached_content_token_count,
    cache_creation_input_token_count,
    candidates_token_count,
    total_token_count,
    total_latency_ms,
    is_truncated,
    COALESCE(NULLIF(privacy_mode, ''), 'unknown') AS effective_privacy_mode
  FROM `{PROJECT}.{RAW_DATASET}.v_antigravity_events_dedup`
)
SELECT
  event_date,
  agy_project,
  COUNT(
    DISTINCT IF(
      user_id IS NOT NULL AND user_id != '' AND user_id != '(unknown)',
      user_id,
      NULL
    )
  ) AS active_users,
  COUNT(DISTINCT session_id) AS sessions,
  COUNTIF(event_type = 'INVOCATION_COMPLETED') AS turns,
  COUNTIF(event_type = 'LLM_RESPONSE') AS llm_calls,
  COUNTIF(event_type = 'LLM_ERROR') AS llm_errors,
  COUNTIF(event_type = 'TOOL_COMPLETED') AS tool_calls,
  COUNTIF(event_type = 'TOOL_COMPLETED' AND status = 'ERROR') AS tool_failures,
  ROUND(
    SAFE_DIVIDE(
      COUNTIF(event_type = 'TOOL_COMPLETED' AND status = 'ERROR') * 100.0,
      COUNTIF(event_type = 'TOOL_COMPLETED')
    ),
    2
  ) AS tool_error_rate_pct,
  COUNTIF(
    event_type = 'TOOL_COMPLETED'
    AND exit_code IS NOT NULL
    AND exit_code != 0
  ) AS nonzero_exit_codes,
  SUM(IF(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), COALESCE(prompt_token_count, 0), 0)) AS prompt_token_count,
  SUM(IF(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), COALESCE(uncached_input_token_count, 0), 0)) AS uncached_input_token_count,
  SUM(IF(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), COALESCE(cached_content_token_count, 0), 0)) AS cached_content_token_count,
  SUM(IF(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), COALESCE(cache_creation_input_token_count, 0), 0)) AS cache_creation_input_token_count,
  SUM(IF(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), COALESCE(candidates_token_count, 0), 0)) AS candidates_token_count,
  SUM(IF(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), COALESCE(total_token_count, 0), 0)) AS total_token_count,
  ROUND(
    SAFE_DIVIDE(
      SUM(IF(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), COALESCE(cached_content_token_count, 0), 0)),
      SUM(IF(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), COALESCE(prompt_token_count, 0), 0))
    ),
    4
  ) AS cache_hit_share,
  ROUND(
    AVG(IF(event_type = 'INVOCATION_COMPLETED', total_latency_ms, NULL)),
    1
  ) AS avg_turn_latency_ms,
  COUNT(*) AS total_events,
  COUNTIF(is_truncated) AS truncated_rows,
  COUNTIF(status = 'ERROR') AS error_rows,
  STRING_AGG(DISTINCT effective_privacy_mode, ', ' ORDER BY effective_privacy_mode) AS privacy_modes
FROM dedup_events_cte
GROUP BY event_date, agy_project;
