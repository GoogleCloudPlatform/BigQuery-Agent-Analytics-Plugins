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

-- Daily Antigravity usage rolled up by (event_date, user_id, agy_project).
--
-- Deploy `v_antigravity_events_dedup.sql` before deploying this view.
-- Replace {PROJECT}, {RAW_DATASET} (same as {DATASET} for single-dataset
-- setups, or your raw dataset for separate Authorized Views isolation), and
-- {DATASET} before running with `bq query --use_legacy_sql=false`.

CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_daily_usage_by_user`
OPTIONS (
  description = 'Daily Antigravity sessions, turns, LLM calls, tool reliability, token counts, and cache hit share per (event_date, user_id, agy_project).'
)
AS
WITH user_events_cte AS (
  SELECT
    event_date,
    COALESCE(NULLIF(user_id, ''), '(unknown)') AS user_label,
    agy_project,
    session_id,
    event_type,
    status,
    prompt_token_count,
    uncached_input_token_count,
    cached_content_token_count,
    cache_creation_input_token_count,
    candidates_token_count,
    total_token_count
  FROM `{PROJECT}.{RAW_DATASET}.v_antigravity_events_dedup`
)
SELECT
  event_date,
  user_label AS user_id,
  agy_project,
  COUNT(DISTINCT session_id) AS sessions,
  COUNTIF(event_type = 'INVOCATION_COMPLETED') AS turns,
  COUNTIF(event_type = 'LLM_RESPONSE') AS llm_calls,
  COUNTIF(event_type = 'LLM_ERROR') AS llm_errors,
  COUNTIF(event_type = 'TOOL_COMPLETED') AS tool_calls,
  COUNTIF(event_type = 'TOOL_COMPLETED' AND status = 'ERROR') AS tool_failures,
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
  ) AS cache_hit_share
FROM user_events_cte
GROUP BY event_date, user_id, agy_project;
