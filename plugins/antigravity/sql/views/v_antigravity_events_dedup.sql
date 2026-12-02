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

-- Canonical two-step deduplicated view over raw Antigravity `agent_events` v2
-- rows, exposing all 17 base columns plus typed convenience columns.
--
-- Replace {PROJECT}, {DATASET}, and {TABLE} before deploying with
-- `bq query --use_legacy_sql=false`.
--
-- Deduplication order:
--   1. Deduplicate retried or re-imported rows by `event_id` (earliest row).
--   2. For `TOOL_COMPLETED` rows with a non-null `attributes.step_index`,
--      collapse provisional `transcript_pending = true` rows against the
--      authoritative transcript row per `(session_id, event_type, step_index)`.
--
-- Legacy token normalization:
--   Current writer rows populate `usage_metadata.uncached_input_token_count`
--   with uncached input and `prompt_token_count` with `uncached + cached`.
--   Initial v0.1.0 rows omitted `uncached_input_token_count`, storing
--   uncached-only tokens in `prompt_token_count` and `in + out` in
--   `total_token_count`. When `uncached_input_token_count` is NULL, this view
--   normalizes `uncached_input_token_count`, `prompt_token_count`, and
--   `total_token_count` to the canonical contract while preserving NULLs on
--   non-LLM rows.

CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_events_dedup`
OPTIONS (
  description = 'Canonically deduplicated Antigravity plugin events (event_id + TOOL_COMPLETED transcript_pending dedup) with all 17 base columns and typed convenience fields.'
)
AS
WITH event_id_deduped_cte AS (
  SELECT
    timestamp,
    event_id,
    event_type,
    agent,
    session_id,
    invocation_id,
    user_id,
    trace_id,
    span_id,
    parent_span_id,
    content,
    content_parts,
    attributes,
    latency_ms,
    status,
    error_message,
    is_truncated
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC) = 1
),
canonical_events_cte AS (
  SELECT
    timestamp,
    event_id,
    event_type,
    agent,
    session_id,
    invocation_id,
    user_id,
    trace_id,
    span_id,
    parent_span_id,
    content,
    content_parts,
    attributes,
    latency_ms,
    status,
    error_message,
    is_truncated
  FROM event_id_deduped_cte
  QUALIFY event_type IS NULL
    OR event_type != 'TOOL_COMPLETED'
    OR session_id IS NULL
    OR JSON_VALUE(attributes, '$.step_index') IS NULL
    OR ROW_NUMBER() OVER (
         PARTITION BY session_id, event_type, JSON_VALUE(attributes, '$.step_index')
         ORDER BY
           CASE
             WHEN COALESCE(JSON_VALUE(attributes, '$.transcript_pending'), 'false') = 'true'
               THEN 1
             ELSE 0
           END ASC,
           timestamp DESC
       ) = 1
),
parsed_usage_cte AS (
  SELECT
    timestamp,
    event_id,
    event_type,
    agent,
    session_id,
    invocation_id,
    user_id,
    trace_id,
    span_id,
    parent_span_id,
    content,
    content_parts,
    attributes,
    latency_ms,
    status,
    error_message,
    is_truncated,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.prompt_token_count') AS INT64) AS raw_prompt_token_count,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.uncached_input_token_count') AS INT64) AS raw_uncached_input_token_count,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.cached_content_token_count') AS INT64) AS raw_cached_content_token_count,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.cache_creation_input_token_count') AS INT64) AS raw_cache_creation_input_token_count,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.candidates_token_count') AS INT64) AS raw_candidates_token_count,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.total_token_count') AS INT64) AS raw_total_token_count
  FROM canonical_events_cte
)
SELECT
  timestamp,
  event_id,
  event_type,
  agent,
  session_id,
  invocation_id,
  user_id,
  trace_id,
  span_id,
  parent_span_id,
  content,
  content_parts,
  attributes,
  latency_ms,
  status,
  error_message,
  is_truncated,
  DATE(timestamp) AS event_date,
  COALESCE(
    NULLIF(agent, ''),
    NULLIF(JSON_VALUE(attributes, '$.agy_project'), ''),
    'antigravity'
  ) AS agy_project,
  JSON_VALUE(attributes, '$.model') AS model,
  COALESCE(
    JSON_VALUE(content, '$.tool'),
    JSON_VALUE(content, '$.tool_name'),
    JSON_VALUE(attributes, '$.tool_name'),
    JSON_VALUE(content, '$.tool_calls[0].name')
  ) AS tool_name,
  SAFE_CAST(
    COALESCE(
      JSON_VALUE(content, '$.exit_code'),
      JSON_VALUE(attributes, '$.exit_code')
    ) AS INT64
  ) AS exit_code,
  SAFE_CAST(JSON_VALUE(attributes, '$.step_index') AS INT64) AS step_index,
  CASE
    WHEN raw_uncached_input_token_count IS NOT NULL THEN raw_prompt_token_count
    WHEN raw_prompt_token_count IS NOT NULL OR raw_cached_content_token_count IS NOT NULL THEN
      COALESCE(raw_prompt_token_count, 0) + COALESCE(raw_cached_content_token_count, 0)
    ELSE NULL
  END AS prompt_token_count,
  CASE
    WHEN raw_uncached_input_token_count IS NOT NULL THEN raw_uncached_input_token_count
    ELSE raw_prompt_token_count
  END AS uncached_input_token_count,
  raw_cached_content_token_count AS cached_content_token_count,
  raw_cache_creation_input_token_count AS cache_creation_input_token_count,
  raw_candidates_token_count AS candidates_token_count,
  CASE
    WHEN raw_uncached_input_token_count IS NOT NULL THEN
      COALESCE(
        raw_total_token_count,
        COALESCE(raw_prompt_token_count, 0)
          + COALESCE(raw_cache_creation_input_token_count, 0)
          + COALESCE(raw_candidates_token_count, 0)
      )
    WHEN raw_prompt_token_count IS NOT NULL
      OR raw_cached_content_token_count IS NOT NULL
      OR raw_cache_creation_input_token_count IS NOT NULL
      OR raw_candidates_token_count IS NOT NULL
      THEN COALESCE(raw_prompt_token_count, 0)
        + COALESCE(raw_cached_content_token_count, 0)
        + COALESCE(raw_cache_creation_input_token_count, 0)
        + COALESCE(raw_candidates_token_count, 0)
    ELSE raw_total_token_count
  END AS total_token_count,
  SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) AS total_latency_ms,
  JSON_VALUE(attributes, '$.privacy_mode') AS privacy_mode,
  JSON_VALUE(attributes, '$.writer.version') AS plugin_version
FROM parsed_usage_cte;
