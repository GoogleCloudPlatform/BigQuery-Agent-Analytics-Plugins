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

-- Sample BigQuery SQL queries for events written by the
-- `bigquery-agent-analytics-antigravity` plugin.
--
-- Replace {PROJECT}, {DATASET}, and {TABLE}, and bind query parameters:
--   @start    TIMESTAMP (e.g. TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY))
--   @end      TIMESTAMP (e.g. CURRENT_TIMESTAMP())
--   @trace_id STRING    (required for query 6)
--
-- Every query scopes to this plugin via `attributes.writer.plugin` and applies
-- canonical two-step deduplication:
--   1. Deduplicate retried or re-imported rows on `event_id`.
--   2. For `TOOL_COMPLETED` rows with `attributes.step_index`, collapse
--      provisional `transcript_pending = true` rows against the authoritative
--      transcript row, preferring the authoritative row.

-- 1. Recent events written by the Antigravity plugin, canonically deduplicated.
WITH recent_event_id_deduped_cte AS (
  SELECT *
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE timestamp BETWEEN @start AND @end
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC) = 1
)
SELECT *
FROM recent_event_id_deduped_cte
QUALIFY event_type != 'TOOL_COMPLETED'
  OR JSON_VALUE(attributes, '$.step_index') IS NULL
  OR ROW_NUMBER() OVER (
       PARTITION BY session_id, event_type, JSON_VALUE(attributes, '$.step_index')
       ORDER BY
         CASE WHEN JSON_VALUE(attributes, '$.transcript_pending') = 'true' THEN 1 ELSE 0 END ASC,
         timestamp DESC
     ) = 1
ORDER BY timestamp DESC;

-- 2. Token usage and prompt-cache hit rate per Antigravity project and model.
WITH llm_responses_cte AS (
  SELECT
    agent AS project_name,
    session_id,
    JSON_VALUE(attributes, '$.model') AS model_name,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.prompt_token_count') AS INT64) AS prompt_tokens,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.cached_content_token_count') AS INT64) AS cached_tokens,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.candidates_token_count') AS INT64) AS output_tokens,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.total_token_count') AS INT64) AS total_tokens
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE event_type = 'LLM_RESPONSE'
    AND timestamp BETWEEN @start AND @end
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC) = 1
)
SELECT
  project_name AS agy_project,
  model_name AS model,
  COUNT(DISTINCT session_id) AS sessions,
  COUNT(*) AS llm_calls,
  SUM(prompt_tokens) AS total_prompt_tokens,
  SUM(cached_tokens) AS total_cached_tokens,
  SUM(output_tokens) AS total_output_tokens,
  SUM(total_tokens) AS sum_total_tokens,
  ROUND(SAFE_DIVIDE(SUM(cached_tokens), SUM(prompt_tokens)), 3) AS cache_hit_share
FROM llm_responses_cte
GROUP BY agy_project, model
ORDER BY sum_total_tokens DESC;

-- 3. Model response latency percentiles (p50 / p95) by Antigravity project and model.
-- `latency_ms.total_ms` on live `LLM_RESPONSE` rows records hook-observed wall time
-- (`PreInvocation` to `PostInvocation`), falling back to transcript latency/timestamps
-- on static imports. Suppresses provisional `PostInvocation` hook-fallback rows
-- (`transcript_pending = true`) when a corresponding authoritative transcript row
-- (`LLM_RESPONSE` or `LLM_ERROR`) exists -- matching either by exact `fallback_event_id`
-- (across unindexed calls and invocation boundaries) or by same-invocation
-- `step_index`/`call_index` for legacy rows without `fallback_event_id` -- so late
-- flushes and failed calls are not double-weighted. Same-timestamp `event_id`
-- duplicates prefer a populated `latency_ms.total_ms` and `fallback_event_id` (deploy
-- `v_antigravity_events_dedup` for full token/model/latency deterministic tie-breaking).
WITH llm_latency_event_id_deduped_cte AS (
  SELECT
    event_id,
    event_type,
    session_id,
    invocation_id,
    agent AS project_name,
    JSON_VALUE(attributes, '$.model') AS model_name,
    JSON_VALUE(attributes, '$.source') AS event_source,
    JSON_VALUE(attributes, '$.transcript_pending') AS transcript_pending,
    JSON_VALUE(attributes, '$.step_type') AS step_type,
    JSON_VALUE(attributes, '$.call_index_inferred') AS call_index_inferred,
    NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') AS fallback_event_id,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.step_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._step_index'), '')
    ) AS step_index_key,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
    ) AS call_index_key,
    SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) AS elapsed_ms,
    SAFE_CAST(JSON_VALUE(latency_ms, '$.time_to_first_token_ms') AS INT64) AS ttft_ms
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE event_type IN ('LLM_RESPONSE', 'LLM_ERROR')
    AND timestamp BETWEEN @start AND @end
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (
      PARTITION BY event_id
      ORDER BY
        timestamp ASC,
        CASE WHEN SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NOT NULL THEN 0 ELSE 1 END ASC,
        CASE WHEN NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') IS NOT NULL THEN 0 ELSE 1 END ASC
    ) = 1
),
llm_latency_cte AS (
  SELECT
    e.project_name,
    e.model_name,
    e.elapsed_ms,
    e.ttft_ms
  FROM llm_latency_event_id_deduped_cte AS e
  WHERE e.event_type = 'LLM_RESPONSE'
    AND NOT (
      (
        COALESCE(e.transcript_pending, '') = 'true'
        OR (COALESCE(e.event_source, '') = 'hook' AND e.step_type IS NULL)
      )
      AND EXISTS (
        SELECT 1
        FROM llm_latency_event_id_deduped_cte AS a
        WHERE a.session_id = e.session_id
          AND a.event_type IN ('LLM_RESPONSE', 'LLM_ERROR')
          AND NOT (
            COALESCE(a.transcript_pending, '') = 'true'
            OR (COALESCE(a.event_source, '') = 'hook' AND a.step_type IS NULL)
          )
          AND (
            (e.event_id IS NOT NULL AND a.fallback_event_id = e.event_id)
            OR (
              a.fallback_event_id IS NULL
              AND COALESCE(a.invocation_id, '') = COALESCE(e.invocation_id, '')
              AND (
                (e.step_index_key IS NOT NULL AND a.step_index_key = e.step_index_key)
                OR (
                  e.call_index_key IS NOT NULL
                  AND a.call_index_key = e.call_index_key
                  AND LOWER(a.call_index_inferred) = 'false'
                )
              )
            )
          )
      )
    )
)
SELECT
  project_name AS agy_project,
  model_name AS model,
  COUNT(*) AS requests,
  APPROX_QUANTILES(elapsed_ms, 100)[OFFSET(50)] AS p50_total_ms,
  APPROX_QUANTILES(elapsed_ms, 100)[OFFSET(95)] AS p95_total_ms,
  APPROX_QUANTILES(ttft_ms, 100)[OFFSET(50)] AS p50_ttft_ms
FROM llm_latency_cte
GROUP BY agy_project, model
ORDER BY requests DESC;

-- 4. Tool usage, failure rate, non-zero command exit codes, and latency per project.
WITH tool_event_id_deduped_cte AS (
  SELECT
    timestamp,
    session_id,
    event_type,
    agent,
    content,
    attributes,
    latency_ms,
    status
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE event_type = 'TOOL_COMPLETED'
    AND timestamp BETWEEN @start AND @end
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC) = 1
),
tool_completions_cte AS (
  SELECT
    agent AS project_name,
    COALESCE(JSON_VALUE(content, '$.tool'), JSON_VALUE(content, '$.tool_name'), 'unknown') AS tool_label,
    status AS event_status,
    SAFE_CAST(COALESCE(JSON_VALUE(content, '$.exit_code'), JSON_VALUE(attributes, '$.exit_code')) AS INT64) AS cmd_exit_code,
    SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) AS elapsed_ms
  FROM tool_event_id_deduped_cte
  QUALIFY event_type != 'TOOL_COMPLETED'
    OR JSON_VALUE(attributes, '$.step_index') IS NULL
    OR ROW_NUMBER() OVER (
         PARTITION BY session_id, event_type, JSON_VALUE(attributes, '$.step_index')
         ORDER BY
           CASE WHEN JSON_VALUE(attributes, '$.transcript_pending') = 'true' THEN 1 ELSE 0 END ASC,
           timestamp DESC
       ) = 1
)
SELECT
  project_name AS agy_project,
  tool_label AS tool_name,
  COUNT(*) AS calls,
  COUNTIF(event_status = 'ERROR') AS failures,
  COUNTIF(cmd_exit_code IS NOT NULL AND cmd_exit_code != 0) AS nonzero_exit_codes,
  ROUND(SAFE_DIVIDE(COUNTIF(event_status = 'ERROR') * 100.0, COUNT(*)), 2) AS fail_rate_pct,
  APPROX_QUANTILES(elapsed_ms, 100)[OFFSET(50)] AS p50_ms,
  APPROX_QUANTILES(elapsed_ms, 100)[OFFSET(95)] AS p95_ms
FROM tool_completions_cte
GROUP BY agy_project, tool_name
ORDER BY failures DESC, calls DESC;

-- 5. Per-turn (invocation) overview with trace_id, counts, tokens, and errors.
WITH turn_event_id_deduped_cte AS (
  SELECT
    agent,
    session_id,
    invocation_id,
    trace_id,
    timestamp,
    event_type,
    content,
    attributes,
    latency_ms,
    status
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE timestamp BETWEEN @start AND @end
    AND invocation_id IS NOT NULL
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC) = 1
),
turn_events_cte AS (
  SELECT
    agent AS project_name,
    session_id,
    invocation_id,
    trace_id,
    timestamp AS event_ts,
    event_type,
    content,
    attributes,
    latency_ms,
    status AS event_status
  FROM turn_event_id_deduped_cte
  QUALIFY event_type != 'TOOL_COMPLETED'
    OR JSON_VALUE(attributes, '$.step_index') IS NULL
    OR ROW_NUMBER() OVER (
         PARTITION BY session_id, event_type, JSON_VALUE(attributes, '$.step_index')
         ORDER BY
           CASE WHEN JSON_VALUE(attributes, '$.transcript_pending') = 'true' THEN 1 ELSE 0 END ASC,
           timestamp DESC
       ) = 1
)
SELECT
  project_name AS agy_project,
  session_id,
  invocation_id,
  ANY_VALUE(trace_id) AS trace_id,
  MIN(event_ts) AS started_at,
  MAX(IF(event_type IN ('INVOCATION_COMPLETED', 'INVOCATION_ERROR'),
    SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64), NULL)) AS turn_ms,
  COUNTIF(event_type = 'LLM_RESPONSE') AS llm_calls,
  COUNTIF(event_type = 'TOOL_COMPLETED') AS tool_calls,
  SUM(IF(event_type = 'LLM_RESPONSE',
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.total_token_count') AS INT64), 0)) AS turn_tokens,
  MAX(IF(event_type IN ('INVOCATION_COMPLETED', 'INVOCATION_ERROR'),
    COALESCE(JSON_VALUE(attributes, '$.termination_reason'), JSON_VALUE(attributes, '$.finish_reason')),
    NULL)) AS termination_reason,
  COUNTIF(event_status = 'ERROR') AS error_rows
FROM turn_events_cte
GROUP BY agy_project, session_id, invocation_id
ORDER BY started_at DESC;

-- 6. Single-turn span tree for a given @trace_id.
WITH trace_event_id_deduped_cte AS (
  SELECT
    timestamp,
    event_id,
    event_type,
    agent,
    session_id,
    trace_id,
    span_id,
    parent_span_id,
    content,
    attributes,
    latency_ms,
    status,
    error_message
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE timestamp BETWEEN @start AND @end
    AND trace_id = @trace_id
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC) = 1
),
trace_rows_cte AS (
  SELECT
    timestamp AS event_ts,
    event_id,
    event_type,
    agent AS project_name,
    trace_id,
    span_id,
    parent_span_id,
    content,
    attributes,
    latency_ms,
    status AS event_status,
    error_message
  FROM trace_event_id_deduped_cte
  QUALIFY event_type != 'TOOL_COMPLETED'
    OR JSON_VALUE(attributes, '$.step_index') IS NULL
    OR ROW_NUMBER() OVER (
         PARTITION BY session_id, event_type, JSON_VALUE(attributes, '$.step_index')
         ORDER BY
           CASE WHEN JSON_VALUE(attributes, '$.transcript_pending') = 'true' THEN 1 ELSE 0 END ASC,
           timestamp DESC
       ) = 1
),
parent_spans_cte AS (
  SELECT
    span_id,
    trace_id,
    ANY_VALUE(event_type) AS parent_event_type
  FROM trace_rows_cte
  WHERE event_type IN ('INVOCATION_STARTING', 'TOOL_STARTING', 'LLM_RESPONSE')
  GROUP BY span_id, trace_id
)
SELECT
  child_row.event_ts AS timestamp,
  child_row.project_name AS agy_project,
  child_row.event_type,
  child_row.span_id,
  child_row.parent_span_id,
  parent_row.parent_event_type,
  COALESCE(
    JSON_VALUE(child_row.content, '$.tool'),
    JSON_VALUE(child_row.content, '$.tool_name'),
    JSON_VALUE(child_row.attributes, '$.model')
  ) AS detail,
  SAFE_CAST(JSON_VALUE(child_row.latency_ms, '$.total_ms') AS INT64) AS total_ms,
  child_row.event_status AS status,
  child_row.error_message
FROM trace_rows_cte AS child_row
LEFT JOIN parent_spans_cte AS parent_row
  ON child_row.parent_span_id = parent_row.span_id
  AND child_row.trace_id = parent_row.trace_id
ORDER BY child_row.event_ts;

-- 7. Daily plugin health: volume, truncation rate, privacy mode, and errors by project.
WITH daily_event_id_deduped_cte AS (
  SELECT
    timestamp,
    agent,
    session_id,
    event_type,
    attributes,
    is_truncated,
    status
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE timestamp BETWEEN @start AND @end
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC) = 1
),
daily_health_cte AS (
  SELECT
    DATE(timestamp) AS event_day,
    agent AS project_name,
    JSON_VALUE(attributes, '$.writer.version') AS plugin_version,
    JSON_VALUE(attributes, '$.privacy_mode') AS privacy_mode,
    session_id,
    is_truncated,
    status AS event_status
  FROM daily_event_id_deduped_cte
  QUALIFY event_type != 'TOOL_COMPLETED'
    OR JSON_VALUE(attributes, '$.step_index') IS NULL
    OR ROW_NUMBER() OVER (
         PARTITION BY session_id, event_type, JSON_VALUE(attributes, '$.step_index')
         ORDER BY
           CASE WHEN JSON_VALUE(attributes, '$.transcript_pending') = 'true' THEN 1 ELSE 0 END ASC,
           timestamp DESC
       ) = 1
)
SELECT
  event_day,
  project_name AS agy_project,
  plugin_version,
  privacy_mode,
  COUNT(DISTINCT session_id) AS sessions,
  COUNT(*) AS rows_written,
  COUNTIF(is_truncated) AS truncated_rows,
  COUNTIF(event_status = 'ERROR') AS error_rows
FROM daily_health_cte
GROUP BY event_day, agy_project, plugin_version, privacy_mode
ORDER BY event_day DESC, rows_written DESC;
