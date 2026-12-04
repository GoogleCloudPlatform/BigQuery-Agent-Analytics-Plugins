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

-- Canonical three-step deduplicated view over raw Antigravity `agent_events` v2
-- rows, exposing all 17 base columns plus typed convenience columns.
--
-- Replace {PROJECT}, {DATASET}, and {TABLE} before deploying with
-- `bq query --use_legacy_sql=false`. In separate-reporting-dataset setups
-- (Recipe C in `examples/README.md`), deploy this view into your raw dataset
-- alongside `{TABLE}`.
--
-- Deduplication order:
--   1. Deduplicate retried or re-imported rows by `event_id` (earliest
--      timestamp, deterministically tie-breaking same-timestamp re-imports in
--      favor of populated model, richer usage_metadata tokens, latency,
--      attributes length, and content).
--   2. For `TOOL_COMPLETED` rows with a non-null `attributes.step_index`,
--      collapse provisional `transcript_pending = true` rows against the
--      authoritative transcript row per `(session_id, event_type, step_index)`
--      with deterministic usage, latency, and `event_id` tie-breakers.
--   3. For `PostInvocation` hook-only fallback `LLM_RESPONSE` rows
--      (`attributes.source = 'hook'`, `attributes.step_type IS NULL`, and no
--      `usage_metadata`), pair them causally (`h.timestamp >= t.timestamp`) and
--      1-to-1 via mutual ordinal rank (`h_cand_rn = t_cand_rn`) within
--      `(session_id, invocation_id)` against an authoritative transcript
--      `LLM_RESPONSE` or `LLM_ERROR` row whose model, execution_id, and either
--      a matching per-call correlation ID (`call_index`/`step_index`) or
--      non-metadata-only, non-placeholder text fingerprint match. Without a
--      per-call correlation ID, metadata-only rows (and omitted/redacted
--      placeholder strings) are kept rather than collapsed on equal byte
--      counts alone, so distinct replies of identical byte length stay visible.
--      Unsuppressed hook-only fallback rows are flagged with
--      `is_hook_fallback = TRUE`.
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
  description = 'Canonically deduplicated Antigravity plugin events (event_id + TOOL_COMPLETED transcript_pending + PostInvocation hook-fallback LLM_RESPONSE dedup) with all 17 base columns and typed convenience fields.'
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
    OR ROW_NUMBER() OVER (
         PARTITION BY event_id
         ORDER BY
           timestamp ASC,
           IF(NULLIF(JSON_VALUE(attributes, '$.model'), '') IS NOT NULL, 0, 1) ASC,
           IF(JSON_VALUE(attributes, '$.usage_metadata.total_token_count') IS NOT NULL, 0, 1) ASC,
           IF(JSON_VALUE(attributes, '$.usage_metadata.uncached_input_token_count') IS NOT NULL, 0, 1) ASC,
           SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.total_token_count') AS INT64) DESC NULLS LAST,
           SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.candidates_token_count') AS INT64) DESC NULLS LAST,
           IF(latency_ms IS NOT NULL, 0, 1) ASC,
           LENGTH(COALESCE(TO_JSON_STRING(attributes), '')) DESC,
           COALESCE(TO_JSON_STRING(attributes), '') DESC,
           COALESCE(TO_JSON_STRING(content), '') DESC
       ) = 1
),
tool_deduped_cte AS (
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
           timestamp DESC,
           IF(JSON_VALUE(attributes, '$.usage_metadata.total_token_count') IS NOT NULL, 0, 1) ASC,
           IF(latency_ms IS NOT NULL, 0, 1) ASC,
           event_id ASC
       ) = 1
),
indexed_events_cte AS (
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
    ROW_NUMBER() OVER (
      ORDER BY
        timestamp ASC,
        IF(SAFE_CAST(JSON_VALUE(attributes, '$.step_index') AS INT64) IS NOT NULL, 0, 1) ASC,
        SAFE_CAST(JSON_VALUE(attributes, '$.step_index') AS INT64) ASC,
        COALESCE(event_id, '') ASC,
        COALESCE(span_id, '') ASC,
        COALESCE(TO_JSON_STRING(attributes), '') ASC,
        COALESCE(TO_JSON_STRING(content), '') ASC
    ) AS _row_seq,
    COALESCE(
      event_type = 'LLM_RESPONSE'
      AND COALESCE(JSON_VALUE(attributes, '$.source'), '') = 'hook'
      AND JSON_VALUE(attributes, '$.step_type') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.prompt_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.uncached_input_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.cached_content_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.cache_creation_input_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.candidates_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.total_token_count') IS NULL,
      FALSE
    ) AS _is_hook_fallback,
    COALESCE(
      COALESCE(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), FALSE)
      AND (
        COALESCE(JSON_VALUE(attributes, '$.source'), '') != 'hook'
        OR JSON_VALUE(attributes, '$.step_type') IS NOT NULL
      ),
      FALSE
    ) AS _is_transcript_llm,
    NULLIF(JSON_VALUE(attributes, '$.model'), '') AS _model,
    NULLIF(JSON_VALUE(attributes, '$.execution_id'), '') AS _execution_id,
    COALESCE(
      LOWER(COALESCE(JSON_VALUE(attributes, '$.privacy_mode'), '')) = 'metadata_only'
      OR LOWER(COALESCE(JSON_VALUE(attributes, '$._metadata_only'), '')) = 'true',
      FALSE
    ) AS _is_metadata_only,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
    ) AS _call_index,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.step_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._step_index'), '')
    ) AS _step_index,
    JSON_VALUE(content, '$.content') AS _content_text,
    SAFE_CAST(JSON_VALUE(content, '$.content_bytes') AS INT64) AS _content_bytes,
    JSON_VALUE(content, '$.thinking') AS _thinking_text,
    SAFE_CAST(JSON_VALUE(content, '$.thinking_bytes') AS INT64) AS _thinking_bytes
  FROM tool_deduped_cte
),
hook_fallback_ranked_edges_cte AS (
  SELECT
    h._row_seq AS hook_row_seq,
    t._row_seq AS transcript_row_seq,
    IF(h._execution_id IS NOT NULL AND t._execution_id IS NOT NULL AND h._execution_id = t._execution_id, 0, 1) AS exec_rank,
    IF(h._model IS NOT NULL AND t._model IS NOT NULL AND h._model = t._model, 0, 1) AS model_rank,
    COALESCE(TIMESTAMP_DIFF(h.timestamp, t.timestamp, MICROSECOND), 9223372036854775807) AS time_diff_us,
    ROW_NUMBER() OVER (
      PARTITION BY h._row_seq
      ORDER BY
        IF(h._execution_id IS NOT NULL AND t._execution_id IS NOT NULL AND h._execution_id = t._execution_id, 0, 1) ASC,
        IF(h._model IS NOT NULL AND t._model IS NOT NULL AND h._model = t._model, 0, 1) ASC,
        COALESCE(TIMESTAMP_DIFF(h.timestamp, t.timestamp, MICROSECOND), 9223372036854775807) ASC,
        t._row_seq ASC
    ) AS h_cand_rn,
    ROW_NUMBER() OVER (
      PARTITION BY t._row_seq
      ORDER BY
        IF(h._execution_id IS NOT NULL AND t._execution_id IS NOT NULL AND h._execution_id = t._execution_id, 0, 1) ASC,
        IF(h._model IS NOT NULL AND t._model IS NOT NULL AND h._model = t._model, 0, 1) ASC,
        COALESCE(TIMESTAMP_DIFF(h.timestamp, t.timestamp, MICROSECOND), 9223372036854775807) ASC,
        h._row_seq ASC
    ) AS t_cand_rn
  FROM indexed_events_cte AS h
  JOIN indexed_events_cte AS t
    ON h._is_hook_fallback
    AND t._is_transcript_llm
    AND NULLIF(h.session_id, '') IS NOT NULL
    AND NULLIF(h.invocation_id, '') IS NOT NULL
    AND h.session_id = t.session_id
    AND h.invocation_id = t.invocation_id
    AND (
      h.timestamp IS NULL
      OR t.timestamp IS NULL
      OR TIMESTAMP_DIFF(h.timestamp, t.timestamp, MICROSECOND) >= 0
    )
    AND (h._model IS NULL OR t._model IS NULL OR h._model = t._model)
    AND (h._execution_id IS NULL OR t._execution_id IS NULL OR h._execution_id = t._execution_id)
    AND (h._call_index IS NULL OR t._call_index IS NULL OR h._call_index = t._call_index)
    AND (h._step_index IS NULL OR t._step_index IS NULL OR h._step_index = t._step_index)
    AND (
      (
        (
          (h._call_index IS NOT NULL AND t._call_index IS NOT NULL AND h._call_index = t._call_index)
          OR (h._step_index IS NOT NULL AND t._step_index IS NOT NULL AND h._step_index = t._step_index)
        )
        AND (
          h._content_bytes IS NULL
          OR t._content_bytes IS NULL
          OR h._content_bytes = t._content_bytes
        )
        AND (
          h._thinking_bytes IS NULL
          OR t._thinking_bytes IS NULL
          OR h._thinking_bytes = t._thinking_bytes
        )
      )
      OR (
        NOT h._is_metadata_only
        AND NOT t._is_metadata_only
        AND (
          (
            h._content_text IS NOT NULL
            AND t._content_text IS NOT NULL
            AND h._content_text != ''
            AND h._content_text = t._content_text
            AND NOT h._content_text LIKE '[content omitted (%'
            AND NOT h._content_text LIKE '%[REDACTED%'
            AND NOT h._content_text LIKE '%...[TRUNCATED]'
            AND (
              h._content_bytes IS NULL
              OR t._content_bytes IS NULL
              OR h._content_bytes = t._content_bytes
            )
          )
          OR (
            COALESCE(h._content_text, '') = ''
            AND COALESCE(t._content_text, '') = ''
            AND COALESCE(h._content_bytes, 0) = 0
            AND COALESCE(t._content_bytes, 0) = 0
            AND h._thinking_text IS NOT NULL
            AND t._thinking_text IS NOT NULL
            AND h._thinking_text != ''
            AND h._thinking_text = t._thinking_text
            AND NOT h._thinking_text LIKE '[content omitted (%'
            AND NOT h._thinking_text LIKE '%[REDACTED%'
            AND NOT h._thinking_text LIKE '%...[TRUNCATED]'
          )
        )
        AND (
          h._thinking_text IS NULL
          OR t._thinking_text IS NULL
          OR (
            h._thinking_text = t._thinking_text
            AND NOT h._thinking_text LIKE '[content omitted (%'
            AND NOT h._thinking_text LIKE '%[REDACTED%'
            AND NOT h._thinking_text LIKE '%...[TRUNCATED]'
          )
        )
        AND (
          h._thinking_bytes IS NULL
          OR (t._thinking_bytes IS NOT NULL AND h._thinking_bytes = t._thinking_bytes)
        )
      )
    )
),
hook_fallback_pair_candidates_cte AS (
  SELECT
    hook_row_seq,
    transcript_row_seq,
    exec_rank,
    model_rank,
    time_diff_us,
    h_cand_rn,
    t_cand_rn
  FROM hook_fallback_ranked_edges_cte
  WHERE h_cand_rn = t_cand_rn
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY hook_row_seq
    ORDER BY
      h_cand_rn ASC,
      exec_rank ASC,
      model_rank ASC,
      time_diff_us ASC,
      transcript_row_seq ASC
  ) = 1
),
matched_hook_fallbacks_cte AS (
  SELECT
    hook_row_seq
  FROM hook_fallback_pair_candidates_cte
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY transcript_row_seq
    ORDER BY
      t_cand_rn ASC,
      exec_rank ASC,
      model_rank ASC,
      time_diff_us ASC,
      hook_row_seq ASC
  ) = 1
),
canonical_events_cte AS (
  SELECT
    e.timestamp,
    e.event_id,
    e.event_type,
    e.agent,
    e.session_id,
    e.invocation_id,
    e.user_id,
    e.trace_id,
    e.span_id,
    e.parent_span_id,
    e.content,
    e.content_parts,
    e.attributes,
    e.latency_ms,
    e.status,
    e.error_message,
    e.is_truncated,
    e._is_hook_fallback
  FROM indexed_events_cte AS e
  LEFT JOIN matched_hook_fallbacks_cte AS m
    ON e._row_seq = m.hook_row_seq
  WHERE m.hook_row_seq IS NULL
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
    _is_hook_fallback,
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
  JSON_VALUE(attributes, '$.writer.version') AS plugin_version,
  _is_hook_fallback AS is_hook_fallback
FROM parsed_usage_cte;
