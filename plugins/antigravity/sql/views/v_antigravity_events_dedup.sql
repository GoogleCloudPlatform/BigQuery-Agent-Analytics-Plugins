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

-- Canonical four-step deduplicated view over raw Antigravity `agent_events` v2
-- rows, exposing all 17 base columns plus typed convenience columns.
--
-- Replace {PROJECT}, {DATASET}, and {TABLE} before deploying with
-- `bq query --use_legacy_sql=false`. In separate-reporting-dataset setups
-- (Recipe C in `examples/README.md`), deploy this view into your raw dataset
-- alongside `{TABLE}`.
--
-- Deduplication order:
--   1. Deduplicate retried or re-imported rows by `event_id` (earliest
--      timestamp, then an `LLM_ERROR` copy before any other, so a call that
--      one copy shows as failed counts as failed; then deterministically
--      tie-breaking same-timestamp re-imports in
--      favor of richer legacy-normalized token totals, cached input, output,
--      and prompt tokens, then explicit uncached field presence, populated
--      model, latency, non-empty attributed user_id, attributes length,
--      content, deterministic non-null/ascending `user_id`, and `total_ms` /
--      serialized `latency_ms`). Before a copy is picked, an `import` copy
--      (`attributes.writer.mode = 'import'`) has no `latency_ms` when another
--      copy of its `event_id` was not written by `import`, whatever their
--      timestamps: the time that the hooks measured, or their choice to give
--      none, wins over a time that a transcript gives. A kept `LLM_RESPONSE`
--      or `LLM_ERROR` row without a `latency_ms.total_ms` takes the `latency_ms`
--      of a copy with the same `event_id`, `timestamp` and `event_type` that has
--      one: a re-import of a transcript times a model call only when its step
--      gives a time, and never one that failed. If the copies name different
--      models, or a timed copy names none while another names one, the row has
--      no `latency_ms`: the time can be of another model than the one shown.
--   2. For `TOOL_COMPLETED` rows with a non-null `attributes.step_index`,
--      collapse provisional `transcript_pending = true` rows against the
--      authoritative transcript row per `(session_id, event_type, step_index)`
--      with deterministic usage, latency, and `event_id` tie-breakers.
--   3. For `PostInvocation` hook-only fallback `LLM_RESPONSE` and `LLM_ERROR`
--      rows (`attributes.source = 'hook'`, `attributes.step_type IS NULL`, and
--      no `usage_metadata`), first drop each one that a transcript
--      `LLM_RESPONSE` or `LLM_ERROR` row of the same session names in
--      `attributes.fallback_event_id`, in any invocation, when no other
--      transcript row names it and the two do not name different models,
--      nor different calls when the transcript row's `call_index` is
--      confirmed (then the transcript row pairs below, as if it named none);
--      the transcript row takes the hook row's model. `fallback_event_id`
--      is read from every copy of the transcript row before step 1 picks
--      one (copies that name different rows name none). A hook `LLM_ERROR`
--      row is never dropped for a transcript `LLM_RESPONSE` row, by name or
--      by index: a failed attempt and the reply of its retry are two calls.
--      A hook `LLM_RESPONSE` row pairs with a row of either type, as before,
--      so a failed step stands in for the report of its call. A unique pair
--      below is unique among the rows that can pair. Then pair the rest
--      causally (`h.timestamp >= t.timestamp`, or
--      regardless of flush timestamp when a unique 1-to-1 hook + transcript
--      pair either shares a valid non-negative integer `step_index` with no
--      invalid negative `call_index`, or has a `transcript_pending = true`
--      `step_index`-less hook sharing a valid non-negative integer `call_index`
--      with the sole hook and sole transcript for that `call_index`, covering
--      late-flushed undated transcript steps) and 1-to-1 in two passes within
--      `(session_id, invocation_id)` against an authoritative transcript
--      `LLM_RESPONSE` or `LLM_ERROR` row ONLY when both share an explicit
--      per-call correlation ID (`call_index`/`_call_index` or
--      `step_index`/`_step_index`) and compatible model and execution_id: Pass 1 locks mutual-best degree-1
--      leaves and exact-affinity pairs (`h_deg = 1 OR t_deg = 1 OR step_rank = 0
--      OR exec_rank = 0 OR model_rank = 0`, ordered by leaf priority first, then
--      `step_rank ASC, exec_rank ASC, model_rank ASC, time_diff_us ASC`), and
--      Pass 2 recomputes residual degrees on remaining unmatched hooks and
--      transcripts and pairs them by mutual ordinal rank (`h_cand_rn = t_cand_rn`,
--      ordered by residual leaf priority first, then `time_diff_us ASC,
--      step_rank ASC, exec_rank ASC, model_rank ASC`).
--      Without a shared per-call correlation ID, ambiguous hook fallback rows
--      are kept rather than collapsed on equal reply text or byte counts so
--      continuation calls with identical replies stay visible. Likewise, when
--      a transcript row's `call_index` is only assigned by elimination or
--      inference (`attributes.call_index_inferred = true`) and there is no
--      shared `step_index`, `_call_index_confirmed` stays `FALSE`: the dedup
--      guard intentionally refuses to collapse an unconfirmed pair and retains
--      the flagged `is_hook_fallback = TRUE` row (so daily `llm_calls` may
--      include the flagged fallback row when its `model` is populated,
--      prioritizing auditability over risking a silent cross-call drop).
--      Unsuppressed hook-only fallback rows are flagged with
--      `is_hook_fallback = TRUE`. Current hook fallback writers populate
--      `step_index` and/or `call_index` on `PostInvocation` fallback rows,
--      while transcript `PLANNER_RESPONSE` rows carry `step_index`,
--      `call_index`, and `call_index_inferred` (`false` when confirmed) when
--      resolved so late-flush pairs collapse cleanly (and when a matched
--      transcript omits `model`, `model` is filled from the unambiguous matched hook while
--      keeping the transcript's identity and tokens); older rows that omit
--      correlation IDs stay visible, with model-less fallbacks filtered from
--      `v_antigravity_daily_usage_by_model` via `is_hook_fallback`.
--   4. Drop an `ERROR_MESSAGE` `LLM_ERROR` row whose
--      `attributes.error_of` names the `event_id` of a `PLANNER_RESPONSE`
--      `LLM_ERROR` row of the same session: that step only repeated the
--      failed call's error, and keeps the failure's usage and model, so one
--      failure counts once. `error_of` is read from every copy of the
--      message row before step 1 picks one (copies that name different rows
--      name none), and a row is dropped only when it is the only message
--      row that names that `event_id`.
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
  description = 'Canonically deduplicated Antigravity plugin events (event_id + TOOL_COMPLETED transcript_pending + PostInvocation hook-fallback LLM_RESPONSE and LLM_ERROR dedup (fallback_event_id links first) + error_of ERROR_MESSAGE dedup) with all 17 base columns and typed convenience fields.'
)
AS
WITH raw_usage_cte AS (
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
    IF(
      NULLIF(event_id, '') IS NOT NULL
      AND COALESCE(JSON_VALUE(attributes, '$.writer.mode'), '') = 'import'
      AND COUNTIF(COALESCE(JSON_VALUE(attributes, '$.writer.mode'), '') != 'import')
        OVER (PARTITION BY event_id) > 0,
      NULL,
      latency_ms
    ) AS latency_ms,
    status,
    error_message,
    is_truncated,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.prompt_token_count') AS INT64) AS raw_prompt_token_count,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.uncached_input_token_count') AS INT64) AS raw_uncached_input_token_count,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.cached_content_token_count') AS INT64) AS raw_cached_content_token_count,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.cache_creation_input_token_count') AS INT64) AS raw_cache_creation_input_token_count,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.candidates_token_count') AS INT64) AS raw_candidates_token_count,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.total_token_count') AS INT64) AS raw_total_token_count
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
),
normalized_usage_cte AS (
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
    raw_prompt_token_count,
    raw_uncached_input_token_count,
    raw_cached_content_token_count,
    raw_cache_creation_input_token_count,
    raw_candidates_token_count,
    raw_total_token_count,
    CASE
      WHEN raw_uncached_input_token_count IS NOT NULL THEN
        COALESCE(
          raw_prompt_token_count,
          raw_uncached_input_token_count + COALESCE(raw_cached_content_token_count, 0)
        )
      WHEN raw_prompt_token_count IS NOT NULL OR raw_cached_content_token_count IS NOT NULL THEN
        COALESCE(raw_prompt_token_count, 0) + COALESCE(raw_cached_content_token_count, 0)
      ELSE NULL
    END AS _norm_prompt_token_count,
    CASE
      WHEN raw_uncached_input_token_count IS NOT NULL THEN raw_uncached_input_token_count
      ELSE raw_prompt_token_count
    END AS _norm_uncached_input_token_count,
    CASE
      WHEN raw_uncached_input_token_count IS NOT NULL THEN
        COALESCE(
          raw_total_token_count,
          COALESCE(
            raw_prompt_token_count,
            raw_uncached_input_token_count + COALESCE(raw_cached_content_token_count, 0)
          )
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
    END AS _norm_total_token_count
  FROM raw_usage_cte
),
event_id_carried_cte AS (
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
    raw_prompt_token_count,
    raw_uncached_input_token_count,
    raw_cached_content_token_count,
    raw_cache_creation_input_token_count,
    raw_candidates_token_count,
    raw_total_token_count,
    _norm_prompt_token_count,
    _norm_uncached_input_token_count,
    _norm_total_token_count,
    IF(
      NULLIF(event_id, '') IS NOT NULL,
      FIRST_VALUE(
        NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)')
      ) OVER (
        PARTITION BY event_id
        ORDER BY
          IF(
            NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)') IS NOT NULL,
            0,
            1
          ) ASC,
          timestamp ASC,
          IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,
          _norm_total_token_count DESC NULLS LAST,
          COALESCE(TO_JSON_STRING(attributes), '') DESC
      ),
      NULL
    ) AS _carried_model,
    IF(
      NULLIF(event_id, '') IS NOT NULL,
      MAX(
        CASE
          WHEN LOWER(JSON_VALUE(attributes, '$.call_index_inferred')) = 'false'
            AND SAFE_CAST(
              COALESCE(
                NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
                NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
              ) AS INT64
            ) >= 0
          THEN 1
          ELSE 0
        END
      ) OVER (PARTITION BY event_id) = 1,
      FALSE
    ) AS _carried_call_index_confirmed,
    IF(
      NULLIF(event_id, '') IS NOT NULL,
      FIRST_VALUE(
        IF(
          SAFE_CAST(
            COALESCE(
              NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
              NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
            ) AS INT64
          ) >= 0,
          COALESCE(
            NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
            NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
          ),
          NULL
        )
      ) OVER (
        PARTITION BY event_id
        ORDER BY
          CASE
            WHEN LOWER(JSON_VALUE(attributes, '$.call_index_inferred')) = 'false'
              AND SAFE_CAST(
                COALESCE(
                  NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
                  NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
                ) AS INT64
              ) >= 0
            THEN 0
            WHEN SAFE_CAST(
              COALESCE(
                NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
                NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
              ) AS INT64
            ) >= 0
            THEN 1
            ELSE 2
          END ASC,
          timestamp ASC,
          IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,
          _norm_total_token_count DESC NULLS LAST,
          COALESCE(TO_JSON_STRING(attributes), '') DESC
      ),
      NULL
    ) AS _carried_call_index,
    IF(
      NULLIF(event_id, '') IS NOT NULL,
      FIRST_VALUE(
        IF(
          SAFE_CAST(
            COALESCE(
              NULLIF(JSON_VALUE(attributes, '$.step_index'), ''),
              NULLIF(JSON_VALUE(attributes, '$._step_index'), '')
            ) AS INT64
          ) >= 0,
          COALESCE(
            NULLIF(JSON_VALUE(attributes, '$.step_index'), ''),
            NULLIF(JSON_VALUE(attributes, '$._step_index'), '')
          ),
          NULL
        )
      ) OVER (
        PARTITION BY event_id
        ORDER BY
          IF(
            SAFE_CAST(
              COALESCE(
                NULLIF(JSON_VALUE(attributes, '$.step_index'), ''),
                NULLIF(JSON_VALUE(attributes, '$._step_index'), '')
              ) AS INT64
            ) >= 0,
            0,
            1
          ) ASC,
          timestamp ASC,
          IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,
          _norm_total_token_count DESC NULLS LAST,
          COALESCE(TO_JSON_STRING(attributes), '') DESC
      ),
      NULL
    ) AS _carried_step_index,
    IF(
      NULLIF(event_id, '') IS NOT NULL,
      FIRST_VALUE(
        NULLIF(JSON_VALUE(attributes, '$.execution_id'), '')
      ) OVER (
        PARTITION BY event_id
        ORDER BY
          IF(NULLIF(JSON_VALUE(attributes, '$.execution_id'), '') IS NOT NULL, 0, 1) ASC,
          timestamp ASC,
          IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,
          _norm_total_token_count DESC NULLS LAST,
          COALESCE(TO_JSON_STRING(attributes), '') DESC
      ),
      NULL
    ) AS _carried_execution_id,
    IF(
      NULLIF(event_id, '') IS NOT NULL,
      FIRST_VALUE(
        IF(
          LOWER(JSON_VALUE(attributes, '$.call_index_inferred')) = 'false'
          AND SAFE_CAST(
            COALESCE(
              NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
              NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
            ) AS INT64
          ) >= 0,
          NULLIF(invocation_id, ''),
          NULL
        )
      ) OVER (
        PARTITION BY event_id
        ORDER BY
          IF(
            LOWER(JSON_VALUE(attributes, '$.call_index_inferred')) = 'false'
            AND SAFE_CAST(
              COALESCE(
                NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
                NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
              ) AS INT64
            ) >= 0
            AND NULLIF(invocation_id, '') IS NOT NULL,
            0,
            1
          ) ASC,
          timestamp ASC,
          IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,
          _norm_total_token_count DESC NULLS LAST,
          COALESCE(TO_JSON_STRING(attributes), '') DESC
      ),
      NULL
    ) AS _carried_confirmed_invocation_id,
    IF(
      NULLIF(event_id, '') IS NOT NULL
      AND event_type IN ('LLM_RESPONSE', 'LLM_ERROR')
      AND SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NULL,
      FIRST_VALUE(latency_ms) OVER (
        PARTITION BY event_id, timestamp, event_type
        ORDER BY
          IF(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NOT NULL, 0, 1) ASC,
          IF(latency_ms IS NOT NULL, 0, 1) ASC,
          COALESCE(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64), -1) DESC,
          COALESCE(TO_JSON_STRING(latency_ms), '') DESC
      ),
      latency_ms
    ) AS _carried_latency_ms,
    NULLIF(event_id, '') IS NOT NULL
    AND event_type IN ('LLM_RESPONSE', 'LLM_ERROR')
    AND MIN(
      COALESCE(
        NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)'),
        IF(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NOT NULL, '', NULL)
      )
    ) OVER (PARTITION BY event_id) != MAX(
      COALESCE(
        NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)'),
        IF(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NOT NULL, '', NULL)
      )
    ) OVER (PARTITION BY event_id) AS _latency_models_differ,
    IF(
      NULLIF(event_id, '') IS NOT NULL
      AND MIN(NULLIF(JSON_VALUE(attributes, '$.error_of'), '')) OVER (PARTITION BY event_id)
        = MAX(NULLIF(JSON_VALUE(attributes, '$.error_of'), '')) OVER (PARTITION BY event_id),
      MAX(NULLIF(JSON_VALUE(attributes, '$.error_of'), '')) OVER (PARTITION BY event_id),
      NULL
    ) AS _carried_error_of,
    IF(
      NULLIF(event_id, '') IS NOT NULL
      AND MIN(NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '')) OVER (PARTITION BY event_id)
        = MAX(NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '')) OVER (PARTITION BY event_id),
      MAX(NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '')) OVER (PARTITION BY event_id),
      NULL
    ) AS _carried_fallback_event_id
  FROM normalized_usage_cte
),
event_id_deduped_cte AS (
  SELECT
    timestamp,
    event_id,
    event_type,
    agent,
    session_id,
    IF(
      LOWER(JSON_VALUE(attributes, '$.call_index_inferred')) = 'false'
      AND SAFE_CAST(
        COALESCE(
          NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
          NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
        ) AS INT64
      ) >= 0
      AND NULLIF(invocation_id, '') IS NOT NULL,
      invocation_id,
      COALESCE(_carried_confirmed_invocation_id, invocation_id)
    ) AS invocation_id,
    user_id,
    trace_id,
    span_id,
    parent_span_id,
    content,
    content_parts,
    attributes,
    IF(_latency_models_differ, NULL, _carried_latency_ms) AS latency_ms,
    status,
    error_message,
    is_truncated,
    raw_prompt_token_count,
    raw_uncached_input_token_count,
    raw_cached_content_token_count,
    raw_cache_creation_input_token_count,
    raw_candidates_token_count,
    raw_total_token_count,
    _norm_prompt_token_count,
    _norm_uncached_input_token_count,
    _norm_total_token_count,
    _carried_model,
    _carried_call_index_confirmed,
    _carried_call_index,
    _carried_step_index,
    _carried_execution_id,
    _carried_error_of,
    _carried_fallback_event_id
  FROM event_id_carried_cte
  QUALIFY NULLIF(event_id, '') IS NULL
    OR ROW_NUMBER() OVER (
         PARTITION BY event_id
         ORDER BY
           timestamp ASC,
           IF(event_type = 'LLM_ERROR', 0, 1) ASC,
           IF(_norm_total_token_count IS NOT NULL, 0, 1) ASC,
           _norm_total_token_count DESC NULLS LAST,
           IF(raw_cached_content_token_count IS NOT NULL, 0, 1) ASC,
           raw_cached_content_token_count DESC NULLS LAST,
           raw_candidates_token_count DESC NULLS LAST,
           IF(_norm_prompt_token_count IS NOT NULL, 0, 1) ASC,
           _norm_prompt_token_count DESC NULLS LAST,
           IF(raw_uncached_input_token_count IS NOT NULL, 0, 1) ASC,
           CASE
             WHEN NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)') IS NOT NULL THEN 0
             WHEN NULLIF(JSON_VALUE(attributes, '$.model'), '') IS NOT NULL THEN 1
             ELSE 2
           END ASC,
           IF(latency_ms IS NOT NULL, 0, 1) ASC,
           CASE
             WHEN user_id IS NOT NULL AND user_id != '' AND user_id != '(unknown)' THEN 0
             WHEN user_id IS NOT NULL AND user_id != '' THEN 1
             ELSE 2
           END ASC,
           LENGTH(COALESCE(TO_JSON_STRING(attributes), '')) DESC,
           COALESCE(TO_JSON_STRING(attributes), '') DESC,
           COALESCE(TO_JSON_STRING(content), '') DESC,
           IF(user_id IS NOT NULL, 0, 1) ASC,
           COALESCE(user_id, '') ASC,
           COALESCE(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64), -1) DESC,
           COALESCE(TO_JSON_STRING(latency_ms), '') DESC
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
    is_truncated,
    raw_prompt_token_count,
    raw_uncached_input_token_count,
    raw_cached_content_token_count,
    raw_cache_creation_input_token_count,
    raw_candidates_token_count,
    raw_total_token_count,
    _norm_prompt_token_count,
    _norm_uncached_input_token_count,
    _norm_total_token_count,
    _carried_model,
    _carried_call_index_confirmed,
    _carried_call_index,
    _carried_step_index,
    _carried_execution_id,
    _carried_error_of,
    _carried_fallback_event_id
  FROM event_id_deduped_cte
  QUALIFY event_type IS NULL
    OR event_type != 'TOOL_COMPLETED'
    OR NULLIF(session_id, '') IS NULL
    OR NULLIF(JSON_VALUE(attributes, '$.step_index'), '') IS NULL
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
    raw_prompt_token_count,
    raw_uncached_input_token_count,
    raw_cached_content_token_count,
    raw_cache_creation_input_token_count,
    raw_candidates_token_count,
    raw_total_token_count,
    _norm_prompt_token_count,
    _norm_uncached_input_token_count,
    _norm_total_token_count,
    _carried_model,
    _carried_step_index,
    _carried_error_of,
    _carried_fallback_event_id,
    ROW_NUMBER() OVER (
      PARTITION BY session_id, invocation_id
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
      event_type IN ('LLM_RESPONSE', 'LLM_ERROR')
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
    COALESCE(
      JSON_VALUE(attributes, '$.transcript_pending') = 'true',
      FALSE
    ) AS _is_transcript_pending,
    COALESCE(
      NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)'),
      _carried_model
    ) AS _model,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.execution_id'), ''),
      _carried_execution_id
    ) AS _execution_id,
    CASE
      WHEN COALESCE(
        LOWER(JSON_VALUE(attributes, '$.call_index_inferred')) = 'false',
        FALSE
      )
        AND SAFE_CAST(
          COALESCE(
            NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
            NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
          ) AS INT64
        ) >= 0
      THEN COALESCE(
        NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
        NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
      )
      WHEN COALESCE(_carried_call_index_confirmed, FALSE)
      THEN _carried_call_index
      ELSE COALESCE(
        NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
        NULLIF(JSON_VALUE(attributes, '$._call_index'), ''),
        _carried_call_index
      )
    END AS _call_index,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.step_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._step_index'), ''),
      _carried_step_index
    ) AS _step_index,
    (
      COALESCE(
        LOWER(JSON_VALUE(attributes, '$.call_index_inferred')) = 'false',
        FALSE
      )
      AND SAFE_CAST(
        COALESCE(
          NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
          NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
        ) AS INT64
      ) >= 0
    ) OR COALESCE(_carried_call_index_confirmed, FALSE) AS _call_index_confirmed
  FROM tool_deduped_cte
),
indexed_events_counts_cte AS (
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
    raw_prompt_token_count,
    raw_uncached_input_token_count,
    raw_cached_content_token_count,
    raw_cache_creation_input_token_count,
    raw_candidates_token_count,
    raw_total_token_count,
    _norm_prompt_token_count,
    _norm_uncached_input_token_count,
    _norm_total_token_count,
    _carried_model,
    _carried_step_index,
    _row_seq,
    _is_hook_fallback,
    _is_transcript_llm,
    _is_transcript_pending,
    _model,
    _execution_id,
    _call_index,
    _step_index,
    _call_index_confirmed,
    -- Each LLM row of one kind counts the rows of the other kind at its
    -- step or call that it can pair with. A window with ORDER BY stops at
    -- the last row of its own type: with errors first, a hook `LLM_ERROR`
    -- row counts only transcript `LLM_ERROR` rows, and with replies first, a
    -- transcript `LLM_RESPONSE` row counts only hook `LLM_RESPONSE` rows.
    IF(
      _is_transcript_llm
      AND NULLIF(session_id, '') IS NOT NULL
      AND NULLIF(invocation_id, '') IS NOT NULL
      AND (_call_index IS NULL OR SAFE_CAST(_call_index AS INT64) >= 0)
      AND SAFE_CAST(_step_index AS INT64) >= 0,
      SUM(
        CASE
          WHEN _is_hook_fallback
            AND (_call_index IS NULL OR SAFE_CAST(_call_index AS INT64) >= 0)
            AND SAFE_CAST(_step_index AS INT64) >= 0
          THEN 1
          ELSE 0
        END
      ) OVER (
        PARTITION BY
          session_id,
          invocation_id,
          _step_index
        ORDER BY IF(event_type = 'LLM_RESPONSE', 1, 0) DESC
      ),
      0
    ) AS _hook_step_count,
    IF(
      _is_hook_fallback
      AND NULLIF(session_id, '') IS NOT NULL
      AND NULLIF(invocation_id, '') IS NOT NULL
      AND (_call_index IS NULL OR SAFE_CAST(_call_index AS INT64) >= 0)
      AND SAFE_CAST(_step_index AS INT64) >= 0,
      SUM(
        CASE
          WHEN _is_transcript_llm
            AND (_call_index IS NULL OR SAFE_CAST(_call_index AS INT64) >= 0)
            AND SAFE_CAST(_step_index AS INT64) >= 0
          THEN 1
          ELSE 0
        END
      ) OVER (
        PARTITION BY
          session_id,
          invocation_id,
          _step_index
        ORDER BY IF(event_type = 'LLM_RESPONSE', 1, 0)
      ),
      0
    ) AS _transcript_step_count,
    IF(
      _is_transcript_llm
      AND _call_index_confirmed
      AND NULLIF(session_id, '') IS NOT NULL
      AND NULLIF(invocation_id, '') IS NOT NULL
      AND SAFE_CAST(_call_index AS INT64) >= 0
      AND (_step_index IS NULL OR SAFE_CAST(_step_index AS INT64) >= 0),
      SUM(
        CASE
          WHEN _is_hook_fallback
            AND SAFE_CAST(_call_index AS INT64) >= 0
            AND (_step_index IS NULL OR SAFE_CAST(_step_index AS INT64) >= 0)
          THEN 1
          ELSE 0
        END
      ) OVER (
        PARTITION BY
          session_id,
          invocation_id,
          _call_index
        ORDER BY IF(event_type = 'LLM_RESPONSE', 1, 0) DESC
      ),
      0
    ) AS _hook_call_count,
    IF(
      _is_hook_fallback
      AND NULLIF(session_id, '') IS NOT NULL
      AND NULLIF(invocation_id, '') IS NOT NULL
      AND SAFE_CAST(_call_index AS INT64) >= 0
      AND (_step_index IS NULL OR SAFE_CAST(_step_index AS INT64) >= 0),
      SUM(
        CASE
          WHEN _is_transcript_llm
            AND _call_index_confirmed
            AND SAFE_CAST(_call_index AS INT64) >= 0
            AND (_step_index IS NULL OR SAFE_CAST(_step_index AS INT64) >= 0)
          THEN 1
          ELSE 0
        END
      ) OVER (
        PARTITION BY
          session_id,
          invocation_id,
          _call_index
        ORDER BY IF(event_type = 'LLM_RESPONSE', 1, 0)
      ),
      0
    ) AS _transcript_call_count,
    -- A hook row is in one window with the transcript rows of its session
    -- that name it in `fallback_event_id`. It is linked when exactly one of
    -- them can pair with it and the two do not name different models, nor
    -- different calls by a confirmed `call_index` of the transcript row. That
    -- transcript row is linked too, and takes the model of the hook row. A
    -- hook `LLM_ERROR` row pairs only with a transcript `LLM_ERROR` row.
    MAX(IF(_is_hook_fallback, _model, NULL)) OVER (
      PARTITION BY session_id, IF(_is_hook_fallback, event_id, _carried_fallback_event_id)
    ) AS _named_hook_model,
    COALESCE(
      _is_hook_fallback
      AND NULLIF(session_id, '') IS NOT NULL
      AND NULLIF(event_id, '') IS NOT NULL
      AND IF(
        event_type = 'LLM_RESPONSE',
        COUNTIF(_is_transcript_llm) OVER (
          PARTITION BY session_id, IF(_is_hook_fallback, event_id, _carried_fallback_event_id)
        ) = 1
        AND COALESCE(
          _model = MAX(IF(_is_transcript_llm, _model, NULL)) OVER (
            PARTITION BY session_id, IF(_is_hook_fallback, event_id, _carried_fallback_event_id)
          ),
          TRUE
        )
        AND COALESCE(
          _call_index = MAX(IF(_is_transcript_llm AND _call_index_confirmed, _call_index, NULL)) OVER (
            PARTITION BY session_id, IF(_is_hook_fallback, event_id, _carried_fallback_event_id)
          ),
          TRUE
        ),
        COUNTIF(_is_transcript_llm AND event_type = 'LLM_ERROR') OVER (
          PARTITION BY session_id, IF(_is_hook_fallback, event_id, _carried_fallback_event_id)
        ) = 1
        AND COALESCE(
          _model = MAX(IF(_is_transcript_llm AND event_type = 'LLM_ERROR', _model, NULL)) OVER (
            PARTITION BY session_id, IF(_is_hook_fallback, event_id, _carried_fallback_event_id)
          ),
          TRUE
        )
        AND COALESCE(
          _call_index = MAX(
            IF(_is_transcript_llm AND event_type = 'LLM_ERROR' AND _call_index_confirmed, _call_index, NULL)
          ) OVER (
            PARTITION BY session_id, IF(_is_hook_fallback, event_id, _carried_fallback_event_id)
          ),
          TRUE
        )
      ),
      FALSE
    ) AS _is_linked_hook,
    COALESCE(
      _is_transcript_llm
      AND NULLIF(session_id, '') IS NOT NULL
      AND _carried_fallback_event_id IS NOT NULL
      AND CASE MAX(IF(_is_hook_fallback, event_type, NULL)) OVER (
        PARTITION BY session_id, IF(_is_hook_fallback, event_id, _carried_fallback_event_id)
      )
        WHEN 'LLM_RESPONSE' THEN COUNTIF(_is_transcript_llm) OVER (
          PARTITION BY session_id, IF(_is_hook_fallback, event_id, _carried_fallback_event_id)
        ) = 1
        WHEN 'LLM_ERROR' THEN event_type = 'LLM_ERROR'
          AND COUNTIF(_is_transcript_llm AND event_type = 'LLM_ERROR') OVER (
            PARTITION BY session_id, IF(_is_hook_fallback, event_id, _carried_fallback_event_id)
          ) = 1
        ELSE FALSE
      END
      AND COALESCE(
        _model = MAX(IF(_is_hook_fallback, _model, NULL)) OVER (
          PARTITION BY session_id, IF(_is_hook_fallback, event_id, _carried_fallback_event_id)
        ),
        TRUE
      )
      AND COALESCE(
        NOT _call_index_confirmed
        OR _call_index = MAX(IF(_is_hook_fallback, _call_index, NULL)) OVER (
          PARTITION BY session_id, IF(_is_hook_fallback, event_id, _carried_fallback_event_id)
        ),
        TRUE
      ),
      FALSE
    ) AS _is_linked_transcript
  FROM indexed_events_cte
),
hook_fallback_edges_cte AS (
  SELECT
    h.session_id,
    h.invocation_id,
    h._row_seq AS hook_row_seq,
    t._row_seq AS transcript_row_seq,
    IF(
      SAFE_CAST(h._step_index AS INT64) >= 0
      AND SAFE_CAST(t._step_index AS INT64) >= 0
      AND h._step_index = t._step_index,
      0,
      1
    ) AS step_rank,
    IF(h._execution_id IS NOT NULL AND t._execution_id IS NOT NULL AND h._execution_id = t._execution_id, 0, 1) AS exec_rank,
    IF(h._model IS NOT NULL AND t._model IS NOT NULL AND h._model = t._model, 0, 1) AS model_rank,
    COALESCE(ABS(TIMESTAMP_DIFF(h.timestamp, t.timestamp, MICROSECOND)), 9223372036854775807) AS time_diff_us,
    COUNT(*) OVER (
      PARTITION BY h.session_id, h.invocation_id, h._row_seq
    ) AS h_deg,
    COUNT(*) OVER (
      PARTITION BY t.session_id, t.invocation_id, t._row_seq
    ) AS t_deg
  FROM indexed_events_counts_cte AS h
  JOIN indexed_events_counts_cte AS t
    ON h._is_hook_fallback
    AND t._is_transcript_llm
    AND NULLIF(h.session_id, '') IS NOT NULL
    AND NULLIF(h.invocation_id, '') IS NOT NULL
    AND h.session_id = t.session_id
    AND h.invocation_id = t.invocation_id
    AND (h.event_type = 'LLM_RESPONSE' OR t.event_type = 'LLM_ERROR')
    AND (
      h.timestamp IS NULL
      OR t.timestamp IS NULL
      OR TIMESTAMP_DIFF(h.timestamp, t.timestamp, MICROSECOND) >= 0
      OR (
        h._step_index IS NOT NULL
        AND t._step_index IS NOT NULL
        AND h._step_index = t._step_index
        AND t._hook_step_count = 1
        AND h._transcript_step_count = 1
      )
      OR (
        h._is_transcript_pending
        AND h._step_index IS NULL
        AND h._call_index IS NOT NULL
        AND t._call_index IS NOT NULL
        AND t._call_index_confirmed
        AND h._call_index = t._call_index
        AND t._hook_call_count = 1
        AND h._transcript_call_count = 1
      )
    )
    AND (h._model IS NULL OR t._model IS NULL OR h._model = t._model)
    AND (h._execution_id IS NULL OR t._execution_id IS NULL OR h._execution_id = t._execution_id)
    AND (h._call_index IS NULL OR SAFE_CAST(h._call_index AS INT64) >= 0)
    AND (t._call_index IS NULL OR SAFE_CAST(t._call_index AS INT64) >= 0)
    AND (h._step_index IS NULL OR SAFE_CAST(h._step_index AS INT64) >= 0)
    AND (t._step_index IS NULL OR SAFE_CAST(t._step_index AS INT64) >= 0)
    AND (
      (
        SAFE_CAST(h._step_index AS INT64) >= 0
        AND SAFE_CAST(t._step_index AS INT64) >= 0
        AND h._step_index = t._step_index
        AND (
          NOT t._call_index_confirmed
          OR h._call_index IS NULL
          OR t._call_index IS NULL
          OR h._call_index = t._call_index
        )
      )
      OR (
        t._call_index_confirmed
        AND SAFE_CAST(h._call_index AS INT64) >= 0
        AND SAFE_CAST(t._call_index AS INT64) >= 0
        AND h._call_index = t._call_index
        AND (
          h._step_index IS NULL
          OR t._step_index IS NULL
          OR h._step_index = t._step_index
        )
      )
    )
  WHERE NOT h._is_linked_hook
    AND NOT t._is_linked_transcript
),
hook_fallback_pass1_ranked_cte AS (
  SELECT
    session_id,
    invocation_id,
    hook_row_seq,
    transcript_row_seq,
    ROW_NUMBER() OVER (
      PARTITION BY session_id, invocation_id, hook_row_seq
      ORDER BY
        IF(h_deg = 1 OR t_deg = 1, 0, 1) ASC,
        step_rank ASC,
        exec_rank ASC,
        model_rank ASC,
        time_diff_us ASC,
        transcript_row_seq ASC
    ) AS p1_h_rn,
    ROW_NUMBER() OVER (
      PARTITION BY session_id, invocation_id, transcript_row_seq
      ORDER BY
        IF(h_deg = 1 OR t_deg = 1, 0, 1) ASC,
        step_rank ASC,
        exec_rank ASC,
        model_rank ASC,
        time_diff_us ASC,
        hook_row_seq ASC
    ) AS p1_t_rn
  FROM hook_fallback_edges_cte
  WHERE h_deg = 1 OR t_deg = 1 OR step_rank = 0 OR exec_rank = 0 OR model_rank = 0
),
hook_fallback_pass1_matched_cte AS (
  SELECT
    session_id,
    invocation_id,
    hook_row_seq,
    transcript_row_seq
  FROM hook_fallback_pass1_ranked_cte
  WHERE p1_h_rn = 1 AND p1_t_rn = 1
),
hook_fallback_pass2_unmatched_cte AS (
  SELECT
    e.session_id,
    e.invocation_id,
    e.hook_row_seq,
    e.transcript_row_seq,
    e.step_rank,
    e.exec_rank,
    e.model_rank,
    e.time_diff_us,
    COUNT(*) OVER (
      PARTITION BY e.session_id, e.invocation_id, e.hook_row_seq
    ) AS p2_h_deg,
    COUNT(*) OVER (
      PARTITION BY e.session_id, e.invocation_id, e.transcript_row_seq
    ) AS p2_t_deg
  FROM hook_fallback_edges_cte AS e
  LEFT JOIN hook_fallback_pass1_matched_cte AS mh
    ON e.session_id = mh.session_id
    AND e.invocation_id = mh.invocation_id
    AND e.hook_row_seq = mh.hook_row_seq
  LEFT JOIN hook_fallback_pass1_matched_cte AS mt
    ON e.session_id = mt.session_id
    AND e.invocation_id = mt.invocation_id
    AND e.transcript_row_seq = mt.transcript_row_seq
  WHERE mh.hook_row_seq IS NULL
    AND mt.transcript_row_seq IS NULL
),
hook_fallback_pass2_ranked_cte AS (
  SELECT
    e.session_id,
    e.invocation_id,
    e.hook_row_seq,
    e.transcript_row_seq,
    e.step_rank,
    e.exec_rank,
    e.model_rank,
    e.time_diff_us,
    ROW_NUMBER() OVER (
      PARTITION BY e.session_id, e.invocation_id, e.hook_row_seq
      ORDER BY
        IF(e.p2_h_deg = 1 OR e.p2_t_deg = 1, 0, 1) ASC,
        e.time_diff_us ASC,
        e.step_rank ASC,
        e.exec_rank ASC,
        e.model_rank ASC,
        e.transcript_row_seq ASC
    ) AS h_cand_rn,
    ROW_NUMBER() OVER (
      PARTITION BY e.session_id, e.invocation_id, e.transcript_row_seq
      ORDER BY
        IF(e.p2_h_deg = 1 OR e.p2_t_deg = 1, 0, 1) ASC,
        e.time_diff_us ASC,
        e.step_rank ASC,
        e.exec_rank ASC,
        e.model_rank ASC,
        e.hook_row_seq ASC
    ) AS t_cand_rn
  FROM hook_fallback_pass2_unmatched_cte AS e
),
hook_fallback_pass2_candidates_cte AS (
  SELECT
    session_id,
    invocation_id,
    hook_row_seq,
    transcript_row_seq,
    step_rank,
    exec_rank,
    model_rank,
    time_diff_us,
    h_cand_rn,
    t_cand_rn
  FROM hook_fallback_pass2_ranked_cte
  WHERE h_cand_rn = t_cand_rn
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY session_id, invocation_id, hook_row_seq
    ORDER BY
      h_cand_rn ASC,
      time_diff_us ASC,
      step_rank ASC,
      exec_rank ASC,
      model_rank ASC,
      transcript_row_seq ASC
  ) = 1
),
hook_fallback_pass2_matched_cte AS (
  SELECT
    session_id,
    invocation_id,
    hook_row_seq,
    transcript_row_seq
  FROM hook_fallback_pass2_candidates_cte
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY session_id, invocation_id, transcript_row_seq
    ORDER BY
      t_cand_rn ASC,
      time_diff_us ASC,
      step_rank ASC,
      exec_rank ASC,
      model_rank ASC,
      hook_row_seq ASC
  ) = 1
),
matched_hook_fallbacks_cte AS (
  SELECT
    session_id,
    invocation_id,
    hook_row_seq,
    transcript_row_seq
  FROM hook_fallback_pass1_matched_cte
  UNION ALL
  SELECT
    session_id,
    invocation_id,
    hook_row_seq,
    transcript_row_seq
  FROM hook_fallback_pass2_matched_cte
),
matched_transcript_models_cte AS (
  SELECT
    m.session_id,
    m.invocation_id,
    m.transcript_row_seq,
    IF(
      COUNT(DISTINCT COALESCE(h_cand._model, '__NULL__')) = 1
      AND MIN(COALESCE(h_cand._model, '__NULL__')) = MIN(h_win._model),
      MIN(h_win._model),
      NULL
    ) AS matched_hook_model
  FROM matched_hook_fallbacks_cte AS m
  JOIN indexed_events_cte AS h_win
    ON m.session_id = h_win.session_id
    AND m.invocation_id = h_win.invocation_id
    AND m.hook_row_seq = h_win._row_seq
  JOIN hook_fallback_edges_cte AS e
    ON m.session_id = e.session_id
    AND m.invocation_id = e.invocation_id
    AND m.transcript_row_seq = e.transcript_row_seq
  LEFT JOIN matched_hook_fallbacks_cte AS mh_other
    ON e.session_id = mh_other.session_id
    AND e.invocation_id = mh_other.invocation_id
    AND e.hook_row_seq = mh_other.hook_row_seq
  JOIN indexed_events_cte AS h_cand
    ON e.session_id = h_cand.session_id
    AND e.invocation_id = h_cand.invocation_id
    AND e.hook_row_seq = h_cand._row_seq
  WHERE h_win._model IS NOT NULL
    AND (
      mh_other.transcript_row_seq IS NULL
      OR mh_other.transcript_row_seq = m.transcript_row_seq
    )
  GROUP BY m.session_id, m.invocation_id, m.transcript_row_seq
),
error_of_drops_cte AS (
  SELECT
    session_id,
    event_id
  FROM (
    SELECT
      session_id,
      event_id,
      event_type,
      attributes,
      _carried_error_of,
      -- A message row is in one window with the row that it names in
      -- `error_of`.
      COUNTIF(
        event_type = 'LLM_ERROR'
        AND JSON_VALUE(attributes, '$.step_type') = 'PLANNER_RESPONSE'
      ) OVER (
        PARTITION BY
          session_id,
          IF(JSON_VALUE(attributes, '$.step_type') = 'ERROR_MESSAGE', _carried_error_of, event_id)
      ) AS echoes,
      COUNTIF(
        event_type = 'LLM_ERROR'
        AND JSON_VALUE(attributes, '$.step_type') = 'ERROR_MESSAGE'
      ) OVER (
        PARTITION BY
          session_id,
          IF(JSON_VALUE(attributes, '$.step_type') = 'ERROR_MESSAGE', _carried_error_of, event_id)
      ) AS echo_messages
    FROM indexed_events_cte
  ) AS error_of_rows
  WHERE event_type = 'LLM_ERROR'
    AND JSON_VALUE(attributes, '$.step_type') = 'ERROR_MESSAGE'
    AND NULLIF(event_id, '') IS NOT NULL
    AND NULLIF(session_id, '') IS NOT NULL
    AND _carried_error_of IS NOT NULL
    AND echoes > 0
    AND echo_messages = 1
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
    e.raw_prompt_token_count,
    e.raw_uncached_input_token_count,
    e.raw_cached_content_token_count,
    e.raw_cache_creation_input_token_count,
    e.raw_candidates_token_count,
    e.raw_total_token_count,
    e._norm_prompt_token_count,
    e._norm_uncached_input_token_count,
    e._norm_total_token_count,
    e._carried_model,
    e._carried_step_index,
    e._is_hook_fallback,
    COALESCE(
      tm.matched_hook_model,
      IF(e._is_linked_transcript, e._named_hook_model, NULL)
    ) AS _matched_hook_model
  FROM indexed_events_counts_cte AS e
  LEFT JOIN matched_hook_fallbacks_cte AS m
    ON e.session_id = m.session_id
    AND e.invocation_id = m.invocation_id
    AND e._row_seq = m.hook_row_seq
  LEFT JOIN matched_transcript_models_cte AS tm
    ON e.session_id = tm.session_id
    AND e.invocation_id = tm.invocation_id
    AND e._row_seq = tm.transcript_row_seq
  LEFT JOIN error_of_drops_cte AS d
    ON e.session_id = d.session_id
    AND e.event_id = d.event_id
  WHERE m.hook_row_seq IS NULL
    AND d.event_id IS NULL
    AND NOT e._is_linked_hook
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
  COALESCE(
    NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)'),
    _carried_model,
    _matched_hook_model,
    JSON_VALUE(attributes, '$.model')
  ) AS model,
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
  SAFE_CAST(
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.step_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._step_index'), ''),
      _carried_step_index
    ) AS INT64
  ) AS step_index,
  _norm_prompt_token_count AS prompt_token_count,
  _norm_uncached_input_token_count AS uncached_input_token_count,
  raw_cached_content_token_count AS cached_content_token_count,
  raw_cache_creation_input_token_count AS cache_creation_input_token_count,
  raw_candidates_token_count AS candidates_token_count,
  _norm_total_token_count AS total_token_count,
  SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) AS total_latency_ms,
  JSON_VALUE(attributes, '$.privacy_mode') AS privacy_mode,
  JSON_VALUE(attributes, '$.writer.version') AS plugin_version,
  _is_hook_fallback AS is_hook_fallback
FROM canonical_events_cte;
