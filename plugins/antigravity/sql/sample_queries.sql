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
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC, IF(event_type = 'LLM_ERROR', 0, 1) ASC) = 1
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
-- Copies of a row are deduplicated across `LLM_RESPONSE` and `LLM_ERROR` before
-- errors are left out, and an error wins a same-timestamp tie, so a call that one
-- copy shows as failed is not counted. `v_antigravity_daily_usage_by_model` also
-- counts the tokens of failed calls.
WITH llm_responses_cte AS (
  SELECT
    agent AS project_name,
    session_id,
    event_type,
    JSON_VALUE(attributes, '$.model') AS model_name,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.prompt_token_count') AS INT64) AS prompt_tokens,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.cached_content_token_count') AS INT64) AS cached_tokens,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.candidates_token_count') AS INT64) AS output_tokens,
    SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.total_token_count') AS INT64) AS total_tokens
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE event_type IN ('LLM_RESPONSE', 'LLM_ERROR')
    AND timestamp BETWEEN @start AND @end
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC, IF(event_type = 'LLM_ERROR', 0, 1) ASC) = 1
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
WHERE event_type = 'LLM_RESPONSE'
GROUP BY agy_project, model
ORDER BY sum_total_tokens DESC;

-- 3. Model response latency percentiles (p50 / p95) by Antigravity project and model.
-- `latency_ms.total_ms` is the time from a call's `PreInvocation` hook to its
-- `PostInvocation` hook. Only the row of a reply's transcript step has it, so the
-- percentiles, which skip rows without a time, weigh each timed call once. A row
-- from `import` has only the time that its step gives, and loses it when a copy of
-- the row was not written by `import`, even a copy without a time.
-- `requests` counts `LLM_RESPONSE` rows and `timed_requests` the ones with a time.
-- The time of a failed call is in its `LLM_ERROR` row, which neither counts.
-- Only replies that ask for no tools, typically a turn's last, can have a time from
-- the hooks, and a reply that was cut short (`[TRUNCATED]` or `truncated_fields`)
-- has none. Long replies are cut short more often, so the percentiles can lean
-- toward shorter ones.
-- Copies of a row are deduplicated across `LLM_RESPONSE` and `LLM_ERROR` first, and
-- an error wins a same-timestamp tie. A hook row without a time is then left out
-- when exactly one transcript row of its session names it in
-- `attributes.fallback_event_id` (read from every copy) and the two name no
-- different models, nor different calls when the transcript row's `call_index` is
-- confirmed. Of the other rows, a hook row without a time is left out when
-- exactly one transcript row of its turn can replace it and it can replace no
-- other: the two share a valid `step_index`, or the hook row has none and they share
-- a confirmed `call_index`. A transcript `LLM_RESPONSE` row never replaces a hook
-- `LLM_ERROR` row, by name or by index, and is not counted against it: a failed
-- attempt and the reply of its retry are two calls. A transcript `LLM_ERROR` row
-- replaces a hook row of either type, as in the view. Other pairs stay two rows (use
-- `v_antigravity_events_dedup` to collapse them), and nothing is left out in a
-- session where copies of a row disagree. Only rows between @start and @end are
-- read, so for a session that crosses either bound, the hook rows left out here can
-- differ from the view's. A time is left out when copies of its row name different
-- models, or the timed one names none while another does, and so is the time to
-- its first token. A row without a model takes one only from a copy with its
-- `event_id`, while `v_antigravity_events_dedup` also gives a step the model of its
-- hook row.
WITH latency_llm_rows_cte AS (
  SELECT
    agent,
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    attributes,
    IF(
      NULLIF(event_id, '') IS NOT NULL
      AND COALESCE(JSON_VALUE(attributes, '$.writer.mode'), '') = 'import'
      AND COUNTIF(COALESCE(JSON_VALUE(attributes, '$.writer.mode'), '') != 'import')
        OVER (PARTITION BY event_id) > 0,
      NULL,
      latency_ms
    ) AS latency_ms
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE event_type IN ('LLM_RESPONSE', 'LLM_ERROR')
    AND timestamp BETWEEN @start AND @end
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
),
latency_llm_copies_cte AS (
  SELECT
    agent AS project_name,
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    attributes,
    latency_ms,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.step_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._step_index'), '')
    ) AS step_ref,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
    ) AS call_ref,
    IF(
      LOWER(JSON_VALUE(attributes, '$.call_index_inferred')) = 'false'
      AND SAFE_CAST(
        COALESCE(
          NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
          NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
        ) AS INT64
      ) >= 0,
      1,
      0
    ) AS call_confirmed,
    NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)') AS model_ref,
    NULLIF(JSON_VALUE(attributes, '$.execution_id'), '') AS execution_ref,
    NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') AS link_ref,
    IF(
      COALESCE(JSON_VALUE(attributes, '$.source'), '') = 'hook'
      AND JSON_VALUE(attributes, '$.step_type') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.prompt_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.uncached_input_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.cached_content_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.cache_creation_input_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.candidates_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.total_token_count') IS NULL,
      1,
      0
    ) AS is_hook_row,
    IF(
      COALESCE(JSON_VALUE(attributes, '$.source'), '') != 'hook'
      OR JSON_VALUE(attributes, '$.step_type') IS NOT NULL,
      1,
      0
    ) AS is_step_row,
    IF(JSON_VALUE(attributes, '$.transcript_pending') = 'true', 1, 0) AS is_pending,
    IF(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NOT NULL, 1, 0) AS is_timed
  FROM latency_llm_rows_cte
),
latency_llm_windows_cte AS (
  SELECT
    project_name,
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    step_ref,
    call_ref,
    is_hook_row,
    is_step_row,
    is_pending,
    is_timed,
    IF(NULLIF(event_id, '') IS NULL, model_ref, MAX(model_ref) OVER (PARTITION BY event_id)) AS event_model,
    IF(
      NULLIF(event_id, '') IS NULL,
      execution_ref,
      MAX(execution_ref) OVER (PARTITION BY event_id)
    ) AS event_execution,
    IF(
      NULLIF(event_id, '') IS NULL,
      call_confirmed,
      MAX(call_confirmed) OVER (PARTITION BY event_id)
    ) AS event_call_confirmed,
    IF(NULLIF(event_id, '') IS NULL, is_timed, MAX(is_timed) OVER (PARTITION BY event_id)) AS event_timed,
    IF(
      NULLIF(event_id, '') IS NOT NULL
      AND MIN(link_ref) OVER (PARTITION BY event_id) = MAX(link_ref) OVER (PARTITION BY event_id),
      MAX(link_ref) OVER (PARTITION BY event_id),
      NULL
    ) AS event_link,
    IF(
      NULLIF(event_id, '') IS NULL
      OR (
        MIN(COALESCE(session_id, '')) OVER (PARTITION BY event_id)
          = MAX(COALESCE(session_id, '')) OVER (PARTITION BY event_id)
        AND MIN(COALESCE(invocation_id, '')) OVER (PARTITION BY event_id)
          = MAX(COALESCE(invocation_id, '')) OVER (PARTITION BY event_id)
        AND MIN(COALESCE(step_ref, '')) OVER (PARTITION BY event_id)
          = MAX(COALESCE(step_ref, '')) OVER (PARTITION BY event_id)
        AND MIN(COALESCE(call_ref, '')) OVER (PARTITION BY event_id)
          = MAX(COALESCE(call_ref, '')) OVER (PARTITION BY event_id)
        AND MIN(is_hook_row * 4 + is_step_row * 2 + is_pending) OVER (PARTITION BY event_id)
          = MAX(is_hook_row * 4 + is_step_row * 2 + is_pending) OVER (PARTITION BY event_id)
        AND COALESCE(
          MIN(model_ref) OVER (PARTITION BY event_id) = MAX(model_ref) OVER (PARTITION BY event_id),
          TRUE
        )
        AND COALESCE(
          MIN(execution_ref) OVER (PARTITION BY event_id)
            = MAX(execution_ref) OVER (PARTITION BY event_id),
          TRUE
        )
      ),
      1,
      0
    ) AS copies_agree,
    IF(
      NULLIF(event_id, '') IS NOT NULL AND model_ref IS NULL,
      COALESCE(
        FIRST_VALUE(model_ref) OVER (
          PARTITION BY event_id
          ORDER BY IF(model_ref IS NOT NULL, 0, 1) ASC, timestamp ASC
        ),
        JSON_VALUE(attributes, '$.model')
      ),
      JSON_VALUE(attributes, '$.model')
    ) AS model_name,
    IF(
      NULLIF(event_id, '') IS NOT NULL
      AND MIN(COALESCE(model_ref, IF(is_timed = 1, '', NULL))) OVER (PARTITION BY event_id)
        != MAX(COALESCE(model_ref, IF(is_timed = 1, '', NULL))) OVER (PARTITION BY event_id),
      NULL,
      latency_ms
    ) AS call_latency
  FROM latency_llm_copies_cte
),
latency_llm_deduped_cte AS (
  SELECT
    project_name,
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    step_ref,
    call_ref,
    is_hook_row,
    is_step_row,
    is_pending,
    event_model,
    event_execution,
    event_call_confirmed,
    event_timed,
    event_link,
    model_name,
    SAFE_CAST(JSON_VALUE(call_latency, '$.total_ms') AS INT64) AS elapsed_ms,
    SAFE_CAST(JSON_VALUE(call_latency, '$.time_to_first_token_ms') AS INT64) AS ttft_ms,
    MIN(copies_agree) OVER (PARTITION BY session_id) AS session_copies_agree,
    IF(event_type = 'LLM_RESPONSE', 1, 0) AS is_reply
  FROM latency_llm_windows_cte
  QUALIFY NULLIF(event_id, '') IS NULL
    OR ROW_NUMBER() OVER (
      PARTITION BY event_id
      ORDER BY
        timestamp ASC,
        IF(event_type = 'LLM_ERROR', 0, 1) ASC,
        IF(is_timed = 1, 0, 1) ASC
    ) = 1
),
latency_llm_degrees_cte AS (
  SELECT
    project_name,
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    step_ref,
    call_ref,
    is_hook_row,
    is_step_row,
    is_pending,
    event_model,
    event_execution,
    event_call_confirmed,
    event_timed,
    event_link,
    model_name,
    elapsed_ms,
    ttft_ms,
    session_copies_agree,
    -- A hook row counts the step rows that it can pair with, and a step row
    -- the hook rows. A window with ORDER BY stops at the last row of its own
    -- type: with errors first, a hook `LLM_ERROR` row counts only
    -- `LLM_ERROR` step rows, and with replies first, a step `LLM_RESPONSE`
    -- row counts only `LLM_RESPONSE` hook rows.
    CASE
      WHEN is_hook_row = 0 THEN 0
      WHEN SAFE_CAST(step_ref AS INT64) >= 0
        THEN SUM(is_step_row) OVER (PARTITION BY session_id, invocation_id, step_ref ORDER BY is_reply)
          + IF(
            SAFE_CAST(call_ref AS INT64) >= 0,
            SUM(IF(is_step_row = 1 AND step_ref IS NULL AND event_call_confirmed = 1, 1, 0))
              OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply),
            0
          )
      WHEN step_ref IS NULL AND SAFE_CAST(call_ref AS INT64) >= 0
        THEN SUM(IF(is_step_row = 1 AND event_call_confirmed = 1, 1, 0))
          OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply)
      ELSE 0
    END AS step_candidates,
    CASE
      WHEN is_step_row = 0 THEN 0
      WHEN SAFE_CAST(step_ref AS INT64) >= 0
        THEN SUM(is_hook_row) OVER (PARTITION BY session_id, invocation_id, step_ref ORDER BY is_reply DESC)
          + IF(
            event_call_confirmed = 1 AND SAFE_CAST(call_ref AS INT64) >= 0,
            SUM(IF(is_hook_row = 1 AND step_ref IS NULL, 1, 0))
              OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply DESC),
            0
          )
      WHEN step_ref IS NULL AND event_call_confirmed = 1 AND SAFE_CAST(call_ref AS INT64) >= 0
        THEN SUM(is_hook_row) OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply DESC)
      ELSE 0
    END AS hook_candidates,
    SUM(
      IF(
        is_hook_row = 1
        AND SAFE_CAST(call_ref AS INT64) >= 0
        AND (step_ref IS NULL OR SAFE_CAST(step_ref AS INT64) >= 0),
        1,
        0
      )
    ) OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply DESC) AS hook_call_rows,
    SUM(
      IF(
        is_step_row = 1
        AND event_call_confirmed = 1
        AND SAFE_CAST(call_ref AS INT64) >= 0
        AND (step_ref IS NULL OR SAFE_CAST(step_ref AS INT64) >= 0),
        1,
        0
      )
    ) OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply) AS step_call_rows,
    -- A hook row is in one window with the step rows of its session that
    -- name it in `fallback_event_id`. It is linked when exactly one of them
    -- can pair with it and the two do not name different models, nor
    -- different calls by a confirmed `call_index` of the step row. That step
    -- row is linked too.
    IF(
      is_hook_row = 1
      AND NULLIF(session_id, '') IS NOT NULL
      AND NULLIF(event_id, '') IS NOT NULL
      AND IF(
        event_type = 'LLM_RESPONSE',
        SUM(is_step_row) OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)) = 1
        AND COALESCE(
          event_model = MAX(IF(is_step_row = 1, event_model, NULL))
            OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
          TRUE
        )
        AND COALESCE(
          call_ref = MAX(IF(is_step_row = 1 AND event_call_confirmed = 1, call_ref, NULL))
            OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
          TRUE
        ),
        SUM(IF(is_step_row = 1 AND event_type = 'LLM_ERROR', 1, 0))
          OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)) = 1
        AND COALESCE(
          event_model = MAX(IF(is_step_row = 1 AND event_type = 'LLM_ERROR', event_model, NULL))
            OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
          TRUE
        )
        AND COALESCE(
          call_ref = MAX(
            IF(is_step_row = 1 AND event_type = 'LLM_ERROR' AND event_call_confirmed = 1, call_ref, NULL)
          ) OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
          TRUE
        )
      ),
      1,
      0
    ) AS is_linked_hook,
    IF(
      is_step_row = 1
      AND NULLIF(session_id, '') IS NOT NULL
      AND event_link IS NOT NULL
      AND CASE MAX(IF(is_hook_row = 1, event_type, NULL))
        OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link))
        WHEN 'LLM_RESPONSE'
          THEN SUM(is_step_row) OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)) = 1
        WHEN 'LLM_ERROR'
          THEN event_type = 'LLM_ERROR'
            AND SUM(IF(is_step_row = 1 AND event_type = 'LLM_ERROR', 1, 0))
              OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)) = 1
        ELSE FALSE
      END
      AND COALESCE(
        event_model = MAX(IF(is_hook_row = 1, event_model, NULL))
          OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
        TRUE
      )
      AND COALESCE(
        event_call_confirmed = 0
        OR call_ref = MAX(IF(is_hook_row = 1, call_ref, NULL))
          OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
        TRUE
      ),
      1,
      0
    ) AS is_linked_step
  FROM latency_llm_deduped_cte
),
latency_superseded_hook_cte AS (
  SELECT
    hook_row.event_id AS superseded_event_id
  FROM latency_llm_degrees_cte AS hook_row
  JOIN latency_llm_degrees_cte AS step_row
    ON hook_row.is_hook_row = 1
    AND step_row.is_step_row = 1
    AND NULLIF(hook_row.event_id, '') IS NOT NULL
    AND hook_row.event_timed = 0
    AND hook_row.session_copies_agree = 1
    AND hook_row.step_candidates = 1
    AND step_row.hook_candidates = 1
    AND NULLIF(hook_row.session_id, '') IS NOT NULL
    AND NULLIF(hook_row.invocation_id, '') IS NOT NULL
    AND hook_row.session_id = step_row.session_id
    AND hook_row.invocation_id = step_row.invocation_id
    AND (hook_row.event_type = 'LLM_RESPONSE' OR step_row.event_type = 'LLM_ERROR')
    AND (
      hook_row.event_model IS NULL
      OR step_row.event_model IS NULL
      OR hook_row.event_model = step_row.event_model
    )
    AND (
      hook_row.event_execution IS NULL
      OR step_row.event_execution IS NULL
      OR hook_row.event_execution = step_row.event_execution
    )
    AND (hook_row.call_ref IS NULL OR SAFE_CAST(hook_row.call_ref AS INT64) >= 0)
    AND (step_row.call_ref IS NULL OR SAFE_CAST(step_row.call_ref AS INT64) >= 0)
    AND (step_row.step_ref IS NULL OR SAFE_CAST(step_row.step_ref AS INT64) >= 0)
    AND (
      (
        SAFE_CAST(hook_row.step_ref AS INT64) >= 0
        AND hook_row.step_ref = step_row.step_ref
        AND (
          step_row.event_call_confirmed = 0
          OR hook_row.call_ref IS NULL
          OR step_row.call_ref IS NULL
          OR hook_row.call_ref = step_row.call_ref
        )
      )
      OR (
        hook_row.step_ref IS NULL
        AND step_row.event_call_confirmed = 1
        AND SAFE_CAST(hook_row.call_ref AS INT64) >= 0
        AND hook_row.call_ref = step_row.call_ref
        AND (
          hook_row.timestamp IS NULL
          OR step_row.timestamp IS NULL
          OR TIMESTAMP_DIFF(hook_row.timestamp, step_row.timestamp, MICROSECOND) >= 0
          OR (
            hook_row.is_pending = 1
            AND step_row.hook_call_rows = 1
            AND hook_row.step_call_rows = 1
          )
        )
      )
    )
  WHERE hook_row.is_linked_hook = 0
    AND step_row.is_linked_step = 0
  UNION ALL
  SELECT
    hook_row.event_id AS superseded_event_id
  FROM latency_llm_degrees_cte AS hook_row
  WHERE hook_row.is_linked_hook = 1
    AND hook_row.event_timed = 0
    AND hook_row.session_copies_agree = 1
),
llm_latency_cte AS (
  SELECT
    project_name,
    model_name,
    elapsed_ms,
    ttft_ms
  FROM latency_llm_degrees_cte
  LEFT JOIN latency_superseded_hook_cte
    ON latency_llm_degrees_cte.event_id = latency_superseded_hook_cte.superseded_event_id
  WHERE event_type = 'LLM_RESPONSE'
    AND latency_superseded_hook_cte.superseded_event_id IS NULL
)
SELECT
  project_name AS agy_project,
  model_name AS model,
  COUNT(*) AS requests,
  COUNT(elapsed_ms) AS timed_requests,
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
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC, IF(event_type = 'LLM_ERROR', 0, 1) ASC) = 1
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
-- A hook row is left out when a transcript row names or replaces it, as in Query
-- 3, so a call that has both rows counts once in `llm_calls` and `error_rows`. An
-- error message row whose `attributes.error_of` names the step that repeated its
-- error is left out too, as in `v_antigravity_events_dedup`, so that failure
-- counts once in `error_rows`.
WITH turn_copies_cte AS (
  SELECT
    agent,
    event_id,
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
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
),
turn_event_id_deduped_cte AS (
  SELECT
    agent,
    event_id,
    session_id,
    invocation_id,
    trace_id,
    timestamp,
    event_type,
    content,
    attributes,
    latency_ms,
    status,
    IF(
      NULLIF(event_id, '') IS NOT NULL
      AND MIN(NULLIF(JSON_VALUE(attributes, '$.error_of'), '')) OVER (PARTITION BY event_id)
        = MAX(NULLIF(JSON_VALUE(attributes, '$.error_of'), '')) OVER (PARTITION BY event_id),
      MAX(NULLIF(JSON_VALUE(attributes, '$.error_of'), '')) OVER (PARTITION BY event_id),
      NULL
    ) AS error_of
  FROM turn_copies_cte
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (
      PARTITION BY event_id
      ORDER BY IF(invocation_id IS NOT NULL, 0, 1) ASC, timestamp ASC, IF(event_type = 'LLM_ERROR', 0, 1) ASC
    ) = 1
),
turn_llm_copies_cte AS (
  SELECT
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    attributes,
    latency_ms,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.step_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._step_index'), '')
    ) AS step_ref,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
    ) AS call_ref,
    IF(
      LOWER(JSON_VALUE(attributes, '$.call_index_inferred')) = 'false'
      AND SAFE_CAST(
        COALESCE(
          NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
          NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
        ) AS INT64
      ) >= 0,
      1,
      0
    ) AS call_confirmed,
    NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)') AS model_ref,
    NULLIF(JSON_VALUE(attributes, '$.execution_id'), '') AS execution_ref,
    NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') AS link_ref,
    IF(
      COALESCE(JSON_VALUE(attributes, '$.source'), '') = 'hook'
      AND JSON_VALUE(attributes, '$.step_type') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.prompt_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.uncached_input_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.cached_content_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.cache_creation_input_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.candidates_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.total_token_count') IS NULL,
      1,
      0
    ) AS is_hook_row,
    IF(
      COALESCE(JSON_VALUE(attributes, '$.source'), '') != 'hook'
      OR JSON_VALUE(attributes, '$.step_type') IS NOT NULL,
      1,
      0
    ) AS is_step_row,
    IF(JSON_VALUE(attributes, '$.transcript_pending') = 'true', 1, 0) AS is_pending,
    IF(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NOT NULL, 1, 0) AS is_timed
  FROM turn_copies_cte
  WHERE event_type IN ('LLM_RESPONSE', 'LLM_ERROR')
),
turn_llm_windows_cte AS (
  SELECT
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    step_ref,
    call_ref,
    is_hook_row,
    is_step_row,
    is_pending,
    is_timed,
    IF(NULLIF(event_id, '') IS NULL, model_ref, MAX(model_ref) OVER (PARTITION BY event_id)) AS event_model,
    IF(
      NULLIF(event_id, '') IS NULL,
      execution_ref,
      MAX(execution_ref) OVER (PARTITION BY event_id)
    ) AS event_execution,
    IF(
      NULLIF(event_id, '') IS NULL,
      call_confirmed,
      MAX(call_confirmed) OVER (PARTITION BY event_id)
    ) AS event_call_confirmed,
    IF(NULLIF(event_id, '') IS NULL, is_timed, MAX(is_timed) OVER (PARTITION BY event_id)) AS event_timed,
    IF(
      NULLIF(event_id, '') IS NOT NULL
      AND MIN(link_ref) OVER (PARTITION BY event_id) = MAX(link_ref) OVER (PARTITION BY event_id),
      MAX(link_ref) OVER (PARTITION BY event_id),
      NULL
    ) AS event_link,
    IF(
      NULLIF(event_id, '') IS NULL
      OR (
        MIN(COALESCE(session_id, '')) OVER (PARTITION BY event_id)
          = MAX(COALESCE(session_id, '')) OVER (PARTITION BY event_id)
        AND MIN(COALESCE(invocation_id, '')) OVER (PARTITION BY event_id)
          = MAX(COALESCE(invocation_id, '')) OVER (PARTITION BY event_id)
        AND MIN(COALESCE(step_ref, '')) OVER (PARTITION BY event_id)
          = MAX(COALESCE(step_ref, '')) OVER (PARTITION BY event_id)
        AND MIN(COALESCE(call_ref, '')) OVER (PARTITION BY event_id)
          = MAX(COALESCE(call_ref, '')) OVER (PARTITION BY event_id)
        AND MIN(is_hook_row * 4 + is_step_row * 2 + is_pending) OVER (PARTITION BY event_id)
          = MAX(is_hook_row * 4 + is_step_row * 2 + is_pending) OVER (PARTITION BY event_id)
        AND COALESCE(
          MIN(model_ref) OVER (PARTITION BY event_id) = MAX(model_ref) OVER (PARTITION BY event_id),
          TRUE
        )
        AND COALESCE(
          MIN(execution_ref) OVER (PARTITION BY event_id)
            = MAX(execution_ref) OVER (PARTITION BY event_id),
          TRUE
        )
      ),
      1,
      0
    ) AS copies_agree
  FROM turn_llm_copies_cte
),
turn_llm_deduped_cte AS (
  SELECT
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    step_ref,
    call_ref,
    is_hook_row,
    is_step_row,
    is_pending,
    event_model,
    event_execution,
    event_call_confirmed,
    event_timed,
    event_link,
    MIN(copies_agree) OVER (PARTITION BY session_id) AS session_copies_agree,
    IF(event_type = 'LLM_RESPONSE', 1, 0) AS is_reply
  FROM turn_llm_windows_cte
  QUALIFY NULLIF(event_id, '') IS NULL
    OR ROW_NUMBER() OVER (
      PARTITION BY event_id
      ORDER BY
        timestamp ASC,
        IF(event_type = 'LLM_ERROR', 0, 1) ASC,
        IF(is_timed = 1, 0, 1) ASC
    ) = 1
),
turn_llm_degrees_cte AS (
  SELECT
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    step_ref,
    call_ref,
    is_hook_row,
    is_step_row,
    is_pending,
    event_model,
    event_execution,
    event_call_confirmed,
    event_timed,
    event_link,
    session_copies_agree,
    -- A hook row counts the step rows that it can pair with, and a step row
    -- the hook rows. A window with ORDER BY stops at the last row of its own
    -- type: with errors first, a hook `LLM_ERROR` row counts only
    -- `LLM_ERROR` step rows, and with replies first, a step `LLM_RESPONSE`
    -- row counts only `LLM_RESPONSE` hook rows.
    CASE
      WHEN is_hook_row = 0 THEN 0
      WHEN SAFE_CAST(step_ref AS INT64) >= 0
        THEN SUM(is_step_row) OVER (PARTITION BY session_id, invocation_id, step_ref ORDER BY is_reply)
          + IF(
            SAFE_CAST(call_ref AS INT64) >= 0,
            SUM(IF(is_step_row = 1 AND step_ref IS NULL AND event_call_confirmed = 1, 1, 0))
              OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply),
            0
          )
      WHEN step_ref IS NULL AND SAFE_CAST(call_ref AS INT64) >= 0
        THEN SUM(IF(is_step_row = 1 AND event_call_confirmed = 1, 1, 0))
          OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply)
      ELSE 0
    END AS step_candidates,
    CASE
      WHEN is_step_row = 0 THEN 0
      WHEN SAFE_CAST(step_ref AS INT64) >= 0
        THEN SUM(is_hook_row) OVER (PARTITION BY session_id, invocation_id, step_ref ORDER BY is_reply DESC)
          + IF(
            event_call_confirmed = 1 AND SAFE_CAST(call_ref AS INT64) >= 0,
            SUM(IF(is_hook_row = 1 AND step_ref IS NULL, 1, 0))
              OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply DESC),
            0
          )
      WHEN step_ref IS NULL AND event_call_confirmed = 1 AND SAFE_CAST(call_ref AS INT64) >= 0
        THEN SUM(is_hook_row) OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply DESC)
      ELSE 0
    END AS hook_candidates,
    SUM(
      IF(
        is_hook_row = 1
        AND SAFE_CAST(call_ref AS INT64) >= 0
        AND (step_ref IS NULL OR SAFE_CAST(step_ref AS INT64) >= 0),
        1,
        0
      )
    ) OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply DESC) AS hook_call_rows,
    SUM(
      IF(
        is_step_row = 1
        AND event_call_confirmed = 1
        AND SAFE_CAST(call_ref AS INT64) >= 0
        AND (step_ref IS NULL OR SAFE_CAST(step_ref AS INT64) >= 0),
        1,
        0
      )
    ) OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply) AS step_call_rows,
    -- A hook row is in one window with the step rows of its session that
    -- name it in `fallback_event_id`. It is linked when exactly one of them
    -- can pair with it and the two do not name different models, nor
    -- different calls by a confirmed `call_index` of the step row. That step
    -- row is linked too.
    IF(
      is_hook_row = 1
      AND NULLIF(session_id, '') IS NOT NULL
      AND NULLIF(event_id, '') IS NOT NULL
      AND IF(
        event_type = 'LLM_RESPONSE',
        SUM(is_step_row) OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)) = 1
        AND COALESCE(
          event_model = MAX(IF(is_step_row = 1, event_model, NULL))
            OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
          TRUE
        )
        AND COALESCE(
          call_ref = MAX(IF(is_step_row = 1 AND event_call_confirmed = 1, call_ref, NULL))
            OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
          TRUE
        ),
        SUM(IF(is_step_row = 1 AND event_type = 'LLM_ERROR', 1, 0))
          OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)) = 1
        AND COALESCE(
          event_model = MAX(IF(is_step_row = 1 AND event_type = 'LLM_ERROR', event_model, NULL))
            OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
          TRUE
        )
        AND COALESCE(
          call_ref = MAX(
            IF(is_step_row = 1 AND event_type = 'LLM_ERROR' AND event_call_confirmed = 1, call_ref, NULL)
          ) OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
          TRUE
        )
      ),
      1,
      0
    ) AS is_linked_hook,
    IF(
      is_step_row = 1
      AND NULLIF(session_id, '') IS NOT NULL
      AND event_link IS NOT NULL
      AND CASE MAX(IF(is_hook_row = 1, event_type, NULL))
        OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link))
        WHEN 'LLM_RESPONSE'
          THEN SUM(is_step_row) OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)) = 1
        WHEN 'LLM_ERROR'
          THEN event_type = 'LLM_ERROR'
            AND SUM(IF(is_step_row = 1 AND event_type = 'LLM_ERROR', 1, 0))
              OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)) = 1
        ELSE FALSE
      END
      AND COALESCE(
        event_model = MAX(IF(is_hook_row = 1, event_model, NULL))
          OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
        TRUE
      )
      AND COALESCE(
        event_call_confirmed = 0
        OR call_ref = MAX(IF(is_hook_row = 1, call_ref, NULL))
          OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
        TRUE
      ),
      1,
      0
    ) AS is_linked_step
  FROM turn_llm_deduped_cte
),
turn_superseded_hook_cte AS (
  SELECT
    hook_row.event_id AS superseded_event_id
  FROM turn_llm_degrees_cte AS hook_row
  JOIN turn_llm_degrees_cte AS step_row
    ON hook_row.is_hook_row = 1
    AND step_row.is_step_row = 1
    AND NULLIF(hook_row.event_id, '') IS NOT NULL
    AND hook_row.event_timed = 0
    AND hook_row.session_copies_agree = 1
    AND hook_row.step_candidates = 1
    AND step_row.hook_candidates = 1
    AND NULLIF(hook_row.session_id, '') IS NOT NULL
    AND NULLIF(hook_row.invocation_id, '') IS NOT NULL
    AND hook_row.session_id = step_row.session_id
    AND hook_row.invocation_id = step_row.invocation_id
    AND (hook_row.event_type = 'LLM_RESPONSE' OR step_row.event_type = 'LLM_ERROR')
    AND (
      hook_row.event_model IS NULL
      OR step_row.event_model IS NULL
      OR hook_row.event_model = step_row.event_model
    )
    AND (
      hook_row.event_execution IS NULL
      OR step_row.event_execution IS NULL
      OR hook_row.event_execution = step_row.event_execution
    )
    AND (hook_row.call_ref IS NULL OR SAFE_CAST(hook_row.call_ref AS INT64) >= 0)
    AND (step_row.call_ref IS NULL OR SAFE_CAST(step_row.call_ref AS INT64) >= 0)
    AND (step_row.step_ref IS NULL OR SAFE_CAST(step_row.step_ref AS INT64) >= 0)
    AND (
      (
        SAFE_CAST(hook_row.step_ref AS INT64) >= 0
        AND hook_row.step_ref = step_row.step_ref
        AND (
          step_row.event_call_confirmed = 0
          OR hook_row.call_ref IS NULL
          OR step_row.call_ref IS NULL
          OR hook_row.call_ref = step_row.call_ref
        )
      )
      OR (
        hook_row.step_ref IS NULL
        AND step_row.event_call_confirmed = 1
        AND SAFE_CAST(hook_row.call_ref AS INT64) >= 0
        AND hook_row.call_ref = step_row.call_ref
        AND (
          hook_row.timestamp IS NULL
          OR step_row.timestamp IS NULL
          OR TIMESTAMP_DIFF(hook_row.timestamp, step_row.timestamp, MICROSECOND) >= 0
          OR (
            hook_row.is_pending = 1
            AND step_row.hook_call_rows = 1
            AND hook_row.step_call_rows = 1
          )
        )
      )
    )
  WHERE hook_row.is_linked_hook = 0
    AND step_row.is_linked_step = 0
  UNION ALL
  SELECT
    hook_row.event_id AS superseded_event_id
  FROM turn_llm_degrees_cte AS hook_row
  WHERE hook_row.is_linked_hook = 1
    AND hook_row.event_timed = 0
    AND hook_row.session_copies_agree = 1
),
turn_error_of_cte AS (
  SELECT
    event_id AS error_of_event_id
  FROM (
    SELECT
      event_id,
      event_type,
      session_id,
      attributes,
      error_of,
      -- A message row is in one window with the row that it names in
      -- `error_of`.
      COUNTIF(event_type = 'LLM_ERROR' AND JSON_VALUE(attributes, '$.step_type') = 'PLANNER_RESPONSE') OVER (
        PARTITION BY session_id, IF(JSON_VALUE(attributes, '$.step_type') = 'ERROR_MESSAGE', error_of, event_id)
      ) AS echoes,
      COUNTIF(event_type = 'LLM_ERROR' AND JSON_VALUE(attributes, '$.step_type') = 'ERROR_MESSAGE') OVER (
        PARTITION BY session_id, IF(JSON_VALUE(attributes, '$.step_type') = 'ERROR_MESSAGE', error_of, event_id)
      ) AS echo_messages
    FROM turn_event_id_deduped_cte
  ) AS turn_error_of_rows
  WHERE event_type = 'LLM_ERROR'
    AND JSON_VALUE(attributes, '$.step_type') = 'ERROR_MESSAGE'
    AND NULLIF(event_id, '') IS NOT NULL
    AND NULLIF(session_id, '') IS NOT NULL
    AND error_of IS NOT NULL
    AND echoes > 0
    AND echo_messages = 1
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
  LEFT JOIN turn_superseded_hook_cte
    ON turn_event_id_deduped_cte.event_id = turn_superseded_hook_cte.superseded_event_id
  LEFT JOIN turn_error_of_cte
    ON turn_event_id_deduped_cte.event_id = turn_error_of_cte.error_of_event_id
  WHERE invocation_id IS NOT NULL
    AND turn_superseded_hook_cte.superseded_event_id IS NULL
    AND turn_error_of_cte.error_of_event_id IS NULL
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
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC, IF(event_type = 'LLM_ERROR', 0, 1) ASC) = 1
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
-- A hook row is left out when a transcript row names or replaces it, as in Query
-- 3, and an error message row that names the step repeating its error, as in
-- Query 5.
WITH daily_copies_cte AS (
  SELECT
    timestamp,
    event_id,
    agent,
    session_id,
    invocation_id,
    event_type,
    attributes,
    latency_ms,
    is_truncated,
    status
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE timestamp BETWEEN @start AND @end
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
),
daily_event_id_deduped_cte AS (
  SELECT
    timestamp,
    event_id,
    agent,
    session_id,
    invocation_id,
    event_type,
    attributes,
    latency_ms,
    is_truncated,
    status,
    IF(
      NULLIF(event_id, '') IS NOT NULL
      AND MIN(NULLIF(JSON_VALUE(attributes, '$.error_of'), '')) OVER (PARTITION BY event_id)
        = MAX(NULLIF(JSON_VALUE(attributes, '$.error_of'), '')) OVER (PARTITION BY event_id),
      MAX(NULLIF(JSON_VALUE(attributes, '$.error_of'), '')) OVER (PARTITION BY event_id),
      NULL
    ) AS error_of
  FROM daily_copies_cte
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC, IF(event_type = 'LLM_ERROR', 0, 1) ASC) = 1
),
daily_llm_copies_cte AS (
  SELECT
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    attributes,
    latency_ms,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.step_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._step_index'), '')
    ) AS step_ref,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
    ) AS call_ref,
    IF(
      LOWER(JSON_VALUE(attributes, '$.call_index_inferred')) = 'false'
      AND SAFE_CAST(
        COALESCE(
          NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
          NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
        ) AS INT64
      ) >= 0,
      1,
      0
    ) AS call_confirmed,
    NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)') AS model_ref,
    NULLIF(JSON_VALUE(attributes, '$.execution_id'), '') AS execution_ref,
    NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') AS link_ref,
    IF(
      COALESCE(JSON_VALUE(attributes, '$.source'), '') = 'hook'
      AND JSON_VALUE(attributes, '$.step_type') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.prompt_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.uncached_input_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.cached_content_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.cache_creation_input_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.candidates_token_count') IS NULL
      AND JSON_VALUE(attributes, '$.usage_metadata.total_token_count') IS NULL,
      1,
      0
    ) AS is_hook_row,
    IF(
      COALESCE(JSON_VALUE(attributes, '$.source'), '') != 'hook'
      OR JSON_VALUE(attributes, '$.step_type') IS NOT NULL,
      1,
      0
    ) AS is_step_row,
    IF(JSON_VALUE(attributes, '$.transcript_pending') = 'true', 1, 0) AS is_pending,
    IF(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NOT NULL, 1, 0) AS is_timed
  FROM daily_copies_cte
  WHERE event_type IN ('LLM_RESPONSE', 'LLM_ERROR')
),
daily_llm_windows_cte AS (
  SELECT
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    step_ref,
    call_ref,
    is_hook_row,
    is_step_row,
    is_pending,
    is_timed,
    IF(NULLIF(event_id, '') IS NULL, model_ref, MAX(model_ref) OVER (PARTITION BY event_id)) AS event_model,
    IF(
      NULLIF(event_id, '') IS NULL,
      execution_ref,
      MAX(execution_ref) OVER (PARTITION BY event_id)
    ) AS event_execution,
    IF(
      NULLIF(event_id, '') IS NULL,
      call_confirmed,
      MAX(call_confirmed) OVER (PARTITION BY event_id)
    ) AS event_call_confirmed,
    IF(NULLIF(event_id, '') IS NULL, is_timed, MAX(is_timed) OVER (PARTITION BY event_id)) AS event_timed,
    IF(
      NULLIF(event_id, '') IS NOT NULL
      AND MIN(link_ref) OVER (PARTITION BY event_id) = MAX(link_ref) OVER (PARTITION BY event_id),
      MAX(link_ref) OVER (PARTITION BY event_id),
      NULL
    ) AS event_link,
    IF(
      NULLIF(event_id, '') IS NULL
      OR (
        MIN(COALESCE(session_id, '')) OVER (PARTITION BY event_id)
          = MAX(COALESCE(session_id, '')) OVER (PARTITION BY event_id)
        AND MIN(COALESCE(invocation_id, '')) OVER (PARTITION BY event_id)
          = MAX(COALESCE(invocation_id, '')) OVER (PARTITION BY event_id)
        AND MIN(COALESCE(step_ref, '')) OVER (PARTITION BY event_id)
          = MAX(COALESCE(step_ref, '')) OVER (PARTITION BY event_id)
        AND MIN(COALESCE(call_ref, '')) OVER (PARTITION BY event_id)
          = MAX(COALESCE(call_ref, '')) OVER (PARTITION BY event_id)
        AND MIN(is_hook_row * 4 + is_step_row * 2 + is_pending) OVER (PARTITION BY event_id)
          = MAX(is_hook_row * 4 + is_step_row * 2 + is_pending) OVER (PARTITION BY event_id)
        AND COALESCE(
          MIN(model_ref) OVER (PARTITION BY event_id) = MAX(model_ref) OVER (PARTITION BY event_id),
          TRUE
        )
        AND COALESCE(
          MIN(execution_ref) OVER (PARTITION BY event_id)
            = MAX(execution_ref) OVER (PARTITION BY event_id),
          TRUE
        )
      ),
      1,
      0
    ) AS copies_agree
  FROM daily_llm_copies_cte
),
daily_llm_deduped_cte AS (
  SELECT
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    step_ref,
    call_ref,
    is_hook_row,
    is_step_row,
    is_pending,
    event_model,
    event_execution,
    event_call_confirmed,
    event_timed,
    event_link,
    MIN(copies_agree) OVER (PARTITION BY session_id) AS session_copies_agree,
    IF(event_type = 'LLM_RESPONSE', 1, 0) AS is_reply
  FROM daily_llm_windows_cte
  QUALIFY NULLIF(event_id, '') IS NULL
    OR ROW_NUMBER() OVER (
      PARTITION BY event_id
      ORDER BY
        timestamp ASC,
        IF(event_type = 'LLM_ERROR', 0, 1) ASC,
        IF(is_timed = 1, 0, 1) ASC
    ) = 1
),
daily_llm_degrees_cte AS (
  SELECT
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp,
    step_ref,
    call_ref,
    is_hook_row,
    is_step_row,
    is_pending,
    event_model,
    event_execution,
    event_call_confirmed,
    event_timed,
    event_link,
    session_copies_agree,
    -- A hook row counts the step rows that it can pair with, and a step row
    -- the hook rows. A window with ORDER BY stops at the last row of its own
    -- type: with errors first, a hook `LLM_ERROR` row counts only
    -- `LLM_ERROR` step rows, and with replies first, a step `LLM_RESPONSE`
    -- row counts only `LLM_RESPONSE` hook rows.
    CASE
      WHEN is_hook_row = 0 THEN 0
      WHEN SAFE_CAST(step_ref AS INT64) >= 0
        THEN SUM(is_step_row) OVER (PARTITION BY session_id, invocation_id, step_ref ORDER BY is_reply)
          + IF(
            SAFE_CAST(call_ref AS INT64) >= 0,
            SUM(IF(is_step_row = 1 AND step_ref IS NULL AND event_call_confirmed = 1, 1, 0))
              OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply),
            0
          )
      WHEN step_ref IS NULL AND SAFE_CAST(call_ref AS INT64) >= 0
        THEN SUM(IF(is_step_row = 1 AND event_call_confirmed = 1, 1, 0))
          OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply)
      ELSE 0
    END AS step_candidates,
    CASE
      WHEN is_step_row = 0 THEN 0
      WHEN SAFE_CAST(step_ref AS INT64) >= 0
        THEN SUM(is_hook_row) OVER (PARTITION BY session_id, invocation_id, step_ref ORDER BY is_reply DESC)
          + IF(
            event_call_confirmed = 1 AND SAFE_CAST(call_ref AS INT64) >= 0,
            SUM(IF(is_hook_row = 1 AND step_ref IS NULL, 1, 0))
              OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply DESC),
            0
          )
      WHEN step_ref IS NULL AND event_call_confirmed = 1 AND SAFE_CAST(call_ref AS INT64) >= 0
        THEN SUM(is_hook_row) OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply DESC)
      ELSE 0
    END AS hook_candidates,
    SUM(
      IF(
        is_hook_row = 1
        AND SAFE_CAST(call_ref AS INT64) >= 0
        AND (step_ref IS NULL OR SAFE_CAST(step_ref AS INT64) >= 0),
        1,
        0
      )
    ) OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply DESC) AS hook_call_rows,
    SUM(
      IF(
        is_step_row = 1
        AND event_call_confirmed = 1
        AND SAFE_CAST(call_ref AS INT64) >= 0
        AND (step_ref IS NULL OR SAFE_CAST(step_ref AS INT64) >= 0),
        1,
        0
      )
    ) OVER (PARTITION BY session_id, invocation_id, call_ref ORDER BY is_reply) AS step_call_rows,
    -- A hook row is in one window with the step rows of its session that
    -- name it in `fallback_event_id`. It is linked when exactly one of them
    -- can pair with it and the two do not name different models, nor
    -- different calls by a confirmed `call_index` of the step row. That step
    -- row is linked too.
    IF(
      is_hook_row = 1
      AND NULLIF(session_id, '') IS NOT NULL
      AND NULLIF(event_id, '') IS NOT NULL
      AND IF(
        event_type = 'LLM_RESPONSE',
        SUM(is_step_row) OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)) = 1
        AND COALESCE(
          event_model = MAX(IF(is_step_row = 1, event_model, NULL))
            OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
          TRUE
        )
        AND COALESCE(
          call_ref = MAX(IF(is_step_row = 1 AND event_call_confirmed = 1, call_ref, NULL))
            OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
          TRUE
        ),
        SUM(IF(is_step_row = 1 AND event_type = 'LLM_ERROR', 1, 0))
          OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)) = 1
        AND COALESCE(
          event_model = MAX(IF(is_step_row = 1 AND event_type = 'LLM_ERROR', event_model, NULL))
            OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
          TRUE
        )
        AND COALESCE(
          call_ref = MAX(
            IF(is_step_row = 1 AND event_type = 'LLM_ERROR' AND event_call_confirmed = 1, call_ref, NULL)
          ) OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
          TRUE
        )
      ),
      1,
      0
    ) AS is_linked_hook,
    IF(
      is_step_row = 1
      AND NULLIF(session_id, '') IS NOT NULL
      AND event_link IS NOT NULL
      AND CASE MAX(IF(is_hook_row = 1, event_type, NULL))
        OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link))
        WHEN 'LLM_RESPONSE'
          THEN SUM(is_step_row) OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)) = 1
        WHEN 'LLM_ERROR'
          THEN event_type = 'LLM_ERROR'
            AND SUM(IF(is_step_row = 1 AND event_type = 'LLM_ERROR', 1, 0))
              OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)) = 1
        ELSE FALSE
      END
      AND COALESCE(
        event_model = MAX(IF(is_hook_row = 1, event_model, NULL))
          OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
        TRUE
      )
      AND COALESCE(
        event_call_confirmed = 0
        OR call_ref = MAX(IF(is_hook_row = 1, call_ref, NULL))
          OVER (PARTITION BY session_id, IF(is_hook_row = 1, event_id, event_link)),
        TRUE
      ),
      1,
      0
    ) AS is_linked_step
  FROM daily_llm_deduped_cte
),
daily_superseded_hook_cte AS (
  SELECT
    hook_row.event_id AS superseded_event_id
  FROM daily_llm_degrees_cte AS hook_row
  JOIN daily_llm_degrees_cte AS step_row
    ON hook_row.is_hook_row = 1
    AND step_row.is_step_row = 1
    AND NULLIF(hook_row.event_id, '') IS NOT NULL
    AND hook_row.event_timed = 0
    AND hook_row.session_copies_agree = 1
    AND hook_row.step_candidates = 1
    AND step_row.hook_candidates = 1
    AND NULLIF(hook_row.session_id, '') IS NOT NULL
    AND NULLIF(hook_row.invocation_id, '') IS NOT NULL
    AND hook_row.session_id = step_row.session_id
    AND hook_row.invocation_id = step_row.invocation_id
    AND (hook_row.event_type = 'LLM_RESPONSE' OR step_row.event_type = 'LLM_ERROR')
    AND (
      hook_row.event_model IS NULL
      OR step_row.event_model IS NULL
      OR hook_row.event_model = step_row.event_model
    )
    AND (
      hook_row.event_execution IS NULL
      OR step_row.event_execution IS NULL
      OR hook_row.event_execution = step_row.event_execution
    )
    AND (hook_row.call_ref IS NULL OR SAFE_CAST(hook_row.call_ref AS INT64) >= 0)
    AND (step_row.call_ref IS NULL OR SAFE_CAST(step_row.call_ref AS INT64) >= 0)
    AND (step_row.step_ref IS NULL OR SAFE_CAST(step_row.step_ref AS INT64) >= 0)
    AND (
      (
        SAFE_CAST(hook_row.step_ref AS INT64) >= 0
        AND hook_row.step_ref = step_row.step_ref
        AND (
          step_row.event_call_confirmed = 0
          OR hook_row.call_ref IS NULL
          OR step_row.call_ref IS NULL
          OR hook_row.call_ref = step_row.call_ref
        )
      )
      OR (
        hook_row.step_ref IS NULL
        AND step_row.event_call_confirmed = 1
        AND SAFE_CAST(hook_row.call_ref AS INT64) >= 0
        AND hook_row.call_ref = step_row.call_ref
        AND (
          hook_row.timestamp IS NULL
          OR step_row.timestamp IS NULL
          OR TIMESTAMP_DIFF(hook_row.timestamp, step_row.timestamp, MICROSECOND) >= 0
          OR (
            hook_row.is_pending = 1
            AND step_row.hook_call_rows = 1
            AND hook_row.step_call_rows = 1
          )
        )
      )
    )
  WHERE hook_row.is_linked_hook = 0
    AND step_row.is_linked_step = 0
  UNION ALL
  SELECT
    hook_row.event_id AS superseded_event_id
  FROM daily_llm_degrees_cte AS hook_row
  WHERE hook_row.is_linked_hook = 1
    AND hook_row.event_timed = 0
    AND hook_row.session_copies_agree = 1
),
daily_error_of_cte AS (
  SELECT
    event_id AS error_of_event_id
  FROM (
    SELECT
      event_id,
      event_type,
      session_id,
      attributes,
      error_of,
      -- A message row is in one window with the row that it names in
      -- `error_of`.
      COUNTIF(event_type = 'LLM_ERROR' AND JSON_VALUE(attributes, '$.step_type') = 'PLANNER_RESPONSE') OVER (
        PARTITION BY session_id, IF(JSON_VALUE(attributes, '$.step_type') = 'ERROR_MESSAGE', error_of, event_id)
      ) AS echoes,
      COUNTIF(event_type = 'LLM_ERROR' AND JSON_VALUE(attributes, '$.step_type') = 'ERROR_MESSAGE') OVER (
        PARTITION BY session_id, IF(JSON_VALUE(attributes, '$.step_type') = 'ERROR_MESSAGE', error_of, event_id)
      ) AS echo_messages
    FROM daily_event_id_deduped_cte
  ) AS daily_error_of_rows
  WHERE event_type = 'LLM_ERROR'
    AND JSON_VALUE(attributes, '$.step_type') = 'ERROR_MESSAGE'
    AND NULLIF(event_id, '') IS NOT NULL
    AND NULLIF(session_id, '') IS NOT NULL
    AND error_of IS NOT NULL
    AND echoes > 0
    AND echo_messages = 1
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
  LEFT JOIN daily_superseded_hook_cte
    ON daily_event_id_deduped_cte.event_id = daily_superseded_hook_cte.superseded_event_id
  LEFT JOIN daily_error_of_cte
    ON daily_event_id_deduped_cte.event_id = daily_error_of_cte.error_of_event_id
  WHERE daily_superseded_hook_cte.superseded_event_id IS NULL
    AND daily_error_of_cte.error_of_event_id IS NULL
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
