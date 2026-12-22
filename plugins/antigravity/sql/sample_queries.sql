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
-- (`LLM_RESPONSE` or `LLM_ERROR`) exists, so late flushes and failed calls are not
-- double-weighted. The hook row of a call that gave its error alone is an `LLM_ERROR`
-- row, which counts no response time. A transcript row first claims the hook row named by its exact
-- `fallback_event_id` (across unindexed calls and invocation boundaries). Legacy rows
-- without `fallback_event_id` pair one to one inside the same invocation, as in
-- `v_antigravity_events_dedup`: the pair shares a `step_index` or a confirmed
-- `call_index`, its `model` and `execution_id` do not conflict, and the hook row is
-- not older than the transcript row unless it is the only pair on that step or call.
-- A different model's attempt on the same call index keeps its own row. A transcript
-- row without a `model` reports the model of the hook row that it is linked to, or of
-- its legacy pair when every candidate hook row agrees. Same-timestamp `event_id`
-- duplicates prefer a populated `latency_ms.total_ms` and `fallback_event_id`, and the
-- kept copy takes the `fallback_event_id` of such a duplicate when it has none,
-- their best measured `latency_ms`, first the live hooks' own, and the `model` of the
-- copy with that latency, or of another copy when that one names none, as in the view
-- (deploy `v_antigravity_events_dedup` for full token deterministic tie-breaking).
WITH llm_latency_event_id_deduped_cte AS (
  SELECT
    event_id,
    event_type,
    session_id,
    invocation_id,
    timestamp AS event_ts,
    agent AS project_name,
    JSON_VALUE(attributes, '$.model') AS model_name,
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
          IF(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NOT NULL, 0, 1) ASC,
          IF(latency_ms IS NOT NULL, 0, 1) ASC,
          IF(COALESCE(JSON_VALUE(attributes, '$.writer.mode'), '') = 'hook+transcript', 0, 1) ASC,
          IF(NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') IS NOT NULL, 0, 1) ASC,
          COALESCE(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64), -1) DESC,
          COALESCE(TO_JSON_STRING(latency_ms), '') DESC,
          COALESCE(SAFE_CAST(JSON_VALUE(attributes, '$.usage_metadata.total_token_count') AS INT64), -1) DESC,
          NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)') ASC
      ),
      NULLIF(NULLIF(JSON_VALUE(attributes, '$.model'), ''), '(unknown)')
    ) AS model_key,
    NULLIF(JSON_VALUE(attributes, '$.execution_id'), '') AS execution_key,
    JSON_VALUE(attributes, '$.source') AS event_source,
    JSON_VALUE(attributes, '$.transcript_pending') AS transcript_pending,
    JSON_VALUE(attributes, '$.step_type') AS step_type,
    JSON_VALUE(attributes, '$.call_index_inferred') AS call_index_inferred,
    IF(
      NULLIF(event_id, '') IS NOT NULL,
      FIRST_VALUE(
        NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '')
      ) OVER (
        PARTITION BY event_id, timestamp
        ORDER BY
          IF(NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') IS NOT NULL, 0, 1) ASC,
          NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') ASC
      ),
      NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '')
    ) AS fallback_event_id,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.step_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._step_index'), '')
    ) AS step_index_key,
    COALESCE(
      NULLIF(JSON_VALUE(attributes, '$.call_index'), ''),
      NULLIF(JSON_VALUE(attributes, '$._call_index'), '')
    ) AS call_index_key,
    ROW_NUMBER() OVER (
      PARTITION BY session_id, invocation_id
      ORDER BY
        timestamp ASC,
        IF(SAFE_CAST(JSON_VALUE(attributes, '$.step_index') AS INT64) IS NOT NULL, 0, 1) ASC,
        SAFE_CAST(JSON_VALUE(attributes, '$.step_index') AS INT64) ASC,
        COALESCE(event_id, '') ASC,
        COALESCE(span_id, '') ASC,
        COALESCE(TO_JSON_STRING(attributes), '') ASC
    ) AS row_seq,
    IF(
      NULLIF(event_id, '') IS NOT NULL,
      FIRST_VALUE(latency_ms) OVER (
        PARTITION BY event_id, timestamp
        ORDER BY
          IF(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NOT NULL, 0, 1) ASC,
          IF(latency_ms IS NOT NULL, 0, 1) ASC,
          IF(COALESCE(JSON_VALUE(attributes, '$.writer.mode'), '') = 'hook+transcript', 0, 1) ASC,
          IF(NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') IS NOT NULL, 0, 1) ASC,
          COALESCE(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64), -1) DESC,
          COALESCE(TO_JSON_STRING(latency_ms), '') DESC
      ),
      latency_ms
    ) AS measured_latency_ms,
    IF(
      NULLIF(event_id, '') IS NOT NULL,
      FIRST_VALUE(
        SAFE_CAST(JSON_VALUE(latency_ms, '$.time_to_first_token_ms') AS INT64)
      ) OVER (
        PARTITION BY event_id, timestamp
        ORDER BY
          IF(SAFE_CAST(JSON_VALUE(latency_ms, '$.time_to_first_token_ms') AS INT64) IS NOT NULL, 0, 1) ASC,
          IF(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NOT NULL, 0, 1) ASC,
          IF(latency_ms IS NOT NULL, 0, 1) ASC,
          IF(COALESCE(JSON_VALUE(attributes, '$.writer.mode'), '') = 'hook+transcript', 0, 1) ASC,
          IF(NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') IS NOT NULL, 0, 1) ASC,
          COALESCE(SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64), -1) DESC,
          COALESCE(TO_JSON_STRING(latency_ms), '') DESC
      ),
      SAFE_CAST(JSON_VALUE(latency_ms, '$.time_to_first_token_ms') AS INT64)
    ) AS ttft_ms
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE event_type IN ('LLM_RESPONSE', 'LLM_ERROR')
    AND timestamp BETWEEN @start AND @end
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (
      PARTITION BY event_id
      ORDER BY
        timestamp ASC,
        CASE WHEN event_type = 'LLM_ERROR' THEN 0 ELSE 1 END ASC,
        CASE WHEN SAFE_CAST(JSON_VALUE(latency_ms, '$.total_ms') AS INT64) IS NOT NULL THEN 0 ELSE 1 END ASC,
        CASE WHEN NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') IS NOT NULL THEN 0 ELSE 1 END ASC
    ) = 1
),
llm_latency_rows_cte AS (
  SELECT
    e.*,
    SAFE_CAST(JSON_VALUE(e.measured_latency_ms, '$.total_ms') AS INT64) AS elapsed_ms,
    (
      COALESCE(e.transcript_pending, '') = 'true'
      OR (COALESCE(e.event_source, '') = 'hook' AND e.step_type IS NULL)
    ) AS is_hook_row,
    NOT (
      COALESCE(e.transcript_pending, '') = 'true'
      OR (COALESCE(e.event_source, '') = 'hook' AND e.step_type IS NULL)
    ) AS is_transcript_row,
    COALESCE(
      LOWER(e.call_index_inferred) = 'false'
      AND SAFE_CAST(e.call_index_key AS INT64) >= 0,
      FALSE
    ) AS call_confirmed,
    SAFE_CAST(e.step_index_key AS INT64) AS step_num,
    SAFE_CAST(e.call_index_key AS INT64) AS call_num
  FROM llm_latency_event_id_deduped_cte AS e
),
llm_latency_keyed_cte AS (
  SELECT
    r.*,
    r.event_id IS NOT NULL
    AND EXISTS (
      SELECT 1
      FROM llm_latency_rows_cte AS a
      WHERE a.session_id = r.session_id
        AND a.fallback_event_id = r.event_id
        AND a.is_transcript_row
    ) AS has_link,
    SUM(
      CASE
        WHEN r.is_hook_row
          AND (r.call_index_key IS NULL OR r.call_num >= 0)
          AND r.step_num >= 0
        THEN 1
        ELSE 0
      END
    ) OVER (PARTITION BY r.session_id, r.invocation_id, r.step_index_key) AS hook_step_n,
    SUM(
      CASE
        WHEN r.is_transcript_row
          AND (r.call_index_key IS NULL OR r.call_num >= 0)
          AND r.step_num >= 0
        THEN 1
        ELSE 0
      END
    ) OVER (PARTITION BY r.session_id, r.invocation_id, r.step_index_key) AS transcript_step_n,
    SUM(
      CASE
        WHEN r.is_hook_row
          AND r.call_num >= 0
          AND (r.step_index_key IS NULL OR r.step_num >= 0)
        THEN 1
        ELSE 0
      END
    ) OVER (PARTITION BY r.session_id, r.invocation_id, r.call_index_key) AS hook_call_n,
    SUM(
      CASE
        WHEN r.is_transcript_row
          AND r.call_confirmed
          AND (r.step_index_key IS NULL OR r.step_num >= 0)
        THEN 1
        ELSE 0
      END
    ) OVER (PARTITION BY r.session_id, r.invocation_id, r.call_index_key) AS transcript_call_n
  FROM llm_latency_rows_cte AS r
),
llm_latency_edges_cte AS (
  SELECT
    h.session_id,
    h.invocation_id,
    h.row_seq AS hook_seq,
    t.row_seq AS transcript_seq,
    IF(h.step_num >= 0 AND t.step_num >= 0 AND h.step_index_key = t.step_index_key, 0, 1) AS step_rank,
    IF(h.execution_key = t.execution_key, 0, 1) AS exec_rank,
    IF(h.model_key = t.model_key, 0, 1) AS model_rank,
    COALESCE(ABS(TIMESTAMP_DIFF(h.event_ts, t.event_ts, MICROSECOND)), 9223372036854775807) AS time_diff_us,
    COUNT(*) OVER (PARTITION BY h.session_id, h.invocation_id, h.row_seq) AS h_deg,
    COUNT(*) OVER (PARTITION BY t.session_id, t.invocation_id, t.row_seq) AS t_deg
  FROM llm_latency_keyed_cte AS h
  JOIN llm_latency_keyed_cte AS t
    ON h.is_hook_row
    AND t.is_transcript_row
    AND NOT h.has_link
    AND t.fallback_event_id IS NULL
    AND (h.event_type = 'LLM_RESPONSE' OR t.event_type = 'LLM_ERROR')
    AND NULLIF(h.session_id, '') IS NOT NULL
    AND NULLIF(h.invocation_id, '') IS NOT NULL
    AND h.session_id = t.session_id
    AND h.invocation_id = t.invocation_id
    AND (
      h.event_ts IS NULL
      OR t.event_ts IS NULL
      OR TIMESTAMP_DIFF(h.event_ts, t.event_ts, MICROSECOND) >= 0
      OR (
        h.step_index_key = t.step_index_key
        AND h.hook_step_n = 1
        AND t.transcript_step_n = 1
      )
      OR (
        COALESCE(h.transcript_pending, '') = 'true'
        AND h.step_index_key IS NULL
        AND t.call_confirmed
        AND h.call_index_key = t.call_index_key
        AND h.hook_call_n = 1
        AND t.transcript_call_n = 1
      )
    )
    AND (h.model_key IS NULL OR t.model_key IS NULL OR h.model_key = t.model_key)
    AND (h.execution_key IS NULL OR t.execution_key IS NULL OR h.execution_key = t.execution_key)
    AND (h.call_index_key IS NULL OR h.call_num >= 0)
    AND (t.call_index_key IS NULL OR t.call_num >= 0)
    AND (h.step_index_key IS NULL OR h.step_num >= 0)
    AND (t.step_index_key IS NULL OR t.step_num >= 0)
    AND (
      (
        h.step_num >= 0
        AND t.step_num >= 0
        AND h.step_index_key = t.step_index_key
        AND (
          NOT t.call_confirmed
          OR h.call_index_key IS NULL
          OR t.call_index_key IS NULL
          OR h.call_index_key = t.call_index_key
        )
      )
      OR (
        t.call_confirmed
        AND h.call_num >= 0
        AND h.call_index_key = t.call_index_key
        AND (
          h.step_index_key IS NULL
          OR t.step_index_key IS NULL
          OR h.step_index_key = t.step_index_key
        )
      )
    )
),
llm_latency_pass1_ranked_cte AS (
  SELECT
    session_id,
    invocation_id,
    hook_seq,
    transcript_seq,
    ROW_NUMBER() OVER (
      PARTITION BY session_id, invocation_id, hook_seq
      ORDER BY
        IF(h_deg = 1 OR t_deg = 1, 0, 1) ASC,
        step_rank ASC,
        exec_rank ASC,
        model_rank ASC,
        time_diff_us ASC,
        transcript_seq ASC
    ) AS h_rn,
    ROW_NUMBER() OVER (
      PARTITION BY session_id, invocation_id, transcript_seq
      ORDER BY
        IF(h_deg = 1 OR t_deg = 1, 0, 1) ASC,
        step_rank ASC,
        exec_rank ASC,
        model_rank ASC,
        time_diff_us ASC,
        hook_seq ASC
    ) AS t_rn
  FROM llm_latency_edges_cte
  WHERE h_deg = 1 OR t_deg = 1 OR step_rank = 0 OR exec_rank = 0 OR model_rank = 0
),
llm_latency_pass1_matched_cte AS (
  SELECT
    session_id,
    invocation_id,
    hook_seq,
    transcript_seq
  FROM llm_latency_pass1_ranked_cte
  WHERE h_rn = 1 AND t_rn = 1
),
llm_latency_pass2_unmatched_cte AS (
  SELECT
    e.session_id,
    e.invocation_id,
    e.hook_seq,
    e.transcript_seq,
    e.step_rank,
    e.exec_rank,
    e.model_rank,
    e.time_diff_us,
    COUNT(*) OVER (PARTITION BY e.session_id, e.invocation_id, e.hook_seq) AS p2_h_deg,
    COUNT(*) OVER (PARTITION BY e.session_id, e.invocation_id, e.transcript_seq) AS p2_t_deg
  FROM llm_latency_edges_cte AS e
  LEFT JOIN llm_latency_pass1_matched_cte AS mh
    ON e.session_id = mh.session_id
    AND e.invocation_id = mh.invocation_id
    AND e.hook_seq = mh.hook_seq
  LEFT JOIN llm_latency_pass1_matched_cte AS mt
    ON e.session_id = mt.session_id
    AND e.invocation_id = mt.invocation_id
    AND e.transcript_seq = mt.transcript_seq
  WHERE mh.hook_seq IS NULL
    AND mt.transcript_seq IS NULL
),
llm_latency_pass2_ranked_cte AS (
  SELECT
    session_id,
    invocation_id,
    hook_seq,
    transcript_seq,
    step_rank,
    exec_rank,
    model_rank,
    time_diff_us,
    ROW_NUMBER() OVER (
      PARTITION BY session_id, invocation_id, hook_seq
      ORDER BY
        IF(p2_h_deg = 1 OR p2_t_deg = 1, 0, 1) ASC,
        time_diff_us ASC,
        step_rank ASC,
        exec_rank ASC,
        model_rank ASC,
        transcript_seq ASC
    ) AS h_cand_rn,
    ROW_NUMBER() OVER (
      PARTITION BY session_id, invocation_id, transcript_seq
      ORDER BY
        IF(p2_h_deg = 1 OR p2_t_deg = 1, 0, 1) ASC,
        time_diff_us ASC,
        step_rank ASC,
        exec_rank ASC,
        model_rank ASC,
        hook_seq ASC
    ) AS t_cand_rn
  FROM llm_latency_pass2_unmatched_cte
),
llm_latency_pass2_candidates_cte AS (
  SELECT
    session_id,
    invocation_id,
    hook_seq,
    transcript_seq,
    step_rank,
    exec_rank,
    model_rank,
    time_diff_us,
    t_cand_rn
  FROM llm_latency_pass2_ranked_cte
  WHERE h_cand_rn = t_cand_rn
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY session_id, invocation_id, hook_seq
    ORDER BY
      h_cand_rn ASC,
      time_diff_us ASC,
      step_rank ASC,
      exec_rank ASC,
      model_rank ASC,
      transcript_seq ASC
  ) = 1
),
llm_latency_pass2_matched_cte AS (
  SELECT
    session_id,
    invocation_id,
    hook_seq,
    transcript_seq
  FROM llm_latency_pass2_candidates_cte
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY session_id, invocation_id, transcript_seq
    ORDER BY
      t_cand_rn ASC,
      time_diff_us ASC,
      step_rank ASC,
      exec_rank ASC,
      model_rank ASC,
      hook_seq ASC
  ) = 1
),
llm_latency_matched_cte AS (
  SELECT
    session_id,
    invocation_id,
    hook_seq,
    transcript_seq
  FROM llm_latency_pass1_matched_cte
  UNION ALL
  SELECT
    session_id,
    invocation_id,
    hook_seq,
    transcript_seq
  FROM llm_latency_pass2_matched_cte
),
llm_latency_explicit_matched_cte AS (
  SELECT
    t.session_id,
    t.invocation_id,
    t.row_seq AS transcript_seq,
    h.model_key AS hook_model
  FROM llm_latency_keyed_cte AS h
  JOIN llm_latency_keyed_cte AS t
    ON h.is_hook_row
    AND t.is_transcript_row
    AND h.session_id = t.session_id
    AND t.fallback_event_id = h.event_id
  QUALIFY ROW_NUMBER() OVER (
    PARTITION BY h.session_id, h.invocation_id, h.row_seq
    ORDER BY
      IF(h.invocation_id = t.invocation_id, 0, 1) ASC,
      COALESCE(ABS(TIMESTAMP_DIFF(h.event_ts, t.event_ts, MICROSECOND)), 9223372036854775807) ASC,
      COALESCE(t.invocation_id, '') ASC,
      t.row_seq ASC
  ) = 1
),
llm_latency_matched_models_cte AS (
  SELECT
    session_id,
    invocation_id,
    transcript_seq,
    hook_model
  FROM llm_latency_explicit_matched_cte
  WHERE hook_model IS NOT NULL
  UNION ALL
  SELECT
    m.session_id,
    m.invocation_id,
    m.transcript_seq,
    IF(
      COUNT(DISTINCT COALESCE(hc.model_key, '__NULL__')) = 1
      AND MIN(COALESCE(hc.model_key, '__NULL__')) = MIN(hw.model_key),
      MIN(hw.model_key),
      NULL
    ) AS hook_model
  FROM llm_latency_matched_cte AS m
  JOIN llm_latency_keyed_cte AS hw
    ON m.session_id = hw.session_id
    AND m.invocation_id = hw.invocation_id
    AND m.hook_seq = hw.row_seq
  JOIN llm_latency_edges_cte AS e
    ON m.session_id = e.session_id
    AND m.invocation_id = e.invocation_id
    AND m.transcript_seq = e.transcript_seq
  LEFT JOIN llm_latency_matched_cte AS mo
    ON e.session_id = mo.session_id
    AND e.invocation_id = mo.invocation_id
    AND e.hook_seq = mo.hook_seq
  JOIN llm_latency_keyed_cte AS hc
    ON e.session_id = hc.session_id
    AND e.invocation_id = hc.invocation_id
    AND e.hook_seq = hc.row_seq
  WHERE hw.model_key IS NOT NULL
    AND (mo.transcript_seq IS NULL OR mo.transcript_seq = m.transcript_seq)
  GROUP BY m.session_id, m.invocation_id, m.transcript_seq
),
llm_latency_cte AS (
  SELECT
    e.project_name,
    COALESCE(e.model_key, mm.hook_model, e.model_name) AS model_name,
    e.elapsed_ms,
    e.ttft_ms
  FROM llm_latency_keyed_cte AS e
  LEFT JOIN llm_latency_matched_models_cte AS mm
    ON e.session_id = mm.session_id
    AND e.invocation_id = mm.invocation_id
    AND e.row_seq = mm.transcript_seq
  LEFT JOIN llm_latency_matched_cte AS m
    ON e.session_id = m.session_id
    AND e.invocation_id = m.invocation_id
    AND e.row_seq = m.hook_seq
  WHERE e.event_type = 'LLM_RESPONSE'
    AND NOT (e.is_hook_row AND (e.has_link OR m.hook_seq IS NOT NULL))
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
-- `error_rows` leaves out a failed call's hook row that its transcript row links.
WITH turn_event_id_deduped_cte AS (
  SELECT
    event_id,
    agent,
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
      NULLIF(event_id, '') IS NOT NULL,
      FIRST_VALUE(
        NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '')
      ) OVER (
        PARTITION BY event_id, timestamp
        ORDER BY
          IF(NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') IS NOT NULL, 0, 1) ASC,
          NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') ASC
      ),
      NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '')
    ) AS fallback_event_id
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE timestamp BETWEEN @start AND @end
    AND invocation_id IS NOT NULL
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (
      PARTITION BY event_id
      ORDER BY timestamp ASC, CASE WHEN event_type = 'LLM_ERROR' THEN 0 ELSE 1 END ASC
    ) = 1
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
    status AS event_status,
    COALESCE(
      event_id IN (
        SELECT fallback_event_id
        FROM turn_event_id_deduped_cte
        WHERE fallback_event_id IS NOT NULL
      ),
      FALSE
    ) AS is_linked_hook_row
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
  COUNTIF(event_status = 'ERROR' AND NOT is_linked_hook_row) AS error_rows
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
-- `error_rows` leaves out a failed call's hook row that its transcript row links.
WITH daily_event_id_deduped_cte AS (
  SELECT
    event_id,
    timestamp,
    agent,
    session_id,
    event_type,
    attributes,
    is_truncated,
    status,
    IF(
      NULLIF(event_id, '') IS NOT NULL,
      FIRST_VALUE(
        NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '')
      ) OVER (
        PARTITION BY event_id, timestamp
        ORDER BY
          IF(NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') IS NOT NULL, 0, 1) ASC,
          NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '') ASC
      ),
      NULLIF(JSON_VALUE(attributes, '$.fallback_event_id'), '')
    ) AS fallback_event_id
  FROM `{PROJECT}.{DATASET}.{TABLE}`
  WHERE timestamp BETWEEN @start AND @end
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (
      PARTITION BY event_id
      ORDER BY timestamp ASC, CASE WHEN event_type = 'LLM_ERROR' THEN 0 ELSE 1 END ASC
    ) = 1
),
daily_health_cte AS (
  SELECT
    DATE(timestamp) AS event_day,
    agent AS project_name,
    JSON_VALUE(attributes, '$.writer.version') AS plugin_version,
    JSON_VALUE(attributes, '$.privacy_mode') AS privacy_mode,
    session_id,
    is_truncated,
    status AS event_status,
    COALESCE(
      event_id IN (
        SELECT fallback_event_id
        FROM daily_event_id_deduped_cte
        WHERE fallback_event_id IS NOT NULL
      ),
      FALSE
    ) AS is_linked_hook_row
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
  COUNTIF(event_status = 'ERROR' AND NOT is_linked_hook_row) AS error_rows
FROM daily_health_cte
GROUP BY event_day, agy_project, plugin_version, privacy_mode
ORDER BY event_day DESC, rows_written DESC;
