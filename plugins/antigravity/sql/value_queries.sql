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

-- Value, adoption, reliability, governance, and estimated ROI analytical
-- queries for the Antigravity BigQuery Agent Analytics plugin.
--
-- Prerequisites:
--   Deploy all views in `sql/views/*.sql` and `sql/model_pricing.sql` first.
--
-- Replace {PROJECT}, {RAW_DATASET} (same as {DATASET} in single-dataset
-- setups; set to your restricted raw dataset such as `agent_analytics_raw`
-- when using Recipe C Authorized Views), and {DATASET}, and bind half-open
-- `[start, end)` UTC day-aligned query parameters:
--   @start  TIMESTAMP  (inclusive; e.g. TIMESTAMP_TRUNC(TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 28 DAY), DAY))
--   @end    TIMESTAMP  (exclusive; e.g. TIMESTAMP_TRUNC(TIMESTAMP_ADD(CURRENT_TIMESTAMP(), INTERVAL 1 DAY), DAY)
--                       to include today cleanly, or TIMESTAMP_TRUNC(CURRENT_TIMESTAMP(), DAY) for complete UTC days)
--
-- Performance and windowing notes:
--   - All views built on `v_antigravity_events_dedup` apply cross-day
--     `PARTITION BY event_id` deduplication, so BigQuery scans full table
--     history unless daily rollups are materialized into partitioned summary
--     tables (see `dashboards/looker_studio/README.md`).
--   - Every query uses half-open `[start, end)` bounds (`timestamp >= @start
--     AND timestamp < @end` on raw-event queries 1 and 5; a symmetric 1-day
--     lookback before `@start` and 1-day lookahead after `@end` with
--     completion-time filter `turn_end_timestamp >= @start AND
--     turn_end_timestamp < @end` on query 4 so midnight-crossing turns keep
--     their earlier steps and post-Stop late-flushed rows within 24 hours of
--     completion; `event_date >= DATE(@start) AND event_date < DATE(@end)` on
--     daily-view queries 2, 3, and 6). When `@start` and `@end` are UTC
--     day-aligned (`TIMESTAMP_TRUNC(..., DAY)`), all 6 queries cover the exact
--     same UTC day set with zero midnight double-counting (for Query 4,
--     guaranteed for turns whose start, late post-Stop rows, and any duplicate
--     Stop fall within 24 hours of completion; more generally, each run
--     evaluates only rows inside its `[@start - 1 DAY, @end + 1 DAY)` scan
--     window, so a duplicate Stop or late post-Stop row with no intervening
--     turn-start is suppressed or folded whenever the original completion
--     still falls inside that scan window, and is evaluated on its own only
--     when the original falls outside it).
--   - Query 1 buckets by `WEEK(MONDAY)`: the first and last weeks may be
--     partial boundary weeks when `@start` or `@end` falls mid-week.
--   - Queries 1 and 6 exclude unattributed `(unknown)` / empty `user_id` rows
--     from active developer counts and per-developer productivity summaries.
--
-- All USD figures reported by Query 2 are ESTIMATED spend and ESTIMATED
-- prompt-cache savings derived from `antigravity_model_pricing`.

-- 1. Weekly adoption and unique active developers by agy_project.
--    Note: boundary weeks may be partial if @start or @end falls mid-week.
WITH weekly_events_cte AS (
  SELECT
    DATE_TRUNC(event_date, WEEK(MONDAY)) AS week_start,
    event_date,
    agy_project,
    user_id,
    session_id,
    event_type,
    prompt_token_count,
    cached_content_token_count,
    total_token_count
  FROM `{PROJECT}.{RAW_DATASET}.v_antigravity_events_dedup`
  WHERE timestamp >= @start
    AND timestamp < @end
)
SELECT
  week_start,
  agy_project,
  COUNT(
    DISTINCT IF(
      user_id IS NOT NULL AND user_id != '' AND user_id != '(unknown)',
      user_id,
      NULL
    )
  ) AS active_developers,
  COUNT(DISTINCT event_date) AS active_days,
  COUNT(DISTINCT session_id) AS sessions,
  COUNTIF(event_type = 'INVOCATION_COMPLETED') AS turns,
  COUNTIF(event_type = 'LLM_RESPONSE') AS llm_calls,
  COUNTIF(event_type = 'TOOL_COMPLETED') AS tool_calls,
  SUM(IF(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), COALESCE(total_token_count, 0), 0)) AS total_token_count,
  ROUND(
    SAFE_DIVIDE(
      SUM(IF(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), COALESCE(cached_content_token_count, 0), 0)),
      SUM(IF(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), COALESCE(prompt_token_count, 0), 0))
    ),
    4
  ) AS cache_hit_share
FROM weekly_events_cte
GROUP BY week_start, agy_project
ORDER BY week_start DESC, active_developers DESC, sessions DESC;

-- 2. Estimated USD spend and prompt-cache savings by agy_project and model.
WITH estimated_cost_window_cte AS (
  SELECT
    agy_project,
    model,
    llm_calls,
    llm_errors,
    prompt_token_count,
    uncached_input_token_count,
    cached_content_token_count,
    cache_creation_input_token_count,
    candidates_token_count,
    total_token_count,
    has_pricing_rate,
    estimated_usd_spend,
    estimated_cache_savings_usd,
    estimated_net_cache_savings_usd
  FROM `{PROJECT}.{DATASET}.v_antigravity_daily_estimated_cost`
  WHERE event_date >= DATE(@start)
    AND event_date < DATE(@end)
)
SELECT
  agy_project,
  model,
  SUM(llm_calls) AS llm_calls,
  SUM(llm_errors) AS llm_errors,
  SUM(IF(NOT has_pricing_rate, llm_calls + llm_errors, 0)) AS unpriced_llm_calls,
  SUM(prompt_token_count) AS prompt_token_count,
  SUM(uncached_input_token_count) AS uncached_input_token_count,
  SUM(cached_content_token_count) AS cached_content_token_count,
  SUM(cache_creation_input_token_count) AS cache_creation_input_token_count,
  SUM(candidates_token_count) AS candidates_token_count,
  SUM(total_token_count) AS total_token_count,
  ROUND(
    SAFE_DIVIDE(SUM(cached_content_token_count), SUM(prompt_token_count)),
    4
  ) AS cache_hit_share,
  ROUND(SUM(estimated_usd_spend), 4) AS estimated_usd_spend,
  ROUND(SUM(estimated_cache_savings_usd), 4) AS estimated_cache_savings_usd,
  ROUND(SUM(estimated_net_cache_savings_usd), 4) AS estimated_net_cache_savings_usd
FROM estimated_cost_window_cte
GROUP BY agy_project, model
ORDER BY estimated_usd_spend DESC NULLS LAST, total_token_count DESC;

-- 3. Tool friction hotspots: highest failure counts and non-zero exit codes
--    by agy_project and tool_name.
WITH tool_health_window_cte AS (
  SELECT
    agy_project,
    tool_name,
    calls,
    failures,
    nonzero_exit_codes,
    total_latency_ms,
    timed_calls,
    p95_latency_ms
  FROM `{PROJECT}.{DATASET}.v_antigravity_tool_health`
  WHERE event_date >= DATE(@start)
    AND event_date < DATE(@end)
)
SELECT
  agy_project,
  tool_name,
  SUM(calls) AS calls,
  SUM(failures) AS failures,
  ROUND(SAFE_DIVIDE(SUM(failures) * 100.0, SUM(calls)), 2) AS fail_rate_pct,
  SUM(nonzero_exit_codes) AS nonzero_exit_codes,
  SUM(timed_calls) AS timed_calls,
  -- Exact multi-day weighted average latency across timed tool calls only.
  ROUND(
    SAFE_DIVIDE(SUM(total_latency_ms), SUM(timed_calls)),
    1
  ) AS weighted_avg_latency_ms,
  MAX(p95_latency_ms) AS peak_daily_p95_latency_ms
FROM tool_health_window_cte
GROUP BY agy_project, tool_name
ORDER BY failures DESC, nonzero_exit_codes DESC, calls DESC;

-- 4. Multi-step turn complexity and INVOCATION_COMPLETED latency percentiles
--    (p50 / p95) by agy_project.
--    Reads a symmetric 1-day lookback before @start (`TIMESTAMP_SUB(@start,
--    INTERVAL 1 DAY)`) and 1-day lookahead after @end (`TIMESTAMP_ADD(@end,
--    INTERVAL 1 DAY)`). Because `v_antigravity_events_dedup` does not expose a
--    cross-path Stop execution sequence column, Query 4 delimits episodes on a
--    reused `(agy_project, session_id, invocation_id)` by turn-start events
--    (`USER_MESSAGE_RECEIVED` / `INVOCATION_STARTING`) and orders equal-
--    timestamp rows causally (`USER_MESSAGE_RECEIVED` -> `INVOCATION_STARTING`
--    -> work/response rows -> `INVOCATION_COMPLETED`, then ascending
--    `step_index` with NULLs last, then `event_id`):
--      - Suppresses duplicate `INVOCATION_COMPLETED` deliveries that have no
--        intervening turn-start event (ignoring non-turn-start rows such as
--        `AGENT_RESPONSE` or late-flushed `LLM_*` / `TOOL_*` steps after Stop),
--        while keeping the first completion (including completion-only
--        invocations with zero turn-start rows in the scanned window).
--      - Segments surviving completions into episodes (`raw_turn_seq`), then
--        folds per-episode trailing rows arriving after a completion and before
--        the next `USER_MESSAGE_RECEIVED` / `INVOCATION_STARTING` back into the
--        preceding completed episode (`raw_turn_seq - 1`). Because folding is
--        purely local to each episode (no window-global completion maximum),
--        adjacent UTC-day windows remain strictly additive for all turns whose
--        start, late post-Stop rows, and any duplicate Stop fall within 24
--        hours of the episode's completion, and an unfinished next turn that
--        emits `USER_MESSAGE_RECEIVED` or `INVOCATION_STARTING` stays in its
--        own uncompleted episode and is excluded.
--      - Filters on `turn_end_timestamp >= @start AND turn_end_timestamp <
--        @end` so turns starting up to 1 day before @start or flushing late
--        post-Stop rows up to 1 day after @end retain their full episode
--        metrics while episodes completing outside `[@start, @end)` are
--        excluded.
--    Known timing caveats on a reused `(agy_project, session_id, invocation_id)`:
--      - A second real turn that emits no turn-start row
--        (`USER_MESSAGE_RECEIVED` / `INVOCATION_STARTING`) merges into the
--        preceding episode (its steps fold into the first turn and its
--        `INVOCATION_COMPLETED` is suppressed as a duplicate).
--      - A duplicate Stop redelivered after the next turn's turn-start
--        (`USER_MESSAGE_RECEIVED` / `INVOCATION_STARTING`) but before that
--        turn's real completion is counted as that turn's completion while the
--        real completion is suppressed.
--      - Because a single 0ms turn requires turn-start rows to sort ahead of
--        `INVOCATION_COMPLETED`, if a reused invocation's next turn emits
--        `USER_MESSAGE_RECEIVED` / `INVOCATION_STARTING` at the exact same
--        microsecond timestamp as the previous turn's `INVOCATION_COMPLETED`,
--        that start sorts before the prior completion: the next turn merges
--        into the previous episode, its completion is dropped as a duplicate,
--        and the merged turn reports the first completion's latency.
--      - Cross-day dedup and post-Stop folding operate over that run's
--        `[@start - 1 DAY, @end + 1 DAY)` scan window
--        (`TIMESTAMP_SUB(@start, INTERVAL 1 DAY)` to
--        `TIMESTAMP_ADD(@end, INTERVAL 1 DAY)`). That guarantees dedup and
--        folding within 24 hours of completion; a duplicate Stop, late
--        post-Stop row, or reused-`invocation_id` completion with no
--        intervening turn-start is evaluated on its own only when the
--        original completion falls outside that run's scan window (for
--        example, a 30-hour-late duplicate with no intervening turn-start is
--        still suppressed in a 1-day query when the original stays inside
--        `[@start - 1 DAY, @end + 1 DAY)`, and a 48-hour-late one with no
--        intervening turn-start is suppressed in a multi-day query covering
--        both).
WITH turn_window_events_cte AS (
  SELECT
    agy_project,
    session_id,
    invocation_id,
    event_id,
    event_type,
    timestamp,
    step_index,
    status,
    total_token_count,
    total_latency_ms,
    CASE
      WHEN event_type = 'USER_MESSAGE_RECEIVED' THEN 0
      WHEN event_type = 'INVOCATION_STARTING' THEN 1
      WHEN event_type = 'INVOCATION_COMPLETED' THEN 3
      ELSE 2
    END AS event_order_rank
  FROM `{PROJECT}.{RAW_DATASET}.v_antigravity_events_dedup`
  WHERE timestamp >= TIMESTAMP_SUB(@start, INTERVAL 1 DAY)
    AND timestamp < TIMESTAMP_ADD(@end, INTERVAL 1 DAY)
    AND NULLIF(session_id, '') IS NOT NULL
    AND NULLIF(invocation_id, '') IS NOT NULL
),
turn_starts_cte AS (
  SELECT
    agy_project,
    session_id,
    invocation_id,
    event_id,
    event_type,
    timestamp,
    step_index,
    status,
    total_token_count,
    total_latency_ms,
    event_order_rank,
    SUM(
      CASE
        WHEN event_type IN ('USER_MESSAGE_RECEIVED', 'INVOCATION_STARTING') THEN 1
        ELSE 0
      END
    ) OVER (
      PARTITION BY agy_project, session_id, invocation_id
      ORDER BY
        timestamp ASC,
        event_order_rank ASC,
        CASE WHEN step_index IS NOT NULL THEN 0 ELSE 1 END ASC,
        step_index ASC,
        COALESCE(event_id, '') ASC
      ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    ) AS cum_turn_starts
  FROM turn_window_events_cte
),
completion_markers_cte AS (
  SELECT
    agy_project,
    session_id,
    invocation_id,
    event_id,
    event_type,
    timestamp,
    step_index,
    status,
    total_token_count,
    total_latency_ms,
    event_order_rank,
    cum_turn_starts,
    MAX(
      CASE WHEN event_type = 'INVOCATION_COMPLETED' THEN cum_turn_starts END
    ) OVER (
      PARTITION BY agy_project, session_id, invocation_id
      ORDER BY
        timestamp ASC,
        event_order_rank ASC,
        CASE WHEN step_index IS NOT NULL THEN 0 ELSE 1 END ASC,
        step_index ASC,
        COALESCE(event_id, '') ASC
      ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
    ) AS last_completion_turn_starts
  FROM turn_starts_cte
),
turn_raw_events_cte AS (
  SELECT
    agy_project,
    session_id,
    invocation_id,
    event_id,
    event_type,
    timestamp,
    step_index,
    status,
    total_token_count,
    total_latency_ms,
    event_order_rank,
    COALESCE(
      SUM(CASE WHEN event_type = 'INVOCATION_COMPLETED' THEN 1 ELSE 0 END) OVER (
        PARTITION BY agy_project, session_id, invocation_id
        ORDER BY
          timestamp ASC,
          event_order_rank ASC,
          CASE WHEN step_index IS NOT NULL THEN 0 ELSE 1 END ASC,
          step_index ASC,
          COALESCE(event_id, '') ASC
        ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
      ),
      0
    ) AS raw_turn_seq
  FROM completion_markers_cte
  WHERE NOT (
    COALESCE(event_type, '') = 'INVOCATION_COMPLETED'
    AND last_completion_turn_starts IS NOT NULL
    AND cum_turn_starts = last_completion_turn_starts
  )
),
turn_episode_starts_cte AS (
  SELECT
    agy_project,
    session_id,
    invocation_id,
    event_type,
    timestamp,
    status,
    total_token_count,
    total_latency_ms,
    raw_turn_seq,
    SUM(
      CASE
        WHEN event_type IN ('USER_MESSAGE_RECEIVED', 'INVOCATION_STARTING') THEN 1
        ELSE 0
      END
    ) OVER (
      PARTITION BY agy_project, session_id, invocation_id, raw_turn_seq
      ORDER BY
        timestamp ASC,
        event_order_rank ASC,
        CASE WHEN step_index IS NOT NULL THEN 0 ELSE 1 END ASC,
        step_index ASC,
        COALESCE(event_id, '') ASC
      ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
    ) AS episode_turn_starts
  FROM turn_raw_events_cte
),
turn_events_cte AS (
  SELECT
    agy_project,
    session_id,
    invocation_id,
    event_type,
    timestamp,
    status,
    total_token_count,
    total_latency_ms,
    CASE
      WHEN raw_turn_seq > 0 AND episode_turn_starts = 0 THEN raw_turn_seq - 1
      ELSE raw_turn_seq
    END AS turn_seq
  FROM turn_episode_starts_cte
),
turn_summary_cte AS (
  SELECT
    agy_project,
    session_id,
    invocation_id,
    turn_seq,
    MIN(IF(event_type = 'INVOCATION_COMPLETED', timestamp, NULL)) AS turn_end_timestamp,
    COUNTIF(event_type = 'LLM_RESPONSE') AS turn_llm_calls,
    COUNTIF(event_type = 'TOOL_COMPLETED') AS turn_tool_calls,
    COUNTIF(event_type = 'TOOL_COMPLETED' AND status = 'ERROR') AS turn_tool_failures,
    SUM(IF(event_type IN ('LLM_RESPONSE', 'LLM_ERROR'), COALESCE(total_token_count, 0), 0)) AS turn_tokens,
    MAX(IF(event_type = 'INVOCATION_COMPLETED', total_latency_ms, NULL)) AS turn_latency_ms,
    COUNTIF(status = 'ERROR') AS turn_error_rows
  FROM turn_events_cte
  GROUP BY agy_project, session_id, invocation_id, turn_seq
)
SELECT
  agy_project,
  COUNT(*) AS completed_turns,
  COUNTIF(turn_tool_calls >= 2) AS multi_step_turns,
  ROUND(SAFE_DIVIDE(COUNTIF(turn_tool_calls >= 2) * 100.0, COUNT(*)), 2) AS multi_step_share_pct,
  COUNTIF(turn_error_rows > 0) AS turns_with_errors,
  ROUND(AVG(turn_llm_calls), 2) AS avg_llm_calls_per_turn,
  ROUND(AVG(turn_tool_calls), 2) AS avg_tool_calls_per_turn,
  ROUND(AVG(turn_tool_failures), 2) AS avg_tool_failures_per_turn,
  ROUND(AVG(turn_tokens), 1) AS avg_tokens_per_turn,
  APPROX_QUANTILES(turn_latency_ms, 100)[SAFE_OFFSET(50)] AS p50_turn_latency_ms,
  APPROX_QUANTILES(turn_latency_ms, 100)[SAFE_OFFSET(95)] AS p95_turn_latency_ms
FROM turn_summary_cte
WHERE turn_end_timestamp >= @start
  AND turn_end_timestamp < @end
GROUP BY agy_project
ORDER BY completed_turns DESC;

-- 5. Privacy mode, truncation, error, and redaction audit across workspaces.
WITH governance_events_cte AS (
  SELECT
    agy_project,
    COALESCE(NULLIF(privacy_mode, ''), 'unknown') AS effective_privacy_mode,
    COALESCE(NULLIF(plugin_version, ''), 'unknown') AS effective_plugin_version,
    session_id,
    is_truncated,
    status,
    COALESCE(
      SAFE_CAST(JSON_VALUE(attributes, '$.redaction.values') AS INT64),
      0
    ) AS redacted_value_count
  FROM `{PROJECT}.{RAW_DATASET}.v_antigravity_events_dedup`
  WHERE timestamp >= @start
    AND timestamp < @end
)
SELECT
  agy_project,
  effective_privacy_mode AS privacy_mode,
  effective_plugin_version AS plugin_version,
  COUNT(DISTINCT session_id) AS sessions,
  COUNT(*) AS total_events,
  COUNTIF(is_truncated) AS truncated_rows,
  ROUND(SAFE_DIVIDE(COUNTIF(is_truncated) * 100.0, COUNT(*)), 2) AS truncation_rate_pct,
  COUNTIF(status = 'ERROR') AS error_rows,
  ROUND(SAFE_DIVIDE(COUNTIF(status = 'ERROR') * 100.0, COUNT(*)), 2) AS error_rate_pct,
  COUNTIF(redacted_value_count > 0) AS redacted_rows,
  SUM(redacted_value_count) AS total_redacted_values
FROM governance_events_cte
GROUP BY agy_project, privacy_mode, plugin_version
ORDER BY total_events DESC, agy_project ASC;

-- 6. Per-developer productivity, tool success rate, and prompt-cache
--    efficiency summary (excludes unattributed '(unknown)' / empty user_id rows).
--    Note: `daily_session_count` sums distinct sessions per UTC day from
--    `v_antigravity_daily_usage_by_user`; a single session spanning UTC
--    midnight counts on each day it was active.
WITH developer_usage_window_cte AS (
  SELECT
    event_date,
    user_id,
    agy_project,
    sessions,
    turns,
    llm_calls,
    tool_calls,
    tool_failures,
    prompt_token_count,
    cached_content_token_count,
    cache_creation_input_token_count,
    candidates_token_count,
    total_token_count
  FROM `{PROJECT}.{DATASET}.v_antigravity_daily_usage_by_user`
  WHERE event_date >= DATE(@start)
    AND event_date < DATE(@end)
    AND user_id IS NOT NULL
    AND user_id != ''
    AND user_id != '(unknown)'
)
SELECT
  user_id,
  agy_project,
  COUNT(DISTINCT event_date) AS active_days,
  SUM(sessions) AS daily_session_count,
  SUM(turns) AS turns,
  SUM(llm_calls) AS llm_calls,
  SUM(tool_calls) AS tool_calls,
  SUM(tool_failures) AS tool_failures,
  ROUND(
    SAFE_DIVIDE((SUM(tool_calls) - SUM(tool_failures)) * 100.0, SUM(tool_calls)),
    2
  ) AS tool_success_rate_pct,
  SUM(prompt_token_count) AS prompt_token_count,
  SUM(cached_content_token_count) AS cached_content_token_count,
  SUM(cache_creation_input_token_count) AS cache_creation_input_token_count,
  SUM(candidates_token_count) AS candidates_token_count,
  SUM(total_token_count) AS total_token_count,
  ROUND(
    SAFE_DIVIDE(SUM(cached_content_token_count), SUM(prompt_token_count)),
    4
  ) AS cache_hit_share
FROM developer_usage_window_cte
GROUP BY user_id, agy_project
ORDER BY turns DESC, total_token_count DESC;
