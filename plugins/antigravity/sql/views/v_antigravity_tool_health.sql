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

-- Daily Antigravity tool reliability, non-zero exit codes, and latency
-- percentiles rolled up by (event_date, agy_project, tool_name) from
-- canonically deduplicated TOOL_COMPLETED rows. Exposes `total_latency_ms`
-- and `timed_calls` so multi-day weighted averages exclude untimed calls.
--
-- Deploy `v_antigravity_events_dedup.sql` before deploying this view.
-- Replace {PROJECT}, {RAW_DATASET} (same as {DATASET} for single-dataset
-- setups, or your raw dataset for separate Authorized Views isolation), and
-- {DATASET} before running with `bq query --use_legacy_sql=false`.

CREATE OR REPLACE VIEW `{PROJECT}.{DATASET}.v_antigravity_tool_health`
OPTIONS (
  description = 'Daily Antigravity TOOL_COMPLETED call volume, failures, failure rate, non-zero exit codes, total_latency_ms/timed_calls for exact multi-day weighted averages, and p50/p95/avg latency per (event_date, agy_project, tool_name).'
)
AS
WITH tool_events_cte AS (
  SELECT
    event_date,
    agy_project,
    COALESCE(NULLIF(tool_name, ''), 'unknown') AS tool_label,
    status,
    exit_code,
    total_latency_ms AS latency_total_ms
  FROM `{PROJECT}.{RAW_DATASET}.v_antigravity_events_dedup`
  WHERE event_type = 'TOOL_COMPLETED'
)
SELECT
  event_date,
  agy_project,
  tool_label AS tool_name,
  COUNT(*) AS calls,
  COUNTIF(status = 'ERROR') AS failures,
  ROUND(SAFE_DIVIDE(COUNTIF(status = 'ERROR') * 100.0, COUNT(*)), 2) AS fail_rate_pct,
  COUNTIF(exit_code IS NOT NULL AND exit_code != 0) AS nonzero_exit_codes,
  SUM(latency_total_ms) AS total_latency_ms,
  COUNT(latency_total_ms) AS timed_calls,
  APPROX_QUANTILES(latency_total_ms, 100)[SAFE_OFFSET(50)] AS p50_latency_ms,
  APPROX_QUANTILES(latency_total_ms, 100)[SAFE_OFFSET(95)] AS p95_latency_ms,
  ROUND(AVG(latency_total_ms), 1) AS avg_latency_ms
FROM tool_events_cte
GROUP BY event_date, agy_project, tool_name;
