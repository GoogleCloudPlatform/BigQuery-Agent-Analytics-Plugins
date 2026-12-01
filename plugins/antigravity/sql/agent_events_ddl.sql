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

-- BigQuery Agent Analytics `agent_events` table, schema version 2 (17 columns,
-- with `event_id`). Matches the standard ADK BigQuery Agent Analytics schema
-- (https://adk.dev/integrations/bigquery-agent-analytics/) so ADK agents,
-- other coding-agent plugins, and the Antigravity plugin can share one table.
--
-- Replace {PROJECT}, {DATASET}, and {TABLE} before running with
-- `bq query --use_legacy_sql=false` or in the BigQuery Studio console.
--
-- The plugin creates this table automatically on first write when it is
-- missing (auto_create_table = true by default); the dataset must exist first.

CREATE TABLE IF NOT EXISTS `{PROJECT}.{DATASET}.{TABLE}` (
  timestamp TIMESTAMP NOT NULL OPTIONS (description = "The UTC time at which the event was logged."),
  event_id STRING OPTIONS (description = "Unique ID assigned before enqueue; also the insertAll insertId. The dedup key."),
  event_type STRING OPTIONS (description = "The type of event (e.g. 'LLM_RESPONSE', 'TOOL_COMPLETED')."),
  agent STRING OPTIONS (description = "The Antigravity project (agy_project) or agent identifier associated with the event."),
  session_id STRING OPTIONS (description = "The coding-agent conversation or session id."),
  invocation_id STRING OPTIONS (description = "The turn (invocation) id within the session."),
  user_id STRING OPTIONS (description = "The user associated with the session."),
  trace_id STRING OPTIONS (description = "32-char hex trace id, one per main-loop turn."),
  span_id STRING OPTIONS (description = "16-char hex span id for this operation."),
  parent_span_id STRING OPTIONS (description = "16-char hex span id of the immediate caller."),
  content JSON OPTIONS (description = "The event-specific payload."),
  content_parts ARRAY<STRUCT<
    mime_type STRING,
    uri STRING,
    object_ref STRUCT<
      uri STRING,
      version STRING,
      authorizer STRING,
      details JSON
    >,
    text STRING,
    part_index INT64,
    part_attributes STRING,
    storage_mode STRING
  >> OPTIONS (description = "Detailed content parts for multi-modal data. Empty for this plugin."),
  attributes JSON OPTIONS (description = "Metadata: model, usage_metadata, writer, agy_project, privacy_mode, tags."),
  latency_ms JSON OPTIONS (description = "Latency measurements (total_ms, time_to_first_token_ms)."),
  status STRING OPTIONS (description = "'OK' or 'ERROR'."),
  error_message STRING OPTIONS (description = "Sanitized error or termination diagnostic."),
  is_truncated BOOLEAN OPTIONS (description = "True when content or metadata was truncated.")
)
PARTITION BY DATE(timestamp)
CLUSTER BY event_type, agent, user_id;

-- Upgrade helper for schema version 1 tables that lack `event_id`:
ALTER TABLE `{PROJECT}.{DATASET}.{TABLE}` ADD COLUMN IF NOT EXISTS event_id STRING;
