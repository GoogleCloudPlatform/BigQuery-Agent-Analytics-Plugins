---
name: bqaa-setup
description: Guided setup, per-project routing, diagnostics, and troubleshooting for the BigQuery Agent Analytics plugin (agent_events v2).
---

# BigQuery Agent Analytics Setup

Use this skill when the user wants to configure, enable, inspect, flush, import, or troubleshoot BigQuery Agent Analytics telemetry for their workspaces.

## Safety Rules

- Telemetry is **off by default** until explicitly enabled in user-global config (`~/.gemini/config/bqaa.json`) or via `BQAA_TRACE_ENABLED=true` with destination settings.
- Never print or store raw OAuth access tokens in config files, logs, or chat output.
- Workspace-local configs (`.agents/bqaa.json`, `_agents/bqaa.json`, `.bqaa.json`) are **safe-by-default and tighten-only**: they may opt out (`enabled: false`), tighten privacy (`privacy_mode: "metadata_only"`), enable dry-run (`dry_run: true`), or set safe metadata (`agy_project`, `tags`, `auto_create_table`). They can never turn tracing on, weaken `metadata_only` to `full`, or disable `dry_run`.
- Workspace-local destination overrides (`gcp_project`, `dataset`, `table`, `location`) are ignored by default unless `~/.gemini/config/bqaa.json` explicitly sets `"allow_workspace_destination_override": true`. Credential commands, spool/state paths, user IDs, hostname recording, and endpoints live strictly in user-global config or environment variables.

## Quick Setup Workflow

Run commands using the plugin's operator CLI (`scripts/bqaa_agy.py` inside the installed plugin directory, typically `~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py`):

1. **Check current status and resolved config for the active workspace**:
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py status --workspace "$PWD"
   ```

2. **Enable telemetry for a workspace (global registry, longest-prefix routing)**:
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py enable \
     --workspace "$PWD" \
     --gcp-project "<YOUR_GCP_PROJECT>" \
     --dataset "agent_analytics" \
     --agy-project "<YOUR_PROJECT_LABEL>"
   ```
   Add `--privacy-mode metadata_only` to omit prompt text, model responses, tool arguments/results, and absolute paths while keeping token counts, latency, tool names, and status codes.
   `enable --workspace "$PWD" --gcp-project ... --dataset ...` registers and enables tracing in user-global `~/.gemini/config/bqaa.json`. Adding `--local` writes only tighten-only workspace metadata/overrides (such as `agy_project`, `privacy_mode: "metadata_only"`, `dry_run: true`, or `tags`) to `.agents/bqaa.json` and does **not** enable tracing on its own.

3. **Verify plugin health and BigQuery connectivity**:
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py doctor --workspace "$PWD"
   ```
   Offline, `credentials_detected` passes only for a credential source the drainer will actually use: `BQAA_ACCESS_TOKEN`, an explicit `access_token_command` whose executable resolves, or (with no explicit command, the default) an Application Default Credentials file or `gcloud` on `PATH`. Pass `--live` to fetch a token through that same chain and verify BigQuery dataset/table reachability.

4. **Create or refresh the 5 canonical analytics views in BigQuery**:
   The raw `agent_events` table must exist before `init-views` runs, because BigQuery rejects a view whose source table is missing. Create it with an initial `flush` (step 5) once at least one event is spooled (with the default `"auto_create_table": true`, the first insert creates the table in an existing dataset), or pre-create it from `sql/agent_events_ddl.sql` in the plugin directory.
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py init-views --workspace "$PWD" --dry-run --print-sql
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py init-views --workspace "$PWD"
   ```
   `--dry-run --print-sql` renders the 5 view queries for review without OAuth or network calls. Deploys `v_antigravity_events_dedup` into the configured raw dataset first, then creates or updates the 4 rollup views in dependency order (pass `--views-dataset <reporting_dataset>` to place the 4 rollup views in a separate Authorized Views reporting dataset). Refuses to overwrite an existing base `TABLE` on name collision.

5. **Flush pending spool files or replay dead-letter files**:
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py flush --workspace "$PWD"
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py backfill --workspace "$PWD"
   ```
   If a background drainer is already sending rows, `flush` can report that destination as `locked`. Add `--wait --timeout 60` to wait for it (up to 60 seconds in total) and then drain what remains.

6. **Import historical transcripts**:
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py import \
     /path/to/transcript_full.jsonl --workspace "$PWD" --dry-run
   ```
   Remove `--dry-run` to enqueue rows into the local spool with deterministic deduplication IDs, and pass `--flush` to send them to BigQuery immediately (otherwise spooled rows wait until the next `flush` or background drain).

7. **Disable or emergency kill switch**:
   - Disable the current workspace: `bqaa_agy.py disable --workspace "$PWD"`
   - Disable globally: `bqaa_agy.py disable --global`
   - Immediate environment kill switch: `export BQAA_TRACE_ENABLED=false`

## Querying `TOOL_COMPLETED` Events (Late-Flush Deduplication)

When a `PostToolUse` hook fires before the transcript has flushed the tool step (for example on background commands or large transcript backlogs), the hook emits an immediate fallback row with `JSON_VALUE(attributes, '$.transcript_pending') = 'true'`. Once the transcript flushes, the authoritative transcript row (carrying recovered `exit_code`, `status`, and result text) is emitted without `transcript_pending`.

When aggregating `TOOL_COMPLETED` counts or error rates in SQL, deduplicate per `(session_id, JSON_VALUE(attributes, '$.step_index'))` and prefer rows where `JSON_VALUE(attributes, '$.transcript_pending') IS DISTINCT FROM 'true'` (falling back to the pending row only when no authoritative transcript row exists).
