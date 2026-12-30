---
name: bqaa-setup
description: Guided setup, per-project routing, diagnostics, and troubleshooting for the BigQuery Agent Analytics plugin (agent_events v2).
---

# BigQuery Agent Analytics Setup

Use this skill when the user wants to configure, enable, inspect, flush, import, or troubleshoot BigQuery Agent Analytics telemetry for their workspaces.

## Safety Rules

- Telemetry is **off by default** until explicitly enabled in user-global config (`~/.gemini/config/bqaa.json`) or via `BQAA_TRACE_ENABLED=true` with destination settings. A user-global config that exists but cannot be read safely (a path through a symlink to nothing included), or whose `~` cannot be expanded, keeps telemetry off, in `dry_run` and `metadata_only`, even with `BQAA_TRACE_ENABLED=true`, until it is fixed; `bqaa_agy.py status` lists it under `warnings`.
- Never print or store raw OAuth access tokens in config files, logs, or chat output.
- Workspace-local configs (`.agents/bqaa.json`, `_agents/bqaa.json`, `.bqaa.json`) are **safe-by-default and tighten-only**: they may opt out (`enabled: false`), tighten privacy (`privacy_mode: "metadata_only"`), enable dry-run (`dry_run: true`), or set safe metadata (`agy_project`, `tags`, `auto_create_table`). They can never turn tracing on, weaken `metadata_only` to `full`, or disable `dry_run`.
- Workspace-local destination overrides (`gcp_project`, `dataset`, `table`, `location`) are ignored by default unless `~/.gemini/config/bqaa.json` explicitly sets `"allow_workspace_destination_override": true`. Credential commands, spool/state paths, user IDs, hostname recording, and endpoints live strictly in user-global config or environment variables.

## Quick Setup Workflow

Run commands using the plugin's operator CLI (`scripts/bqaa_agy.py` inside the installed plugin directory, typically `~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py`):

1. **Guided onboarding wizard (`init`) — recommended for first-time setup**:

   For interactive terminal setup (prompts for GCP project, dataset, table, `agy_project`, `privacy_mode`, and optional `--partition-expiration-days`, then writes a workspace-scoped `projects[<workspace>]` entry inside user-global `~/.gemini/config/bqaa.json` atomically with `0600` permissions — or global `defaults` with `--global` — runs `doctor --live`, and sends a synthetic `AGENT_STARTING` smoke event to verify the streaming `insertAll` acknowledgment):
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py init --workspace "$PWD"
   ```

   When driving setup from an Antigravity agent session, ask the user for their GCP project ID, target dataset/table (default `agent_analytics.agent_events`), `agy_project` label, `privacy_mode` (`full` or `metadata_only`), and optional partition retention in days (`1`–`36500`; blank/`none`/`off` for no expiration or to clear an existing setting), then run `init` non-interactively with `--json`:
   ```bash
   # Preview configuration and validate inputs/plugin health with zero disk or network writes
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py init \
     --workspace "$PWD" \
     --project "<YOUR_GCP_PROJECT>" \
     --dataset "agent_analytics" \
     --table "agent_events" \
     --agy-project "<YOUR_PROJECT_LABEL>" \
     --privacy-mode "full" \
     --partition-expiration-days 90 \
     --non-interactive --dry-run --json

   # Apply config, run live doctor checks, and verify with a synthetic smoke event
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py init \
     --workspace "$PWD" \
     --project "<YOUR_GCP_PROJECT>" \
     --dataset "agent_analytics" \
     --table "agent_events" \
     --agy-project "<YOUR_PROJECT_LABEL>" \
     --privacy-mode "full" \
     --partition-expiration-days 90 \
     --non-interactive --json
   ```
   Pass `--skip-doctor` or `--skip-smoke` to skip individual verification stages, or `--global` to write to global `defaults` instead of a workspace-specific `projects` entry. `--partition-expiration-days` sets `timePartitioning.expirationMs` only when auto-creating a new `agent_events` table (it does not alter an existing table's expiration; pass `--partition-expiration-days none` or `""` to clear an existing setting, or set `BQAA_PARTITION_EXPIRATION_DAYS` to a positive integer override).

   What `init` saves, and when:
   - `init` saves the config before it runs the live doctor and the smoke event, so a failed check leaves the new settings in place. Fix the cause (for example credentials, IAM, or a missing dataset) and re-run the same `init` command, which updates the same entry; check again with `doctor --live`; or turn tracing off with `disable`.
   - Each value comes from its flag, then (interactive runs) the answer to its prompt, then the value already saved for that scope, then a built-in default. Environment overrides such as `GOOGLE_CLOUD_PROJECT` or `BQAA_PRIVACY_MODE` are never saved: a non-interactive run needs `--project` when no project is saved yet, and `privacy_mode` is written only when `--privacy-mode` is passed or a value is typed.
   - Before writing anything or calling BigQuery, `init` resolves the config the hooks will use, environment included, and fails closed if it is invalid: for example `BQAA_PARTITION_EXPIRATION_DAYS=30d`, or (with `--global`) a `BQAA_DATASET` with an invalid name that would override the saved dataset.
   - An existing entry for the workspace, including one keyed by another spelling of the same path such as `~/work/my-service`, is updated in place. A new entry under a broader parent rule starts as a copy of that rule, so settings such as `access_token_command` and `auto_create_table` keep applying; `init` names the copied keys in a warning (including `privacy_mode` when none was passed or typed), never copies an invalid `partition_expiration_days`, saves an unrecognized `privacy_mode` as `metadata_only`, and later edits to the parent rule do not reach the new entry. `init` refuses to write an entry that another rule would shadow.
   - `--json` output reports only the public fields of the saved entry (`enabled`, `dry_run`, `gcp_project`, `dataset`, `table`, `location`, `agy_project`, `privacy_mode`, `auto_create_table`, `partition_expiration_days`). Credential commands and other private settings are never echoed.

2. **Check current status and resolved config for the active workspace**:
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py status --workspace "$PWD"
   ```

3. **Enable telemetry for a workspace (global registry, longest-prefix routing)**:
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py enable \
     --workspace "$PWD" \
     --gcp-project "<YOUR_GCP_PROJECT>" \
     --dataset "agent_analytics" \
     --agy-project "<YOUR_PROJECT_LABEL>"
   ```
   Add `--privacy-mode metadata_only` to omit prompt text, model responses, tool arguments/results, and absolute paths while keeping token counts, latency, tool names, and status codes.
   `enable --workspace "$PWD" --gcp-project ... --dataset ...` registers and enables tracing in user-global `~/.gemini/config/bqaa.json`. `enable --local` writes only tighten-only workspace metadata/overrides (such as `agy_project`, `privacy_mode: "metadata_only"`, `dry_run: true`, or `tags`) to `.agents/bqaa.json` and does **not** enable tracing on its own. It refuses `--gcp-project`, `--dataset`, `--table`, and `--location` (exit `1`, nothing changed) and says to run the same command without `--local` instead, unless the global config sets `"allow_workspace_destination_override": true` for the workspace, which lets it write them.
   If the global config exists but cannot be read (for example invalid JSON or a UTF-8 byte order mark), `enable` and `disable` exit `1` and leave it as it was, as it may hold opt-outs or limits. Fix the file that the error names, then run the command again.

4. **Verify plugin health and BigQuery connectivity**:
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py doctor --workspace "$PWD"
   ```
   Offline, `credentials_detected` passes only for a credential source the drainer will actually use: `BQAA_ACCESS_TOKEN`, an explicit `access_token_command` whose executable resolves, or (with no explicit command, the default) an Application Default Credentials file or `gcloud` on `PATH`. Pass `--live` to fetch a token through that same chain and verify BigQuery dataset/table reachability.

5. **Create or refresh the 5 canonical analytics views in BigQuery**:
   The raw `agent_events` table must exist before `init-views` runs, because BigQuery rejects a view whose source table is missing. Create it with the `init` smoke event (step 1) or an initial `flush` (step 6) once at least one event is spooled (with the default `"auto_create_table": true`, the first insert creates the table in an existing dataset), or pre-create it from `sql/agent_events_ddl.sql` in the plugin directory.
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py init-views --workspace "$PWD" --dry-run --print-sql
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py init-views --workspace "$PWD"
   ```
   `--dry-run --print-sql` renders the 5 view queries for review without OAuth or network calls. Deploys `v_antigravity_events_dedup` into the configured raw dataset first, then creates or updates the 4 rollup views in dependency order (pass `--views-dataset <reporting_dataset>` to place the 4 rollup views in a separate Authorized Views reporting dataset). Refuses to overwrite an existing base `TABLE` on name collision.

6. **Flush pending spool files or replay dead-letter files**:
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py flush --workspace "$PWD"
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py backfill --workspace "$PWD"
   ```
   If a background drainer is already sending rows, `flush` can report that destination as `locked`. Add `--wait --timeout 60` to wait for it (up to 60 seconds in total) and then drain what remains.

7. **Import historical transcripts**:
   ```bash
   python3 ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py import \
     /path/to/transcript_full.jsonl --workspace "$PWD" --dry-run
   ```
   Remove `--dry-run` to enqueue rows into the local spool with deterministic deduplication IDs, and pass `--flush` to send them to BigQuery immediately (otherwise spooled rows wait until the next `flush` or background drain).
   Without `--dry-run`, `import` refuses (exit `1`, nothing enqueued) a workspace whose tracing is off: never enabled, opted out, a workspace-local config that cannot be read, a user-global config that cannot be read (even with `BQAA_TRACE_ENABLED=true`), or the `BQAA_TRACE_ENABLED` kill switch. Under a dry-run config the rows go to the local dry-run spool and are never uploaded, so `--flush` is skipped.

8. **Disable or emergency kill switch**:
   - Disable the current workspace: `bqaa_agy.py disable --workspace "$PWD"`
   - Disable globally: `bqaa_agy.py disable --global`
   - Immediate environment kill switch: `export BQAA_TRACE_ENABLED=false`
   - An unrecognized `enabled` or `BQAA_TRACE_ENABLED` value (not `true`/`false`, `1`/`0`, `yes`/`no`, or `on`/`off`) also turns tracing off; `status` lists it under `warnings`, and `doctor` and `init` flag it in their `enabled` check.

## Querying `TOOL_COMPLETED` Events (Late-Flush Deduplication)

When a `PostToolUse` hook fires before the transcript has flushed the tool step (for example on background commands or large transcript backlogs), the hook emits an immediate fallback row with `JSON_VALUE(attributes, '$.transcript_pending') = 'true'`. Once the transcript flushes, the authoritative transcript row (carrying recovered `exit_code`, `status`, and result text) is emitted without `transcript_pending`.

When aggregating `TOOL_COMPLETED` counts or error rates in SQL, deduplicate per `(session_id, JSON_VALUE(attributes, '$.step_index'))` and prefer rows where `JSON_VALUE(attributes, '$.transcript_pending') IS DISTINCT FROM 'true'` (falling back to the pending row only when no authoritative transcript row exists).
