# Configuration & Least-Privilege IAM Examples

This directory contains ready-to-adapt JSON configuration templates and
least-privilege BigQuery IAM recipes for the
`bigquery-agent-analytics-antigravity` plugin.

## Configuration Templates

| File | Target Location | Purpose |
| --- | --- | --- |
| [`bqaa.global.example.json`](bqaa.global.example.json) | `~/.gemini/config/bqaa.json` | Multi-project user-global routing: off by default, two opted-in workspaces with distinct `agy_project` labels, privacy modes, BigQuery destinations, tags, and the default credential resolution chain (`access_token_command` omitted). |
| [`bqaa.workspace.example.json`](bqaa.workspace.example.json) | `<repo>/.agents/bqaa.json` | Safe, tighten-only repository-local metadata file setting `agy_project`, `privacy_mode: "metadata_only"`, and `tags`. Contains no forbidden keys, no destination overrides, and no `"enabled": true`. |
| [`bqaa.enterprise-metadata-only.example.json`](bqaa.enterprise-metadata-only.example.json) | `~/.gemini/config/bqaa.json` | Strict enterprise template that sets strict `metadata_only` defaults, `auto_create_table: false` (admin pre-created table), `record_hostname: false`, `allow_workspace_destination_override: false`, and an explicit per-workspace opt-out rule. |

> **Governance note on client-side privacy defaults**: Setting
> `"privacy_mode": "metadata_only"` in `~/.gemini/config/bqaa.json` sets a
> strict client-side default, but local users can still override defaults via
> the `BQAA_PRIVACY_MODE` environment variable or by editing their own
> `~/.gemini/config/bqaa.json`. For hard governance boundaries (restricting who
> can inspect raw payloads), pair client-side `metadata_only` defaults with
> BigQuery-side IAM isolation (Recipe A write-only ingestion and Recipe C
> aggregated-only Authorized Views).

### Installing a Global Config

Copy a global template into `~/.gemini/config/bqaa.json` without clobbering an
existing file (`cp -n`, or merge manually if `~/.gemini/config/bqaa.json`
already exists), replace the example paths and GCP project IDs, and restrict
permissions to owner-only (`0600`):

```bash
mkdir -p ~/.gemini/config
cp -n plugins/antigravity/examples/bqaa.global.example.json ~/.gemini/config/bqaa.json
chmod 600 ~/.gemini/config/bqaa.json
```

Verify effective resolution for any workspace with:

```bash
python3 -B plugins/antigravity/scripts/bqaa_agy.py doctor --workspace /path/to/repo --json
```

### Authentication & Credential Precedence

When `access_token_command` is omitted from `~/.gemini/config/bqaa.json`, the
drainer resolves Google Cloud bearer tokens in the following order:

1. **`BQAA_ACCESS_TOKEN`** environment variable (if set).
2. **`access_token_command`** (argv array, never executed through a shell),
   which defaults to `["gcloud", "auth", "application-default", "print-access-token"]`
   in `config.py`.
3. **Authorized-user ADC OAuth refresh** (`GOOGLE_APPLICATION_CREDENTIALS` or
   `~/.config/gcloud/application_default_credentials.json`) followed by
   `gcloud` fallback when no `access_token_command` is configured on
   `TokenProvider`.

To use keyless service account impersonation instead of the default ADC token
command, set an explicit argv array in `~/.gemini/config/bqaa.json`:

```json
"access_token_command": [
  "gcloud",
  "auth",
  "print-access-token",
  "--impersonate-service-account=bqaa-writer@my-observability-gcp-project.iam.gserviceaccount.com"
]
```

### Workspace Security Boundary (`.agents/bqaa.json`)

Repository-local files (`.agents/bqaa.json`, `_agents/bqaa.json`, `.bqaa.json`)
come from potentially untrusted checkouts and are strictly **tighten-only**:

- They **cannot** enable tracing (`"enabled": true` is ignored when global/env
  config is disabled) and **cannot** weaken `privacy_mode: "metadata_only"` to
  `"full"` or disable `dry_run: true`.
- Destination keys (`gcp_project`, `dataset`, `table`, `location`) are ignored
  unless the user explicitly sets `"allow_workspace_destination_override": true`
  in `~/.gemini/config/bqaa.json`.
- Privileged runtime keys (`access_token_command`, `spool_dir`, `state_dir`,
  `user_id`, `record_hostname`, `http_endpoint`) are always forbidden in
  workspace-local configs.

---

## Least-Privilege BigQuery IAM Recipes

### Recipe A: Strict Write-Only Ingestion (Pre-Created Table, Recommended for Teams)

An administrator creates the `agent_events` table once using
[`sql/agent_events_ddl.sql`](../sql/agent_events_ddl.sql) and sets
`"auto_create_table": false` (as in
[`bqaa.enterprise-metadata-only.example.json`](bqaa.enterprise-metadata-only.example.json)).
Writers receive **only** `bigquery.tables.updateData` and `bigquery.tables.get`
— never `bigquery.tables.getData`, so individual developers cannot read other
developers' prompts from the shared table.

> **Note on `bqaa_agy.py doctor --live`**: Live reachability checks issue a
> `GET` against the target dataset (`bigquery.datasets.get`) before checking
> the table. With only table-level `bqaaEventWriter`, streaming ingestion works
> cleanly while `doctor --live` reports `403` on the dataset check. If you want
> `doctor --live` to report green for writers, also grant dataset-scoped
> `bigquery.datasets.get` (without granting `bigquery.tables.getData`).

```bash
export PROJECT="corp-agent-observability-prod"
export DATASET="agent_analytics"
export TABLE="agent_events"
export WRITER_MEMBER="group:eng-antigravity-writers@example.com"

# 1. Create the dataset and pre-create the 17-column agent_events v2 table.
bq --project_id="${PROJECT}" mk --dataset --location=US "${PROJECT}:${DATASET}"

python3 -B - plugins/antigravity/sql/agent_events_ddl.sql "${PROJECT}" "${DATASET}" "${TABLE}" <<'PY' \
  | bq --project_id="${PROJECT}" query --use_legacy_sql=false
import pathlib, sys
src, project, dataset, table = sys.argv[1:5]
sql = pathlib.Path(src).read_text(encoding="utf-8")
sys.stdout.write(
    sql.replace("{PROJECT}", project).replace("{DATASET}", dataset).replace("{TABLE}", table)
)
PY

# 2. Define a write-only custom IAM role (no bigquery.tables.getData).
gcloud iam roles create bqaaEventWriter \
  --project="${PROJECT}" \
  --title="BQAA Event Write-Only" \
  --description="Append rows to agent_events without read or table-create permissions." \
  --permissions="bigquery.tables.get,bigquery.tables.updateData" \
  --stage=GA

# 3. Bind the custom role directly on the pre-created table.
bq add-iam-policy-binding \
  --member="${WRITER_MEMBER}" \
  --role="projects/${PROJECT}/roles/bqaaEventWriter" \
  "${PROJECT}:${DATASET}.${TABLE}"
```

### Recipe B: Self-Service / Developer Sandbox (Auto-Create Table Enabled)

When `"auto_create_table": true` (default), the drainer calls `tables.insert` on
the first write if `agent_events` does not yet exist. Grant the required
permissions scoped to the target dataset (never project-wide `bigquery.admin`):

- `bigquery.tables.get`
- `bigquery.tables.updateData`
- `bigquery.tables.create`
- `bigquery.datasets.get` *(optional — include if developers run `bqaa_agy.py doctor --live`)*

```bash
export PROJECT="my-sandbox-gcp-project"
export DATASET="agent_analytics_sandbox"

gcloud iam roles create bqaaSandboxWriter \
  --project="${PROJECT}" \
  --title="BQAA Sandbox Writer" \
  --description="Auto-create and append to agent_events in a sandbox dataset." \
  --permissions="bigquery.datasets.get,bigquery.tables.create,bigquery.tables.get,bigquery.tables.updateData" \
  --stage=GA
```

Then assign `projects/${PROJECT}/roles/bqaaSandboxWriter` to your developer
principal on the `${DATASET}` dataset via BigQuery Studio (**Dataset -> Sharing
-> Permissions**) or Infrastructure as Code (`google_bigquery_dataset_iam_member`).

### Recipe C: Read-Only Analysts & Looker Studio Viewers (Authorized Views)

To let leadership and platform teams explore the Looker Studio dashboard in
[`dashboards/looker_studio/README.md`](../dashboards/looker_studio/README.md)
without exposing raw prompt/response payloads in `agent_events`:

1. Keep `agent_events` and `v_antigravity_events_dedup` in a restricted raw
   dataset (e.g., `agent_analytics_raw`).
2. Deploy the aggregated reporting views into a separate reporting dataset
   (e.g., `agent_analytics_reporting`):
   - Deploy `v_antigravity_daily_usage_by_project`,
     `v_antigravity_daily_usage_by_model`, `v_antigravity_daily_usage_by_user`,
     and `v_antigravity_tool_health` (from
     [`sql/views/`](../sql/views/v_antigravity_events_dedup.sql)) in
     `agent_analytics_reporting`, pointing their `FROM` references at
     `agent_analytics_raw.v_antigravity_events_dedup` and authorizing those four
     views on `agent_analytics_raw` via BigQuery Authorized Views.
   - Deploy `antigravity_model_pricing` and `v_antigravity_daily_estimated_cost`
     (from [`sql/model_pricing.sql`](../sql/model_pricing.sql)) inside
     `agent_analytics_reporting`, where `v_antigravity_daily_estimated_cost`
     reads `v_antigravity_daily_usage_by_model` and `antigravity_model_pricing`
     within `agent_analytics_reporting`.
3. Grant dashboard viewers:
   - `roles/bigquery.jobUser` on the querying project, and
   - `roles/bigquery.dataViewer` on `agent_analytics_reporting` only.

### Recipe D: Keyless Service Account Impersonation

Avoid distributing long-lived service account JSON keys to developer laptops.
Instead, create a dedicated writer service account, bind the write-only role
from Recipe A to that service account on `agent_events`, grant developers
`roles/iam.serviceAccountTokenCreator` on the service account, and configure
`access_token_command` in `~/.gemini/config/bqaa.json`:

```bash
export PROJECT="corp-agent-observability-prod"
export DATASET="agent_analytics"
export TABLE="agent_events"
export SA_EMAIL="bqaa-writer@${PROJECT}.iam.gserviceaccount.com"
export DEV_GROUP="group:eng-developers@example.com"

gcloud iam service-accounts create bqaa-writer \
  --project="${PROJECT}" \
  --display-name="Antigravity BQAA Writer"

# Bind the Recipe A write-only custom role on agent_events to the service account.
bq add-iam-policy-binding \
  --member="serviceAccount:${SA_EMAIL}" \
  --role="projects/${PROJECT}/roles/bqaaEventWriter" \
  "${PROJECT}:${DATASET}.${TABLE}"

# Allow developers to mint short-lived tokens for the writer service account.
gcloud iam service-accounts add-iam-policy-binding "${SA_EMAIL}" \
  --project="${PROJECT}" \
  --member="${DEV_GROUP}" \
  --role="roles/iam.serviceAccountTokenCreator"
```

See [`../README.md`](../README.md) for the full configuration precedence chain
and operator CLI reference.
