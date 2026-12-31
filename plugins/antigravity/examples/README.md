# Configuration & Least-Privilege IAM Examples

This directory contains ready-to-adapt JSON configuration templates and
least-privilege BigQuery IAM recipes for the
`bigquery-agent-analytics-antigravity` plugin.

## Configuration Templates

| File | Target Location | Purpose |
| --- | --- | --- |
| [`bqaa.global.example.json`](bqaa.global.example.json) | `~/.gemini/config/bqaa.json` | Multi-project user-global routing: off by default, two opted-in workspaces with distinct `agy_project` labels, privacy modes, BigQuery destinations, tags, and the default credential resolution chain (`access_token_command` omitted). |
| [`bqaa.workspace.example.json`](bqaa.workspace.example.json) | `<repo>/.agents/bqaa.json` | Safe, tighten-only repository-local metadata file setting `agy_project`, `privacy_mode: "metadata_only"`, and `tags`. Contains no forbidden keys, no destination overrides, and no `"enabled": true`. |
| [`bqaa.enterprise-metadata-only.example.json`](bqaa.enterprise-metadata-only.example.json) | `~/.gemini/config/bqaa.json` | Strict enterprise template that keeps tracing safe off by default (`"enabled": false`) with an obvious `YOUR_OBSERVABILITY_GCP_PROJECT` placeholder, strict `metadata_only` defaults, `auto_create_table: false` (admin pre-created table), `record_hostname: false`, `allow_workspace_destination_override: false`, an explicit opted-in project rule, and an explicit opt-out rule. |
| [`bqaa.global.load-job.example.json`](bqaa.global.load-job.example.json) | `~/.gemini/config/bqaa.json` | The experimental load-job transport: `"transport": "load_job"` in `"defaults"` (one load job per destination every hour or 4 MiB of rows, run in the destination's project), and a project rule that keeps a latency-sensitive workspace on `insert_all` with its own table (`agent_events_realtime`) and spool queue. Writers also need `bigquery.jobs.create`; see [Load-Job Transport](../README.md#load-job-transport-experimental-opt-in). |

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

When `access_token_command` is omitted from `~/.gemini/config/bqaa.json`
(`DEFAULT_ACCESS_TOKEN_COMMAND` defaults to `[]` / unset in `config.py`), the
drainer resolves Google Cloud bearer tokens in the following order:

1. **`BQAA_ACCESS_TOKEN`** environment variable (if set).
2. **`access_token_command`** (`access_token_command` is an explicit argv array in
   `~/.gemini/config/bqaa.json`, whereas the `BQAA_ACCESS_TOKEN_COMMAND`
   environment variable is a shell-style command string parsed via `shlex.split`
   — still never executed through a shell; unquoted Windows drive/UNC path
   tokens preserve backslashes, and quoting restores plain POSIX `shlex.split`
   rules) when explicitly configured; defaults
   to `[]` (unset) in `config.py`. Setting an explicit command replaces steps 3
   and 4. **Migration note**: Every element of `access_token_command` must be a
   JSON string (e.g., `"3600"` rather than `3600`); non-string elements or a
   leading empty string (`""`) fail closed instead of falling back to
   ADC/`gcloud`, while empty middle arguments (`""`) are preserved and passed
   through to the subprocess.
3. **Built-in authorized-user ADC OAuth refresh**: refreshes `authorized_user`
   credentials directly in-process from `GOOGLE_APPLICATION_CREDENTIALS` or
   `~/.config/gcloud/application_default_credentials.json` (on Windows:
   `%APPDATA%\gcloud\application_default_credentials.json`).
4. **`gcloud` fallback**: invokes
   `gcloud auth application-default print-access-token`, then
   `gcloud auth print-access-token`, if ADC refresh is unavailable or fails.

To use keyless service account impersonation instead of the built-in
ADC/`gcloud` credential chain, set an explicit argv array under `"defaults"`
(or a matching entry under `"projects"`) in `~/.gemini/config/bqaa.json`:

```json
{
  "defaults": {
    "access_token_command": [
      "gcloud",
      "auth",
      "print-access-token",
      "--impersonate-service-account=bqaa-writer@my-observability-gcp-project.iam.gserviceaccount.com"
    ]
  }
}
```

### Workspace Security Boundary (`.agents/bqaa.json`)

Repository-local files (`.agents/bqaa.json`, `_agents/bqaa.json`, `.bqaa.json`)
come from potentially untrusted checkouts and are guarded by `config.py` as
follows:

- **Tighten-only switches (`enabled`, `dry_run`, `privacy_mode`)**: Workspace
  files **cannot** enable tracing (`"enabled": true` is ignored when global/env
  config is disabled), **cannot** weaken `"privacy_mode": "metadata_only"` to
  `"full"`, and **cannot** disable `"dry_run": true`.
- **Opt-in destination keys (`gcp_project`, `dataset`, `table`, `location`)**:
  Ignored unless the user explicitly sets
  `"allow_workspace_destination_override": true` in `~/.gemini/config/bqaa.json`.
- **Allowed non-tighten-only keys (`agy_project`, `tags`, `auto_create_table`)**:
  Workspace files may set `agy_project`, merge `tags`, and set
  `auto_create_table` to either `true` or `false` (`config.py` applies any
  boolean `auto_create_table` value in `WORKSPACE_ALLOWED_KEYS`). Teams that
  prohibit client-side table creation should therefore enforce that boundary in
  BigQuery IAM by omitting `bigquery.tables.create` from writer roles (Recipe A)
  rather than relying on client-side `"auto_create_table": false` alone.
- **Forbidden privileged keys**: Always ignored with a warning in
  workspace-local configs (`WORKSPACE_FORBIDDEN_KEYS`): `access_token_command`,
  `spool_dir`, `state_dir`, `user_id`, `record_hostname`, `http_endpoint`,
  `allow_workspace_destination_override`, and the load-job settings
  `transport`, `load_job_interval_s`, `load_job_max_bytes`, and
  `load_job_project`.

---

## Least-Privilege BigQuery IAM Recipes

The recipes below are for the default `insert_all` transport. With the
experimental `"transport": "load_job"`, writers also need
`bigquery.jobs.create` on the job project (`load_job_project`, else the
destination project), for example through `roles/bigquery.jobUser`. That
permission also lets them run query jobs billed to that project (see
[Load-Job Transport](../README.md#load-job-transport-experimental-opt-in)).

### Recipe A: Strict Write-Only Ingestion (Pre-Created Table, Recommended for Teams)

An administrator creates the `agent_events` table once using
[`sql/agent_events_ddl.sql`](../sql/agent_events_ddl.sql) and sets
`"auto_create_table": false` (as in
[`bqaa.enterprise-metadata-only.example.json`](bqaa.enterprise-metadata-only.example.json)).
Writers receive **only**:

- `bigquery.datasets.get` on the parent `${DATASET}` dataset (**required** for
  `tabledata.insertAll` streaming and `bqaa_agy.py doctor --live`; metadata-only,
  never grants `bigquery.tables.getData`, and `doctor --live` passes
  `datasetView=METADATA` so `bigquery.datasets.getIamPolicy` is not required
  even when fine-grained dataset ACLs are enabled), and
- `bigquery.tables.get` + `bigquery.tables.updateData` on the pre-created
  `${TABLE}` table — never `bigquery.tables.getData` or
  `bigquery.tables.create`, so individual developers cannot read other
  developers' prompts or create arbitrary tables.

```bash
set -euo pipefail

export PROJECT="YOUR_OBSERVABILITY_GCP_PROJECT"
export DATASET="agent_analytics"
export TABLE="agent_events"
export WRITER_MEMBER="group:eng-antigravity-writers@example.com"

# 1. Create the dataset if needed and pre-create the 17-column agent_events v2 table.
if ! bq --project_id="${PROJECT}" show --dataset "${PROJECT}:${DATASET}" >/dev/null 2>&1; then
  bq --project_id="${PROJECT}" mk --dataset --location=US "${PROJECT}:${DATASET}"
fi

ddl_sql="$(
  python3 -B - plugins/antigravity/sql/agent_events_ddl.sql \
    "${PROJECT}" "${DATASET}" "${TABLE}" <<'PY'
import pathlib, sys
src, project, dataset, table = sys.argv[1:5]
sql = pathlib.Path(src).read_text(encoding="utf-8")
sys.stdout.write(
    sql.replace("{PROJECT}", project)
       .replace("{DATASET}", dataset)
       .replace("{TABLE}", table)
)
PY
)"
bq --project_id="${PROJECT}" query --use_legacy_sql=false <<<"${ddl_sql}"

# 2. Define (or update on upgrade) a table-scoped write-only custom role (no
#    bigquery.tables.getData and no bigquery.tables.create) and a
#    dataset-metadata custom role (bigquery.datasets.get, required for
#    insertAll and doctor --live).
if gcloud iam roles describe bqaaEventWriter --project="${PROJECT}" >/dev/null 2>&1; then
  gcloud iam roles update bqaaEventWriter \
    --project="${PROJECT}" \
    --title="BQAA Event Write-Only" \
    --description="Append rows to agent_events without read or table-create permissions." \
    --permissions="bigquery.tables.get,bigquery.tables.updateData" \
    --stage=GA \
    --quiet
else
  gcloud iam roles create bqaaEventWriter \
    --project="${PROJECT}" \
    --title="BQAA Event Write-Only" \
    --description="Append rows to agent_events without read or table-create permissions." \
    --permissions="bigquery.tables.get,bigquery.tables.updateData" \
    --stage=GA
fi

if gcloud iam roles describe bqaaDatasetMetadata --project="${PROJECT}" >/dev/null 2>&1; then
  gcloud iam roles update bqaaDatasetMetadata \
    --project="${PROJECT}" \
    --title="BQAA Dataset Metadata" \
    --description="Read dataset metadata only (required for tabledata.insertAll and doctor --live)." \
    --permissions="bigquery.datasets.get" \
    --stage=GA \
    --quiet
else
  gcloud iam roles create bqaaDatasetMetadata \
    --project="${PROJECT}" \
    --title="BQAA Dataset Metadata" \
    --description="Read dataset metadata only (required for tabledata.insertAll and doctor --live)." \
    --permissions="bigquery.datasets.get" \
    --stage=GA
fi

# 3. Bind the table write-only role directly on the pre-created table.
bq add-iam-policy-binding \
  --member="${WRITER_MEMBER}" \
  --role="projects/${PROJECT}/roles/bqaaEventWriter" \
  "${PROJECT}:${DATASET}.${TABLE}"
```

4. Grant `projects/${PROJECT}/roles/bqaaDatasetMetadata`
   (`bigquery.datasets.get`) to `${WRITER_MEMBER}` on the parent `${DATASET}`
   dataset via BigQuery Studio (**Dataset -> Sharing -> Permissions**),
   Infrastructure as Code (`google_bigquery_dataset_access`, or a single
   `google_bigquery_dataset` `access` block that owns all dataset entries), or
   `bq update --source` (export first with
   `bq show --format=prettyjson "${PROJECT}:${DATASET}"` and append to the
   existing `access[]` list so existing owners and Recipe C Authorized Views are
   preserved).

   > **Terraform & Authorized Views warning**: Do **not** use
   > `google_bigquery_dataset_iam_member`, `google_bigquery_dataset_iam_binding`,
   > or `google_bigquery_dataset_iam_policy` on a dataset that uses Recipe C
   > Authorized Views (`google_bigquery_dataset_access` or `access` blocks).
   > Dataset IAM policy resources invoke `datasets.setIamPolicy`, which conflicts
   > with `access` entries and strips Authorized Views from the dataset. Keep
   > all dataset grants and Authorized Views under `google_bigquery_dataset_access`
   > (or a single `google_bigquery_dataset` `access` block).

### Recipe B: Self-Service / Developer Sandbox (Auto-Create Table Enabled)

When `"auto_create_table": true` (default), the drainer calls `tables.insert` on
the first write if `agent_events` does not yet exist. Grant all four required
permissions scoped to the target dataset (never project-wide `bigquery.admin`):

- `bigquery.datasets.get` *(required for `tabledata.insertAll` and `bqaa_agy.py doctor --live`)*
- `bigquery.tables.get`
- `bigquery.tables.updateData`
- `bigquery.tables.create`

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
-> Permissions**) or Infrastructure as Code (`google_bigquery_dataset_access`;
avoid mixing `google_bigquery_dataset_iam_*` resources with
`google_bigquery_dataset_access` or `access` blocks on the same dataset).

### Recipe C: Read-Only Analysts & Looker Studio Viewers (Authorized Views)

To let leadership and platform teams explore the Looker Studio dashboard in
[`dashboards/looker_studio/README.md`](../dashboards/looker_studio/README.md)
without exposing raw prompt/response payloads in `agent_events`:

1. Keep `agent_events` and `v_antigravity_events_dedup` in a restricted raw
   dataset (e.g., `RAW_DATASET="agent_analytics_raw"`).
2. Deploy the aggregated reporting views into a separate reporting dataset
   (e.g., `DATASET="agent_analytics_reporting"`) using the fail-fast deploy
   script in
   [`dashboards/looker_studio/README.md`](../dashboards/looker_studio/README.md)
   §2 (the 4 rollup views use `{RAW_DATASET}` on `FROM`, so zero manual SQL
   edits are required):
   - Deploy `v_antigravity_daily_usage_by_project`,
     `v_antigravity_daily_usage_by_model`, `v_antigravity_daily_usage_by_user`,
     and `v_antigravity_tool_health` (from
     [`sql/views/`](../sql/views/v_antigravity_events_dedup.sql)) in
     `agent_analytics_reporting`, pointing their `FROM` references at
     `agent_analytics_raw.v_antigravity_events_dedup` and authorizing those four
     views on `agent_analytics_raw` via BigQuery Authorized Views (manage both
     these Authorized Views and Recipe A/D `bqaaDatasetMetadata` writer grants on
     `agent_analytics_raw` with `google_bigquery_dataset_access` or one shared
     `google_bigquery_dataset` `access` block — never mix with
     `google_bigquery_dataset_iam_*`).
   - Deploy `antigravity_model_pricing` and `v_antigravity_daily_estimated_cost`
     (from [`sql/model_pricing.sql`](../sql/model_pricing.sql)) inside
     `agent_analytics_reporting`, where `v_antigravity_daily_estimated_cost`
     reads `v_antigravity_daily_usage_by_model` and `antigravity_model_pricing`
     within `agent_analytics_reporting`.
   - **Upgrades & least-privilege IAM**: In BigQuery, `CREATE [OR REPLACE] VIEW`
     **always** validates `bigquery.tables.getData` on
     `agent_analytics_raw.v_antigravity_events_dedup` at creation time—even
     *before* Authorized View registration. A delegated
     `agent_analytics_reporting` deployer holding only
     `roles/bigquery.dataEditor` on `agent_analytics_reporting` +
     `roles/bigquery.jobUser` (zero `agent_analytics_raw` access) cannot create
     or replace `v_antigravity_events_dedup` or the 4 rollup views, but
     **once** the `agent_analytics_raw` owner deploys
     `v_antigravity_events_dedup` and creates + authorizes the 4 rollup views on
     `agent_analytics_raw`, that delegated deployer *can* create and update
     `antigravity_model_pricing` and `v_antigravity_daily_estimated_cost` in
     `agent_analytics_reporting`. Because the 4 rollup views are registered
     individually as Authorized Views on `agent_analytics_raw`, updating their
     query via `CREATE OR REPLACE VIEW` still requires
     **`bigquery.datasets.update`** on the source dataset
     **`agent_analytics_raw`** under default dataset ACLs—or
     **`bigquery.datasets.setIamPolicy`** on `agent_analytics_raw` under
     **fine-grained dataset ACLs** or Dataplex-managed datasets—even though the
     existing Authorized View entry survives the replace (see
     [BigQuery Authorized Views required permissions](https://cloud.google.com/bigquery/docs/authorized-views#required_permissions)).
     On `agent_analytics_reporting`, `roles/bigquery.dataEditor` already covers
     creating and replacing views; no extra `bigquery.datasets.update` grant on
     `agent_analytics_reporting` is needed for routine view SQL upgrades:
     - **Full deploy / upgrading both `v_antigravity_events_dedup` and the 4
       authorized rollup views**: Must be run by the `agent_analytics_raw` owner
       (or automation holding `roles/bigquery.dataOwner` on
       `agent_analytics_raw`, or under default dataset ACLs
       `roles/bigquery.dataEditor` + minimal custom `{bigquery.datasets.update}`,
       adding `bigquery.datasets.setIamPolicy` if fine-grained dataset ACLs or
       Dataplex-managed datasets are enabled) **plus**
       `roles/bigquery.dataEditor` on `agent_analytics_reporting` (preferred
       over broad `roles/bigquery.admin`).
     - **Authorized View registration or replacing only the 4 individually
       authorized rollup views** (when `v_antigravity_events_dedup` is
       unchanged):
       - **Default dataset ACLs**: `roles/bigquery.dataViewer` + minimal custom
         `{bigquery.datasets.get, bigquery.datasets.update}` (or
         `roles/bigquery.dataOwner`) on **`agent_analytics_raw`** +
         `roles/bigquery.dataEditor` on `agent_analytics_reporting` suffices for
         **both** initial Authorized View registration and later
         `CREATE OR REPLACE VIEW` upgrades (`roles/bigquery.dataViewer` alone on
         `agent_analytics_raw` is not enough once authorized).
       - **Fine-grained dataset ACLs (or Dataplex-managed datasets)**: **Both**
         initial Authorized View registration **and** later
         `CREATE OR REPLACE VIEW` upgrades of the 4 authorized rollup views
         require `roles/bigquery.dataViewer` + **`bigquery.datasets.setIamPolicy`**
         (or `roles/bigquery.dataOwner`) on **`agent_analytics_raw`**
         (`roles/bigquery.dataViewer` already includes `bigquery.datasets.get`,
         `bigquery.tables.getData`, and `bigquery.datasets.getIamPolicy`) +
         `roles/bigquery.dataEditor` (`bigquery.tables.create`,
         `bigquery.tables.update`, `bigquery.datasets.get`) on
         `agent_analytics_reporting` (add `roles/bigquery.dataEditor` on
         `agent_analytics_raw` as well if also deploying or updating
         `v_antigravity_events_dedup`). For CLI ACL-only reads/updates under
         fine-grained dataset ACLs, use
         `bq show --dataset_view=ACL "${PROJECT}:${RAW_DATASET}"`
         (`datasets.get` with `datasetView=ACL`) and `bq update
         --update_mode=UPDATE_ACL` (`datasets.patch` with
         `updateMode=UPDATE_ACL`); full-resource `datasets.update` (unlike
         `datasets.patch` with `updateMode=UPDATE_ACL`), as well as
         Dataplex-managed datasets when fine-grained ACLs are disabled, still
         checks `bigquery.datasets.update` alongside
         `bigquery.datasets.setIamPolicy` (see
         [`dashboards/looker_studio/README.md`](../dashboards/looker_studio/README.md)
         Prerequisite #2 and §2).
       - **How to check which dataset ACL mode applies**: Query
         ``SELECT option_value FROM `${PROJECT}`.`region-${REGION}`.INFORMATION_SCHEMA.EFFECTIVE_PROJECT_OPTIONS WHERE option_name = 'enable_fine_grained_dataset_acls_option'``
         (set `REGION` to match your dataset's BigQuery location, e.g. `us`,
         `eu`, or `us-central1`; `option_value` is a `STRING`, so compare
         case-insensitively with `LOWER(option_value) = 'true'` when a
         matching row is returned. If the query returns no rows, either no
         matching project- or organization-level option is set or the option
         name differs in your environment, so check active options with
         `WHERE LOWER(option_name) LIKE '%acl%'` or inspect the dataset's
         access controls directly in the BigQuery Console or via
         `bq show --format=prettyjson "${PROJECT}:${RAW_DATASET}"`).
3. Grant dashboard viewers:
   - `roles/bigquery.jobUser` on the querying project, and
   - `roles/bigquery.dataViewer` on `agent_analytics_reporting` only.

> **Analytical turn query windowing ([`sql/value_queries.sql`](../sql/value_queries.sql) Query 4)**:
> Query 4 reads `{RAW_DATASET}.v_antigravity_events_dedup` (for privileged
> analysts with raw-dataset access) over the scan window
> `[@start - 1 DAY, @end + 1 DAY)` (a symmetric 24-hour lookback before
> `@start` and 24-hour lookahead after `@end`) to keep midnight-crossing turns
> intact and suppress duplicate `INVOCATION_COMPLETED` deliveries (guaranteed
> within 24 hours of completion). Whether a duplicate Stop or late post-Stop
> row with no intervening turn-start is suppressed or folded depends on
> whether the original completion still falls inside that run's scan window;
> it is evaluated on its own only when the original completion
> lies outside `[@start - 1 DAY, @end + 1 DAY)`.

### Recipe D: Keyless Service Account Impersonation

Avoid distributing long-lived service account JSON keys to developer laptops.
Instead, create a dedicated writer service account, grant it both Recipe A
custom roles (`bqaaEventWriter` on `${TABLE}` and `bqaaDatasetMetadata`
containing `bigquery.datasets.get` on the parent `${DATASET}` dataset, required
for `insertAll` and `doctor --live`), grant developers
`roles/iam.serviceAccountTokenCreator` on the service account, and configure
`access_token_command` in `~/.gemini/config/bqaa.json`:

```bash
set -euo pipefail

export PROJECT="YOUR_OBSERVABILITY_GCP_PROJECT"
export DATASET="agent_analytics"
export TABLE="agent_events"
export SA_EMAIL="bqaa-writer@${PROJECT}.iam.gserviceaccount.com"
export DEV_GROUP="group:eng-developers@example.com"

gcloud iam service-accounts create bqaa-writer \
  --project="${PROJECT}" \
  --display-name="Antigravity BQAA Writer"

# Bind the Recipe A table write-only custom role on agent_events to the service account.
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

Then also grant `projects/${PROJECT}/roles/bqaaDatasetMetadata`
(`bigquery.datasets.get`, required for `tabledata.insertAll` and
`bqaa_agy.py doctor --live`—which requests `datasetView=METADATA` so
`bigquery.datasets.getIamPolicy` is not needed under fine-grained dataset
ACLs—without granting `bigquery.tables.getData`) to
`serviceAccount:${SA_EMAIL}` on the parent `${DATASET}` dataset via BigQuery
Studio (**Dataset -> Sharing -> Permissions**), Infrastructure as Code
(`google_bigquery_dataset_access` alongside any Recipe C Authorized Views, never
`google_bigquery_dataset_iam_*`), or `bq update --source` (after exporting and
merging existing `access[]` entries via
`bq show --format=prettyjson "${PROJECT}:${DATASET}"`).

See [`../README.md`](../README.md) for the full configuration precedence chain
and operator CLI reference.
