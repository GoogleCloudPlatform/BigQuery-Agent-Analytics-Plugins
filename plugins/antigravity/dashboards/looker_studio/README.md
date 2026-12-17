# Looker Studio Dashboard Blueprint — Antigravity Agent Analytics

This guide provides a turnkey, 3-page Looker Studio executive and operational
dashboard built directly on the canonical deduplicated Antigravity BigQuery
views in [`sql/views/`](../../sql/views/v_antigravity_events_dedup.sql) and the
configurable pricing view in [`sql/model_pricing.sql`](../../sql/model_pricing.sql).

> **Important note on cost metrics**: Every USD figure displayed by this
> dashboard is **Estimated USD spend** or **Estimated cache savings (USD)**
> derived from [`antigravity_model_pricing`](../../sql/model_pricing.sql).
> Seeded rows are illustrative placeholder list rates—update them to match your
> billing agreement before sharing cost views with finance or leadership.
> Estimates cover uncached input, cached input, optional cache-creation/write,
> and output (`candidates_token_count`) tokens; reasoning/thinking tokens are
> not separately exported by the current writer.

## 1. Prerequisites

1. **Populated `agent_events` v2 table**: Events written by the
   `bigquery-agent-analytics-antigravity` plugin into
   `{PROJECT}.{RAW_DATASET}.{TABLE}` (schema in
   [`sql/agent_events_ddl.sql`](../../sql/agent_events_ddl.sql)).
2. **BigQuery CLI (`bq`) or BigQuery Studio** with permissions to create views
   and tables in `{PROJECT}.{RAW_DATASET}` and `{PROJECT}.{DATASET}`
   (`roles/bigquery.dataEditor` and `roles/bigquery.jobUser`). For Recipe C
   (`DATASET != RAW_DATASET`), `CREATE [OR REPLACE] VIEW` **always** validates
   `bigquery.tables.getData` on referenced views
   (`{PROJECT}.{RAW_DATASET}.v_antigravity_events_dedup`) at creation time—even
   *before* Authorized View registration—so `roles/bigquery.dataEditor` on
   `{DATASET}` alone is not enough to create or replace the 4 rollup views:
   - **Delegated `{DATASET}` deployer (`roles/bigquery.dataEditor` on `{DATASET}`
     + `roles/bigquery.jobUser`, zero `{RAW_DATASET}` access):** Cannot create or
     replace `v_antigravity_events_dedup` or the 4 rollup views (before or after
     authorization). **Once** the `{RAW_DATASET}` owner has deployed
     `v_antigravity_events_dedup` and created + authorized the 4 rollup views on
     `{RAW_DATASET}`, this delegated deployer *can* create and update
     `antigravity_model_pricing` and `v_antigravity_daily_estimated_cost` in
     `{DATASET}` (reading the already-authorized
     `v_antigravity_daily_usage_by_model`).
   - **Individually authorized rollup view permissions (`{RAW_DATASET}` vs.
     `{DATASET}`):** Because the 4 rollup views are registered individually as
     Authorized Views on `{PROJECT}.{RAW_DATASET}`, updating their query via
     `CREATE OR REPLACE VIEW` requires **`bigquery.datasets.update`** on the
     source dataset **`{RAW_DATASET}`** under default dataset ACLs—or
     **`bigquery.datasets.setIamPolicy`** on `{RAW_DATASET}` under fine-grained
     dataset ACLs or Dataplex-managed datasets—**even though the existing
     Authorized View entry on `{RAW_DATASET}` survives `CREATE OR REPLACE VIEW`**
     (see [BigQuery Authorized Views required permissions](https://cloud.google.com/bigquery/docs/authorized-views#required_permissions)):
     * **On `{DATASET}`** (the reporting dataset containing the views):
       `roles/bigquery.dataEditor` (`bigquery.tables.create`,
       `bigquery.tables.update`, `bigquery.datasets.get`) already covers
       creating and replacing the views there—no extra
       `bigquery.datasets.update` grant on `{DATASET}` is needed for routine
       view SQL upgrades.
     * **On `{RAW_DATASET}`** (the restricted source dataset the views read
       from): Even a deployer who holds `roles/bigquery.dataViewer`
       (`bigquery.tables.getData`) on `{RAW_DATASET}` (enough to `CREATE` the 4
       rollup views *before* authorization) still cannot run
       `CREATE OR REPLACE VIEW` on any of the 4 individually authorized rollup
       views *after* authorization without `bigquery.datasets.update` (default
       dataset ACLs) or `bigquery.datasets.setIamPolicy` (fine-grained dataset
       ACLs / Dataplex-managed datasets) plus `bigquery.datasets.get` on
       `{PROJECT}.{RAW_DATASET}`.
   - **Who runs view upgrades:**
     * **Full §2 deploy / upgrading both `v_antigravity_events_dedup` (in
       `{RAW_DATASET}`) and the 4 authorized rollup views (in `{DATASET}`):**
       Must be run by the `{RAW_DATASET}` owner—or owner-scoped Terraform/CI
       automation holding `roles/bigquery.dataOwner` on `{RAW_DATASET}` (or
       under **default dataset ACLs**, `roles/bigquery.dataEditor` + minimal
       custom `{bigquery.datasets.update}`, since `roles/bigquery.dataEditor`
       already includes `datasets.get`, `tables.getData`, `tables.create`, and
       `tables.update`; under **fine-grained dataset ACLs** or Dataplex
       management, also add `bigquery.datasets.setIamPolicy`, which
       `roles/bigquery.dataOwner` covers) **plus** `roles/bigquery.dataEditor`
       on `{DATASET}` (prefer these scoped roles over broad
       `roles/bigquery.admin`).
     * **Authorized View registration or replacing only the 4 individually
       authorized rollup views** (when `v_antigravity_events_dedup` is
       unchanged):
       - **Default dataset ACLs:** `roles/bigquery.dataViewer` + minimal custom
         `{bigquery.datasets.get, bigquery.datasets.update}` (or
         `roles/bigquery.dataOwner`) on **`{PROJECT}.{RAW_DATASET}`** **plus**
         `roles/bigquery.dataEditor` on `{DATASET}` suffices for **both**
         initial Authorized View registration and later `CREATE OR REPLACE VIEW`
         upgrades of the 4 authorized rollup views (`roles/bigquery.dataViewer`
         alone on `{RAW_DATASET}` is not enough once authorized, and no extra
         `bigquery.datasets.update` grant on `{DATASET}` is needed).
       - **Fine-grained dataset ACLs (or Dataplex-managed datasets):** **Both**
         initial Authorized View registration **and** later
         `CREATE OR REPLACE VIEW` upgrades of the 4 authorized rollup views
         require `roles/bigquery.dataViewer` + **`bigquery.datasets.setIamPolicy`**
         (or `roles/bigquery.dataOwner`) on **`{PROJECT}.{RAW_DATASET}`**
         (`roles/bigquery.dataViewer` already includes `bigquery.datasets.get`,
         `bigquery.tables.getData`, and `bigquery.datasets.getIamPolicy`) **plus**
         `roles/bigquery.dataEditor` (`bigquery.tables.create`,
         `bigquery.tables.update`, `bigquery.datasets.get`) on `{DATASET}` (add
         `roles/bigquery.dataEditor` on `{RAW_DATASET}` as well if also
         deploying or updating `v_antigravity_events_dedup`). For CLI ACL-only reads/updates under fine-grained
         dataset ACLs, use `bq show --dataset_view=ACL "${PROJECT}:${RAW_DATASET}"`
         (`datasets.get` with `datasetView=ACL`) and `bq update --update_mode=UPDATE_ACL`
         (`datasets.patch` with `updateMode=UPDATE_ACL`); full-resource
         `datasets.update` (unlike `datasets.patch` with
         `updateMode=UPDATE_ACL`), as well as Dataplex-managed datasets when
         fine-grained ACLs are disabled, still checks `bigquery.datasets.update`
         alongside `bigquery.datasets.setIamPolicy`.
       - **How to check which dataset ACL mode applies:** Query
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
     * Do not instruct a delegated `{DATASET}` deployer lacking the
       `{RAW_DATASET}` permissions above to run `CREATE OR REPLACE VIEW` on the
       4 authorized rollup views on their own.
3. **Looker Studio viewer access**: Dashboard builders and viewers need
   `roles/bigquery.jobUser` on the querying project and
   `roles/bigquery.dataViewer` on the reporting dataset `{DATASET}` (see §2
   below and [`examples/README.md`](../../examples/README.md) Recipe C for
   least-privilege IAM and Authorized View isolation).

## 2. One-Minute View Deployment

### First: Choose Your Audience & Dataset Isolation

Before deploying views, decide who will view the dashboard:

| Audience | Dataset Layout | What Viewers Can Read |
| --- | --- | --- |
| **Trusted engineering team** (allowed to inspect raw prompts, tool results, and `attributes`, or **every retained raw row** in `agent_events` is already sanitized) | **Single dataset**: `RAW_DATASET="${DATASET}"` (e.g., both `agent_analytics`) | Dataset-wide `roles/bigquery.dataViewer` grants read access to **both** the rollup views **and** raw `agent_events` / `v_antigravity_events_dedup` (`content`, `attributes`, `error_message`). Do **not** rely on current `metadata_only` ingestion alone: switching an existing install from `full` to `metadata_only` only sanitizes newly written rows (historical `full`-mode prompts remain readable until purged or aged out), and `agent_events` may also hold rows from other writers sharing the table. |
| **Aggregate-only viewers** (leadership, FinOps, platform teams, or broad engineering where raw prompts must stay restricted) | **Separate reporting dataset (Recipe C)**: `RAW_DATASET="agent_analytics_raw"`, `DATASET="agent_analytics_reporting"` | Keep `agent_events` and `v_antigravity_events_dedup` in `RAW_DATASET`, deploy the 4 rollup views + pricing table/view in `DATASET`, authorize the 4 rollup views on `RAW_DATASET`, and grant viewers `roles/bigquery.dataViewer` on `DATASET` only (see [`examples/README.md`](../../examples/README.md) Recipe C). |

The 4 rollup views (`v_antigravity_daily_usage_by_project`,
`v_antigravity_daily_usage_by_model`, `v_antigravity_daily_usage_by_user`, and
`v_antigravity_tool_health`) use a `{RAW_DATASET}` placeholder on their `FROM`
clause so **both** single-dataset and Recipe C deployments run cleanly with
zero manual SQL edits.

### Deploy Views in Dependency Order (Fail-Fast)

Deploy `v_antigravity_events_dedup` into `${RAW_DATASET}` first, the 4 rollup
views into `${DATASET}` second, and `model_pricing.sql` into `${DATASET}` last
(because `v_antigravity_daily_estimated_cost` joins
`v_antigravity_daily_usage_by_model` with `antigravity_model_pricing`).
Re-running this script is safe and non-destructive: `sql/model_pricing.sql`
uses `CREATE TABLE IF NOT EXISTS` and an insert-only `MERGE`, so customized
rates in `antigravity_model_pricing` are preserved. To create or refresh the 5
canonical views directly via the BigQuery REST API without the `bq` CLI, run
`python3 -B plugins/antigravity/scripts/bqaa_agy.py init-views` (which reads
`gcp_project`, `dataset`, and `table` from plugin config; add
`--views-dataset "${DATASET}"` for Recipe C or `--dry-run` to preview, ensuring
the target views dataset already exists—re-running after creating it is
idempotent), then deploy `sql/model_pricing.sql` separately if you use the cost
view.

Either way, the raw `${TABLE}` table (`agent_events`) must exist before the
views are deployed, because BigQuery rejects a view whose source table is
missing. Create it with an initial `bqaa_agy.py flush` once at least one event
is spooled (with the default `"auto_create_table": true`, the first insert
creates the table in an existing dataset), or pre-create it from
[`sql/agent_events_ddl.sql`](../../sql/agent_events_ddl.sql). To review the
rendered SQL of all 5 views without OAuth or network calls, run
`python3 -B plugins/antigravity/scripts/bqaa_agy.py init-views --dry-run --print-sql`.

```bash
set -euo pipefail

export PROJECT="my-gcp-project"
# Dataset holding raw `agent_events` and `v_antigravity_events_dedup`:
export RAW_DATASET="agent_analytics"
# Reporting dataset for aggregated views & pricing:
#   - Single-dataset setup: keep DATASET="${RAW_DATASET}"
#   - Aggregate-only viewers (Recipe C): set DATASET="agent_analytics_reporting"
export DATASET="${RAW_DATASET}"
export TABLE="agent_events"

echo "Deploying plugins/antigravity/sql/views/v_antigravity_events_dedup.sql into ${RAW_DATASET}..."
dedup_sql="$(
  python3 -B - plugins/antigravity/sql/views/v_antigravity_events_dedup.sql \
    "${PROJECT}" "${RAW_DATASET}" "${TABLE}" <<'PY'
import pathlib, sys
src, project, raw_dataset, table = sys.argv[1:5]
sql = pathlib.Path(src).read_text(encoding="utf-8")
sys.stdout.write(
    sql.replace("{PROJECT}", project)
       .replace("{DATASET}", raw_dataset)
       .replace("{TABLE}", table)
)
PY
)"
bq --project_id="${PROJECT}" query --use_legacy_sql=false <<<"${dedup_sql}"

for sql_file in \
  plugins/antigravity/sql/views/v_antigravity_daily_usage_by_project.sql \
  plugins/antigravity/sql/views/v_antigravity_daily_usage_by_model.sql \
  plugins/antigravity/sql/views/v_antigravity_daily_usage_by_user.sql \
  plugins/antigravity/sql/views/v_antigravity_tool_health.sql \
  plugins/antigravity/sql/model_pricing.sql; do
  echo "Deploying ${sql_file} into ${DATASET} (reading dedup view from ${RAW_DATASET})..."
  rendered_sql="$(
    python3 -B - "${sql_file}" "${PROJECT}" "${RAW_DATASET}" "${DATASET}" <<'PY'
import pathlib, sys
src, project, raw_dataset, dataset = sys.argv[1:5]
sql = pathlib.Path(src).read_text(encoding="utf-8")
sys.stdout.write(
    sql.replace("{PROJECT}", project)
       .replace("{RAW_DATASET}", raw_dataset)
       .replace("{DATASET}", dataset)
)
PY
  )"
  bq --project_id="${PROJECT}" query --use_legacy_sql=false <<<"${rendered_sql}"
done
```

For Recipe C (`DATASET != RAW_DATASET`), `CREATE [OR REPLACE] VIEW` **always**
validates `bigquery.tables.getData` on `${RAW_DATASET}.v_antigravity_events_dedup`
at creation time—even *before* Authorized View registration. A delegated
`${DATASET}` deployer holding only `roles/bigquery.dataEditor` on `${DATASET}` +
`roles/bigquery.jobUser` (zero `${RAW_DATASET}` access) cannot create or replace
`v_antigravity_events_dedup` or the 4 rollup views, but **once** the
`${RAW_DATASET}` owner deploys `v_antigravity_events_dedup` and creates +
authorizes the 4 rollup views on `${RAW_DATASET}` (required before granting
viewers `roles/bigquery.dataViewer` on `${DATASET}`), that delegated deployer
*can* create and update `antigravity_model_pricing` and
`v_antigravity_daily_estimated_cost` in `${DATASET}`. Because the 4 rollup views
are registered individually as Authorized Views on `${RAW_DATASET}`, running
`CREATE OR REPLACE VIEW` on any of them after authorization requires
`bigquery.tables.getData` **and** `bigquery.datasets.update` under default
dataset ACLs—or **`bigquery.datasets.setIamPolicy`** under **fine-grained
dataset ACLs** or Dataplex-managed datasets—on the source dataset
**`${RAW_DATASET}`**, even though the existing Authorized View entry survives
the replace (see
[BigQuery Authorized Views required permissions](https://cloud.google.com/bigquery/docs/authorized-views#required_permissions)).
On `${DATASET}`, `roles/bigquery.dataEditor` already covers creating and
replacing views—no extra `bigquery.datasets.update` grant on `${DATASET}` is
needed for routine view SQL upgrades:
- **Full deploy / upgrading both `v_antigravity_events_dedup` and the 4
  authorized rollup views**: Must be run by the `${RAW_DATASET}` owner (or
  automation holding `roles/bigquery.dataOwner` on `${RAW_DATASET}`, or under
  **default dataset ACLs** `roles/bigquery.dataEditor` + minimal custom
  `{bigquery.datasets.update}`, adding `bigquery.datasets.setIamPolicy` if
  fine-grained dataset ACLs or Dataplex-managed datasets are enabled) **plus**
  `roles/bigquery.dataEditor` on `${DATASET}` (preferred over broad
  `roles/bigquery.admin`).
- **Authorized View registration or replacing only the 4 individually authorized
  rollup views** (when `v_antigravity_events_dedup` is unchanged):
  - Under **default dataset ACLs**, `roles/bigquery.dataViewer` + minimal custom
    `{bigquery.datasets.get, bigquery.datasets.update}` (or
    `roles/bigquery.dataOwner`) on **`${RAW_DATASET}`** +
    `roles/bigquery.dataEditor` on `${DATASET}` suffices for **both** initial
    Authorized View registration and later `CREATE OR REPLACE VIEW` upgrades
    (`roles/bigquery.dataViewer` alone on `${RAW_DATASET}` is not enough once
    authorized).
  - Under **fine-grained dataset ACLs** (or Dataplex-managed datasets),
    **both** initial Authorized View registration **and** later
    `CREATE OR REPLACE VIEW` upgrades require `roles/bigquery.dataViewer` +
    **`bigquery.datasets.setIamPolicy`** (or `roles/bigquery.dataOwner`) on
    **`${RAW_DATASET}`** (`roles/bigquery.dataViewer` already includes
    `bigquery.datasets.get`, `bigquery.tables.getData`, and
    `bigquery.datasets.getIamPolicy`) + `roles/bigquery.dataEditor`
    (`bigquery.tables.create`, `bigquery.tables.update`,
    `bigquery.datasets.get`) on `${DATASET}` (add `roles/bigquery.dataEditor`
    on `${RAW_DATASET}` as well if also deploying or updating
    `v_antigravity_events_dedup`). Use `bq show --dataset_view=ACL "${PROJECT}:${RAW_DATASET}"` (`datasets.get` with
    `datasetView=ACL`) and `bq update --update_mode=UPDATE_ACL`
    (`datasets.patch` with `updateMode=UPDATE_ACL`) for CLI ACL-only operations
    under fine-grained dataset ACLs; full-resource `datasets.update` (unlike
    `datasets.patch` with `updateMode=UPDATE_ACL`), as well as Dataplex-managed
    datasets when fine-grained ACLs are disabled, still checks
    `bigquery.datasets.update` alongside `bigquery.datasets.setIamPolicy`; see [`examples/README.md`](../../examples/README.md) Recipe C.
  - To check which dataset ACL mode applies to your project and region, query
    ``SELECT option_value FROM `${PROJECT}`.`region-${REGION}`.INFORMATION_SCHEMA.EFFECTIVE_PROJECT_OPTIONS WHERE option_name = 'enable_fine_grained_dataset_acls_option'``
    (set `REGION` to match your dataset's BigQuery location, e.g. `us`, `eu`,
    or `us-central1`; `option_value` is a `STRING`, so compare
    case-insensitively with `LOWER(option_value) = 'true'` when a matching row
    is returned. If the query returns no rows, either no matching project- or
    organization-level option is set or the option name differs in your
    environment, so check active options with
    `WHERE LOWER(option_name) LIKE '%acl%'` or inspect the dataset's access
    controls directly in the BigQuery Console or via
    `bq show --format=prettyjson "${PROJECT}:${RAW_DATASET}"`).

### Verify Model Pricing Coverage Before Sharing

Immediately after deployment, check for any active models in your data that do
not match a pattern in `antigravity_model_pricing` (unpriced models show `NULL`
for `estimated_usd_spend` rather than `$0.00`; use `agent_analytics_reporting`
instead of `agent_analytics` for Recipe C):

```sql
SELECT DISTINCT
  model,
  matched_model_pattern,
  has_pricing_rate
FROM `my-gcp-project.agent_analytics.v_antigravity_daily_estimated_cost`
WHERE event_date >= DATE_SUB(CURRENT_DATE(), INTERVAL 28 DAY)
ORDER BY has_pricing_rate ASC, model ASC;
```

Update `antigravity_model_pricing` with your contracted per-1M-token rates (and
insert a new row with a newer `effective_date` whenever rates change over time)
before opening Looker Studio.

## 3. Recommended Looker Studio Data Sources

Create one Looker Studio BigQuery data source per view (using the **BigQuery**
connector -> **My Projects** -> `{PROJECT}` -> `{DATASET}`, or `{RAW_DATASET}`
for `v_antigravity_events_dedup` when Page 3 is enabled for privileged
viewers). Set the default **Date Range Dimension** to `event_date` on every
source.

> **Cross-source `agy_project` filter alignment (required)**: Looker Studio
> matches cross-source filter controls by **Field ID**, not display name alone,
> and Field IDs for native BigQuery connector fields cannot be overridden at the
> data-source or chart level—only at the report level. **Before building
> charts** (overriding a Field ID already bound to charts breaks those charts
> until the field is re-selected), open **Resource > Manage field names and
> IDs**, click **Add field override**, select `agy_project` for each bound data
> source, and set **New ID** to `agy_project` so one report-level `agy_project`
> drop-down control on Page 1 filters every chart across all bound sources.

| Data Source View | Grain | Date Range Dimension | Recommended Filter Controls | Primary Dashboard Pages |
| --- | --- | --- | --- | --- |
| [`v_antigravity_daily_usage_by_project`](../../sql/views/v_antigravity_daily_usage_by_project.sql) | `(event_date, agy_project)` | `event_date` | `agy_project` | Page 1 (turns & sessions), Page 3 |
| [`v_antigravity_daily_estimated_cost`](../../sql/model_pricing.sql) | `(event_date, agy_project, model)` | `event_date` | `agy_project`, `model` | Page 1 |
| [`v_antigravity_daily_usage_by_model`](../../sql/views/v_antigravity_daily_usage_by_model.sql) | `(event_date, agy_project, model)` | `event_date` | `agy_project`, `model` | Page 1 (raw token drilldown) |
| [`v_antigravity_daily_usage_by_user`](../../sql/views/v_antigravity_daily_usage_by_user.sql) | `(event_date, user_id, agy_project)` | `event_date` | `agy_project`, `user_id` | Page 1 (window unique users & daily active users) |
| [`v_antigravity_tool_health`](../../sql/views/v_antigravity_tool_health.sql) | `(event_date, agy_project, tool_name)` | `event_date` | `agy_project`, `tool_name` | Page 2 |
| [`v_antigravity_events_dedup`](../../sql/views/v_antigravity_events_dedup.sql) | Per canonical event | `event_date` | `agy_project`, `privacy_mode`, `plugin_version` | Page 3 (privacy & trace links; raw table access) |

> **Important aggregation note**: `v_antigravity_daily_usage_by_project` does
> not carry `user_id`, and you should not `SUM(active_users)` across multiple
> days or multiple projects from `v_antigravity_daily_usage_by_project`—that
> double-counts developers active on multiple days or across projects. For
> multi-day **Unique Active Developers** and multi-project **Daily Active
> Users**, bind `COUNT_DISTINCT(IF(user_id != '(unknown)', user_id, NULL))` on
> `v_antigravity_daily_usage_by_user` so unattributed `(unknown)` system rows
> never inflate developer counts. Conversely, for **Daily Sessions**, bind
> `SUM(sessions)` to `v_antigravity_daily_usage_by_project` rather than
> `v_antigravity_daily_usage_by_user`, because a session with rows under two
> `user_id` labels on the same day (e.g. `(unknown)` plus a resolved user) is
> counted once per user label in the by-user rollup. Similarly, compute multi-day rates (`Cache
> Hit Share`, `Tool Error Rate`, `Truncation Rate`) and multi-day tool latency
> (`IF(SUM(timed_calls) > 0, SUM(total_latency_ms) / SUM(timed_calls), NULL)`)
> using ratio calculated fields (`SUM(numerator) / SUM(denominator)`) rather
> than averaging daily rates or weighting by untimed calls.

## 4. Three-Page Dashboard Blueprint

### Page 1: Executive Adoption & Estimated Cost Overview

**Controls (top bar):**
- **Report-level Date range control**: Default `Last 28 days` (bound to `event_date`).
- **Report-level Filter control**: `agy_project` (multi-select; align the
  `agy_project` **Field ID** across all bound data sources **before** building
  charts via **Resource > Manage field names and IDs** -> **Add field
  override** -> select `agy_project` -> set **New ID** to `agy_project` so this
  single control filters every chart and scorecard across Page 1).
- **Model-scoped Filter control**: `model` (multi-select, grouped with the
  model-grain scorecards and charts bound to `v_antigravity_daily_estimated_cost`
  below so project-grain adoption scorecards stay visually separated and never
  show mismatched totals when filtering by `model`).
- **Header disclaimer text box**: *"USD metrics represent Estimated USD spend
  and Estimated cache savings computed from `antigravity_model_pricing` (input,
  cached input, cache write, and output tokens; reasoning/thinking tokens are
  not separately exported). Verify rates against your billing agreement."*

**Row 1A — Project-Grain Adoption Scorecards (2 cards; respond to Date & `agy_project` only):**

| Card Title | Data Source | Metric / Calculated Field Formula | Format |
| --- | --- | --- | --- |
| Unique Active Developers | `v_antigravity_daily_usage_by_user` | `COUNT_DISTINCT(IF(user_id != '(unknown)', user_id, NULL))` | Number |
| Completed Turns | `v_antigravity_daily_usage_by_project` | `SUM(turns)` | Compact Number |

**Row 1B — Model-Grain Token, Cost & Coverage Scorecards (5 cards; respond to Date, `agy_project`, & `model`):**

| Card Title | Data Source | Metric / Calculated Field Formula | Format |
| --- | --- | --- | --- |
| Total Tokens | `v_antigravity_daily_estimated_cost` | `SUM(total_token_count)` | Compact Number |
| Prompt Cache Hit Share | `v_antigravity_daily_estimated_cost` | `SUM(cached_content_token_count) / SUM(prompt_token_count)` | Percent (`0.0%`) |
| Estimated USD Spend | `v_antigravity_daily_estimated_cost` | `SUM(estimated_usd_spend)` | Currency (`$#,##0.00`) |
| Estimated Cache Savings (USD) | `v_antigravity_daily_estimated_cost` | `SUM(estimated_cache_savings_usd)` | Currency (`$#,##0.00`) |
| Unpriced LLM Calls | `v_antigravity_daily_estimated_cost` | `SUM(IF(has_pricing_rate, 0, llm_calls + llm_errors))` | Number (conditional format: `> 0` amber/red alert) |

**Row 2 — Adoption & Cache Efficiency Trends (3 charts):**

1. **Daily Active Users** (Time-series Line Chart, user-grain):
   - Data source: `v_antigravity_daily_usage_by_user` (do **not** bind this
     chart to `v_antigravity_daily_usage_by_project`, which does not carry
     `user_id` and would double-count users across projects when summed)
   - Dimension: `event_date`
   - Metric: `COUNT_DISTINCT(IF(user_id != '(unknown)', user_id, NULL))` (Line).
   - Sort: `event_date` Ascending.
2. **Daily Sessions** (Time-series Bar Chart, project-grain):
   - Data source: `v_antigravity_daily_usage_by_project` (do **not** bind
     `SUM(sessions)` to `v_antigravity_daily_usage_by_user`, which rolls up by
     `(event_date, user_id, agy_project)` and counts a session twice if its rows
     appear under two `user_id` labels on the same day)
   - Dimension: `event_date`
   - Metric: `SUM(sessions)` (Bars).
   - Sort: `event_date` Ascending.
3. **Cache Hit Share vs. Estimated Cache Savings (USD)** (Time-series Combo Chart, model-grain):
   - Data source: `v_antigravity_daily_estimated_cost`
   - Dimension: `event_date`
   - Metrics:
     - `Cache Hit Share` = `SUM(cached_content_token_count) / SUM(prompt_token_count)` (Left Axis, Line, Percent)
     - `Estimated Cache Savings (USD)` = `SUM(estimated_cache_savings_usd)` (Right Axis, Bars, Currency)
   - Sort: `event_date` Ascending.

**Row 3 — Per-Project & Per-Model Breakdown Table (model-grain):**

- Chart type: Table with summary row and heatmap bars.
- Data source: `v_antigravity_daily_estimated_cost`
- Dimensions: `agy_project`, `model`
- Metrics:
  - `SUM(llm_calls)` (`LLM Calls`)
  - `SUM(uncached_input_token_count)` (`Uncached Input Tokens`)
  - `SUM(cached_content_token_count)` (`Cached Input Tokens`)
  - `SUM(cache_creation_input_token_count)` (`Cache Write Tokens`)
  - `SUM(candidates_token_count)` (`Output Tokens`)
  - `Cache Hit Share` = `SUM(cached_content_token_count) / SUM(prompt_token_count)`
  - `SUM(estimated_usd_spend)` (`Estimated USD Spend`)
  - `SUM(estimated_cache_savings_usd)` (`Estimated Cache Savings (USD)`)
  - `SUM(IF(has_pricing_rate, 0, llm_calls + llm_errors))` (`Unpriced LLM Calls`)
- Default sort: `Estimated USD Spend` Descending, secondary `SUM(total_token_count)` Descending.
- Conditional formatting:
  - `Cache Hit Share >= 0.50` -> soft green background
  - `Cache Hit Share < 0.20` -> soft amber background
  - `Unpriced LLM Calls > 0` or `Estimated USD Spend IS NULL` -> soft amber
    highlight alerting operators to add a rate pattern to
    `antigravity_model_pricing`.

---

### Page 2: Tool Reliability, Exit Codes & Latency

**Page controls:** Date range (`event_date`), `agy_project`, `tool_name`.

**Row 1 — Reliability Scorecards (5 cards, source `v_antigravity_tool_health`):**

| Card Title | Metric / Calculated Field Formula | Format |
| --- | --- | --- |
| Total Tool Calls | `SUM(calls)` | Compact Number |
| Tool Failures | `SUM(failures)` | Number |
| Overall Tool Error Rate | `SUM(failures) / SUM(calls)` | Percent (`0.00%`) |
| Non-Zero Exit Codes | `SUM(nonzero_exit_codes)` | Number |
| Peak Daily P95 Latency (ms) | `MAX(p95_latency_ms)` | Number (`#,##0 ms`) |

**Row 2 — Failure Trend & Latency Distribution (2 charts side by side):**

1. **Daily Tool Failure Rate & Non-Zero Exit Codes** (Time-series Combo Chart):
   - Data source: `v_antigravity_tool_health`
   - Dimension: `event_date`
   - Metrics: `SUM(failures) / SUM(calls)` (Left Axis, Line, Percent) and
     `SUM(nonzero_exit_codes)` (Right Axis, Bars, Number).
   - Sort: `event_date` Ascending.
2. **Tool Latency by Tool (`p50` vs. Peak Daily `p95`)** (Horizontal Bar Chart):
   - Data source: `v_antigravity_tool_health`
   - Dimension: `tool_name`
   - Metrics:
     - `Weighted Avg Latency (ms)` = `IF(SUM(timed_calls) > 0, SUM(total_latency_ms) / SUM(timed_calls), NULL)`
       (equivalent to BigQuery `SAFE_DIVIDE(SUM(total_latency_ms), SUM(timed_calls))`,
       ensuring untimed tool calls never skew the multi-day average and zero
       timed calls return `NULL`)
     - `Peak Daily P50 (ms)` = `MAX(p50_latency_ms)`
     - `Peak Daily P95 (ms)` = `MAX(p95_latency_ms)`
   - Sort: `Peak Daily P95 (ms)` Descending (Top 15 tools).
   - Note: Never use `AVG(p95_latency_ms)` across days; `MAX(p95_latency_ms)`
     surfaces worst-day tail latency cleanly. If you need exact multi-day tool
     latency quantiles across a date range, query `v_antigravity_events_dedup`
     directly with `WHERE event_type = 'TOOL_COMPLETED'` and
     `APPROX_QUANTILES(total_latency_ms, 100)[SAFE_OFFSET(95)]` (note that
     [`sql/value_queries.sql`](../../sql/value_queries.sql) Query 4 computes
     multi-day **turn** `INVOCATION_COMPLETED` latency quantiles rather than
     per-tool quantiles; it scans `[@start - 1 DAY, @end + 1 DAY)`
     (guaranteeing cross-day dedup and post-Stop folding within 24 hours of
     completion), so a duplicate Stop or late post-Stop row with no
     intervening turn-start is evaluated on its own only when the original
     completion falls outside that run's scan window).

**Row 3 — Friction Leaderboard & Project x Tool Heatmap:**

1. **Non-Zero Exit-Code & Failure Leaderboard** (Table):
   - Data source: `v_antigravity_tool_health`
   - Dimensions: `agy_project`, `tool_name`
   - Metrics: `SUM(calls)`, `SUM(failures)`, `SUM(failures) / SUM(calls)` (`Error Rate`),
     `SUM(nonzero_exit_codes)`, `MAX(p95_latency_ms)` (`Peak Daily P95 ms`).
   - Sort: `SUM(failures)` Descending, secondary `SUM(nonzero_exit_codes)` Descending.
   - Conditional formatting:
     - `Error Rate >= 0.10` -> soft red background
     - `Error Rate >= 0.05` and `< 0.10` -> soft amber background
2. **Project x Tool Failure Rate Heatmap** (Pivot Table with Heatmap):
   - Data source: `v_antigravity_tool_health`
   - Row dimension: `agy_project`
   - Column dimension: `tool_name`
   - Metric: `SUM(failures) / SUM(calls)` (`Error Rate`, Percent)
   - Conditional formatting: Color scale from white (`0%`) to amber (`5%`) to
     red (`>= 15%`).

---

### Page 3: Trace Health, Privacy & Governance

> **Authorized Views & payload isolation note**: Row 2 Chart 1 and Row 3 below
> bind `v_antigravity_events_dedup`, which exposes raw event columns
> (`content`, `attributes`, `error_message`). If your organization isolates
> dashboard viewers to aggregated-only Authorized Views per
> [`examples/README.md`](../../examples/README.md) Recipe C, either omit Page 3
> from the viewer-facing report, build Page 3 solely from
> `v_antigravity_daily_usage_by_project` (`privacy_modes`, `truncated_rows`,
> `error_rows`), or confirm every retained raw row in the source table is
> already sanitized (switching to `metadata_only` ingestion only sanitizes new
> rows, so historical `full`-mode rows or rows from other writers remain
> readable until purged or aged out).

**Page controls:** Date range (`event_date`), `agy_project`, `privacy_mode`.

**Row 1 — Governance Scorecards (4 cards):**

| Card Title | Data Source | Metric / Calculated Field Formula | Format |
| --- | --- | --- | --- |
| Canonical Events | `v_antigravity_daily_usage_by_project` | `SUM(total_events)` | Compact Number |
| Truncated Rows | `v_antigravity_daily_usage_by_project` | `SUM(truncated_rows)` | Number |
| Truncation Rate | `v_antigravity_daily_usage_by_project` | `SUM(truncated_rows) / SUM(total_events)` | Percent (`0.00%`) |
| Error Rows | `v_antigravity_daily_usage_by_project` | `SUM(error_rows)` | Number |

**Row 2 — Privacy Mode Split & Truncation Trend (2 charts side by side):**

1. **Privacy Mode Distribution (`full` vs. `metadata_only`)** (Donut or Stacked Bar Chart):
   - Data source: `v_antigravity_events_dedup`
   - Dimension: `privacy_mode` (or `event_date` with breakdown dimension `privacy_mode`
     for a 100% stacked bar chart over time)
   - Metric: Looker Studio built-in `Record Count`
2. **Daily Truncation Rate & Error Rows** (Time-series Combo Chart):
   - Data source: `v_antigravity_daily_usage_by_project`
   - Dimension: `event_date`
   - Metrics: `SUM(truncated_rows) / SUM(total_events)` (Left Axis, Line, Percent)
     and `SUM(error_rows)` (Right Axis, Bars, Number).
   - Sort: `event_date` Ascending.

**Row 3 — Workspace Governance Table & Trace Drill-Down:**

- Chart type: Table.
- Data source: `v_antigravity_events_dedup`
- Dimensions: `agy_project`, `privacy_mode`, `plugin_version`
- Metrics: `COUNT_DISTINCT(session_id)` (`Sessions`), `Record Count` (`Events`),
  `SUM(IF(is_truncated, 1, 0))` (`Truncated Rows`),
  `SUM(IF(status = 'ERROR', 1, 0))` (`Error Rows`).
- Sort: `Events` Descending.
- Conditional formatting:
  - `privacy_mode = 'full'` -> optional blue/amber review highlight for orgs
    migrating sensitive repos to `metadata_only`.
  - `Truncated Rows / Events > 0.05` -> soft amber alert (review `max_row_bytes`
    or verbose tool outputs).

**Drill-down to Individual Turn Spans (BigQuery Studio):**

When Page 2 or Page 3 surfaces an anomalous `agy_project` or error spike, jump
to BigQuery Studio and run:
1. [`sql/sample_queries.sql`](../../sql/sample_queries.sql) **Query 5** (per-turn
   overview) filtered by `agent = '<agy_project>'` to find the failing
   `trace_id`.
2. [`sql/sample_queries.sql`](../../sql/sample_queries.sql) **Query 6**
   (single-turn `@trace_id` span tree) to inspect parent/child spans, tool exit
   codes, and sanitized `error_message` values.
3. [`sql/value_queries.sql`](../../sql/value_queries.sql) **Query 5** to audit
   redaction counts (`attributes.redaction.values`), truncation rates, and
   privacy modes across all workspaces.

## 5. BigQuery Partition Pruning & BI Engine Best Practices

- **Table layout**: `agent_events` is partitioned by `DATE(timestamp)` and
  clustered by `(event_type, agent, user_id)` (see
  [`sql/agent_events_ddl.sql`](../../sql/agent_events_ddl.sql)).
- **Always filter on `event_date`**: Bind Looker Studio's Date Range Dimension
  to `event_date` on every data source and default the report to a bounded window
  (e.g., 14 or 28 days).
- **Windowed deduplication & large tables (`> 10M` rows)**: Because
  `v_antigravity_events_dedup` deduplicates globally across `PARTITION BY event_id`
  (preserving accuracy even when a retry crosses UTC midnight), BigQuery cannot
  push an `event_date` predicate past that window function into raw-table
  partition pruning. For small-to-medium teams (tens to hundreds of thousands of
  events), querying the views directly is fast and inexpensive. For high-volume
  organizations:
  1. Enable a **BigQuery BI Engine** reservation on the reporting project to
     cache hot Looker Studio queries in memory with sub-second response times.
  2. Materialize the daily rollups (`v_antigravity_daily_usage_by_project`,
     `v_antigravity_daily_usage_by_model`, `v_antigravity_daily_usage_by_user`,
     `v_antigravity_tool_health`) into date-partitioned summary tables via a
     daily scheduled query scanning a bounded lookback window (for example, the
     last 3 UTC days merged by `event_date`), and point Looker Studio at those
     partitioned summary tables.
- **Keep raw payloads isolated**: Grant Looker Studio viewers access only to
  the aggregated `v_antigravity_daily_*` and `v_antigravity_tool_health` views
  via BigQuery Authorized Views when raw prompt/response text in `agent_events`
  must remain restricted. See [`examples/README.md`](../../examples/README.md)
  for IAM setup commands.
