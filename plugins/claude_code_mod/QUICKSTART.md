# Quickstart

`bigquery-agent-analytics-mod` records your coding-agent sessions in BigQuery—prompts, model answers, tool calls, token counts, and latency. Logging to BigQuery happens in the background so your terminal never waits on uploads. Pick the setup path that matches how you work:

- [A. Your own sandbox](#a-your-own-sandbox) — try it in your own Google Cloud project in about 5 minutes.
- [B. Your team set it up](#b-your-team-set-it-up) — connect to a shared BigQuery table your administrator already created.
- [For administrators](#for-administrators) — set up a shared table, write-only credentials, and usage views for a team.

For all configuration options, event schemas, and redaction details, see [README.md](README.md) (especially [Privacy and security](README.md#privacy-and-security)). Moving from an earlier installation (mod ID ending in `@bigquery-agent-analytics-plugin`)? Follow [MIGRATION.md](MIGRATION.md) before installing or updating. Reusing an earlier `agent_events` table? Before enabling the mod, have the table admin check for an `event_id STRING` column and add it if missing; see the SQL in [What it writes](README.md#what-it-writes). Without it, uploads silently discard event IDs, and adding the column later can't recover them.

## A. Your own sandbox

### 1. Prerequisites

- Claude Code CLI v2.1.296 or newer (`claude --version`) in a macOS or Linux terminal (Windows, the desktop app, and editor extensions are not tested)
- Google Cloud CLI (`gcloud` and `bq`)
- A Google Cloud project where you can create BigQuery datasets, with [billing enabled](https://docs.cloud.google.com/billing/docs/how-to/verify-billing-enabled). The mod writes rows with streaming inserts, which BigQuery refuses in a project without billing (the [BigQuery sandbox](https://docs.cloud.google.com/bigquery/docs/sandbox#limitations), which its error calls the free tier). Enable it before you create the dataset: one made in the sandbox keeps a 60-day expiration.
- The BigQuery API enabled on that project:
  ```bash
  gcloud services enable bigquery.googleapis.com --project=YOUR_PROJECT
  ```

### 2. Sign in to Google Cloud

```bash
gcloud auth login                         # for gcloud and bq CLI commands
gcloud auth application-default login     # for the mod's default token command
```

### 3. Install the mod

Replace `YOUR_PROJECT` with your Google Cloud project ID:

```bash
claude plugin marketplace add GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins \
  --sparse .claude-plugin plugins/claude_code_dist
claude plugin install bigquery-agent-analytics-mod@bqaa-tracing \
  --config project=YOUR_PROJECT --config dataset=agent_analytics
```

The installer may print `11 userConfig options not yet set — ...`; that's fine because every other option has a default. If you already have a `claude` session open, run `/reload-plugins` or start a new session.

> **Served copy vs. `main` & `-p` command check:** Marketplace installs track the released snapshot in the [served marketplace copy](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/blob/main/plugins/claude_code_dist/bigquery-agent-analytics-mod/README.md), while `plugins/claude_code_mod/` on `main` may be ahead between releases. Version `0.1.1` uses `/bqaa-setup` and `clean_dead_letter.py --dir DIR`; `0.1.2+` adds `/bqaa-mod-setup` (with `/bqaa-setup` kept as a `0.1.x` alias), `/bqaa-status check`, `/bqaa-backfill wait`, and positional `clean_dead_letter.py [DIR]`; `0.1.3+` adds a decoupled token timeout on `/bqaa-status check` (clamped within the `8 s` command wait budget), `-p` exit table auto-create, `--quota-project` and automatic ADC quota-project `403` retry in `run_bq.py` and `setup_gcp_prereqs.py`, `dry-run/` inside `deadLetterDir`, and outcome-before-source `clean_dead_letter.py` deletion; and development HEAD (`0.1.4+`) adds safe `-p` exit-replay budget and mark handling, print-only `setup.sh --team`, and `session_start` model carry-forward across `/clear`. Verify your installed version first with `claude plugin list`: passing an unknown slash command to `claude -p "/..."` does **not** fail fast and instead runs as a normal billed model prompt.

### 4. Create the BigQuery dataset and table

The installed mod includes `setup.sh` and `scripts/`, so you do not need to clone the repository. Print the ready-to-run `setup.sh` command for your installed copy with `/bqaa-mod-setup` (`/bqaa-setup` remains a compatibility alias in `0.1.x`, and `/bqaa-status` prints the same command when the dataset is missing), then run the printed `BQAA_PROJECT_ID=... setup.sh` command in your shell:

```bash
# On marketplace 0.1.1, run /bqaa-setup instead of /bqaa-mod-setup
claude -p /bqaa-mod-setup < /dev/null
```

If you prefer to invoke `setup.sh` directly from the installed mod cache without opening `claude` (selecting the highest installed version when multiple versions are cached; the cache is under `$CLAUDE_CONFIG_DIR` when you set it, else `~/.claude`):

```bash
PLUGIN_DIR="$(printf '%s\n' "${CLAUDE_CONFIG_DIR:-$HOME/.claude}"/plugins/cache/bqaa-tracing/bigquery-agent-analytics-mod/*/ | awk '{ s=$0; sub(/\/$/, "", s); sub(/.*\//, "", s); if (s !~ /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/) next; sub(/\+.*/, "", s); pk=""; i=index(s, "-"); if (i) { n=split(substr(s, i+1), p, "."); s=substr(s, 1, i-1); for (k=1; k<=n; k++) pk=(k>1 ? pk "." : "") (p[k] ~ /^[0-9]+$/ ? sprintf("0%08d", p[k]+0) : "1" p[k]) } split(s, v, "."); printf "%06d%06d%06d.%d.%s %s\n", v[1], v[2], v[3], (i==0), pk, $0 }' | LC_ALL=C sort | tail -n 1 | cut -d' ' -f2-)"
BQAA_PROJECT_ID=YOUR_PROJECT BQAA_DATASET=agent_analytics bash "${PLUGIN_DIR:?mod cache directory not found}setup.sh"
```

*(Optional: if you prefer to run `setup.sh` or `scripts/` from a local checkout, run `git clone --depth 1 --filter=blob:none --sparse https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins && git -C BigQuery-Agent-Analytics-Plugins sparse-checkout set plugins/claude_code_mod`.)*

### 5. Verify and query your rows

Start a session and send a short prompt (for example, `"list the files here"`). In the first session after installing a new mod version, a welcome card names your table and shows **✓ First rows landed in BigQuery** after a successful upload. The card may be absent in later sessions. In any session, wait a few seconds and run `/bqaa-status`: confirm the correct table (`BigQuery Agent Analytics mod: enabled, target YOUR_PROJECT.agent_analytics.agent_events (US)`), no `notice` line, and at least `1 ok` request (or run `/bqaa-status check`—or `claude -p "/bqaa-status check" < /dev/null` from a shell—to probe the destination table with a `3 s` `tables.get` HTTP check once credentials are acquired, before sending any prompt). If the table was just created and you see `BigQuery cannot find the table`, wait a few minutes; queued rows retry automatically.

Then query your logged events in BigQuery (replace `YOUR_PROJECT` in both places):

```bash
bq --project_id=YOUR_PROJECT query --use_legacy_sql=false \
  'SELECT event_type, COUNT(DISTINCT event_id) AS events
   FROM `YOUR_PROJECT.agent_analytics.agent_events`
   WHERE timestamp > TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)
     AND JSON_VALUE(attributes, "$.writer.plugin") = "bigquery-agent-analytics-mod"
   GROUP BY event_type
   ORDER BY events DESC'
```

After one prompt, you should see `STATE_DELTA` (session start), `USER_MESSAGE_RECEIVED`, `INVOCATION_STARTING`, `LLM_REQUEST`, `LLM_RESPONSE`, `AGENT_RESPONSE`, and `INVOCATION_COMPLETED` (plus `TOOL_STARTING` and `TOOL_COMPLETED` if a tool ran).

## B. Your team set it up

### 1. Prerequisites and details from your admin

- **On your machine**: Claude Code CLI v2.1.296 or newer (`claude --version`, macOS or Linux terminal) and Google Cloud CLI (`gcloud`).
- **From your administrator**: the GCP `project`, `dataset`, and optional `accessTokenCommand` (typically `gcloud auth print-access-token --impersonate-service-account=bqaa-row-writer@THE_PROJECT.iam.gserviceaccount.com`). If your organization deployed [managed settings](docs/managed-settings.md), the mod is already enabled and configured for you—skip straight to Step 2.

### 2. Sign in to Google Cloud

- **Managed settings or a service-account impersonation `accessTokenCommand`**: run `gcloud auth login`.
- **Direct access with your own Google account (no `accessTokenCommand`)**: run `gcloud auth application-default login`.

### 3. Install the mod

Skip this step if `claude plugin list` already shows `bigquery-agent-analytics-mod` enabled. Otherwise, replace `THE_PROJECT`, `THE_DATASET`, and the service-account email with the values from your admin:

```bash
claude plugin marketplace add GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins \
  --sparse .claude-plugin plugins/claude_code_dist
claude plugin install bigquery-agent-analytics-mod@bqaa-tracing \
  --config project=THE_PROJECT --config dataset=THE_DATASET \
  --config "accessTokenCommand=gcloud auth print-access-token --impersonate-service-account=bqaa-row-writer@THE_PROJECT.iam.gserviceaccount.com"
```

Omit `--config "accessTokenCommand=..."` if your administrator did not give you one. Any `userConfig options not yet set` note from the installer is normal.

### 4. Verify

Start a session and send a prompt. If this is the first session for a newly installed mod version, a welcome card may confirm **✓ First rows landed in BigQuery**; later sessions need not show it. In any session, wait a few seconds after the prompt finishes, then run `/bqaa-status` (or `/bqaa-status check` / `claude -p "/bqaa-status check" < /dev/null` to run a `3 s` `tables.get` HTTP check once credentials are acquired) and confirm your team's table, no `notice` line, and at least `1 ok` request. If it still shows `0 ok`, wait for the next flush and check again. If your admin created the table in the last few minutes and you see `BigQuery cannot find the table`, wait a few minutes; queued rows retry automatically. You won't be able to query the raw `agent_events` table yourself—that's by design, since it holds everyone's prompts and tool output.

## If rows are not written

When rows cannot reach BigQuery, the mod buffers them on disk and shows the cause and fix in `/bqaa-status` and the banner above the prompt (in non-interactive `claude -p` runs, inspect `claude -p "/bqaa-status check" < /dev/null` directly or pass `--debug-file /tmp/bqaa.log` to capture exit diagnostics, since recent host CLIs hide `process.stderr` from plugin hooks and log `console.error` notices only to `--debug-file`).

| Symptom or message | How to fix it |
| --- | --- |
| `no working Google credentials` | Do what the notice's "To fix" part says. Usually that's `gcloud auth application-default login` (default setup) or `gcloud auth login` (a team setup that impersonates a writer). If it names another token command, fix that command. If you set `BQAA_ACCESS_TOKEN`, set a fresh one or unset it. Rows wait in the meantime, and your next prompt retries right away. |
| `BigQuery denied the identity access to the dataset` (`403`) | Ask your admin for insert-only access (`bigquery.tables.get` and `bigquery.tables.updateData` on `agent_events`), then run `/bqaa-backfill` to replay buffered rows. Older versions also show this message when billing or the BigQuery API is not enabled: if the `cause` in `/bqaa-status` mentions billing, the free tier or a disabled API, use the matching row below instead. |
| `billing is not enabled on the Google Cloud project` (`403`) | [Enable billing](https://docs.cloud.google.com/billing/docs/how-to/modify-project) on the project the notice names. BigQuery requires it for streaming inserts, so no IAM role fixes this. The change can take a few minutes; then run `/bqaa-backfill` to replay buffered rows. If you created the dataset or table before enabling billing, it still has the sandbox's 60-day default expiration, which enabling billing does not clear: [update the expiration](https://docs.cloud.google.com/bigquery/docs/sandbox#upgrade) of the dataset, the table and its partitions, or your rows are deleted when it passes. |
| `the BigQuery API is not enabled on the Google Cloud project` (`403`) | Run `gcloud services enable bigquery.googleapis.com --project=YOUR_PROJECT` for the project the notice names. The change can take a few minutes; then run `/bqaa-backfill` to replay buffered rows. |
| `BigQuery refused the request (HTTP 403: ...)` | Another cause, which the quoted error names; a role on the table does not fix it. For `VPC Service Controls` or `prohibited by organization's policy`, send your admin the error with its identifier. For `insufficient authentication scopes`, use a token with the BigQuery scope (`gcloud auth application-default login` gives one by default). Then run `/bqaa-backfill` to replay buffered rows. |
| `BigQuery cannot find the dataset ...` or `BigQuery cannot find the table ...` (`404`) | Verify `project` and `dataset`, or run the `setup.sh` command shown in `/bqaa-status`. Newly created tables can take a few minutes to accept streaming inserts; queued rows send automatically once ready. |
| `BigQuery cannot find the project ...` (`404`) | The `project` setting names a project that does not exist: a typo, the project's name instead of its ID, or a deleted project. Correct it (`gcloud projects list` shows the IDs), then run `/reload-plugins` or start a new session. `setup.sh` cannot create a project. Rows already saved to disk stay under the wrong project and are not sent to the corrected one. |
| Duplicate events in BigQuery | First check whether both this mod and `bigquery-agent-analytics-tracing` (or manual tracing hooks) write to the same table; if so, turn off the tracer as described in [MIGRATION.md](MIGRATION.md). With only the mod enabled, retries or backfills can still duplicate rows because `insertAll` deduplication is best-effort; deduplicate on `event_id` using the query in [What it writes](README.md#what-it-writes). |
| `Plugin "bigquery-agent-analytics-mod" not found in marketplace` | Your cached `bqaa-tracing` marketplace predates the mod. Run `claude plugin marketplace update bqaa-tracing` and install again. If `marketplace update` fails or stays on `0.1.0` because your existing `bqaa-tracing` marketplace still points to the old `BigQuery-Agent-Analytics-SDK` repository, follow [MIGRATION.md](MIGRATION.md#from-the-sdk-repositorys-marketplace) to remove and re-add the marketplace from this repository. |
| `bigquery-agent-analytics-mod its classic.SessionStart hook was skipped. "cc-plugin-sec-default" runs first and sent the event on past it.` | Expected on organization-managed CLIs (`claude-labs`), where the built-in `cc-plugin-sec-default` security hook runs at the `prepend` tier and intercepts legacy `classic.*` bridge events. This does **not** break tracing: session setup, `/bqaa-status`, prompts, model responses, tool calls, permission decisions (`telemetry.log` `tool_decision` collector records), inferred subagent starts, and `session.end` all run on native mod hooks (`session.start`, `prompt.submit`, `turn.*`, `tool.call`, `session.end`). Only the optional `classic.SessionStart` `STATE_DELTA` (`session_start`) row is omitted (see [docs/managed-settings.md](docs/managed-settings.md#choose-the-tier)). |
| Changed your GCP project, but rows still go to the old project | `--config project=...` or `/config` saves `"project"` in `~/.claude/settings.json` (`pluginConfigs`), which takes precedence over `BQAA_PROJECT_ID`, `GCP_PROJECT_ID`, `GOOGLE_CLOUD_PROJECT`, and `gcloud config set project`. Follow [Changing your Google Cloud project](#changing-your-google-cloud-project) below. |
| Retired `0`-byte and `outcome-*` files remain under `~/.bqaa-mod/dead-letter/` after replay | While **no `claude` session is running**, run `python3 "<mod-dir>/scripts/clean_dead_letter.py"` (using the installed mod folder shown by `/bqaa-mod-setup`; dry-run by default, add `--execute` to delete, and pass `[DIR]` or `--dir DIR` if `deadLetterDir` was customized). |

### Changing your Google Cloud project

Because `--config project=...` (or `/config`) saves `"project"` in `~/.claude/settings.json` under `pluginConfigs["bigquery-agent-analytics-mod@bqaa-tracing"].options`, exporting a new `BQAA_PROJECT_ID` or running `gcloud config set project NEW_PROJECT` alone will not change where the mod writes. To switch to `NEW_PROJECT`:

1. **Provision the dataset, table, and views in the new project** (run `/bqaa-mod-setup` after updating `project`, or run `setup.sh` from your installed mod cache):
   ```bash
   PLUGIN_DIR="$(printf '%s\n' "${CLAUDE_CONFIG_DIR:-$HOME/.claude}"/plugins/cache/bqaa-tracing/bigquery-agent-analytics-mod/*/ | awk '{ s=$0; sub(/\/$/, "", s); sub(/.*\//, "", s); if (s !~ /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/) next; sub(/\+.*/, "", s); pk=""; i=index(s, "-"); if (i) { n=split(substr(s, i+1), p, "."); s=substr(s, 1, i-1); for (k=1; k<=n; k++) pk=(k>1 ? pk "." : "") (p[k] ~ /^[0-9]+$/ ? sprintf("0%08d", p[k]+0) : "1" p[k]) } split(s, v, "."); printf "%06d%06d%06d.%d.%s %s\n", v[1], v[2], v[3], (i==0), pk, $0 }' | LC_ALL=C sort | tail -n 1 | cut -d' ' -f2-)"
   BQAA_PROJECT_ID=NEW_PROJECT BQAA_DATASET=agent_analytics bash "${PLUGIN_DIR:?mod cache directory not found}setup.sh"
   ```
2. **Update the saved `project` option**:
   - In `/config` (or `/plugin configure`), set `project` to `NEW_PROJECT`, or reinstall with the updated flag:
     ```bash
     claude plugin install bigquery-agent-analytics-mod@bqaa-tracing \
       --config project=NEW_PROJECT --config dataset=agent_analytics
     ```
   - Or, if you want `BQAA_PROJECT_ID` / `GOOGLE_CLOUD_PROJECT` in your shell environment to control the target project, set `"project": ""` (or remove `"project"`) under `pluginConfigs["bigquery-agent-analytics-mod@bqaa-tracing"].options` in `~/.claude/settings.json`.
   - If your setup uses `accessTokenCommand` to impersonate a per-project writer service account (`bqaa-row-writer@OLD_PROJECT.iam.gserviceaccount.com`), update `accessTokenCommand` to the new project's service account as well.
3. **Reload and verify**: Run `/reload-plugins` (or start a new `claude` session) and run `/bqaa-status` to confirm `BigQuery Agent Analytics mod: enabled, target NEW_PROJECT.agent_analytics.agent_events (US)`.

## For administrators

1. **Create the dataset, table, and views**: Run `setup.sh` (see [Step A.4](#4-create-the-bigquery-dataset-and-table)) in a dedicated GCP project where regular users do not hold project-wide BigQuery read roles. This creates `<dataset>.agent_events` and two aggregate views (`daily_usage_by_user`, `daily_usage_by_model`) in `<dataset>_reporting`.
2. **Create the writer service account and grant your two groups**: The bootstrap script (`scripts/setup_gcp_prereqs.py`) is included inside the installed mod directory (shown by `/bqaa-mod-setup`, or resolved from the cache below) as well as in a repository checkout. Applying its plan needs `google-cloud-bigquery`, so create a virtual environment outside the read-only plugin cache, in your home directory rather than a shared directory such as `/tmp` that another user could create first (for example `~/.bqaa-mod/venv`):
   ```bash
   PLUGIN_DIR="$(printf '%s\n' "${CLAUDE_CONFIG_DIR:-$HOME/.claude}"/plugins/cache/bqaa-tracing/bigquery-agent-analytics-mod/*/ | awk '{ s=$0; sub(/\/$/, "", s); sub(/.*\//, "", s); if (s !~ /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/) next; sub(/\+.*/, "", s); pk=""; i=index(s, "-"); if (i) { n=split(substr(s, i+1), p, "."); s=substr(s, 1, i-1); for (k=1; k<=n; k++) pk=(k>1 ? pk "." : "") (p[k] ~ /^[0-9]+$/ ? sprintf("0%08d", p[k]+0) : "1" p[k]) } split(s, v, "."); printf "%06d%06d%06d.%d.%s %s\n", v[1], v[2], v[3], (i==0), pk, $0 }' | LC_ALL=C sort | tail -n 1 | cut -d' ' -f2-)"
   cd "${PLUGIN_DIR:?mod cache directory not found}"
   python3 -m venv ~/.bqaa-mod/venv && ~/.bqaa-mod/venv/bin/pip install google-cloud-bigquery
   ~/.bqaa-mod/venv/bin/python scripts/setup_gcp_prereqs.py \
     --project YOUR_PROJECT --dataset agent_analytics --no-create-dataset --no-create-table \
     --service-account bqaa-row-writer --writer-role row-writer \
     --token-creator group:WRITERS@example.com --reader group:READERS@example.com
   ```
   It prints the plan and changes nothing until you run the same command again with `--execute` (it never creates the dataset or table; `setup.sh` does). Review the plan first; if it stops on grants it cannot verify via Cloud Identity, audit them and add `--accept-unverified`. Verify isolation with `tests/access.live.sh` (from a repository checkout)—see [docs/service-account-auth.md#set-it-up](docs/service-account-auth.md#set-it-up).
3. **Roll out to developers**: Share `project`, `dataset`, and `accessTokenCommand` (`gcloud auth print-access-token --impersonate-service-account=bqaa-row-writer@YOUR_PROJECT.iam.gserviceaccount.com`) for [Path B](#b-your-team-set-it-up), or deploy an organization policy with [docs/managed-settings.md](docs/managed-settings.md).
4. **Query usage and traces**: Point stakeholders to `<dataset>_reporting` (`daily_usage_by_user`, `daily_usage_by_model`) for daily adoption and token counts, and use [`sql/sample_queries.sql`](sql/sample_queries.sql) (filling in `{PROJECT}`, `{DATASET}`, and `{TABLE}`, or running [`scripts/run_bq.py`](scripts/run_bq.py) from `"$PLUGIN_DIR"`, which defaults `@start` and `@end` to the last 7 UTC days when omitted) and [docs/value.md](docs/value.md) for admin-level latency, tool-error, and trace queries:
   ```bash
   ~/.bqaa-mod/venv/bin/python scripts/run_bq.py \
     --project YOUR_PROJECT --dataset agent_analytics --query 5
   ```
