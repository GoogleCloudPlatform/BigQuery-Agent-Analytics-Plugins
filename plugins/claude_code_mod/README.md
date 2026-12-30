# BigQuery Agent Analytics: Coding-Agent Mod

`bigquery-agent-analytics-mod` is an in-process [mod](https://code.claude.com/docs/en/plugins/mods/overview) for Claude Code that streams coding-agent sessions—prompts, model requests, tool calls, subagent runs, token usage, and latency—to BigQuery. The mod uses the [BigQuery Agent Analytics](https://adk.dev/integrations/bigquery-agent-analytics/) `agent_events` schema (including `event_id` for deduplication), so you can analyze coding-agent activity alongside ADK agents.

The mod records events inside the CLI and sends them to BigQuery in batches in the background, so your session never waits on uploads, and if the mod itself fails your session carries on as normal. Start with [QUICKSTART.md](QUICKSTART.md) to connect your own project or join your team's setup.

## Install

**Prerequisites:**
- Claude Code CLI **v2.1.296+** (`claude --version`; tested with `2.1.296`, `2.1.299`, `2.1.302`, `2.1.304`, `2.1.318`, and `2.1.319` on macOS and Linux terminals)
- A BigQuery dataset in a Google Cloud project (see [The dataset](#the-dataset))
- Google Cloud credentials (see [Authentication](#authentication))

Install from this repository's `bqaa-tracing` marketplace:

```bash
claude plugin marketplace add GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins \
  --sparse .claude-plugin plugins/claude_code_dist
claude plugin install bigquery-agent-analytics-mod@bqaa-tracing \
  --config project=my-gcp-project --config dataset=agent_analytics
```

Inside an open `claude` session, run `/reload-plugins` (or start a new session) after installing.

> **Served marketplace copy vs. `main`:** Marketplace installs run the currently released snapshot documented in the [served marketplace copy](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/blob/main/plugins/claude_code_dist/bigquery-agent-analytics-mod/README.md), whereas `plugins/claude_code_mod/` on `main` holds development HEAD (which can be ahead between releases). Version `0.1.1` provides `/bqaa-setup` and `clean_dead_letter.py --dir DIR`; `0.1.2+` adds `/bqaa-mod-setup` (keeping `/bqaa-setup` as a `0.1.x` alias), `/bqaa-status check`, `/bqaa-backfill wait`, and positional `clean_dead_letter.py [DIR]`; `0.1.3+` bounds token and HTTP waits in `/bqaa-status [check]` and `/bqaa-backfill` within an `8 s` command budget (`< 10 s` host `command.run` limit), and adds `-p` exit table auto-create, `--quota-project` and automatic ADC quota-project `403` retry in `run_bq.py` and `setup_gcp_prereqs.py`, `dry-run/` inside `deadLetterDir`, and outcome-before-source `clean_dead_letter.py` deletion; and development HEAD (`0.1.4+`) adds safe `-p` exit-replay budget and uncertain-delivery mark handling, print-only `setup.sh --team`, and `session_start` model carry-forward across `/clear`, `/compact`, and `/fork`. Before passing any slash command to `claude -p "/..."`, verify your installed version with `claude plugin list`—Claude Code does **not** fail fast on an unknown slash command in `-p`, and instead executes it as a normal billed model prompt.

To run directly from a local repository checkout for a single session:

```bash
export BQAA_PROJECT_ID=my-gcp-project BQAA_DATASET=agent_analytics
claude --plugin-dir ./plugins/claude_code_mod
```

Already have an installation (mod ID ending in `@bigquery-agent-analytics-plugin`)? Follow [Moving to this marketplace](MIGRATION.md) before installing or updating, so only the intended copy loads and each session is recorded once. For organization-wide deployment, see [docs/managed-settings.md](docs/managed-settings.md).

### Updating and removing

- **Update**: Run `claude plugin marketplace update bqaa-tracing`, then `claude plugin update bigquery-agent-analytics-mod@bqaa-tracing`. Releases bump the version (`0.1.1` → `0.1.2` → `0.1.3`; `0.1.4+` is on development HEAD), so `plugin update` picks up changes across releases. Reinstalling (uninstall and reinstall with the same `--config` flags) is only needed when testing unreleased commits at the same version number. If you pinned a `mod-dist-v` tag from the CLI, move `ref` in your settings file (or remove and re-add the marketplace) before updating—see [MIGRATION.md](MIGRATION.md#this-repository-as-the-marketplace).
- **Pause or uninstall**: Run `claude plugin disable bigquery-agent-analytics-mod@bqaa-tracing` to pause capture while keeping settings, or set `enabled` to `false` with `/plugin configure` or `/config` (use `--config enabled=false` when installing). Run `claude plugin uninstall bigquery-agent-analytics-mod@bqaa-tracing` to remove the mod. After uninstalling, delete `~/.bqaa-mod` if you also want to discard the mod's local files, including unsent rows. If you configured `deadLetterDir`, remove only the mod's files in that directory and its `dry-run` subdirectory (on `<= 0.1.2`, dry runs with a custom `deadLetterDir` wrote to a sibling `dry-run` directory beside `deadLetterDir`). Keep the directories themselves, their parents, and any unrelated files.

### The dataset

The BigQuery dataset must exist before the mod can write. [`setup.sh`](setup.sh) uses the `bq` CLI to create everything idempotently:

- **Events dataset and table**: Creates `<dataset>` (in `BQAA_LOCATION`, default `US`) and the day-partitioned, clustered `agent_events` table defined in [`sql/agent_events_ddl.sql`](sql/agent_events_ddl.sql) (including `event_id`). Once the dataset exists, the mod also auto-creates `agent_events` on first `404` unless `BQAA_AUTO_CREATE_TABLE=false`, though only `setup.sh` creates the reporting views.
- **Reporting views**: Creates `<dataset>_reporting` with two daily aggregate views—[`daily_usage_by_model`](sql/views/daily_usage_by_model.sql) and [`daily_usage_by_user`](sql/views/daily_usage_by_user.sql)—filtered to this mod's `LLM_RESPONSE` rows, deduplicated on `(timestamp, event_id)`, and grouped by UTC `day`.

```bash
# Installed from the marketplace (or run `claude -p /bqaa-mod-setup < /dev/null` to print the path;
# On marketplace 0.1.1, run /bqaa-setup instead of /bqaa-mod-setup):
PLUGIN_DIR="$(printf '%s\n' "${CLAUDE_CONFIG_DIR:-$HOME/.claude}"/plugins/cache/bqaa-tracing/bigquery-agent-analytics-mod/*/ | awk '{ s=$0; sub(/\/$/, "", s); sub(/.*\//, "", s); if (s !~ /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/) next; sub(/\+.*/, "", s); pk=""; i=index(s, "-"); if (i) { n=split(substr(s, i+1), p, "."); s=substr(s, 1, i-1); for (k=1; k<=n; k++) pk=(k>1 ? pk "." : "") (p[k] ~ /^[0-9]+$/ ? sprintf("0%08d", p[k]+0) : "1" p[k]) } split(s, v, "."); printf "%06d%06d%06d.%d.%s %s\n", v[1], v[2], v[3], (i==0), pk, $0 }' | LC_ALL=C sort | tail -n 1 | cut -d' ' -f2-)"
BQAA_PROJECT_ID=my-gcp-project BQAA_DATASET=agent_analytics bash "${PLUGIN_DIR:?mod cache directory not found}setup.sh"

# Or from a local repository checkout:
BQAA_PROJECT_ID=my-gcp-project BQAA_DATASET=agent_analytics \
  ./plugins/claude_code_mod/setup.sh
```

Note that standalone `setup.sh` runs read `BQAA_LOCATION` from your shell environment rather than the mod's `location` setting (pass `BQAA_LOCATION=EU` for non-`US` datasets). Pass `--dry-run` to preview the `bq` commands and SQL without executing them, and see [docs/service-account-auth.md](docs/service-account-auth.md) to configure write-only team credentials and view readers. Example view query:

```bash
bq query --use_legacy_sql=false \
  'SELECT * FROM `my-gcp-project.agent_analytics_reporting.daily_usage_by_user` ORDER BY day DESC LIMIT 14'
```

## Configure

Set options with `--config key=value` at install time, `/plugin configure`, `/config`, or environment variable fallbacks. Boolean environment values are case-insensitive. `BQAA_TRACE_ENABLED=false`, `0`, `no`, or `off` always disables capture; a true value cannot override `enabled=false`. `BQAA_DRY_RUN=true`, `1`, `yes`, or `on` always enables dry-run output; a false value cannot override `dryRun=true`. In `0.1.4+`, any other non-blank value of these two is a mistake that keeps rows out of BigQuery: `BQAA_TRACE_ENABLED=disabled` turns capture off and `BQAA_DRY_RUN=ture` turns the dry run on, each with a `config notice:` in `/bqaa-status`, first-session welcome output, and the debug log. `BQAA_AUTO_CREATE_TABLE` and `BQAA_AUTO_BACKFILL` default to enabled and are disabled by `false`, `0`, `no`, or `off`.

| Option | Environment fallback | Default | Description |
| --- | --- | --- | --- |
| `project` | `BQAA_PROJECT_ID`, `GCP_PROJECT_ID`, `GOOGLE_CLOUD_PROJECT` | *(required)* | GCP project holding the BigQuery dataset. |
| `dataset` | `BQAA_DATASET`, `BQ_DATASET` | *(required)* | BigQuery dataset containing the events table. |
| `table` | `BQAA_TABLE`, `BQ_TABLE` | `agent_events` | Target BigQuery events table. |
| `location` | `BQAA_LOCATION` | `US` | Dataset location shown in `/bqaa-status` and its generated `setup.sh` command (manual `setup.sh` runs read `BQAA_LOCATION` from the environment). |
| `enabled` | `BQAA_TRACE_ENABLED` (one-way disable: `false`/`0`/`no`/`off`) | `true` | Turn event capture on or off without uninstalling. |
| `dryRun` | `BQAA_DRY_RUN` (one-way enable: `true`/`1`/`yes`/`on`) | `false` | Write JSONL batches locally to `<deadLetterDir>/dry-run/` instead of BigQuery (a dry-run file can contain the same `event_id` twice if a session ends mid-write). |
| `maxPayloadChars` | — | `16384` (`1024`–`500000`) | Max characters per JSON payload column (`content`, `attributes`); excess sets `is_truncated = true`. In `0.1.3+`, out-of-range numbers clamp to `1024`–`500000` with a `config notice:` in `/bqaa-status`, first-session welcome output, and the debug log. |
| `flushIntervalMs` | — | `5000` (`1000`–`300000`) | How often (ms) the background writer flushes queued rows. In `0.1.3+`, out-of-range numbers clamp to `1000`–`300000` with a `config notice:` in `/bqaa-status`, first-session welcome output, and the debug log. |
| `deadLetterDir` | `BQAA_DEAD_LETTER_DIR` | `~/.bqaa-mod/dead-letter` | Local directory for unsent JSONL batches, partitioned per `<project.dataset.table>`. Leading `~` / `~/` expands against `HOME` / `USERPROFILE`; resolved paths must be absolute (relative paths are rejected with a `config notice` fallback to the default directory). |
| `agentName` | `BQAA_AGENT_NAME` | `coding-agent` | Value written to the `agent` column on main-loop events. |
| `accessTokenCommand` | `BQAA_ACCESS_TOKEN_COMMAND` | `gcloud auth application-default print-access-token` | Command (argv, no shell) that prints a Google OAuth access token. |
| `userIdFromCredentials` | — | `false` | Opt-in: set `user_id` to the verified email of the access token's account. Leave off for team setups using service-account impersonation, or every row will record the service account's email. |
| `recordHostname` | — | `false` | Opt-in: include this machine's hostname in `session_metadata.host_name`. |

Always write `pluginConfigs` options in `~/.claude/settings.json` with their declared JSON types (`boolean` for `enabled`, `dryRun`, `userIdFromCredentials`, `recordHostname`; `number` for `maxPayloadChars` and `flushIntervalMs`): Claude Code `2.1.319` validates `plugin.json` `userConfig` types before loading the mod's hooks module and skips loading the mod (`options do not fit plugin.json userConfig` / `hooks module did not load` in `--debug-file`, leaving `/bqaa-*` slash commands unregistered even though `claude plugin list` still shows `enabled`). In `0.1.3+`, out-of-range numeric values (such as `maxPayloadChars: 50` or `flushIntervalMs: 100`) pass host schema validation and clamp at runtime with a `config notice:` in `/bqaa-status`, first-session welcome output, and the debug log; string-coercion and fallback logic in the mod acts as runtime defense-in-depth for programmatic callers or hosts that do not pre-validate `userConfig`.

Advanced tuning (environment variables only):

| Variable | Default | Description |
| --- | --- | --- |
| `BQAA_ACCESS_TOKEN` | *(unset)* | Pre-fetched OAuth2 bearer token (re-read every 5 minutes). When set, takes priority over `BQAA_ACCESS_TOKEN_COMMAND` / `accessTokenCommand` (useful when subprocess execution is unavailable). |
| `BQAA_USER_ID` | `$USER` / `$USERNAME` | Overrides `user_id` (unless `userIdFromCredentials` is enabled and resolved). |
| `BQAA_REQUEST_TIMEOUT_MS` | `10000` (`1000`–`30000`) | Client timeout (ms) per `insertAll` HTTP request. |
| `BQAA_MAX_QUEUE_ROWS` | `5000` (`10`–`100000`) | Max rows buffered in memory (also bounded at `8 MiB` UTF-8). |
| `BQAA_EXIT_FLUSH_MS` | `800` (`0`–`1200`) | Max wait (ms) at `session.end`: up to half waits for an `insertAll` request already in flight; within the remaining budget, when at least `450 ms` remains (`150 ms` reserved for local spill), the writer is healthy, and a token is already available in memory or `BQAA_ACCESS_TOKEN` (never spawning a credential subprocess), sends queued rows in one bounded `insertAll` request (and replays waiting spills in non-interactive `-p` runs when at least `400 ms` remains per file/batch: `300 ms` request window plus `100 ms` outcome reserve), spilling unsent or timed-out rows to disk otherwise (`0` = spill immediately without an exit request; rows spilled after a local exit timeout are deduplicated via `event_id` in the views and sample queries). |
| `BQAA_AUTO_CREATE_TABLE` | `true` | Create the `agent_events` table automatically when `insertAll` returns `404` for the table. At `session.end`, including when that answer comes during the exit's wait for a request already in flight, this is one create and one `insertAll` retry inside `BQAA_EXIT_FLUSH_MS`: the create needs `250 ms` of that budget beyond the `150 ms` reserved for the local spill, and the retry needs `450 ms` remaining. If the create is refused or either does not fit, the rows are spilled to disk. |
| `BQAA_AUTO_BACKFILL` | `true` | Automatically replay local `spill` and `retry` files at session start and after recovery. |

### Changing the GCP project or dataset

`options.project` in `~/.claude/settings.json` (`pluginConfigs["bigquery-agent-analytics-mod@bqaa-tracing"].options.project`, written by `--config project=...`, `/config`, or `/plugin configure`) takes precedence over environment variables (`BQAA_PROJECT_ID` > `GCP_PROJECT_ID` > `GOOGLE_CLOUD_PROJECT`), and the mod does not read `gcloud config get-value project`. Exporting a new `BQAA_PROJECT_ID` or running `gcloud config set project` will not switch projects while a non-empty `options.project` is saved in `~/.claude/settings.json`.

To move capture to `NEW_PROJECT`:

1. **Create the dataset, `agent_events` table, and `<dataset>_reporting` views in the new project** (using `/bqaa-mod-setup`, the installed cache `setup.sh`, or `./plugins/claude_code_mod/setup.sh` in a checkout):
   ```bash
   PLUGIN_DIR="$(printf '%s\n' "${CLAUDE_CONFIG_DIR:-$HOME/.claude}"/plugins/cache/bqaa-tracing/bigquery-agent-analytics-mod/*/ | awk '{ s=$0; sub(/\/$/, "", s); sub(/.*\//, "", s); if (s !~ /^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$/) next; sub(/\+.*/, "", s); pk=""; i=index(s, "-"); if (i) { n=split(substr(s, i+1), p, "."); s=substr(s, 1, i-1); for (k=1; k<=n; k++) pk=(k>1 ? pk "." : "") (p[k] ~ /^[0-9]+$/ ? sprintf("0%08d", p[k]+0) : "1" p[k]) } split(s, v, "."); printf "%06d%06d%06d.%d.%s %s\n", v[1], v[2], v[3], (i==0), pk, $0 }' | LC_ALL=C sort | tail -n 1 | cut -d' ' -f2-)"
   BQAA_PROJECT_ID=NEW_PROJECT BQAA_DATASET=agent_analytics bash "${PLUGIN_DIR:?mod cache directory not found}setup.sh"
   ```
2. **Update the saved plugin setting**:
   - Update `project` via `/config` (or `/plugin configure`), or re-run:
     ```bash
     claude plugin install bigquery-agent-analytics-mod@bqaa-tracing \
       --config project=NEW_PROJECT --config dataset=agent_analytics
     ```
   - Or edit `~/.claude/settings.json` and set `pluginConfigs["bigquery-agent-analytics-mod@bqaa-tracing"].options.project` to `"NEW_PROJECT"` (or to `""` so `BQAA_PROJECT_ID` / `GOOGLE_CLOUD_PROJECT` in the environment controls the target project).
   - If `accessTokenCommand` impersonates a project-specific service account (`bqaa-row-writer@OLD_PROJECT.iam.gserviceaccount.com`), update it to the new project's service account too.
3. **Reload and verify**: Run `/reload-plugins` (or start a new session) and run `/bqaa-status` to verify `enabled, target NEW_PROJECT.<dataset>.<table> (<location>)`.
4. **Dead-letter partitioning**: Unsent files under `~/.bqaa-mod/dead-letter/<OLD_PROJECT.dataset.table>/` stay scoped to the old table (`/bqaa-status` lists them as `for other tables`) so rows from the old destination are never replayed into the new one unless moved deliberately.

### Authentication

The background writer uploads over HTTPS using a Google OAuth access token obtained from `BQAA_ACCESS_TOKEN` when set, or otherwise by running `accessTokenCommand` directly (no shell; default `gcloud auth application-default print-access-token`).

- **Token lifecycle**: Tokens stay in memory and are sent only to `bigquery.googleapis.com` (plus `oauth2.googleapis.com/tokeninfo` when `userIdFromCredentials` is enabled). Tokens from `accessTokenCommand` are cached for 45 minutes; the writer reruns the command when the cache expires, and once more right away on a `401`. A supplied `BQAA_ACCESS_TOKEN` is re-read every 5 minutes and on `401`, but the mod can't renew it—replace an expired value, or unset it to fall back to `accessTokenCommand`. Service-account JSON key files cannot be passed directly; wrap them in a token-printing command if needed.
- **Client attribution**: BigQuery REST v2 requests (URLs under `https://bigquery.googleapis.com/bigquery/v2/`) are sent with `user-agent` and `x-goog-api-client` headers that name the mod and its version (`bigquery-agent-analytics-mod/<version>`), so BigQuery's request and audit logs can tell the mod's traffic apart (for example `protoPayload.requestMetadata.callerSuppliedUserAgent` in Cloud Audit Logs, when the host CLI passes `user-agent` on unchanged). The value is the same for everyone: it holds no user, session, project, dataset or table. The token information lookup is sent with neither header.
- **Sandbox vs. shared team permissions**: For a personal sandbox, `roles/bigquery.dataEditor` on the dataset is convenient and permits automatic table creation. Never share `dataEditor` across a team, because it also grants read and delete access to everyone's rows. For team tables, use service-account impersonation with a custom write-only role containing only `bigquery.tables.get` and `bigquery.tables.updateData` on `agent_events`—see [docs/service-account-auth.md](docs/service-account-auth.md).

## Commands

All slash commands run immediately—even mid-turn—and display only safe operational counters (never prompts, payloads, or tokens):

- `/bqaa-status [check]` — Shows the target table, queue depth, row counters (`captured`, `sent`, `dead-lettered`, `spilled`, `dropped`), request health, active troubleshooting notices (including a ready-to-run `setup.sh` command when the dataset is missing), and local dead-letter file counts (including any `incomplete` files—unsealed files missing a completion record; once you confirm no active session is still writing, inspect/recover any valid JSONL rows and move or delete them). Pass `/bqaa-status check` (or run `claude -p "/bqaa-status check" < /dev/null` from a shell; `claude -p /bqaa-status < /dev/null` also probes automatically when no request has succeeded yet) to run a bounded check within the `8 s` command wait budget under the host's `10 s` command-hook limit (combining bounded credential acquisition, a `3 s` `tables.get` check, and at most one fresh-token retry on `401` while budget remains) that verifies credentials and table existence immediately without sending a prompt. In a non-interactive `-p` run where rows could not be sent, the mod writes a one-line notice (including the `setup.sh` command when the dataset is missing) to `stderr` when exposed by the host runtime or to `--debug-file` (pass `--debug-file /tmp/bqaa.log` when troubleshooting `-p` runs, since recent host CLIs hide `process.stderr` from plugin hooks and log `console.error` only to `--debug-file`).
- `/bqaa-mod-setup` — Prints the ready-to-run `setup.sh` command for this installed copy so you can create the BigQuery dataset, `agent_events` table, and `<dataset>_reporting` views without cloning the repository, and the dry-run command an administrator runs to give a team insert-only access to the table and read access to the views (`/bqaa-setup` remains a compatibility alias in `0.1.x` and is deprecated for `0.2.0` to avoid colliding with `bigquery-agent-analytics-tracing`).
- `/bqaa-flush` — Flushes queued rows to BigQuery immediately instead of waiting for the next `flushIntervalMs` tick.
- `/bqaa-backfill [force] [wait]` — Replays local dead-letter files (`spill`, `retry`, and `rejected`) for the configured table in the background. Pass `/bqaa-backfill force` to reclaim a file left behind by a terminated session once its 10-minute lease expires; files missing their completion record (listed as `incomplete` in `/bqaa-status`) are skipped so truncated rows are never sent (if an `incomplete` file persists after confirming no Claude session is still writing to it, inspect or recover any valid JSONL rows you want to keep, then move or delete the truncated file so `/bqaa-status` clears it and `/bqaa-backfill` and `clean_dead_letter.py` can proceed cleanly). In a non-interactive `claude -p` run, or when you pass `wait`, the command instead waits up to 8 seconds and reports the replay result directly (rows sent, rows left, and any waiting files not replayed); if the replay is still running after 8 seconds, an interactive session says so and `/bqaa-status` shows the progress, whereas a `-p` run notes that the run is ending and remaining files stay queued for a later session (or `/bqaa-backfill force` after 10 minutes if a batch was still in flight).

For common notice messages and how to fix them, see [QUICKSTART.md — If rows are not written](QUICKSTART.md#if-rows-are-not-written).

## How it works

```text
Host hook ──► sanitize & enqueue (in-memory, <= 5,000 rows / 8 MiB) ──► return without network I/O
                     │
                     ▼  every flushIntervalMs (5 s) or end of turn
              tabledata.insertAll (<= 500 rows / 3 MiB per batch)
                 ├── 200 OK ──► BigQuery agent_events
                 └── error / exit ──► ~/.bqaa-mod/dead-letter/<project.dataset.table>/*.jsonl ──► auto-backfill (spill & retry)
```

- **In-process, fail-open capture**: Turn, model, and tool hooks never wait on network requests: they sanitize and enqueue rows synchronously in memory (`<= 5,000` rows / `8 MiB`), `session.start` performs local setup, `session.end` runs a bounded exit flush (`BQAA_EXIT_FLUSH_MS`) with local spill fallback, and internal errors are caught so your CLI session is never interrupted.
- **Background batching**: Every `flushIntervalMs` (default `5 s`) and at the end of each main-loop turn, the background writer sends batches of up to `500` rows or `3 MiB` UTF-8 to BigQuery `tabledata.insertAll` with `insertId = event_id`.
- **Retries and queue protection**: Transient errors (`408`, `429`, `5xx`, network timeouts, quota `403`s, and `404`s while a dataset or table propagates) retry up to 3 times with exponential backoff (`1 s`–`60 s`, capped at `30 s` for credential or missing-dataset pauses). If the queue fills up (`5,000` rows or `8 MiB`), the oldest queued rows are dropped; while BigQuery is failing in backoff, each flush tick spills the oldest half to disk once the queue passes 80% capacity so drops stay rare.
- **Local dead-letter and exit flush**: Exhausted batches write to `retry-*.jsonl`, rejected rows (`400`, `403`, invalid row) write to `rejected-*.jsonl`, and at `session.end` queued rows first attempt one bounded `insertAll` flush when healthy with an already-available token (within `BQAA_EXIT_FLUSH_MS`), spilling any remaining or unacknowledged rows to `spill-*.jsonl` under `~/.bqaa-mod/dead-letter/<project.dataset.table>/`.
- **Automatic backfill**: Fifteen seconds after session start—and whenever BigQuery recovers from an outage—the writer automatically replays complete `spill` and `retry` files belonging to the configured table (`rejected` files wait for `/bqaa-backfill`).

## What it writes

| Host event | BQAA `event_type` | `content` JSON | Notable `attributes` and top-level `latency_ms` |
| --- | --- | --- | --- |
| `classic.SessionStart` | `STATE_DELTA` | `{"session_start": true}` | `attributes.state_delta.{start_source, model}` (carries forward the last main-loop model across `clear`/`compact`/`fork` when omitted by the host), `attributes.session_metadata`, `attributes.model` and `attributes.permission_mode` (when the host provides them) |
| `prompt.submit` | `USER_MESSAGE_RECEIVED` | `{"text_summary": prompt}` | `attributes.prompt_origin`, `attributes.submitted_during_turn` |
| `turn.start` (main loop) | `INVOCATION_STARTING` | `{}` | `attributes.turn_number`, `attributes.session_metadata` |
| `turn.step` (request) | `LLM_REQUEST` | `{"prompt": [...]}` (turn's first request; `[]` after) | `attributes.model`, `attributes.llm_config.effort`, `attributes.step_index`, `attributes.message_count` |
| `turn.step` (response) | `LLM_RESPONSE` | `{"tool_uses": [...], "response": answer}` | `attributes.model`, `attributes.usage_metadata`, `attributes.finish_reason`; `latency_ms.total_ms` and, when available, `latency_ms.time_to_first_token_ms` |
| `turn.step` (error) | `LLM_ERROR` | `null` | `attributes.model`, `attributes.step_index`; `latency_ms.total_ms`; top-level `error_message` |
| `tool.call` (before) | `TOOL_STARTING` | `{"tool", "tool_origin", "args"}` | `attributes.tool_use_id`; no `latency_ms` |
| `tool.call` (after) | `TOOL_COMPLETED` | `{"tool", "tool_origin", "result"}` | `attributes.tool_use_id`, permission fields when available; `attributes.denied = true` only on denial; top-level `status = "ERROR"` and `error_message` on error or denial; `latency_ms.total_ms` |
| `classic.SubagentStart` | `AGENT_STARTING` | `{"agent_type", "agent_id"}` | Sets top-level `agent` column to the subagent type |
| `turn.complete` (subagent) | `AGENT_COMPLETED` / `AGENT_ERROR` | `{}` | `attributes.usage_metadata` (subagent totals); `latency_ms.total_ms` |
| `turn.complete` (main loop, answered) | `AGENT_RESPONSE` | `{"response": answer}` | `attributes.source_turn_id` only; no `latency_ms` |
| `turn.complete` (main loop, completion or error) | `INVOCATION_COMPLETED` / `INVOCATION_ERROR` | `{}` on completion; `{"reason": reason}` on error | `attributes.finish_reason`, `attributes.is_aborted`, `attributes.ended_on_rejection` (`true` when the turn's last main-loop tool was rejected by the user and no answer followed), `attributes.step_count`, `attributes.usage_metadata`; `latency_ms.total_ms` |
| `classic.PermissionRequest` | *(no separate row)* | — | Sets `attributes.permission_requested` on the waiting tool's `TOOL_COMPLETED` row |
| `telemetry.log` (`tool_decision`) | *(no separate row)* | — | Sets `attributes.permission_decision` (`accept`/`reject`) and `attributes.permission_decision_source` on `TOOL_COMPLETED` |
| `session.end` | `STATE_DELTA` | `{"session_end": true}` | `attributes.state_delta.{reason, trace_count, duration_ms}` |

Key correlation, token, and deduplication fields:

- `session_id` — Re-read on every event so rows after `/clear`, `/resume`, or `/branch` carry the updated session ID.
- `invocation_id` & `trace_id` — Identify the main-loop turn and its subagents. Session `STATE_DELTA` rows use the active main turn's IDs when available; otherwise these fields are `NULL`.
- `span_id` & `parent_span_id` — Call hierarchy (`turn` -> `model step` or `subagent` -> `tool call`; `parent_span_id` is `NULL` on top-level turn and session `STATE_DELTA` rows).
- `attributes.usage_metadata` — Carries both BQAA normalized totals (`prompt_tokens` = input + cache read + cache write, `completion_tokens`, `total_tokens`) and raw API counts (`input_tokens`, `output_tokens`, `cache_read_input_tokens`, `cache_creation_input_tokens`).
- `attributes.writer.plugin` — Set to `"bigquery-agent-analytics-mod"` so queries can isolate this mod's rows on shared tables.
- `event_id` — Unique 32-hex row ID preserved across retries and backfills (also sent as `insertId`).

> **Reusing an existing `agent_events` table?** Make sure it has an `event_id STRING` column. Run `setup.sh` once for that dataset, or have the table admin run:
>
> ```sql
> ALTER TABLE `YOUR_PROJECT.YOUR_DATASET.agent_events`
> ADD COLUMN IF NOT EXISTS event_id STRING;
> ```
>
> Without the column, uploads succeed but the IDs are discarded and the query below fails. Adding it later doesn't recover IDs already dropped.

When querying `agent_events` directly, deduplicate on `event_id` inside a time-bounded CTE before aggregating:

```sql
WITH events AS (
  SELECT *
  FROM `my-gcp-project.agent_analytics.agent_events`
  WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 7 DAY)
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-mod'
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp) = 1
)
SELECT event_type, COUNT(*) AS row_count
FROM events
GROUP BY event_type
ORDER BY row_count DESC;
```

See [`sql/sample_queries.sql`](sql/sample_queries.sql) for query templates (fill in `{PROJECT}`, `{DATASET}`, and `{TABLE}`), and [`docs/value.md`](docs/value.md) (with [`sql/value_queries.sql`](sql/value_queries.sql)) for team adoption and cost estimates. [`scripts/run_bq.py`](scripts/run_bq.py) fills those placeholders in, binds `@start`, `@end` (defaulting to the last 7 UTC days when referenced and omitted), and `@trace_id` (required when referenced, such as query 6), and runs one query with a billing limit (`--dry-run` first estimates the bytes it would scan). If your Application Default Credentials carry a foreign quota project that lacks `serviceusage.services.use` or has the BigQuery API disabled on that quota project (`403 USER_PROJECT_DENIED` or `SERVICE_DISABLED` naming the ADC quota project), both `run_bq.py` and [`scripts/setup_gcp_prereqs.py`](scripts/setup_gcp_prereqs.py) automatically retry once without the ADC quota project; pass `--quota-project PROJECT` (or set `GOOGLE_CLOUD_QUOTA_PROJECT`) when an explicit billing quota project is required.

### Sample rows

[`examples/sample-rows.jsonl`](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/blob/main/plugins/claude_code_mod/examples/sample-rows.jsonl) contains the complete 26-row fixture sequence emitted by `tests/sample-rows.test.ts` (prompts, model requests, tool calls, a subagent, permission decisions, and session end). Refresh it from the repository root with:

```bash
(
  cd plugins/claude_code_mod || exit
  claude plugin test . 2>&1 | sed -n 's/^BQAA_SAMPLE_ROW //p' > examples/sample-rows.jsonl
)
```

## Privacy and security

Treat the BigQuery dataset with the same access controls as raw coding-agent transcripts:

1. **Captured content**: Rows store prompts, visible model answers, and tool arguments/results up to `maxPayloadChars` per JSON column (`content`, `attributes`), along with token counts, latencies, `cwd`, and `user_id` (your local login name by default).
2. **Strict JSON key allowlist**: Across `content`, `attributes`, and JSON-formatted strings inside text fields, only keys listed in [`hooks/lib/allowlist.ts`](hooks/lib/allowlist.ts) keep their values. Values under unlisted keys (such as `headers`, `env`, `api_keys`, or custom MCP tool arguments) are replaced with `[REDACTED]`, and credential-shaped key names become `[REDACTED_KEY:n]`. Unparseable or oversized JSON-looking strings are replaced whole with `[TRUNCATED: ...]` and marked `is_truncated = true`.
3. **Best-effort free-text redaction**: Non-JSON strings and diagnostic error messages are scanned for common credential flags (`--password=...` as well as curated single-dash CLI flags such as `-storepass` and `-keypass`), basic-auth URLs (`https://user:secret@host`), and `KEY=VALUE` lists; see [Limitations](#limitations) for known free-text parsing gaps.
4. **Opt-in personal identifiers**: `userIdFromCredentials` (verified account email) and `recordHostname` (machine hostname) are both `false` by default.
5. **In-memory tokens only**: OAuth access tokens stay strictly in memory and are never written to BigQuery rows, local dead-letter files, logs, or command output.
6. **Local files**: Dead-letter and dry-run files under `~/.bqaa-mod/` contain the same redacted rows as the table. Subdirectories and files created by the host runtime's `$.fs.write` (such as per-table partitions and `spill-*.jsonl` / `outcome-*.jsonl` files) are written with owner-only `0700`/`0600` permissions on POSIX; parent directories created outside `$.fs.write` (such as `~/.bqaa-mod/` or a custom `deadLetterDir`) keep their existing permissions.

## Testing

Run each block from the repository root of a full checkout (the marketplace copy in `claude_code_dist` omits `tests/` and `examples/`).

**Offline checks (run in CI without the host CLI or GCP):**

```bash
(
  cd plugins/claude_code_mod || exit
  # Needs release tags; on a shallow clone run: git fetch --unshallow --tags
  bash build_dist.sh --check
  bash tests/build_dist.test.sh
  bash tests/setup.test.sh
  bash tests/version.test.sh
  node tests/reload.test.mjs        # requires Node 24+
  npm ci --ignore-scripts --prefix tests   # installs the pinned TypeScript only
  ./tests/node_modules/.bin/tsc -p tsconfig.ci.json --noEmit
  ./tests/node_modules/.bin/tsc -p . --noEmit
  node tests/shim/shim-self.check.mjs
  node --import ./tests/shim/register.mjs --test --test-concurrency=1 tests/*.test.ts tests/state-contract/state.contract.ts
  python3 -m venv .venv && .venv/bin/pip install duckdb==2.0.0   # requires Python 3.11+
  .venv/bin/python tests/views.test.py
  .venv/bin/python tests/queries.test.py
  python3 tests/scripts.test.py     # Python 3.10+; the bootstrap and query scripts, with no GCP calls
)
```

**Before a release (requires the host CLI or a test GCP project):**

```bash
(
  cd plugins/claude_code_mod || exit
  claude plugin validate .
  claude plugin test .
  bash tests/state-contract.test.sh
  # Start one interactive `claude --plugin-dir .` session first so it generates .claude-plugin/types/:
  npx -p typescript tsc -p tsconfig.host.json --noEmit
)
```

The CI suite verifies marketplace sync against release tags, tests `setup.sh` with a stand-in `bq` binary, and checks welcome-card behavior across hot reloads in Node 24+. It type-checks the hooks, types and tests offline (`tsconfig.ci.json`, with `"skipLibCheck": false`), then runs the TypeScript suites and the state-contract check against a stand-in for the host's `claude-code` module (`tests/shim/`). It also executes both reporting views and every query in `sql/sample_queries.sql` and `sql/value_queries.sql` in DuckDB, and runs `tests/scripts.test.py`, which exercises both scripts against stand-ins for the BigQuery client and `gcloud` (the repository-wide CI runs it too). The host CLI suite validates `plugin.json`, exercises hooks/redaction/retries/backfill against stubbed host APIs and mock timers, and verifies host state semantics. Live GCP scripts (`tests/access.live.sh`, `tests/queries.live.py`, and `tests/managed-settings.live.sh`) verify IAM isolation, SQL queries, and managed policies before cutting a release.

## Limitations

- **Early-access mod API**: Host CLI mods are an early-access feature, tested with `2.1.296`, `2.1.299`, `2.1.302`, `2.1.304`, `2.1.318`, and `2.1.319` on macOS and Linux terminals; hook events and runtime APIs can change between CLI releases.
- **Eventual deduplication (`tabledata.insertAll`)**: Uploads use HTTP `tabledata.insertAll` (gRPC Storage Write API is unavailable in the mod runtime), whose `insertId` deduplication is best-effort—always deduplicate on `event_id` in queries.
- **Bounded queue**: Rows wait in memory (`5,000` rows or `8 MiB` by default). When the queue is full, the oldest rows are dropped and counted (`dropped` in `/bqaa-status`). While BigQuery is failing, the writer spills rows to disk once the queue passes 80%, so drops are rare. Rows can also be lost if that spill write fails.
- **First-prompt-only `LLM_REQUEST` and empty `content_parts`**: Only a turn's first model request includes the user's prompt; prior conversation history and system prompts are omitted, and `content_parts` is always empty (attachments are listed by type only).
- **Subagent parent span and detection**: A subagent's span attaches directly under the main turn rather than under the `Agent` tool call that launched it, and subagent turns are distinguished from main turns via `turn.start`'s `agentId` (from `2.1.299`).
- **Loops with no run start (`unidentified_loop`)**: The host also runs model loops of its own, such as the fork that proposes the next prompt after a turn, whose tool calls it refuses. Such a loop has an `agentId` but no `turn.start` or `SubagentStart`, so its rows are written with `agent = 'unidentified_loop'` and `attributes.unidentified_loop = true` until a `SubagentStart` names it; a subagent already running when the mod loaded (`/reload-plugins`) is marked the same way. The sample and value queries that count tool calls, refusals and agents (4, V1, V2, V5, V6, V7) leave these rows out.
- **Permission decision window (`2 s`)**: No separate `HITL_*` rows are written; tool permission answers come from the `tool_decision` collector record on `TOOL_COMPLETED`, and rejections arriving more than 2 seconds after the tool returned are not recorded.
- **Exit flush, table-scoped dead letters, and completion records**: At `session.end`, the writer waits up to half of `BQAA_EXIT_FLUSH_MS` for any in-flight request, attempts one bounded `insertAll` upload (with missing-table auto-create when `autoCreateTable` is enabled and enough exit budget remains, plus spill replay in non-interactive `-p` runs) when at least `450 ms` of budget remains (`150 ms` reserved for local spill), the writer is healthy, and a cached or `BQAA_ACCESS_TOKEN` bearer token is already available without spawning a credential subprocess, and spills any remaining rows to disk when offline, unhealthy, out of budget, or `BQAA_EXIT_FLUSH_MS=0` (if an exit upload times out locally after reaching BigQuery, its rows are spilled and may be sent a second time on replay, deduplicated by `event_id` in the views and sample queries). In `-p` exit replay, each file or batch requires at least `400 ms` (`300 ms` request window plus `100 ms` outcome reserve); partial multi-batch progress retires landed rows, writes any unanswered timed-out batch to its own `sending: true` leftover while keeping unsubmitted batches eligible for automatic replay, leaves an unanswered single-batch exit-replay mark on disk so later sessions do not silently duplicate rows, and emits a one-line notice to `stderr`/`--debug-file` naming `/bqaa-backfill force` with a reminder to reuse the same `--plugin-dir`, destination, and dead-letter dir (live-session request timeouts that settle before shutdown begins—unlike replays dispatched before shutdown whose client timeout or exit cutoff settles after shutdown starts, which retain their marks—as well as HTTP `503` responses or connection resets after dispatch, release their marks so automatic recovery can proceed and rely on `insertId`/`event_id` deduplication if BigQuery accepted the rows before the error). `deadLetterDir` expands a leading `~` against `HOME`/`USERPROFILE` and validates that the resolved path is absolute (falling back to the default directory with a `config notice` warning if relative). Dead-letter and spill files are replayed only by a session configured for that exact `<project.dataset.table>`; files missing a completion record (`incomplete`) or actively held by another running session (`sending: true`) surface as a top-level `notice:` in `/bqaa-status` and defer idle polling for 30 s without entering error backoff or blocking exit flushes (use `/bqaa-backfill force` after the 10-minute lease if a session crashed mid-send). If an `incomplete` file remains, verify no active Claude session is still writing to it, inspect or recover any valid JSONL rows if needed, and then move or delete the truncated `incomplete` file so `/bqaa-status` clears it and `/bqaa-backfill` and `clean_dead_letter.py` can proceed cleanly. `scripts/clean_dead_letter.py [DIR]` (accepting a positional path or `--dir DIR`, dry-run by default, `--execute` to delete, refusing symlinked directories or ancestors, and exiting `1` if the root directory cannot be read) removes a `(source, outcome-*)` group when the source file is `0` bytes and no non-empty leftover file names it as `parent` in its completion record; run it only while no session is running.
- **Mid-session reload or crash**: Reloading mods mid-session (`/reload-plugins` or `--plugin-dir` edits) or a worker crash can lose up to one `flushIntervalMs` window of buffered in-memory rows, plus any batch currently in retry backoff.
- **User-tier classic hooks on managed CLIs (`cc-plugin-sec-default`)**: On organization-managed CLIs (`claude-labs`), the built-in `cc-plugin-sec-default` security plugin runs at the `prepend` tier and intercepts `classic.SessionStart`, `classic.SubagentStart`, and `classic.PermissionRequest` before a user-installed mod sees them, displaying `bigquery-agent-analytics-mod its classic.SessionStart hook was skipped. "cc-plugin-sec-default" runs first and sent the event on past it.` (and a first-turn model side-note). Native mod hooks (`session.start`, `prompt.submit`, `turn.start`, `turn.step`, `tool.call`, `turn.complete`, `telemetry.log`, and `session.end`) still run normally: prompts, model steps, tool calls, permission decisions (`tool_decision` collector records), inferred subagent starts, and `session.end` (`trace_count` and `duration_ms`, including across `/clear`, `/resume`, and `/branch`) are all recorded; only the `classic.SessionStart` `STATE_DELTA` (`session_start`) row and `permission_requested` flag are omitted (`allowManagedModsOnly` or web-fetch policies can still block user mods; see [docs/managed-settings.md](docs/managed-settings.md)).
- **Best-effort free-text redaction**: Structured JSON keys use a strict allowlist (redacting unlisted keys such as MCP tool arguments), whereas free-text shell and URL scrubbing uses bounded heuristics rather than full shell parsing. Known open edge cases pinned in `tests/units.test.ts` (see [#546](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-SDK/pull/546)) include:
  - `curl -u user:pass` immediately after an opening quote without preceding whitespace or a `sh -c` wrapper (for example `"curl -u user:pass ..."`), `.pgpass` entries (`host:port:database:user:password`), and `--from-literal=<key>=<value>` pairs whose `<key>` is not a credential-shaped key name (such as `--from-literal=creds=...`).
  - Backslash-escaped credential names after a quoted space in a flag list (`VERSION="a b",DB_PA\SSWORD=...`), locale-quoted flag names with separate values (`--pass$"word" ...`), or ANSI-C option names containing NUL bytes (`$'--password\0'`).
  - Provider-token-shaped variable names rewritten before `name=value` parsing (`github_pat_...=value`), or values trailing `[REDACTED]` / provider tokens when the shell word end is uncertain.
  - URL query parameters containing shell expansions (`?token=$(...)`, `?token=${...}`, `?token=$'...'`), or URL user-info whose password contains both `@` and a delimiter (`/`, `?`, or `#`, e.g. `https://u:p@ss/w@host`) or starts with digits before `/`, `?`, or `#` (`https://u:123/pw@host`).
  - Declared custom delimiters (`^delim^...`) hidden by delimiter-looking earlier values, splitting an allowlisted name (`^.^...max.tokens=...`), spelled with ANSI-C quotes, following a quoted flag name, or `>= 256` characters long.
  - Over-redaction when a credential follows a non-`/` `sed` delimiter after an assignment (`x=1 sed 's#pass"word"=.*#x#' file`), when allowlisted entries follow a redacted list entry (`DB_PASSWORD=x,max_tokens=1024`), or on empty-port URLs with a trailing `@host`-like path segment (`https://example.com:/users/@alice`).
  - Over-redaction of the rest of a credential's line after a `--flag=value` or `NAME=value` value (`mysql --password=x mydb` keeps `mysql --password=[REDACTED]`) or a `name: value` value (`-H "Authorization: Bearer x" https://…` loses the URL), and of the rest of the text after an odd quote that is no apostrophe in a word (`a 27" screen`). A contraction's apostrophe (`It's`) is read as prose; where the shell, reading it as a quote that a later `'` can close, would start a credential value in a different quote, the value runs to the end of the text (`is_truncated = true`), unless it is one quoted string and the shell's own reading leaves a quote open from the value's end through the end of the text without closing around following text (`It's set up: cli '--password x' --verbose` keeps `' --verbose`), or it is unquoted and only a later contraction's apostrophe could close the shell's quote around it (`It's set: --password=x` keeps a next line that holds `don't`, not one that holds `done'`). Whenever fail-closed redaction drops non-whitespace characters after the credential value—whether on the same line or across later lines—the row is marked `is_truncated = true`, and any row where redaction occurred records `attributes.redaction` (`{"values": <count>, "dropped_chars": <count>}`, where `values` counts values replaced across the row—including unlisted JSON keys and credential patterns—and `dropped_chars` counts UTF-16 code units removed past the credential value in the scrubbed text after pattern and URL scrubbing, best effort; a quoted value ends at its closing quote, so the `,` after a JSON `"password": "…",` pair counts as one dropped character).

## Files

```text
QUICKSTART.md                 5-minute setup for sandboxes, team members, and admins
MIGRATION.md                  moving from an earlier marketplace or installation
.claude-plugin/plugin.json    mod manifest and userConfig schema
hooks/                        in-process hooks, row builder, allowlist, sanitizer, and writer
setup.sh                      idempotent BigQuery dataset, table, and reporting-views setup
scripts/                      setup_gcp_prereqs.py (writer and reader IAM, a dry run unless --execute), run_bq.py (runs one query with a billing limit), and clean_dead_letter.py (removes dead-letter files whose source is empty and whose rows are all replayed; leftover unsealed incomplete files stay untouched until moved or deleted)
build_dist.sh / sync_dist.sh  builds and verifies the marketplace copy in claude_code_dist
docs/                         team service-account auth, managed settings, and analytics guide
sql/                          agent_events DDL, reporting views, and sample/value queries
examples/sample-rows.jsonl    sample BQAA JSONL rows from the test fixture
tests/                        offline unit/reload/DuckDB suites and live GCP checks
types/index.d.ts              TypeScript declarations for session state
```
