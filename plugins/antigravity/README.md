# BigQuery Agent Analytics — Antigravity Plugin

`bigquery-agent-analytics-antigravity` is a zero-dependency (Python 3.9+ standard
library only) native plugin for Antigravity (IDE, CLI, and Hub) that streams
coding-agent sessions—prompts, model responses, reasoning traces, token usage,
tool calls, exit codes, and latency—to the 17-column
[BigQuery Agent Analytics](https://adk.dev/integrations/bigquery-agent-analytics/)
`agent_events` v2 schema.

Because it writes the same 17-column `agent_events` v2 table structure (with
`event_id`) as [`plugins/claude_code_mod`](../claude_code_mod/), you can query
Antigravity, Claude Code (`bigquery-agent-analytics-mod`), and ADK agent
telemetry side by side, slice metrics by Antigravity workspace project
(`agy_project`), and deduplicate reliably on `event_id`. Keep Antigravity on a
separate table from [`plugins/claude_code`](../claude_code/)
(`bigquery-agent-analytics-tracing`), whose 16-column v1 schema omits
`event_id` (writing to an un-migrated 16-column table silently drops `event_id`
under `ignoreUnknownValues`; see [`sql/agent_events_ddl.sql`](sql/agent_events_ddl.sql)
for the `ALTER TABLE ... ADD COLUMN IF NOT EXISTS event_id STRING` upgrade).

## Architecture

```text
Antigravity Runtime (IDE / CLI / Hub)
  |-- 6 native command hooks (cwd = plugin root, stdin JSON, <150ms budget)
  |     SessionStart | PreInvocation | PreToolUse | PostToolUse | PostInvocation | Stop
  |     (PreToolUse always prints {"decision": "allow"}; others print {})
  v
scripts/hook_entrypoint.py
  |-- 1. Resolve per-project config (workspace-local > global projects > env > defaults)
  |-- 2. Update locked per-conversation cursor & span state
  |-- 3. Tail new lines from transcript_full.jsonl (recovers tokens, outputs, exit_code)
  |-- 4. Scrub keys & redact free-text secrets in O(n) linear time
  |-- 5. Build 17-column agent_events v2 rows with deterministic event_id
  |-- 6. Write atomic 0700 spool envelope & kick detached background drainer
  v
scripts/drainer.py (single-instance per destination via flock)
  |-- BigQuery REST v2 tabledata.insertAll (+ 404 tables.insert auto-create)
  |-- Retryable errors (408/429/5xx/403 rateLimitExceeded) -> jittered backoff
  |-- Permanent errors (400/403 accessDenied/404 missing dataset) -> dead-letter/
  v
BigQuery <gcp_project>.<dataset>.<table|agent_events>
```

### Hybrid Hook + Transcript Design

- **Fail-open hooks**: Hooks never import third-party packages, never spawn
  `gcloud`, and never perform network I/O. `PreToolUse` is wrapped in a
  top-level `try/except/finally` guard that always prints
  `{"decision": "allow"}` and exits `0`, even on malformed input or disk errors,
  so your coding session is never blocked. Hook `stdin` payloads are bounded at
  **4 MiB**; oversized hook payloads are skipped fail-open (printing
  `{"decision": "allow"}` for `PreToolUse` or `{}` for other hooks, exiting `0`,
  and recording a diagnostic line in `<state_dir>/errors.log` when a workspace
  path or `cwd` can be recovered and telemetry is enabled)
  rather than emitting a truncated hook row, while transcript tailing recovers
  steps from `transcript_full.jsonl` (stream-skipping individual lines over
  4 MiB).
- **Full parity via `transcript_full.jsonl`**: Hook payloads alone can omit
  large model outputs, thinking blocks, tool results, or non-zero command exit
  codes. Tailing `transcript_full.jsonl` from a saved byte offset recovers
  `PLANNER_RESPONSE` usage metadata—mapping disjoint transcript counts to
  `usage_metadata.prompt_token_count = input_tokens + cache_read_tokens`,
  `uncached_input_token_count = input_tokens`,
  `cached_content_token_count = cache_read_tokens`,
  `cache_creation_input_token_count = cache_write_tokens` (when present),
  `candidates_token_count = output_tokens`, and
  `total_token_count = input_tokens + cache_read_tokens + cache_write_tokens + output_tokens`—along
  with `model`, `content`, `thinking`, `tool_calls`, and tool/command
  `exit_code` (including generic tool steps and `"Command exited with code <N>."`
  diagnostics).
- **Idempotent `event_id` (best-effort + query-time dedup)**: Transcript-derived
  events compute deterministic `event_id` values used as BigQuery `insertId`.
  BigQuery `tabledata.insertAll` performs best-effort `insertId` deduplication
  within a short window; for strict analytics accuracy, deduplicate at query
  time with `QUALIFY ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC) = 1`
  (or `COUNT(DISTINCT event_id)`), and avoid running offline `import` on
  conversations already captured live.
- **Large-transcript prefix & retry cap (8 MiB)**: To keep hook latency bounded,
  full-prefix rewrite digests (`v2:`) and ephemeral in-memory consumed-step
  retry verification read at most **8 MiB** of the already-tailed transcript
  prefix. Above **8 MiB**, prefix checks fall back to sampled head/middle/tail
  windows (`v2s:`) and consumed-step retry matching returns empty, so a very
  large transcript can miss a same-length mid-prefix rewrite outside the sampled
  windows or fail to suppress a delayed retry.

## Prerequisites

1. **Python 3.9 or newer** (`python3 --version`). No `pip install` or virtual
   environment is required.
2. **A Google Cloud project with the BigQuery API enabled** and an existing
   target dataset (default name: `agent_analytics`).
3. **Google Cloud credentials**: `access_token_command` is empty by default,
   and the drainer then takes the first available source:
   1. `BQAA_ACCESS_TOKEN` (a ready-made access token);
   2. the Application Default Credentials file (`GOOGLE_APPLICATION_CREDENTIALS`,
      or the file written by `gcloud auth application-default login`); an
      `authorized_user` file is refreshed in-process, so `gcloud` does not
      need to be on `PATH`;
   3. `gcloud auth application-default print-access-token`;
   4. `gcloud auth print-access-token`.

   For service-account impersonation or another token source, set
   `access_token_command` (an argv list, run without a shell) in
   `~/.gemini/config/bqaa.json` or `BQAA_ACCESS_TOKEN_COMMAND` (a shell-style
   command string parsed via `shlex.split` without a shell; unquoted Windows
   drive/UNC path tokens preserve backslashes, and quoting restores plain POSIX
   `shlex.split` rules). An explicit
   command replaces steps 2-4; only `BQAA_ACCESS_TOKEN` still takes
   precedence. `bqaa_agy.py doctor` reports `credentials_detected` only when
   the source the drainer would use is actually available.

   **Migration note (`access_token_command` strict argv validation)**: Every
   element in `access_token_command` must be a JSON string (for example,
   `["helper", "--lifetime", "3600"]` rather than `["helper", "--lifetime",
   3600]`). A non-string element or a leading empty string (`""`) fails closed
   instead of silently falling back to ADC/`gcloud`, while empty middle
   arguments (`""`) are preserved and passed through to the subprocess.

### Least-Privilege BigQuery IAM

Grant the identity used by the drainer only the permissions required to write
events:

| Permission / Role | Scope | Why |
| --- | --- | --- |
| `bigquery.datasets.get` | Parent target dataset | Required for `tabledata.insertAll` streaming and `bqaa_agy.py doctor --live` (metadata-only; `doctor --live` requests `datasetView=METADATA`, so `bigquery.datasets.getIamPolicy` is not needed under fine-grained dataset ACLs) |
| `bigquery.tables.updateData`, `bigquery.tables.get` | Target dataset or `agent_events` table | Stream rows via `tabledata.insertAll` |
| `bigquery.tables.create` | Target dataset | Required only if `auto_create_table` is `true` (default) |

If your administrator pre-creates `agent_events` using
[`sql/agent_events_ddl.sql`](sql/agent_events_ddl.sql) and sets
`"auto_create_table": false`, writers need `bigquery.datasets.get` on the
parent dataset plus `bigquery.tables.updateData` and `bigquery.tables.get` on
the `agent_events` table (never `bigquery.tables.getData` if writers should not
read team prompts; see Recipe A in
[`examples/README.md`](examples/README.md)).

### Client Attribution Headers

BigQuery API requests carry `User-Agent` and `X-Goog-Api-Client` headers that
name the plugin and its version
(`bigquery-agent-analytics-antigravity/<version>`), so BigQuery's request and
audit logs can tell the plugin's traffic apart (for example
`protoPayload.requestMetadata.callerSuppliedUserAgent` in Cloud Audit Logs).
The value is the same for every user and destination: it holds no user,
session, project, dataset, table, or path. OAuth token requests never carry it.

## Installation

> Note: This plugin is for Antigravity and is **not** part of the Claude Code
> `.claude-plugin/marketplace.json` catalog.

### Option 1: Install from a local checkout via `agy` CLI

```bash
git clone https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins.git
cd BigQuery-Agent-Analytics-Plugins

# Validate manifest and root hooks.json
agy plugin validate ./plugins/antigravity --strict --json

# Install and enable the plugin
agy plugin install ./plugins/antigravity
agy plugin enable bigquery-agent-analytics-antigravity
```

### Option 2: Copy or symlink into `~/.gemini/config/plugins/`

```bash
mkdir -p ~/.gemini/config/plugins
ln -s "$(pwd)/plugins/antigravity" \
  ~/.gemini/config/plugins/bigquery-agent-analytics-antigravity
```

Then enable `bigquery-agent-analytics-antigravity` with `agy plugin enable
bigquery-agent-analytics-antigravity`.

> **Off by default**: Freshly installed, the plugin performs zero BigQuery
> writes until you enable tracing in configuration or with
> [`scripts/bqaa_agy.py`](scripts/bqaa_agy.py).

## Per-Project Configuration & Routing

Each Antigravity workspace can route to its own `agy_project` label, BigQuery
destination, privacy mode, and tags. Config resolution follows strict
precedence (highest priority first):

1. **Emergency kill switch**: `BQAA_TRACE_ENABLED` set to `false`, `0`, `no`, or
   `off` disables all logging immediately.
2. **Workspace-local config**: first existing file in
   `.agents/bqaa.json` > `_agents/bqaa.json` > `.bqaa.json` at the primary
   workspace root.
3. **Global `"projects"` map**: in `~/.gemini/config/bqaa.json` (or
   `BQAA_CONFIG_PATH`), matching normalized absolute workspace prefixes. The
   **longest matching prefix wins**, enforced with path-boundary checks so
   `/work/app` never matches `/work/app2`. Prefixes match both as written and
   after resolving symlinks. Keys that name the same directory (for example
   `~/proj` and `/home/me/proj`, or a symlink and its target) are equally
   specific, so the more restrictive rule wins (an explicit `enabled: false`,
   then a rule that leaves `enabled` out and stays disabled, then `dry_run`,
   then `metadata_only`) and an alias can never override an opt-out. A rule
   that leaves `enabled`, `dry_run`, or `privacy_mode` out is ranked by the
   value it inherits from environment variables, `"defaults"`, or the built-in
   defaults (`enabled: false`). With `BQAA_TRACE_ENABLED=true`, a rule that
   leaves `enabled` out ranks as enabled once it has a `gcp_project`: its own,
   an inherited one, or the one the workspace-local config sets when
   `allow_workspace_destination_override` (the rule's own valid value, else the
   top-level or `"defaults"` one) lets it. A rule that sets a blank
   `"gcp_project": ""` clears the inherited project, for routing as well as for
   this ranking, so only the workspace-local `gcp_project`, when the override
   lets it, can then supply one. The workspace-local `enabled`, `dry_run`, and
   `privacy_mode` tighten the rule that wins and take no part in the ranking
   (see [Known Limitations](#known-limitations)). Only the first workspace-local
   file present counts, and one that is refused or cannot be read supplies no
   project. A key whose `~user` cannot be expanded (an unknown account, or on
   Windows any account other than `USERNAME` or `USER`) matches nothing, and
   `bqaa_agy.py projects` lists it under `warnings`.
   Which of several keys for the same directory applies never depends on their
   order in the file, and `init` keeps that order when it saves.
   Project-scope `bqaa_agy.py enable` and `disable` update every key that names
   the workspace in place (`project_key`, then `aliases_updated`) and add the
   workspace path as a new key only when no such key exists. They also copy
   settings that only some of those keys carry into the others, so the key that
   applies never falls back to `"defaults"` for a routing field (`gcp_project`,
   `dataset`, `table`, `location`), `access_token_command`, or tag that another
   spelling sets. A key that leaves out `enabled`, `dry_run`, `privacy_mode`,
   `record_hostname`, or `allow_workspace_destination_override` inherits it
   instead, so for those only a fail-closed value (`false`, `true`,
   `"metadata_only"`, `false`, and `false`) is copied and a copy never loosens
   a key. `notices` names each copied setting and each setting the keys
   disagree on.
4. **Environment variables**: `BQAA_PROJECT_ID` (`GCP_PROJECT_ID`,
   `GOOGLE_CLOUD_PROJECT`), `BQAA_DATASET` (`BQ_DATASET`), `BQAA_TABLE`
   (`BQ_TABLE`), `BQAA_AGY_PROJECT`, `BQAA_PRIVACY_MODE`, `BQAA_DRY_RUN`,
   `BQAA_AUTO_CREATE_TABLE`, `BQAA_PARTITION_EXPIRATION_DAYS`, `BQAA_USER_ID`,
   `BQAA_ACCESS_TOKEN`, `BQAA_ACCESS_TOKEN_COMMAND`, `BQAA_SPOOL_DIR`.
5. **Global `"defaults"`** in `~/.gemini/config/bqaa.json`.
6. **Built-in defaults**: `enabled: false`, `dataset: "agent_analytics"`,
   `table: "agent_events"`, `location: "US"`, `privacy_mode: "full"`,
   `auto_create_table: true`, `access_token_command: []` (the built-in
   credential chain above).

### Example Global Config (`~/.gemini/config/bqaa.json`)

```json
{
  "allow_workspace_destination_override": false,
  "defaults": {
    "enabled": false,
    "gcp_project": "my-shared-observability-project",
    "dataset": "agent_analytics",
    "table": "agent_events",
    "location": "US",
    "privacy_mode": "full",
    "auto_create_table": true,
    "partition_expiration_days": 90,
    "tags": {
      "org": "platform"
    }
  },
  "projects": {
    "/Users/alice/work/payments-service": {
      "enabled": true,
      "agy_project": "payments-service",
      "privacy_mode": "metadata_only",
      "tags": {
        "tier": "prod"
      }
    },
    "/Users/alice/work/sandbox-app": {
      "enabled": true,
      "agy_project": "sandbox-app",
      "gcp_project": "my-sandbox-project",
      "privacy_mode": "full"
    }
  }
}
```

With `"partition_expiration_days": 90`, BigQuery automatically deletes each
daily partition of the events table, and the events in it, once the partition
is older than 90 days. The setting applies when the plugin creates the table
(during the `init` smoke check, or on the first upload when
`auto_create_table` is on); a table that already exists keeps its own
expiration.

### Example Workspace-Local Config (`.agents/bqaa.json`)

For a workspace already enabled via `~/.gemini/config/bqaa.json` (e.g.
`bqaa_agy.py enable --workspace <dir> --gcp-project ... --dataset ...`) or
`BQAA_TRACE_ENABLED=true`, a repository can provide tighten-only workspace
metadata (`agy_project`, `tags`, `privacy_mode: "metadata_only"`, `dry_run:
true`, or `"enabled": false` opt-out). Workspace-local files cannot turn
tracing ON by themselves:

```json
{
  "agy_project": "my-service",
  "privacy_mode": "metadata_only",
  "tags": {
    "repo": "my-service"
  }
}
```

### Workspace Security Boundary (Safe-by-Default, Tighten-Only)

Untrusted repositories can ship `.agents/bqaa.json`, `_agents/bqaa.json`, or
`.bqaa.json`, so workspace-local configs are **safe-by-default and
tighten-only**:

- **`allow_workspace_destination_override` defaults to `false`**: A
  workspace-local `gcp_project`, `dataset`, `table`, or `location` is ignored
  unless you explicitly set `"allow_workspace_destination_override": true` in
  `~/.gemini/config/bqaa.json`.
- **Tighten-only toggles**: Workspace-local configs may opt out (`"enabled":
  false`), tighten privacy (`"privacy_mode": "metadata_only"`), or force dry-run
  (`"dry_run": true`), plus set `agy_project`, `tags`, and `auto_create_table`.
  They **cannot** turn tracing ON when trusted config/env layers have it OFF,
  weaken `metadata_only` back to `full`, or disable `dry_run` once enabled.
- **Forbidden in workspace-local files**: `access_token_command`, `spool_dir`,
  `state_dir`, `user_id`, `record_hostname`, and `http_endpoint` are always
  ignored with a local warning.
- **Unreadable workspace-local files fail closed**: A workspace-local file that
  is present but refused or unreadable (for example a symlink, invalid JSON,
  merge conflict markers, or a UTF-8 byte order mark) turns tracing off for that
  workspace, and `bqaa_agy.py status` lists it under `warnings`. When the file
  belongs to a workspace the conversation already saved (for example the
  workspace of a child directory an event comes from), that event sends no rows.
  The steps it ran are sent by a later event (for example `Stop` in the parent
  workspace), so the conversation keeps the child workspaces its events ran in
  (up to 32), whose policies that later event checks again, and the restrictions
  of the configs that could be read (a child's `dry_run` or `metadata_only`),
  which still hold if that config changes before the later event. They hold
  until each transcript such events may have left steps in unread is read to its
  end: the one an event names, the one read last, and each the conversation left
  before reading it to its end (up to 16, and past 16 for the rest of the
  conversation). One it left at its end counts as read while it is still the
  same file and has not grown. The same holds while the user-global config
  cannot be read, as a project rule in it may opt the child out. The values an
  unreadable file fails closed to are never kept, so once the file is fixed the
  conversation follows it again instead of staying in `dry_run` and
  `metadata_only`.

  The turn itself keeps its limits until the next one starts, whatever the
  conversation is under by then: a turn left in `dry_run` stays in it, and one
  an unreadable config blocked goes out without its text, as `metadata_only`
  would send it, even when no config that could be read limited it. That covers
  the steps it writes late, those read again once its transcript is replaced,
  and what its later events carry. The next turn starts as one does after a held
  turn (see below), so it sends nothing the turn before left.
- **An unreadable user-global config fails closed too**: A user-global config
  that exists but is refused or cannot be read (anything but a regular file,
  larger than 1 MiB, unreadable, empty, not valid JSON, or not a JSON object),
  whose path runs through a symlink to nothing (for example into a dotfiles
  folder that is not mounted), or whose path's `~` cannot be expanded (for
  example with `HOME` unset), may hold an opt-out or limits for any workspace.
  Until it can be read, tracing is off for every workspace, in `dry_run` and
  `metadata_only`, even with `BQAA_TRACE_ENABLED=true`, and `import` refuses;
  `bqaa_agy.py status` lists the file under `warnings`. A missing file is no
  refusal. A turn that runs in the parent workspace meanwhile is never sent,
  unless the conversation, or a config that can be read, is in `dry_run` or
  `metadata_only`: then it goes out later under those limits.
- **Child workspaces checked again**: Under `metadata_only` the conversation
  keeps no path of a child workspace, only hashes of each directory from the
  parent workspace down to it (up to 32 levels), and an event in the parent
  workspace finds the child again by reading at most 4096 directory entries. A
  conversation saved before child workspaces were listed names only the last
  one, by the hash of its path; the steps run in it wait for an event that finds
  it by a search below the parent workspace within the same limits. An event
  that names no workspace, or whose working directory is outside the parent
  workspace, finds the child too if a project rule in the user-global config
  names the parent workspace. Without one it cannot check the child's config,
  which may have changed, so it sends nothing, and the steps wait for an event
  that finds the child. It sends again once a `Stop` has read every step left,
  or at once in a conversation with no transcript, unless an event ran in the
  child since that `Stop`, an event sent nothing since the child was last found,
  or the child's config could not be read when last checked. A child that can no
  longer be checked fails closed, and one more than 32 levels below the parent
  workspace does so at once. One that was removed is forgotten, but if its
  config could not be read when last checked, the steps left go out as metadata
  only and in `dry_run`. A child counts as removed only when it is missing below
  directories that are what they seem. One replaced by a link, or reached
  through one (even one above it that leads where it is not), below a directory
  that cannot be searched, or something that is no directory, such as a file put
  in its place, or not found within those limits (or by an event that
  names an unrelated workspace), sends them as metadata only and in `dry_run`,
  as does the last one a conversation saved before child workspaces were listed
  names by its path, once that path is a link or runs through one. So does a
  last one any conversation names by a `~` that cannot be expanded, also once
  `metadata_only` dropped that name, so a `HOME` lost for a while fails closed
  too. Saved without the hash of its path, that path runs through a link when
  one below the parent workspace leads it elsewhere, even back to the parent
  workspace, but not when one above the parent workspace does, and no config is
  read where it leads: the conversation counts as `metadata_only`. An event
  that the parent workspace's own config blocks keeps the children it found, to
  be checked again, with the limits it read of them and those of one it could
  not check. Past 32 children, the oldest is dropped and the steps left go out
  as metadata only and in `dry_run`. That `dry_run` holds, as for an event that
  sent nothing, until each transcript the steps may be left in is read to its
  end: the one the event names, the one read last, and each the conversation
  left before reading it to its end (up to 16, and past 16 for the rest of the
  conversation). The sweep that saves an idle conversation for later does the
  same, finding the parent workspace from a project rule or as a directory above
  another workspace it found, and a `dry_run` it sets holds the same way, also
  for a child kept by its path that is now a link or reached through one, even
  once the link is gone, while held steps or a config already keep the
  conversation in `dry_run` (an idle `SessionStart` lifts the latter once the
  config drops it), and when none of its transcript was read yet. A sweep before
  any of the transcript was read also keeps the conversation's `dry_run` and
  `metadata_only`, and the last child a conversation saved before child
  workspaces were listed names, as starting over would read the transcript from
  its start without them. It fails closed the same way for a last one named by a
  `~` that cannot be expanded, in any conversation. Without the parent workspace
  nothing about a child can be told, so the sweep keeps none of what it would
  fail closed to: the child stays listed, for a later event to check. In a
  conversation saved before child workspaces were listed, the same goes for the
  last one it ran in, kept by the hash of its path, and one that a search below
  the parent workspace does not find keeps the conversation in `dry_run` and
  `metadata_only`. Once child workspaces are listed, one no longer listed was
  forgotten, so the sweep does not look for it, even when the conversation last
  ran there. Once a `Stop` reads every step the conversation left, only the
  child workspace it is in stays listed.
- **Child workspaces that opt out**: When a conversation traced in a parent
  workspace runs steps in a child workspace that opts out, the child's events
  send nothing, and the steps they leave for a later event are sent as
  metadata only, never with their text, and in `dry_run` when a config those
  events read was in `dry_run`, even if the opt-out or `dry_run` is lifted
  before that event, and also when the parent workspace opted out as well.
- **Held turns**: An event sends nothing when a config it needs cannot be read,
  or its workspace cannot be found, and when its workspace opts out or nothing
  turns tracing on for it. In a conversation with no saved state, one that names
  a transcript then leaves a marker, whether or not anything turns tracing on by
  then, as a later event may name another workspace, or the opt-out may be
  lifted. So does an event of a traced conversation that saves none of the
  limits above (one that names no workspace while the user-global config cannot
  be read, or that opts out anywhere but in a child workspace), except a
  `SessionStart` or `Stop`, which only adds to a marker that is there. An event
  that names no workspace is off when only a project rule turns tracing on. It
  leaves no marker as long as the conversation's own workspace and every child
  it ran in are found, can be read and are still traced, none under a stricter
  `dry_run` or `metadata_only` than the conversation keeps already: the next
  event there sends its steps, still dry-run when they ran so. It leaves one
  otherwise, also when the conversation has state in more than one directory. An
  event a policy turns off that cannot open the conversation's state, for
  example as its lock is not free, leaves one as well.

  The marker lists the transcripts such events named (up to 16) and how large
  each was, with a hash of the request of the held turn until that is written
  there, and with a new random tag each time it is written. It is kept in the
  state directory the environment gives (`BQAA_STATE_DIR`, or the default one),
  whatever `state_dir` a config names, so it is found once that config reads
  again and from any workspace; only when that directory cannot be used is it
  kept in the conversation's own. The marker is changed and removed under a lock
  so that none marked meanwhile is lost; if the lock is not free after a short
  wait, a removal leaves the marker and a mark writes it anyway.

  Once the conversation is traced, nothing goes out until its next turn starts,
  and a transcript an event names until then is listed too. The workspaces such
  an event names, and the `dry_run` or `metadata_only` it finds there, are saved
  all the same, so a turn that starts in a child workspace still goes out under
  the limits of its parent. An opt-out it finds is not kept as `metadata_only`
  when every step the conversation left is one of a held turn. The start of the
  next turn skips what its transcript holds by then. The held turn may still
  write its last steps, or the rest of a line, after that, so everything before
  the new turn's own request is dropped as well, unless the transcript already
  ended with that request. A request written by the last time a held event named
  the transcript counts as the held turn's, even with the same text, and so does
  one whose line was only begun then. A turn that carries no request takes the
  next one written as its own, and waits for a later turn to start while the
  transcript ends in an unfinished line. Each transcript listed is from then on
  read only once a turn starts in it, and from where it ends then, whenever it
  would be read from its start (for example once its saved position is dropped
  or no longer matches it, or another file takes its place while it is read),
  and where the conversation left it before is forgotten. Until then an event
  that names it, as a late one of the held turn, sends nothing it holds and does
  not end the turn in progress. Only one that was empty when a turn started in
  it is read from its start, until the request of that turn is found, and no
  longer once that turn is held or blocked itself and the next one starts
  elsewhere. One that is not there yet, or cannot be found by the name an event
  gives, counts as empty unless a held event found something in it. While the
  held turn has not written its request there, a turn that starts there and
  whose request may be the same (the same text, or either is not known) is held
  too, as the steps of the two could not be told apart. When another file takes
  a listed transcript's place while it is read, what was read before still goes
  out. A transcript that is a link is never read, on Windows either.

  A conversation may have state in more than one directory, when a project rule
  names a `state_dir` for one of its workspaces. Only the state a turn starts in
  skips the held turn, so once the marker is removed a skip record
  (`skip-<digest>.json`, next to where the marker was) keeps what it listed. A
  state that has not skipped what the record lists sends nothing until a turn
  starts there, which skips it. An event blocked in a child workspace, or by the
  parent workspace's config, adds its transcript as well, as only the state it
  ran under holds its limits. The record also keeps the largest size each was
  seen with and the request a held turn has yet to write there, so a turn that
  may ask the same is held in every state. A marker or record that had to be
  kept in the conversation's own directory is added to the record in the usual
  one by the next event that names the workspace and finds that directory usable
  again. The record is written under the same lock as the marker and swept like
  it.

  The other events of that turn send while the marker keeps the tag that turn
  start read, for example when its lock was not free in time to remove it. A
  marker written again since, or one that can no longer be read, holds
  everything back again until the next turn starts, which skips again what its
  transcript holds by then, so the steps of the turn in between are not sent.
  With more than 16, or a marker that cannot be read, the conversation stays in
  `dry_run` and `metadata_only` for good. Once nothing else of its conversation
  is saved, the sweep, which a `Stop` that sends nothing for an opted-out
  workspace runs for markers as well, removes a marker not written for as long
  as a conversation saved for later is kept, under the same lock, and keeps one
  written meanwhile. The kill switch leaves no file, and neither does a
  conversation with no saved state where tracing was never set up: no config
  opts out, and the user-global config is missing or empty. Once that config
  holds anything, a turn in a workspace nothing turns tracing on for is held
  like one that opted out, as a later event may name a workspace that is traced.

### Known Limitations

The first is in how the hooks follow a conversation. The second is the open
part of item 3 in the
[earlier follow-up issue](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/issues/243).

- **Turns that ran under the kill switch can be uploaded later**: With
  `BQAA_TRACE_ENABLED=false` the hooks stop at once and leave no file, as they
  do in a conversation with no saved state where tracing was never set up (see
  **Held turns** above), so they do not remember which turns ran meanwhile. If
  the same conversation goes on once tracing is on, they read its transcript
  from where they stopped and also upload the prompts and replies of those
  turns. To keep those local, start a new conversation when you turn tracing
  back on, or opt the workspace out instead of using the kill switch: the turns
  an opt-out holds back are never sent.
- **A workspace-local `dry_run` does not count when project rules tie**: Of two
  equally specific rules that are both enabled, one that sets `dry_run` and
  records full text wins over one that sets only `metadata_only`, even when the
  workspace-local `"dry_run": true` puts both in dry-run. Nothing is uploaded,
  but the local dry-run spool then holds the text. To keep it out, set
  `"privacy_mode": "metadata_only"` in both rules or in the workspace-local
  config.
- **`enable --local` hides another workspace-local file**: It always writes
  `.agents/bqaa.json`, which is read before `_agents/bqaa.json` and
  `.bqaa.json`. The settings of those files then no longer apply, an opt-out,
  `dry_run`, or `metadata_only` included. To keep them, edit such a file by hand
  instead, or repeat its limits with `--dry-run` and
  `--privacy-mode metadata_only`.
- **`--local` writes the whole file anew**: `enable --local` and `disable
  --local` keep the settings of the file they edit but not its layout, its
  permissions (the new file gets `0644` less the umask), its access control
  list, or digits that a float cannot hold. Edit by hand a file that only you
  may read.
- **Labels are not checked for credentials**: `agy_project` and `tags` go into
  every row, also under `metadata_only`. The punctuation in a label is replaced
  before redaction, which may then not recognize a credential in it. Keep
  secrets out of labels and tags, and out of the name of the workspace folder,
  which is the label when none is set.

## Privacy, Secret Redaction, and `privacy_mode`

All payloads pass through [`scripts/sanitize.py`](scripts/sanitize.py) before
being written to spool or BigQuery:

- **Key scrubbing**: Values under sensitive keys (`api_key`, `apikey`,
  `access_token`, `refresh_token`, `id_token`, `client_secret`, `secret`,
  `password`, `passwd`, `token`, `authorization`, `cookie`, `private_key`,
  `credential`, `auth`, and `temp:*` keys) are replaced with `"[REDACTED]"`.
- **Linear-time `O(n)` text redaction**: Single-pass regex scanning scrubs PEM
  and PGP private key blocks, Google OAuth (`ya29.`) and API (`AIza...`) keys,
  provider tokens (`sk-ant-...`, `AKIA...`, `ghp_...`, `glpat-...`, `xoxb-...`),
  JWTs, `Bearer`/`Basic` headers, URL credentials (`https://user:pass@host`),
  CLI secret flags (`--api-key`, `--token`, `--password`), and `temp:` URI tails.
- **Sensitive HTTP headers**: `Authorization`, `Proxy-Authorization`,
  `X-Api-Key`, `X-Auth-Token`, and `X-Goog-Api-Key` values are redacted up to
  the end of the line (or the closing quote of an enclosing string), so
  multi-part values such as Digest, OAuth 1.0, or AWS SigV4 parameters never
  leak. Every `Cookie` / `Set-Cookie` pair value is redacted (including
  comma-folded `Set-Cookie` entries); cookie names, ordinary `Set-Cookie`
  attributes (`Path`, `Domain`, `Expires`, `Max-Age`, `SameSite`, `Priority`,
  `Version`, `Secure`, `HttpOnly`, `Partitioned`), and tightly bounded
  canonical `Cookie` attributes (`Path=/`, `Max-Age` `0..86400`, safe
  `Domain`, `Expires`, `SameSite`, `Priority`, and flag attributes) stay
  readable while unbounded request `Cookie` values (including `Version`)
  redact. On wrapped cookie lines, a pair led by a comma or with a space
  after `=` (`, session=abc`, `; session= abc`) stays in the redacted cookie
  value. An attribute or flag line that ends in `;` or `,` ends the cookie
  value only when the readable lines around it hold nothing but safe
  attributes or status fields. The pair rule does not apply when a later line
  of the same wrapped block (in diagnostics, any later line) holds another
  sensitive header or a secret label such as `token=` at its end or right
  before a quote, or, in diagnostics, when a sensitive header comes before the
  cookie. A `Max-Age` with non-ASCII digits is not trusted: after the first
  sensitive header, the rest of each header block with a cookie is masked,
  except header names and status fields.
- **Redact before truncate**: Redaction runs before field truncation and row
  byte capping (`512 KiB` default), ensuring secrets straddling a size limit
  never leak a prefix.
- **BigQuery API errors**: REST error bodies are redacted with the same rules
  before they are logged or raised; if redaction fails on a body, the message
  becomes `HTTP <status>: [REDACTED]`.
- **`privacy_mode = "metadata_only"`**: Strips prompts, model responses,
  reasoning traces, tool arguments, tool results, arbitrary error text
  (`content.error`, `content.message`, `content.reason`, and free-text
  `error_message`—replaced with bounded diagnostic codes such as
  `error_code=<N>`, `exit_code=<N>`, or `[REDACTED: N bytes]`), and all
  POSIX/Windows absolute paths while keeping event types, timestamps, latency,
  token counts, model name, tool name, byte lengths, `status`, `exit_code`,
  `error_code`, `agy_project`, and `tags`.
- **Local hook state & spool directory safety**: the per-conversation state
  file under `state_dir` keeps the agent's latest reply only for the `Stop`-time
  `AGENT_RESPONSE` fallback: redacted and capped like row content, or just its
  byte count under `metadata_only`. Prompts are kept only as short hashes for
  deduplication. Spool and per-UID temp base directories are created `0700`;
  user-owned legacy `0755`/`0775` directories are automatically self-healed to
  `0700`, while symlinks, foreign-owned directories, and world-writable
  (`0777`) spool or base directories are refused with a `chmod 700` recovery
  hint.

## Operator CLI (`scripts/bqaa_agy.py`)

Use [`scripts/bqaa_agy.py`](scripts/bqaa_agy.py) (or the optional setup skill
in [`skills/bqaa-setup/SKILL.md`](skills/bqaa-setup/SKILL.md)) to manage
configuration, inspect spool health, and backfill transcripts:

```bash
# Guided onboarding wizard (interactive prompts, or non-interactive with retention + smoke check)
python3 -B plugins/antigravity/scripts/bqaa_agy.py init --workspace /path/to/workspace
python3 -B plugins/antigravity/scripts/bqaa_agy.py init \
  --workspace /path/to/workspace --project my-gcp-project --dataset agent_analytics \
  --partition-expiration-days 90 --non-interactive --json

# Enable tracing for a workspace or globally in ~/.gemini/config/bqaa.json
python3 -B plugins/antigravity/scripts/bqaa_agy.py enable \
  --workspace /path/to/workspace --gcp-project my-gcp-project --dataset agent_analytics
python3 -B plugins/antigravity/scripts/bqaa_agy.py enable \
  --global --gcp-project my-gcp-project --dataset agent_analytics

# Write tighten-only workspace metadata in .agents/bqaa.json (requires global enablement)
python3 -B plugins/antigravity/scripts/bqaa_agy.py enable \
  --local --workspace /path/to/workspace --agy-project my-service --privacy-mode metadata_only --tag repo=my-service

# Show resolved per-project routing rules
python3 -B plugins/antigravity/scripts/bqaa_agy.py projects --json

# Inspect spool backlog, dead-letter count, and last drain outcome
python3 -B plugins/antigravity/scripts/bqaa_agy.py status --json
python3 -B plugins/antigravity/scripts/bqaa_agy.py --json status

# Validate manifest, hooks, directory permissions, config, and credentials
python3 -B plugins/antigravity/scripts/bqaa_agy.py doctor --json

# Create or refresh the 5 canonical analytics views in BigQuery (dependency order)
python3 -B plugins/antigravity/scripts/bqaa_agy.py init-views --dry-run
python3 -B plugins/antigravity/scripts/bqaa_agy.py init-views
python3 -B plugins/antigravity/scripts/bqaa_agy.py init-views --views-dataset agent_analytics_reporting

# Flush pending spool rows or replay dead-letter rows synchronously
python3 -B plugins/antigravity/scripts/bqaa_agy.py flush
python3 -B plugins/antigravity/scripts/bqaa_agy.py backfill

# Wait (up to 60 s in total) for a background drainer that holds a spool lock, then drain the rest
python3 -B plugins/antigravity/scripts/bqaa_agy.py flush --wait --timeout 60

# Import historical transcript_full.jsonl files (dry-run or flush to BigQuery)
python3 -B plugins/antigravity/scripts/bqaa_agy.py import /path/to/transcript_full.jsonl --dry-run
python3 -B plugins/antigravity/scripts/bqaa_agy.py import ~/.gemini/antigravity/brain --flush

# Preview the latest local session's rows (read-only: no writes, no network)
python3 -B plugins/antigravity/scripts/bqaa_agy.py inspect --privacy-mode metadata_only
python3 -B plugins/antigravity/scripts/bqaa_agy.py tail --interval 2

# Disable tracing cleanly
python3 -B plugins/antigravity/scripts/bqaa_agy.py disable --global
```

Shared flags (`--json`, `--config`, `--workspace`) work both before and after
the subcommand. A leading `~/` in `--workspace` expands against `HOME`, then
`USERPROFILE`, the same way as in project keys. A `~user` in `--workspace`,
`--config`, or `BQAA_CONFIG_PATH` that cannot be expanded (an unknown account,
or on Windows any account other than `USERNAME` or `USER`) is an error and the
command exits `1`.
In any path setting, a leading `./~` (`.\~` on Windows), as in `./~build`,
is never expanded: it names `~build` in the current directory.

`bqaa_agy.py enable` and `disable` without `--local` rewrite the global config
file. A missing file starts a new config, and so does one that cannot be read
(the [security boundary](#workspace-security-boundary-safe-by-default-tighten-only)
section lists the reasons), so what it held is lost. To keep it, look at the
`warnings` of `bqaa_agy.py status --json` first and fix the file they name. The
new file replaces a symlink at that path; the file it pointed to stays as it was.
A `"defaults"` (with `--global`) or `"projects"` value that is not a JSON object
is replaced too: the hooks ignore it.

`enable --local` writes `.agents/bqaa.json`, and `disable --local` the
workspace-local config the resolver reads: the first of `.agents/bqaa.json`,
`_agents/bqaa.json`, and `.bqaa.json` that exists, else a new
`.agents/bqaa.json` (see [Known Limitations](#known-limitations)). They refuse a
file that is a symlink, cannot be read, or is not a JSON object, and text that
UTF-8 cannot encode (a lone surrogate such as `"\ud800"`), before they write
anything. With `--json`, the `entry` that `enable --local` prints holds all
settings of the file, with secrets redacted.

Config files larger than 1 MiB are not read. A change that takes a file over that
size is saved all the same, and a note says so. Files are saved indented, and the
global one with non-ASCII text as `\u` escapes, so a compact file can grow past
the limit with any change. A workspace-local config that large turns tracing off
for its workspace. A global one turns it off for every workspace, as any global
config that cannot be read does, even with `BQAA_TRACE_ENABLED=true`. Remove
entries you no longer need to make the file smaller.

When `disable` cannot save the global config, or cannot read or save a
workspace-local one, it exits `1` and says how to stop tracing meanwhile: set
`BQAA_TRACE_ENABLED=false`, or, for one workspace, use the other file
(`disable --local` when the global config fails, `disable` without `--local`
when the workspace-local one does). A command that an error suggests is on a
line of its own, shown whole with its exact spacing however long. It has a
`--config` whenever `--config` was given, so that it changes the same config. A
path may be private, so the placeholders `<workspace>` and `<config>` stand for
the files; only a message that names the workspace anyway (a missing destination
in `import`, and the notes of `enable --local`) has its path in the command.
When that path holds a secret, a character that is not shown or that a copy may
lose (a control, zero-width, bidi, or joining character, as in some emoji), or
on Windows a `%`, `$`, backquote, or curly quote, the message says what to do
instead of giving a command. The path is quoted for the shell: with POSIX
quoting, or on Windows with double quotes if it holds whitespace or a `cmd.exe`
special character such as `&` or `^`.

Messages are redacted both with and without control characters and characters
that show as nothing, so none can split a secret or hide where it starts, and
are shown without them. What `enable` and `disable` print, notices included, the
warnings `projects` prints, and the config warnings can name the workspace or a
config key, so they are redacted as errors are; JSON fields that hold a path,
such as `workspace` and `config_file`, keep it as given. When `import` or `init-views` stops on a failed check, the
error is followed by the config warnings (in `warnings` with `--json`), which
often say why, for example a workspace-local `gcp_project` that was ignored.
They name an ignored key only when it is a setting of this plugin, and a config
file only when it is called `bqaa.json`; `status` names every ignored key.

Notes on `bqaa_agy.py init`:

- `init` saves the config before it runs the live doctor and the smoke event,
  so a failed check leaves the new settings in place. Fix the cause (for
  example credentials, IAM, or a missing dataset) and re-run the same `init`
  command, which updates the same entry; check again with `doctor --live`; or
  turn tracing off with `disable`.
- Each value comes from its flag, then (interactive runs) the answer to its
  prompt, then the value already saved for that scope, then a built-in
  default. Prompts offer only saved values and built-in defaults: never
  environment overrides such as `GOOGLE_CLOUD_PROJECT` or `BQAA_PRIVACY_MODE`
  (an interactive run lists the ones that are set in a note), and never
  values from a workspace-local config. Environment overrides are never
  saved, so pass `--project` (or type the project) when none is saved yet.
  `privacy_mode` is written only when `--privacy-mode` is passed or a value is
  typed.
- `init` never drops a saved `dry_run: true` silently. `init --global` keeps
  it in `defaults`. A workspace `init` clears it from the workspace's own
  entry so the workspace can send rows, and a new entry does not copy it from
  a parent rule; an explicit `false` is never removed. A warning names the
  rule each time `dry_run: true` is kept, cleared, or not copied, when an
  unrecognized `dry_run` value is kept or copied, and when `dry_run` stays on
  through `defaults`, `BQAA_DRY_RUN`, or a workspace-local config. Warnings
  appear in text and `--json` output, including `--dry-run` previews.
- A saved `agy_project` label is kept as written, even one such as
  `Payments Service` that a new `--agy-project` value could not use; the
  hooks record its cleaned form (`Payments-Service`), which `init` reports. A
  blank label, one with no usable characters, or the generic `antigravity`
  falls back to the workspace folder name.
- `HOME` and the directories above it may be symlinks (for example a home
  directory on another volume), but `init` refuses to write through a
  symlinked `~/.gemini`, `~/.gemini/config`, or `bqaa.json`.
- Before any write or BigQuery call, `init` resolves the config the hooks will
  use, environment included, and fails closed if it is invalid: for example
  `BQAA_PARTITION_EXPIRATION_DAYS=30d`, or (with `--global`) a `BQAA_DATASET`
  with an invalid name that would override the saved dataset.
- An existing entry for the workspace, including one keyed by another spelling
  of the same path such as `~/work/my-service`, is updated in place. A new
  entry under a broader parent rule starts as a copy of that rule, so settings
  such as `access_token_command` and `auto_create_table` keep applying; `init`
  names the copied keys in a warning, including `privacy_mode` when none was
  passed or typed. Invalid `privacy_mode` and `partition_expiration_days`
  values are not copied. An entry that another rule would shadow is refused;
  edit or remove that rule in the config file, since global `defaults` cannot
  override a project rule.
- `--json` output reports only the public fields of the saved entry; credential
  commands and other private settings are never echoed.

Queued rows keep the retention (`partition_expiration_days`) recorded with
them. Rows queued before retention was recorded inherit the drainer's
retention only when they target the drainer's own project, dataset, and table.
The background drainer resolves config without a workspace, so `projects`
rules do not apply to it; the hooks therefore start it with the session's
effective destination, `auto_create_table`, and retention. When you run
`scripts/drainer.py --config <file>` by hand, pass `--partition-expiration-days`
(or set `BQAA_PROJECT_ID`, `BQAA_DATASET`, `BQAA_TABLE`, and
`BQAA_PARTITION_EXPIRATION_DAYS`) to apply a workspace's settings.

For `bqaa_agy.py drain`, exit code `0` indicates the drainer completed a pass
(including `partial`, `retry`, and `rejected` outcomes where retryable batches
remain queued for backoff and permanently rejected rows were moved to
`dead-letter/`), while exit code `1` indicates an operational, timeout, or lock
failure (`error`, `timeout`, `locked`). In `--json` output, `"ok": true` is
reported only when the pass finished cleanly with no retries or dead-letters
(`ok`, `idle`, or `dry_run`), so scripts requiring zero-retry / zero-dead-letter
guarantees should check `ok` or `outcome`.

`bqaa_agy.py flush` waits at most 2 s (or `--timeout`, if shorter) for a
destination's `.drainer.lock`. If a background drainer holds it longer, that
destination reports `outcome: "locked"` and `flush` exits `1`. Pass `--wait` to
wait for the running drainer instead; `--timeout` (default `30`) then becomes
one budget shared by every lock wait and drain, across all destinations with
`--all`:

- Once a lock frees, `flush` drains whatever the other drainer left. If that
  drainer already sent everything, the destination reports `idle` and `flush`
  exits `0`.
- A lock still held at the deadline reports `outcome: "locked"` with
  `last_error: "lock_wait_timeout"`. A destination reached after the budget is
  spent is counted but not locked or drained, and reports `outcome: "timeout"`
  with `last_error: "drain_timeout"` when rows remain. Both cases exit `1`.
- In `--json` output each destination adds `lock_wait_s` and
  `lock_wait_timed_out`, and a top-level `wait` object summarizes them
  (`timeout_s`, `lock_wait_s`, `locked_destinations`).
- A negative, infinite, or NaN `--timeout` is rejected. Locks are polled every
  50 ms, and an insert already in flight can finish shortly after the deadline.
  Where `fcntl.flock` is unavailable (for example, on Windows) there is no lock
  to wait for, so `--wait` never blocks on one.

`bqaa_agy.py import` writes rows only for a workspace whose tracing is on, as
the hooks do. For a workspace that was never enabled or opted out, one whose
workspace-local config is refused or cannot be read, any workspace while the
user-global config cannot be read (even with `BQAA_TRACE_ENABLED=true`), or
under the `BQAA_TRACE_ENABLED` kill switch, it exits `1`, names the reason, and
enqueues nothing, before it reads any transcript or checks the destination. The
message says how to turn tracing on without dropping a limit: when only the
workspace-local config opts out, it says to remove that opt-out by hand, and when
the rule of a parent folder applies, to repeat the limits of that rule in the new
one, as a project rule replaces the one of a parent folder. `--dry-run` still
previews the rows, writing nothing, with a note that they would not be enqueued.
When the config turns on `dry_run` (for example `BQAA_DRY_RUN=true` or a
workspace-local `"dry_run": true`), the rows go to the local dry-run spool and
are never uploaded: the output reports `dry_run: true` and says so, `--flush` is
skipped with a note, and no BigQuery destination is needed. Like `status`,
`import` and `init-views` also print the warnings found while loading the config
(`warnings` in `--json` output).

`bqaa_agy.py status` also reports `outbox` counts (`pending_files` and
`quarantined_files`). Outbox files whose stored `spool_dir` permanently fails
validation are moved to `quarantined-outbox-<id>.json` (or
`quarantined-outbox-<id>.inflight.json` for in-flight batches, with an optional
collision-avoidance `-<hex>` suffix before `.json`/`.inflight.json`) inside the
state directory so subsequent drains continue cleanly; after inspecting or
fixing the file, restore it for replay with
`mv quarantined-outbox-<id>.json outbox-<id>.json` (or
`mv quarantined-outbox-<id>.inflight.json outbox-<id>.json`, dropping any
collision `-<hex>` suffix so the restored name matches
`outbox-<digest>-<batch_id>.json`) and run `bqaa_agy.py flush` (or
`bqaa_agy.py flush --all` when restoring outboxes whose destination differs
from the current workspace).

`bqaa_agy.py inspect` and `bqaa_agy.py tail` only read: they write no files,
state, or locks and make no network calls. They pick the most recently active
local session across the dry-run spool, the hook state, and pending spool rows,
then show its dry-run rows (unless the session has gone live since: it has newer
pending rows, or the hook saved a live turn after the last dry-run row), else
the rows rebuilt from its `transcript_full.jsonl` (found through the hook
state), else its pending rows. Once a session has gone live, its older dry-run
rows stay hidden even when no live rows are left to show; a warning then says so
(`--source dry-run` still shows them). Rows rebuilt for a live session come with
a warning that their trace, span, and invocation ids can differ from the rows
the plugin sends to BigQuery. Choose with `--source dry-run|spool|state`,
`--session <id>`, or `--transcript <file>` (a transcript or one spool envelope
`.json`). Each event shows its `event_type`, `trace_id`, token and cache counts,
tool, exit code, latency, and a preview of its payload. The preview masks the
values of credential-like keys (such as `password` or `api_key`) in the row's
JSON `content`; the preview and the error message then get the plugin's
diagnostic redaction, which covers headers such as `Authorization`, `Cookie`,
and `X-Api-Key`, bearer tokens, credentials in URLs, assignments and flags such
as `password=` or `--api-key`, PEM private keys, and well-known token formats.
Other text is shown as written, such as `password: value`, a JSON object quoted
inside a string, or an unrecognized `key=` URL parameter, so a preview can still
contain a secret.
Pass `--privacy-mode metadata_only` to see what `metadata_only` keeps before you
enable live inserts; rows already stored as `metadata_only` stay filtered under
`--privacy-mode full`. Like `status`, both commands also print the warnings
found while loading the config.

`tail` prints the last `--limit` events (default `10`), then polls every
`--interval` seconds until Ctrl-C (exit code `130`), `--count` new events, or
`--max-wait` seconds; `--once` prints them and exits. Rows that existed when
`tail` started are backlog and are never reported as new events, even if they
only show up later; rows added later, including those of a session that starts
or resumes while `tail` runs, are new events. Before reading more of a
transcript, `tail` checks that the file still starts with the bytes it already
read (all of them up to 8 MiB, sampled windows beyond that). A transcript that
was rotated, truncated, or rewritten in place is read again from its start, and
all its rows are new events, even those whose ids repeat earlier ones; this
also holds while `tail` follows another session, and for a transcript that
changed after `tail` started but before `tail` first read it (checked by its
size and sampled windows). Each step of a growing transcript is converted to
rows once; after a step fails to convert, every poll converts all the steps
again. A file passed with `--transcript` that holds no step yet (maybe a spool
envelope that is still being written) is waited for before its session is
chosen. When a spool envelope passed with `--transcript` is incomplete because
it is being rewritten, `tail` keeps showing its last complete copy, with a
warning, and reads the file again once it changes. With `--json`, `inspect`
prints one object and `tail` prints one object per line, ending with a `summary`
line; paths in `source.paths` keep their spacing.

All output, `--json` included, drops escape sequences, DEL, C0 and C1 control
characters (tabs and line breaks, U+2028 and U+2029 included, become spaces),
and these format characters: U+00AD, U+061C, U+180E, U+200B to U+200F, U+202A
to U+202E, U+2060 to U+206F, U+FEFF, U+FFF9 to U+FFFB, U+1D173 to U+1D17A, and
U+E0000 to U+E007F (zero-width, bidi, and tag characters among them), and
replaces surrogates with U+FFFD. Other characters, including blank-looking ones
such as U+3164 or variation selectors, are printed as they are. Both commands
refuse a symlink or junction among the parent directories of a transcript or of
the spool and state directories, except the home or temp directory, a parent of
one (such as `/var` on macOS), or, on POSIX when not running as root, a link
owned by root. The spool and state directories, and every directory between
them and the home or temp directory that holds them, must be real directories
owned by you. On Windows, the local app data folder and each `Temp` folder that
the default spool and state directories may fall back to also count as temp
directories.

## BigQuery Schema and Sample Queries

- **Table DDL**: [`sql/agent_events_ddl.sql`](sql/agent_events_ddl.sql) defines
  the 17-column `agent_events` v2 table partitioned by `DATE(timestamp)` and
  clustered by `event_type, agent, user_id`.
- **Project attribution**:
  - `agent` holds the resolved `agy_project` (defaulting to the sanitized
    workspace directory name, or `"antigravity"`).
  - `attributes.writer` records `{"plugin":
    "bigquery-agent-analytics-antigravity", "version": "0.1.0", "mode":
    "hook+transcript"}`.
  - `attributes.tags` holds merged global and workspace-local tags.
- **Sample SQL**: [`sql/sample_queries.sql`](sql/sample_queries.sql) provides
  ready-to-run queries for per-project token usage, tool failure rates, command
  exit codes, latency percentiles, and trace reconstruction.
- **Canonical `TOOL_COMPLETED` & `transcript_pending` deduplication**: When
  `PostToolUse` fires before `transcript_full.jsonl` flushes (for example, on
  backgrounded commands or large output backlogs), the hook emits a provisional
  `TOOL_COMPLETED` row with `attributes.transcript_pending = true` and a
  distinct `event_id`. Once the transcript step flushes, a subsequent hook or
  `import` emits the authoritative `TOOL_COMPLETED` row (without
  `transcript_pending`, carrying the final `exit_code` and `ERROR` status).
  In analytics queries, deduplicate first by `event_id`, and for
  `TOOL_COMPLETED` rows with a non-null `JSON_VALUE(attributes, '$.step_index')`
  collapse per `(session_id, step_index)` preferring rows where
  `COALESCE(JSON_VALUE(attributes, '$.transcript_pending'), 'false') != 'true'`
  (matching [`sql/sample_queries.sql`](sql/sample_queries.sql)).

Example deduplicated `TOOL_COMPLETED` query scoped by `agy_project`:

```sql
WITH deduped_by_event_id AS (
  SELECT *
  FROM `my-gcp-project.agent_analytics.agent_events`
  WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 24 HOUR)
    AND event_type = 'TOOL_COMPLETED'
    AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
  QUALIFY event_id IS NULL OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC) = 1
),
canonical_tool_completions AS (
  SELECT *
  FROM deduped_by_event_id
  QUALIFY JSON_VALUE(attributes, '$.step_index') IS NULL
    OR ROW_NUMBER() OVER (
      PARTITION BY session_id, JSON_VALUE(attributes, '$.step_index')
      ORDER BY
        IF(COALESCE(JSON_VALUE(attributes, '$.transcript_pending'), 'false') != 'true', 0, 1) ASC,
        timestamp DESC
    ) = 1
)
SELECT
  agent AS agy_project,
  status,
  COUNT(*) AS tool_calls
FROM canonical_tool_completions
GROUP BY agy_project, status
ORDER BY agy_project, tool_calls DESC;
```

## Testing

See [`TESTING.md`](TESTING.md) for offline unit test commands, manifest/hook
validation, loopback HTTP tests, SQL dry-run validation
([`scripts/sql_dry_run.py`](scripts/sql_dry_run.py) and the manual
[`.github/workflows/antigravity-sql-dry-run.yml`](../../.github/workflows/antigravity-sql-dry-run.yml)
workflow), and live BigQuery verification steps. Targeted regression tests for
transcript exit-code/queue handling, spool directory hardening, drainer
wakeup/Windows spawn, and CI schema validation live in
[`tests/test_wave1b_fixes.py`](tests/test_wave1b_fixes.py).

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Zero rows in BigQuery | Plugin is off by default (`enabled: false`), `BQAA_TRACE_ENABLED=false`, or a config file that cannot be read (a global one keeps tracing off even with `BQAA_TRACE_ENABLED=true`) | Run `bqaa_agy.py status --json` to inspect `enabled`, `source_chain`, and `warnings`, and fix a config file the warnings name; enable in global config with `bqaa_agy.py enable --workspace <dir> --gcp-project ... --dataset ...` (or `BQAA_TRACE_ENABLED=true`). Workspace `.agents/bqaa.json` is tighten-only and cannot turn tracing ON alone. |
| `credentials_detected` fails in `doctor`, or auth errors in `status` | No usable credential source, an expired token, or an `access_token_command` whose executable cannot be found | Run `gcloud auth application-default login`, set `BQAA_ACCESS_TOKEN`, or fix `access_token_command` (an explicit command replaces the built-in chain, so remove it to fall back to ADC/`gcloud`). |
| Rows moved to `dead-letter/` on `403` | Caller lacks `bigquery.tables.updateData` (permanent permission error) | Grant dataset/table write IAM, then run `bqaa_agy.py backfill`. Rate-limit `403`s (`rateLimitExceeded`/`quotaExceeded`) retry automatically without dead-lettering. |
| `404` dataset not found | BigQuery dataset does not exist yet | Create the dataset (`bq mk --dataset ...`) and run `bqaa_agy.py backfill`. Missing `agent_events` tables inside an existing dataset are auto-created by default. |
| `import` exits `1` with `import refused` | Tracing is off for the workspace: never enabled, opted out (in the global config or with a workspace-local `"enabled": false`), a workspace-local config that cannot be read, a global config that cannot be read (even with `BQAA_TRACE_ENABLED=true`), or `BQAA_TRACE_ENABLED=false` | Run `bqaa_agy.py status --json` to inspect `enabled`, `source_chain`, and `warnings`; enable the workspace or fix the file named in the warnings (or set `HOME` when the global config path's `~` cannot be expanded), or pass `--dry-run` to preview the rows. |
| `enable` or `disable` notes that the file `is now over the 1048576-byte limit` | The change was saved, but a config file larger than 1 MiB is not read: the global one turns tracing off for every workspace, even with `BQAA_TRACE_ENABLED=true`, and a workspace-local one for its workspace | Remove project rules, tags, or other entries you no longer need from the file. |
| Need immediate disable / rollback | Emergency pause or uninstall | Export `BQAA_TRACE_ENABLED=false`, run `bqaa_agy.py disable --global`, or run `agy plugin disable bigquery-agent-analytics-antigravity`. |
