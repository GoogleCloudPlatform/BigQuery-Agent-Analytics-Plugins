# Testing the Antigravity BigQuery Agent Analytics Plugin

This guide covers offline verification (no Google Cloud credentials required)
and live BigQuery end-to-end testing for `plugins/antigravity/`.

## 1. Offline Unit and Guardrail Tests

All unit tests use Python's built-in `unittest` module and local loopback HTTP
servers, with zero external dependencies and zero network calls. Run from the
repository root with `-B` so Python does not write `__pycache__` directories:

```bash
python3 -B -m unittest discover -s plugins/antigravity/tests -p 'test_*.py' -v
```

What each test module verifies:

| Test File | Coverage |
| --- | --- |
| [`tests/test_config.py`](tests/test_config.py) | Off-by-default resolution, `BQAA_TRACE_ENABLED=false` kill switch, workspace-local precedence (`.agents/bqaa.json` > `_agents/bqaa.json` > `.bqaa.json`), longest-prefix matching with path-boundary safety, tag merging, untrusted workspace security boundaries, and the empty `access_token_command` default. |
| [`tests/test_sanitize.py`](tests/test_sanitize.py) | Sensitive key scrubbing, PEM/OAuth/API/JWT/Bearer/URL secret redaction, every `Cookie`/`Set-Cookie` pair and multi-part `Authorization` values, `temp:` URI tails, redact-before-truncate boundaries, 5 KB vs 20 KB linear-time `O(n)` scaling, `metadata_only` mode, and `max_row_bytes` enforcement. |
| [`tests/test_hooks_and_transcript.py`](tests/test_hooks_and_transcript.py) | `plugin.json` and root `hooks.json` structure, `PreToolUse` fail-open `{"decision": "allow"}` across malformed/empty/faulted runs, 6-hook lifecycle, scrubbed hook parity via `transcript_full.jsonl` (including `exit_code` recovery), symlink rejection, deterministic `event_id`, one trace per turn (including turn 1 when `SessionStart` tails the prompt), and no raw reply text in the state file (none at all under `metadata_only`). |
| [`tests/test_bigquery_and_spool.py`](tests/test_bigquery_and_spool.py) | Loopback BigQuery REST v2 `tabledata.insertAll`, `404` table auto-create (`tables.insert` + `409` idempotency), `404` missing dataset dead-lettering, `403` `rateLimitExceeded` retry vs `accessDenied` dead-letter, `401` token refresh, the built-in credential chain (ADC refresh without `gcloud`), slow-drip HTTP wall-clock deadline enforcement, `0700` spool permissions, and `flock` single-drainer locking. |
| [`tests/test_cli_and_e2e.py`](tests/test_cli_and_e2e.py) | `bqaa_agy.py` subcommands (`enable`, `disable`, `projects`, `status`, `doctor`, `flush`, `backfill`, `import`, `drain`), parent/subparser `--json` flag parity, `--dry-run` safety, `doctor` credential detection, redacted `access_token_command` in `projects`/`status`, and zero `__pycache__` creation. |
| [`tests/test_wave1b_fixes.py`](tests/test_wave1b_fixes.py) | Targeted regression tests for planner tool FIFO clearing and command `exit_code` gating, structural `<USER_REQUEST>` extraction, per-UID `0700` spool/base directory hardening, Windows detached drainer spawn and idle-exit wake-up race handling, and CI manifest/hooks schema validation. |

## 2. Repository Hygiene Checks

Run the repository-wide hygiene suite from the repository root to verify JSON
validity, relative Markdown links and heading anchors, Apache-2.0 license
headers, and absence of working notes:

```bash
python3 scripts/check_repo_hygiene.py
python3 scripts/check_repo_hygiene.test.py
```

## 3. Manifest, Hooks, and Fail-Open Smoke Checks

If you have the Antigravity CLI (`agy`) installed, run strict manifest and
hook validation:

```bash
agy plugin validate ./plugins/antigravity --strict --json
```

Verify directly via subprocess that `PreToolUse` always fails open with
`{"decision": "allow"}` and exit code `0`, even with invalid JSON or empty
stdin:

```bash
printf 'invalid-json' | (cd plugins/antigravity && python3 -B ./scripts/hook_entrypoint.py PreToolUse)
printf '' | (cd plugins/antigravity && python3 -B ./scripts/hook_entrypoint.py PreToolUse)
printf '{}' | (cd plugins/antigravity && python3 -B ./scripts/hook_entrypoint.py Stop)
```

Confirm no `__pycache__` directories were created inside `plugins/antigravity`:

```bash
find plugins/antigravity -name '__pycache__'
```

## 4. Offline Dry-Run and Transcript Import Check

Test hook ingestion and transcript replay without sending data to BigQuery by
enabling `BQAA_DRY_RUN=true` or passing `--dry-run` to `import`:

```bash
BQAA_DRY_RUN=true python3 -B plugins/antigravity/scripts/bqaa_agy.py status --json

python3 -B plugins/antigravity/scripts/bqaa_agy.py import \
  /path/to/transcript_full.jsonl --dry-run --json
```

## 5. Testing Scrubbed Hook Payloads (IDE / CLI Parity)

External Antigravity builds scrub optional output/identity fields from hook
stdin JSON while still writing `transcript_full.jsonl` at `transcriptPath`. To
verify that an edit does not accidentally rely on optional hook stdin fields:

1. Run [`tests/test_hooks_and_transcript.py`](tests/test_hooks_and_transcript.py),
   which replays the same 6-hook conversation with both full hook payloads and
   scrubbed payloads (omitting tool results, model output, model thinking, and
   non-zero exit error strings from stdin).
2. Confirm that `TOOL_COMPLETED` still records `status = "ERROR"` and the
   command `exit_code` from `transcript_full.jsonl`, and `LLM_RESPONSE` still
   populates `model`, `usage_metadata`, `content`, `thinking`, and `tool_calls`.

## 6. Live BigQuery End-to-End Verification

1. **Create a test dataset** (requires `bq` and `gcloud`):

   ```bash
   export BQAA_PROJECT_ID="your-dev-gcp-project"
   export BQAA_DATASET="agent_analytics_dev"

   gcloud auth application-default login
   bq --project_id="${BQAA_PROJECT_ID}" mk --location=US --dataset "${BQAA_DATASET}"
   ```

2. **Install and enable the plugin** for your scratch workspace in global config
   (`~/.gemini/config/bqaa.json` — required because workspace-local
   `.agents/bqaa.json` / `--local` is tighten-only and cannot enable tracing
   on its own):

   ```bash
   agy plugin install ./plugins/antigravity
   agy plugin enable bigquery-agent-analytics-antigravity
   python3 -B plugins/antigravity/scripts/bqaa_agy.py enable \
     --workspace . --gcp-project "${BQAA_PROJECT_ID}" --dataset "${BQAA_DATASET}"
   ```

3. **Run preflight diagnostics (including live ADC + BigQuery dataset reachability)**:

   ```bash
   python3 -B plugins/antigravity/scripts/bqaa_agy.py doctor --live --json
   ```

4. **Run a real Antigravity session** in that workspace:
   - Send a prompt that invokes a file read tool and a shell command that exits
     non-zero (for example, `false` or `exit 2`).
5. **Flush and verify spool state**:

   ```bash
   python3 -B plugins/antigravity/scripts/bqaa_agy.py flush --json
   python3 -B plugins/antigravity/scripts/bqaa_agy.py status --json
   ```

6. **Query BigQuery** to confirm all lifecycle rows landed with expected
   `agent` (`agy_project`), token counts, latency, and `exit_code`:

   ```bash
   bq --project_id="${BQAA_PROJECT_ID}" query --use_legacy_sql=false \
     "SELECT
        timestamp,
        event_id,
        event_type,
        agent,
        status,
        JSON_VALUE(attributes, '$.model') AS model,
        JSON_VALUE(attributes, '$.exit_code') AS exit_code,
        JSON_VALUE(attributes, '$.usage_metadata.total_token_count') AS total_tokens,
        JSON_VALUE(latency_ms, '$.total_ms') AS total_ms
      FROM \`${BQAA_PROJECT_ID}.${BQAA_DATASET}.agent_events\`
      WHERE timestamp >= TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 HOUR)
        AND JSON_VALUE(attributes, '$.writer.plugin') = 'bigquery-agent-analytics-antigravity'
      ORDER BY timestamp ASC"
   ```

   Expect `USER_MESSAGE_RECEIVED`, `INVOCATION_STARTING`, `TOOL_STARTING`,
   `TOOL_COMPLETED` (including `status = "ERROR"` and `exit_code = "2"` for the
   failed shell command), `LLM_RESPONSE`, `AGENT_RESPONSE`, and
   `INVOCATION_COMPLETED`.

   > **Note on `attributes.transcript_pending`**: If `PostToolUse` fires before
   > `transcript_full.jsonl` finishes flushing (such as on backgrounded commands
   > or large output backlogs), a provisional `TOOL_COMPLETED` row is emitted
   > with `JSON_VALUE(attributes, '$.transcript_pending') = 'true'` and a
   > distinct `event_id`, followed later by the authoritative transcript
   > `TOOL_COMPLETED` row carrying `exit_code` and `ERROR` status. Always dedupe
   > by `event_id` and, for `TOOL_COMPLETED` rows with non-null
   > `JSON_VALUE(attributes, '$.step_index')`, collapse per `(session_id,
   > step_index)` preferring rows where `transcript_pending` is not `'true'`
   > (matching [`sql/sample_queries.sql`](sql/sample_queries.sql)).
