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

> **Quick start**: Jump to [Installation](#installation) to install the plugin,
> then run `bqaa_agy.py init` (see [Operator CLI](#operator-cli-scriptsbqaa_agypy))
> to configure your BigQuery project, dataset, location, and smoke check.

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
- **Model call latency**: `latency_ms.total_ms` of an `LLM_RESPONSE` row, or of
  the `LLM_ERROR` row of a failed call, is the wall time from the call's
  `PreInvocation` hook to its `PostInvocation` hook (for rows from `import`,
  which have no hooks, see below). Only the row of a transcript step can have
  it, the call's reply or the step that says its error, never a hook row, so a
  call has it at most once. A row is written either way, and nothing else in it
  depends on the latency. An error in the timing code leaves latencies empty
  and is noted in `errors.log`.

  A written row is not corrected, so a time is only given when everything known
  by then speaks for it. In practice these calls have one, in both privacy
  modes: **the last call of a turn, whose reply asks for no tools**, and **a
  failed call whose step is written before its report**, or before the turn's
  `Stop` if it is the last call. For the first call of a conversation, the
  plugin must also have seen its `SessionStart`. All other calls have an empty
  `latency_ms`.

  A reply has a time only if all of this holds:
  - **It is read in time**: by the call's own `PostInvocation` if the report
    gives the reply's text or has neither `modelOutput` nor `modelThinking`, or
    by the `Stop` right after it. A report without these fields, as Antigravity
    CLI 1.6.5 sends it, comes after the call's steps. With an empty one, the
    rest of the call's part can still come, such as the reply of a retry. Any
    other hook in between ends the wait, except the reports below that are
    known to be another call's. So does a `Stop` of another execution (with
    another `executionId` or, if one of the two has none, another
    `executionNum`), or one with an error, with a `terminationReason` of
    `ERROR`, `FAILED`, `INTERNAL_ERROR` or `ABORTED` or one that contains
    `CANCEL` (such as `USER_CANCELED` or `CANCELLED_ERROR`), or with a
    `finalModelOutput` that is cut short or changed by redaction. A `Stop` with
    `finalModelOutputTruncated` or any `truncatedFields` (or
    `truncated_fields`) counts as cut short.
  - **It asks for no tools**, and neither does the report (`toolCalls` or
    `tool_calls`). A tool can run within the call, and its hooks and its step
    can be missing or come later. The report's tools count as the reply's, so
    the call after them can still have a time, unless their list is cut short
    (`toolCallsTruncated` or `truncatedFields`), is not a list of tool calls, or
    the two fields name a different number of them.
  - **Step indexes prove whose it is.** `initialNumSteps` is the index of the
    first step that a call can write, so the steps from one call's index up to
    the next call's are its part of the transcript. Both hooks give the same
    index, higher than any before it. The reply is the only thing in its part so
    far, apart from system messages and a prompt behind it. Every step up to
    there was read, in order, and no line was left out.
  - **The call before it was ordinary**, too: it has one report and one reply,
    which do not contradict each other, and then only tools that the hooks
    showed. If a tool's hooks read the reply before the report, the report is
    not cut short, and any text or thinking in it is the reply's. Each tool that
    the reply or its report asked for has its step and has ended, and none is
    dated before the report if its hooks came after it. The last of these steps
    may come late, but not in pieces.
  - **The call's start is known.** The hook before it left its state, or it was a
    `SessionStart` that found the transcript it names, with no step of a call in
    it yet (its first prompt can be there). Without that, a first call looks the
    same as one whose earlier state was deleted.
  - **The two hooks agree** on `invocationNum`, `executionNum`, `executionId`
    and model, and give no different prompt. A model that only one of them
    gives is a difference. If neither gives one after an earlier call did, the
    call has no time: its hook rows name that earlier model, which the dedup
    view can give to its reply. No tool hook comes between them, the report has
    no error (for a failed call, see below), and the time is not negative and
    at most 1 h.
  - **The step and its finished row agree with the hooks**: the step's index,
    text, thinking and `created_at`, and the row's model and `call_index`. The
    `Stop`'s `finalModelOutput`, if it has one, is the step's text. A report
    with a thinking but no text is not that of a step with a text. No text or
    thinking in the step or the report is cut short or changed by redaction, and
    the report gives no output tokens without an output text, nor thought tokens
    without any text. After the first part of a conversation that was not
    ordinary, each later reply also needs a `created_at`.
  - **The row has room** for it under `max_row_bytes`.

  A **failed call**, whose report gives its error alone (see below), has its
  time under the same conditions, but in the `LLM_ERROR` row of the step that
  says so: the first step of the call's part must be an echo of the error, an
  `ERROR_MESSAGE` that is not a denied tool call, or a failed planner step, and
  give the error alone. A label without an error, such as `API Error:`, does
  not. The `Stop` right after the report can read it too, also one with an
  error. An `ERROR_MESSAGE` step after the echo is of the same failure and has
  no time. A failed planner step there is of another attempt, so then the echo
  has none either, unless its row is written already. The call also has no time
  if the error in the report or in the step has a secret, is only brackets,
  quotes and the like, or is cut short: it ends in `[TRUNCATED]`, the report has
  `errorTruncated` or names `error` in `truncatedFields`, or the step has
  `truncated_fields`.

  A late step of the failed call can stand where the next call's own step
  belongs, so the reply of that call has a time only if its own report gives the
  text. If the next call fails too, it has no time if it starts at the same
  `initialNumSteps`, nor does its `ERROR_MESSAGE` or failed planner step if the
  failed call wrote only an echo.

  Two kinds of reports are known not to be the running call's, and leave it its
  time: one that comes again from an earlier turn (see "Reports that come
  again" below), and one with another `executionId` than the call, the same
  model and a lower `initialNumSteps` (and `stepIdx`, if it has one). After the
  latter, a reply has a time only if the call's own report gives its text. Any
  other report that does not fit the running call can be of a retry, so that
  call then has no time.

  Under `metadata_only`, nothing about a reply's text or an error is saved, and
  an equal byte count proves nothing. So a reply that only the `Stop` reads has
  no time there if the report had a text, and a failed call's step that only
  the `Stop` reads has one only if the `Stop` gives the error too and cut none
  of its fields. The call after a reply that a tool's hooks read before its
  report has none either if that report has a text or a thinking, nor has the
  call after a failed one whose step is read by a hook that does not have its
  error.

  These have no time either, for example: calls whose hooks give no
  `initialNumSteps`; a call whose report gives an error and also a reply, or a
  part of one; an attempt whose report comes only after its retry has started,
  and that retry; often the call after any of these; a call after a tool that
  has no hooks; and calls whose step comes after the turn's `Stop` or never.
  After a lost or damaged state file, a changed `privacy_mode`, or a replaced
  transcript, the first call is not timed.

  A time includes the delays of the two hooks. It can still be wrong if nothing
  that was read by then shows the problem:
  - if the report of one attempt and the start of its retry are both lost and
    both name the same `initialNumSteps`, the retry gets the time since the
    first start;
  - if the state directory is deleted during a conversation's first call, and
    both `SessionStart` and the call's start come again before any step but the
    prompt is written, the call gets the time since that later start;
  - if a call is cut off and tried again without hooks, its first, incomplete
    reply can get the time if it is read before the error or the second reply
    is written: by the call's report, if that has neither `modelOutput` nor
    `modelThinking`, or by the `Stop`, if neither the report nor the `Stop`
    gives the reply's text;
  - a tool that runs within a call without hooks counts, if neither the reply
    nor the report lists it and its step is not written yet;
  - a reply of another call that stands exactly where the call's own reply
    belongs is taken for it, unless its text, model, `call_index` or
    `created_at` says otherwise. `created_at` often has only whole seconds, and
    not every report has a text;
  - under `metadata_only`, if the report of a failed call and the `Stop` right
    after it give different errors, and only the `Stop` reads the step, a step
    that says the `Stop`'s error gets the call's time.

  `v_antigravity_events_dedup` and Sample Query 3 leave a time out when copies
  of its row name different models, or when the timed copy names none while
  another does, and Sample Query 3 then leaves out the time to the first token
  too. Sample Query 3 reads each raw row's own `attributes.model` (or that of a
  copy with its `event_id`), while the dedup view also gives a step that names
  no model the one of its hook row. So a timed step without a model counts under
  a `NULL` model in Sample Query 3.

  Rows from `import` (`attributes.writer.mode` is `import`) are written without
  hooks, so a reply's row there has only the time that its own step gives: the
  first of `latency_ms.total_ms` (or a number in `latency_ms`), `duration_ms`,
  and `completed_at` minus `started_at` that the step has, never its
  `created_at`, which is when the step was written. `time_to_first_token_ms` in
  `latency_ms` (or `ttft_ms` or `first_token_ms`) comes with it as
  `time_to_first_token_ms`. If that first field, or the time to the first token,
  is not a number of milliseconds from 0 to one hour, if `completed_at` is less
  than 1 ms after `started_at`, or if the time to the first token is over the
  total, the row has no time, and error rows from `import` never have one.
  Antigravity's own
  transcripts give none of these fields today, so their `import` rows have no
  time. As with the hooks' times, a row takes one only when it has room for it
  under `max_row_bytes`, so a time never cuts a row's other fields. When a
  copy of the row with the same `event_id` was not written by
  `import`, `v_antigravity_events_dedup` and Sample Query 3 drop the time of the
  `import` copy, even if that other copy has none. Copies share a time only at
  the same `timestamp`, so a row whose `import` copy is older than its other
  copy has no time; both normally carry the step's `created_at`. Sample Query 3
  sees the other copy only between `@start` and `@end`, and Sample Queries 1 and
  6 show the time of the copy that they keep, which can be an `import` copy's.

  Sample Query 3 counts `LLM_RESPONSE` rows in `requests` and the ones with a
  time in `timed_requests`. Failed calls are not in it: their times are only in
  the `latency_ms` of their `LLM_ERROR` rows, in the table and in the view.
  A reply that is cut short (`[TRUNCATED]` or
  `truncated_fields`) has no time from the hooks, and long replies are cut short
  more often, so the percentiles can lean toward shorter replies. Sample Queries
  3, 5 and 7 leave out a hook row without a time that exactly one transcript row
  of its session names in `attributes.fallback_event_id` (see below), unless the
  two name different models, or different calls when the transcript row's
  `call_index` is confirmed. Of the other rows, they leave out a hook row
  without a time when exactly one transcript row of its turn can replace it and
  it can replace no other: the two share a valid `step_index`, or the hook row
  has none and they share a confirmed `call_index`. `v_antigravity_events_dedup`
  collapses these pairs too, and more. In the queries and the view, a
  transcript `LLM_RESPONSE` row can never replace an `LLM_ERROR` hook row, by
  name or by index: a failed attempt and the reply of its retry are two calls.
  As before, a transcript `LLM_ERROR` row can replace a hook row of either
  type. The queries leave out nothing in a session where copies of a row
  disagree, and they read only rows between `@start` and `@end`, so for a
  session that crosses either bound, the hook rows they leave out can differ
  from the view's.
- **Failed model calls**: when a call's `PostInvocation` report has an error
  and its text is only that error, maybe after a one-line label such as
  `API Error:`, or it has no text but a thinking, its hook row is an
  `LLM_ERROR` whose `error_message` is that error, and it keeps any thinking.
  A report with a real reply and an error, or whose reply is cut short, stays
  an `LLM_RESPONSE`, and a report with an error and nothing else writes no
  hook row. A text of only brackets, quotes and the like, such as the empty
  JSON result `[]` or `{}`, is a real reply, also in a step, unless the error
  too has only such characters. The `event_id` of an `LLM_ERROR` hook row
  differs from that of a reply row of the same call, and a report reuses the
  `event_id` of an earlier attempt only when their outcomes agree. After a
  `Stop`, a report of the stopped turn's
  call with another outcome than the call's hook row is its retry, with a row
  of its own in that turn, also when the call has no step in the turn if the
  retry names the turn's `executionId` and has that row's reply (under
  `metadata_only`, its size) and token usage. The state keeps that row as it
  keeps other hook rows. A retry that names the `stepIdx` of a model step that
  the hook already wrote, one of the latest 64 that the state keeps, has no
  such row: that step's row, which can be of an earlier turn, is its call's.
  After its `Stop`, a dry run of a turn holds for a
  later report of one of its calls (the same `invocationNum`,
  `initialNumSteps` and model, and `executionId` if any), whatever its
  outcome, when the turn wrote no model step and no hook row, or read both the
  call's step and its report, or when the report names the `stepIdx` of the
  call's step that the turn read, or the one that the turn's report of the
  call named. It holds as well when the hook joins another report to the turn,
  such as one of the turn's last call that has the turn's `executionId` and no
  step or report in it. Once the dry run has ended, it holds too for the
  report of one of the turn's hook rows that comes again before a prompt, a
  call, a new step or a replaced transcript, without `executionId` and
  `stepIdx` but with an `invocationNum`, and with the same ids,
  `initialNumSteps`, `lastUserInput`, model, outcome, reply and thinking
  (under `metadata_only`, their sizes), no different token usage and, under
  `full`, the same error alone; so under `metadata_only`, another attempt at
  the same start with the same outcome and sizes counts as that report.
  All this holds also after a `SessionStart` that ends
  the dry run, and an entry that the state keeps of such a report keeps the
  dry run's mark, so that it writes no live row when it comes again either,
  and the hook keeps no reply of it for a later `Stop`. The `SessionStart`
  that ends a dry run drops any reply that the dry run kept for a later
  `Stop`. The dry run of an earlier turn also holds for a later report that
  its `executionId` or `stepIdx` ties to that turn's call, whatever its
  outcome. Limits: other reports after the `Stop` can start a turn of their
  own, and then, once the dry run has ended, write live rows, such as a retry
  that names no `stepIdx` and whose reply (under `metadata_only`, its size),
  token usage or, under `full`, error alone differs from the first one's, the
  report of one of the turn's hook rows that comes again after a prompt, a
  call, a new step or a replaced transcript, a report that names another
  `stepIdx` than those above, and one without an `executionId` of a later call
  of the turn that has no step in it. A step of a dry run's turn that a hook
  first reads once the dry run has ended can be written live, and so can the
  rows of a `Stop` of that turn that comes again then, such as an
  `AGENT_RESPONSE` with its `finalModelOutput`, and after it a first report of
  one of the turn's calls.

  A transcript step that only repeats a failed call's error (an echo, such as
  `API Error: <error>`, with no tool calls) is an `LLM_ERROR` with that error
  when the hook that writes it sees the failure: the call's own report gives
  that error alone and names the step by `stepIdx` or `initialNumSteps`, a
  `Stop` with that error reads the step as the turn's last reply, or the
  `ERROR_MESSAGE` step right after it, of the same call, has that error.
  Under `full`, a later hook also makes the step at which the call of such a
  report starts an echo when the step says that error, by a digest of the
  error that the state keeps (see below); the step's own text is then its
  error. It does so also when the report wrote no hook row, if the hook's own
  report does not claim the step, and the step, not cut short, has another
  reply or error than each report that does, by digests. The echo keeps its
  `event_id`, usage and model, and that `ERROR_MESSAGE` row names it in
  `attributes.error_of`, so `v_antigravity_events_dedup` and Sample Queries 5
  and 7 count the failure once. Under `full`, a message that a later hook
  writes names its echo too: the state keeps the echo's id and position and a
  digest of its error, never of a text that redaction changes. Under
  `metadata_only` nothing of an error is kept, so such a failure counts twice.
  A reply that the hook times is never an echo. After an upgrade, run
  `bqaa_agy.py init-views` again: a `v_antigravity_events_dedup` that an
  older version made does not collapse the rows that name others in
  `error_of` or `fallback_event_id` (see below), so it counts those failures
  and calls twice.
- **Steps name the hook rows of their calls**: for each `PostInvocation`
  report, the state keeps the `event_id` of the hook row that it wrote, a
  digest of the report's model, its call number (`invocationNum`), and where
  its call starts in the transcript: its `stepIdx`, or else the first step at
  its `initialNumSteps`. The hook that later writes the row of that step, in
  any turn, gives it `attributes.fallback_event_id`, the hook row's
  `event_id`, so `v_antigravity_events_dedup` and Sample Queries 3, 5 and 7
  leave the hook row out and the call counts once. Under `full`, a report with
  neither is named by the one step of its own turn that has its reply or says
  its error alone, by digests that are never of a text that redaction changes,
  until another call of the turn starts: a step of that call can have the same
  text. The hook takes such a report to be of the call whose `PreInvocation`
  came last before it, and the state keeps the start that it knew for that
  call (the later of the call's `initialNumSteps` and the step after the last
  model step written before that hook; for the first call of a turn, the prompt
  and the steps of an earlier turn that this hook writes count too), so no step
  before that start is the report's. Nor is an `ERROR_MESSAGE` step that
  repeats an echo, both when the same hook reads the echo and when the step
  names it in `attributes.error_of`: it is the echo's. Nor is the step at which
  the call of an earlier report starts when it says the error that the report
  gives alone, by its digest: it is that report's, also when that report wrote no
  hook row. A step names a hook row only when its row is of the report's kind
  (an `LLM_ERROR` for an error alone, else an `LLM_RESPONSE`), the two name no
  different models nor different calls (the `call_index` that the step's row
  confirms and the report's `invocationNum`: two calls start at one step when
  the first writes none), and no other report, the hook's own included, can
  claim the step. The same report again in its own turn is no other report:
  with the same `invocationNum`, `executionNum`, `executionId`, `stepIdx`,
  `initialNumSteps`, `lastUserInput`, model, outcome, error, reply and
  thinking (under `metadata_only`, the outcome and the sizes of the reply and
  thinking), it is the report of its first hook row. Under `full`, a step that
  just one report claims does not name it either when the step, not cut short,
  and the report each have a digest of a reply, or of an error for an error
  alone, and the step has another reply or does not say the error: the step
  can be of a retry that starts there. Under `full`, a step that two reports
  claim, such as two attempts of one call, still names the report of an
  earlier hook when each has a digest of its reply or its error alone and the
  step, not cut short, has the reply or says the error of just that report.
  Each report is named once at most. The view leaves the hook row out only
  when no other transcript row of the session names it, their models do not
  differ, nor their calls when the step's `call_index` is confirmed, and the
  hook row is not an `LLM_ERROR` named by an `LLM_RESPONSE` step; the step
  then takes the hook row's model. Limits: a report without `stepIdx` and
  `initialNumSteps` is never named under `metadata_only`, nor by a step of a
  later turn or one written after the next call starts under `full`, so its
  call can count twice; after a replaced or renumbered transcript, the state
  forgets where calls start; a step that says the error without a lead that
  the report's error has, or with another lead (`boom` or `Error: boom` for
  `API Error: boom`, and `API Error: boom` for `Error: boom`), or after a
  label that ends past its first 200 characters, does not say it; and a report
  whose call wrote no step can be named by a step of another call, unless the
  `call_index` that the step's row confirms and the report's `invocationNum`
  differ: one at the call's start (under `full`, one that has its reply or
  says its error alone, or that no digest tells apart), or one of its turn
  that has the same text, of an earlier call written after the report, at or
  past the start that the hook knew for the report's call if it knew one (see
  the known limits below), or of a later call whose `PreInvocation` hook came
  after the report or never came.
- **Reports that come again**: a `PostInvocation` report that comes again in
  a later turn writes no second hook row, so its call counts once. For this,
  the state also keeps digests of each report's `invocationNum`,
  `executionNum` and `executionId` together and of its `lastUserInput`, and,
  under `full` only, of its reply or its error alone. A report comes again
  when one of an earlier turn in the same transcript has the same ids, model
  and outcome, and either the same `initialNumSteps`, from before the start
  of this turn's latest call, with the same `lastUserInput` when both give
  one and, under `full`, the same reply or error alone; or, under `full` only
  and without `initialNumSteps`, the same `lastUserInput` and reply, while a
  turn with another known prompt runs. Once the hook is live, a report of a
  turn that ran as a dry run needs neither the same outcome nor the same
  reply to come again, and without `initialNumSteps` it needs only the same
  `lastUserInput`, under either mode, while a turn with another known prompt
  runs. So no live row has its text, and the reply of a report that comes
  again is never kept for the turn's `AGENT_RESPONSE`. Limits: under
  `metadata_only`, another attempt of the same call at the same start that is
  only reported in a later turn writes no row either, as under `full` when
  redaction changes the replies of both; a report without `initialNumSteps`
  comes again only under `full`, unless its turn ran as a dry run, and not
  after a `Stop` or when the turn's prompt is unknown; and after a replaced or
  renumbered transcript, a report with `initialNumSteps` writes its row as
  before.
- **Known limits of model call rows**: the plugin leaves these cases as they
  are, and the tests named with each one show what it does.
  - A text or an error that redaction changes is never saved, not even as a
    digest, and proves nothing: a message that a later hook reads names no
    echo of such an error, and a reply with such a text has no time
    (`test_echo_of_an_error_with_a_secret_is_never_kept`,
    `test_replies_that_differ_only_in_a_secret_are_not_the_same`).
  - If the report of one attempt and the start of its retry are both lost,
    and both attempts name the same `initialNumSteps`, the rest looks like one
    call, and the retry's reply gets the time since the first start
    (`test_lost_report_and_retry_start_time_the_retry_from_the_first_start`).
  - When the live copy of a row shows its call failed and its `import` copy,
    at the same `timestamp`, does not, the view and the sample queries keep
    the live copy, so the call's usage is lost if `max_row_bytes` cut it from
    that copy (`test_a_call_that_one_copy_shows_failed_counts_as_failed`).
  - A failed call whose report has neither `stepIdx` nor `initialNumSteps`
    counts twice, as the hook's `LLM_ERROR` and as its step's: under
    `metadata_only`, and under `full` when the step is written after the next
    call starts
    (`test_message_of_a_failed_call_names_its_hook_row_until_the_next_call_starts`).
  - Under `metadata_only`, nothing of an error is kept, so an echo is an
    `LLM_ERROR` only when a hook that holds the error reads it: that of its
    failed report, a failed `Stop`, or its `ERROR_MESSAGE` step right after
    it. A message that a later hook reads names no echo, so the failure counts
    twice (`test_full_hook_pairs_them_by_a_digest_of_the_error`), and an echo
    that a later hook reads without its message stays a reply, so the call
    counts as a reply and as the report's `LLM_ERROR`
    (`test_echo_in_the_next_turn`).
  - A call whose `PreInvocation` has no `initialNumSteps` is taken to start
    after the last model step written so far, and the first call of a turn also
    after the last prompt. Under `full`, when that start
    falls between an echo and its `ERROR_MESSAGE` step, the message is not
    paired with the echo, so the failure counts twice
    (`test_echo_and_message_count_twice_when_a_call_starts_between`).
  - Under `full`, when the `PreInvocation` hook of a call gives no
    `initialNumSteps` before any model step (or, for the first call of a turn,
    its prompt) is written, the hook knows no
    start for that call. If the call's report then has neither `stepIdx` nor
    `initialNumSteps`, a late echo of an earlier failure with the same error,
    whose report gave neither and wrote no hook row, names the call's hook row
    when it is the one step that says the error: the view leaves out the hook
    row and the echo's message, so two failures count as one. With two earlier
    failures of that error that wrote no hook rows, of which only the first
    gave where its call starts, the first echo is that failure's, so the
    second names the hook row, and three count as two. When the call's own
    echo is read too, no step names the hook row, so the call counts twice
    (`test_late_echo_names_the_report_of_a_call_whose_start_is_unknown`).
  - Under `metadata_only`, another attempt of a call at the same start that
    is reported only in a later turn, and never written to the transcript,
    has no row: no digest of a reply tells it from the report before it
    (`test_another_reply_tells_another_attempt_only_under_full`).
  - A reply that the hook times stays an `LLM_RESPONSE`, even if a later step
    repeats its text as an error
    (`test_step_that_the_hook_times_is_never_made_an_error`).
  - The sample queries read only rows between `@start` and `@end`, so
    Queries 3, 5 and 7 count a call whose hook row and step's row fall on two
    sides of a bound in both windows, while the view counts it once
    (`test_queries_read_only_rows_between_their_bounds`).
  - `import` rows have only the time that their steps give, and Antigravity's
    own transcripts give none today
    (`test_step_without_a_good_first_field_gives_no_time`).
  - A report that says its error only in its text, without an `error` field,
    stays an `LLM_RESPONSE`, so with its `ERROR_MESSAGE` step the failure
    counts twice
    (`test_retry_after_an_error_reply_counts_the_failure_once_only_with_its_error`).
  - A report that comes twice without `invocationNum` writes two hook rows
    with different `event_id`s, so its reply counts three times
    (`test_call_reported_twice_counts_once_only_with_its_number`).
  - A failed call whose report gives only its error, and that writes no
    step, has no row, so it is not counted
    (`test_late_messages_of_failed_reports`).
  - If a call fails twice, and only the second failure writes a step, at the
    call's `initialNumSteps`, that step names the first failure's hook row
    when the two have the same error, or under `metadata_only`, so the two
    failures count as one
    (`test_second_failure_of_a_call_that_alone_writes_a_step_counts_once`,
    `test_second_failure_with_another_error_counts_apart_under_full`).
  - A retry of a turn's first call starts another invocation, so an attempt
    whose reply was reported but never written counts as well
    (`test_retry_after_a_reply_that_is_never_written_leaves_the_reply_untimed`).
    An attempt whose reply an error cuts short is an `LLM_RESPONSE`, so a
    failed step of its retry takes the place of its hook row, and the attempt
    is not counted
    (`test_failed_attempt_and_the_reply_of_its_retry_count_as_two_calls`).
- **Idempotent `event_id` (best-effort + query-time dedup)**: Transcript-derived
  events compute deterministic `event_id` values used as BigQuery `insertId`.
  BigQuery `tabledata.insertAll` performs best-effort `insertId` deduplication
  within a short window; for strict analytics accuracy, deduplicate at query
  time with `QUALIFY ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC, IF(event_type = 'LLM_ERROR', 0, 1) ASC) = 1`
  (or `COUNT(DISTINCT event_id)`), and avoid running offline `import` on
  conversations already captured live. The second key lets a copy that shows
  a call as failed (`LLM_ERROR`) win a same-timestamp tie, as in the sample
  queries and `v_antigravity_events_dedup`. Sample Query 2 deduplicates
  `LLM_RESPONSE` and `LLM_ERROR` rows together and keeps `LLM_RESPONSE` rows
  only after that, so it leaves out the tokens of failed calls, which the
  daily usage views count.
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
2. **A Google Cloud project with billing and the BigQuery API enabled** and an
   existing target dataset (default name: `agent_analytics`). Without billing
   (the BigQuery sandbox), BigQuery refuses streaming inserts.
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
| `bigquery.jobs.create` (granted by `roles/bigquery.jobUser`) | The job project: `load_job_project`, else the destination project | Required only with `"transport": "load_job"` (see [Load-Job Transport](#load-job-transport-experimental-opt-in)), to start load jobs and check on them; it also lets the holder run query jobs billed to that project |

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

## Uninstall

Uninstalling removes only the plugin itself. Its config and the data it saved
are still on your machine: Antigravity deletes part of that data the next time
it starts, and the rest stays until you delete it.

1. Quit Antigravity (IDE, CLI, and Hub), so that no hook writes new files.
2. Optional: send the rows that are still queued. Do this before you uninstall:
   queued rows are lost when the plugin data directory is deleted, either by you
   or by Antigravity the next time it starts. From your checkout of this
   repository, run:

   ```bash
   python3 -B plugins/antigravity/scripts/bqaa_agy.py flush --all --wait --timeout 60
   ```

   If it finds several plugin data directories, it lists them and stops: run it
   once for each, with `--plugin-data <dir>`.
3. Uninstall the plugin:

   ```bash
   agy plugin uninstall bigquery-agent-analytics-antigravity
   ```

   This removes the plugin's folder in `~/.gemini/config/plugins/`, or only the
   link if you symlinked it; your checkout stays.

**Deleted by Antigravity when it next starts.** Each Antigravity app that ran the
plugin has its own plugin data directory,
`~/.gemini/<app>/plugin_data/bigquery-agent-analytics-antigravity/`. Once the
plugin is uninstalled, an app deletes its directory the next time it starts or
reloads its config. Until then the directory stays on disk, and it stays for good
if you never start that app again. It holds:

| Directory | What it holds |
| --- | --- |
| `spool/` | Rows not uploaded yet, rows in `dead-letter/` that could not be uploaded, and `dry-run/` rows, which are never uploaded. Under `privacy_mode: "full"` they hold the text of prompts and responses, and tool arguments and results, after [secret redaction](#privacy-secret-redaction-and-privacy_mode). |
| `state/` | One state file for each recent conversation (IDs, progress, and under `full` the workspace and transcript paths and sometimes the latest reply), rows not in the spool yet, with the same text (`outbox-*.json` and `quarantined-outbox-*.json`), lock files, and `errors.log`. |

**Kept until you delete them.** Antigravity does not remove these:

| Left behind | What it holds |
| --- | --- |
| `~/.gemini/config/bqaa.json` (or the file `BQAA_CONFIG_PATH` names) | The global config: BigQuery destinations, workspace paths, and tags. If you keep it and install the plugin again, tracing is on again wherever the file enables it. |
| `<temp>/bqaa-antigravity-<uid>/` | The same `spool/` and `state/`, when the plugin ran without a plugin data directory. |
| The directories that `spool_dir`, `state_dir`, `BQAA_SPOOL_DIR`, or `BQAA_STATE_DIR` name, if you set any | The same kinds of files. |
| `.agents/bqaa.json`, `_agents/bqaa.json`, or `.bqaa.json` in a workspace | Workspace-local settings, if you added any. |

See [Local Data Directories](#local-data-directories) for how the plugin picks
these directories. To delete the config and all data in the default places now, on
macOS or Linux, look at what is there first (an error means that there is
nothing in that place):

```bash
ls -d ~/.gemini/config/bqaa.json
ls -d ~/.gemini/*/plugin_data/bigquery-agent-analytics-antigravity
ls -d "${TMPDIR:-${TEMP:-${TMP:-/tmp}}}/bqaa-antigravity-$(id -u)"
```

Then delete it. This cannot be undone:

```bash
rm -f ~/.gemini/config/bqaa.json
rm -rf ~/.gemini/*/plugin_data/bigquery-agent-analytics-antigravity
rm -rf "${TMPDIR:-${TEMP:-${TMP:-/tmp}}}/bqaa-antigravity-$(id -u)"
```

Delete any config file or directories you set yourself and any workspace-local
configs by hand, and unset the `BQAA_*` environment variables you added. Rows
already in BigQuery are not affected.

## Per-Project Configuration & Routing

Each Antigravity workspace can route to its own `agy_project` label, BigQuery
destination, privacy mode, and tags. Config resolution follows strict
precedence (highest priority first):

1. **Emergency kill switch**: `BQAA_TRACE_ENABLED` set to `false`, `0`, `no`, or
   `off` disables all logging immediately, and so does an unrecognized value,
   such as `disabled`.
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
   When `enable` or `disable` adds the first key for a workspace that the rule
   of a parent folder applied to, the new rule replaces that one, so it starts
   as a copy of it: every setting but `enabled` and `agy_project`, such as
   `dry_run`, `privacy_mode`, the destination, `http_endpoint`, and
   `access_token_command`, and `notices` names them. The flags given then
   change the copy, and a later `enable` of a rule that `disable` added keeps
   them. Of several keys for the parent folder, the one that applied is copied.
   A fail-closed value that another of them gives for a safety setting the copy
   leaves out is copied too, so the new rule is never looser than both, and
   `notices` names the settings of those keys that were left out.
4. **Environment variables**: `BQAA_PROJECT_ID` (`GCP_PROJECT_ID`,
   `GOOGLE_CLOUD_PROJECT`), `BQAA_DATASET` (`BQ_DATASET`), `BQAA_TABLE`
   (`BQ_TABLE`), `BQAA_LOCATION` (`BQ_LOCATION`), `BQAA_AGY_PROJECT`,
   `BQAA_PRIVACY_MODE`, `BQAA_DRY_RUN`, `BQAA_AUTO_CREATE_TABLE`,
   `BQAA_PARTITION_EXPIRATION_DAYS`, `BQAA_USER_ID`, `BQAA_RECORD_HOSTNAME`,
   `BQAA_ACCESS_TOKEN`, `BQAA_ACCESS_TOKEN_COMMAND`, `BQAA_SPOOL_DIR`,
   `BQAA_STATE_DIR`, `BQAA_HTTP_ENDPOINT`, and the settings of the
   [load-job transport](#load-job-transport-experimental-opt-in)
   (`BQAA_TRANSPORT`, `BQAA_LOAD_JOB_INTERVAL_S`, `BQAA_LOAD_JOB_MAX_BYTES`,
   `BQAA_LOAD_JOB_PROJECT`). `PLUGIN_DATA` is not one of them: it
   only moves the spool and state directories that no setting names (see
   [Local Data Directories](#local-data-directories)). Nor is
   `BQAA_BIGQUERY_API_BASE`: it sends every BigQuery request to one base URL,
   over any `http_endpoint`, so queues are not routed by endpoint while it is
   set.
5. **Global `"defaults"`** in `~/.gemini/config/bqaa.json`.
6. **Built-in defaults**: `enabled: false`, `dataset: "agent_analytics"`,
   `table: "agent_events"`, `location: "US"`, `privacy_mode: "full"`,
   `auto_create_table: true`, `access_token_command: []` (the built-in
   credential chain above).

An unrecognized `enabled` value fails closed: anything but a JSON boolean or one
of the strings `true`, `1`, `yes`, `on`, `false`, `0`, `no`, and `off`, such as
`"falze"` or the number `1`, counts as `false` in the layer that sets it, as an
unrecognized `dry_run` counts as `true`. `bqaa_agy.py status` lists it, and an
unrecognized `BQAA_TRACE_ENABLED`, under `warnings`. The `enabled` check of
`doctor` warns about it while tracing is off, and fails while a layer that takes
precedence turns tracing on. `init` runs the same check, and its `warnings` list
any such value it leaves in place. A null or blank value counts as not set.

### Local Data Directories

The hooks queue rows in a spool directory until they are uploaded, and keep each
conversation's progress, such as how far its transcript has been read, in a
state directory. Each directory is the first of these that is set:

1. `spool_dir` or `state_dir` in the project rule for the workspace in
   `~/.gemini/config/bqaa.json`.
2. `BQAA_SPOOL_DIR` or `BQAA_STATE_DIR`.
3. `spool_dir` or `state_dir` in the global `"defaults"`.
4. `<PLUGIN_DATA>/spool` or `<PLUGIN_DATA>/state`. Antigravity sets
   `PLUGIN_DATA` for the hooks; `bqaa_agy.py` takes it from `--plugin-data`,
   then `PLUGIN_DATA`, then looks for the hooks' directory under `~/.gemini`
   (see [TESTING.md](TESTING.md#6-live-bigquery-end-to-end-verification)).
5. `<temp>/bqaa-antigravity-<uid>/spool` or `.../state`. `<temp>` is the first
   of `TMPDIR`, `TEMP`, and `TMP` that is set, else the system temp directory
   (such as `/tmp`, or on Windows the user's temp folder), and `<uid>` is your
   numeric user ID (on Windows, your user name).

`spool_dir`, `state_dir`, and their variables take an absolute path, or one that
starts with `~/`. A relative path is ignored with a warning, and the next
directory in the list is used: the hooks run in the plugin's install directory,
which is replaced on a reinstall, and commands run in yours, so each would use a
different directory. `status` lists the warning, and `doctor` and `init` fail
their `data_dirs` check until the path is fixed. When `init` starts a new entry
as a copy of a parent rule, it leaves a relative path out.

The directories are created owner-only (`0700`). A temp directory can be emptied
on reboot, which loses the rows still queued, including uploads that are retried
for up to `max_retry_age_s` (24 hours by default), and each conversation's
progress. To keep them, set `spool_dir` and `state_dir` in the global config, or
`BQAA_SPOOL_DIR` and `BQAA_STATE_DIR`, to a directory that persists.
Workspace-local configs cannot set either (see the
[security boundary](#workspace-security-boundary-safe-by-default-tighten-only)).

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

### Load-Job Transport (Experimental, Opt-In)

By default the drainer streams rows with `tabledata.insertAll` within seconds
of each event. With `"transport": "load_job"` it collects the rows of each
destination instead, and sends them in one BigQuery load job when the oldest
row has waited `load_job_interval_s` seconds or the rows reach
`load_job_max_bytes` bytes, whichever comes first. Batch load jobs that run in
the shared slot pool are free, while streaming inserts are billed for the data
sent. The price is delay: a row arrives up to one interval, plus the time its
job takes, after the event.

This transport is experimental. Its offline tests pass, but it has not been
checked against live BigQuery yet. Keep the default, `insert_all`, where rows
must arrive within seconds or writers cannot get `bigquery.jobs.create`.

| Key | Environment variable | Default | Allowed values |
| --- | --- | --- | --- |
| `transport` | `BQAA_TRANSPORT` | `"insert_all"` | `"insert_all"` or `"load_job"` |
| `load_job_interval_s` | `BQAA_LOAD_JOB_INTERVAL_S` | `3600` | `300` to `21600` |
| `load_job_max_bytes` | `BQAA_LOAD_JOB_MAX_BYTES` | `4194304` (4 MiB) | `65536` to `5177344` (5 MiB less 64 KiB) |
| `load_job_project` | `BQAA_LOAD_JOB_PROJECT` | `""`: the destination's project | A project ID |

Set them in the global `"defaults"` or in a project rule of
`~/.gemini/config/bqaa.json`, as in
[`examples/bqaa.global.load-job.example.json`](examples/bqaa.global.load-job.example.json);
a workspace-local file cannot set them. A number outside its range is moved to
the nearer end of it, and any other `transport` value is ignored with a
warning.

- **Permission**: every writer needs `bigquery.jobs.create` on the job project
  (`load_job_project`, else the destination's project), which
  `roles/bigquery.jobUser` grants. A writer without it gets a `403` on the
  first upload of each batch, and that batch then goes through `insertAll`,
  which does not need it. The permission also lets the writer run query jobs
  billed to that project; to keep the two apart, point `load_job_project` at a
  project kept for load jobs. `bqaa_agy.py doctor` names the job project.
- **Quota**: BigQuery allows 1,500 load jobs per table per day, failed jobs
  included, and 100,000 per project per day. A writer (a machine that runs the
  hooks) starts about one job per destination per interval while it has rows,
  more when its rows reach `load_job_max_bytes` sooner. Keep
  `writers × active hours × 3600 / load_job_interval_s` at or below about 1,000
  per table: at the default interval and 8 active hours, that is 125 writers.
  For a table partitioned by day, as the plugin creates it, BigQuery may count
  partition changes instead; which limit applies has not been tested.
- **Duplicates**: a load job carries no `insertId`, so BigQuery does not drop a
  row that is sent twice, and a batch whose outcome was lost can load twice.
  Query through `v_antigravity_events_dedup`, or de-duplicate on `event_id`.
- **Rows already loaded**: each queue keeps a record of the load-job batches
  that ended (`.load_completed.json`, next to the batch file): an ID for each
  row, made from its table and its `event_id`, and what became of the row.
  Before a pending file is sealed or sent through `insertAll`, the rows that the
  record lists are taken out of it, whatever the transport, so rows that the
  hooks write again, an `import`, or a `backfill` do not load twice. While the
  record lists a batch, or a batch is in flight, a pending file that cannot be
  read for a reason that may pass (no file descriptor left, say) waits, as it
  may hold one of their rows: it is read again after a back-off that grows to
  300 s, and with `insert_all` the other files are sent in the meantime. A
  replay of `dead-letter/` keeps the rows that the record lists as set aside,
  and loses only the ones it lists as loaded. The record also stores a per-row
  content digest and structural metadata digest for each loaded batch: a
  re-import from another origin whose row content changed is loaded, while
  identical repeats (and unchanged same-outbox-batch recoveries) are skipped and
  counted in `rows_already_loaded`, which `flush` and `import --flush` surface
  in their text and `--json` output. Within a single load-job file, identical
  same-`event_id` repeats are deduplicated while distinct-digest versions of the
  same `event_id` are split into a sibling pending file so each version loads in
  order across consecutive batches. During outbox recovery after an outbox
  `metadata_only` load (or pre-downgrade replay of an `event_id` whose recent
  load was `metadata_only`), same-prefix non-`metadata_only` repeats with
  unchanged structural metadata are skipped (cross-prefix repeats and
  structural corrections such as status, error presence, latency, model, or
  token-usage updates are projected into privacy-safe `metadata_only` form
  before loading, parking, or deferring so withheld payload text is never
  uploaded); fresh non-outbox imports and post-upgrade replays are not
  suppressed. The record keeps recent batches only:
  rows written again after their batch has left it are sent as new rows.
  To load listed rows again on purpose, for example into a table that was
  emptied, delete `.load_completed.json` while `status` shows no load job in
  flight, then run the `import` or `backfill` again. `doctor` says so while the
  file is there.
- **POSIX only**: the transport needs `fcntl` file locks. Where Python has no
  `fcntl` (Windows), `"transport": "load_job"` gives a warning and
  `insert_all` is used.
- **Background drainer**: a load-job drainer runs for one interval plus 300 s,
  so it is still running when the batch of the oldest row comes due. While
  rows wait, it looks at the queue about every 2 s. If rows still wait when it
  ends, it starts the next drainer. A change to the global config file ends
  that chain when the running drainer ends, and the next hook event starts a
  drainer with the new settings.
- **Commands**: `bqaa_agy.py status` shows the transport and the batch in
  flight, and `doctor` checks the job project, reports a batch file it
  cannot read, and names the record of ended batches. Both count the files
  in `load-uncertain/` (see **Failures**), and `doctor` warns while there
  are any. `flush` sends what is queued at once, due or not, and asks a
  drainer that holds the queue to do the same.
  While a job still runs, `flush` says so and exits `1`; run it again later.
  `drain` without `--once` waits for its `--timeout` and leaves rows that are
  not due yet, with the outcome `deferred` and exit code `0`. Under the
  queue's lock, `backfill` first finishes a batch in flight that needs no
  request to BigQuery, so the rows of a failed batch reach `dead-letter/`
  before the replay and are sent once. While such a batch cannot be
  finished, or `flush` leaves the queue unsent, `backfill` replays nothing
  and exits `1`.
- **Monitoring**: each load job has the label `bqaa_plugin: antigravity` and an
  ID that starts with `bqaa_agy_`, so `INFORMATION_SCHEMA.JOBS_BY_PROJECT` of
  the job project lists them.
- **Turning it off**: set `"transport": "insert_all"`, or remove the key. The
  running drainer keeps its settings until it ends; the next one finishes the
  batch in flight with its load job, then streams the rest. Before you go back
  to a plugin version without this transport, run `bqaa_agy.py flush --all --wait`
  (and check `bqaa_agy.py status` for every workspace whose config uses a
  separate `spool_dir`) until no queue shows a load job in flight, or the rows
  of a batch in flight may load twice.
- **Failures**: a job that refuses a row (reason `invalid`) is not sent
  again: its files go through `insertAll`, which rejects only the bad rows.
  So do the files of a batch whose first upload the endpoint does not take
  (a `404` that is not a BigQuery error, such as the page of a proxy). A
  batch that BigQuery refuses for good, or that keeps failing for
  `max_retry_age_s`, goes to `dead-letter/`; once the cause is fixed,
  `bqaa_agy.py backfill` sends its rows again. When a job may have loaded the
  rows (it could not be followed to its end, or it loaded another number of
  rows), they go to `load-uncertain/` instead, next to `dead-letter/`: a file
  for each file of the batch, with the ID, project and location of the job.
  It holds the rows of that file that could be found: all of them, or, when
  the hooks took the file away while the job ran, the ones found in other
  files. A row of the batch that the hooks write again later is not sent: it
  joins its file in `load-uncertain/`, and a file that was moved away is made
  again there. No command sends these rows again: once the job is known to
  have loaded nothing, move its files to `dead-letter/`, and `backfill` sends
  them. Run `backfill` before you move a file of the same name again: the
  move would replace the first one. A command that sets rows aside there says
  so and reports `"ok": false`, as for dead letters: `flush`, `backfill` and
  `import` exit `1`, and `drain` exits `0`. In `--json` output, each result
  of a load-job drain has `rows_uncertain` and `files_uncertain`,
  `rows_already_handled` and `files_already_handled` for the rows it took out
  of pending files, and the pending files it removed, because the record of
  ended batches lists them, and `rows_already_loaded` for the subset skipped
  specifically as already loaded (see **Rows already loaded**); `flush` adds up
  all five. Those three do not make `ok` false.
- **Mixed settings**: workspaces whose rules choose different transports but
  write to the same table share one queue. The drainer that holds the queue
  sends it its own way, and a batch in flight is finished either way.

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
  `auto_create_table` is not tighten-only: a workspace-local `true` applies even
  when the global config or `BQAA_AUTO_CREATE_TABLE` sets `false`. To keep
  writers from creating the table, leave `bigquery.tables.create` out of their
  BigQuery IAM role
  ([Recipe A](examples/README.md#recipe-a-strict-write-only-ingestion-pre-created-table-recommended-for-teams)).
- **Forbidden in workspace-local files**: `access_token_command`, `spool_dir`,
  `state_dir`, `user_id`, `record_hostname`, `http_endpoint`, and the load-job
  settings (`transport`, `load_job_interval_s`, `load_job_max_bytes`,
  `load_job_project`) are always ignored with a local warning.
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
  and what its later events carry, also when the event it was blocked at names
  no transcript and none was read before: the limits then hold for the one a
  later event names. So it is with a turn blocked only at its `Stop`, or at a
  `SessionStart` while it is still open, as what it wrote may not be read by
  then, or its request not be written yet. The next turn starts as one does
  after a held turn (see below), so it sends nothing the turn before left, nor
  does a late event of that turn, also when the event it was blocked at names
  no execution, or, as a `SessionStart` may, that of the next turn.
- **An unreadable user-global config fails closed too**: A user-global config
  that exists but is refused or cannot be read (anything but a regular file,
  larger than 1 MiB, unreadable, empty, not valid JSON, or not a JSON object),
  whose path runs through a symlink to nothing (for example into a dotfiles
  folder that is not mounted), or whose path's `~` cannot be expanded (for
  example with `HOME` unset), may hold an opt-out or limits for any workspace.
  Until it can be read, tracing is off for every workspace, in `dry_run` and
  `metadata_only`, even with `BQAA_TRACE_ENABLED=true`, and `import` refuses;
  `bqaa_agy.py status` lists the file under `warnings`. `flush`, `drain`, and
  `backfill` send no queued rows meanwhile (`routing_unavailable:`), and leave
  the outbox as it is. A missing file is no refusal. A turn that runs in the
  parent workspace meanwhile is never sent, unless the conversation, or a
  config that can be read, is in `dry_run` or `metadata_only`: then it goes out
  later under those limits.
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
  a transcript, or that runs steps (any but a `SessionStart` or `Stop`) though
  it names none, then leaves a marker, whether or not anything turns tracing on
  by then, as a later event may name another workspace, or the opt-out may be
  lifted. So does an event of a traced conversation that saves none of the
  limits above (one that names no workspace while the user-global config cannot
  be read, or that opts out anywhere but in a child workspace), except a
  `SessionStart` or `Stop`, which only adds to a marker that is there. An event
  that names no workspace is off when only a project rule turns tracing on. It
  leaves no marker as long as the conversation's own workspace and every child
  it ran in are found, can be read and are still traced, none under a stricter
  `dry_run` or `metadata_only` than the conversation keeps already: the next
  event there sends its steps, still dry-run when they ran so. It leaves one
  otherwise, also when the conversation has state in more than one directory,
  as no state then knows every workspace of the turn. As such a turn is held
  even where each workspace is traced, `<state_dir>/errors.log` then gets a
  line that starts `held a turn:` and says in how many directories. It is also
  held as an event of a held turn is (see below) while such a turn waits for a
  turn start in its state, or while what another directory keeps of one cannot
  be shared. An event a policy turns off that cannot open the conversation's
  state, for example as its lock is not free, leaves one as well.

  The marker lists the transcripts such events named (up to 16) and how large
  each was, with a hash of the request of the held turn until an event that
  names the transcript finds it in a line written there since (what else is
  written first, such as a system message or a late reply of the turn before,
  does not count, and the hash stays when more than 16 MiB were written since),
  or of each turn that has yet to write its own (the last 8, each with the start
  of a hash of its `executionId`), the executions its events ran in (the last
  8, by a hash of their `executionId`, but none a `SessionStart` names, as the
  next turn may run in that), and a new random tag each time it is written. One
  that lists no transcript still holds back those executions, and each transcript
  a later event of the turn names (see below). It is kept in the state directory
  the environment gives (`BQAA_STATE_DIR`, or the default one), the usual one,
  whatever `state_dir` a config names, so it is found once that config reads
  again and from any workspace. When the usual one cannot be used, as this user
  cannot write there (for example as it is read-only) or it is no directory of
  this user (such as a file, or one others may write in), the marker is kept in
  the first `state_dir` the user-global config names that can be written (the
  one in its defaults first, then those of its project rules in order), so that
  the events of every workspace keep it in one place, and else in the
  conversation's own. Events look in each of these, but not in one that is no
  directory of this user. The marker is changed and removed only under a lock,
  so that none marked meanwhile is lost: if the lock is not free after a short
  wait, a removal leaves the marker, and a mark goes to the next of these
  directories. When no state directory can be written, for example on a full
  disk or while each of those locks is taken, `<state_dir>/errors.log` gets a
  line that starts `could not keep a held turn:`, and the conversation's
  state, if the event opened it, holds the turn instead: it stays in
  `dry_run` until each transcript of the turn is read to its end, and in
  `metadata_only` for good (see [Known Limitations](#known-limitations)).

  Once the conversation is traced, nothing goes out until its next turn starts,
  and a transcript an event names until then is listed too, or the one its
  state read last, with no size, for one that names none. One held before it
  opens any state of the conversation looks in each one it finds, one at a
  time, and lists the one read last only where each read the same one last.
  The workspaces such an event names, and the `dry_run` or `metadata_only` it
  finds there, are saved all the same, so a turn that starts in a child
  workspace still goes out under the limits of its parent. An opt-out it finds
  is not kept as `metadata_only` when every step the conversation left is one
  of a held turn. A turn starts at
  a `PreInvocation` whose `invocationNum` is `0`, or that has none while its
  request is the last thing its transcript holds, as a late one of the held turn
  would else pass for a turn start. None starts in an execution the held turn
  ran in, as that is a late call or a retry of that turn, and one that has no
  `invocationNum` starts none while its request was written by the last time a
  held event named the transcript (unless the transcript is smaller now, as it
  is then another file), or may be the one the held turn has yet to write
  there. The start of the next turn skips what its transcript holds by
  then. The held turn may still write its last steps, or the rest of a line,
  after that, so everything before the new turn's own request is dropped as
  well, unless the transcript already ended with that request. A
  request written by the last time a held event named the transcript counts as
  the held turn's, even with the same text, and so does one whose line was only
  begun then. A turn that carries no request takes the next one written as its
  own, and waits for a later turn to start while the transcript ends in an
  unfinished line. Each transcript listed is from then on read only once a turn
  starts in it, and from where it ends then, whenever it would be read from its
  start (for example once its saved position is dropped or no longer matches
  it, or another file takes its place while it is read), and where the
  conversation left it before is forgotten. Until then an event that names it,
  as a late one of the held turn, sends nothing it holds and does not end the
  turn in progress. Only one that was empty when a turn started in it is read
  from its start, until the request of that turn is found, and no longer once
  that turn is held or blocked itself and the next one starts elsewhere. One
  that is not there yet, or cannot be found by the name an event gives, counts
  as empty unless a held event found something in it. While the held turn has
  not written its request there, a turn that starts there and whose request may
  be the same (the same text, or either is not known) is held too, as the steps
  of the two could not be told apart. Only that request tells that it is
  written, not what else the transcript grew by. Each line that holds it counts
  for one turn, the first of those that asked the same and have yet to write
  it, whether held or not: so the request of a turn before the held one, which
  may have had no reply or be written late, does not count for the held one.
  Nor does one that was there when the conversation last read the transcript.
  Where it is the last one there, it may as well be that of the new turn, which
  is then held too, unless no held turn known to have a request yet to write
  asked that or did not tell what it asked. A turn held only as it waits for
  another one's request holds back no later turn once that one is written. A
  `PreInvocation` that is blocked before its transcript holds its request may
  start a turn also when it has no `invocationNum`, so that request counts as
  one yet to be written, unless it is a later call of the turn in progress. One
  that names no `executionId` either counts as a turn of its own each time, so
  each such call of a held turn may hold back one more turn that asks the same
  (up to 8 are kept). When another file takes a listed
  transcript's place while it is read, what was read before still goes out. A
  transcript that is a link is never read, on Windows either.

  Once the next turn has started, a late event of a held turn, or of one an
  unreadable config blocked or left in `dry_run`, sends nothing at all, as it
  may carry the text of that turn itself. It is told by the `executionId` of an
  execution that turn ran in (the last 8 are kept); one that carries none cannot
  be told apart (see [Known Limitations](#known-limitations)).

  A conversation may have state in more than one directory, when a project rule
  names a `state_dir` for one of its workspaces. Two names of one directory, for
  example through `..` or a link above it, count as one. Only the state a turn
  starts in skips the held turn, so once the marker is removed a skip record
  (`skip-<digest>.json`, kept where a marker would be) keeps what it listed. A
  state that has not skipped what the record lists sends nothing until a turn
  starts there, which skips it. Such an event adds to the record what an event
  of the held turn holds: the transcript it names and how large that is, the
  request it has yet to write there, and its execution, also when it names no
  transcript: then the one read last, with no size, as how large that is now
  is not known. When that adds a transcript, request or execution the record
  does not hold yet, or a request the record noted is found written by then,
  it takes a new tag, so a state that skipped it waits for its next turn
  start too, and what is left of a turn in progress there is not sent. That
  recurs with each such event until a turn starts in the state it ran in. The
  record takes a new tag as well when it is told, after the size it knew, that
  a transcript it lists is smaller, also empty, as that is another file, and
  keeps the smaller size, 0 for an empty one. A larger size keeps the tag, but
  the record notes it
  until it takes another: a state that skipped the record, but less of that
  transcript, waits for its next turn start as well, unless that is the one it
  reads now, and it read that file as far. It tells that by the path and
  prefix digest it keeps of that file, so under `metadata_only`, which keeps
  neither, it waits. An event blocked in a child workspace, or by the parent
  workspace's config, adds its transcript as well, or the one read last
  when it names none, and its execution, as only the state it ran under holds
  its limits; with no transcript known, the record still holds back that
  execution, and every state that did not skip it. A blocked event adds how
  large the transcript it names is then, also when empty, as a smaller size
  is that of another file there too; a `SessionStart` adds none, as the
  request of the next turn may be written by then. A state that skips the
  record again takes of each transcript it lists the size the record tells,
  none where that is 0, as what is written to an emptied file was not
  skipped, and keeps the size it knew where the record tells none. The state
  of a blocked event that takes the new tag of the record takes a smaller
  size it tells too. Each size a held marker, a skip record or a limited
  turn keeps has a stamp of when an event told it, later than the one told
  before it there, and than each one the marker or record next to it holds, as
  both are written under one lock. Wherever two are merged, as by a turn start,
  by a record that takes a marker or the record of another directory, or to tell
  whether a retry with no `invocationNum` is of the held turn, the size told
  last counts, also a smaller one, as that is another file, so an older size
  kept elsewhere does not hide it. Of two told at once, and of two with no
  stamp, the larger counts, as a held turn may still write what it asked while a
  transcript is no larger than that; one with no stamp counts as told before any
  with one, as one kept before stamps were, or of where a read ended. The
  request a held turn has yet to write is found written only by a size told
  after it was noted, as one told before, or at once, may be of a transcript
  that did not hold it yet. It is looked for once, from the size noted with it
  to the one that counts then, and from the start where a size told since is
  smaller than the one before it; where the transcript is now smaller than that,
  it is another file, and the request stays noted. An event that tells no size
  where it names a request or runs steps, as one that names no transcript, which
  notes it in the one read last, keeps when it noted the request instead, also
  where that was noted already, later than any size or note the marker or record
  next to it holds of that transcript, as how large the transcript was then is
  not known, and the steps it runs may be written after a size told since: a
  size told before, at once, or first since tells nothing of it, and the request
  is looked for only from that first one, or, where that turn is the only one
  held since the state last read the transcript, from where it read to. Where it
  runs steps but names no request, in an execution other than the one whose
  event noted the request, as of a later turn, also where the transcript did not
  grow, the request
  noted is then one that is not known, as what that turn asked is not; one
  that carries no `executionId` counts as of the held turn. So it is where
  the request is noted only in another file than the one the event adds to:
  a held marker or a skip record, wherever it is kept, or the limited turn
  of the state the event opened. What the event adds then says that the
  request is not known, as the two are merged. A note kept only in a state
  the event does not open is not seen, nor one another event writes in
  another directory while this one runs. With the request,
  the marker, the limited turn and the record keep the first 8 hex digits of
  the hash of that execution, which an older version of the plugin reads as
  a request that is not known. So the next turn there whose request may be the
  same waits, and an event of it tells the limited turn or record that noted it
  the size it starts from; the turn after it, once its request is written, goes
  out. A turn start that names no transcript reads none, so it skips the held
  turn only where each one listed is the one read last, no size of that one is
  known, and the request noted there, if any, is known and not the one it asks;
  else it waits, unless a request was written to the one read last since a held
  event told how large it was, or the turn before was only blocked: it then
  starts there, as one that names it. Once it skips the held turn, a transcript
  an event would read from its start is listed too, and read only once a turn
  starts there, which
  skips what it holds by then, until a turn start that names one skips a held
  turn. A turn that starts in one listed of which no size is known, and whose
  request may be the one noted there, waits as well, and looks for its request
  only past what the transcript holds then.
  A clock set back may make a size told since
  count as older. Only sizes that events tell count, so another
  file of the same size put in the place of a listed transcript is not told
  apart. When the first directory
  cannot take the record, as its lock is not free, it goes to the next one,
  and the state of the blocked event then waits for a turn start too, as not
  every state reads that one; when none can, the turn is held (see above). A
  marker a turn start skipped is added, with the requests and executions it
  holds back, only to the record in the first directory, also when it is kept
  in another one, and is removed only then. While that lock is not free, or
  the record the turn start read is kept in another directory, the marker is
  left for a later event of the turn, or the next turn start. Nothing is added
  or removed either while the marker, read again then, is gone, written since
  or cannot be read, as what it holds would be left out of the record. The
  record also keeps the size each was seen with (see above), the request a held
  turn has yet to write there, so a turn that may ask the same is held in
  every state, and the executions of the turns it holds. What a held turn left
  in another of the directories events look in, as the first one could not be
  written then, is added by the next event to the record in the first one that
  can be written now. Only a regular file is added. A record added is removed
  from where it was only if nothing was written to it since it was read, and
  only when it went to the usual directory, the one every state reads. While
  what is there cannot be added, for example as the lock of the record it goes
  to is not free (the record is then not written, as a write another hook
  makes meanwhile would be lost), the event sends nothing, as it cannot tell
  whether it is of that turn. An event that names no workspace, or is blocked,
  sends nothing then as well, and its turn is held rather than added to the
  record. It is held as an event of that turn is, once its own policy and that
  of a child it runs in are applied: the transcript it names and its execution
  are held too, and the workspaces and limits it found are kept. A later event
  adds what is left. The record, like the marker, is written only under their
  lock, and swept like it.

  The other events of that turn, those that name no workspace too, send while
  the marker keeps the tag that turn start read, for example when its lock was
  not free in time to remove it, as long as a skip record read with it had the
  same tag, if any. A skip record read with it that had another tag, a marker
  or record written again since, or one that can no longer be read, holds
  everything back again until the next turn starts, which skips again what its
  transcript holds by then, so the steps of the turn in between are not sent.
  The record takes a new tag whenever a marker or record it has not taken yet
  is added to it, even when that adds nothing new, so a state that skipped it
  skips again at its next turn start. It keeps the tags of the last 8 writes
  it took in whole, so a marker it took, as one that could not be removed,
  counts as skipped for a state that skipped the record.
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

The first seven are in how the hooks follow a conversation. The eighth is the
open part of item 3 in the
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
- **A held turn that no state directory can keep can be uploaded later**: When
  no state directory can be written, for example on a full disk, the hooks
  cannot remember a held turn (see **Held turns** above). They say so in
  `<state_dir>/errors.log` if they can, and if the same conversation goes on
  once tracing is on, they may upload the prompts and replies of that turn. To
  keep those local, start a new conversation. When the state directories could
  be written but none of their locks is free in time, the conversation's state
  holds the turn instead (see **Held turns** above), and the conversation then
  sends no text for good, also of later turns. A state of the conversation in
  another directory is not told. An event that saves nothing in the state
  (see **Held turns** above), or cannot open it either, holds nothing.
- **A late event that carries no `executionId` is not told apart**: Once the
  next turn has started, the hooks tell an event of a held or blocked turn by
  the `executionId` it carries. One that carries none passes for an event of
  the turn in progress and sends what it carries itself, such as the reply,
  the result of a tool, or the request of that turn. A late first call of a
  held turn (`invocationNum` `0`) that carries none may also pass for the
  start of the next turn. So may a retry with no `invocationNum`, in an
  execution of its own, of a held turn that wrote its request only after a next
  turn that asks another started. Before that, an event of a later turn whose
  `PreInvocation` was not seen, which carries none, runs steps and names no
  transcript, passes for one of the held turn, so the request noted stays the
  one of the held turn (see **Held turns** above): a retry of that later turn
  with no `invocationNum` may then pass for the start of the next turn as well.
  The first call of a held turn that carries neither field passes for a later
  call of the turn in progress, where that one names no `executionId` either
  and no `Stop` of it was seen, if it asks the same or does not tell what it
  asks: a next turn that asks the same may then send the reply of the held one.
- **A turn whose start cannot be told waits**: After a held turn, a turn whose
  `PreInvocation` names no transcript, or has no `invocationNum`, and comes
  before its transcript holds its request does not pass for the start of a turn,
  as a retry of the held one looks the same. If every turn of the conversation
  starts so, none goes out after a held one, nor its text, where it has no
  `invocationNum`, after one that was only blocked. Start a new conversation
  then.
- **A `state_dir` that cannot be read holds back every conversation**: A
  `state_dir` the user-global config names that is a directory of this user
  but cannot be read (for example as nobody may list it, or on a network
  mount that went away) may hold a held turn of any conversation. Every
  conversation that runs meanwhile then stays in `dry_run` and
  `metadata_only` for good, as when the usual state directory cannot be
  read. Fix its permissions, or remove it from the config.
- **A held turn in a `state_dir` the config no longer names is not found**:
  A held turn kept in a `state_dir` of the user-global config, as the usual
  state directory could not be used, is not looked for once the config no
  longer names that directory. If the same conversation goes on, the hooks
  may then upload the prompts and replies of that turn. Keep the directory
  in the config while such a conversation goes on, or start a new one.
- **A held turn whose events name no transcript may note no request**: Such a
  turn notes the request it has yet to write in the transcript the
  conversation's state read last (see **Held turns** above), but not where none
  was read yet. An event of it held before it opens any state looks in each
  state of the conversation it finds, and notes none where no state is found,
  the lock of one is not free, or they read different ones last, or one read
  none. A retry of that turn with no `invocationNum`, whatever it asks, may then
  pass for the start of the next turn, and when the turn writes its request only
  after the next turn started, a next turn that asks the same may take it for
  its own: either sends the steps of the held turn that follow it.
- **A held turn whose start was not seen is taken to have written its
  request**: Where no `PreInvocation` of a held turn was seen, and its
  transcript was not empty when an event of it was held, the hooks take its
  request to be written already, before the size they kept, unless another
  execution noted one there (see **Held turns** above). They would else hold
  back every later turn there. When that turn writes its request only later,
  a retry of it with no `invocationNum` may pass for the start of the next
  turn, and send what it asks and the steps that follow.
- **A full state directory holds back a conversation**: The hooks check that
  this user may write in a state directory before they keep a held turn
  there, but not that its disk has room, or what a Windows access control
  list allows. While the first one they may write in cannot be written and
  another keeps part of a held turn, the events of that conversation send
  nothing and are held as those of that turn: once it can be written, the
  next turn start skips the steps they left, which are never sent.
  When a directory turns read-only while it keeps a held turn, the skip
  record counts that turn as skipped for its last 8 writes only: past those,
  the next turn start skips again, and the steps of the turns in between are
  not sent.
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
- **Queues go by the configs of the time they are sent**: Queued rows do not
  record the `http_endpoint` or `spool_dir` they were queued for, so `flush`,
  `drain`, `import --flush`, `backfill`, and the hooks before they start a
  drainer route a queue by the environment and global config of that moment.
  After a change to either, rows queued before it go to the endpoint the
  configs give now, or stay queued. A drainer that is already running keeps
  sending until its queue is empty or its `--deadline` (600 s by default)
  passes. While a queue would be left, or the global config cannot be read, the
  hooks start no drainer, and its rows wait for `flush`. `scripts/drainer.py`
  without `scripts/config.py` keeps every queue while a project rule sets an
  `http_endpoint`.
- **A shell's `BQAA_ACCESS_TOKEN` goes to every endpoint**: That token comes
  before the `access_token_command` of every config, so `flush`, `drain`,
  `import --flush`, and `backfill` run where it is set send it with every
  queue they send, whatever `http_endpoint` the configs of the queue give.
  Unset it to send each queue with the token command of its config.
- **A load-job drainer chain does not see changes made only in the
  environment**: A load-job drainer that ends with rows waiting starts the
  next with its own environment, and only a change to the config file it
  started with ends that chain. A setting changed only in an environment
  variable, such as `BQAA_TRANSPORT=insert_all`, may not apply while rows keep
  waiting. Change it in `~/.gemini/config/bqaa.json` instead: the chain then
  ends when its running drainer ends.
- **A load-job file that cannot be used holds its queue**: While the batch
  file of a queue (`.load_batch.json`) or its record of ended batches
  (`.load_completed.json`) cannot be read, is not a regular file, or was
  written by a newer version of the plugin, no row of that queue is sent,
  whatever the transport. The drainer looks again every second until its
  deadline, then ends with `timeout` and starts no next drainer. `status` and
  `doctor` report a batch file they cannot read; they do not read the
  record. Fix the file's permissions, or upgrade the plugin. Deleting either
  file lets the queue go on, but rows that were already loaded may then load
  again.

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
- **Passwords in short flags (best effort)**: `-p`, `-u`, and `-a` mean other
  things to most programs, so they are redacted only for `curl` (`-u`, `-U`,
  `--user`, and `--proxy-user`; the user name stays), `mysql`, `mysqldump`,
  `mariadb`, `mariadb-dump`, `sshpass`, `docker login`, and `podman login`
  (`-p`), and `redis-cli` and `valkey-cli` (`-a`). A word after `mysql -p `
  counts as the password, even when it is a database name. Not caught: short
  flags of other programs, a program and its flags in separate strings
  (`["mysql", "-pPW"]`), flags after an unquoted `$(...)`, single quotes nested
  more than two levels deep, and a key given as the `curl` user name
  (`-u KEY:`). Pass secrets in environment variables, option files, or standard
  input instead, or use `privacy_mode = "metadata_only"`.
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
  `error_code`, `agy_project`, and `tags`. The `user_id` column is kept too, and
  still records your OS username by default. To record another value, set
  `user_id` in `"defaults"` or a project rule of the global config, or set
  `BQAA_USER_ID`.
- **An unrecognized `privacy_mode` fails closed**: A value other than `full` and
  `metadata_only`, such as `metadata-only`, counts as `metadata_only` in every
  config layer and in `BQAA_PRIVACY_MODE`. `status` lists it under `warnings`,
  and the `privacy_mode` check of `doctor` fails, or only warns while tracing is
  off. A null or blank value counts as not set.
- **Local hook state & spool directory safety**: the per-conversation state
  file under `state_dir` keeps the agent's latest reply only for the `Stop`-time
  `AGENT_RESPONSE` fallback: redacted and capped like row content, or just its
  byte count under `metadata_only`. Prompts are kept only as short hashes for
  deduplication. To time model calls, the state also keeps the start times and
  the call and step numbers of recent calls, short hashes of their IDs, model
  names, and prompts, and under `full` a short hash of each reported reply and
  of each reply read before its report (none under `metadata_only`, nor of a
  reply that redaction changes), but no text. Spool and per-UID temp
  base directories are created `0700`;
  user-owned legacy `0755`/`0775` directories are automatically self-healed to
  `0700`, while symlinks, foreign-owned directories, and world-writable
  (`0777`) spool or base directories are refused with a `chmod 700` recovery
  hint.

## Operator CLI (`scripts/bqaa_agy.py`)

Use [`scripts/bqaa_agy.py`](scripts/bqaa_agy.py) (or the optional setup skill
in [`skills/bqaa-setup/SKILL.md`](skills/bqaa-setup/SKILL.md)) to manage
configuration, inspect spool health, and backfill transcripts.

The commands below use the repository checkout path
(`plugins/antigravity/scripts/bqaa_agy.py`). When running from an installed
plugin outside a checkout, invoke
`~/.gemini/config/plugins/bigquery-agent-analytics-antigravity/scripts/bqaa_agy.py`
instead:

```bash
# Guided onboarding wizard (interactive prompts, or non-interactive with location, retention, and smoke check)
python3 -B plugins/antigravity/scripts/bqaa_agy.py init --workspace /path/to/workspace
python3 -B plugins/antigravity/scripts/bqaa_agy.py init \
  --workspace /path/to/workspace --project my-gcp-project --dataset agent_analytics \
  --location US --partition-expiration-days 90 --non-interactive --json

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

# Validate manifest, hooks, directory permissions, config, credentials, and dead-letter rows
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
# To override the inferred ID, pass --conversation-id with a nonblank value.
# The override requires exactly one transcript. Omit it for batch imports.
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
file. A missing file starts a new config. One that exists but cannot be read
(the [security boundary](#workspace-security-boundary-safe-by-default-tighten-only)
section lists the reasons, such as invalid JSON) may hold opt-outs or limits, so
they refuse it: they exit `1`, name the file, and leave it as it was. Fix that
file, or move it away to start a new config, then run the command again. A path
such as `missing/../bqaa.json` counts as the `bqaa.json` that it leads to once the
save has created `missing`. The new file replaces a symlink at that path; the file
it pointed to stays as it was.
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

`enable --local` writes `--gcp-project` (or `--project`), `--dataset`,
`--table`, and `--location` only when the global config turns
`allow_workspace_destination_override` on for the workspace: with `true` in
the project rule that applies to it or, when that rule does not set it, at the
top level or in `"defaults"`. A workspace-local config sets no destination
otherwise, so without it `enable --local` refuses these flags: it exits `1`,
changes no file, and gives the same command without `--local`, which saves the
destination and the other settings given in the workspace's project rule.
While the global config cannot be read, whether it turns the override on is
unknown, so `enable --local` refuses these flags without a command, as
`enable` without `--local` refuses that file too: fix the file first (see
the `warnings` of `bqaa_agy.py status --json`). In every scope, `enable`
refuses a destination flag with a blank value, such as `--dataset "$DATASET"`
with `DATASET` unset, and asks for a non-empty value or no flag, so a missing
value never falls back to the default destination unnoticed. It also refuses a
project, dataset, table, or location name that is not valid, such as the dataset
`agent-analytics` (dataset names take no hyphens): it exits `1` and changes no
file. `doctor` fails `config_resolution` when the settings in effect hold such a
name, from a config file or the environment (a warning while tracing is off),
and `doctor --live` then gets no token and sends no request, unless only the
location is not valid: no request uses it.

Config files larger than 1 MiB are not read. A change that takes a file over that
size is saved all the same, and a note says so. Files are saved indented, and the
global one with non-ASCII text as `\u` escapes, so a compact file can grow past
the limit with any change. A workspace-local config that large turns tracing off
for its workspace. A global one turns it off for every workspace, as any global
config that cannot be read does, even with `BQAA_TRACE_ENABLED=true`. Remove
entries you no longer need to make the file smaller.

When `disable` cannot read or save the global config, or a workspace-local
one, it exits `1` and says how to stop tracing meanwhile: set
`BQAA_TRACE_ENABLED=false`, or, for one workspace, use the other file
(`disable --local` when the global config fails, `disable` without `--local`
when the workspace-local one does). A command that an error suggests is on a
line of its own, shown whole with its exact spacing however long. It has a
`--config` whenever `--config` was given, so that it changes the same config. A
path may be private, so the placeholders `<workspace>` and `<config>` stand for
the files; only a message that names the workspace anyway (a missing destination
in `import`, and the notes and the destination refusal of `enable --local`) has
its path in the command. When that path, or a value the command repeats, holds a
secret, a character that is not shown or that a copy may lose (a control,
zero-width, bidi, or joining character, as in some emoji), or on Windows a `%`,
`$`, backquote, or curly quote, the message says what to do instead of giving a
command. Paths and values are quoted for the shell: with POSIX quoting, or on
Windows with double quotes if they hold whitespace or a `cmd.exe` special
character such as `&` or `^`. A value that starts with `-` follows its option
after `=` (as in `--tag=-k=v`), so it is not read as another option.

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

`enable --dry-run` writes `dry_run: true` to the selected config. Check
the effective settings printed by `enable` or `status` because environment
overrides can change what the hooks use. If the destination shows
`<unset>` for the project, supply `--gcp-project` when enabling tracing
for the workspace or globally.

Use `init --dry-run` to preview setup without writing the config or sending
a smoke event.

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
  `location` and `privacy_mode` are written only when `--location` /
  `--privacy-mode` is passed or a value is typed.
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
  passed or typed. An invalid `partition_expiration_days` is not copied, and an
  unrecognized `privacy_mode` is saved as `metadata_only`, as it counts. An
  entry that another rule would shadow is refused; edit or remove that rule in
  the config file, since global `defaults` cannot override a project rule.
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
`dead-letter/`, and `deferred`, where rows wait for a load-job batch to come
due or its job to end), while exit code `1` indicates an operational, timeout,
or lock failure (`error`, `timeout`, `locked`). In `--json` output,
`"ok": true` is reported only when the pass finished cleanly with no retries,
dead-letters, or rows set aside in `load-uncertain/` (`ok`, `idle`, or
`dry_run`), so scripts requiring zero-retry / zero-dead-letter guarantees
should check `ok`, not `outcome`: a drain that only sets rows aside in
`load-uncertain/` keeps the outcome `idle` and reports `"ok": false`.

`flush`, `drain`, `import` and `backfill` require a finite, non-negative
`--timeout` in seconds. An invalid timeout fails before the command changes
the queue, including when `import --flush` would enqueue rows before sending.

`bqaa_agy.py flush` waits at most 2 s (or `--timeout`, if shorter) for a
destination's `.drainer.lock`. If a background drainer holds it longer, that
destination reports `outcome: "locked"` and `flush` exits `1`. Pass `--wait` to
wait for the running drainer instead; `--timeout` (default `30`) then becomes
one budget shared by every lock wait and drain, across all destinations with
`--all`:

- Once a lock frees, `flush` drains whatever the other drainer left and merges
  any rows the peer delivered, dead-lettered, or set aside in
  `load-uncertain/` while waiting. If that drainer already sent everything
  cleanly, the destination reports `ok` (with the peer's `rows_sent` and
  `files_drained`) and `flush` exits `0`; if the peer dead-lettered rows, set
  rows aside in `load-uncertain/`, or hit an error, `flush` reports those
  dispositions and exits `1`.
- A lock still held at the deadline reports `outcome: "locked"` with
  `last_error: "lock_wait_timeout"`. A destination reached after the budget is
  spent is counted but not locked or drained, and reports `outcome: "timeout"`
  with `last_error: "drain_timeout"` when rows remain. Both cases exit `1`.
- In `--json` output each destination adds `lock_wait_s` and
  `lock_wait_timed_out`, and a top-level `wait` object summarizes them
  (`timeout_s`, `lock_wait_s`, `locked_destinations`).
- Locks are polled every 50 ms. An insert already in flight can finish shortly
  after the deadline.
  Where `fcntl.flock` is unavailable (for example, on Windows) there is no lock
  to wait for, so `--wait` never blocks on one.

`bqaa_agy.py backfill` takes the same lock before it moves the files in
`dead-letter/` back into the queue, and waits for it at most 2 s (or
`--timeout`, if shorter). While another drainer holds it, `backfill` replays
nothing and exits `1`; run it again once that drainer has ended
(`flush --wait` waits for it).

The queue of a BigQuery table holds the rows of every workspace that writes to
it, and the `http_endpoint` they are for depends on the workspace: a project
rule can set one, and other workspaces use `"defaults"` or
`BQAA_HTTP_ENDPOINT`. So every command that sends queued rows (`flush`, with
or without `--all`, `drain`, `import --flush`, and `backfill`) sends each queue
with a config that writes to its table, out of the global config's project
rules, the config of a workspace that no rule applies to, and the one of the
current workspace, each with the current environment. Only the configs that
queue rows in the queue's spool directory count: a config whose `spool_dir` is
another directory, once links are resolved, never wrote there, but one whose `~`
cannot be expanded may have. A config whose spool directory is not set (no
`spool_dir` of its own or in `"defaults"`, and no `BQAA_SPOOL_DIR`) counts in
the `spool` folder of every host plugin data directory
(`~/.gemini/*/plugin_data/bigquery-agent-analytics-antigravity`) and in the
one in the temp directory, as the hooks queue rows under the `PLUGIN_DATA` of
the host that runs them. The hooks may also run without the shell's
`BQAA_SPOOL_DIR`, so the configs count as they are without it too. A project
rule writes to the table it names even
while it is off, as it may have queued rows before; another config does while
its tracing is on. `BQAA_TRACE_ENABLED=false` stops new rows, not the ones
queued before, so the configs count as they would without it. When none of them
names a table, its rows are from before, and every config that names it counts.
Where they all use one `http_endpoint`, or `BQAA_BIGQUERY_API_BASE` sends every
request to one place, every queue is sent as before, unless the global config
cannot be read (see below). Otherwise a queue goes to the `http_endpoint` of
the configs that write to its table, with the current workspace's config (its
token command included) when that is for the same endpoint, as before, or else
with one of theirs, one whose tracing is on when there is one, as the token
command of a rule that is off may be out of use.
It is left as it is instead, and when it holds rows it reports
`outcome: "error"`, the command exits `1`, and the text output counts it on a
`Left queued:` line, when:

- configs with different `http_endpoint` values write to its table, or may.
  `last_error` starts with `endpoint_conflict:` and says which case it is:
  - configs that are on disagree. Give them one `http_endpoint`, or separate
    tables. A workspace that `BQAA_TRACE_ENABLED=false` or its workspace-local
    config turns off counts as on while its project rule is on, as either stops
    new rows, not the ones queued before.
  - the configs that are on agree, but a project rule that is off names the
    table with another `http_endpoint`. It may have queued rows there before,
    and rows do not record their endpoint, so they could reach one that their
    owner never chose, such as a private or regional endpoint. Give the configs
    one `http_endpoint`, or remove the rule that is off; the rows it queued
    then go to the other endpoint.
  - a config with another `http_endpoint` turns
    `allow_workspace_destination_override` on, which lets a workspace choose
    its table, so it counts for every table in its spool directory when it is
    a project rule or its tracing is on, or while `BQAA_TRACE_ENABLED=true` is
    set. Give the configs one `http_endpoint`, give that config a `spool_dir`
    of its own, or turn the override off in it.
- no config names its table in its spool directory, while the configs use more
  than one `http_endpoint`: `endpoint_unknown:`. Flush it from the workspace
  that queued it (`flush --workspace <dir>`).
- configs with different `transport` or load-job settings (`load_job_project`,
  `load_job_interval_s`, `load_job_max_bytes`) turn
  `allow_workspace_destination_override` on in the same spool directory, and no
  config names its table directly: `transport_conflict:`. Give those configs the
  same transport and load-job settings, give them separate `spool_dir` values,
  or flush from the workspace that queued it (`flush --workspace <dir>`).
- the global config cannot be read, so the rules that may set an endpoint are
  unknown, or `scripts/config.py` is missing while a rule sets one:
  `routing_unavailable:`. An unreadable global config holds every queue even
  with `BQAA_BIGQUERY_API_BASE`, as the file may also turn tracing off or set
  `dry_run`. `flush`, `drain`, and `backfill` then look for the queue where the
  settings that can be read put it: a `dry_run` they set, or a workspace-local
  config that cannot be read, still makes the command a dry run, which sends
  nothing. `flush` and `backfill` also leave the outbox as it is until the file
  can be read, as its rows get the `privacy_mode` in force as they are queued.

The hooks check a queue this way, with their own environment, before they start
a background drainer for it, and start none for a queue that would be left, or
while the global config cannot be read: its rows wait for a `flush` that can
send them. They pass `--routed` to a drainer they start, which then skips the
check, as the endpoint and table it is given would hide a conflict. When the
check stops them, they write the table, the reason, and what to do to
`errors.log` in the state directory, with no path, at most once an hour for
each table and reason. `status` shows the same as `upload held`
(`upload_held` in `--json`, `null` while nothing is held), and `doctor` fails
`queue_routing`, or warns while the workspace does not trace; both check with
the shell's environment, which may differ from the hooks'. Both skip the check
for a workspace without a destination, as the hooks queue nothing for it, and
without `scripts/config.py`, which the hooks need; `status` also skips it
while it cannot read the spool. `scripts/drainer.py` run by hand checks its
queue unless `--routed` is given, and prints the
`Left queued:` line to stderr. When it sends the queue with another config, its
`--batch-size`, `--max-batch-bytes`, `--max-retry-age`, `--http-timeout`, and
`--partition-expiration-days` apply to that config too.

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
the plugin sends to BigQuery, and that a model call has a `latency_ms` only when
its transcript step gives one. Choose with `--source dry-run|spool|state`,
`--session <id>`, or `--transcript <file>` (a transcript or one spool envelope
`.json`). Each event shows its `event_type`, `trace_id`, token and cache counts,
tool, exit code, latency, and a preview of its payload. Spool rows are listed in
the order they happened. A transcript row's `timestamp` is when its step was
created, in whole seconds, so it can be earlier than that of a hook row listed
above it, such as the `TOOL_STARTING` row of the same call. A provisional
`TOOL_COMPLETED` row (`attributes.transcript_pending`) is hidden once a
compatible non-denied transcript row for that call is present, matched by
invocation, span or call id, step index, tool, and outcome (when not matched by
exact invocation and span or call id), whereas the SQL views collapse
`TOOL_COMPLETED` rows per `(session_id, step_index)`, preferring non-provisional
rows; the header line
and `provisional_hidden` in `--json` count the hidden rows. A provisional row
that is still listed, a model call's hook row included, has `provisional=yes`;
`tail` prints the transcript row as a new event when it comes. The preview masks the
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
  distinct `event_id`. It has the `exit_code`, and the `ERROR` status of a
  non-zero one, when the hook's own tool result gives the code. Once the
  transcript step flushes, a subsequent hook or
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
  QUALIFY event_id IS NULL
    OR ROW_NUMBER() OVER (PARTITION BY event_id ORDER BY timestamp ASC, IF(event_type = 'LLM_ERROR', 0, 1) ASC) = 1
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
| Zero rows in BigQuery | Plugin is off by default (`enabled: false`), `BQAA_TRACE_ENABLED=false`, an unrecognized value for either, or a config file that cannot be read (a global one keeps tracing off even with `BQAA_TRACE_ENABLED=true`) | Run `bqaa_agy.py status --json` to inspect `enabled`, `source_chain`, and `warnings`, and fix a value or config file the warnings name; enable in global config with `bqaa_agy.py enable --workspace <dir> --gcp-project ... --dataset ...` (or `BQAA_TRACE_ENABLED=true`). Workspace `.agents/bqaa.json` is tighten-only and cannot turn tracing ON alone. |
| `credentials_detected` fails in `doctor`, or auth errors in `status` | No usable credential source, an expired token, or an `access_token_command` whose executable cannot be found | Run `gcloud auth application-default login`, set `BQAA_ACCESS_TOKEN`, or fix `access_token_command` (an explicit command replaces the built-in chain, so remove it to fall back to ADC/`gcloud`). |
| Rows moved to `dead-letter/` on `403`, or `dead_letter` fails in `doctor` | Caller lacks `bigquery.tables.updateData`, or billing is not enabled for the project, so BigQuery refuses streaming inserts (both permanent). `live_bigquery` can still pass, as `doctor --live` only reads metadata | See `last error` in `status` or `doctor`, kept until a row is delivered. Grant dataset/table write IAM or enable billing, then run `bqaa_agy.py backfill`. Rate-limit `403`s (`rateLimitExceeded`/`quotaExceeded`) retry automatically without dead-lettering. |
| `404` dataset not found | BigQuery dataset does not exist yet | Create the dataset (`bq mk --dataset ...`) and run `bqaa_agy.py backfill`. Missing `agent_events` tables inside an existing dataset are auto-created by default. |
| `import` exits `1` with `import refused` | Tracing is off for the workspace: never enabled, opted out (in the global config or with a workspace-local `"enabled": false`), a workspace-local config that cannot be read, a global config that cannot be read (even with `BQAA_TRACE_ENABLED=true`), or `BQAA_TRACE_ENABLED=false` | Run `bqaa_agy.py status --json` to inspect `enabled`, `source_chain`, and `warnings`; enable the workspace or fix the file named in the warnings (or set `HOME` when the global config path's `~` cannot be expanded), or pass `--dry-run` to preview the rows. |
| `enable` or `disable` notes that the file `is now over the 1048576-byte limit` | The change was saved, but a config file larger than 1 MiB is not read: the global one turns tracing off for every workspace, even with `BQAA_TRACE_ENABLED=true`, and a workspace-local one for its workspace | Remove project rules, tags, or other entries you no longer need from the file. |
| Need immediate disable / rollback | Emergency pause or uninstall | Export `BQAA_TRACE_ENABLED=false`, run `bqaa_agy.py disable --global`, or run `agy plugin disable bigquery-agent-analytics-antigravity`. To remove the plugin and its local data, see [Uninstall](#uninstall). |
