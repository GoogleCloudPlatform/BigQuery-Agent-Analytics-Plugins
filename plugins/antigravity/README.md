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
- **Model call latency**: `latency_ms.total_ms` of an `LLM_RESPONSE` row is the
  wall time from the call's `PreInvocation` hook to its `PostInvocation` hook
  (for rows from `import`, which have no hooks, see below). Only the row of a
  reply's transcript step can have it, never a hook row, so a call has it at
  most once. A row is written either way, and nothing else in it depends on the
  latency. An error in the timing code leaves latencies empty and is noted in
  `errors.log`.

  A written row is not corrected, so a time is only given when everything known
  by then speaks for it. In practice these calls have one: **the last call of a
  turn, whose reply asks for no tools**, in both privacy modes. For the first
  call of a conversation, the plugin must also have seen its `SessionStart`. All
  other calls have an empty `latency_ms`.

  A reply has a time only if all of this holds:
  - **It is read in time**: by the call's own `PostInvocation` if the report
    gives the reply's text, or by the `Stop` right after it. Until then, the rest
    of the call's part can still come, such as the reply of a retry. Any other
    hook in between ends the wait, and so does a `Stop` with an error, with a
    `terminationReason` of `ERROR`, `FAILED`, `INTERNAL_ERROR` or `ABORTED` or
    one that contains `CANCEL` (such as `USER_CANCELED` or `CANCELLED_ERROR`),
    or with a `finalModelOutput` that is cut short or changed by redaction. A
    `Stop` with `finalModelOutputTruncated` or any `truncatedFields` (or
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
  - **The two hooks agree** on `invocationNum`, `executionNum`, `executionId` and
    model, and give no different prompt. A model that only one of them gives is a
    difference. If neither gives one after an earlier call did, the call has no
    time: its hook rows name that earlier model, which the dedup view can give to
    its reply. No tool hook comes between them, the report has no error, and the
    time is not negative and at most 1 h.
  - **The step and its finished row agree with the hooks**: the step's index,
    text, thinking and `created_at`, and the row's model and `call_index`. The
    `Stop`'s `finalModelOutput`, if it has one, is the step's text. A report
    with a thinking but no text is not that of a step with a text. No text or
    thinking in the step or the report is cut short or changed by redaction, and
    the report gives no output tokens without an output text, nor thought tokens
    without any text. After the first part of a conversation that was not
    ordinary, each later reply also needs a `created_at`.
  - **The row has room** for it under `max_row_bytes`.

  Under `metadata_only`, nothing about a reply's text is saved, and an equal
  byte count proves nothing. So a reply that only the `Stop` reads has no time
  there if the report had a text. Nor does the call after a reply that a tool's
  hooks read before its report, if that report has a text or a thinking.

  These have no time either, for example: calls whose hooks give no
  `initialNumSteps`; a failed call, its retry, and often the call after them; a
  call after a tool that has no hooks; and calls whose step comes after the
  turn's `Stop` or never. After a lost or damaged state file, a changed
  `privacy_mode`, or a replaced transcript, the first call is not timed.

  A time includes the delays of the two hooks. It can still be wrong if nothing
  that was read by then shows the problem:
  - if the report of one attempt and the start of its retry are both lost and
    both name the same `initialNumSteps`, the retry gets the time since the
    first start;
  - if the state directory is deleted during a conversation's first call, and
    both `SessionStart` and the call's start come again before any step but the
    prompt is written, the call gets the time since that later start;
  - if a call is cut off and tried again without hooks, and neither its report
    nor the `Stop` gives the reply's text, its first, incomplete reply can get
    the time if the `Stop` reads it before the error or the second reply is
    written;
  - a tool that runs within a call without hooks counts, if neither the reply
    nor the report lists it and its step is not written yet;
  - a reply of another call that stands exactly where the call's own reply
    belongs is taken for it, unless its text, model, `call_index` or
    `created_at` says otherwise. `created_at` often has only whole seconds, and
    not every report has a text.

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
  total, the row has no time, and error rows never have one. Antigravity's own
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
  time in `timed_requests`. A reply that is cut short (`[TRUNCATED]` or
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
  A step that the hook times is never an echo. After an upgrade, run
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
  model step written before that hook), so no step before that start is the
  report's. Nor is an `ERROR_MESSAGE` step that repeats an echo, both when the
  same hook reads the echo and when the step names it in
  `attributes.error_of`: it is the echo's. Nor is the step at which the call
  of an earlier report starts when it says the error that the report gives
  alone, by its digest: it is that report's, also when that report wrote no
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
    after the last model step written so far. Under `full`, when that start
    falls between an echo and its `ERROR_MESSAGE` step, the message is not
    paired with the echo, so the failure counts twice
    (`test_echo_and_message_count_twice_when_a_call_starts_between`).
  - Under `full`, when the `PreInvocation` hook of a call gives no
    `initialNumSteps` before any model step is written, the hook knows no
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
  - A step that the hook times stays an `LLM_RESPONSE`, even if a later step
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
   (`BQ_TABLE`), `BQAA_AGY_PROJECT`, `BQAA_PRIVACY_MODE`, `BQAA_DRY_RUN`,
   `BQAA_AUTO_CREATE_TABLE`, `BQAA_PARTITION_EXPIRATION_DAYS`, `BQAA_USER_ID`,
   `BQAA_ACCESS_TOKEN`, `BQAA_ACCESS_TOKEN_COMMAND`, `BQAA_SPOOL_DIR`,
   `BQAA_STATE_DIR`, `BQAA_HTTP_ENDPOINT`. `PLUGIN_DATA` is not one of them: it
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
  `state_dir`, `user_id`, `record_hostname`, and `http_endpoint` are always
  ignored with a local warning.
- **Unreadable workspace-local files fail closed**: A workspace-local file that
  is present but refused or unreadable (for example a symlink, invalid JSON,
  merge conflict markers, or a UTF-8 byte order mark) turns tracing off for that
  workspace, and `bqaa_agy.py status` lists it under `warnings`.
- **An unreadable user-global config is ignored**: While the user-global config
  exists but is refused or cannot be read (not a regular file, larger than
  1 MiB, unreadable, empty, not valid JSON, or not a JSON object), its path runs
  through a symlink to nothing (for example into a dotfiles folder that is not
  mounted), or its path's `~` cannot be expanded, none of its settings or
  project rules apply, opt-outs included. Tracing is then off by default, but
  with `BQAA_TRACE_ENABLED=true` and a destination in the environment the hooks
  go on under the settings that can be read. `bqaa_agy.py status` lists the file
  under `warnings`, and `import` refuses until it can be read. Set
  `BQAA_TRACE_ENABLED=false` to stop tracing meanwhile.

### Known Limitations

The first two are in how the hooks follow a conversation and are tracked in the
[held-turn follow-up issue](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/issues/251).
The third is the open part of item 3 in the
[earlier follow-up issue](https://github.com/GoogleCloudPlatform/BigQuery-Agent-Analytics-Plugins/issues/243).

- **Turns that ran while tracing was off can be uploaded later**: The hooks skip
  the events of a workspace that is opted out, under the kill switch, or whose
  workspace-local file cannot be read, but they do not remember which turns they
  skipped. If the same conversation goes on once tracing is back on, they read
  its transcript from where they stopped and also upload the prompts and replies
  of the skipped turns. To keep those local, start a new conversation when you
  turn tracing back on.
- **A short-lived read failure can keep a conversation in dry-run**: When the
  file of the workspace a conversation began in cannot be read, and an event
  meanwhile comes from a child directory or names no workspace, the conversation
  keeps the `dry_run` and `metadata_only` that file fails closed to. Its later
  events then stay in the local dry-run spool, without their text, even once the
  file is fixed. A new conversation is not affected.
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
`enable` without `--local` would replace that file: fix the file first (see
the `warnings` of `bqaa_agy.py status --json`). In every scope, `enable`
refuses a destination flag with a blank value, such as `--dataset "$DATASET"`
with `DATASET` unset, and asks for a non-empty value or no flag, so a missing
value never falls back to the default destination unnoticed.

Config files larger than 1 MiB are not read. A change that takes a file over that
size is saved all the same, and a note says so. Files are saved indented, and the
global one with non-ASCII text as `\u` escapes, so a compact file can grow past
the limit with any change. A workspace-local config that large turns tracing off
for its workspace. A global one is ignored as a whole, opt-outs, `dry_run`, and
`privacy_mode` included: tracing is then off, except where
`BQAA_TRACE_ENABLED=true` turns it on. Remove entries you no longer need to make
the file smaller, or set `BQAA_TRACE_ENABLED=false` to keep tracing off.

When `disable` cannot save the global config, or cannot read or save a
workspace-local one, it exits `1` and says how to stop tracing meanwhile: set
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
request to one place, every queue is sent as before. Otherwise a queue goes to
the `http_endpoint` of the configs that write to its table, with the current
workspace's config (its token command included) when that is for the same
endpoint, as before, or else with one of theirs, one whose tracing is on when
there is one, as the token command of a rule that is off may be out of use.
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
- the global config cannot be read, so the rules that may set an endpoint are
  unknown, or `scripts/config.py` is missing while a rule sets one:
  `routing_unavailable:`.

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
workspace-local config is refused or cannot be read, or under the
`BQAA_TRACE_ENABLED` kill switch, it exits `1`, names the reason, and enqueues
nothing, before it reads any transcript or checks the destination. The message
says how to turn tracing on without dropping a limit: when only the
workspace-local config opts out, it says to remove that opt-out by hand, and when
the rule of a parent folder applies, to repeat the limits of that rule in the new
one, as a project rule replaces the one of a parent folder. It is
stricter than the hooks while the user-global config cannot be read: that file
may opt the workspace out, so `import` refuses every workspace, even with
`BQAA_TRACE_ENABLED=true`. `--dry-run` still previews the rows, writing nothing,
with a note that they would not be enqueued. When the config turns on `dry_run`
(for example `BQAA_DRY_RUN=true` or a workspace-local `"dry_run": true`), the
rows go to the local dry-run spool and are never uploaded: the output reports
`dry_run: true` and says so, `--flush` is skipped with a note, and no BigQuery
destination is needed. Like `status`, `import` and `init-views` also print the
warnings found while loading the config (`warnings` in `--json` output).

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
| Zero rows in BigQuery | Plugin is off by default (`enabled: false`), `BQAA_TRACE_ENABLED=false`, or a config file that cannot be read | Run `bqaa_agy.py status --json` to inspect `enabled`, `source_chain`, and `warnings`, and fix a config file the warnings name; enable in global config with `bqaa_agy.py enable --workspace <dir> --gcp-project ... --dataset ...` (or `BQAA_TRACE_ENABLED=true`). Workspace `.agents/bqaa.json` is tighten-only and cannot turn tracing ON alone. |
| `credentials_detected` fails in `doctor`, or auth errors in `status` | No usable credential source, an expired token, or an `access_token_command` whose executable cannot be found | Run `gcloud auth application-default login`, set `BQAA_ACCESS_TOKEN`, or fix `access_token_command` (an explicit command replaces the built-in chain, so remove it to fall back to ADC/`gcloud`). |
| Rows moved to `dead-letter/` on `403` | Caller lacks `bigquery.tables.updateData` (permanent permission error) | Grant dataset/table write IAM, then run `bqaa_agy.py backfill`. Rate-limit `403`s (`rateLimitExceeded`/`quotaExceeded`) retry automatically without dead-lettering. |
| `404` dataset not found | BigQuery dataset does not exist yet | Create the dataset (`bq mk --dataset ...`) and run `bqaa_agy.py backfill`. Missing `agent_events` tables inside an existing dataset are auto-created by default. |
| `import` exits `1` with `import refused` | Tracing is off for the workspace: never enabled, opted out (in the global config or with a workspace-local `"enabled": false`), a workspace-local config that cannot be read, a global config that cannot be read (even with `BQAA_TRACE_ENABLED=true`), or `BQAA_TRACE_ENABLED=false` | Run `bqaa_agy.py status --json` to inspect `enabled`, `source_chain`, and `warnings`; enable the workspace or fix the file named in the warnings (or set `HOME` when the global config path's `~` cannot be expanded), or pass `--dry-run` to preview the rows. |
| `enable` or `disable` notes that the file `is now over the 1048576-byte limit` | The change was saved, but a config file larger than 1 MiB is not read: the global one is ignored as a whole, and a workspace-local one turns tracing off for its workspace | Remove project rules, tags, or other entries you no longer need from the file. While the global one is that large, use `BQAA_TRACE_ENABLED=false` to keep tracing off where the environment turns it on. |
| Need immediate disable / rollback | Emergency pause or uninstall | Export `BQAA_TRACE_ENABLED=false`, run `bqaa_agy.py disable --global`, or run `agy plugin disable bigquery-agent-analytics-antigravity`. |
