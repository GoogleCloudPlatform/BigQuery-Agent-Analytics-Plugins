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
| [`tests/test_config.py`](tests/test_config.py) | Off-by-default resolution, `BQAA_TRACE_ENABLED=false` kill switch, workspace-local precedence (`.agents/bqaa.json` > `_agents/bqaa.json` > `.bqaa.json`), longest-prefix matching with path-boundary safety, fail-closed ties between equally specific project keys (`~` and trailing-separator spellings, symlink aliases) in both resolvers, ranking a rule that leaves `enabled`, `dry_run`, or `privacy_mode` out by the value it inherits from environment variables, `defaults`, or the built-in defaults (an explicit `enabled: false` outranking a rule that only stays disabled, and `BQAA_TRACE_ENABLED=true` enabling one that names a project directly, through what it inherits, or through the workspace-local config when a top-level, `defaults`, or the rule's own valid `allow_workspace_destination_override` allows it, in tied and disjoint-space matches alike, but never through a refused, unreadable, malformed, or shadowed workspace-local file or a blank or non-string project), a workspace-local `dry_run` never changing which tied rule applies nor replacing an opt-out or `metadata_only` of a workspace reached through symlinks, `refused` marking only a resolution whose workspace-local config failed closed, a global config that cannot be read (also through a symlink to nothing, at the file or a folder above it), or whose `~` cannot be expanded, turning tracing off, `metadata_only`, and dry-run in both resolvers even with `BQAA_TRACE_ENABLED=true` while keeping apart what the readable layers set (a missing or passed-in global config is no refusal), skipping project keys whose `~user` cannot be expanded (also in the saved-workspace sweep), `~name` expanding on Windows only for `USERNAME` or `USER`, tag merging, untrusted workspace security boundaries, the base state dir being the same whatever any config names or while none can be read, every state dir the global config names (in `defaults` or a project rule) listed once, and none while it cannot be read, default spool and state dirs found without a temp-directory probe file (blank `TMPDIR`, `TEMP`, and `TMP` count as unset; on Windows, found from the given env alone, never `os.environ`, and always a full path), the empty `access_token_command` default, and `routing_configs` giving, for a workspace that no project rule applies to and then for one under each rule, what `resolve_config` gives (keys that name no directory skipped, and `BQAA_TRACE_ENABLED` applied after the rule). |
| [`tests/test_sanitize.py`](tests/test_sanitize.py) | Sensitive key scrubbing, PEM/OAuth/API/JWT/Bearer/URL secret redaction, every `Cookie`/`Set-Cookie` pair and multi-part `Authorization` values, Google API keys glued to the text before them or starting inside another key, `temp:` URI tails, redact-before-truncate boundaries, 5 KB vs 20 KB linear-time `O(n)` scaling, `metadata_only` mode, and `max_row_bytes` enforcement. |
| [`tests/test_hooks_and_transcript.py`](tests/test_hooks_and_transcript.py) | `plugin.json` and root `hooks.json` structure, `PreToolUse` fail-open `{"decision": "allow"}` across malformed/empty/faulted runs, 6-hook lifecycle, scrubbed hook parity via `transcript_full.jsonl` (including `exit_code` recovery), symlink rejection, deterministic `event_id`, one trace per turn (including turn 1 when `SessionStart` tails the prompt), a saved workspace whose workspace-local config briefly cannot be read blocking only the current event without saving its fail-closed `dry_run` or `metadata_only` to the conversation state, while a blocked child event (named by `workspacePaths` or `cwd`) keeps every child workspace the blocked steps ran in (sibling children too, up to 32 and each counted once, found again from the hashes of their paths under `metadata_only`, also by an event with no workspace or an unrelated working directory when a project rule names the parent workspace, as well as the child of such a rule's directory a conversation begins in and the last child named by a state saved before children were listed) and the readable `dry_run`, `metadata_only`, or opt-out of the child, sibling, or nested workspaces it saw (an opt-out counting even while the parent workspace opted out too, or when set only after the blocked event), so a later `Stop` in the parent or with no workspace never sends a child's reply with weaker limits, even when such a limit is lifted before that `Stop` (a global config that cannot be read, a symlink to nothing included, never counts as an opt-out, but keeps every event from sending, even with `BQAA_TRACE_ENABLED=true`, and holds a child's steps until its rules can be read again, keeping the limits of the configs that could be read, while a missing one is no refusal), under `metadata_only` a `Stop` with no workspace sending nothing while it cannot check a child steps ran in, whose config may have changed, unless a `Stop` read every step left since an event last ran there or the conversation has no transcript, and sending again once a `Stop` in the parent has found the child and sent them, a child removed while its config could not be read, or one past the cap, failing closed to `dry_run` and `metadata_only`, and one replaced by or reached through a link (even one above it that leads where it is not, also when the sweep finds a child kept by its path so, or a state saved before children were listed names it last, kept without the hash of its path, through a link below its parent that leads it elsewhere, even back to the parent, but not one above the parent, no config being read where such a link leads), below a directory that cannot be searched or something that is no directory, named last by a `~` that cannot be expanded in any conversation (even once `metadata_only` dropped the name), too deep to find again (even for a `Stop` with no workspace), or under `metadata_only` looked for from an unrelated workspace, to `dry_run` and `metadata_only`, a child removed, linked, or looked for from an unrelated workspace no longer listed afterwards, an event the parent's own config blocks keeping the children it found, with the limits it read of them and those of one it could not check, the children kept through a `Stop` that leaves steps unread and in replay checkpoints (which the sweep checks, keeping a workspace-local `dry_run` while the global config cannot be read, even if it can be read again right after the sweep read it, but none for a child it cannot check then, and holding a `dry_run` it sets, as a blocked event or a child that cannot be checked does, until each transcript the steps left may be in is read, the ones the conversation left before reading them to their end included, but not one left at its end that has not grown or been replaced since, also while held steps or a config keep it in `dry_run` already and before any of a transcript is read, keeping `dry_run`, `metadata_only`, and the last child of a state saved before children were listed even then, without bringing back a child no longer listed), and forgotten once a `Stop` sends every step left, a held conversation (one whose events cannot read a config they need, name a workspace that cannot be found, or opt out, before it has state or in a turn its state keeps no limits of) skipping, at its next turn start, what its transcript holds by then and what the held turn still writes before the request of the new one (a late reply or the rest of a line, also when both turns ask the same or the new one carries no request), and forgetting where it left each one its private held marker lists, those named by an event that sends nothing meanwhile included, the marker found whatever `state_dir` a config or project rule names and swept there too, also by a `Stop` that sends nothing, no transcript read through a link even where `O_NOFOLLOW` is missing, the marker tagged anew each time it is written and changed and removed only under a lock never taken through a link (by the sweep too, a mark that cannot take it going to the next state directory), skipped again at the next turn start when written again after a turn start, kept when a turn start cannot spool its rows, no digest of a transcript read by a turn start that lost track of the held ones, not holding back a turn that starts in an empty transcript or whose marker could not be removed in time (one that starts in a transcript a held event left empty, or that is not there yet or not named, sent whole, unless its request may be the same as the held turn's), a line the held turn had begun and a file put in place of a transcript as it is read dropped as well (what was read before is sent, and the reads are bounded), a transcript not read from its start for the request of a turn that was held or blocked itself since, nor by a late event of the held turn, the held turn skipped in every state directory a project rule's `state_dir` gives the conversation, whichever the next turn starts in, as is a turn blocked in one of them or kept in the conversation's own directory while the usual one could not be used, and a request it has yet to write (in an empty transcript or not) holding a turn that may ask the same in each of them, a turn held in a workspace nothing turns tracing on for or whose state cannot be opened, the workspaces and limits an event names while a turn is held kept for the next one (whatever held it and whichever event names them, an opt-out only for steps still left to send, and nothing changed of what is skipped), and leaving no marker where tracing was never set up or for an event that names no workspace while the conversation's own and each child it ran in are still traced under no stricter limits, a turn an unreadable config blocked sent without its text, and one left in `dry_run` kept in it, until the next turn starts (steps it writes late, a transcript replaced or read to its end before, an idle `SessionStart`, and a sweep included), an owner turn run while the global config cannot be read never sent, the kill switch and an opt-out in the parent or an unrelated workspace leaving the conversation state as it was, as does an event there while the global config cannot be read, the conversation-state check creating and following nothing, a `state_dir` that names the usual state directory another way (through `..` or a linked folder above it) keeping the skip record, a record shared or added to only while the lock of the directory it goes to is free (and not written while another hook holds it, a blocked event's record then kept in the next directory without counting as skipped), taking a new tag whenever a marker or record it did not take yet is added (even one that adds nothing), keeping the tags of the last 8 writes it holds all of, and removed only once added to the usual directory and if unchanged since it was read once, a skipped marker removed only once the record in the first directory holds all it lists, its requests and executions included, also when the marker is kept in another directory (and left while that lock is not free or the record read is kept elsewhere, and neither added nor removed while the marker read there again is gone, written since, or cannot be read), an event that cannot add what another directory keeps sending nothing, yet holding its turn and keeping its own limits and those of a child it runs in (an opt-out, `metadata_only`, or `dry_run`), also when it names no workspace, is blocked, or opts out in a child, which then leave the record as it is, an event with no workspace held as well while a held marker or skip record its state did not skip waits, and one of a turn that skipped a marker not yet removed counted as of that turn, an event that waits only for a skip record adding to it the transcript it names, its size (also when empty, but none on a `SessionStart`), the request it has yet to write, and its execution, also when it names no transcript, giving it a new tag whenever that adds a transcript, request, or execution it does not hold yet, a request it noted is found written, or one it lists is smaller than it knew, also empty, as that is another file, whose size it keeps then, 0 for an empty one (so a retry elsewhere with no `invocationNum` sends nothing of what the owner's waiting turn wrote to a transcript it lists once that is replaced by a smaller file or emptied, nor of what a turn blocked in a child that opts out wrote to one replaced by a smaller file or emptied, whose size a blocked event tells too, but for a `SessionStart`, a state that skips the record again taking of each it lists the size it tells, none for 0, and keeping the one it knew where the record tells none, as after a `SessionStart`, a state that takes the new tag of a blocked event telling a smaller size taking that size too, a held marker, skip record, and limited turn keeping by place a stamp of when an event told each size (later than the one told before it there, none for where a read ended, and one that holds as much as it may still fitting in the 4096 bytes read of it), and of each transcript the size told last counting wherever they are merged, also a smaller one (of two told at once or with no stamp the larger, one with no stamp counting as older): a turn start keeping it in the record and its state, a record shared from another directory keeping it over that of an older held marker, a retry with no `invocationNum` sending nothing, nor the next turn start, of a transcript told smaller or emptied after its turn was limited in the owner or a child, and a turn start in a transcript removed since a child limited one starting anew, a turn start in a transcript not there yet waiting only where the held turn told a size over 0, and a limited turn or held marker likewise keeping a smaller size an event tells, 0 for an empty one; a larger size of one it lists keeps the tag but is noted until it takes another, so a state that skipped the record but less of that transcript waits for its next turn start, unless that is the one it reads now and it read that file as far, which it tells only by the path and prefix digest it keeps, so not under `metadata_only`: a retry there with no `invocationNum` or a turn that reads on there sends nothing of it, also after an event a policy left off there, or in a file since replaced by one smaller than it read, while one that read as far goes on), a held turn kept, while the usual directory is read-only, in the first `state_dir` the user-global config names that can be written, else in the conversation's own, found in every workspace and skipped where the next turn starts, also once the owner's directory can be written again, a turn held again in the owner's own directory never taken for the one its state skipped once another workspace adds its marker to the record and removes it, a `state_dir` the user-global config names that is no directory of this user (a file, or one others may write in) not looked in, so that it holds back no turn, only a directory this user may write in taken for one that can be written, one no state directory can keep told in `errors.log` and held by the state the event opened (in `dry_run` until read and `metadata_only` for good, keeping the limits the turn before left), as is a turn held because an event that names no workspace ran while the conversation is kept in more than one state directory, the late events of an execution a held or blocked turn ran in (its reply, a tool's result, or its request) sending nothing once the next turn started, a late or retried call of a held or blocked turn starting no turn (one in an execution that turn ran in, or one with no `invocationNum` whose request was written by the time that turn last named the transcript, unless that is a smaller file now), a turn a config that cannot be read blocked limited even when no transcript is known yet, and the late events of its execution held back in every state directory when its first event names none, a refused first turn that names no transcript held, as is an event that ran steps though it names none, a turn in a new transcript after a held one sending its reply, turns whose events carry no `invocationNum` going out after a held one, a request noted as not yet written kept until a line ended since holds it (a system message or a late reply does not count), also when an event that names another transcript or none shares it, and found written only by a size told after it was noted (looked for once up to the size that counts then, from the start after a smaller one, and kept where the transcript is now smaller than that), so a retry with no `invocationNum` sends nothing where an older marker told a larger size, in the owner, another workspace, a record that took that marker, or one shared from another directory, nor where two hooks told the record and the marker next to it sizes at once (each size stamped after the one the file next to it holds), or where no size its turn start counts was told after the note (as of a marker the owner skipped already, or a record told before a limited turn noted its request), nor where an event that told no size noted the request (as one that names no transcript does in the one read last, in a limited turn, a skip record, or the held marker of an event that waits for a held turn or opts out, sizes told before, at once, or first since telling nothing, so the next turn there that may ask the same waits, while an event of it tells the size it starts from, and the turn after it goes out) or noted it again (each event that names a request or runs steps noting it later than before and than any size or note the file next to it holds, one of an execution other than the one whose event noted the request, kept with it, noting none it knows, also where the transcript did not grow), nor where a turn start that names no transcript may be the held turn (it waits unless each one listed is the one read last, no size of it is known, and a request noted there is known and not its own, and once it skipped the held turn a transcript a later event names is read again only once a turn starts there, which waits where no size of it is known and it may ask the request noted there), nor where an event held before any state is open names none (each state found, also one kept only as a replay checkpoint or in the usual directory, or saved before transcript hashes were kept, naming it by its path alone, is read for the transcript it read last, listed only where all agree), while a turn after the request a limited turn noted, with or without `invocationNum`, sends all it ran, a record not taking again the request a held marker it took noted, a state with no `privacy_mode` keeping none while a turn is held, and no raw reply text in the state file (none at all under `metadata_only`). |
| [`tests/test_llm_latency.py`](tests/test_llm_latency.py) | `latency_ms.total_ms` of model calls: a turn's last call, whose reply asks for no tools, is timed in both privacy modes when its reply is read by its own report, if that has the text, or by the `Stop` right after; each condition for a time is tested alone, on an ordinary conversation with one change; replies that ask for tools (also tools that only the report names, whose call leaves the next one its time unless their list is cut or malformed, or `toolCalls` and `tool_calls` differ, or the report comes after a tool's hooks read the reply and is cut short, names a tool that has no step, or gives another reply), late replies after another hook, replies or models that differ from the hooks, calls that name no model after one that did, replies that are cut short or differ only in a redacted secret, replies whose report has only a thinking or leaves out a text that its tokens show, replies that a failed or cancelled `Stop` reads, or one whose last reply is cut, or that differ from its last reply, a first call without its `SessionStart` (or whose `SessionStart` finds no transcript), calls without `initialNumSteps`, and hook rows are never timed; under `metadata_only`, neither is a late reply whose report had a text, nor the call after a reply that a tool's hooks read before a report with a text or a thinking; failed, retried, repeated, or lost calls keep their rows and get no other call's time; a lost or damaged state, a missing or unread step or transcript (also a line left out before a held transcript is replaced while it is read), and errors, replies, or tools that only the transcript shows leave the latency empty; rows from `import` take only the time that their step gives; an error in the timing code costs no row; a latency never cuts a row near `max_row_bytes`; no reply text in the latency state or in replay checkpoints, and no signature of a reply there once the conversation sends no text, also when an event that sends nothing saves the state or a rollback puts it back; `v_antigravity_events_dedup` and Sample Query 3 report the times, and none for a step whose copies name different models, also for rows with an empty `event_id`. |
| [`tests/test_llm_errors.py`](tests/test_llm_errors.py) | The pure functions of [`scripts/llm_errors.py`](scripts/llm_errors.py) and [`scripts/llm_links.py`](scripts/llm_links.py): when a report or a step gives a failed call's error alone (also after a one-line label), the outcome and facts of a report (with its call number), the digests that a `full` hook keeps of replies and errors, the row kind of a step, the first step of a call at a known step count, which steps of a batch are echoes and which `ERROR_MESSAGE` steps repeat them (also of an earlier batch, whose echo keeps the error digest of its report), the plan of a hook's batch with the hook rows that its steps name (never one of another call, nor under `full` the one report that claims a step with another reply or error, and in little time for many steps and reports that match), what the state keeps of a report (its call number, and whether a dry run held it), reports that come again (one that a dry run held needs no outcome nor reply once live, and without a step count only its prompt, under either mode), the report of a dry run's hook row once more, and that both modules import only the standard library while `llm_timing` imports neither. |
| [`tests/test_llm_rows.py`](tests/test_llm_rows.py) | LLM rows of failed model calls through the hooks, in both privacy modes: the `LLM_ERROR` hook row of a report that gives its error alone (redacted, with any thinking), attempts that take another's `event_id` only with its outcome (a retry after a `Stop` too, also of a call with no step in its turn, but no report past the step of the call that its turn read, nor one at a step that the hook already wrote, which writes no row: the state keeps the retry, a step of it counts once, and one that a dry run holds or writes gives no live row, also when it comes again or with another outcome, or once live as the report of the dry run's hook row before a prompt or a call, as does any late report that a dry run holds after its `Stop`, the last call's too, which keeps no reply for a later `Stop`, while the dry run goes on too, and a `SessionStart` that ends a dry run drops any reply that it kept), a failed attempt's hook row that pairs only with a failed step, echoes and the `ERROR_MESSAGE` steps that name them in `attributes.error_of` (across two hooks only under `full`, also when a later hook reads the message), steps that name the hook rows of their calls in `attributes.fallback_event_id` (never the row of another call that starts at the same step, also when only the hooks confirm the step's call, which `transcript.planner_calls` gives as `steps_to_rows` does, nor under `full` the row of a first attempt whose retry's step there has another reply), reports that come again in a later turn (a late one after a `Stop` puts no call start in the next turn, and one of a dry run's turn without a step count comes again by its prompt once live), what the state keeps (no digest of a reply or an error once `metadata_only`), `import` rows (an echo with its message, and only the time that a step gives, when the row has room for it), the rows and state of before when these refinements fail, retries and late error messages of an earlier turn that leave replies untimed, with the dedup view's counts, and that each known limit in the README names tests that exist. |
| [`tests/test_bigquery_and_spool.py`](tests/test_bigquery_and_spool.py) | Loopback BigQuery REST v2 `tabledata.insertAll`, `404` table auto-create (`tables.insert` + `409` idempotency), `404` missing dataset dead-lettering, `403` `rateLimitExceeded` retry vs `accessDenied` dead-letter, `401` token refresh, the built-in credential chain (ADC refresh without `gcloud`), API base precedence (`BQAA_BIGQUERY_API_BASE`, then a project rule's `http_endpoint`, then `BQAA_HTTP_ENDPOINT`) in the client and the detached drainer alike, slow-drip HTTP wall-clock deadline enforcement, `0700` spool permissions, `flock` single-drainer locking, `flush --wait` draining each destination with the config given for it, and a destination left queued only counted, with no lock, request, or drain status. |
| [`tests/test_cli_and_e2e.py`](tests/test_cli_and_e2e.py) | `bqaa_agy.py` subcommands (`enable`, `disable`, `projects`, `status`, `doctor`, `flush`, `backfill`, `import`, `drain`), parent/subparser `--json` flag parity, project `enable`/`disable` updating equivalent alias keys (`~`, trailing-separator, and symlink spellings) in place without adding a workspace-path key that could shadow them and copying settings and tags that only some of those keys carry (safety settings only as fail-closed values, field by field, also over a value the resolver ignores, such as null, under strict `defaults` or environment variables), `status` ranking a key that leaves `enabled` out by the value it inherits (built in, from `defaults`, or `BQAA_TRACE_ENABLED=true` with a project, including one the workspace-local config would set, so an opt-out or stricter alias still applies) with and without `config.py`, `HOME`-then-`USERPROFILE` `~` expansion for `--workspace`, unknown `~user` project keys skipped by `status`, `projects`, `enable`, and `disable`, `--config` and `BQAA_CONFIG_PATH` `~user` errors exiting `1` without a traceback, `projects` resolving `~/` keys alike without `config.py`, `import` refusing (exit `1`, nothing enqueued) a workspace that was never enabled, opted out, has a workspace-local config that fails closed, or is under the kill switch, also with `BQAA_DRY_RUN=true`, and every workspace while the global config cannot be read (a symlink to nothing included), even with `BQAA_TRACE_ENABLED=true`, while `--dry-run` still previews, the refusal, the dry-run note, what `enable` and `disable` print (notices, project keys and tag names included, with their spacing, even when a control character splits a secret in a key), and the `projects` warnings redacted when the workspace path or a project key holds a secret, with JSON fields that hold a path kept as given, `import` listing the config warnings with the error when a later check fails, the config warnings of `import`, `init-views`, and `status` hiding a secret in a config key that a character showing as nothing or a control character splits, a reply a child workspace kept in dry-run never reaching the live spool from its parent's `Stop`, `enable --local` writing `.agents/bqaa.json` and never changing, copying, printing, or recording what `_agents/bqaa.json` or `.bqaa.json` holds, also when that file is moved or replaced meanwhile or the save fails, `import` naming the file to remove a workspace-local opt-out from rather than suggesting a command that would hide the file or replace the limits of a parent folder's rule, `disable --local` opting out in the file in effect, whatever its access, and refusing one that is a symlink or malformed, the file written getting the permissions of a new one, `enable --local` printing the settings of `.agents/bqaa.json` with secrets masked, a workspace-local label applying as written and a tag wherever it stands in the file, a broken global config link not named in the hooks' `errors.log`, `status`, `inspect`, and `tail` without `config.py`, and `projects`, giving no warning about a global config that cannot be read, `import` and `init-views` leaving out of their config warnings a key that is not a setting or a config file without the standard name, suggested commands keeping `--config`, with a placeholder for each path that the message does not name otherwise, and the others quoted for the shell (`cmd.exe` special characters too under Windows rules), each on a line of its own that keeps its exact spacing and is shown whole however long, and none given for a path that would not be shown, printed, or copied exactly (hidden and joining characters, secrets, what the output encoding cannot print or Windows shells expand), error lines redacted with terminal control characters taken out (and both with and without characters that show as nothing, such as zero-width and bidi ones, so neither they nor a control character can split a secret past redaction or hide where it starts, not even across the last line shown or by hiding what follows it in a token, and a note where an error too long to scan cuts one off, which leaves out the word it cuts when `sanitize.py` is missing), the `--json` error reading as the error on stderr does, `import` reporting the effective `dry_run` and the config warnings and skipping `--flush` under a dry-run config, `enable` and `disable` replacing, without leaving a copy, a global config that is a symlink to nothing, a FIFO, unreadable, oversized, not strict UTF-8, empty, not valid JSON, or not a JSON object, and failing on a directory, a section that is not a JSON object replaced in place, a global config that cannot be opened once staying in place until the new one replaces it, so that no hook finds it missing, and a missing file starting a new config, the next hook queuing nothing after a `disable`, and no prompt after an `enable` with `--dry-run` or `--privacy-mode metadata_only`, for every config with which tracing is on (nested deeply, holding a number JSON cannot represent, compact or near the size limit, a symlink, or one that cannot be read, which keeps tracing off even with the environment that turns it on), with and without `--local`, also when `enable --global` runs where a broken workspace-local config turns tracing off, or without the environment that turns tracing on for the hooks, a config that is a symlink replaced by an edited copy, a global or workspace-local config that an edit takes over 1 MiB (one that only its indentation or escaped text makes that large included) saved indented and in place, never refused, with a note, and queuing nothing on the next hook, while a save that ends exactly at the limit is read again and has no note, and one without `config.py` adding the missing top-level fields first, a workspace-local config that UTF-8 cannot encode refused before anything is written, also when a rename and the cleanup after it would fail, a first `--local` save over 1 MiB going through, an edit that was saved never reported as failed for a character the terminal cannot print or a file system without `fsync`, a failed config.py save retried by the built-in writer, which keeps non-ASCII text unescaped, so that a `disable` applies on a file system without `fsync`, a `disable` that cannot save a config file saying how to stop tracing meanwhile, both config writers saving a file of any size, replacing a symlink rather than writing through it, and reading back any text unchanged (`config.py` saves non-ASCII text as JSON escapes, the built-in writer as UTF-8), except a lone surrogate, which the built-in writer refuses, leaving the file and its limits as they were, `enable --local` refusing destination flags before it reads or writes a file and suggesting the same command without `--local` (a value starting with `-` joined to its option by `=`, and a Windows path with a space given back whole when the command is split as a Windows program splits it), writing them where the global config turns `allow_workspace_destination_override` on for the workspace, and refusing them with no command while that config cannot be read, with what to do on lines of its own that a long workspace path never cuts, `enable` refusing a blank destination value in every scope, a new project rule from `enable` or `disable` starting as a copy of the parent folder's rule it replaces (run directly, replayed from a refusal, through a symlink, after `disable`, and without `config.py`), of the key for that folder that applied, with a fail-closed safety setting another key for it gives (also over null), under either resolver, `flush` (with `--all` and `--wait` too), `drain`, `import --flush`, `backfill`, and `drainer.py` run by hand (unless `--routed`) sending each queue to the `http_endpoint` of the configs that write to its table in its spool directory (a config whose spool directory is not set in the spool of every host plugin data directory and in the temp directory, also without the shell's `BQAA_SPOOL_DIR`, a project rule even while it is off, or else every config naming it for rows from before, also under `BQAA_TRACE_ENABLED=false`), a `--dest-dir` that ends in `.` or `..` (after a link too) as the queue it names, with the current workspace's token command when its config is for that endpoint and with one of theirs otherwise, one that is on first, the `drainer.py` flags applying to the config it sends a queue with, and keeping a queue queued, with an error, when those configs disagree on the endpoint (configs that are on, among them a workspace that `BQAA_TRACE_ENABLED=false` or its workspace-local config turns off while its project rule is on, a project rule that is off, or a config that lets workspaces choose their table, which counts for every table only while it can queue rows, each with its own reason and advice), when no config names its table in its spool directory while the configs use more than one, or when the global config cannot be read after this workspace's config is resolved, unless `BQAA_BIGQUERY_API_BASE` sends every request to one place, or as it is resolved, even then, with the queue taken from where the settings that can be read put it (a `dry_run` they set, or a workspace-local config that cannot be read, still a dry run for `flush` and `drain`, with no hold in `status`) and the outbox left as it is by `flush` and `backfill` until the file can be read, its rows then going out as they were written, `ensure_drainer` starting no drainer for a queue that `flush` would keep or while the global config cannot be read (even with `BQAA_BIGQUERY_API_BASE`), giving the reason to the hooks, which write it to `errors.log` with no path at most once an hour, and passing `--routed` to one it starts, `status` (`upload held`) and `doctor` (`queue_routing`) showing why such a queue stays (nothing for a workspace without a destination or without `config.py`, nor, in `status`, while it cannot read the spool), a `spool_dir` that links to a queue's spool directory, or whose `~` cannot be expanded, counting there, a queue named through a link to its spool directory taken from where the link leads, `drainer.py` reading the global config without `config.py` as `config.py` does, `--dry-run` safety, `doctor` credential detection, redacted `access_token_command` in `projects`/`status` and in the `entry` that `enable --json` prints, the user name and password of an `http_endpoint` URL (after its scheme, after a leading `//`, or at its start, also when its query or fragment holds another URL) masked in that `entry` and in `projects --json`, and zero `__pycache__` creation. |
| [`tests/test_init_wizard.py`](tests/test_init_wizard.py) | `bqaa_agy.py init` guided onboarding wizard (interactive retry/EOF, `--non-interactive`, `--global`, `--dry-run` zero-side-effect preview, `--skip-doctor`, `--skip-smoke`), `partition_expiration_days` validation/clearing/drainer forwarding and BigQuery `timePartitioning.expirationMs`, atomic `0600` POSIX `dir_fd` + ancestor symlink/junction refusal + `1 MiB` / `RecursionError` / `KeyboardInterrupt` guards, manifest + offline credential doctor parity, post-create `404` streaming retry backoff, public-fields-only `--json` entry, environment overrides never saved or offered as prompt defaults (nor workspace-local values), effective config validated before any write or HTTP call, alias and parent-prefix workspace entries (matched with the same inherited `enabled` / `dry_run` / `privacy_mode` ranking as the hooks, including a project the workspace-local config would set, and a `defaults` value that is not a dict ignored as the hooks ignore it, checked against `resolve_config` under every way a rule inherits them, and never carrying a skipped key's retention into the key init updates), project rule key order kept on save (which rule applies never depends on it), saved `agy_project` labels kept with the recorded (cleaned) form reported, `dry_run: true` kept in global `defaults` and cleared only from the workspace's own entry (the tied rule the hooks apply, refusing a clear that would hand the workspace, or a child workspace its local `dry_run` does not reach, to another key for the same directory) with rule-naming warnings in text, `--json`, and `--dry-run` output that name the setting keeping dry_run on (an unrecognized value or a refused workspace-local config counts as on), symlinked `HOME` trusted while symlinks below it stay refused, retention bounds shared with `config.py`, and legacy queued rows inheriting retention only for their own destination. |
| [`tests/test_init_views.py`](tests/test_init_views.py) | `bqaa_agy.py init-views` dependency-ordered BigQuery REST v2 view creation/refresh, HTTP `409` base-`TABLE`/non-`VIEW` overwrite refusal, Recipe C `--views-dataset` routing, `--dry-run` and strict `cfg.dry_run` isolation, config warnings in text and `--json` output (also with the error when a check fails), fail-closed `--config`/`BQAA_CONFIG_PATH` file validation before auth, `If-Match` conditional `PATCH` and partial-`2xx` response rejection, identifier and API-base validation, GoogleSQL template parsing, symlink/junction/non-regular file confinement, and HTTP/transport token error redaction. |
| [`tests/test_plugin_data_discovery.py`](tests/test_plugin_data_discovery.py) | CLI resolves the same spool as hooks: `--plugin-data` flag (before or after the subcommand; empty values rejected) > `PLUGIN_DATA` env > auto-discovered `~/.gemini/*/plugin_data/<plugin>` > temp-dir fallback; `~` expansion; ranking by nested `spool/dest-*` activity with deterministic ties (pinning `spool.dest_dir` under the winning host directory); `flush`/`drain`/`import`/`backfill` refusing (and touching no queue) when several directories exist, and `doctor` reporting an advisory naming the selected directory and candidates; single-pass config resolution so explicit `spool_dir` stays pinned through delivery; `flush` draining a discovered spool end to end; one-level scan boundary; symlinked components (including `~/.gemini` itself) ignored; empty/whitespace `--dest-dir` rejected while leaving queued rows in both the default spool and a space-named directory untouched; locked whole-queue + per-envelope `dry_run` guards inside `drainer.py` (taking `.drainer.lock` first, counting the scan against `--timeout`, and stopping immediately if a dry-run envelope is copied in mid-drain) plus path guards for `drain --dest-dir` (absolute, relative, `.`, `..`, symlinked, `shell/active/../queue` keeping expanded I/O paths, and copied paths), and `drain` without `--dest-dir` skipping when the config is dry-run, while a live spool root named `dry-run` still drains; explicit `--dest-dir` (drained even when another install is more recently active) / `BQAA_SPOOL_DIR` / configured `spool_dir` (global defaults or matching project, including a pin to the newest install's own spool) allowed when ambiguous; sanitized candidate paths on stderr; CLI matching rows written by the real `hook_entrypoint.py`; every script naming the plugin data folder as `plugin.json` does; `PLUGIN_DATA` restored by `main()`; `BQAA_DISABLE_PLUGIN_DATA_DISCOVERY` opt-out. |
| [`tests/test_wave1b_fixes.py`](tests/test_wave1b_fixes.py) | Targeted regression tests for planner tool FIFO clearing and command `exit_code` gating, structural `<USER_REQUEST>` extraction, per-UID `0700` spool/base directory hardening, Windows detached drainer spawn and idle-exit wake-up race handling, and CI manifest/hooks schema validation. |
| [`tests/test_inspect.py`](tests/test_inspect.py) | Read-only `bqaa_agy.py inspect` and `tail`: text timeline and `--json` schema for dry-run spool, live spool, hook state, `--transcript` (BOM, CRLF, unterminated last line), and spool envelope sources (BOM included); dry-run rows losing to newer live rows or a later live hook turn, and staying hidden with a warning after those live rows drain (also without a transcript path); warnings for rows rebuilt for a live session and for config problems; `--privacy-mode full` vs `metadata_only` (including rows stored as `metadata_only`, also after `fit_row_bytes` shrank them, and the config default); masked values of credential-like keys in previews; event ids matching `import --dry-run`, and latencies only where a step gives one, as `import` writes them; session, event type, and limit filters; escape, control, bidi, and invisible-character removal from text and JSON in linear time, done before secret redaction, so padding cannot push a secret past the redaction window, with spacing kept in JSON `source.paths`; refusal of symlinks, simulated junctions (also as `dest-*` spool directories), links swapped in while opening (also when `st_ino` is `0`), parent directories swapped for links and files replaced while opening, symlinked parent directories (including the shared temp base and `..` after a link), and spool or state files and directories owned by another user, while links that hold the home or temp directory and root-owned links are followed; the Windows local app data folder and the `Temp` folders the default spool may fall back to counted as temp directories; `~` expansion through `HOME`/`USERPROFILE`; `tail` backlog, follow, sessions that start or resume while following (with `--limit 0` and `--count`), rows from before the start never reported as new, transcripts rotated, truncated, emptied and written again, or rewritten in place (also when `st_ino` is `0`, while another session is followed, before `tail` first reads them, and past the 8 MiB fully hashed prefix) with all their rows reported as new even when their ids repeat, switching back to a followed transcript reporting only its new steps, spool envelopes rewritten while followed, incomplete at the start (no session taken from the folder name and no false `--session` warning), or briefly missing, `--transcript` files and hook-state transcripts that cannot be read for a poll (the last copy and the epoch kept, `tail` going on and reporting only new rows as new, and a transcript replaced by live rows dropped from memory), rows built before a cursor's first poll built again with its baseline, a cursor seeded after a release reading only new bytes, rows built step by step matching a full rebuild (turns and planner tool names carried across polls, and a full rebuild after a step fails to convert), the notice after an empty start, partial lines, `--count`, fake-clock `--max-wait`, Ctrl-C exit `130`, broken pipes, argument validation, and the transcript digest refusing a negative length; no writes, locks, or network calls, also in a fresh process with `TMPDIR`, `TEMP`, and `TMP` unset (no temp-directory probe file). |
| [`tests/test_client_attribution.py`](tests/test_client_attribution.py) | `User-Agent` / `X-Goog-Api-Client` client attribution (`bigquery-agent-analytics-antigravity/<version>`) on every BigQuery REST v2 request (`tabledata.insertAll`, `tables.insert`, `datasets.get`, `tables.get`, `tables.patch`) and never on OAuth token requests; the same value for every destination, which a caller's own headers cannot replace or double in any letter case (the same holds for `Authorization`, `Accept`, and a request body's `Content-Type`), while a caller's `Connection` header is sent once in place of the default `close`; `plugin.json`, `schema.PLUGIN_VERSION`, and the transport's token kept equal; sending a request never loads `schema.py` or `sanitize.py`. |
| [`tests/test_sql_views_and_pricing.py`](tests/test_sql_views_and_pricing.py) | SQL files and their license headers, CTE naming, `OVER` clauses that always partition, the dedup view's contract and its hook fallback, continuation, ranking and call indexes end to end, the rollup views on top of it, the model pricing table and its estimated labels, the value queries, the example configs, the Looker Studio blueprint, and the README's bash recipes, much of it run in SQLite; in the sample queries and the dedup view, a failed copy winning a same-timestamp tie, hook rows left out only when one transcript row replaces them, never a failed one by a reply's (a subset of what the view leaves out, checked on every view fixture), `timed_requests`, rows that name their hook row (never one of another call) or their echo, the times of `import` copies, and queries that read only rows between `@start` and `@end`. |
| [`tests/test_sql_dry_run.py`](tests/test_sql_dry_run.py) | [`scripts/sql_dry_run.py`](scripts/sql_dry_run.py) SQL discovery and dependency ordering across all canonical DDL, view, pricing, and query templates, comment/quote-aware statement splitting, whole-file view placeholder validation (covering preamble/body/trailing comments and string literals, strictly enclosing `bigquery_rest.render_canonical_views`), Recipe C split-dataset mapping, `@start`/`@end`/`@trace_id` parameter binding, bootstrap target confinement, `--queries-only` `SELECT`/`WITH` allowlisting and `statementType` cross-checks, `--synchronous_mode=true`, dry-run `totalBytesProcessed` accounting (including unknown `None` preservation and failed bootstrap executions), bounded wall-clock/teardown and signal-deferred ephemeral dataset cleanup, and static/preflight security checks for [`.github/workflows/antigravity-sql-dry-run.yml`](../../.github/workflows/antigravity-sql-dry-run.yml). |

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

`import --dry-run` only previews the rows and writes nothing. Without
`--dry-run`, `import` needs a workspace whose tracing is on (`status` reports
`"enabled": true`), also under `BQAA_DRY_RUN=true`: it then writes the rows to
the local dry-run spool and reports `"dry_run": true`. For a workspace that is
not enabled, opted out, or has a workspace-local config that cannot be read,
for any workspace while the user-global config cannot be read (even with
`BQAA_TRACE_ENABLED=true`), and under the `BQAA_TRACE_ENABLED=false` kill
switch, it exits `1` and enqueues nothing.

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
5. **Check the spool, flush, and check again**:

   ```bash
   python3 -B plugins/antigravity/scripts/bqaa_agy.py status --json   # before
   python3 -B plugins/antigravity/scripts/bqaa_agy.py flush --json
   python3 -B plugins/antigravity/scripts/bqaa_agy.py status --json   # after
   ```

   Hooks spool rows under the host-provided `PLUGIN_DATA` directory
   (`~/.gemini/<app-data-dir>/plugin_data/bigquery-agent-analytics-antigravity/`).
   When `PLUGIN_DATA` is unset in your shell, the CLI looks for that directory
   one level under `~/.gemini` (`~/.gemini` itself and every directory below it
   must be a real directory owned by you; symlinks are not followed). Check
   `plugin_data.source` in `status --json`:

   | `plugin_data.source` | Meaning |
   | :--- | :--- |
   | `flag` / `env` | You chose the directory with `--plugin-data` or `PLUGIN_DATA`. |
   | `discovered` | Exactly one host directory was found and is used. |
   | `discovered_ambiguous` | Several were found. `status` shows the most recently active one (listed in `plugin_data.candidates`), but `flush`, `drain`, `backfill`, and `import` (without `--dry-run`) refuse to run until you pass `--plugin-data <dir>` or set `PLUGIN_DATA`. Commands whose destination is already explicit (`drain --dest-dir`, `BQAA_SPOOL_DIR`, or a `spool_dir` in the global defaults or the matching project config) still run. |
   | `unset` / `discovery_disabled` | No host directory is used (none found, or `BQAA_DISABLE_PLUGIN_DATA_DISCOVERY=1`); the CLI uses the temp-dir spool (which may still hold queued hook output — check `spool.dest_dir` and `spool.pending_rows`), unless `spool_dir` or `BQAA_SPOOL_DIR` sets the spool (text `status` then says so). |

   Confirm `spool.dest_dir` is the spool you expect, then compare
   `spool.pending_rows` from the two `status` runs against `rows_sent` from
   `flush`, and `spool.pending_files` against `pending_remaining` (which
   counts envelope files, not rows).

   > **Note on the first drain**: With `auto_create_table` on, the first insert
   > into a missing table returns `404`; the drainer creates the table and
   > retries, and that drain normally finishes `ok`. If BigQuery still returns
   > `404` right after table creation (brief streaming metadata lag), or on any
   > other retryable failure, the drain finishes `outcome = "retry"` when every
   > attempted batch fails transiently (or `outcome = "partial"` when other rows
   > in the same run succeeded or were dead-lettered), leaving the retryable
   > rows in `pending_rows` for a later drain. A permanent insert error (or a
   > missing *dataset*, which is rejected rather than created) moves the rows to
   > dead-letter storage, visible as `dead_letter_rows` in `status` and
   > replayable with `backfill` once fixed. Judge a drain by `rows_sent`,
   > `pending_rows`, and `dead_letter_rows` rather than `outcome` alone.

6. **Query BigQuery** to confirm all lifecycle rows landed with expected
   `agent` (`agy_project`), token counts, latency, and `exit_code`. Provisional
   `TOOL_COMPLETED` rows (see the note below) are emitted in ordinary sessions,
   not only edge cases, so dedupe before counting tool calls:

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
   `INVOCATION_COMPLETED`. Depending on the session you may also see
   `STATE_DELTA` and `LLM_ERROR`.

   > **Note on ordering**: Hook-emitted rows normally use the wall clock at hook
   > time (except matched `PostToolUse` `TOOL_COMPLETED` rows, which reuse the
   > transcript step's `created_at` when present), while transcript-derived rows
   > use the step's `created_at`, so events in the same second can sort out of
   > logical order with `ORDER BY timestamp` alone (for example a
   > `TOOL_COMPLETED` ahead of its `TOOL_STARTING`). For a logical timeline,
   > group by `session_id` and `invocation_id`, put `INVOCATION_STARTING` first,
   > then order the indexed steps by
   > `SAFE_CAST(JSON_VALUE(attributes, '$.step_index') AS INT64)` (`JSON_VALUE`
   > returns a string, so sorting it directly puts step 10 before step 2), with
   > each `*_STARTING` row before its matching completion, and put
   > `AGENT_RESPONSE` followed by `INVOCATION_COMPLETED` last (`INVOCATION_*`
   > and `AGENT_RESPONSE` have no `step_index`, so an ascending sort would
   > otherwise place `AGENT_RESPONSE` ahead of indexed steps, such as a
   > transcript-derived `USER_MESSAGE_RECEIVED`).

   > **Note on `attributes.model`**: When the host runs with automatic model
   > selection and does not report a resolved per-call model, rows carry
   > `model = "auto"`. Hook-emitted rows can reuse the last model value cached
   > for the conversation, and when neither the transcript step nor the hook
   > supplies a model, `model` is absent. Per-model cost for those calls is
   > unknown.

   > **Note on `attributes.transcript_pending`**: If `PostToolUse` fires before
   > `transcript_full.jsonl` finishes flushing (common in normal sessions, and
   > especially on backgrounded commands or large output backlogs), a
   > provisional `TOOL_COMPLETED` row is emitted
   > with `JSON_VALUE(attributes, '$.transcript_pending') = 'true'` and a
   > distinct `event_id`, followed later by the authoritative transcript
   > `TOOL_COMPLETED` row carrying `exit_code` and `ERROR` status. Always dedupe
   > by `event_id` and, for `TOOL_COMPLETED` rows with non-null
   > `JSON_VALUE(attributes, '$.step_index')`, collapse per `(session_id,
   > step_index)` preferring rows where `transcript_pending` is not `'true'`
   > (matching [`sql/sample_queries.sql`](sql/sample_queries.sql)).

## 7. SQL Dry-Run Validation (Local CLI and Manual GitHub Workflow)

[`scripts/sql_dry_run.py`](scripts/sql_dry_run.py) validates all canonical
templates under [`sql/`](sql/) (`agent_events_ddl.sql`, `views/*.sql`,
`model_pricing.sql`, `sample_queries.sql`, and `value_queries.sql`) in
dependency order—both offline (no GCP credentials) and live against BigQuery
`bq query --dry_run`. For `sql/views/*.sql`, placeholder checks scan the entire
raw file before comment stripping (including leading preamble and trailing
comments), which is intentionally stricter than
`bigquery_rest.render_canonical_views` (which ignores comments outside the
`OPTIONS(description=...)` string and `AS <query>` body).

### Local CLI Usage

```bash
# 1. Offline validation (no credentials or `bq` binary required)
python3 -B plugins/antigravity/scripts/sql_dry_run.py \
  --project demo-project --dataset agent_analytics --offline --json

# Optional Recipe C split-dataset offline check
python3 -B plugins/antigravity/scripts/sql_dry_run.py \
  --project demo-project --raw-dataset agent_analytics_raw \
  --dataset agent_analytics_reporting --offline --json

# 2. Live reader-only dry-run against an existing dataset
#    (requires roles/bigquery.jobUser + roles/bigquery.dataViewer on raw + reporting datasets;
#    allowlists SELECT/WITH queries and reports skipped DDL/view/pricing checks)
python3 -B plugins/antigravity/scripts/sql_dry_run.py \
  --project "${BQAA_PROJECT_ID}" --dataset "${BQAA_DATASET}" \
  --location US --queries-only --json

# 3. Live full ephemeral validation (DDL + views + pricing + analytical queries)
#    Creates labeled temporary dataset(s), validates all statements, and deletes on exit
python3 -B plugins/antigravity/scripts/sql_dry_run.py \
  --project "${BQAA_PROJECT_ID}" --location US --bootstrap-ephemeral --json

# Add --split-datasets to validate Recipe C Authorized Views across _raw and _reporting
python3 -B plugins/antigravity/scripts/sql_dry_run.py \
  --project "${BQAA_PROJECT_ID}" --location US \
  --bootstrap-ephemeral --split-datasets --json
```

### Manual GitHub Actions Workflow

[`.github/workflows/antigravity-sql-dry-run.yml`](../../.github/workflows/antigravity-sql-dry-run.yml)
is a manual-only (`workflow_dispatch`) workflow so uncredentialed forks stay
green on pull requests. To run live BigQuery validation in GitHub Actions:

1. Target a dedicated sandbox GCP project and configure Workload Identity
   Federation (WIF) secrets `BQAA_SQL_WIF_PROVIDER` and
   `BQAA_SQL_SERVICE_ACCOUNT`.
2. Configure a repository-scoped WIF provider `attribute_condition` requiring
   your repository plus either `refs/heads/main` or a protected GitHub
   `environment` claim, and bind the workflow job to that protected GitHub
   `environment:` (with required reviewers and a `main`-only deployment branch
   policy) as a complementary gate—note that binding `environment:` on the job
   is **required** when `attribute_condition` matches the `environment` claim,
   and changes the GitHub OIDC `sub` claim from
   `repo:<owner>/<repo>:ref:refs/heads/main` to
   `repo:<owner>/<repo>:environment:<name>`. This is especially important when
   using `bootstrap_ephemeral=true`, which requires `bigquery.datasets.delete`
   in the target sandbox project.
3. Trigger **Actions -> Antigravity SQL Dry-Run -> Run workflow** with
   `bootstrap_ephemeral=true` (full DDL/view/pricing/query validation in
   temporary dataset(s)) or `bootstrap_ephemeral=false` (`--queries-only`
   reader mode against existing dataset(s)).
