// Copyright 2026 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// The background writer. Hooks only call `enqueue` (synchronous, in memory);
// everything that touches the network, a process or the disk runs here, from
// timers, never inside a hook's dispatch (session end's bounded work aside:
// its spill write and, while BigQuery takes this session's rows, one request
// with a token already at hand (for a table it cannot find, the table's
// creation and one more send), and in a `-p` run a replay of parked files,
// all within its budget, none running a process).
//
// Delivery: batched tabledata.insertAll with a client-side timeout, retries
// with exponential backoff, then a local dead-letter file. Every failure path
// keeps the rows (on disk) or counts them as dropped; none throws into a hook.
// Every diagnostic is redacted before it is cut, kept, written or shown.
//
// While rows cannot be written for lack of working credentials or of
// permission, or because BigQuery cannot find the dataset or table, the
// writer holds that problem and shows it: the band above the prompt (drawn in
// register.ts), a toast and a transcript line once, and the status line, each
// with the fix and how many rows wait. The next send or replay BigQuery
// takes clears it.

import { type Config, canDeliver, deadLetterPartition, destinationDir, joinPath, tableRef } from './config.ts'
import { type Denial, type HttpAnswer, type Missing, type NotFound, TOKEN_INFO_URL, classifyInsert, classifyNotFound, createTableBody, insertAllBody, insertAllUrl, requestHeaders, tablesUrl } from './bigquery.ts'
import { type DeadLetterKind, type DeadLetterLine, HOST_FILE_BYTES, MAX_FILE_BYTES, type ParsedFile, fileName, fnv1a, isDeadLetterKind, kindOf, lineText, packBodies, packFiles, packLines, parseFile, sealFile } from './deadletter.ts'
import { randomHex } from './ids.ts'
import { BoundedQueue, type Queued } from './queue.ts'
import { type BqaaRow, fitRow, rowBytes, utf8Length } from './rows.ts'
import { cutAt, redactDiagnostic } from './sanitize.ts'
import { errorText } from './tracer.ts'

export type Timer = { cancel: () => void }

export type HttpInit = { method: string; headers: Record<string, string>; body?: string }

// Everything the writer reaches outside itself, wired to `$` in register.ts.
export type Io = {
  now: () => number
  after: (ms: number, fn: () => void) => Timer
  fetch: (url: string, init: HttpInit) => Promise<HttpAnswer>
  runCommand: (argv: string[], timeoutMs: number) => Promise<{ exitCode: number; stdout: string; stderr: string }>
  envToken: () => Promise<string | undefined>
  writeFile: (path: string, text: string) => Promise<void>
  readFile: (path: string) => Promise<string>
  // Whether a path exists. A writer without it reads the file, an empty text
  // being no file.
  exists?: (path: string) => Promise<boolean>
  listDir: (path: string) => Promise<readonly { name: string; kind: string; size: number; mtimeMs?: number }[]>
  storeGet: (key: string) => Promise<unknown>
  storeSet: (key: string, value: unknown) => Promise<void>
  storeDelete: (key: string) => Promise<void>
  status: (text: string | undefined) => void
  debug: (text: string) => void
  // The rest of the credential notice: a toast, a transcript line (dim,
  // never sent to the model), and a redraw of the band above the prompt.
  // A writer without them shows the status line alone.
  toast?: (text: string) => void
  notice?: (text: string) => void
  redraw?: () => void
  // True when the AbovePrompt band renders in this session, so problem
  // notices already visible in the band are not duplicated onto the persistent
  // status line.
  canShowBand?: () => boolean
  // The mod's own directory, where setup.sh is: the fix for a dataset
  // BigQuery cannot find names the script there. Absent, the fix is told
  // without a command.
  pluginRoot?: string
  // Rows just landed: BigQuery took them (a send or a replay), or a dry run
  // wrote them (at session end too), under `to`, the configuration they
  // were sent with. The welcome card says when the first ones land where
  // it says rows go.
  sent?: (rows: number, to: Config) => void
}

// Why rows cannot be written: no working credentials (the token source
// fails, or BigQuery refuses even a fresh token), BigQuery denied the request
// (the identity lacks permission on the dataset, billing or the BigQuery API
// is not enabled on the project, or the error says what else, `forbidden`), or
// it cannot find the dataset or table (not made yet, or made so recently that
// streaming inserts do not see it) or the project (mistyped, or deleted).
export type ProblemKind = 'credentials' | 'destination' | Denial
// `missing` says which one BigQuery could not find, for a destination problem;
// for a denial, `write` when BigQuery refused rows themselves (insertAll: no
// bigquery.tables.updateData, or no billing), which finding the table
// (tables.get) does not clear.
export type Problem = { kind: ProblemKind; reason: string; since: number; missing?: Missing | 'write' }

export type Counters = {
  // Rows built and queued.
  captured: number
  // Rows BigQuery accepted (or, in a dry run, written to the dry-run files).
  sent: number
  // Of `sent`, rows replayed from dead-letter / spill files via backfill.
  replayed: number
  // Rows moved to dead-letter files after a failure (retry + rejected).
  failed: number
  // Of those, rows BigQuery or the configuration refused.
  rejected: number
  // Rows written to spill files: at session end, or under queue pressure.
  spilled: number
  // Rows lost: dropped by the full queue, or a dead-letter write failed.
  dropped: number
  // Rows not queued because there was nowhere to send them.
  skipped: number
  retries: number
  batches: number
  truncatedRows: number
  redactions: number
  deadLetterFiles: number
}

export type BackfillReport = {
  // `force`: /bqaa-backfill force, which replays files another session's
  // replay holds (its mark, or a record cut off part-way) afresh.
  trigger: 'auto' | 'command' | 'force' | 'recovery'
  files: number
  rowsSent: number
  rowsLeft: number
  // Of rowsLeft, rows BigQuery refused: on this replay, or on the one whose
  // outcome this replay finished; moved to `rejected` files, which only
  // /bqaa-backfill sends.
  rowsRefused: number
  // Of rowsLeft, lines recorded for another table: kept as they were.
  otherTableRows: number
  // Files with rows that wait, left unread (another session's lease, a
  // record that cannot be read, the replay stopped first): their rows are in
  // none of the counts above.
  skippedFiles: number
  // Files over the 4 MiB `$.fs.read` limit, which cannot be read back.
  oversizedFiles: string[]
  // Files with no completion record that matches them: still being written,
  // or left by a writer that stopped part-way. Kept as they are, not read.
  incompleteFiles: string[]
  // Why the first file this replay left waiting for itself alone was left
  // (its record cannot be read, or is cut off, or another replay's mark
  // stands over it, or this replay could not write its own): the replay
  // goes on with the files after it.
  held: string | null
  // Files held by a standing `sending: true` mark or cut-off record that
  // require `/bqaa-backfill force` to replay.
  heldFiles?: number
  // What stopped the replay (the network, the credentials, the directory):
  // the files after it wait for the next one.
  error: string | null
  finishedAt: number | null
}

// What session end may do besides spilling (spillForExit).
export type ExitFlushOptions = {
  // Send the rows still queued in one request, while BigQuery takes this
  // session's requests and a token is at hand.
  sendQueued?: boolean
  // Then replay this table's spill and retry files in what is left of the
  // budget: for a run with no later moment to do it (`-p`).
  replaySpills?: boolean
}

// A moment on the host's clock: settled when it comes, and whether it has.
type Mark = { at: Promise<void>; passed: () => boolean }

// The moments an exit keeps to, from its start: the last for a token to come
// (EXIT_SEND_MIN_MS before the end), for its request to answer
// (EXIT_SPILL_RESERVE_MS before), for its replay to start a multi-batch write
// (EXIT_REPLAY_RESERVE_MS before), for a single-batch replay request to commit
// (EXIT_REPLAY_COMMIT_MS before), and the end of its budget.
type ExitMarks = { token: Mark; post: Mark; replay: Mark; replayPost: Mark; end: Mark }
type ReplayExitMarks = Pick<ExitMarks, 'replay' | 'replayPost' | 'end'>

// What a replay learns as it goes: how many of its rows still wait for a
// replay that runs by itself (lines, and files it did not read), and how
// many requests it sent.
type ReplayTally = { waiting: number; requests: number }

// Per-backfill-run cache of parsed complete dead-letter file parent headers
// indexed by basename, keeping torn-marker scans linear across a directory.
type RunParentIndex = Map<string, { size: number; parent: string | null }>

// What a replay made of a file's lines, one letter a line in the file's
// order (L landed, W waits as it was, R refused, K kept as written: another
// table's, or a kind this replay does not send), with each refused line's
// reason (`refusals`, in the same order, indexes `reasons`, which holds
// MAX_REASONS at most) and any `W` line indices whose exit-replay request was
// cut off or timed out after dispatch (`uncertainLines`).
type Outcome = { fates: string; reasons: string[]; refusals: number[]; uncertainLines?: number[] }

// A replayed file (`name`), and where its record is: in `$.store` under
// `recordKey`, or, when the store does not take it, in one of the two files
// `recordFiles` beside it (`outcome-` and the file's name, then `outcome-b-`
// and it: no replay takes either for rows), which take the record's
// updates in turn, so one cut off part-way leaves the one before it whole.
// A file beside it, in `dir`, which no record is written to, each writer's
// own (`doneFileOf`: `outcome-done-`, the writer's name, then the file's):
// written before it sends any of the file (`sending: true`), and overwritten
// with the retired outcome (`retired: true`) once done. No writer writes over
// or empties another's, so no late write of one takes another's away. A file
// is written once, under a name of its own, so its name and size tell it;
// `live` while it still holds its rows (a record of an emptied file is read
// for the files it left).
type Source = {
  dir: string
  name: string
  size: number
  fnv1a?: string
  strictFnv1a?: boolean
  recordKey: string
  recordFiles: readonly string[]
  v2RecordKey: string
  v2RecordFiles: readonly string[]
  live: boolean
}

// A file a replay has an outcome for: the outcome, the files that hold what
// is left of it under the names given them (`text` null once written),
// whether any of those holds rows that wait for a replay, whether its record
// may be in `recordFiles`, the number of its last record (`seq`), and whether
// this write converted the writer's sending mark into a retired done mark.
// Exact content identity of a reconciled or pending-reconciliation child file,
// validated by byte length and FNV-1a checksum before any truncation so a newer
// generation repopulating the same basename is never emptied. `needsLeftovers:
// false` records that none of the child's skipped rows overlapped any non-`'L'`
// parent leftover (`r.files \ r.adopted`); `leftoverParts` narrows the check to
// the exact parent leftover basename(s) carrying the child's skipped rows.
type ReconciledFile = {
  name: string
  size: number
  fnv1a: string
  skipIndices?: number[]
  needsLeftovers?: boolean
  leftoverParts?: string[]
}

// Exact content identity of a staged Phase 3 replacement part or adopted/leftover
// deliverable recorded in v2 before writing to disk (`replaces` records the
// owning child basename for adopted children and synthesized replacements;
// `rowKeys` / `unreadableLines` are populated on multi-part replacements so
// repairing one missing part subtracts rows already covered by surviving or
// delivered sibling parts; `observedRetired*` / `observedMarkBy` bind an
// unverified adopted child ref to the exact Phase-1 retired mark observed).
type StagedFile = {
  name: string
  size: number
  fnv1a: string
  replaces?: string
  rowKeys?: string[]
  unreadableLines?: string[]
  observedRetiredSeq?: number
  observedRetiredAt?: number
  observedRetiredFates?: string
  observedMarkBy?: string
}

// Generation-specific fingerprint of an already-written v1 child recorded when
// staging `v1skip-*` backups so resuming an interrupted legacy 0.1.3 advance
// recognizes earlier-generation parts instead of failing layout validation.
type V1WrittenPartRef = { index: number; name: string; size: number; fnv1a: string }

// Parsed metadata and sealed payload of a `v1skip-<id>-<parentName>` stash
// stored outside 0.1.3's replay filename namespace so legacy `/bqaa-backfill force`
// cannot deliver skipped rows prematurely while the parent is still live/leased.
type V1SkippedStash = {
  parent: string
  parentSize: number
  parentFnv1a: string
  partKind: DeadLetterKind
  deliverName: string
  partSize: number
  partFnv1a: string
  partText: string
  v1Fates?: string
  v1Files?: string[]
  v1WrittenParts?: V1WrittenPartRef[]
  stagedAt?: number
  promotedName?: string
  promotedAt?: number
}

type DirEntry = { name: string; kind: string; size: number; mtimeMs?: number }

type V1SkippedRunIndex = {
  getStashesForParent: (
    parentName: string,
    parentSize: number,
    parentDigest: string,
  ) => Promise<{
    hasBackup: boolean
    v1WrittenParts: V1WrittenPartRef[]
    v1Fates?: string
    v1Files?: string[]
    listedEntries?: readonly DirEntry[]
  }>
}

// Exact content identity of a pre-dispatch standalone backup (`parent: null`)
// staged before forced parent HTTP dispatch so a `0.1.3` `/bqaa-backfill force`
// after a crash never loses child rows while `0.1.4` drops it once superseded.
type BackupFile = { name: string; size: number; fnv1a: string; replaces: string; replacesSize: number; replacesFnv1a?: string; replacesOrig?: string }

// Snapshot fingerprint of a stale unretired v1 record that could neither be
// deleted nor neutralized in place when a v2 checkpoint took over, allowing
// subsequent 0.1.4 sessions to resume v2 instead of stalling in `'conflict'`.
type SupersededV1 = { size: number; seq: number; fates: string; files: string[] }

type DoneMarkTrust = 'any' | 'verified' | 'strict-non-legacy'

type Rewrite = Outcome &
  Source & {
    sourceFnv1a?: string
    // True when `sourceFnv1a` was inferred while resuming a digest-less legacy
    // checkpoint (or absorbing unwritten parts from a digest-less 0.1.3 peer)
    // rather than from a fresh 0.1.4 send; retired marks carrying this flag
    // preserve equal-size generation identity without discarding still-live
    // skipped-row stashes or legacy `v1SkippedBackup` files.
    legacyResumed?: boolean
    // True alongside `legacyResumed: true` only when live written leftover
    // parts on disk physically proved this parent generation's rows; allows
    // non-stash pre-dispatch backups and child reconciliation to treat the
    // retired mark as verified while skipped-row stashes remain strictly guarded.
    legacyPartsVerified?: boolean
    // In-memory digest of the live source bytes read during `resumeRewrite`,
    // used to detect concurrent source swaps before truncation WITHOUT
    // certifying `sourceFnv1a` onto journals resumed from digest-less 0.1.3 records.
    liveDigest?: string
    // Set when an emptied original child must recover from its pre-dispatch
    // backup so `markDone` persists `accountedKeys` on the retired mark and
    // backup recovery skips rows the parent already assigned an outcome to.
    emitRetiredAccountedKeys?: boolean
    files: { path: string; text: string | null; uncertain?: boolean }[]
    // Live children adopted from a superseded same-size conflicting journal
    // during `/bqaa-backfill force`, kept separate from the positional plan
    // in `files` so interrupted-write recovery still matches `leftoverFiles()`.
    adoptedFiles?: string[]
    // Subset of `adoptedFiles` whose own on-disk retired mark lacked verified
    // delivery proof (`classifyChild` could neither reconcile nor strip rows),
    // so even a subsequent `'auto'` pass scanning those children delivers them
    // instead of accepting their unverified retired marks and emptying unsent.
    unverifiedAdoptedFiles?: string[]
    diffGenAdoptedFiles?: string[]
    // Earlier same-size live children whose rows are already fully accounted
    // for by this forced rewrite (or moved into replacement adopted files),
    // kept in retired `files` (so 0.1.3 preserves repopulated children) with
    // exact `{ size, fnv1a }` digests in `reconciled` (so 0.1.4 drops unchanged
    // stale copies and empties them only while content still matches).
    reconciledFiles?: ReconciledFile[]
    // Earlier same-size live children that must be reconciled before parent
    // retirement (mixed children awaiting replacement writes, or children held
    // by a foreign lease / transient read error), persisted in v2 so parent's
    // confirmed outcome is durable first and automatic replay holds them.
    pendingReconcile?: ReconciledFile[]
    // Planned replacement parts pre-recorded with `{ name, size, fnv1a }` in v2
    // before writing any part to disk in Phase 3 so a partial multi-part write
    // failure or crash never exposes an unpromoted part or truncates a foreign file.
    stagedFiles?: StagedFile[]
    // Standalone (`parent: null`) backup copies of guarded `parent: P` children
    // staged before forced parent HTTP dispatch so `0.1.3 force` after a crash
    // delivers them (deduped by `event_id`) and `0.1.4` cleans them up safely.
    backupFiles?: BackupFile[]
    // Non-uncertain standalone files (`parent: null`) currently guarded by a
    // temporary `doneFileOf(..., this.mark)` sending mark until parent
    // retirement or reconciled-child cleanup settles.
    // Exact `{ name, size, fnv1a }` fingerprints of deliverable leftover and
    // adopted replacement files so `unretiredV2ReplacementsAccounted` never
    // mistakes a reused basename for the original replacement generation.
    deliverableRefs?: StagedFile[]
    tempMarks?: Set<string>
    // Live children guarded by `0.1.3`-honored `childGuard` sending marks
    // (`childPath -> guardedSize`) placed before forced parent replay or v2
    // persistence so 0.1.3 neither drops nor resends them across restarts.
    childGuardMarks?: Map<string, number>
    // Unique replay attempt token bound to pre-dispatch child guards/backups,
    // plus all prior standing guard attempts observed on those children so
    // `stagedGuardState` never authorizes recovery from a pre-force v2 record.
    guardAttempt?: string
    guardAttempts?: string[]
    supersedesV1?: SupersededV1
    accountedRowKeys?: ReadonlySet<string>
    // Row identities skipped in `backfillFile` because a parent/sibling guard
    // already covered them, emitted onto the child's retired done mark so
    // `stagedGuardState` never drops a surviving sibling replacement relying on
    // those skipped rows.
    skippedRowKeys?: string[]
    // Row identities actually landed by `backfillFile` when a child also had
    // skipped rows and mixed non-'L' fates, so multi-part backup rescue skips
    // rows the child already delivered even when line counts differ per part.
    landedRowKeys?: string[]
    // Map from non-`'L'` parent row identity to the exact generated leftover
    // basename(s) (`r.files \ r.adopted`) carrying that row. Used during child
    // reconciliation to stamp `needsLeftovers: false` or narrow `leftoverParts`.
    leftoverPartsByRowKey?: ReadonlyMap<string, ReadonlySet<string>>
    waits: boolean
    filed: boolean
    seq: number
    wroteDone?: boolean
    useV2?: boolean
    // Persisted onto the retired done mark when the corroborated-0.1.3 +
    // matching-v2 shortcut retires a live parent, so `parentFate` keeps any
    // unlisted retry child arriving from an overlapping older generation for
    // `/bqaa-backfill force` instead of emptying it as a late copy.
    preserveUnlistedChildren?: boolean
    stampedIds?: boolean
    layoutsDiffer?: boolean
    deferredByLease?: boolean
    force?: boolean
    supersededUnaccounted?: Partial<Journal>
    supersededConflictV2?: Partial<Journal>
  }

// The record of a Rewrite, which every writer reads: written before what is
// left is, and updated as each file of it is written; once every one is,
// written as the mark that the file was done (`retired`, in the writer's
// `doneFileOf`),
// which is kept a day. A writer that finds it (a later session.start's,
// another session's, or this one after another writer moved it on) writes
// what is still missing, from the source and the outcome, and sends none of
// the file's rows again.
type Journal = Outcome & {
  size: number
  sourceFnv1a?: string
  legacyResumed?: boolean
  legacyPartsVerified?: boolean
  files: string[]
  written: boolean[]
  adopted?: string[]
  unverifiedAdopted?: string[]
  diffGenAdopted?: string[]
  deliverableRefs?: StagedFile[]
  reconciled?: ReconciledFile[]
  pendingReconcile?: ReconciledFile[]
  stagedFiles?: (string | StagedFile)[]
  backupFiles?: BackupFile[]
  attempt?: string
  attempts?: string[]
  accountedKeys?: string[]
  skippedRowKeys?: string[]
  landedRowKeys?: string[]
  emitRetiredAccountedKeys?: boolean
  preserveUnlistedChildren?: boolean
  supersedesV1?: SupersededV1
  uncertain?: boolean[]
  stampedIds?: boolean
  waits: boolean
  seq: number
  retired?: boolean
  retiredAt?: number
}

const TIMED_OUT = Symbol('timed out')
const CUTOFF = Symbol('cutoff')
const MAX_BATCHES_PER_TICK = 10
const LEASE_MS = 10 * 60 * 1000
// How long an empty dead-letter file, with nothing beside it to say a
// replay emptied it, may be one whose write is still under way (a write is
// not atomic, and can show the file empty first): a lease's time.
const WRITE_PENDING_MS = LEASE_MS
// A table this writer made gets this long before a 404 for it is the notice:
// streaming inserts may not see a new table for a while.
const NEW_TABLE_MS = 120_000
// While credentials or a missing dataset are the problem, a retry comes at
// least this often, so rows flow again soon after the person signs in or
// makes the dataset.
const QUICK_RETRY_CAP_MS = 30_000
// How long a failed lookup of the credential's account is kept before it is
// tried again.
const IDENTITY_RETRY_MS = 10 * 60 * 1000
const EMAIL = /^[^\s@]{1,64}@[^\s@]{1,255}$/
// Longest diagnostic kept: the last error, a report's error, a line's reason.
const DIAGNOSTIC_CHARS = 1000
// Most row ids kept to count a refused or parked row once; past that, rows
// are counted without the check.
const COUNTED_IDS = 10_000
// Most refusal reasons a replay keeps for one file: the first ones as
// BigQuery gave them, then OTHER_REASON for every row refused for yet another.
// So a file's replay record stays small: a letter and a small number a line,
// these reasons, and the names of what is left.
const MAX_REASONS = 16
const OTHER_REASON = `refused for another reason (a replay keeps ${MAX_REASONS} reasons a file)`
// How long the mark of a file done stays beside it: no late write of another
// session's copy comes that long after.
const RETIRED_MS = 24 * 60 * 60 * 1000
// Largest replay record kept in `$.store`, which holds 4 MiB of JSON in all
// for every key of the mod's: a larger one goes to the file beside its source.
const STORE_RECORD_BYTES = 64 * 1024
// Longest `Run: <command>` line the band (register.ts) and the transcript
// show whole; a longer command is shown whole by /bqaa-status alone.
export const COMMAND_LINE_CHARS = 1000
// Longest setup command offered at all.
const SETUP_COMMAND_CHARS = 4000
// Session end's own request starts only with at least EXIT_SEND_MIN_MS of
// its budget left, and is given up EXIT_SPILL_RESERVE_MS before the budget
// ends, so the rows it did not land are spilled within it. The request so
// has at least 300 ms to be answered: one given up sooner may still land,
// and its rows, spilled as well, would go twice (event_id dedups them).
const EXIT_SEND_MIN_MS = 450
const EXIT_SPILL_RESERVE_MS = 150
// Session end creates a missing table only if at least this much time remains
// before the post mark.
const EXIT_CREATE_TABLE_MIN_MS = 250
// Session end's replay starts only with at least EXIT_REPLAY_MIN_MS left
// (EXIT_REPLAY_POST_MIN_MS HTTP window plus EXIT_REPLAY_RESERVE_MS for
// multi-batch outcome writes), and gives first requests up to
// EXIT_REPLAY_COMMIT_MS before the budget ends to land and commit.
const EXIT_REPLAY_POST_MIN_MS = 300
const EXIT_REPLAY_RESERVE_MS = 100
const EXIT_REPLAY_COMMIT_MS = 25
const EXIT_REPLAY_MIN_MS = EXIT_REPLAY_POST_MIN_MS + EXIT_REPLAY_RESERVE_MS
// Historical cleanup runs only after live spills, and during session-end
// replay takes at most this cap and share of the remaining exit budget.
const EXIT_CLEANUP_CAP_MS = 100
const EXIT_CLEANUP_SHARE = 0.25

const diagnostic = (text: string, maxChars = DIAGNOSTIC_CHARS): string => redactDiagnostic(text, maxChars)
// An error's own message, without the `Error: ` errorText puts first.
const messageOf = (err: unknown): string => (err instanceof Error ? err.message : errorText(err))
// One line of a command's error output: its `ERROR:` line when it has one
// (gcloud prints `WARNING:` lines first), else its first line.
const errorLine = (text: string): string => {
  let first = ''
  for (const raw of text.split('\n')) {
    const line = raw.trim()
    if (line.startsWith('ERROR:')) return line
    if (first === '') first = line
  }
  return first
}
// The token command, named by its program only: its arguments can hold a
// credential (a key file, a header, a password).
const programName = (argv: readonly string[]): string => (argv[0] ?? '').split(/[\\/]/).pop() || 'command'

const HEADLINE: Record<Exclude<ProblemKind, 'destination'>, string> = {
  credentials: 'no working Google credentials',
  permission: 'BigQuery denied the identity access to the dataset',
  billing: 'billing is not enabled on the Google Cloud project',
  'api-disabled': 'the BigQuery API is not enabled on the Google Cloud project',
  forbidden: 'BigQuery refused the request',
}
// How much of BigQuery's error the `forbidden` headline gives: the status line
// (300 characters) still has room for the fix and the count.
const HEADLINE_ERROR_CHARS = 160

// What fixes each denial. Rows BigQuery refused are not replayed on their own.
const DENIAL_FIX: Record<Denial, (c: Config) => string> = {
  permission: c => `ask for bigquery.tables.get and bigquery.tables.updateData on the table ${c.project}.${c.dataset}.${c.table} (no role that reads rows)`,
  billing: c => `enable billing on the project ${c.project} (streaming inserts need it)`,
  'api-disabled': c => `enable the BigQuery API (bigquery.googleapis.com) on the project ${c.project}`,
  forbidden: () => 'resolve that error',
}
const isDenial = (kind: ProblemKind | undefined): kind is Denial => kind !== undefined && Object.hasOwn(DENIAL_FIX, kind)

const projectMissingHeadline = (c: Config): string => `BigQuery cannot find the project ${c.project}`

// The names setup.sh takes (it checks them the same way before any call): a
// command is offered only for these, so nothing in it is read by the shell
// as anything but the name.
const PLAIN_PROJECT = /^([a-z0-9.-]+:)?[a-z][-a-z0-9]{4,28}[a-z0-9]$/
const PLAIN_NAME = /^[A-Za-z0-9_]{1,1024}$/
const PLAIN_LOCATION = /^[A-Za-z0-9-]+$/
// A path as one shell word: in single quotes, any single quote in it closed,
// escaped and reopened.
const shellQuote = (text: string): string => `'${text.replace(/'/g, `'\\''`)}'`

// Builds the shell command to run the mod's setup.sh for `c`, or null when
// `root` is unknown or not a POSIX path without control characters, any name
// is one setup.sh would refuse, or the command would be cut or redacted.
export function buildSetupCommand(c: Config, root: string | undefined): string | null {
  if (root === undefined || !root.startsWith('/') || /[\u0000-\u001f\u007f]/.test(root)) return null
  const views = `${c.dataset}_reporting`
  if (!PLAIN_PROJECT.test(c.project) || ![c.dataset, views, c.table].every(name => PLAIN_NAME.test(name)) || !PLAIN_LOCATION.test(c.location)) return null
  const script = root.endsWith('/') ? `${root}setup.sh` : `${root}/setup.sh`
  const command = `BQAA_PROJECT_ID=${c.project} BQAA_DATASET=${c.dataset} BQAA_TABLE=${c.table} BQAA_VIEWS_DATASET=${views} BQAA_LOCATION=${c.location} bash ${shellQuote(script)}`
  return diagnostic(`Run: ${command}`, SETUP_COMMAND_CHARS + 5) === `Run: ${command}` ? command : null
}

// A POSIX path without control characters, as a command may name it.
const plainPath = (path: string | undefined): path is string => path !== undefined && path.startsWith('/') && !/[\u0000-\u001f\u007f]/.test(path)

// `command`, or null where redaction would change it as shown.
const shownWhole = (command: string): string | null => (diagnostic(`Run: ${command}`, SETUP_COMMAND_CHARS + 5) === `Run: ${command}` ? command : null)

// The insert-only team setup, as setup.sh --team and the script's own hint
// show it: a writer service account that may only insert rows, a group that
// may impersonate it, and a group that reads the views.
const TEAM_FLAGS = '--service-account bqaa-row-writer --writer-role row-writer --token-creator group:WRITERS --reader group:READERS'

// The command a project administrator runs once to set up who writes and who
// reads the table: the mod's scripts/setup_gcp_prereqs.py for `c`'s names and
// the views dataset buildSetupCommand names, with the groups to fill in
// (PREREQS_NOTE says so). Without --execute it is a dry run, for which
// Python's standard library is enough, so the command installs nothing. Null
// as for buildSetupCommand.
export function buildPrereqsCommand(c: Config, root: string | undefined): string | null {
  if (!plainPath(root)) return null
  const views = `${c.dataset}_reporting`
  if (!PLAIN_PROJECT.test(c.project) || ![c.dataset, views, c.table].every(name => PLAIN_NAME.test(name)) || !PLAIN_LOCATION.test(c.location)) return null
  const script = root.endsWith('/') ? `${root}scripts/setup_gcp_prereqs.py` : `${root}/scripts/setup_gcp_prereqs.py`
  return shownWhole(`python3 ${shellQuote(script)} --project ${c.project} --dataset ${c.dataset} --table ${c.table} --location ${c.location} --views-dataset ${views} ${TEAM_FLAGS}`)
}

// Shown under that command. Applying the plan calls the BigQuery Python
// client: it goes in a virtual environment in the administrator's home
// directory, not in the mod's directory, nor in a shared one such as /tmp,
// where another user could make the environment first.
export const PREREQS_NOTE =
  'Replace group:WRITERS and group:READERS with your own groups, such as group:writers@example.com. Applying the plan (--execute) needs google-cloud-bigquery: run python3 -m venv ~/.bqaa-mod/venv && ~/.bqaa-mod/venv/bin/pip install google-cloud-bigquery, then run the command with ~/.bqaa-mod/venv/bin/python in place of python3.'

// The command that deletes the dead-letter files no replay needs any more
// (the mod's scripts/clean_dead_letter.py, run while no session is running):
// for the default directory, which the script cleans when given none, the
// script alone; else with `c`'s directory named. Null when `root` or the
// directory is not a POSIX path without control characters, or the command
// would be redacted.
export function buildCleanupCommand(c: Config, root: string | undefined): string | null {
  if (!plainPath(root) || (!c.deadLetterDirIsDefault && !plainPath(c.deadLetterDir))) return null
  const script = root.endsWith('/') ? `${root}scripts/clean_dead_letter.py` : `${root}/scripts/clean_dead_letter.py`
  return shownWhole(`python3 ${shellQuote(script)}${c.deadLetterDirIsDefault ? '' : ` ${shellQuote(c.deadLetterDir)}`}`)
}

// Prefix for deterministic fallback `event_id` values synthesized for legacy
// dead-letter rows that lacked `row.event_id`. Giving such rows a stable
// `event_id` ensures BigQuery `insertAll` carries a consistent `insertId` and
// the SQL daily views deduplicate them across both 0.1.3 and 0.1.4 replays.
const FALLBACK_EVENT_ID_PREFIX = 'dl:'
const fallbackEventId = (itemKey: string): string => {
  const full = `${FALLBACK_EVENT_ID_PREFIX}${itemKey}`
  if (utf8Length(full) <= 120) return full
  const asciiPrefix = itemKey.replace(/[^\x20-\x7e]/g, '').slice(0, 64)
  const h1 = fnv1a(itemKey)
  const h2 = fnv1a(`${itemKey}\0${itemKey.length}`)
  return asciiPrefix ? `${FALLBACK_EVENT_ID_PREFIX}${h1}${h2}:${asciiPrefix}` : `${FALLBACK_EVENT_ID_PREFIX}${h1}${h2}`
}

// How the refused and parked counts know a line's row: its event_id; for one
// with none (in a file another writer made), the key a replay gave the line
// as it rewrote it, else the file (`name`) and the line's place there, which
// that key keeps. So such a row counts once however often it is refused,
// and rows alike in two files count as two.
const keyOf = (line: DeadLetterLine, name: string, index: number): string => {
  const id = line.row.event_id
  if (typeof id === 'string' && id !== '') {
    if (id.startsWith(FALLBACK_EVENT_ID_PREFIX) && id.length > FALLBACK_EVENT_ID_PREFIX.length) {
      if (typeof line.key === 'string' && line.key !== '') return line.key
      return id.slice(FALLBACK_EVENT_ID_PREFIX.length)
    }
    return id
  }
  return typeof line.key === 'string' && line.key !== '' ? line.key : `${name}#${index}`
}

// Preserves existing `row.event_id` unchanged; for ID-less dead-letter rows,
// stamps both envelope `key` and deterministic `row.event_id` so BigQuery
// `insertAll` (`insertId`) and daily views deduplicate across versions.
const ensureRowEventId = (line: DeadLetterLine, name: string, index: number): DeadLetterLine => {
  const id = line.row.event_id
  if (typeof id === 'string' && id !== '') return line
  const itemKey = keyOf(line, name, index)
  return { ...line, key: itemKey, row: { ...line.row, event_id: fallbackEventId(itemKey) } }
}

// Whether an outcome is one for these lines: a letter for each, and a reason
// it holds for each refused one.
const fitsLines = (file: ParsedFile, outcome: Outcome): boolean =>
  outcome.fates.length === file.lines.length &&
  /^[LWRK]*$/.test(outcome.fates) &&
  outcome.refusals.length === outcome.fates.split('R').length - 1 &&
  outcome.refusals.every(k => outcome.reasons[k] !== undefined) &&
  (outcome.uncertainLines === undefined ||
    (Array.isArray(outcome.uncertainLines) &&
      outcome.uncertainLines.every(n => typeof n === 'number' && Number.isInteger(n) && n >= 0 && n < file.lines.length && outcome.fates[n] === 'W')))

const baseOf = (p: string): string => p.split(/[\\/]/).pop() ?? p

const dirOf = (p: string): string => {
  const cut = Math.max(p.lastIndexOf('/'), p.lastIndexOf('\\'))
  return cut <= 0 ? (cut === 0 ? p[0] as string : '') : p.slice(0, cut)
}

const inDir = (path: string, dir: string): boolean => {
  const trimmed = dir.replace(/[\\/]+$/, '')
  if (trimmed === '') return (path.startsWith('/') || path.startsWith('\\')) && !path.slice(1).includes('/') && !path.slice(1).includes('\\')
  if (!path.startsWith(trimmed)) return false
  const sep = path[trimmed.length]
  if (sep !== '/' && sep !== '\\') return false
  const rest = path.slice(trimmed.length + 1)
  return rest !== '' && !rest.includes('/') && !rest.includes('\\')
}

const dirKey = (dir: string): string => {
  const trimmed = dir.replace(/[\\/]+$/, '')
  return trimmed === '' && (dir.startsWith('/') || dir.startsWith('\\')) ? '/' : trimmed
}

const sameNames = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((name, i) => baseOf(name) === baseOf(b[i] ?? ''))

type HeldEntry = { reason: string; mayBeActive: boolean; activeCertain?: boolean }
type ActiveSendingMark = { path: string; name: string; dir: string; trigger: BackfillReport['trigger']; size: number }

// A record as a writer finds it, and whether one may be in a file beside the
// source (to empty along with it). `v2` marks versioned split journals carrying
// `uncertainLines`, stored under keys/filenames older 0.1.3 readers ignore.
type Found = { journal: Partial<Journal>; filed: boolean; v2?: boolean; markBy?: string }
// No outcome recorded, and replays' marks (`pending`, the writers that left
// them; `activeBy`, standing marks from non-self sessions; `nonUncertainBy`,
// complete non-uncertain marks whose owner may still be live): each sent rows,
// or is about to, and may yet record one.
type Pending = {
  pending: string[]
  activeBy?: string[]
  nonUncertainBy?: string[]
  nonStagedBy?: string[]
  uncertain?: boolean
  stagedFor?: string
  stagedForSize?: number
  childGuard?: boolean
  replaces?: string
  attempts?: string[]
  backup?: boolean
  v1SkippedBackup?: boolean
  backupForSize?: number
  backupForFnv1a?: string
  backupFnv1a?: string
}

// Where the record of the file `name`, `size` long, in `dir` is kept.
const sourceFor = (dir: string, name: string, size: number, c: Config): Source => {
  const dest = destinationDir(tableRef(c))
  return {
    dir,
    name,
    size,
    recordKey: `replayed:${dest}/${name}`,
    recordFiles: [joinPath(dir, `outcome-${name}`), joinPath(dir, `outcome-b-${name}`)],
    v2RecordKey: `replayed:v2:${dest}/${name}`,
    v2RecordFiles: [joinPath(dir, `outcome2-${name}`), joinPath(dir, `outcome2-b-${name}`)],
    live: true,
  }
}
// The mark the writer `by` leaves before sending (`sending: true`) and once
// finished (`retired: true`), in `doneFileOf`. `markerOf` also recognizes
// legacy `outcome-sending-` markers from prior versions.
const doneFileOf = (dir: string, name: string, by: string): string => joinPath(dir, `outcome-done-${by}-${name}`)
const markerOf = (file: string, name: string): string | null => {
  const marked = /^outcome-(?:sending|done)-([0-9a-z]+)-(.+)$/.exec(file)
  return marked !== null && marked[2] === name ? (marked[1] as string) : null
}
const doneMarkerOf = (file: string, name: string): string | null => {
  const marked = /^outcome-done-([0-9a-z]+)-(.+)$/.exec(file)
  return marked !== null && marked[2] === name ? (marked[1] as string) : null
}
// Stash file holding rows that shipped 0.1.3 would skip when resuming an
// unretired earlier-digest same-size v1 checkpoint. Stored outside 0.1.3's
// `spill|retry|rejected` replay namespace and `outcome-*` record namespace so
// legacy `/bqaa-backfill force` and legacy retention cleanup ignore it.
export const v1SkipStashOf = (name: string): string | null => {
  const m = /^v1skip-[0-9a-z]+-(.+)$/.exec(name)
  const candidate = m !== null ? (m[1] as string) : null
  return candidate !== null && kindOf(candidate) !== null ? candidate : null
}
const v1SkipStashFile = (dir: string, id: string, parentName: string): string => joinPath(dir, `v1skip-${id}-${parentName}`)

const normalizeV1WrittenParts = (value: unknown): V1WrittenPartRef[] => {
  if (!Array.isArray(value)) return []
  const byIdx = new Map<number, V1WrittenPartRef>()
  for (const item of value) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) continue
    const rec = item as { index?: unknown; name?: unknown; size?: unknown; fnv1a?: unknown }
    if (
      typeof rec.index !== 'number' ||
      !Number.isInteger(rec.index) ||
      rec.index < 0 ||
      typeof rec.name !== 'string' ||
      rec.name === '' ||
      typeof rec.size !== 'number' ||
      !Number.isFinite(rec.size) ||
      rec.size <= 0 ||
      typeof rec.fnv1a !== 'string' ||
      rec.fnv1a === ''
    ) {
      continue
    }
    byIdx.set(rec.index, { index: rec.index, name: baseOf(rec.name), size: rec.size, fnv1a: rec.fnv1a })
  }
  return [...byIdx.values()].sort((a, b) => a.index - b.index)
}

const v1SkipDeliverCandidates = (deliverName: string): string[] => {
  const base = baseOf(deliverName)
  const out = [base]
  if (base.endsWith('.jsonl')) {
    const stem = base.slice(0, -6)
    for (let i = 1; i <= 7; i += 1) out.push(`${stem}-r${i}.jsonl`)
  }
  return out
}

const parseV1SkipStash = (raw: unknown): V1SkippedStash | 'torn' | undefined => {
  if (typeof raw !== 'string' || raw === '') return undefined
  if (!raw.endsWith('\n')) return 'torn'
  const cut = raw.lastIndexOf('\n', raw.length - 2)
  if (cut === -1) return 'torn'
  const body = raw.slice(0, cut + 1)
  const sealLine = raw.slice(cut + 1, -1)
  let seal: Record<string, unknown>
  try {
    const parsed = JSON.parse(sealLine) as unknown
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return 'torn'
    seal = parsed as Record<string, unknown>
  } catch {
    return 'torn'
  }
  if (
    seal.complete !== true ||
    'row' in seal ||
    typeof seal.lines !== 'number' ||
    typeof seal.fnv1a !== 'string' ||
    seal.lines !== body.split('\n').length - 1 ||
    seal.fnv1a !== fnv1a(body)
  ) {
    return 'torn'
  }
  const firstNl = body.indexOf('\n')
  if (firstNl <= 0) return 'torn'
  const headerLine = body.slice(0, firstNl)
  const partBody = body.slice(firstNl + 1)
  if (partBody === '') return 'torn'
  let header: Record<string, unknown>
  try {
    const parsed = JSON.parse(headerLine) as unknown
    if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) return 'torn'
    header = parsed as Record<string, unknown>
  } catch {
    return 'torn'
  }
  if (
    header.v1SkippedStash !== true ||
    typeof header.parent !== 'string' ||
    header.parent === '' ||
    typeof header.parentSize !== 'number' ||
    !Number.isInteger(header.parentSize) ||
    header.parentSize <= 0 ||
    typeof header.parentFnv1a !== 'string' ||
    header.parentFnv1a === '' ||
    !isDeadLetterKind(header.partKind) ||
    typeof header.deliverName !== 'string' ||
    header.deliverName === '' ||
    typeof header.partSize !== 'number' ||
    !Number.isInteger(header.partSize) ||
    header.partSize <= 0 ||
    typeof header.partFnv1a !== 'string' ||
    header.partFnv1a === ''
  ) {
    return 'torn'
  }
  const parent = baseOf(header.parent)
  if (kindOf(parent) === null) return 'torn'
  const deliverName = baseOf(header.deliverName)
  if (kindOf(deliverName) !== header.partKind || deliverName === parent) return 'torn'
  const partText = sealFile(partBody)
  if (utf8Length(partText) !== header.partSize || fnv1a(partText) !== header.partFnv1a) return 'torn'
  const v1Fates = typeof header.v1Fates === 'string' && header.v1Fates !== '' ? header.v1Fates : undefined
  const v1Files = Array.isArray(header.v1Files)
    ? header.v1Files.filter((f): f is string => typeof f === 'string' && f !== '').map(baseOf)
    : undefined
  const v1WrittenParts = normalizeV1WrittenParts(header.v1WrittenParts)
  const stagedAt = typeof header.stagedAt === 'number' && Number.isFinite(header.stagedAt) ? header.stagedAt : undefined
  let promotedName: string | undefined
  if ('promotedName' in header && header.promotedName !== undefined) {
    if (typeof header.promotedName !== 'string' || header.promotedName === '') return 'torn'
    const normalizedPromoted = baseOf(header.promotedName)
    if (kindOf(normalizedPromoted) !== header.partKind || normalizedPromoted === parent) return 'torn'
    promotedName = normalizedPromoted
  }
  let promotedAt: number | undefined
  if ('promotedAt' in header && header.promotedAt !== undefined) {
    if (typeof header.promotedAt !== 'number' || !Number.isFinite(header.promotedAt)) return 'torn'
    promotedAt = header.promotedAt
  }
  return {
    parent,
    parentSize: header.parentSize,
    parentFnv1a: header.parentFnv1a,
    partKind: header.partKind,
    deliverName,
    partSize: header.partSize,
    partFnv1a: header.partFnv1a,
    partText,
    ...(v1Fates !== undefined ? { v1Fates } : {}),
    ...(v1Files !== undefined && v1Files.length > 0 ? { v1Files } : {}),
    ...(v1WrittenParts.length > 0 ? { v1WrittenParts } : {}),
    ...(stagedAt !== undefined ? { stagedAt } : {}),
    ...(promotedName !== undefined ? { promotedName } : {}),
    ...(promotedAt !== undefined ? { promotedAt } : {}),
  }
}

const formatV1SkipStash = (stash: V1SkippedStash): string => {
  const cut = stash.partText.lastIndexOf('\n', stash.partText.length - 2)
  const partBody = cut >= 0 ? stash.partText.slice(0, cut + 1) : stash.partText
  const header = {
    v1SkippedStash: true,
    parent: stash.parent,
    parentSize: stash.parentSize,
    parentFnv1a: stash.parentFnv1a,
    partKind: stash.partKind,
    deliverName: stash.deliverName,
    partSize: stash.partSize,
    partFnv1a: stash.partFnv1a,
    ...(stash.v1Fates !== undefined ? { v1Fates: stash.v1Fates } : {}),
    ...(stash.v1Files !== undefined && stash.v1Files.length > 0 ? { v1Files: stash.v1Files } : {}),
    ...(stash.v1WrittenParts !== undefined && stash.v1WrittenParts.length > 0 ? { v1WrittenParts: stash.v1WrittenParts } : {}),
    ...(stash.stagedAt !== undefined ? { stagedAt: stash.stagedAt } : {}),
    ...(stash.promotedName !== undefined ? { promotedName: stash.promotedName } : {}),
    ...(stash.promotedAt !== undefined ? { promotedAt: stash.promotedAt } : {}),
  }
  return sealFile(`${JSON.stringify(header)}\n${partBody}`)
}

// The source file of a record file's name, if it is one. /bqaa-status
// (register.ts) pairs record files with their sources by it too.
export const recordOf = (name: string): string | null => {
  const marked = /^outcome-(?:sending|done)-[0-9a-z]+-(.+)$/.exec(name)
  let candidate: string | null = marked !== null ? (marked[1] as string) : null
  if (candidate === null) {
    for (const prefix of ['outcome2-b-', 'outcome2-', 'outcome-b-', 'outcome-']) {
      if (name.startsWith(prefix)) {
        candidate = name.slice(prefix.length)
        break
      }
    }
  }
  return candidate !== null && kindOf(candidate) !== null ? candidate : null
}

const isNotFoundError = (err: unknown): boolean => {
  if (typeof err === 'object' && err !== null && 'code' in err) {
    const code = (err as { code?: unknown }).code
    if (typeof code === 'string' && code !== '') return code === 'ENOENT'
  }
  return /\bENOENT\b|no such file|file not found/i.test(errorText(err))
}

const journalChildNames = (journal: Partial<Journal>): string[] => {
  const names: string[] = []
  if (Array.isArray(journal.files)) {
    for (const f of journal.files) {
      if (typeof f === 'string' && f !== '') names.push(baseOf(f))
    }
  }
  for (const ref of normalizeReconciled(journal.pendingReconcile, true)) names.push(ref.name)
  for (const ref of normalizeReconciled(journal.reconciled)) names.push(ref.name)
  for (const staged of normalizeStaged(journal.stagedFiles)) names.push(staged)
  for (const deliv of normalizeStagedRefs(journal.deliverableRefs)) names.push(deliv.name)
  for (const b of normalizeBackups(journal.backupFiles)) names.push(b.name)
  return names
}

const sameLeftoverPartitioning = (
  a: readonly { kind: DeadLetterKind; text: string; uncertain?: boolean }[],
  b: readonly { kind: DeadLetterKind; text: string; uncertain?: boolean }[],
): boolean => {
  if (a.length !== b.length) return false
  const bodyLines = (text: string): number => text.split('\n').length - 2
  return a.every(
    (part, i) =>
      part.kind === b[i]?.kind &&
      Boolean(part.uncertain) === Boolean(b[i]?.uncertain) &&
      bodyLines(part.text) === bodyLines(b[i]!.text),
  )
}

const isEmptiedSentinel = (journal: Partial<Journal>): boolean =>
  journal.size === 0 &&
  (journal.fates === undefined || journal.fates === '') &&
  (!Array.isArray(journal.files) || journal.files.length === 0)

const groupCompanions = <T extends { name: string; kind?: string; size: number }>(entries: readonly T[]): Map<string, T[]> => {
  const bySource = new Map<string, T[]>()
  for (const entry of entries) {
    if ((entry.kind !== undefined && entry.kind !== 'file') || entry.size <= 0) continue
    const of = recordOf(entry.name)
    if (of === null) continue
    const list = bySource.get(of)
    if (list) list.push(entry)
    else bySource.set(of, [entry])
  }
  return bySource
}

// Which files of what is left a record has as written: all of them for a
// record that does not say.
const writtenOf = (journal: Partial<Journal>): boolean[] => {
  const files = Array.isArray(journal.files) ? journal.files : []
  return Array.isArray(journal.written) ? files.map((_, i) => journal.written?.[i] === true) : files.map(() => true)
}

const isClearedSlot = (val: unknown): boolean =>
  val === undefined || val === null || (typeof val === 'object' && !Array.isArray(val) && (val as { cleared?: unknown }).cleared === true)

const stripParentSeal = (sealed: string): string => {
  if (!sealed.endsWith('\n')) return sealed
  const start = sealed.lastIndexOf('\n', sealed.length - 2) + 1
  const parsed = parseFile(sealed)
  if (!parsed.complete || parsed.parent === null) return sealed
  return sealFile(sealed.slice(0, start))
}

const normalizeSupersededV1 = (value: unknown): SupersededV1 | undefined => {
  if (value === null || typeof value !== 'object' || Array.isArray(value)) return undefined
  const rec = value as { size?: unknown; seq?: unknown; fates?: unknown; files?: unknown }
  if (
    typeof rec.size !== 'number' ||
    !Number.isFinite(rec.size) ||
    typeof rec.seq !== 'number' ||
    !Number.isFinite(rec.seq) ||
    typeof rec.fates !== 'string' ||
    !Array.isArray(rec.files)
  ) {
    return undefined
  }
  const files: string[] = []
  for (const item of rec.files) {
    if (typeof item !== 'string' || item === '') return undefined
    files.push(baseOf(item))
  }
  return { size: rec.size, seq: rec.seq, fates: rec.fates, files }
}

const matchesSupersededV1 = (v1: Partial<Journal>, ref: SupersededV1 | undefined): boolean =>
  ref !== undefined &&
  v1.retired !== true &&
  v1.size === ref.size &&
  seqOf(v1) === ref.seq &&
  v1.fates === ref.fates &&
  sameNames(Array.isArray(v1.files) ? v1.files : [], ref.files)

const normalizeReconciled = (value: unknown, allowEmptyChecksum = false): ReconciledFile[] => {
  if (!Array.isArray(value)) return []
  const seen = new Set<string>()
  const out: ReconciledFile[] = []
  for (const item of value) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) continue
    const rec = item as {
      name?: unknown
      size?: unknown
      fnv1a?: unknown
      skipIndices?: unknown
      needsLeftovers?: unknown
      leftoverParts?: unknown
    }
    if (typeof rec.name !== 'string' || rec.name === '') continue
    const name = baseOf(rec.name)
    if (seen.has(name)) continue
    const size = typeof rec.size === 'number' && Number.isFinite(rec.size) && rec.size >= 0 ? rec.size : -1
    const digest = typeof rec.fnv1a === 'string' ? rec.fnv1a : ''
    if (size < 0 || (!allowEmptyChecksum && (size === 0 || digest === ''))) continue
    const skipIndices = Array.isArray(rec.skipIndices)
      ? [...new Set(rec.skipIndices.filter((n): n is number => typeof n === 'number' && Number.isInteger(n) && n >= 0))].sort((x, y) => x - y)
      : []
    const leftoverParts = Array.isArray(rec.leftoverParts)
      ? [...new Set(rec.leftoverParts.filter((s): s is string => typeof s === 'string' && s !== '').map(baseOf))].sort()
      : []
    seen.add(name)
    out.push({
      name,
      size,
      fnv1a: digest,
      ...(skipIndices.length > 0 ? { skipIndices } : {}),
      ...(rec.needsLeftovers === false
        ? { needsLeftovers: false }
        : leftoverParts.length > 0
          ? { leftoverParts }
          : {}),
    })
  }
  return out
}

const sameSkipIndices = (a: readonly number[] | undefined, b: readonly number[] | undefined): boolean => {
  const la = a ?? []
  const lb = b ?? []
  return la.length === lb.length && la.every((v, i) => v === lb[i])
}

const sameReconciled = (a: readonly ReconciledFile[], b: readonly ReconciledFile[]): boolean =>
  a.length === b.length &&
  a.every(
    (x, i) =>
      x.name === b[i]?.name &&
      x.size === b[i]?.size &&
      x.fnv1a === b[i]?.fnv1a &&
      sameSkipIndices(x.skipIndices, b[i]?.skipIndices) &&
      x.needsLeftovers === b[i]?.needsLeftovers &&
      sameNames(x.leftoverParts ?? [], b[i]?.leftoverParts ?? []),
  )

const sameStringList = (a: readonly string[] | undefined, b: readonly string[] | undefined): boolean => {
  const la = a ?? []
  const lb = b ?? []
  return la.length === lb.length && la.every((v, i) => v === lb[i])
}

const normalizeSkippedRowKeys = (raw: unknown): string[] =>
  Array.isArray(raw) ? [...new Set(raw.filter((k): k is string => typeof k === 'string' && k !== ''))].sort() : []

export const mergeStagedRef = (cur: StagedFile, incoming: StagedFile): StagedFile => {
  const sizesCompatible = cur.size < 0 || incoming.size < 0 || cur.size === incoming.size
  const curHasObs =
    cur.observedRetiredSeq !== undefined ||
    cur.observedRetiredFates !== undefined ||
    cur.observedRetiredAt !== undefined ||
    cur.observedMarkBy !== undefined
  const incHasObs = incoming.observedRetiredSeq !== undefined && incoming.observedRetiredFates !== undefined
  const canFillEmptyDigest = cur.fnv1a === '' && !curHasObs
  const contentCompatible =
    sizesCompatible && incoming.fnv1a !== '' && (canFillEmptyDigest || cur.fnv1a === incoming.fnv1a)
  const needsDigest = canFillEmptyDigest && contentCompatible
  const needsSize = contentCompatible && cur.size < 0 && incoming.size >= 0
  const needsReplaces = contentCompatible && cur.replaces === undefined && incoming.replaces !== undefined
  const needsRowKeys =
    contentCompatible && cur.rowKeys === undefined && incoming.rowKeys !== undefined && incoming.rowKeys.length > 0
  const needsUnreadable =
    contentCompatible &&
    cur.unreadableLines === undefined &&
    incoming.unreadableLines !== undefined &&
    incoming.unreadableLines.length > 0
  const adoptObs = !curHasObs && incHasObs && contentCompatible
  if (!needsDigest && !needsSize && !needsReplaces && !needsRowKeys && !needsUnreadable && !adoptObs) {
    return cur
  }
  const mergedReplaces = cur.replaces ?? (contentCompatible ? incoming.replaces : undefined)
  const mergedRowKeys =
    cur.rowKeys ?? (contentCompatible && incoming.rowKeys !== undefined && incoming.rowKeys.length > 0 ? incoming.rowKeys : undefined)
  const mergedUnreadable =
    cur.unreadableLines ??
    (contentCompatible && incoming.unreadableLines !== undefined && incoming.unreadableLines.length > 0
      ? incoming.unreadableLines
      : undefined)
  const mergedObsSeq = adoptObs ? incoming.observedRetiredSeq : cur.observedRetiredSeq
  const mergedObsAt = adoptObs ? incoming.observedRetiredAt : cur.observedRetiredAt
  const mergedObsFates = adoptObs ? incoming.observedRetiredFates : cur.observedRetiredFates
  const mergedObsBy = adoptObs ? incoming.observedMarkBy : cur.observedMarkBy
  return {
    name: cur.name,
    size: cur.size >= 0 ? cur.size : incoming.size >= 0 ? incoming.size : cur.size,
    fnv1a: needsDigest ? incoming.fnv1a : cur.fnv1a,
    ...(mergedReplaces !== undefined ? { replaces: mergedReplaces } : {}),
    ...(mergedRowKeys !== undefined && mergedRowKeys.length > 0 ? { rowKeys: mergedRowKeys } : {}),
    ...(mergedUnreadable !== undefined && mergedUnreadable.length > 0 ? { unreadableLines: mergedUnreadable } : {}),
    ...(mergedObsSeq !== undefined ? { observedRetiredSeq: mergedObsSeq } : {}),
    ...(mergedObsAt !== undefined ? { observedRetiredAt: mergedObsAt } : {}),
    ...(mergedObsFates !== undefined ? { observedRetiredFates: mergedObsFates } : {}),
    ...(mergedObsBy !== undefined ? { observedMarkBy: mergedObsBy } : {}),
  }
}

const normalizeStagedRefs = (value: unknown): StagedFile[] => {
  if (!Array.isArray(value)) return []
  const byName = new Map<string, StagedFile>()
  for (const item of value) {
    if (typeof item === 'string') {
      if (item === '') continue
      const name = baseOf(item)
      if (!byName.has(name)) byName.set(name, { name, size: -1, fnv1a: '' })
      continue
    }
    if (item === null || typeof item !== 'object' || Array.isArray(item)) continue

    const rec = item as {
      name?: unknown
      size?: unknown
      fnv1a?: unknown
      replaces?: unknown
      rowKeys?: unknown
      unreadableLines?: unknown
      observedRetiredSeq?: unknown
      observedRetiredAt?: unknown
      observedRetiredFates?: unknown
      observedMarkBy?: unknown
    }
    if (typeof rec.name !== 'string' || rec.name === '') continue
    const name = baseOf(rec.name)
    const size = typeof rec.size === 'number' && Number.isFinite(rec.size) && rec.size >= 0 ? rec.size : -1
    const digest = typeof rec.fnv1a === 'string' ? rec.fnv1a : ''
    const replaces = typeof rec.replaces === 'string' && rec.replaces !== '' ? baseOf(rec.replaces) : undefined
    const rowKeys = Array.isArray(rec.rowKeys)
      ? [...new Set(rec.rowKeys.filter((k): k is string => typeof k === 'string' && k !== ''))]
      : undefined
    const unreadableLines = Array.isArray(rec.unreadableLines)
      ? rec.unreadableLines.filter((u): u is string => typeof u === 'string' && u !== '')
      : undefined
    const observedRetiredSeq =
      typeof rec.observedRetiredSeq === 'number' && Number.isFinite(rec.observedRetiredSeq) && rec.observedRetiredSeq >= 0
        ? rec.observedRetiredSeq
        : undefined
    const observedRetiredAt =
      typeof rec.observedRetiredAt === 'number' && Number.isFinite(rec.observedRetiredAt) ? rec.observedRetiredAt : undefined
    const observedRetiredFates = typeof rec.observedRetiredFates === 'string' ? rec.observedRetiredFates : undefined
    const observedMarkBy = typeof rec.observedMarkBy === 'string' && rec.observedMarkBy !== '' ? rec.observedMarkBy : undefined
    const parsed: StagedFile = {
      name,
      size,
      fnv1a: digest,
      ...(replaces !== undefined ? { replaces } : {}),
      ...(rowKeys !== undefined && rowKeys.length > 0 ? { rowKeys } : {}),
      ...(unreadableLines !== undefined && unreadableLines.length > 0 ? { unreadableLines } : {}),
      ...(observedRetiredSeq !== undefined ? { observedRetiredSeq } : {}),
      ...(observedRetiredAt !== undefined ? { observedRetiredAt } : {}),
      ...(observedRetiredFates !== undefined ? { observedRetiredFates } : {}),
      ...(observedMarkBy !== undefined ? { observedMarkBy } : {}),
    }
    const existing = byName.get(name)
    if (existing === undefined) {
      byName.set(name, parsed)
    } else {
      const merged = mergeStagedRef(existing, parsed)
      if (merged !== existing) byName.set(name, merged)
    }
  }
  return [...byName.values()]
}

const normalizeStaged = (value: unknown): string[] => normalizeStagedRefs(value).map(s => s.name)

const sameStaged = (a: readonly StagedFile[], b: readonly StagedFile[]): boolean =>
  a.length === b.length &&
  a.every(
    (x, i) =>
      x.name === b[i]?.name &&
      x.size === b[i]?.size &&
      x.fnv1a === b[i]?.fnv1a &&
      x.replaces === b[i]?.replaces &&
      sameStringList(x.rowKeys, b[i]?.rowKeys) &&
      sameStringList(x.unreadableLines, b[i]?.unreadableLines) &&
      x.observedRetiredSeq === b[i]?.observedRetiredSeq &&
      x.observedRetiredAt === b[i]?.observedRetiredAt &&
      x.observedRetiredFates === b[i]?.observedRetiredFates &&
      x.observedMarkBy === b[i]?.observedMarkBy,
  )

const normalizeBackups = (value: unknown): BackupFile[] => {
  if (!Array.isArray(value)) return []
  const seen = new Set<string>()
  const out: BackupFile[] = []
  for (const item of value) {
    if (item === null || typeof item !== 'object' || Array.isArray(item)) continue
    const rec = item as { name?: unknown; size?: unknown; fnv1a?: unknown; replaces?: unknown; replacesSize?: unknown; replacesFnv1a?: unknown; replacesOrig?: unknown }
    if (typeof rec.name !== 'string' || rec.name === '' || typeof rec.replaces !== 'string' || rec.replaces === '') continue
    const name = baseOf(rec.name)
    if (seen.has(name)) continue
    const size = typeof rec.size === 'number' && Number.isFinite(rec.size) && rec.size > 0 ? rec.size : -1
    const digest = typeof rec.fnv1a === 'string' ? rec.fnv1a : ''
    const replacesSize = typeof rec.replacesSize === 'number' && Number.isFinite(rec.replacesSize) && rec.replacesSize > 0 ? rec.replacesSize : -1
    const replacesFnv1a = typeof rec.replacesFnv1a === 'string' && rec.replacesFnv1a !== '' ? rec.replacesFnv1a : undefined
    const replacesOrig = typeof rec.replacesOrig === 'string' && rec.replacesOrig !== '' ? baseOf(rec.replacesOrig) : undefined
    if (size <= 0 || digest === '' || replacesSize <= 0) continue
    seen.add(name)
    out.push({
      name,
      size,
      fnv1a: digest,
      replaces: baseOf(rec.replaces),
      replacesSize,
      ...(replacesFnv1a !== undefined ? { replacesFnv1a } : {}),
      ...(replacesOrig !== undefined ? { replacesOrig } : {}),
    })
  }
  return out
}

const sameBackups = (a: readonly BackupFile[], b: readonly BackupFile[]): boolean =>
  a.length === b.length &&
  a.every(
    (x, i) =>
      x.name === b[i]?.name &&
      x.size === b[i]?.size &&
      x.fnv1a === b[i]?.fnv1a &&
      x.replaces === b[i]?.replaces &&
      x.replacesSize === b[i]?.replacesSize &&
      (x.replacesFnv1a ?? '') === (b[i]?.replacesFnv1a ?? '') &&
      (x.replacesOrig ?? '') === (b[i]?.replacesOrig ?? ''),
  )

const normalizeAttempts = (single: unknown, list?: unknown): string[] => {
  const out: string[] = []
  const seen = new Set<string>()
  const add = (val: unknown): void => {
    if (typeof val !== 'string' || val === '' || seen.has(val)) return
    seen.add(val)
    out.push(val)
  }
  if (Array.isArray(list)) for (const item of list) add(item)
  add(single)
  return out
}

const coversAllAttempts = (journal: Partial<Journal>, required: readonly string[] | undefined): boolean => {
  if (required === undefined || required.length === 0) return true
  const covered = new Set(normalizeAttempts(journal.attempt, journal.attempts))
  return required.every(a => covered.has(a))
}

// Row identity for forced-replay parent/child reconciliation. Uses `event_id`
// when present; for legacy rows without `event_id`, uses the persisted `key`
// (or reconstructs `<parentName>#<index>` for unkeyed parent rows). Child rows
// lacking both `event_id` and `key` return `null` so distinct events with
// identical payloads are never dropped.
const parentRowIdentity = (line: DeadLetterLine, parentName: string, index: number): string => {
  const id = line.row.event_id
  if (typeof id === 'string' && id !== '') {
    if (id.startsWith(FALLBACK_EVENT_ID_PREFIX) && id.length > FALLBACK_EVENT_ID_PREFIX.length) {
      const k = typeof line.key === 'string' && line.key !== '' ? line.key : id.slice(FALLBACK_EVENT_ID_PREFIX.length)
      return `key:${line.table}\0${k}`
    }
    return `id:${line.table}\0${id}`
  }
  const key = typeof line.key === 'string' && line.key !== '' ? line.key : `${parentName}#${index}`
  return `key:${line.table}\0${key}`
}

const childRowIdentity = (line: DeadLetterLine): string | null => {
  const id = line.row.event_id
  if (typeof id === 'string' && id !== '') {
    if (id.startsWith(FALLBACK_EVENT_ID_PREFIX) && id.length > FALLBACK_EVENT_ID_PREFIX.length) {
      const k = typeof line.key === 'string' && line.key !== '' ? line.key : id.slice(FALLBACK_EVENT_ID_PREFIX.length)
      return `key:${line.table}\0${k}`
    }
    return `id:${line.table}\0${id}`
  }
  if (typeof line.key === 'string' && line.key !== '') return `key:${line.table}\0${line.key}`
  return null
}

// The number of a record (0 for one that does not say).
const seqOf = (journal: Partial<Journal>): number => (typeof journal.seq === 'number' ? journal.seq : 0)

// Carries `preserveUnlistedChildren: true` from a losing or superseded record
// onto a shallow copy of the winner without mutating either input in place.
const withPreserveUnlisted = (winner: Partial<Journal>, other: Partial<Journal>): Partial<Journal> =>
  other.preserveUnlistedChildren === true && winner.preserveUnlistedChildren !== true
    ? { ...winner, preserveUnlistedChildren: true }
    : winner

// Resolves the effective `0.1.3`-visible v1 journal for `size` (matching
// `0.1.3`'s `readJournal` precedence: any whole same-size non-sentinel retired
// done mark wins; otherwise combine `stored` and highest-seq `filed` by
// bitwise-ORing `written` when `files` match, or taking `filed` when they
// differ). Returns that effective journal only when it belongs to an earlier
// equal-size generation (`sourceFnv1a !== liveDigest`), is unretired, and still
// has an unwritten part (`written[i] === false`).
const effectiveUnretiredEarlierV1 = (
  size: number,
  liveDigest: string,
  v1Slot: { stored: Partial<Journal> | undefined; filed: readonly Partial<Journal>[] },
  v1DoneRecords: readonly Partial<Journal>[],
): Partial<Journal> | undefined => {
  if (v1DoneRecords.some(rec => !isEmptiedSentinel(rec) && rec.size === size && rec.retired === true)) {
    return undefined
  }
  const stored = v1Slot.stored !== undefined && v1Slot.stored.size === size ? v1Slot.stored : undefined
  let filed: Partial<Journal> | undefined
  for (const f of v1Slot.filed) {
    if (f.size === size && (filed === undefined || seqOf(f) > seqOf(filed))) filed = f
  }
  let eff: Partial<Journal> | undefined
  if (stored === undefined) {
    eff = filed
  } else if (filed === undefined) {
    eff = stored
  } else if (!Array.isArray(stored.files) || !Array.isArray(filed.files) || !sameNames(stored.files, filed.files)) {
    eff = filed
  } else {
    const a = writtenOf(stored)
    const b = writtenOf(filed)
    const mergedDigest =
      typeof stored.sourceFnv1a === 'string' && stored.sourceFnv1a !== ''
        ? stored.sourceFnv1a
        : typeof filed.sourceFnv1a === 'string' && filed.sourceFnv1a !== ''
          ? filed.sourceFnv1a
          : undefined
    eff = {
      ...stored,
      written: a.map((w, i) => w || b[i] === true),
      seq: Math.max(seqOf(stored), seqOf(filed)),
      retired: stored.retired === true || filed.retired === true,
      ...(mergedDigest !== undefined ? { sourceFnv1a: mergedDigest } : {}),
    }
  }
  if (
    eff === undefined ||
    eff.retired === true ||
    typeof eff.sourceFnv1a !== 'string' ||
    eff.sourceFnv1a === '' ||
    eff.sourceFnv1a === liveDigest ||
    !writtenOf(eff).some(w => !w)
  ) {
    return undefined
  }
  return eff
}

// Collects all child basenames recorded as written (not pending-reconcile or
// `written[idx] === false`) on a v1 journal record in O(|files| + |children|).
const writtenChildrenOfV1 = (r: Partial<Journal>, parentName: string): Set<string> => {
  const out = new Set<string>()
  const written = writtenOf(r)
  const fileBasenames = new Set<string>()
  if (Array.isArray(r.files)) {
    r.files.forEach((f, idx) => {
      if (typeof f !== 'string' || f === '') return
      const childName = baseOf(f)
      if (childName === '') return
      fileBasenames.add(childName)
      if (childName !== parentName && written[idx] === true) out.add(childName)
    })
  }
  const pendingNames = new Set(normalizeReconciled(r.pendingReconcile, true).map(p => p.name))
  for (const childName of journalChildNames(r)) {
    if (childName === '' || childName === parentName) continue
    if (!pendingNames.has(childName) && !fileBasenames.has(childName)) out.add(childName)
  }
  return out
}

// A record kept in a file: its JSON on one line, then a completion record as
// a dead-letter file ends with, so one cut off part-way is told apart
// (`torn`) from none. A file that is empty, or read as anything but text
// (none there, to a writer without `exists`), holds none.
const journalText = (journal: Journal): string => sealFile(`${JSON.stringify(journal)}\n`)
const journalOf = (text: unknown): Partial<Journal> | 'torn' | undefined => {
  if (typeof text !== 'string' || text === '') return undefined
  const parsed = parseFile(text)
  const only = parsed.lines.length === 0 && parsed.unreadable.length === 1 ? parsed.unreadable[0] : undefined
  if (!parsed.complete || only === undefined) return 'torn'
  try {
    const val = JSON.parse(only) as unknown
    return val !== null && typeof val === 'object' && !Array.isArray(val) ? (val as Partial<Journal>) : 'torn'
  } catch {
    return 'torn'
  }
}

// Whether a writer's mark (its text) stands for the file `size` long (-1:
// any size): whole, or cut off part-way, which is taken as standing (its
// writer may have sent). An empty one, which its writer let go, or one of
// another size, does not.
const markStands = (text: unknown, size: number): boolean => {
  const mark = journalOf(text) as { size?: unknown; sending?: unknown; retired?: unknown } | 'torn' | undefined
  if (mark === 'torn') return true
  return mark !== undefined && mark.sending === true && mark.retired !== true && (size < 0 || mark.size === size)
}

// What a replay leaves of the file `name`, from its outcome, as the files to
// write: the lines that wait or were refused (a refused line as a `rejected`
// line, with its reason and one attempt more; either, for a row with no
// event_id, with its key), then the lines kept as written, then the lines
// that do not parse; each kind to files of its own, in the order it first
// comes, each naming `name` as the file it came from, so no replay takes it
// before that file's record has it as written. The same file and outcome
// always give the same files, so a writer that resumes another's outcome
// writes the same ones.
function leftoverFiles(
  file: ParsedFile,
  fileKind: DeadLetterKind,
  outcome: Outcome,
  name: string,
  stampFallbackIds = true,
): { files: { kind: DeadLetterKind; text: string; uncertain?: boolean; rowKeys: string[] }[]; stampedIds: boolean } {
  const uncertainSet = outcome.uncertainLines && outcome.uncertainLines.length > 0 ? new Set(outcome.uncertainLines) : null
  const uncertainRest = new Map<DeadLetterKind, { text: string; key: string | null }[]>()
  const rest = new Map<DeadLetterKind, { text: string; key: string | null }[]>()
  const keepInto = (target: Map<DeadLetterKind, { text: string; key: string | null }[]>, kind: DeadLetterKind, text: string, key: string | null): void => {
    const items = target.get(kind)
    if (items) items.push({ text, key })
    else target.set(kind, [{ text, key }])
  }
  const kindOfLine = (line: DeadLetterLine): DeadLetterKind => (isDeadLetterKind(line.kind) ? line.kind : fileKind)
  let stampedIds = false
  const keyed = (line: DeadLetterLine, i: number): DeadLetterLine => {
    const id = line.row.event_id
    if (typeof id === 'string' && id !== '') return line
    if (stampFallbackIds) {
      stampedIds = true
      return ensureRowEventId(line, name, i)
    }
    // Exact 0.1.3 v1 layout: keep ID-less row.event_id untouched and attach
    // envelope `key` only so resuming a v1 checkpoint preserves 0.1.3 part
    // boundaries byte-for-byte.
    const legacyKey = typeof line.key === 'string' && line.key !== '' ? line.key : `${name}#${i}`
    return { ...line, key: legacyKey }
  }
  let refused = 0
  file.lines.forEach((line, i) => {
    const fate = outcome.fates[i]
    if (fate === 'W') {
      const k = kindOfLine(line)
      const formatted = lineText({ ...keyed(line, i), kind: k })
      const rowKey = parentRowIdentity(line, name, i)
      if (uncertainSet?.has(i)) keepInto(uncertainRest, k, formatted, rowKey)
      else keepInto(rest, k, formatted, rowKey)
    } else if (fate === 'R') {
      const reason = outcome.reasons[outcome.refusals[refused] ?? -1] ?? ''
      refused += 1
      keepInto(rest, 'rejected', lineText({ ...keyed(line, i), kind: 'rejected', reason, attempts: line.attempts + 1 }), parentRowIdentity(line, name, i))
    }
  })
  file.lines.forEach((line, i) => {
    if (outcome.fates[i] === 'K') keepInto(rest, kindOfLine(line), file.raw[i] as string, parentRowIdentity(line, name, i))
  })
  for (const text of file.unreadable) keepInto(rest, fileKind, text, null)
  const files: { kind: DeadLetterKind; text: string; uncertain?: boolean; rowKeys: string[] }[] = []
  const packBucket = (bucket: Map<DeadLetterKind, { text: string; key: string | null }[]>, uncertain?: boolean): void => {
    for (const [kind, items] of bucket) {
      const bodies = packBodies(items.map(it => it.text))
      let offset = 0
      for (const body of bodies) {
        const count = body.split('\n').length - 1
        const rowKeys: string[] = []
        for (let j = 0; j < count; j += 1) {
          const k = items[offset + j]?.key
          if (k !== null && k !== undefined) rowKeys.push(k)
        }
        offset += count
        files.push({ kind, text: sealFile(body, name), rowKeys, ...(uncertain ? { uncertain: true } : {}) })
      }
    }
  }
  packBucket(uncertainRest, true)
  packBucket(rest)
  return { files, stampedIds }
}

// Computes the standalone (`parent: null`) backup parts for the exact rows of
// `file` that shipped `0.1.3` would skip if it resumed an unretired
// earlier-digest same-size `v1` checkpoint (`v1`) — namely every row whose
// `v1.fates[i]` is not `'W'`/`'R'`/`'K'` (e.g. `'L'`) plus every row or
// unreadable line packed into a `0.1.3` unstamped part whose `written[j] ===
// true`. Preserves each skipped row's own kind from `file` and stamps
// deterministic `dl:<name>#<i>` fallback `event_id`s so `0.1.4` can deliver
// them once if `0.1.3 auto` preempts the hold and empties `file` without a
// `sourceFnv1a` mark, or drop them unsent once `0.1.4` retires `file` with a
// matching `sourceFnv1a` mark.
function v1SkippedBackupParts(
  file: ParsedFile,
  fileKind: DeadLetterKind,
  v1: Partial<Journal>,
  name: string,
): { kind: DeadLetterKind; body: string; text: string; size: number; fnv1a: string }[] {
  if (typeof v1.fates !== 'string' || v1.fates.length !== file.lines.length) return []
  const v1Files = Array.isArray(v1.files) ? v1.files : []
  const v1Written = writtenOf(v1)
  const v1Reasons = Array.isArray(v1.reasons) ? v1.reasons : []
  const v1Refusals = Array.isArray(v1.refusals) ? v1.refusals : []
  const kindOfLine = (line: DeadLetterLine): DeadLetterKind => (isDeadLetterKind(line.kind) ? line.kind : fileKind)
  const legacyKeyed = (line: DeadLetterLine, i: number): DeadLetterLine => {
    const id = line.row.event_id
    if (typeof id === 'string' && id !== '') return line
    const legacyKey = typeof line.key === 'string' && line.key !== '' ? line.key : `${name}#${i}`
    return { ...line, key: legacyKey }
  }
  const rest = new Map<DeadLetterKind, { text: string; lineIndex?: number; unreadable?: string }[]>()
  const keepInto = (kind: DeadLetterKind, entry: { text: string; lineIndex?: number; unreadable?: string }): void => {
    const items = rest.get(kind)
    if (items) items.push(entry)
    else rest.set(kind, [entry])
  }
  const skippedLineIndices = new Set<number>()
  let refused = 0
  file.lines.forEach((line, i) => {
    const fate = v1.fates![i]
    if (fate === 'W') {
      const k = kindOfLine(line)
      keepInto(k, { text: lineText({ ...legacyKeyed(line, i), kind: k }), lineIndex: i })
    } else if (fate === 'R') {
      const reason = v1Reasons[v1Refusals[refused] ?? -1] ?? ''
      refused += 1
      keepInto('rejected', {
        text: lineText({ ...legacyKeyed(line, i), kind: 'rejected', reason, attempts: line.attempts + 1 }),
        lineIndex: i,
      })
    } else if (fate !== 'K') {
      skippedLineIndices.add(i)
    }
  })
  file.lines.forEach((line, i) => {
    if (v1.fates![i] === 'K') keepInto(kindOfLine(line), { text: file.raw[i] as string, lineIndex: i })
  })
  for (const text of file.unreadable) keepInto(fileKind, { text, unreadable: text })
  const partEntries: { lineIndex?: number; unreadable?: string }[][] = []
  for (const [, items] of rest) {
    const bodies = packBodies(items.map(it => it.text))
    let offset = 0
    for (const body of bodies) {
      const count = body.split('\n').length - 1
      partEntries.push(items.slice(offset, offset + count).map(({ lineIndex, unreadable }) => ({ lineIndex, unreadable })))
      offset += count
    }
  }
  if (partEntries.length !== v1Files.length) return []
  const skippedUnreadable: string[] = []
  partEntries.forEach((entries, partIdx) => {
    if (v1Written[partIdx] !== true) return
    for (const entry of entries) {
      if (entry.lineIndex !== undefined) skippedLineIndices.add(entry.lineIndex)
      else if (entry.unreadable !== undefined) skippedUnreadable.push(entry.unreadable)
    }
  })
  if (skippedLineIndices.size === 0 && skippedUnreadable.length === 0) return []
  const byKind = new Map<DeadLetterKind, string[]>()
  const pushKind = (kind: DeadLetterKind, text: string): void => {
    const list = byKind.get(kind)
    if (list) list.push(text)
    else byKind.set(kind, [text])
  }
  file.lines.forEach((line, i) => {
    if (!skippedLineIndices.has(i)) return
    const k = kindOfLine(line)
    pushKind(k, lineText({ ...ensureRowEventId(line, name, i), kind: k }))
  })
  for (const rawBad of skippedUnreadable) pushKind(fileKind, rawBad)
  const out: { kind: DeadLetterKind; body: string; text: string; size: number; fnv1a: string }[] = []
  for (const [kind, texts] of byKind) {
    for (const body of packBodies(texts)) {
      const part = sealFile(body)
      out.push({ kind, body, text: part, size: utf8Length(part), fnv1a: fnv1a(part) })
    }
  }
  return out
}

const buildLeftoverPartsByRowKey = (
  parts: readonly { rowKeys: readonly string[] }[],
  filePaths: readonly { path: string }[],
): Map<string, Set<string>> | undefined => {
  if (parts.length !== filePaths.length) return undefined
  const byRowKey = new Map<string, Set<string>>()
  for (let i = 0; i < parts.length; i += 1) {
    const partName = baseOf(filePaths[i]!.path)
    if (partName === '') return undefined
    for (const k of parts[i]!.rowKeys) {
      const set = byRowKey.get(k)
      if (set) set.add(partName)
      else byRowKey.set(k, new Set([partName]))
    }
  }
  return byRowKey
}

// Reconstructs `{ rowKeys, unreadableLines }` per synthesized replacement part
// keyed by `${size}\0${fnv1a}` (for both parent-linked and standalone seals)
// so older v2 checkpoints whose `deliverableRefs` lack `rowKeys` can still
// identify which rows a delivered sibling already covered.
const reconstructSiblingPartMeta = (
  parsedSources: readonly ParsedFile[],
  origName: string,
  parentName: string,
  parentAccountedKeys: ReadonlySet<string>,
): Map<string, { rowKeys: string[]; unreadableLines: string[] }> => {
  const out = new Map<string, { rowKeys: string[]; unreadableLines: string[] }>()
  if (parsedSources.length === 0) return out
  const childKind = kindOf(origName) ?? 'retry'
  const byKind = new Map<DeadLetterKind, { text: string; key: string | null; unreadable?: string }[]>()
  let globalIdx = 0
  for (const parsed of parsedSources) {
    if (!parsed.complete) return out
    for (const line of parsed.lines) {
      const idx = globalIdx
      globalIdx += 1
      const identity = childRowIdentity(line)
      if (identity !== null && parentAccountedKeys.has(identity)) continue
      const keyedLine = ensureRowEventId(line, origName, idx)
      const targetKind: DeadLetterKind = isDeadLetterKind(line.kind) ? line.kind : childKind
      const formatted = lineText({ ...keyedLine, kind: targetKind })
      const rowKey = childRowIdentity(keyedLine)
      const bucket = byKind.get(targetKind)
      if (bucket) bucket.push({ text: formatted, key: rowKey })
      else byKind.set(targetKind, [{ text: formatted, key: rowKey }])
    }
    for (const rawBad of parsed.unreadable) {
      const bucket = byKind.get(childKind)
      if (bucket) bucket.push({ text: rawBad, key: null, unreadable: rawBad })
      else byKind.set(childKind, [{ text: rawBad, key: null, unreadable: rawBad }])
    }
  }
  for (const items of byKind.values()) {
    const bodies = packBodies(items.map(it => it.text))
    let offset = 0
    for (const body of bodies) {
      const count = body.split('\n').length - 1
      const rowKeys: string[] = []
      const unreadableLines: string[] = []
      for (let j = 0; j < count; j += 1) {
        const it = items[offset + j]
        if (it?.key !== null && it?.key !== undefined) rowKeys.push(it.key)
        if (it?.unreadable !== undefined) unreadableLines.push(it.unreadable)
      }
      offset += count
      const meta = { rowKeys: [...new Set(rowKeys)], unreadableLines }
      const withParent = sealFile(body, parentName)
      out.set(`${utf8Length(withParent)}\0${fnv1a(withParent)}`, meta)
      const standalone = sealFile(body)
      out.set(`${utf8Length(standalone)}\0${fnv1a(standalone)}`, meta)
    }
  }
  return out
}

export class Writer {
  queue: BoundedQueue
  readonly counters: Counters = {
    captured: 0,
    sent: 0,
    replayed: 0,
    failed: 0,
    rejected: 0,
    spilled: 0,
    dropped: 0,
    skipped: 0,
    retries: 0,
    batches: 0,
    truncatedRows: 0,
    redactions: 0,
    deadLetterFiles: 0,
  }
  lastError: { message: string; at: number } | null = null
  lastSuccessAt: number | null = null
  backfillReport: BackfillReport | null = null

  private io: Io
  private config: () => Config
  private sessionId: () => string | null
  private inFlight: Promise<void> | null = null
  // The batch out whose answer has not come: once one does, its rows are
  // handed on at once (landed, back to the queue, or to a file being
  // written), and none is held here.
  private inFlightRows: Queued[] = []
  // The writers this one took over from (`adopt`), oldest first: a batch one
  // still has out goes to the exit spill with this writer's rows.
  private before: Writer[] = []
  // The dead-letter writes not ended yet, of every writer that takes over in
  // turn (`adopt`): their rows are on no queue and in no batch out, so the
  // exit waits for them as for its own spill.
  private persisting = new Set<Promise<void>>()
  // True from when a batch is taken until its answer hands its rows on (to
  // BigQuery, back to the queue, or to disk): only then are they counted as
  // in flight among the rows waiting.
  private batchOpen = false
  private consecutiveFailures = 0
  // Backoff is a timer, not a clock comparison, so it follows the host's
  // clock (and a test's mock clock) exactly.
  private pauseTimer: Timer | null = null
  private pausedUntil = 0
  private token: { value: string; expiresAt: number } | null = null
  private tokenPending: Promise<string> | null = null
  private createAttempted = false
  private tableCreatedAt: number | null = null
  private seq = 0
  private soon: Timer | null = null
  private backfilling: Promise<BackfillReport> | null = null
  // The dead-letter directories (one per table) whose rows wait for a replay
  // that runs by itself: this writer parked them as retries or spills, or a
  // replay left them unsent. While nothing is queued, the paced retries
  // replay the configured table's until one sends every such row.
  private replayDue = new Set<string>()
  // Those parkings: how many (a replay that began before the latest one may
  // not have read its rows), and whether rows were parked since the last
  // replay that rows landing set going (`succeeded`).
  private parked = { seq: 0, recoverable: false }
  // The host's status line as the writers of this load last set it (null:
  // not known, a clear that did not land): one line for the plugin, so every
  // writer that takes over shares it (`adopt`).
  private status: { text: string | undefined | null } = { text: undefined }
  // Set once the session is ending: no new batch starts after that.
  private closing = false
  // After a recovery backfill finds files held by another session (or still
  // incomplete / waiting on a parent), defer the next idle recovery check for
  // 30 s via host timer without triggering error backoff.
  private heldCheckTimer: Timer | null = null
  // The replay of parked rows that a send after failures set going
  // (`succeeded`), due a second later: the exit cancels it, and sends
  // nothing of its own while it is due.
  private recoveryTimer: Timer | null = null
  // Set once a batch this writer had taken went back to the queue because
  // the exit began (it was waiting for its token or its account): the exit
  // then sends nothing of its own, and spills that batch with the rest.
  private heldAtExit = false
  // While an exit that may send waits for this writer's batch out
  // (spillForExit): a table-not-found answer to it is left here
  // (`notFound`) with the batch back on the queue, so the exit makes the
  // table and sends the batch once more before anything is parked.
  private exitWait: { notFound: HttpAnswer | null } | null = null
  // While session end's own replay runs (`replayAtExit`): it goes on past
  // `closing` until `until`/`cutoff` (or `postUntil`/`postCutoff` on first
  // un-progressed requests), whichever comes first, and takes no token but
  // one already at hand.
  private exitReplay: { until: number; postUntil: number; cutoff: Mark; postCutoff: Mark } | null = null
  // Source paths whose exit-replay request timed out or hit an exit cutoff in
  // this process: held until /bqaa-backfill force even when the standing mark
  // belongs to `this.mark`.
  private uncertainSources = new Map<string, number>()
  // Latest count and summary of dead-letter files held for `/bqaa-backfill force`
  // (surfaced by `-p` `headlessNotice` when `problem === null`), plus known
  // held file paths so a scan that stops early preserves standing held marks.
  private lastHeld: { files: number; reason: string | null; trigger: BackfillReport['trigger'] | null; mayBeActive: boolean } = { files: 0, reason: null, trigger: null, mayBeActive: false }
  private inProgressHeld: { files: number; reason: string | null; trigger: BackfillReport['trigger'] | null; mayBeActive: boolean } = { files: 0, reason: null, trigger: null, mayBeActive: false }
  private currentScanHeld = new Map<string, HeldEntry>()
  private heldPaths = new Map<string, HeldEntry>()
  private heldCountByDir = new Map<string, number>()
  private heldActiveCountByDir = new Map<string, number>()
  // Sources for which this writer has written a standing sending mark on disk
  // (`markSending`) and has not yet confirmed its release (`unmark`) or
  // retirement (`writeOut`), so exit notices stay aligned with durable marks.
  private activeSendingMarks = new Map<string, ActiveSendingMark>()
  private activeExitMarks: ReplayExitMarks | null = null
  private pendingReplayWakeups = new Set<(marks: ReplayExitMarks) => void>()
  private pendingCleanupWakeups = new Set<() => void>()
  // Orphaned v2 store keys already verified/deleted for retired sources in this session.
  private cleanedRetiredV2 = new Set<string>()
  // Why rows cannot be written now, if credentials or permission stop them.
  problem: Problem | null = null
  // Rows parked on disk while the problem stood (sent once it clears), and
  // their ids, so a row counts once however often it is parked or refused.
  private parkedDuringProblem = 0
  private parkedIds = new Set<string>()
  // Rows refused since rows last landed: the count the status line gives,
  // and their ids, likewise.
  private refusedSinceSuccess = 0
  private refusedIds = new Set<string>()
  // Whether a count went past the COUNTED_IDS it keeps, so a row may count
  // again: the count then reads "about N".
  private parkedRough = false
  private refusedRough = false
  // Replays whose outcome is not all written out yet, by the file's path: a
  // later replay finishes writing it and sends none of the file again.
  private rewrites = new Map<string, Rewrite>()
  // The name this writer leaves in its marks (`doneFileOf`), ten hex
  // characters from the same source as the row ids: a mark of its own is one
  // whose outcome it would hold, if it had one.
  private readonly mark = randomHex(5)
  // When this writer first saw each dead-letter file empty or not whole, by
  // path: how long a write may still be under way where the listing gives no
  // time (`writtenSince`).
  private seenSince = new Map<string, number>()
  // Empty dead-letter files known to be done, by path: this writer emptied
  // them after their replay, or a record beside them or in the store said
  // so. A replay looks no further for these (`backfillRun`); a path is let
  // go once it is listed with rows again, or not at all.
  private retiredEmpty = new Set<string>()
  // Sessions for which at least one row has already been sent, written in a
  // dry run, or parked to a dead-letter file (shared across writer takeovers).
  private sentSessions = new Set<string>()
  // Problem kinds already announced with a toast and a transcript line.
  private announced = new Set<ProblemKind>()
  // Where the last token came from: the fix differs.
  private tokenSource: 'environment' | 'command' = 'command'
  // With userIdFromCredentials: the account of one access token, the token it
  // describes, and the order its lookup started in (a lookup that answers
  // late never replaces a newer one). `email` is null while a failed lookup
  // waits to be tried again. The token stays in memory, like `token`.
  private identity: { token: string; email: string | null; seq: number } | null = null
  private identityPending: { token: string; answer: Promise<string | null> } | null = null
  private identitySeq = 0
  // The dead-letter partition (the table) of the configuration this writer
  // began with. The configuration is read again through the same function
  // after a reload, which may have changed it: a takeover compares this
  // (`adopt`).
  private readonly partition: string

  constructor(io: Io, config: () => Config, sessionId: () => string | null) {
    this.io = io
    this.config = config
    this.sessionId = sessionId
    const c = config()
    this.queue = new BoundedQueue(c.maxQueueRows, c.maxQueueBytes)
    this.partition = deadLetterPartition(c)
  }

  // ---- hot path ----------------------------------------------------------

  // Called from hooks: synchronous, bounded, never throws past its caller's
  // try, never waits on anything.
  enqueue(row: BqaaRow, redactions: number): void {
    if (!canDeliver(this.config())) {
      this.counters.skipped += 1
      return
    }
    this.queue.push(row)
    this.counters.captured += 1
    this.counters.redactions += redactions
    if (row.is_truncated) this.counters.truncatedRows += 1
  }

  // ---- background --------------------------------------------------------

  // Takes over from the writer before it in the same load of the code (a
  // session.start that fires again): its queue itself, under this writer's
  // bounds, so a batch it, or any writer before it, still has out comes
  // back, asked for again, to the queue this writer sends; and what waits
  // for a replay, so rows it parks late, a batch out of retries, set this
  // writer's paced replays going. Every writer that takes over shares them.
  adopt(previous: Writer): void {
    const c = this.config()
    const inherited = previous.queue.length
    // Any rows this writer queued already are newer: they go behind, under
    // this writer's bounds.
    previous.queue.limit(c.maxQueueRows, c.maxQueueBytes)
    previous.queue.append(this.queue.takeAll())
    this.queue = previous.queue
    this.counters.captured += inherited
    // The sessions with a row sent or parked: the same set too, so a batch
    // any writer before still has out that lands counts here, after any
    // number of takeovers.
    for (const s of this.sentSessions) previous.sentSessions.add(s)
    this.sentSessions = previous.sentSessions
    // The status line too (session.start clears it after the takeover,
    // `clearStatus`): a line the writer before sets late is then one this
    // writer's next landing clears.
    this.status = previous.status
    for (const dir of this.replayDue) previous.replayDue.add(dir)
    this.replayDue = previous.replayDue
    previous.parked.seq += this.parked.seq
    previous.parked.recoverable ||= this.parked.recoverable
    this.parked = previous.parked
    this.before = [...previous.before, previous]
    // The dead-letter writes under way too, so the exit waits for those any
    // of them began, before or after the takeover.
    for (const write of this.persisting) previous.persisting.add(write)
    this.persisting = previous.persisting
    // And the outcomes it holds, one whose record no store or file took
    // included: the same map, so an outcome a replay still under way there
    // comes to is held here too. Its marks stay its own: one with no
    // outcome held keeps this writer from sending the file, as another's.
    this.rewrites = previous.rewrites
    for (const [p, entry] of this.heldPaths) previous.setHeldPath(p, entry)
    this.heldPaths = previous.heldPaths
    this.heldCountByDir = previous.heldCountByDir
    this.heldActiveCountByDir = previous.heldActiveCountByDir
    // A denial of writes BigQuery gave rows (insertAll, not tables.get)
    // stands across the takeover, with the rows parked under it, while the
    // table and dead-letter directory stay the same: a /bqaa-status check
    // that finds the table does not clear it (foundTable), only a request
    // BigQuery takes does. Another table starts clean.
    const denied = previous.problem
    if (this.problem === null && denied && isDenial(denied.kind) && denied.missing === 'write' && previous.partition === deadLetterPartition(c)) {
      this.problem = { ...denied }
      this.parkedDuringProblem = previous.parkedDuringProblem
      for (const id of previous.parkedIds) this.parkedIds.add(id)
      this.parkedRough = previous.parkedRough
      if (previous.announced.has(denied.kind)) this.announced.add(denied.kind)
    }
  }

  // Asks for a flush shortly, outside the caller's dispatch.
  requestFlush(delayMs = 0): void {
    if (this.soon) return
    this.soon = this.io.after(delayMs, () => {
      this.soon = null
      void this.flush()
    })
  }

  // One flush at a time; a call while one runs joins it.
  flush(): Promise<void> {
    if (this.inFlight) return this.inFlight
    const run = this.flushLoop().catch(err => this.recordError(`flush failed: ${errorText(err)}`))
    this.inFlight = run.finally(() => {
      this.inFlight = null
    })
    return this.inFlight
  }

  // Off a hook's dispatch: gets a token, so one is at hand for the first
  // send, and with it the account's identity.
  prefetchToken(): void {
    const c = this.config()
    if (!canDeliver(c) || c.dryRun) return
    void this.getToken()
      // Once the exit began, no lookup starts.
      .then(token => (this.closing ? null : this.identityFor(token, c)))
      .catch(err => this.recordError(`authentication: ${messageOf(err)}`))
  }

  // Prompts, manual flushes, and explicit commands clear the held-file poll
  // cooldown so recovery can look again immediately.
  resetHeldCooldown(): void {
    this.heldCheckTimer?.cancel()
    this.heldCheckTimer = null
  }

  // A prompt while a problem stands: the person may have just fixed it, so
  // the paused writer tries again now rather than at the end of its backoff.
  retrySoon(): void {
    this.resetHeldCooldown()
    if (this.problem === null || this.closing) return
    this.resume()
    this.requestFlush(0)
  }

  // Asks BigQuery for the table (tables.get, which the row writer's role
  // grants too) while nothing has told this writer yet whether rows can be
  // written: no request answered, no error, no notice; or whenever asked
  // (`explicit`, /bqaa-status check). A token gets up to
  // `Math.max(timeoutMs, c.tokenCommandTimeoutMs)` and each tables.get
  // request up to `timeoutMs`; after a 401 it tries once more with a fresh
  // token, in what is left of the whole check's time: that token time and two
  // requests' (21 s by default), however slowly the first token came. A
  // refused token, denied access, or a missing project, dataset or table raises
  // the notice a send would; any other answer is the last error, and so is no
  // answer in time. A missing table that the first send makes
  // (autoCreateTable) is no notice. The table found clears only what finding
  // it proves fixed (see foundTable). What it found, for /bqaa-status, or
  // null where it did not ask. Never throws.
  async probeDestination(timeoutMs = 3000, explicit = false, budgetMs?: number): Promise<string | null> {
    const c = this.config()
    if (!canDeliver(c) || c.dryRun || this.closing || (!explicit && (this.problem !== null || this.lastSuccessAt !== null || this.lastError !== null))) return null
    if (explicit) this.resetHeldCooldown()
    const effectiveBudgetMs = budgetMs === Number.POSITIVE_INFINITY ? undefined : budgetMs
    if (effectiveBudgetMs !== undefined && (!Number.isFinite(effectiveBudgetMs) || effectiveBudgetMs <= 0)) {
      return 'timed out (insufficient command budget)'
    }
    const startedAt = this.io.now()
    const totalBudgetMs = effectiveBudgetMs !== undefined ? effectiveBudgetMs : Math.max(timeoutMs, c.tokenCommandTimeoutMs) + timeoutMs * 2
    // When the whole check is over, the fresh token after a 401 included.
    const deadline = startedAt + totalBudgetMs
    const reqBudgetMs = effectiveBudgetMs !== undefined ? Math.min(timeoutMs, Math.max(1, Math.floor(totalBudgetMs / 2))) : timeoutMs
    const tokenTimeoutMs = Math.min(Math.max(timeoutMs, c.tokenCommandTimeoutMs), Math.max(1, totalBudgetMs - reqBudgetMs))
    const url = `${tablesUrl(c)}/${encodeURIComponent(c.table)}?fields=tableReference`
    for (let attempt = 0; attempt < 2; attempt += 1) {
      // A token's time, out of what is left: keep a full request budget on
      // attempt 0 (and on unbounded checks when > reqBudgetMs remains), and at
      // least 500 ms on bounded post-401 retries so a fresh-token retry still
      // proceeds when 500 ms .. reqBudgetMs of the deadline remains.
      const remainingBeforeToken = attempt === 0 ? totalBudgetMs : deadline - this.io.now()
      const reserveMs = attempt === 0 || (effectiveBudgetMs === undefined && remainingBeforeToken > reqBudgetMs)
        ? reqBudgetMs
        : Math.min(reqBudgetMs, 500)
      const tokenMs = Math.min(tokenTimeoutMs, Math.max(0, remainingBeforeToken - reserveMs))
      if (tokenMs <= 0) {
        if (attempt === 0) return 'timed out (insufficient command budget)'
        this.recordError(`destination check: did not finish within ${totalBudgetMs} ms`)
        return `did not finish within ${totalBudgetMs} ms`
      }
      const tokenTimers: Timer[] = []
      let token: string | symbol | null
      try {
        const tokenDeadline = this.moment(tokenMs, tokenTimers)
        token = await Promise.race([this.getToken(tokenMs).catch(() => null), tokenDeadline.at.then(() => TIMED_OUT)])
      } finally {
        for (const timer of tokenTimers) timer.cancel()
      }
      // Null: getToken raised the credentials notice.
      if (token === null) return 'no working credentials'
      if (typeof token !== 'string') {
        this.recordError(`destination check: no token within ${tokenMs} ms`)
        return `no token within ${tokenMs} ms`
      }
      const remaining = deadline - this.io.now()
      if (remaining <= 0) {
        this.recordError(`destination check: did not finish within ${totalBudgetMs} ms`)
        return `did not finish within ${totalBudgetMs} ms`
      }
      const requestMs = Math.min(timeoutMs, remaining)
      const httpTimers: Timer[] = []
      let answer: HttpAnswer | { error: string }
      try {
        const httpDeadline = this.moment(requestMs, httpTimers)
        answer = await Promise.race([
          this.request(url, { method: 'GET', headers: { authorization: `Bearer ${token}` } }, requestMs),
          httpDeadline.at.then(() => ({ error: `request timed out after ${requestMs} ms` })),
        ])
      } finally {
        for (const timer of httpTimers) timer.cancel()
      }
      if ('error' in answer) {
        this.recordError(`destination check: ${answer.error}`)
        return `no answer (${diagnostic(answer.error, 200)})`
      }
      if (answer.status >= 200 && answer.status < 300) {
        this.foundTable(c)
        return `BigQuery found ${tableRef(c)}`
      }
      const outcome = classifyInsert(answer, 0)
      if (outcome.kind === 'auth' && attempt === 0) {
        // The token may have run out early: once more with a fresh one.
        this.dropToken(token)
        continue
      }
      if (outcome.kind === 'auth') this.noteProblem('credentials', `BigQuery refused a fresh token too: ${outcome.message}`)
      else if (outcome.kind === 'not-found') {
        if (this.mayCreateTable(c, outcome.missing)) return `${tableRef(c)} is not there yet; the first send makes it`
        this.missingDestination(outcome)
        if (outcome.missing === 'project') return projectMissingHeadline(c)
      } else if (outcome.kind === 'rejected' && outcome.denied) {
        // Rows BigQuery refused already stay the reason: reading the table
        // denied too does not make writing allowed, and denied for another
        // cause does not mend what refused the rows.
        const refused = isDenial(this.problem?.kind) && this.problem?.missing === 'write' ? this.problem.kind : null
        if (refused !== null && refused !== outcome.denied) this.recordError(`destination check: ${outcome.message}`)
        else this.noteProblem(outcome.denied, outcome.message, refused === null ? undefined : 'write')
      } else this.recordError(`destination check: ${'message' in outcome ? outcome.message : `HTTP ${answer.status}`}`)
      return diagnostic(`HTTP ${answer.status}`, 200)
    }
    return null
  }

  private async flushLoop(): Promise<void> {
    // The band's count of waiting rows moves with every tick.
    if (this.problem !== null) this.showProblem()
    // Nothing queued, and rows wait for a replay (`replayDue`): no send would
    // tell when what stopped them is fixed, so a replay does, at the paced
    // retries, in a session left idle too, until one sends them all. A
    // replay BigQuery takes clears the notice (`tookRequest`).
    const current = this.config()
    const partition = deadLetterPartition(current)
    if (this.queue.length === 0 && this.replayDue.has(partition)) {
      if (this.pauseTimer !== null || this.heldCheckTimer !== null || this.closing || !current.autoBackfill || !canDeliver(current) || current.dryRun) return
      const report = await this.backfill(['spill', 'retry'], 'recovery')
      // Only actual errors trigger exponential backoff; held files from other
      // sessions clear prior live failures so exit flushing stays enabled and
      // idle checks pause via host timer without setting backoff.
      if (report.error !== null) {
        this.consecutiveFailures += 1
        this.pause()
      } else {
        this.consecutiveFailures = 0
        if (report.rowsLeft - report.rowsRefused === 0 && !this.closing && this.queue.length === 0) this.parked.recoverable = false
        if (
          (report.held !== null || report.incompleteFiles.length > 0) &&
          this.replayDue.has(partition) &&
          this.queue.length === 0 &&
          !this.closing
        ) {
          this.resetHeldCooldown()
          const cooldownMs = report.held !== null ? 30_000 : 45_000
          this.heldCheckTimer = this.io.after(cooldownMs, () => {
            this.heldCheckTimer = null
          })
        }
      }
      return
    }
    for (let i = 0; i < MAX_BATCHES_PER_TICK; i += 1) {
      const c = this.config()
      if (this.closing || this.queue.length === 0 || !canDeliver(c)) return
      if (this.pauseTimer !== null) {
        await this.relievePressure()
        return
      }
      const batch = this.queue.take(c.maxBatchRows, c.maxBatchBytes)
      this.inFlightRows = batch
      this.batchOpen = true
      let delivered = false
      try {
        delivered = await this.deliver(batch, c)
      } finally {
        this.inFlightRows = []
        this.batchOpen = false
      }
      if (!delivered) {
        if (this.closing) return
        // Backing off now: keep the queue from filling while we wait.
        await this.relievePressure()
        return
      }
    }
  }

  private async deliver(batch: Queued[], c: Config): Promise<boolean> {
    if (c.dryRun) return this.writeDryRun(batch, c)
    let token: string
    try {
      token = await this.getToken()
    } catch (err) {
      await this.retryLater(batch, `authentication: ${messageOf(err)}`)
      return false
    }
    // This process's rows carry the account of the token they go out with.
    // Once the exit began, no lookup starts: the batch goes back to the
    // queue the exit spills.
    if (!this.closing) await this.stampFor(batch, token, c)
    if (this.closing) {
      this.heldAtExit = true
      this.queue.unshift(batch)
      return false
    }
    let body = insertAllBody(batch.map(q => q.row))
    let answer = await this.post(insertAllUrl(c), body, token, c.requestTimeoutMs)
    if ('error' in answer) {
      await this.retryLater(batch, answer.error)
      return false
    }
    let outcome = classifyInsert(answer, batch.length)
    if (outcome.kind === 'auth' && !this.closing) {
      // The token may have run out early: one more try at once, with a fresh
      // one. A second 401 means BigQuery refuses the credentials themselves.
      // Once the exit began, no fresh token is fetched: the batch waits.
      this.dropToken()
      try {
        token = await this.getToken()
      } catch (err) {
        await this.retryLater(batch, `authentication: ${messageOf(err)}`)
        return false
      }
      // The fresh token can be another account's: the rows go out under it.
      if (!this.closing) await this.stampFor(batch, token, c)
      if (this.closing) {
        this.heldAtExit = true
        this.queue.unshift(batch)
        return false
      }
      body = insertAllBody(batch.map(q => q.row))
      answer = await this.post(insertAllUrl(c), body, token, c.requestTimeoutMs)
      if ('error' in answer) {
        await this.retryLater(batch, answer.error)
        return false
      }
      outcome = classifyInsert(answer, batch.length)
      if (outcome.kind === 'auth') this.noteProblem('credentials', `BigQuery refused a fresh token too: ${outcome.message}`)
    }
    switch (outcome.kind) {
      case 'ok':
        this.noteSessions(batch)
        this.succeeded(batch.length, c)
        return true
      case 'partial': {
        const rejected: Queued[] = []
        const retry: Queued[] = []
        const landed: Queued[] = []
        const reasons: string[] = []
        batch.forEach((q, i) => {
          const reason = outcome.rejected.get(i)
          if (reason !== undefined) {
            rejected.push(q)
            reasons.push(reason)
          } else if (outcome.retry.has(i)) retry.push(q)
          else landed.push(q)
        })
        this.noteSessions(landed)
        this.succeeded(batch.length - rejected.length - retry.length, c)
        // Every row handed on before either write is waited for: the refused
        // to their file, those asked for again back to the queue.
        const writes: Promise<void>[] = []
        if (rejected.length > 0) writes.push(this.reject(rejected, `BigQuery rejected ${rejected.length} row(s): ${reasons[0]}`))
        if (retry.length > 0) writes.push(this.retryLater(retry, 'BigQuery asked to retry some rows'))
        await Promise.all(writes)
        return retry.length === 0
      }
      case 'auth':
        this.dropToken()
        if (this.closing) this.noteProblem('credentials', `authentication: ${outcome.message}`)
        await this.retryLater(batch, `authentication: ${outcome.message}`)
        return false
      case 'not-found': {
        if (!this.closing && this.mayCreateTable(c, outcome.missing)) {
          if (await this.createTable(c, token)) {
            this.queue.unshift(batch)
            return true
          }
        } else if (this.exitWait !== null && this.mayCreateTable(c, outcome.missing)) {
          // Wait-for-in-flight handoff: pass this 404 to sendAtExit with the
          // batch back on the queue so it creates the table once and retries
          // without duplicating rows or emitting a premature missing notice.
          this.exitWait.notFound = answer
          this.batchOpen = false
          this.inFlightRows = []
          this.queue.unshift(batch)
          return false
        }
        // Not made yet, or made so recently that streaming inserts do not
        // see it (minutes, after setup.sh): the person is told how to make
        // it, and the rows wait as retries, sent on their own once it is
        // found. A table this writer created moments ago gets the retries
        // alone.
        this.missingDestination(outcome)
        await this.retryLater(batch, outcome.message)
        return false
      }
      case 'rejected':
        if (outcome.denied) this.noteProblem(outcome.denied, outcome.message, 'write')
        else this.tableAnswered()
        await this.reject(batch, outcome.message)
        return false
      case 'retry':
        await this.retryLater(batch, outcome.message)
        return false
    }
  }

  private succeeded(rows: number, c: Config): void {
    this.batchOpen = false
    const hadFailures = this.consecutiveFailures > 0
    this.counters.sent += rows
    this.counters.batches += 1
    this.tookRequest(rows)
    if (rows > 0) this.call(() => this.io.sent?.(rows, c))
    // BigQuery is reachable again: replay what this session parked on disk.
    // Not once the exit began: the next session replays it.
    if (!this.closing && hadFailures && this.parked.recoverable && this.config().autoBackfill) this.recoverSoon()
  }

  // A second from now, replays the spill and retry files this session
  // parked, once BigQuery is reachable again.
  private recoverSoon(): void {
    this.parked.recoverable = false
    this.recoveryTimer?.cancel()
    this.recoveryTimer = this.io.after(1000, () => {
      this.recoveryTimer = null
      if (!this.closing) void this.backfill(['spill', 'retry'], 'recovery')
    })
  }

  // BigQuery took a request, sent or replayed: the table is there and the
  // credentials work, so the backoff ends and so does a notice. Rows that
  // landed also end the status line and its count of refused rows; a request
  // whose rows were all refused or asked for again leaves both.
  private tookRequest(landed: number): void {
    this.consecutiveFailures = 0
    this.resume()
    this.lastSuccessAt = this.io.now()
    const stood = this.problem !== null
    this.clearProblem()
    if (landed > 0) {
      this.refusedSinceSuccess = 0
      this.refusedIds.clear()
      this.refusedRough = false
    }
    if (landed > 0 || stood) this.setStatus(undefined)
  }

  private backoffMs(): number {
    const base = Math.min(60_000, 1000 * 2 ** Math.max(0, this.consecutiveFailures - 1))
    return Math.round(base * (1 + Math.random() * 0.25))
  }

  private pause(): void {
    if (this.closing) return
    const quick = this.problem?.kind === 'credentials' || this.problem?.kind === 'destination'
    const ms = quick ? Math.min(QUICK_RETRY_CAP_MS, this.backoffMs()) : this.backoffMs()
    this.pauseTimer?.cancel()
    this.pausedUntil = this.io.now() + ms
    this.pauseTimer = this.io.after(ms, () => {
      this.pauseTimer = null
      this.pausedUntil = 0
    })
  }

  private resume(): void {
    this.pauseTimer?.cancel()
    this.pauseTimer = null
    this.pausedUntil = 0
  }

  private async retryLater(batch: Queued[], message: string): Promise<void> {
    this.batchOpen = false
    this.inFlightRows = []
    const c = this.config()
    const reason = diagnostic(message)
    this.consecutiveFailures += 1
    this.counters.retries += 1
    this.pause()
    this.recordError(reason)
    const exhausted: Queued[] = []
    const keep: Queued[] = []
    for (const q of batch) {
      q.attempts += 1
      if (q.attempts > c.maxRetries) exhausted.push(q)
      else keep.push(q)
    }
    this.queue.unshift(keep)
    if (exhausted.length > 0) {
      this.counters.failed += exhausted.length
      const lost = await this.deadLetter('retry', exhausted, reason)
      if (this.problem !== null) {
        // The notice says what stops them.
      } else if (lost > 0) this.setStatus(`BQAA: ${lost} row(s) out of retries lost: their dead-letter file could not be written (${reason.slice(0, 80)}); see /bqaa-status`)
      else this.setStatus(`BQAA: ${exhausted.length} row(s) parked after retries (${reason.slice(0, 80)}); ${c.autoBackfill ? 'they are replayed on their own' : '/bqaa-backfill sends them'}`)
    }
    if (this.problem !== null) this.showProblem()
  }

  private async reject(batch: Queued[], message: string): Promise<void> {
    this.batchOpen = false
    this.inFlightRows = []
    const reason = diagnostic(message)
    this.consecutiveFailures += 1
    this.pause()
    this.counters.failed += batch.length
    this.counters.rejected += batch.length
    this.recordError(reason)
    // Counted once in a file (`writeDeadLetter`): /bqaa-backfill can send
    // only those.
    const lost = await this.deadLetter('rejected', batch, reason)
    if (this.problem !== null) this.showProblem()
    else if (lost > 0) this.setStatus(`BQAA: ${lost} refused row(s) lost: their dead-letter file could not be written (${reason.slice(0, 80)}); see /bqaa-status`)
    else this.setStatus(`BQAA: ${this.refusedText()} row(s) refused (${reason.slice(0, 80)}); fix, then /bqaa-backfill`)
  }

  // While BigQuery is unreachable, rows past 80% of the queue go to disk
  // rather than wait to be dropped.
  private async relievePressure(): Promise<void> {
    if (!this.queue.isUnderPressure()) return
    const spill = this.queue.take(Math.ceil(this.queue.length / 2), Number.MAX_SAFE_INTEGER)
    this.counters.spilled += spill.length
    await this.deadLetter('spill', spill, 'queue pressure while BigQuery was unreachable')
  }

  // Error text reaches /bqaa-status (which the model reads) and the debug
  // log: redacted like any payload, in case a command echoed a credential.
  private recordError(message: string): void {
    const clean = diagnostic(message)
    this.lastError = { message: clean, at: this.io.now() }
    this.call(() => this.io.debug(`bqaa: ${clean}`))
  }

  // A line the surface does not take leaves the one shown as it was, and the
  // next status is written again.
  private setStatus(text: string | undefined, opts?: { inBand?: boolean }): void {
    const raw = opts?.inBand && this.io.canShowBand?.() ? undefined : text
    const clean = raw === undefined ? undefined : diagnostic(raw, 300)
    if (clean === this.status.text) return
    this.call(() => {
      this.io.status(clean)
      this.status.text = clean
    })
  }

  // At session.start, after any takeover: the host keeps the plugin's status
  // line until it is replaced, a reload included, and this writer holds no
  // notice yet, unless it took over a denial of writes (`adopt`), which it
  // shows again. A clear that does not land leaves the line not known, so
  // the next status the writers set is written whatever it is.
  clearStatus(): void {
    this.status.text = null
    if (this.problem !== null) {
      this.showProblem()
      return
    }
    this.setStatus(undefined)
  }

  // ---- credentials and permission ----------------------------------------

  // Records why rows cannot be written and shows it: the status line and the
  // band now, and the first time each kind comes up, a toast and a
  // transcript line with the reason. Never throws.
  private noteProblem(kind: ProblemKind, reason: string, missing?: Problem['missing']): void {
    const clean = diagnostic(reason, 300)
    if (this.problem === null || this.problem.kind !== kind) {
      // One denial after another (the API enabled, then billing found off):
      // the rows refused under the first still wait, and stay counted.
      const stillWait = isDenial(this.problem?.kind) && isDenial(kind)
      this.problem = { kind, reason: clean, since: this.io.now(), missing }
      if (!stillWait) {
        this.parkedDuringProblem = 0
        this.parkedIds.clear()
        this.parkedRough = false
      }
    } else {
      this.problem.reason = clean
      this.problem.missing = missing
    }
    this.showProblem()
    if (this.announced.has(kind)) return
    this.announced.add(kind)
    const { headline, fix } = this.problemText()
    const run = this.commandLine()
    this.call(() => this.io.toast?.(diagnostic(`BQAA: rows are not being written: ${headline}. To fix, ${fix}.`, 500)))
    // The command line goes whole, after the rest is cut; on a line of its
    // own where redaction would take it with the rest (a project named like
    // a credential, `auth-…:` in the reason BigQuery gave).
    const cause = headline.includes(clean) ? '' : ` (${clean})`
    const told = diagnostic(`bqaa: rows are not being written: ${headline}${cause}. To fix, ${fix}`, 900)
    const notice = `${told}${run ? `. ${run}` : ''}; this clears once rows are written again.`
    if (run === null || diagnostic(notice, 2000).includes(run)) this.call(() => this.io.notice?.(notice))
    else {
      this.call(() => this.io.notice?.(`${told}; this clears once rows are written again.`))
      this.call(() => this.io.notice?.(`bqaa: ${run}`))
    }
  }

  // BigQuery refused rows for a reason of their own (a 400, say): it found
  // the table, took the credentials and let the identity write, so a notice
  // about any of them is stale.
  private tableAnswered(): void {
    if (this.problem !== null) this.clearProblem()
  }

  // tables.get found the table (probeDestination): the dataset and the table
  // are there and the credentials work, so a notice about either clears, and
  // with it the backoff and the status line it set; the rows queued go now,
  // and rows parked meanwhile are replayed, as after a send BigQuery takes.
  // Finding the table says nothing of writing to it
  // (bigquery.tables.updateData): a denial BigQuery gave rows, or one under
  // which rows were parked, stands until BigQuery takes a request. No row
  // was written: the transcript is told what was found, never that rows are
  // written again (clearProblem).
  private foundTable(c: Config): void {
    const was = this.problem
    if (was === null || (isDenial(was.kind) && (was.missing === 'write' || this.parkedDuringProblem > 0))) return
    const hadFailures = this.consecutiveFailures > 0
    this.consecutiveFailures = 0
    this.resume()
    this.clearProblem({ fromProbe: true })
    this.setStatus(undefined)
    if (this.closing) return
    if (this.queue.length > 0 && !this.hasOnlyUnsentSessionStart(this.sessionId())) this.requestFlush(0)
    if (hadFailures && this.parked.recoverable && c.autoBackfill) this.recoverSoon()
  }

  // A 404 from insertAll, sent or replayed: the notice for the project, dataset
  // or table, unless this writer made the table in the last two minutes.
  private missingDestination({ message, missing }: NotFound): void {
    if (this.tableCreatedAt !== null && this.io.now() - this.tableCreatedAt < NEW_TABLE_MS) return
    this.noteProblem('destination', message, missing)
  }

  // The next successful send: the problem is gone. Rows refused while
  // access was denied stay parked until /bqaa-backfill, and the transcript
  // says so; rows parked for want of credentials follow on their own. A
  // table found (`fromProbe`) wrote no row: the transcript is told what was
  // found, never that rows are written again.
  private clearProblem(opts: { fromProbe?: boolean } = {}): void {
    const was = this.problem
    if (was === null) return
    const parked = this.parkedDuringProblem
    const about = this.parkedRough ? 'about ' : ''
    this.problem = null
    this.parkedDuringProblem = 0
    this.parkedIds.clear()
    this.parkedRough = false
    this.call(() => this.io.redraw?.())
    if (parked > 0 && (isDenial(was.kind) || !this.config().autoBackfill)) {
      const notice =
        opts.fromProbe === true
          ? `bqaa: BigQuery found the table; /bqaa-backfill sends the ${about}${parked} row(s) parked while rows could not be written.`
          : `bqaa: rows are being written again; /bqaa-backfill sends the ${about}${parked} row(s) parked while they could not be.`
      this.call(() => this.io.notice?.(notice))
    }
  }

  // The status line and the band, with the count of rows waiting now.
  private showProblem(): void {
    if (this.problem === null) return
    const { headline, fix } = this.problemText()
    this.setStatus(`BQAA: ${headline}. To fix, ${fix} (${this.waitingText()} row(s) waiting)`, { inBand: true })
    this.call(() => this.io.redraw?.())
  }

  // What is wrong, and what the person runs or asks for to fix it, for the
  // token source this writer uses (the command named by its program only).
  problemText(): { headline: string; fix: string } {
    const c = this.config()
    const kind = this.problem?.kind ?? 'credentials'
    if (isDenial(kind)) {
      // The error is all that tells what to fix here, so it is on every
      // surface, on one line.
      const error = kind === 'forbidden' ? (this.problem?.reason ?? '').replace(/\s+/g, ' ').trim() : ''
      const shown = error.length > HEADLINE_ERROR_CHARS ? `${cutAt(error, HEADLINE_ERROR_CHARS - 1)}…` : error
      return { headline: `${HEADLINE[kind]}${shown && ` (${shown})`}`, fix: `${DENIAL_FIX[kind](c)}, then run /bqaa-backfill` }
    }
    if (kind === 'destination') {
      // The configuration is read when a session starts or the mod loads again.
      if (this.problem?.missing === 'project') return { headline: projectMissingHeadline(c), fix: 'check the project setting (the project option in /config, or BQAA_PROJECT_ID), then run /reload-plugins or start a new session' }
      const what = this.problem?.missing === 'table' ? `the table ${c.project}.${c.dataset}.${c.table}` : `the dataset ${c.project}.${c.dataset}`
      const make = this.setupCommand() === null ? 'create it, or correct the project and dataset options' : "create it with the mod's setup.sh"
      return { headline: `BigQuery cannot find ${what}`, fix: `${make}; rows wait, and are sent once BigQuery finds it (a few minutes after it is made)` }
    }
    if (this.tokenSource === 'environment') return { headline: HEADLINE.credentials, fix: 'set a fresh BQAA_ACCESS_TOKEN, or unset it to use the token command' }
    const argv = c.accessTokenCommand
    const program = programName(argv)
    if (argv.length === 0) return { headline: HEADLINE.credentials, fix: 'set BQAA_ACCESS_TOKEN or accessTokenCommand' }
    if (/^gcloud(\.cmd|\.exe)?$/i.test(program) && argv.includes('print-access-token')) {
      return { headline: HEADLINE.credentials, fix: argv.includes('application-default') ? 'run: gcloud auth application-default login' : 'run: gcloud auth login' }
    }
    return { headline: HEADLINE.credentials, fix: `check the token command \`${program}\`` }
  }

  // For a dataset or table BigQuery cannot find: the command that makes it,
  // the mod's setup.sh run by bash with every name it reads set on the line,
  // the views dataset included (so none comes from a variable set in the
  // person's shell), or null when the project is what is missing (setup.sh
  // makes none), the mod's directory is unknown or not a POSIX path, a name
  // is one setup.sh would refuse, or the command is too long, or holds text
  // redaction would change, to be shown as it is.
  setupCommand(): string | null {
    if (this.problem?.kind !== 'destination' || this.problem.missing === 'project') return null
    return buildSetupCommand(this.config(), this.io.pluginRoot)
  }

  // The band's and the transcript's line for the setup command: the command
  // itself when the line holds it whole, else where to find it (a command
  // cut short would not run). Null when no command is offered.
  commandLine(): string | null {
    const command = this.setupCommand()
    if (command === null) return null
    const line = `Run: ${command}`
    return line.length <= COMMAND_LINE_CHARS ? line : 'Run the setup command /bqaa-status shows (too long for this line)'
  }

  // Rows that wait for the problem to clear: queued, in flight, and parked
  // on disk since it began.
  waitingRows(): number {
    return this.queue.length + (this.batchOpen ? this.inFlightRows.length : 0) + this.parkedDuringProblem
  }

  // The count as shown: "about N" once it went past the rows it keeps.
  waitingText(): string {
    return `${this.parkedRough ? 'about ' : ''}${this.waitingRows()}`
  }

  private refusedText(): string {
    return `${this.refusedRough ? 'about ' : ''}${this.refusedSinceSuccess}`
  }

  // A notice the surface may not take (no terminal, a `-p` run) is skipped.
  private call(show: () => void): void {
    try {
      show()
    } catch {
      // The status line and /bqaa-status still say it.
    }
  }

  // ---- identity ----------------------------------------------------------

  // With userIdFromCredentials: the verified email of the account `token`
  // was issued to. Each token is looked up once: a new token (a refresh, the
  // fresh one after a 401, another BQAA_ACCESS_TOKEN) is a new credential and
  // is looked up again; a failed lookup is tried again after ten minutes, by
  // a timer, so it follows the host's clock. Null when off, unknown or
  // failed. Never throws.
  private identityFor(token: string, c: Config): Promise<string | null> {
    if (!c.userIdFromCredentials) return Promise.resolve(null)
    if (this.identity !== null && this.identity.token === token) return Promise.resolve(this.identity.email)
    if (this.identityPending === null || this.identityPending.token !== token) {
      const answer = this.lookUpIdentity(token, c, ++this.identitySeq).catch(() => null)
      const pending = { token, answer }
      this.identityPending = pending
      void answer.then(() => {
        if (this.identityPending === pending) this.identityPending = null
      })
    }
    return this.identityPending.answer
  }

  // The account of the token in use now, if its lookup has answered. An
  // expired token is no longer in use, whether or not a fresh one came.
  private currentIdentity(): string | null {
    const token = this.token
    if (token === null || this.io.now() >= token.expiresAt) return null
    return this.identity !== null && this.identity.token === token.value ? this.identity.email : null
  }

  // A token that expired or that BigQuery refused is let go, and so is the
  // account looked up for it: while no fresh token comes, rows parked meanwhile
  // carry the user_id they were built with, never that account.
  private dropToken(stale?: string): void {
    const dropped = this.token
    if (stale !== undefined && dropped !== null && dropped.value !== stale) return
    this.token = null
    if (dropped !== null && this.identity !== null && this.identity.token === dropped.value) this.identity = null
  }

  // Gives each of this process's rows the account of `token`, or, while that
  // account is unknown, the user_id it was built with: never an account
  // looked up for another token.
  private async stampFor(rows: Queued[], token: string, c: Config): Promise<void> {
    if (!c.userIdFromCredentials) return
    const email = await this.identityFor(token, c)
    for (const q of rows) this.stamp(q, email)
  }

  // Google's token information endpoint names the account; the token goes
  // in the POST body, never in the URL or a header. The address is never
  // logged.
  private async lookUpIdentity(token: string, c: Config, seq: number): Promise<string | null> {
    const answer = await this.request(TOKEN_INFO_URL, { method: 'POST', headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: `access_token=${encodeURIComponent(token)}` }, c.requestTimeoutMs)
    let email: string | null = null
    let why = ''
    if ('error' in answer) why = answer.error
    else if (answer.status !== 200) why = `HTTP ${answer.status}`
    else {
      let info: { email?: unknown; email_verified?: unknown } | null = null
      try {
        info = JSON.parse(answer.text) as { email?: unknown; email_verified?: unknown }
      } catch {
        info = null
      }
      if (typeof info?.email !== 'string' || !EMAIL.test(info.email)) why = 'it names no account email (the token lacks the email scope)'
      else if (info.email_verified !== true && info.email_verified !== 'true') why = "the account's email is not verified"
      else email = info.email
    }
    // A lookup that started earlier, for an older token, never replaces the
    // answer of a later one.
    if (this.identity === null || this.identity.seq < seq) {
      const known = { token, email, seq }
      this.identity = known
      if (email === null) {
        this.io.after(IDENTITY_RETRY_MS, () => {
          if (this.identity === known) this.identity = null
        })
      }
    }
    if (email === null) this.io.debug(diagnostic(`bqaa: looking up the token's account for user_id failed (${why}); rows keep the configured user_id`))
    return email
  }

  // This process's row with `email` as its user_id, or with the user_id it
  // was built with when `email` is null.
  private stamp(q: Queued, email: string | null): void {
    if (email !== null && q.configuredUserId === undefined) q.configuredUserId = q.row.user_id
    const userId = email ?? (q.configuredUserId === undefined ? q.row.user_id : q.configuredUserId)
    if (q.row.user_id === userId) return
    q.row = { ...q.row, user_id: userId }
    q.bytes = rowBytes(q.row)
  }

  private post(
    url: string,
    body: string,
    token: string,
    timeoutMs: number,
    cutoff?: { mark: Mark; message: string; uncertainOnTimeout?: boolean },
  ): Promise<HttpAnswer | { error: string; timedOut?: boolean; uncertain?: boolean }> {
    return this.request(url, { method: 'POST', headers: { authorization: `Bearer ${token}`, 'content-type': 'application/json' }, body }, timeoutMs, cutoff)
  }

  private async request(
    url: string,
    init: HttpInit,
    timeoutMs: number,
    cutoff?: { mark: Mark; message: string; uncertainOnTimeout?: boolean },
  ): Promise<HttpAnswer | { error: string; timedOut?: boolean; uncertain?: boolean }> {
    if (cutoff?.mark.passed()) return { error: cutoff.message }
    let timer: Timer | null = null
    const timeout = new Promise<typeof TIMED_OUT>(resolve => {
      timer = this.io.after(timeoutMs, () => resolve(TIMED_OUT))
    })
    // Every request leaves here, so BigQuery's are the ones that carry the
    // client attribution, and the token information lookup never does.
    const request = this.io.fetch(url, { ...init, headers: requestHeaders(url, init.headers) }).then(
      answer => answer,
      err => ({ error: `request failed: ${errorText(err)}` }),
    )
    const races: Promise<HttpAnswer | { error: string } | typeof TIMED_OUT | typeof CUTOFF>[] = [request, timeout]
    if (cutoff) races.push(cutoff.mark.at.then(() => CUTOFF))
    try {
      const result = await Promise.race(races)
      if (result === TIMED_OUT) {
        return { error: `request timed out after ${timeoutMs} ms`, timedOut: true, ...(cutoff !== undefined && cutoff.uncertainOnTimeout !== false ? { uncertain: true } : {}) }
      }
      if (result === CUTOFF) return { error: cutoff!.message, uncertain: true }
      return result
    } finally {
      ;(timer as Timer | null)?.cancel()
    }
  }

  private getToken(maxTimeoutMs?: number): Promise<string> {
    const c = this.config()
    if (this.token && this.io.now() < this.token.expiresAt) return Promise.resolve(this.token.value)
    // Expired: let it go now, so a refresh that fails leaves no token behind.
    if (this.token) this.dropToken()
    if (this.tokenPending) return this.tokenPending
    const timeoutMs = maxTimeoutMs !== undefined ? Math.min(c.tokenCommandTimeoutMs, Math.max(1, maxTimeoutMs)) : c.tokenCommandTimeoutMs
    const pending = (async (): Promise<string> => {
      const fromEnv = (await this.io.envToken())?.trim()
      if (fromEnv) {
        // Re-read every five minutes, so a token the person rotates is picked up.
        this.tokenSource = 'environment'
        this.token = { value: fromEnv, expiresAt: this.io.now() + 5 * 60 * 1000 }
        return fromEnv
      }
      this.tokenSource = 'command'
      if (c.accessTokenCommand.length === 0) throw new Error('no access token source: set BQAA_ACCESS_TOKEN or accessTokenCommand')
      const command = `token command \`${programName(c.accessTokenCommand)}\``
      const result = await this.io.runCommand(c.accessTokenCommand, timeoutMs)
      if (result.exitCode !== 0) throw new Error(`${command} exited ${result.exitCode}: ${diagnostic(errorLine(result.stderr), 300)}`)
      const value = result.stdout.trim().split(/\s+/)[0] ?? ''
      if (!/^[A-Za-z0-9._~+/=-]{16,}$/.test(value)) throw new Error(`${command} printed no access token`)
      this.token = { value, expiresAt: this.io.now() + c.tokenTtlMs }
      return value
    })()
    // No token is no working credentials, whoever asked for it.
    pending.catch(err => this.noteProblem('credentials', `authentication: ${messageOf(err)}`))
    this.tokenPending = pending
    const clear = (): void => {
      if (this.tokenPending === pending) this.tokenPending = null
    }
    pending.then(clear, clear)
    return pending
  }

  // Whether a 404 may be met by making the table, the table being what is
  // missing: `createTable` latches `createAttempted` only on terminal statuses
  // (2xx/409/400/403/404), leaving transient 5xx/429/network failures
  // retriable on a later attempt.
  private mayCreateTable(c: Config, missing: Missing): boolean {
    return c.autoCreateTable && !this.createAttempted && missing === 'table'
  }

  private async createTable(c: Config, token: string, timeoutMs = c.requestTimeoutMs, cutoff?: { mark: Mark; message: string }): Promise<boolean> {
    const answer = await this.post(tablesUrl(c), createTableBody(c), token, timeoutMs, cutoff)
    if ('error' in answer) {
      this.recordError(`create table: ${answer.error}`)
      return false
    }
    if ((answer.status >= 200 && answer.status < 300) || answer.status === 409) {
      this.createAttempted = true
      this.tableCreatedAt = this.io.now()
      this.io.debug(`bqaa: created ${tableRef(c)} (day-partitioned on timestamp, clustered on event_type, agent, user_id)`)
      return true
    }
    if (answer.status === 400 || answer.status === 403 || answer.status === 404) {
      this.createAttempted = true
    }
    this.recordError(`create table: HTTP ${answer.status}: ${answer.text}`)
    return false
  }

  private noteSessions(rows: readonly Queued[]): void {
    for (const q of rows) {
      if (typeof q.row.session_id === 'string' && q.row.session_id !== '') this.sentSessions.add(q.row.session_id)
    }
  }

  // Dry run: the rows as JSONL files inside the dead-letter directory's
  // dry-run subdirectory, each file within the file limit in bytes.
  private async writeDryRunFiles(rows: readonly Queued[], c: Config): Promise<void> {
    for (const text of packLines(rows.map(q => JSON.stringify(fitRow(q.row, MAX_FILE_BYTES - 1))))) {
      const name = fileName('spill', this.io.now(), this.sessionId(), ++this.seq, this.mark).replace(/^spill-/, 'dry-run-')
      await this.io.writeFile(joinPath(c.dryRunDir, name), text)
    }
    this.noteSessions(rows)
  }

  private async writeDryRun(batch: Queued[], c: Config): Promise<boolean> {
    try {
      await this.writeDryRunFiles(batch, c)
      this.succeeded(batch.length, c)
      return true
    } catch (err) {
      await this.retryLater(batch, `dry run write failed: ${errorText(err)}`)
      return false
    }
  }

  // A dead-letter write, held among those under way until it ends: how many
  // of the rows no file took.
  private deadLetter(kind: DeadLetterKind, rows: Queued[], reason: string): Promise<number> {
    this.resetHeldCooldown()
    const write = this.writeDeadLetter(kind, rows, reason)
    const ended = write.then(
      () => undefined,
      () => undefined,
    )
    this.persisting.add(ended)
    void ended.then(() => this.persisting.delete(ended))
    return write
  }

  // Into this table's own subdirectory, each line naming the table: how many
  // of the rows no file took.
  private async writeDeadLetter(kind: DeadLetterKind, rows: Queued[], reason: string): Promise<number> {
    if (rows.length === 0) return 0
    const c = this.config()
    // The rows are this process's: they are parked with the account of the
    // token in use now, and keep it when they are replayed.
    if (c.userIdFromCredentials) for (const q of rows) this.stamp(q, this.currentIdentity())
    const at = this.io.now()
    const failedAt = new Date(at).toISOString()
    const dir = deadLetterPartition(c)
    const lines: DeadLetterLine[] = rows.map(q => ({ v: 1, kind, reason, attempts: q.attempts, failed_at: failedAt, table: tableRef(c), row: q.row }))
    let first = 0
    let lost = 0
    for (const body of packBodies(lines.map(lineText))) {
      const count = body.split('\n').length - 1
      const slice = rows.slice(first, first + count)
      const ids = slice.map(q => q.row.event_id)
      first += count
      const path = joinPath(dir, fileName(kind, at, this.sessionId(), ++this.seq, this.mark))
      try {
        if (c.deadLetterDir === '') throw new Error('no dead-letter directory')
        // The completion record goes last: a replay reads the file only once
        // the record is there and matches every row above it.
        await this.io.writeFile(path, sealFile(body))
        this.noteSessions(slice)
        this.counters.deadLetterFiles += 1
        if (kind !== 'rejected') {
          this.parked.recoverable = true
          this.replayDue.add(dir)
          this.parked.seq += 1
        }
        if (kind === 'rejected') this.countRefused(ids)
        if (this.problem !== null) this.countParked(ids)
      } catch (err) {
        lost += count
        this.counters.dropped += count
        this.recordError(`dead-letter write failed (${count} rows lost): ${errorText(err)}`)
      }
    }
    return lost
  }

  // ---- session end -------------------------------------------------------

  // True when `sessionId` has not sent, dry-run-written or parked any row yet,
  // and the queue holds only its `session_start` row(s).
  hasOnlyUnsentSessionStart(sessionId: string | null): boolean {
    if (sessionId === null || this.sentSessions.has(sessionId) || this.queue.length === 0) return false
    const items = this.queue.takeAll()
    this.queue.append(items)
    return items.every(q => q.row.session_id === sessionId && q.row.event_type === 'STATE_DELTA' && q.row.content === '{"session_start":true}')
  }

  // Drops the unsent `session_start` row(s) for `sessionId` when the session
  // ran only mod slash commands and has not sent or in-flight-flushed any row
  // for this session yet. `startCaptured` says whether the session wrote a
  // `session_start` row at all: a managed CLI that keeps classic hooks from
  // a user plugin raises no classic.SessionStart, and with none to drop such
  // a session ends silently too. Returns true when the session can end
  // silently.
  dropUnsentSessionStart(sessionId: string | null, startCaptured = true): boolean {
    if (sessionId === null || this.sentSessions.has(sessionId)) return false
    const writers = [...this.before, this]
    if (writers.some(w => w.inFlightRows.some(q => q.row.session_id === sessionId))) return false
    const items = this.queue.takeAll()
    if (
      items.some(
        item =>
          item.row.session_id === sessionId &&
          !(item.row.event_type === 'STATE_DELTA' && item.row.content === '{"session_start":true}'),
      )
    ) {
      this.queue.append(items)
      return false
    }
    const kept: Queued[] = []
    let removed = 0
    for (const item of items) {
      if (item.row.session_id === sessionId && item.row.event_type === 'STATE_DELTA' && item.row.content === '{"session_start":true}') {
        removed += 1
      } else {
        kept.push(item)
      }
    }
    this.queue.append(kept)
    this.counters.captured = Math.max(0, this.counters.captured - removed)
    return startCaptured ? removed > 0 : true
  }

  // Called from session.end when the process is ending, inside the engine's
  // short end-of-session bound. A batch whose request is out may yet be
  // answered: the exit waits for that answer up to half its budget, so rows
  // BigQuery took are not sent again from a spill file. Waits at most
  // `budgetMs` in all, for those writes and for the dead-letter writes under
  // way. Never throws.
  //
  // With `sendQueued`, while BigQuery takes this session's requests with
  // nothing in the way (no notice, backoff, failure, replay, dead-letter
  // write or recovery due), the rows still queued wait for that answer, then
  // go in one request, with a token already at hand: no token command runs.
  // What it does not land in time is spilled before the budget ends. A
  // table-not-found answer to that batch of this writer's, during that wait,
  // brings its rows back to that one request, which then makes the table first
  // and is sent once (sendAtExit). With `replaySpills` too, once every row
  // has landed, this table's spill and retry files are replayed with what is
  // left of the budget (see replayAtExit).
  //
  // Otherwise it starts no request: the rows still queued go at once to a
  // spill file the next session sends, or in a dry run to the dry-run files,
  // and so do the rows no answer took (they may yet land; event_id dedups).
  async spillForExit(budgetMs: number, opts: ExitFlushOptions = {}): Promise<{ spilled: number }> {
    const c = this.config()
    const start = this.io.now()
    const until = start + budgetMs
    // The writers this one took over from start nothing more either, and a
    // batch one still has out goes with the rest once its wait is over.
    const writers = [...this.before, this]
    // Read before the exit changes anything.
    const sending = opts.sendQueued === true && budgetMs >= EXIT_SEND_MIN_MS && this.canSendAtExit(c, opts.replaySpills === true)
    this.closing = true
    this.soon?.cancel()
    this.soon = null
    for (const writer of writers) {
      writer.closing = true
      for (const wake of [...writer.pendingCleanupWakeups]) wake()
      writer.recoveryTimer?.cancel()
      writer.recoveryTimer = null
      writer.pauseTimer?.cancel()
      writer.pauseTimer = null
      writer.pausedUntil = 0
      writer.resetHeldCooldown()
    }
    const toDryRun = c.dryRun && c.dryRunDir !== ''
    const writes: Promise<void>[] = []
    let spilled = 0
    const park = (rows: Queued[]): void => {
      if (rows.length === 0) return
      if (!toDryRun) spilled += rows.length
      writes.push(this.exitWrite(rows, c, toDryRun))
    }
    const timers: Timer[] = []
    const marks: ExitMarks | null = sending
      ? {
          token: this.moment(budgetMs - EXIT_SEND_MIN_MS, timers),
          post: this.moment(budgetMs - EXIT_SPILL_RESERVE_MS, timers),
          replay: this.moment(budgetMs - EXIT_REPLAY_RESERVE_MS, timers),
          replayPost: this.moment(budgetMs - EXIT_REPLAY_COMMIT_MS, timers),
          end: this.moment(budgetMs, timers),
        }
      : null
    const activeBackfills = writers.filter(writer => writer.backfilling !== null)
    const wakeLiveReplays = budgetMs > 0 && opts.replaySpills === true && activeBackfills.length > 0
    const replayMarks: ReplayExitMarks | null =
      marks ??
      (wakeLiveReplays
        ? {
            replay: this.moment(budgetMs - EXIT_REPLAY_RESERVE_MS, timers),
            replayPost: this.moment(budgetMs - EXIT_REPLAY_COMMIT_MS, timers),
            end: this.moment(budgetMs, timers),
          }
        : null)
    try {
      if (wakeLiveReplays && replayMarks !== null) {
        for (const writer of writers) {
          writer.activeExitMarks = replayMarks
          for (const wake of [...writer.pendingReplayWakeups]) wake(replayMarks)
        }
      }
      if (marks === null) park(this.queue.takeAll())
      // The writers with a batch out now: an answer that comes for one during
      // the wait below can leave BigQuery's state in doubt.
      const flightWriters = writers.filter(writer => writer.inFlightRows.length > 0 && writer.inFlight !== null)
      const flights = flightWriters.flatMap(writer => (writer.inFlight !== null ? [writer.inFlight] : []))
      const wait: { notFound: HttpAnswer | null } = { notFound: null }
      if (marks !== null) this.exitWait = wait
      const waitedFlights = flights.length > 0 && budgetMs > 0
      if (waitedFlights) await this.raceUntil(Promise.all(flights), start + Math.floor(budgetMs / 2), start)
      this.exitWait = null
      // What no answer took: the rows still out, and those an answer asked
      // for again. Rows an answer refused, or parks after their retries, are
      // in a file being written already: a copy here would send them again,
      // so the exit waits for that write instead, within the same bound.
      const out: Queued[] = []
      for (const writer of writers) out.push(...writer.inFlightRows)
      // Every batch out answered and landed whole, and this writer has no
      // notice or failure: the exit sends. Any other answer (or none) leaves
      // BigQuery's state in doubt, and the rows wait. A writer taken over from
      // (`adopt`) with no batch out counts only for a batch it held at the
      // exit: a notice or failures it saw came before this writer's sends.
      const settled = (w: Writer): boolean => w.problem === null && w.consecutiveFailures === 0 && !w.heldAtExit
      if (marks !== null && out.length === 0 && this.persisting.size === 0 && settled(this) && this.before.every(w => !w.heldAtExit) && flightWriters.every(settled)) {
        if ((await this.sendAtExit(c, marks, park, writes, until, wait.notFound)) && opts.replaySpills === true && spilled === 0) await this.replayAtExit(c, marks, until)
      } else {
        // No send follows, so no table is made: the answer kept is told now.
        if (wait.notFound !== null) this.missingDestination(classifyNotFound(wait.notFound))
        park([...out, ...this.queue.takeAll()])
      }
      const pending: Promise<unknown>[] = [...writes, ...this.persisting]
      if (wakeLiveReplays) {
        for (const writer of activeBackfills) if (writer.backfilling !== null) pending.push(writer.backfilling)
      }
      if (pending.length > 0) {
        if (replayMarks === null) await this.raceUntil(Promise.all(pending), until, waitedFlights ? this.io.now() : start)
        else await Promise.race([Promise.all(pending).catch(() => undefined), replayMarks.end.at])
      }
    } finally {
      for (const writer of writers) writer.activeExitMarks = null
      for (const timer of timers) timer.cancel()
    }
    return { spilled }
  }

  // Set once the session is ending (spillForExit began).
  get isClosing(): boolean {
    return this.closing
  }

  // Whether session end may send (spillForExit): BigQuery is to be written
  // to, and nothing leaves its answer in doubt: on this writer, no notice,
  // backoff, failure, replay or recovery due, dead-letter write or rows
  // parked to replay first. A writer this one took over from (`adopt`)
  // stops it only with a recovery or replay of its own due, a batch held at
  // the exit, or a batch out after a failure or under a notice: what it saw
  // before the takeover, with no batch out, is stale once this writer sends.
  private canSendAtExit(c: Config, replaySpills = false): boolean {
    if (!canDeliver(c) || c.dryRun || this.persisting.size > 0 || this.parked.recoverable) return false
    const quiet = (w: Writer): boolean =>
      !w.closing && !w.heldAtExit && w.recoveryTimer === null && (w.backfilling === null || (replaySpills && this.lastSuccessAt !== null))
    return (
      quiet(this) &&
      this.problem === null &&
      this.pauseTimer === null &&
      this.consecutiveFailures === 0 &&
      this.before.every(w => quiet(w) && (!w.batchOpen || (w.problem === null && w.consecutiveFailures === 0)))
    )
  }

  // A moment `ms` from now on the host's clock, its timer added to `timers`.
  private moment(ms: number, timers: Timer[]): Mark {
    let passed = false
    const at = new Promise<void>(resolve => {
      timers.push(
        this.io.after(Math.max(0, ms), () => {
          passed = true
          resolve()
        }),
      )
    })
    return { at, passed: () => passed }
  }

  // Session end's one request: the rows still queued, as many as a batch
  // takes (any more are spilled at once), with a token at hand
  // (`exitToken`), answered by the `post` mark at the latest. What it does
  // not land is parked by `park` (refused rows to a `rejected` file), in the
  // time left after that mark. True when every row landed (or none waited).
  // `notFound`, a table-not-found answer the exit wait kept (spillForExit),
  // stands for the first request's answer, so the table is made first, in
  // the same bounds, and the batch is sent once.
  private async sendAtExit(c: Config, marks: ExitMarks, park: (rows: Queued[]) => void, writes: Promise<void>[], until: number, notFound: HttpAnswer | null): Promise<boolean> {
    if (this.queue.length === 0) return true
    const token = await this.exitToken(marks.token)
    // A request of its own needs a send's time. With `notFound` the first
    // request is answered already, and the table's creation has its own bound.
    const tooLate = marks.token.passed() || until - this.io.now() < EXIT_SEND_MIN_MS
    if (token === null || (tooLate && notFound === null)) {
      if (notFound !== null) this.missingDestination(classifyNotFound(notFound))
      park(this.queue.takeAll())
      return false
    }
    const batch = this.queue.take(c.maxBatchRows, c.maxBatchBytes)
    park(this.queue.takeAll())
    // The rows carry the account of the token in use, where its lookup has
    // answered, else the user_id they were built with: no lookup starts now.
    if (c.userIdFromCredentials) for (const q of batch) this.stamp(q, this.currentIdentity())
    const body = insertAllBody(batch.map(q => q.row))
    const postBatch = (): Promise<HttpAnswer | { error: string; uncertain?: boolean }> =>
      this.post(insertAllUrl(c), body, token, Math.max(50, until - this.io.now() - EXIT_SPILL_RESERVE_MS), { mark: marks.post, message: 'no answer before the session ended' })

    for (let attempt = 0; attempt < 2; attempt += 1) {
      const answer = attempt === 0 && notFound !== null ? notFound : await postBatch()
      if ('error' in answer) {
        this.recordError(`session end: ${answer.error}`)
        park(batch)
        return false
      }
      const outcome = classifyInsert(answer, batch.length)
      switch (outcome.kind) {
        case 'ok':
          this.noteSessions(batch)
          this.succeeded(batch.length, c)
          return true
        case 'partial': {
          const landed: Queued[] = []
          const again: Queued[] = []
          const refused: Queued[] = []
          let reason = ''
          batch.forEach((q, i) => {
            const why = outcome.rejected.get(i)
            if (why !== undefined) {
              refused.push(q)
              reason ||= why
            } else if (outcome.retry.has(i)) again.push(q)
            else landed.push(q)
          })
          this.noteSessions(landed)
          this.succeeded(landed.length, c)
          // Its write is one of those under way, which the exit waits for.
          if (refused.length > 0) writes.push(this.reject(refused, `BigQuery rejected ${refused.length} row(s): ${reason}`))
          park(again)
          return refused.length === 0 && again.length === 0
        }
        case 'rejected':
          if (outcome.denied) this.noteProblem(outcome.denied, outcome.message, 'write')
          else this.tableAnswered()
          writes.push(this.reject(batch, outcome.message))
          return false
        case 'not-found': {
          const createBudget = until - this.io.now() - EXIT_SPILL_RESERVE_MS
          if (
            attempt === 0 &&
            this.mayCreateTable(c, outcome.missing) &&
            !marks.post.passed() &&
            createBudget >= EXIT_CREATE_TABLE_MIN_MS
          ) {
            const created = await this.createTable(c, token, Math.max(50, createBudget), { mark: marks.post, message: 'no answer before the session ended' })
            if (created) {
              if (!marks.post.passed() && until - this.io.now() >= EXIT_SEND_MIN_MS) continue
              this.recordError(`session end: table created (${tableRef(c)}); rows spilled`)
              park(batch)
              return false
            }
            if (marks.post.passed()) {
              this.missingDestination(outcome)
              this.recordError('session end: no answer before the session ended')
              park(batch)
              return false
            }
          }
          this.missingDestination(outcome)
          this.recordError(`session end: ${outcome.message}`)
          park(batch)
          return false
        }
        case 'auth':
          // No fresh token now: the next session's send gets one.
          this.dropToken()
          this.noteProblem('credentials', `authentication: ${outcome.message}`)
          this.recordError(`session end: ${outcome.message}`)
          park(batch)
          return false
        case 'retry':
          this.recordError(`session end: ${outcome.message}`)
          park(batch)
          return false
      }
    }
    return false
  }

  // A token without running the token command: the one in hand, else the
  // one a token command already running brings, else BQAA_ACCESS_TOKEN; by
  // the mark `by` at the latest. Null when none comes.
  private async exitToken(by: Mark): Promise<string | null> {
    if (this.token && this.io.now() < this.token.expiresAt) return this.token.value
    if (this.tokenPending !== null) return Promise.race([this.tokenPending.catch(() => null), by.at.then(() => null)])
    let fromEnv: string | undefined
    try {
      fromEnv = (await Promise.race([this.io.envToken(), by.at.then(() => undefined)]))?.trim()
    } catch {
      return null
    }
    if (!fromEnv || by.passed()) return null
    this.tokenSource = 'environment'
    this.token = { value: fromEnv, expiresAt: this.io.now() + 5 * 60 * 1000 }
    return fromEnv
  }

  // Session end's replay of this table's spill and retry files, in a run
  // with no later moment for it (`-p`), once BigQuery took this session's
  // rows: it sends nothing after the `replay` mark (or EXIT_REPLAY_RESERVE_MS
  // before `until`), takes no token but one at hand, and is waited for until
  // the budget ends. Files it does not reach wait for the next session, as do
  // the rows of a request not answered in time (they may yet land; event_id
  // dedups).
  private async replayAtExit(c: Config, marks: ExitMarks, until: number): Promise<void> {
    const canStart =
      c.autoBackfill &&
      this.lastSuccessAt !== null &&
      !marks.replay.passed() &&
      until - this.io.now() >= EXIT_REPLAY_MIN_MS
    const prevExitMarks = this.activeExitMarks
    this.activeExitMarks = marks
    for (const wake of [...this.pendingReplayWakeups]) wake(marks)
    try {
      if (!canStart) {
        // Wait up to marks.end for an already-in-flight backfill to finish
        // writing out its outcome; with exitReplay === null, replayHalted()
        // returns this.closing (true) so it starts no new requests.
        if (this.backfilling !== null) await Promise.race([this.backfilling, marks.end.at])
        return
      }
      this.exitReplay = {
        until: until - EXIT_REPLAY_RESERVE_MS,
        postUntil: until - EXIT_REPLAY_COMMIT_MS,
        cutoff: marks.replay,
        postCutoff: marks.replayPost,
      }
      try {
        if (this.backfilling !== null) await Promise.race([this.backfilling, marks.end.at])
        if (!marks.replay.passed() && until - this.io.now() >= EXIT_REPLAY_MIN_MS && this.backfilling === null) {
          await Promise.race([this.backfill(['spill', 'retry'], 'auto'), marks.end.at])
        }
      } finally {
        this.exitReplay = null
      }
    } finally {
      this.activeExitMarks = prevExitMarks
    }
  }

  // The rows of an exit: to a spill file, or in a dry run to the dry-run
  // files.
  private async exitWrite(rows: Queued[], c: Config, toDryRun: boolean): Promise<void> {
    if (!toDryRun) {
      this.counters.spilled += rows.length
      await this.deadLetter('spill', rows, 'session ended before these rows were confirmed sent')
      return
    }
    try {
      await this.writeDryRunFiles(rows, c)
      this.counters.sent += rows.length
      this.call(() => this.io.sent?.(rows.length, c))
    } catch (err) {
      this.counters.dropped += rows.length
      this.recordError(`dry run write at exit failed (${rows.length} rows lost): ${errorText(err)}`)
    }
  }

  private raceUntil(work: Promise<unknown>, until: number, now = this.io.now()): Promise<unknown> {
    const wait = until - now
    if (wait <= 0) return Promise.resolve()
    let timer: Timer | null = null
    const timeout = new Promise<void>(resolve => {
      timer = this.io.after(wait, () => resolve())
    })
    return Promise.race([work.catch(() => undefined), timeout]).finally(() => (timer as Timer | null)?.cancel())
  }

  // ---- backfill ----------------------------------------------------------

  // Sends the rows parked for this table. Only a file whose completion record
  // matches it is read; any other file, still being written or left by a
  // writer that stopped, is kept as it is and reported. A file whose rows all
  // land is truncated to zero bytes (`$.fs` has no delete); rows that fail
  // again stay, and so does every line recorded for another table, as
  // written.
  backfill(kinds: DeadLetterKind[], trigger: BackfillReport['trigger']): Promise<BackfillReport> {
    if (trigger === 'command' || trigger === 'force') this.resetHeldCooldown()
    if (this.backfilling) return this.backfilling
    const parked = this.parked.seq
    const dir = deadLetterPartition(this.config())
    const run = this.backfillRun(kinds, trigger, dir, parked).catch(err => {
      // A file that could not be read or written: its rows are still in it,
      // so they stay due and the paced retries replay it. Once a replay has
      // its outcome, none of its rows goes again (`writeOut`).
      this.replayDue.add(dir)
      const report: BackfillReport = {
        trigger,
        files: 0,
        rowsSent: 0,
        rowsLeft: 0,
        rowsRefused: 0,
        otherTableRows: 0,
        skippedFiles: 0,
        oversizedFiles: [],
        incompleteFiles: [],
        held: null,
        error: diagnostic(errorText(err)),
        finishedAt: this.io.now(),
      }
      this.backfillReport = report
      return report
    })
    this.backfilling = run.finally(() => {
      this.backfilling = null
    })
    return this.backfilling
  }

  get isBackfilling(): boolean {
    return this.backfilling !== null
  }

  private setHeldPath(path: string, entry: HeldEntry): void {
    const prev = this.heldPaths.get(path)
    this.heldPaths.set(path, entry)
    const key = dirKey(dirOf(path))
    if (prev === undefined) {
      this.heldCountByDir.set(key, (this.heldCountByDir.get(key) ?? 0) + 1)
      if (entry.mayBeActive) this.heldActiveCountByDir.set(key, (this.heldActiveCountByDir.get(key) ?? 0) + 1)
    } else if (prev.mayBeActive !== entry.mayBeActive) {
      const next = (this.heldActiveCountByDir.get(key) ?? 0) + (entry.mayBeActive ? 1 : -1)
      if (next <= 0) this.heldActiveCountByDir.delete(key)
      else this.heldActiveCountByDir.set(key, next)
    }
  }

  private deleteHeldPath(path: string): void {
    const prev = this.heldPaths.get(path)
    if (prev === undefined) return
    this.heldPaths.delete(path)
    const key = dirKey(dirOf(path))
    const next = (this.heldCountByDir.get(key) ?? 0) - 1
    if (next <= 0) this.heldCountByDir.delete(key)
    else this.heldCountByDir.set(key, next)
    if (prev.mayBeActive) {
      const nextActive = (this.heldActiveCountByDir.get(key) ?? 0) - 1
      if (nextActive <= 0) this.heldActiveCountByDir.delete(key)
      else this.heldActiveCountByDir.set(key, nextActive)
    }
  }

  private heldCountIn(dir: string): number {
    return this.heldCountByDir.get(dirKey(dir)) ?? 0
  }

  private hasActiveHeldIn(dir: string): boolean {
    return (this.heldActiveCountByDir.get(dirKey(dir)) ?? 0) > 0
  }

  private noteHeld(report: BackfillReport, trigger: BackfillReport['trigger'], message: string, heldPath: string, mayBeActive = false, activeCertain = false): void {
    const cleanMsg = diagnostic(message)
    const entry: HeldEntry = { reason: cleanMsg, mayBeActive, ...(activeCertain ? { activeCertain: true } : {}) }
    this.currentScanHeld.set(heldPath, entry)
    this.setHeldPath(heldPath, entry)
    report.heldFiles = this.currentScanHeld.size
    report.held ??= cleanMsg
    const dir = dirOf(heldPath)
    const heldCount = Math.max(report.heldFiles, this.heldCountIn(dir))
    const active = this.hasActiveHeldIn(dir)
    this.inProgressHeld = { files: heldCount, reason: this.inProgressHeld.reason ?? report.held, trigger, mayBeActive: active }
  }

  heldNoticeInfo(): { files: number; reason: string | null; trigger: BackfillReport['trigger'] | null; mayBeActive: boolean } {
    const dir = deadLetterPartition(this.config())
    const paths = new Map<string, HeldEntry>()
    let activeMark: ActiveSendingMark | null = null
    const seenMaps = new Set<Map<string, HeldEntry>>()
    for (const w of [...this.before, this]) {
      if (!seenMaps.has(w.heldPaths)) {
        seenMaps.add(w.heldPaths)
        for (const [p, entry] of w.heldPaths) {
          if (inDir(p, dir)) paths.set(p, entry)
        }
      }
      if (this.closing || w.backfilling === null) {
        for (const [p, mark] of w.activeSendingMarks) {
          if (!inDir(p, dir)) continue
          activeMark ??= mark
          if (!paths.has(p)) {
            paths.set(p, {
              reason: diagnostic(
                `a replay of ${mark.name} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`,
              ),
              mayBeActive: false,
            })
          }
        }
      }
    }
    const trigger = this.inProgressHeld.trigger ?? (this.lastHeld.files > 0 ? this.lastHeld.trigger : null) ?? activeMark?.trigger ?? this.lastHeld.trigger ?? null
    const files = paths.size
    if (files <= 0) return { files: 0, reason: null, trigger, mayBeActive: false }
    let mayBeActive = false
    let certainActiveReason: string | null = null
    let activeReason: string | null = null
    let firstReason: string | null = null
    for (const entry of paths.values()) {
      firstReason ??= entry.reason
      if (entry.mayBeActive) {
        mayBeActive = true
        activeReason ??= entry.reason
        if (entry.activeCertain) certainActiveReason ??= entry.reason
      }
    }
    return { files, reason: certainActiveReason ?? activeReason ?? firstReason, trigger, mayBeActive }
  }

  private async backfillRun(kinds: DeadLetterKind[], trigger: BackfillReport['trigger'], dir: string, parked: number): Promise<BackfillReport> {
    const c = this.config()
    const startedAtExit = this.exitReplay !== null
    const report: BackfillReport = { trigger, files: 0, rowsSent: 0, rowsLeft: 0, rowsRefused: 0, otherTableRows: 0, skippedFiles: 0, oversizedFiles: [], incompleteFiles: [], held: null, heldFiles: 0, error: null, finishedAt: null }
    this.currentScanHeld.clear()
    this.inProgressHeld = { files: 0, reason: null, trigger, mayBeActive: false }
    const tally: ReplayTally = { waiting: 0, requests: 0 }
    const finish = (): BackfillReport => {
      report.finishedAt = this.io.now()
      const emptyAuto =
        trigger === 'auto' &&
        report.files === 0 &&
        report.rowsSent === 0 &&
        report.rowsLeft === 0 &&
        report.rowsRefused === 0 &&
        report.skippedFiles === 0 &&
        report.incompleteFiles.length === 0 &&
        report.oversizedFiles.length === 0 &&
        report.held === null &&
        report.error === null
      const hasPrevious =
        this.backfillReport !== null &&
        (this.backfillReport.files > 0 || this.backfillReport.rowsSent > 0 || this.backfillReport.error !== null)
      if (!emptyAuto || !hasPrevious) this.backfillReport = report
      else if (this.backfillReport !== null && this.backfillReport.held !== null && !this.replayDue.has(dir)) {
        this.backfillReport = { ...this.backfillReport, held: null, heldFiles: 0 }
      }
      const scannedHeld = this.currentScanHeld.size
      const knownHeld = Math.max(scannedHeld, this.heldCountIn(dir))
      const mayBeActive = this.hasActiveHeldIn(dir)
      let reason: string | null = null
      if (knownHeld > 0) {
        if (mayBeActive) {
          for (const entry of this.currentScanHeld.values()) {
            if (entry.activeCertain) {
              reason = entry.reason
              break
            }
          }
          if (reason === null) {
            for (const entry of this.currentScanHeld.values()) {
              if (entry.mayBeActive) {
                reason = entry.reason
                break
              }
            }
          }
          if (reason === null) {
            for (const [p, entry] of this.heldPaths) {
              if (entry.activeCertain && inDir(p, dir)) {
                reason = entry.reason
                break
              }
            }
          }
          if (reason === null) {
            for (const [p, entry] of this.heldPaths) {
              if (entry.mayBeActive && inDir(p, dir)) {
                reason = entry.reason
                break
              }
            }
          }
        }
        if (reason === null) {
          if (scannedHeld > 0) reason = report.held
          else {
            for (const [p, entry] of this.heldPaths) {
              if (inDir(p, dir)) {
                reason = entry.reason
                break
              }
            }
          }
        }
      }
      this.lastHeld = { files: knownHeld, reason, trigger, mayBeActive }
      this.inProgressHeld = { files: 0, reason: null, trigger: null, mayBeActive: false }
      this.currentScanHeld.clear()
      return report
    }
    if (!canDeliver(c) || c.dryRun) {
      report.error = c.dryRun ? 'dry run: nothing is sent to BigQuery' : 'not configured: set project and dataset'
      return finish()
    }
    // Only this table's subdirectory (`dir`): rows parked for another table
    // wait for a session configured with that table.
    let entries: readonly { name: string; kind: string; size: number; mtimeMs?: number }[] = []
    const initialListedAt = this.io.now()
    try {
      entries = await this.io.listDir(dir)
    } catch (err) {
      // No such directory: no row waits in it. Any other failure leaves the
      // rows due, and the next replay lists it again.
      const message = errorText(err)
      if (!/ENOENT|no such file|not found/i.test(message)) {
        this.replayDue.add(dir)
        report.error = diagnostic(`cannot list ${dir}: ${message}`)
      } else if (this.parked.seq === parked) this.replayDue.delete(dir)
      return finish()
    }
    // Snapshot each listing entry once so companion indexing, cleanup, and
    // early-stop held seeding stay O(N) over the directory.
    const items: { name: string; kind: string; size: number; mtimeMs?: number }[] = entries.map(x => ({
      name: x.name,
      kind: x.kind,
      size: x.size,
      mtimeMs: x.mtimeMs,
    }))
    const dest = destinationDir(tableRef(c))
    const files: string[] = []
    const sizes = new Map<string, number>()
    const stamps = new Map<string, number | undefined>()
    // The records beside each file, from the listing alone: a record file
    // (`outcome-`, `outcome-b-`, `outcome2-`, `outcome2-b-`), and done marks,
    // which say the file was done only once read. `companions` indexes every
    // relevant companion per source in O(N), including zero-byte journal files
    // beside a live source (which `readJournalSlot` treats as cut off).
    const besides = new Map<string, { record: boolean; done: string[]; zeroDone: boolean }>()
    const companions = new Map<string, { name: string; kind: string; size: number; mtimeMs?: number }[]>()
    const v1SkippedStashesByParent = new Map<string, { name: string; size: number }[]>()
    const indexedV1StashSig = new Map<string, string>()
    const legacyGMarks: { markName: string; ofName: string; size: number; mtimeMs?: number }[] = []
    const listedPaths = new Set<string>()
    const listedEmpty = new Set<string>()
    const listed = new Map<string, number>()
    const there = new Set<string>()
    for (const x of items) {
      const fullPath = joinPath(dir, x.name)
      listedPaths.add(fullPath)
      if (x.kind !== 'file') continue
      listed.set(x.name, x.size)
      if (x.size === 0) {
        listedEmpty.add(fullPath)
      } else {
        there.add(fullPath)
        this.cleanedRetiredV2.delete(`replayed:v2:${dest}/${x.name}`)
        const skipOf = v1SkipStashOf(x.name)
        if (skipOf !== null) {
          indexedV1StashSig.set(x.name, `${x.size}\0${x.mtimeMs ?? ''}`)
          const list = v1SkippedStashesByParent.get(skipOf)
          if (list) list.push({ name: x.name, size: x.size })
          else v1SkippedStashesByParent.set(skipOf, [{ name: x.name, size: x.size }])
          continue
        }
      }
      const of = recordOf(x.name)
      if (of === null) continue
      if (x.size > 0 || markerOf(x.name, of) === null) {
        const list = companions.get(of)
        if (list) list.push(x)
        else companions.set(of, [x])
      }
      if (x.size === 0) {
        if (doneMarkerOf(x.name, of) !== null) {
          const beside = besides.get(of) ?? { record: false, done: [], zeroDone: false }
          beside.zeroDone = true
          besides.set(of, beside)
        }
        continue
      }
      if (x.name.startsWith('outcome-sending-')) continue
      const beside = besides.get(of) ?? { record: false, done: [], zeroDone: false }
      besides.set(of, beside)
      if (x.name.startsWith('outcome-done-')) {
        beside.done.push(x.name)
        const by = doneMarkerOf(x.name, of)
        if (by !== null && by.endsWith('g')) legacyGMarks.push({ markName: x.name, ofName: of, size: x.size, mtimeMs: x.mtimeMs })
      } else {
        beside.record = true
      }
    }
    // Whether the empty file `name` is one a replay emptied: this writer
    // emptied it, a record file or a retired done mark is beside it, or the
    // store still holds its record (the done mark of a replay that emptied
    // it could not be written, and its sending mark was let go).
    const isRetired = async (name: string): Promise<'retired' | 'unretired' | 'aborted'> => {
      const path = joinPath(dir, name)
      if (this.retiredEmpty.has(path)) return 'retired'
      const beside = besides.get(name)
      let retired = beside?.record === true
      const OP_ABORTED = Symbol('retirement lookup aborted')
      const abortedNow = (): boolean => (startedAtExit ? this.exitReplay !== null && this.exitReplay.postCutoff.passed() : this.closing)
      const boundedLookup = async <T>(start: () => Promise<T>): Promise<T | undefined | typeof OP_ABORTED> => {
        if (abortedNow()) return OP_ABORTED
        const op = Promise.resolve()
          .then(start)
          .catch(() => undefined)
        if (startedAtExit && this.exitReplay !== null) {
          return Promise.race([op, this.exitReplay.postCutoff.at.then((): typeof OP_ABORTED => OP_ABORTED)])
        }
        if (this.closing) return OP_ABORTED
        let wakeAbort = (): void => undefined
        const abortPromise = new Promise<typeof OP_ABORTED>(resolve => {
          wakeAbort = () => resolve(OP_ABORTED)
        })
        this.pendingCleanupWakeups.add(wakeAbort)
        try {
          if (this.closing) return OP_ABORTED
          return await Promise.race([op, abortPromise])
        } finally {
          this.pendingCleanupWakeups.delete(wakeAbort)
        }
      }
      for (const done of beside?.done ?? []) {
        if (retired) break
        const rawDone = await boundedLookup(() => this.io.readFile(joinPath(dir, done)))
        if (rawDone === OP_ABORTED) return 'aborted'
        const j = journalOf(rawDone ?? '') as (Partial<Journal> & { childGuard?: unknown; stagedFor?: unknown }) | 'torn' | undefined
        if (j !== undefined && j !== 'torn') {
          if (j.retired === true) {
            retired = true
          } else if (j.childGuard === true && typeof j.stagedFor === 'string' && j.stagedFor !== '' && typeof j.size === 'number' && j.size > 0) {
            const parentBeside = besides.get(baseOf(j.stagedFor))
            for (const parentDone of parentBeside?.done ?? []) {
              const rawParentDone = await boundedLookup(() => this.io.readFile(joinPath(dir, parentDone)))
              if (rawParentDone === OP_ABORTED) return 'aborted'
              const pj = journalOf(rawParentDone ?? '')
              if (
                pj !== undefined &&
                pj !== 'torn' &&
                pj.retired === true &&
                normalizeReconciled(pj.reconciled).some(r => r.name === name && r.size === j.size)
              ) {
                retired = true
                break
              }
            }
          }
        }
      }
      if (!retired) {
        const emptySource = sourceFor(dir, name, 0, c)
        const s1 = await boundedLookup(() => this.io.storeGet(emptySource.recordKey))
        if (s1 === OP_ABORTED) return 'aborted'
        if (!isClearedSlot(s1)) retired = true
        else {
          const s2 = await boundedLookup(() => this.io.storeGet(emptySource.v2RecordKey))
          if (s2 === OP_ABORTED) return 'aborted'
          retired = !isClearedSlot(s2)
        }
      }
      if (retired) this.retiredEmpty.add(path)
      return retired ? 'retired' : 'unretired'
    }
    // First sights of files no longer there go, and so do empty files known
    // to be done that are no longer there empty.
    for (const seen of this.seenSince.keys()) if (inDir(seen, dir) && !listedPaths.has(seen)) this.seenSince.delete(seen)
    for (const path of this.retiredEmpty) if (inDir(path, dir) && !listedEmpty.has(path)) this.retiredEmpty.delete(path)
    // Empty files a write still under way may fill, and files of what is
    // left whose parent's record does not have them yet: why each waits,
    // said last (below), after any reason of another file's. Recent empty
    // files are inspected AFTER live files so a slow store lookup on a
    // retired empty file never stalls live spills at exit.
    const emptyWaiting: string[] = []
    const recentEmpties: { name: string; mtimeMs: number | undefined }[] = []
    const leased: string[] = []
    const parentWaits: string[] = []
    for (const e of items) {
      const kind = kindOf(e.name)
      if (e.kind !== 'file' || kind === null || !kinds.includes(kind)) continue
      const path = joinPath(dir, e.name)
      if (e.size === 0) {
        if (kind !== 'rejected' && !this.replayHalted() && this.io.now() - this.writtenSince(path, e.mtimeMs) < WRITE_PENDING_MS) {
          recentEmpties.push({ name: e.name, mtimeMs: e.mtimeMs })
        }
        continue
      }
      stamps.set(e.name, e.mtimeMs)
      // `$.fs.read` refuses a file over 4 MiB: say so rather than pass it by.
      if (e.size > HOST_FILE_BYTES) report.oversizedFiles.push(e.name)
      else {
        files.push(e.name)
        sizes.set(e.name, e.size)
      }
    }
    files.sort()
    // Outcomes this writer holds for files since emptied (by another writer,
    // say) are let go.
    for (const path of this.rewrites.keys()) if (inDir(path, dir) && !there.has(path)) this.rewrites.delete(path)
    for (const path of this.uncertainSources.keys()) if (inDir(path, dir) && !there.has(path)) this.uncertainSources.delete(path)
    for (const path of [...this.heldPaths.keys()]) if (inDir(path, dir) && !there.has(path)) this.deleteHeldPath(path)
    for (const w of [...this.before, this]) {
      for (const path of [...w.activeSendingMarks.keys()]) if (inDir(path, dir) && !there.has(path)) w.activeSendingMarks.delete(path)
    }
    const emptiedInRun = new Set<string>()
    const inspectedSkipped = new Map<string, 'covered' | 'handled'>()
    const fileParent = new Map<string, string>()
    const parentIndex: RunParentIndex = new Map()
    const pendingLiveFiles = new Set(files)
    const deferredChildren = new Set<string>()
    const deferredForReplaces = new Set<string>()
    const deferredForV1Child = new Set<string>()
    const heldParents = new Set<string>()
    const reconstructedSiblingMetaCache = new Map<string, Map<string, { rowKeys: string[]; unreadableLines: string[] }>>()
    const isSourceLive = (n: string): boolean => (listed.get(n) ?? 0) > 0 && !emptiedInRun.has(n)
    const stagedGuardState = async (
      parentName: string,
      parentSize: number | undefined,
      targetName: string,
      targetPath: string,
      isChildGuard: boolean,
      replaces?: string,
      guardAttempts?: readonly string[],
      backup?: { forSize?: number; forFnv1a?: string; fnv1a?: string; v1Skipped?: boolean },
    ): Promise<
      | { action: 'go'; skipIndices?: readonly number[]; skipFnv1a?: string; accountedKeys?: ReadonlySet<string> }
      | { action: 'wait'; parentRetired?: boolean }
      | { action: 'hold' }
      | { action: 'drop'; expectedFnv1a?: string }
    > => {
      const checkTargetDigest = async (ref: ReconciledFile): Promise<'empty' | 'match' | 'mismatch' | 'error'> => {
        try {
          const curRaw = await this.io.readFile(targetPath)
          if (curRaw === '') return 'empty'
          if (ref.fnv1a !== '' && utf8Length(curRaw) === ref.size && fnv1a(curRaw) === ref.fnv1a) return 'match'
          return 'mismatch'
        } catch {
          return 'error'
        }
      }
      const checkBackupSelf = async (): Promise<'empty' | 'match' | 'mismatch' | 'error'> => {
        if (backup?.fnv1a === undefined || backup.fnv1a === '') return 'match'
        try {
          const curRaw = await this.io.readFile(targetPath)
          if (curRaw === '') return 'empty'
          return fnv1a(curRaw) === backup.fnv1a ? 'match' : 'mismatch'
        } catch {
          return 'error'
        }
      }
      // Standalone backup of rows that shipped `0.1.3` skips when resuming an
      // unretired earlier-digest same-size `v1` checkpoint on `parentName`:
      // hold while `parentName` is still live with the backed-up digest, drop
      // unsent once `0.1.4` retires `parentName` with an explicit matching
      // `sourceFnv1a`, and deliver once `parentName` is empty or replaced
      // without a matching `sourceFnv1a` retirement mark (e.g. preempted by
      // `0.1.3 auto`).
      if (backup?.v1Skipped === true) {
        const pLiveSize = isSourceLive(parentName) ? (listed.get(parentName) ?? 0) : 0
        if (pLiveSize > 0 && (backup.forSize === undefined || pLiveSize === backup.forSize)) {
          try {
            const pRaw = await this.io.readFile(joinPath(dir, parentName))
            if (
              pRaw !== '' &&
              (backup.forSize === undefined || utf8Length(pRaw) === backup.forSize) &&
              (backup.forFnv1a === undefined || fnv1a(pRaw) === backup.forFnv1a)
            ) {
              return { action: 'hold' }
            }
          } catch {
            return { action: 'hold' }
          }
        }
        try {
          const pSource = { ...sourceFor(dir, parentName, backup.forSize ?? -1, c), live: false }
          const entries = await this.io.listDir(dir)
          const freshPSize = entries.find(e => (e.kind === undefined || e.kind === 'file') && e.name === parentName)?.size ?? 0
          if (freshPSize > 0 && (backup.forSize === undefined || freshPSize === backup.forSize)) {
            const pRaw = await this.io.readFile(joinPath(dir, parentName))
            if (
              pRaw !== '' &&
              (backup.forSize === undefined || utf8Length(pRaw) === backup.forSize) &&
              (backup.forFnv1a === undefined || fnv1a(pRaw) === backup.forFnv1a)
            ) {
              return { action: 'hold' }
            }
          }
          const entryCompanions = groupCompanions(entries)
          const doneAll = await this.doneMarksAll(pSource, entryCompanions.get(parentName) ?? [])
          const [v1All, v2All] = await Promise.all([
            this.readJournalSlotAll(pSource.recordKey, pSource.recordFiles),
            this.readJournalSlotAll(pSource.v2RecordKey, pSource.v2RecordFiles),
          ])
          if (doneAll.torn || v1All.tornSizes.length > 0 || v2All.tornSizes.length > 0) return { action: 'hold' }
          const allRetired = [
            ...doneAll.records,
            ...[v1All.stored, ...v1All.filed, v2All.stored, ...v2All.filed].filter(
              (r): r is Partial<Journal> =>
                r !== undefined && r.retired === true && (backup.forSize === undefined || r.size === backup.forSize),
            ),
          ]
          const nonSentinels = allRetired.filter(rec => !isEmptiedSentinel(rec) && typeof rec.size === 'number' && rec.size > 0)
          const hasForFnv1a = backup.forFnv1a !== undefined && backup.forFnv1a !== ''
          const deliveredByDigest =
            Writer.matchingDoneMarks(
              nonSentinels,
              hasForFnv1a ? backup.forFnv1a : undefined,
              hasForFnv1a,
              'strict-non-legacy',
            ).length > 0
          if (deliveredByDigest) {
            const bd = await checkBackupSelf()
            if (bd === 'error') return { action: 'hold' }
            return bd === 'mismatch' ? { action: 'go' } : { action: 'drop', ...(backup.fnv1a ? { expectedFnv1a: backup.fnv1a } : {}) }
          }
          return { action: 'go' }
        } catch {
          return { action: 'hold' }
        }
      }
      let liveParentRetired = false
      let parentHeldForUnwrittenV1Child = false
      if (isSourceLive(parentName)) {
        const pSize = listed.get(parentName) ?? 0
        if (pSize <= 0) return { action: 'hold' }
        let pj: Found | Pending | 'torn' | 'conflict' | undefined
        let pLiveDigest: string | undefined
        try {
          const liveRes = await this.readLiveJournal(joinPath(dir, parentName), sourceFor(dir, parentName, pSize, c))
          pj = liveRes.found
          pLiveDigest = liveRes.liveDigest
        } catch {
          return { action: 'hold' }
        }
        const canCheckUnwrittenV1Hold =
          isChildGuard &&
          (pj === undefined ||
            (trigger === 'force' && (pj === 'torn' || pj === 'conflict' || 'pending' in pj)))
        if (pj === undefined || pj === 'torn' || pj === 'conflict' || 'pending' in pj) {
          if (canCheckUnwrittenV1Hold) {
            try {
              const pLease = (await this.io.storeGet(`lease:${destinationDir(tableRef(c))}/${parentName}`)) as
                | { by?: string; holder?: string; until?: number }
                | undefined
              const curMe = this.sessionId() ?? 'unknown'
              const foreignParentLease = Boolean(
                pLease &&
                  typeof pLease.until === 'number' &&
                  pLease.until > this.io.now() &&
                  (pLease.by !== curMe || typeof pLease.holder !== 'string' || pLease.holder === '' || pLease.holder !== this.mark),
              )
              if (!foreignParentLease) {
                let effectiveDigest = pLiveDigest
                if ((effectiveDigest === undefined || effectiveDigest === '') && pSize <= HOST_FILE_BYTES) {
                  const pRaw = await this.io.readFile(joinPath(dir, parentName))
                  if (pRaw !== '' && utf8Length(pRaw) === pSize) effectiveDigest = fnv1a(pRaw)
                }
                if (effectiveDigest !== undefined && effectiveDigest !== '') {
                  const pSource = sourceFor(dir, parentName, pSize, c)
                  const pEntries = await this.io.listDir(dir)
                  const pCompanions = groupCompanions(pEntries)
                  const [pV1Slot, pV1Done] = await Promise.all([
                    this.readJournalSlotAll(pSource.recordKey, pSource.recordFiles, pSource.live),
                    this.doneMarksAll({ ...pSource, fnv1a: undefined, strictFnv1a: undefined }, pCompanions.get(parentName) ?? []),
                  ])
                  const effV1 = effectiveUnretiredEarlierV1(pSize, effectiveDigest, pV1Slot, pV1Done.records)
                  if (effV1 !== undefined && writtenChildrenOfV1(effV1, parentName).has(targetName)) {
                    parentHeldForUnwrittenV1Child = true
                  }
                }
              }
            } catch {
              return { action: 'hold' }
            }
          }
          if (!parentHeldForUnwrittenV1Child) return { action: 'hold' }
        } else if (pj.journal.retired === true) {
          if (backup !== undefined) {
            if (
              replaces !== undefined &&
              normalizeReconciled(pj.journal.reconciled).some(
                entry =>
                  entry.name === replaces &&
                  (backup.forSize === undefined || entry.size === backup.forSize) &&
                  (backup.forFnv1a === undefined || entry.fnv1a === '' || entry.fnv1a === backup.forFnv1a),
              )
            ) {
              const bd = await checkBackupSelf()
              if (bd === 'error') return { action: 'hold' }
              return bd === 'mismatch' ? { action: 'go' } : { action: 'drop', ...(backup.fnv1a ? { expectedFnv1a: backup.fnv1a } : {}) }
            }
            liveParentRetired = true
          } else {
            const rec = normalizeReconciled(pj.journal.reconciled).find(entry => entry.name === targetName)
            if (rec !== undefined) {
              const d = await checkTargetDigest(rec)
              if (d === 'error') return { action: 'hold' }
              if (d === 'empty' || d === 'match') return { action: 'drop', ...(d === 'match' ? { expectedFnv1a: rec.fnv1a } : {}) }
              if (!isChildGuard || coversAllAttempts(pj.journal, guardAttempts)) return { action: 'go' }
            }
            if (!isChildGuard) {
              const jFiles = Array.isArray(pj.journal.files) ? pj.journal.files : []
              return jFiles.some(f => typeof f === 'string' && baseOf(f) === targetName) ? { action: 'go' } : { action: 'hold' }
            }
            // When `isChildGuard` is true and the live parent's retired record has
            // no `reconciled` digest (e.g. 0.1.3 retired `P` from stale `v1` and
            // failed to truncate `P`), fall through to consult same-size `v2`
            // (`reconciled`, `pendingReconcile` `skipIndices`/`accountedKeys`,
            // and `overlapRefs`) instead of blindly returning `'go'`.
            liveParentRetired = true
          }
        } else {
          // Parent is still live and unretired in this pass (even after deferral):
          // hold guarded files just like normal `parent: P` children so
          // `/bqaa-backfill force` cannot replay them while P or C is still live.
          return { action: 'hold' }
        }
      }
      try {
        const anySource = { ...sourceFor(dir, parentName, -1, c), live: false }
        const entries = await this.io.listDir(dir)
        const liveNow = new Map<string, number>()
        for (const e of entries) {
          if ((e.kind === undefined || e.kind === 'file') && e.size > 0) liveNow.set(e.name, e.size)
        }
        let entryCompanions = groupCompanions(entries)
        const doneAll = await this.doneMarksAll(anySource, entryCompanions.get(parentName) ?? [])
        const [v1All, v2All] = await Promise.all([
          this.readJournalSlotAll(anySource.recordKey, anySource.recordFiles),
          this.readJournalSlotAll(anySource.v2RecordKey, anySource.v2RecordFiles),
        ])
        const allRetired = [
          ...doneAll.records,
          ...[v1All.stored, ...v1All.filed, v2All.stored, ...v2All.filed].filter((r): r is Partial<Journal> => r !== undefined && r.retired === true),
        ]
        const anyTorn = doneAll.torn || v1All.tornSizes.length > 0 || v2All.tornSizes.length > 0
        const matchesParentSize = (r: Partial<Journal>): boolean => parentSize === undefined || r.size === undefined || r.size === parentSize
        // Select the highest-seq v2 checkpoint per parent size (preferring filed
        // on equal seq) before evaluating childGuard / stagedFiles / overlap.
        const latestV2BySize = new Map<number, { journal: Partial<Journal>; filed: boolean }>()
        const considerV2 = (r: Partial<Journal> | undefined, filed: boolean): void => {
          if (r === undefined) return
          const sz = typeof r.size === 'number' ? r.size : -1
          const cur = latestV2BySize.get(sz)
          if (cur === undefined || seqOf(r) > seqOf(cur.journal) || (seqOf(r) === seqOf(cur.journal) && filed && !cur.filed)) {
            latestV2BySize.set(sz, { journal: r, filed })
          }
        }
        considerV2(v2All.stored, false)
        for (const f of v2All.filed) considerV2(f, true)
        const latestV2 = [...latestV2BySize.values()].map(v => v.journal)
        // Verify that every deliverable/adopted replacement named by an unretired
        // v2 checkpoint is still safely accounted for (either live and not at
        // risk of being dropped by a conflicting 0.1.3 parent retirement, or
        // already retired with its own non-empty size > 0 completion mark)
        // before letting an unretired checkpoint's `reconciled` entry drop a
        // backup or guarded child.
        const sameSizeParentRetired = allRetired.filter(ret => matchesParentSize(ret))
        const unretiredV2ReplacementsAccounted = async (
          r: Partial<Journal>,
          reconciledChild?: string,
        ): Promise<'accounted' | 'live-unprotected' | 'missing'> => {
          const adoptedSet = new Set<string>()
          if (Array.isArray(r.adopted)) {
            for (const a of r.adopted) {
              if (typeof a === 'string' && a !== '') adoptedSet.add(baseOf(a))
            }
          }
          const reconciledEntry =
            reconciledChild !== undefined
              ? normalizeReconciled(r.reconciled).find(rec => rec.name === reconciledChild)
              : undefined
          const checkParentLeftovers = reconciledEntry?.needsLeftovers !== false
          const allowedLeftovers =
            reconciledEntry?.leftoverParts !== undefined && reconciledEntry.leftoverParts.length > 0
              ? new Set(reconciledEntry.leftoverParts)
              : null
          const deliverableSet = new Set<string>()
          if (checkParentLeftovers && Array.isArray(r.files)) {
            for (const f of r.files) {
              if (typeof f === 'string' && f !== '') {
                const bn = baseOf(f)
                if (!adoptedSet.has(bn) && (allowedLeftovers === null || allowedLeftovers.has(bn))) {
                  deliverableSet.add(bn)
                }
              }
            }
          }
          const expectedByName = new Map(normalizeStagedRefs(r.deliverableRefs).map(ref => [ref.name, ref]))
          for (const bn of adoptedSet) {
            const expectedRef = expectedByName.get(bn)
            if (
              reconciledChild !== undefined &&
              bn !== reconciledChild &&
              expectedRef?.replaces !== undefined &&
              expectedRef.replaces !== '' &&
              expectedRef.replaces !== reconciledChild
            ) {
              continue
            }
            deliverableSet.add(bn)
          }
          let sawLiveUnprotected = false
          for (const dName of deliverableSet) {
            const expected = expectedByName.get(dName)
            const hasExpected = expected !== undefined && expected.size > 0
            let liveSize = liveNow.get(dName) ?? 0
            let readObservedChange = false
            if (liveSize > 0) {
              let liveText: string | undefined
              let liveMatchesExpected = !hasExpected
              if (hasExpected) {
                if (liveSize === expected.size) {
                  try {
                    liveText = await this.io.readFile(joinPath(dir, dName))
                  } catch (err) {
                    if (isNotFoundError(err)) {
                      liveSize = 0
                      readObservedChange = true
                    } else {
                      sawLiveUnprotected = true
                      continue
                    }
                  }
                  if (liveSize > 0) {
                    if (liveText === undefined || liveText === '') {
                      liveSize = 0
                      readObservedChange = true
                    } else if (utf8Length(liveText) === expected.size && (expected.fnv1a === '' || fnv1a(liveText) === expected.fnv1a)) {
                      liveMatchesExpected = true
                    } else {
                      readObservedChange = true
                    }
                  }
                }
              }
              if (liveSize > 0 && liveMatchesExpected) {
                const protectedByParentRetired = sameSizeParentRetired.some(
                  ret => Array.isArray(ret.files) && ret.files.some(f => typeof f === 'string' && baseOf(f) === dName),
                )
                if (!protectedByParentRetired) {
                  if (liveText !== undefined) {
                    const parsedLive = parseFile(liveText)
                    const liveParent = parsedLive.parent === null ? null : baseOf(parsedLive.parent)
                    if (!parsedLive.complete || liveParent === parentName) sawLiveUnprotected = true
                  } else {
                    const dInfo = liveSize <= HOST_FILE_BYTES ? await this.readParentInfo(dir, dName, liveSize, parentIndex) : null
                    if (dInfo === null || dInfo.state !== 'ok' || !dInfo.complete || dInfo.parent === parentName) {
                      sawLiveUnprotected = true
                    }
                  }
                }
                continue
              }
            }
            // Refresh companion listing if `readFile(dName)` observed a
            // concurrent truncation or content change since `entries` was
            // captured, so a retirement mark published right before truncation
            // or repopulation is never missed.
            if (readObservedChange) {
              entryCompanions = groupCompanions(await this.io.listDir(dir))
            }
            const dDone = await this.doneMarksAll(
              { ...sourceFor(dir, dName, hasExpected ? expected.size : -1, c), live: false },
              entryCompanions.get(dName) ?? [],
            )
            if (dDone.torn) {
              sawLiveUnprotected = true
              continue
            }
            const nonSentinels = dDone.records.filter(rec => !isEmptiedSentinel(rec) && typeof rec.size === 'number' && rec.size > 0)
            // When an expected digest is recorded, require a non-sentinel retired mark
            // whose explicit `sourceFnv1a` matches so a digest-less 0.1.3 mark from a
            // same-size basename reuse cannot drop the previous generation's last backup.
            // Because shipped 0.1.3 omits `sourceFnv1a`, a genuine 0.1.3 delivery of
            // `dName` is indistinguishable on disk from a same-size reuse; preserving
            // the backup guarantees at-least-once delivery, and a genuine 0.1.3
            // delivery may be re-sent with the same deterministic `dl:` `event_id` /
            // `insertId` (best-effort `insertAll` deduplication; deduplicate on
            // `event_id` in queries).
            const hasExpectedDigest = hasExpected && expected.fnv1a !== ''
            const delivered =
              Writer.matchingDoneMarks(
                nonSentinels,
                hasExpectedDigest ? expected.fnv1a : undefined,
                hasExpectedDigest,
                'verified',
              ).length > 0
            if (!delivered) return 'missing'
          }
          return sawLiveUnprotected ? 'live-unprotected' : 'accounted'
        }
        const inspectSiblingReplacements = async (
          r: Partial<Journal>,
          origName: string,
        ): Promise<{
          deliveredKeys: Set<string>
          liveKeys: Set<string>
          inferredParentKeys: Set<string>
          hasLiveSibling: boolean
          hasLiveHoldSibling: boolean
        }> => {
          const deliveredKeys = new Set<string>()
          const liveKeys = new Set<string>()
          const inferredParentKeys = new Set<string>()
          let hasLiveSibling = false
          let hasLiveHoldSibling = false
          const siblingRefs = normalizeStagedRefs(r.deliverableRefs).filter(
            d => d.replaces === origName && d.name !== origName && d.size > 0 && d.fnv1a !== '',
          )
          const collectInferredParentKeys = async (): Promise<Set<string>> => {
            if (inferredParentKeys.size > 0) return inferredParentKeys
            if (Array.isArray(r.accountedKeys)) {
              for (const k of r.accountedKeys) if (typeof k === 'string' && k !== '') inferredParentKeys.add(k)
            }
            if (inferredParentKeys.size === 0) {
              for (const siblingRec of [...latestV2, ...allRetired]) {
                if (!matchesParentSize(siblingRec) || !coversAllAttempts(siblingRec, guardAttempts)) continue
                if (Array.isArray(siblingRec.accountedKeys)) {
                  for (const k of siblingRec.accountedKeys) if (typeof k === 'string' && k !== '') inferredParentKeys.add(k)
                }
              }
            }
            if (inferredParentKeys.size === 0) {
              const pLiveSizeNow = liveNow.get(parentName) ?? 0
              if (
                pLiveSizeNow > 0 &&
                pLiveSizeNow <= HOST_FILE_BYTES &&
                (r.size === undefined || pLiveSizeNow === r.size)
              ) {
                try {
                  const pRawNow = await this.io.readFile(joinPath(dir, parentName))
                  if (
                    pRawNow !== '' &&
                    utf8Length(pRawNow) === pLiveSizeNow &&
                    (typeof r.sourceFnv1a !== 'string' || r.sourceFnv1a === '' || fnv1a(pRawNow) === r.sourceFnv1a)
                  ) {
                    const pParsedNow = parseFile(pRawNow)
                    if (pParsedNow.complete) {
                      pParsedNow.lines.forEach((line, idx) => inferredParentKeys.add(parentRowIdentity(line, parentName, idx)))
                    }
                  }
                } catch {
                  // Best-effort live parent read for older v2 checkpoints lacking accountedKeys.
                }
              }
            }
            if (inferredParentKeys.size === 0 && Array.isArray(r.files) && r.files.length > 0) {
              const adoptedSet = new Set(
                Array.isArray(r.adopted) ? r.adopted.filter((x): x is string => typeof x === 'string' && x !== '').map(baseOf) : [],
              )
              const reconciledSet = new Set(normalizeReconciled(r.reconciled).map(rec => rec.name))
              for (const f of r.files) {
                if (typeof f !== 'string' || f === '') continue
                const fBase = baseOf(f)
                if (fBase === origName || adoptedSet.has(fBase) || reconciledSet.has(fBase)) continue
                const fSize = liveNow.get(fBase) ?? 0
                if (fSize <= 0 || fSize > HOST_FILE_BYTES) continue
                try {
                  const fRaw = await this.io.readFile(joinPath(dir, fBase))
                  if (fRaw === '' || utf8Length(fRaw) !== fSize) continue
                  const fParsed = parseFile(fRaw)
                  if (!fParsed.complete) continue
                  for (const line of fParsed.lines) {
                    const id = childRowIdentity(line)
                    if (id !== null) inferredParentKeys.add(id)
                  }
                } catch {
                  // Best-effort live parent leftover read for older v2 checkpoints.
                }
              }
            }
            return inferredParentKeys
          }
          const cacheKey = `${parentName}\0${origName}\0${r.seq ?? ''}`
          let reconstructedMeta: Map<string, { rowKeys: string[]; unreadableLines: string[] }> | null =
            reconstructedSiblingMetaCache.get(cacheKey) ?? null
          const getReconstructedMeta = async (): Promise<Map<string, { rowKeys: string[]; unreadableLines: string[] }>> => {
            const parentAccounted = await collectInferredParentKeys()
            if (reconstructedMeta !== null) return reconstructedMeta
            const parsedSources: ParsedFile[] = []
            try {
              const origLiveSize = liveNow.get(origName) ?? 0
              if (origLiveSize > 0 && origLiveSize <= HOST_FILE_BYTES) {
                const origRef =
                  normalizeReconciled(r.reconciled).find(rec => rec.name === origName) ??
                  normalizeReconciled(r.pendingReconcile, true).find(rec => rec.name === origName)
                const oRaw = await this.io.readFile(joinPath(dir, origName))
                if (
                  oRaw !== '' &&
                  utf8Length(oRaw) === origLiveSize &&
                  (origRef === undefined ||
                    origRef.size <= 0 ||
                    (origLiveSize === origRef.size && (origRef.fnv1a === '' || fnv1a(oRaw) === origRef.fnv1a)))
                ) {
                  const oParsed = parseFile(oRaw)
                  if (oParsed.complete) parsedSources.push(oParsed)
                }
              }
            } catch {
              // Best-effort reconstruction from live original child.
            }
            if (parsedSources.length === 0) {
              const rBackups = normalizeBackups(r.backupFiles).filter(
                b => b.replaces === origName && b.size > 0 && b.fnv1a !== '' && b.size <= HOST_FILE_BYTES,
              )
              if (rBackups.length > 0) {
                const bkParsedParts: ParsedFile[] = []
                let allOk = true
                for (const b of rBackups) {
                  try {
                    const bRaw = await this.io.readFile(joinPath(dir, b.name))
                    if (bRaw === '' || utf8Length(bRaw) !== b.size || fnv1a(bRaw) !== b.fnv1a) {
                      allOk = false
                      break
                    }
                    const bParsed = parseFile(bRaw)
                    if (!bParsed.complete) {
                      allOk = false
                      break
                    }
                    bkParsedParts.push(bParsed)
                  } catch {
                    allOk = false
                    break
                  }
                }
                if (allOk && bkParsedParts.length > 0) parsedSources.push(...bkParsedParts)
              }
            }
            if (parsedSources.length === 0 && backup !== undefined && replaces === origName) {
              try {
                const tRaw = await this.io.readFile(targetPath)
                if (
                  tRaw !== '' &&
                  utf8Length(tRaw) <= HOST_FILE_BYTES &&
                  (backup.fnv1a === undefined || backup.fnv1a === '' || fnv1a(tRaw) === backup.fnv1a)
                ) {
                  const tParsed = parseFile(tRaw)
                  if (tParsed.complete) parsedSources.push(tParsed)
                }
              } catch {
                // Best-effort reconstruction from target backup.
              }
            }
            reconstructedMeta = reconstructSiblingPartMeta(parsedSources, origName, parentName, parentAccounted)
            if (reconstructedMeta.size > 0) reconstructedSiblingMetaCache.set(cacheKey, reconstructedMeta)
            return reconstructedMeta
          }
          for (const sRef of siblingRefs) {
            const sLiveSize = liveNow.get(sRef.name) ?? 0
            let covered = false
            let readObservedChange = false
            if (sLiveSize > 0 && sLiveSize === sRef.size && sLiveSize <= HOST_FILE_BYTES) {
              try {
                const sRaw = await this.io.readFile(joinPath(dir, sRef.name))
                if (sRaw !== '' && utf8Length(sRaw) === sRef.size && fnv1a(sRaw) === sRef.fnv1a) {
                  covered = true
                  hasLiveSibling = true
                  const sParsed = parseFile(sRaw)
                  const sParent = sParsed.parent === null ? null : baseOf(sParsed.parent)
                  const protectedByParentRetired = sameSizeParentRetired.some(
                    ret => Array.isArray(ret.files) && ret.files.some(f => typeof f === 'string' && baseOf(f) === sRef.name),
                  )
                  const vulnerableToLegacyDrop = !protectedByParentRetired && (!sParsed.complete || sParent === parentName)
                  if (kindOf(sRef.name) !== 'rejected' || kinds.includes('rejected') || vulnerableToLegacyDrop) {
                    hasLiveHoldSibling = true
                  }
                  if (sRef.rowKeys !== undefined && sRef.rowKeys.length > 0) {
                    for (const k of sRef.rowKeys) liveKeys.add(k)
                  } else if (sParsed.complete) {
                    for (const line of sParsed.lines) {
                      const id = childRowIdentity(line)
                      if (id !== null) liveKeys.add(id)
                    }
                  }
                } else {
                  readObservedChange = true
                }
              } catch {
                // Best-effort live sibling inspection; leave rows unskipped on read error.
              }
            }
            if (!covered) {
              try {
                if (readObservedChange) {
                  entryCompanions = groupCompanions(await this.io.listDir(dir))
                }
                const sDone = await this.doneMarksAll(
                  { ...sourceFor(dir, sRef.name, sRef.size, c), live: false },
                  entryCompanions.get(sRef.name) ?? [],
                )
                if (!sDone.torn) {
                  const sMatches = Writer.matchingDoneMarks(
                    sDone.records.filter(rec => !isEmptiedSentinel(rec) && typeof rec.size === 'number' && rec.size > 0),
                    sRef.fnv1a,
                    true,
                    'verified',
                  )
                  if (sMatches.some(rec => normalizeSkippedRowKeys(rec.skippedRowKeys).length === 0)) {
                    if (sRef.rowKeys !== undefined && sRef.rowKeys.length > 0) {
                      for (const k of sRef.rowKeys) deliveredKeys.add(k)
                    } else {
                      const meta = (await getReconstructedMeta()).get(`${sRef.size}\0${sRef.fnv1a}`)
                      if (meta !== undefined) {
                        for (const k of meta.rowKeys) deliveredKeys.add(k)
                      }
                    }
                  }
                }
              } catch {
                // Best-effort delivered sibling inspection.
              }
            }
          }
          if (siblingRefs.length > 0 && (!Array.isArray(r.accountedKeys) || r.accountedKeys.length === 0)) {
            await collectInferredParentKeys()
          }
          return { deliveredKeys, liveKeys, inferredParentKeys, hasLiveSibling, hasLiveHoldSibling }
        }
        const collectSiblingReplacementKeys = async (
          r: Partial<Journal>,
          baseKeys: ReadonlySet<string>,
          origName: string,
        ): Promise<Set<string>> => {
          const merged = new Set(baseKeys)
          const sib = await inspectSiblingReplacements(r, origName)
          for (const k of sib.deliveredKeys) merged.add(k)
          for (const k of sib.liveKeys) merged.add(k)
          return merged
        }
        // Standalone pre-dispatch backup (`backup: true`, `replaces: C`): drop
        // once `P` reconciled `C` at `backup.forSize` (or `C` completed its own
        // delivery), hold while `C` is still live so `C` runs first, and deliver
        // (with `accountedKeys` from matching-attempt v2 when available) only if
        // `C` was emptied unsent (e.g. dropped by `0.1.3` `parentFate`).
        if (backup !== undefined) {
          if (replaces !== undefined) {
            let reconciledCoversBackup = allRetired.some(
              r =>
                matchesParentSize(r) &&
                normalizeReconciled(r.reconciled).some(
                  rec =>
                    rec.name === replaces &&
                    (backup.forSize === undefined || rec.size === backup.forSize) &&
                    (backup.forFnv1a === undefined || rec.fnv1a === '' || rec.fnv1a === backup.forFnv1a),
                ),
            )
            let holdForVulnerableReplacement = false
            if (!reconciledCoversBackup) {
              for (const r of latestV2) {
                if (
                  !matchesParentSize(r) ||
                  !coversAllAttempts(r, guardAttempts) ||
                  !writtenOf(r).every(Boolean) ||
                  !normalizeReconciled(r.reconciled).some(
                    rec =>
                      rec.name === replaces &&
                      (backup.forSize === undefined || rec.size === backup.forSize) &&
                      (backup.forFnv1a === undefined || rec.fnv1a === '' || rec.fnv1a === backup.forFnv1a),
                  )
                ) {
                  continue
                }
                const repStatus = await unretiredV2ReplacementsAccounted(r, replaces)
                if (repStatus === 'accounted') {
                  reconciledCoversBackup = true
                  break
                }
                if (repStatus === 'live-unprotected') holdForVulnerableReplacement = true
              }
            }
            if (reconciledCoversBackup) {
              const bd = await checkBackupSelf()
              if (bd === 'error') return { action: 'hold' }
              return bd === 'mismatch' ? { action: 'go' } : { action: 'drop', ...(backup.fnv1a ? { expectedFnv1a: backup.fnv1a } : {}) }
            }
            if (holdForVulnerableReplacement) return { action: 'hold' }
            if (liveNow.has(replaces)) return { action: 'hold' }
            const childDoneAll = await this.doneMarksAll(
              { ...sourceFor(dir, replaces, backup.forSize ?? -1, c), live: false },
              entryCompanions.get(replaces) ?? [],
            )
            if (childDoneAll.torn) return { action: 'hold' }
            const matchingChildMarks = Writer.matchingDoneMarks(
              childDoneAll.records.filter(rec => !isEmptiedSentinel(rec)),
              backup.forFnv1a,
              true,
              'verified',
            )
            if (matchingChildMarks.length > 0) {
              let childFullyCovered = matchingChildMarks.some(rec => normalizeSkippedRowKeys(rec.skippedRowKeys).length === 0)
              let childPendingOnLiveSibling = false
              if (!childFullyCovered) {
                const deliveredKeys = new Set<string>()
                const liveKeys = new Set<string>()
                let hasLiveSibling = false
                let hasLiveHoldSibling = false
                for (const r of latestV2) {
                  if (!matchesParentSize(r) || !coversAllAttempts(r, guardAttempts)) continue
                  if (writtenOf(r).every(Boolean) && Array.isArray(r.accountedKeys)) {
                    for (const k of r.accountedKeys) if (typeof k === 'string' && k !== '') deliveredKeys.add(k)
                  }
                  const sib = await inspectSiblingReplacements(r, replaces)
                  for (const k of sib.deliveredKeys) deliveredKeys.add(k)
                  for (const k of sib.liveKeys) liveKeys.add(k)
                  if (sib.hasLiveSibling) hasLiveSibling = true
                  if (sib.hasLiveHoldSibling) hasLiveHoldSibling = true
                }
                for (const r of allRetired) {
                  if (!matchesParentSize(r) || !coversAllAttempts(r, guardAttempts)) continue
                  if (Array.isArray(r.accountedKeys)) {
                    for (const k of r.accountedKeys) if (typeof k === 'string' && k !== '') deliveredKeys.add(k)
                  }
                  const sib = await inspectSiblingReplacements(r, replaces)
                  for (const k of sib.deliveredKeys) deliveredKeys.add(k)
                  for (const k of sib.liveKeys) liveKeys.add(k)
                  if (sib.hasLiveSibling) hasLiveSibling = true
                  if (sib.hasLiveHoldSibling) hasLiveHoldSibling = true
                }
                childFullyCovered = matchingChildMarks.some(rec =>
                  normalizeSkippedRowKeys(rec.skippedRowKeys).every(k => deliveredKeys.has(k)),
                )
                if (!childFullyCovered) {
                  const allSkippedCovered = matchingChildMarks.some(rec =>
                    normalizeSkippedRowKeys(rec.skippedRowKeys).every(k => deliveredKeys.has(k) || liveKeys.has(k)),
                  )
                  if (allSkippedCovered && hasLiveHoldSibling) {
                    childPendingOnLiveSibling = true
                  } else if (allSkippedCovered && hasLiveSibling) {
                    // Only parked non-replayable (`rejected-*`) sibling(s) remain live
                    // outside this pass's `kinds`: release the backup cleanly on `auto`
                    // instead of stranding it across later auto passes or resending
                    // non-skipped rows `replaces` already wrote to its own leftovers.
                    childFullyCovered = true
                  }
                }
              }
              if (childFullyCovered) {
                const bd = await checkBackupSelf()
                if (bd === 'error') return { action: 'hold' }
                return bd === 'mismatch' ? { action: 'go' } : { action: 'drop', ...(backup.fnv1a ? { expectedFnv1a: backup.fnv1a } : {}) }
              }
              if (childPendingOnLiveSibling) return { action: 'hold' }
            }
            // If `replaces` already completed an exact-digest partial replay
            // (recording `skippedRowKeys` for rows it left to a sibling that is
            // now neither live nor durably delivered), collect the rows
            // `replaces` itself landed so backup rescue only sends the missing
            // skipped rows instead of resending already-delivered rows.
            const childLandedKeys = new Set<string>()
            if (matchingChildMarks.length > 0) {
              const marksNeedingBackupScan: Partial<Journal>[] = []
              for (const rec of matchingChildMarks) {
                const explicitLanded = normalizeSkippedRowKeys(rec.landedRowKeys)
                if (explicitLanded.length > 0) {
                  for (const k of explicitLanded) childLandedKeys.add(k)
                } else {
                  marksNeedingBackupScan.push(rec)
                }
              }
              if (marksNeedingBackupScan.length > 0) {
                const parseTrailingIndex = (s: string, prefix: string): number | undefined => {
                  if (!s.startsWith(prefix)) return undefined
                  const tail = s.slice(prefix.length)
                  if (!/^\d+$/.test(tail)) return undefined
                  const n = Number(tail)
                  return Number.isSafeInteger(n) ? n : undefined
                }
                try {
                  const bkRaw = await this.io.readFile(targetPath)
                  const bkMatches = bkRaw !== '' && (backup.fnv1a === undefined || backup.fnv1a === '' || fnv1a(bkRaw) === backup.fnv1a)
                  if (bkMatches) {
                    const bkParsed = parseFile(bkRaw)
                    if (bkParsed.complete) {
                      for (const rec of marksNeedingBackupScan) {
                        if (typeof rec.fates !== 'string' || rec.fates.length === 0) continue
                        const allLanded = !/[^L]/.test(rec.fates)
                        const sameLineCount = bkParsed.lines.length === rec.fates.length
                        const skippedSet = new Set(normalizeSkippedRowKeys(rec.skippedRowKeys))
                        bkParsed.lines.forEach((line, i) => {
                          const rowId = childRowIdentity(line)
                          const origIdx = sameLineCount
                            ? i
                            : (typeof line.key === 'string' ? parseTrailingIndex(line.key, `${replaces}#`) : undefined) ??
                              (typeof line.row.event_id === 'string'
                                ? parseTrailingIndex(line.row.event_id, `${FALLBACK_EVENT_ID_PREFIX}${replaces}#`)
                                : undefined)
                          const id = rowId ?? (origIdx !== undefined ? parentRowIdentity(line, replaces, origIdx) : null)
                          const landedByFate =
                            allLanded || (origIdx !== undefined && origIdx >= 0 && origIdx < rec.fates!.length && rec.fates![origIdx] === 'L')
                          if (id !== null && !skippedSet.has(id) && landedByFate) {
                            childLandedKeys.add(id)
                            if (rowId === null && sameLineCount) {
                              childLandedKeys.add(parentRowIdentity(line, targetName, i))
                            }
                          }
                        })
                      }
                    }
                  }
                } catch {
                  // Best-effort read of backup to avoid resending rows already landed by `replaces`.
                }
              }
            }
            const finishBackupGo = async (r: Partial<Journal>, base: ReadonlySet<string>): Promise<{ action: 'hold' } | { action: 'go'; accountedKeys?: ReadonlySet<string> }> => {
              const sib = await inspectSiblingReplacements(r, replaces)
              if (sib.hasLiveHoldSibling) return { action: 'hold' }
              const merged = new Set<string>(base)
              if (merged.size === 0 && writtenOf(r).every(Boolean)) {
                for (const k of sib.inferredParentKeys) merged.add(k)
              }
              for (const k of sib.deliveredKeys) merged.add(k)
              for (const k of sib.liveKeys) merged.add(k)
              for (const k of childLandedKeys) merged.add(k)
              return merged.size > 0 ? { action: 'go', accountedKeys: merged } : { action: 'go' }
            }
            for (const r of latestV2) {
              if (!matchesParentSize(r) || !coversAllAttempts(r, guardAttempts)) continue
              const allV2LeftoversWritten = writtenOf(r).every(Boolean)
              const pend = normalizeReconciled(r.pendingReconcile, true).find(entry => entry.name === replaces)
              if (pend !== undefined) {
                const base =
                  allV2LeftoversWritten && Array.isArray(r.accountedKeys) && r.accountedKeys.length > 0
                    ? new Set(r.accountedKeys.filter((k): k is string => typeof k === 'string'))
                    : new Set<string>()
                return await finishBackupGo(r, base)
              }
              const recMatch = normalizeReconciled(r.reconciled).find(
                rec =>
                  rec.name === replaces &&
                  (backup.forSize === undefined || rec.size === backup.forSize) &&
                  (backup.forFnv1a === undefined || rec.fnv1a === '' || rec.fnv1a === backup.forFnv1a),
              )
              if (recMatch !== undefined) {
                const base =
                  allV2LeftoversWritten && Array.isArray(r.accountedKeys) && r.accountedKeys.length > 0
                    ? new Set(r.accountedKeys.filter((k): k is string => typeof k === 'string'))
                    : new Set<string>()
                return await finishBackupGo(r, base)
              }
              const jFiles = Array.isArray(r.files) ? r.files : []
              const jAdopted = Array.isArray(r.adopted) ? r.adopted : []
              if (
                jFiles.some(f => typeof f === 'string' && baseOf(f) === replaces) ||
                jAdopted.some(f => typeof f === 'string' && baseOf(f) === replaces)
              ) {
                const base =
                  allV2LeftoversWritten && Array.isArray(r.accountedKeys) && r.accountedKeys.length > 0
                    ? new Set(r.accountedKeys.filter((k): k is string => typeof k === 'string'))
                    : new Set<string>()
                return await finishBackupGo(r, base)
              }
            }
            const matchedRetiredForBackup = allRetired.filter(
              r =>
                matchesParentSize(r) &&
                coversAllAttempts(r, guardAttempts) &&
                Array.isArray(r.files) &&
                r.files.some(f => typeof f === 'string' && baseOf(f) === replaces),
            )
            if (matchedRetiredForBackup.length > 0) {
              const withAccountedKeys = matchedRetiredForBackup.find(
                r => Array.isArray(r.accountedKeys) && r.accountedKeys.length > 0,
              )
              const merged = new Set<string>(
                withAccountedKeys !== undefined
                  ? withAccountedKeys.accountedKeys!.filter((k): k is string => typeof k === 'string')
                  : [],
              )
              for (const k of childLandedKeys) merged.add(k)
              for (const r of matchedRetiredForBackup) {
                if (Array.isArray(r.deliverableRefs) && r.deliverableRefs.length > 0) {
                  const sib = await inspectSiblingReplacements(r, replaces)
                  if (sib.hasLiveHoldSibling) return { action: 'hold' }
                  for (const k of sib.deliveredKeys) merged.add(k)
                  for (const k of sib.liveKeys) merged.add(k)
                }
              }
              return merged.size > 0 ? { action: 'go', accountedKeys: merged } : { action: 'go' }
            }
            // If `P` already retired & emptied without naming or reconciling
            // `replaces`, `replaces` is empty with zero non-sentinel retired
            // marks of any size and clean v1/v2 store/record files, and this
            // backup is linked to `replaces` (`parent: replaces`, staged for a
            // clean legacy ID-less child), `0.1.3 force` dropped `replaces`
            // unsent and deferred this backup in Pass 1: deliver it
            // automatically so rows are never stranded in `'wait'`.
            if (
              !anyTorn &&
              !isSourceLive(parentName) &&
              allRetired.some(
                r =>
                  matchesParentSize(r) &&
                  !(Array.isArray(r.files) && r.files.some(f => typeof f === 'string' && baseOf(f) === replaces)) &&
                  !normalizeReconciled(r.reconciled).some(rec => rec.name === replaces),
              )
            ) {
              const targetSize = liveNow.get(targetName) ?? listed.get(targetName) ?? 0
              const targetInfo = targetSize > 0 && targetSize <= HOST_FILE_BYTES ? await this.readParentInfo(dir, targetName, targetSize, parentIndex) : null
              if (targetInfo !== null && targetInfo.state === 'ok' && targetInfo.complete && targetInfo.parent === replaces) {
                const childAnySource = { ...sourceFor(dir, replaces, -1, c), live: false }
                const childDoneAny = await this.doneMarksAll(childAnySource, entryCompanions.get(replaces) ?? [])
                const nonSentinelChildDone = childDoneAny.records.filter(rec => !isEmptiedSentinel(rec))
                if (!childDoneAny.torn && nonSentinelChildDone.length === 0) {
                  const rawV1 = await this.io.storeGet(childAnySource.recordKey)
                  const rawV2 = await this.io.storeGet(childAnySource.v2RecordKey)
                  if ((rawV1 === undefined || rawV1 === null) && isClearedSlot(rawV2)) {
                    let hasChildRecordFile = false
                    for (const rf of [...childAnySource.recordFiles, ...childAnySource.v2RecordFiles]) {
                      if (this.io.exists !== undefined && !(await this.io.exists(rf))) continue
                      try {
                        if ((await this.io.readFile(rf)) !== '') {
                          hasChildRecordFile = true
                          break
                        }
                      } catch (err) {
                        if (!isNotFoundError(err)) {
                          hasChildRecordFile = true
                          break
                        }
                      }
                    }
                    if (!hasChildRecordFile) {
                      const matchingV2 = latestV2.filter(r => matchesParentSize(r) && coversAllAttempts(r, guardAttempts))
                      const matchingV2Keys = matchingV2.find(
                        r => writtenOf(r).every(Boolean) && Array.isArray(r.accountedKeys) && r.accountedKeys.length > 0,
                      )
                      let merged = new Set(
                        matchingV2Keys !== undefined
                          ? matchingV2Keys.accountedKeys!.filter((k): k is string => typeof k === 'string')
                          : [],
                      )
                      for (const r of matchingV2) {
                        if (Array.isArray(r.deliverableRefs) && r.deliverableRefs.length > 0) {
                          merged = await collectSiblingReplacementKeys(r, merged, replaces)
                        }
                      }
                      return merged.size > 0 ? { action: 'go', accountedKeys: merged } : { action: 'go' }
                    }
                  }
                }
              }
            }
          }
          return { action: 'wait', parentRetired: true }
        }
        // Step 1: Check explicit reconciled digests on retired records FIRST so
        // an unchanged reconciled child (listed in `files` for 0.1.3 safety) is
        // dropped while a repopulated child is delivered. Scan all retired
        // records for a match before returning `'go'` on an earlier mismatch.
        let sawCoveredReconciledMismatch = false
        for (const r of allRetired) {
          if (!matchesParentSize(r)) continue
          const rec = normalizeReconciled(r.reconciled).find(entry => entry.name === targetName)
          if (rec !== undefined) {
            const d = await checkTargetDigest(rec)
            if (d === 'error') return { action: 'hold' }
            if (d === 'empty' || d === 'match') return { action: 'drop', ...(d === 'match' ? { expectedFnv1a: rec.fnv1a } : {}) }
            if (!isChildGuard || coversAllAttempts(r, guardAttempts)) sawCoveredReconciledMismatch = true
          }
        }
        if (sawCoveredReconciledMismatch) return { action: 'go' }
        // Step 2: For a child guarded by `childGuard: true` (placed before forced
        // parent replay), consult same-size v2 matching ALL standing guard
        // attempts BEFORE checking `allRetired.files` so neither a pre-force v2
        // checkpoint nor a stale 0.1.3 retirement can bypass v2 reconciliation,
        // `skipIndices`, or `accountedKeys`, or duplicate rows on automatic replay.
        if (isChildGuard) {
          for (const r of latestV2) {
            if (!matchesParentSize(r) || !coversAllAttempts(r, guardAttempts)) continue
            const allV2LeftoversWritten = writtenOf(r).every(Boolean)
            const rec = normalizeReconciled(r.reconciled).find(entry => entry.name === targetName)
            if (rec !== undefined) {
              const d = await checkTargetDigest(rec)
              if (d === 'error') return { action: 'hold' }
              if (d === 'empty') return { action: 'drop' }
              if (d === 'match' && allV2LeftoversWritten) {
                const repStatus = await unretiredV2ReplacementsAccounted(r, targetName)
                if (repStatus === 'accounted') return { action: 'drop', expectedFnv1a: rec.fnv1a }
                if (repStatus === 'live-unprotected') return { action: 'hold' }
                const base =
                  Array.isArray(r.accountedKeys) && r.accountedKeys.length > 0
                    ? new Set(r.accountedKeys.filter((k): k is string => typeof k === 'string'))
                    : new Set<string>()
                const merged = await collectSiblingReplacementKeys(r, base, targetName)
                return merged.size > 0 ? { action: 'go', accountedKeys: merged } : { action: 'go' }
              }
              return { action: 'go' }
            }
            const pend = normalizeReconciled(r.pendingReconcile, true).find(entry => entry.name === targetName)
            if (pend !== undefined) {
              if (pend.fnv1a !== '') {
                const d = await checkTargetDigest(pend)
                if (d === 'error') return { action: 'hold' }
                if (d === 'empty') return { action: 'drop' }
                if (d === 'mismatch') return { action: 'go' }
              }
              const siblingOnly = await collectSiblingReplacementKeys(r, new Set<string>(), targetName)
              if (allV2LeftoversWritten) {
                if (pend.fnv1a !== '' && Array.isArray(pend.skipIndices) && pend.skipIndices.length > 0) {
                  return {
                    action: 'go',
                    skipIndices: pend.skipIndices,
                    skipFnv1a: pend.fnv1a,
                    ...(siblingOnly.size > 0 ? { accountedKeys: siblingOnly } : {}),
                  }
                }
                const base =
                  Array.isArray(r.accountedKeys) && r.accountedKeys.length > 0
                    ? new Set(r.accountedKeys.filter((k): k is string => typeof k === 'string'))
                    : new Set<string>()
                const merged = new Set([...base, ...siblingOnly])
                return merged.size > 0 ? { action: 'go', accountedKeys: merged } : { action: 'go' }
              }
              return siblingOnly.size > 0 ? { action: 'go', accountedKeys: siblingOnly } : { action: 'go' }
            }
          }
        }
        // Step 3: Check retired records naming `targetName` FIRST (after
        // reconciled/childGuard checks above) so a stale lower-seq v2 store entry
        // from a quota fallback cannot block a promoted deliverable named in a
        // retired mark. For attempt-bound `childGuard` marks, require the retired
        // record to cover all standing guard attempts so a stale 0.1.3 retirement
        // cannot bypass an interrupted forced replay on `auto`.
        const matchedRetiredForTarget = allRetired.filter(
          r =>
            matchesParentSize(r) &&
            (!isChildGuard || coversAllAttempts(r, guardAttempts)) &&
            Array.isArray(r.files) &&
            r.files.some(f => typeof f === 'string' && baseOf(f) === targetName),
        )
        if (matchedRetiredForTarget.length > 0) {
          if (isChildGuard) {
            let merged = new Set<string>()
            for (const r of matchedRetiredForTarget) {
              if (Array.isArray(r.accountedKeys)) {
                for (const k of r.accountedKeys) if (typeof k === 'string' && k !== '') merged.add(k)
              }
              if (Array.isArray(r.deliverableRefs) && r.deliverableRefs.length > 0) {
                merged = await collectSiblingReplacementKeys(r, merged, targetName)
              }
            }
            if (merged.size > 0) return { action: 'go', accountedKeys: merged }
          }
          return { action: 'go' }
        }
        const stagedRecord = latestV2.find(r => matchesParentSize(r) && normalizeStaged(r.stagedFiles).includes(targetName))
        if (stagedRecord !== undefined) {
          // If the emptied parent was already retired at this size by an outcome
          // covering EVERY pending child (either named in `files`, e.g. 0.1.3
          // preserved/replayed them, recorded in `reconciled`, e.g. 0.1.4
          // completed reconciliation without this aborted stage, or the pending
          // child itself already retired at its recorded byte size and was
          // emptied), drop this aborted stage cleanly.
          const pendingRefs = normalizeReconciled(stagedRecord.pendingReconcile, true)
          const sameSizeRetired = allRetired.filter(ret => stagedRecord.size === undefined || ret.size === stagedRecord.size)
          if (!anyTorn && sameSizeRetired.length > 0) {
            let allPendingCovered = true
            for (const ref of pendingRefs) {
              const coveredByParent = sameSizeRetired.some(
                ret =>
                  (Array.isArray(ret.files) && ret.files.some(f => typeof f === 'string' && baseOf(f) === ref.name)) ||
                  normalizeReconciled(ret.reconciled).some(rec => rec.name === ref.name),
              )
              if (coveredByParent) continue
              if (!liveNow.has(ref.name) && ref.size > 0) {
                const childDone = await this.hasMatchingDoneMark(
                  { ...sourceFor(dir, ref.name, ref.size, c), live: false },
                  entries,
                  ref.fnv1a !== '' ? ref.fnv1a : undefined,
                  false,
                  'verified',
                )
                if (!childDone.torn && childDone.matched) continue
              }
              allPendingCovered = false
              break
            }
            if (allPendingCovered) {
              const stagedEntry = normalizeStagedRefs(stagedRecord.stagedFiles).find(s => s.name === targetName)
              return { action: 'drop', ...(stagedEntry?.fnv1a ? { expectedFnv1a: stagedEntry.fnv1a } : {}) }
            }
          }
          if (pendingRefs.some(ref => liveNow.has(ref.name))) return { action: 'hold' }
          return { action: 'hold' }
        }
        for (const r of latestV2) {
          if (!matchesParentSize(r)) continue
          if (isChildGuard && !coversAllAttempts(r, guardAttempts)) continue
          const jFiles = Array.isArray(r.files) ? r.files : []
          const idx = jFiles.findIndex(f => typeof f === 'string' && baseOf(f) === targetName)
          if (idx === -1) continue
          const allOverlapRefs = [
            ...normalizeReconciled(r.reconciled),
            ...normalizeReconciled(r.pendingReconcile, true),
          ]
          // When `replaces` identifies the exact child that this synthesized
          // standalone replacement replaced, scope live-hold and dedup-drop to
          // that child alone; never hold or drop an unmodified adopted child
          // (`isChildGuard` or `replaces === undefined`) just because a sibling
          // reconciled child completed its own replay.
          const scopedOverlapRefs = replaces !== undefined ? allOverlapRefs.filter(ref => ref.name === replaces) : allOverlapRefs
          if (!isChildGuard && scopedOverlapRefs.some(ref => liveNow.has(ref.name))) return { action: 'hold' }
          const adoptedNames = Array.isArray(r.adopted)
            ? r.adopted.filter((x): x is string => typeof x === 'string' && x !== '').map(baseOf)
            : []
          // A standalone parent leftover (`!isChildGuard && !adoptedNames.includes(targetName)`)
          // that was not named in any same-size retired record (Step 3 already
          // returned `'go'` if any same-size retired record named it) is
          // superseded once a same-size retired outcome exists that already
          // emitted its own fresh leftover files (not overlapping `reconciled`,
          // `pendingReconcile`, or `adopted`) covering every non-'L' row fate in
          // `r.fates` (e.g. 0.1.3 finished an unwritten stale v1 journal and
          // retired P). Do NOT drop when `ret.files` names a reconciled/pending
          // child `C` that 0.1.4 drops or skips in reliance on `L_p`, or when a
          // stale `files: []` / `fates: 'LL'` retirement contradicts `r.fates`.
          const allV2LeftoversWritten = writtenOf(r).every(Boolean)
          const nonFreshRetNames = new Set([...(allV2LeftoversWritten ? allOverlapRefs.map(ref => ref.name) : []), ...adoptedNames])
          const retiredCoversLeftover = (ret: Partial<Journal>): boolean => {
            if (r.size !== undefined && ret.size !== r.size) return false
            if (!Array.isArray(ret.files) || ret.files.length === 0) return false
            if (ret.files.some(f => typeof f !== 'string' || f === '' || nonFreshRetNames.has(baseOf(f)))) return false
            if (typeof r.fates !== 'string' || typeof ret.fates !== 'string' || r.fates === '' || ret.fates.length !== r.fates.length) {
              return false
            }
            let hasNonLanded = false
            for (let i = 0; i < r.fates.length; i += 1) {
              if (r.fates[i] !== 'L') {
                hasNonLanded = true
                if (ret.fates[i] !== r.fates[i]) return false
              }
            }
            return hasNonLanded
          }
          if (
            !isChildGuard &&
            !adoptedNames.includes(targetName) &&
            !anyTorn &&
            allRetired.some(retiredCoversLeftover)
          ) {
            return { action: 'drop' }
          }
          if (!isChildGuard && replaces !== undefined && adoptedNames.includes(targetName) && scopedOverlapRefs.length > 0 && !anyTorn) {
            const sameSizeRetired = allRetired.filter(ret => r.size === undefined || ret.size === r.size)
            if (
              sameSizeRetired.length > 0 &&
              scopedOverlapRefs.every(ref =>
                sameSizeRetired.some(ret => Array.isArray(ret.files) && ret.files.some(f => typeof f === 'string' && baseOf(f) === ref.name)),
              )
            ) {
              const targetDeliverable = normalizeStagedRefs(r.deliverableRefs).find(d => d.name === targetName)
              let allChildrenReplayed = true
              for (const ref of scopedOverlapRefs) {
                if (ref.size <= 0) {
                  allChildrenReplayed = false
                  break
                }
                const childDoneAll = await this.doneMarksAll(
                  { ...sourceFor(dir, ref.name, ref.size, c), live: false },
                  entryCompanions.get(ref.name) ?? [],
                )
                if (childDoneAll.torn) {
                  allChildrenReplayed = false
                  break
                }
                const nonSentinelChildMarks = childDoneAll.records.filter(rec => !isEmptiedSentinel(rec))
                const expectedDigest = ref.fnv1a !== '' ? ref.fnv1a : undefined
                const matchingChildMarks = Writer.matchingDoneMarks(nonSentinelChildMarks, expectedDigest, false, 'verified')
                const coversTarget = matchingChildMarks.some(rec => {
                  const skipped = normalizeSkippedRowKeys(rec.skippedRowKeys)
                  if (skipped.length === 0) return true
                  if (targetDeliverable?.rowKeys !== undefined && targetDeliverable.rowKeys.length > 0) {
                    return !targetDeliverable.rowKeys.some(k => skipped.includes(k))
                  }
                  return false
                })
                if (!coversTarget) {
                  allChildrenReplayed = false
                  break
                }
              }
              if (allChildrenReplayed) return { action: 'drop' }
            }
          }
          return { action: 'go' }
        }
        // If 0.1.4 already retired P at this size with reconciled digests and
        // cleaned up all unretired v2 checkpoints without naming standalone
        // `targetName`, `targetName` is a superseded aborted stage. Never drop
        // a `childGuard` original child here or if any slot is torn or any
        // matching-size unretired v2 checkpoint still exists.
        if (
          !isChildGuard &&
          !anyTorn &&
          !latestV2.some(r => matchesParentSize(r) && r.retired !== true) &&
          allRetired.some(ret => matchesParentSize(ret) && normalizeReconciled(ret.reconciled).length > 0)
        ) {
          return { action: 'drop' }
        }
        if (parentHeldForUnwrittenV1Child && (!anyTorn || trigger === 'force')) return { action: 'go' }
        return liveParentRetired || !isSourceLive(parentName) ? { action: 'wait', parentRetired: true } : { action: 'hold' }
      } catch {
        return { action: 'hold' }
      }
    }
    const me = this.sessionId() ?? 'unknown'
    // Per-run O(N) guard-read index of skipped-row stashes (`v1skip-*`) and
    // legacy `g`-marked `v1SkippedBackup` guards: negative lookups revalidate
    // via a directory listing under the held parent lease while skipping file
    // reads for unchanged already-indexed guards so N digest-less resumes stay
    // O(N) in file reads rather than O(N^2).
    const parsedV1StashCache = new Map<string, V1SkippedStash | 'torn' | null>()
    const registerV1SkippedStash = (parentName: string, stashName: string, stashSize: number, parsed?: V1SkippedStash): void => {
      const list = v1SkippedStashesByParent.get(parentName)
      if (list) {
        if (!list.some(s => s.name === stashName)) list.push({ name: stashName, size: stashSize })
      } else {
        v1SkippedStashesByParent.set(parentName, [{ name: stashName, size: stashSize }])
      }
      if (parsed !== undefined) parsedV1StashCache.set(stashName, parsed)
      else parsedV1StashCache.delete(stashName)
    }
    const evictV1SkippedStash = (parentName: string, stashName: string): void => {
      const cur = v1SkippedStashesByParent.get(parentName)
      if (cur) {
        const next = cur.filter(s => s.name !== stashName)
        if (next.length > 0) v1SkippedStashesByParent.set(parentName, next)
        else v1SkippedStashesByParent.delete(parentName)
      }
      parsedV1StashCache.set(stashName, null)
      indexedV1StashSig.delete(stashName)
    }
    const readV1SkipStashCached = async (stashName: string, expectedParent?: string): Promise<V1SkippedStash | 'torn' | null> => {
      const cached = parsedV1StashCache.get(stashName)
      if (cached !== undefined) {
        if (cached !== null && cached !== 'torn' && expectedParent !== undefined && cached.parent !== expectedParent) {
          return 'torn'
        }
        return cached
      }
      try {
        const raw = await this.io.readFile(joinPath(dir, stashName))
        if (raw === '') {
          parsedV1StashCache.set(stashName, null)
          return null
        }
        const parsed = parseV1SkipStash(raw) ?? null
        parsedV1StashCache.set(stashName, parsed)
        if (parsed !== null && parsed !== 'torn' && expectedParent !== undefined && parsed.parent !== expectedParent) {
          return 'torn'
        }
        return parsed
      } catch (err) {
        if (isNotFoundError(err)) {
          parsedV1StashCache.set(stashName, null)
          return null
        }
        return 'torn'
      }
    }
    let legacyV1SkippedLoaded = false
    let legacyV1SkippedTorn = false
    const legacyV1SkippedByParent = new Map<string, { size: number; fnv1a: string }[]>()
    const indexedLegacyGMarkSig = new Map<string, string>()
    const indexLegacyGMark = async (
      markName: string,
      ofName: string,
      markSize: number,
      markMtime: number | undefined,
      liveSize: number,
    ): Promise<void> => {
      if (liveSize <= 0) return
      const sig = `${markSize}\0${markMtime ?? ''}\0${liveSize}`
      if (indexedLegacyGMarkSig.get(markName) === sig) return
      try {
        const rawMark = await this.io.readFile(joinPath(dir, markName))
        if (!markStands(rawMark, liveSize)) {
          indexedLegacyGMarkSig.set(markName, sig)
          return
        }
        const parsedMark = journalOf(rawMark) as
          | {
              backup?: unknown
              v1SkippedBackup?: unknown
              stagedFor?: unknown
              stagedForSize?: unknown
              backupForSize?: unknown
              backupForFnv1a?: unknown
            }
          | 'torn'
          | undefined
        if (parsedMark === 'torn') {
          legacyV1SkippedTorn = true
          return
        }
        indexedLegacyGMarkSig.set(markName, sig)
        if (
          parsedMark !== undefined &&
          parsedMark.backup === true &&
          parsedMark.v1SkippedBackup === true &&
          typeof parsedMark.stagedFor === 'string' &&
          parsedMark.stagedFor !== '' &&
          typeof parsedMark.stagedForSize === 'number' &&
          parsedMark.backupForSize === parsedMark.stagedForSize &&
          typeof parsedMark.backupForFnv1a === 'string' &&
          parsedMark.backupForFnv1a !== ''
        ) {
          const pName = baseOf(parsedMark.stagedFor)
          const list = legacyV1SkippedByParent.get(pName)
          const entry = { size: parsedMark.stagedForSize, fnv1a: parsedMark.backupForFnv1a }
          if (list) {
            if (!list.some(e => e.size === entry.size && e.fnv1a === entry.fnv1a)) list.push(entry)
          } else {
            legacyV1SkippedByParent.set(pName, [entry])
          }
        }
      } catch (err) {
        if (isNotFoundError(err)) {
          indexedLegacyGMarkSig.delete(markName)
          return
        }
        legacyV1SkippedTorn = true
      }
    }
    const ensureLegacyV1SkippedIndex = async (): Promise<void> => {
      if (legacyV1SkippedLoaded) return
      legacyV1SkippedLoaded = true
      for (const { markName, ofName, size, mtimeMs } of legacyGMarks) {
        await indexLegacyGMark(markName, ofName, size, mtimeMs, listed.get(ofName) ?? 0)
        if (legacyV1SkippedTorn) return
      }
    }
    const v1SkippedRunIndex: V1SkippedRunIndex = {
      getStashesForParent: async (parentName: string, parentSize: number, parentDigest: string) => {
        if (parentSize <= 0) return { hasBackup: false, v1WrittenParts: [] }
        let hasBackup = false
        let hasV1SkipMatch = false
        let v1Fates: string | undefined
        let v1Files: string[] | undefined
        const writtenByIdx = new Map<number, V1WrittenPartRef>()
        const recordMatchedStash = (stash: V1SkippedStash): void => {
          hasBackup = true
          hasV1SkipMatch = true
          if (v1Fates === undefined && stash.v1Fates !== undefined) v1Fates = stash.v1Fates
          if (v1Files === undefined && stash.v1Files !== undefined) v1Files = stash.v1Files
          for (const wp of stash.v1WrittenParts ?? []) writtenByIdx.set(wp.index, wp)
        }
        for (const entry of v1SkippedStashesByParent.get(parentName) ?? []) {
          const stash = await readV1SkipStashCached(entry.name, parentName)
          if (stash === 'torn') return { hasBackup: true, v1WrittenParts: [] }
          if (stash === null) continue
          if (stash.parent === parentName && stash.parentSize === parentSize && stash.parentFnv1a === parentDigest) {
            recordMatchedStash(stash)
          }
        }
        if (!hasBackup && legacyGMarks.length > 0) {
          await ensureLegacyV1SkippedIndex()
          if (legacyV1SkippedTorn) return { hasBackup: true, v1WrittenParts: [] }
          const legacyMatches = legacyV1SkippedByParent.get(parentName) ?? []
          if (legacyMatches.some(m => m.size === parentSize && m.fnv1a === parentDigest)) {
            hasBackup = true
          }
        }
        // Revalidate negative lookups (and legacy-only matches, which may have
        // been migrated into a `v1skip-*` stash carrying `v1WrittenParts` since
        // our initial listing) via a fresh directory listing after both the
        // parent read and any awaited guard indexing. When no further I/O runs
        // after this listing, return `listedEntries` so an immediate `writeOut`
        // can reuse it for its initial done-mark scan with zero extra `listDir`
        // calls while preserving O(N) guard read scaling.
        let listedEntries: readonly DirEntry[] | undefined
        if (!hasV1SkipMatch) {
          try {
            const liveEntries = await this.io.listDir(dir)
            let freshAfterList = true
            const liveSizesNow = new Map<string, number>()
            const liveParentStashes: { name: string; size: number; mtimeMs?: number }[] = []
            const liveGMarks: { markName: string; ofName: string; size: number; mtimeMs?: number }[] = []
            for (const entry of liveEntries) {
              if (entry.kind !== undefined && entry.kind !== 'file') continue
              if (entry.size <= 0) continue
              if (v1SkipStashOf(entry.name) === parentName) {
                liveParentStashes.push({ name: entry.name, size: entry.size, mtimeMs: entry.mtimeMs })
              } else if (!hasBackup && kindOf(entry.name) !== null) {
                liveSizesNow.set(entry.name, entry.size)
              } else if (!hasBackup) {
                const of = recordOf(entry.name)
                const by = of !== null ? doneMarkerOf(entry.name, of) : null
                if (of !== null && by !== null && by.endsWith('g')) {
                  liveGMarks.push({ markName: entry.name, ofName: of, size: entry.size, mtimeMs: entry.mtimeMs })
                }
              }
            }
            for (const entry of liveParentStashes) {
              const sig = `${entry.size}\0${entry.mtimeMs ?? ''}`
              const alreadyIndexed =
                indexedV1StashSig.get(entry.name) === sig &&
                parsedV1StashCache.has(entry.name) &&
                parsedV1StashCache.get(entry.name) !== null
              if (alreadyIndexed) continue
              freshAfterList = false
              indexedV1StashSig.set(entry.name, sig)
              registerV1SkippedStash(parentName, entry.name, entry.size)
              const stash = await readV1SkipStashCached(entry.name, parentName)
              if (stash === 'torn') return { hasBackup: true, v1WrittenParts: [] }
              if (stash !== null && stash.parent === parentName && stash.parentSize === parentSize && stash.parentFnv1a === parentDigest) {
                recordMatchedStash(stash)
              }
            }
            if (!hasBackup) {
              for (const gm of liveGMarks) {
                const liveSize = liveSizesNow.get(gm.ofName) ?? 0
                if (liveSize <= 0 || gm.ofName === parentName) continue
                const sig = `${gm.size}\0${gm.mtimeMs ?? ''}\0${liveSize}`
                if (indexedLegacyGMarkSig.get(gm.markName) === sig) continue
                freshAfterList = false
                await indexLegacyGMark(gm.markName, gm.ofName, gm.size, gm.mtimeMs, liveSize)
                if (legacyV1SkippedTorn) return { hasBackup: true, v1WrittenParts: [] }
              }
              const legacyMatches = legacyV1SkippedByParent.get(parentName) ?? []
              if (legacyMatches.some(m => m.size === parentSize && m.fnv1a === parentDigest)) {
                hasBackup = true
              }
            }
            if (freshAfterList) listedEntries = liveEntries
          } catch {
            return { hasBackup: true, v1WrittenParts: [] }
          }
        }
        return {
          hasBackup,
          v1WrittenParts: [...writtenByIdx.values()].sort((a, b) => a.index - b.index),
          ...(v1Fates !== undefined ? { v1Fates } : {}),
          ...(v1Files !== undefined ? { v1Files } : {}),
          ...(listedEntries !== undefined ? { listedEntries } : {}),
        }
      },
    }
    const reportedTornV1Stashes = new Set<string>()
    const reportedSkippedV1Stashes = new Set<string>()
    const countedWaitingV1Stashes = new Set<string>()
    const reconcileV1SkippedStashes = async (onlyEmptiedInRun: boolean): Promise<void> => {
      if (v1SkippedStashesByParent.size === 0) return
      const noteWaitingStash = (stashName: string): void => {
        if (!countedWaitingV1Stashes.has(stashName)) {
          countedWaitingV1Stashes.add(stashName)
          tally.waiting += 1
        }
      }
      const noteIncompleteStash = (stashName: string, wait: boolean): void => {
        if (!reportedTornV1Stashes.has(stashName)) {
          reportedTornV1Stashes.add(stashName)
          if (!report.incompleteFiles.includes(stashName)) report.incompleteFiles.push(stashName)
        }
        if (wait) noteWaitingStash(stashName)
      }
      const noteSkippedStash = (stashName: string, wait: boolean): void => {
        if (!reportedSkippedV1Stashes.has(stashName)) {
          reportedSkippedV1Stashes.add(stashName)
          report.skippedFiles += 1
        }
        if (wait) noteWaitingStash(stashName)
      }
      for (const [pName, stashList] of [...v1SkippedStashesByParent.entries()]) {
        if (onlyEmptiedInRun && !emptiedInRun.has(pName)) continue
        if (stashList.length === 0) {
          v1SkippedStashesByParent.delete(pName)
          continue
        }
        const orderedStashes = [...stashList]
        if (orderedStashes.length > 1) {
          const stampedRank = new Map<string, number>()
          for (const entry of orderedStashes) {
            const parsed = await readV1SkipStashCached(entry.name, pName)
            stampedRank.set(entry.name, parsed !== null && parsed !== 'torn' && parsed.promotedName !== undefined ? 1 : 0)
          }
          orderedStashes.sort((a, b) => (stampedRank.get(a.name) ?? 0) - (stampedRank.get(b.name) ?? 0))
        }
        for (const stashEntry of orderedStashes) {
          const stashPath = joinPath(dir, stashEntry.name)
          const removeFromMap = (): void => {
            evictV1SkippedStash(pName, stashEntry.name)
          }
          const stash = await readV1SkipStashCached(stashEntry.name, pName)
          if (stash === null) {
            removeFromMap()
            continue
          }
          if (stash === 'torn') {
            if (!isSourceLive(pName)) {
              noteIncompleteStash(stashEntry.name, true)
            }
            continue
          }
          // Fast check: while parent is still live with the backed-up digest, hold stash.
          if (isSourceLive(pName) && (listed.get(pName) ?? 0) === stash.parentSize) {
            try {
              const pRaw = await this.io.readFile(joinPath(dir, pName))
              if (pRaw !== '' && utf8Length(pRaw) === stash.parentSize && fnv1a(pRaw) === stash.parentFnv1a) {
                continue
              }
            } catch {
              continue
            }
          }
          if (report.error || this.replayStops(trigger, tally)) {
            if (stash.partKind !== 'rejected') noteWaitingStash(stashEntry.name)
            continue
          }
          const stashLeaseKey = `lease:${dest}/${stashEntry.name}`
          let acquiredStashLease = false
          const confirmOwnStashLease = async (): Promise<boolean> => {
            try {
              const curLease = (await this.io.storeGet(stashLeaseKey)) as { by?: string; holder?: string; until?: number } | undefined
              return Boolean(
                curLease &&
                  curLease.by === me &&
                  curLease.holder === this.mark &&
                  typeof curLease.until === 'number' &&
                  curLease.until > this.io.now(),
              )
            } catch {
              return false
            }
          }
          try {
            const sLease = (await this.io.storeGet(stashLeaseKey)) as { by?: string; holder?: string; until?: number } | undefined
            if (
              sLease &&
              typeof sLease.until === 'number' &&
              sLease.until > this.io.now() &&
              (sLease.by !== me || (typeof sLease.holder === 'string' && sLease.holder !== '' && sLease.holder !== this.mark))
            ) {
              noteSkippedStash(stashEntry.name, stash.partKind !== 'rejected')
              continue
            }
            await this.io.storeSet(stashLeaseKey, { by: me, holder: this.mark, until: this.io.now() + LEASE_MS })
            acquiredStashLease = true
          } catch {
            noteSkippedStash(stashEntry.name, stash.partKind !== 'rejected')
            continue
          }
          try {
            const rawFresh = await this.io.readFile(stashPath)
            if (rawFresh === '') {
              removeFromMap()
              continue
            }
            const freshStash = parseV1SkipStash(rawFresh)
            if (freshStash === undefined) {
              removeFromMap()
              continue
            }
            if (freshStash === 'torn' || freshStash.parent !== pName) {
              noteIncompleteStash(stashEntry.name, stash.partKind !== 'rejected')
              continue
            }
            let freshEntries = await this.io.listDir(dir)
            const freshPSize = freshEntries.find(e => (e.kind === undefined || e.kind === 'file') && e.name === pName)?.size ?? 0
            if (freshPSize > 0 && freshPSize === freshStash.parentSize) {
              const pRaw = await this.io.readFile(joinPath(dir, pName))
              if (pRaw !== '' && utf8Length(pRaw) === freshStash.parentSize && fnv1a(pRaw) === freshStash.parentFnv1a) {
                continue
              }
              // Parent was truncated or replaced after `freshEntries` was listed:
              // re-list before inspecting `pName`'s companions so a concurrent
              // 0.1.4 retirement mark written just before truncation is never missed.
              freshEntries = await this.io.listDir(dir)
            }
            let freshCompanions = groupCompanions(freshEntries)
            const pSource = { ...sourceFor(dir, pName, freshStash.parentSize, c), live: false }
            const doneAll = await this.doneMarksAll(pSource, freshCompanions.get(pName) ?? [])
            const [v1All, v2All] = await Promise.all([
              this.readJournalSlotAll(pSource.recordKey, pSource.recordFiles),
              this.readJournalSlotAll(pSource.v2RecordKey, pSource.v2RecordFiles),
            ])
            if (doneAll.torn || v1All.tornSizes.length > 0 || v2All.tornSizes.length > 0) {
              noteSkippedStash(stashEntry.name, freshStash.partKind !== 'rejected')
              continue
            }
            const allRetired = [
              ...doneAll.records,
              ...[v1All.stored, ...v1All.filed, v2All.stored, ...v2All.filed].filter(
                (r): r is Partial<Journal> => r !== undefined && r.retired === true && r.size === freshStash.parentSize,
              ),
            ]
            const nonSentinels = allRetired.filter(rec => !isEmptiedSentinel(rec) && typeof rec.size === 'number' && rec.size > 0)
            const deliveredByDigest = nonSentinels.some(
              rec => typeof rec.sourceFnv1a === 'string' && rec.sourceFnv1a === freshStash.parentFnv1a && rec.legacyResumed !== true,
            )
            if (deliveredByDigest) {
              if (!(await confirmOwnStashLease())) {
                noteSkippedStash(stashEntry.name, freshStash.partKind !== 'rejected')
                continue
              }
              await this.io.writeFile(stashPath, '')
              removeFromMap()
              continue
            }
            // Parent was emptied or replaced without certifying `parentFnv1a`:
            // 1. If this unstamped stash was superseded by a newer immutable
            //    stamped sibling stash (`promotedName !== undefined`), drop
            //    this older copy without touching the stamped sibling.
            // 2. If a matching legacy `g`-marked `v1SkippedBackup` spill is
            //    still live or already delivered (e.g. crash between staging a
            //    migrated stash and retiring the legacy spill), deduplicate
            //    against it instead of creating a second delivery.
            // 3. Otherwise promote idempotently via a NEW immutable stamped
            //    stash (never rewriting the sole data-bearing stash in place)
            //    so a colliding digest-less 0.1.3 mark never discards a
            //    never-published stash while a post-promotion 0.1.3 mark is
            //    still honored on crash recovery.
            let supersededByStampedSibling = false
            let stampedSiblingLeased = false
            let unstampedSiblingLive = false
            let alreadyLive = false
            let alreadyDelivered = false
            let promotedName = freshStash.promotedName ?? freshStash.deliverName
            let firstReusableName: string | undefined
            let candidateTorn = false
            const freshLiveSizes = new Map<string, number>()
            for (const e of freshEntries) {
              if ((e.kind === undefined || e.kind === 'file') && e.size > 0 && kindOf(e.name) !== null) {
                freshLiveSizes.set(e.name, e.size)
              }
            }
            for (const e of freshEntries) {
              if (e.kind !== undefined && e.kind !== 'file') continue
              if (e.size <= 0 || e.name === stashEntry.name) continue
              if (v1SkipStashOf(e.name) === pName) {
                try {
                  const sibRaw = await this.io.readFile(joinPath(dir, e.name))
                  const sibParsed = parseV1SkipStash(sibRaw)
                  if (freshStash.promotedName === undefined) {
                    if (sibParsed === 'torn') {
                      // A peer may currently be writing a stamped copy non-atomically
                      // under its own lease: defer rather than racing to stage a second copy.
                      const sibLease = (await this.io.storeGet(`lease:${dest}/${e.name}`)) as
                        | { by?: string; holder?: string; until?: number }
                        | undefined
                      const sibForeignLeased = Boolean(
                        sibLease &&
                          typeof sibLease.until === 'number' &&
                          sibLease.until > this.io.now() &&
                          (sibLease.by !== me || (typeof sibLease.holder === 'string' && sibLease.holder !== '' && sibLease.holder !== this.mark)),
                      )
                      if (sibForeignLeased) {
                        stampedSiblingLeased = true
                        break
                      }
                    } else if (
                      sibParsed !== undefined &&
                      sibParsed.parent === pName &&
                      sibParsed.parentSize === freshStash.parentSize &&
                      sibParsed.parentFnv1a === freshStash.parentFnv1a &&
                      sibParsed.partSize === freshStash.partSize &&
                      sibParsed.partFnv1a === freshStash.partFnv1a &&
                      sibParsed.promotedName !== undefined
                    ) {
                      const sibLease = (await this.io.storeGet(`lease:${dest}/${e.name}`)) as
                        | { by?: string; holder?: string; until?: number }
                        | undefined
                      const sibForeignLeased = Boolean(
                        sibLease &&
                          typeof sibLease.until === 'number' &&
                          sibLease.until > this.io.now() &&
                          (sibLease.by !== me || (typeof sibLease.holder === 'string' && sibLease.holder !== '' && sibLease.holder !== this.mark)),
                      )
                      if (sibForeignLeased) {
                        stampedSiblingLeased = true
                      } else {
                        supersededByStampedSibling = true
                      }
                      break
                    }
                  } else if (
                    sibParsed !== undefined &&
                    sibParsed !== 'torn' &&
                    sibParsed.parent === pName &&
                    sibParsed.parentSize === freshStash.parentSize &&
                    sibParsed.parentFnv1a === freshStash.parentFnv1a &&
                    sibParsed.partSize === freshStash.partSize &&
                    sibParsed.partFnv1a === freshStash.partFnv1a &&
                    sibParsed.promotedName === undefined
                  ) {
                    // Defer stamped promotion while a matching unstamped predecessor
                    // still lives so the predecessor settles via supersededByStampedSibling
                    // before this stamped copy promotes and truncates itself.
                    unstampedSiblingLive = true
                    break
                  }
                } catch {
                  // Fail closed: if a sibling stash or its lease could not be read,
                  // defer this stash rather than dropping it or double-promoting.
                  if (freshStash.promotedName === undefined) stampedSiblingLeased = true
                  else unstampedSiblingLive = true
                  break
                }
                continue
              }
              const of = recordOf(e.name)
              const by = of !== null ? doneMarkerOf(e.name, of) : null
              if (of === null || by === null || !by.endsWith('g') || of === pName) continue
              const ofLiveSize = freshLiveSizes.get(of) ?? 0
              if (ofLiveSize > 0 && ofLiveSize !== freshStash.partSize) continue
              try {
                const rawLegMark = await this.io.readFile(joinPath(dir, e.name))
                if (rawLegMark === '') continue
                const parsedLegMark = journalOf(rawLegMark) as
                  | {
                      backup?: unknown
                      v1SkippedBackup?: unknown
                      stagedFor?: unknown
                      stagedForSize?: unknown
                      backupForSize?: unknown
                      backupForFnv1a?: unknown
                      backupFnv1a?: unknown
                    }
                  | 'torn'
                  | undefined
                if (parsedLegMark === 'torn' || parsedLegMark === undefined) continue
                if (
                  parsedLegMark.backup === true &&
                  parsedLegMark.v1SkippedBackup === true &&
                  typeof parsedLegMark.stagedFor === 'string' &&
                  baseOf(parsedLegMark.stagedFor) === pName &&
                  parsedLegMark.stagedForSize === freshStash.parentSize &&
                  parsedLegMark.backupForSize === freshStash.parentSize &&
                  parsedLegMark.backupForFnv1a === freshStash.parentFnv1a &&
                  parsedLegMark.backupFnv1a === freshStash.partFnv1a
                ) {
                  if (ofLiveSize === freshStash.partSize && markStands(rawLegMark, ofLiveSize)) {
                    const legRaw = await this.io.readFile(joinPath(dir, of))
                    if (legRaw !== '' && utf8Length(legRaw) === freshStash.partSize && fnv1a(legRaw) === freshStash.partFnv1a) {
                      alreadyLive = true
                      promotedName = of
                      break
                    }
                  } else if (ofLiveSize === 0) {
                    const legDone = await this.doneMarksAll(
                      { ...sourceFor(dir, of, freshStash.partSize, c), live: false },
                      freshCompanions.get(of) ?? [],
                    )
                    if (legDone.torn) {
                      candidateTorn = true
                      break
                    }
                    const legNonSentinels = legDone.records.filter(rec => !isEmptiedSentinel(rec) && typeof rec.size === 'number' && rec.size > 0)
                    if (Writer.matchesDoneMarks(legNonSentinels, freshStash.partFnv1a, 'strict-non-legacy')) {
                      alreadyDelivered = true
                      promotedName = of
                      break
                    }
                  }
                }
              } catch {
                // Ignore unrelated or transiently unreadable g-marks during deduplication.
              }
            }
            if (stampedSiblingLeased || unstampedSiblingLive) {
              noteSkippedStash(stashEntry.name, freshStash.partKind !== 'rejected')
              continue
            }
            if (supersededByStampedSibling) {
              if (!(await confirmOwnStashLease())) {
                noteSkippedStash(stashEntry.name, freshStash.partKind !== 'rejected')
                continue
              }
              await this.io.writeFile(stashPath, '')
              removeFromMap()
              continue
            }
            if (candidateTorn) {
              noteSkippedStash(stashEntry.name, freshStash.partKind !== 'rejected')
              continue
            }
            const baseCandidates = v1SkipDeliverCandidates(freshStash.deliverName)
            const candidates =
              freshStash.promotedName !== undefined && !baseCandidates.includes(freshStash.promotedName)
                ? [freshStash.promotedName, ...baseCandidates]
                : baseCandidates
            if (!alreadyLive && !alreadyDelivered) {
              for (const candName of candidates) {
                const candPath = joinPath(dir, candName)
                const candLiveSize = freshEntries.find(e => (e.kind === undefined || e.kind === 'file') && e.name === candName)?.size ?? 0
                let candReusable = candLiveSize === 0
                let candReadChanged = false
                if (candLiveSize > 0 && candLiveSize === freshStash.partSize) {
                  const dRaw = await this.io.readFile(candPath)
                  if (dRaw !== '' && utf8Length(dRaw) === freshStash.partSize && fnv1a(dRaw) === freshStash.partFnv1a) {
                    alreadyLive = true
                    promotedName = candName
                    break
                  }
                  candReusable = false
                  candReadChanged = true
                }
                if (candReadChanged) {
                  freshEntries = await this.io.listDir(dir)
                  freshCompanions = groupCompanions(freshEntries)
                }
                const dSource = { ...sourceFor(dir, candName, freshStash.partSize, c), live: false }
                const dDone = await this.doneMarksAll(dSource, freshCompanions.get(candName) ?? [])
                if (dDone.torn) {
                  candidateTorn = true
                  break
                }
                const dNonSentinels = dDone.records.filter(rec => !isEmptiedSentinel(rec) && typeof rec.size === 'number' && rec.size > 0)
                const strictDelivered = Writer.matchingDoneMarks(dNonSentinels, freshStash.partFnv1a, true, 'strict-non-legacy').length > 0
                const digestlessDeliveredAfterPromotion =
                  !strictDelivered &&
                  freshStash.promotedName === candName &&
                  dNonSentinels.some(
                    rec =>
                      (typeof rec.sourceFnv1a !== 'string' || rec.sourceFnv1a === '') &&
                      (freshStash.promotedAt === undefined || typeof rec.retiredAt !== 'number' || rec.retiredAt >= freshStash.promotedAt),
                  )
                if (strictDelivered || digestlessDeliveredAfterPromotion) {
                  alreadyDelivered = true
                  promotedName = candName
                  break
                }
                if (dNonSentinels.length > 0) {
                  candReusable = false
                } else if (candReusable && firstReusableName === undefined) {
                  const rawV1 = await this.io.storeGet(dSource.recordKey)
                  const rawV2 = await this.io.storeGet(dSource.v2RecordKey)
                  if ((rawV1 !== undefined && rawV1 !== null) || !isClearedSlot(rawV2)) {
                    candReusable = false
                  } else {
                    for (const rf of [...dSource.recordFiles, ...dSource.v2RecordFiles]) {
                      if (this.io.exists !== undefined && !(await this.io.exists(rf))) continue
                      const rfText = await this.io.readFile(rf).catch(err => (isNotFoundError(err) ? '' : 'ERR'))
                      if (rfText !== '') {
                        candReusable = false
                        break
                      }
                    }
                  }
                  if (candReusable) firstReusableName = candName
                }
              }
            }
            if (candidateTorn) {
              noteSkippedStash(stashEntry.name, freshStash.partKind !== 'rejected')
              continue
            }
            if (!(await confirmOwnStashLease())) {
              noteSkippedStash(stashEntry.name, freshStash.partKind !== 'rejected')
              continue
            }
            if (!alreadyLive && !alreadyDelivered) {
              const freshEntryNames = new Set(freshEntries.map(e => e.name))
              if (firstReusableName !== undefined) {
                promotedName = firstReusableName
              } else {
                promotedName = fileName(freshStash.partKind, this.io.now(), this.sessionId(), ++this.seq, this.mark)
                while (freshEntryNames.has(promotedName) || freshCompanions.has(promotedName)) {
                  promotedName = fileName(freshStash.partKind, this.io.now(), this.sessionId(), ++this.seq, this.mark)
                }
              }
              const targetPath = joinPath(dir, promotedName)
              if (freshStash.promotedName !== promotedName) {
                // Write a NEW immutable stash file stamped with `promotedName`
                // and `promotedAt`, verify it on disk, retire the old unstamped
                // stash FIRST, then publish `targetPath` and retire the new
                // stash — never rewriting the sole data-bearing file in place.
                let newStashId = `${this.mark}${++this.seq}`
                let newStashName = `v1skip-${newStashId}-${pName}`
                while (freshEntryNames.has(newStashName) || newStashName === stashEntry.name) {
                  newStashId = `${this.mark}${++this.seq}`
                  newStashName = `v1skip-${newStashId}-${pName}`
                }
                const newStashPath = v1SkipStashFile(dir, newStashId, pName)
                const newStashLeaseKey = `lease:${dest}/${newStashName}`
                let acquiredNewStashLease = false
                const confirmOwnNewLease = async (): Promise<boolean> => {
                  try {
                    const cur = (await this.io.storeGet(newStashLeaseKey)) as { by?: string; holder?: string; until?: number } | undefined
                    return Boolean(
                      cur &&
                        cur.by === me &&
                        cur.holder === this.mark &&
                        typeof cur.until === 'number' &&
                        cur.until > this.io.now(),
                    )
                  } catch {
                    return false
                  }
                }
                const matchesStampedCopy = (parsed: V1SkippedStash | 'torn' | undefined): boolean =>
                  parsed !== undefined &&
                  parsed !== 'torn' &&
                  parsed.parent === pName &&
                  parsed.parentSize === freshStash.parentSize &&
                  parsed.parentFnv1a === freshStash.parentFnv1a &&
                  parsed.partSize === freshStash.partSize &&
                  parsed.partFnv1a === freshStash.partFnv1a &&
                  parsed.promotedName === promotedName
                try {
                  await this.io.storeSet(newStashLeaseKey, { by: me, holder: this.mark, until: this.io.now() + LEASE_MS })
                  acquiredNewStashLease = true
                  if (!(await confirmOwnStashLease())) {
                    noteSkippedStash(stashEntry.name, freshStash.partKind !== 'rejected')
                    continue
                  }
                  const stampedStash: V1SkippedStash = {
                    ...freshStash,
                    promotedName,
                    promotedAt: this.io.now(),
                  }
                  const stampedText = formatV1SkipStash(stampedStash)
                  try {
                    await this.io.writeFile(newStashPath, stampedText)
                  } catch (stampWriteErr) {
                    try {
                      if (
                        (await confirmOwnNewLease()) &&
                        (this.io.exists === undefined || (await this.io.exists(newStashPath)))
                      ) {
                        // Only clean up an incomplete/torn copy; never truncate a
                        // valid stamped copy that another session could rely on.
                        const maybeRaw = await this.io.readFile(newStashPath)
                        if (maybeRaw !== '' && !matchesStampedCopy(parseV1SkipStash(maybeRaw)) && (await confirmOwnNewLease())) {
                          await this.io.writeFile(newStashPath, '')
                        }
                      }
                    } catch {
                      // Best-effort cleanup of incomplete stamped copy; old stash stays untouched.
                    }
                    throw stampWriteErr
                  }
                  const readBackRaw = await this.io.readFile(newStashPath)
                  const readBack = parseV1SkipStash(readBackRaw)
                  if (!matchesStampedCopy(readBack)) {
                    try {
                      if (await confirmOwnNewLease()) {
                        await this.io.writeFile(newStashPath, '')
                      }
                    } catch {
                      // Best-effort cleanup of corrupt stamped copy; old stash stays untouched.
                    }
                    throw new Error(`failed to verify stamped stash ${newStashName}`)
                  }
                  // `newStashPath` is now a verified, durable, immutable stamped copy.
                  // If either lease expired while staging, NEVER truncate `newStashPath`
                  // (another session may already have retired `stashPath` via
                  // `supersededByStampedSibling` or taken over `newStashPath`): leave
                  // it intact so the next pass reconciles cleanly with zero loss.
                  const ownOldLease = await confirmOwnStashLease()
                  const ownNewLease = ownOldLease ? await confirmOwnNewLease() : false
                  if (!ownOldLease || !ownNewLease) {
                    noteSkippedStash(stashEntry.name, freshStash.partKind !== 'rejected')
                    continue
                  }
                  await this.io.writeFile(stashPath, '')
                  removeFromMap()
                  registerV1SkippedStash(pName, newStashName, utf8Length(stampedText), stampedStash)
                  if (!(await confirmOwnNewLease())) {
                    noteSkippedStash(newStashName, freshStash.partKind !== 'rejected')
                    continue
                  }
                  await this.io.writeFile(targetPath, freshStash.partText)
                  if (await confirmOwnNewLease()) {
                    await this.io.writeFile(newStashPath, '')
                    evictV1SkippedStash(pName, newStashName)
                  }
                } finally {
                  if (acquiredNewStashLease) {
                    try {
                      const curNew = (await this.io.storeGet(newStashLeaseKey)) as { by?: string; holder?: string } | undefined
                      if (curNew?.by === me && curNew?.holder === this.mark) await this.io.storeDelete(newStashLeaseKey)
                    } catch {
                      // Best-effort release of stamped stash lease.
                    }
                  }
                }
              } else {
                await this.io.writeFile(targetPath, freshStash.partText)
                await this.io.writeFile(stashPath, '')
                removeFromMap()
              }
            } else {
              await this.io.writeFile(stashPath, '')
              removeFromMap()
            }
            if (!alreadyDelivered) {
              const targetPath = joinPath(dir, promotedName)
              listed.set(promotedName, freshStash.partSize)
              there.add(targetPath)
              sizes.set(promotedName, freshStash.partSize)
              emptiedInRun.delete(promotedName)
              if (kinds.includes(freshStash.partKind) && !files.includes(promotedName)) {
                files.push(promotedName)
                pendingLiveFiles.add(promotedName)
              }
            }
          } catch {
            noteSkippedStash(stashEntry.name, stash.partKind !== 'rejected')
          } finally {
            if (acquiredStashLease) {
              try {
                const curLease = (await this.io.storeGet(stashLeaseKey)) as { by?: string; holder?: string } | undefined
                if (curLease?.by === me && curLease?.holder === this.mark) await this.io.storeDelete(stashLeaseKey)
              } catch {
                // Best-effort release of temporary stash lease.
              }
            }
          }
        }
      }
    }
    if (v1SkippedStashesByParent.size > 0) await reconcileV1SkippedStashes(false)
    let fileIdx = 0
    while (fileIdx < files.length) {
      for (; fileIdx < files.length; fileIdx += 1) {
      const name = files[fileIdx] as string
      pendingLiveFiles.delete(name)
      if (emptiedInRun.has(name)) {
        const emptiedPath = joinPath(dir, name)
        this.deleteHeldPath(emptiedPath)
        this.currentScanHeld.delete(emptiedPath)
        continue
      }
      if (report.error || this.replayStops(trigger, tally)) {
        const companionEntries = companions.get(name)
        const yieldLiveOnShutdown = !startedAtExit && this.closing
        if (!yieldLiveOnShutdown && trigger !== 'force' && (companionEntries !== undefined || !this.replayHalted())) {
          try {
            await this.seedSkippedHeld(dir, name, sizes.get(name) ?? -1, c, companions, listed, trigger, inspectedSkipped, startedAtExit)
          } catch {
            // Best-effort held-file seeding on early stop.
          }
        }
        report.skippedFiles += 1
        // Not read: its rows wait for the next replay.
        if (kindOf(name) !== 'rejected') tally.waiting += 1
        continue
      }
      const leaseKey = `lease:${destinationDir(tableRef(c))}/${name}`
      try {
        const lease = (await this.io.storeGet(leaseKey)) as { by?: string; holder?: string; until?: number } | undefined
        if (
          lease &&
          typeof lease.until === 'number' &&
          lease.until > this.io.now() &&
          (lease.by !== me || (typeof lease.holder === 'string' && lease.holder !== '' && lease.holder !== this.mark))
        ) {
          // Another session replays it. Record its active hold immediately so an
          // early cutoff on a later file qualifies heldNoticeInfo(), while
          // deferring report.held assignment until after parentWaits below.
          const leasedPath = joinPath(dir, name)
          const leaseMsg = diagnostic(`another session's lease holds ${name} (ten minutes at most); it waits for the next replay`)
          const leaseEntry: HeldEntry = { reason: leaseMsg, mayBeActive: true, activeCertain: true }
          this.currentScanHeld.set(leasedPath, leaseEntry)
          this.setHeldPath(leasedPath, leaseEntry)
          report.heldFiles = this.currentScanHeld.size
          const heldCount = Math.max(report.heldFiles, this.heldCountIn(dir))
          this.inProgressHeld = { files: heldCount, reason: leaseMsg, trigger, mayBeActive: true }
          leased.push(name)
          report.skippedFiles += 1
          if (kindOf(name) !== 'rejected') tally.waiting += 1
          continue
        }
        await this.io.storeSet(leaseKey, { by: me, until: this.io.now() + LEASE_MS })
      } catch {
        // No store: go on without the lease; event_id still dedups in SQL.
      }
      const path = joinPath(dir, name)
      const priorHeld = this.heldPaths.get(path)
      let keepParentLease = false
      try {
        const source = sourceFor(dir, name, sizes.get(name) ?? -1, c)
        // A replay already has this file's outcome: what is left of it is
        // written out (the rest of it, now), the file is emptied, and none
        // of it goes again. Until it is emptied, its table stays due. The
        // record is read even when this writer holds the outcome: another
        // writer may have written more of it since.
        let held = this.rewrites.get(path)
        if (held !== undefined && held.size !== source.size) {
          this.rewrites.delete(path)
          held = undefined
        }
        if (this.uncertainSources.has(path) && this.uncertainSources.get(path) !== source.size) {
          this.uncertainSources.delete(path)
        }
        let found: Found | Pending | 'torn' | 'conflict' | undefined
        let hadInitialRecord = false
        let supersededConflictDone: Partial<Journal> | undefined
        let supersededConflictV2: Partial<Journal> | undefined
        try {
          const liveRead = await this.readLiveJournal(path, source, held)
          found = liveRead.found
          hadInitialRecord = liveRead.found !== undefined || liveRead.strict === true
          if (liveRead.supersededConflictDone?.retired === true) {
            supersededConflictDone = liveRead.supersededConflictDone
            supersededConflictV2 = liveRead.supersededConflictV2
          }
          if (liveRead.strict && liveRead.liveDigest !== undefined) {
            source.fnv1a = liveRead.liveDigest
            source.strictFnv1a = true
            if (liveRead.staleHeld) {
              this.rewrites.delete(path)
              held = undefined
            }
          }
        } catch (err) {
          // It may have an outcome that cannot be read now: none of it goes
          // until its record can be, and its rows wait.
          report.held ??= diagnostic(`cannot read the replay record of ${name}: ${messageOf(err)}`)
          report.skippedFiles += 1
          if (kindOf(name) !== 'rejected') tally.waiting += 1
          continue
        }
        this.deleteHeldPath(path)
        const holdTornOrConflict = async (kind: 'torn' | 'conflict'): Promise<boolean> => {
          if (held === undefined && trigger !== 'force') {
            const msg =
              kind === 'conflict'
                ? `conflicting replay records exist for ${name}; /bqaa-backfill force replays the file afresh`
                : `the replay record of ${name} is cut off part-way; /bqaa-backfill force replays the file afresh`
            const foreign = await this.hasActiveForeignMark(source)
            this.noteHeld(report, trigger, msg, path, foreign.mayBeActive, foreign.activeCertain)
            report.skippedFiles += 1
            if (kindOf(name) !== 'rejected') tally.waiting += 1
            return true
          }
          return false
        }
        let liveConflictDone: Partial<Journal> | undefined
        let liveConflictV2: Partial<Journal> | undefined
        if (found === 'torn' || found === 'conflict') {
          // Its record was cut off part-way (with none whole), or conflicting
          // v1/v2 journals disagree for this source size: nothing of what it
          // left is guessed by seq; the writer holding an outcome finishes it,
          // while any other replay holds the file until /bqaa-backfill force.
          if (await holdTornOrConflict(found)) continue
          if (found === 'conflict' && supersededConflictDone !== undefined) {
            liveConflictDone = supersededConflictDone
            liveConflictV2 = supersededConflictV2
          }
          found = undefined
        }
        let stagedForParent: string | undefined
        let allowStagedFor: string | undefined
        let guardApprovedParent: string | undefined
        let guardSkipIndices: ReadonlySet<number> | undefined
        let guardSkipFnv1a: string | undefined
        let guardAccountedKeys: ReadonlySet<string> | undefined
        let forceV2ForChildGuard = false
        if (found !== undefined && 'pending' in found) {
          // A replay sent rows of it, or was about to, and recorded no
          // outcome: its writer may yet (still at it, or unable to write its
          // record now), or it stopped. Its rows may have gone, and been
          // refused: none goes from any other replay, and /bqaa-backfill
          // force, for a writer that stopped, replays it afresh. A mark of
          // this writer's own is no other replay's: it would hold the outcome.
          stagedForParent = found.stagedFor
          const ownUncertain = this.uncertainSources.get(path) === source.size
          const stagedNonUncertain = found.stagedFor !== undefined && found.uncertain !== true
          const stagedGuardClearable = stagedNonUncertain && !ownUncertain && (found.nonStagedBy ?? []).every(by => by === this.mark)
          if (held === undefined && found.stagedFor !== undefined) {
            if ((stagedGuardClearable || trigger === 'force') && isSourceLive(found.stagedFor) && pendingLiveFiles.has(found.stagedFor) && !deferredChildren.has(name)) {
              deferredChildren.add(name)
              files.push(name)
              pendingLiveFiles.add(name)
              continue
            }
            if (
              (stagedGuardClearable || trigger === 'force') &&
              found.backup === true &&
              found.replaces !== undefined &&
              isSourceLive(found.replaces) &&
              pendingLiveFiles.has(found.replaces) &&
              !deferredForReplaces.has(name)
            ) {
              deferredForReplaces.add(name)
              files.push(name)
              pendingLiveFiles.add(name)
              continue
            }
            const guard = await stagedGuardState(
              found.stagedFor,
              found.stagedForSize,
              name,
              path,
              found.childGuard === true,
              found.replaces,
              found.attempts,
              found.backup === true
                ? {
                    forSize: found.backupForSize,
                    forFnv1a: found.backupForFnv1a,
                    fnv1a: found.backupFnv1a,
                    ...(found.v1SkippedBackup ? { v1Skipped: true } : {}),
                  }
                : undefined,
            )
            if (guard.action === 'drop') {
              let dropSafe = true
              if (guard.expectedFnv1a !== undefined && guard.expectedFnv1a !== '') {
                try {
                  const curDrop = await this.io.readFile(path)
                  if (curDrop !== '' && (utf8Length(curDrop) !== source.size || fnv1a(curDrop) !== guard.expectedFnv1a)) {
                    dropSafe = false
                  }
                } catch {
                  dropSafe = false
                }
              }
              if (!dropSafe) {
                tally.waiting += 1
                continue
              }
              if (await this.emptyCopy(path)) {
                this.retiredEmpty.add(path)
                emptiedInRun.add(name)
                parentIndex.delete(name)
                this.uncertainSources.delete(path)
                this.deleteHeldPath(path)
                this.currentScanHeld.delete(path)
                // Keep `childGuard` (`${this.mark}g`) on an emptied reconciled
                // child so a late exact copy is held by 0.1.3 and dropped by
                // 0.1.4; on dropped standalone backups write a size-0 retired
                // marker so subsequent sessions do not treat the emptied backup
                // as an in-progress write.
                const marksToClear =
                  found.childGuard === true || found.backup === true
                    ? [doneFileOf(dir, name, this.mark)]
                    : [doneFileOf(dir, name, this.mark), doneFileOf(dir, name, `${this.mark}g`)]
                for (const ownMark of marksToClear) {
                  try {
                    if (this.io.exists === undefined || (await this.io.exists(ownMark))) {
                      await this.io.writeFile(ownMark, '')
                    }
                  } catch {
                    // Best-effort clear of our own guard mark after truncation.
                  }
                }
                if (found.backup === true || found.childGuard === true) {
                  try {
                    await this.io.writeFile(
                      doneFileOf(dir, name, found.backup === true ? `${this.mark}g` : `${this.mark}d`),
                      journalText({ fates: '', reasons: [], refusals: [], size: 0, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: this.io.now() }),
                    )
                  } catch {
                    // Best-effort size-0 retired marker for emptied backup/reconciled child.
                  }
                }
              } else {
                tally.waiting += 1
              }
              continue
            }
            if (guard.action === 'hold' && pendingLiveFiles.size > 0) {
              if (!deferredChildren.has(name)) {
                deferredChildren.add(name)
                files.push(name)
                pendingLiveFiles.add(name)
                continue
              }
              if (found.backup === true && found.replaces !== undefined && pendingLiveFiles.has(found.replaces) && !deferredForReplaces.has(name)) {
                deferredForReplaces.add(name)
                files.push(name)
                pendingLiveFiles.add(name)
                continue
              }
            }
            const parentEmptyOrRetired = !isSourceLive(found.stagedFor) || (guard.action === 'wait' && guard.parentRetired === true)
            const forceCanBreakWait = trigger === 'force' && guard.action === 'wait' && guard.parentRetired === true
            if (guard.action === 'hold' || (stagedGuardClearable && guard.action === 'wait' && !forceCanBreakWait)) {
              if ((found.childGuard === true || found.backup === true) && guard.action === 'wait' && parentEmptyOrRetired) {
                this.noteHeld(
                  report,
                  trigger,
                  `parent ${found.stagedFor} retired without accounting for guarded child ${name}; /bqaa-backfill force replays the file afresh`,
                  path,
                )
              } else {
                parentWaits.push(name)
              }
              report.skippedFiles += 1
              if (kindOf(name) !== 'rejected') tally.waiting += 1
              continue
            }
            if (guard.action === 'go') {
              if (found.childGuard === true) {
                guardApprovedParent = found.stagedFor
                forceV2ForChildGuard = true
              } else if (found.backup === true && found.replaces !== undefined) {
                guardApprovedParent = found.replaces
              }
              if (guard.skipIndices !== undefined && guard.skipIndices.length > 0 && guard.skipFnv1a !== undefined && guard.skipFnv1a !== '') {
                guardSkipIndices = new Set(guard.skipIndices)
                guardSkipFnv1a = guard.skipFnv1a
              }
              if (guard.accountedKeys !== undefined && guard.accountedKeys.size > 0) guardAccountedKeys = guard.accountedKeys
            } else if (forceCanBreakWait) {
              if (found.childGuard === true) {
                guardApprovedParent = found.stagedFor
                forceV2ForChildGuard = true
              } else if (found.backup === true && found.replaces !== undefined) {
                guardApprovedParent = found.replaces
              }
            }
            if (stagedGuardClearable) {
              allowStagedFor = found.stagedFor
              found = undefined
            }
          }
          if (found !== undefined && 'pending' in found) {
            const effectivePending = stagedNonUncertain ? (found.nonStagedBy ?? []) : found.pending
            const hasForeignActive = (stagedNonUncertain ? (found.nonStagedBy ?? []) : (found.activeBy ?? [])).some(by => by !== this.mark)
            const hasCertainActive = (stagedNonUncertain ? (found.nonStagedBy ?? []) : (found.nonUncertainBy ?? [])).some(by => by !== this.mark)
            if (held === undefined && trigger !== 'force' && (ownUncertain || effectivePending.some(by => by !== this.mark))) {
              const msg =
                !hasCertainActive && (ownUncertain || found.uncertain === true)
                  ? `a replay of ${name} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`
                  : `a replay of ${name} sent rows and has recorded no outcome; if that session stopped, /bqaa-backfill force replays the file afresh`
              this.noteHeld(report, trigger, msg, path, hasForeignActive, hasCertainActive)
              report.skippedFiles += 1
              if (kindOf(name) !== 'rejected') tally.waiting += 1
              continue
            }
            found = undefined
          }
        }
        let supersededRetired: Partial<Journal> | undefined = liveConflictDone
        let forceV2ForUnverifiedRetired = liveConflictDone !== undefined
        const resolveSupersededJournal = async (superseded: Partial<Journal>): Promise<'ready' | 'continue'> => {
          supersededRetired = superseded
          forceV2ForUnverifiedRetired = true
          const rawReRead = await this.readJournal(source, undefined, undefined, undefined, superseded)
          const reRead =
            rawReRead === 'conflict' ||
            (rawReRead !== undefined &&
              rawReRead !== 'torn' &&
              !('pending' in rawReRead) &&
              ((typeof rawReRead.journal.sourceFnv1a === 'string' && rawReRead.journal.sourceFnv1a !== '') ||
                (rawReRead.filed === true && rawReRead.journal.retired === true)))
              ? (await this.readLiveJournal(path, source, held, rawReRead, superseded)).found
              : rawReRead
          if (reRead === 'torn' || reRead === 'conflict') {
            if (await holdTornOrConflict(reRead)) return 'continue'
            found = undefined
            return 'ready'
          }
          if (reRead !== undefined && 'pending' in reRead) {
            const ownUncertain = this.uncertainSources.get(path) === source.size
            const hasForeignActive = (reRead.activeBy ?? []).some(by => by !== this.mark)
            const hasCertainActive = (reRead.nonUncertainBy ?? []).some(by => by !== this.mark)
            if (held === undefined && trigger !== 'force' && (ownUncertain || reRead.pending.some(by => by !== this.mark))) {
              const msg =
                !hasCertainActive && (ownUncertain || reRead.uncertain === true)
                  ? `a replay of ${name} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`
                  : `a replay of ${name} sent rows and has recorded no outcome; if that session stopped, /bqaa-backfill force replays the file afresh`
              this.noteHeld(report, trigger, msg, path, hasForeignActive, hasCertainActive)
              report.skippedFiles += 1
              if (kindOf(name) !== 'rejected') tally.waiting += 1
              return 'continue'
            }
            found = undefined
            return 'ready'
          }
          found = reRead
          return 'ready'
        }
        if (held !== undefined && held.supersededUnaccounted?.retired === true) {
          supersededRetired = held.supersededUnaccounted
          forceV2ForUnverifiedRetired = true
          if (found !== undefined && !('pending' in found) && Writer.matchesSupersededRecord(found.journal, supersededRetired)) {
            if ((await resolveSupersededJournal(supersededRetired)) === 'continue') continue
          }
        } else if (
          held === undefined &&
          found !== undefined &&
          !('pending' in found) &&
          Writer.retiredLacksDeliveryProof(found.journal) &&
          source.size > 0 &&
          source.size <= HOST_FILE_BYTES
        ) {
          let replayUnverifiedRetired = false
          let hasDifferentChildGen = false
          let childParentName: string | null = null
          let deferredToParent = false
          let waitForHeldParent = false
          let holdParentLookupError: string | undefined
          try {
            const rawChild = await this.io.readFile(path)
            if (rawChild !== '' && utf8Length(rawChild) === source.size) {
              const parsedChild = parseFile(rawChild)
              const parentName = parsedChild.complete && parsedChild.parent !== null ? baseOf(parsedChild.parent) : null
              childParentName = parentName
              if (parentName !== null && parentName !== name) {
                if (isSourceLive(parentName) && pendingLiveFiles.has(parentName) && !deferredChildren.has(name)) {
                  deferredToParent = true
                } else if (heldParents.has(parentName) || leased.includes(parentName)) {
                  waitForHeldParent = true
                } else {
                  let parentLeasedByOther = false
                  if (isSourceLive(parentName)) {
                    try {
                      const pLease = (await this.io.storeGet(`lease:${destinationDir(tableRef(c))}/${parentName}`)) as
                        | { by?: string; holder?: string; until?: number }
                        | undefined
                      if (
                        pLease &&
                        typeof pLease.until === 'number' &&
                        pLease.until > this.io.now() &&
                        (pLease.by !== me || (typeof pLease.holder === 'string' && pLease.holder !== '' && pLease.holder !== this.mark))
                      ) {
                        parentLeasedByOther = true
                      }
                    } catch {
                      // No store: fall through to journal slot & done-mark inspection.
                    }
                  }
                  if (parentLeasedByOther) {
                    waitForHeldParent = true
                  } else {
                    const pSource = { ...sourceFor(dir, parentName, -1, c), live: false }
                    const hasUnverifiedAdoption = (j: Partial<Journal> | undefined): boolean =>
                      j !== undefined &&
                      Array.isArray(j.unverifiedAdopted) &&
                      j.unverifiedAdopted.some(u => typeof u === 'string' && baseOf(u) === name)
                    const hasDiffGenAdoption = (j: Partial<Journal> | undefined): boolean =>
                      j !== undefined &&
                      Array.isArray(j.diffGenAdopted) &&
                      j.diffGenAdopted.some(u => typeof u === 'string' && baseOf(u) === name)
                    const hasPendingParentWork = (j: Partial<Journal> | undefined): boolean =>
                      j !== undefined &&
                      (normalizeReconciled(j.pendingReconcile, true).some(r => r.name === name) ||
                        normalizeStagedRefs(j.stagedFiles).some(s => s.replaces === name))
                    // Read store slots BEFORE live listDir -> doneMarksAll so concurrent
                    // retirement writing done mark + deleting store stays linearizable.
                    const [pv2, pv1] = await Promise.all([
                      this.readJournalSlotAll(pSource.v2RecordKey, pSource.v2RecordFiles),
                      this.readJournalSlotAll(pSource.recordKey, pSource.recordFiles),
                    ])
                    const pSlotJournals = [pv2.stored, ...pv2.filed, pv1.stored, ...pv1.filed]
                    if (isSourceLive(parentName) && pSlotJournals.some(hasPendingParentWork)) {
                      waitForHeldParent = true
                    } else {
                      replayUnverifiedRetired = pSlotJournals.some(hasUnverifiedAdoption)
                      let liveEntries: readonly DirEntry[] | undefined
                      let pDoneRecords: Partial<Journal>[] = []
                      let pDoneTorn = false
                      const needsHoldCheck = trigger !== 'force' || emptiedInRun.has(parentName)
                      if (!replayUnverifiedRetired || needsHoldCheck) {
                        liveEntries = await this.io.listDir(dir)
                        const pDoneAll = await this.doneMarksAll(pSource, liveEntries)
                        pDoneRecords = pDoneAll.records
                        if (pDoneAll.torn) pDoneTorn = true
                        if (!replayUnverifiedRetired) {
                          replayUnverifiedRetired = pDoneAll.records.some(hasUnverifiedAdoption)
                        }
                        if (!replayUnverifiedRetired && pDoneAll.torn) {
                          holdParentLookupError = `cannot inspect parent record for unverified child ${name}: torn completion mark for ${parentName}`
                        }
                      }
                      const foundRecord = found.journal
                      const foundMarkBy = found.markBy
                      const foundFates = typeof foundRecord.fates === 'string' ? foundRecord.fates : ''
                      const foundRetiredAt =
                        typeof foundRecord.retiredAt === 'number' && Number.isFinite(foundRecord.retiredAt)
                          ? foundRecord.retiredAt
                          : undefined
                      const childDigest = fnv1a(rawChild)
                      const hasTornParentSlot =
                        pv1.tornSizes.length > 0 ||
                        pv2.tornSizes.length > 0 ||
                        pSlotJournals.some(s => s !== undefined && (typeof s !== 'object' || s === null || Array.isArray(s)))
                      const allParentRecs = [...pSlotJournals, ...pDoneRecords].filter(
                        (r): r is Partial<Journal> => r !== undefined && typeof r === 'object' && r !== null && !Array.isArray(r),
                      )
                      const isValidDiffGenAdoption = (j: Partial<Journal>): boolean => {
                        if (pDoneTorn || hasTornParentSlot || !hasDiffGenAdoption(j)) return false
                        const jSeq = seqOf(j)
                        const jRetiredAt = typeof j.retiredAt === 'number' && Number.isFinite(j.retiredAt) ? j.retiredAt : undefined
                        if (
                          allParentRecs.some(other => {
                            if (other === j || other.retired !== true || hasDiffGenAdoption(other)) return false
                            const otherRetiredAt =
                              typeof other.retiredAt === 'number' && Number.isFinite(other.retiredAt) ? other.retiredAt : undefined
                            return (
                              seqOf(other) > jSeq ||
                              j.retired !== true ||
                              jRetiredAt === undefined ||
                              otherRetiredAt === undefined ||
                              otherRetiredAt >= jRetiredAt
                            )
                          })
                        ) {
                          return false
                        }
                        if (
                          jRetiredAt !== undefined &&
                          (foundRetiredAt === undefined || foundRetiredAt > jRetiredAt)
                        ) {
                          return false
                        }
                        const ref = normalizeStagedRefs(j.deliverableRefs).find(r => r.name === name)
                        if (ref === undefined) return false
                        if (ref.size < 0 || ref.size !== source.size || ref.fnv1a === '' || ref.fnv1a !== childDigest) {
                          return false
                        }
                        if (ref.observedRetiredSeq === undefined || ref.observedRetiredFates === undefined) return false
                        if (seqOf(foundRecord) !== ref.observedRetiredSeq) return false
                        if (ref.observedRetiredAt !== foundRetiredAt) return false
                        if (foundFates !== ref.observedRetiredFates) return false
                        if (ref.observedMarkBy !== foundMarkBy) return false
                        return true
                      }
                      hasDifferentChildGen = allParentRecs.some(isValidDiffGenAdoption)
                      if (replayUnverifiedRetired && needsHoldCheck && !hasDifferentChildGen) {
                        hasDifferentChildGen = await this.childHasDifferentGenEvidence(
                          dir,
                          name,
                          source.size,
                          childDigest,
                          parsedChild,
                          found.journal,
                          c,
                          [...pSlotJournals, ...pDoneRecords],
                          liveEntries,
                          found.markBy,
                        )
                      }
                    }
                  }
                }
              }
            }
          } catch (err) {
            holdParentLookupError = `cannot inspect parent record for unverified child ${name}: ${messageOf(err)}`
          }
          if (deferredToParent) {
            deferredChildren.add(name)
            files.push(name)
            pendingLiveFiles.add(name)
            continue
          }
          if (waitForHeldParent) {
            parentWaits.push(name)
            report.skippedFiles += 1
            if (kindOf(name) !== 'rejected') tally.waiting += 1
            continue
          }
          if (holdParentLookupError !== undefined) {
            report.held ??= diagnostic(holdParentLookupError)
            report.skippedFiles += 1
            if (kindOf(name) !== 'rejected') tally.waiting += 1
            continue
          }
          if (replayUnverifiedRetired) {
            const holdDisjointUncertain =
              !hasDifferentChildGen && (trigger !== 'force' || (childParentName !== null && emptiedInRun.has(childParentName)))
            if (holdDisjointUncertain) {
              const foreign = await this.hasActiveForeignMark(source)
              this.noteHeld(
                report,
                trigger,
                `a replay of ${name} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`,
                path,
                foreign.mayBeActive,
                foreign.activeCertain,
              )
              report.skippedFiles += 1
              if (kindOf(name) !== 'rejected') tally.waiting += 1
              continue
            }
            if ((await resolveSupersededJournal(found.journal)) === 'continue') continue
          }
        }
        const resumeListed: { entries?: readonly DirEntry[] } = {}
        const known = await this.resumeRewrite(path, source, kindOf(name) ?? 'retry', held, found, trigger, v1SkippedRunIndex, resumeListed)
        let emptied = true
        if (known === 'unaccounted' && trigger !== 'force') {
          const foreign = await this.hasActiveForeignMark(source)
          this.noteHeld(
            report,
            trigger,
            `the replay record of ${name} does not match its current children; /bqaa-backfill force replays the file afresh`,
            path,
            foreign.mayBeActive,
            foreign.activeCertain,
          )
          report.skippedFiles += 1
          if (kindOf(name) !== 'rejected') tally.waiting += 1
          continue
        }
        const supersededUnaccounted =
          supersededRetired ??
          (known === 'unaccounted' && trigger === 'force' && found !== undefined && !('pending' in found) ? found.journal : undefined)
        const resumed = known === 'unaccounted' ? undefined : known
        if (resumed !== undefined) {
          if (supersededRetired !== undefined) {
            resumed.supersededUnaccounted ??= supersededRetired
            resumed.useV2 = true
          }
          const unwrittenUncertain = resumed.files.filter(f => f.uncertain && f.text !== null)
          let done = false
          try {
            done = await this.writeOut(
              path,
              resumed,
              c,
              parentIndex,
              emptiedInRun,
              evictV1SkippedStash,
              resumed.dir === dir ? resumeListed.entries : undefined,
            )
          } finally {
            for (const f of unwrittenUncertain) {
              if (f.text === null) {
                this.noteHeld(
                  report,
                  trigger,
                  `a replay of ${baseOf(f.path)} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`,
                  f.path,
                )
              }
            }
            if (!done && this.rewrites.has(path) && resumed.files.some(f => f.uncertain && f.text !== null)) {
              this.noteHeld(
                report,
                trigger,
                `a replay of ${name} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`,
                path,
              )
            }
          }
          if (done) {
            emptiedInRun.add(name)
            parentIndex.delete(name)
          } else {
            const heldNow = this.currentScanHeld.get(path)
            if (heldNow !== undefined) {
              report.held ??= heldNow.reason
              report.heldFiles = this.currentScanHeld.size
            }
          }
          if (!done && resumed.deferredByLease === true) {
            heldParents.add(name)
            report.skippedFiles += 1
            if (kindOf(name) !== 'rejected') tally.waiting += 1
            emptied = true
          } else {
            emptied = done
            // What it wrote out waits for the next replay.
            if (resumed.waits) tally.waiting += 1
            report.files += 1
            report.rowsLeft += [...resumed.fates].filter(fate => fate !== 'L').length
            report.rowsRefused += [...resumed.fates].filter(fate => fate === 'R').length
          }
        } else {
          // Emptied meanwhile (another writer finished it): nothing to do.
          const text = await this.io.readFile(path)
          const parsed = parseFile(text)
          if (text !== '' && !parsed.complete) {
            // Still being written, or left part-written: none of it is read,
            // and, for a lease's time from its last write (`writtenSince`),
            // its table stays due, so the paced replays read it again and
            // send it once its completion record is there.
            report.incompleteFiles.push(name)
            if (kindOf(name) !== 'rejected' && this.io.now() - this.writtenSince(path, stamps.get(name)) < WRITE_PENDING_MS) tally.waiting += 1
          } else if (text !== '' && utf8Length(text) !== source.size) {
            // Written further since it was listed (a write that had not
            // finished then): its record, and every mark, go by the size the
            // listing gave, so it waits for the next replay to list it whole.
            report.held ??= diagnostic(`${name} changed while it was read; it waits for the next replay`)
            report.skippedFiles += 1
            if (kindOf(name) !== 'rejected') tally.waiting += 1
          } else if (text === '') {
            this.uncertainSources.delete(path)
            for (const w of [...this.before, this]) w.activeSendingMarks.delete(path)
            emptiedInRun.add(name)
            // Emptied since it was listed: by another writer, which writes
            // its done mark first, or by a write that starts it over, still
            // under way. With no done mark beside it, it waits.
            if (kindOf(name) !== 'rejected' && !(await this.io.listDir(dir)).some(x => x.size > 0 && doneMarkerOf(x.name, name) !== null)) tally.waiting += 1
          } else {
            this.seenSince.delete(path)
            const liveDigest = fnv1a(text)
            if (guardSkipIndices !== undefined && (guardSkipFnv1a === undefined || liveDigest !== guardSkipFnv1a)) {
              guardSkipIndices = undefined
              guardSkipFnv1a = undefined
            }
            const parentName = parsed.parent === null ? null : baseOf(parsed.parent)
            const effectiveParent = parentName ?? stagedForParent ?? null
            fileParent.set(name, parentName ?? '')
            parentIndex.set(name, { size: source.size, parent: parentName })
            if (trigger === 'force' && effectiveParent !== null && isSourceLive(effectiveParent) && pendingLiveFiles.has(effectiveParent) && !deferredChildren.has(name)) {
              // On forced replay, process a live parent before its live child
              // (or standalone staged replacement) so overlapping rows
              // reconcile or staged writes clean up against the parent first.
              deferredChildren.add(name)
              files.push(name)
              pendingLiveFiles.add(name)
              continue
            }
            if (trigger === 'force' && effectiveParent !== null && heldParents.has(effectiveParent)) {
              // When the parent was held in this scan (e.g. a sibling child
              // held a foreign lease or mutated during backup staging), do not
              // let its other children race ahead and skip parent reconciliation.
              parentWaits.push(name)
              report.skippedFiles += 1
              if (kindOf(name) !== 'rejected') tally.waiting += 1
              continue
            }
            // If a same-size v1 record (unretired or retired companion file) from
            // an earlier equal-size generation (`sourceFnv1a !== liveDigest`) still
            // protects a live child on disk, defer once behind runnable written
            // children so `v1` can clear before dispatch; if `0.1.3` itself would
            // still see an unretired earlier-digest v1 checkpoint with an
            // unwritten part AND a live written child, hold cleanly until that
            // child clears; otherwise proceed with `useV2 = true` forced so
            // `v1ShadowNeeded` keeps new leftovers standalone and `markDone`
            // carries the live child without exposing `name` to a `0.1.3 auto`
            // scan or deadlocking.
            let forceV2ForProtectedV1 = false
            if (source.size > 0 && hadInitialRecord) {
              let v1WrittenLiveChildren: string[] = []
              let unwrittenEarlierV1Children: string[] = []
              let effUnwrittenV1: Partial<Journal> | undefined
              let v1InspectFailed = false
              try {
                const [v1SlotNow, v1DoneNow] = await Promise.all([
                  this.readJournalSlotAll(source.recordKey, source.recordFiles, source.live),
                  this.doneMarksAll({ ...source, fnv1a: undefined, strictFnv1a: undefined }, companions.get(name) ?? []),
                ])
                const v1Records = [v1SlotNow.stored, ...v1SlotNow.filed].filter((r): r is Partial<Journal> => r !== undefined)
                if (v1SlotNow.tornSizes.some(sz => sz === null || sz === source.size)) {
                  forceV2ForProtectedV1 = true
                }
                const seenWrittenV1Children = new Set<string>()
                for (const r of v1Records) {
                  const isEarlierDigestV1 =
                    r.size === source.size &&
                    typeof r.sourceFnv1a === 'string' &&
                    r.sourceFnv1a !== '' &&
                    r.sourceFnv1a !== liveDigest
                  const isSupersededSameSizeV1 = supersededUnaccounted !== undefined && r.size === source.size
                  if (isEarlierDigestV1 || isSupersededSameSizeV1) {
                    const written = writtenOf(r)
                    const rFileBasenames = new Set<string>()
                    if (Array.isArray(r.files)) {
                      r.files.forEach((f, idx) => {
                        if (typeof f !== 'string' || f === '') return
                        const childName = baseOf(f)
                        if (childName === '') return
                        rFileBasenames.add(childName)
                        if (childName === name || !isSourceLive(childName)) return
                        forceV2ForProtectedV1 = true
                        if (isEarlierDigestV1 && written[idx] === true) {
                          seenWrittenV1Children.add(childName)
                        }
                      })
                    }
                    const pendingNames = new Set(normalizeReconciled(r.pendingReconcile, true).map(p => p.name))
                    for (const childName of journalChildNames(r)) {
                      if (childName === '' || childName === name || !isSourceLive(childName)) continue
                      forceV2ForProtectedV1 = true
                      if (isEarlierDigestV1 && !pendingNames.has(childName) && !rFileBasenames.has(childName)) {
                        seenWrittenV1Children.add(childName)
                      }
                    }
                  }
                }
                effUnwrittenV1 = effectiveUnretiredEarlierV1(source.size, liveDigest, v1SlotNow, v1DoneNow.records)
                if (effUnwrittenV1 !== undefined) {
                  for (const cn of writtenChildrenOfV1(effUnwrittenV1, name)) {
                    if (isSourceLive(cn)) {
                      unwrittenEarlierV1Children.push(cn)
                      seenWrittenV1Children.add(cn)
                    }
                  }
                }
                v1WrittenLiveChildren = [...seenWrittenV1Children]
              } catch {
                v1InspectFailed = true
              }
              if (v1InspectFailed) {
                this.noteHeld(
                  report,
                  trigger,
                  `cannot inspect prior replay record of ${name}; it waits for the next replay`,
                  path,
                )
                report.skippedFiles += 1
                if (kindOf(name) !== 'rejected') tally.waiting += 1
                continue
              }
              if (v1WrittenLiveChildren.length > 0) {
                // Stage skipped-row stashes BEFORE releasing the parent lease on
                // first deferral so a legacy `0.1.3` writer preempting between
                // visit 1 and visit 2 can never retire `name` and lose rows that
                // `0.1.3` skips (`'L'` rows and `written[j] === true` parts).
                if (unwrittenEarlierV1Children.length > 0 && effUnwrittenV1 !== undefined) {
                  const stageErr = await this.stageV1SkippedBackups(
                    dir,
                    name,
                    source.size,
                    liveDigest,
                    parsed,
                    kindOf(name) ?? 'retry',
                    effUnwrittenV1,
                    c,
                    registerV1SkippedStash,
                    legacyName => {
                      const legacyPath = joinPath(dir, legacyName)
                      emptiedInRun.add(legacyName)
                      listed.set(legacyName, 0)
                      there.delete(legacyPath)
                      pendingLiveFiles.delete(legacyName)
                      parentIndex.delete(legacyName)
                      this.deleteHeldPath(legacyPath)
                      this.currentScanHeld.delete(legacyPath)
                    },
                    evictV1SkippedStash,
                  )
                  if (stageErr !== null) {
                    keepParentLease = true
                    const errMsg = `could not stage skipped-row backup for ${name}: ${stageErr}`
                    this.recordError(errMsg)
                    report.error ??= diagnostic(errMsg)
                    report.skippedFiles += 1
                    if (kindOf(name) !== 'rejected') tally.waiting += 1
                    continue
                  }
                }
                const hasPendingV1Child = v1WrittenLiveChildren.some(cn => pendingLiveFiles.has(cn))
                if (hasPendingV1Child && !deferredForV1Child.has(name)) {
                  deferredForV1Child.add(name)
                  files.push(name)
                  pendingLiveFiles.add(name)
                  continue
                }
                // When the effective `0.1.3`-visible earlier-digest same-size v1
                // record is unretired and has BOTH a live written child AND an
                // unwritten part (`written[i] === false`), hold without
                // dispatching so a post-dispatch v2 persistence failure cannot
                // leave `0.1.3` to rebuild the unwritten part from the new
                // parent's bytes and duplicate rows without insert IDs.
                if (unwrittenEarlierV1Children.length > 0) {
                  const firstChild =
                    (!kinds.includes('rejected') ? unwrittenEarlierV1Children.find(cn => kindOf(cn) === 'rejected') : undefined) ??
                    (unwrittenEarlierV1Children[0] as string)
                  const childHeld = this.currentScanHeld.get(joinPath(dir, firstChild)) ?? this.heldPaths.get(joinPath(dir, firstChild))
                  const mayBeActive = childHeld?.mayBeActive === true
                  const activeCertain = childHeld?.activeCertain === true
                  const needsExplicitRejected = kindOf(firstChild) === 'rejected' && !kinds.includes('rejected')
                  const v1HoldMsg = needsExplicitRejected
                    ? `prior replay record of ${name} still protects live rejected child ${firstChild}; run /bqaa-backfill to clear ${firstChild} first`
                    : `prior replay record of ${name} still protects live child ${firstChild}; waiting until ${firstChild} clears`
                  this.noteHeld(report, trigger, v1HoldMsg, path, mayBeActive, activeCertain)
                  report.skippedFiles += 1
                  if (kindOf(name) !== 'rejected') tally.waiting += 1
                  continue
                }
              }
            }
            if (parentName === null && stagedForParent !== undefined && guardApprovedParent !== stagedForParent && isSourceLive(stagedForParent)) {
              const stagedParentSize = listed.get(stagedForParent) ?? 0
              if (stagedParentSize > 0) {
                try {
                  const stagedParentJournal = (
                    await this.readLiveJournal(joinPath(dir, stagedForParent), sourceFor(dir, stagedForParent, stagedParentSize, c))
                  ).found
                  const blockedByLiveParent =
                    stagedParentJournal === undefined ||
                    stagedParentJournal === 'torn' ||
                    stagedParentJournal === 'conflict' ||
                    'pending' in stagedParentJournal ||
                    stagedParentJournal.journal.retired !== true
                  if (blockedByLiveParent) {
                    parentWaits.push(name)
                    report.skippedFiles += 1
                    if (kindOf(name) !== 'rejected') tally.waiting += 1
                    continue
                  }
                } catch {
                  parentWaits.push(name)
                  report.skippedFiles += 1
                  if (kindOf(name) !== 'rejected') tally.waiting += 1
                  continue
                }
              }
            }
            const parentSize = parentName !== null && isSourceLive(parentName) ? (listed.get(parentName) ?? 0) : 0
            const rawFate =
              parentName === null || guardApprovedParent === parentName
                ? 'go'
                : await this.parentFate(dir, parentName, path, parentSize, c)
            const hasLiveOrWrittenGrandchild =
              supersededUnaccounted !== undefined &&
              Array.isArray(supersededUnaccounted.files) &&
              supersededUnaccounted.files.length > 0 &&
              (writtenOf(supersededUnaccounted).some(Boolean) ||
                supersededUnaccounted.files.some(f => typeof f === 'string' && (listed.get(baseOf(f)) ?? 0) > 0))
            let parentAccountedKeys: ReadonlySet<string> | undefined
            let breakWrittenChildDeadlock = rawFate === 'wait-pending' && trigger === 'force' && hasLiveOrWrittenGrandchild
            if (breakWrittenChildDeadlock && parentName !== null) {
              const parentPath = joinPath(dir, parentName)
              const liveRewrite = this.rewrites.get(parentPath)
              if (liveRewrite?.accountedRowKeys !== undefined) {
                parentAccountedKeys = liveRewrite.accountedRowKeys
              } else if (parentSize > 0 && parentSize <= HOST_FILE_BYTES) {
                try {
                  const parentRaw = await this.io.readFile(parentPath)
                  const parsedParent = parseFile(parentRaw)
                  if (parsedParent.complete && utf8Length(parentRaw) === parentSize) {
                    parentAccountedKeys = new Set(parsedParent.lines.map((line, i) => parentRowIdentity(line, parentName, i)))
                  } else {
                    breakWrittenChildDeadlock = false
                  }
                } catch {
                  breakWrittenChildDeadlock = false
                }
              } else {
                breakWrittenChildDeadlock = false
              }
            }
            const fate = breakWrittenChildDeadlock ? 'go' : rawFate === 'wait-pending' ? 'wait' : rawFate
            if (fate === 'wait') {
              // Written by a replay of another file whose record does not have
              // it as written yet: it waits until that replay is finished.
              parentWaits.push(name)
              report.skippedFiles += 1
              if (kindOf(name) !== 'rejected') tally.waiting += 1
            } else if (fate === 'drop') {
              // A late copy of a file another session's outcome left, which
              // the outcome its parent was done by does not name: those rows
              // that outcome has. It is emptied, and none of it goes.
              emptied = await this.emptyCopy(path)
              if (emptied) {
                emptiedInRun.add(name)
                parentIndex.delete(name)
                this.deleteHeldPath(path)
                this.currentScanHeld.delete(path)
              }
            } else if (fate === 'ambiguous' && trigger !== 'force') {
              // Conflicting parent records disagree without naming this child:
              // preserve the child untouched and report the ambiguity rather
              // than dropping potential unsent rows.
              this.noteHeld(
                report,
                trigger,
                `conflicting replay records exist for ${parentName}, so ${name} is preserved; /bqaa-backfill force replays the file afresh`,
                path,
              )
              report.skippedFiles += 1
              if (kindOf(name) !== 'rejected') tally.waiting += 1
            } else {
              if (trigger === 'force') this.uncertainSources.delete(path)
              const mergedAccountedKeys =
                parentAccountedKeys !== undefined && guardAccountedKeys !== undefined
                  ? new Set([...parentAccountedKeys, ...guardAccountedKeys])
                  : (parentAccountedKeys ?? guardAccountedKeys)
              const fileResult = await this.backfillFile(
                dir,
                name,
                parsed,
                source,
                c,
                kinds,
                trigger,
                report,
                tally,
                parentIndex,
                supersededUnaccounted,
                emptiedInRun,
                mergedAccountedKeys,
                allowStagedFor,
                guardSkipIndices,
                liveDigest,
                forceV2ForProtectedV1 || forceV2ForChildGuard || forceV2ForUnverifiedRetired,
                evictV1SkippedStash,
                supersededUnaccounted === liveConflictDone ? liveConflictV2 : undefined,
              )
              if (fileResult === 'skipped') {
                heldParents.add(name)
                if (kindOf(name) !== 'rejected') tally.waiting += 1
                emptied = true
              } else {
                emptied = fileResult
                if (this.retiredEmpty.has(path)) {
                  emptiedInRun.add(name)
                  parentIndex.delete(name)
                }
                report.files += 1
              }
            }
          }
        }
        if (!emptied) tally.waiting += 1
      } catch (err) {
        // A file whose record could not be read or written partway (the
        // store or the disk refusing it): its rows stay, it waits for the
        // next replay, and the replay goes on with the files after it.
        if (priorHeld !== undefined && !this.heldPaths.has(path)) this.setHeldPath(path, priorHeld)
        report.held ??= diagnostic(`${name}: ${messageOf(err)}`)
        report.skippedFiles += 1
        if (kindOf(name) !== 'rejected') tally.waiting += 1
      } finally {
        if (!keepParentLease) {
          try {
            await this.io.storeDelete(leaseKey)
          } catch {
            // The lease expires on its own.
          }
        }
      }
      }
      if (
        emptiedInRun.size > 0 &&
        v1SkippedStashesByParent.size > 0 &&
        !this.replayHalted() &&
        (startedAtExit || !this.closing)
      ) {
        const beforeLen = files.length
        await reconcileV1SkippedStashes(true)
        if (files.length === beforeLen) break
      } else {
        break
      }
    }
    for (const e of recentEmpties) {
      if (this.replayHalted() || (!startedAtExit && this.closing)) break
      const emptyPath = joinPath(dir, e.name)
      if (this.io.now() - this.writtenSince(emptyPath, e.mtimeMs) < WRITE_PENDING_MS) {
        const emptyState = await isRetired(e.name)
        if (emptyState === 'aborted') break
        if (emptyState === 'unretired') {
          emptyWaiting.push(e.name)
          report.skippedFiles += 1
          tally.waiting += 1
        }
      }
    }
    // Historical record retention and orphaned v2 store reclamation always run
    // AFTER live spills so cleanup never starves waiting rows or wipes a file
    // journal that a live child still depends on.
    if (companions.size > 0 || besides.size > 0) {
      let cleanupUntil = Number.POSITIVE_INFINITY
      if (startedAtExit && this.exitReplay !== null) {
        const now = this.io.now()
        const remaining = Math.max(0, this.exitReplay.postUntil - now)
        const budget = Math.min(EXIT_CLEANUP_CAP_MS, Math.floor(remaining * EXIT_CLEANUP_SHARE))
        cleanupUntil = Math.min(this.exitReplay.postUntil, now + budget)
      }
      const cleanupStopped = (): boolean => {
        if (this.exitReplay === null) return this.closing
        if (!startedAtExit) return true
        return this.exitReplay.postCutoff.passed() || this.io.now() >= cleanupUntil
      }
      if (!cleanupStopped()) {
        const CLEANUP_ABORT = Symbol('cleanup abort')
        let cleanupAborted = false
        let fireCleanupAbort = (): void => undefined
        const cleanupAbortPromise = new Promise<typeof CLEANUP_ABORT>(resolve => {
          fireCleanupAbort = () => {
            if (cleanupAborted) return
            cleanupAborted = true
            resolve(CLEANUP_ABORT)
          }
        })
        let cleanupTimer: Timer | null = null
        if (!startedAtExit) {
          this.pendingCleanupWakeups.add(fireCleanupAbort)
        } else if (this.exitReplay !== null) {
          void this.exitReplay.postCutoff.at.then(fireCleanupAbort)
          const wait = Math.max(0, cleanupUntil - this.io.now())
          if (wait === 0) fireCleanupAbort()
          else cleanupTimer = this.io.after(wait, fireCleanupAbort)
        }
        const cleanupOp = async <T>(work: Promise<T>): Promise<T | typeof CLEANUP_ABORT> => {
          work.catch(() => undefined)
          if (cleanupAborted || cleanupStopped()) {
            fireCleanupAbort()
            return CLEANUP_ABORT
          }
          const result = await Promise.race([work, cleanupAbortPromise])
          if (cleanupAborted || cleanupStopped()) {
            fireCleanupAbort()
            return CLEANUP_ABORT
          }
          return result
        }
        try {
          const doneAt = new Map<string, number | null>()
          const retiredAt = async (of: string): Promise<number | null> => {
            const known = doneAt.get(of)
            if (known !== undefined) return known
            let at: number | null = null
            const guardParents: { parent: string; size: number }[] = []
            for (const x of companions.get(of) ?? []) {
              if (cleanupStopped()) return null
              if (x.size === 0) continue
              try {
                const raw = await cleanupOp(this.io.readFile(joinPath(dir, x.name)))
                if (raw === CLEANUP_ABORT) return null
                const kept = journalOf(raw) as (Partial<Journal> & { childGuard?: unknown; stagedFor?: unknown }) | 'torn' | undefined
                if (kept !== undefined && kept !== 'torn') {
                  if (typeof kept.retiredAt === 'number') at = Math.max(at ?? kept.retiredAt, kept.retiredAt)
                  else if (kept.childGuard === true && typeof kept.stagedFor === 'string' && kept.stagedFor !== '' && typeof kept.size === 'number' && kept.size > 0) {
                    guardParents.push({ parent: baseOf(kept.stagedFor), size: kept.size })
                  }
                }
              } catch {
                // Not read: no time from it.
              }
            }
            if (at === null && (listed.get(of) ?? 0) === 0 && guardParents.length > 0) {
              for (const gp of guardParents) {
                for (const px of companions.get(gp.parent) ?? []) {
                  if (cleanupStopped()) return null
                  if (px.size === 0) continue
                  try {
                    const pRaw = await cleanupOp(this.io.readFile(joinPath(dir, px.name)))
                    if (pRaw === CLEANUP_ABORT) return null
                    const pj = journalOf(pRaw)
                    if (
                      pj !== undefined &&
                      pj !== 'torn' &&
                      pj.retired === true &&
                      typeof pj.retiredAt === 'number' &&
                      normalizeReconciled(pj.reconciled).some(r => r.name === of && r.size === gp.size)
                    ) {
                      at = Math.max(at ?? pj.retiredAt, pj.retiredAt)
                    }
                  } catch {
                    // Best-effort fallback to parent retiredAt for legacy childGuard marks.
                  }
                }
              }
            }
            doneAt.set(of, at)
            return at
          }
          // Lazily refresh the directory listing before deleting any parent
          // evidence so a late child written while an unrelated request was in
          // flight (or while cleanup reads are running) is never overlooked.
          let freshListed: Map<string, number> | null = null
          let freshMtimes: Map<string, number | undefined> = new Map()
          let freshMarksBySource: Map<string, string[]> = new Map()
          let freshListFailed = false
          let liveSourceRemains = false
          let liveParentsChecked = false
          let liveParentsIncomplete = false
          const liveParents = new Set<string>()
          const verifiedLiveFiles = new Set<string>()
          const verifiedMarkFiles = new Set<string>()
          let freshListedAt = 0
          const RACY_MTIME_MS = 2_000
          const isMtimeSettledAt = (mtimeMs: number | undefined, anchorMs: number): boolean =>
            mtimeMs !== undefined && mtimeMs > 0 && mtimeMs <= anchorMs - RACY_MTIME_MS
          const ensureFreshListing = async (): Promise<boolean> => {
            if (freshListed !== null) return true
            if (freshListFailed) return false
            try {
              const listedAt = this.io.now()
              const latest = await cleanupOp(this.io.listDir(dir))
              if (latest === CLEANUP_ABORT) {
                freshListFailed = true
                return false
              }
              const map = new Map<string, number>()
              const mtimes = new Map<string, number | undefined>()
              const marks = new Map<string, string[]>()
              for (const entry of latest) {
                if (entry.kind === undefined || entry.kind === 'file') {
                  map.set(entry.name, entry.size)
                  mtimes.set(entry.name, entry.mtimeMs)
                  if (entry.size > 0 && (kindOf(entry.name) !== null || v1SkipStashOf(entry.name) !== null)) {
                    liveSourceRemains = true
                  } else if (entry.size > 0) {
                    const of = recordOf(entry.name)
                    if (of !== null && markerOf(entry.name, of) !== null) {
                      const list = marks.get(of)
                      if (list) list.push(entry.name)
                      else marks.set(of, [entry.name])
                    }
                  }
                }
              }
              freshListedAt = listedAt
              freshListed = map
              freshMtimes = mtimes
              freshMarksBySource = marks
              return true
            } catch {
              freshListFailed = true
              return false
            }
          }
          const isFreshLive = (n: string): boolean => (freshListed !== null ? (freshListed.get(n) ?? 0) > 0 : isSourceLive(n))
          const hasLiveChild = (stored: unknown): boolean => {
            if (stored === null || typeof stored !== 'object') return false
            const j = stored as Partial<Journal>
            if (Array.isArray(j.files) && j.files.some(f => typeof f === 'string' && isFreshLive(baseOf(f)))) return true
            if (normalizeStaged(j.stagedFiles).some(f => isFreshLive(f))) return true
            if (normalizeBackups(j.backupFiles).some(b => isFreshLive(b.name))) return true
            if (normalizeReconciled(j.reconciled).some(r => isFreshLive(r.name))) return true
            if (normalizeReconciled(j.pendingReconcile, true).some(r => isFreshLive(r.name))) return true
            return false
          }
          const ensureLiveParents = async (): Promise<void> => {
            if (liveParentsChecked) return
            liveParentsChecked = true
            if (!(await ensureFreshListing()) || freshListed === null) {
              liveParentsIncomplete = true
              return
            }
            if (!liveSourceRemains && freshMarksBySource.size === 0) return
            const initialAnchor = Math.min(initialListedAt, freshListedAt)
            for (const [n, sz] of freshListed) {
              if (sz <= 0) continue
              const skipOf = v1SkipStashOf(n)
              if (skipOf !== null) {
                liveParents.add(skipOf)
                if (sz > HOST_FILE_BYTES || cleanupStopped()) {
                  liveParentsIncomplete = true
                  return
                }
                try {
                  const rawStash = await cleanupOp(this.io.readFile(joinPath(dir, n)))
                  if (rawStash === CLEANUP_ABORT) {
                    liveParentsIncomplete = true
                    return
                  }
                  if (rawStash !== '') {
                    const parsedStash = parseV1SkipStash(rawStash)
                    if (parsedStash === 'torn' || parsedStash === undefined) {
                      liveParentsIncomplete = true
                      return
                    }
                    liveParents.add(parsedStash.parent)
                    for (const cand of v1SkipDeliverCandidates(parsedStash.deliverName)) liveParents.add(cand)
                    if (parsedStash.promotedName !== undefined) liveParents.add(parsedStash.promotedName)
                  }
                } catch {
                  liveParentsIncomplete = true
                  return
                }
                if (isMtimeSettledAt(freshMtimes.get(n), freshListedAt)) verifiedLiveFiles.add(n)
                continue
              }
              if (kindOf(n) === null) continue
              let sealResolved = false
              const preSize = listed.get(n)
              const freshMtime = freshMtimes.get(n)
              const stampUnchanged =
                stamps.get(n) === freshMtime && isMtimeSettledAt(freshMtime, initialAnchor)
              if (preSize === sz && !emptiedInRun.has(n) && stampUnchanged) {
                const known = fileParent.get(n)
                if (known !== undefined) {
                  if (known !== '') liveParents.add(known)
                  sealResolved = true
                }
              }
              if (!sealResolved && stampUnchanged) {
                const indexed = parentIndex.get(n)
                if (indexed !== undefined && indexed.size === sz) {
                  if (indexed.parent !== null) liveParents.add(indexed.parent)
                  sealResolved = true
                }
              }
              if (!sealResolved) {
                if (sz > HOST_FILE_BYTES || cleanupStopped()) {
                  liveParentsIncomplete = true
                  return
                }
                try {
                  const raw = await cleanupOp(this.io.readFile(joinPath(dir, n)))
                  if (raw === CLEANUP_ABORT) {
                    liveParentsIncomplete = true
                    return
                  }
                  if (raw !== '') {
                    const parsed = parseFile(raw)
                    if (!parsed.complete) {
                      liveParentsIncomplete = true
                      return
                    }
                    if (parsed.parent !== null) liveParents.add(baseOf(parsed.parent))
                  }
                } catch {
                  liveParentsIncomplete = true
                  return
                }
              }
              if (isMtimeSettledAt(freshMtime, freshListedAt)) verifiedLiveFiles.add(n)
              for (const markName of freshMarksBySource.get(n) ?? []) {
                if (cleanupStopped()) {
                  liveParentsIncomplete = true
                  return
                }
                try {
                  const rawMark = await cleanupOp(this.io.readFile(joinPath(dir, markName)))
                  if (rawMark === CLEANUP_ABORT) {
                    liveParentsIncomplete = true
                    return
                  }
                  if (rawMark === '') continue
                  const parsedMark = journalOf(rawMark) as { stagedFor?: unknown; replaces?: unknown } | 'torn' | undefined
                  if (parsedMark === 'torn') {
                    liveParentsIncomplete = true
                    return
                  }
                  if (parsedMark !== undefined) {
                    if (typeof parsedMark.stagedFor === 'string' && parsedMark.stagedFor !== '') liveParents.add(baseOf(parsedMark.stagedFor))
                    if (typeof parsedMark.replaces === 'string' && parsedMark.replaces !== '') liveParents.add(baseOf(parsedMark.replaces))
                  }
                  if (isMtimeSettledAt(freshMtimes.get(markName), freshListedAt)) verifiedMarkFiles.add(markName)
                } catch {
                  liveParentsIncomplete = true
                  return
                }
              }
            }
            // Protect retired parents referenced by any standing `childGuard`
            // mark beside an emptied child so retention always clears the
            // child's guard before deleting the parent's retired records.
            for (const [of, markNames] of freshMarksBySource) {
              if ((freshListed.get(of) ?? 0) > 0) continue
              for (const markName of markNames) {
                const by = markerOf(markName, of)
                if (by === null || !by.endsWith('g')) continue
                if (cleanupStopped()) {
                  liveParentsIncomplete = true
                  return
                }
                try {
                  const rawMark = await cleanupOp(this.io.readFile(joinPath(dir, markName)))
                  if (rawMark === CLEANUP_ABORT) {
                    liveParentsIncomplete = true
                    return
                  }
                  if (rawMark === '') continue
                  const parsedMark = journalOf(rawMark) as { childGuard?: unknown; stagedFor?: unknown } | 'torn' | undefined
                  if (parsedMark === 'torn') {
                    liveParentsIncomplete = true
                    return
                  }
                  if (parsedMark !== undefined && parsedMark.childGuard === true && typeof parsedMark.stagedFor === 'string' && parsedMark.stagedFor !== '') {
                    liveParents.add(baseOf(parsedMark.stagedFor))
                  }
                  if (isMtimeSettledAt(freshMtimes.get(markName), freshListedAt)) verifiedMarkFiles.add(markName)
                } catch {
                  liveParentsIncomplete = true
                  return
                }
              }
            }
          }
          // Re-verify per parent right before deleting its store/companion
          // records that no new, resized, mtime-changed, or racy-window
          // same-size re-parented live dead-letter file or standing mark now
          // points to `parentName`. Settled live files/marks already verified in
          // `ensureLiveParents()` with unchanged size and `mtimeMs <= freshListedAt - 2s`
          // skip redundant full-file re-reads so a pass stays O(live files).
          const MAX_CLEANUP_PARENTS_PER_PASS = 8
          const confirmDirStable = async (parentName: string): Promise<boolean> => {
            if (freshListed === null) return false
            try {
              const nowEntries = await cleanupOp(this.io.listDir(dir))
              if (nowEntries === CLEANUP_ABORT) return false
              const settleAnchor = Math.min(freshListedAt, this.io.now())
              const isSettled = (name: string, size: number, mtimeMs: number | undefined): boolean =>
                freshListed!.get(name) === size &&
                freshMtimes.get(name) === mtimeMs &&
                isMtimeSettledAt(mtimeMs, settleAnchor)
              const liveNow: { name: string; size: number; mtimeMs?: number }[] = []
              const liveNowSet = new Set<string>()
              const liveStashesNow: { name: string; size: number; mtimeMs?: number }[] = []
              const marksNow = new Map<string, { name: string; size: number; mtimeMs?: number }[]>()
              for (const entry of nowEntries) {
                if (entry.kind !== undefined && entry.kind !== 'file') continue
                if (entry.name === parentName && entry.size > 0) return false
                const skipOf = entry.size > 0 ? v1SkipStashOf(entry.name) : null
                if (skipOf !== null) {
                  if (skipOf === parentName) return false
                  if (!freshListed.has(entry.name) || freshListed.get(entry.name) !== entry.size) return false
                  const prevStashMtime = freshMtimes.get(entry.name)
                  if (prevStashMtime !== undefined && entry.mtimeMs !== undefined && prevStashMtime !== entry.mtimeMs) return false
                  liveStashesNow.push({ name: entry.name, size: entry.size, mtimeMs: entry.mtimeMs })
                  continue
                }
                if (kindOf(entry.name) !== null) {
                  if (!freshListed.has(entry.name) || (entry.size > 0 && freshListed.get(entry.name) !== entry.size)) {
                    return false
                  }
                  if (entry.size > 0) {
                    const prevMtime = freshMtimes.get(entry.name)
                    if (prevMtime !== undefined && entry.mtimeMs !== undefined && prevMtime !== entry.mtimeMs) {
                      return false
                    }
                    liveNow.push({ name: entry.name, size: entry.size, mtimeMs: entry.mtimeMs })
                    liveNowSet.add(entry.name)
                  }
                } else if (entry.size > 0) {
                  const of = recordOf(entry.name)
                  if (of !== null && markerOf(entry.name, of) !== null) {
                    const list = marksNow.get(of)
                    const item = { name: entry.name, size: entry.size, mtimeMs: entry.mtimeMs }
                    if (list) list.push(item)
                    else marksNow.set(of, [item])
                  }
                }
              }
              for (const stashFile of liveStashesNow) {
                if (stashFile.size > HOST_FILE_BYTES || cleanupStopped()) return false
                if (verifiedLiveFiles.has(stashFile.name) && isSettled(stashFile.name, stashFile.size, stashFile.mtimeMs)) continue
                const rawStash = await cleanupOp(this.io.readFile(joinPath(dir, stashFile.name)))
                if (rawStash === CLEANUP_ABORT) return false
                if (rawStash !== '') {
                  const parsedStash = parseV1SkipStash(rawStash)
                  if (parsedStash === 'torn' || parsedStash === undefined) return false
                  if (
                    parsedStash.parent === parentName ||
                    parsedStash.promotedName === parentName ||
                    v1SkipDeliverCandidates(parsedStash.deliverName).includes(parentName)
                  ) {
                    return false
                  }
                }
              }
              for (const live of liveNow) {
                if (live.size > HOST_FILE_BYTES || cleanupStopped()) return false
                if (!(verifiedLiveFiles.has(live.name) && isSettled(live.name, live.size, live.mtimeMs))) {
                  const raw = await cleanupOp(this.io.readFile(joinPath(dir, live.name)))
                  if (raw === CLEANUP_ABORT) return false
                  if (raw !== '') {
                    const parsed = parseFile(raw)
                    if (!parsed.complete) return false
                    if (parsed.parent !== null && baseOf(parsed.parent) === parentName) return false
                  }
                }
                for (const mark of marksNow.get(live.name) ?? []) {
                  if (cleanupStopped()) return false
                  if (!freshListed.has(mark.name) || freshListed.get(mark.name) !== mark.size) return false
                  const prevMarkMtime = freshMtimes.get(mark.name)
                  if (prevMarkMtime !== undefined && mark.mtimeMs !== undefined && prevMarkMtime !== mark.mtimeMs) return false
                  if (verifiedMarkFiles.has(mark.name) && isSettled(mark.name, mark.size, mark.mtimeMs)) continue
                  const rawMark = await cleanupOp(this.io.readFile(joinPath(dir, mark.name)))
                  if (rawMark === CLEANUP_ABORT) return false
                  if (rawMark === '') continue
                  const parsedMark = journalOf(rawMark) as { stagedFor?: unknown; replaces?: unknown } | 'torn' | undefined
                  if (parsedMark === 'torn') return false
                  if (parsedMark !== undefined) {
                    if (typeof parsedMark.stagedFor === 'string' && parsedMark.stagedFor !== '' && baseOf(parsedMark.stagedFor) === parentName) return false
                    if (typeof parsedMark.replaces === 'string' && parsedMark.replaces !== '' && baseOf(parsedMark.replaces) === parentName) return false
                  }
                }
              }
              for (const [of, markList] of marksNow) {
                if (liveNowSet.has(of)) continue
                for (const mark of markList) {
                  const by = markerOf(mark.name, of)
                  if (by === null || !by.endsWith('g')) continue
                  if (cleanupStopped()) return false
                  if (!freshListed.has(mark.name) || freshListed.get(mark.name) !== mark.size) return false
                  const prevMarkMtime = freshMtimes.get(mark.name)
                  if (prevMarkMtime !== undefined && mark.mtimeMs !== undefined && prevMarkMtime !== mark.mtimeMs) return false
                  if (verifiedMarkFiles.has(mark.name) && isSettled(mark.name, mark.size, mark.mtimeMs)) continue
                  const rawMark = await cleanupOp(this.io.readFile(joinPath(dir, mark.name)))
                  if (rawMark === CLEANUP_ABORT) return false
                  if (rawMark === '') continue
                  const parsedMark = journalOf(rawMark) as { childGuard?: unknown; stagedFor?: unknown } | 'torn' | undefined
                  if (parsedMark === 'torn') return false
                  if (parsedMark !== undefined && parsedMark.childGuard === true && typeof parsedMark.stagedFor === 'string' && baseOf(parsedMark.stagedFor) === parentName) {
                    return false
                  }
                }
              }
              return true
            } catch {
              return false
            }
          }
          const cleanedParents = new Set<string>()
          const readyExpired: { of: string; nonEmpty: { name: string; size: number; mtimeMs?: number }[]; storedKeysPresent: string[] }[] = []
          for (const [of, list] of companions) {
            if (cleanupStopped() || readyExpired.length >= MAX_CLEANUP_PARENTS_PER_PASS) break
            if ((listed.get(of) ?? 0) > 0) continue
            const nonEmpty = list.filter(e => e.size > 0)
            if (nonEmpty.length === 0) continue
            let allExpired = true
            for (const e of nonEmpty) {
              if (cleanupStopped()) {
                allExpired = false
                break
              }
              const at = e.mtimeMs ? e.mtimeMs : await retiredAt(of)
              if (at === null || this.io.now() - at < RETIRED_MS) {
                allExpired = false
                break
              }
            }
            if (!allExpired || cleanupStopped()) continue
            await ensureLiveParents()
            if (liveParentsIncomplete || liveParents.has(of) || isFreshLive(of) || cleanupStopped()) continue
            // Inspect ALL companion files and both store slots for this parent
            // before deleting or truncating any record: journals and retired
            // marks that any live child still depends on must stay intact together.
            let keepParent = false
            const storeKeys = [`replayed:${dest}/${of}`, `replayed:v2:${dest}/${of}`]
            const storedKeysPresent: string[] = []
            const inspectBatch = await cleanupOp(
              Promise.all([
                Promise.all(
                  nonEmpty.map(async e => {
                    try {
                      return { ok: true as const, raw: await this.io.readFile(joinPath(dir, e.name)) }
                    } catch {
                      return { ok: false as const, raw: '' }
                    }
                  }),
                ),
                Promise.all(
                  storeKeys.map(async key => {
                    try {
                      return { ok: true as const, key, stored: await this.io.storeGet(key) }
                    } catch {
                      return { ok: false as const, key, stored: undefined }
                    }
                  }),
                ),
              ]),
            )
            if (inspectBatch === CLEANUP_ABORT) break
            const [companionReads, storeReads] = inspectBatch
            for (const read of companionReads) {
              if (!read.ok) {
                keepParent = true
                break
              }
              const parsed = journalOf(read.raw)
              if (parsed === 'torn') {
                if (liveSourceRemains) {
                  keepParent = true
                  break
                }
              } else if (parsed !== undefined && hasLiveChild(parsed)) {
                keepParent = true
                break
              }
            }
            if (keepParent) continue
            for (const read of storeReads) {
              if (!read.ok) {
                keepParent = true
                break
              }
              if (read.stored !== undefined) {
                if (!isClearedSlot(read.stored) && hasLiveChild(read.stored)) {
                  keepParent = true
                  break
                }
                storedKeysPresent.push(read.key)
              }
            }
            if (keepParent || cleanupStopped()) continue
            readyExpired.push({ of, nonEmpty, storedKeysPresent })
          }
          if (readyExpired.length > 0 && !cleanupStopped()) {
            for (const { of, nonEmpty, storedKeysPresent } of readyExpired) {
              if (cleanupStopped()) break
              if (!(await confirmDirStable(of))) break
              // Delete store entries BEFORE truncating on-disk companion files so a
              // store failure or exit-cleanup cutoff never strands an orphaned v2
              // store key with no remaining done mark on disk to reclaim it.
              const v2Key = `replayed:v2:${dest}/${of}`
              let allStoreDeleted = true
              let v2Clean = !storedKeysPresent.includes(v2Key)
              if (storedKeysPresent.length > 0) {
                const deleteResults = await cleanupOp(
                  Promise.all(
                    storedKeysPresent.map(async key => {
                      try {
                        await this.io.storeDelete(key)
                        return { ok: true as const, key }
                      } catch {
                        return { ok: false as const, key }
                      }
                    }),
                  ),
                )
                if (deleteResults === CLEANUP_ABORT) {
                  allStoreDeleted = false
                } else {
                  for (const res of deleteResults) {
                    if (!res.ok) allStoreDeleted = false
                    else if (res.key === v2Key) v2Clean = true
                  }
                }
              }
              if (v2Clean) this.cleanedRetiredV2.add(v2Key)
              if (!allStoreDeleted || cleanupStopped()) continue
              const truncateResults = await cleanupOp(
                Promise.all(
                  nonEmpty.map(async e => {
                    try {
                      await this.io.writeFile(joinPath(dir, e.name), '')
                      return true
                    } catch {
                      return false
                    }
                  }),
                ),
              )
              if (truncateResults !== CLEANUP_ABORT && truncateResults.every(Boolean)) cleanedParents.add(of)
            }
          }
          // A legacy writer that retires a source only deletes `replayed:<dest>/<name>`
          // and leaves `replayed:v2:<dest>/<name>` orphaned in `$.store`. Reclaim any
          // such orphaned v2 key once a retired done mark (or a zero-byte truncated
          // done marker with no companion journal files) stands beside the emptied or
          // removed source, while never deleting a store journal that still names a
          // live child or whose parent is still referenced by a live file on disk.
          if (!cleanupStopped() && besides.size > 0) {
            const readyOrphanedV2: { of: string; v2Key: string }[] = []
            for (const [of, beside] of besides) {
              if (cleanupStopped() || readyOrphanedV2.length >= MAX_CLEANUP_PARENTS_PER_PASS) break
              if (cleanedParents.has(of) || (beside.done.length === 0 && !beside.zeroDone) || (listed.get(of) ?? 0) > 0) continue
              if (beside.done.length === 0 && beside.record) continue
              const v2Key = `replayed:v2:${dest}/${of}`
              if (this.cleanedRetiredV2.has(v2Key)) continue
              try {
                const stored = await cleanupOp(this.io.storeGet(v2Key))
                if (stored === CLEANUP_ABORT) break
                if (stored === undefined) {
                  this.cleanedRetiredV2.add(v2Key)
                  continue
                }
                await ensureLiveParents()
                if (liveParentsIncomplete || liveParents.has(of) || isFreshLive(of) || cleanupStopped()) continue
                if (!isClearedSlot(stored) && hasLiveChild(stored)) continue
                let retired = beside.done.length === 0 && beside.zeroDone && !beside.record
                for (const doneName of beside.done) {
                  if (cleanupStopped()) break
                  const raw = await cleanupOp(this.io.readFile(joinPath(dir, doneName)).catch(() => ''))
                  if (raw === CLEANUP_ABORT) {
                    retired = false
                    break
                  }
                  const kept = journalOf(raw)
                  if (kept !== undefined && kept !== 'torn' && kept.retired === true) {
                    retired = true
                    break
                  }
                }
                if (!retired || cleanupStopped()) continue
                readyOrphanedV2.push({ of, v2Key })
              } catch {
                // Best-effort cleanup; next replay retries.
              }
            }
            if (readyOrphanedV2.length > 0 && !cleanupStopped()) {
              for (const { of, v2Key } of readyOrphanedV2) {
                if (cleanupStopped()) break
                if (!(await confirmDirStable(of))) break
                try {
                  const deleted = await cleanupOp(this.io.storeDelete(v2Key))
                  if (deleted === CLEANUP_ABORT) break
                  this.cleanedRetiredV2.add(v2Key)
                } catch {
                  // Best-effort cleanup; next replay retries.
                }
              }
            }
          }
        } finally {
          this.pendingCleanupWakeups.delete(fireCleanupAbort)
          cleanupTimer?.cancel()
        }
      }
    }
    if (emptyWaiting.length > 0) report.held ??= diagnostic(`${emptyWaiting[0]} is empty, perhaps still being written; it waits for the next replay`)
    if (parentWaits.length > 0) report.held ??= diagnostic(`${parentWaits[0]} waits until the replay of the file it came from has it as written`)
    for (const lname of leased) {
      report.held ??= diagnostic(`another session's lease holds ${lname} (ten minutes at most); it waits for the next replay`)
    }
    // Another replay of this table follows by itself while rows wait: rows
    // this one left, files it did not read (another session's lease on them
    // included), files not whole or empty that a write still under way may
    // finish, or rows parked once it had begun. Rows refused here, and files
    // too large to read, never keep it going.
    if (tally.waiting > 0 || this.parked.seq !== parked) this.replayDue.add(dir)
    else this.replayDue.delete(dir)
    return finish()
  }

  // When the file `path` was last written, as far as a replay can tell: its
  // time in the listing (0, or none, gives no time), else when this writer
  // first saw it empty or not whole.
  private writtenSince(path: string, listedAt: number | undefined): number {
    if (listedAt) return listedAt
    const seen = this.seenSince.get(path)
    if (seen !== undefined) return seen
    const now = this.io.now()
    this.seenSince.set(path, now)
    return now
  }

  // A replay stops once the session is ending (unless it is session end's
  // own, until its time is up), and a recovery replay stops between requests
  // once it has sent one when rows are queued meanwhile (the flush it holds
  // sends them first). What it did not send stays due.
  private replayStops(trigger: BackfillReport['trigger'], tally: ReplayTally): boolean {
    return this.replayHalted() || (trigger === 'recovery' && tally.requests > 0 && this.queue.length > 0)
  }

  // Whether a replay sends no more: once the session is ending, or, for
  // session end's own replay, once its cutoff has passed or fewer than
  // EXIT_REPLAY_POST_MIN_MS remain before its outcome reserve.
  private replayHalted(): boolean {
    const exit = this.exitReplay
    return exit === null ? this.closing : exit.cutoff.passed() || exit.until - this.io.now() < EXIT_REPLAY_POST_MIN_MS
  }

  // A replay's token: during session end's own replay, only one at hand
  // (no token command runs), else as for a send.
  private async replayToken(): Promise<string> {
    const exit = this.exitReplay
    if (exit === null) return this.getToken()
    const token = await this.exitToken(exit.cutoff)
    if (token === null) throw new Error('no token at hand as the session ended')
    return token
  }

  // A replay's request: during session end's own replay, answered by its
  // cutoff at the latest (postCutoff on a single-batch whole file so a late
  // 200 can still commit its mark; cutoff once a rewrite/split reserve is
  // needed). Outside session end (`exit === null`), client timeouts release
  // the mark while the session stays live so recovery delivers parked files
  // once BigQuery answers again, and hold the mark if shutdown began while the
  // request was in flight (and wake at replayAtExit's cutoff so multi-batch
  // splits can commit confirmed rows within the exit reserve).
  private async replayPost(url: string, body: string, token: string, timeoutMs: number, needsReserve = false): Promise<HttpAnswer | { error: string; uncertain?: boolean }> {
    const exit = this.exitReplay
    if (exit === null) {
      let cut = false
      let fireCut = (): void => undefined
      const cutAt = new Promise<void>(resolve => {
        fireCut = () => {
          if (cut) return
          cut = true
          resolve()
        }
      })
      const onExitMarks = (marks: ReplayExitMarks): void => {
        const mark = needsReserve ? marks.replay : marks.replayPost
        if (mark.passed()) fireCut()
        else void mark.at.then(fireCut)
      }
      if (this.activeExitMarks !== null) onExitMarks(this.activeExitMarks)
      else this.pendingReplayWakeups.add(onExitMarks)
      try {
        const answer = await this.post(url, body, token, timeoutMs, {
          mark: { at: cutAt, passed: () => cut },
          message: 'no answer before the session ended',
          uncertainOnTimeout: false,
        })
        if ('error' in answer) {
          if (answer.uncertain === true) return { error: answer.error, uncertain: true }
          return answer.timedOut && (this.closing || this.exitReplay !== null) ? { error: answer.error, uncertain: true } : { error: answer.error }
        }
        return answer
      } finally {
        this.pendingReplayWakeups.delete(onExitMarks)
      }
    }
    const deadline = needsReserve ? exit.until : exit.postUntil
    const mark = needsReserve ? exit.cutoff : exit.postCutoff
    if (this.replayHalted() || mark.passed() || deadline - this.io.now() <= 0) return { error: 'no answer before the session ended' }
    return this.post(url, body, token, Math.max(1, Math.min(timeoutMs, deadline - this.io.now())), { mark, message: 'no answer before the session ended' })
  }

  // Inspects a file skipped on early scan stop (only when `companions` already
  // lists an `outcome-*` / `outcome2-*` companion for it) so a fresh `-p`
  // process still counts standing held marks in `heldNoticeInfo()` with O(1)
  // work per skipped file and parity with full-scan deduplication.
  private async seedSkippedHeld(
    dir: string,
    name: string,
    size: number,
    c: Config,
    companions: ReadonlyMap<string, readonly { name: string; kind: string; size: number }[]>,
    listed: ReadonlyMap<string, number>,
    trigger: BackfillReport['trigger'],
    inspectedSkipped: Map<string, 'covered' | 'handled'>,
    startedAtExit = this.exitReplay !== null,
  ): Promise<'covered' | 'handled'> {
    const skippedPath = joinPath(dir, name)
    const cached = inspectedSkipped.get(skippedPath)
    if (cached !== undefined) return cached
    if (this.rewrites.has(skippedPath) || this.heldPaths.get(skippedPath)?.activeCertain === true) {
      inspectedSkipped.set(skippedPath, 'handled')
      return 'handled'
    }
    const SKIP_ABORTED = Symbol('skipped discovery aborted')
    const abortedNow = (): boolean => (startedAtExit ? this.exitReplay !== null && this.exitReplay.postCutoff.passed() : this.closing)
    if (abortedNow()) return 'handled'
    inspectedSkipped.set(skippedPath, 'handled')
    let wakeAbort = (): void => undefined
    let abortPromise: Promise<typeof SKIP_ABORTED> | null = null
    if (!startedAtExit) {
      abortPromise = new Promise<typeof SKIP_ABORTED>(resolve => {
        wakeAbort = () => resolve(SKIP_ABORTED)
      })
      this.pendingCleanupWakeups.add(wakeAbort)
    } else if (this.exitReplay !== null) {
      abortPromise = this.exitReplay.postCutoff.at.then((): typeof SKIP_ABORTED => SKIP_ABORTED)
    }
    const bounded = async <T>(start: () => Promise<T>, onError?: () => T): Promise<T | typeof SKIP_ABORTED> => {
      if (abortedNow()) return SKIP_ABORTED
      const op = Promise.resolve()
        .then(start)
        .catch(() => (onError ? onError() : (SKIP_ABORTED as typeof SKIP_ABORTED)))
      if (abortPromise === null) return op
      return Promise.race([op, abortPromise])
    }
    try {
      const recordHeld = (targetPath: string, message: string, mayBeActive = false, activeCertain = false): void => {
        const cleanMsg = diagnostic(message)
        const prev = this.heldPaths.get(targetPath)
        const prevActive = prev?.mayBeActive === true
        const prevCertain = prev?.activeCertain === true
        if (prev !== undefined && ((prevCertain && !activeCertain) || (prevActive && !mayBeActive))) {
          return
        }
        const nextActive = prevActive || mayBeActive
        const nextCertain = prevCertain || activeCertain
        const nextMsg = prev !== undefined && !nextActive && !nextCertain ? prev.reason : cleanMsg
        this.setHeldPath(targetPath, { reason: nextMsg, mayBeActive: nextActive, ...(nextCertain ? { activeCertain: true } : {}) })
        const active = this.hasActiveHeldIn(dir)
        this.inProgressHeld = {
          files: Math.max(this.inProgressHeld.files, this.heldCountIn(dir)),
          reason: this.inProgressHeld.reason ?? nextMsg,
          trigger: this.inProgressHeld.trigger ?? trigger,
          mayBeActive: active,
        }
      }
      const me = this.sessionId() ?? 'unknown'
      const leaseRes = await bounded(
        () => this.io.storeGet(`lease:${destinationDir(tableRef(c))}/${name}`) as Promise<{ by?: string; until?: number } | undefined>,
        () => undefined,
      )
      if (leaseRes === SKIP_ABORTED) return 'handled'
      if (leaseRes && typeof leaseRes.until === 'number' && leaseRes.until > this.io.now() && leaseRes.by !== me) {
        recordHeld(skippedPath, `another session's lease holds ${name} (ten minutes at most); it waits for the next replay`, true, true)
        return 'handled'
      }
      const companionEntries = companions.get(name) ?? []
      if (companionEntries.length === 0) return 'handled'
      const source = sourceFor(dir, name, size, c)
      let liveDigest: string | undefined
      let rawReadState: 'unread' | 'ok' | 'empty' | 'mismatch-or-error' = 'unread'
      const ensureLiveDigest = async (): Promise<'ok' | 'empty' | 'mismatch-or-error' | typeof SKIP_ABORTED> => {
        if (rawReadState !== 'unread') return rawReadState
        if (size <= 0 || size > HOST_FILE_BYTES) {
          rawReadState = 'mismatch-or-error'
          return rawReadState
        }
        const rawSkipped = await bounded<string | null>(
          () => this.io.readFile(skippedPath),
          () => null,
        )
        if (rawSkipped === SKIP_ABORTED) return SKIP_ABORTED
        if (rawSkipped === null) {
          rawReadState = 'mismatch-or-error'
        } else if (rawSkipped === '') {
          rawReadState = 'empty'
        } else if (utf8Length(rawSkipped) === size) {
          liveDigest = fnv1a(rawSkipped)
          rawReadState = 'ok'
        } else {
          rawReadState = 'mismatch-or-error'
        }
        return rawReadState
      }
      const first = await bounded(() => this.doneMarksAll(source, companionEntries))
      if (first === SKIP_ABORTED) return 'handled'
      if (!first.torn && first.records.length > 0) {
        let doneMatches = true
        const hasExplicitDigest = first.records.some(r => typeof r.sourceFnv1a === 'string' && r.sourceFnv1a !== '')
        if (hasExplicitDigest && size > 0 && size <= HOST_FILE_BYTES) {
          const state = await ensureLiveDigest()
          if (state === SKIP_ABORTED) return 'handled'
          if (state === 'mismatch-or-error') {
            doneMatches = false
          } else if (state === 'ok' && liveDigest !== undefined) {
            doneMatches = Writer.matchesDoneMarks(first.records, liveDigest)
          }
        }
        if (doneMatches) {
          inspectedSkipped.set(skippedPath, 'covered')
          return 'covered'
        }
        if (liveDigest !== undefined) {
          source.fnv1a = liveDigest
          source.strictFnv1a = true
        }
      }
      const readSlots = (s: Source) =>
        bounded(() =>
          Promise.all([
            this.readJournalSlot(s, s.recordKey, s.recordFiles, false),
            this.readJournalSlot(s, s.v2RecordKey, s.v2RecordFiles, true),
          ]),
        )
      let slots = await readSlots(source)
      if (slots === SKIP_ABORTED) return 'handled'
      let [v1, v2] = slots
      let picked = Writer.pickJournalSlots(v1, v2)
      const slotHasExplicitDigest =
        picked === 'conflict' ||
        (picked !== undefined && typeof picked.journal.sourceFnv1a === 'string' && picked.journal.sourceFnv1a !== '')
      if (slotHasExplicitDigest && !source.strictFnv1a && size > 0 && size <= HOST_FILE_BYTES) {
        const state = await ensureLiveDigest()
        if (state === SKIP_ABORTED) return 'handled'
        if (state === 'mismatch-or-error') {
          // Do not suppress held notices using an unverified explicit-digest slot on EIO/size change.
          picked = undefined
        } else if (state === 'ok' && liveDigest !== undefined) {
          if (picked === 'conflict') {
            const nonStrictSlots = await readSlots({ ...source, fnv1a: liveDigest, strictFnv1a: false })
            if (nonStrictSlots === SKIP_ABORTED) return 'handled'
            const nonStrictPicked = Writer.pickJournalSlots(nonStrictSlots[0], nonStrictSlots[1])
            if (
              nonStrictPicked === undefined ||
              (nonStrictPicked !== 'conflict' && nonStrictPicked.journal.sourceFnv1a === liveDigest)
            ) {
              source.fnv1a = liveDigest
              source.strictFnv1a = true
              ;[v1, v2] = nonStrictSlots
              picked = nonStrictPicked
            }
          } else if (picked !== undefined && picked.journal.sourceFnv1a !== liveDigest) {
            source.fnv1a = liveDigest
            source.strictFnv1a = true
            const strictSlots = await readSlots(source)
            if (strictSlots === SKIP_ABORTED) return 'handled'
            ;[v1, v2] = strictSlots
            picked = Writer.pickJournalSlots(v1, v2)
          }
        }
      }
      if (picked === 'conflict') {
        const foreign = await bounded(() => this.hasActiveForeignMark(source, companionEntries))
        if (foreign === SKIP_ABORTED) return 'handled'
        recordHeld(skippedPath, `conflicting replay records exist for ${name}; /bqaa-backfill force replays the file afresh`, foreign.mayBeActive, foreign.activeCertain)
        return 'handled'
      }
      if (picked !== undefined) {
        if (Array.isArray(picked.journal.uncertain) && picked.journal.uncertain.some(Boolean)) {
          const journalFiles = Array.isArray(picked.journal.files) ? picked.journal.files : []
          const journalWritten = writtenOf(picked.journal)
          let needsParent = false
          for (let i = 0; i < picked.journal.uncertain.length; i += 1) {
            if (abortedNow()) return 'handled'
            if (picked.journal.uncertain[i] !== true) continue
            const childName = journalFiles[i] !== undefined ? baseOf(journalFiles[i] as string) : ''
            const childSize = childName !== '' ? (listed.get(childName) ?? 0) : 0
            if (childName !== '' && childSize > 0) {
              const childPath = joinPath(dir, childName)
              let childCovered = false
              try {
                childCovered = (await this.seedSkippedHeld(dir, childName, childSize, c, companions, listed, trigger, inspectedSkipped, startedAtExit)) === 'covered'
              } catch {
                // Best-effort child inspection before fallback held seeding.
              }
              if (abortedNow()) return 'handled'
              if (!childCovered && !this.heldPaths.has(childPath) && !this.rewrites.has(childPath)) {
                recordHeld(
                  childPath,
                  `a replay of ${childName} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`,
                )
              }
            } else if (journalWritten[i] !== true) {
              needsParent = true
            }
          }
          if (needsParent) {
            recordHeld(
              skippedPath,
              `a replay of ${name} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`,
            )
          }
        }
        inspectedSkipped.set(skippedPath, 'covered')
        return 'covered'
      }
      if (v1.torn || v2.torn || first.torn) {
        const foreign = await bounded(() => this.hasActiveForeignMark(source, companionEntries))
        if (foreign === SKIP_ABORTED) return 'handled'
        recordHeld(skippedPath, `the replay record of ${name} is cut off part-way; /bqaa-backfill force replays the file afresh`, foreign.mayBeActive, foreign.activeCertain)
        return 'handled'
      }
      const detailed = await bounded(() => this.marksDetailed(source, companionEntries))
      if (detailed === SKIP_ABORTED) return 'handled'
      const { by, activeBy, nonUncertainBy, nonStagedBy, uncertain, stagedFor } = detailed
      const ownUncertain = this.uncertainSources.get(skippedPath) === source.size
      const stagedNonUncertain = stagedFor !== undefined && !uncertain
      const stagedGuardClearable = stagedNonUncertain && !ownUncertain && nonStagedBy.every(w => w === this.mark)
      const effectiveBy = stagedNonUncertain ? nonStagedBy : by
      const hasForeignActive = (stagedNonUncertain ? nonStagedBy : activeBy).some(w => w !== this.mark)
      const hasCertainActive = (stagedNonUncertain ? nonStagedBy : nonUncertainBy).some(w => w !== this.mark)
      if (!stagedGuardClearable && (ownUncertain || effectiveBy.some(w => w !== this.mark))) {
        const msg =
          !hasCertainActive && (ownUncertain || uncertain)
            ? `a replay of ${name} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`
            : `a replay of ${name} sent rows and has recorded no outcome; if that session stopped, /bqaa-backfill force replays the file afresh`
        recordHeld(skippedPath, msg, hasForeignActive, hasCertainActive)
      }
      return 'handled'
    } finally {
      if (!startedAtExit) this.pendingCleanupWakeups.delete(wakeAbort)
    }
  }

  // Rows one replay request had refused: on the status line, and among the
  // rows the access-denied notice counts, as a send's refused rows are, each
  // row once (one /bqaa-backfill sends again, and BigQuery refuses again,
  // is not counted twice; one an earlier session refused counts once here).
  private refusedOnReplay(ids: readonly string[], reason: string): void {
    if (ids.length === 0) return
    this.countRefused(ids)
    if (isDenial(this.problem?.kind)) this.countParked(ids)
    if (this.problem !== null) this.showProblem()
    else if (this.refusedSinceSuccess > 0) this.setStatus(`BQAA: ${this.refusedText()} row(s) refused (${diagnostic(reason).slice(0, 80)}); fix, then /bqaa-backfill`)
  }

  private countRefused(ids: readonly string[]): void {
    const { added, rough } = Writer.countNew(this.refusedIds, ids)
    this.refusedSinceSuccess += added
    if (rough) this.refusedRough = true
  }

  private countParked(ids: readonly string[]): void {
    const { added, rough } = Writer.countNew(this.parkedIds, ids)
    this.parkedDuringProblem += added
    if (rough) this.parkedRough = true
  }

  // How many of `ids` are not in `seen`, which then holds them, up to
  // COUNTED_IDS; past that a row counts without the check (`rough`: it may
  // count again).
  private static countNew(seen: Set<string>, ids: readonly string[]): { added: number; rough: boolean } {
    let added = 0
    let rough = false
    for (const id of ids) {
      // A row with no id counts on its own.
      if (typeof id !== 'string' || id === '') {
        added += 1
        continue
      }
      if (seen.has(id)) continue
      added += 1
      if (seen.size < COUNTED_IDS) seen.add(id)
      else rough = true
    }
    return { added, rough }
  }

  // A file's replay record, wherever a writer left it: the mark that it was
  // done, which stands over any other; else in `$.store`, and in the files
  // beside it when the store did not take it (or it was too large for the
  // store), the later of the two whole ones. When the store and the file
  // hold the same outcome, a file of what is left counts as written if either
  // says so. With none of the file's size there, `torn` when one cut off
  // part-way is, else `pending` where a replay's mark is, else none. A record
  // that cannot be read throws, and is never taken for none.
  private async readJournalSlot(
    source: Source,
    recordKey: string,
    recordFiles: readonly string[],
    v2: boolean,
    ignoreSuperseded?: Partial<Journal> | readonly Partial<Journal>[],
  ): Promise<{ found: Found | undefined; rawFound?: Found; torn: boolean; rawStored?: Partial<Journal> }> {
    // A record of another size (or another verified content digest) is not
    // this file's (`size` -1: any size). When non-strict digest matching is
    // requested, track the max `seq` of any explicit mismatching `sourceFnv1a`
    // record seen in store or recordFiles so filtering it out never unmasks an
    // older or same-seq digest-less 0.1.3 record.
    const digestOf = (journal: Partial<Journal> | undefined): string | undefined =>
      journal !== undefined && typeof journal.sourceFnv1a === 'string' && journal.sourceFnv1a !== '' ? journal.sourceFnv1a : undefined
    const isIgnored = (journal: Partial<Journal> | undefined): boolean =>
      ignoreSuperseded !== undefined && journal !== undefined && Writer.matchesAnySuperseded(journal, ignoreSuperseded)
    const rawRead = await this.io.storeGet(recordKey)
    const read = isClearedSlot(rawRead) ? undefined : (rawRead as Partial<Journal>)
    const fileCandidates: Partial<Journal>[] = []
    let slotTorn = false
    const listedByDir = new Map<string, Set<string>>()
    for (const file of recordFiles) {
      if (this.io.exists !== undefined && !(await this.io.exists(file))) continue
      const text = await this.io.readFile(file)
      // There but empty beside a file that still holds its rows: a write cut
      // off before its first byte (a record let go is emptied only with its
      // file, or before the file is replayed afresh).
      const emptyExists =
        text === '' && source.live && (await this.companionExistsWhenOmitted(file, listedByDir))
      const kept = emptyExists ? 'torn' : journalOf(text)
      if (kept === 'torn') slotTorn = true
      else if (kept !== undefined && (source.size < 0 || kept.size === source.size)) {
        fileCandidates.push(kept)
      }
    }
    const resolveSlot = (applyIgnore: boolean): { found: Found | undefined; merged: boolean } => {
      let maxExplicitMismatchSeq = -1
      const ignore = (journal: Partial<Journal> | undefined): boolean => applyIgnore && isIgnored(journal)
      const noteExplicitMismatch = (journal: Partial<Journal> | undefined): void => {
        if (journal === undefined || ignore(journal) || (source.size >= 0 && journal.size !== source.size)) return
        if (source.fnv1a !== undefined && source.fnv1a !== '' && !source.strictFnv1a) {
          const d = digestOf(journal)
          if (d !== undefined && d !== source.fnv1a) {
            maxExplicitMismatchSeq = Math.max(maxExplicitMismatchSeq, seqOf(journal))
          }
        }
      }
      const fitsDigest = (journal: Partial<Journal>): boolean => {
        if (source.fnv1a === undefined || source.fnv1a === '') return true
        const d = digestOf(journal)
        if (source.strictFnv1a) return d !== undefined && d === source.fnv1a
        if (d !== undefined) return d === source.fnv1a
        return seqOf(journal) > maxExplicitMismatchSeq
      }
      const fitsSizeAndDigest = (journal: Partial<Journal> | undefined): journal is Partial<Journal> =>
        journal !== undefined && !ignore(journal) && (source.size < 0 || journal.size === source.size) && fitsDigest(journal)
      noteExplicitMismatch(read)
      for (const kept of fileCandidates) noteExplicitMismatch(kept)
      const stored = fitsSizeAndDigest(read) ? read : undefined
      let filed: Partial<Journal> | undefined
      let filedPreserveUnlisted = false
      for (const kept of fileCandidates) {
        if (!ignore(kept) && fitsDigest(kept)) {
          if (kept.preserveUnlistedChildren === true) filedPreserveUnlisted = true
          if (
            filed === undefined ||
            seqOf(kept) > seqOf(filed) ||
            (seqOf(kept) === seqOf(filed) && kept.preserveUnlistedChildren === true && filed.preserveUnlistedChildren !== true)
          ) {
            filed = kept
          }
        }
      }
      if (filed !== undefined && filedPreserveUnlisted && filed.preserveUnlistedChildren !== true) {
        filed = { ...filed, preserveUnlistedChildren: true }
      }
      if (stored === undefined) {
        return {
          found: filed !== undefined ? { journal: filed, filed: true, ...(v2 ? { v2: true } : {}) } : undefined,
          merged: false,
        }
      }
      if (filed === undefined) {
        return { found: { journal: stored, filed: slotTorn, ...(v2 ? { v2: true } : {}) }, merged: false }
      }
      // Two outcomes: the file's was written when the store did not take it.
      // On versioned v2 slots, a single rewrite can expand `files` across Phase 3
      // adoption while recovering from a store quota fallback, so prefer the
      // higher-seq checkpoint when both records share `fates`.
      if (!Array.isArray(stored.files) || !Array.isArray(filed.files) || !sameNames(stored.files, filed.files)) {
        const winner = v2 && seqOf(stored) > seqOf(filed) ? stored : filed
        const loser = winner === stored ? filed : stored
        return {
          found: { journal: withPreserveUnlisted(winner, loser), filed: true, ...(v2 ? { v2: true } : {}) },
          merged: false,
        }
      }
      const storedDigest = digestOf(stored)
      const filedDigest = digestOf(filed)
      if ((storedDigest !== undefined && filedDigest !== undefined && storedDigest !== filedDigest) || (v2 && stored.fates !== filed.fates)) {
        const winner = seqOf(stored) > seqOf(filed) ? stored : filed
        const loser = winner === stored ? filed : stored
        return {
          found: { journal: withPreserveUnlisted(winner, loser), filed: true, ...(v2 ? { v2: true } : {}) },
          merged: false,
        }
      }
      const a = writtenOf(stored)
      const b = writtenOf(filed)
      const newest = seqOf(filed) >= seqOf(stored) ? filed : stored
      const other = newest === stored ? filed : stored
      const newestWritten = newest === stored ? a : b
      const otherWritten = newest === stored ? b : a
      const newestDigest = newest === stored ? storedDigest : filedDigest
      const otherDigest = newest === stored ? filedDigest : storedDigest
      const { mergedDigest, mergedLegacy, mergedVerified } = Writer.mergeSlotLegacyMeta(
        newest,
        other,
        newestDigest,
        otherDigest,
        newestWritten,
        otherWritten,
      )
      const { legacyPartsVerified: _dropNewestVerified, ...newestRest } = newest
      return {
        found: {
          journal: {
            ...newestRest,
            ...(mergedDigest !== undefined ? { sourceFnv1a: mergedDigest } : {}),
            ...(mergedLegacy ? { legacyResumed: true } : {}),
            ...(mergedVerified ? { legacyPartsVerified: true } : {}),
            written: a.map((w, i) => w || b[i] === true),
            seq: Math.max(seqOf(stored), seqOf(filed)),
            retired: stored.retired === true || filed.retired === true,
            ...(stored.preserveUnlistedChildren === true || filed.preserveUnlistedChildren === true
              ? { preserveUnlistedChildren: true }
              : {}),
          },
          filed: true,
          ...(v2 ? { v2: true } : {}),
        },
        merged: true,
      }
    }
    if (ignoreSuperseded === undefined) {
      const raw = resolveSlot(false)
      return {
        found: raw.found,
        rawFound: raw.found,
        torn: slotTorn,
        ...(read !== undefined ? { rawStored: read } : {}),
      }
    }
    const filtered = resolveSlot(true)
    const raw = resolveSlot(false)
    // Suppressing a retired half inside a single slot must not unmask its
    // unretired companion when merging both produces a record matching
    // `ignoreSuperseded`.
    const unmaskedRetiredMerge =
      filtered.found !== undefined &&
      filtered.found.journal.retired !== true &&
      raw.merged &&
      raw.found !== undefined &&
      raw.found.journal.retired === true &&
      isIgnored(raw.found.journal)
    return {
      found: unmaskedRetiredMerge ? undefined : filtered.found,
      rawFound: raw.found,
      torn: slotTorn,
      ...(read !== undefined ? { rawStored: read } : {}),
    }
  }

  // Combines v1 and v2 journal slots without comparing independent `seq`
  // counters across slots. Because a single Rewrite never writes both slots,
  // two fitting records that disagree on size, files, or fates always come
  // from distinct rewrites and are reported as `'conflict'`.
  private static pickJournalSlots(
    v1: { found: Found | undefined; torn: boolean },
    v2: { found: Found | undefined; torn: boolean },
  ): Found | 'conflict' | undefined {
    if (v1.found === undefined) return v2.found
    if (v2.found === undefined) return v1.found
    const a = v1.found.journal
    const b = v2.found.journal
    // If this v2 checkpoint explicitly recorded that it superseded this exact
    // stale unretired v1 snapshot (which could neither be deleted nor
    // neutralized in place), resume v2 cleanly before considering any merge so
    // stale v1 `written`/`retired` bits can never leak into v2.
    if (matchesSupersededV1(a, normalizeSupersededV1(b.supersedesV1))) {
      const journal = withPreserveUnlisted(b, a)
      return journal === b ? v2.found : { ...v2.found, journal }
    }
    const aFiles = Array.isArray(a.files) ? a.files : []
    const bFiles = Array.isArray(b.files) ? b.files : []
    const aDigest = typeof a.sourceFnv1a === 'string' && a.sourceFnv1a !== '' ? a.sourceFnv1a : undefined
    const bDigest = typeof b.sourceFnv1a === 'string' && b.sourceFnv1a !== '' ? b.sourceFnv1a : undefined
    const digestsCompatible = aDigest === undefined || bDigest === undefined || aDigest === bDigest
    if (a.size === b.size && a.fates === b.fates && digestsCompatible) {
      // Never let a retired v1 record without delivery proof (`0.1.3` or
      // unverified `M_leg`, including empty `files: []`) mask or retire an
      // uncommitted/unverified v2 checkpoint, and never merge an uncommitted
      // non-legacy v2 record with an unresumed digest-less v1 record into an
      // auto-deliverable state.
      const bHasActiveStage =
        normalizeReconciled(b.pendingReconcile, true).length > 0 ||
        normalizeStagedRefs(b.stagedFiles).length > 0 ||
        normalizeBackups(b.backupFiles).length > 0 ||
        normalizeStagedRefs(b.deliverableRefs).length > 0 ||
        (Array.isArray(b.uncertainLines) && b.uncertainLines.length > 0)
      const bUncommitted =
        !writtenOf(b).every(Boolean) ||
        bHasActiveStage ||
        (bFiles.length === 0 && (aFiles.length > 0 || bDigest !== undefined))
      if (
        b.retired !== true &&
        ((Writer.retiredLacksDeliveryProof(a) &&
          (a.legacyResumed === true || bUncommitted || (aFiles.length === 0 && bFiles.length > 0) || seqOf(a) <= seqOf(b))) ||
          (aDigest === undefined && bDigest !== undefined && b.legacyResumed !== true && bUncommitted))
      ) {
        return 'conflict'
      }
      if (sameNames(aFiles, bFiles)) {
        const aw = writtenOf(a)
        const bw = writtenOf(b)
        const base = a.retired === true && b.retired !== true && seqOf(a) > seqOf(b) ? a : b
        const other = base === a ? b : a
        const baseWritten = base === a ? aw : bw
        const otherWritten = base === a ? bw : aw
        const baseDigest = base === a ? aDigest : bDigest
        const otherDigest = base === a ? bDigest : aDigest
        const { mergedDigest, mergedLegacy, mergedVerified } = Writer.mergeSlotLegacyMeta(
          base,
          other,
          baseDigest,
          otherDigest,
          baseWritten,
          otherWritten,
        )
        const { legacyPartsVerified: _dropBaseVerified, ...baseRest } = base
        return {
          journal: {
            ...baseRest,
            ...(mergedDigest !== undefined ? { sourceFnv1a: mergedDigest } : {}),
            ...(mergedLegacy ? { legacyResumed: true } : {}),
            ...(mergedVerified ? { legacyPartsVerified: true } : {}),
            written: aw.map((w, i) => w || bw[i] === true),
            seq: Math.max(seqOf(a), seqOf(b)),
            retired: a.retired === true || b.retired === true,
            ...(a.preserveUnlistedChildren === true || b.preserveUnlistedChildren === true
              ? { preserveUnlistedChildren: true }
              : {}),
          },
          filed: v1.found.filed || v2.found.filed,
          v2: true,
        }
      }
      // `markDone`'s retired v1 companion shadow (`outcome-`/`outcome-b-`) can
      // carry earlier-generation children beyond v2's `files` with a strictly
      // higher `seq`. Merge cleanly instead of reporting `'conflict'` on restart.
      if (
        a.retired === true &&
        v1.found.filed &&
        seqOf(a) > seqOf(b) &&
        bFiles.length > 0 &&
        !(a.legacyResumed === true && a.legacyPartsVerified !== true) &&
        bFiles.every((bf, i) => typeof bf === 'string' && typeof aFiles[i] === 'string' && baseOf(aFiles[i] as string) === baseOf(bf))
      ) {
        const { mergedDigest, mergedLegacy, mergedVerified } = Writer.mergeSlotLegacyMeta(
          a,
          b,
          aDigest,
          bDigest,
          writtenOf(a),
          writtenOf(b),
        )
        const { legacyPartsVerified: _dropAVerified, ...aRest } = a
        return {
          journal: {
            ...aRest,
            ...(mergedDigest !== undefined ? { sourceFnv1a: mergedDigest } : {}),
            ...(mergedLegacy ? { legacyResumed: true } : {}),
            ...(mergedVerified ? { legacyPartsVerified: true } : {}),
            files: aFiles,
            written: aFiles.map(() => true),
            seq: Math.max(seqOf(a), seqOf(b)),
            retired: true,
            ...(a.preserveUnlistedChildren === true || b.preserveUnlistedChildren === true
              ? { preserveUnlistedChildren: true }
              : {}),
          },
          filed: true,
          v2: true,
        }
      }
    }
    return 'conflict'
  }

  private async readJournal(
    source: Source,
    slots?: { slotsRead: boolean; v1Stored?: Partial<Journal>; v2Stored?: Partial<Journal> },
    initialEntries?: readonly DirEntry[],
    canFallbackRetire?: (done: Partial<Journal>) => boolean,
    ignoreSuperseded?: Partial<Journal> | readonly Partial<Journal>[],
  ): Promise<Found | Pending | 'torn' | 'conflict' | undefined> {
    // In files of their own, each writer's, which no write of a record goes
    // to: any whole one stands, whatever another writer's late write does to
    // its own. One cut off part-way, with no other whole record, is cut off
    // too: the file's outcome may have been done, and none of it goes but by
    // /bqaa-backfill force.
    const doneIn = (
      entries: readonly { name: string; kind?: string; size: number }[],
      extraIgnore?: Partial<Journal>,
    ): Promise<{ done: Partial<Journal> | undefined; markBy?: string; torn: boolean }> => {
      const combinedIgnore =
        extraIgnore === undefined
          ? ignoreSuperseded
          : ignoreSuperseded === undefined
            ? extraIgnore
            : Array.isArray(ignoreSuperseded)
              ? [...ignoreSuperseded, extraIgnore]
              : [ignoreSuperseded as Partial<Journal>, extraIgnore]
      return this.doneMarks(source, entries, combinedIgnore)
    }
    let entries = initialEntries ?? (await this.io.listDir(source.dir))
    const first = await doneIn(entries)
    const firstDone = first.done
    const firstDigest =
      firstDone !== undefined && typeof firstDone.sourceFnv1a === 'string' && firstDone.sourceFnv1a !== ''
        ? firstDone.sourceFnv1a
        : undefined
    const unverifiedLegacyDone =
      firstDone !== undefined &&
      firstDone.retired === true &&
      firstDone.legacyResumed === true &&
      firstDone.legacyPartsVerified !== true &&
      firstDigest !== undefined &&
      (canFallbackRetire === undefined || !canFallbackRetire(firstDone))
        ? firstDone
        : undefined
    if (firstDone !== undefined && unverifiedLegacyDone === undefined) {
      return { journal: firstDone, filed: true, ...(first.markBy !== undefined ? { markBy: first.markBy } : {}) }
    }
    const doneTorn = first.torn
    let v1: { found: Found | undefined; rawFound?: Found; torn: boolean; rawStored?: Partial<Journal> }
    let v2: { found: Found | undefined; rawFound?: Found; torn: boolean; rawStored?: Partial<Journal> }
    try {
      ;[v1, v2] = await Promise.all([
        this.readJournalSlot(source, source.recordKey, source.recordFiles, false, ignoreSuperseded),
        this.readJournalSlot(source, source.v2RecordKey, source.v2RecordFiles, true, ignoreSuperseded),
      ])
    } catch (err) {
      if (initialEntries !== undefined) {
        let freshDone: { done: Partial<Journal> | undefined; markBy?: string; torn: boolean }
        try {
          freshDone = await doneIn(await this.io.listDir(source.dir))
        } catch {
          throw err
        }
        if (freshDone.done !== undefined && (canFallbackRetire === undefined || canFallbackRetire(freshDone.done))) {
          return { journal: freshDone.done, filed: true, ...(freshDone.markBy !== undefined ? { markBy: freshDone.markBy } : {}) }
        }
      }
      throw err
    }
    if (unverifiedLegacyDone !== undefined) {
      const mDigest = firstDigest!
      const mFiles = Array.isArray(unverifiedLegacyDone.files) ? unverifiedLegacyDone.files : []
      const slotContradictsMLeg = (rec: Partial<Journal> | undefined, isV2: boolean): boolean => {
        if (rec === undefined || (source.size >= 0 && rec.size !== source.size)) return false
        const rd = typeof rec.sourceFnv1a === 'string' && rec.sourceFnv1a !== '' ? rec.sourceFnv1a : undefined
        if (rd !== mDigest) return false
        if (!Writer.lacksDeliveryProof(rec)) return true
        const recFiles = Array.isArray(rec.files) ? rec.files : []
        if (isV2) {
          return (
            rec.retired !== true ||
            seqOf(rec) > seqOf(unverifiedLegacyDone) ||
            rec.fates !== unverifiedLegacyDone.fates ||
            !sameNames(mFiles, recFiles)
          )
        }
        const isUnverifiedPredecessor =
          rec.retired !== true &&
          seqOf(unverifiedLegacyDone) > seqOf(rec) &&
          unverifiedLegacyDone.fates === rec.fates &&
          sameNames(mFiles, recFiles)
        return !isUnverifiedPredecessor
      }
      const contradicted =
        slotContradictsMLeg(v2.rawFound?.journal, true) ||
        slotContradictsMLeg(v2.found?.journal, true) ||
        slotContradictsMLeg(v1.rawFound?.journal, false) ||
        slotContradictsMLeg(v1.found?.journal, false)
      if (!contradicted) {
        return { journal: unverifiedLegacyDone, filed: true, ...(first.markBy !== undefined ? { markBy: first.markBy } : {}) }
      }
      const fallbackDone = await doneIn(entries, unverifiedLegacyDone)
      if (fallbackDone.done !== undefined) {
        return { journal: fallbackDone.done, filed: true, ...(fallbackDone.markBy !== undefined ? { markBy: fallbackDone.markBy } : {}) }
      }
    }
    if (slots !== undefined) {
      slots.slotsRead = true
      slots.v1Stored = v1.rawStored
      slots.v2Stored = v2.rawStored
    }
    const picked = Writer.pickJournalSlots(v1, v2)
    if (picked !== undefined) {
      if (ignoreSuperseded === undefined || picked === 'conflict') return picked
      if (!Writer.matchesAnySuperseded(picked.journal, ignoreSuperseded)) {
        let unmaskedCompanion = false
        if (picked.journal.retired !== true) {
          const hasActiveReconcileState = (j: Partial<Journal>): boolean =>
            normalizeReconciled(j.pendingReconcile, true).length > 0 ||
            normalizeStagedRefs(j.stagedFiles).length > 0 ||
            normalizeBackups(j.backupFiles).length > 0 ||
            normalizeStagedRefs(j.deliverableRefs).length > 0
          if (!hasActiveReconcileState(picked.journal)) {
            const rawPicked = Writer.pickJournalSlots(
              { found: v1.rawFound, torn: v1.torn },
              { found: v2.rawFound, torn: v2.torn },
            )
            unmaskedCompanion =
              rawPicked !== undefined &&
              rawPicked !== 'conflict' &&
              rawPicked.journal.retired === true &&
              Writer.matchesAnySuperseded(rawPicked.journal, ignoreSuperseded)
          }
        }
        if (!unmaskedCompanion) return picked
      }
    }
    // No record whole in the store or beside the file: a writer may have
    // finished the file while those were read, and it writes its done mark
    // before it lets the store's record go, and before it lets its mark
    // go. So the marks are read, and only then the done marks listed
    // again, before none is taken for an answer.
    entries = await this.io.listDir(source.dir)
    const {
      by,
      activeBy,
      nonUncertainBy,
      nonStagedBy,
      uncertain,
      stagedFor,
      stagedForSize,
      childGuard,
      replaces,
      attempts,
      backup,
      v1SkippedBackup,
      backupForSize,
      backupForFnv1a,
      backupFnv1a,
    } = await this.marksDetailed(source, entries)
    const again = await doneIn(await this.io.listDir(source.dir))
    if (again.done !== undefined) {
      return { journal: again.done, filed: true, ...(again.markBy !== undefined ? { markBy: again.markBy } : {}) }
    }
    if (v1.torn || v2.torn || doneTorn || again.torn) return 'torn'
    return by.length === 0
      ? undefined
      : {
          pending: by,
          ...(activeBy.length > 0 ? { activeBy } : {}),
          ...(nonUncertainBy.length > 0 ? { nonUncertainBy } : {}),
          ...(nonStagedBy.length > 0 ? { nonStagedBy } : {}),
          ...(uncertain ? { uncertain: true } : {}),
          ...(stagedFor !== undefined ? { stagedFor } : {}),
          ...(stagedForSize !== undefined ? { stagedForSize } : {}),
          ...(childGuard ? { childGuard: true } : {}),
          ...(replaces !== undefined ? { replaces } : {}),
          ...(attempts !== undefined && attempts.length > 0 ? { attempts } : {}),
          ...(backup ? { backup: true } : {}),
          ...(v1SkippedBackup ? { v1SkippedBackup: true } : {}),
          ...(backupForSize !== undefined ? { backupForSize } : {}),
          ...(backupForFnv1a !== undefined ? { backupForFnv1a } : {}),
          ...(backupFnv1a !== undefined ? { backupFnv1a } : {}),
        }
  }

  // All whole retired done marks for `source` from `entries` (sorted by mark
  // filename so tie-breakers stay deterministic across writers), plus whether
  // any mark was cut off part-way.
  private async doneMarksAll(
    source: Source,
    entries: readonly { name: string; kind?: string; size: number }[],
  ): Promise<{ records: Partial<Journal>[]; torn: boolean; markBys: (string | undefined)[] }> {
    const fits = (journal: Partial<Journal> | undefined): journal is Partial<Journal> =>
      journal !== undefined &&
      (source.size < 0 || journal.size === source.size) &&
      (source.fnv1a === undefined ||
        (source.strictFnv1a
          ? typeof journal.sourceFnv1a === 'string' && journal.sourceFnv1a !== '' && journal.sourceFnv1a === source.fnv1a
          : journal.sourceFnv1a === undefined ||
            (typeof journal.sourceFnv1a === 'string' && journal.sourceFnv1a !== '' && journal.sourceFnv1a === source.fnv1a)))
    let torn = false
    const records: Partial<Journal>[] = []
    const markBys: (string | undefined)[] = []
    const marks = entries.filter(entry => (entry.kind === undefined || entry.kind === 'file') && entry.size > 0 && doneMarkerOf(entry.name, source.name) !== null)
    if (marks.length === 0) return { records, torn, markBys }
    const ownSending = source.live && source.size > 0 && !this.rewrites.has(joinPath(source.dir, source.name))
    for (const entry of marks.sort((x, y) => (x.name < y.name ? -1 : x.name > y.name ? 1 : 0))) {
      const kept = journalOf(await this.io.readFile(joinPath(source.dir, entry.name)))
      if (kept === 'torn') {
        if (!(ownSending && doneMarkerOf(entry.name, source.name) === this.mark)) torn = true
      } else if (fits(kept) && kept.retired === true) {
        records.push(kept)
        markBys.push(doneMarkerOf(entry.name, source.name) ?? undefined)
      }
    }
    return { records, torn, markBys }
  }

  // The marks that `source` was done, each writer's, from `entries` (its
  // directory listed): the one that stands, and whether one is cut off. Of
  // two whole ones (two outcomes recorded at the same moment), the later by
  // number, then by name: every writer reads the same one. This writer's own
  // mark cut off part-way beside a file that still holds its rows, while it
  // holds no outcome for the file, is none of these: its sending mark, whose
  // write was cut off before any of the file went (marksOn reads it as this
  // writer's, which a replay goes past). Another writer's, or one beside an
  // emptied file, is cut off as before.
  private doneMarks(
    source: Source,
    entries: readonly { name: string; kind?: string; size: number }[],
    ignoreSuperseded?: Partial<Journal> | readonly Partial<Journal>[],
  ): Promise<{ done: Partial<Journal> | undefined; markBy?: string; torn: boolean }> {
    const marks = entries.filter(entry => (entry.kind === undefined || entry.kind === 'file') && entry.size > 0 && doneMarkerOf(entry.name, source.name) !== null)
    if (marks.length === 0) return Promise.resolve({ done: undefined, torn: false })
    const hasDigest = (j: Partial<Journal>): boolean => typeof j.sourceFnv1a === 'string' && j.sourceFnv1a !== ''
    const digestRank = (j: Partial<Journal>): number =>
      !hasDigest(j) ? 0 : j.legacyResumed !== true ? 3 : j.legacyPartsVerified === true ? 2 : 1
    // Inspect unfiltered same-source, same-size records and apply sequence-aware
    // matching so a newer explicit mismatching `sourceFnv1a` mark is never dropped
    // before comparing sequences against an older digest-less 0.1.3 mark.
    return this.doneMarksAll({ ...source, fnv1a: undefined, strictFnv1a: undefined }, marks).then(({ records, torn, markBys }) => {
      const markByRec = new Map<Partial<Journal>, string>()
      for (let i = 0; i < records.length; i += 1) {
        const mb = markBys[i]
        if (mb !== undefined) markByRec.set(records[i]!, mb)
      }
      const matched =
        source.fnv1a !== undefined && source.fnv1a !== ''
          ? Writer.matchingDoneMarks(records, source.fnv1a, source.strictFnv1a === true, 'any')
          : records
      const candidates =
        ignoreSuperseded !== undefined ? matched.filter(r => !Writer.matchesAnySuperseded(r, ignoreSuperseded)) : matched
      let done: Partial<Journal> | undefined
      let preserveUnlisted = false
      for (const kept of candidates) {
        if (kept.preserveUnlistedChildren === true) preserveUnlisted = true
        if (done === undefined) {
          done = kept
          continue
        }
        const ks = seqOf(kept)
        const ds = seqOf(done)
        // Prefer a same-seq certified `sourceFnv1a` mark over a verified legacy
        // mark, over an unverified legacy mark, over a digest-less 0.1.3 mark
        // regardless of filename sort order so equal-size digest checks never
        // skip `strictFnv1a` validation.
        if (
          ks > ds ||
          (ks === ds &&
            (digestRank(kept) > digestRank(done) ||
              (digestRank(kept) === digestRank(done) &&
                (kept.preserveUnlistedChildren === true || done.preserveUnlistedChildren !== true))))
        ) {
          done = kept
        }
      }
      const markBy = done !== undefined ? markByRec.get(done) : undefined
      if (done !== undefined && preserveUnlisted && done.preserveUnlistedChildren !== true) {
        done = { ...done, preserveUnlistedChildren: true }
      }
      return { done, ...(markBy !== undefined ? { markBy } : {}), torn }
    })
  }

  // Returns the authoritative retired done marks matching an expected content
  // digest without unmasking an older or same-seq digest-less 0.1.3 mark
  // superseded by a newer 0.1.4 `sourceFnv1a` mark. `trust` controls whether
  // `legacyResumed: true` marks qualify: `'any'` accepts all (generation
  // identity), `'verified'` requires `legacyPartsVerified === true` on legacy
  // marks (backup/replacement proof), and `'strict-non-legacy'` rejects all
  // `legacyResumed` marks (skipped-row stash/backup discard & dedup). Rejected
  // inferred marks advance `maxExplicitMismatchSeq` so they never unmask older
  // digest-less 0.1.3 marks.
  private static matchingDoneMarks(
    records: readonly Partial<Journal>[],
    digest?: string,
    strictDigest = false,
    trust: DoneMarkTrust = strictDigest ? 'verified' : 'any',
  ): Partial<Journal>[] {
    if (records.length === 0) return []
    const trusted = (r: Partial<Journal>): boolean =>
      trust === 'any' ||
      (trust === 'verified' ? r.legacyResumed !== true || r.legacyPartsVerified === true : r.legacyResumed !== true)
    if (digest === undefined || digest === '') {
      let maxSeq = -1
      for (const r of records) {
        const s = seqOf(r)
        if (s > maxSeq) maxSeq = s
      }
      const atMax = records.filter(r => seqOf(r) === maxSeq)
      const withDigest = atMax.filter(r => typeof r.sourceFnv1a === 'string' && r.sourceFnv1a !== '')
      const chosen = withDigest.length > 0 ? withDigest : atMax
      return chosen.filter(trusted)
    }
    const exact: Partial<Journal>[] = []
    let maxExplicitMismatchSeq = -1
    for (const r of records) {
      const d = typeof r.sourceFnv1a === 'string' && r.sourceFnv1a !== '' ? r.sourceFnv1a : undefined
      if (d === digest) {
        if (trusted(r)) {
          exact.push(r)
        } else {
          const s = seqOf(r)
          if (s > maxExplicitMismatchSeq) maxExplicitMismatchSeq = s
        }
      } else if (d !== undefined) {
        const s = seqOf(r)
        if (s > maxExplicitMismatchSeq) maxExplicitMismatchSeq = s
      }
    }
    if (exact.length > 0) return exact
    if (strictDigest) return []
    return records.filter(r => {
      if (r.sourceFnv1a !== undefined && typeof r.sourceFnv1a !== 'string') return false
      const d = typeof r.sourceFnv1a === 'string' && r.sourceFnv1a !== '' ? r.sourceFnv1a : undefined
      return r.sourceFnv1a === undefined && d === undefined && seqOf(r) > maxExplicitMismatchSeq
    })
  }

  // Matches retired done marks against an expected content digest without
  // unmasking an older or same-seq digest-less 0.1.3 mark superseded by a
  // newer 0.1.4 `sourceFnv1a` mark.
  private static matchesDoneMarks(
    records: readonly Partial<Journal>[],
    digest?: string,
    trust: DoneMarkTrust = 'any',
  ): boolean {
    return Writer.matchingDoneMarks(records, digest, false, trust).length > 0
  }

  private async readLiveJournal(
    path: string,
    source: Source,
    held?: Rewrite,
    prefetched?: Found | Pending | 'torn' | 'conflict',
    ignoreSuperseded?: Partial<Journal> | readonly Partial<Journal>[],
    ignoreOwnSendingMark = false,
  ): Promise<{
    found: Found | Pending | 'torn' | 'conflict' | undefined
    liveDigest?: string
    strict?: boolean
    staleHeld?: boolean
    supersededConflictDone?: Partial<Journal>
    supersededConflictV2?: Partial<Journal>
  }> {
    const found = prefetched !== undefined ? prefetched : await this.readJournal(source, undefined, undefined, undefined, ignoreSuperseded)
    const digestOfRec = (rec: Partial<Journal>): string | undefined =>
      typeof rec.sourceFnv1a === 'string' && rec.sourceFnv1a !== '' ? rec.sourceFnv1a : undefined
    const needsDigestCheck =
      found === 'conflict' ||
      (found !== undefined &&
        found !== 'torn' &&
        !('pending' in found) &&
        (digestOfRec(found.journal) !== undefined || (found.filed === true && found.journal.retired === true)))
    if (!needsDigestCheck || source.size <= 0 || source.size > HOST_FILE_BYTES) {
      return { found }
    }
    const rawCheck = await this.io.readFile(path)
    if (rawCheck === '' || utf8Length(rawCheck) !== source.size) {
      return { found }
    }
    const liveDigest = fnv1a(rawCheck)
    if (found === 'conflict') {
      // Query non-strict first so a genuine 0.1.3 (digest-less) vs 0.1.4
      // (`sourceFnv1a === liveDigest`) split-brain conflict without
      // `supersedesV1` stays `'conflict'` instead of being silently overridden.
      const nonStrictFound = await this.readJournal({ ...source, fnv1a: liveDigest, strictFnv1a: false }, undefined, undefined, undefined, ignoreSuperseded)
      const allMismatched =
        nonStrictFound === undefined || (typeof nonStrictFound === 'object' && 'pending' in nonStrictFound)
      const soleExactMatch =
        typeof nonStrictFound === 'object' &&
        !('pending' in nonStrictFound) &&
        nonStrictFound.journal.sourceFnv1a === liveDigest
      if (allMismatched || soleExactMatch) {
        return {
          found: nonStrictFound,
          liveDigest,
          strict: true,
          staleHeld: held !== undefined && held.sourceFnv1a !== undefined && held.sourceFnv1a !== liveDigest,
        }
      }
      return { found, liveDigest }
    }
    const foundRec = found as Found
    const foundDigest = digestOfRec(foundRec.journal)
    if (foundDigest !== undefined && liveDigest !== foundDigest) {
      // Re-query strictly on `liveDigest` so filtering out a newer generation's
      // `sourceFnv1a` record never unmasks an older superseded digest-less 0.1.3 record.
      const strictFound = await this.readJournal({ ...source, fnv1a: liveDigest, strictFnv1a: true }, undefined, undefined, undefined, ignoreSuperseded)
      return {
        found: strictFound,
        liveDigest,
        strict: true,
        staleHeld: held !== undefined && held.sourceFnv1a !== undefined && held.sourceFnv1a !== liveDigest,
      }
    }
    if (foundRec.filed === true && foundRec.journal.retired === true && foundDigest === undefined) {
      const [v2SlotAll, v1SlotAll] = await Promise.all([
        this.readJournalSlotAll(source.v2RecordKey, source.v2RecordFiles, source.live),
        this.readJournalSlotAll(source.recordKey, source.recordFiles, source.live),
      ])
      const v2Records = [v2SlotAll.stored, ...v2SlotAll.filed]
      const v1Records = [v1SlotAll.stored, ...v1SlotAll.filed]
      const foundFiles = Array.isArray(foundRec.journal.files) ? foundRec.journal.files : []
      const hasContradictingDigestRecord = (rec: Partial<Journal> | undefined, isV2: boolean): boolean => {
        if (rec === undefined || rec.size !== source.size || digestOfRec(rec) !== liveDigest) return false
        if (isV2 || rec.retired === true) return true
        const recFiles = Array.isArray(rec.files) ? rec.files : []
        const isLegit013Continuation =
          seqOf(foundRec.journal) > seqOf(rec) &&
          foundRec.journal.fates === rec.fates &&
          sameNames(foundFiles, recFiles)
        return !isLegit013Continuation
      }
      if (!v1Records.some(r => hasContradictingDigestRecord(r, false))) {
        const corroboratesLegacyDone = (rec: Partial<Journal> | undefined): boolean => {
          if (rec === undefined || rec.size !== source.size || digestOfRec(rec) !== undefined) return false
          if (rec.legacyResumed === true) return false
          const recFiles = Array.isArray(rec.files) ? rec.files : []
          return (
            seqOf(foundRec.journal) > seqOf(rec) &&
            foundRec.journal.fates === rec.fates &&
            sameNames(foundFiles, recFiles)
          )
        }
        const corroboratingV1 = v1Records.filter(
          (r): r is Partial<Journal> => r !== undefined && corroboratesLegacyDone(r),
        )
        const v2MatchingDigest = v2Records.filter(
          (r): r is Partial<Journal> => r !== undefined && r.size === source.size && digestOfRec(r) === liveDigest,
        )
        const v2ProvesLaterAttempt =
          corroboratingV1.length > 0 &&
          v2MatchingDigest.some(r => {
            if (r.legacyResumed === true) return false
            if (r.retired === true) return true
            const supV1 = normalizeSupersededV1(r.supersedesV1)
            return supV1 !== undefined && corroboratingV1.every(v1Rec => matchesSupersededV1(v1Rec, supV1))
          })
        if (!v2ProvesLaterAttempt && v2MatchingDigest.length > 0 && corroboratingV1.length > 0) {
          const isUnsupersededMatchingV2 = (r: Partial<Journal> | undefined): r is Partial<Journal> =>
            r !== undefined &&
            r.size === source.size &&
            digestOfRec(r) === liveDigest &&
            (ignoreSuperseded === undefined || !Writer.matchesAnySuperseded(r, ignoreSuperseded))
          const unsupersededV2 = v2MatchingDigest.filter(isUnsupersededMatchingV2)
          const verifiedStored = isUnsupersededMatchingV2(v2SlotAll.stored) ? v2SlotAll.stored : undefined
          let verifiedFiled: Partial<Journal> | undefined
          for (const f of v2SlotAll.filed) {
            if (isUnsupersededMatchingV2(f) && (verifiedFiled === undefined || seqOf(f) > seqOf(verifiedFiled))) {
              verifiedFiled = f
            }
          }
          let verifiedV2Found: Found | undefined
          if (verifiedStored !== undefined && verifiedFiled !== undefined) {
            const newest = seqOf(verifiedFiled) >= seqOf(verifiedStored) ? verifiedFiled : verifiedStored
            verifiedV2Found = {
              journal: {
                ...newest,
                retired: verifiedStored.retired === true || verifiedFiled.retired === true,
                ...(verifiedStored.preserveUnlistedChildren === true || verifiedFiled.preserveUnlistedChildren === true
                  ? { preserveUnlistedChildren: true }
                  : {}),
              },
              filed: true,
              v2: true,
            }
          } else if (verifiedFiled !== undefined) {
            verifiedV2Found = { journal: verifiedFiled, filed: true, v2: true }
          } else if (verifiedStored !== undefined) {
            verifiedV2Found = { journal: verifiedStored, filed: false, v2: true }
          }
          let maskedRetiredJournal: Partial<Journal> | undefined
          if (ignoreSuperseded !== undefined && verifiedV2Found !== undefined && verifiedV2Found.journal.retired !== true) {
            const rawStored =
              v2SlotAll.stored !== undefined &&
              v2SlotAll.stored.size === source.size &&
              digestOfRec(v2SlotAll.stored) === liveDigest
                ? v2SlotAll.stored
                : undefined
            let rawFiled: Partial<Journal> | undefined
            for (const f of v2SlotAll.filed) {
              if (
                f.size === source.size &&
                digestOfRec(f) === liveDigest &&
                (rawFiled === undefined || seqOf(f) > seqOf(rawFiled))
              ) {
                rawFiled = f
              }
            }
            if (
              rawStored !== undefined &&
              rawFiled !== undefined &&
              Array.isArray(rawStored.files) &&
              Array.isArray(rawFiled.files) &&
              sameNames(rawStored.files, rawFiled.files) &&
              rawStored.fates === rawFiled.fates
            ) {
              const newest = seqOf(rawFiled) >= seqOf(rawStored) ? rawFiled : rawStored
              const other = newest === rawStored ? rawFiled : rawStored
              const a = writtenOf(rawStored)
              const b = writtenOf(rawFiled)
              const newestWritten = newest === rawStored ? a : b
              const otherWritten = newest === rawStored ? b : a
              const { mergedDigest, mergedLegacy, mergedVerified } = Writer.mergeSlotLegacyMeta(
                newest,
                other,
                liveDigest,
                liveDigest,
                newestWritten,
                otherWritten,
              )
              const { legacyPartsVerified: _dropNewestVerified, ...newestRest } = newest
              const rawMergedJournal: Partial<Journal> = {
                ...newestRest,
                ...(mergedDigest !== undefined ? { sourceFnv1a: mergedDigest } : {}),
                ...(mergedLegacy ? { legacyResumed: true } : {}),
                ...(mergedVerified ? { legacyPartsVerified: true } : {}),
                written: a.map((w, i) => w || b[i] === true),
                seq: Math.max(seqOf(rawStored), seqOf(rawFiled)),
                retired: rawStored.retired === true || rawFiled.retired === true,
                ...(rawStored.preserveUnlistedChildren === true || rawFiled.preserveUnlistedChildren === true
                  ? { preserveUnlistedChildren: true }
                  : {}),
              }
              if (rawMergedJournal.retired === true && Writer.matchesAnySuperseded(rawMergedJournal, ignoreSuperseded)) {
                verifiedV2Found = undefined
                maskedRetiredJournal = rawMergedJournal
              }
            }
            const matchedSuperseded =
              verifiedV2Found !== undefined
                ? v2MatchingDigest.find(
                    r =>
                      r.retired === true &&
                      Writer.matchesAnySuperseded(r, ignoreSuperseded) &&
                      seqOf(r) >= seqOf(verifiedV2Found!.journal),
                  )
                : undefined
            if (matchedSuperseded !== undefined) {
              verifiedV2Found = undefined
              maskedRetiredJournal = matchedSuperseded
            }
          }
          const hasUnsupersededDigestlessV2 = v2Records.some(
            r =>
              r !== undefined &&
              r.size === source.size &&
              digestOfRec(r) === undefined &&
              (ignoreSuperseded === undefined || !Writer.matchesAnySuperseded(r, ignoreSuperseded)),
          )
          const hasNoPendingMetadata = (j: Partial<Journal>): boolean =>
            j.waits !== true &&
            (!Array.isArray(j.files) || j.files.length === 0) &&
            (!Array.isArray(j.written) || j.written.length === 0) &&
            (!Array.isArray(j.reconciled) || j.reconciled.length === 0) &&
            normalizeReconciled(j.reconciled).length === 0 &&
            (!Array.isArray(j.pendingReconcile) || j.pendingReconcile.length === 0) &&
            normalizeReconciled(j.pendingReconcile, true).length === 0 &&
            (!Array.isArray(j.stagedFiles) || j.stagedFiles.length === 0) &&
            normalizeStagedRefs(j.stagedFiles).length === 0 &&
            (!Array.isArray(j.backupFiles) || j.backupFiles.length === 0) &&
            normalizeBackups(j.backupFiles).length === 0 &&
            (!Array.isArray(j.deliverableRefs) || j.deliverableRefs.length === 0) &&
            normalizeStagedRefs(j.deliverableRefs).length === 0 &&
            (!Array.isArray(j.adopted) || j.adopted.length === 0) &&
            (!Array.isArray(j.unverifiedAdopted) || j.unverifiedAdopted.length === 0) &&
            (!Array.isArray(j.diffGenAdopted) || j.diffGenAdopted.length === 0) &&
            (!Array.isArray(j.uncertainLines) || j.uncertainLines.length === 0) &&
            (!Array.isArray(j.uncertain) || !j.uncertain.some(Boolean)) &&
            (!Array.isArray(j.refusals) || j.refusals.length === 0) &&
            (!Array.isArray(j.reasons) || j.reasons.length === 0) &&
            (typeof j.attempt !== 'string' || j.attempt === '') &&
            (!Array.isArray(j.attempts) || j.attempts.length === 0) &&
            (!Array.isArray(j.accountedKeys) || j.accountedKeys.length === 0) &&
            (!Array.isArray(j.skippedRowKeys) || j.skippedRowKeys.length === 0) &&
            (!Array.isArray(j.landedRowKeys) || j.landedRowKeys.length === 0) &&
            j.emitRetiredAccountedKeys !== true &&
            j.supersedesV1 === undefined
          const allLandedNothingPending = (j: Partial<Journal> | undefined): j is Partial<Journal> =>
            j !== undefined &&
            typeof j.fates === 'string' &&
            j.fates.length > 0 &&
            [...j.fates].every(ch => ch === 'L') &&
            hasNoPendingMetadata(j)
          const v2OtherGenClean = v2Records.every(
            r =>
              r === undefined ||
              (r.size === source.size && digestOfRec(r) === liveDigest) ||
              (r.size === source.size && digestOfRec(r) === undefined) ||
              allLandedNothingPending(r),
          )
          const v1AllClean =
            v1SlotAll.tornSizes.length === 0 &&
            v1Records.every(
              r =>
                r === undefined ||
                (ignoreSuperseded !== undefined && Writer.matchesAnySuperseded(r, ignoreSuperseded)) ||
                (allLandedNothingPending(r) &&
                  (r.size !== source.size ||
                    (r.legacyResumed !== true &&
                      seqOf(foundRec.journal) > seqOf(r) &&
                      r.fates === foundRec.journal.fates))),
            )
          if (
            !hasUnsupersededDigestlessV2 &&
            v2OtherGenClean &&
            v1AllClean &&
            v2SlotAll.tornSizes.length === 0 &&
            verifiedV2Found !== undefined &&
            unsupersededV2.length > 0 &&
            foundRec.journal.legacyResumed !== true &&
            allLandedNothingPending(foundRec.journal) &&
            verifiedV2Found.journal.legacyResumed !== true &&
            allLandedNothingPending(verifiedV2Found.journal) &&
            verifiedV2Found.journal.fates === foundRec.journal.fates &&
            unsupersededV2.every(
              r => r.legacyResumed !== true && allLandedNothingPending(r) && r.fates === foundRec.journal.fates,
            ) &&
            !(await this.hasLiveChildReferencingParent(source.dir, source.name, {
              size: source.size,
              liveDigest,
              chosenDone: foundRec.journal,
              allLandedNothingPending,
              hasNoPendingMetadata,
              ignoreOwnSendingMark,
            }))
          ) {
            return {
              found: {
                ...verifiedV2Found,
                journal: { ...verifiedV2Found.journal, preserveUnlistedChildren: true },
              },
              liveDigest,
              strict: true,
              staleHeld: held !== undefined && held.sourceFnv1a !== undefined && held.sourceFnv1a !== liveDigest,
            }
          }
          // Corroborated digest-less 0.1.3 retirement vs exact-digest v2 lacking
          // independent causal proof that it superseded the 0.1.3 attempt: fail
          // closed as 'conflict' so 'auto' neither resends rows after a completed
          // 0.1.3 replay nor truncates an equal-size Gen 2 file unsent, while
          // preserving both superseded descriptors for `/bqaa-backfill force`.
          const v2Slot = await this.readJournalSlot(
            { ...source, fnv1a: liveDigest, strictFnv1a: true },
            source.v2RecordKey,
            source.v2RecordFiles,
            true,
            ignoreSuperseded,
          )
          let v2Con = maskedRetiredJournal ?? v2Slot.found?.journal
          if (v2Con === undefined) {
            v2Con = v2MatchingDigest[0]!
            for (const r of v2MatchingDigest) {
              if (seqOf(r) > seqOf(v2Con)) v2Con = r
            }
          }
          return {
            found: 'conflict',
            liveDigest,
            supersededConflictDone: foundRec.journal,
            supersededConflictV2: v2Con,
          }
        }
      }
      if (v2Records.some(r => hasContradictingDigestRecord(r, true)) || v1Records.some(r => hasContradictingDigestRecord(r, false))) {
        const strictFound = await this.readJournal({ ...source, fnv1a: liveDigest, strictFnv1a: true }, undefined, undefined, undefined, ignoreSuperseded)
        if (strictFound !== undefined) {
          return {
            found: strictFound,
            liveDigest,
            strict: true,
            staleHeld: held !== undefined && held.sourceFnv1a !== undefined && held.sourceFnv1a !== liveDigest,
          }
        }
      }
    }
    return { found, liveDigest }
  }

  private async hasMatchingDoneMark(
    source: Source,
    entries: readonly { name: string; kind?: string; size: number }[],
    digest?: string,
    strictDigest = false,
    trust: DoneMarkTrust = strictDigest ? 'verified' : 'any',
  ): Promise<{ matched: boolean; torn: boolean }> {
    const { records, torn } = await this.doneMarksAll({ ...source, fnv1a: undefined, strictFnv1a: undefined }, entries)
    if (torn) return { matched: false, torn: true }
    const nonSentinels = records.filter(r => !isEmptiedSentinel(r))
    return { matched: Writer.matchingDoneMarks(nonSentinels, digest, strictDigest, trust).length > 0, torn: false }
  }

  private async companionExistsWhenOmitted(file: string, listedByDir: Map<string, Set<string>>): Promise<boolean> {
    if (this.io.exists !== undefined) return true
    try {
      const dir = dirOf(file)
      let names = listedByDir.get(dir)
      if (names === undefined) {
        const entries = await this.io.listDir(dir)
        names = new Set(entries.filter(e => e.kind === undefined || e.kind === 'file').map(e => e.name))
        listedByDir.set(dir, names)
      }
      return names.has(baseOf(file))
    } catch {
      return true
    }
  }

  private async hasLiveChildReferencingParent(
    dir: string,
    parentName: string,
    parentCtx: {
      size: number
      liveDigest: string
      chosenDone: Partial<Journal>
      allLandedNothingPending: (j: Partial<Journal> | undefined) => j is Partial<Journal>
      hasNoPendingMetadata: (j: Partial<Journal>) => boolean
      ignoreOwnSendingMark: boolean
    },
  ): Promise<boolean> {
    try {
      const entries = await this.io.listDir(dir)
      const companionsBySource = groupCompanions(entries)
      const liveFiles = new Map<string, number>()
      const referencesParentInComp = async (compName: string): Promise<boolean> => {
        const rawMark = await this.io.readFile(joinPath(dir, compName))
        if (rawMark === '') return true
        const parsedMark = journalOf(rawMark) as {
          retired?: unknown
          stagedFor?: unknown
          replaces?: unknown
        } | 'torn' | undefined
        if (parsedMark === 'torn') return true
        if (parsedMark === undefined || parsedMark.retired === true) return false
        return (
          (typeof parsedMark.stagedFor === 'string' && parsedMark.stagedFor !== '' && baseOf(parsedMark.stagedFor) === parentName) ||
          (typeof parsedMark.replaces === 'string' && parsedMark.replaces !== '' && baseOf(parsedMark.replaces) === parentName)
        )
      }
      for (const entry of entries) {
        if (entry.kind !== undefined && entry.kind !== 'file') continue
        liveFiles.set(entry.name, entry.size)
        if (v1SkipStashOf(entry.name) === parentName) {
          if (entry.size > 0) return true
          if (this.io.now() - this.writtenSince(joinPath(dir, entry.name), entry.mtimeMs) < WRITE_PENDING_MS) {
            return true
          }
          continue
        }
        if (entry.size <= 0) {
          const compOf = recordOf(entry.name)
          if (compOf !== null && kindOf(compOf) !== null) {
            const markBy = markerOf(entry.name, compOf)
            if (
              markBy !== null &&
              !(compOf === parentName && markBy === this.mark) &&
              this.io.now() - this.writtenSince(joinPath(dir, entry.name), entry.mtimeMs) < WRITE_PENDING_MS
            ) {
              return true
            }
          }
        }
        if (entry.name === parentName || kindOf(entry.name) === null) continue
        if (entry.size <= 0) {
          if (this.io.now() - this.writtenSince(joinPath(dir, entry.name), entry.mtimeMs) < WRITE_PENDING_MS) {
            return true
          }
          continue
        }
        if (entry.size > HOST_FILE_BYTES) return true
        const info = await this.readParentInfo(dir, entry.name, entry.size)
        if (info.state === 'error' || info.state === 'oversized' || info.state === 'empty') return true
        if (info.state === 'ok' && (!info.complete || info.parent === parentName)) return true
        for (const comp of companionsBySource.get(entry.name) ?? []) {
          if (markerOf(comp.name, entry.name) === null || comp.size <= 0) continue
          if (await referencesParentInComp(comp.name)) return true
        }
      }
      // Inspect the parent's own sending and completion markers across all
      // generations so an in-flight older/reloaded writer's standing sending
      // marker or an unresolved/torn completion marker blocks shortcut retirement.
      const parentPath = joinPath(dir, parentName)
      for (const comp of companionsBySource.get(parentName) ?? []) {
        const markBy = markerOf(comp.name, parentName)
        if (markBy === null || comp.size <= 0) continue
        const rawMark = await this.io.readFile(joinPath(dir, comp.name))
        if (rawMark === '') return true
        const parsedMark = journalOf(rawMark) as
          | (Partial<Journal> & {
              sending?: unknown
              by?: unknown
              stagedFor?: unknown
              replaces?: unknown
              backup?: unknown
              childGuard?: unknown
            })
          | 'torn'
          | undefined
        if (
          parsedMark === 'torn' ||
          parsedMark === undefined ||
          parsedMark === null ||
          typeof parsedMark !== 'object' ||
          Array.isArray(parsedMark)
        ) {
          return true
        }
        const markUncertainFlag = (parsedMark as { uncertain?: unknown }).uncertain === true
        const isDoneFile = doneMarkerOf(comp.name, parentName) !== null
        if (isDoneFile && parsedMark.retired === true) {
          if (parsedMark.sending === true || markUncertainFlag) return true
          if (isEmptiedSentinel(parsedMark)) {
            if (!parentCtx.hasNoPendingMetadata(parsedMark)) return true
            continue
          }
          if (typeof parsedMark.size !== 'number' || !Number.isFinite(parsedMark.size) || parsedMark.size <= 0) return true
          if (
            parsedMark.sourceFnv1a !== undefined &&
            (typeof parsedMark.sourceFnv1a !== 'string' || parsedMark.sourceFnv1a === '')
          ) {
            return true
          }
          if (!parentCtx.allLandedNothingPending(parsedMark)) return true
          if (parsedMark.legacyResumed === true && (parsedMark.size === parentCtx.size || parsedMark.legacyPartsVerified !== true)) {
            return true
          }
          const recDigest =
            typeof parsedMark.sourceFnv1a === 'string' && parsedMark.sourceFnv1a !== '' ? parsedMark.sourceFnv1a : undefined
          if (
            parsedMark.size === parentCtx.size &&
            ((recDigest !== undefined && recDigest !== parentCtx.liveDigest) ||
              parsedMark.fates !== parentCtx.chosenDone.fates)
          ) {
            return true
          }
        } else {
          const ownPreSendMark =
            parentCtx.ignoreOwnSendingMark &&
            isDoneFile &&
            markBy === this.mark &&
            parsedMark.sending === true &&
            parsedMark.retired !== true &&
            !markUncertainFlag &&
            parsedMark.size === parentCtx.size &&
            (parsedMark.by === undefined || parsedMark.by === this.mark) &&
            (typeof parsedMark.stagedFor !== 'string' || parsedMark.stagedFor === '') &&
            parsedMark.childGuard !== true &&
            parsedMark.backup !== true &&
            (typeof parsedMark.replaces !== 'string' || parsedMark.replaces === '') &&
            this.uncertainSources.get(parentPath) !== parentCtx.size
          if (!ownPreSendMark) return true
        }
      }
      for (const [ofName, compList] of companionsBySource) {
        if (ofName === parentName || kindOf(ofName) === null) continue
        if ((liveFiles.get(ofName) ?? 0) > 0) continue
        for (const comp of compList) {
          if (markerOf(comp.name, ofName) === null || comp.size <= 0) continue
          if (this.io.now() - this.writtenSince(joinPath(dir, comp.name), comp.mtimeMs) >= WRITE_PENDING_MS) continue
          if (await referencesParentInComp(comp.name)) return true
        }
      }
      return false
    } catch {
      return true
    }
  }

  private async readJournalSlotAll(
    recordKey: string,
    recordFiles: readonly string[],
    live = false,
  ): Promise<{ stored: Partial<Journal> | undefined; filed: Partial<Journal>[]; tornSizes: (number | null)[] }> {
    const rawRead = await this.io.storeGet(recordKey)
    const read = isClearedSlot(rawRead) ? undefined : (rawRead as Partial<Journal>)
    const filed: Partial<Journal>[] = []
    const tornSizes: (number | null)[] = []
    const listedByDir = new Map<string, Set<string>>()
    for (const file of recordFiles) {
      if (this.io.exists !== undefined && !(await this.io.exists(file))) continue
      const text = await this.io.readFile(file)
      // An existing empty companion beside a live source file is a torn write
      // interrupted before its first byte (matches `readJournalSlot`).
      const emptyExists = text === '' && live && (await this.companionExistsWhenOmitted(file, listedByDir))
      const kept = emptyExists ? 'torn' : journalOf(text)
      if (kept === 'torn') {
        const matched = /(?<!\\)"size"\s*:\s*(\d+)\s*[,}]/.exec(text)
        tornSizes.push(matched ? Number(matched[1]) : null)
      } else if (kept !== undefined) {
        filed.push(kept)
      }
    }
    return { stored: read, filed, tornSizes }
  }

  // What becomes of the file `path`, which a replay of `parent` wrote (the
  // parent `size` long, 0 once emptied or gone): `go` once the parent's
  // record has it as written, or names other files (another replay's
  // outcome), or is gone; `wait` while the parent still holds its rows and
  // its record may yet write the file again, or while that record cannot be
  // read, is cut off, conflicts, or is yet to be written (a replay's mark).
  // Before authorizing `drop`, all parent-size generations are inspected so
  // records from different parent sizes are never compared by `seq`: any
  // distinct-size generation that names the child yields `go`, a single
  // unambiguous generation with no unexplained torn evidence that does not
  // name it yields `drop`, and conflicting or incomplete evidence yields
  // `ambiguous` so the child is preserved rather than truncated.
  private async parentFate(dir: string, parent: string, path: string, size: number, c: Config): Promise<'go' | 'wait' | 'wait-pending' | 'drop' | 'ambiguous'> {
    const parentName = baseOf(parent)
    const targetName = baseOf(path)
    const namesTarget = (journal: Partial<Journal>): boolean =>
      (Array.isArray(journal.files) ? journal.files : []).some(entry => entry === path || baseOf(entry) === targetName)
    if (size > 0) {
      let found: Found | Pending | 'torn' | 'conflict' | undefined
      const liveParentSource = sourceFor(dir, parentName, size, c)
      try {
        found = await this.readJournal(liveParentSource)
        const alreadyNamesTarget =
          found !== undefined &&
          found !== 'torn' &&
          found !== 'conflict' &&
          !('pending' in found) &&
          (Array.isArray(found.journal.files) ? found.journal.files : []).some(entry => entry === path || baseOf(entry) === targetName) &&
          normalizeReconciled(found.journal.reconciled).find(entry => entry.name === targetName) === undefined
        const needsParentDigestCheck =
          found === 'conflict' ||
          (!alreadyNamesTarget &&
            found !== undefined &&
            found !== 'torn' &&
            !('pending' in found) &&
            ((typeof found.journal.sourceFnv1a === 'string' && found.journal.sourceFnv1a !== '') ||
              (found.filed === true && found.journal.retired === true)))
        if (needsParentDigestCheck) {
          const liveParent = await this.readLiveJournal(joinPath(dir, parentName), liveParentSource, undefined, found)
          found = liveParent.found
        }
      } catch {
        return 'wait'
      }
      if (found === 'torn' || found === 'conflict' || (found !== undefined && 'pending' in found)) return 'wait'
      if (found === undefined) return 'go'
      const reconciledEntry = normalizeReconciled(found.journal.reconciled).find(entry => entry.name === targetName)
      const at = (Array.isArray(found.journal.files) ? found.journal.files : []).findIndex(entry => entry === path || baseOf(entry) === targetName)
      if (found.journal.retired === true) {
        // Retired markers keep reconciled basenames in `files` so 0.1.3 never
        // drops a repopulated child; fall through to the multi-generation
        // digest check whenever `targetName` is either reconciled or unnamed.
        if (at !== -1 && reconciledEntry === undefined) return 'go'
      } else {
        if (at !== -1) return writtenOf(found.journal)[at] === true ? 'go' : 'wait'
        if (normalizeStaged(found.journal.stagedFiles).includes(targetName)) return 'wait'
        if (reconciledEntry !== undefined) {
          if (reconciledEntry.fnv1a === '') return 'wait'
          try {
            const curRaw = await this.io.readFile(path)
            if (curRaw === '' || (utf8Length(curRaw) === reconciledEntry.size && fnv1a(curRaw) === reconciledEntry.fnv1a)) return 'wait'
          } catch {
            return 'wait'
          }
        }
        const pendingEntry = normalizeReconciled(found.journal.pendingReconcile, true).find(entry => entry.name === targetName)
        if (pendingEntry !== undefined) {
          if (pendingEntry.fnv1a === '') return 'wait-pending'
          try {
            const curRaw = await this.io.readFile(path)
            if (curRaw === '' || (utf8Length(curRaw) === pendingEntry.size && fnv1a(curRaw) === pendingEntry.fnv1a)) return 'wait-pending'
          } catch {
            return 'wait'
          }
        }
        return 'go'
      }
      // Never authorize `drop` from a single-size lookup alone: fall through to
      // the multi-generation inspection below so another parent-size generation
      // that owns `path` is not overlooked.
    }
    const source = { ...sourceFor(dir, parentName, -1, c), live: false }
    let entries: readonly DirEntry[]
    let doneAll: { records: Partial<Journal>[]; torn: boolean }
    let v1: { stored: Partial<Journal> | undefined; filed: Partial<Journal>[]; tornSizes: (number | null)[] }
    let v2: { stored: Partial<Journal> | undefined; filed: Partial<Journal>[]; tornSizes: (number | null)[] }
    try {
      entries = await this.io.listDir(dir)
      doneAll = await this.doneMarksAll(source, entries)
      ;[v1, v2] = await Promise.all([
        this.readJournalSlotAll(source.recordKey, source.recordFiles),
        this.readJournalSlotAll(source.v2RecordKey, source.v2RecordFiles),
      ])
    } catch {
      return 'wait'
    }
    type RawSizeGroup = {
      doneRecords: Partial<Journal>[]
      v1Stored?: Partial<Journal>
      v1Filed: Partial<Journal>[]
      v2Stored?: Partial<Journal>
      v2Filed: Partial<Journal>[]
    }
    const bySize = new Map<number, RawSizeGroup>()
    const rawBucketFor = (journal: Partial<Journal>): RawSizeGroup => {
      const sz = typeof journal.size === 'number' ? journal.size : -1
      let bucket = bySize.get(sz)
      if (!bucket) {
        bucket = { doneRecords: [], v1Filed: [], v2Filed: [] }
        bySize.set(sz, bucket)
      }
      return bucket
    }
    for (const d of doneAll.records) {
      if (!isEmptiedSentinel(d)) rawBucketFor(d).doneRecords.push(d)
    }
    if (v1.stored !== undefined) rawBucketFor(v1.stored).v1Stored = v1.stored
    for (const f of v1.filed) rawBucketFor(f).v1Filed.push(f)
    if (v2.stored !== undefined) rawBucketFor(v2.stored).v2Stored = v2.stored
    for (const f of v2.filed) rawBucketFor(f).v2Filed.push(f)
    if (bySize.size === 0) return 'go'
    const digestOf = (j: Partial<Journal> | undefined): string | undefined =>
      j !== undefined && typeof j.sourceFnv1a === 'string' && j.sourceFnv1a !== '' ? j.sourceFnv1a : undefined
    const mergeSameSlot = (a: Partial<Journal>, b: Partial<Journal>, allowV2Expand = false): Partial<Journal> | 'conflict' => {
      const aFiles = Array.isArray(a.files) ? a.files : []
      const bFiles = Array.isArray(b.files) ? b.files : []
      if (a.fates !== b.fates) return 'conflict'
      if (!sameNames(aFiles, bFiles)) {
        if (!allowV2Expand) return 'conflict'
        if (seqOf(b) > seqOf(a)) return withPreserveUnlisted(b, a)
        if (seqOf(a) > seqOf(b)) return withPreserveUnlisted(a, b)
        return 'conflict'
      }
      const aw = writtenOf(a)
      const bw = writtenOf(b)
      const base = seqOf(b) >= seqOf(a) ? b : a
      return {
        ...base,
        written: aw.map((w, i) => w || bw[i] === true),
        seq: Math.max(seqOf(a), seqOf(b)),
        retired: a.retired === true || b.retired === true,
        ...(a.preserveUnlistedChildren === true || b.preserveUnlistedChildren === true
          ? { preserveUnlistedChildren: true }
          : {}),
      }
    }
    const mergeSlot = (
      stored: Partial<Journal> | undefined,
      filed: Partial<Journal> | undefined,
      conflict: boolean | undefined,
      allowV2Expand = false,
    ): Partial<Journal> | 'conflict' | undefined => {
      if (conflict) return 'conflict'
      if (stored === undefined) return filed
      if (filed === undefined) return stored
      return mergeSameSlot(stored, filed, allowV2Expand)
    }
    const mergeDoneRecords = (winner: Partial<Journal>, other: Partial<Journal>): Partial<Journal> => {
      const winnerFiles = Array.isArray(winner.files) ? winner.files : []
      const otherFiles = Array.isArray(other.files) ? other.files : []
      const seenFiles = new Set(winnerFiles.filter((f): f is string => typeof f === 'string' && f !== '').map(baseOf))
      const mergedFiles = [...winnerFiles]
      for (const f of otherFiles) {
        if (typeof f === 'string' && f !== '' && !seenFiles.has(baseOf(f))) {
          seenFiles.add(baseOf(f))
          mergedFiles.push(f)
        }
      }
      const winnerRec = normalizeReconciled(winner.reconciled)
      const otherRec = normalizeReconciled(other.reconciled)
      const seenRec = new Set(winnerRec.map(r => r.name))
      const mergedRec = [...winnerRec]
      for (const r of otherRec) {
        if (!seenRec.has(r.name)) {
          seenRec.add(r.name)
          mergedRec.push(r)
        }
      }
      return {
        ...winner,
        files: mergedFiles,
        ...(mergedRec.length > 0 ? { reconciled: mergedRec } : {}),
        ...(winner.preserveUnlistedChildren === true || other.preserveUnlistedChildren === true
          ? { preserveUnlistedChildren: true }
          : {}),
      }
    }
    const resolved: { journal: Partial<Journal>; canAuthorizeDrop: boolean }[] = []
    let hasConflict = false
    const resolveSubGroup = (sub: RawSizeGroup, forceNoDrop = false): void => {
      let done: Partial<Journal> | undefined
      let doneConflict = false
      for (const d of sub.doneRecords) {
        if (done === undefined) {
          done = d
          continue
        }
        const ds = seqOf(d)
        const bs = seqOf(done)
        if (ds > bs) {
          done = withPreserveUnlisted(d, done)
          doneConflict = false
        } else if (ds < bs) {
          done = withPreserveUnlisted(done, d)
        } else {
          const dHas = digestOf(d) !== undefined
          const bHas = digestOf(done) !== undefined
          const crossVersionOrGenerationTie = dHas !== bHas || (dHas && bHas && d.sourceFnv1a !== done.sourceFnv1a)
          const sameFiles = sameNames(
            Array.isArray(d.files) ? d.files : [],
            Array.isArray(done.files) ? done.files : [],
          )
          if (doneConflict || (crossVersionOrGenerationTie && (!sameFiles || d.fates !== done.fates))) {
            // Equal-seq done records from different versions or equal-size
            // generations disagree (or a 3rd equal-seq mark arrives after a
            // conflict): prefer the `sourceFnv1a`-tagged record, union both
            // `files` and `reconciled`, and never authorize `'drop'` on the tie.
            const winner = dHas || !bHas ? d : done
            const other = winner === d ? done : d
            done = mergeDoneRecords(winner, other)
            doneConflict = true
          } else if (dHas || !bHas) {
            done = withPreserveUnlisted(d, done)
          } else {
            done = withPreserveUnlisted(done, d)
          }
        }
      }
      let v1Filed: Partial<Journal> | undefined
      let v1Conflict = false
      for (const f of sub.v1Filed) {
        if (v1Filed === undefined) v1Filed = f
        else {
          const merged = mergeSameSlot(v1Filed, f)
          if (merged !== 'conflict') {
            v1Filed = merged
          } else if (f.retired === true && v1Filed.retired !== true && seqOf(f) > seqOf(v1Filed)) {
            v1Filed = withPreserveUnlisted(f, v1Filed)
          } else if (v1Filed.retired === true && f.retired !== true && seqOf(v1Filed) > seqOf(f)) {
            // Keep the higher-seq retired v1 shadow over an unretired stale companion.
            v1Filed = withPreserveUnlisted(v1Filed, f)
          } else {
            v1Conflict = true
          }
        }
      }
      let v2Filed: Partial<Journal> | undefined
      let v2Conflict = false
      for (const f of sub.v2Filed) {
        if (v2Filed === undefined) v2Filed = f
        else {
          const merged = mergeSameSlot(v2Filed, f, true)
          if (merged === 'conflict') v2Conflict = true
          else v2Filed = merged
        }
      }
      const v1Merged =
        !v1Conflict &&
        v1Filed !== undefined &&
        v1Filed.retired === true &&
        (sub.v1Stored === undefined || (sub.v1Stored.retired !== true && seqOf(v1Filed) > seqOf(sub.v1Stored)))
          ? sub.v1Stored !== undefined
            ? withPreserveUnlisted(v1Filed, sub.v1Stored)
            : v1Filed
          : mergeSlot(sub.v1Stored, v1Filed, v1Conflict)
      const v2Merged = mergeSlot(sub.v2Stored, v2Filed, v2Conflict, true)
      if (done !== undefined) {
        let doneJournal = done
        if (v2Merged !== undefined && v2Merged !== 'conflict' && normalizeReconciled(done.reconciled).length === 0) {
          const v2AllWritten = writtenOf(v2Merged).every(Boolean)
          const v2Reconciled = v2AllWritten ? normalizeReconciled(v2Merged.reconciled) : []
          const v2Pending = normalizeReconciled(v2Merged.pendingReconcile, true)
          const v2Adopted = Array.isArray(v2Merged.adopted)
            ? v2Merged.adopted.filter((f): f is string => typeof f === 'string' && f !== '').map(baseOf)
            : []
          const v2NonFresh = new Set([...v2Reconciled.map(r => r.name), ...v2Pending.map(p => p.name), ...v2Adopted])
          const doneCoversV2Leftovers = (): boolean => {
            if (!Array.isArray(doneJournal.files) || doneJournal.files.length === 0) return false
            if (doneJournal.files.some(f => typeof f !== 'string' || f === '' || v2NonFresh.has(baseOf(f)))) return false
            if (
              typeof v2Merged.fates !== 'string' ||
              typeof doneJournal.fates !== 'string' ||
              v2Merged.fates === '' ||
              doneJournal.fates.length !== v2Merged.fates.length
            ) {
              return false
            }
            let hasNonLanded = false
            for (let i = 0; i < v2Merged.fates.length; i += 1) {
              if (v2Merged.fates[i] !== 'L') {
                hasNonLanded = true
                if (doneJournal.fates[i] !== v2Merged.fates[i]) return false
              }
            }
            return hasNonLanded
          }
          const v2Written = writtenOf(v2Merged)
          const v2WrittenLeftovers =
            v2AllWritten && !doneCoversV2Leftovers() && Array.isArray(v2Merged.files)
              ? v2Merged.files
                  .map((f, i) => (v2Written[i] === true && typeof f === 'string' && f !== '' ? baseOf(f) : ''))
                  .filter(n => n !== '' && !v2Adopted.includes(n))
              : []
          const extraFiles = [...v2Adopted, ...v2Pending.map(p => p.name), ...v2WrittenLeftovers].filter(
            n => !(Array.isArray(doneJournal.files) && doneJournal.files.some(f => typeof f === 'string' && baseOf(f) === n)),
          )
          if (v2Reconciled.length > 0 || extraFiles.length > 0) {
            doneJournal = {
              ...doneJournal,
              ...(v2Reconciled.length > 0 ? { reconciled: v2Reconciled } : {}),
              ...(extraFiles.length > 0
                ? { files: [...(Array.isArray(doneJournal.files) ? doneJournal.files : []), ...extraFiles] }
                : {}),
            }
          }
        }
        if (digestOf(done) === undefined) {
          for (const [slotRec, isV2Slot] of [
            ...[sub.v1Stored, ...sub.v1Filed].map(r => [r, false] as const),
            ...[sub.v2Stored, ...sub.v2Filed].map(r => [r, true] as const),
          ]) {
            if (slotRec === undefined || slotRec.size !== done.size) continue
            const recDg = digestOf(slotRec)
            if (recDg === undefined) continue
            const doneFiles = Array.isArray(doneJournal.files) ? doneJournal.files : []
            const recFiles = Array.isArray(slotRec.files) ? slotRec.files : []
            const isLegit013Cont =
              !isV2Slot &&
              slotRec.retired !== true &&
              seqOf(doneJournal) > seqOf(slotRec) &&
              doneJournal.fates === slotRec.fates &&
              sameNames(doneFiles, recFiles)
            if (!isLegit013Cont) {
              doneConflict = true
              resolved.push({ journal: slotRec, canAuthorizeDrop: false })
            }
          }
        } else if (done.legacyResumed === true && done.legacyPartsVerified !== true) {
          doneConflict = true
          for (const slotRec of [sub.v1Stored, ...sub.v1Filed]) {
            if (slotRec === undefined || slotRec.size !== done.size) continue
            const recDg = digestOf(slotRec)
            if (recDg !== undefined && recDg !== digestOf(done)) continue
            resolved.push({ journal: slotRec, canAuthorizeDrop: false })
          }
        }
        const v1Preserve =
          v1Merged === 'conflict'
            ? sub.v1Stored?.preserveUnlistedChildren === true || sub.v1Filed.some(r => r.preserveUnlistedChildren === true)
            : v1Merged?.preserveUnlistedChildren === true
        const v2Preserve =
          v2Merged === 'conflict'
            ? sub.v2Stored?.preserveUnlistedChildren === true || sub.v2Filed.some(r => r.preserveUnlistedChildren === true)
            : v2Merged?.preserveUnlistedChildren === true
        const hasPreserveUnlisted = doneJournal.preserveUnlistedChildren === true || v1Preserve || v2Preserve
        resolved.push({ journal: doneJournal, canAuthorizeDrop: !forceNoDrop && !doneConflict && !hasPreserveUnlisted })
        return
      }
      if (v1Merged === 'conflict' || v2Merged === 'conflict') {
        hasConflict = true
      } else if (v1Merged !== undefined && v2Merged !== undefined) {
        const picked = Writer.pickJournalSlots(
          { found: { journal: v1Merged, filed: v1Filed !== undefined }, torn: false },
          { found: { journal: v2Merged, filed: v2Filed !== undefined, v2: true }, torn: false },
        )
        if (picked === 'conflict') hasConflict = true
        else if (picked !== undefined) {
          const v2PendingOrSuperseded =
            normalizeReconciled(v2Merged.pendingReconcile, true).length > 0 ||
            normalizeStaged(v2Merged.stagedFiles).length > 0 ||
            normalizeSupersededV1(v2Merged.supersedesV1) !== undefined
          const canAuthorizeDrop =
            !forceNoDrop &&
            picked.journal.preserveUnlistedChildren !== true &&
            (picked.journal.retired === true ||
              (!v2PendingOrSuperseded &&
                v1Merged.fates === v2Merged.fates &&
                sameNames(Array.isArray(v1Merged.files) ? v1Merged.files : [], Array.isArray(v2Merged.files) ? v2Merged.files : [])))
          resolved.push({ journal: picked.journal, canAuthorizeDrop })
        }
      } else if (v1Merged !== undefined) {
        resolved.push({ journal: v1Merged, canAuthorizeDrop: !forceNoDrop && v1Merged.preserveUnlistedChildren !== true })
      } else if (v2Merged !== undefined) {
        // A v2 split never empties its parent without writing a retired done
        // mark, so a bare v2 journal beside an emptied parent cannot prove
        // ownership over unlisted children from other generations.
        resolved.push({ journal: v2Merged, canAuthorizeDrop: false })
      }
    }
    let hasMultipleExplicitDigestsInAnyGroup = false
    for (const rawGroup of bySize.values()) {
      const explicitDigests = new Set<string>()
      for (const r of [...rawGroup.doneRecords, rawGroup.v1Stored, ...rawGroup.v1Filed, rawGroup.v2Stored, ...rawGroup.v2Filed]) {
        const dg = digestOf(r)
        if (dg !== undefined) explicitDigests.add(dg)
      }
      if (explicitDigests.size <= 1) {
        resolveSubGroup(rawGroup)
        continue
      }
      hasMultipleExplicitDigestsInAnyGroup = true
      // Multiple distinct equal-size 0.1.4 generations (`sourceFnv1a`) coexist
      // at the same byte size: resolve each digest generation separately so an
      // older retired generation's done mark never shadows a newer equal-size
      // generation's `v1`/`v2` or `done` record and drops its live child.
      let maxExplicitDoneSeq = -1
      for (const d of rawGroup.doneRecords) {
        if (digestOf(d) !== undefined && seqOf(d) > maxExplicitDoneSeq) maxExplicitDoneSeq = seqOf(d)
      }
      for (const dg of explicitDigests) {
        resolveSubGroup({
          doneRecords: rawGroup.doneRecords.filter(r => digestOf(r) === dg),
          v1Stored: digestOf(rawGroup.v1Stored) === dg ? rawGroup.v1Stored : undefined,
          v1Filed: rawGroup.v1Filed.filter(r => digestOf(r) === dg),
          v2Stored: digestOf(rawGroup.v2Stored) === dg ? rawGroup.v2Stored : undefined,
          v2Filed: rawGroup.v2Filed.filter(r => digestOf(r) === dg),
        })
      }
      const digestLessDone = rawGroup.doneRecords.filter(r => digestOf(r) === undefined && seqOf(r) >= maxExplicitDoneSeq)
      if (digestLessDone.length > 0) {
        resolveSubGroup({ doneRecords: digestLessDone, v1Filed: [], v2Filed: [] }, true)
      }
    }
    if (bySize.size === 1 && resolved.length <= 1) {
      if (hasConflict || resolved.length === 0) return 'ambiguous'
      const only = resolved[0]!
      const unexplainedTorn = [...v1.tornSizes, ...v2.tornSizes].some(
        sz => sz === null || sz !== only.journal.size || only.journal.retired !== true,
      )
      // Check reconciled digests BEFORE `namesTarget` because retired markers
      // also keep reconciled basenames in `files` so 0.1.3 never drops a child
      // repopulated after retirement. An unchanged reconciled child drops; a
      // repopulated child (size or FNV-1a mismatch) proceeds (`go`).
      const reconciledEntry = normalizeReconciled(only.journal.reconciled).find(entry => entry.name === targetName)
      if (reconciledEntry !== undefined) {
        try {
          const curRaw = await this.io.readFile(path)
          if (curRaw !== '' && (utf8Length(curRaw) !== reconciledEntry.size || fnv1a(curRaw) !== reconciledEntry.fnv1a)) {
            return 'go'
          }
        } catch {
          return 'wait'
        }
        if (doneAll.torn || unexplainedTorn || !only.canAuthorizeDrop) return 'ambiguous'
        return only.journal.retired === true || writtenOf(only.journal).every(Boolean) ? 'drop' : 'go'
      }
      if (namesTarget(only.journal)) return 'go'
      if (doneAll.torn || unexplainedTorn || !only.canAuthorizeDrop) return 'ambiguous'
      // Do not drop an unlisted child while any non-retired, torn, malformed,
      // legacy sending, or fresh 0-byte marker stands beside the parent (sending
      // markers carry no content digest, so even an equal-size standing sending
      // marker may belong to an earlier equal-size generation whose retry child
      // just arrived).
      try {
        for (const entry of entries) {
          if (entry.kind !== undefined && entry.kind !== 'file') continue
          const markBy = markerOf(entry.name, parentName)
          if (markBy === null) continue
          if (entry.size <= 0) {
            // An emptied `outcome-done-<by>-<parent>` beside an already-emptied
            // parent (`size === 0`) is the normal state left by `unmark()` after
            // retirement (`v2` or `safeWithoutDoneMark`); keep fresh 0-byte
            // protection for live parents (`size > 0`) and legacy `outcome-sending-`
            // files (`unmark()` never writes `outcome-sending-`).
            if (
              markBy !== this.mark &&
              (size > 0 || doneMarkerOf(entry.name, parentName) === null) &&
              this.io.now() - this.writtenSince(joinPath(dir, entry.name), entry.mtimeMs) < WRITE_PENDING_MS
            ) {
              return 'ambiguous'
            }
            continue
          }
          const rawMark = await this.io.readFile(joinPath(dir, entry.name))
          if (rawMark === '') return 'ambiguous'
          const parsedMark = journalOf(rawMark) as { size?: unknown; sending?: unknown; retired?: unknown } | 'torn' | undefined
          if (
            parsedMark === 'torn' ||
            parsedMark === undefined ||
            parsedMark === null ||
            typeof parsedMark !== 'object' ||
            Array.isArray(parsedMark)
          ) {
            return 'ambiguous'
          }
          if (parsedMark.retired !== true || doneMarkerOf(entry.name, parentName) === null) {
            return 'ambiguous'
          }
        }
      } catch {
        return 'wait'
      }
      // Not named: a late copy of another session's outcome, where the record
      // is the mark the parent was done, or a whole one of an emptied parent
      // with every file it names written (its done mark lost, or never written:
      // its outcome has every row of the parent).
      return only.journal.retired === true || writtenOf(only.journal).every(Boolean) ? 'drop' : 'go'
    }
    // Multiple distinct parent-size generations coexist (e.g. a legacy 0.1.3
    // rewrite alongside a stale v2 slot): never drop a child genuinely named by
    // any resolved generation (ignoring reconciled-only basename entries whose
    // digest still matches the live file). If an unambiguous retired generation
    // explicitly recorded `targetName` in `reconciled` with a `{ size, fnv1a }`
    // digest that still matches the live file, authorize `'drop'` so reconciled
    // rows are not re-sent; preserve the child as `'ambiguous'` otherwise.
    let cachedRaw: string | undefined
    const readCur = async (): Promise<string | null> => {
      if (cachedRaw !== undefined) return cachedRaw
      try {
        cachedRaw = await this.io.readFile(path)
        return cachedRaw
      } catch {
        return null
      }
    }
    const matchesReconciledIn = async (journal: Partial<Journal>): Promise<'match' | 'mismatch' | 'none' | 'error'> => {
      const entry = normalizeReconciled(journal.reconciled).find(e => e.name === targetName)
      if (entry === undefined) return 'none'
      const curRaw = await readCur()
      if (curRaw === null) return 'error'
      return curRaw === '' || (utf8Length(curRaw) === entry.size && fnv1a(curRaw) === entry.fnv1a) ? 'match' : 'mismatch'
    }
    let hasMatchingRetiredReconciled = false
    for (const r of resolved) {
      const recState = await matchesReconciledIn(r.journal)
      if (recState === 'error') return 'wait'
      if (recState === 'match') {
        if (r.canAuthorizeDrop && r.journal.retired === true) hasMatchingRetiredReconciled = true
        continue
      }
      if (recState === 'mismatch' && bySize.size === 1 && !hasMultipleExplicitDigestsInAnyGroup) return 'go'
      if (namesTarget(r.journal)) return 'go'
    }
    if (!hasConflict && !doneAll.torn && hasMatchingRetiredReconciled) {
      return 'drop'
    }
    return 'ambiguous'
  }

  // Empties a file whose rows are already had elsewhere; false when it could
  // not be emptied (the next replay tries again).
  private async emptyCopy(path: string): Promise<boolean> {
    try {
      await this.io.writeFile(path, '')
      return true
    } catch (err) {
      this.recordError(`could not empty ${path}, whose rows are had elsewhere: ${errorText(err)}`)
      return false
    }
  }

  private async safeStoreDeleteSameSize(key: string, expectedSize: number, dir: string): Promise<void> {
    try {
      const rawStored = await this.io.storeGet(key)
      if (rawStored === undefined) return
      if (isClearedSlot(rawStored)) {
        await this.io.storeDelete(key)
        return
      }
      const stored = rawStored as Partial<Journal>
      if (expectedSize >= 0 && stored.size !== expectedSize) {
        const childNames = journalChildNames(stored)
        if (childNames.length > 0) {
          const entries = await this.io.listDir(dir)
          const liveNames = new Set(entries.filter(e => (e.kind === undefined || e.kind === 'file') && e.size > 0).map(e => e.name))
          if (childNames.some(n => liveNames.has(n))) return
        }
      }
      await this.io.storeDelete(key)
    } catch {
      // Best-effort safe delete.
    }
  }

  // Empties the files beside `source` that held its record: none is read
  // once the source is empty, or once the record is let go. Only truncates
  // entries that match `source.size` or have no remaining live child on disk.
  private async emptyRecordFiles(source: Source): Promise<void> {
    let liveNames: Set<string> | null = null
    const getLiveNames = async (): Promise<Set<string> | null> => {
      if (liveNames !== null) return liveNames
      try {
        liveNames = new Set((await this.io.listDir(source.dir)).filter(e => (e.kind === undefined || e.kind === 'file') && e.size > 0).map(e => e.name))
        return liveNames
      } catch {
        return null
      }
    }
    for (const file of [...source.recordFiles, ...source.v2RecordFiles]) {
      try {
        if (this.io.exists !== undefined && !(await this.io.exists(file))) continue
        const text = await this.io.readFile(file)
        if (text === '') continue
        const kept = journalOf(text)
        if (kept === 'torn') continue
        if (kept !== undefined && source.size >= 0 && kept.size !== source.size) {
          const childNames = journalChildNames(kept)
          if (childNames.length > 0) {
            const live = await getLiveNames()
            if (live === null || childNames.some(n => live.has(n))) continue
          }
        }
        await this.io.writeFile(file, '')
      } catch {
        // Left as it is.
      }
    }
  }

  private async readParentInfo(
    dir: string,
    name: string,
    size: number,
    parentIndex?: RunParentIndex,
  ): Promise<{ state: 'ok'; complete: boolean; parent: string | null } | { state: 'empty' } | { state: 'oversized' } | { state: 'error' }> {
    if (size <= 0) return { state: 'empty' }
    if (size > HOST_FILE_BYTES) return { state: 'oversized' }
    const cached = parentIndex?.get(name)
    if (cached !== undefined && cached.size === size) {
      return { state: 'ok', complete: true, parent: cached.parent }
    }
    try {
      const raw = await this.io.readFile(joinPath(dir, name))
      if (raw === '') {
        parentIndex?.delete(name)
        return { state: 'empty' }
      }
      const parsed = parseFile(raw)
      const parent = parsed.parent === null ? null : baseOf(parsed.parent)
      if (parsed.complete && utf8Length(raw) === size) {
        parentIndex?.set(name, { size, parent })
      }
      return { state: 'ok', complete: parsed.complete, parent }
    } catch {
      return { state: 'error' }
    }
  }

  private static lacksDeliveryProof(j: Partial<Journal>): boolean {
    return (
      typeof j.sourceFnv1a !== 'string' ||
      j.sourceFnv1a === '' ||
      (j.legacyResumed === true && j.legacyPartsVerified !== true)
    )
  }

  private static retiredLacksDeliveryProof(j: Partial<Journal>): boolean {
    return j.retired === true && Writer.lacksDeliveryProof(j)
  }

  private static mergeSlotLegacyMeta(
    newest: Partial<Journal>,
    other: Partial<Journal>,
    newestDigest: string | undefined,
    otherDigest: string | undefined,
    newestWritten: readonly boolean[],
    otherWritten: readonly boolean[],
  ): { mergedDigest: string | undefined; mergedLegacy: boolean; mergedVerified: boolean } {
    const mergedDigest = newestDigest ?? otherDigest
    const otherAddsBit =
      otherWritten.some((w, i) => w === true && newestWritten[i] !== true) ||
      (other.retired === true && newest.retired !== true)
    const otherIsUnverified =
      otherDigest === undefined || (other.legacyResumed === true && other.legacyPartsVerified !== true)
    const otherAddsUnverified = otherAddsBit && otherIsUnverified
    const newestIsDigestLessWithOtherDigest = newestDigest === undefined && otherDigest !== undefined
    const absorbedUnverified = otherAddsUnverified || newestIsDigestLessWithOtherDigest
    const mergedLegacy =
      newest.legacyResumed === true ||
      (other.legacyResumed === true && otherAddsBit) ||
      (mergedDigest !== undefined && absorbedUnverified)
    const mergedVerified =
      mergedLegacy &&
      mergedDigest !== undefined &&
      !absorbedUnverified &&
      (newest.legacyResumed !== true || newest.legacyPartsVerified === true) &&
      (!otherAddsBit || other.legacyResumed !== true || other.legacyPartsVerified === true)
    return { mergedDigest, mergedLegacy, mergedVerified }
  }

  private static matchesAnySuperseded(
    journal: Partial<Journal>,
    ignore: Partial<Journal> | readonly Partial<Journal>[] | undefined,
  ): boolean {
    if (ignore === undefined) return false
    if (Array.isArray(ignore)) return ignore.some(item => Writer.matchesSupersededRecord(journal, item))
    return Writer.matchesSupersededRecord(journal, ignore as Partial<Journal>)
  }

  private static matchesSupersededRecord(journal: Partial<Journal>, superseded: Partial<Journal> | undefined): boolean {
    if (Writer.sameUnaccounted(journal, superseded)) return true
    if (
      superseded === undefined ||
      superseded.retired !== true ||
      !Writer.retiredLacksDeliveryProof(superseded) ||
      (superseded.size !== undefined && superseded.size >= 0 && journal.size !== superseded.size)
    ) {
      return false
    }
    const jd = typeof journal.sourceFnv1a === 'string' && journal.sourceFnv1a !== '' ? journal.sourceFnv1a : undefined
    const sd = typeof superseded.sourceFnv1a === 'string' && superseded.sourceFnv1a !== '' ? superseded.sourceFnv1a : undefined
    if (jd !== undefined && sd !== undefined && jd !== sd) return false
    if (Writer.retiredLacksDeliveryProof(journal)) return seqOf(journal) <= seqOf(superseded)
    const hasActiveV2State =
      normalizeSupersededV1(journal.supersedesV1) !== undefined ||
      normalizeReconciled(journal.reconciled).length > 0 ||
      normalizeReconciled(journal.pendingReconcile, true).length > 0 ||
      normalizeStagedRefs(journal.stagedFiles).length > 0 ||
      normalizeBackups(journal.backupFiles).length > 0 ||
      normalizeStagedRefs(journal.deliverableRefs).length > 0 ||
      normalizeAttempts(journal.attempt, journal.attempts).length > 0 ||
      (Array.isArray(journal.uncertainLines) && journal.uncertainLines.length > 0)
    return (
      journal.retired !== true &&
      !hasActiveV2State &&
      !writtenOf(journal).some(Boolean) &&
      seqOf(journal) <= seqOf(superseded) &&
      Writer.lacksDeliveryProof(journal)
    )
  }

  private async childHasDifferentGenEvidence(
    dir: string,
    childName: string,
    actualSize: number,
    actualDigest: string,
    parsedChild: ParsedFile | undefined,
    retiredJournal: Partial<Journal>,
    c: Config,
    parentJournals?: readonly (Partial<Journal> | 'torn' | undefined)[],
    dirEntries?: readonly { name: string; kind?: string; size: number }[],
    retiredMarkBy?: string,
  ): Promise<boolean> {
    // Only treat a parent's saved child digest as generation-change evidence
    // when that parent record ALREADY observed this child's legacy retirement
    // (`unverifiedAdopted`) AND carries a matching Phase-1 legacy mark
    // observation binding (`observedRetiredSeq` / `observedRetiredAt` /
    // `observedRetiredFates` / `observedMarkBy`) plus matching `size`!
    // Pre-retirement digests and unbound/mismatched marks fail closed.
    const retiredAtNum =
      typeof retiredJournal.retiredAt === 'number' && Number.isFinite(retiredJournal.retiredAt)
        ? retiredJournal.retiredAt
        : undefined
    const retiredFates = typeof retiredJournal.fates === 'string' ? retiredJournal.fates : ''
    for (const pj of parentJournals ?? []) {
      if (pj === undefined || pj === 'torn') continue
      const pjObservedLegacyChild =
        Array.isArray(pj.unverifiedAdopted) &&
        pj.unverifiedAdopted.some(u => typeof u === 'string' && baseOf(u) === childName)
      if (!pjObservedLegacyChild) continue
      for (const sRef of normalizeStagedRefs(pj.deliverableRefs)) {
        if (sRef.name !== childName || sRef.fnv1a === '' || sRef.fnv1a === actualDigest) continue
        if (actualSize < 0 || sRef.size !== actualSize) continue
        if (sRef.observedRetiredSeq === undefined || sRef.observedRetiredFates === undefined) continue
        if (sRef.observedRetiredSeq !== seqOf(retiredJournal)) continue
        if (sRef.observedRetiredAt !== retiredAtNum) continue
        if (sRef.observedRetiredFates !== retiredFates) continue
        if (sRef.observedMarkBy !== undefined && sRef.observedMarkBy !== retiredMarkBy) continue
        if (retiredMarkBy !== undefined && sRef.observedMarkBy === undefined) continue
        return true
      }
    }
    const digestOfRec = (rec: Partial<Journal> | undefined): string | undefined =>
      rec !== undefined && typeof rec.sourceFnv1a === 'string' && rec.sourceFnv1a !== '' ? rec.sourceFnv1a : undefined
    const retDigest = digestOfRec(retiredJournal)
    if (retDigest !== undefined && retDigest !== actualDigest) return true
    return this.childContentOrSlotsProveDifferentGen(
      dir,
      childName,
      actualSize,
      actualDigest,
      retiredJournal,
      c,
      dirEntries,
      parsedChild,
    )
  }

  private async childContentOrSlotsProveDifferentGen(
    dir: string,
    childName: string,
    actualSize: number,
    actualDigest: string,
    retiredJournal: Partial<Journal>,
    c: Config,
    dirEntries?: readonly { name: string; kind?: string; size: number }[],
    preParsedChild?: ParsedFile,
  ): Promise<boolean> {
    let parsedChild = preParsedChild
    if (parsedChild === undefined) {
      try {
        const raw = await this.io.readFile(joinPath(dir, childName))
        if (raw === '' || utf8Length(raw) !== actualSize) return false
        const p = parseFile(raw)
        if (!p.complete) return false
        parsedChild = p
      } catch {
        return false
      }
    }
    const retiredOutcome: Outcome = {
      fates: typeof retiredJournal.fates === 'string' ? retiredJournal.fates : '',
      reasons: Array.isArray(retiredJournal.reasons) ? retiredJournal.reasons : [],
      refusals: Array.isArray(retiredJournal.refusals) ? retiredJournal.refusals : [],
    }
    if (!fitsLines(parsedChild, retiredOutcome)) return true
    const cjFiles = Array.isArray(retiredJournal.files) ? retiredJournal.files : []
    const cjBases: string[] = []
    const seenCj = new Set<string>()
    for (const f of cjFiles) {
      if (typeof f !== 'string') return true
      const b = baseOf(f)
      if (b === '' || b === childName || seenCj.has(b)) return true
      seenCj.add(b)
      cjBases.push(b)
    }
    const childKind = kindOf(childName) ?? 'retry'
    const unstampedLayout = leftoverFiles(parsedChild, childKind, retiredOutcome, childName, false).files
    const stampedLayout = leftoverFiles(parsedChild, childKind, retiredOutcome, childName, true).files
    const candidateLayouts =
      retiredJournal.stampedIds === true
        ? [stampedLayout]
        : retiredJournal.stampedIds === false
          ? [unstampedLayout]
          : [unstampedLayout, stampedLayout]
    const matchingLayouts = candidateLayouts.filter(
      layout => layout.length === cjBases.length && cjBases.every((b, idx) => kindOf(b) === layout[idx]?.kind),
    )
    if (matchingLayouts.length === 0) return true
    let entries = dirEntries
    if (entries === undefined) {
      try {
        entries = await this.io.listDir(dir)
      } catch {
        return false
      }
    }
    if (cjBases.length > 0) {
      const liveMap = new Map<string, number>()
      for (const e of entries) {
        if (e.kind === undefined || e.kind === 'file') liveMap.set(e.name, e.size)
      }
      if (cjBases.every(b => (liveMap.get(b) ?? 0) <= 0)) {
        for (let i = 0; i < cjBases.length; i += 1) {
          const partBase = cjBases[i]!
          try {
            const gcDone = await this.doneMarksAll({ ...sourceFor(dir, partBase, -1, c), live: false }, entries)
            const nonSentinels = gcDone.records.filter(r => !isEmptiedSentinel(r) && typeof r.size === 'number' && r.size > 0)
            if (!gcDone.torn && nonSentinels.length > 0) {
              const anyCompatible = matchingLayouts.some(layout => {
                const expText = layout[i]!.text
                const stripped = stripParentSeal(expText)
                const szA = utf8Length(expText)
                const fnA = fnv1a(expText)
                const szB = utf8Length(stripped)
                const fnB = fnv1a(stripped)
                return nonSentinels.some(d => {
                  const dd = typeof d.sourceFnv1a === 'string' && d.sourceFnv1a !== '' ? d.sourceFnv1a : undefined
                  if (dd === undefined) return d.size === szA || d.size === szB
                  return (d.size === szA && dd === fnA) || (d.size === szB && dd === fnB)
                })
              })
              if (!anyCompatible) return true
            }
          } catch {
            // Best-effort grandchild retired-mark inspection.
          }
        }
      }
    }
    try {
      const childSource = { ...sourceFor(dir, childName, actualSize, c), live: false }
      const [cv2, cv1, cDoneAll] = await Promise.all([
        this.readJournalSlotAll(childSource.v2RecordKey, childSource.v2RecordFiles),
        this.readJournalSlotAll(childSource.recordKey, childSource.recordFiles),
        this.doneMarksAll(childSource, entries),
      ])
      const digestOfRec = (rec: Partial<Journal> | undefined): string | undefined =>
        rec !== undefined && typeof rec.sourceFnv1a === 'string' && rec.sourceFnv1a !== '' ? rec.sourceFnv1a : undefined
      const nonSentinelDone = cDoneAll.records.filter(r => !isEmptiedSentinel(r) && r.size === actualSize)
      for (const d of nonSentinelDone) {
        const dd = digestOfRec(d)
        if (dd !== undefined && dd !== actualDigest && seqOf(d) >= seqOf(retiredJournal)) return true
      }
      const v1SameSize = [cv1.stored, ...cv1.filed].filter(
        (r): r is Partial<Journal> => r !== undefined && r.size === actualSize,
      )
      const v2SameSize = [cv2.stored, ...cv2.filed].filter(
        (r): r is Partial<Journal> => r !== undefined && r.size === actualSize,
      )
      for (const r of [...v1SameSize, ...v2SameSize]) {
        const rd = digestOfRec(r)
        if (rd !== undefined && rd !== actualDigest && seqOf(r) >= seqOf(retiredJournal)) return true
      }
      const corroboratingV1 = v1SameSize.filter(v1r => {
        if (digestOfRec(v1r) !== undefined || v1r.legacyResumed === true) return false
        const v1Files = Array.isArray(v1r.files) ? v1r.files : []
        return nonSentinelDone.some(
          d =>
            digestOfRec(d) === undefined &&
            d.legacyResumed !== true &&
            seqOf(d) > seqOf(v1r) &&
            d.fates === v1r.fates &&
            sameNames(Array.isArray(d.files) ? d.files : [], v1Files),
        )
      })
      const hasCorroborated013Completion = corroboratingV1.length > 0
      for (const r of v2SameSize) {
        if (digestOfRec(r) === actualDigest && r.retired !== true && r.legacyResumed !== true) {
          const supV1 = normalizeSupersededV1(r.supersedesV1)
          if (!hasCorroborated013Completion || (supV1 !== undefined && corroboratingV1.every(v1Rec => matchesSupersededV1(v1Rec, supV1)))) {
            return true
          }
        }
      }
      for (const r of v1SameSize) {
        if (r.retired === true) continue
        const rFiles = Array.isArray(r.files) ? r.files : []
        if (digestOfRec(r) === actualDigest && r.legacyResumed !== true) {
          const has013DoneContinuation = nonSentinelDone.some(
            d =>
              digestOfRec(d) === undefined &&
              seqOf(d) > seqOf(r) &&
              d.fates === r.fates &&
              sameNames(Array.isArray(d.files) ? d.files : [], rFiles),
          )
          if (!has013DoneContinuation) return true
        } else if (
          !hasCorroborated013Completion &&
          (seqOf(r) > seqOf(retiredJournal) || r.fates !== retiredJournal.fates || !sameNames(rFiles, cjFiles))
        ) {
          return true
        }
      }
    } catch {
      return false
    }
    return false
  }

  private static matchesConflictV2Snapshot(journal: Partial<Journal>, target: Partial<Journal> | undefined): boolean {
    if (target === undefined || journal.retired === true || target.retired === true) return false
    const jd = typeof journal.sourceFnv1a === 'string' && journal.sourceFnv1a !== '' ? journal.sourceFnv1a : undefined
    const td = typeof target.sourceFnv1a === 'string' && target.sourceFnv1a !== '' ? target.sourceFnv1a : undefined
    if (jd === undefined || td === undefined || jd !== td) return false
    const jw = writtenOf(journal)
    const tw = writtenOf(target)
    const jSup = normalizeSupersededV1(journal.supersedesV1)
    const tSup = normalizeSupersededV1(target.supersedesV1)
    const supMatches =
      jSup === undefined || tSup === undefined
        ? jSup === tSup
        : jSup.size === tSup.size && jSup.seq === tSup.seq && jSup.fates === tSup.fates && sameNames(jSup.files, tSup.files)
    const normUncertain = (raw: unknown): number[] =>
      Array.isArray(raw) ? raw.filter((x): x is number => typeof x === 'number' && Number.isSafeInteger(x) && x >= 0) : []
    return (
      supMatches &&
      journal.size === target.size &&
      seqOf(journal) === seqOf(target) &&
      journal.fates === target.fates &&
      sameNames(Array.isArray(journal.files) ? journal.files : [], Array.isArray(target.files) ? target.files : []) &&
      jw.length === tw.length &&
      jw.every((w, i) => w === tw[i]) &&
      sameBackups(normalizeBackups(journal.backupFiles), normalizeBackups(target.backupFiles)) &&
      sameStringList(normalizeAttempts(journal.attempt, journal.attempts), normalizeAttempts(target.attempt, target.attempts)) &&
      sameSkipIndices(normUncertain(journal.uncertainLines), normUncertain(target.uncertainLines)) &&
      sameReconciled(normalizeReconciled(journal.reconciled), normalizeReconciled(target.reconciled)) &&
      sameReconciled(normalizeReconciled(journal.pendingReconcile, true), normalizeReconciled(target.pendingReconcile, true)) &&
      sameStaged(normalizeStagedRefs(journal.stagedFiles), normalizeStagedRefs(target.stagedFiles)) &&
      sameStaged(normalizeStagedRefs(journal.deliverableRefs), normalizeStagedRefs(target.deliverableRefs))
    )
  }

  private static sameUnaccounted(journal: Partial<Journal>, superseded: Partial<Journal> | undefined): boolean {
    if (superseded === undefined) return false
    if ((journal.retired === true) !== (superseded.retired === true)) return false
    const jDigest = typeof journal.sourceFnv1a === 'string' && journal.sourceFnv1a !== '' ? journal.sourceFnv1a : undefined
    const sDigest = typeof superseded.sourceFnv1a === 'string' && superseded.sourceFnv1a !== '' ? superseded.sourceFnv1a : undefined
    return (
      journal.size === superseded.size &&
      seqOf(journal) === seqOf(superseded) &&
      journal.fates === superseded.fates &&
      jDigest === sDigest &&
      (journal.legacyResumed === true) === (superseded.legacyResumed === true) &&
      (journal.legacyPartsVerified === true) === (superseded.legacyPartsVerified === true) &&
      sameNames(Array.isArray(journal.files) ? journal.files : [], Array.isArray(superseded.files) ? superseded.files : [])
    )
  }

  private static planMatchesJournal(rewrite: Rewrite, journal: Partial<Journal>): boolean {
    if (
      rewrite.files.some(f => f.text !== null) &&
      rewrite.files.length > 1 &&
      ((journal.stampedIds === true && rewrite.stampedIds !== true) ||
        (journal.stampedIds === false && rewrite.stampedIds === true))
    ) {
      return false
    }
    const allPaths = [...rewrite.files.map(f => f.path), ...(rewrite.adoptedFiles ?? [])]
    const foundFiles = Array.isArray(journal.files) ? journal.files : []
    const retiredPrefix =
      journal.retired === true &&
      journal.size === rewrite.size &&
      journal.fates === rewrite.fates &&
      allPaths.every((p, i) => typeof foundFiles[i] === 'string' && baseOf(foundFiles[i] as string) === baseOf(p))
    return sameNames(allPaths, foundFiles) || retiredPrefix
  }

  // What `rewrite` holds, brought up to its record: a file of what is left
  // that the record has as written counts as written, and never goes back to
  // unwritten (another writer may since have replayed and emptied it). False
  // when the record is of another outcome for the file.
  private static catchUp(rewrite: Rewrite, found: Found): boolean {
    const rewriteDigest = rewrite.sourceFnv1a ?? rewrite.liveDigest
    const foundDigest = typeof found.journal.sourceFnv1a === 'string' && found.journal.sourceFnv1a !== '' ? found.journal.sourceFnv1a : undefined
    if (rewriteDigest !== undefined && foundDigest !== undefined && rewriteDigest !== foundDigest) return false
    if (!Writer.planMatchesJournal(rewrite, found.journal)) return false
    const written = writtenOf(found.journal)
    const absorbedUnwritten = rewrite.files.some((file, i) => file.text !== null && written[i] === true)
    const foundCoversRewriteWritten = rewrite.files.every((file, i) => file.text !== null || written[i] === true)
    const foundCertifiesWritten =
      foundDigest !== undefined && found.journal.legacyResumed !== true && foundCoversRewriteWritten
    if (rewrite.sourceFnv1a === undefined && foundDigest !== undefined) {
      rewrite.sourceFnv1a = foundDigest
      if (found.journal.legacyResumed === true || !foundCertifiesWritten) {
        rewrite.legacyResumed = true
        if (found.journal.legacyPartsVerified === true && foundCoversRewriteWritten) {
          rewrite.legacyPartsVerified = true
        } else {
          delete rewrite.legacyPartsVerified
        }
      }
    } else if (rewrite.sourceFnv1a !== undefined && foundCertifiesWritten) {
      delete rewrite.legacyResumed
      delete rewrite.legacyPartsVerified
    } else if (
      rewrite.sourceFnv1a !== undefined &&
      (found.journal.legacyResumed === true || (absorbedUnwritten && foundDigest === undefined))
    ) {
      rewrite.legacyResumed = true
      if (
        (absorbedUnwritten && foundDigest === undefined) ||
        (found.journal.legacyResumed === true && found.journal.legacyPartsVerified !== true)
      ) {
        delete rewrite.legacyPartsVerified
      }
    }
    rewrite.files.forEach((file, i) => {
      if (written[i] === true) file.text = null
    })
    const foundReconciled = normalizeReconciled(found.journal.reconciled)
    if (foundReconciled.length > 0) {
      const merged = new Map<string, ReconciledFile>((rewrite.reconciledFiles ?? []).map(r => [r.name, r]))
      for (const entry of foundReconciled) merged.set(entry.name, entry)
      rewrite.reconciledFiles = [...merged.values()]
    }
    const foundPending = normalizeReconciled(found.journal.pendingReconcile, true)
    if (foundPending.length > 0 || rewrite.pendingReconcile !== undefined) {
      const reconciledNames = new Set((rewrite.reconciledFiles ?? []).map(r => r.name))
      const mergedPending = new Map<string, ReconciledFile>((rewrite.pendingReconcile ?? []).filter(r => !reconciledNames.has(r.name)).map(r => [r.name, r]))
      for (const entry of foundPending) {
        if (!reconciledNames.has(entry.name)) mergedPending.set(entry.name, entry)
      }
      rewrite.pendingReconcile = mergedPending.size > 0 ? [...mergedPending.values()] : undefined
    }
    const foundStaged = normalizeStagedRefs(found.journal.stagedFiles)
    if (foundStaged.length > 0 || rewrite.stagedFiles !== undefined) {
      const adoptedNames = new Set(rewrite.adoptedFiles ?? [])
      const mergedStaged = new Map<string, StagedFile>()
      for (const s of rewrite.stagedFiles ?? []) {
        if (!adoptedNames.has(s.name)) mergedStaged.set(s.name, s)
      }
      for (const s of foundStaged) {
        if (adoptedNames.has(s.name)) continue
        const cur = mergedStaged.get(s.name)
        if (cur === undefined || (cur.fnv1a === '' && s.fnv1a !== '')) mergedStaged.set(s.name, s)
      }
      rewrite.stagedFiles = mergedStaged.size > 0 ? [...mergedStaged.values()] : undefined
    }
    const foundBackups = normalizeBackups(found.journal.backupFiles)
    if (foundBackups.length > 0 || rewrite.backupFiles !== undefined) {
      const mergedBackups = new Map<string, BackupFile>((rewrite.backupFiles ?? []).map(b => [b.name, b]))
      for (const b of foundBackups) mergedBackups.set(b.name, b)
      rewrite.backupFiles = mergedBackups.size > 0 ? [...mergedBackups.values()] : undefined
    }
    const foundAttempts = normalizeAttempts(found.journal.attempt, found.journal.attempts)
    if (foundAttempts.length > 0) {
      const mergedAttempts = normalizeAttempts(rewrite.guardAttempt, [...(rewrite.guardAttempts ?? []), ...foundAttempts])
      if (rewrite.guardAttempt === undefined && typeof found.journal.attempt === 'string' && found.journal.attempt !== '') {
        rewrite.guardAttempt = found.journal.attempt
      }
      rewrite.guardAttempts = mergedAttempts
    }
    const foundSupersededV1 = normalizeSupersededV1(found.journal.supersedesV1)
    if (foundSupersededV1 !== undefined) rewrite.supersedesV1 = foundSupersededV1
    if (rewrite.accountedRowKeys === undefined && Array.isArray(found.journal.accountedKeys) && found.journal.accountedKeys.length > 0) {
      rewrite.accountedRowKeys = new Set(found.journal.accountedKeys.filter((k): k is string => typeof k === 'string'))
    }
    const foundSkippedRowKeys = normalizeSkippedRowKeys(found.journal.skippedRowKeys)
    if (foundSkippedRowKeys.length > 0) {
      rewrite.skippedRowKeys = normalizeSkippedRowKeys([...(rewrite.skippedRowKeys ?? []), ...foundSkippedRowKeys])
    }
    const foundLandedRowKeys = normalizeSkippedRowKeys(found.journal.landedRowKeys)
    if (foundLandedRowKeys.length > 0) {
      rewrite.landedRowKeys = normalizeSkippedRowKeys([...(rewrite.landedRowKeys ?? []), ...foundLandedRowKeys])
    }
    if (found.journal.emitRetiredAccountedKeys === true) rewrite.emitRetiredAccountedKeys = true
    if (found.journal.preserveUnlistedChildren === true) rewrite.preserveUnlistedChildren = true
    const foundDeliverables = normalizeStagedRefs(found.journal.deliverableRefs)
    if (foundDeliverables.length > 0 || rewrite.deliverableRefs !== undefined) {
      const mergedDeliverables = new Map<string, StagedFile>()
      for (const d of rewrite.deliverableRefs ?? []) mergedDeliverables.set(d.name, d)
      for (const d of foundDeliverables) {
        const cur = mergedDeliverables.get(d.name)
        if (cur === undefined) {
          mergedDeliverables.set(d.name, d)
        } else {
          const merged = mergeStagedRef(cur, d)
          if (merged !== cur) mergedDeliverables.set(d.name, merged)
        }
      }
      rewrite.deliverableRefs = mergedDeliverables.size > 0 ? [...mergedDeliverables.values()] : undefined
    }
    if (found.journal.stampedIds === true) rewrite.stampedIds = true
    else if (found.journal.stampedIds === false && rewrite.stampedIds === undefined) rewrite.stampedIds = false
    const foundUnverifiedAdopted = Array.isArray(found.journal.unverifiedAdopted)
      ? found.journal.unverifiedAdopted.filter((x): x is string => typeof x === 'string' && x !== '').map(baseOf)
      : []
    if (foundUnverifiedAdopted.length > 0 || rewrite.unverifiedAdoptedFiles !== undefined) {
      const adoptedSet = new Set((rewrite.adoptedFiles ?? []).map(baseOf))
      const mergedUnverified = new Set<string>()
      for (const n of rewrite.unverifiedAdoptedFiles ?? []) {
        const b = baseOf(n)
        if (adoptedSet.has(b)) mergedUnverified.add(b)
      }
      for (const n of foundUnverifiedAdopted) {
        if (adoptedSet.has(n)) mergedUnverified.add(n)
      }
      rewrite.unverifiedAdoptedFiles = mergedUnverified.size > 0 ? [...mergedUnverified] : undefined
    }
    const foundDiffGenAdopted = Array.isArray(found.journal.diffGenAdopted)
      ? found.journal.diffGenAdopted.filter((x): x is string => typeof x === 'string' && x !== '').map(baseOf)
      : []
    if (foundDiffGenAdopted.length > 0 || rewrite.diffGenAdoptedFiles !== undefined) {
      const adoptedSet = new Set((rewrite.adoptedFiles ?? []).map(baseOf))
      const mergedDiffGen = new Set<string>()
      for (const n of rewrite.diffGenAdoptedFiles ?? []) {
        const b = baseOf(n)
        if (adoptedSet.has(b)) mergedDiffGen.add(b)
      }
      for (const n of foundDiffGenAdopted) {
        if (adoptedSet.has(n)) mergedDiffGen.add(n)
      }
      rewrite.diffGenAdoptedFiles = mergedDiffGen.size > 0 ? [...mergedDiffGen] : undefined
    }
    rewrite.filed ||= found.filed
    rewrite.seq = Math.max(rewrite.seq, seqOf(found.journal))
    return true
  }

  // The Rewrite for the file `source.size` long: what this writer holds of
  // it, brought up to its record, or else the record's, with what it has
  // still to write rebuilt from the source. With no record that fits the
  // file, what this writer holds, if anything; a checkpoint whose children
  // recovery cannot account for is kept intact and returns `'unaccounted'`.
  private async resumeRewrite(
    path: string,
    source: Source,
    fileKind: DeadLetterKind,
    held: Rewrite | undefined,
    found: Found | undefined,
    trigger?: BackfillReport['trigger'],
    v1SkippedIndex?: V1SkippedRunIndex,
    listedOut?: { entries?: readonly DirEntry[] },
  ): Promise<Rewrite | 'unaccounted' | undefined> {
    // Looks up any live skipped-row stash (`v1skip-*`) or legacy `g`-marked
    // `v1SkippedBackup` staged for this exact `(source.name, source.size,
    // digest)`. Uses the per-run `v1SkippedIndex` when available so N
    // digest-less resumes stay O(1)/O(N) rather than scanning every guard per
    // checkpoint, and returns generation-specific fingerprints of parts that
    // were already written from the earlier generation so an interrupted legacy
    // 0.1.3 advance can resume the remaining unwritten parts automatically.
    const lookupV1SkippedInfo = async (
      digest: string,
    ): Promise<{
      hasBackup: boolean
      v1WrittenParts: V1WrittenPartRef[]
      v1Fates?: string
      v1Files?: string[]
      listedEntries?: readonly DirEntry[]
    }> => {
      if (source.size <= 0) return { hasBackup: false, v1WrittenParts: [] }
      if (v1SkippedIndex !== undefined) {
        return v1SkippedIndex.getStashesForParent(source.name, source.size, digest)
      }
      try {
        const entries = await this.io.listDir(source.dir)
        let hasBackup = false
        let v1Fates: string | undefined
        let v1Files: string[] | undefined
        const writtenByIdx = new Map<number, V1WrittenPartRef>()
        const liveSizes = new Map<string, number>()
        const gMarkFiles: { markName: string; ofName: string }[] = []
        for (const entry of entries) {
          if (entry.kind !== undefined && entry.kind !== 'file') continue
          if (entry.size <= 0) continue
          if (v1SkipStashOf(entry.name) === source.name) {
            const rawStash = await this.io.readFile(joinPath(source.dir, entry.name))
            const parsedStash = parseV1SkipStash(rawStash)
            if (parsedStash === 'torn') return { hasBackup: true, v1WrittenParts: [] }
            if (
              parsedStash !== undefined &&
              parsedStash.parent === source.name &&
              parsedStash.parentSize === source.size &&
              parsedStash.parentFnv1a === digest
            ) {
              hasBackup = true
              if (v1Fates === undefined && parsedStash.v1Fates !== undefined) v1Fates = parsedStash.v1Fates
              if (v1Files === undefined && parsedStash.v1Files !== undefined) v1Files = parsedStash.v1Files
              for (const wp of parsedStash.v1WrittenParts ?? []) writtenByIdx.set(wp.index, wp)
            }
          } else if (kindOf(entry.name) !== null) {
            liveSizes.set(entry.name, entry.size)
          } else {
            const of = recordOf(entry.name)
            const by = of !== null ? doneMarkerOf(entry.name, of) : null
            if (of !== null && by !== null && by.endsWith('g')) {
              gMarkFiles.push({ markName: entry.name, ofName: of })
            }
          }
        }
        if (!hasBackup) {
          for (const { markName, ofName } of gMarkFiles) {
            const liveSize = liveSizes.get(ofName) ?? 0
            if (liveSize <= 0 || ofName === source.name) continue
            const rawMark = await this.io.readFile(joinPath(source.dir, markName))
            if (!markStands(rawMark, liveSize)) continue
            const parsedMark = journalOf(rawMark) as
              | {
                  backup?: unknown
                  v1SkippedBackup?: unknown
                  stagedFor?: unknown
                  stagedForSize?: unknown
                  backupForSize?: unknown
                  backupForFnv1a?: unknown
                }
              | 'torn'
              | undefined
            if (parsedMark === 'torn') return { hasBackup: true, v1WrittenParts: [] }
            if (
              parsedMark !== undefined &&
              parsedMark.backup === true &&
              parsedMark.v1SkippedBackup === true &&
              typeof parsedMark.stagedFor === 'string' &&
              baseOf(parsedMark.stagedFor) === source.name &&
              parsedMark.stagedForSize === source.size &&
              parsedMark.backupForSize === source.size &&
              parsedMark.backupForFnv1a === digest
            ) {
              hasBackup = true
              break
            }
          }
        }
        return {
          hasBackup,
          v1WrittenParts: [...writtenByIdx.values()].sort((a, b) => a.index - b.index),
          ...(v1Fates !== undefined ? { v1Fates } : {}),
          ...(v1Files !== undefined ? { v1Files } : {}),
        }
      } catch {
        return { hasBackup: true, v1WrittenParts: [] }
      }
    }
    const matchesPartText = (curText: string, expected: string | undefined): boolean =>
      expected !== undefined && (curText === expected || curText === stripParentSeal(expected))
    const canonicalJson = (v: unknown): string => {
      if (v === null || typeof v !== 'object') return JSON.stringify(v)
      if (Array.isArray(v)) return `[${v.map(x => (x === undefined ? 'null' : canonicalJson(x))).join(',')}]`
      const obj = v as Record<string, unknown>
      const keys = Object.keys(obj)
        .filter(k => obj[k] !== undefined)
        .sort()
      return `{${keys.map(k => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(',')}}`
    }
    const rowPayloadSig = (line: DeadLetterLine): string => `${line.table}\0${canonicalJson(line.row)}`
    // Returns true when live written leftover parts on disk physically account
    // for every row in `lines` — either via exact leftover-layout bytes with no
    // `'L'` fates, or via canonical `(table, row)` multiset containment across
    // live deliverable (`spill`/`retry`) written parts parented to `source.name`.
    const writtenPartsAccountForParent = async (
      lines: ParsedFile,
      checkOutcome: Outcome,
      checkPaths: readonly string[],
      checkWritten: readonly boolean[],
      checkStampedIds: boolean | undefined,
      checkAdopted: readonly string[] | undefined,
      checkSkippedRowKeys: readonly string[] | undefined,
      preReadParts?: ReadonlyMap<number, string | null>,
      matchedOldParts?: ReadonlySet<number>,
      onDiskRead?: () => void,
    ): Promise<boolean> => {
      if (!lines.complete) return false
      if (checkAdopted !== undefined && checkAdopted.length > 0) return false
      if (checkSkippedRowKeys !== undefined && checkSkippedRowKeys.length > 0) return false
      const checkBases: string[] = []
      const seenCheckBases = new Set<string>()
      for (const p of checkPaths) {
        if (typeof p !== 'string') return false
        const base = baseOf(p)
        if (base === '' || base === source.name || seenCheckBases.has(base)) return false
        seenCheckBases.add(base)
        checkBases.push(base)
      }
      const readCache = new Map<number, string | null>()
      const readPart = async (idx: number): Promise<string | null> => {
        if (matchedOldParts?.has(idx)) return null
        if (readCache.has(idx)) return readCache.get(idx) ?? null
        if (preReadParts?.has(idx)) {
          const cached = preReadParts.get(idx) ?? null
          readCache.set(idx, cached)
          return cached
        }
        onDiskRead?.()
        const partPath = joinPath(source.dir, checkBases[idx] as string)
        try {
          if (this.io.exists !== undefined && !(await this.io.exists(partPath))) {
            readCache.set(idx, null)
            return null
          }
          const raw = await this.io.readFile(partPath)
          const res = raw === '' ? null : raw
          readCache.set(idx, res)
          return res
        } catch {
          readCache.set(idx, null)
          return null
        }
      }
      const liveWrittenPartsCoverAllRows = async (): Promise<boolean> => {
        if (lines.unreadable.length > 0 || lines.lines.length === 0) return false
        if (checkPaths.length === 0 || !checkPaths.some((_, i) => checkWritten[i] === true)) return false
        const unwrittenBases = new Set<string>()
        for (let i = 0; i < checkPaths.length; i += 1) {
          if (checkWritten[i] !== true) unwrittenBases.add(checkBases[i] as string)
        }
        const covered = new Map<string, number>()
        const seenParts = new Set<string>()
        for (let i = 0; i < checkPaths.length; i += 1) {
          if (checkWritten[i] !== true) continue
          const partBase = checkBases[i] as string
          if (partBase === '' || partBase === source.name || unwrittenBases.has(partBase) || seenParts.has(partBase)) continue
          seenParts.add(partBase)
          const partKind = kindOf(partBase)
          if (partKind !== 'spill' && partKind !== 'retry') continue
          const curText = await readPart(i)
          if (curText === null) continue
          const parsedPart = parseFile(curText)
          if (!parsedPart.complete || parsedPart.unreadable.length > 0) continue
          if (parsedPart.parent === null || baseOf(parsedPart.parent) !== source.name) continue
          for (const partLine of parsedPart.lines) {
            const sig = rowPayloadSig(partLine)
            covered.set(sig, (covered.get(sig) ?? 0) + 1)
          }
        }
        if (covered.size === 0) return false
        const needed = new Map<string, number>()
        for (const parentLine of lines.lines) {
          const sig = rowPayloadSig(parentLine)
          needed.set(sig, (needed.get(sig) ?? 0) + 1)
        }
        for (const [sig, count] of needed) {
          if ((covered.get(sig) ?? 0) < count) return false
        }
        return true
      }
      if (!/^[WRK]*$/.test(checkOutcome.fates) || !fitsLines(lines, checkOutcome)) {
        return liveWrittenPartsCoverAllRows()
      }
      if (checkStampedIds === true || checkStampedIds === false) {
        const expected = leftoverFiles(lines, fileKind, checkOutcome, source.name, checkStampedIds).files
        if (expected.length === checkPaths.length) {
          let exactOk = true
          for (let i = 0; i < checkPaths.length; i += 1) {
            if (kindOf(checkBases[i] as string) !== expected[i]?.kind) {
              exactOk = false
              break
            }
            if (checkWritten[i] !== true) continue
            const curText = await readPart(i)
            if (curText === null || !matchesPartText(curText, expected[i]?.text)) {
              exactOk = false
              break
            }
          }
          if (exactOk) return true
        }
        return liveWrittenPartsCoverAllRows()
      }
      const unstampedRes = leftoverFiles(lines, fileKind, checkOutcome, source.name, false)
      const stampedRes = leftoverFiles(lines, fileKind, checkOutcome, source.name, true)
      if (!stampedRes.stampedIds) {
        if (unstampedRes.files.length === checkPaths.length) {
          let exactOk = true
          for (let i = 0; i < checkPaths.length; i += 1) {
            if (kindOf(checkBases[i] as string) !== unstampedRes.files[i]?.kind) {
              exactOk = false
              break
            }
            if (checkWritten[i] !== true) continue
            const curText = await readPart(i)
            if (curText === null || !matchesPartText(curText, unstampedRes.files[i]?.text)) {
              exactOk = false
              break
            }
          }
          if (exactOk) return true
        }
        return liveWrittenPartsCoverAllRows()
      }
      const differs = !sameLeftoverPartitioning(stampedRes.files, unstampedRes.files)
      let unstampedOk = unstampedRes.files.length === checkPaths.length
      let stampedOk = stampedRes.files.length === checkPaths.length
      let eitherOk = !differs && stampedOk
      if (unstampedOk || stampedOk) {
        for (let i = 0; i < checkPaths.length; i += 1) {
          const partKind = kindOf(checkBases[i] as string)
          const kindU = partKind !== null && partKind === unstampedRes.files[i]?.kind
          const kindS = partKind !== null && partKind === stampedRes.files[i]?.kind
          if (unstampedOk && !kindU) unstampedOk = false
          if (stampedOk && !kindS) stampedOk = false
          if (eitherOk && !kindU && !kindS) eitherOk = false
          if (!unstampedOk && !stampedOk && !eitherOk) break
          if (checkWritten[i] !== true) continue
          const curText = await readPart(i)
          if (curText === null) {
            unstampedOk = false
            stampedOk = false
            eitherOk = false
            break
          }
          const matchU = kindU && matchesPartText(curText, unstampedRes.files[i]?.text)
          const matchS = kindS && matchesPartText(curText, stampedRes.files[i]?.text)
          if (unstampedOk && !matchU) unstampedOk = false
          if (stampedOk && !matchS) stampedOk = false
          if (eitherOk && !matchU && !matchS) eitherOk = false
          if (!unstampedOk && !stampedOk && !eitherOk) break
        }
      }
      if (unstampedOk || stampedOk || eitherOk) return true
      return liveWrittenPartsCoverAllRows()
    }
    const prepareHeldForForce = async (h: Rewrite): Promise<Rewrite | undefined> => {
      if (trigger !== 'force' || found?.journal.retired === true) return h
      h.force = true
      if (h.accountedRowKeys === undefined) {
        const text = await this.io.readFile(path)
        if (text === '') return undefined
        const lines = parseFile(text)
        if (!lines.complete || (source.size >= 0 && utf8Length(text) !== source.size)) return undefined
        const heldDigest = fnv1a(text)
        if (h.sourceFnv1a !== undefined && heldDigest !== h.sourceFnv1a) return undefined
        if (h.liveDigest !== undefined && heldDigest !== h.liveDigest) return undefined
        h.liveDigest ??= heldDigest
        let heldListedEntries: readonly DirEntry[] | undefined
        if (h.sourceFnv1a === undefined) {
          const proven = await writtenPartsAccountForParent(
            lines,
            h,
            h.files.map(f => baseOf(f.path)),
            h.files.map(f => f.text === null),
            h.stampedIds,
            h.adoptedFiles,
            h.skippedRowKeys,
          )
          const info = await lookupV1SkippedInfo(heldDigest)
          heldListedEntries = info.listedEntries
          if (!info.hasBackup) {
            h.sourceFnv1a = heldDigest
            h.legacyResumed = true
            if (proven) h.legacyPartsVerified = true
            else delete h.legacyPartsVerified
          }
        }
        h.accountedRowKeys = new Set(lines.lines.map((line, i) => parentRowIdentity(line, source.name, i)))
        if (h.files.length === 0) {
          h.leftoverPartsByRowKey = new Map()
        } else if (fitsLines(lines, h)) {
          if (h.stampedIds === true) {
            h.leftoverPartsByRowKey = buildLeftoverPartsByRowKey(leftoverFiles(lines, fileKind, h, source.name, true).files, h.files)
          } else if (h.stampedIds === false) {
            h.leftoverPartsByRowKey = buildLeftoverPartsByRowKey(leftoverFiles(lines, fileKind, h, source.name, false).files, h.files)
          } else {
            const stampedParts = leftoverFiles(lines, fileKind, h, source.name, true).files
            const unstampedParts = leftoverFiles(lines, fileKind, h, source.name, false).files
            if (sameLeftoverPartitioning(stampedParts, unstampedParts)) {
              h.leftoverPartsByRowKey = buildLeftoverPartsByRowKey(stampedParts, h.files)
            }
          }
        }
        if (listedOut !== undefined && heldListedEntries !== undefined) listedOut.entries = heldListedEntries
      }
      return h
    }
    if (found === undefined) return held !== undefined ? prepareHeldForForce(held) : undefined
    if (held !== undefined && Writer.catchUp(held, found)) return prepareHeldForForce(held)
    const { journal } = found
    const savedSourceFnv1a = typeof journal.sourceFnv1a === 'string' && journal.sourceFnv1a !== '' ? journal.sourceFnv1a : undefined
    const paths = Array.isArray(journal.files) ? journal.files : []
    const written = writtenOf(journal)
    const adoptedList = Array.isArray(journal.adopted)
      ? journal.adopted.filter((x): x is string => typeof x === 'string' && x !== '').map(baseOf)
      : []
    const unverifiedAdoptedList = Array.isArray(journal.unverifiedAdopted)
      ? journal.unverifiedAdopted.filter((x): x is string => typeof x === 'string' && x !== '').map(baseOf)
      : []
    const diffGenAdoptedList = Array.isArray(journal.diffGenAdopted)
      ? journal.diffGenAdopted.filter((x): x is string => typeof x === 'string' && x !== '').map(baseOf)
      : []
    const adoptedCount = adoptedList.length
    const adoptedValid =
      adoptedCount === 0 ||
      (adoptedCount <= paths.length &&
        adoptedList.every((name, j) => {
          const idx = paths.length - adoptedCount + j
          return baseOf(paths[idx] ?? '') === name && written[idx] === true
        }))
    const generatedPaths = adoptedValid ? paths.slice(0, paths.length - adoptedCount) : paths
    const adoptedFiles = adoptedValid && adoptedCount > 0 ? adoptedList : undefined
    const unverifiedAdoptedFiles =
      adoptedFiles !== undefined && unverifiedAdoptedList.length > 0
        ? unverifiedAdoptedList.filter(name => adoptedFiles.includes(name))
        : undefined
    const diffGenAdoptedFiles =
      adoptedFiles !== undefined && diffGenAdoptedList.length > 0
        ? diffGenAdoptedList.filter(name => adoptedFiles.includes(name))
        : undefined
    const reconciledList = normalizeReconciled(journal.reconciled)
    const reconciledFiles = reconciledList.length > 0 ? reconciledList : undefined
    const pendingList = normalizeReconciled(journal.pendingReconcile, true)
    const pendingReconcile = pendingList.length > 0 ? pendingList : undefined
    const stagedList = normalizeStagedRefs(journal.stagedFiles)
    const stagedFiles = stagedList.length > 0 ? stagedList : undefined
    const backupList = normalizeBackups(journal.backupFiles)
    const backupFiles = backupList.length > 0 ? backupList : undefined
    const deliverableList = normalizeStagedRefs(journal.deliverableRefs)
    const deliverableRefs = deliverableList.length > 0 ? deliverableList : undefined
    const guardAttempt = typeof journal.attempt === 'string' && journal.attempt !== '' ? journal.attempt : undefined
    const guardAttemptsList = normalizeAttempts(journal.attempt, journal.attempts)
    const guardAttempts = guardAttemptsList.length > 0 ? guardAttemptsList : undefined
    const supersedesV1 = normalizeSupersededV1(journal.supersedesV1)
    const savedAccountedKeys =
      Array.isArray(journal.accountedKeys) && journal.accountedKeys.length > 0
        ? new Set(journal.accountedKeys.filter((k): k is string => typeof k === 'string'))
        : undefined
    const outcome: Outcome = {
      fates: typeof journal.fates === 'string' ? journal.fates : '',
      reasons: Array.isArray(journal.reasons) ? journal.reasons : [],
      refusals: Array.isArray(journal.refusals) ? journal.refusals : [],
      ...(Array.isArray(journal.uncertainLines) ? { uncertainLines: journal.uncertainLines } : {}),
    }
    const stampedIds: boolean | undefined = journal.stampedIds === true ? true : journal.stampedIds === false ? false : undefined
    const skippedRowKeys = normalizeSkippedRowKeys(journal.skippedRowKeys)
    const landedRowKeys = normalizeSkippedRowKeys(journal.landedRowKeys)
    const useV2 =
      found.v2 === true ||
      (Array.isArray(journal.uncertainLines) && journal.uncertainLines.length > 0) ||
      (adoptedFiles !== undefined && adoptedFiles.length > 0) ||
      (reconciledFiles !== undefined && reconciledFiles.length > 0) ||
      (pendingReconcile !== undefined && pendingReconcile.length > 0) ||
      (stagedFiles !== undefined && stagedFiles.length > 0) ||
      (backupFiles !== undefined && backupFiles.length > 0) ||
      skippedRowKeys.length > 0 ||
      landedRowKeys.length > 0 ||
      journal.preserveUnlistedChildren === true ||
      supersedesV1 !== undefined
    const rewrite: Rewrite = {
      ...outcome,
      ...source,
      ...(savedSourceFnv1a !== undefined ? { fnv1a: savedSourceFnv1a, sourceFnv1a: savedSourceFnv1a, liveDigest: savedSourceFnv1a } : {}),
      ...(savedSourceFnv1a !== undefined && journal.legacyResumed === true ? { legacyResumed: true } : {}),
      ...(savedSourceFnv1a !== undefined && journal.legacyResumed === true && journal.legacyPartsVerified === true
        ? { legacyPartsVerified: true }
        : {}),
      waits: journal.waits === true || (pendingReconcile !== undefined && pendingReconcile.length > 0) || (stagedFiles !== undefined && stagedFiles.length > 0),
      filed: found.filed,
      seq: seqOf(journal),
      files: generatedPaths.map((p, i) => ({ path: joinPath(source.dir, baseOf(p)), text: null, ...(journal.uncertain?.[i] === true ? { uncertain: true } : {}) })),
      ...(adoptedFiles ? { adoptedFiles } : {}),
      ...(unverifiedAdoptedFiles && unverifiedAdoptedFiles.length > 0 ? { unverifiedAdoptedFiles } : {}),
      ...(diffGenAdoptedFiles && diffGenAdoptedFiles.length > 0 ? { diffGenAdoptedFiles } : {}),
      ...(deliverableRefs ? { deliverableRefs } : {}),
      ...(reconciledFiles ? { reconciledFiles } : {}),
      ...(pendingReconcile ? { pendingReconcile } : {}),
      ...(stagedFiles ? { stagedFiles } : {}),
      ...(backupFiles ? { backupFiles } : {}),
      ...(guardAttempt ? { guardAttempt } : {}),
      ...(guardAttempts ? { guardAttempts } : {}),
      ...(supersedesV1 ? { supersedesV1 } : {}),
      ...(savedAccountedKeys ? { accountedRowKeys: savedAccountedKeys } : {}),
      ...(skippedRowKeys.length > 0 ? { skippedRowKeys } : {}),
      ...(landedRowKeys.length > 0 ? { landedRowKeys } : {}),
      ...(journal.emitRetiredAccountedKeys === true || (savedAccountedKeys && !pendingReconcile && !(reconciledFiles && reconciledFiles.length > 0))
        ? { emitRetiredAccountedKeys: true }
        : {}),
      ...(trigger === 'force' && journal.retired !== true ? { force: true } : {}),
      ...(useV2 ? { useV2: true } : {}),
      ...(journal.preserveUnlistedChildren === true ? { preserveUnlistedChildren: true } : {}),
      ...(stampedIds !== undefined ? { stampedIds } : {}),
    }
    const needsPendingReconcile = pendingReconcile !== undefined && pendingReconcile.length > 0
    const needsForceChildAudit = trigger === 'force' && journal.retired !== true
    if (written.every(Boolean) && !needsPendingReconcile && !needsForceChildAudit) {
      if (source.size >= 0) {
        const current = await this.io.readFile(path)
        if (current === '' || utf8Length(current) !== source.size) return undefined
        const curDigest = fnv1a(current)
        if (savedSourceFnv1a !== undefined && curDigest !== savedSourceFnv1a) return undefined
        rewrite.liveDigest ??= curDigest
        if (rewrite.sourceFnv1a === undefined) {
          const curLines = parseFile(current)
          const proven =
            adoptedValid &&
            (await writtenPartsAccountForParent(
              curLines,
              outcome,
              generatedPaths,
              written,
              stampedIds,
              adoptedFiles,
              skippedRowKeys,
            ))
          const info = await lookupV1SkippedInfo(curDigest)
          if (!info.hasBackup) {
            rewrite.sourceFnv1a = curDigest
            rewrite.fnv1a ??= curDigest
            rewrite.legacyResumed = true
            if (proven) rewrite.legacyPartsVerified = true
            else delete rewrite.legacyPartsVerified
          }
          if (listedOut !== undefined && info.listedEntries !== undefined) listedOut.entries = info.listedEntries
        }
      }
      return rewrite
    }
    const text = await this.io.readFile(path)
    // Emptied meanwhile (another writer finished it): nothing to resume, and
    // its record is left as that writer left it.
    if (text === '') return undefined
    const lines = parseFile(text)
    // Not whole, or not as long as it was listed (a write still under way, or
    // one since): the record is kept, and the file waits, as one with no
    // record does, until it reads whole.
    if (!lines.complete || (source.size >= 0 && utf8Length(text) !== source.size)) return undefined
    const liveDigest = fnv1a(text)
    if (savedSourceFnv1a !== undefined && liveDigest !== savedSourceFnv1a) return undefined
    rewrite.liveDigest ??= liveDigest
    const preReadDiskParts = new Map<number, string | null>()
    if (!written.every(Boolean) && fitsLines(lines, outcome) && rewrite.sourceFnv1a === undefined) {
      for (let i = 0; i < generatedPaths.length; i += 1) {
        if (written[i] !== true) continue
        const partPath = joinPath(source.dir, baseOf(generatedPaths[i] as string))
        if (this.io.exists !== undefined && !(await this.io.exists(partPath))) {
          preReadDiskParts.set(i, null)
          continue
        }
        try {
          const curText = await this.io.readFile(partPath)
          preReadDiskParts.set(i, curText === '' ? null : curText)
        } catch (err) {
          if (isNotFoundError(err)) {
            preReadDiskParts.set(i, null)
            continue
          }
          throw err
        }
      }
    }
    let v1SkippedInfo: {
      hasBackup: boolean
      v1WrittenParts: V1WrittenPartRef[]
      v1Fates?: string
      v1Files?: string[]
      listedEntries?: readonly DirEntry[]
    } | undefined
    let postCertEntries: readonly DirEntry[] | undefined
    if (rewrite.sourceFnv1a === undefined) {
      const provenAllWritten =
        written.every(Boolean) &&
        adoptedValid &&
        (await writtenPartsAccountForParent(lines, outcome, generatedPaths, written, stampedIds, adoptedFiles, skippedRowKeys))
      v1SkippedInfo = await lookupV1SkippedInfo(liveDigest)
      postCertEntries = v1SkippedInfo.listedEntries
      if (!v1SkippedInfo.hasBackup) {
        rewrite.sourceFnv1a = liveDigest
        rewrite.fnv1a ??= liveDigest
        rewrite.legacyResumed = true
        if (provenAllWritten) rewrite.legacyPartsVerified = true
        else delete rewrite.legacyPartsVerified
      }
    }
    if (needsPendingReconcile || needsForceChildAudit) {
      rewrite.accountedRowKeys = new Set(lines.lines.map((line, i) => parentRowIdentity(line, source.name, i)))
      if (rewrite.files.length === 0) {
        rewrite.leftoverPartsByRowKey = new Map()
      } else if (fitsLines(lines, outcome)) {
        if (stampedIds === true) {
          rewrite.leftoverPartsByRowKey = buildLeftoverPartsByRowKey(leftoverFiles(lines, fileKind, outcome, source.name, true).files, rewrite.files)
        } else if (stampedIds === false) {
          rewrite.leftoverPartsByRowKey = buildLeftoverPartsByRowKey(leftoverFiles(lines, fileKind, outcome, source.name, false).files, rewrite.files)
        } else {
          const stampedParts = leftoverFiles(lines, fileKind, outcome, source.name, true).files
          const unstampedParts = leftoverFiles(lines, fileKind, outcome, source.name, false).files
          if (sameLeftoverPartitioning(stampedParts, unstampedParts)) {
            rewrite.leftoverPartsByRowKey = buildLeftoverPartsByRowKey(stampedParts, rewrite.files)
          }
        }
      }
    }
    if (written.every(Boolean)) {
      if (listedOut !== undefined && postCertEntries !== undefined) listedOut.entries = postCertEntries
      return rewrite
    }
    let texts: { kind: DeadLetterKind; text: string; uncertain?: boolean }[] | null = null
    let layoutMismatchOnDisk = false
    const matchedOldParts = new Set<number>()
    if (fitsLines(lines, outcome)) {
      if (stampedIds === true) {
        const stampedRes = leftoverFiles(lines, fileKind, outcome, source.name, true)
        texts = stampedRes.files
        if (stampedRes.stampedIds && stampedRes.files.length > 1) {
          const unstampedRes = leftoverFiles(lines, fileKind, outcome, source.name, false)
          if (!sameLeftoverPartitioning(stampedRes.files, unstampedRes.files)) {
            rewrite.layoutsDiffer = true
            rewrite.useV2 = true
          }
        }
      } else if (stampedIds === false) {
        texts = leftoverFiles(lines, fileKind, outcome, source.name, false).files
      } else {
        const unstampedRes = leftoverFiles(lines, fileKind, outcome, source.name, false)
        const stampedRes = leftoverFiles(lines, fileKind, outcome, source.name, true)
        if (!stampedRes.stampedIds) {
          texts = unstampedRes.files
        } else {
          const differs = !sameLeftoverPartitioning(stampedRes.files, unstampedRes.files)
          let unstampedFits = unstampedRes.files.length === generatedPaths.length
          let stampedFits = stampedRes.files.length === generatedPaths.length
          let eitherFits = !differs && stampedRes.files.length === generatedPaths.length
          // When a digest-less v1 checkpoint was advanced partway by 0.1.3 from
          // an earlier generation (`written` now has at least one new `true`
          // part beyond the earlier-gen parts recorded in `v1skip-*`),
          // recognize parts that were ALREADY written before the legacy advance
          // so resuming only writes the remaining unwritten parts instead of
          // stalling in `'unaccounted'`.
          const stagedOldWrittenMap =
            savedSourceFnv1a === undefined &&
            found.v2 !== true &&
            v1SkippedInfo !== undefined &&
            v1SkippedInfo.hasBackup &&
            v1SkippedInfo.v1WrittenParts.length > 0 &&
            v1SkippedInfo.v1Fates === outcome.fates &&
            v1SkippedInfo.v1Files !== undefined &&
            sameNames(v1SkippedInfo.v1Files, generatedPaths)
              ? new Map(v1SkippedInfo.v1WrittenParts.map(wp => [wp.index, wp]))
              : undefined
          const stagedOldWrittenByIdx =
            stagedOldWrittenMap !== undefined && written.some((w, idx) => w === true && !stagedOldWrittenMap.has(idx))
              ? stagedOldWrittenMap
              : undefined
          // Inspect any already-written leftover parts still on disk to
          // distinguish 0.1.3 unstamped v1 checkpoints from pre-flag 0.1.4
          // stamped v1 checkpoints (and fail closed if a written part matches
          // neither layout). When stamped and unstamped boundaries agree
          // (`!differs`), alternating 0.1.4/0.1.3 writers can write individual
          // parts in either encoding with identical per-part row membership.
          for (let i = 0; i < generatedPaths.length; i += 1) {
            if (written[i] !== true) continue
            const partBase = baseOf(generatedPaths[i] as string)
            let curText: string | null | undefined = preReadDiskParts.get(i)
            if (!preReadDiskParts.has(i)) {
              const partPath = joinPath(source.dir, partBase)
              postCertEntries = undefined
              if (this.io.exists !== undefined && !(await this.io.exists(partPath))) {
                preReadDiskParts.set(i, null)
                continue
              }
              let readText = ''
              try {
                readText = await this.io.readFile(partPath)
              } catch (err) {
                if (isNotFoundError(err)) {
                  preReadDiskParts.set(i, null)
                  continue
                }
                throw err
              }
              curText = readText === '' ? null : readText
              preReadDiskParts.set(i, curText)
            }
            if (curText === null || curText === undefined) continue
            if (stagedOldWrittenByIdx !== undefined) {
              const oldPart = stagedOldWrittenByIdx.get(i)
              if (oldPart !== undefined && oldPart.name === partBase && utf8Length(curText) === oldPart.size && fnv1a(curText) === oldPart.fnv1a) {
                matchedOldParts.add(i)
                continue
              }
            }
            const matchUnstamped = matchesPartText(curText, unstampedRes.files[i]?.text)
            const matchStamped = matchesPartText(curText, stampedRes.files[i]?.text)
            if (unstampedFits && !matchUnstamped) unstampedFits = false
            if (stampedFits && !matchStamped) stampedFits = false
            if (eitherFits && !matchUnstamped && !matchStamped) eitherFits = false
          }
          if (!unstampedFits && !stampedFits) {
            if (eitherFits) {
              texts = stampedRes.files
              rewrite.stampedIds = true
            } else {
              layoutMismatchOnDisk = true
              texts = null
            }
          } else if (stampedFits && !unstampedFits) {
            texts = stampedRes.files
            rewrite.stampedIds = true
            if (differs) {
              rewrite.layoutsDiffer = true
              rewrite.useV2 = true
            }
          } else if (unstampedFits && !stampedFits) {
            texts = unstampedRes.files
            rewrite.stampedIds = false
            if (differs) rewrite.layoutsDiffer = true
          } else if (found.v2 === true || savedSourceFnv1a !== undefined) {
            // 0.1.3 never emits `sourceFnv1a` or v2 checkpoints; when both
            // layouts fit the part count and no live written part contradicts
            // stamped packing, preserve pre-flag 0.1.4 stamped boundaries.
            texts = stampedRes.files
            rewrite.stampedIds = true
            if (differs) {
              rewrite.layoutsDiffer = true
              rewrite.useV2 = true
            }
          } else {
            texts = unstampedRes.files
            rewrite.stampedIds = false
            if (differs) rewrite.layoutsDiffer = true
          }
        }
      }
    }
    if (texts === null || !adoptedValid || texts.length !== generatedPaths.length) {
      // Keep the checkpoint whenever its fates still fit the file (so recovery
      // cannot account for extra/adopted children), any named child was already
      // written or is live on disk, or listing fails. Only clear a same-size
      // record whose fates do not fit the file AND that protects no live child.
      let protectsChild = layoutMismatchOnDisk || texts !== null || written.some(Boolean)
      const trackedChildren = journalChildNames(journal)
      if (!protectsChild && trackedChildren.length > 0) {
        try {
          const entries = await this.io.listDir(source.dir)
          const liveNames = new Set(entries.filter(e => (e.kind === undefined || e.kind === 'file') && e.size > 0).map(e => e.name))
          protectsChild = trackedChildren.some(n => liveNames.has(n))
        } catch {
          protectsChild = true
        }
      }
      if (protectsChild) return held ?? 'unaccounted'
      await Promise.all([
        this.safeStoreDeleteSameSize(source.recordKey, source.size, source.dir),
        this.safeStoreDeleteSameSize(source.v2RecordKey, source.size, source.dir),
      ])
      await this.emptyRecordFiles(source)
      return held
    }
    rewrite.files = generatedPaths.map((p, i) => ({
      path: joinPath(source.dir, baseOf(p)),
      text: written[i] === true ? null : (texts[i]?.text ?? ''),
      ...(journal.uncertain?.[i] === true || texts[i]?.uncertain === true ? { uncertain: true } : {}),
    }))
    if (savedSourceFnv1a === undefined && rewrite.sourceFnv1a !== undefined && rewrite.legacyResumed === true) {
      const proven =
        adoptedValid &&
        (await writtenPartsAccountForParent(
          lines,
          outcome,
          generatedPaths,
          written,
          stampedIds,
          adoptedFiles,
          skippedRowKeys,
          preReadDiskParts,
          matchedOldParts,
          () => {
            postCertEntries = undefined
          },
        ))
      if (proven) rewrite.legacyPartsVerified = true
      else delete rewrite.legacyPartsVerified
    }
    if (listedOut !== undefined && postCertEntries !== undefined) listedOut.entries = postCertEntries
    return rewrite
  }

  // What a replay left of a file, written out: first the record of its
  // outcome, where every writer reads it, then each file of what is left,
  // once, each followed by the record again (a write that fails stops the
  // replay, and the next one, of this or any writer, writes the rest under
  // the same names), then the source emptied. Nothing is written until the
  // record is: one that neither the store nor a file beside the source takes
  // stops the replay, and this writer tries again at the next. A file of what
  // is left that the record does not yet have as written is never replayed
  // (`parentFate`), so one written again over it was never taken. False when
  // the source could not be emptied: it stays on disk, its rows landed or in
  // the newer files, and the record keeps every session from sending it
  // again; the next replay tries to empty it again.
  //
  // First, before anything is recorded: another writer may have finished
  // the file, or recorded more of this outcome or one of its own, while this
  // one read or sent. Another outcome: that one goes on, at the next replay;
  // this one done (the mark has every file written): nothing more is
  // written. No whole record (a replay's mark is none), and the file
  // emptied: nothing is written either. A record that cannot be read keeps
  // this outcome here until it can be. The same check comes before each
  // file of what is left, and before the mark that the file was done.
  private async writeOut(
    path: string,
    rewrite: Rewrite,
    c: Config,
    parentIndex?: RunParentIndex,
    emptiedInRun?: Set<string>,
    onV1StashEmptied?: (parentName: string, stashName: string) => void,
    initialEntries?: readonly DirEntry[],
  ): Promise<boolean> {
    rewrite.deferredByLease = undefined
    if (rewrite.fnv1a === undefined && rewrite.sourceFnv1a !== undefined) rewrite.fnv1a = rewrite.sourceFnv1a
    this.rewrites.set(path, rewrite)
    const initialSlots: { slotsRead: boolean; v1Stored?: Partial<Journal>; v2Stored?: Partial<Journal> } = { slotsRead: false }
    const allowSupersede = rewrite.force === true || rewrite.supersededUnaccounted?.retired === true
    const ignoreSupersededDone =
      allowSupersede && rewrite.supersededUnaccounted?.retired === true ? rewrite.supersededUnaccounted : undefined
    const fallbackDoneAccounts = (done: Partial<Journal>): boolean => {
      if (done.sourceFnv1a !== undefined && (typeof done.sourceFnv1a !== 'string' || done.sourceFnv1a === '')) {
        return false
      }
      const expectedDigest =
        typeof rewrite.sourceFnv1a === 'string' && rewrite.sourceFnv1a !== ''
          ? rewrite.sourceFnv1a
          : typeof rewrite.liveDigest === 'string' && rewrite.liveDigest !== ''
            ? rewrite.liveDigest
            : undefined
      const d = typeof done.sourceFnv1a === 'string' ? done.sourceFnv1a : undefined
      if (
        expectedDigest !== undefined &&
        d === expectedDigest &&
        (done.legacyResumed !== true || done.legacyPartsVerified === true) &&
        seqOf(done) > rewrite.seq &&
        done.fates === rewrite.fates &&
        Writer.planMatchesJournal(rewrite, done)
      ) {
        return true
      }
      if (expectedDigest !== undefined && !(rewrite.legacyResumed === true && rewrite.legacyPartsVerified === true)) {
        return false
      }
      return (
        !rewrite.force &&
        done.sourceFnv1a === undefined &&
        done.legacyResumed !== true &&
        seqOf(done) > rewrite.seq &&
        rewrite.files.every(f => f.text === null) &&
        (rewrite.pendingReconcile?.length ?? 0) === 0 &&
        (rewrite.stagedFiles?.length ?? 0) === 0 &&
        done.fates === rewrite.fates &&
        sameNames(
          [...rewrite.files.map(f => f.path), ...(rewrite.adoptedFiles ?? [])],
          Array.isArray(done.files) ? done.files : [],
        )
      )
    }
    const found = Writer.recorded(
      await this.readJournal(rewrite, initialSlots, initialEntries, fallbackDoneAccounts, ignoreSupersededDone),
    )
    const normalizeSlot = (val: unknown): Partial<Journal> | 'torn' | undefined => {
      if (isClearedSlot(val)) return undefined
      return typeof val === 'object' && val !== null && !Array.isArray(val) ? (val as Partial<Journal>) : 'torn'
    }
    const cachedStore = new Map<string, Partial<Journal> | 'torn' | undefined>()
    const neutralizedKeys = new Set<string>()
    if (initialSlots.slotsRead) {
      cachedStore.set(rewrite.recordKey, normalizeSlot(initialSlots.v1Stored))
      cachedStore.set(rewrite.v2RecordKey, normalizeSlot(initialSlots.v2Stored))
    }
    const readStoreSlot = async (key: string): Promise<Partial<Journal> | 'torn' | undefined> => {
      if (cachedStore.has(key)) return cachedStore.get(key)
      const val = normalizeSlot(await this.io.storeGet(key))
      cachedStore.set(key, val)
      return val
    }
    const dest = destinationDir(tableRef(c))
    const me = this.sessionId() ?? 'unknown'
    // Finished already (the file left again, by a late copy, say), here or
    // at any check below: the mark that it was done stands as it is, never
    // written again, and only the file is emptied.
    const initialSupersededMatch =
      found !== undefined &&
      found !== 'torn' &&
      found !== 'conflict' &&
      allowSupersede &&
      (Writer.matchesSupersededRecord(found.journal, rewrite.supersededUnaccounted) ||
        (rewrite.force === true &&
          found.v2 === true &&
          Writer.matchesConflictV2Snapshot(found.journal, rewrite.supersededConflictV2)))
    const sameJournalStampedIds = (journal: Partial<Journal>, isV2Slot = false): boolean => {
      if (rewrite.files.length <= 1 || journal.stampedIds === rewrite.stampedIds) return true
      const jHasDigest = typeof journal.sourceFnv1a === 'string' && journal.sourceFnv1a !== ''
      const inferredJournalStamped = journal.stampedIds ?? (isV2Slot || jHasDigest ? true : false)
      return inferredJournalStamped === (rewrite.stampedIds ?? false)
    }
    let finished =
      found !== undefined &&
      found !== 'torn' &&
      found !== 'conflict' &&
      found.journal.retired === true &&
      !initialSupersededMatch &&
      (!rewrite.preserveUnlistedChildren || found.journal.preserveUnlistedChildren === true)
    let finishedJournal: Partial<Journal> | undefined =
      finished && found !== undefined && found !== 'torn' && found !== 'conflict' ? found.journal : undefined
    let recorded = false
    if (found !== undefined && found !== 'torn' && found !== 'conflict') {
      if (initialSupersededMatch) {
        rewrite.filed ||= found.filed
        rewrite.seq = Math.max(rewrite.seq, seqOf(found.journal))
      } else if (!Writer.catchUp(rewrite, found)) {
        this.rewrites.delete(path)
        for (const w of [...this.before, this]) w.activeSendingMarks.delete(path)
        if (found.journal.retired === true) {
          this.deleteHeldPath(path)
          this.currentScanHeld.delete(path)
        }
        await this.unmark(rewrite)
        return false
      } else {
        // The record has this outcome as this writer has it: no need to write it again.
        const written = writtenOf(found.journal)
        const allWritten = [...rewrite.files.map(file => file.text === null), ...(rewrite.adoptedFiles ?? []).map(() => true)]
        const foundReconciled = normalizeReconciled(found.journal.reconciled)
        const foundPending = normalizeReconciled(found.journal.pendingReconcile, true)
        const foundStaged = normalizeStagedRefs(found.journal.stagedFiles)
        const foundBackups = normalizeBackups(found.journal.backupFiles)
        const foundDeliverables = normalizeStagedRefs(found.journal.deliverableRefs)
        recorded =
          finished ||
          ((!rewrite.useV2 || found.v2 === true) &&
            (!rewrite.preserveUnlistedChildren || found.journal.preserveUnlistedChildren === true) &&
            (rewrite.files.length <= 1 || found.journal.stampedIds === rewrite.stampedIds) &&
            allWritten.length === written.length &&
            allWritten.every((w, i) => w === written[i]) &&
            sameReconciled(foundReconciled, rewrite.reconciledFiles ?? []) &&
            sameReconciled(foundPending, rewrite.pendingReconcile ?? []) &&
            sameStaged(foundStaged, rewrite.stagedFiles ?? []) &&
            sameStaged(foundDeliverables, rewrite.useV2 ? (rewrite.deliverableRefs ?? []) : []) &&
            sameBackups(foundBackups, rewrite.backupFiles ?? []) &&
            sameStringList(normalizeSkippedRowKeys(found.journal.skippedRowKeys), rewrite.skippedRowKeys) &&
            sameStringList(normalizeSkippedRowKeys(found.journal.landedRowKeys), rewrite.landedRowKeys) &&
            sameStringList(
              [...new Set(normalizeSkippedRowKeys(found.journal.unverifiedAdopted).map(baseOf))].sort(),
              rewrite.unverifiedAdoptedFiles !== undefined
                ? [...new Set(rewrite.unverifiedAdoptedFiles.map(baseOf))].sort()
                : undefined,
            ) &&
            sameStringList(
              [...new Set(normalizeSkippedRowKeys(found.journal.diffGenAdopted).map(baseOf))].sort(),
              rewrite.diffGenAdoptedFiles !== undefined
                ? [...new Set(rewrite.diffGenAdoptedFiles.map(baseOf))].sort()
                : undefined,
            ) &&
            coversAllAttempts(found.journal, rewrite.guardAttempts))
      }
    } else if ((await this.io.readFile(path)) === '') {
      this.rewrites.delete(path)
      this.deleteHeldPath(path)
      this.currentScanHeld.delete(path)
      for (const w of [...this.before, this]) w.activeSendingMarks.delete(path)
      await this.unmark(rewrite)
      return true
    }
    const dirListing = async (): Promise<ReadonlyMap<string, number> | null> => {
      try {
        const listed = new Map<string, number>()
        for (const entry of await this.io.listDir(rewrite.dir)) {
          if (entry.kind === undefined || entry.kind === 'file') listed.set(entry.name, entry.size)
        }
        return listed
      } catch {
        return null
      }
    }
    const upsertDeliverableRef = (ref: StagedFile | undefined): void => {
      if (ref === undefined || ref.size <= 0) return
      const existing = rewrite.deliverableRefs ?? []
      const idx = existing.findIndex(r => r.name === ref.name)
      const entry: StagedFile = {
        name: ref.name,
        size: ref.size,
        fnv1a: ref.fnv1a,
        ...(ref.replaces !== undefined && ref.replaces !== '' ? { replaces: baseOf(ref.replaces) } : {}),
        ...(ref.rowKeys !== undefined && ref.rowKeys.length > 0 ? { rowKeys: ref.rowKeys } : {}),
        ...(ref.unreadableLines !== undefined && ref.unreadableLines.length > 0 ? { unreadableLines: ref.unreadableLines } : {}),
        ...(ref.observedRetiredSeq !== undefined ? { observedRetiredSeq: ref.observedRetiredSeq } : {}),
        ...(ref.observedRetiredAt !== undefined ? { observedRetiredAt: ref.observedRetiredAt } : {}),
        ...(ref.observedRetiredFates !== undefined ? { observedRetiredFates: ref.observedRetiredFates } : {}),
        ...(ref.observedMarkBy !== undefined ? { observedMarkBy: ref.observedMarkBy } : {}),
      }
      if (idx === -1) {
        rewrite.deliverableRefs = [...existing, entry]
      } else {
        const cur = existing[idx]!
        const merged = mergeStagedRef(cur, entry)
        if (merged !== cur) {
          const next = [...existing]
          next[idx] = merged
          rewrite.deliverableRefs = next
        }
      }
    }
    type ChildClassification =
      | { action: 'skip' }
      | { action: 'adopt'; ref?: StagedFile; unverifiedRetired?: boolean; diffGenRetired?: boolean }
      | { action: 'reconciled'; ref: ReconciledFile }
      | {
          action: 'replace'
          ref: ReconciledFile
          childKind: DeadLetterKind
          markUncertain: boolean
          entries: { line: DeadLetterLine; index: number; refusedReason?: string }[]
          unreadable: string[]
        }
      | { action: 'defer'; ref: ReconciledFile; reason: string }
    const priorParentJournals: (Partial<Journal> | 'torn' | undefined)[] = [
      initialSlots.v1Stored,
      initialSlots.v2Stored,
      found !== undefined && found !== 'torn' && found !== 'conflict' ? found.journal : undefined,
    ]
    const classifyChild = async (
      base: string,
      sz: number,
      fallbackRef?: ReconciledFile,
      currentListing?: ReadonlyMap<string, number> | null,
      forceStandalone = false,
      extraSkipKeys?: ReadonlySet<string>,
      extraSkipUnreadable?: readonly string[],
    ): Promise<ChildClassification> => {
      const childPath = joinPath(rewrite.dir, base)
      const fallback: ReconciledFile = fallbackRef ?? { name: base, size: Math.max(0, sz), fnv1a: '' }
      // Check the child's own foreign lease before reading, copying, or reconciling it.
      try {
        const lease = (await this.io.storeGet(`lease:${dest}/${base}`)) as { by?: string; holder?: string; until?: number } | undefined
        if (
          lease &&
          typeof lease.until === 'number' &&
          lease.until > this.io.now() &&
          (lease.by !== me || typeof lease.holder !== 'string' || lease.holder === '' || lease.holder !== this.mark)
        ) {
          return { action: 'defer', ref: fallback, reason: `another session's lease holds ${base}; deferring reconciliation` }
        }
      } catch {
        return { action: 'defer', ref: fallback, reason: `cannot inspect lease for ${base}; deferring reconciliation` }
      }
      // Capture the child's raw bytes BEFORE reading its journal so an
      // equal-size replacement swapped in during `readJournal` is detected
      // even when the retired mark predates `sourceFnv1a`, and pass its digest
      // so stale journals/done marks from an earlier equal-size generation are
      // skipped immediately.
      let rawBefore: string | undefined
      let rawBeforeDigest: string | undefined
      if (sz > 0 && sz <= HOST_FILE_BYTES) {
        try {
          rawBefore = await this.io.readFile(childPath)
          if (rawBefore === '') return { action: 'skip' }
          if (utf8Length(rawBefore) !== sz) {
            return { action: 'defer', ref: fallback, reason: `${base} changed size before checking its replay record; deferring reconciliation` }
          }
          rawBeforeDigest = fnv1a(rawBefore)
        } catch {
          return { action: 'defer', ref: fallback, reason: `cannot read child ${base}; deferring reconciliation` }
        }
      }
      // Inspect the child's own delivery record before creating any replacement.
      // Query unfiltered first, and if a newer generation's explicit
      // `sourceFnv1a` mismatches (or conflicts), re-query strictly on
      // `rawBeforeDigest` so an older superseded digest-less 0.1.3 record is
      // never unmasked as the winner for an equal-size replacement.
      let childFound: Found | Pending | 'torn' | 'conflict' | undefined
      try {
        const baseChildSource = sourceFor(rewrite.dir, base, sz, c)
        childFound = await this.readJournal(baseChildSource)
        if (rawBeforeDigest !== undefined) {
          if (childFound === 'conflict') {
            const nonStrictChild = await this.readJournal({ ...baseChildSource, fnv1a: rawBeforeDigest, strictFnv1a: false })
            const allMismatched =
              nonStrictChild === undefined || (typeof nonStrictChild === 'object' && 'pending' in nonStrictChild)
            const soleExactMatch =
              typeof nonStrictChild === 'object' &&
              !('pending' in nonStrictChild) &&
              nonStrictChild.journal.sourceFnv1a === rawBeforeDigest
            if (allMismatched || soleExactMatch) childFound = nonStrictChild
          } else if (
            childFound !== undefined &&
            childFound !== 'torn' &&
            !('pending' in childFound) &&
            typeof childFound.journal.sourceFnv1a === 'string' &&
            childFound.journal.sourceFnv1a !== '' &&
            childFound.journal.sourceFnv1a !== rawBeforeDigest
          ) {
            childFound = await this.readJournal({ ...baseChildSource, fnv1a: rawBeforeDigest, strictFnv1a: true })
          }
        }
      } catch {
        return { action: 'defer', ref: fallback, reason: `cannot read replay record for ${base}; deferring reconciliation` }
      }
      if (
        childFound !== undefined &&
        childFound !== 'torn' &&
        childFound !== 'conflict' &&
        'pending' in childFound &&
        childFound.backup === true &&
        childFound.replaces === rewrite.name
      ) {
        return { action: 'skip' }
      }
      if (childFound !== undefined && childFound !== 'torn' && childFound !== 'conflict' && !('pending' in childFound) && childFound.journal.retired === true) {
        // Child already completed its own replay and wrote its retired marker
        // (e.g. failed to truncate): verify the bytes just read match the exact
        // retired generation (`sourceFnv1a` when present, and unchanged across
        // `readJournal`) before recording them as reconciled.
        try {
          const raw = await this.io.readFile(childPath)
          if (raw === '') return { action: 'skip' }
          if (rawBefore !== undefined && raw !== rawBefore) {
            return { action: 'defer', ref: fallback, reason: `${base} changed content while checking its retired record; deferring reconciliation` }
          }
          const actualSize = utf8Length(raw)
          const actualDigest = fnv1a(raw)
          if (actualSize !== sz || childFound.journal.size !== actualSize) {
            return { action: 'defer', ref: fallback, reason: `${base} changed size while checking its retired record; deferring reconciliation` }
          }
          const parsedRetired = parseFile(raw)
          if (!parsedRetired.complete) {
            return { action: 'defer', ref: fallback, reason: `${base} is incomplete while checking its retired record; deferring reconciliation` }
          }
          const currentParent = parsedRetired.parent === null ? null : baseOf(parsedRetired.parent)
          if (currentParent !== rewrite.name) return { action: 'skip' }
          const retiredDigest =
            typeof childFound.journal.sourceFnv1a === 'string' && childFound.journal.sourceFnv1a !== '' ? childFound.journal.sourceFnv1a : undefined
          const retiredOutcome: Outcome = {
            fates: typeof childFound.journal.fates === 'string' ? childFound.journal.fates : '',
            reasons: Array.isArray(childFound.journal.reasons) ? childFound.journal.reasons : [],
            refusals: Array.isArray(childFound.journal.refusals) ? childFound.journal.refusals : [],
          }
          if (
            fitsLines(parsedRetired, retiredOutcome) &&
            retiredDigest !== undefined &&
            retiredDigest === actualDigest &&
            (childFound.journal.legacyResumed !== true || childFound.journal.legacyPartsVerified === true)
          ) {
            return { action: 'reconciled', ref: { name: base, size: actualSize, fnv1a: actualDigest, needsLeftovers: false } }
          }
          // Legacy retired mark without `sourceFnv1a` (or unverified `legacyResumed`):
          // never fabricate proof of the old delivery into `P.reconciled` unless
          // every row is independently accounted for in `P`'s own `accountedRowKeys`.
          // If SOME rows overlap with `P` while extra rows remain, strip the
          // parent-covered rows via a standalone/staged replacement so `P`'s
          // replay cannot duplicate them; if NO rows overlap (`forceStandalone`
          // false), adopt unmodified AND mark as `unverifiedRetired` so the
          // subsequent scan of `base` delivers the child instead of emptying it unsent.
          const retiredRemainingEntries: { line: DeadLetterLine; index: number; refusedReason?: string }[] = []
          const retiredSkipIndices: number[] = []
          const retiredNeededLeftovers = new Set<string>()
          for (let i = 0; i < parsedRetired.lines.length; i += 1) {
            const line = parsedRetired.lines[i] as DeadLetterLine
            const identity = childRowIdentity(line)
            const coveredByParent = identity !== null && rewrite.accountedRowKeys?.has(identity) === true
            const coveredBySibling = extraSkipKeys !== undefined && extraSkipKeys.has(parentRowIdentity(line, base, i))
            if (coveredByParent || coveredBySibling) {
              retiredSkipIndices.push(i)
              if (coveredByParent && identity !== null && rewrite.files.length > 0 && rewrite.leftoverPartsByRowKey !== undefined) {
                for (const part of rewrite.leftoverPartsByRowKey.get(identity) ?? []) retiredNeededLeftovers.add(part)
              }
              continue
            }
            retiredRemainingEntries.push({ line, index: i })
          }
          let retiredRemainingUnreadable = parsedRetired.unreadable
          if (extraSkipUnreadable !== undefined && extraSkipUnreadable.length > 0 && parsedRetired.unreadable.length > 0) {
            const counts = new Map<string, number>()
            for (const u of extraSkipUnreadable) counts.set(u, (counts.get(u) ?? 0) + 1)
            retiredRemainingUnreadable = []
            for (const u of parsedRetired.unreadable) {
              const left = counts.get(u) ?? 0
              if (left > 0) counts.set(u, left - 1)
              else retiredRemainingUnreadable.push(u)
            }
          }
          let leftoverScope: { needsLeftovers?: false; leftoverParts?: string[] } = {}
          if (rewrite.files.length === 0) {
            leftoverScope = { needsLeftovers: false }
          } else if (rewrite.leftoverPartsByRowKey !== undefined) {
            if (retiredNeededLeftovers.size === 0) leftoverScope = { needsLeftovers: false }
            else if (retiredNeededLeftovers.size < rewrite.files.length) leftoverScope = { leftoverParts: [...retiredNeededLeftovers].sort() }
          }
          if (retiredRemainingEntries.length === 0 && retiredRemainingUnreadable.length === 0) {
            return {
              action: 'reconciled',
              ref: { name: base, size: actualSize, fnv1a: actualDigest, ...leftoverScope },
            }
          }
          const cjFiles = Array.isArray(childFound.journal.files) ? childFound.journal.files : []
          const childKindForParts = kindOf(base) ?? 'retry'
          const hasLiveRetiredGrandchild =
            cjFiles.length > 0 &&
            (currentListing === undefined ||
              currentListing === null ||
              cjFiles.some(f => typeof f === 'string' && (currentListing.get(baseOf(f)) ?? 0) > 0))
          // If the child's grandchild retry/leftover files have already drained
          // into verified 0.1.4 done marks whose size + sourceFnv1a match the
          // leftover layout of `parsedRetired`, treat only those verified
          // non-'L' leftover rows as covered (while keeping any unverified 'L'
          // rows in `replace` with `markUncertain: true`, never fabricating
          // `legacyPartsVerified: true` or touching disk in classifyChild).
          let gcCoveredDrained = false
          if (
            !hasLiveRetiredGrandchild &&
            cjFiles.length > 0 &&
            retiredRemainingEntries.length > 0 &&
            fitsLines(parsedRetired, retiredOutcome) &&
            retiredOutcome.fates.split('').some(f => f === 'W' || f === 'R' || f === 'K')
          ) {
            const cjBases: string[] = []
            const seenCj = new Set<string>()
            let validCj = true
            for (const f of cjFiles) {
              if (typeof f !== 'string') {
                validCj = false
                break
              }
              const b = baseOf(f)
              if (b === '' || b === base || b === rewrite.name || seenCj.has(b)) {
                validCj = false
                break
              }
              seenCj.add(b)
              cjBases.push(b)
            }
            if (validCj) {
              const unstampedLayout = leftoverFiles(parsedRetired, childKindForParts, retiredOutcome, base, false).files
              const stampedLayout = leftoverFiles(parsedRetired, childKindForParts, retiredOutcome, base, true).files
              const candidateLayouts =
                childFound.journal.stampedIds === true
                  ? [stampedLayout]
                  : childFound.journal.stampedIds === false
                    ? [unstampedLayout]
                    : [unstampedLayout, stampedLayout]
              const matchingLayouts = candidateLayouts.filter(
                layout => layout.length === cjBases.length && cjBases.every((b, idx) => kindOf(b) === layout[idx]?.kind),
              )
              const mixedEitherFits =
                childFound.journal.stampedIds === undefined &&
                matchingLayouts.length === 2 &&
                sameLeftoverPartitioning(unstampedLayout, stampedLayout)
              if (matchingLayouts.length > 0) {
                let entriesNow: readonly DirEntry[] | null = null
                try {
                  entriesNow = await this.io.listDir(rewrite.dir)
                } catch {
                  entriesNow = null
                }
                if (entriesNow !== null) {
                  const verifiedDoneCache = new Map<string, readonly Partial<Journal>[] | null>()
                  const matchesDrainedDone = async (partBase: string, expectedText: string, expectedStripped: string): Promise<boolean> => {
                    let recs = verifiedDoneCache.get(partBase)
                    if (recs === undefined) {
                      try {
                        const doneAll = await this.doneMarksAll(sourceFor(rewrite.dir, partBase, -1, c), entriesNow!)
                        recs = doneAll.torn ? null : doneAll.records
                      } catch {
                        recs = null
                      }
                      verifiedDoneCache.set(partBase, recs)
                    }
                    if (recs === null || recs.length === 0) return false
                    const expSizeA = utf8Length(expectedText)
                    const expFnA = fnv1a(expectedText)
                    const expSizeB = utf8Length(expectedStripped)
                    const expFnB = fnv1a(expectedStripped)
                    return recs.some(
                      d =>
                        d.retired === true &&
                        (d.legacyResumed !== true || d.legacyPartsVerified === true) &&
                        typeof d.sourceFnv1a === 'string' &&
                        d.sourceFnv1a !== '' &&
                        ((d.size === expSizeA && d.sourceFnv1a === expFnA) || (d.size === expSizeB && d.sourceFnv1a === expFnB)),
                    )
                  }
                  if (mixedEitherFits) {
                    let allDrainedMatch = true
                    for (let i = 0; i < cjBases.length; i += 1) {
                      const partBase = cjBases[i]!
                      const uText = unstampedLayout[i]!.text
                      const sText = stampedLayout[i]!.text
                      const matched =
                        (await matchesDrainedDone(partBase, uText, stripParentSeal(uText))) ||
                        (sText !== uText && (await matchesDrainedDone(partBase, sText, stripParentSeal(sText))))
                      if (!matched) {
                        allDrainedMatch = false
                        break
                      }
                    }
                    if (allDrainedMatch) gcCoveredDrained = true
                  } else {
                    for (const layout of matchingLayouts) {
                      let allDrainedMatch = true
                      for (let i = 0; i < cjBases.length; i += 1) {
                        const partBase = cjBases[i]!
                        const expText = layout[i]!.text
                        if (!(await matchesDrainedDone(partBase, expText, stripParentSeal(expText)))) {
                          allDrainedMatch = false
                          break
                        }
                      }
                      if (allDrainedMatch) {
                        gcCoveredDrained = true
                        break
                      }
                    }
                  }
                }
              }
            }
          }
          if (gcCoveredDrained) {
            const remainingAfterGc: { line: DeadLetterLine; index: number; refusedReason?: string }[] = []
            for (const entry of retiredRemainingEntries) {
              const fate = retiredOutcome.fates[entry.index]
              if (fate === 'W' || fate === 'R' || fate === 'K') {
                retiredSkipIndices.push(entry.index)
              } else {
                remainingAfterGc.push(entry)
              }
            }
            retiredRemainingEntries.length = 0
            retiredRemainingEntries.push(...remainingAfterGc)
            retiredRemainingUnreadable = []
            retiredSkipIndices.sort((a, b) => a - b)
            if (retiredRemainingEntries.length === 0) {
              return {
                action: 'reconciled',
                ref: { name: base, size: actualSize, fnv1a: actualDigest, ...leftoverScope },
              }
            }
          }
          const hasCoveredRow =
            retiredRemainingEntries.length < parsedRetired.lines.length ||
            retiredRemainingUnreadable.length < parsedRetired.unreadable.length
          if (hasLiveRetiredGrandchild) {
            return {
              action: 'defer',
              ref: { name: base, size: actualSize, fnv1a: actualDigest },
              reason: `${base} has live children; deferring reconciliation`,
            }
          }
          const hasDiffChildGen = await this.childHasDifferentGenEvidence(
            rewrite.dir,
            base,
            actualSize,
            actualDigest,
            parsedRetired,
            childFound.journal,
            c,
            priorParentJournals,
            undefined,
            childFound.markBy,
          )
          if (hasCoveredRow || forceStandalone) {
            return {
              action: 'replace',
              ref: {
                name: base,
                size: actualSize,
                fnv1a: actualDigest,
                ...(retiredSkipIndices.length > 0 ? { skipIndices: retiredSkipIndices } : {}),
                ...leftoverScope,
              },
              childKind: kindOf(base) ?? 'retry',
              markUncertain: !hasDiffChildGen || hasCoveredRow,
              entries: retiredRemainingEntries,
              unreadable: retiredRemainingUnreadable,
            }
          }
          // Adopt unmodified instead of fabricating proof in `reconciled`, and
          // record `diffGenRetired: true` only when evidence proves `base`
          // belongs to a different child generation than its legacy retired mark.
          return {
            action: 'adopt',
            ref: {
              name: base,
              size: actualSize,
              fnv1a: actualDigest,
              replaces: base,
              observedRetiredSeq: seqOf(childFound.journal),
              ...(typeof childFound.journal.retiredAt === 'number' && Number.isFinite(childFound.journal.retiredAt)
                ? { observedRetiredAt: childFound.journal.retiredAt }
                : {}),
              observedRetiredFates: typeof childFound.journal.fates === 'string' ? childFound.journal.fates : '',
              ...(childFound.markBy !== undefined ? { observedMarkBy: childFound.markBy } : {}),
            },
            unverifiedRetired: true,
            ...(hasDiffChildGen ? { diffGenRetired: true } : {}),
          }
        } catch {
          return { action: 'defer', ref: fallback, reason: `cannot read retired child ${base}; deferring reconciliation` }
        }
      }
      if ((!forceStandalone && rewrite.accountedRowKeys === undefined) || sz > HOST_FILE_BYTES) {
        return { action: 'adopt', ref: rawBeforeDigest !== undefined ? { name: base, size: sz, fnv1a: rawBeforeDigest, replaces: base } : undefined }
      }
      let raw: string
      try {
        raw = await this.io.readFile(childPath)
      } catch {
        return { action: 'defer', ref: fallback, reason: `cannot read child ${base}; deferring reconciliation` }
      }
      if (raw === '') return { action: 'skip' }
      if (rawBefore !== undefined && raw !== rawBefore) {
        return { action: 'defer', ref: fallback, reason: `${base} changed content while reading; deferring reconciliation` }
      }
      const actualSize = utf8Length(raw)
      const actualDigest = fnv1a(raw)
      const ref: ReconciledFile = { name: base, size: actualSize, fnv1a: actualDigest }
      const parsed = parseFile(raw)
      if (!parsed.complete) {
        return { action: 'defer', ref, reason: `${base} is incomplete; deferring reconciliation` }
      }
      if (actualSize !== sz) {
        return { action: 'defer', ref: fallback, reason: `${base} changed size while reading; deferring reconciliation` }
      }
      const currentParent = parsed.parent === null ? null : baseOf(parsed.parent)
      if (currentParent !== null && currentParent !== rewrite.name) return { action: 'skip' }
      if (fallbackRef !== undefined && fallbackRef.fnv1a !== '' && (actualSize !== fallbackRef.size || actualDigest !== fallbackRef.fnv1a)) {
        if (currentParent !== rewrite.name) return { action: 'skip' }
      }
      const isOnlyOwnParentGuard =
        childFound !== undefined &&
        childFound !== 'torn' &&
        childFound !== 'conflict' &&
        'pending' in childFound &&
        childFound.stagedFor === rewrite.name &&
        childFound.uncertain !== true &&
        (childFound.nonStagedBy ?? []).length === 0
      let isChildPendingOrBad =
        childFound === 'torn' ||
        childFound === 'conflict' ||
        (childFound !== undefined && 'pending' in childFound && !isOnlyOwnParentGuard)
      if (childFound !== undefined && childFound !== 'torn' && childFound !== 'conflict' && !('pending' in childFound)) {
        const cj = childFound.journal
        const hasLiveOrWrittenGrandchild =
          Array.isArray(cj.files) &&
          cj.files.length > 0 &&
          (writtenOf(cj).some(Boolean) ||
            currentListing === null ||
            (currentListing !== undefined &&
              cj.files.some(f => typeof f === 'string' && (currentListing.get(baseOf(f)) ?? 0) > 0)))
        if (hasLiveOrWrittenGrandchild) {
          return { action: 'defer', ref, reason: `${base} has its own written children; deferring reconciliation` }
        }
        const candidate: Outcome = {
          fates: typeof cj.fates === 'string' ? cj.fates : '',
          reasons: Array.isArray(cj.reasons) ? cj.reasons : [],
          refusals: Array.isArray(cj.refusals) ? cj.refusals : [],
          ...(Array.isArray(cj.uncertainLines) ? { uncertainLines: cj.uncertainLines } : {}),
        }
        if (!fitsLines(parsed, candidate)) {
          // Unaccounted child journal with no written grandchildren: treat its
          // delivery status as uncertain rather than deadlocking parent and child.
          isChildPendingOrBad = true
        } else {
          // Shipped 0.1.3 resumes a child with a valid unretired journal ahead
          // of `marksOn` (`childGuard`), so defer reconciling `base` until its
          // own unretired replay completes rather than racing to emit a replacement.
          return { action: 'defer', ref, reason: `${base} has an active unretired replay record; deferring reconciliation` }
        }
      }
      const remainingEntries: { line: DeadLetterLine; index: number; refusedReason?: string }[] = []
      const skipIndices: number[] = []
      const neededLeftovers = new Set<string>()
      for (let i = 0; i < parsed.lines.length; i += 1) {
        const line = parsed.lines[i] as DeadLetterLine
        const identity = childRowIdentity(line)
        const coveredByParent = identity !== null && rewrite.accountedRowKeys?.has(identity) === true
        const coveredBySibling = extraSkipKeys !== undefined && extraSkipKeys.has(parentRowIdentity(line, base, i))
        if (coveredByParent || coveredBySibling) {
          skipIndices.push(i)
          if (coveredByParent && identity !== null && rewrite.files.length > 0 && rewrite.leftoverPartsByRowKey !== undefined) {
            for (const part of rewrite.leftoverPartsByRowKey.get(identity) ?? []) neededLeftovers.add(part)
          }
          continue
        }
        remainingEntries.push({ line, index: i })
      }
      let remainingUnreadable = parsed.unreadable
      if (extraSkipUnreadable !== undefined && extraSkipUnreadable.length > 0 && parsed.unreadable.length > 0) {
        const counts = new Map<string, number>()
        for (const u of extraSkipUnreadable) counts.set(u, (counts.get(u) ?? 0) + 1)
        remainingUnreadable = []
        for (const u of parsed.unreadable) {
          const left = counts.get(u) ?? 0
          if (left > 0) counts.set(u, left - 1)
          else remainingUnreadable.push(u)
        }
      }
      let leftoverScope: { needsLeftovers?: false; leftoverParts?: string[] } = {}
      if (rewrite.files.length === 0) {
        leftoverScope = { needsLeftovers: false }
      } else if (rewrite.leftoverPartsByRowKey !== undefined) {
        if (neededLeftovers.size === 0) leftoverScope = { needsLeftovers: false }
        else if (neededLeftovers.size < rewrite.files.length) leftoverScope = { leftoverParts: [...neededLeftovers].sort() }
      }
      if (remainingEntries.length === 0 && remainingUnreadable.length === 0) {
        return {
          action: 'reconciled',
          ref: { ...ref, ...leftoverScope },
        }
      }
      if (!forceStandalone && remainingEntries.length === parsed.lines.length && remainingUnreadable.length === parsed.unreadable.length) {
        return { action: 'adopt', ref: { ...ref, replaces: base } }
      }
      const pendingRef: ReconciledFile = {
        ...ref,
        ...(skipIndices.length > 0 ? { skipIndices } : {}),
        ...leftoverScope,
      }
      return {
        action: 'replace',
        ref: pendingRef,
        childKind: kindOf(base) ?? 'retry',
        markUncertain: isChildPendingOrBad,
        entries: remainingEntries,
        unreadable: remainingUnreadable,
      }
    }
    if (rewrite.force && !finished) {
      const prevChildCount = (rewrite.adoptedFiles?.length ?? 0) + (rewrite.reconciledFiles?.length ?? 0) + (rewrite.pendingReconcile?.length ?? 0)
      const listed = await dirListing()
      if (listed === null) {
        this.recordError(`could not list ${rewrite.dir} during forced child audit for ${path}; retrying later`)
        rewrite.waits = true
        return false
      }
      {
        const adopted = new Set([...rewrite.files.map(f => baseOf(f.path)), ...(rewrite.adoptedFiles ?? [])])
        const reconciled = new Set((rewrite.reconciledFiles ?? []).map(r => r.name))
        const pendingSet = new Set((rewrite.pendingReconcile ?? []).map(r => r.name))
        const stagedSet = new Set((rewrite.stagedFiles ?? []).map(s => s.name))
        const backupSet = new Set((rewrite.backupFiles ?? []).map(b => b.name))
        const entries = [...listed.entries()].map(([n, sz]) => ({ name: n, size: sz }))
        const candidateJournals: (Partial<Journal> | 'torn')[] = []
        for (const key of [rewrite.recordKey, rewrite.v2RecordKey]) {
          try {
            const j = await readStoreSlot(key)
            if (j !== undefined) candidateJournals.push(j)
          } catch {
            // Best-effort inspection before forced rewrite.
          }
        }
        for (const file of [...rewrite.recordFiles, ...rewrite.v2RecordFiles]) {
          try {
            if (this.io.exists !== undefined && !(await this.io.exists(file))) continue
            const txt = await this.io.readFile(file)
            if (txt !== '') {
              const kept = journalOf(txt)
              if (kept !== undefined) candidateJournals.push(kept)
            }
          } catch {
            // Best-effort inspection before forced rewrite.
          }
        }
        try {
          const doneAll = await this.doneMarksAll({ ...rewrite, live: false }, entries)
          for (const d of doneAll.records) candidateJournals.push(d)
          if (doneAll.torn) candidateJournals.push('torn')
        } catch {
          // Best-effort inspection before forced rewrite.
        }
        for (const cj of candidateJournals) priorParentJournals.push(cj)
        // Phase 1: Classify candidate live children WITHOUT writing any
        // replacement files yet. Mixed or leased/unreadable children go into
        // `pendingReconcile` so the parent's confirmed outcome is checkpointed
        // in v2 FIRST and a replacement write error never adopts landed rows.
        const inspectCandidate = async (base: string, sz: number): Promise<void> => {
          if (base === '' || base === rewrite.name || adopted.has(base) || reconciled.has(base) || pendingSet.has(base) || stagedSet.has(base) || backupSet.has(base) || sz <= 0) return
          const decision = await classifyChild(base, sz, undefined, listed)
          if (decision.action === 'skip') return
          if (decision.action === 'reconciled') {
            reconciled.add(base)
            ;(rewrite.reconciledFiles ??= []).push(decision.ref)
            return
          }
          if (decision.action === 'replace' || decision.action === 'defer') {
            pendingSet.add(base)
            ;(rewrite.pendingReconcile ??= []).push(decision.ref)
            rewrite.waits = true
            return
          }
          adopted.add(base)
          ;(rewrite.adoptedFiles ??= []).push(base)
          if (decision.unverifiedRetired === true) {
            const existingUnverified = rewrite.unverifiedAdoptedFiles ?? []
            if (!existingUnverified.includes(base)) {
              rewrite.unverifiedAdoptedFiles = [...existingUnverified, base]
            }
          }
          if (decision.diffGenRetired === true) {
            const existingDiffGen = rewrite.diffGenAdoptedFiles ?? []
            if (!existingDiffGen.includes(base)) {
              rewrite.diffGenAdoptedFiles = [...existingDiffGen, base]
            }
          }
          upsertDeliverableRef(decision.ref)
          if (kindOf(base) !== 'rejected') rewrite.waits = true
        }
        const maxAdoptedSeq = new Map<string, number>()
        const maxStagedSeq = new Map<string, number>()
        for (const n of adopted) maxAdoptedSeq.set(n, rewrite.seq)
        for (const n of stagedSet) maxStagedSeq.set(n, rewrite.seq)
        for (const j of candidateJournals) {
          if (j === 'torn' || j.size !== rewrite.size) continue
          const jSeq = seqOf(j)
          for (const staged of normalizeStaged(j.stagedFiles)) {
            maxStagedSeq.set(staged, Math.max(maxStagedSeq.get(staged) ?? -1, jSeq))
          }
          for (const b of normalizeBackups(j.backupFiles)) {
            backupSet.add(b.name)
          }
          if (Array.isArray(j.files)) {
            for (const f of j.files) if (typeof f === 'string' && f !== '') maxAdoptedSeq.set(baseOf(f), Math.max(maxAdoptedSeq.get(baseOf(f)) ?? -1, jSeq))
          }
          if (Array.isArray(j.adopted)) {
            for (const f of j.adopted) if (typeof f === 'string' && f !== '') maxAdoptedSeq.set(baseOf(f), Math.max(maxAdoptedSeq.get(baseOf(f)) ?? -1, jSeq))
          }
        }
        stagedSet.clear()
        for (const [staged, sSeq] of maxStagedSeq) {
          if (sSeq > (maxAdoptedSeq.get(staged) ?? -1)) stagedSet.add(staged)
        }
        for (const j of candidateJournals) {
          if (j === 'torn') continue
          if (j.size !== rewrite.size) continue
          const names = new Set<string>()
          if (Array.isArray(j.files)) {
            for (const entry of j.files) {
              if (typeof entry === 'string' && entry !== '') names.add(baseOf(entry))
            }
          }
          if (Array.isArray(j.adopted)) {
            for (const entry of j.adopted) {
              if (typeof entry === 'string' && entry !== '') names.add(baseOf(entry))
            }
          }
          for (const ref of normalizeReconciled(j.pendingReconcile, true)) names.add(ref.name)
          for (const ref of normalizeReconciled(j.reconciled)) names.add(ref.name)
          for (const base of names) {
            await inspectCandidate(base, listed.get(base) ?? 0)
          }
        }
        // Always scan live dead-letter files under `force` so children pointing
        // to this parent are never dropped even after a conflict, fresh parent
        // replay, or stale v1 journal with `files: []`.
        for (const [n, sz] of listed) {
          if (
            sz <= 0 ||
            n === rewrite.name ||
            adopted.has(n) ||
            reconciled.has(n) ||
            pendingSet.has(n) ||
            stagedSet.has(n) ||
            backupSet.has(n) ||
            kindOf(n) === null ||
            sz > HOST_FILE_BYTES
          ) {
            continue
          }
          const info = await this.readParentInfo(rewrite.dir, n, sz, parentIndex)
          if (info.state === 'error' || info.state === 'empty') {
            this.recordError(`could not inspect parent header for sibling ${n} of ${path}; retrying later`)
            return false
          }
          if (info.state === 'ok' && info.complete && info.parent === rewrite.name) {
            await inspectCandidate(n, sz)
          }
        }
      }
      const nextChildCount = (rewrite.adoptedFiles?.length ?? 0) + (rewrite.reconciledFiles?.length ?? 0) + (rewrite.pendingReconcile?.length ?? 0)
      if (nextChildCount > prevChildCount) recorded = false
    }
    const getAdoptedNames = (): string[] => rewrite.adoptedFiles ?? []
    const getUnverifiedAdoptedNames = (): string[] => {
      const adoptedSet = new Set(getAdoptedNames())
      return [...new Set((rewrite.unverifiedAdoptedFiles ?? []).filter(n => adoptedSet.has(n)))]
    }
    const getDiffGenAdoptedNames = (): string[] => {
      const adoptedSet = new Set(getAdoptedNames())
      return [...new Set((rewrite.diffGenAdoptedFiles ?? []).filter(n => adoptedSet.has(n)))]
    }
    const getReconciledRefs = (): ReconciledFile[] => rewrite.reconciledFiles ?? []
    const getPendingRefs = (): ReconciledFile[] => rewrite.pendingReconcile ?? []
    const getStagedRefs = (): StagedFile[] => rewrite.stagedFiles ?? []
    const getStagedNames = (): string[] => getStagedRefs().map(s => s.name)
    const getBackupRefs = (): BackupFile[] => rewrite.backupFiles ?? []
    const getBackupNames = (): string[] => getBackupRefs().map(b => b.name)
    const getRewriteNames = (): string[] => [...rewrite.files.map(f => baseOf(f.path)), ...getAdoptedNames()]
    // Store checkpoints with adopted, reconciled, pending-reconcile, staged, or
    // backup replacement children in the versioned v2 slot so 0.1.3 readers never
    // delete the checkpoint or resend a reconciled/pending/staged child while
    // the standing sending mark holds the parent.
    if (
      (rewrite.stampedIds === true && rewrite.layoutsDiffer === true) ||
      getAdoptedNames().length > 0 ||
      getReconciledRefs().length > 0 ||
      getPendingRefs().length > 0 ||
      getStagedRefs().length > 0 ||
      getBackupRefs().length > 0 ||
      (rewrite.guardAttempts?.length ?? 0) > 0 ||
      (rewrite.skippedRowKeys?.length ?? 0) > 0 ||
      (rewrite.landedRowKeys?.length ?? 0) > 0
    ) {
      rewrite.useV2 = true
    }
    const activeKey = rewrite.useV2 ? rewrite.v2RecordKey : rewrite.recordKey
    const activeFiles = rewrite.useV2 ? rewrite.v2RecordFiles : rewrite.recordFiles
    const otherKey = rewrite.useV2 ? rewrite.recordKey : rewrite.v2RecordKey
    const otherFiles = rewrite.useV2 ? rewrite.recordFiles : rewrite.v2RecordFiles
    const isDifferentSourceDigest = (journal: Partial<Journal>): boolean =>
      rewrite.sourceFnv1a !== undefined &&
      typeof journal.sourceFnv1a === 'string' &&
      journal.sourceFnv1a !== '' &&
      journal.sourceFnv1a !== rewrite.sourceFnv1a
    const matchesRewrite = (journal: Partial<Journal> | 'torn' | undefined): boolean =>
      journal !== undefined &&
      journal !== 'torn' &&
      journal.size === rewrite.size &&
      !isDifferentSourceDigest(journal) &&
      sameJournalStampedIds(journal, rewrite.useV2 === true) &&
      journal.fates === rewrite.fates &&
      Array.isArray(journal.files) &&
      sameNames(journal.files, getRewriteNames()) &&
      sameReconciled(normalizeReconciled(journal.reconciled), getReconciledRefs()) &&
      sameReconciled(normalizeReconciled(journal.pendingReconcile, true), getPendingRefs()) &&
      sameStaged(normalizeStagedRefs(journal.stagedFiles), getStagedRefs()) &&
      sameStaged(normalizeStagedRefs(journal.deliverableRefs), rewrite.useV2 ? (rewrite.deliverableRefs ?? []) : []) &&
      sameBackups(normalizeBackups(journal.backupFiles), getBackupRefs()) &&
      sameStringList(normalizeSkippedRowKeys(journal.skippedRowKeys), rewrite.skippedRowKeys) &&
      sameStringList(normalizeSkippedRowKeys(journal.landedRowKeys), rewrite.landedRowKeys) &&
      sameStringList(
        [...new Set(normalizeSkippedRowKeys(journal.unverifiedAdopted).map(baseOf))].sort(),
        [...getUnverifiedAdoptedNames()].sort(),
      ) &&
      sameStringList(
        [...new Set(normalizeSkippedRowKeys(journal.diffGenAdopted).map(baseOf))].sort(),
        [...getDiffGenAdoptedNames()].sort(),
      ) &&
      coversAllAttempts(journal, rewrite.guardAttempts) &&
      seqOf(journal) <= rewrite.seq
    const isOwnedOrTracked = (name: string): boolean => {
      if (getRewriteNames().includes(name)) return true
      if (getReconciledRefs().some(r => r.name === name)) return true
      if (getPendingRefs().some(r => r.name === name)) return true
      if (getStagedNames().includes(name)) return true
      if (getBackupNames().includes(name)) return true
      return false
    }
    const hasUnownedLiveChild = async (listed: ReadonlyMap<string, number>): Promise<boolean> => {
      const companionsBySource = groupCompanions([...listed.entries()].map(([n, sz]) => ({ name: n, size: sz })))
      for (const [n, sz] of listed) {
        if (sz <= 0 || n === rewrite.name || isOwnedOrTracked(n) || kindOf(n) === null) continue
        const info = await this.readParentInfo(rewrite.dir, n, sz, parentIndex)
        if (info.state === 'oversized' || info.state === 'error' || info.state === 'empty') return true
        if (info.state === 'ok' && (!info.complete || info.parent === rewrite.name)) {
          if (info.complete && info.parent === rewrite.name) {
            try {
              const m = await this.marksDetailed(sourceFor(rewrite.dir, n, sz, c), companionsBySource.get(n) ?? [])
              if (m.backup === true && m.replaces === rewrite.name) continue
            } catch {
              return true
            }
          }
          return true
        }
      }
      return false
    }
    const protectsLiveChild = async (journal: Partial<Journal> | 'torn' | undefined): Promise<boolean> => {
      if (journal === undefined) return false
      if (journal !== 'torn' && matchesRewrite(journal)) return false
      const listed = await dirListing()
      if (listed === null) return true
      if (journal === 'torn') return hasUnownedLiveChild(listed)
      const differentDigest = isDifferentSourceDigest(journal)
      const sameRewriteShape =
        journal.size === rewrite.size &&
        !differentDigest &&
        journal.fates === rewrite.fates &&
        Array.isArray(journal.files) &&
        sameNames(journal.files, getRewriteNames()) &&
        seqOf(journal) <= rewrite.seq
      const journalBackupsByName = sameRewriteShape
        ? new Map(normalizeBackups(journal.backupFiles).map(b => [b.name, b]))
        : null
      const supersededSameRewriteBackup = (base: string): boolean => {
        if (journalBackupsByName === null) return false
        const oldB = journalBackupsByName.get(base)
        if (oldB === undefined) return false
        return getBackupRefs().some(
          cur =>
            cur.replaces === oldB.replaces &&
            cur.replacesSize === oldB.replacesSize &&
            (cur.replacesFnv1a === undefined ||
              cur.replacesFnv1a === '' ||
              oldB.replacesFnv1a === undefined ||
              oldB.replacesFnv1a === '' ||
              cur.replacesFnv1a === oldB.replacesFnv1a),
        )
      }
      return journalChildNames(journal).some(
        base =>
          base !== '' &&
          (listed.get(base) ?? 0) > 0 &&
          (journal.size !== rewrite.size || differentDigest || (!isOwnedOrTracked(base) && !supersededSameRewriteBackup(base))),
      )
    }
    class StaleRecordClearError extends Error {}
    const failStaleClear = (): never => {
      const message = `could not clear stale replay record for ${path}, so nothing more of what it left is written`
      this.recordError(message)
      throw new StaleRecordClearError(message)
    }
    let clearedActiveSlot = false
    const clearStaleActiveFiles = async (skipFile?: string, clearOlderSameRewrite = false): Promise<void> => {
      for (const file of activeFiles) {
        if (file === skipFile) continue
        try {
          if (this.io.exists !== undefined && !(await this.io.exists(file))) continue
          const text = await this.io.readFile(file)
          if (text === '') continue
          const kept = journalOf(text)
          const supersededOwnFile =
            clearOlderSameRewrite &&
            kept !== undefined &&
            kept !== 'torn' &&
            kept.size === rewrite.size &&
            kept.fates === rewrite.fates &&
            seqOf(kept) < rewrite.seq
          if ((!supersededOwnFile && matchesRewrite(kept)) || (await protectsLiveChild(kept))) continue
          await this.io.writeFile(file, '')
        } catch {
          failStaleClear()
        }
      }
    }
    const clearStaleActiveStore = async (): Promise<void> => {
      try {
        const existing = await readStoreSlot(activeKey)
        if (existing !== undefined && !matchesRewrite(existing) && !(await protectsLiveChild(existing))) {
          await this.io.storeDelete(activeKey)
          cachedStore.set(activeKey, undefined)
        }
      } catch {
        failStaleClear()
      }
    }
    let clearedOppositeSlot = false
    const clearOppositeSlot = async (): Promise<boolean> => {
      let ok = true
      try {
        const existing = await readStoreSlot(otherKey)
        if (existing !== undefined) {
          if (await protectsLiveChild(existing)) {
            if (rewrite.useV2 && (existing === 'torn' || existing.size === rewrite.size)) ok = false
          } else {
            try {
              await this.io.storeDelete(otherKey)
              cachedStore.set(otherKey, undefined)
              neutralizedKeys.delete(otherKey)
            } catch {
              // If deleting the superseded v1 store key fails, neutralize it in place
              // so 0.1.3 readers ignore it and honor the standing sending mark instead.
              let neutralized = false
              if (otherKey === rewrite.recordKey) {
                try {
                  await this.io.storeSet(otherKey, null)
                  neutralized = true
                } catch {
                  try {
                    await this.io.storeSet(otherKey, { cleared: true, size: -1, files: [], written: [] })
                    neutralized = true
                  } catch {
                    neutralized = false
                  }
                }
              }
              if (neutralized) {
                cachedStore.set(otherKey, undefined)
                neutralizedKeys.add(otherKey)
              } else {
                ok = false
              }
            }
          }
        }
      } catch {
        ok = false
      }
      for (const file of otherFiles) {
        try {
          if (this.io.exists !== undefined && !(await this.io.exists(file))) continue
          const text = await this.io.readFile(file)
          if (text === '') continue
          const kept = journalOf(text)
          if (kept !== undefined && kept !== 'torn' && kept.retired === true && !rewrite.wroteDone) {
            if (rewrite.useV2 && kept.size === rewrite.size) ok = false
            continue
          }
          if (await protectsLiveChild(kept)) {
            if (rewrite.useV2 && (kept === 'torn' || kept?.size === rewrite.size)) ok = false
            continue
          }
          await this.io.writeFile(file, '')
        } catch {
          ok = false
        }
      }
      return ok
    }
    const ensureOppositeSlotCleared = async (): Promise<void> => {
      if (clearedOppositeSlot) return
      if (await clearOppositeSlot()) {
        clearedOppositeSlot = true
        return
      }
      // On versioned v2 writes, if v1 cannot be deleted or neutralized in place,
      // proceed so markDone can write a retired completion mark (`outcome-done-<mark>d-`),
      // which both 0.1.3 and 0.1.4 readers honor ahead of any stale v1 record.
      if (rewrite.useV2) return
      failStaleClear()
    }
    const record = async (): Promise<void> => {
      rewrite.seq += 1
      const { fates, reasons, refusals, uncertainLines, size, waits, seq } = rewrite
      const adoptedNow = getAdoptedNames()
      const unverifiedAdoptedNow = getUnverifiedAdoptedNames()
      const diffGenAdoptedNow = getDiffGenAdoptedNames()
      const reconciledNow = getReconciledRefs()
      const pendingNow = getPendingRefs()
      const stagedNow = getStagedRefs()
      const backupsNow = getBackupRefs()
      const namesNow = getRewriteNames()
      const hasSynthesizedReplacements =
        reconciledNow.length > 0 &&
        (rewrite.deliverableRefs ?? []).some(d => d.replaces !== undefined && d.name !== d.replaces)
      const needsAccountedKeys =
        (pendingNow.length > 0 || hasSynthesizedReplacements || rewrite.emitRetiredAccountedKeys === true) &&
        rewrite.accountedRowKeys !== undefined &&
        rewrite.accountedRowKeys.size > 0
      const journal: Journal = {
        fates,
        reasons,
        refusals,
        ...(uncertainLines && uncertainLines.length > 0 ? { uncertainLines } : {}),
        size,
        ...(rewrite.sourceFnv1a ? { sourceFnv1a: rewrite.sourceFnv1a } : {}),
        ...(rewrite.sourceFnv1a && rewrite.legacyResumed === true ? { legacyResumed: true } : {}),
        ...(rewrite.sourceFnv1a && rewrite.legacyResumed === true && rewrite.legacyPartsVerified === true
          ? { legacyPartsVerified: true }
          : {}),
        waits,
        seq,
        files: namesNow,
        written: [...rewrite.files.map(f => f.text === null), ...adoptedNow.map(() => true)],
        ...(adoptedNow.length > 0 ? { adopted: adoptedNow } : {}),
        ...(unverifiedAdoptedNow.length > 0 ? { unverifiedAdopted: unverifiedAdoptedNow } : {}),
        ...(diffGenAdoptedNow.length > 0 ? { diffGenAdopted: diffGenAdoptedNow } : {}),
        ...(rewrite.useV2 && rewrite.deliverableRefs !== undefined && rewrite.deliverableRefs.length > 0
          ? { deliverableRefs: rewrite.deliverableRefs }
          : {}),
        ...(reconciledNow.length > 0 ? { reconciled: reconciledNow } : {}),
        ...(pendingNow.length > 0 ? { pendingReconcile: pendingNow } : {}),
        ...(stagedNow.length > 0 ? { stagedFiles: stagedNow } : {}),
        ...(backupsNow.length > 0 ? { backupFiles: backupsNow } : {}),
        ...(rewrite.guardAttempt ? { attempt: rewrite.guardAttempt } : {}),
        ...(rewrite.guardAttempts && rewrite.guardAttempts.length > 0 ? { attempts: rewrite.guardAttempts } : {}),
        ...(needsAccountedKeys ? { accountedKeys: [...rewrite.accountedRowKeys!] } : {}),
        ...(rewrite.skippedRowKeys !== undefined && rewrite.skippedRowKeys.length > 0 ? { skippedRowKeys: rewrite.skippedRowKeys } : {}),
        ...(rewrite.landedRowKeys !== undefined && rewrite.landedRowKeys.length > 0 ? { landedRowKeys: rewrite.landedRowKeys } : {}),
        ...(rewrite.emitRetiredAccountedKeys === true ? { emitRetiredAccountedKeys: true } : {}),
        ...(rewrite.preserveUnlistedChildren === true ? { preserveUnlistedChildren: true } : {}),
        ...(rewrite.supersedesV1 !== undefined ? { supersedesV1: rewrite.supersedesV1 } : {}),
        ...(rewrite.stampedIds !== undefined ? { stampedIds: rewrite.stampedIds } : {}),
        ...(rewrite.files.some(f => f.uncertain === true)
          ? { uncertain: [...rewrite.files.map(f => f.uncertain === true), ...adoptedNow.map(() => false)] }
          : {}),
      }
      if (utf8Length(JSON.stringify(journal)) <= STORE_RECORD_BYTES) {
        let storeSlotBlocked = false
        try {
          const existingStore = await readStoreSlot(activeKey)
          if (existingStore !== undefined && !matchesRewrite(existingStore) && (await protectsLiveChild(existingStore))) {
            storeSlotBlocked = true
          }
        } catch {
          storeSlotBlocked = true
        }
        if (!storeSlotBlocked) {
          try {
            await this.io.storeSet(activeKey, journal)
            cachedStore.set(activeKey, journal)
            if (!clearedActiveSlot || rewrite.filed) {
              await clearStaleActiveFiles(
                undefined,
                rewrite.filed || (rewrite.force === true && rewrite.supersededConflictV2 !== undefined),
              )
              clearedActiveSlot = true
              rewrite.filed = false
            }
            await ensureOppositeSlotCleared()
            return
          } catch (err) {
            if (err instanceof StaleRecordClearError) throw err
            // Not taken (the store is full, say): a file beside the source.
          }
        }
      }
      const candidates = [activeFiles[(seq + 1) % 2] as string, activeFiles[seq % 2] as string]
      let activeFile: string | null = null
      for (const candidate of candidates) {
        try {
          const text = this.io.exists !== undefined && !(await this.io.exists(candidate)) ? '' : await this.io.readFile(candidate)
          if (text === '' || !(await protectsLiveChild(journalOf(text)))) {
            activeFile = candidate
            break
          }
        } catch {
          // Do not overwrite an unreadable companion file that may protect a live child.
        }
      }
      if (activeFile === null) {
        const message = `could not record the replay of ${path}, so nothing more of what it left is written`
        this.recordError(message)
        throw new Error(message)
      }
      try {
        // The two files take the updates in turn: one cut off part-way
        // leaves the record before it whole in the other (or in the store).
        await this.io.writeFile(activeFile, journalText(journal))
        rewrite.filed = true
      } catch (err) {
        const message = `could not record the replay of ${path}, so nothing more of what it left is written: ${errorText(err)}`
        this.recordError(message)
        throw new Error(message)
      }
      if (!clearedActiveSlot) {
        await clearStaleActiveStore()
        await clearStaleActiveFiles(
          activeFile,
          rewrite.filed || (rewrite.force === true && rewrite.supersededConflictV2 !== undefined),
        )
        clearedActiveSlot = true
      }
      await ensureOppositeSlotCleared()
    }
    const clearChildGuardMarks = async (onlyNamed?: ReadonlySet<string>, exceptNamed?: ReadonlySet<string>): Promise<void> => {
      if (rewrite.childGuardMarks === undefined || rewrite.childGuardMarks.size === 0) return
      for (const guardedPath of [...rewrite.childGuardMarks.keys()]) {
        const guardedName = baseOf(guardedPath)
        if (onlyNamed !== undefined && !onlyNamed.has(guardedName)) continue
        if (exceptNamed !== undefined && exceptNamed.has(guardedName)) continue
        try {
          await this.io.writeFile(doneFileOf(rewrite.dir, guardedName, `${this.mark}g`), '')
          rewrite.childGuardMarks.delete(guardedPath)
        } catch {
          // Best-effort clear of child guard mark.
        }
      }
    }
    const acquiredReliedBackupLeases: string[] = []
    const destDirForRelied = destinationDir(tableRef(c))
    const curMeForRelied = this.sessionId() ?? 'unknown'
    const siblingCoveredKeysByOrig = new Map<string, Set<string>>()
    const deliveredSiblingKeysByOrig = new Map<string, Set<string>>()
    const liveSiblingRefsByOrig = new Map<string, StagedFile[]>()
    const siblingCoveredUnreadableByOrig = new Map<string, string[]>()
    try {
      const skippedByOrig: { childName: string; childPath: string; childSize: number; dRef: StagedFile; origRef: ReconciledFile }[] = []
      const skippedByBackups: { childName: string; childPath: string; dRef: StagedFile; backups: BackupFile[] }[] = []
      if (!finished && (getPendingRefs().length > 0 || getAdoptedNames().length > 0 || getReconciledRefs().length > 0)) {
        const listedBeforeRecord = await dirListing()
        if (listedBeforeRecord === null) {
          this.recordError(`could not list ${rewrite.dir} before guarding children of ${path}; retrying later`)
          return false
        }
        const guardTargets = new Map<string, number>()
        const expectedParentChildren = new Set<string>()
        const entriesBeforeRecord = [...listedBeforeRecord.entries()].map(([n, sz]) => ({ name: n, size: sz }))
        const companionsBeforeRecord = groupCompanions(entriesBeforeRecord)
        const candidateNames = new Set([
          ...getPendingRefs().map(r => r.name),
          ...getAdoptedNames(),
          ...getReconciledRefs().map(r => r.name),
        ])
        const deliverableByName = new Map((rewrite.deliverableRefs ?? []).map(d => [d.name, d]))
        const origChildRefByName = new Map<string, ReconciledFile>()
        for (const r of getReconciledRefs()) origChildRefByName.set(r.name, r)
        for (const r of getPendingRefs()) if (!origChildRefByName.has(r.name)) origChildRefByName.set(r.name, r)
        // If a synthesized replacement (`deliverableRefs` with `replaces`) is
        // already empty or swapped to different bytes on disk without a
        // matching `sourceFnv1a` retired mark, do not let `markDone` /
        // `cleanupReconciledAndStaged` / `cleanupBackups` drop the original
        // child and its backup — and do not re-submit rows the parent already
        // assigned an outcome to (e.g. a rejected row still parked in a
        // `rejected-*` file): when the original is still intact on disk, move
        // it back into `pendingReconcile` (rebuilding `accountedRowKeys` from
        // live `P`) so Phase 3 synthesizes a clean filtered replacement; when
        // the original is already empty/swapped, recover from its backup with
        // `accountedKeys` persisted on `P`'s retired mark so backup replay
        // skips already-accounted rows.
        const ensureAccountedRowKeysFromParent = async (): Promise<boolean> => {
          if (rewrite.accountedRowKeys !== undefined) return true
          if (rewrite.size < 0 || rewrite.size > HOST_FILE_BYTES) return false
          try {
            const pText = await this.io.readFile(path)
            if (pText === '' || utf8Length(pText) !== rewrite.size) return false
            const expectedParentDigest = rewrite.sourceFnv1a ?? rewrite.liveDigest
            if (expectedParentDigest !== undefined && fnv1a(pText) !== expectedParentDigest) return false
            const pLines = parseFile(pText)
            if (!pLines.complete) return false
            rewrite.accountedRowKeys = new Set(pLines.lines.map((line, i) => parentRowIdentity(line, rewrite.name, i)))
            if (rewrite.files.length === 0) {
              rewrite.leftoverPartsByRowKey = new Map()
            } else if (fitsLines(pLines, rewrite)) {
              const pFileKind = kindOf(rewrite.name) ?? 'retry'
              if (rewrite.stampedIds === true) {
                rewrite.leftoverPartsByRowKey = buildLeftoverPartsByRowKey(
                  leftoverFiles(pLines, pFileKind, rewrite, rewrite.name, true).files,
                  rewrite.files,
                )
              } else if (rewrite.stampedIds === false) {
                rewrite.leftoverPartsByRowKey = buildLeftoverPartsByRowKey(
                  leftoverFiles(pLines, pFileKind, rewrite, rewrite.name, false).files,
                  rewrite.files,
                )
              } else {
                const stampedParts = leftoverFiles(pLines, pFileKind, rewrite, rewrite.name, true).files
                const unstampedParts = leftoverFiles(pLines, pFileKind, rewrite, rewrite.name, false).files
                if (sameLeftoverPartitioning(stampedParts, unstampedParts)) {
                  rewrite.leftoverPartsByRowKey = buildLeftoverPartsByRowKey(stampedParts, rewrite.files)
                }
              }
            }
            return true
          } catch {
            return false
          }
        }
        const matchedRepByName = new Set<string>()
        // Pass A: Classify every synthesized replacement (`replaces !== name`)
        // as live, delivered, or missing BEFORE dropping any missing part so
        // regenerating or backup-recovering `origName` can subtract all rows
        // already covered by surviving or delivered sibling replacement parts.
        const liveSiblingsByOrig = new Map<string, StagedFile[]>()
        const deliveredSiblingsByOrig = new Map<string, StagedFile[]>()
        const missingReps: { dRef: StagedFile; origName: string; repIsEmpty: boolean; swappedRepParent: string | null | undefined }[] = []
        for (const dRef of [...(rewrite.deliverableRefs ?? [])]) {
          if (
            dRef.replaces === undefined ||
            dRef.replaces === '' ||
            dRef.replaces === dRef.name ||
            dRef.size <= 0 ||
            dRef.fnv1a === ''
          ) {
            continue
          }
          const origName = dRef.replaces
          const liveRepSize = listedBeforeRecord.get(dRef.name) ?? 0
          let repIsEmpty = liveRepSize <= 0
          let swappedRepParent: string | null | undefined
          if (!repIsEmpty) {
            if (liveRepSize === dRef.size && liveRepSize <= HOST_FILE_BYTES) {
              try {
                const repRaw = await this.io.readFile(joinPath(rewrite.dir, dRef.name))
                if (repRaw === '') {
                  repIsEmpty = true
                } else if (utf8Length(repRaw) === dRef.size && fnv1a(repRaw) === dRef.fnv1a) {
                  matchedRepByName.add(dRef.name)
                  const list = liveSiblingsByOrig.get(origName)
                  if (list) list.push(dRef)
                  else liveSiblingsByOrig.set(origName, [dRef])
                  continue
                } else {
                  const repParsed = parseFile(repRaw)
                  swappedRepParent = repParsed.complete ? (repParsed.parent === null ? null : baseOf(repParsed.parent)) : undefined
                }
              } catch (err) {
                if (isNotFoundError(err)) {
                  repIsEmpty = true
                } else {
                  rewrite.waits = true
                  return false
                }
              }
            } else if (liveRepSize <= HOST_FILE_BYTES) {
              try {
                const repRaw = await this.io.readFile(joinPath(rewrite.dir, dRef.name))
                if (repRaw === '') {
                  repIsEmpty = true
                } else {
                  const repParsed = parseFile(repRaw)
                  swappedRepParent = repParsed.complete ? (repParsed.parent === null ? null : baseOf(repParsed.parent)) : undefined
                }
              } catch (err) {
                if (isNotFoundError(err)) {
                  repIsEmpty = true
                } else {
                  rewrite.waits = true
                  return false
                }
              }
            } else if (dRef.size > HOST_FILE_BYTES) {
              continue
            }
          }
          let repDelivered = false
          try {
            const repDone = await this.doneMarksAll(
              { ...sourceFor(rewrite.dir, dRef.name, dRef.size, c), live: false },
              companionsBeforeRecord.get(dRef.name) ?? [],
            )
            if (repDone.torn) {
              rewrite.waits = true
              return false
            }
            repDelivered = repDone.records.some(
              rec =>
                !isEmptiedSentinel(rec) &&
                typeof rec.size === 'number' &&
                rec.size > 0 &&
                typeof rec.sourceFnv1a === 'string' &&
                rec.sourceFnv1a === dRef.fnv1a &&
                (rec.legacyResumed !== true || rec.legacyPartsVerified === true),
            )
          } catch {
            rewrite.waits = true
            return false
          }
          if (repDelivered) {
            const list = deliveredSiblingsByOrig.get(origName)
            if (list) list.push(dRef)
            else deliveredSiblingsByOrig.set(origName, [dRef])
            continue
          }
          missingReps.push({ dRef, origName, repIsEmpty, swappedRepParent })
        }
        // Pass B: Populate sibling-covered row keys & unreadable lines for any
        // original child that needs partial regeneration or backup recovery
        // (including children already queued in `pendingReconcile` or adopted
        // for backup recovery in a prior pass).
        const origsNeedingSiblingFilter = new Set<string>([
          ...missingReps.map(m => m.origName),
          ...getPendingRefs().map(p => p.name),
          ...getAdoptedNames().filter(n => !getReconciledRefs().some(r => r.name === n)),
        ])
        for (const origName of origsNeedingSiblingFilter) {
          const liveSibs = liveSiblingsByOrig.get(origName) ?? []
          const delivSibs = deliveredSiblingsByOrig.get(origName) ?? []
          if (liveSibs.length === 0 && delivSibs.length === 0) continue
          const coveredKeys = new Set<string>()
          const deliveredKeys = new Set<string>()
          const enrichedLiveSibs: StagedFile[] = []
          const coveredUnreadable: string[] = []
          for (const sRef of liveSibs) {
            if (sRef.rowKeys !== undefined && sRef.rowKeys.length > 0 && sRef.unreadableLines !== undefined) {
              for (const k of sRef.rowKeys) coveredKeys.add(k)
              for (const u of sRef.unreadableLines) coveredUnreadable.push(u)
              enrichedLiveSibs.push(sRef)
              continue
            }
            try {
              const sRaw = await this.io.readFile(joinPath(rewrite.dir, sRef.name))
              if (sRaw === '' || utf8Length(sRaw) !== sRef.size || fnv1a(sRaw) !== sRef.fnv1a) {
                rewrite.waits = true
                return false
              }
              const sParsed = parseFile(sRaw)
              if (!sParsed.complete) {
                rewrite.waits = true
                return false
              }
              const extractedKeys: string[] = []
              for (const line of sParsed.lines) {
                const id = childRowIdentity(line)
                if (id !== null) {
                  coveredKeys.add(id)
                  extractedKeys.push(id)
                }
              }
              for (const u of sParsed.unreadable) coveredUnreadable.push(u)
              const nextRowKeys =
                sRef.rowKeys !== undefined && sRef.rowKeys.length > 0
                  ? sRef.rowKeys
                  : extractedKeys.length > 0
                    ? [...new Set(extractedKeys)]
                    : undefined
              const nextUnreadable =
                sRef.unreadableLines !== undefined && sRef.unreadableLines.length > 0
                  ? sRef.unreadableLines
                  : sParsed.unreadable.length > 0
                    ? [...sParsed.unreadable]
                    : undefined
              const enrichedRef: StagedFile =
                nextRowKeys !== sRef.rowKeys || nextUnreadable !== sRef.unreadableLines
                  ? {
                      ...sRef,
                      ...(nextRowKeys !== undefined ? { rowKeys: nextRowKeys } : {}),
                      ...(nextUnreadable !== undefined ? { unreadableLines: nextUnreadable } : {}),
                    }
                  : sRef
              if (enrichedRef !== sRef) {
                upsertDeliverableRef(enrichedRef)
                recorded = false
              }
              enrichedLiveSibs.push(enrichedRef)
            } catch {
              rewrite.waits = true
              return false
            }
          }
          const delivMissingMeta = delivSibs.some(
            sRef => sRef.rowKeys === undefined || sRef.rowKeys.length === 0 || sRef.unreadableLines === undefined,
          )
          let reconstructedDelivMeta: Map<string, { rowKeys: string[]; unreadableLines: string[] }> | undefined
          if (delivMissingMeta) {
            await ensureAccountedRowKeysFromParent()
            const parsedSources: ParsedFile[] = []
            const origRef = origChildRefByName.get(origName)
            const origLiveSize = listedBeforeRecord.get(origName) ?? 0
            if (
              origRef !== undefined &&
              origRef.size > 0 &&
              origLiveSize === origRef.size &&
              origLiveSize <= HOST_FILE_BYTES
            ) {
              try {
                const origRaw = await this.io.readFile(joinPath(rewrite.dir, origName))
                if (origRaw !== '' && utf8Length(origRaw) === origRef.size && (origRef.fnv1a === '' || fnv1a(origRaw) === origRef.fnv1a)) {
                  const origParsed = parseFile(origRaw)
                  if (origParsed.complete) parsedSources.push(origParsed)
                }
              } catch {
                // Best-effort reconstruction from live original child.
              }
            }
            if (parsedSources.length === 0) {
              const matchingBks = (rewrite.backupFiles ?? []).filter(
                b => b.replaces === origName && b.size > 0 && b.fnv1a !== '' && b.size <= HOST_FILE_BYTES,
              )
              if (matchingBks.length > 0) {
                const bkParts: ParsedFile[] = []
                let allOk = true
                for (const b of matchingBks) {
                  try {
                    const bRaw = await this.io.readFile(joinPath(rewrite.dir, b.name))
                    if (bRaw === '' || utf8Length(bRaw) !== b.size || fnv1a(bRaw) !== b.fnv1a) {
                      allOk = false
                      break
                    }
                    const bParsed = parseFile(bRaw)
                    if (!bParsed.complete) {
                      allOk = false
                      break
                    }
                    bkParts.push(bParsed)
                  } catch {
                    allOk = false
                    break
                  }
                }
                if (allOk && bkParts.length > 0) parsedSources.push(...bkParts)
              }
            }
            if (parsedSources.length > 0) {
              reconstructedDelivMeta = reconstructSiblingPartMeta(
                parsedSources,
                origName,
                rewrite.name,
                rewrite.accountedRowKeys ?? new Set<string>(),
              )
            }
          }
          for (const sRef of delivSibs) {
            const hasSavedKeys = sRef.rowKeys !== undefined && sRef.rowKeys.length > 0
            const hasSavedUnreadable = sRef.unreadableLines !== undefined
            const meta =
              !hasSavedKeys || !hasSavedUnreadable ? reconstructedDelivMeta?.get(`${sRef.size}\0${sRef.fnv1a}`) : undefined
            const rowKeys = hasSavedKeys ? sRef.rowKeys! : (meta?.rowKeys ?? [])
            const unreadableLines = hasSavedUnreadable ? sRef.unreadableLines! : (meta?.unreadableLines ?? [])
            for (const k of rowKeys) {
              coveredKeys.add(k)
              deliveredKeys.add(k)
            }
            for (const u of unreadableLines) coveredUnreadable.push(u)
            if (
              meta !== undefined &&
              ((!hasSavedKeys && meta.rowKeys.length > 0) || (!hasSavedUnreadable && meta.unreadableLines.length > 0))
            ) {
              upsertDeliverableRef({
                ...sRef,
                ...(rowKeys.length > 0 ? { rowKeys } : {}),
                ...(unreadableLines.length > 0 ? { unreadableLines } : {}),
              })
              recorded = false
            }
          }
          if (coveredKeys.size > 0) siblingCoveredKeysByOrig.set(origName, coveredKeys)
          if (deliveredKeys.size > 0) deliveredSiblingKeysByOrig.set(origName, deliveredKeys)
          if (enrichedLiveSibs.length > 0) liveSiblingRefsByOrig.set(origName, enrichedLiveSibs)
          if (coveredUnreadable.length > 0) siblingCoveredUnreadableByOrig.set(origName, coveredUnreadable)
        }
        for (const { dRef, origName, repIsEmpty, swappedRepParent } of missingReps) {
          const haveAccountedKeys = await ensureAccountedRowKeysFromParent()
          if (!haveAccountedKeys && rewrite.size >= 0 && rewrite.size <= HOST_FILE_BYTES) {
            rewrite.waits = true
            return false
          }
          const keepSwappedRepAdopted = !repIsEmpty && (swappedRepParent === rewrite.name || swappedRepParent === undefined)
          const nextAdopted = keepSwappedRepAdopted
            ? [...(rewrite.adoptedFiles ?? [])]
            : (rewrite.adoptedFiles ?? []).filter(n => n !== dRef.name)
          if (!keepSwappedRepAdopted) candidateNames.delete(dRef.name)
          const nextDeliverables = (rewrite.deliverableRefs ?? []).filter(d => d.name !== dRef.name)
          deliverableByName.delete(dRef.name)
          const origRef = origChildRefByName.get(origName)
          const origLiveSize = listedBeforeRecord.get(origName) ?? 0
          let origLiveMatches = false
          if (
            origRef !== undefined &&
            origRef.size > 0 &&
            origRef.fnv1a !== '' &&
            origLiveSize === origRef.size &&
            origLiveSize <= HOST_FILE_BYTES
          ) {
            try {
              const origRaw = await this.io.readFile(joinPath(rewrite.dir, origName))
              origLiveMatches = origRaw !== '' && utf8Length(origRaw) === origRef.size && fnv1a(origRaw) === origRef.fnv1a
            } catch {
              rewrite.waits = true
              return false
            }
          }
          const nextReconciled = (rewrite.reconciledFiles ?? []).filter(r => r.name !== origName)
          rewrite.reconciledFiles = nextReconciled.length > 0 ? nextReconciled : undefined
          if (origLiveMatches && origRef !== undefined && haveAccountedKeys) {
            const pendingNow = [...(rewrite.pendingReconcile ?? [])]
            if (!pendingNow.some(p => p.name === origName)) {
              pendingNow.push({ name: origRef.name, size: origRef.size, fnv1a: origRef.fnv1a })
            }
            rewrite.pendingReconcile = pendingNow
            rewrite.adoptedFiles = nextAdopted.length > 0 ? nextAdopted : undefined
            rewrite.deliverableRefs = nextDeliverables.length > 0 ? nextDeliverables : undefined
            if (rewrite.backupFiles !== undefined) {
              rewrite.backupFiles = rewrite.backupFiles.map(b =>
                b.replaces === dRef.name && b.replacesOrig === undefined ? { ...b, replacesOrig: origName } : b,
              )
            }
          } else {
            if (!nextAdopted.includes(origName)) nextAdopted.push(origName)
            rewrite.adoptedFiles = nextAdopted.length > 0 ? nextAdopted : undefined
            if (origLiveMatches && origRef !== undefined && !nextDeliverables.some(d => d.name === origName)) {
              nextDeliverables.push({ name: origName, size: origRef.size, fnv1a: origRef.fnv1a, replaces: origName })
            }
            rewrite.deliverableRefs = nextDeliverables.length > 0 ? nextDeliverables : undefined
            if (
              (haveAccountedKeys && rewrite.accountedRowKeys !== undefined && rewrite.accountedRowKeys.size > 0) ||
              (deliveredSiblingKeysByOrig.get(origName)?.size ?? 0) > 0
            ) {
              rewrite.emitRetiredAccountedKeys = true
            }
          }
          candidateNames.add(origName)
          rewrite.waits = true
          recorded = false
        }
        const origBackupsByReplaces = new Map<string, BackupFile[]>()
        for (const b of rewrite.backupFiles ?? []) {
          const list = origBackupsByReplaces.get(b.replaces)
          if (list) list.push(b)
          else origBackupsByReplaces.set(b.replaces, [b])
        }
        const isOwnHeldLease = (lease: { by?: string; holder?: string; until?: number } | undefined): boolean =>
          Boolean(
            lease &&
              typeof lease.until === 'number' &&
              lease.until > this.io.now() &&
              lease.by === curMeForRelied &&
              typeof lease.holder === 'string' &&
              lease.holder === this.mark,
          )
        const isForeignLease = (lease: { by?: string; holder?: string; until?: number } | undefined): boolean =>
          Boolean(
            lease &&
              typeof lease.until === 'number' &&
              lease.until > this.io.now() &&
              (lease.by !== curMeForRelied || typeof lease.holder !== 'string' || lease.holder === '' || lease.holder !== this.mark),
          )
        const hasCleanReplaySlots = async (
          targetName: string,
          checkAnyDoneMarks: boolean,
          companionsMap: ReadonlyMap<string, { name: string; kind?: string; size: number }[]> = companionsBeforeRecord,
        ): Promise<boolean> => {
          const anySource = { ...sourceFor(rewrite.dir, targetName, -1, c), live: false }
          const targetCompanions = companionsMap.get(targetName) ?? []
          if (checkAnyDoneMarks && targetCompanions.length > 0) {
            const doneAny = await this.doneMarksAll(anySource, targetCompanions)
            if (doneAny.torn || doneAny.records.length > 0) return false
          }
          // Strictly require undefined/null on v1 store (NOT isClearedSlot):
          // 0.1.3 treats `{ cleared: true, size: -1 }` as matching `size: -1` and drops.
          const rawV1 = await this.io.storeGet(anySource.recordKey)
          if (rawV1 !== undefined && rawV1 !== null) return false
          const rawV2 = await this.io.storeGet(anySource.v2RecordKey)
          if (!isClearedSlot(rawV2)) return false
          for (const rf of [...anySource.recordFiles, ...anySource.v2RecordFiles]) {
            if (this.io.exists !== undefined && !(await this.io.exists(rf))) continue
            try {
              const rfText = await this.io.readFile(rf)
              if (rfText !== '') return false
            } catch (err) {
              if (!isNotFoundError(err)) return false
            }
          }
          return true
        }
        const releaseLeasesNow = async (names: readonly string[]): Promise<void> => {
          for (const bName of names) {
            try {
              const cur = (await this.io.storeGet(`lease:${destDirForRelied}/${bName}`)) as { by?: string; holder?: string } | undefined
              if (cur?.by === curMeForRelied && cur?.holder === this.mark) {
                await this.io.storeDelete(`lease:${destDirForRelied}/${bName}`)
              }
            } catch {
              // Best-effort release on failed verification.
            }
          }
        }
        // Verifies a batch of predecessor backup sets under temporary backup
        // leases using ONE shared post-lease `listDir(rewrite.dir)` call so
        // resuming many synthesized replacements stays O(directory size).
        const verifyBackupsUnderLeaseBatch = async (
          requests: readonly {
            origName: string
            origRef?: ReconciledFile
            allowOrigLive: boolean
            backups: BackupFile[]
          }[],
        ): Promise<Map<string, BackupFile[]>> => {
          const verified = new Map<string, BackupFile[]>()
          if (requests.length === 0) return verified
          const leasedRequests: {
            req: (typeof requests)[number]
            newlyLeased: string[]
          }[] = []
          for (const req of requests) {
            if (req.backups.length === 0) continue
            const newlyLeased: string[] = []
            let leasesOk = true
            for (const b of req.backups) {
              if (b.size <= 0 || b.fnv1a === '' || b.size > HOST_FILE_BYTES) {
                leasesOk = false
                break
              }
              try {
                const bLeaseKey = `lease:${destDirForRelied}/${b.name}`
                const bLease = (await this.io.storeGet(bLeaseKey)) as { by?: string; holder?: string; until?: number } | undefined
                if (isForeignLease(bLease)) {
                  leasesOk = false
                  break
                }
                if (!isOwnHeldLease(bLease)) {
                  await this.io.storeSet(bLeaseKey, { by: curMeForRelied, holder: this.mark, until: this.io.now() + LEASE_MS })
                  newlyLeased.push(b.name)
                }
              } catch {
                leasesOk = false
                break
              }
            }
            if (!leasesOk) {
              await releaseLeasesNow(newlyLeased)
              continue
            }
            leasedRequests.push({ req, newlyLeased })
          }
          if (leasedRequests.length === 0) return verified
          let freshEntries: readonly { name: string; kind?: string; size: number }[]
          try {
            freshEntries = await this.io.listDir(rewrite.dir)
          } catch {
            for (const item of leasedRequests) await releaseLeasesNow(item.newlyLeased)
            return verified
          }
          const freshCompanions = groupCompanions(freshEntries)
          const freshLiveSizes = new Map<string, number>()
          for (const e of freshEntries) {
            if (e.kind === undefined || e.kind === 'file') freshLiveSizes.set(e.name, e.size)
          }
          for (const { req, newlyLeased } of leasedRequests) {
            let ok = true
            try {
              for (const b of req.backups) {
                if ((freshLiveSizes.get(b.name) ?? 0) !== b.size) {
                  ok = false
                  break
                }
                const bDone = await this.doneMarksAll(
                  sourceFor(rewrite.dir, b.name, b.size, c),
                  freshCompanions.get(b.name) ?? [],
                )
                if (bDone.torn || bDone.records.length > 0 || !(await hasCleanReplaySlots(b.name, false, freshCompanions))) {
                  ok = false
                  break
                }
                const bPath = joinPath(rewrite.dir, b.name)
                const bRaw = await this.io.readFile(bPath)
                if (bRaw === '' || utf8Length(bRaw) !== b.size || fnv1a(bRaw) !== b.fnv1a) {
                  ok = false
                  break
                }
                const bParsed = parseFile(bRaw)
                if (!bParsed.complete) {
                  ok = false
                  break
                }
                if (bParsed.parent !== null) {
                  if (baseOf(bParsed.parent) !== req.origName) {
                    ok = false
                    break
                  }
                  // A parent-linked backup is vulnerable to 0.1.3 `parentFate`
                  // (`size: -1`) whenever `origName` carries any done mark,
                  // v1/v2 store slot, or companion record file, or (when
                  // `origName` was not guarded in this pass) is live on disk.
                  if (!(await hasCleanReplaySlots(req.origName, true, freshCompanions))) {
                    ok = false
                    break
                  }
                  const origLiveSize = freshLiveSizes.get(req.origName) ?? 0
                  if (!req.allowOrigLive) {
                    if (origLiveSize > 0) {
                      ok = false
                      break
                    }
                  } else {
                    if (req.origRef === undefined || origLiveSize !== req.origRef.size) {
                      ok = false
                      break
                    }
                    const origLease = (await this.io.storeGet(`lease:${destDirForRelied}/${req.origName}`)) as
                      | { by?: string; holder?: string; until?: number }
                      | undefined
                    if (isForeignLease(origLease)) {
                      ok = false
                      break
                    }
                    const origRawNow = await this.io.readFile(joinPath(rewrite.dir, req.origName))
                    if (origRawNow === '' || utf8Length(origRawNow) !== req.origRef.size || fnv1a(origRawNow) !== req.origRef.fnv1a) {
                      ok = false
                      break
                    }
                  }
                }
                // Post-check confirmation under the backup lease: catch any
                // truncation or swap that happened while inspecting marks/slots.
                const bLeaseConfirm = (await this.io.storeGet(`lease:${destDirForRelied}/${b.name}`)) as
                  | { by?: string; holder?: string; until?: number }
                  | undefined
                if (!isOwnHeldLease(bLeaseConfirm)) {
                  ok = false
                  break
                }
                const bRawConfirm = await this.io.readFile(bPath)
                if (bRawConfirm === '' || utf8Length(bRawConfirm) !== b.size || fnv1a(bRawConfirm) !== b.fnv1a) {
                  ok = false
                  break
                }
              }
            } catch {
              ok = false
            }
            if (ok) {
              acquiredReliedBackupLeases.push(...newlyLeased)
              verified.set(req.origName, req.backups)
            } else {
              await releaseLeasesNow(newlyLeased)
            }
          }
          return verified
        }
        const checkLiveOrigCandidate = async (origName: string): Promise<ReconciledFile | null> => {
          const origRef = origChildRefByName.get(origName)
          if (
            origRef === undefined ||
            origRef.size <= 0 ||
            origRef.fnv1a === '' ||
            origRef.size > HOST_FILE_BYTES ||
            (listedBeforeRecord.get(origName) ?? 0) !== origRef.size
          ) {
            return null
          }
          try {
            const origPath = joinPath(rewrite.dir, origName)
            if (rewrite.tempMarks?.has(origPath)) return null
            const origRaw = await this.io.readFile(origPath)
            if (origRaw === '' || utf8Length(origRaw) !== origRef.size || fnv1a(origRaw) !== origRef.fnv1a) return null
            const origParsed = parseFile(origRaw)
            if (!origParsed.complete || origParsed.parent === null || baseOf(origParsed.parent) !== rewrite.name) return null
            const origSource = sourceFor(rewrite.dir, origName, origRef.size, c)
            const origCompanions = companionsBeforeRecord.get(origName) ?? []
            const origDone = await this.doneMarksAll(origSource, origCompanions)
            const origAlreadyRetired =
              !origDone.torn &&
              origDone.records.length > 0 &&
              (!origDone.records.some(r => typeof r.sourceFnv1a === 'string' && r.sourceFnv1a !== '') ||
                Writer.matchesDoneMarks(origDone.records, origRef.fnv1a))
            const origMarks = await this.marksDetailed(origSource, origCompanions)
            const origSkippedByMarks =
              (origMarks.stagedFor === rewrite.name && origMarks.childGuard !== true) ||
              (origMarks.backup === true && origMarks.replaces === rewrite.name)
            if (!origDone.torn && !origAlreadyRetired && !origSkippedByMarks) return origRef
          } catch {
            // Fail closed: fall through to backup verification or guard the replacement.
          }
          return null
        }
        const addToGuardTargetsIfEligible = async (childName: string, childPath: string, childSize: number): Promise<boolean> => {
          let hasParentHeader = false
          if (childSize <= HOST_FILE_BYTES) {
            const info = await this.readParentInfo(rewrite.dir, childName, childSize, parentIndex)
            if (info.state === 'error' || info.state === 'empty') {
              this.recordError(`could not inspect parent header for child ${childName} of ${path}; retrying later`)
              return false
            }
            if (info.state === 'ok' && info.complete && info.parent !== null && info.parent !== rewrite.name) return true
            if (info.state === 'ok' && info.complete && info.parent === rewrite.name) hasParentHeader = true
          }
          try {
            const childSource = sourceFor(rewrite.dir, childName, childSize, c)
            const childCompanions = companionsBeforeRecord.get(childName) ?? []
            const childDone = await this.doneMarksAll(childSource, childCompanions)
            if (!childDone.torn && childDone.records.length > 0) {
              const hasExplicitDigest = childDone.records.some(r => typeof r.sourceFnv1a === 'string' && r.sourceFnv1a !== '')
              if (!hasExplicitDigest) return true
              const curRaw = await this.io.readFile(childPath)
              if (curRaw === '' || Writer.matchesDoneMarks(childDone.records, fnv1a(curRaw))) return true
            }
            // Standalone replacements created in an earlier session already carry
            // a non-`childGuard` `stagedFor` sending mark for this parent, and
            // backups replacing this file belong to this file's parent: never
            // stamp `childGuard: true` onto either on resume.
            const existingMarks = await this.marksDetailed(childSource, childCompanions)
            if (
              (existingMarks.stagedFor === rewrite.name && existingMarks.childGuard !== true) ||
              (existingMarks.backup === true && existingMarks.replaces === rewrite.name)
            ) {
              return true
            }
          } catch {
            this.recordError(`could not inspect replay record for child ${childName} of ${path}; retrying later`)
            return false
          }
          guardTargets.set(childPath, childSize)
          if (hasParentHeader) expectedParentChildren.add(childName)
          return true
        }
        const repCandidates: { childName: string; childPath: string; childSize: number; dRef: StagedFile }[] = []
        for (const childName of candidateNames) {
          const childSize = listedBeforeRecord.get(childName) ?? 0
          if (childSize <= 0 || childName === rewrite.name) continue
          const childPath = joinPath(rewrite.dir, childName)
          if (rewrite.tempMarks?.has(childPath)) continue
          const dRef = deliverableByName.get(childName)
          if (
            dRef?.replaces !== undefined &&
            dRef.replaces !== '' &&
            dRef.replaces !== childName &&
            dRef.size > 0 &&
            dRef.fnv1a !== '' &&
            childSize === dRef.size &&
            childSize <= HOST_FILE_BYTES
          ) {
            // Only consider skipping guarding/backing up `childName` if its live
            // bytes actually match `dRef` (exact size + digest).
            let repMatchesDRef = matchedRepByName.has(childName)
            if (!repMatchesDRef) {
              try {
                const repRaw = await this.io.readFile(childPath)
                repMatchesDRef = repRaw !== '' && utf8Length(repRaw) === dRef.size && fnv1a(repRaw) === dRef.fnv1a
              } catch {
                repMatchesDRef = false
              }
            }
            if (repMatchesDRef) {
              repCandidates.push({ childName, childPath, childSize, dRef })
              continue
            }
          }
          if (!(await addToGuardTargetsIfEligible(childName, childPath, childSize))) return false
        }
        if (repCandidates.length > 0) {
          const uniqueOrigNames = [...new Set(repCandidates.map(item => item.dRef.replaces!))]
          const liveOrigByName = new Map<string, ReconciledFile>()
          const preBackupRequests: { origName: string; origRef?: ReconciledFile; allowOrigLive: boolean; backups: BackupFile[] }[] = []
          for (const origName of uniqueOrigNames) {
            const liveOrig = await checkLiveOrigCandidate(origName)
            if (liveOrig !== null) {
              liveOrigByName.set(origName, liveOrig)
            } else {
              const origRef = origChildRefByName.get(origName)
              const origBackups = (origBackupsByReplaces.get(origName) ?? []).filter(
                b =>
                  origRef === undefined ||
                  origRef.size <= 0 ||
                  (b.replacesSize === origRef.size &&
                    (b.replacesFnv1a === undefined || b.replacesFnv1a === '' || origRef.fnv1a === '' || b.replacesFnv1a === origRef.fnv1a)),
              )
              if (origBackups.length > 0) {
                preBackupRequests.push({ origName, origRef, allowOrigLive: false, backups: origBackups })
              }
            }
          }
          const verifiedPreBackups = await verifyBackupsUnderLeaseBatch(preBackupRequests)
          for (const item of repCandidates) {
            const origName = item.dRef.replaces!
            const liveOrig = liveOrigByName.get(origName)
            if (liveOrig !== undefined && guardTargets.has(joinPath(rewrite.dir, liveOrig.name))) {
              skippedByOrig.push({ ...item, origRef: liveOrig })
              continue
            }
            const verifiedBks = verifiedPreBackups.get(origName)
            if (verifiedBks !== undefined) {
              skippedByBackups.push({ childName: item.childName, childPath: item.childPath, dRef: item.dRef, backups: verifiedBks })
              continue
            }
            if (!(await addToGuardTargetsIfEligible(item.childName, item.childPath, item.childSize))) return false
          }
        }
        const runGuardAndStage = async (
          targetsMap: Map<string, number>,
          expectedParentsSet: Set<string>,
          baseEntries?: readonly { name: string; kind?: string; size: number }[],
        ): Promise<boolean> => {
          const attemptToken = rewrite.guardAttempt ?? `${this.mark}-${++this.seq}-${randomHex(3)}`
          const placedResult = await this.placeChildGuards(
            rewrite.dir,
            rewrite.name,
            rewrite.size,
            targetsMap,
            attemptToken,
            rewrite.childGuardMarks,
            baseEntries,
          )
          if (placedResult === null) {
            this.recordError(`could not guard live children of ${path} before persisting v2 outcome; retrying later`)
            return false
          }
          const backupResult = await this.stageChildBackups(
            rewrite.dir,
            rewrite.name,
            rewrite.size,
            c,
            targetsMap,
            attemptToken,
            rewrite.backupFiles,
            baseEntries,
            expectedParentsSet,
          )
          if (!backupResult.ok) {
            const guardMark = `${this.mark}g`
            for (const guardedPath of placedResult.newlyPlaced) {
              try {
                await this.io.writeFile(doneFileOf(rewrite.dir, baseOf(guardedPath), guardMark), placedResult.prevMarks.get(guardedPath) ?? '')
              } catch {
                // Best-effort rollback of newly placed child guards.
              }
            }
            if (backupResult.leasedChild !== undefined) {
              const childLeasePath = joinPath(rewrite.dir, backupResult.leasedChild)
              const childLeaseMsg = diagnostic(`another session's lease holds ${backupResult.leasedChild} (ten minutes at most); it waits for the next replay`)
              const parentLeaseMsg = diagnostic(`another session's lease holds child ${backupResult.leasedChild} of ${rewrite.name} (ten minutes at most); it waits for the next replay`)
              const childEntry: HeldEntry = { reason: childLeaseMsg, mayBeActive: true, activeCertain: true }
              const parentEntry: HeldEntry = { reason: parentLeaseMsg, mayBeActive: true, activeCertain: true }
              this.setHeldPath(childLeasePath, childEntry)
              this.currentScanHeld.set(childLeasePath, childEntry)
              this.setHeldPath(path, parentEntry)
              this.currentScanHeld.set(path, parentEntry)
              this.inProgressHeld = {
                files: Math.max(this.currentScanHeld.size, this.heldCountIn(rewrite.dir)),
                reason: parentLeaseMsg,
                trigger: this.inProgressHeld.trigger,
                mayBeActive: true,
              }
              rewrite.waits = true
              rewrite.deferredByLease = true
            } else if (backupResult.mutatedChild !== undefined) {
              const parentMutMsg = diagnostic(`child ${backupResult.mutatedChild} of ${rewrite.name} changed while staging backups; it waits for the next replay`)
              const parentEntry: HeldEntry = { reason: parentMutMsg, mayBeActive: false }
              this.setHeldPath(path, parentEntry)
              this.currentScanHeld.set(path, parentEntry)
              this.inProgressHeld = {
                files: Math.max(this.currentScanHeld.size, this.heldCountIn(rewrite.dir)),
                reason: parentMutMsg,
                trigger: this.inProgressHeld.trigger,
                mayBeActive: this.inProgressHeld.mayBeActive,
              }
              rewrite.waits = true
              rewrite.deferredByLease = true
            } else {
              this.recordError(`could not stage standalone backups for live children of ${path} before persisting v2 outcome; retrying later`)
            }
            return false
          }
          const prevAttempts = rewrite.guardAttempts ?? []
          const nextAttempts = normalizeAttempts(attemptToken, [...prevAttempts, ...placedResult.priorAttempts, ...backupResult.priorAttempts])
          if (nextAttempts.length !== prevAttempts.length || backupResult.newlyStaged.length > 0 || !sameBackups(backupResult.backups, rewrite.backupFiles ?? [])) {
            recorded = false
          }
          rewrite.guardAttempt = attemptToken
          rewrite.guardAttempts = nextAttempts
          rewrite.childGuardMarks = placedResult.placed
          rewrite.backupFiles = backupResult.backups.length > 0 ? backupResult.backups : undefined
          return true
        }
        if (guardTargets.size > 0) {
          if (!(await runGuardAndStage(guardTargets, expectedParentChildren, entriesBeforeRecord))) return false
        }
        // Final pre-record verification under active backup leases: verify
        // EVERY skipped synthesized replacement's predecessor backup parts
        // under temporary backup leases (checking replay slots, done marks,
        // and live bytes in one batched listing) AND re-read each replacement
        // (never treating `''` as verified). Any non-empty replacement whose
        // predecessor backup failed verification or whose bytes swapped is
        // guarded and backed up directly in this same pass before `record()`;
        // an empty replacement or unreadable file aborts safely after syncing
        // any monotonic protective metadata to `v2`.
        const abortAfterGuardStaging = async (): Promise<false> => {
          rewrite.waits = true
          if (!recorded) {
            try {
              await record()
              recorded = true
            } catch {
              // Best-effort sync of newly placed guard/backup metadata before aborting.
            }
          }
          return false
        }
        const postOrigVerified = new Set<string>()
        if (skippedByOrig.length > 0) {
          const postOrigMap = new Map<string, ReconciledFile>()
          for (const item of skippedByOrig) {
            if (!postOrigMap.has(item.origRef.name)) postOrigMap.set(item.origRef.name, item.origRef)
          }
          const postBackupsByReplaces = new Map<string, BackupFile[]>()
          for (const b of rewrite.backupFiles ?? []) {
            const list = postBackupsByReplaces.get(b.replaces)
            if (list) list.push(b)
            else postBackupsByReplaces.set(b.replaces, [b])
          }
          const postOrigRequests: { origName: string; origRef?: ReconciledFile; allowOrigLive: boolean; backups: BackupFile[] }[] = []
          for (const [origName, origRef] of postOrigMap) {
            const matchingBackups = (postBackupsByReplaces.get(origRef.name) ?? []).filter(
              b =>
                b.replacesSize === origRef.size &&
                (b.replacesFnv1a === undefined || b.replacesFnv1a === '' || b.replacesFnv1a === origRef.fnv1a),
            )
            if (matchingBackups.length > 0) {
              postOrigRequests.push({ origName, origRef, allowOrigLive: true, backups: matchingBackups })
            }
          }
          const verifiedPost = await verifyBackupsUnderLeaseBatch(postOrigRequests)
          for (const name of verifiedPost.keys()) postOrigVerified.add(name)
        }
        const fallbackGuardTargets = new Map<string, number>()
        const fallbackExpectedParents = new Set<string>()
        let sawEmptyOrReadError = false
        let sawSwappedReplacement = false
        const checkFinalSkippedItem = async (
          item: { childName: string; childPath: string; dRef: StagedFile },
          predVerified: boolean,
        ): Promise<void> => {
          let repNow: string | null = null
          try {
            if (this.io.exists !== undefined && !(await this.io.exists(item.childPath))) {
              repNow = ''
            } else {
              repNow = await this.io.readFile(item.childPath)
            }
          } catch (err) {
            repNow = isNotFoundError(err) ? '' : null
          }
          if (repNow === null || repNow === '') {
            sawEmptyOrReadError = true
            return
          }
          const repSizeNow = utf8Length(repNow)
          const repMatchesNow = repSizeNow === item.dRef.size && fnv1a(repNow) === item.dRef.fnv1a
          if (predVerified && repMatchesNow) return
          if (!repMatchesNow) sawSwappedReplacement = true
          if (repSizeNow <= HOST_FILE_BYTES) {
            const repParsed = parseFile(repNow)
            if (repParsed.complete && repParsed.parent !== null && baseOf(repParsed.parent) !== rewrite.name) return
            if (repParsed.complete && repParsed.parent !== null && baseOf(repParsed.parent) === rewrite.name) {
              fallbackExpectedParents.add(item.childName)
            }
          }
          fallbackGuardTargets.set(item.childPath, repSizeNow)
        }
        for (const item of skippedByOrig) {
          await checkFinalSkippedItem(item, postOrigVerified.has(item.origRef.name))
        }
        for (const item of skippedByBackups) {
          let predOk = true
          try {
            for (const b of item.backups) {
              const curLease = (await this.io.storeGet(`lease:${destDirForRelied}/${b.name}`)) as
                | { by?: string; holder?: string; until?: number }
                | undefined
              if (!isOwnHeldLease(curLease)) {
                predOk = false
                break
              }
              const bNow = await this.io.readFile(joinPath(rewrite.dir, b.name))
              if (bNow === '' || utf8Length(bNow) !== b.size || fnv1a(bNow) !== b.fnv1a) {
                predOk = false
                break
              }
            }
          } catch {
            predOk = false
          }
          await checkFinalSkippedItem(item, predOk)
        }
        if (fallbackGuardTargets.size > 0) {
          if (!(await runGuardAndStage(fallbackGuardTargets, fallbackExpectedParents))) {
            return await abortAfterGuardStaging()
          }
        }
        if (sawEmptyOrReadError || sawSwappedReplacement) {
          return await abortAfterGuardStaging()
        }
      }
      if (!recorded) await record()
    } finally {
      for (const bName of acquiredReliedBackupLeases) {
        try {
          const cur = (await this.io.storeGet(`lease:${destDirForRelied}/${bName}`)) as { by?: string; holder?: string } | undefined
          if (cur?.by === curMeForRelied && cur?.holder === this.mark) {
            await this.io.storeDelete(`lease:${destDirForRelied}/${bName}`)
          }
        } catch {
          // Best-effort release of temporary backup-verification lease.
        }
      }
    }
    if (!finished) {
      if (!clearedActiveSlot) {
        await clearStaleActiveStore()
        await clearStaleActiveFiles()
        clearedActiveSlot = true
      }
      await ensureOppositeSlotCleared()
    }
    let stuckV1Journal: Partial<Journal> | 'torn' | undefined
    let hasRawStuckV1 = false
    let stuckV1Captured = false
    const sameJournalSnapshot = (a: Partial<Journal> | 'torn' | undefined, b: Partial<Journal> | 'torn' | undefined): boolean => {
      if (a === b) return true
      if (a === undefined || b === undefined || a === 'torn' || b === 'torn') return false
      return (
        a.size === b.size &&
        seqOf(a) === seqOf(b) &&
        a.fates === b.fates &&
        sameNames(Array.isArray(a.files) ? a.files : [], Array.isArray(b.files) ? b.files : [])
      )
    }
    const v1ProbeSource: Source = { ...rewrite, fnv1a: undefined, strictFnv1a: undefined }
    if (!finished && rewrite.useV2 && !clearedOppositeSlot) {
      const v1Now = await this.readJournalSlot(v1ProbeSource, rewrite.recordKey, rewrite.recordFiles, false, ignoreSupersededDone)
      stuckV1Journal = v1Now.found?.journal ?? (v1Now.torn ? 'torn' : undefined)
      const rawStuckV1 = (v1Now.found ?? v1Now.rawFound)?.journal
      hasRawStuckV1 = rawStuckV1 !== undefined || v1Now.torn
      stuckV1Captured = true
      if (rawStuckV1 !== undefined && rawStuckV1.retired !== true) {
        rewrite.seq = Math.max(rewrite.seq, seqOf(rawStuckV1))
        const nextSuperseded: SupersededV1 = {
          size: typeof rawStuckV1.size === 'number' ? rawStuckV1.size : rewrite.size,
          seq: seqOf(rawStuckV1),
          fates: typeof rawStuckV1.fates === 'string' ? rawStuckV1.fates : '',
          files: Array.isArray(rawStuckV1.files)
            ? rawStuckV1.files.filter((f): f is string => typeof f === 'string').map(baseOf)
            : [],
        }
        const prev = rewrite.supersedesV1
        const changed =
          prev === undefined ||
          prev.size !== nextSuperseded.size ||
          prev.seq !== nextSuperseded.seq ||
          prev.fates !== nextSuperseded.fates ||
          !sameNames(prev.files, nextSuperseded.files)
        if (changed) {
          rewrite.supersedesV1 = nextSuperseded
          await record()
        }
      }
    }
    const v1ShadowNeeded = (): boolean => rewrite.useV2 === true && !clearedOppositeSlot && stuckV1Captured && hasRawStuckV1
    const clearTempMarks = async (onlyNamed?: ReadonlySet<string>): Promise<void> => {
      if (rewrite.tempMarks === undefined || rewrite.tempMarks.size === 0) return
      for (const markedPath of [...rewrite.tempMarks]) {
        if (onlyNamed !== undefined && !onlyNamed.has(baseOf(markedPath))) continue
        try {
          await this.io.writeFile(doneFileOf(rewrite.dir, baseOf(markedPath), this.mark), '')
          this.uncertainSources.delete(markedPath)
          rewrite.tempMarks.delete(markedPath)
        } catch {
          // Best-effort clear of temporary standalone mark.
        }
      }
    }
    // Another writer may have written a file of it since, replayed the file
    // at the same time with an outcome of its own, or finished it: the record
    // says. That outcome goes on, at the next replay, and no more of this one.
    const stillOurs = async (): Promise<boolean> => {
      const latestSlots: { slotsRead: boolean; v1Stored?: Partial<Journal>; v2Stored?: Partial<Journal> } = { slotsRead: false }
      let found = Writer.recorded(
        await this.readJournal(rewrite, latestSlots, undefined, undefined, ignoreSupersededDone),
      )
      if (latestSlots.slotsRead) {
        cachedStore.set(rewrite.recordKey, normalizeSlot(latestSlots.v1Stored))
        cachedStore.set(rewrite.v2RecordKey, normalizeSlot(latestSlots.v2Stored))
      }
      // When moving to v2 while a pre-existing stale v1 record could neither be
      // deleted nor neutralized, do not let that unchanged stale v1 cause
      // `readJournal` to report `'conflict'` against our own v2 checkpoint and
      // block `markDone` (whose retired done mark strictly overrides v1 in both
      // 0.1.3 and 0.1.4).
      if (found === 'conflict' && rewrite.useV2 && !clearedOppositeSlot && stuckV1Captured) {
        const [v1Slot, v2Slot] = await Promise.all([
          this.readJournalSlot(v1ProbeSource, rewrite.recordKey, rewrite.recordFiles, false, ignoreSupersededDone),
          this.readJournalSlot(rewrite, rewrite.v2RecordKey, rewrite.v2RecordFiles, true, ignoreSupersededDone),
        ])
        const latestV1 = v1Slot.found?.journal ?? (v1Slot.torn ? 'torn' : undefined)
        if (
          sameJournalSnapshot(latestV1, stuckV1Journal) &&
          v2Slot.found !== undefined &&
          (Writer.catchUp(rewrite, v2Slot.found) ||
            (rewrite.force === true &&
              v2Slot.found.v2 === true &&
              Writer.matchesConflictV2Snapshot(v2Slot.found.journal, rewrite.supersededConflictV2)))
        ) {
          found = v2Slot.found
        }
      }
      const isSupersededMatch =
        found !== undefined &&
        found !== 'torn' &&
        found !== 'conflict' &&
        allowSupersede &&
        (Writer.matchesSupersededRecord(found.journal, rewrite.supersededUnaccounted) ||
          (rewrite.force === true &&
            found.v2 === true &&
            Writer.matchesConflictV2Snapshot(found.journal, rewrite.supersededConflictV2)))
      if (isSupersededMatch && found !== undefined && found !== 'torn' && found !== 'conflict') {
        rewrite.filed ||= found.filed
        rewrite.seq = Math.max(rewrite.seq, seqOf(found.journal))
      }
      if (
        found === 'torn' ||
        found === 'conflict' ||
        (found !== undefined && !isSupersededMatch && found.journal.size === rewrite.size && !Writer.catchUp(rewrite, found))
      ) {
        this.rewrites.delete(path)
        // Another outcome superseded or finished the file: release our standing
        // mark and, if retired, drop any store copy of this generation we recorded meanwhile.
        if (found !== 'torn' && found !== 'conflict' && found !== undefined) {
          for (const w of [...this.before, this]) w.activeSendingMarks.delete(path)
          await this.unmark(rewrite)
          if (found.journal.retired === true) {
            if (Array.isArray(found.journal.files)) {
              const stagedSet = new Set(getStagedNames())
              const reconciledSet = new Set(normalizeReconciled(found.journal.reconciled).map(r => r.name))
              const ownPendingSet = new Set(getPendingRefs().map(r => r.name))
              const ownReconciledSet = new Set(getReconciledRefs().map(r => r.name))
              const safeToRelease = new Set(
                found.journal.files
                  .filter((f): f is string => typeof f === 'string')
                  .map(baseOf)
                  .filter(n => !stagedSet.has(n) && !reconciledSet.has(n) && !ownPendingSet.has(n) && !ownReconciledSet.has(n)),
              )
              await clearTempMarks(safeToRelease)
              if (!v1ShadowNeeded() && rewrite.childGuardMarks !== undefined && rewrite.childGuardMarks.size > 0) {
                const keepBackupGuards = new Set<string>()
                for (const b of getBackupRefs()) {
                  if (b.replaces !== '') keepBackupGuards.add(baseOf(b.replaces))
                  if (b.replacesOrig !== undefined && b.replacesOrig !== '') keepBackupGuards.add(baseOf(b.replacesOrig))
                }
                try {
                  const entriesNow = await this.io.listDir(rewrite.dir)
                  const companionsNow = groupCompanions(entriesNow)
                  const liveSizesNow = new Map<string, number>()
                  const gMarkedNow = new Set<string>()
                  for (const entry of entriesNow) {
                    if (entry.kind !== undefined && entry.kind !== 'file') continue
                    if (entry.size <= 0) continue
                    if (kindOf(entry.name) !== null) {
                      liveSizesNow.set(entry.name, entry.size)
                    } else {
                      const of = recordOf(entry.name)
                      const by = of !== null ? doneMarkerOf(entry.name, of) : null
                      if (of !== null && by !== null && by.endsWith('g')) gMarkedNow.add(of)
                    }
                  }
                  for (const liveName of gMarkedNow) {
                    const liveSize = liveSizesNow.get(liveName) ?? 0
                    if (liveSize <= 0 || liveName === rewrite.name || liveSize > HOST_FILE_BYTES) continue
                    const m = await this.marksDetailed(sourceFor(rewrite.dir, liveName, liveSize, c), companionsNow.get(liveName) ?? [])
                    if (
                      m.backup === true &&
                      m.v1SkippedBackup !== true &&
                      m.stagedFor === rewrite.name &&
                      m.stagedForSize === rewrite.size &&
                      m.replaces !== undefined &&
                      m.replaces !== ''
                    ) {
                      keepBackupGuards.add(baseOf(m.replaces))
                    }
                  }
                } catch {
                  // Fail closed: keep all child guards if live backups cannot be inspected.
                  for (const guardedPath of rewrite.childGuardMarks.keys()) keepBackupGuards.add(baseOf(guardedPath))
                }
                await clearChildGuardMarks(safeToRelease, keepBackupGuards)
              }
            }
            this.deleteHeldPath(path)
            this.currentScanHeld.delete(path)
            for (const key of [rewrite.recordKey, rewrite.v2RecordKey]) {
              try {
                const stored = await readStoreSlot(key)
                if ((stored !== undefined || neutralizedKeys.has(key)) && (stored === undefined || !(await protectsLiveChild(stored)))) {
                  await this.io.storeDelete(key)
                  cachedStore.set(key, undefined)
                  neutralizedKeys.delete(key)
                }
              } catch {
                // Leave store key on error.
              }
            }
          }
        }
        return false
      }
      if (
        found !== undefined &&
        found.journal.retired === true &&
        !isSupersededMatch &&
        (!rewrite.preserveUnlistedChildren || found.journal.preserveUnlistedChildren === true)
      ) {
        finished = true
        finishedJournal = found.journal
      }
      return true
    }
    for (const file of rewrite.files) {
      if (file.text === null) continue
      if (!(await stillOurs())) return false
      if (file.text === null) continue
      // When a stale v1 record cannot be cleared, emit parent leftovers
      // standalone (`parent: null`) guarded by a temporary sending mark until
      // retirement or reconciled-child cleanup settles so a 0.1.3 reader
      // retiring the parent with stale v1 never truncates unique leftover rows.
      const standalone = v1ShadowNeeded()
      const outText = standalone ? stripParentSeal(file.text) : file.text
      const writtenSize = utf8Length(outText)
      const needsTempLeftoverMark = standalone && !file.uncertain
      if (file.uncertain) {
        await this.io.writeFile(
          doneFileOf(rewrite.dir, baseOf(file.path), this.mark),
          sealFile(
            `${JSON.stringify({ size: writtenSize, sending: true, uncertain: true, by: this.mark, ...(standalone ? { stagedFor: rewrite.name, stagedForSize: rewrite.size } : {}) })}\n`,
          ),
        )
        this.uncertainSources.set(file.path, writtenSize)
      } else if (needsTempLeftoverMark) {
        await this.io.writeFile(
          doneFileOf(rewrite.dir, baseOf(file.path), this.mark),
          sealFile(`${JSON.stringify({ size: writtenSize, sending: true, by: this.mark, stagedFor: rewrite.name, stagedForSize: rewrite.size })}\n`),
        )
        ;(rewrite.tempMarks ??= new Set()).add(file.path)
      }
      await this.io.writeFile(file.path, outText)
      parentIndex?.set(baseOf(file.path), { size: writtenSize, parent: standalone ? null : rewrite.name })
      upsertDeliverableRef({ name: baseOf(file.path), size: writtenSize, fnv1a: fnv1a(outText) })
      file.text = null
      if (file.uncertain) {
        const childEntry: HeldEntry = {
          reason: diagnostic(
            `a replay of ${baseOf(file.path)} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`,
          ),
          mayBeActive: false,
        }
        this.setHeldPath(file.path, childEntry)
        this.currentScanHeld.set(file.path, childEntry)
        if (rewrite.files.every(f => !f.uncertain || f.text === null)) {
          this.deleteHeldPath(path)
          this.currentScanHeld.delete(path)
        }
      }
      await record()
    }
    // When a stale v1 record could not be cleared and omits an unmodified
    // adopted child still carrying `parent: rewrite.name`, queue that child for
    // Phase 3 standalone materialization (`parent: null`) so even a subsequent
    // `0.1.3` `/bqaa-backfill force` after `failed-keep` cannot truncate it.
    const stuckV1Files =
      stuckV1Journal !== undefined && stuckV1Journal !== 'torn' && Array.isArray(stuckV1Journal.files)
        ? new Set(stuckV1Journal.files.filter((f): f is string => typeof f === 'string').map(baseOf))
        : null
    if (!finished && v1ShadowNeeded() && getAdoptedNames().length > 0) {
      const hasOmittedAdopted = getAdoptedNames().some(n => stuckV1Files === null || !stuckV1Files.has(n))
      const listedForAdopt = await dirListing()
      if (listedForAdopt === null) {
        if (hasOmittedAdopted) {
          this.recordError(`could not list ${rewrite.dir} to materialize adopted children for ${path}; retrying later`)
          rewrite.waits = true
          return false
        }
      } else {
        const toStandalone: ReconciledFile[] = []
        const keepAdopted: string[] = []
        const adoptCompanions = groupCompanions([...listedForAdopt.entries()].map(([n, s]) => ({ name: n, size: s })))
        for (const adoptedName of getAdoptedNames()) {
          if (stuckV1Files !== null && stuckV1Files.has(adoptedName)) {
            keepAdopted.push(adoptedName)
            continue
          }
          const sz = listedForAdopt.get(adoptedName) ?? 0
          if (sz <= 0 || sz > HOST_FILE_BYTES) {
            keepAdopted.push(adoptedName)
            continue
          }
          const info = await this.readParentInfo(rewrite.dir, adoptedName, sz, parentIndex)
          if (info.state === 'error' || info.state === 'empty') {
            this.recordError(`could not inspect parent header for adopted child ${adoptedName} of ${path}; retrying later`)
            rewrite.waits = true
            return false
          }
          if (info.state === 'ok' && info.complete && info.parent === rewrite.name) {
            let childAlreadyRetired = false
            if (rewrite.unverifiedAdoptedFiles?.includes(adoptedName) !== true) {
              try {
                const rawAdopted = await this.io.readFile(joinPath(rewrite.dir, adoptedName))
                if (rawAdopted === '') {
                  childAlreadyRetired = true
                } else {
                  const adoptedSource = sourceFor(rewrite.dir, adoptedName, sz, c)
                  const cd = await this.doneMarksAll(adoptedSource, adoptCompanions.get(adoptedName) ?? [])
                  if (
                    !cd.torn &&
                    cd.records.length > 0 &&
                    Writer.matchesDoneMarks(cd.records, fnv1a(rawAdopted), 'verified')
                  ) {
                    childAlreadyRetired = true
                  }
                }
              } catch {
                childAlreadyRetired = false
              }
            }
            if (!childAlreadyRetired && !getPendingRefs().some(r => r.name === adoptedName) && !getReconciledRefs().some(r => r.name === adoptedName)) {
              toStandalone.push({ name: adoptedName, size: sz, fnv1a: '' })
            } else {
              keepAdopted.push(adoptedName)
            }
          } else {
            keepAdopted.push(adoptedName)
          }
        }
        if (toStandalone.length > 0) {
          const prevAdopted = rewrite.adoptedFiles ? [...rewrite.adoptedFiles] : undefined
          const prevUnverifiedAdopted = rewrite.unverifiedAdoptedFiles ? [...rewrite.unverifiedAdoptedFiles] : undefined
          const prevDiffGenAdopted = rewrite.diffGenAdoptedFiles ? [...rewrite.diffGenAdoptedFiles] : undefined
          const prevDeliverables = rewrite.deliverableRefs ? [...rewrite.deliverableRefs] : undefined
          const prevPending = rewrite.pendingReconcile ? [...rewrite.pendingReconcile] : undefined
          const toStandaloneNames = new Set(toStandalone.map(t => t.name))
          rewrite.adoptedFiles = keepAdopted.length > 0 ? keepAdopted : undefined
          if (rewrite.unverifiedAdoptedFiles !== undefined) {
            const nextUnverified = rewrite.unverifiedAdoptedFiles.filter(n => !toStandaloneNames.has(n))
            rewrite.unverifiedAdoptedFiles = nextUnverified.length > 0 ? nextUnverified : undefined
          }
          if (rewrite.diffGenAdoptedFiles !== undefined) {
            const nextDiffGen = rewrite.diffGenAdoptedFiles.filter(n => !toStandaloneNames.has(n))
            rewrite.diffGenAdoptedFiles = nextDiffGen.length > 0 ? nextDiffGen : undefined
          }
          if (rewrite.deliverableRefs !== undefined) {
            const nextDeliverables = rewrite.deliverableRefs.filter(d => !toStandaloneNames.has(d.name))
            rewrite.deliverableRefs = nextDeliverables.length > 0 ? nextDeliverables : undefined
          }
          rewrite.pendingReconcile = [...getPendingRefs(), ...toStandalone]
          rewrite.waits = true
          try {
            await record()
          } catch (err) {
            rewrite.adoptedFiles = prevAdopted
            rewrite.unverifiedAdoptedFiles = prevUnverifiedAdopted
            rewrite.diffGenAdoptedFiles = prevDiffGenAdopted
            rewrite.deliverableRefs = prevDeliverables
            rewrite.pendingReconcile = prevPending
            this.recordError(`could not queue adopted children for standalone materialization on ${path}: ${errorText(err)}`)
            return false
          }
        }
      }
    }
    // Safe staged/backup truncation: verify no unexpired foreign lease holds the
    // basename BEFORE reading the file, then verify the bytes still match the
    // recorded `{ size, fnv1a }` (or, for legacy digest-less string entries,
    // still carry this parent's header or non-foreign `stagedFor` mark, with a
    // re-read after any async mark lookup) before emptying anything.
    const safeTruncateStaged = async (
      ref: StagedFile,
      markSuffix: '' | 'g' = '',
      markToClear = `${this.mark}${markSuffix}`,
    ): Promise<'emptied' | 'foreign-live' | 'retry'> => {
      const targetPath = joinPath(rewrite.dir, ref.name)
      try {
        const lease = (await this.io.storeGet(`lease:${dest}/${ref.name}`)) as { by?: string; holder?: string; until?: number } | undefined
        if (
          lease &&
          typeof lease.until === 'number' &&
          lease.until > this.io.now() &&
          (lease.by !== me || typeof lease.holder !== 'string' || lease.holder === '' || lease.holder !== this.mark)
        ) {
          return 'retry'
        }
      } catch {
        return 'retry'
      }
      let targetExists = true
      let cur = ''
      try {
        if (this.io.exists !== undefined && !(await this.io.exists(targetPath))) {
          targetExists = false
          cur = ''
        } else {
          cur = await this.io.readFile(targetPath)
        }
      } catch (err) {
        if (isNotFoundError(err)) {
          targetExists = false
          cur = ''
        } else {
          return 'retry'
        }
      }
      let emptiedNonEmpty = false
      if (cur !== '') {
        const curSize = utf8Length(cur)
        let matchesPart = false
        let awaitedSinceRead = false
        if (ref.fnv1a !== '' && ref.size >= 0) {
          matchesPart = curSize === ref.size && fnv1a(cur) === ref.fnv1a
        } else {
          try {
            const parsedCur = parseFile(cur)
            const curParent = parsedCur.complete && parsedCur.parent !== null ? baseOf(parsedCur.parent) : null
            if (curParent === rewrite.name) {
              matchesPart = true
            } else if (parsedCur.complete && curParent === null) {
              awaitedSinceRead = true
              const m = await this.marksDetailed(sourceFor(rewrite.dir, ref.name, curSize, c))
              matchesPart =
                m.stagedFor === rewrite.name &&
                (m.stagedForSize === undefined || m.stagedForSize === rewrite.size) &&
                m.childGuard !== true &&
                m.nonStagedBy.length === 0
            }
          } catch {
            return 'retry'
          }
        }
        if (!matchesPart) {
          // Bytes belong to another writer's live file: leave the file untouched
          // and clear our own stale `stagedFor` mark only if it belongs to this parent.
          const ownMarkPath = doneFileOf(rewrite.dir, ref.name, markToClear)
          try {
            if (this.io.exists === undefined || (await this.io.exists(ownMarkPath))) {
              const rawMark = await this.io.readFile(ownMarkPath)
              const parsedMark = journalOf(rawMark) as { stagedFor?: unknown } | 'torn' | undefined
              if (parsedMark !== undefined && parsedMark !== 'torn' && typeof parsedMark.stagedFor === 'string' && baseOf(parsedMark.stagedFor) === rewrite.name) {
                await this.io.writeFile(ownMarkPath, '')
              }
            }
          } catch {
            // Best-effort clear of our own stale sending mark.
          }
          rewrite.tempMarks?.delete(targetPath)
          return 'foreign-live'
        }
        if (awaitedSinceRead) {
          try {
            const curAgain = await this.io.readFile(targetPath)
            if (curAgain === '') {
              cur = ''
            } else if (curAgain !== cur) {
              return 'retry'
            }
          } catch {
            return 'retry'
          }
        }
        if (cur !== '') {
          if (!(await this.emptyCopy(targetPath))) return 'retry'
          emptiedNonEmpty = true
          this.retiredEmpty.add(targetPath)
          emptiedInRun?.add(ref.name)
          this.deleteHeldPath(targetPath)
          this.currentScanHeld.delete(targetPath)
        }
      }
      parentIndex?.delete(ref.name)
      this.uncertainSources.delete(targetPath)
      rewrite.tempMarks?.delete(targetPath)
      const markPath = doneFileOf(rewrite.dir, ref.name, markToClear)
      try {
        if (markSuffix === 'g') {
          if (emptiedNonEmpty || targetExists || this.io.exists === undefined || (await this.io.exists(markPath))) {
            await this.io.writeFile(
              markPath,
              journalText({ fates: '', reasons: [], refusals: [], size: 0, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: this.io.now() }),
            )
          }
        } else if (this.io.exists === undefined || (await this.io.exists(markPath))) {
          await this.io.writeFile(markPath, '')
        }
      } catch {
        // Best-effort update/clear of our own sending mark after file truncation.
      }
      return 'emptied'
    }
    // Phase 3: Materialize pending child reconciliations AFTER the parent's
    // confirmed outcome is checkpointed in v2 and parent leftovers are written.
    // Planned replacement parts are pre-recorded with `{ name, size, fnv1a }` in
    // `stagedFiles` BEFORE any part is written to disk so a partial multi-part
    // failure or crash never exposes an unpromoted part or truncates a foreign file.
    if (!finished && (getPendingRefs().length > 0 || getStagedRefs().length > 0)) {
      const removePending = (name: string): void => {
        const next = (rewrite.pendingReconcile ?? []).filter(r => r.name !== name)
        rewrite.pendingReconcile = next.length > 0 ? next : undefined
      }
      const addReconciled = (ref: ReconciledFile): void => {
        const existing = rewrite.reconciledFiles ?? []
        if (!existing.some(r => r.name === ref.name)) {
          rewrite.reconciledFiles = [
            ...existing,
            {
              name: ref.name,
              size: ref.size,
              fnv1a: ref.fnv1a,
              ...(ref.needsLeftovers === false
                ? { needsLeftovers: false }
                : ref.leftoverParts && ref.leftoverParts.length > 0
                  ? { leftoverParts: ref.leftoverParts }
                  : {}),
            },
          ]
        }
      }
      const addAdopted = (name: string, ref?: StagedFile, unverifiedRetired = false, diffGenRetired = false): void => {
        const existing = rewrite.adoptedFiles ?? []
        if (!existing.includes(name)) {
          rewrite.adoptedFiles = [...existing, name]
          if (kindOf(name) !== 'rejected') rewrite.waits = true
        }
        if (unverifiedRetired) {
          const existingUnverified = rewrite.unverifiedAdoptedFiles ?? []
          if (!existingUnverified.includes(name)) {
            rewrite.unverifiedAdoptedFiles = [...existingUnverified, name]
          }
        }
        if (diffGenRetired) {
          const existingDiffGen = rewrite.diffGenAdoptedFiles ?? []
          if (!existingDiffGen.includes(name)) {
            rewrite.diffGenAdoptedFiles = [...existingDiffGen, name]
          }
        }
        upsertDeliverableRef(ref)
      }
      const cleanupStaged = async (refs: readonly StagedFile[]): Promise<StagedFile[]> => {
        const remaining: StagedFile[] = []
        for (const stagedRef of refs) {
          const res = await safeTruncateStaged(stagedRef, '')
          if (res === 'retry') remaining.push(stagedRef)
        }
        return remaining
      }
      if (getStagedRefs().length > 0) {
        if (!(await stillOurs())) return false
        if (!finished) {
          const prevStaged = [...getStagedRefs()]
          const remainingStaged = await cleanupStaged(prevStaged)
          if (remainingStaged.length !== prevStaged.length) {
            rewrite.stagedFiles = remainingStaged.length > 0 ? remainingStaged : undefined
            try {
              await record()
            } catch {
              rewrite.stagedFiles = prevStaged
              rewrite.waits = true
              return false
            }
          }
        }
      }
      let reconcileBlocked = false
      const pendingSnapshot = [...getPendingRefs()]
      const latestListing = pendingSnapshot.length > 0 ? await dirListing() : null
      for (const pending of pendingSnapshot) {
        if (!(await stillOurs())) return false
        if (finished) break
        const sz = latestListing !== null ? (latestListing.get(pending.name) ?? 0) : pending.size
        if (latestListing !== null && sz <= 0) {
          removePending(pending.name)
          await record()
          continue
        }
        const needsStandalone = v1ShadowNeeded() && (stuckV1Files === null || !stuckV1Files.has(pending.name))
        const decision = await classifyChild(
          pending.name,
          sz,
          pending,
          latestListing,
          needsStandalone,
          siblingCoveredKeysByOrig.get(pending.name),
          siblingCoveredUnreadableByOrig.get(pending.name),
        )
        if (decision.action === 'skip') {
          removePending(pending.name)
          await record()
          continue
        }
        if (decision.action === 'defer') {
          this.recordError(decision.reason)
          reconcileBlocked = true
          continue
        }
        if (decision.action === 'reconciled') {
          removePending(pending.name)
          addReconciled(decision.ref)
          await record()
          continue
        }
        if (decision.action === 'adopt') {
          removePending(pending.name)
          addAdopted(pending.name, decision.ref, decision.unverifiedRetired === true, decision.diffGenRetired === true)
          await record()
          continue
        }
        // Mixed child: group remaining non-overlapping rows by kind (plus any
        // unreadable raw lines in the child's kind), stamp legacy keys if
        // missing, pre-record all planned replacement `{ name, size, fnv1a }`
        // in `stagedFiles` BEFORE writing any part, then atomically promote them to `adopted`.
        const byKind = new Map<DeadLetterKind, { text: string; key: string | null; unreadable?: string }[]>()
        for (const item of decision.entries) {
          const keyedLine = ensureRowEventId(item.line, pending.name, item.index)
          const targetKind: DeadLetterKind = item.refusedReason !== undefined ? 'rejected' : isDeadLetterKind(item.line.kind) ? item.line.kind : decision.childKind
          const formatted = lineText(
            item.refusedReason !== undefined
              ? { ...keyedLine, kind: 'rejected', reason: item.refusedReason, attempts: keyedLine.attempts + 1 }
              : { ...keyedLine, kind: targetKind },
          )
          const rowKey = childRowIdentity(keyedLine)
          const bucket = byKind.get(targetKind)
          if (bucket) bucket.push({ text: formatted, key: rowKey })
          else byKind.set(targetKind, [{ text: formatted, key: rowKey }])
        }
        for (const rawBad of decision.unreadable) {
          const bucket = byKind.get(decision.childKind)
          if (bucket) bucket.push({ text: rawBad, key: null, unreadable: rawBad })
          else byKind.set(decision.childKind, [{ text: rawBad, key: null, unreadable: rawBad }])
        }
        // When a stale v1 record could not be removed or neutralized, omit the
        // `parent` header on replacements and guard them with a temporary
        // sending mark until retirement or reconciled-child cleanup settles so
        // even if all retired outcome writes fail afterward, a 0.1.3 reader
        // retiring the parent with stale v1 never truncates unique rows and
        // never sends an unpromoted or overlapping replacement early.
        const omitParentHeader = v1ShadowNeeded()
        const planned: { name: string; path: string; part: string; size: number; digest: string; rowKeys: string[]; unreadableLines: string[] }[] = []
        for (const [targetKind, items] of byKind) {
          const bodies = packBodies(items.map(it => it.text))
          let offset = 0
          for (const body of bodies) {
            const count = body.split('\n').length - 1
            const rowKeys: string[] = []
            const unreadableLines: string[] = []
            for (let j = 0; j < count; j += 1) {
              const it = items[offset + j]
              if (it?.key !== null && it?.key !== undefined) rowKeys.push(it.key)
              if (it?.unreadable !== undefined) unreadableLines.push(it.unreadable)
            }
            offset += count
            const part = omitParentHeader ? sealFile(body) : sealFile(body, rewrite.name)
            const replacementName = fileName(targetKind, this.io.now(), this.sessionId(), ++this.seq, this.mark)
            planned.push({ name: replacementName, path: joinPath(rewrite.dir, replacementName), part, size: utf8Length(part), digest: fnv1a(part), rowKeys, unreadableLines })
          }
        }
        const hasSiblingReplacement =
          planned.length > 1 || (rewrite.deliverableRefs ?? []).some(d => d.replaces === pending.name && d.name !== pending.name)
        const plannedRefs: StagedFile[] = planned.map(p => ({
          name: p.name,
          size: p.size,
          fnv1a: p.digest,
          replaces: pending.name,
          ...(hasSiblingReplacement && p.rowKeys.length > 0 ? { rowKeys: p.rowKeys } : {}),
          ...(hasSiblingReplacement && p.unreadableLines.length > 0 ? { unreadableLines: p.unreadableLines } : {}),
        }))
        const needsTempStageMark = omitParentHeader && !decision.markUncertain
        const prevStaged = [...getStagedRefs()]
        rewrite.stagedFiles = [...prevStaged, ...plannedRefs]
        try {
          await record()
        } catch (err) {
          rewrite.stagedFiles = prevStaged.length > 0 ? prevStaged : undefined
          this.recordError(`could not stage reconciled replacement for ${pending.name}: ${errorText(err)}`)
          reconcileBlocked = true
          break
        }
        const touchedReplacements: StagedFile[] = []
        try {
          for (const item of planned) {
            touchedReplacements.push({ name: item.name, size: item.size, fnv1a: item.digest })
            if (decision.markUncertain) {
              await this.io.writeFile(
                doneFileOf(rewrite.dir, item.name, this.mark),
                sealFile(
                  `${JSON.stringify({ size: item.size, sending: true, uncertain: true, by: this.mark, ...(omitParentHeader ? { stagedFor: rewrite.name, stagedForSize: rewrite.size, replaces: pending.name } : {}) })}\n`,
                ),
              )
              this.uncertainSources.set(item.path, item.size)
            } else if (needsTempStageMark) {
              await this.io.writeFile(
                doneFileOf(rewrite.dir, item.name, this.mark),
                sealFile(`${JSON.stringify({ size: item.size, sending: true, by: this.mark, stagedFor: rewrite.name, stagedForSize: rewrite.size, replaces: pending.name })}\n`),
              )
              ;(rewrite.tempMarks ??= new Set()).add(item.path)
            }
            await this.io.writeFile(item.path, item.part)
            parentIndex?.set(item.name, { size: item.size, parent: omitParentHeader ? null : rewrite.name })
          }
        } catch (err) {
          this.recordError(`could not write reconciled replacement for ${pending.name}: ${errorText(err)}`)
          const stillPresent = await cleanupStaged(touchedReplacements)
          const nextStaged = [...prevStaged, ...stillPresent]
          rewrite.stagedFiles = nextStaged.length > 0 ? nextStaged : undefined
          if (stillPresent.length < plannedRefs.length) {
            try {
              await record()
            } catch {
              rewrite.stagedFiles = [...prevStaged, ...plannedRefs]
            }
          }
          reconcileBlocked = true
          break
        }
        const prevAdopted = rewrite.adoptedFiles ? [...rewrite.adoptedFiles] : undefined
        const prevDeliverables = rewrite.deliverableRefs ? [...rewrite.deliverableRefs] : undefined
        const prevPending = rewrite.pendingReconcile ? [...rewrite.pendingReconcile] : undefined
        const prevReconciled = rewrite.reconciledFiles ? [...rewrite.reconciledFiles] : undefined
        const prevWaits = rewrite.waits
        const stagedAfterWrite = [...prevStaged, ...plannedRefs]
        for (const pRef of plannedRefs) addAdopted(pRef.name, pRef)
        rewrite.stagedFiles = prevStaged.length > 0 ? prevStaged : undefined
        removePending(pending.name)
        addReconciled(decision.ref)
        try {
          await record()
        } catch (err) {
          rewrite.adoptedFiles = prevAdopted
          rewrite.deliverableRefs = prevDeliverables
          rewrite.pendingReconcile = prevPending
          rewrite.reconciledFiles = prevReconciled
          rewrite.stagedFiles = stagedAfterWrite
          rewrite.waits = prevWaits
          this.recordError(`could not record reconciled replacement for ${pending.name}: ${errorText(err)}`)
          reconcileBlocked = true
          break
        }
      }
      if (!finished && (reconcileBlocked || getPendingRefs().length > 0)) {
        rewrite.waits = true
        return false
      }
    }
    if (!(await stillOurs())) return false
    let doneResult: 'wrote' | 'shadow-wrote' | 'failed-keep' | 'failed-empty-ok' = 'failed-empty-ok'
    if (!finished) {
      const hasCachedStore = cachedStore.has(rewrite.recordKey) && cachedStore.has(rewrite.v2RecordKey)
      const cachedRecords = hasCachedStore
        ? [cachedStore.get(rewrite.recordKey), cachedStore.get(rewrite.v2RecordKey)].filter((v): v is Partial<Journal> | 'torn' => v !== undefined)
        : undefined
      let extraRetiredKeys: Set<string> | undefined
      let extraRetiredDeliverableRefs: StagedFile[] | undefined
      const seenLiveRefNames = new Set<string>()
      if (deliveredSiblingKeysByOrig.size > 0 || liveSiblingRefsByOrig.size > 0) {
        const reconciledSet = new Set(getReconciledRefs().map(r => r.name))
        for (const adoptedOrig of getAdoptedNames()) {
          if (reconciledSet.has(adoptedOrig)) continue
          if (rewrite.emitRetiredAccountedKeys) {
            const delivered = deliveredSiblingKeysByOrig.get(adoptedOrig)
            if (delivered !== undefined && delivered.size > 0) {
              extraRetiredKeys ??= new Set<string>()
              for (const k of delivered) extraRetiredKeys.add(k)
            }
          }
          for (const liveRef of liveSiblingRefsByOrig.get(adoptedOrig) ?? []) {
            if (seenLiveRefNames.has(liveRef.name)) continue
            seenLiveRefNames.add(liveRef.name)
            extraRetiredDeliverableRefs ??= []
            extraRetiredDeliverableRefs.push(liveRef)
          }
        }
      }
      const unverifiedAdoptedSet = new Set(getUnverifiedAdoptedNames())
      if (unverifiedAdoptedSet.size > 0 && rewrite.deliverableRefs !== undefined) {
        for (const dRef of rewrite.deliverableRefs) {
          if (!unverifiedAdoptedSet.has(dRef.name) || seenLiveRefNames.has(dRef.name)) continue
          if (dRef.fnv1a === '' || dRef.size <= 0) continue
          seenLiveRefNames.add(dRef.name)
          extraRetiredDeliverableRefs ??= []
          extraRetiredDeliverableRefs.push(dRef)
        }
      }
      doneResult = await this.markDone(rewrite, cachedRecords, parentIndex, v1ShadowNeeded(), extraRetiredKeys, extraRetiredDeliverableRefs)
    }
    const wroteDone = doneResult === 'wrote'
    if (wroteDone) {
      rewrite.wroteDone = true
      if (!rewrite.useV2) {
        for (const w of [...this.before, this]) w.activeSendingMarks.delete(path)
      }
    }
    const done = finished || wroteDone
    const cleanupBackups = async (
      dropAll: boolean,
    ): Promise<{ remainingBackups: Set<string>; remainingBackupTargets: Set<string> }> => {
      const remainingBackups = new Set<string>()
      const remainingBackupTargets = new Set<string>()
      const recordRemainingBackup = (backupName: string, replaces?: string, replacesOrig?: string): void => {
        remainingBackups.add(backupName)
        if (replaces !== undefined && replaces !== '') remainingBackupTargets.add(baseOf(replaces))
        if (replacesOrig !== undefined && replacesOrig !== '') remainingBackupTargets.add(baseOf(replacesOrig))
      }
      const keepAllChildGuards = (): void => {
        if (rewrite.childGuardMarks === undefined) return
        for (const guardedPath of rewrite.childGuardMarks.keys()) remainingBackupTargets.add(baseOf(guardedPath))
      }
      const allLeftoversWritten = rewrite.files.every(f => f.text === null)
      const reconciledMatchesBackup = (replacesName: string, replacesSize?: number, replacesFnv1a?: string): boolean =>
        getReconciledRefs().some(
          r =>
            r.name === replacesName &&
            (replacesSize === undefined || r.size === replacesSize) &&
            (replacesFnv1a === undefined || replacesFnv1a === '' || r.fnv1a === '' || r.fnv1a === replacesFnv1a),
        )
      let cachedEntries: readonly { name: string; kind?: string; size: number }[] | null | undefined
      let cachedEntriesCompanions: Map<string, { name: string; kind?: string; size: number }[]> | null = null
      let cachedLiveFiles: Map<string, number> | null = null
      let cachedGMarked: Set<string> | null = null
      const indexEntries = (list: readonly { name: string; kind?: string; size: number }[]): {
        companions: Map<string, { name: string; kind?: string; size: number }[]>
        liveFiles: Map<string, number>
        gMarked: Set<string>
      } => {
        const companions = groupCompanions(list)
        const liveFiles = new Map<string, number>()
        const gMarked = new Set<string>()
        for (const entry of list) {
          if (entry.kind !== undefined && entry.kind !== 'file') continue
          if (entry.size <= 0) continue
          if (kindOf(entry.name) !== null) {
            liveFiles.set(entry.name, entry.size)
          } else {
            const of = recordOf(entry.name)
            const by = of !== null ? doneMarkerOf(entry.name, of) : null
            if (of !== null && by !== null && by.endsWith('g')) gMarked.add(of)
          }
        }
        return { companions, liveFiles, gMarked }
      }
      const getEntriesSnapshot = async (): Promise<readonly { name: string; kind?: string; size: number }[] | null> => {
        if (cachedEntries !== undefined) return cachedEntries
        try {
          cachedEntries = await this.io.listDir(rewrite.dir)
          const indexed = indexEntries(cachedEntries)
          cachedEntriesCompanions = indexed.companions
          cachedLiveFiles = indexed.liveFiles
          cachedGMarked = indexed.gMarked
        } catch {
          cachedEntries = null
          cachedEntriesCompanions = null
          cachedLiveFiles = null
          cachedGMarked = null
        }
        return cachedEntries
      }
      const areReplacementsAccountedFor = async (
        replacesName: string,
        entriesSnapshot?: readonly { name: string; kind?: string; size: number }[],
        companionsSnapshot?: ReadonlyMap<string, readonly { name: string; kind?: string; size: number }[]>,
        liveFilesSnapshot?: ReadonlyMap<string, number>,
      ): Promise<boolean> => {
        const reps = (rewrite.deliverableRefs ?? []).filter(
          d => d.replaces === replacesName && d.name !== replacesName && d.size > 0,
        )
        if (reps.length === 0) return true
        const dirEntries = entriesSnapshot ?? (await getEntriesSnapshot())
        if (dirEntries === null) return false
        const companionsMap = companionsSnapshot ?? cachedEntriesCompanions
        const liveFilesMap = liveFilesSnapshot ?? cachedLiveFiles
        for (const rep of reps) {
          const repLiveSize = liveFilesMap !== null ? (liveFilesMap.get(rep.name) ?? 0) : 0
          if (repLiveSize > 0 && repLiveSize === rep.size) {
            try {
              const rawRep = await this.io.readFile(joinPath(rewrite.dir, rep.name))
              if (rawRep !== '' && utf8Length(rawRep) === rep.size && (rep.fnv1a === '' || fnv1a(rawRep) === rep.fnv1a)) {
                continue
              }
            } catch {
              return false
            }
          }
          try {
            const repDone = await this.doneMarksAll(
              { ...sourceFor(rewrite.dir, rep.name, rep.size, c), live: false },
              companionsMap !== null ? (companionsMap.get(rep.name) ?? []) : dirEntries,
            )
            if (repDone.torn) return false
            const nonSentinels = repDone.records.filter(rec => !isEmptiedSentinel(rec) && typeof rec.size === 'number' && rec.size > 0)
            const hasRepDigest = rep.fnv1a !== ''
            const delivered =
              Writer.matchingDoneMarks(
                nonSentinels,
                hasRepDigest ? rep.fnv1a : undefined,
                hasRepDigest,
                'verified',
              ).length > 0
            if (!delivered) return false
          } catch {
            return false
          }
        }
        return true
      }
      const isBackupReplacesAccounted = async (
        replacesName: string | undefined,
        replacesSize: number | undefined,
        replacesFnv1a: string | undefined,
        entriesSnapshot?: readonly { name: string; kind?: string; size: number }[],
        companionsSnapshot?: ReadonlyMap<string, readonly { name: string; kind?: string; size: number }[]>,
        liveFilesSnapshot?: ReadonlyMap<string, number>,
      ): Promise<boolean> => {
        if (replacesName === undefined || replacesName === '') return false
        if (
          allLeftoversWritten &&
          (done || v1ShadowNeeded()) &&
          reconciledMatchesBackup(replacesName, replacesSize, replacesFnv1a) &&
          (await areReplacementsAccountedFor(replacesName, entriesSnapshot, companionsSnapshot, liveFilesSnapshot))
        ) {
          return true
        }
        if (!dropAll) return false
        // On full retirement (`dropAll`), verify `replacesName` is still live
        // and listed in our deliverables (`files`/`adopted`) OR has its own
        // matching retired completion marker before dropping its backup, so a
        // child concurrently emptied unsent by a legacy writer is never lost.
        const dirEntries = entriesSnapshot ?? (await getEntriesSnapshot())
        if (dirEntries === null) return false
        const companionsMap = companionsSnapshot ?? cachedEntriesCompanions
        const liveFilesMap = liveFilesSnapshot ?? cachedLiveFiles
        try {
          const liveSize = liveFilesMap !== null ? (liveFilesMap.get(replacesName) ?? 0) : 0
          if (
            liveSize > 0 &&
            (replacesSize === undefined || liveSize === replacesSize) &&
            getRewriteNames().includes(replacesName)
          ) {
            if (replacesFnv1a === undefined || replacesFnv1a === '') return true
            const rawLive = await this.io.readFile(joinPath(rewrite.dir, replacesName))
            if (rawLive !== '' && utf8Length(rawLive) === liveSize && fnv1a(rawLive) === replacesFnv1a) {
              return true
            }
          }
          // Require an explicit matching `sourceFnv1a` when `replacesFnv1a` is
          // recorded so a digest-less 0.1.3 retired mark from a same-size reuse
          // of the original child basename can never truncate its last backup,
          // and require any `skippedRowKeys` recorded on that mark to be
          // durably delivered (not merely covered by a still-live sibling).
          const childDoneAll = await this.doneMarksAll(
            { ...sourceFor(rewrite.dir, replacesName, replacesSize ?? -1, c), live: false },
            companionsMap !== null ? (companionsMap.get(replacesName) ?? []) : dirEntries,
          )
          if (!childDoneAll.torn) {
            const matchingChildMarks = Writer.matchingDoneMarks(
              childDoneAll.records.filter(rec => !isEmptiedSentinel(rec)),
              replacesFnv1a !== undefined && replacesFnv1a !== '' ? replacesFnv1a : undefined,
              true,
              'verified',
            )
            if (matchingChildMarks.some(rec => normalizeSkippedRowKeys(rec.skippedRowKeys).length === 0)) {
              return true
            }
            if (matchingChildMarks.length > 0 && allLeftoversWritten) {
              const deliveredKeys = new Set<string>(rewrite.accountedRowKeys ?? [])
              const sibReps = (rewrite.deliverableRefs ?? []).filter(
                d => d.replaces === replacesName && d.name !== replacesName && d.size > 0 && d.rowKeys !== undefined && d.rowKeys.length > 0,
              )
              for (const sRef of sibReps) {
                const sLiveSize = liveFilesMap !== null ? (liveFilesMap.get(sRef.name) ?? 0) : 0
                if (sLiveSize > 0) continue
                const sDone = await this.doneMarksAll(
                  { ...sourceFor(rewrite.dir, sRef.name, sRef.size, c), live: false },
                  companionsMap !== null ? (companionsMap.get(sRef.name) ?? []) : dirEntries,
                )
                if (sDone.torn) continue
                const sMatches = Writer.matchingDoneMarks(
                  sDone.records.filter(rec => !isEmptiedSentinel(rec) && typeof rec.size === 'number' && rec.size > 0),
                  sRef.fnv1a !== '' ? sRef.fnv1a : undefined,
                  sRef.fnv1a !== '',
                  'verified',
                )
                if (sMatches.some(rec => normalizeSkippedRowKeys(rec.skippedRowKeys).length === 0)) {
                  for (const k of sRef.rowKeys ?? []) deliveredKeys.add(k)
                }
              }
              if (matchingChildMarks.some(rec => normalizeSkippedRowKeys(rec.skippedRowKeys).every(k => deliveredKeys.has(k)))) {
                return true
              }
            }
          }
        } catch {
          return false
        }
        return false
      }
      for (const b of getBackupRefs()) {
        let eligible = await isBackupReplacesAccounted(b.replaces, b.replacesSize, b.replacesFnv1a)
        if (
          !eligible &&
          b.replacesOrig !== undefined &&
          allLeftoversWritten &&
          (done || v1ShadowNeeded()) &&
          reconciledMatchesBackup(b.replacesOrig) &&
          (await areReplacementsAccountedFor(b.replacesOrig))
        ) {
          eligible = true
        }
        if (!eligible) {
          recordRemainingBackup(b.name, b.replaces, b.replacesOrig)
          continue
        }
        const res = await safeTruncateStaged({ name: b.name, size: b.size, fnv1a: b.fnv1a }, 'g')
        if (res === 'retry') recordRemainingBackup(b.name, b.replaces, b.replacesOrig)
      }
      // On full v2/forced retirement, also best-effort empty any live
      // standalone backup files left behind by prior crashed attempts for this
      // exact parent/size (inspecting only `g`-suffixed guard marks, verifying
      // the replaced child is accounted for, and never modifying another
      // writer's mark file) so `0.1.3 force` cannot later resend superseded backups.
      // When `!dropAll` (e.g. `finished === true && wroteDone === false`) and
      // `childGuardMarks` remain, still inspect live prior-attempt `gMarked`
      // backups read-only so `clearChildGuardMarks` never unguards a child whose
      // prior-attempt backup is still live.
      const scanPriorBackupsForCleanup = dropAll && (rewrite.useV2 || rewrite.force || getBackupRefs().length > 0)
      const scanPriorBackupsReadOnly = !scanPriorBackupsForCleanup && (rewrite.childGuardMarks?.size ?? 0) > 0
      if (scanPriorBackupsForCleanup || scanPriorBackupsReadOnly) {
        const ownBackupNames = new Set(getBackupNames())
        try {
          const entries = (await getEntriesSnapshot()) ?? (await this.io.listDir(rewrite.dir))
          const indexed =
            cachedEntriesCompanions !== null && cachedLiveFiles !== null && cachedGMarked !== null
              ? { companions: cachedEntriesCompanions, liveFiles: cachedLiveFiles, gMarked: cachedGMarked }
              : indexEntries(entries)
          const companionsMap = indexed.companions
          const liveFiles = indexed.liveFiles
          const gMarked = indexed.gMarked
          if (scanPriorBackupsForCleanup) {
            for (const entry of entries) {
              if (dropAll && rewrite.sourceFnv1a !== undefined && rewrite.legacyResumed !== true && entry.size > 0 && v1SkipStashOf(entry.name) === rewrite.name) {
                try {
                  const sLease = (await this.io.storeGet(`lease:${dest}/${entry.name}`)) as { by?: string; holder?: string; until?: number } | undefined
                  if (
                    sLease &&
                    typeof sLease.until === 'number' &&
                    sLease.until > this.io.now() &&
                    (sLease.by !== me || typeof sLease.holder !== 'string' || sLease.holder === '' || sLease.holder !== this.mark)
                  ) {
                    continue
                  }
                  const sPath = joinPath(rewrite.dir, entry.name)
                  const rawStash = await this.io.readFile(sPath)
                  const parsedStash = parseV1SkipStash(rawStash)
                  if (
                    parsedStash !== undefined &&
                    parsedStash !== 'torn' &&
                    parsedStash.parent === rewrite.name &&
                    parsedStash.parentSize === rewrite.size &&
                    parsedStash.parentFnv1a === rewrite.sourceFnv1a
                  ) {
                    await this.io.writeFile(sPath, '')
                    onV1StashEmptied?.(rewrite.name, entry.name)
                  }
                } catch {
                  // Best-effort cleanup of superseded v1skip stash.
                }
              }
            }
          }
          for (const liveName of gMarked) {
            const liveSize = liveFiles.get(liveName) ?? 0
            if (liveSize <= 0 || liveName === rewrite.name || ownBackupNames.has(liveName) || liveSize > HOST_FILE_BYTES) continue
            try {
              const m = await this.marksDetailed(sourceFor(rewrite.dir, liveName, liveSize, c), companionsMap.get(liveName) ?? [])
              const isPriorChildBackup =
                m.backup === true &&
                m.v1SkippedBackup !== true &&
                m.stagedFor === rewrite.name &&
                m.stagedForSize === rewrite.size
              if (!scanPriorBackupsForCleanup) {
                if (isPriorChildBackup) recordRemainingBackup(liveName, m.replaces)
                continue
              }
              const eligiblePrior =
                m.backup === true &&
                m.stagedFor === rewrite.name &&
                m.stagedForSize === rewrite.size &&
                m.nonStagedBy.length === 0 &&
                m.backupFnv1a !== undefined &&
                m.backupFnv1a !== '' &&
                (m.v1SkippedBackup === true
                  ? dropAll &&
                    rewrite.sourceFnv1a !== undefined &&
                    rewrite.legacyResumed !== true &&
                    rewrite.sourceFnv1a === m.backupForFnv1a &&
                    rewrite.size === m.backupForSize
                  : await isBackupReplacesAccounted(m.replaces, m.backupForSize, m.backupForFnv1a, entries, companionsMap, liveFiles))
              if (eligiblePrior) {
                const livePath = joinPath(rewrite.dir, liveName)
                const lease = (await this.io.storeGet(`lease:${dest}/${liveName}`)) as { by?: string; holder?: string; until?: number } | undefined
                if (
                  lease &&
                  typeof lease.until === 'number' &&
                  lease.until > this.io.now() &&
                  (lease.by !== me || typeof lease.holder !== 'string' || lease.holder === '' || lease.holder !== this.mark)
                ) {
                  if (isPriorChildBackup) recordRemainingBackup(liveName, m.replaces)
                  continue
                }
                const cur = await this.io.readFile(livePath)
                if (cur !== '' && utf8Length(cur) === liveSize && fnv1a(cur) === m.backupFnv1a) {
                  if (await this.emptyCopy(livePath)) {
                    this.retiredEmpty.add(livePath)
                    parentIndex?.delete(liveName)
                    emptiedInRun?.add(liveName)
                    this.deleteHeldPath(livePath)
                    this.currentScanHeld.delete(livePath)
                    try {
                      await this.io.writeFile(
                        doneFileOf(rewrite.dir, liveName, `${this.mark}g`),
                        journalText({ fates: '', reasons: [], refusals: [], size: 0, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: this.io.now() }),
                      )
                    } catch {
                      // Best-effort retired marker for emptied prior-attempt backup.
                    }
                  } else if (isPriorChildBackup) {
                    recordRemainingBackup(liveName, m.replaces)
                  }
                }
              } else if (isPriorChildBackup) {
                recordRemainingBackup(liveName, m.replaces)
              }
            } catch {
              // Fail closed: keep child guards if a prior-attempt backup could not be inspected or emptied.
              keepAllChildGuards()
            }
          }
        } catch {
          // Fail closed: keep child guards if directory listing failed during backup cleanup.
          keepAllChildGuards()
        }
      }
      return { remainingBackups, remainingBackupTargets }
    }
    const cleanupReconciledAndStaged = async (
      releaseRepopulatedChildGuards: boolean,
    ): Promise<{
      allReconciledEmptied: boolean
      remainingStaged: Set<string>
      unemptiedReconciled: Set<string>
      keepReconciledGuards: Set<string>
    }> => {
      let allReconciledEmptied = true
      const unemptiedReconciled = new Set<string>()
      const keepReconciledGuards = new Set<string>()
      const writeReconciledEmptyRetired = async (name: string): Promise<void> => {
        try {
          await this.io.writeFile(
            doneFileOf(rewrite.dir, name, `${this.mark}d`),
            journalText({ fates: '', reasons: [], refusals: [], size: 0, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: this.io.now() }),
          )
        } catch {
          // Best-effort size-0 retired marker beside emptied reconciled child.
        }
      }
      for (const ref of getReconciledRefs()) {
        const targetPath = joinPath(rewrite.dir, ref.name)
        try {
          const exists = this.io.exists === undefined ? true : await this.io.exists(targetPath)
          const current = exists ? await this.io.readFile(targetPath) : ''
          if (current === '') {
            this.retiredEmpty.add(targetPath)
            this.deleteHeldPath(targetPath)
            this.currentScanHeld.delete(targetPath)
            // Keep the ref.size-pinned `childGuard` mark on an emptied
            // reconciled child so a late write restoring its exact bytes is
            // held by 0.1.3 and dropped by 0.1.4, and write a size-0 retired
            // marker on `${this.mark}d` so both 0.1.3 and 0.1.4 suppress
            // empty-waiting notices and expire the child guard cleanly at 24h.
            if (exists) await writeReconciledEmptyRetired(ref.name)
            keepReconciledGuards.add(ref.name)
            continue
          }
          if (utf8Length(current) !== ref.size || fnv1a(current) !== ref.fnv1a) {
            allReconciledEmptied = false
            const repopulated = parseFile(current)
            const repopulatedOtherParent =
              repopulated.complete && (repopulated.parent === null || baseOf(repopulated.parent) !== rewrite.name)
            if (releaseRepopulatedChildGuards || repopulatedOtherParent) await clearChildGuardMarks(new Set([ref.name]))
            else unemptiedReconciled.add(ref.name)
            continue
          }
        } catch {
          allReconciledEmptied = false
          unemptiedReconciled.add(ref.name)
          continue
        }
        if (await this.emptyCopy(targetPath)) {
          this.retiredEmpty.add(targetPath)
          parentIndex?.delete(ref.name)
          emptiedInRun?.add(ref.name)
          this.deleteHeldPath(targetPath)
          this.currentScanHeld.delete(targetPath)
          await writeReconciledEmptyRetired(ref.name)
          keepReconciledGuards.add(ref.name)
        } else {
          allReconciledEmptied = false
          unemptiedReconciled.add(ref.name)
        }
      }
      const remainingStaged = new Set<string>()
      for (const stagedRef of getStagedRefs()) {
        const res = await safeTruncateStaged(stagedRef, '')
        if (res === 'retry') remainingStaged.add(stagedRef.name)
      }
      return { allReconciledEmptied, remainingStaged, unemptiedReconciled, keepReconciledGuards }
    }
    if (!done && (rewrite.useV2 || doneResult === 'failed-keep')) {
      if (doneResult === 'shadow-wrote') {
        const { allReconciledEmptied, remainingStaged } = await cleanupReconciledAndStaged(false)
        if (allReconciledEmptied && remainingStaged.size === 0) {
          // Only drop backups for reconciled children (whose replacements were
          // materialized standalone with `parent: null` under `v1ShadowNeeded()`);
          // keep backups for any unmodified `parent: P` adopted children until
          // `P` actually retires on disk.
          await cleanupBackups(false)
          const promotedNames = new Set(getRewriteNames())
          await clearTempMarks(promotedNames)
        }
      } else if (doneResult === 'failed-keep' && v1ShadowNeeded() && rewrite.files.every(f => f.text === null)) {
        // Empty unchanged reconciled children and abandoned staged parts first;
        // drop reconciled-child backups and release promoted standalone
        // `tempMarks` ONLY once every reconciled child is confirmed empty (never
        // on digest mismatch / repopulation) and no abandoned staged part
        // remains un-emptied. Because `v1ShadowNeeded()` forced standalone
        // (`parent: null`) materialization of parent leftovers and reconciled
        // replacements, `cleanupBackups(false)` empties only reconciled-child
        // backups while keeping backups for any unmodified `parent: P` adopted
        // children until `P` retires on disk. When stale v1 still has unwritten
        // files (or is torn), keep `tempMarks` on `rewrite.files` so 0.1.3
        // resuming stale v1 cannot duplicate parent leftovers. Keep `childGuard`
        // marks on unmodified adopted children so 0.1.3 resuming stale v1 never
        // truncates them.
        const { allReconciledEmptied, remainingStaged } = await cleanupReconciledAndStaged(false)
        if (allReconciledEmptied && remainingStaged.size === 0) {
          await cleanupBackups(false)
          const v1AllWritten =
            stuckV1Journal !== 'torn' && (stuckV1Journal === undefined || writtenOf(stuckV1Journal).every(Boolean))
          const releasableNames = new Set(v1AllWritten ? getRewriteNames() : getAdoptedNames())
          await clearTempMarks(releasableNames)
        }
      }
      this.recordError(`could not record completion mark for ${path}; keeping parent sending mark until retried`)
      return false
    }
    try {
      if (rewrite.size >= 0) {
        const currentRaw = await this.io.readFile(path)
        const expectedParentDigest = rewrite.sourceFnv1a ?? rewrite.liveDigest
        if (
          currentRaw !== '' &&
          (utf8Length(currentRaw) !== rewrite.size || (expectedParentDigest !== undefined && fnv1a(currentRaw) !== expectedParentDigest))
        ) {
          this.rewrites.delete(path)
          this.recordError(`${path} changed content before it could be emptied; keeping newer content for the next replay`)
          return false
        }
      }
      await this.io.writeFile(path, '')
      parentIndex?.delete(rewrite.name)
    } catch (err) {
      this.recordError(`could not empty ${path} after its replay (its rows landed or are in newer files): ${errorText(err)}`)
      return false
    }
    // Known done from here on, whether or not its done mark was written: the
    // next replay does not wait on it as on a file still being written. Clear
    // standing sending-mark tracking before store cleanup so a stall during
    // storeDelete or unmark never reports a retired source as held.
    this.retiredEmpty.add(path)
    this.rewrites.delete(path)
    this.uncertainSources.delete(path)
    this.deleteHeldPath(path)
    this.currentScanHeld.delete(path)
    for (const w of [...this.before, this]) w.activeSendingMarks.delete(path)
    if (done) {
      if (rewrite.useV2) await this.unmark(rewrite)
      if (!clearedOppositeSlot) clearedOppositeSlot = await clearOppositeSlot()
      const { remainingStaged, unemptiedReconciled, keepReconciledGuards } = await cleanupReconciledAndStaged(wroteDone)
      const { remainingBackups, remainingBackupTargets } = await cleanupBackups(wroteDone)
      const keepChildGuards = new Set([
        ...remainingStaged,
        ...unemptiedReconciled,
        ...keepReconciledGuards,
        ...remainingBackupTargets,
      ])
      if (wroteDone) {
        const promotedNames = new Set(getRewriteNames().filter(n => !remainingStaged.has(n)))
        await clearTempMarks(promotedNames)
        await clearChildGuardMarks(undefined, keepChildGuards)
      } else if (finishedJournal !== undefined && Array.isArray(finishedJournal.files)) {
        const stagedSet = new Set(getStagedNames())
        const reconciledSet = new Set(normalizeReconciled(finishedJournal.reconciled).map(r => r.name))
        const ownPendingSet = new Set(getPendingRefs().map(r => r.name))
        const ownReconciledSet = new Set(getReconciledRefs().map(r => r.name))
        const safeToRelease = new Set(
          finishedJournal.files
            .filter((f): f is string => typeof f === 'string')
            .map(baseOf)
            .filter(
              n =>
                !stagedSet.has(n) &&
                !remainingStaged.has(n) &&
                !reconciledSet.has(n) &&
                !ownPendingSet.has(n) &&
                !ownReconciledSet.has(n),
            ),
        )
        await clearTempMarks(safeToRelease)
        if (!v1ShadowNeeded()) await clearChildGuardMarks(safeToRelease, keepChildGuards)
      }
      for (const key of [rewrite.recordKey, rewrite.v2RecordKey]) {
        try {
          const stored = await readStoreSlot(key)
          if (stored === undefined && !neutralizedKeys.has(key)) continue
          if (
            key === rewrite.v2RecordKey &&
            (remainingStaged.size > 0 || remainingBackups.size > 0 || (!wroteDone && (unemptiedReconciled.size > 0 || getPendingRefs().length > 0)))
          ) {
            continue
          }
          if (stored !== undefined && (await protectsLiveChild(stored))) continue
          if (stored !== undefined && stored !== 'torn' && stored.size === rewrite.size && key === activeKey && !wroteDone) {
            const listed = await dirListing()
            if (listed === null) continue
            const hasDone = [...listed.entries()].some(([n, sz]) => sz > 0 && doneMarkerOf(n, rewrite.name) !== null)
            const hasLiveChild = Array.isArray(stored.files) && stored.files.some(f => typeof f === 'string' && (listed.get(baseOf(f)) ?? 0) > 0)
            if (!hasDone && hasLiveChild) continue
          }
          await this.io.storeDelete(key)
          cachedStore.set(key, undefined)
          neutralizedKeys.delete(key)
        } catch {
          // Leave store key when inspection fails.
        }
      }
    }
    return true
  }

  // A record as writeOut weighs it: a replay's mark is no outcome.
  private static recorded(found: Found | Pending | 'torn' | 'conflict' | undefined): Found | 'torn' | 'conflict' | undefined {
    return found !== undefined && found !== 'torn' && found !== 'conflict' && 'pending' in found ? undefined : found
  }

  // Every file of what is left written: the mark that the file is done, its
  // record marked `retired`, in this writer's own file beside it
  // (`doneFileOf`), written before the file is emptied. On versioned (`v2`)
  // splits, write under `${this.mark}d` so an interrupted or truncated
  // `markDone` never zeros the standing `outcome-done-${this.mark}-` sending
  // guard that 0.1.3 readers rely on; `writeOut` releases the sending mark
  // only after `markDone` and source truncation succeed. Sequence numbers
  // advance strictly past all prior retired done marks and file records of
  // any size beside `rewrite.name` so 0.1.3 readers never pick an older
  // generation's mark across sizes. No other writer writes that file, so no
  // late write of another session's replay takes it away.
  private async markDone(
    rewrite: Rewrite,
    storeRecords?: readonly (Partial<Journal> | 'torn')[],
    parentIndex?: RunParentIndex,
    fallbackV1Shadow = false,
    extraRetiredAccountedKeys?: ReadonlySet<string>,
    extraRetiredDeliverableRefs?: readonly StagedFile[],
  ): Promise<'wrote' | 'shadow-wrote' | 'failed-keep' | 'failed-empty-ok'> {
    const anySizeSource: Source = { ...rewrite, size: -1, fnv1a: undefined, strictFnv1a: undefined, live: false }
    const currentFiles = [...rewrite.files.map(f => baseOf(f.path)), ...(rewrite.adoptedFiles ?? [])]
    const seenFiles = new Set(currentFiles)
    const carriedChildren: string[] = []
    const entryNames = new Set<string>()
    const liveSizes = new Map<string, number>()
    let safeWithoutDoneMark = false
    try {
      const entries = await this.io.listDir(rewrite.dir)
      for (const e of entries) {
        entryNames.add(e.name)
        if ((e.kind === undefined || e.kind === 'file') && e.size > 0) liveSizes.set(e.name, e.size)
      }
      // Never carry aborted staged replacement files or pre-dispatch backups into the retired mark.
      for (const staged of rewrite.stagedFiles ?? []) {
        if (staged.name !== '') seenFiles.add(baseOf(staged.name))
      }
      for (const backup of rewrite.backupFiles ?? []) {
        if (backup.name !== '') seenFiles.add(baseOf(backup.name))
      }
      // Only suppress a reconciled filename from `carriedChildren` when the
      // file is empty or still matches the recorded `{ size, fnv1a }` digest.
      // If a newer generation repopulated the same name and still names this
      // parent, preserve it in `carriedChildren` so `parentFate` never drops it.
      for (const ref of rewrite.reconciledFiles ?? []) {
        if (seenFiles.has(ref.name)) continue
        const curSize = liveSizes.get(ref.name)
        if (curSize === undefined) {
          seenFiles.add(ref.name)
          continue
        }
        const curRaw = await this.io.readFile(joinPath(rewrite.dir, ref.name))
        if (curRaw === '' || (utf8Length(curRaw) === ref.size && fnv1a(curRaw) === ref.fnv1a)) {
          seenFiles.add(ref.name)
        } else {
          const parsedNew = parseFile(curRaw)
          if (parsedNew.complete && parsedNew.parent !== null && baseOf(parsedNew.parent) === rewrite.name) {
            seenFiles.add(ref.name)
            carriedChildren.push(ref.name)
          }
        }
      }
      const doneAll = await this.doneMarksAll(anySizeSource, entries)
      let maxSeq = rewrite.seq
      let sawTorn = doneAll.torn
      const priorJournals: Partial<Journal>[] = [...doneAll.records]
      const addStoreEntry = (val: unknown): void => {
        if (isClearedSlot(val)) return
        if (val === 'torn' || typeof val !== 'object' || val === null || Array.isArray(val)) {
          sawTorn = true
          return
        }
        priorJournals.push(val as Partial<Journal>)
      }
      if (storeRecords !== undefined) {
        for (const val of storeRecords) addStoreEntry(val)
      } else {
        for (const key of [rewrite.recordKey, rewrite.v2RecordKey]) {
          addStoreEntry(await this.io.storeGet(key))
        }
      }
      for (const file of [...rewrite.recordFiles, ...rewrite.v2RecordFiles]) {
        if (!entryNames.has(baseOf(file))) continue
        const text = await this.io.readFile(file)
        if (text === '') continue
        const kept = journalOf(text)
        if (kept === 'torn') sawTorn = true
        else if (kept !== undefined) priorJournals.push(kept)
      }
      for (const r of priorJournals) {
        maxSeq = Math.max(maxSeq, seqOf(r))
        const differentDigest =
          rewrite.sourceFnv1a !== undefined &&
          typeof r.sourceFnv1a === 'string' &&
          r.sourceFnv1a !== '' &&
          r.sourceFnv1a !== rewrite.sourceFnv1a
        const supersededDifferentV1 =
          (rewrite.supersedesV1 !== undefined && matchesSupersededV1(r, rewrite.supersedesV1)) ||
          (rewrite.sourceFnv1a !== undefined &&
            (typeof r.sourceFnv1a !== 'string' || r.sourceFnv1a === '') &&
            (r.fates !== rewrite.fates || !sameNames(Array.isArray(r.files) ? r.files : [], currentFiles)))
        if (r.size !== rewrite.size || r.retired === true || differentDigest || supersededDifferentV1) {
          const priorReconciled = new Map(normalizeReconciled(r.reconciled).map(rec => [rec.name, rec]))
          const candidates: string[] = []
          if (Array.isArray(r.files)) {
            for (const entry of r.files) {
              if (typeof entry === 'string') candidates.push(baseOf(entry))
            }
          }
          for (const pend of normalizeReconciled(r.pendingReconcile, true)) {
            if (pend.name !== '') candidates.push(baseOf(pend.name))
          }
          for (const base of candidates) {
            if (base === '' || base === rewrite.name || seenFiles.has(base) || !liveSizes.has(base)) continue
            const rec = priorReconciled.get(base)
            if (rec !== undefined) {
              const curRaw = await this.io.readFile(joinPath(rewrite.dir, base))
              if (curRaw === '' || (utf8Length(curRaw) === rec.size && fnv1a(curRaw) === rec.fnv1a)) {
                seenFiles.add(base)
                continue
              }
            }
            seenFiles.add(base)
            carriedChildren.push(base)
          }
        }
      }
      if (sawTorn) {
        const tornCompanions = groupCompanions(entries)
        for (const [n, sz] of liveSizes) {
          if (n === rewrite.name || seenFiles.has(n) || kindOf(n) === null) continue
          const info = await this.readParentInfo(rewrite.dir, n, sz, parentIndex)
          if (info.state === 'oversized' || info.state === 'error' || info.state === 'empty') return 'failed-keep'
          if (info.state === 'ok' && info.complete && info.parent === rewrite.name) {
            const m = await this.marksDetailed({ ...rewrite, name: n, size: sz, live: true }, tornCompanions.get(n) ?? [])
            if (m.backup === true && m.replaces === rewrite.name) continue
            seenFiles.add(n)
            carriedChildren.push(n)
          }
        }
      }
      // Without a durable retired done mark, emptying a v1 parent is only safe
      // when no prior/torn done mark shadows the v1 journal and every existing
      // store/file record already lists all current children (so 0.1.3 readers
      // inspecting the emptied parent never drop a newly written child).
      const allPriorListCurrent = priorJournals.every(
        r => Array.isArray(r.files) && currentFiles.every(f => r.files!.some(e => typeof e === 'string' && baseOf(e) === f)),
      )
      safeWithoutDoneMark =
        !rewrite.useV2 &&
        !rewrite.preserveUnlistedChildren &&
        doneAll.records.length === 0 &&
        !sawTorn &&
        carriedChildren.length === 0 &&
        allPriorListCurrent
      rewrite.seq = maxSeq + 1
    } catch {
      return 'failed-keep'
    }
    const deliverableFiles = [...currentFiles, ...carriedChildren]
    const reconciledMarks = (rewrite.reconciledFiles ?? []).filter(r => !currentFiles.includes(r.name) && !carriedChildren.includes(r.name))
    const deliverableSet = new Set(deliverableFiles)
    const unverifiedAdoptedNow = [...new Set((rewrite.unverifiedAdoptedFiles ?? []).filter(n => deliverableSet.has(n)))]
    const diffGenAdoptedNow = [...new Set((rewrite.diffGenAdoptedFiles ?? []).filter(n => deliverableSet.has(n)))]
    const unverifiedAdoptedNowSet = new Set(unverifiedAdoptedNow)
    const retiredDeliverableRefs: StagedFile[] = []
    const seenRetiredRefNames = new Set<string>()
    for (const dRef of extraRetiredDeliverableRefs ?? []) {
      if (seenRetiredRefNames.has(dRef.name)) continue
      seenRetiredRefNames.add(dRef.name)
      retiredDeliverableRefs.push(dRef)
    }
    if (unverifiedAdoptedNowSet.size > 0 && rewrite.deliverableRefs !== undefined) {
      for (const dRef of rewrite.deliverableRefs) {
        if (!unverifiedAdoptedNowSet.has(dRef.name) || seenRetiredRefNames.has(dRef.name)) continue
        if (dRef.fnv1a === '' || dRef.size <= 0) continue
        seenRetiredRefNames.add(dRef.name)
        retiredDeliverableRefs.push(dRef)
      }
    }
    // Keep reconciled basenames in `files` alongside exact `{ size, fnv1a }`
    // digests in `reconciled`: 0.1.3 readers then never drop a child repopulated
    // after retirement, while 0.1.4 readers revalidate the digest to drop an
    // unchanged stale copy and deliver a repopulated one.
    const allFiles = [...deliverableFiles, ...reconciledMarks.map(r => r.name)]
    if (deliverableFiles.some(n => kindOf(n) !== 'rejected')) rewrite.waits = true
    const { size, waits, seq } = rewrite
    const { fates, reasons, refusals } = rewrite
    const retiredAccountedKeys = rewrite.emitRetiredAccountedKeys
      ? [...new Set([...(rewrite.accountedRowKeys ?? []), ...(extraRetiredAccountedKeys ?? [])])]
      : []
    const journal: Journal = {
      fates,
      reasons,
      refusals,
      size,
      ...(rewrite.sourceFnv1a ? { sourceFnv1a: rewrite.sourceFnv1a } : {}),
      ...(rewrite.sourceFnv1a && rewrite.legacyResumed === true ? { legacyResumed: true } : {}),
      ...(rewrite.sourceFnv1a && rewrite.legacyResumed === true && rewrite.legacyPartsVerified === true
        ? { legacyPartsVerified: true }
        : {}),
      waits,
      seq,
      files: allFiles,
      written: allFiles.map(() => true),
      retired: true,
      retiredAt: this.io.now(),
      ...(unverifiedAdoptedNow.length > 0 ? { unverifiedAdopted: unverifiedAdoptedNow } : {}),
      ...(diffGenAdoptedNow.length > 0 ? { diffGenAdopted: diffGenAdoptedNow } : {}),
      ...(reconciledMarks.length > 0 ? { reconciled: reconciledMarks } : {}),
      ...(rewrite.guardAttempt ? { attempt: rewrite.guardAttempt } : {}),
      ...(rewrite.guardAttempts && rewrite.guardAttempts.length > 0 ? { attempts: rewrite.guardAttempts } : {}),
      ...(retiredAccountedKeys.length > 0 ? { accountedKeys: retiredAccountedKeys } : {}),
      ...(rewrite.skippedRowKeys !== undefined && rewrite.skippedRowKeys.length > 0 ? { skippedRowKeys: rewrite.skippedRowKeys } : {}),
      ...(rewrite.landedRowKeys !== undefined && rewrite.landedRowKeys.length > 0 ? { landedRowKeys: rewrite.landedRowKeys } : {}),
      ...(retiredDeliverableRefs.length > 0 ? { deliverableRefs: retiredDeliverableRefs } : {}),
      ...(rewrite.preserveUnlistedChildren === true ? { preserveUnlistedChildren: true } : {}),
      ...(rewrite.stampedIds !== undefined ? { stampedIds: rewrite.stampedIds } : {}),
    }
    try {
      await this.io.writeFile(doneFileOf(rewrite.dir, rewrite.name, rewrite.useV2 ? `${this.mark}d` : this.mark), journalText(journal))
      return 'wrote'
    } catch {
      // If a stale v1 store entry could neither be deleted nor neutralized and
      // writing `outcome-done-<mark>d-` failed, shadow stale v1 in an available
      // v1 companion file (`outcome-` / `outcome-b-`) with `retired: true` and
      // `allFiles` so 0.1.3 readers prefer this retired record over stale v1.
      if (rewrite.useV2 && fallbackV1Shadow) {
        for (const candidate of rewrite.recordFiles) {
          try {
            const existingText = !entryNames.has(baseOf(candidate)) ? '' : await this.io.readFile(candidate)
            if (existingText !== '') {
              const existing = journalOf(existingText)
              if (existing === 'torn') continue
              if (existing !== undefined && existing.retired === true) {
                if (
                  existing.size === rewrite.size &&
                  existing.fates === rewrite.fates &&
                  sameNames(Array.isArray(existing.files) ? existing.files : [], allFiles) &&
                  (rewrite.preserveUnlistedChildren !== true || existing.preserveUnlistedChildren === true)
                ) {
                  return 'shadow-wrote'
                }
                continue
              }
              if (
                existing !== undefined &&
                existing.size !== rewrite.size &&
                Array.isArray(existing.files) &&
                existing.files.some(f => typeof f === 'string' && liveSizes.has(baseOf(f)))
              ) {
                continue
              }
            }
            await this.io.writeFile(candidate, journalText(journal))
            return 'shadow-wrote'
          } catch {
            // Try next v1 companion slot.
          }
        }
      }
      return safeWithoutDoneMark ? 'failed-empty-ok' : 'failed-keep'
    }
  }

  // Before any of a file's rows go: the mark that this writer sends them, in
  // its own file beside it (`doneFileOf`), which tells a writer that finds no
  // outcome recorded that one may yet be (`backfillRun`), and which no other
  // writer writes over or empties. Then the record and the marks read again:
  // another writer's outcome or done mark, the file emptied, or (unless
  // /bqaa-backfill force asked for it afresh) another writer's mark, and none
  // of it goes from here, this writer's own mark let go. False when the mark
  // cannot be written (no later writer could tell then: none goes), or another
  // writer has the file. Where the mark's write fails, or reading the record
  // or the marks back does (which throws), the mark, perhaps written in part,
  // is let go too (best effort): none of the file went under it.
  private async markSending(
    path: string,
    source: Source,
    trigger: BackfillReport['trigger'],
    report: BackfillReport,
    supersededUnaccounted?: Partial<Journal>,
    allowStagedFor?: string,
    supersededConflictV2?: Partial<Journal>,
  ): Promise<boolean> {
    const ownUncertain = this.uncertainSources.get(path) === source.size
    if (trigger !== 'force' && ownUncertain) {
      this.noteHeld(
        report,
        trigger,
        `a replay of ${source.name} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`,
        path,
      )
      return false
    }
    const donePath = doneFileOf(source.dir, source.name, this.mark)
    this.activeSendingMarks.set(path, { path, name: source.name, dir: source.dir, trigger, size: source.size })
    try {
      const markPayload = { size: source.size, sending: true, ...(this.exitReplay !== null ? { uncertain: true } : {}), by: this.mark }
      await this.io.writeFile(donePath, sealFile(`${JSON.stringify(markPayload)}\n`))
    } catch (err) {
      const released = await this.unmark(source)
      if (!released) {
        try {
          const remaining = await this.io.readFile(donePath)
          if (remaining === '') this.activeSendingMarks.delete(path)
        } catch {
          // Keep activeSendingMarks on unreadable/failed release so exit notice fails closed.
        }
      }
      report.held ??= diagnostic(`could not mark the replay of ${source.name} before sending, so none of it is sent: ${errorText(err)}`)
      return false
    }
    try {
      // The marks as readJournal read them, before its last look at the done
      // marks, so no mark let go meanwhile (by a writer that finished the
      // file) is taken for no writer. With a record cut off part-way, which
      // comes with no marks, they are read now, and the done marks once more
      // after them.
      const ignoreSupersededDone = supersededUnaccounted?.retired === true ? supersededUnaccounted : undefined
      const rawRead = await this.readJournal(source, undefined, undefined, undefined, ignoreSupersededDone)
      let read = rawRead
      const ignoreOwnPreSend = !ownUncertain && this.exitReplay === null
      if (
        rawRead === 'conflict' ||
        (rawRead !== undefined &&
          rawRead !== 'torn' &&
          !('pending' in rawRead) &&
          ((typeof rawRead.journal.sourceFnv1a === 'string' && rawRead.journal.sourceFnv1a !== '') ||
            (rawRead.filed === true && rawRead.journal.retired === true)))
      ) {
        read = (await this.readLiveJournal(path, source, undefined, rawRead, ignoreSupersededDone, ignoreOwnPreSend)).found
      }
      let found = Writer.recorded(read)
      if (
        (trigger === 'force' || supersededUnaccounted?.retired === true) &&
        found !== undefined &&
        found !== 'torn' &&
        found !== 'conflict' &&
        (Writer.matchesSupersededRecord(found.journal, supersededUnaccounted) ||
          (trigger === 'force' && found.v2 === true && Writer.matchesConflictV2Snapshot(found.journal, supersededConflictV2)))
      ) {
        found = undefined
      }
      const isOther = (by: string): boolean => by !== this.mark || ownUncertain
      let others: string[] = []
      let othersActive: string[] = []
      let othersCertain: string[] = []
      let otherUncertain = ownUncertain
      if (read === 'torn' || read === 'conflict') {
        const detailed = await this.marksDetailed(source)
        others = detailed.by.filter(isOther)
        othersActive = detailed.activeBy.filter(by => by !== this.mark)
        othersCertain = detailed.nonUncertainBy.filter(by => by !== this.mark)
        otherUncertain ||= detailed.uncertain
        if (read === 'torn') {
          const last = await this.doneMarks(source, await this.io.listDir(source.dir), ignoreSupersededDone)
          if (last.done !== undefined) {
            const candidate: Found = { journal: last.done, filed: true }
            const checked = (await this.readLiveJournal(path, source, undefined, candidate, ignoreSupersededDone, ignoreOwnPreSend)).found
            if (checked !== undefined) found = Writer.recorded(checked)
          }
        }
      } else if (read !== undefined && 'pending' in read) {
        const ignoreStaged =
          allowStagedFor !== undefined &&
          read.stagedFor === allowStagedFor &&
          read.uncertain !== true &&
          (read.nonStagedBy ?? []).every(by => by === this.mark)
        others = (ignoreStaged ? (read.nonStagedBy ?? []) : read.pending).filter(isOther)
        othersActive = (ignoreStaged ? (read.nonStagedBy ?? []) : (read.activeBy ?? [])).filter(by => by !== this.mark)
        othersCertain = (ignoreStaged ? (read.nonStagedBy ?? []) : (read.nonUncertainBy ?? [])).filter(by => by !== this.mark)
        otherUncertain ||= read.uncertain === true
      }
      const another = trigger !== 'force' && others.length > 0
      const conflicted = trigger !== 'force' && found === 'conflict'
      if ((found !== undefined && found !== 'torn' && found !== 'conflict') || another || conflicted || (await this.io.readFile(path)) === '') {
        if (conflicted) {
          this.noteHeld(
            report,
            trigger,
            `conflicting replay records exist for ${source.name}; /bqaa-backfill force replays the file afresh`,
            path,
            othersActive.length > 0,
            othersCertain.length > 0,
          )
        } else if (another && (found === undefined || found === 'torn' || found === 'conflict')) {
          const hasForeignActive = othersActive.length > 0
          const hasCertainActive = othersCertain.length > 0
          const msg =
            !hasCertainActive && otherUncertain
              ? `a replay of ${source.name} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`
              : `another session is replaying ${source.name}; if it stopped, /bqaa-backfill force replays the file afresh`
          this.noteHeld(report, trigger, msg, path, hasForeignActive, hasCertainActive)
        }
        await this.unmark(source)
        return false
      }
      return true
    } catch (err) {
      await this.unmark(source)
      throw err
    }
  }

  private async hasActiveForeignMark(
    source: Source,
    entries?: readonly { name: string; kind?: string; size: number }[],
  ): Promise<{ mayBeActive: boolean; activeCertain: boolean }> {
    try {
      const { activeBy, nonUncertainBy } = await this.marksDetailed(source, entries)
      return {
        mayBeActive: activeBy.some(by => by !== this.mark),
        activeCertain: nonUncertainBy.some(by => by !== this.mark),
      }
    } catch {
      // Cannot inspect standing marks while holding on torn/conflict: keep
      // the owner-stopped + lease-expired qualification on headless notices.
      return { mayBeActive: true, activeCertain: true }
    }
  }

  // The writers whose marks stand beside `source`, read from its directory
  // (`entries`, when it was just listed), plus `activeBy` (standing marks from
  // non-self sessions including pre-dispatch uncertain and torn marks) and
  // `nonUncertainBy` (complete non-uncertain marks whose owner may still be
  // live). An emptied mark, which its writer let go, is not read. A mark that
  // cannot be read, or a directory that cannot be listed, throws: it is never
  // taken for none.
  private async marksDetailed(
    source: Source,
    entries?: readonly { name: string; kind?: string; size: number }[],
  ): Promise<{
    by: string[]
    activeBy: string[]
    nonUncertainBy: string[]
    nonStagedBy: string[]
    uncertain: boolean
    stagedFor?: string
    stagedForSize?: number
    childGuard?: boolean
    replaces?: string
    attempts?: string[]
    backup?: boolean
    v1SkippedBackup?: boolean
    backupForSize?: number
    backupForFnv1a?: string
    backupFnv1a?: string
  }> {
    const by: string[] = []
    const activeBy: string[] = []
    const nonUncertainBy: string[] = []
    const nonStagedBy: string[] = []
    let uncertain = false
    let stagedFor: string | undefined
    let stagedForSize: number | undefined
    let childGuard = false
    let replaces: string | undefined
    let replacesConflict = false
    let stagedConflict = false
    const attemptsSet = new Set<string>()
    let backup = false
    let v1SkippedBackup = false
    let backupForSize: number | undefined
    let backupForSizeConflict = false
    let backupForFnv1a: string | undefined
    let backupForFnv1aConflict = false
    let backupFnv1a: string | undefined
    let backupFnv1aConflict = false
    for (const entry of entries ?? (await this.io.listDir(source.dir))) {
      if (entry.kind !== undefined && entry.kind !== 'file') continue
      const writer = markerOf(entry.name, source.name)
      if (writer === null || entry.size === 0) continue
      const raw = await this.io.readFile(joinPath(source.dir, entry.name))
      if (markStands(raw, source.size)) {
        by.push(writer)
        activeBy.push(writer)
        const parsed = journalOf(raw) as
          | {
              uncertain?: unknown
              stagedFor?: unknown
              stagedForSize?: unknown
              childGuard?: unknown
              replaces?: unknown
              attempt?: unknown
              backup?: unknown
              v1SkippedBackup?: unknown
              backupForSize?: unknown
              backupForFnv1a?: unknown
              backupFnv1a?: unknown
            }
          | 'torn'
          | undefined
        if (parsed !== undefined && parsed !== 'torn') {
          const isStagedMark = typeof parsed.stagedFor === 'string' && parsed.stagedFor !== ''
          if (parsed.uncertain === true) uncertain = true
          else if (!isStagedMark) nonUncertainBy.push(writer)
          if (isStagedMark) {
            const p = baseOf(parsed.stagedFor as string)
            if (stagedFor === undefined) stagedFor = p
            else if (stagedFor !== p) stagedConflict = true
            if (typeof parsed.stagedForSize === 'number' && Number.isFinite(parsed.stagedForSize) && parsed.stagedForSize > 0) {
              if (stagedForSize === undefined) stagedForSize = parsed.stagedForSize
              else if (stagedForSize !== parsed.stagedForSize) stagedConflict = true
            }
            if (parsed.childGuard === true) childGuard = true
            if (typeof parsed.replaces === 'string' && parsed.replaces !== '') {
              const rep = baseOf(parsed.replaces)
              if (replaces === undefined) replaces = rep
              else if (replaces !== rep) replacesConflict = true
            }
            if (typeof parsed.attempt === 'string' && parsed.attempt !== '') attemptsSet.add(parsed.attempt)
            if (parsed.backup === true) backup = true
            if (parsed.v1SkippedBackup === true) v1SkippedBackup = true
            if (typeof parsed.backupForSize === 'number' && Number.isFinite(parsed.backupForSize) && parsed.backupForSize > 0) {
              if (backupForSize === undefined) backupForSize = parsed.backupForSize
              else if (backupForSize !== parsed.backupForSize) backupForSizeConflict = true
            }
            if (typeof parsed.backupForFnv1a === 'string' && parsed.backupForFnv1a !== '') {
              if (backupForFnv1a === undefined) backupForFnv1a = parsed.backupForFnv1a
              else if (backupForFnv1a !== parsed.backupForFnv1a) backupForFnv1aConflict = true
            }
            if (typeof parsed.backupFnv1a === 'string' && parsed.backupFnv1a !== '') {
              if (backupFnv1a === undefined) backupFnv1a = parsed.backupFnv1a
              else if (backupFnv1a !== parsed.backupFnv1a) backupFnv1aConflict = true
            }
          } else {
            nonStagedBy.push(writer)
          }
        } else {
          nonStagedBy.push(writer)
        }
      }
    }
    const cleanStagedFor = stagedConflict ? undefined : stagedFor
    const cleanStagedForSize = stagedConflict ? undefined : stagedForSize
    const cleanReplaces = stagedConflict || replacesConflict ? undefined : replaces
    const cleanAttempts = stagedConflict || attemptsSet.size === 0 ? undefined : [...attemptsSet]
    const cleanBackupForSize = stagedConflict || backupForSizeConflict ? undefined : backupForSize
    const cleanBackupForFnv1a = stagedConflict || backupForFnv1aConflict ? undefined : backupForFnv1a
    const cleanBackupFnv1a = stagedConflict || backupFnv1aConflict ? undefined : backupFnv1a
    return {
      by,
      activeBy,
      nonUncertainBy,
      nonStagedBy,
      uncertain,
      ...(cleanStagedFor !== undefined ? { stagedFor: cleanStagedFor } : {}),
      ...(cleanStagedFor !== undefined && cleanStagedForSize !== undefined ? { stagedForSize: cleanStagedForSize } : {}),
      ...(cleanStagedFor !== undefined && childGuard ? { childGuard: true } : {}),
      ...(cleanStagedFor !== undefined && cleanReplaces !== undefined ? { replaces: cleanReplaces } : {}),
      ...(cleanStagedFor !== undefined && cleanAttempts !== undefined ? { attempts: cleanAttempts } : {}),
      ...(cleanStagedFor !== undefined && backup ? { backup: true } : {}),
      ...(cleanStagedFor !== undefined && backup && v1SkippedBackup ? { v1SkippedBackup: true } : {}),
      ...(cleanStagedFor !== undefined && backup && cleanBackupForSize !== undefined ? { backupForSize: cleanBackupForSize } : {}),
      ...(cleanStagedFor !== undefined && backup && cleanBackupForFnv1a !== undefined ? { backupForFnv1a: cleanBackupForFnv1a } : {}),
      ...(cleanStagedFor !== undefined && backup && cleanBackupFnv1a !== undefined ? { backupFnv1a: cleanBackupFnv1a } : {}),
    }
  }

  // Discovers every live child that a forced replay of `source` may reconcile,
  // adopt, or defer, so `placeChildGuards` can protect them with 0.1.3-honored
  // sending marks BEFORE `backfillFile` dispatches any HTTP request. Returns
  // `null` on any listing or read error so the caller fails closed.
  private async discoverLiveChildrenForForce(
    source: Source,
    c: Config,
    parentIndex?: RunParentIndex,
    includeUnreferencedChildren = false,
  ): Promise<{
    targets: Map<string, number>
    expectedParents: Set<string>
    entries: readonly { name: string; kind?: string; size: number }[]
  } | null> {
    let entries: readonly { name: string; kind?: string; size: number }[]
    try {
      entries = await this.io.listDir(source.dir)
    } catch {
      return null
    }
    const companionsBySource = groupCompanions(entries)
    const listed = new Map<string, number>()
    for (const e of entries) {
      if (e.kind === undefined || e.kind === 'file') listed.set(e.name, e.size)
    }
    const candidateJournals: (Partial<Journal> | 'torn')[] = []
    for (const key of [source.recordKey, source.v2RecordKey]) {
      try {
        const val = await this.io.storeGet(key)
        if (isClearedSlot(val)) continue
        if (typeof val === 'object' && val !== null && !Array.isArray(val)) candidateJournals.push(val as Partial<Journal>)
        else candidateJournals.push('torn')
      } catch {
        return null
      }
    }
    for (const file of [...source.recordFiles, ...source.v2RecordFiles]) {
      const fileName = baseOf(file)
      if ((listed.get(fileName) ?? 0) === 0) continue
      try {
        const txt = await this.io.readFile(file)
        if (txt !== '') {
          const kept = journalOf(txt)
          if (kept !== undefined) candidateJournals.push(kept)
        }
      } catch {
        return null
      }
    }
    try {
      const doneAll = await this.doneMarksAll({ ...source, live: false }, companionsBySource.get(source.name) ?? [])
      for (const d of doneAll.records) candidateJournals.push(d)
      if (doneAll.torn) candidateJournals.push('torn')
    } catch {
      return null
    }
    const candidateNames = new Set<string>()
    const backupNames = new Set<string>()
    const maxAdoptedSeq = new Map<string, number>()
    const maxStagedSeq = new Map<string, number>()
    let sawTorn = false
    for (const j of candidateJournals) {
      if (j === 'torn') {
        sawTorn = true
        continue
      }
      if (j.size !== source.size) continue
      const jSeq = seqOf(j)
      for (const staged of normalizeStaged(j.stagedFiles)) {
        maxStagedSeq.set(staged, Math.max(maxStagedSeq.get(staged) ?? -1, jSeq))
      }
      for (const b of normalizeBackups(j.backupFiles)) {
        backupNames.add(b.name)
      }
      if (Array.isArray(j.files)) {
        for (const f of j.files) {
          if (typeof f === 'string' && f !== '') {
            const base = baseOf(f)
            candidateNames.add(base)
            maxAdoptedSeq.set(base, Math.max(maxAdoptedSeq.get(base) ?? -1, jSeq))
          }
        }
      }
      if (Array.isArray(j.adopted)) {
        for (const f of j.adopted) {
          if (typeof f === 'string' && f !== '') {
            const base = baseOf(f)
            candidateNames.add(base)
            maxAdoptedSeq.set(base, Math.max(maxAdoptedSeq.get(base) ?? -1, jSeq))
          }
        }
      }
      for (const ref of normalizeReconciled(j.pendingReconcile, true)) candidateNames.add(ref.name)
      for (const ref of normalizeReconciled(j.reconciled)) candidateNames.add(ref.name)
    }
    const stagedNames = new Set<string>()
    for (const [staged, sSeq] of maxStagedSeq) {
      if (sSeq > (maxAdoptedSeq.get(staged) ?? -1)) stagedNames.add(staged)
    }
    if (sawTorn || includeUnreferencedChildren) {
      for (const [n, sz] of listed) {
        if (sz <= 0 || n === source.name || candidateNames.has(n) || stagedNames.has(n) || backupNames.has(n) || kindOf(n) === null || sz > HOST_FILE_BYTES) continue
        const info = await this.readParentInfo(source.dir, n, sz, parentIndex)
        if (info.state === 'error' || info.state === 'empty') return null
        if (info.state === 'ok' && info.complete && info.parent === source.name) candidateNames.add(n)
      }
    }
    const targets = new Map<string, number>()
    const expectedParents = new Set<string>()
    for (const childName of candidateNames) {
      if (childName === source.name || stagedNames.has(childName) || backupNames.has(childName)) continue
      const childSize = listed.get(childName) ?? 0
      if (childSize <= 0) continue
      let hasParentHeader = false
      if (childSize <= HOST_FILE_BYTES) {
        const info = await this.readParentInfo(source.dir, childName, childSize, parentIndex)
        if (info.state === 'error' || info.state === 'empty') return null
        if (info.state === 'ok' && info.complete && info.parent !== null && info.parent !== source.name) continue
        if (info.state === 'ok' && info.complete && info.parent === source.name) hasParentHeader = true
      }
      const childPath = joinPath(source.dir, childName)
      try {
        const childSource = sourceFor(source.dir, childName, childSize, c)
        const childCompanions = companionsBySource.get(childName) ?? []
        const childDone = await this.doneMarksAll(childSource, childCompanions)
        if (!childDone.torn && childDone.records.length > 0) {
          const hasExplicitDigest = childDone.records.some(r => typeof r.sourceFnv1a === 'string' && r.sourceFnv1a !== '')
          if (!hasExplicitDigest) continue
          const curRaw = await this.io.readFile(childPath)
          if (curRaw === '' || Writer.matchesDoneMarks(childDone.records, fnv1a(curRaw))) continue
        }
        const existingMarks = await this.marksDetailed(childSource, childCompanions)
        if (
          (existingMarks.stagedFor === source.name && existingMarks.childGuard !== true) ||
          (existingMarks.backup === true && existingMarks.replaces === source.name)
        ) {
          continue
        }
      } catch {
        return null
      }
      targets.set(childPath, childSize)
      if (hasParentHeader) expectedParents.add(childName)
    }
    return { targets, expectedParents, entries }
  }

  // Places 0.1.3-honored `outcome-done-${this.mark}g-<child>` sending guards on
  // each live child in `targets` before a forced parent replay sends rows or
  // checkpoints a v2 journal, binding each guard to `attempt` and collecting
  // any prior standing `childGuard` attempt tokens observed on those children.
  // Using a dedicated `g` suffix ensures guards never overwrite the writer's
  // own retired or uncertain marks on the child while still matching 0.1.3's
  // `markerOf` (`[0-9a-z]+`). On any write failure, rolls back newly placed
  // guards and returns `null` so the caller fails closed.
  private async placeChildGuards(
    dir: string,
    parentName: string,
    parentSize: number,
    targets: ReadonlyMap<string, number>,
    attempt: string,
    existing?: Map<string, number>,
    entries?: readonly { name: string; kind?: string; size: number }[],
  ): Promise<{ placed: Map<string, number>; newlyPlaced: string[]; prevMarks: Map<string, string>; priorAttempts: string[] } | null> {
    const placed = new Map<string, number>(existing ?? [])
    const newlyPlaced: string[] = []
    const prevMarks = new Map<string, string>()
    const priorAttemptsSet = new Set<string>()
    const guardMark = `${this.mark}g`
    try {
      const dirEntries = entries ?? (await this.io.listDir(dir))
      const companionsBySource = groupCompanions(dirEntries)
      for (const [childPath, childSize] of targets) {
        if (childSize <= 0) continue
        const childName = baseOf(childPath)
        for (const entry of companionsBySource.get(childName) ?? []) {
          if (entry.kind !== undefined && entry.kind !== 'file') continue
          if (entry.size === 0 || markerOf(entry.name, childName) === null) continue
          const rawExisting = await this.io.readFile(joinPath(dir, entry.name))
          if (!markStands(rawExisting, childSize)) continue
          const parsedExisting = journalOf(rawExisting) as
            | { stagedFor?: unknown; stagedForSize?: unknown; childGuard?: unknown; attempt?: unknown }
            | 'torn'
            | undefined
          if (
            parsedExisting !== undefined &&
            parsedExisting !== 'torn' &&
            parsedExisting.childGuard === true &&
            typeof parsedExisting.stagedFor === 'string' &&
            baseOf(parsedExisting.stagedFor) === parentName &&
            parsedExisting.stagedForSize === parentSize &&
            typeof parsedExisting.attempt === 'string' &&
            parsedExisting.attempt !== ''
          ) {
            priorAttemptsSet.add(parsedExisting.attempt)
          }
        }
        let prevMarkText = ''
        const markPath = doneFileOf(dir, childName, guardMark)
        if (this.io.exists === undefined || (await this.io.exists(markPath))) {
          const curRaw = await this.io.readFile(markPath)
          if (curRaw !== '' && markStands(curRaw, childSize)) {
            const parsed = journalOf(curRaw) as
              | { stagedFor?: unknown; stagedForSize?: unknown; childGuard?: unknown; attempt?: unknown }
              | 'torn'
              | undefined
            if (
              parsed !== undefined &&
              parsed !== 'torn' &&
              parsed.childGuard === true &&
              typeof parsed.stagedFor === 'string' &&
              baseOf(parsed.stagedFor) === parentName &&
              parsed.stagedForSize === parentSize
            ) {
              if (parsed.attempt === attempt) {
                placed.set(childPath, childSize)
                continue
              }
              prevMarkText = curRaw
            }
          }
        }
        prevMarks.set(childPath, prevMarkText)
        await this.io.writeFile(
          markPath,
          sealFile(
            `${JSON.stringify({ size: childSize, sending: true, by: guardMark, stagedFor: parentName, stagedForSize: parentSize, childGuard: true, attempt })}\n`,
          ),
        )
        placed.set(childPath, childSize)
        newlyPlaced.push(childPath)
      }
      return { placed, newlyPlaced, prevMarks, priorAttempts: [...priorAttemptsSet] }
    } catch {
      for (const childPath of newlyPlaced) {
        try {
          await this.io.writeFile(doneFileOf(dir, baseOf(childPath), guardMark), prevMarks.get(childPath) ?? '')
        } catch {
          // Best-effort rollback of newly placed child guards.
        }
      }
      return null
    }
  }

  // Durably stages skipped-row stashes (`v1skip-<id>-<parentName>`) for ONLY
  // the rows of `parentName` that shipped `0.1.3` would skip if it resumed
  // `effUnwrittenV1` (an unretired earlier-digest same-size `v1` checkpoint
  // with both a live written child and an unwritten part). Stored outside
  // `0.1.3`'s `spill|retry|rejected` replay namespace so legacy `/bqaa-backfill
  // force` never delivers skipped rows prematurely while `parentName` is still
  // live or held by another session's lease. Also records exact on-disk
  // fingerprints of already-written earlier-generation v1 children so `0.1.4`
  // can automatically finish any unwritten parts if `0.1.3` advances `v1`
  // partway and stops. Idempotent across repeated hold passes, does not touch
  // `v2` store or `outcome2-` files, and rolls back partial writes on error.
  private async stageV1SkippedBackups(
    dir: string,
    parentName: string,
    parentSize: number,
    parentDigest: string,
    parsed: ParsedFile,
    fileKind: DeadLetterKind,
    effUnwrittenV1: Partial<Journal>,
    c: Config,
    onStaged?: (parent: string, stashName: string, stashSize: number, parsedStash: V1SkippedStash) => void,
    onLegacyRetired?: (legacyName: string) => void,
    onStagedRollback?: (parent: string, stashName: string) => void,
  ): Promise<string | null> {
    const parts = v1SkippedBackupParts(parsed, fileKind, effUnwrittenV1, parentName)
    if (parts.length === 0) return null
    const stagedHere: { name: string; path: string }[] = []
    try {
      const v1Fates = typeof effUnwrittenV1.fates === 'string' && effUnwrittenV1.fates !== '' ? effUnwrittenV1.fates : undefined
      const v1Files = Array.isArray(effUnwrittenV1.files)
        ? effUnwrittenV1.files.filter((f): f is string => typeof f === 'string' && f !== '').map(baseOf)
        : []
      const v1Written = writtenOf(effUnwrittenV1)
      const v1WrittenParts: V1WrittenPartRef[] = []
      for (let idx = 0; idx < v1Files.length; idx += 1) {
        if (v1Written[idx] !== true) continue
        const childName = v1Files[idx] as string
        const childPath = joinPath(dir, childName)
        if (this.io.exists !== undefined && !(await this.io.exists(childPath))) continue
        let rawChild = ''
        try {
          rawChild = await this.io.readFile(childPath)
        } catch (err) {
          if (isNotFoundError(err)) continue
          throw err
        }
        if (rawChild === '') continue
        const childSize = utf8Length(rawChild)
        if (childSize <= 0 || childSize > HOST_FILE_BYTES) continue
        v1WrittenParts.push({ index: idx, name: childName, size: childSize, fnv1a: fnv1a(rawChild) })
      }
      const entries = await this.io.listDir(dir)
      const entryNames = new Set(entries.map(e => e.name))
      const liveSizes = new Map<string, number>()
      const gMarkFiles: { markName: string; ofName: string }[] = []
      const existingByKey = new Set<string>()
      for (const entry of entries) {
        if (entry.kind !== undefined && entry.kind !== 'file') continue
        if (entry.size <= 0) continue
        if (v1SkipStashOf(entry.name) === parentName) {
          const rawStash = await this.io.readFile(joinPath(dir, entry.name))
          const parsedStash = parseV1SkipStash(rawStash)
          if (parsedStash === undefined || parsedStash === 'torn') continue
          if (
            parsedStash.parent === parentName &&
            parsedStash.parentSize === parentSize &&
            parsedStash.parentFnv1a === parentDigest
          ) {
            existingByKey.add(`${parsedStash.partSize}\0${parsedStash.partFnv1a}`)
            onStaged?.(parentName, entry.name, entry.size, parsedStash)
          }
          continue
        }
        if (kindOf(entry.name) !== null) {
          liveSizes.set(entry.name, entry.size)
          continue
        }
        const of = recordOf(entry.name)
        const by = of !== null ? doneMarkerOf(entry.name, of) : null
        if (of !== null && by !== null && by.endsWith('g')) {
          gMarkFiles.push({ markName: entry.name, ofName: of })
        }
      }
      const partSizes = new Set(parts.map(p => p.size))
      const partKeys = new Set(parts.map(p => `${p.size}\0${p.fnv1a}`))
      const legacyByKey = new Map<string, { name: string; size: number; fnv1a: string }[]>()
      for (const { markName, ofName } of gMarkFiles) {
        const liveSize = liveSizes.get(ofName) ?? 0
        // A legacy v1SkippedBackup spill for one of `parts` is byte-identical
        // to that part. Ignore unrelated g-marks (including torn/unreadable
        // marks on unrelated files) so an unrelated cut-off mark never aborts
        // staging or raises `report.error`.
        if (liveSize <= 0 || ofName === parentName || !partSizes.has(liveSize)) continue
        let rawMark = ''
        let markUnreadable = false
        try {
          rawMark = await this.io.readFile(joinPath(dir, markName))
        } catch (err) {
          if (isNotFoundError(err)) continue
          markUnreadable = true
        }
        if (!markUnreadable && !markStands(rawMark, liveSize)) continue
        const parsedMark = markUnreadable
          ? 'torn'
          : (journalOf(rawMark) as
              | {
                  backup?: unknown
                  v1SkippedBackup?: unknown
                  stagedFor?: unknown
                  stagedForSize?: unknown
                  backupForSize?: unknown
                  backupForFnv1a?: unknown
                  backupFnv1a?: unknown
                }
              | 'torn'
              | undefined)
        if (parsedMark === 'torn') {
          // Torn or unreadable g-mark: leave untouched and continue so an
          // unrelated or damaged mark never aborts staging or raises report.error.
          continue
        }
        if (
          parsedMark !== undefined &&
          parsedMark.backup === true &&
          parsedMark.v1SkippedBackup === true &&
          typeof parsedMark.stagedFor === 'string' &&
          baseOf(parsedMark.stagedFor) === parentName &&
          parsedMark.stagedForSize === parentSize &&
          parsedMark.backupForSize === parentSize &&
          parsedMark.backupForFnv1a === parentDigest &&
          typeof parsedMark.backupFnv1a === 'string' &&
          parsedMark.backupFnv1a !== ''
        ) {
          const legKey = `${liveSize}\0${parsedMark.backupFnv1a}`
          if (!partKeys.has(legKey)) continue
          const list = legacyByKey.get(legKey)
          if (list) {
            if (!list.some(item => item.name === ofName)) list.push({ name: ofName, size: liveSize, fnv1a: parsedMark.backupFnv1a })
          } else {
            legacyByKey.set(legKey, [{ name: ofName, size: liveSize, fnv1a: parsedMark.backupFnv1a }])
          }
        }
      }
      const dest = destinationDir(tableRef(c))
      const me = this.sessionId() ?? 'unknown'
      const isForeignLease = (lease: { by?: string; holder?: string; until?: number } | undefined): boolean =>
        Boolean(
          lease &&
            typeof lease.until === 'number' &&
            lease.until > this.io.now() &&
            (lease.by !== me || typeof lease.holder !== 'string' || lease.holder === '' || lease.holder !== this.mark),
        )
      const isOwnLease = (lease: { by?: string; holder?: string; until?: number } | undefined): boolean =>
        Boolean(
          lease &&
            typeof lease.until === 'number' &&
            lease.until > this.io.now() &&
            lease.by === me &&
            lease.holder === this.mark,
        )
      const buildStashArtifact = (part: (typeof parts)[number]): { stashName: string; stashPath: string; stashText: string; parsedStash: V1SkippedStash } => {
        let deliverName = fileName(part.kind, this.io.now(), this.sessionId(), ++this.seq, this.mark)
        while (entryNames.has(deliverName)) {
          deliverName = fileName(part.kind, this.io.now(), this.sessionId(), ++this.seq, this.mark)
        }
        entryNames.add(deliverName)
        let stashId = `${this.mark}${++this.seq}`
        let stashName = `v1skip-${stashId}-${parentName}`
        while (entryNames.has(stashName)) {
          stashId = `${this.mark}${++this.seq}`
          stashName = `v1skip-${stashId}-${parentName}`
        }
        entryNames.add(stashName)
        const stashPath = v1SkipStashFile(dir, stashId, parentName)
        const stagedAt = this.io.now()
        const parsedStash: V1SkippedStash = {
          parent: parentName,
          parentSize,
          parentFnv1a: parentDigest,
          partKind: part.kind,
          deliverName,
          partSize: part.size,
          partFnv1a: part.fnv1a,
          partText: part.text,
          ...(v1Fates !== undefined ? { v1Fates } : {}),
          ...(v1Files.length > 0 ? { v1Files } : {}),
          ...(v1WrittenParts.length > 0 ? { v1WrittenParts } : {}),
          stagedAt,
        }
        return { stashName, stashPath, stashText: formatV1SkipStash(parsedStash), parsedStash }
      }
      for (const part of parts) {
        const key = `${part.size}\0${part.fnv1a}`
        const alreadyHasStash = existingByKey.has(key)
        const matchingLegacy = legacyByKey.get(key) ?? []
        if (alreadyHasStash && matchingLegacy.length === 0) continue
        if (matchingLegacy.length > 0) {
          const acquiredLegacyLeases: string[] = []
          try {
            let hasForeignLeasedLegacy = false
            const leasedLegacy: { name: string; size: number; fnv1a: string }[] = []
            for (const leg of matchingLegacy) {
              const legLeaseKey = `lease:${dest}/${leg.name}`
              const curLease = (await this.io.storeGet(legLeaseKey)) as { by?: string; holder?: string; until?: number } | undefined
              if (isForeignLease(curLease)) {
                hasForeignLeasedLegacy = true
                continue
              }
              await this.io.storeSet(legLeaseKey, { by: me, holder: this.mark, until: this.io.now() + LEASE_MS })
              acquiredLegacyLeases.push(leg.name)
              leasedLegacy.push(leg)
            }
            if (hasForeignLeasedLegacy && !alreadyHasStash) {
              // Another session currently holds a live legacy backup guarding
              // this exact part: avoid staging a duplicate v1skip-* copy.
              continue
            }
            const intactLegacy: { name: string; size: number; fnv1a: string }[] = []
            const absentLegacy: { name: string; size: number; fnv1a: string }[] = []
            for (const leg of leasedLegacy) {
              const legPath = joinPath(dir, leg.name)
              try {
                const rawLeg = await this.io.readFile(legPath)
                if (rawLeg === '') {
                  absentLegacy.push(leg)
                } else if (utf8Length(rawLeg) === part.size && fnv1a(rawLeg) === part.fnv1a) {
                  intactLegacy.push(leg)
                }
              } catch (err) {
                if (isNotFoundError(err)) absentLegacy.push(leg)
                else throw err
              }
            }
            if (intactLegacy.length > 0) {
              const replacement = alreadyHasStash ? undefined : buildStashArtifact(part)
              if (replacement !== undefined) {
                try {
                  await this.io.writeFile(replacement.stashPath, replacement.stashText)
                } catch (writeErr) {
                  try {
                    if (this.io.exists === undefined || (await this.io.exists(replacement.stashPath))) {
                      const maybeRaw = await this.io.readFile(replacement.stashPath)
                      if (maybeRaw !== '') {
                        const maybeParsed = parseV1SkipStash(maybeRaw)
                        const isValidCopy =
                          maybeParsed !== undefined &&
                          maybeParsed !== 'torn' &&
                          maybeParsed.parent === parentName &&
                          maybeParsed.parentSize === parentSize &&
                          maybeParsed.parentFnv1a === parentDigest &&
                          maybeParsed.partSize === part.size &&
                          maybeParsed.partFnv1a === part.fnv1a
                        if (!isValidCopy) {
                          await this.io.writeFile(replacement.stashPath, '')
                        } else {
                          existingByKey.add(key)
                          onStaged?.(parentName, replacement.stashName, utf8Length(maybeRaw), maybeParsed)
                        }
                      }
                    }
                  } catch {
                    // Best-effort cleanup of half-written replacement stash while parent and legacy spill stay intact.
                  }
                  throw writeErr
                }
              }
              let retiredAnyLegacy = false
              let anyLegacySwapped = false
              const vanishedDuringRetire: { name: string; size: number; fnv1a: string }[] = []
              try {
                for (const leg of intactLegacy) {
                  const legLeaseKey = `lease:${dest}/${leg.name}`
                  const confirmLease = (await this.io.storeGet(legLeaseKey)) as { by?: string; holder?: string; until?: number } | undefined
                  if (!isOwnLease(confirmLease)) {
                    throw new Error(`lost lease on legacy skipped-row backup ${leg.name}`)
                  }
                  const legPath = joinPath(dir, leg.name)
                  let curLeg = ''
                  try {
                    curLeg = await this.io.readFile(legPath)
                  } catch (err) {
                    if (isNotFoundError(err)) {
                      vanishedDuringRetire.push(leg)
                      continue
                    }
                    throw err
                  }
                  if (curLeg === '') {
                    vanishedDuringRetire.push(leg)
                    continue
                  }
                  if (utf8Length(curLeg) !== part.size || fnv1a(curLeg) !== part.fnv1a) {
                    anyLegacySwapped = true
                    continue
                  }
                  if (!isOwnLease(confirmLease)) {
                    throw new Error(`lost lease on legacy skipped-row backup ${leg.name}`)
                  }
                  await this.io.writeFile(legPath, '')
                  retiredAnyLegacy = true
                  this.retiredEmpty.add(legPath)
                  onLegacyRetired?.(leg.name)
                  try {
                    await this.io.writeFile(
                      doneFileOf(dir, leg.name, `${this.mark}g`),
                      journalText({
                        fates: '',
                        reasons: [],
                        refusals: [],
                        size: 0,
                        waits: false,
                        seq: 1,
                        files: [],
                        written: [],
                        retired: true,
                        retiredAt: this.io.now(),
                      }),
                    )
                  } catch {
                    // Best-effort retired marker beside migrated legacy spill.
                  }
                }
              } catch (retireErr) {
                if (replacement !== undefined) {
                  let allStillIntact = !retiredAnyLegacy && !anyLegacySwapped && vanishedDuringRetire.length === 0
                  if (allStillIntact) {
                    for (const leg of intactLegacy) {
                      try {
                        const postLeg = await this.io.readFile(joinPath(dir, leg.name))
                        if (postLeg === '' || utf8Length(postLeg) !== part.size || fnv1a(postLeg) !== part.fnv1a) {
                          allStillIntact = false
                          break
                        }
                      } catch {
                        allStillIntact = false
                        break
                      }
                    }
                  }
                  if (allStillIntact) {
                    try {
                      await this.io.writeFile(replacement.stashPath, '')
                    } catch {
                      // Best-effort rollback of newly staged stash while legacy copy remains intact.
                    }
                  } else {
                    existingByKey.add(key)
                    onStaged?.(parentName, replacement.stashName, utf8Length(replacement.stashText), replacement.parsedStash)
                  }
                }
                throw retireErr
              }
              if (replacement !== undefined) {
                let deliveredByVanishedLegacy = false
                if (vanishedDuringRetire.length > 0) {
                  try {
                    const postEntries = await this.io.listDir(dir)
                    const postCompanions = groupCompanions(postEntries)
                    for (const leg of vanishedDuringRetire) {
                      const legDone = await this.doneMarksAll(
                        { ...sourceFor(dir, leg.name, part.size, c), live: false },
                        postCompanions.get(leg.name) ?? [],
                      )
                      if (legDone.torn) continue
                      const nonSentinels = legDone.records.filter(rec => !isEmptiedSentinel(rec) && typeof rec.size === 'number' && rec.size > 0)
                      if (Writer.matchesDoneMarks(nonSentinels, part.fnv1a, 'strict-non-legacy')) {
                        deliveredByVanishedLegacy = true
                        break
                      }
                    }
                  } catch {
                    // Keep replacement stash on inspection failure to guarantee zero loss.
                  }
                }
                if (deliveredByVanishedLegacy) {
                  try {
                    await this.io.writeFile(replacement.stashPath, '')
                  } catch {
                    // Best-effort rollback after confirming concurrent legacy delivery.
                  }
                } else {
                  existingByKey.add(key)
                  onStaged?.(parentName, replacement.stashName, utf8Length(replacement.stashText), replacement.parsedStash)
                }
              }
              continue
            }
            if (alreadyHasStash) continue
            if (absentLegacy.length > 0) {
              const freshEntries = await this.io.listDir(dir)
              const freshCompanions = groupCompanions(freshEntries)
              let alreadyDeliveredByLegacy = false
              for (const leg of absentLegacy) {
                const legDone = await this.doneMarksAll(
                  { ...sourceFor(dir, leg.name, part.size, c), live: false },
                  freshCompanions.get(leg.name) ?? [],
                )
                if (legDone.torn) throw new Error(`torn done mark on legacy skipped-row backup ${leg.name}`)
                const nonSentinels = legDone.records.filter(rec => !isEmptiedSentinel(rec) && typeof rec.size === 'number' && rec.size > 0)
                if (Writer.matchesDoneMarks(nonSentinels, part.fnv1a, 'strict-non-legacy')) {
                  alreadyDeliveredByLegacy = true
                  break
                }
              }
              if (alreadyDeliveredByLegacy) continue
            }
          } finally {
            for (const legName of acquiredLegacyLeases) {
              const legLeaseKey = `lease:${dest}/${legName}`
              try {
                const cur = (await this.io.storeGet(legLeaseKey)) as { by?: string; holder?: string } | undefined
                if (cur?.by === me && cur?.holder === this.mark) await this.io.storeDelete(legLeaseKey)
              } catch {
                // Best-effort release of temporary legacy migration lease.
              }
            }
          }
        }
        const artifact = buildStashArtifact(part)
        stagedHere.push({ name: artifact.stashName, path: artifact.stashPath })
        await this.io.writeFile(artifact.stashPath, artifact.stashText)
        existingByKey.add(key)
        onStaged?.(parentName, artifact.stashName, utf8Length(artifact.stashText), artifact.parsedStash)
      }
      return null
    } catch (err) {
      for (const stash of stagedHere) {
        try {
          const exists = this.io.exists === undefined ? true : await this.io.exists(stash.path)
          if (exists) await this.io.writeFile(stash.path, '')
        } catch {
          // Best-effort cleanup of partially staged v1-skipped stash.
        }
        onStagedRollback?.(parentName, stash.name)
      }
      return errorText(err)
    }
  }

  // Durably stages a backup copy of each guarded `parent: parentName` child
  // BEFORE forced parent HTTP dispatch (or v2 persistence), guarded by a
  // `0.1.3`-honored sending mark carrying `stagedFor`, `replaces`,
  // `backup: true`, `backupForSize`, `backupForFnv1a`, `backupFnv1a`, and
  // `attempt`. Resolves child foreign-lease ownership BEFORE reading the child
  // and re-verifies every guarded child's live bytes (and lease) after staging
  // so an equal-length concurrent replacement is never backed up with stale
  // bytes. Treats confirmed absence of a previously recorded backup as an
  // uncovered part so recovery stages a fresh copy from the live child. For
  // clean legacy ID-less children (no prior done marks or v1/v2 records), sets
  // `parent: childName` on the backup so `0.1.3 force` in child-first order
  // drops the backup after retiring the original child instead of duplicating
  // null-ID rows. Groups companion entries by source basename on the first walk
  // so discovery stays O(directory size). On any failure, rolls back newly
  // staged backups and returns `{ ok: false, leasedChild?, mutatedChild? }`.
  private async stageChildBackups(
    dir: string,
    parentName: string,
    parentSize: number,
    c: Config,
    targets: ReadonlyMap<string, number>,
    attempt: string,
    existing?: readonly BackupFile[],
    entries?: readonly { name: string; kind?: string; size: number }[],
    expectedParents?: ReadonlySet<string>,
  ): Promise<
    | { ok: true; backups: BackupFile[]; newlyStaged: BackupFile[]; priorAttempts: string[] }
    | { ok: false; leasedChild?: string; mutatedChild?: string }
  > {
    const dest = destinationDir(tableRef(c))
    const me = this.sessionId() ?? 'unknown'
    const guardMark = `${this.mark}g`
    const backups: BackupFile[] = [...(existing ?? [])]
    const absentBackups = new Set<string>()
    const uncleanBackups = new Set<string>()
    const newlyStaged: BackupFile[] = []
    const priorAttemptsSet = new Set<string>()
    let dirEntriesCache: readonly { name: string; kind?: string; size: number }[] | null = entries ?? null
    let companionsBySource: Map<string, { name: string; kind?: string; size: number }[]> | null =
      entries !== undefined ? groupCompanions(entries) : null
    const ensureCompanions = async (): Promise<{
      dirEntries: readonly { name: string; kind?: string; size: number }[]
      companions: Map<string, { name: string; kind?: string; size: number }[]>
    }> => {
      if (dirEntriesCache === null) dirEntriesCache = await this.io.listDir(dir)
      if (companionsBySource === null) companionsBySource = groupCompanions(dirEntriesCache)
      return { dirEntries: dirEntriesCache, companions: companionsBySource }
    }
    const readIfPresent = async (filePath: string): Promise<{ present: boolean; text: string }> => {
      if (this.io.exists !== undefined && !(await this.io.exists(filePath))) return { present: false, text: '' }
      try {
        return { present: true, text: await this.io.readFile(filePath) }
      } catch (err) {
        if (isNotFoundError(err)) return { present: false, text: '' }
        throw err
      }
    }
    const hasCleanBackupReplaySlots = async (
      bName: string,
      bSize: number,
      companions: ReadonlyMap<string, { name: string; kind?: string; size: number }[]>,
    ): Promise<boolean> => {
      const bCompanions = companions.get(bName) ?? []
      const bDone = await this.doneMarksAll(sourceFor(dir, bName, bSize, c), bCompanions)
      if (bDone.torn || bDone.records.length > 0) return false
      const bAnySource = { ...sourceFor(dir, bName, -1, c), live: false }
      const rawV1 = await this.io.storeGet(bAnySource.recordKey)
      if (rawV1 !== undefined && rawV1 !== null) return false
      const rawV2 = await this.io.storeGet(bAnySource.v2RecordKey)
      if (!isClearedSlot(rawV2)) return false
      for (const rf of [...bAnySource.recordFiles, ...bAnySource.v2RecordFiles]) {
        const res = await readIfPresent(rf)
        if (res.present && res.text !== '') return false
      }
      return true
    }
    let diskScanLoaded = false
    const diskCandidatesByKey = new Map<string, { name: string; size: number; fnv1a: string; attempts: string[] }[]>()
    const diskCandidatesByChild = new Map<string, BackupFile[]>()
    const usedDiskBackups = new Set<string>(backups.map(b => b.name))
    const loadDiskBackups = async (): Promise<void> => {
      if (diskScanLoaded) return
      diskScanLoaded = true
      const { dirEntries, companions } = await ensureCompanions()
      const liveFiles = new Map<string, number>()
      const gMarked = new Set<string>()
      for (const entry of dirEntries) {
        if (entry.kind !== undefined && entry.kind !== 'file') continue
        if (entry.size > 0 && kindOf(entry.name) !== null) {
          liveFiles.set(entry.name, entry.size)
        } else if (entry.size > 0) {
          const of = recordOf(entry.name)
          const by = of !== null ? doneMarkerOf(entry.name, of) : null
          if (of !== null && by !== null && by.endsWith('g')) gMarked.add(of)
        }
      }
      for (const liveName of gMarked) {
        if (liveName === parentName || usedDiskBackups.has(liveName)) continue
        const liveSize = liveFiles.get(liveName) ?? 0
        if (liveSize <= 0 || liveSize > HOST_FILE_BYTES) continue
        const liveSource = sourceFor(dir, liveName, liveSize, c)
        const liveCompanions = companions.get(liveName) ?? []
        const m = await this.marksDetailed(liveSource, liveCompanions)
        if (
          m.backup !== true ||
          m.v1SkippedBackup === true ||
          m.stagedFor !== parentName ||
          m.stagedForSize !== parentSize ||
          m.replaces === undefined ||
          m.replaces === '' ||
          m.backupForSize === undefined ||
          m.backupForFnv1a === undefined ||
          m.backupForFnv1a === '' ||
          m.backupFnv1a === undefined ||
          m.backupFnv1a === '' ||
          m.nonStagedBy.length > 0
        ) {
          continue
        }
        if (!(await hasCleanBackupReplaySlots(liveName, liveSize, companions))) continue
        const key = `${m.replaces}\0${m.backupForSize}\0${m.backupForFnv1a}\0${liveSize}\0${m.backupFnv1a}`
        const list = diskCandidatesByKey.get(key)
        const item = { name: liveName, size: liveSize, fnv1a: m.backupFnv1a, attempts: m.attempts ?? [] }
        if (list) list.push(item)
        else diskCandidatesByKey.set(key, [item])
        const byChildList = diskCandidatesByChild.get(m.replaces)
        const childRef: BackupFile = {
          name: liveName,
          size: liveSize,
          fnv1a: m.backupFnv1a,
          replaces: m.replaces,
          replacesSize: m.backupForSize,
          replacesFnv1a: m.backupForFnv1a,
        }
        if (byChildList) byChildList.push(childRef)
        else diskCandidatesByChild.set(m.replaces, [childRef])
      }
    }
    let postLeaseLoaded = false
    const ensurePostLeaseCompanions = async (): Promise<{
      dirEntries: readonly { name: string; kind?: string; size: number }[]
      companions: Map<string, { name: string; kind?: string; size: number }[]>
    }> => {
      if (!postLeaseLoaded) {
        postLeaseLoaded = true
        dirEntriesCache = await this.io.listDir(dir)
        companionsBySource = groupCompanions(dirEntriesCache)
        diskScanLoaded = false
        diskCandidatesByKey.clear()
        diskCandidatesByChild.clear()
      }
      return { dirEntries: dirEntriesCache!, companions: companionsBySource! }
    }
    const canLinkBackupToChild = async (
      childName: string,
      ownedChildLease: boolean,
      companions: ReadonlyMap<string, { name: string; kind?: string; size: number }[]>,
    ): Promise<boolean> => {
      if (!ownedChildLease) return false
      const anyChildSource = { ...sourceFor(dir, childName, -1, c), live: false }
      const childCompanions = companions.get(childName) ?? []
      const doneAll = await this.doneMarksAll(anyChildSource, childCompanions)
      if (doneAll.torn || doneAll.records.length > 0) return false
      // Strictly require undefined/null on v1 store (NOT isClearedSlot): 0.1.3
      // treats `{ cleared: true, size: -1 }` as matching `size: -1` and drops.
      const rawV1 = await this.io.storeGet(anyChildSource.recordKey)
      if (rawV1 !== undefined && rawV1 !== null) return false
      const rawV2 = await this.io.storeGet(anyChildSource.v2RecordKey)
      if (!isClearedSlot(rawV2)) return false
      for (const rf of [...anyChildSource.recordFiles, ...anyChildSource.v2RecordFiles]) {
        const res = await readIfPresent(rf)
        if (res.present && res.text !== '') return false
      }
      return true
    }
    let leasedChild: string | undefined
    let mutatedChild: string | undefined
    const acquiredChildLeases: string[] = []
    const acquiredPhase4BackupLeases = new Set<string>()
    const reusedDiskBackups: BackupFile[] = []
    const isForeignChildLease = (lease: { by?: string; holder?: string; until?: number } | undefined): boolean =>
      Boolean(
        lease &&
          typeof lease.until === 'number' &&
          lease.until > this.io.now() &&
          (lease.by !== me || typeof lease.holder !== 'string' || lease.holder === '' || lease.holder !== this.mark),
      )
    const isOwnHeldBackupLease = (lease: { by?: string; holder?: string; until?: number } | undefined): boolean =>
      Boolean(
        lease &&
          typeof lease.until === 'number' &&
          lease.until > this.io.now() &&
          lease.by === me &&
          typeof lease.holder === 'string' &&
          lease.holder === this.mark,
      )
    const failChildMutated = async (cName: string, hadLease: boolean, msg: string): Promise<never> => {
      if (hadLease) {
        leasedChild = cName
      } else {
        try {
          const leaseNow = (await this.io.storeGet(`lease:${dest}/${cName}`)) as { by?: string; holder?: string; until?: number } | undefined
          if (isForeignChildLease(leaseNow)) {
            leasedChild = cName
          }
        } catch {
          // Best-effort lease attribution on concurrent child mutation.
        }
      }
      if (leasedChild === undefined) mutatedChild = cName
      throw new Error(msg)
    }
    const checkCoveredParts = async (
      candidatePacked: readonly string[],
      childName: string,
      childSize: number,
      childDigest: string,
    ): Promise<{ part: string; size: number; digest: string }[]> => {
      const missing: { part: string; size: number; digest: string }[] = []
      for (const part of candidatePacked) {
        const bSize = utf8Length(part)
        const bDigest = fnv1a(part)
        let covered = false
        for (const b of backups) {
          if (
            absentBackups.has(b.name) ||
            uncleanBackups.has(b.name) ||
            b.replaces !== childName ||
            b.replacesSize !== childSize ||
            b.replacesFnv1a !== childDigest ||
            b.size !== bSize ||
            b.fnv1a !== bDigest
          ) {
            continue
          }
          const existingRead = await readIfPresent(joinPath(dir, b.name))
          if (!existingRead.present || existingRead.text === '') {
            absentBackups.add(b.name)
            continue
          }
          if (utf8Length(existingRead.text) !== bSize || fnv1a(existingRead.text) !== bDigest) continue
          const { companions } = await ensureCompanions()
          if (!(await hasCleanBackupReplaySlots(b.name, bSize, companions))) {
            uncleanBackups.add(b.name)
            continue
          }
          covered = true
          break
        }
        if (!covered) missing.push({ part, size: bSize, digest: bDigest })
      }
      return missing
    }
    const stageMissingParts = async (
      missingParts: readonly { part: string; size: number; digest: string }[],
      childName: string,
      childKind: DeadLetterKind,
      childSize: number,
      childDigest: string,
    ): Promise<BackupFile[]> => {
      const stagedHere: BackupFile[] = []
      await loadDiskBackups()
      for (const { part, size: bSize, digest: bDigest } of missingParts) {
        const diskKey = `${childName}\0${childSize}\0${childDigest}\0${bSize}\0${bDigest}`
        let reused: BackupFile | null = null
        for (const cand of diskCandidatesByKey.get(diskKey) ?? []) {
          if (usedDiskBackups.has(cand.name)) continue
          const candLeaseKey = `lease:${dest}/${cand.name}`
          const bLease = (await this.io.storeGet(candLeaseKey)) as { by?: string; holder?: string; until?: number } | undefined
          if (isForeignChildLease(bLease)) continue
          if (!isOwnHeldBackupLease(bLease)) {
            try {
              await this.io.storeSet(candLeaseKey, { by: me, holder: this.mark, until: this.io.now() + LEASE_MS })
              acquiredPhase4BackupLeases.add(cand.name)
            } catch {
              continue
            }
          }
          const { companions } = await ensureCompanions()
          if (!(await hasCleanBackupReplaySlots(cand.name, bSize, companions))) continue
          const candRead = await readIfPresent(joinPath(dir, cand.name))
          if (candRead.present && candRead.text !== '' && utf8Length(candRead.text) === bSize && fnv1a(candRead.text) === bDigest) {
            const bLeaseCheck = (await this.io.storeGet(candLeaseKey)) as { by?: string; holder?: string; until?: number } | undefined
            if (!isOwnHeldBackupLease(bLeaseCheck)) continue
            usedDiskBackups.add(cand.name)
            for (const a of cand.attempts) priorAttemptsSet.add(a)
            reused = { name: cand.name, size: bSize, fnv1a: bDigest, replaces: childName, replacesSize: childSize, replacesFnv1a: childDigest }
            reusedDiskBackups.push(reused)
            break
          }
        }
        if (reused !== null) {
          backups.push(reused)
          continue
        }
        const bName = fileName(childKind, this.io.now(), this.sessionId(), ++this.seq, this.mark)
        const bPath = joinPath(dir, bName)
        const ref: BackupFile = { name: bName, size: bSize, fnv1a: bDigest, replaces: childName, replacesSize: childSize, replacesFnv1a: childDigest }
        newlyStaged.push(ref)
        stagedHere.push(ref)
        usedDiskBackups.add(bName)
        await this.io.writeFile(
          doneFileOf(dir, bName, guardMark),
          sealFile(
            `${JSON.stringify({
              size: bSize,
              sending: true,
              by: guardMark,
              stagedFor: parentName,
              stagedForSize: parentSize,
              replaces: childName,
              backup: true,
              backupForSize: childSize,
              backupForFnv1a: childDigest,
              backupFnv1a: bDigest,
              attempt,
            })}\n`,
          ),
        )
        await this.io.writeFile(bPath, part)
        backups.push(ref)
      }
      return stagedHere
    }
    const buildBackupTexts = (
      childName: string,
      childKind: DeadLetterKind,
      parsed: ParsedFile,
    ): { texts: string[]; hasIdlessRow: boolean } => {
      const texts: string[] = []
      let hasIdlessRow = false
      parsed.lines.forEach((line, i) => {
        if (typeof line.row.event_id !== 'string' || line.row.event_id === '') hasIdlessRow = true
        const keyedLine = ensureRowEventId(line, childName, i)
        const lineKind: DeadLetterKind = isDeadLetterKind(line.kind) ? line.kind : childKind
        texts.push(lineText({ ...keyedLine, kind: lineKind }))
      })
      for (const rawBad of parsed.unreadable) texts.push(rawBad)
      return { texts, hasIdlessRow }
    }
    const targetStates: {
      childPath: string
      childName: string
      childSize: number
      hasForeignLease: boolean
      ownedChildLease: boolean
    }[] = []
    const recheckTargets: {
      childPath: string
      childName: string
      childSize: number
      childDigest: string
      hadMissing: boolean
      hadForeignLease: boolean
      linkedBackup: boolean
      stagedForChild: BackupFile[]
      finalKeepKeys: Set<string>
      partIndexByKey: Map<string, number>
    }[] = []
    try {
      // Phase 1: Establish temporary ownership over every unleased target child
      // before taking a single post-lease directory snapshot so companion
      // checks stay O(directory size) regardless of target count.
      for (const [childPath, childSize] of targets) {
        if (childSize <= 0 || childSize > HOST_FILE_BYTES) continue
        const childName = baseOf(childPath)
        const childLeaseKey = `lease:${dest}/${childName}`
        const lease = (await this.io.storeGet(childLeaseKey)) as { by?: string; holder?: string; until?: number } | undefined
        const hasForeignLease = isForeignChildLease(lease)
        let ownedChildLease = false
        if (hasForeignLease) {
          let hasLiveBackup = false
          for (const b of backups) {
            if (absentBackups.has(b.name) || b.replaces !== childName) continue
            const br = await readIfPresent(joinPath(dir, b.name))
            if (!br.present || br.text === '') {
              absentBackups.add(b.name)
              continue
            }
            if (utf8Length(br.text) === b.size && fnv1a(br.text) === b.fnv1a) {
              hasLiveBackup = true
              break
            }
          }
          if (!hasLiveBackup) {
            leasedChild = childName
            throw new Error(`another session's lease holds ${childName}`)
          }
        } else {
          try {
            await this.io.storeSet(childLeaseKey, { by: me, holder: this.mark, until: this.io.now() + LEASE_MS })
            ownedChildLease = true
            acquiredChildLeases.push(childName)
          } catch {
            ownedChildLease = false
          }
        }
        targetStates.push({ childPath, childName, childSize, hasForeignLease, ownedChildLease })
      }
      // Phase 2: Read each child, evaluate linking using ONE shared post-lease
      // directory listing, and stage any missing backups.
      for (const { childPath, childName, childSize, hasForeignLease, ownedChildLease } of targetStates) {
        const raw = await this.io.readFile(childPath)
        if (raw === '') await failChildMutated(childName, hasForeignLease, `child ${childName} became empty while staging backups`)
        if (utf8Length(raw) !== childSize) await failChildMutated(childName, hasForeignLease, `child ${childName} changed size while staging backups`)
        const parsed = parseFile(raw)
        if (!parsed.complete) await failChildMutated(childName, hasForeignLease, `child ${childName} became incomplete while staging backups`)
        if (parsed.parent === null) {
          if (expectedParents?.has(childName)) await failChildMutated(childName, hasForeignLease, `child ${childName} lost parent header while staging backups`)
          continue
        }
        if (baseOf(parsed.parent) !== parentName) await failChildMutated(childName, hasForeignLease, `child ${childName} changed parent while staging backups`)
        const childDigest = fnv1a(raw)
        const childKind = kindOf(childName) ?? 'retry'
        const { texts, hasIdlessRow: childHasIdlessRow } = buildBackupTexts(childName, childKind, parsed)
        if (texts.length === 0) continue
        const packedBodies = packBodies(texts)
        const standalonePacked = packedBodies.map(body => sealFile(body))
        const linkedPacked = packedBodies.map(body => sealFile(body, childName))
        const partIndexByKey = new Map<string, number>()
        standalonePacked.forEach((part, idx) => partIndexByKey.set(`${utf8Length(part)}\0${fnv1a(part)}`, idx))
        linkedPacked.forEach((part, idx) => partIndexByKey.set(`${utf8Length(part)}\0${fnv1a(part)}`, idx))
        let backupParent: string | undefined
        let missingParts: { part: string; size: number; digest: string }[]
        let chosenPacked: string[]
        if (hasForeignLease) {
          // Under an active foreign lease we never stage new parts; accept
          // existing verified backups matching either standalone or child-linked packing.
          chosenPacked = standalonePacked
          missingParts = await checkCoveredParts(chosenPacked, childName, childSize, childDigest)
          if (missingParts.length > 0 && childHasIdlessRow) {
            const linkedMissing = await checkCoveredParts(linkedPacked, childName, childSize, childDigest)
            if (linkedMissing.length === 0) {
              chosenPacked = linkedPacked
              missingParts = linkedMissing
              backupParent = childName
            }
          }
        } else {
          if (childHasIdlessRow && ownedChildLease) {
            const { companions: postLeaseCompanions } = await ensurePostLeaseCompanions()
            if (await canLinkBackupToChild(childName, ownedChildLease, postLeaseCompanions)) {
              backupParent = childName
            }
          }
          chosenPacked = backupParent !== undefined ? linkedPacked : standalonePacked
          missingParts = await checkCoveredParts(chosenPacked, childName, childSize, childDigest)
        }
        if (missingParts.length > 0 && hasForeignLease) {
          leasedChild = childName
          throw new Error(`another session's lease holds ${childName}`)
        }
        const stagedForChild =
          missingParts.length > 0 ? await stageMissingParts(missingParts, childName, childKind, childSize, childDigest) : []
        recheckTargets.push({
          childPath,
          childName,
          childSize,
          childDigest,
          hadMissing: missingParts.length > 0,
          hadForeignLease: hasForeignLease,
          linkedBackup: backupParent !== undefined && !hasForeignLease,
          stagedForChild,
          finalKeepKeys: new Set(chosenPacked.map(part => `${utf8Length(part)}\0${fnv1a(part)}`)),
          partIndexByKey,
        })
      }
      // Phase 3a: Re-verify every child's lease and live bytes BEFORE taking
      // the final directory snapshot so a sibling retirement mark published
      // while reading earlier children is never missed.
      const verifyChildLeaseAndBytes = async (entry: (typeof recheckTargets)[number], checkLease: boolean, errMsg: string): Promise<string> => {
        if (checkLease) {
          const leaseNow = (await this.io.storeGet(`lease:${dest}/${entry.childName}`)) as { by?: string; holder?: string; until?: number } | undefined
          if (isForeignChildLease(leaseNow)) {
            leasedChild = entry.childName
            throw new Error(`another session's lease holds ${entry.childName}`)
          }
        }
        const curRaw = await this.io.readFile(entry.childPath)
        if (curRaw === '' || utf8Length(curRaw) !== entry.childSize || fnv1a(curRaw) !== entry.childDigest) {
          await failChildMutated(entry.childName, entry.hadForeignLease, errMsg)
        }
        return curRaw
      }
      for (const entry of recheckTargets) {
        await verifyChildLeaseAndBytes(
          entry,
          entry.hadMissing || entry.linkedBackup,
          `child ${entry.childName} changed while staging backups`,
        )
      }
      // Phase 3b: Take ONE shared post-3a directory snapshot for linked backups
      // and selectively re-pack any child that gained retirement evidence
      // standalone (rebuilding its rows on demand so happy-path staging retains
      // no per-child payload buffers). After every child lease/byte sweep (both
      // repack sweeps and the final post-3b sweep), revalidate companion
      // evidence for every still-linked backup so a sibling retirement mark
      // published during child reads can never leave that sibling linked.
      const stillLinked = recheckTargets.filter(entry => entry.linkedBackup)
      let needPostSweepCheck = stillLinked.length > 0
      let lateCompanionRetries = 0
      while (stillLinked.length > 0) {
        const roundEntries = await this.io.listDir(dir)
        dirEntriesCache = roundEntries
        const roundCompanions = groupCompanions(roundEntries)
        companionsBySource = roundCompanions
        diskScanLoaded = false
        diskCandidatesByKey.clear()
        diskCandidatesByChild.clear()

        let repackedInRound = false
        for (let i = 0; i < stillLinked.length; ) {
          const entry = stillLinked[i]!
          if (!(await canLinkBackupToChild(entry.childName, true, roundCompanions))) {
            const repRaw = await verifyChildLeaseAndBytes(
              entry,
              true,
              `child ${entry.childName} changed while repacking standalone backup`,
            )
            const repParsed = parseFile(repRaw)
            if (!repParsed.complete || repParsed.parent === null || baseOf(repParsed.parent) !== parentName) {
              await failChildMutated(entry.childName, false, `child ${entry.childName} changed while repacking standalone backup`)
            }
            const repKind = kindOf(entry.childName) ?? 'retry'
            const { texts: repTexts } = buildBackupTexts(entry.childName, repKind, repParsed)
            const standalonePacked = packFiles(repTexts)
            const standaloneKeys = new Set(standalonePacked.map(part => `${utf8Length(part)}\0${fnv1a(part)}`))
            const standaloneMissing = await checkCoveredParts(standalonePacked, entry.childName, entry.childSize, entry.childDigest)
            if (standaloneMissing.length > 0) {
              await stageMissingParts(standaloneMissing, entry.childName, repKind, entry.childSize, entry.childDigest)
            }
            await verifyChildLeaseAndBytes(
              entry,
              true,
              `child ${entry.childName} changed while repacking standalone backup`,
            )
            entry.finalKeepKeys = standaloneKeys
            stillLinked.splice(i, 1)
            repackedInRound = true
          } else {
            i += 1
          }
        }
        if (repackedInRound) {
          for (const entry of recheckTargets) {
            await verifyChildLeaseAndBytes(
              entry,
              entry.hadMissing || entry.linkedBackup,
              `child ${entry.childName} changed while staging backups`,
            )
          }
          needPostSweepCheck = false
          lateCompanionRetries = 0
          continue
        }
        if (needPostSweepCheck) {
          needPostSweepCheck = false
          for (const entry of recheckTargets) {
            await verifyChildLeaseAndBytes(
              entry,
              entry.hadMissing || entry.linkedBackup,
              `child ${entry.childName} changed while staging backups`,
            )
          }
          continue
        }
        // Final post-storeGet listing check: if any still-linked child gained a
        // new or resized companion file while checking siblings' replay slots,
        // loop back to revalidate before committing linked backups.
        const finalDirEntries = await this.io.listDir(dir)
        const finalCompanions = groupCompanions(finalDirEntries)
        let changedLinkedChild: string | undefined
        for (const entry of stillLinked) {
          const prevList = roundCompanions.get(entry.childName) ?? []
          const nextList = finalCompanions.get(entry.childName) ?? []
          if (
            nextList.length !== prevList.length ||
            nextList.some(n => !prevList.some(p => p.name === n.name && p.size === n.size && p.mtimeMs === n.mtimeMs))
          ) {
            changedLinkedChild = entry.childName
            break
          }
        }
        if (changedLinkedChild !== undefined) {
          lateCompanionRetries += 1
          if (lateCompanionRetries > 3) {
            mutatedChild = changedLinkedChild
            throw new Error(`companion records for ${changedLinkedChild} kept changing while staging backups`)
          }
          continue
        }
        dirEntriesCache = finalDirEntries
        companionsBySource = finalCompanions
        break
      }
      // Phase 4: Commit-point retirement of superseded backups for every
      // unleased child (both linked->standalone and standalone->linked
      // transitions). Pre-flight check foreign leases across all superseded
      // backups BEFORE truncating any pre-existing copy, claim a temporary
      // lease on each backup before its final read and truncate, and promote
      // ONLY the matching per-part kept replacement(s) out of `newlyStaged`
      // when a pre-existing part is already empty/swapped or actually
      // truncated/modified (so neither truncate-then-throw / already-empty
      // data loss nor partial multi-part duplicate backups can occur).
      const removedNewlyStaged = new Set<string>()
      const syncNewlyStaged = (): void => {
        if (removedNewlyStaged.size === 0) return
        let writeIdx = 0
        for (let i = 0; i < newlyStaged.length; i += 1) {
          const item = newlyStaged[i]!
          if (!removedNewlyStaged.has(item.name)) {
            newlyStaged[writeIdx] = item
            writeIdx += 1
          }
        }
        newlyStaged.length = writeIdx
        removedNewlyStaged.clear()
      }
      if (recheckTargets.some(entry => !entry.hadForeignLease)) {
        await loadDiskBackups()
        const backupsByChild = new Map<string, BackupFile[]>()
        for (const b of backups) {
          const list = backupsByChild.get(b.replaces)
          if (list) list.push(b)
          else backupsByChild.set(b.replaces, [b])
        }
        const toRetireEntries: { entry: (typeof recheckTargets)[number]; ref: BackupFile }[] = []
        const seenRetireNames = new Set<string>()
        for (const entry of recheckTargets) {
          if (entry.hadForeignLease) continue
          const addCandidate = (ref: BackupFile): void => {
            if (absentBackups.has(ref.name) || uncleanBackups.has(ref.name) || seenRetireNames.has(ref.name)) return
            if (ref.replaces !== entry.childName || ref.replacesSize !== entry.childSize || ref.replacesFnv1a !== entry.childDigest) return
            if (!entry.finalKeepKeys.has(`${ref.size}\0${ref.fnv1a}`)) {
              seenRetireNames.add(ref.name)
              toRetireEntries.push({ entry, ref })
            }
          }
          for (const b of backupsByChild.get(entry.childName) ?? []) addCandidate(b)
          for (const ref of entry.stagedForChild) addCandidate(ref)
          for (const cand of diskCandidatesByChild.get(entry.childName) ?? []) addCandidate(cand)
        }
        const keptBackupsByEntry = new Map<(typeof recheckTargets)[number], BackupFile[]>()
        const keptBackupsToVerify = new Map<string, BackupFile>()
        if (toRetireEntries.length > 0) {
          const entriesWithRetire = new Set(toRetireEntries.map(item => item.entry))
          for (const entry of entriesWithRetire) {
            const entryKept: BackupFile[] = []
            const coveredKeepKeys = new Set<string>()
            for (const b of backupsByChild.get(entry.childName) ?? []) {
              if (absentBackups.has(b.name) || uncleanBackups.has(b.name) || seenRetireNames.has(b.name)) continue
              if (b.replaces !== entry.childName || b.replacesSize !== entry.childSize || b.replacesFnv1a !== entry.childDigest) continue
              const k = `${b.size}\0${b.fnv1a}`
              if (entry.finalKeepKeys.has(k)) {
                entryKept.push(b)
                coveredKeepKeys.add(k)
                keptBackupsToVerify.set(b.name, b)
              }
            }
            if (coveredKeepKeys.size < entry.finalKeepKeys.size) {
              mutatedChild = entry.childName
              throw new Error(`kept backup missing before retiring superseded backup of ${entry.childName}`)
            }
            keptBackupsByEntry.set(entry, entryKept)
          }
        }
        for (const rRef of reusedDiskBackups) {
          if (!absentBackups.has(rRef.name) && !uncleanBackups.has(rRef.name) && !seenRetireNames.has(rRef.name)) {
            keptBackupsToVerify.set(rRef.name, rRef)
          }
        }
        if (keptBackupsToVerify.size > 0) {
          // Claim temporary leases on every kept/reused backup BEFORE taking
          // ONE shared post-lease directory listing to re-verify replay slots,
          // sending marks, live bytes, and lease ownership so a legacy outcome
          // published after Phase 2/3b can never consume a kept copy unsent
          // while Phase 4 truncates the old backup.
          for (const kRef of keptBackupsToVerify.values()) {
            const kLeaseKey = `lease:${dest}/${kRef.name}`
            const kLease = (await this.io.storeGet(kLeaseKey)) as { by?: string; holder?: string; until?: number } | undefined
            if (isForeignChildLease(kLease)) {
              leasedChild = kRef.name
              throw new Error(`another session's lease holds kept backup ${kRef.name}`)
            }
            if (!isOwnHeldBackupLease(kLease)) {
              await this.io.storeSet(kLeaseKey, { by: me, holder: this.mark, until: this.io.now() + LEASE_MS })
              acquiredPhase4BackupLeases.add(kRef.name)
            }
          }
          const keptDirEntries = await this.io.listDir(dir)
          const keptCompanions = groupCompanions(keptDirEntries)
          for (const kRef of keptBackupsToVerify.values()) {
            if (!(await hasCleanBackupReplaySlots(kRef.name, kRef.size, keptCompanions))) {
              uncleanBackups.add(kRef.name)
              mutatedChild = kRef.name
              throw new Error(`kept backup ${kRef.name} gained replay records before Phase 4 retirement`)
            }
            const km = await this.marksDetailed(sourceFor(dir, kRef.name, kRef.size, c), keptCompanions.get(kRef.name) ?? [])
            if (km.nonStagedBy.length > 0 || km.uncertain === true) {
              uncleanBackups.add(kRef.name)
              mutatedChild = kRef.name
              throw new Error(`kept backup ${kRef.name} gained active sending mark before Phase 4 retirement`)
            }
            const kRead = await readIfPresent(joinPath(dir, kRef.name))
            if (!kRead.present || kRead.text === '' || utf8Length(kRead.text) !== kRef.size || fnv1a(kRead.text) !== kRef.fnv1a) {
              mutatedChild = kRef.name
              throw new Error(`kept backup ${kRef.name} changed bytes before Phase 4 retirement`)
            }
            const kLeaseConfirm = (await this.io.storeGet(`lease:${dest}/${kRef.name}`)) as { by?: string; holder?: string; until?: number } | undefined
            if (!isOwnHeldBackupLease(kLeaseConfirm)) {
              if (isForeignChildLease(kLeaseConfirm)) {
                leasedChild = kRef.name
                throw new Error(`another session's lease holds kept backup ${kRef.name}`)
              }
              mutatedChild = kRef.name
              throw new Error(`lost backup lease for kept backup ${kRef.name}`)
            }
          }
        }
        if (toRetireEntries.length > 0) {
          for (const { ref } of toRetireEntries) {
            const bLease = (await this.io.storeGet(`lease:${dest}/${ref.name}`)) as { by?: string; holder?: string; until?: number } | undefined
            if (isForeignChildLease(bLease)) {
              leasedChild = ref.name
              throw new Error(`another session's lease holds superseded backup ${ref.name}`)
            }
          }
          const newlyStagedNames = new Set(newlyStaged.map(r => r.name))
          const newlyStagedByChild = new Map<string, BackupFile[]>()
          for (const ns of newlyStaged) {
            const list = newlyStagedByChild.get(ns.replaces)
            if (list) list.push(ns)
            else newlyStagedByChild.set(ns.replaces, [ns])
          }
          const promoteKeptReplacements = (entry: (typeof recheckTargets)[number], oldRef: BackupFile): void => {
            const oldPartIdx = entry.partIndexByKey.get(`${oldRef.size}\0${oldRef.fnv1a}`)
            for (const ns of newlyStagedByChild.get(entry.childName) ?? []) {
              if (
                ns.replacesSize === entry.childSize &&
                ns.replacesFnv1a === entry.childDigest &&
                entry.finalKeepKeys.has(`${ns.size}\0${ns.fnv1a}`) &&
                (oldPartIdx === undefined || entry.partIndexByKey.get(`${ns.size}\0${ns.fnv1a}`) === oldPartIdx)
              ) {
                removedNewlyStaged.add(ns.name)
              }
            }
          }
          const markAlreadyAbsentOrSwapped = async (
            entry: (typeof recheckTargets)[number],
            bPath: string,
            ref: BackupFile,
            res: { present: boolean; text: string },
            isPreExisting: boolean,
          ): Promise<void> => {
            if (res.present && res.text === '') {
              this.retiredEmpty.add(bPath)
              try {
                await this.io.writeFile(
                  doneFileOf(dir, ref.name, guardMark),
                  journalText({ fates: '', reasons: [], refusals: [], size: 0, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: this.io.now() }),
                )
              } catch {
                // Best-effort sentinel write for already-empty superseded backup.
              }
            }
            absentBackups.add(ref.name)
            if (isPreExisting) promoteKeptReplacements(entry, ref)
            else removedNewlyStaged.add(ref.name)
          }
          try {
            for (const { entry, ref } of toRetireEntries) {
              const bPath = joinPath(dir, ref.name)
              const isPreExisting = !newlyStagedNames.has(ref.name)
              const res = await readIfPresent(bPath)
              if (!res.present || res.text === '' || utf8Length(res.text) !== ref.size || fnv1a(res.text) !== ref.fnv1a) {
                await markAlreadyAbsentOrSwapped(entry, bPath, ref, res, isPreExisting)
                continue
              }
              const bLeaseKey = `lease:${dest}/${ref.name}`
              const bLeaseNow = (await this.io.storeGet(bLeaseKey)) as { by?: string; holder?: string; until?: number } | undefined
              if (isForeignChildLease(bLeaseNow)) {
                leasedChild = ref.name
                throw new Error(`another session's lease holds superseded backup ${ref.name}`)
              }
              if (!isOwnHeldBackupLease(bLeaseNow)) {
                await this.io.storeSet(bLeaseKey, { by: me, holder: this.mark, until: this.io.now() + LEASE_MS })
                acquiredPhase4BackupLeases.add(ref.name)
              }
              // Verify all kept replacement copies' leases FIRST so no foreign
              // lease lookup intervenes between the final fingerprint check +
              // lease confirmation on `bPath` and the destructive truncation.
              const oldPartIdx = entry.partIndexByKey.get(`${ref.size}\0${ref.fnv1a}`)
              for (const kRef of keptBackupsByEntry.get(entry) ?? []) {
                if (oldPartIdx !== undefined && entry.partIndexByKey.get(`${kRef.size}\0${kRef.fnv1a}`) !== oldPartIdx) continue
                const kLeaseNow = (await this.io.storeGet(`lease:${dest}/${kRef.name}`)) as { by?: string; holder?: string; until?: number } | undefined
                if (!isOwnHeldBackupLease(kLeaseNow)) {
                  if (isForeignChildLease(kLeaseNow)) {
                    leasedChild = kRef.name
                    throw new Error(`another session's lease holds kept backup ${kRef.name}`)
                  }
                  mutatedChild = kRef.name
                  throw new Error(`lost backup lease for kept backup ${kRef.name}`)
                }
              }
              // Final pre-truncate fence directly adjacent to `writeFile(bPath, '')`:
              // verify exact size + FNV-1a fingerprint, confirm our own unexpired
              // holder-pinned lease, then re-verify exact bytes + synchronous lease
              // expiry with zero intervening awaits before truncating `bPath` so
              // neither a lease move nor a same-size swap during `storeGet` can
              // truncate a newer generation.
              const resFinal = await readIfPresent(bPath)
              if (!resFinal.present || resFinal.text === '' || utf8Length(resFinal.text) !== ref.size || fnv1a(resFinal.text) !== ref.fnv1a) {
                await markAlreadyAbsentOrSwapped(entry, bPath, ref, resFinal, isPreExisting)
                continue
              }
              const bLeaseConfirm = (await this.io.storeGet(bLeaseKey)) as { by?: string; holder?: string; until?: number } | undefined
              if (!isOwnHeldBackupLease(bLeaseConfirm)) {
                if (isForeignChildLease(bLeaseConfirm)) {
                  leasedChild = ref.name
                  throw new Error(`another session's lease holds superseded backup ${ref.name}`)
                }
                mutatedChild = ref.name
                throw new Error(`lost backup lease for superseded backup ${ref.name}`)
              }
              const resPostLease = await readIfPresent(bPath)
              if (
                !resPostLease.present ||
                resPostLease.text === '' ||
                utf8Length(resPostLease.text) !== ref.size ||
                fnv1a(resPostLease.text) !== ref.fnv1a
              ) {
                await markAlreadyAbsentOrSwapped(entry, bPath, ref, resPostLease, isPreExisting)
                continue
              }
              if (!isOwnHeldBackupLease(bLeaseConfirm)) {
                mutatedChild = ref.name
                throw new Error(`lost backup lease for superseded backup ${ref.name}`)
              }
              try {
                await this.io.writeFile(bPath, '')
              } catch (truncErr) {
                if (isPreExisting) {
                  // Only promote the matching kept replacement out of rollback
                  // if the pre-existing backup may have been modified/truncated
                  // on disk; if exact bytes remain intact, leave the replacement
                  // in `newlyStaged` so rollback avoids leaving two live copies.
                  let stillIntact = false
                  try {
                    const post = await readIfPresent(bPath)
                    stillIntact = post.present && post.text !== '' && utf8Length(post.text) === ref.size && fnv1a(post.text) === ref.fnv1a
                  } catch {
                    stillIntact = false
                  }
                  if (!stillIntact) promoteKeptReplacements(entry, ref)
                }
                throw truncErr
              }
              this.retiredEmpty.add(bPath)
              absentBackups.add(ref.name)
              if (isPreExisting) promoteKeptReplacements(entry, ref)
              else removedNewlyStaged.add(ref.name)
              try {
                await this.io.writeFile(
                  doneFileOf(dir, ref.name, guardMark),
                  journalText({ fates: '', reasons: [], refusals: [], size: 0, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: this.io.now() }),
                )
              } catch {
                // Best-effort sentinel write after superseded backup truncation.
              }
            }
          } finally {
            syncNewlyStaged()
          }
        }
      }
      return {
        ok: true,
        backups: backups.filter(b => !absentBackups.has(b.name) && !uncleanBackups.has(b.name)),
        newlyStaged,
        priorAttempts: [...priorAttemptsSet],
      }
    } catch {
      for (const ref of newlyStaged) {
        const bPath = joinPath(dir, ref.name)
        try {
          const lease = (await this.io.storeGet(`lease:${dest}/${ref.name}`)) as { by?: string; holder?: string; until?: number } | undefined
          if (isForeignChildLease(lease)) continue
          const res = await readIfPresent(bPath)
          if (res.text === '' || (utf8Length(res.text) === ref.size && fnv1a(res.text) === ref.fnv1a)) {
            if (res.text !== '') await this.io.writeFile(bPath, '')
            if (res.present) this.retiredEmpty.add(bPath)
            await this.io.writeFile(
              doneFileOf(dir, ref.name, guardMark),
              res.present
                ? journalText({ fates: '', reasons: [], refusals: [], size: 0, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: this.io.now() })
                : '',
            )
          }
        } catch {
          // Best-effort rollback of newly staged standalone backups.
        }
      }
      return leasedChild !== undefined
        ? { ok: false, leasedChild }
        : mutatedChild !== undefined
          ? { ok: false, mutatedChild }
          : { ok: false }
    } finally {
      for (const cName of [...acquiredChildLeases, ...acquiredPhase4BackupLeases]) {
        try {
          const curLease = (await this.io.storeGet(`lease:${dest}/${cName}`)) as { by?: string; holder?: string } | undefined
          if (curLease?.by === me && curLease?.holder === this.mark) await this.io.storeDelete(`lease:${dest}/${cName}`)
        } catch {
          // Best-effort release of temporary child/backup staging lease.
        }
      }
    }
  }

  // This writer's own mark beside `source` let go. Best effort: returns true
  // only once truncation succeeds (and removes the tracked sending mark).
  private async unmark(source: Source): Promise<boolean> {
    try {
      await this.io.writeFile(doneFileOf(source.dir, source.name, this.mark), '')
      this.activeSendingMarks.delete(joinPath(source.dir, source.name))
      return true
    } catch {
      // Left on disk.
      return false
    }
  }

  // Replays one file; false when what it left is written out but the file
  // itself could not be emptied.
  private async backfillFile(
    dir: string,
    name: string,
    file: ParsedFile,
    source: Source,
    c: Config,
    kinds: readonly DeadLetterKind[],
    trigger: BackfillReport['trigger'],
    report: BackfillReport,
    tally: ReplayTally,
    parentIndex?: RunParentIndex,
    supersededUnaccounted?: Partial<Journal>,
    emptiedInRun?: Set<string>,
    parentAccountedKeys?: ReadonlySet<string>,
    allowStagedFor?: string,
    parentSkipIndices?: ReadonlySet<number>,
    sourceFnv1a?: string,
    forceV2 = false,
    onV1StashEmptied?: (parentName: string, stashName: string) => void,
    supersededConflictV2?: Partial<Journal>,
  ): Promise<boolean | 'skipped'> {
    const path = joinPath(dir, name)
    const { lines } = file
    const fileKind = kindOf(name) ?? 'retry'
    // A line is sent only to the table it records, and only by a replay that
    // sends its kind: one that runs by itself never sends a refused row,
    // whatever file holds it. The others stay as written.
    const table = tableRef(c)
    const mine: DeadLetterLine[] = []
    // Where each of `mine` is in the file, and what became of each line.
    const at: number[] = []
    const fates: string[] = []
    const reasons: string[] = []
    const refusals: number[] = []
    let kept = 0
    let skippedByParent = false
    const skippedRowKeys: string[] = []
    const skippedIndices = new Set<number>()
    lines.forEach((line, i) => {
      if (parentSkipIndices?.has(i)) {
        fates.push('L')
        skippedByParent = true
        skippedIndices.add(i)
        skippedRowKeys.push(childRowIdentity(line) ?? parentRowIdentity(line, name, i))
        return
      }
      if (parentAccountedKeys !== undefined) {
        const identity = childRowIdentity(line)
        const selfIdentity = parentRowIdentity(line, name, i)
        if ((identity !== null && parentAccountedKeys.has(identity)) || parentAccountedKeys.has(selfIdentity)) {
          fates.push('L')
          skippedByParent = true
          skippedIndices.add(i)
          skippedRowKeys.push(identity !== null && parentAccountedKeys.has(identity) ? identity : selfIdentity)
          return
        }
      }
      const kind = isDeadLetterKind(line.kind) ? line.kind : fileKind
      if (line.table === table && kinds.includes(kind)) {
        const keyedLine = ensureRowEventId(line, name, i)
        mine.push({ ...keyedLine, kind })
        at.push(i)
        fates.push('W')
      } else {
        kept += 1
        fates.push('K')
        if (line.table !== table) report.otherTableRows += 1
      }
    })
    const keys = mine.map((line, n) => keyOf(line, name, at[n] as number))
    // A row BigQuery refused: kept, with the reason, for /bqaa-backfill.
    const refuse = (n: number, reason: string): void => {
      report.rowsRefused += 1
      let why = diagnostic(reason)
      // Past the reasons a replay keeps, one stands for every other.
      if (!reasons.includes(why) && reasons.length >= MAX_REASONS - 1) why = OTHER_REASON
      let k = reasons.indexOf(why)
      if (k === -1) k = reasons.push(why) - 1
      fates[at[n] as number] = 'R'
      refusals.push(k)
    }
    let changed = skippedByParent
    let marked = false
    let prePlacedChildGuards: Map<string, number> | undefined
    let newlyPlacedChildGuards: string[] = []
    let prevChildGuardMarks = new Map<string, string>()
    let preStagedBackups: BackupFile[] | undefined
    let newlyStagedBackups: BackupFile[] = []
    let guardAttempt: string | undefined
    let guardAttempts: string[] | undefined
    let preGuardChecked = false
    const uncertainLines: number[] = []
    const recordUncertain = (first: number, count: number): void => {
      for (let i = 0; i < count; i += 1) uncertainLines.push(at[first + i] as number)
    }
    const dispatchReplayPost = async (body: string, token: string, needsReserve: boolean): Promise<HttpAnswer | { error: string; uncertain?: boolean }> =>
      this.replayPost(insertAllUrl(c), body, token, c.requestTimeoutMs, needsReserve)
    let index = 0
    while (index < mine.length) {
      if (report.error || this.replayStops(trigger, tally)) break
      let bytes = 0
      let end = index
      while (end < mine.length && end - index < c.maxBatchRows) {
        const size = rowBytes((mine[end] as DeadLetterLine).row)
        if (end > index && bytes + size > c.maxBatchBytes) break
        bytes += size
        end += 1
      }
      const first = index
      const chunk = mine.slice(index, end)
      const needsReserve = first > 0 || end < mine.length || kept > 0 || file.unreadable.length > 0
      index = end
      let token: string
      try {
        token = await this.replayToken()
      } catch (err) {
        report.error = diagnostic(`authentication: ${messageOf(err)}`)
        continue
      }
      if (this.replayHalted()) break
      if (!marked) {
        if (!(await this.markSending(path, source, trigger, report, supersededUnaccounted, allowStagedFor, supersededConflictV2))) break
        marked = true
      }
      if (trigger === 'force' && !preGuardChecked) {
        preGuardChecked = true
        const guardInfo = await this.discoverLiveChildrenForForce(source, c, parentIndex, true)
        if (guardInfo === null) {
          await this.unmark(source)
          report.error = diagnostic(`could not inspect live children of ${name} before forced replay; retrying later`)
          return false
        }
        const { targets: guardTargets, expectedParents, entries: guardEntries } = guardInfo
        if (guardTargets.size > 0) {
          const attemptToken = `${this.mark}-${++this.seq}-${randomHex(3)}`
          const placedResult = await this.placeChildGuards(dir, name, source.size, guardTargets, attemptToken, undefined, guardEntries)
          if (placedResult === null) {
            await this.unmark(source)
            report.error = diagnostic(`could not guard live children of ${name} before forced replay; retrying later`)
            return false
          }
          const backupResult = await this.stageChildBackups(dir, name, source.size, c, guardTargets, attemptToken, undefined, guardEntries, expectedParents)
          if (!backupResult.ok) {
            const guardMark = `${this.mark}g`
            for (const guardedPath of placedResult.newlyPlaced) {
              try {
                await this.io.writeFile(doneFileOf(dir, baseOf(guardedPath), guardMark), placedResult.prevMarks.get(guardedPath) ?? '')
              } catch {
                // Best-effort rollback of newly placed child guards.
              }
            }
            await this.unmark(source)
            if (backupResult.leasedChild !== undefined) {
              const childLeasePath = joinPath(dir, backupResult.leasedChild)
              const childLeaseMsg = diagnostic(`another session's lease holds ${backupResult.leasedChild} (ten minutes at most); it waits for the next replay`)
              const parentLeaseMsg = diagnostic(`another session's lease holds child ${backupResult.leasedChild} of ${name} (ten minutes at most); it waits for the next replay`)
              const childEntry: HeldEntry = { reason: childLeaseMsg, mayBeActive: true, activeCertain: true }
              this.currentScanHeld.set(childLeasePath, childEntry)
              this.setHeldPath(childLeasePath, childEntry)
              this.noteHeld(report, trigger, parentLeaseMsg, path, true, true)
              report.skippedFiles += 1
              return 'skipped'
            }
            if (backupResult.mutatedChild !== undefined) {
              const parentMutMsg = diagnostic(`child ${backupResult.mutatedChild} of ${name} changed while staging backups; it waits for the next replay`)
              this.noteHeld(report, trigger, parentMutMsg, path, false, false)
              report.skippedFiles += 1
              return 'skipped'
            }
            report.error = diagnostic(`could not stage standalone backups for live children of ${name} before forced replay; retrying later`)
            return false
          }
          guardAttempt = attemptToken
          guardAttempts = normalizeAttempts(attemptToken, [...placedResult.priorAttempts, ...backupResult.priorAttempts])
          prePlacedChildGuards = placedResult.placed
          newlyPlacedChildGuards = placedResult.newlyPlaced
          prevChildGuardMarks = placedResult.prevMarks
          if (backupResult.backups.length > 0) preStagedBackups = backupResult.backups
          newlyStagedBackups = backupResult.newlyStaged
        }
      }
      if (this.replayHalted()) break
      const body = insertAllBody(chunk.map(l => l.row))
      if (this.replayHalted()) break
      tally.requests += 1
      let answer = await dispatchReplayPost(body, token, needsReserve)
      if ('error' in answer) {
        if (answer.uncertain) recordUncertain(first, chunk.length)
        report.error = diagnostic(answer.error)
        continue
      }
      let outcome = classifyInsert(answer, chunk.length)
      if (outcome.kind === 'auth' && !this.closing) {
        // As for a send: one more try at once with a fresh token, and a
        // second 401 is the credentials notice. The rows keep the user_id
        // they were parked with. Once the exit began, no fresh token is
        // fetched.
        this.dropToken()
        try {
          token = await this.getToken()
        } catch (err) {
          report.error = diagnostic(`authentication: ${messageOf(err)}`)
          continue
        }
        if (this.closing) break
        tally.requests += 1
        answer = await dispatchReplayPost(body, token, needsReserve)
        if ('error' in answer) {
          if (answer.uncertain) recordUncertain(first, chunk.length)
          report.error = diagnostic(answer.error)
          continue
        }
        outcome = classifyInsert(answer, chunk.length)
        if (outcome.kind === 'auth') this.noteProblem('credentials', `BigQuery refused a fresh token too: ${outcome.message}`)
      }
      if (outcome.kind === 'not-found' && !this.closing && this.mayCreateTable(c, outcome.missing)) {
        if (await this.createTable(c, token)) {
          if (this.replayHalted()) break
          tally.requests += 1
          answer = await dispatchReplayPost(body, token, needsReserve)
          if ('error' in answer) {
            if (answer.uncertain) recordUncertain(first, chunk.length)
            report.error = diagnostic(answer.error)
            continue
          }
          outcome = classifyInsert(answer, chunk.length)
        }
      }
      if (outcome.kind === 'ok' || outcome.kind === 'partial') {
        // BigQuery took the request: the table is there and the credentials
        // work, whatever it made of each row. The command's replay sends
        // the refused rows too, so its count of rows parked meanwhile starts
        // over.
        if (trigger === 'command' || trigger === 'force') {
          this.parkedDuringProblem = 0
          this.parkedIds.clear()
          this.parkedRough = false
        }
        let landed = 0
        const refused: string[] = []
        let refusal = ''
        const { rejected, retry } = outcome.kind === 'partial' ? outcome : { rejected: new Map<number, string>(), retry: new Set<number>() }
        chunk.forEach((_, i) => {
          const reason = rejected.get(i)
          if (reason !== undefined) {
            refused.push(keys[first + i] as string)
            refusal = reason
            refuse(first + i, reason)
          } else if (!retry.has(i)) {
            landed += 1
            fates[at[first + i] as number] = 'L'
          }
        })
        report.rowsSent += landed
        this.counters.batches += 1
        this.counters.sent += landed
        this.counters.replayed += landed
        // In the order they came, as for a send: rows landing end the count,
        // then this request's refusals start it again.
        this.tookRequest(landed)
        this.refusedOnReplay(refused, refusal)
        // Said at once, before the file is emptied (which may fail).
        if (landed > 0) this.call(() => this.io.sent?.(landed, c))
        // Rows asked for again, and nothing else, leave the file as it was.
        if (outcome.kind === 'ok' || outcome.retry.size < chunk.length) changed = true
        continue
      }
      if (outcome.kind === 'rejected') {
        // Refused whole, as a send would be: parked for /bqaa-backfill, and
        // access denied is the notice. The rest waits for the next replay.
        if (outcome.denied) this.noteProblem(outcome.denied, outcome.message, 'write')
        else this.tableAnswered()
        chunk.forEach((line, i) => refuse(first + i, outcome.message))
        this.refusedOnReplay(keys.slice(first, first + chunk.length), outcome.message)
        changed = true
        report.error = diagnostic(outcome.message)
        continue
      }
      if (outcome.kind === 'auth') this.dropToken()
      if (outcome.kind === 'not-found') this.missingDestination(outcome)
      report.error = diagnostic(outcome.message)
    }
    tally.waiting += mine.filter((line, n) => fates[at[n] as number] === 'W' && line.kind !== 'rejected').length
    report.rowsLeft += at.filter(i => fates[i] !== 'L').length + kept
    const needsSplit = uncertainLines.length > 0 && (uncertainLines.length < lines.length || file.unreadable.length > 0)
    // Nothing sent and nothing new to record: the file stays as it was, and
    // its mark goes while it is still this writer's (best effort: one left is
    // this writer's own). When the whole single-batch file had an unanswered
    // exit-replay request, keep its mark standing instead of zeroing it.
    if (!changed && !needsSplit) {
      if (marked) {
        if (uncertainLines.length > 0) {
          this.uncertainSources.set(path, source.size)
          this.noteHeld(
            report,
            trigger,
            `a replay of ${name} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`,
            path,
          )
          this.activeSendingMarks.delete(path)
        } else {
          await this.unmark(source)
          const guardMark = `${this.mark}g`
          if (newlyStagedBackups.length > 0) {
            const dest = destinationDir(tableRef(c))
            const me = this.sessionId() ?? 'unknown'
            for (const ref of newlyStagedBackups) {
              const bPath = joinPath(dir, ref.name)
              try {
                const lease = (await this.io.storeGet(`lease:${dest}/${ref.name}`)) as { by?: string; holder?: string; until?: number } | undefined
                if (
                  lease &&
                  typeof lease.until === 'number' &&
                  lease.until > this.io.now() &&
                  (lease.by !== me || typeof lease.holder !== 'string' || lease.holder === '' || lease.holder !== this.mark)
                ) {
                  continue
                }
                const exists = this.io.exists === undefined ? true : await this.io.exists(bPath)
                const cur = exists ? await this.io.readFile(bPath) : ''
                if (cur === '' || (utf8Length(cur) === ref.size && fnv1a(cur) === ref.fnv1a)) {
                  if (cur !== '') await this.io.writeFile(bPath, '')
                  if (exists) this.retiredEmpty.add(bPath)
                  await this.io.writeFile(
                    doneFileOf(dir, ref.name, guardMark),
                    exists
                      ? journalText({ fates: '', reasons: [], refusals: [], size: 0, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: this.io.now() })
                      : '',
                  )
                }
              } catch {
                // Best-effort clear of newly staged backup when nothing was sent.
              }
            }
          }
          if (newlyPlacedChildGuards.length > 0) {
            for (const guardedPath of newlyPlacedChildGuards) {
              try {
                await this.io.writeFile(doneFileOf(dir, baseOf(guardedPath), guardMark), prevChildGuardMarks.get(guardedPath) ?? '')
              } catch {
                // Best-effort clear of newly placed child guard mark when nothing was sent.
              }
            }
          }
        }
      }
      return true
    }
    if (!marked) {
      if (this.replayHalted() || !(await this.markSending(path, source, trigger, report, supersededUnaccounted, allowStagedFor, supersededConflictV2))) return false
      marked = true
    }
    // What is left goes to new files first, each kind to files of its own (a
    // row refused here to a `rejected` file, which no replay that runs by
    // itself reads; rows of an unanswered exit-replay batch to their own
    // marked file so unsubmitted batches stay eligible for automatic replay),
    // each file ending with its completion record; only once
    // every one is written is the source emptied: `$.fs` has no rename or
    // delete. A write that fails leaves the source as it was, so an unsent
    // row is never held only in memory, and this outcome is kept: the next
    // replay finishes writing it out (`writeOut`) and sends none of the
    // file again.
    const outcome: Outcome = {
      fates: fates.join(''),
      reasons,
      refusals,
      ...(uncertainLines.length > 0 ? { uncertainLines } : {}),
    }
    const { files: rest, stampedIds } = leftoverFiles(file, fileKind, outcome, name, true)
    let layoutsDiffer = false
    if (stampedIds && rest.length > 1) {
      const unstampedRes = leftoverFiles(file, fileKind, outcome, name, false)
      layoutsDiffer = !sameLeftoverPartitioning(rest, unstampedRes.files)
    }
    const files = rest.map(({ kind, text, uncertain }) => ({
      path: joinPath(dir, fileName(kind, this.io.now(), this.sessionId(), ++this.seq, this.mark)),
      text,
      ...(uncertain ? { uncertain: true } : {}),
    }))
    // Another writer that replayed the file at the same time may have
    // recorded its outcome meanwhile, or finished it: writeOut finds out
    // before it records this one.
    const normalizedSkippedRowKeys = normalizeSkippedRowKeys(skippedRowKeys)
    const landedRowKeysRaw: string[] = []
    if (normalizedSkippedRowKeys.length > 0 && /[^L]/.test(outcome.fates)) {
      lines.forEach((line, i) => {
        if (fates[i] === 'L' && !skippedIndices.has(i)) {
          landedRowKeysRaw.push(childRowIdentity(line) ?? parentRowIdentity(line, name, i))
        }
      })
    }
    const normalizedLandedRowKeys = normalizeSkippedRowKeys(landedRowKeysRaw)
    const useV2 =
      uncertainLines.length > 0 ||
      (stampedIds && layoutsDiffer) ||
      forceV2 ||
      normalizedSkippedRowKeys.length > 0 ||
      normalizedLandedRowKeys.length > 0
    const accountedRowKeys =
      trigger === 'force'
        ? new Set([
            ...lines.map((line, i) => parentRowIdentity(line, name, i)),
            ...(parentAccountedKeys ?? []),
          ])
        : undefined
    const leftoverPartsByRowKey =
      trigger === 'force' && (parentAccountedKeys === undefined || parentAccountedKeys.size === 0)
        ? buildLeftoverPartsByRowKey(rest, files)
        : undefined
    const resolvedFnv1a = sourceFnv1a ?? source.fnv1a
    const rewrite: Rewrite = {
      ...source,
      ...outcome,
      ...(resolvedFnv1a !== undefined ? { fnv1a: resolvedFnv1a, sourceFnv1a: resolvedFnv1a } : {}),
      files,
      waits: rest.some(f => f.kind !== 'rejected'),
      filed: false,
      seq: Math.max(
        0,
        supersededUnaccounted !== undefined ? seqOf(supersededUnaccounted) : 0,
        supersededConflictV2 !== undefined ? seqOf(supersededConflictV2) : 0,
      ),
      ...(useV2 ? { useV2: true } : {}),
      ...(stampedIds ? { stampedIds: true } : {}),
      ...(layoutsDiffer ? { layoutsDiffer: true } : {}),
      ...(trigger === 'force' ? { force: true } : {}),
      ...(accountedRowKeys !== undefined ? { accountedRowKeys } : {}),
      ...(normalizedSkippedRowKeys.length > 0 ? { skippedRowKeys: normalizedSkippedRowKeys } : {}),
      ...(normalizedLandedRowKeys.length > 0 ? { landedRowKeys: normalizedLandedRowKeys } : {}),
      ...(leftoverPartsByRowKey !== undefined ? { leftoverPartsByRowKey } : {}),
      ...(supersededUnaccounted !== undefined ? { supersededUnaccounted } : {}),
      ...(supersededConflictV2 !== undefined ? { supersededConflictV2 } : {}),
      ...(prePlacedChildGuards !== undefined && prePlacedChildGuards.size > 0 ? { childGuardMarks: prePlacedChildGuards } : {}),
      ...(preStagedBackups !== undefined && preStagedBackups.length > 0 ? { backupFiles: preStagedBackups } : {}),
      ...(guardAttempt !== undefined ? { guardAttempt } : {}),
      ...(guardAttempts !== undefined && guardAttempts.length > 0 ? { guardAttempts } : {}),
    }
    const uncertainFiles = rewrite.files.filter(f => f.uncertain)
    const hadHeldReason = report.held !== null
    if (uncertainFiles.length > 0) {
      this.noteHeld(
        report,
        trigger,
        `a replay of ${name} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`,
        path,
      )
      this.activeSendingMarks.delete(path)
    }
    let done = false
    try {
      done = await this.writeOut(path, rewrite, c, parentIndex, emptiedInRun, onV1StashEmptied)
    } finally {
      if (uncertainFiles.length > 0) {
        if (!done) {
          for (const f of uncertainFiles) {
            if (f.text !== null) {
              this.deleteHeldPath(f.path)
              this.currentScanHeld.delete(f.path)
            }
          }
        }
        const firstWrittenUncertain = uncertainFiles.find(f => f.text === null)
        if (!hadHeldReason && firstWrittenUncertain !== undefined) {
          const updated = diagnostic(
            `a replay of ${baseOf(firstWrittenUncertain.path)} sent rows and has recorded no outcome (no answer before the session ended); /bqaa-backfill force replays the file afresh`,
          )
          const updatedEntry: HeldEntry = { reason: updated, mayBeActive: false }
          report.held = updated
          this.setHeldPath(firstWrittenUncertain.path, updatedEntry)
          this.currentScanHeld.set(firstWrittenUncertain.path, updatedEntry)
        } else if (!done && !this.rewrites.has(path) && firstWrittenUncertain === undefined && !hadHeldReason) {
          report.held = null
        }
        report.heldFiles = this.currentScanHeld.size
        const heldCount = Math.max(report.heldFiles, this.heldCountIn(dir))
        const active = this.hasActiveHeldIn(dir)
        this.inProgressHeld = {
          files: heldCount,
          reason: report.held ?? this.inProgressHeld.reason,
          trigger,
          mayBeActive: active,
        }
      }
    }
    if (!done && rewrite.deferredByLease === true) {
      const heldNow = this.currentScanHeld.get(path)
      if (heldNow !== undefined) {
        report.held ??= heldNow.reason
        report.heldFiles = this.currentScanHeld.size
      }
      report.skippedFiles += 1
      return 'skipped'
    }
    // The file done, clear our sending mark only when this write did not
    // replace it with a retired done mark (`wroteDone`). On `v2` splits,
    // `writeOut` already released the sending mark after writing the
    // separate retired mark and emptying `path`.
    if (done && !rewrite.wroteDone) await this.unmark(source)
    if (done && allowStagedFor !== undefined) {
      const ownGuard = doneFileOf(dir, name, `${this.mark}g`)
      try {
        if (this.io.exists === undefined || (await this.io.exists(ownGuard))) {
          await this.io.writeFile(ownGuard, '')
        }
      } catch {
        // Best-effort clear of our own child guard mark once the child is done.
      }
    }
    return done
  }

  // ---- status ------------------------------------------------------------

  snapshot(): {
    queued: number
    queuedBytes: number
    inFlight: number
    dropped: number
    counters: Counters
    lastError: { message: string; at: number } | null
    lastSuccessAt: number | null
    pausedUntil: number
    consecutiveFailures: number
    hasToken: boolean
    problem: Problem | null
    waiting: number
    waitingText: string
    identity: 'off' | 'pending' | 'found' | 'failed'
  } {
    const c = this.config()
    return {
      queued: this.queue.length,
      queuedBytes: this.queue.bytes,
      inFlight: this.inFlightRows.length,
      dropped: this.counters.dropped + this.queue.dropped,
      counters: { ...this.counters },
      lastError: this.lastError,
      lastSuccessAt: this.lastSuccessAt,
      pausedUntil: this.pausedUntil,
      consecutiveFailures: this.consecutiveFailures,
      hasToken: this.token !== null && this.io.now() < this.token.expiresAt,
      problem: this.problem,
      waiting: this.waitingRows(),
      waitingText: this.waitingText(),
      identity: !c.userIdFromCredentials ? 'off' : this.token === null || this.identity?.token !== this.token.value ? 'pending' : this.identity.email === null ? 'failed' : 'found',
    }
  }
}
