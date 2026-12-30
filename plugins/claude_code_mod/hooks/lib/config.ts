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

// Resolves the mod's configuration from its userConfig options (plugin.json)
// and the BQAA_* environment variables the settings-hook tracing plugin
// already uses. Pure: no `$` calls here, so it can be unit tested directly.

export const PLUGIN_NAME = 'bigquery-agent-analytics-mod'
export const PLUGIN_VERSION = '0.1.4'
export const WRITER_LABEL = `${PLUGIN_NAME}/${PLUGIN_VERSION}`

export const DEFAULT_TABLE = 'agent_events'
export const DEFAULT_LOCATION = 'US'
export const DEFAULT_AGENT_NAME = 'coding-agent'
export const DEFAULT_TOKEN_COMMAND = 'gcloud auth application-default print-access-token'

// Option values as `register(on, options)` receives them.
export type Options = Readonly<Record<string, string | number | boolean | readonly string[]>>

// The environment variables the mod reads, each read by literal name in
// register.ts (the mods API requires literal names for `$.env.get`).
export type EnvSnapshot = Partial<Record<EnvName, string>>
export type EnvName =
  | 'BQAA_PROJECT_ID'
  | 'GCP_PROJECT_ID'
  | 'GOOGLE_CLOUD_PROJECT'
  | 'BQAA_DATASET'
  | 'BQ_DATASET'
  | 'BQAA_TABLE'
  | 'BQ_TABLE'
  | 'BQAA_LOCATION'
  | 'BQAA_TRACE_ENABLED'
  | 'BQAA_DRY_RUN'
  | 'BQAA_AGENT_NAME'
  | 'BQAA_USER_ID'
  | 'USER'
  | 'USERNAME'
  | 'HOME'
  | 'USERPROFILE'
  | 'BQAA_DEAD_LETTER_DIR'
  | 'BQAA_ACCESS_TOKEN_COMMAND'
  | 'BQAA_REQUEST_TIMEOUT_MS'
  | 'BQAA_MAX_QUEUE_ROWS'
  | 'BQAA_EXIT_FLUSH_MS'
  | 'BQAA_AUTO_CREATE_TABLE'
  | 'BQAA_AUTO_BACKFILL'

export type Config = {
  // Whether rows are captured at all.
  enabled: boolean
  // Rows go to local JSONL files instead of BigQuery.
  dryRun: boolean
  project: string
  dataset: string
  table: string
  location: string
  agentName: string
  userId: string
  // Cap, in characters, for each JSON payload column (content, attributes).
  maxPayloadChars: number
  flushIntervalMs: number
  // Client-side bound on one insertAll request; the host also caps a
  // `$.http.fetch` call at 30 seconds.
  requestTimeoutMs: number
  maxQueueRows: number
  // Queue and batch bounds in bytes are UTF-8 bytes.
  maxQueueBytes: number
  maxBatchRows: number
  maxBatchBytes: number
  maxRetries: number
  // How long session.end may wait for its spill file to be written.
  exitFlushMs: number
  deadLetterDir: string
  // Whether `deadLetterDir` is the default one, under the home directory
  // (~/.bqaa-mod/dead-letter): the one scripts/clean_dead_letter.py cleans
  // when given no directory.
  deadLetterDirIsDefault: boolean
  dryRunDir: string
  accessTokenCommand: string[]
  tokenCommandTimeoutMs: number
  tokenTtlMs: number
  autoCreateTable: boolean
  autoBackfill: boolean
  // Opt-in identity: `user_id` from the credential's verified account, and
  // the machine's hostname in `session_metadata.host_name`. Both are
  // personal data, so both are off unless set.
  userIdFromCredentials: boolean
  recordHostname: boolean
  // Why rows will not reach BigQuery, if anything stops them.
  problems: string[]
  // Non-fatal configuration notices (clamped numbers, coerced strings,
  // invalid BigQuery/GCP identifiers, or invalid values that fell back to defaults).
  warnings: readonly string[]
}

// A value as an option notice shows it: a number or a boolean as it is; a
// string only when it is a short plain word or number (`"false"`, `"maybe"`,
// `"5000"`), else by its length alone, so a secret, a path or a token set as
// an option by mistake never reaches a notice, /bqaa-status or a log; a list
// or an object by its shape.
const SAFE_OPTION_TEXT = /^(?:true|false|yes|no|on|off|-?\d{1,16}(?:\.\d{1,16})?|[a-z]{1,16})$/i
const formatOptionValue = (value: unknown): string => {
  if (typeof value === 'string') {
    if (value === '') return '""'
    return SAFE_OPTION_TEXT.test(value) ? JSON.stringify(value) : `<redacted string, ${value.length} chars>`
  }
  if (typeof value === 'number' || typeof value === 'boolean') return String(value)
  if (value === null) return 'null'
  if (Array.isArray(value)) return `<list of ${value.length} item(s)>`
  return `<${typeof value}>`
}

const clampEnvInt = (value: string | undefined, fallback: number, min: number, max: number): number => {
  if (value === undefined) return fallback
  const trimmed = value.trim()
  if (trimmed === '') return fallback
  const n = Number(trimmed)
  if (!Number.isFinite(n)) return fallback
  return Math.min(max, Math.max(min, Math.round(n)))
}

const readIntOption = (
  name: string,
  value: unknown,
  fallback: number,
  min: number,
  max: number,
  warnings: string[],
): number => {
  if (value === undefined) return fallback
  if (typeof value !== 'number' && typeof value !== 'string') {
    warnings.push(`option ${name} (${formatOptionValue(value)}) is not a number; using default ${fallback}`)
    return fallback
  }
  const fromString = typeof value === 'string'
  const raw = fromString ? value.trim() : value
  if (fromString && raw === '') {
    warnings.push(`option ${name} ("") is not a valid number; using default ${fallback}`)
    return fallback
  }
  const n = fromString ? Number(raw) : (raw as number)
  if (!Number.isFinite(n)) {
    warnings.push(`option ${name} (${formatOptionValue(value)}) is not a finite number; using default ${fallback}`)
    return fallback
  }
  const rounded = Math.round(n)
  const clamped = Math.min(max, Math.max(min, rounded))
  if (clamped !== rounded) {
    warnings.push(`option ${name} (${formatOptionValue(value)}) is outside ${min}-${max}; clamped to ${clamped}`)
  } else if (fromString) {
    warnings.push(`option ${name} (${formatOptionValue(value)}) coerced from string to number ${clamped}`)
  } else if (rounded !== n) {
    warnings.push(`option ${name} (${n}) rounded to integer ${clamped}`)
  }
  return clamped
}

const isFalse = (value: string | undefined): boolean =>
  value !== undefined && ['false', '0', 'no', 'off'].includes(value.trim().toLowerCase())

const isTrue = (value: string | undefined): boolean =>
  value !== undefined && ['true', '1', 'yes', 'on'].includes(value.trim().toLowerCase())

const readBoolOption = (name: string, value: unknown, fallback: boolean, warnings: string[]): boolean => {
  if (value === undefined) return fallback
  if (typeof value === 'boolean') return value
  // 0 and 1, as a settings file may spell a switch: off and on. Any other
  // number is no boolean.
  if (value === 0 || value === 1) {
    warnings.push(`option ${name} (${value}) coerced from number to boolean ${value === 1}`)
    return value === 1
  }
  if (typeof value === 'string') {
    if (isTrue(value)) {
      warnings.push(`option ${name} (${formatOptionValue(value)}) coerced from string to boolean true`)
      return true
    }
    if (isFalse(value)) {
      warnings.push(`option ${name} (${formatOptionValue(value)}) coerced from string to boolean false`)
      return false
    }
  }
  warnings.push(`option ${name} (${formatOptionValue(value)}) is not a valid boolean; using default ${fallback}`)
  return fallback
}

const text = (value: unknown): string => (typeof value === 'string' ? value.trim() : '')

// A switch read from the environment. Unset or blank leaves it to the option.
// Any other text that is no boolean is a mistake in a switch someone meant to
// set, so it takes the value that keeps rows out of BigQuery, and `outcome`
// says so in the notice.
const readBoolEnv = (
  name: EnvName,
  value: string | undefined,
  whenUnset: boolean,
  whenInvalid: boolean,
  outcome: string,
  warnings: string[],
): boolean => {
  const trimmed = text(value)
  if (trimmed === '') return whenUnset
  if (isTrue(trimmed)) return true
  if (isFalse(trimmed)) return false
  warnings.push(`${name} (${formatOptionValue(trimmed)}) is not a valid boolean (true/1/yes/on or false/0/no/off); ${outcome}`)
  return whenInvalid
}

const firstSet = (...values: (string | undefined)[]): string => {
  for (const value of values) {
    const v = (value ?? '').trim()
    if (v !== '') return v
  }
  return ''
}

// Splits a command line into argv: whitespace separated, with '...' and "..."
// quoting. No shell: `$.process.run` takes argv and runs no shell.
export function splitArgv(line: string): string[] {
  const out: string[] = []
  let current = ''
  let quote: '"' | "'" | null = null
  let hasToken = false
  for (const ch of line) {
    if (quote) {
      if (ch === quote) quote = null
      else current += ch
      continue
    }
    if (ch === '"' || ch === "'") {
      quote = ch
      hasToken = true
      continue
    }
    if (/\s/.test(ch)) {
      if (hasToken) out.push(current)
      current = ''
      hasToken = false
      continue
    }
    current += ch
    hasToken = true
  }
  if (hasToken) out.push(current)
  return out
}

export const joinPath = (dir: string, name: string): string => {
  const win = /^[A-Za-z]:\\|^\\\\/.test(dir) || (!dir.includes('/') && dir.includes('\\'))
  const sep = win ? '\\' : '/'
  const normName = win ? name.replaceAll('/', '\\') : name
  return dir.endsWith('/') || dir.endsWith('\\') ? dir + normName : `${dir}${sep}${normName}`
}

export const isAbsoluteAnyOs = (p: string): boolean => /^(\/|\\\\|[A-Za-z]:[\\/])/.test(p)

function resolveDeadLetterDir(
  rawDeadLetter: string,
  home: string,
  warnings: string[],
): { deadLetterDir: string; deadLetterDirIsDefault: boolean } {
  const fallback = home ? joinPath(home, '.bqaa-mod/dead-letter') : ''
  if (rawDeadLetter === '') return { deadLetterDir: fallback, deadLetterDirIsDefault: fallback !== '' }
  let expanded = rawDeadLetter
  if (rawDeadLetter === '~') expanded = home
  else if (rawDeadLetter.startsWith('~/') || rawDeadLetter.startsWith('~\\')) {
    expanded = home ? joinPath(home, rawDeadLetter.slice(2).replaceAll('\\', '/')) : rawDeadLetter
  }
  if (expanded !== '' && isAbsoluteAnyOs(expanded)) {
    return { deadLetterDir: expanded, deadLetterDirIsDefault: false }
  }
  if (fallback !== '') {
    warnings.push(`deadLetterDir (${JSON.stringify(rawDeadLetter)}) is not an absolute path; using default ${fallback}`)
    return { deadLetterDir: fallback, deadLetterDirIsDefault: true }
  }
  warnings.push(`deadLetterDir (${JSON.stringify(rawDeadLetter)}) is not an absolute path and HOME is unset; disabling dead-letter directory`)
  return { deadLetterDir: '', deadLetterDirIsDefault: false }
}

// BigQuery and GCP identifier syntax checks, aligned with setup.sh and
// BigQuery REST rules so typos surface upfront in /bqaa-status instead of
// waiting for HTTP 400 on send.
export const VALID_PROJECT = /^(?:[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+:)?[a-z][-a-z0-9]{4,28}[a-z0-9]$/
export const VALID_DATASET = /^[A-Za-z0-9_]{1,1024}$/
export const VALID_TABLE = /^[A-Za-z0-9_][A-Za-z0-9_-]{0,1023}$/
export const VALID_LOCATION = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,62}[A-Za-z0-9])?$/

export function resolveConfig(options: Options, env: EnvSnapshot): Config {
  const problems: string[] = []
  const warnings: string[] = []
  const project = firstSet(text(options.project), env.BQAA_PROJECT_ID, env.GCP_PROJECT_ID, env.GOOGLE_CLOUD_PROJECT)
  const dataset = firstSet(text(options.dataset), env.BQAA_DATASET, env.BQ_DATASET)
  const table = firstSet(text(options.table), env.BQAA_TABLE, env.BQ_TABLE, DEFAULT_TABLE)
  const location = firstSet(text(options.location), env.BQAA_LOCATION, DEFAULT_LOCATION)
  if (project !== '' && !VALID_PROJECT.test(project)) {
    warnings.push('project does not match GCP project ID syntax (6-30 lowercase letters, digits, or hyphens, starting with a letter and ending with a letter or digit; optional domain: prefix)')
  }
  if (dataset !== '' && !VALID_DATASET.test(dataset)) {
    warnings.push('dataset does not match BigQuery dataset ID syntax (1-1024 letters, digits, or underscores; hyphens are not allowed)')
  }
  if (!VALID_TABLE.test(table)) {
    warnings.push('table does not match BigQuery table ID syntax (1-1024 letters, digits, underscores, or hyphens, starting with a letter, digit, or underscore)')
  }
  if (!VALID_LOCATION.test(location)) {
    warnings.push('location does not match BigQuery location syntax (1-64 letters, digits, or hyphens, e.g. US, EU, or us-central1)')
  }
  const home = firstSet(env.HOME, env.USERPROFILE)
  const rawDeadLetter = firstSet(text(options.deadLetterDir), env.BQAA_DEAD_LETTER_DIR)
  const { deadLetterDir, deadLetterDirIsDefault } = resolveDeadLetterDir(rawDeadLetter, home, warnings)
  // Kill switch and dry-run switch, as the tracing plugin spells them.
  const optEnabled = readBoolOption('enabled', options.enabled, true, warnings)
  const optDryRun = readBoolOption('dryRun', options.dryRun, false, warnings)
  // Each variable is read whatever the option says, so its notice always shows.
  const envEnabled = readBoolEnv('BQAA_TRACE_ENABLED', env.BQAA_TRACE_ENABLED, true, false, 'capture is off', warnings)
  const envDryRun = readBoolEnv('BQAA_DRY_RUN', env.BQAA_DRY_RUN, false, true, 'dry run is on', warnings)
  const enabled = optEnabled && envEnabled
  const dryRun = optDryRun || envDryRun

  if (!dryRun && (project === '' || dataset === '')) {
    problems.push('project and dataset are not set (userConfig project/dataset or BQAA_PROJECT_ID/BQAA_DATASET)')
  }
  if (deadLetterDir === '') {
    problems.push('no dead-letter directory: set userConfig deadLetterDir or BQAA_DEAD_LETTER_DIR (HOME is unset)')
  }
  const tokenLine = firstSet(text(options.accessTokenCommand), env.BQAA_ACCESS_TOKEN_COMMAND, DEFAULT_TOKEN_COMMAND)

  return {
    enabled,
    dryRun,
    project,
    dataset,
    table,
    location,
    agentName: firstSet(text(options.agentName), env.BQAA_AGENT_NAME, DEFAULT_AGENT_NAME),
    userId: firstSet(env.BQAA_USER_ID, env.USER, env.USERNAME, 'local-user'),
    maxPayloadChars: readIntOption('maxPayloadChars', options.maxPayloadChars, 16384, 1024, 500_000, warnings),
    flushIntervalMs: readIntOption('flushIntervalMs', options.flushIntervalMs, 5000, 1000, 300_000, warnings),
    requestTimeoutMs: clampEnvInt(env.BQAA_REQUEST_TIMEOUT_MS, 10_000, 1000, 30_000),
    maxQueueRows: clampEnvInt(env.BQAA_MAX_QUEUE_ROWS, 5000, 10, 100_000),
    maxQueueBytes: 8 * 1024 * 1024,
    maxBatchRows: 500,
    // `$.http.fetch` refuses a request body over 4 MiB, counted in
    // characters; UTF-8 bytes are never fewer, so this stays well under it.
    maxBatchBytes: 3 * 1024 * 1024,
    maxRetries: 3,
    exitFlushMs: clampEnvInt(env.BQAA_EXIT_FLUSH_MS, 800, 0, 1200),
    deadLetterDir,
    deadLetterDirIsDefault,
    dryRunDir: deadLetterDir ? joinPath(deadLetterDir, 'dry-run') : '',
    accessTokenCommand: splitArgv(tokenLine),
    tokenCommandTimeoutMs: 15_000,
    // Google access tokens last about an hour; refresh well before that.
    tokenTtlMs: 45 * 60 * 1000,
    autoCreateTable: !isFalse(env.BQAA_AUTO_CREATE_TABLE),
    autoBackfill: !isFalse(env.BQAA_AUTO_BACKFILL),
    userIdFromCredentials: readBoolOption('userIdFromCredentials', options.userIdFromCredentials, false, warnings),
    recordHostname: readBoolOption('recordHostname', options.recordHostname, false, warnings),
    problems,
    warnings,
  }
}

// Whether rows can be sent anywhere: BigQuery needs project and dataset;
// a dry run needs only somewhere to write.
export const canDeliver = (config: Config): boolean =>
  config.enabled && (config.dryRun ? config.dryRunDir !== '' : config.project !== '' && config.dataset !== '')

export const tableRef = (config: Config): string => `${config.project}.${config.dataset}.${config.table}`

// The dead-letter subdirectory for a table: its `project.dataset.table`
// reference percent-encoded, so each table has a safe directory name of its
// own on any file system.
export const destinationDir = (table: string): string =>
  encodeURIComponent(table).replace(/[!'()*~]/g, ch => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`)

// Where this configuration's dead-letter files go, and the only place its
// replays read: rows parked for another table are never sent here.
export const deadLetterPartition = (config: Config): string => joinPath(config.deadLetterDir, destinationDir(tableRef(config)))
