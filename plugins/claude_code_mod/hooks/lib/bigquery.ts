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

// BigQuery REST requests the writer makes through `$.http.fetch`:
// tabledata.insertAll (the legacy streaming API, which takes JSON over
// HTTP/1.1) and tables.insert for the optional create-on-first-use. The
// Storage Write API is gRPC only, which `$.http.fetch` does not speak.

import { type Config, WRITER_LABEL } from './config.ts'
import { AGENT_EVENTS_SCHEMA, type BqaaRow } from './rows.ts'
import { redactDiagnostic } from './sanitize.ts'

const API = 'https://bigquery.googleapis.com/bigquery/v2'
const seg = (s: string): string => encodeURIComponent(s)

export const insertAllUrl = (c: Config): string =>
  `${API}/projects/${seg(c.project)}/datasets/${seg(c.dataset)}/tables/${seg(c.table)}/insertAll`

export const tablesUrl = (c: Config): string => `${API}/projects/${seg(c.project)}/datasets/${seg(c.dataset)}/tables`

// Google's token information endpoint: names the account a token was issued
// to. The token goes in a POST body, never in the URL.
export const TOKEN_INFO_URL = 'https://oauth2.googleapis.com/tokeninfo'

// Client attribution: the mod's name and version (the label each row's
// `attributes.writer` carries), so BigQuery's own request and audit logs can
// tell this mod's requests, and its versions, apart. It holds nothing of the
// person, the session or the destination.
export const CLIENT_HEADERS: Readonly<Record<string, string>> = { 'user-agent': WRITER_LABEL, 'x-goog-api-client': WRITER_LABEL }

// The headers of a request to `url`: a BigQuery API request also carries the
// client attribution; a request to anything else (the token information
// endpoint) is sent as it is. Header names are case-insensitive, so a
// caller's own spelling of an attribution header (`User-Agent`) is dropped:
// kept, it would be sent beside the mod's and the two values joined.
export const requestHeaders = (url: string, headers: Record<string, string>): Record<string, string> => {
  if (!url.startsWith(`${API}/`)) return headers
  const others = Object.entries(headers).filter(([name]) => !Object.hasOwn(CLIENT_HEADERS, name.toLowerCase()))
  return { ...Object.fromEntries(others), ...CLIENT_HEADERS }
}

// `insertId` is the row's event_id, so BigQuery can drop a retried row on a
// best-effort basis; event_id stays in the row for exact dedup in SQL.
// skipInvalidRows: a bad row is reported alone instead of failing the batch.
// ignoreUnknownValues: a table created before schema v2 (no event_id column)
// still takes the rows.
export function insertAllBody(rows: readonly BqaaRow[]): string {
  return JSON.stringify({
    kind: 'bigquery#tableDataInsertAllRequest',
    skipInvalidRows: true,
    ignoreUnknownValues: true,
    rows: rows.map(row => ({ insertId: row.event_id, json: row })),
  })
}

export function createTableBody(c: Config): string {
  return JSON.stringify({
    tableReference: { projectId: c.project, datasetId: c.dataset, tableId: c.table },
    schema: AGENT_EVENTS_SCHEMA,
    timePartitioning: { type: 'DAY', field: 'timestamp' },
    clustering: { fields: ['event_type', 'agent', 'user_id'] },
    description: 'BigQuery Agent Analytics events written by the bigquery-agent-analytics-mod coding-agent mod.',
  })
}

export type HttpAnswer = { status: number; text: string }

// What a 404 says BigQuery could not find; `message` is redacted, to be shown.
export type Missing = 'project' | 'dataset' | 'table'
export type NotFound = { kind: 'not-found'; message: string; missing: Missing }

// Why BigQuery refused a request with a 403: an IAM permission is missing,
// billing (streaming inserts need it) or the BigQuery API is not enabled on
// the project, or, `forbidden`, anything else (an organization's policy, a
// token without the scope), which only the error itself tells.
export type Denial = 'permission' | 'billing' | 'api-disabled' | 'forbidden'

export type InsertOutcome =
  | { kind: 'ok' }
  // Some rows were rejected; `rejected` maps a row index to its reason.
  | { kind: 'partial'; rejected: Map<number, string>; retry: Set<number> }
  // Try again later (network, 408, 429, 5xx, quota).
  | { kind: 'retry'; message: string }
  // The token was refused: refresh it and try again.
  | { kind: 'auth'; message: string }
  // The table (or dataset, or project) does not exist.
  | NotFound
  // Needs the person's action (permissions, billing, a policy, bad request);
  // `denied` for every 403, which refuses the request whatever its rows.
  | { kind: 'rejected'; message: string; denied?: Denial }

const RETRYABLE_REASONS = new Set(['rateLimitExceeded', 'quotaExceeded', 'userRateLimitExceeded', 'backendError', 'internalError', 'timeout', 'stopped'])

// What is read of an error answer: `reason` is its first error's, `details`
// the reasons its ErrorInfo entries give and the service each is about.
type ApiError = { message: string | null; status: string; reason: string; details: { reason: string; service: string }[] }

const parseJson = <T>(text: string): T | null => {
  try {
    return JSON.parse(text) as T
  } catch {
    return null
  }
}

// An answer's JSON can hold anything anywhere, and a throw while it is read
// would lose the rows sent: each part is checked, never converted.
const textOf = (value: unknown): string => (typeof value === 'string' ? value : '')
const listOf = (value: unknown): unknown[] => (Array.isArray(value) ? value : [])
const fieldOf = (value: unknown, name: string): unknown => (value !== null && typeof value === 'object' ? (value as Record<string, unknown>)[name] : undefined)

function parseApiError(answer: HttpAnswer): ApiError {
  const error = fieldOf(parseJson<unknown>(answer.text), 'error')
  const message = fieldOf(error, 'message')
  return {
    message: typeof message === 'string' ? message : null,
    status: textOf(fieldOf(error, 'status')),
    reason: textOf(fieldOf(listOf(fieldOf(error, 'errors'))[0], 'reason')),
    details: listOf(fieldOf(error, 'details')).map(d => ({ reason: textOf(fieldOf(d, 'reason')), service: textOf(fieldOf(fieldOf(d, 'metadata'), 'service')) })),
  }
}

// Error text from an answer, redacted before it is cut: cut first, a
// credential across the cap would leave a piece too short to match.
export function apiErrorMessage(answer: HttpAnswer, error: ApiError = parseApiError(answer)): string {
  return redactDiagnostic(`HTTP ${answer.status}: ${error.message ?? redactDiagnostic(answer.text, 300)}`, 1000)
}

// How much of a message is read for its cause: BigQuery's say it at the start.
const CAUSE_CHARS = 1024
const BILLING_REASONS = new Set(['billingNotEnabled', 'accountDisabled'])
const BILLING_TEXT = /free tier|billing (?:has not been|is not) enabled|requires billing to be enabled/i
// The BigQuery API itself, with at most its service name in between: not
// another API, nor something else that is disabled.
const API_OFF_TEXT = /\bBigQuery API(?: \([^)]{1,64}\))? (?:has not been (?:used|enabled)|is (?:disabled|not enabled))\b/i
const POLICY_TEXT = /VPC ?Service ?Controls/i

// Why a 403 refused the request: always one of these, so that none goes
// without a notice. BigQuery gives most 403s the status PERMISSION_DENIED, and a streaming insert in the
// free tier the reason of a missing permission (accessDenied) too, so the
// other causes are looked for first, in the message as well, and the status
// counts only where no reason names a cause of its own (responseTooLarge).
function denialOf({ message, status, reason, details }: ApiError): Denial {
  const text = (message ?? '').slice(0, CAUSE_CHARS)
  const detail = (name: string) => details.find(d => d.reason === name)
  if (BILLING_REASONS.has(reason) || detail('BILLING_DISABLED') || BILLING_TEXT.test(text)) return 'billing'
  const off = detail('SERVICE_DISABLED')
  if (off && off.service !== '' && off.service !== 'bigquery.googleapis.com') return 'forbidden'
  if (off || reason === 'accessNotConfigured' || API_OFF_TEXT.test(text)) return 'api-disabled'
  // An organization's policy: no role on the table changes it.
  if (detail('SECURITY_POLICY_VIOLATED') || POLICY_TEXT.test(text)) return 'forbidden'
  if (reason === 'accessDenied' || (status === 'PERMISSION_DENIED' && (reason === '' || reason === 'forbidden'))) return 'permission'
  return 'forbidden'
}

// A 404, by what it says is missing. Read from the text BigQuery sent, before
// it is redacted or cut, which can take the words that tell (a project such as
// `auth.example.com:my-project`, or a very long one). A project is missing
// (mistyped, or deleted) when the text begins either way BigQuery words it:
// "Not found: Project my-project", or "Project my-project is not found. ...",
// where the name may hold spaces (a display name set in place of the ID).
export function classifyNotFound(answer: HttpAnswer, error: ApiError = parseApiError(answer)): NotFound {
  const said = error.message ?? answer.text
  const missing = /^(?:not found: project\b|project \S(?:.*?\S)? is not found\b)/i.test(said) ? 'project' : /not found: dataset/i.test(said) ? 'dataset' : 'table'
  return { kind: 'not-found', message: apiErrorMessage(answer, error), missing }
}

// A 2xx answer counts as delivered only when it is an insertAll response: a
// JSON object whose `insertErrors`, if any, each name a row of this batch and
// list its errors. Anything else (a body cut at the response limit, a proxy's
// page) leaves the outcome unknown, so the rows are kept and sent again with
// the same insertIds.
export function classifyInsert(answer: HttpAnswer, rowCount: number): InsertOutcome {
  const { status } = answer
  if (status >= 200 && status < 300) {
    const unknown: InsertOutcome = { kind: 'retry', message: `HTTP ${status} with a response that is not a valid insertAll answer; the rows are kept and sent again` }
    const body = parseJson<unknown>(answer.text)
    if (body === null || typeof body !== 'object' || Array.isArray(body) || 'error' in body) return unknown
    const errors = (body as { insertErrors?: unknown }).insertErrors
    if (errors === undefined) return { kind: 'ok' }
    if (!Array.isArray(errors)) return unknown
    const rejected = new Map<number, string>()
    const retry = new Set<number>()
    for (const entry of errors as unknown[]) {
      const index = (entry as { index?: unknown } | null)?.index
      const reasons = (entry as { errors?: unknown } | null)?.errors
      if (typeof index !== 'number' || !Number.isInteger(index) || index < 0 || index >= rowCount) return unknown
      if (!Array.isArray(reasons) || reasons.some(r => r === null || typeof r !== 'object')) return unknown
      const list = reasons as { reason?: unknown; message?: unknown }[]
      if (list.length > 0 && list.every(r => RETRYABLE_REASONS.has(textOf(r.reason)))) retry.add(index)
      else rejected.set(index, redactDiagnostic(list.map(r => `${textOf(r.reason) || 'error'}: ${textOf(r.message)}`.trim()).join('; '), 1000) || 'rejected')
    }
    if (rejected.size === 0 && retry.size === 0) return { kind: 'ok' }
    return { kind: 'partial', rejected, retry }
  }
  const error = parseApiError(answer)
  const message = apiErrorMessage(answer, error)
  if (status === 401) return { kind: 'auth', message }
  if (status === 404) return classifyNotFound(answer, error)
  if (status === 403 && RETRYABLE_REASONS.has(error.reason)) return { kind: 'retry', message }
  if (status === 408 || status === 429 || status >= 500) return { kind: 'retry', message }
  if (status === 403) return { kind: 'rejected', message, denied: denialOf(error) }
  if (status === 400) return { kind: 'rejected', message }
  return { kind: 'retry', message }
}
