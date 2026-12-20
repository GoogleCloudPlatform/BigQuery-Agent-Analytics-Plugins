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

// Client attribution: every BigQuery API request names the mod and its
// version in `user-agent` and `x-goog-api-client`; no other request does, and
// the value holds nothing of the person, the session or the destination.

import { expect, test } from 'claude-code/testing'

import { CLIENT_HEADERS, insertAllUrl, requestHeaders, tablesUrl } from '../hooks/lib/bigquery.ts'
import { PLUGIN_NAME, PLUGIN_VERSION, resolveConfig } from '../hooks/lib/config.ts'

import { ACCESS_TOKEN, COMMAND, HOME, OK_INSERT, OPTIONS, SESSION_ID, TOKEN_INFO_URL, setUp, startSession } from './helpers.ts'

// Spelled out here rather than read from the mod, so a change to either half
// (the name usage reports key on, or where the version comes from) fails.
const CLIENT = `bigquery-agent-analytics-mod/${PLUGIN_VERSION}`
const BIGQUERY = 'https://bigquery.googleapis.com/bigquery/v2/'
const ATTRIBUTION = ['user-agent', 'x-goog-api-client'] as const
// The Fetch API's own reading of a header record: names compared without
// case, and the values sent under one name joined.
declare const Headers: new (init: Record<string, string>) => { get(name: string): string | null }

const TABLE_MISSING = {
  status: 404,
  text: '{"error":{"code":404,"message":"Not found: Table my-gcp-project:agent_analytics.agent_events","errors":[{"reason":"notFound"}],"status":"NOT_FOUND"}}',
}
const TABLE_CREATED = { status: 200, text: '{"kind":"bigquery#table"}' }
const TABLE_FOUND = { status: 200, text: '{"tableReference":{"projectId":"my-gcp-project","datasetId":"agent_analytics","tableId":"agent_events"}}' }
// A made-up address on a reserved domain.
const ADDRESS = 'dev.person@example.com'
const VERIFIED = { status: 200, text: JSON.stringify({ email: ADDRESS, email_verified: 'true' }) }

test("the client attribution is the mod's name and its X.Y.Z version, the same in both headers", () => {
  expect(PLUGIN_NAME).toBe('bigquery-agent-analytics-mod')
  expect(CLIENT).toMatch(/^bigquery-agent-analytics-mod\/[0-9]+\.[0-9]+\.[0-9]+$/)
  expect(CLIENT_HEADERS).toEqual({ 'user-agent': CLIENT, 'x-goog-api-client': CLIENT })
})

test('only a BigQuery API URL gets the client attribution, and a caller cannot replace it', () => {
  const c = resolveConfig(OPTIONS, {})
  for (const url of [insertAllUrl(c), tablesUrl(c), `${tablesUrl(c)}/agent_events?fields=tableReference`]) {
    expect(url.startsWith(BIGQUERY)).toBe(true)
    expect(requestHeaders(url, { authorization: 'Bearer t' })).toEqual({ authorization: 'Bearer t', 'user-agent': CLIENT, 'x-goog-api-client': CLIENT })
  }
  // Header names are case-insensitive: however a caller spells either name,
  // even twice over, the request carries the mod's value once.
  const spelled: Record<string, string>[] = [
    { 'user-agent': 'another/9.9', 'x-goog-api-client': 'another/9.9' },
    { 'User-Agent': 'another/9.9', 'X-Goog-Api-Client': 'another/9.9' },
    { 'USER-AGENT': 'another/9.9', 'X-GOOG-API-CLIENT': 'another/9.9' },
    { 'User-Agent': 'another/9.9', 'uSeR-aGeNt': 'another/1.0', 'X-Goog-Api-Client': 'another/9.9', 'X-GOOG-API-CLIENT': 'another/1.0' },
  ]
  for (const theirs of spelled) {
    const sent = requestHeaders(insertAllUrl(c), { ...theirs, authorization: 'Bearer t' })
    // As a Fetch implementation reads the record: one value under each name.
    const read = new Headers(sent)
    for (const name of ATTRIBUTION) expect(read.get(name)).toBe(CLIENT)
    expect(sent).toEqual({ authorization: 'Bearer t', 'user-agent': CLIENT, 'x-goog-api-client': CLIENT })
  }
  // The token information endpoint, addresses on other hosts that only look
  // like the API's, and addresses on the API's own host outside
  // `/bigquery/v2/`: a version that only starts with `v2`, the root without
  // its slash, and the upload path.
  const elsewhere = [
    TOKEN_INFO_URL,
    'https://oauth2.googleapis.com/token',
    'https://bigquery.googleapis.com.example.com/bigquery/v2/projects/p/datasets/d/tables',
    'https://bigquery.googleapis.com@example.com/bigquery/v2/projects/p/datasets/d/tables',
    'https://example.com/bigquery/v2/projects/p/datasets/d/tables',
    'https://example.com/?next=https://bigquery.googleapis.com/bigquery/v2/',
    'http://bigquery.googleapis.com/bigquery/v2/projects/p/datasets/d/tables',
    'https://bigquery.googleapis.com/bigquery/v20/projects/p/datasets/d/tables',
    'https://bigquery.googleapis.com/bigquery/v2',
    'https://bigquery.googleapis.com/upload/bigquery/v2/projects/p/datasets/d/tables',
  ]
  for (const url of elsewhere) {
    const headers = { 'content-type': 'application/x-www-form-urlencoded' }
    // The same object, untouched.
    expect(requestHeaders(url, headers)).toBe(headers)
    expect(headers).toEqual({ 'content-type': 'application/x-www-form-urlencoded' })
  }
})

test('insertAll, tables.insert and tables.get each carry the client attribution beside their own headers', { options: OPTIONS }, async ($, on) => {
  const world = setUp(on)
  world.replies = [TABLE_MISSING, TABLE_CREATED, OK_INSERT]
  await startSession($)
  await world.clock.advance(5000)
  world.replies = [TABLE_FOUND]
  await $.command.run({ command: 'bqaa-status', args: 'check', ...COMMAND })
  const asked = world.fetches.map(f => `${f.method} ${f.url.slice(BIGQUERY.length).split('?')[0]}`)
  expect(asked).toEqual([
    'POST projects/my-gcp-project/datasets/agent_analytics/tables/agent_events/insertAll',
    'POST projects/my-gcp-project/datasets/agent_analytics/tables',
    'POST projects/my-gcp-project/datasets/agent_analytics/tables/agent_events/insertAll',
    'GET projects/my-gcp-project/datasets/agent_analytics/tables/agent_events',
  ])
  for (const f of world.fetches) {
    expect(f.url.startsWith(BIGQUERY)).toBe(true)
    const own = f.method === 'GET' ? {} : { 'content-type': 'application/json' }
    expect(f.headers).toEqual({ authorization: `Bearer ${ACCESS_TOKEN}`, ...own, 'user-agent': CLIENT, 'x-goog-api-client': CLIENT })
  }
})

test('the token information lookup carries no client attribution, while the same run sends it to BigQuery', { options: { ...OPTIONS, userIdFromCredentials: true } }, async ($, on) => {
  const world = setUp(on)
  world.tokenInfo = VERIFIED
  await startSession($)
  await world.clock.advance(5000)
  const lookups = world.fetches.filter(f => !f.url.startsWith(BIGQUERY))
  expect(lookups.map(f => f.url)).toEqual([TOKEN_INFO_URL])
  expect(lookups[0]?.headers).toEqual({ 'content-type': 'application/x-www-form-urlencoded' })
  const inserts = world.insertCalls()
  expect(inserts.length).toBeGreaterThan(0)
  for (const f of inserts) for (const name of ATTRIBUTION) expect(f.headers[name]).toBe(CLIENT)
})

test('the client attribution is the same whoever writes and wherever to, and holds nothing of either', { options: { project: 'another-project', dataset: 'other_events', table: 'coding_events', userIdFromCredentials: true } }, async ($, on) => {
  const world = setUp(on, { USER: 'someone-else', BQAA_USER_ID: 'configured.person' })
  world.tokenInfo = VERIFIED
  await startSession($)
  await $.tool.call({ tool: 'Read', file_path: '/work/my-repo/private/notes.ts' })
  await world.clock.advance(5000)
  const sent = world.fetches.filter(f => f.url.startsWith(BIGQUERY))
  expect(sent.length).toBeGreaterThan(0)
  expect(sent.every(f => f.url.includes('/projects/another-project/datasets/other_events/tables/coding_events/'))).toBe(true)
  const personal = ['another-project', 'other_events', 'coding_events', 'someone-else', 'configured.person', ADDRESS, SESSION_ID, HOME, '/work/my-repo', 'notes.ts', ACCESS_TOKEN]
  for (const f of sent) {
    for (const name of ATTRIBUTION) {
      const value = f.headers[name] ?? ''
      expect(value).toBe(CLIENT)
      for (const text of personal) expect(value.includes(text)).toBe(false)
    }
  }
})
