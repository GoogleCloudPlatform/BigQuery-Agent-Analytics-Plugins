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

// Cross-version rolling-upgrade interop tests: run the shipped marketplace dist
// Writer (`plugins/claude_code_dist/bigquery-agent-analytics-mod`) and the
// current source Writer against one shared dead-letter directory and store.

import { expect, test } from 'claude-code/testing'

import { resolveConfig as resolveDistConfig } from '../../claude_code_dist/bigquery-agent-analytics-mod/hooks/lib/config.ts'
import { Writer as DistWriter } from '../../claude_code_dist/bigquery-agent-analytics-mod/hooks/lib/writer.ts'
import { deadLetterPartition, resolveConfig, tableRef } from '../hooks/lib/config.ts'
import { fnv1a, packFiles, sealFile } from '../hooks/lib/deadletter.ts'
import { utf8Length } from '../hooks/lib/rows.ts'
import { type Io, mergeStagedRef, Writer as CurrentWriter } from '../hooks/lib/writer.ts'
import { ACCESS_TOKEN } from './helpers.ts'

const OPTIONS = {
  project: 'my-gcp-project',
  dataset: 'agent_analytics',
  deadLetterDir: '/tmp/bqaa-interop-dl',
} as const
const currentCfg = { ...resolveConfig(OPTIONS, {}), maxBatchRows: 1 }
const distCfg = { ...resolveDistConfig(OPTIONS, {}), maxBatchRows: 1 }
const PART_DIR = deadLetterPartition(currentCfg)
const TABLE = tableRef(currentCfg)

const rowOf = (eventId: string | null, tag: string) => {
  const base: Record<string, unknown> = {
    timestamp: '2026-10-13T20:01:02.003Z',
    event_type: 'STATE_DELTA',
    agent: 'coding-agent',
    session_id: 'interop-s0',
    invocation_id: null,
    user_id: 'dev',
    trace_id: null,
    span_id: 'bbbbbbbbbbbbbbbb',
    parent_span_id: null,
    content: JSON.stringify({ tag }),
    content_parts: [],
    attributes: '{}',
    latency_ms: null,
    status: 'OK',
    error_message: null,
    is_truncated: false,
  }
  if (eventId !== null) base.event_id = eventId
  return base
}

const dlLine = (kind: 'spill' | 'retry', eventId: string | null, tag: string, key?: string): string =>
  JSON.stringify({
    v: 1,
    kind,
    reason: 'retry',
    attempts: 0,
    failed_at: '2026-10-13T20:01:02.003Z',
    table: TABLE,
    row: rowOf(eventId, tag),
    ...(key !== undefined ? { key } : {}),
  })

function makeInteropHarness() {
  const files = new Map<string, string>()
  const mtimes = new Map<string, number>()
  const store = new Map<string, unknown>()
  const sentTags: string[] = []
  const sentInsertIds: string[] = []
  let nowMs = 1_700_000_000_000
  const timers: { due: number; fn: () => void; cancelled: boolean }[] = []
  let fetchHook: ((tags: string[], insertIds: string[]) => Promise<{ status: number; text: string } | null>) | null = null
  let writeHook: ((path: string, text: string) => Promise<void>) | null = null
  let readHook: ((path: string) => Promise<string | undefined>) | null = null
  let storeGetHook: ((key: string) => Promise<void>) | null = null
  let storeSetHook: ((key: string, value: unknown) => Promise<void>) | null = null
  let storeDeleteHook: ((key: string) => Promise<void>) | null = null
  let listDirHook: ((dir: string) => Promise<void>) | null = null
  let postListDirHook: ((dir: string) => Promise<void>) | null = null

  const io: Io = {
    now: () => nowMs,
    after: (ms, fn) => {
      const entry = { due: nowMs + ms, fn, cancelled: false }
      timers.push(entry)
      return {
        cancel: () => {
          entry.cancelled = true
        },
      }
    },
    fetch: async (_url, init) => {
      const body = JSON.parse(init.body ?? '{"rows":[]}') as { rows: { insertId?: string; json: { content: string } }[] }
      const tags = body.rows.map(r => (JSON.parse(r.json.content) as { tag: string }).tag)
      const insertIds = body.rows.map(r => r.insertId ?? '')
      if (fetchHook !== null) {
        const res = await fetchHook(tags, insertIds)
        if (res !== null) return res
      }
      sentTags.push(...tags)
      sentInsertIds.push(...insertIds)
      return { status: 200, text: '{}' }
    },
    runCommand: async () => ({ exitCode: 0, stdout: `${ACCESS_TOKEN}\n`, stderr: '' }),
    envToken: async () => ACCESS_TOKEN,
    writeFile: async (path, text) => {
      if (writeHook !== null) await writeHook(path, text)
      files.set(path, text)
      mtimes.set(path, nowMs)
    },
    readFile: async path => {
      if (readHook !== null) {
        const override = await readHook(path)
        if (override !== undefined) return override
      }
      if (!files.has(path)) {
        const err = new Error(`ENOENT: no such file or directory, open '${path}'`) as Error & { code?: string }
        err.code = 'ENOENT'
        throw err
      }
      return files.get(path) as string
    },
    exists: async path => files.has(path),
    listDir: async dir => {
      if (listDirHook !== null) await listDirHook(dir)
      const pref = `${dir}/`
      const result = [...files.entries()]
        .filter(([p]) => p.startsWith(pref) && !p.slice(pref.length).includes('/'))
        .map(([p, t]) => ({ name: p.slice(pref.length), kind: 'file', size: utf8Length(t), mtimeMs: mtimes.get(p) ?? nowMs }))
      if (postListDirHook !== null) await postListDirHook(dir)
      return result
    },
    storeGet: async key => {
      if (storeGetHook !== null) await storeGetHook(key)
      return store.get(key)
    },
    storeSet: async (key, value) => {
      if (storeSetHook !== null) await storeSetHook(key, value)
      store.set(key, value === undefined ? undefined : JSON.parse(JSON.stringify(value)))
    },
    storeDelete: async key => {
      if (storeDeleteHook !== null) await storeDeleteHook(key)
      store.delete(key)
    },
    status: () => undefined,
    debug: () => undefined,
  }

  const count = (tag: string): number => sentTags.filter(t => t === tag).length
  const liveDataFiles = (): string[] =>
    [...files.entries()]
      .filter(([p, t]) => p.startsWith(`${PART_DIR}/`) && !p.includes('/outcome') && t !== '')
      .map(([p]) => p)

  return {
    files,
    mtimes,
    store,
    sentTags,
    sentInsertIds,
    io,
    count,
    liveDataFiles,
    advance: (ms: number) => {
      nowMs += ms
      const due = timers.filter(t => !t.cancelled && t.due <= nowMs)
      for (const t of due) {
        t.cancelled = true
        t.fn()
      }
    },
    newCurrent: (sid: string, cfgOverride?: Partial<typeof currentCfg>) =>
      new CurrentWriter(io, () => (cfgOverride ? { ...currentCfg, ...cfgOverride } : currentCfg), () => sid),
    newDist: (sid: string, cfgOverride?: Partial<typeof distCfg>) =>
      new DistWriter(io, () => (cfgOverride ? { ...distCfg, ...cfgOverride } : distCfg), () => sid),
    setFetch: (fn: typeof fetchHook) => {
      fetchHook = fn
    },
    setWrite: (fn: typeof writeHook) => {
      writeHook = fn
    },
    setRead: (fn: typeof readHook) => {
      readHook = fn
    },
    setStoreGet: (fn: typeof storeGetHook) => {
      storeGetHook = fn
    },
    setStoreSet: (fn: typeof storeSetHook) => {
      storeSetHook = fn
    },
    setStoreDelete: (fn: typeof storeDeleteHook) => {
      storeDeleteHook = fn
    },
    setListDir: (fn: typeof listDirHook) => {
      listDirHook = fn
    },
    setPostListDir: (fn: typeof postListDirHook) => {
      postListDirHook = fn
    },
  }
}

type Order = 'parent-first' | 'child-first'
const ORDERS: readonly Order[] = ['parent-first', 'child-first']

const pairNames = (order: Order, tag: string): { pName: string; cName: string } =>
  order === 'parent-first'
    ? { pName: `retry-20200101T000000001Z-${tag}-parent.jsonl`, cName: `spill-20200101T000000002Z-${tag}-child.jsonl` }
    : { pName: `spill-20200101T000000001Z-${tag}-parent.jsonl`, cName: `retry-20200101T000000002Z-${tag}-child.jsonl` }

test('interop: crash before record() never duplicates on auto recovery (even with pre-force v2) and never loses child rows on dist force', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  const idC = 'c'.repeat(32)

  for (const order of ORDERS) {
    // Arm A: crash before record() -> dist auto -> current auto (must hold without duplicating B from pre-force v2) -> current force delivers C once and drops backup.
    {
      const h = makeInteropHarness()
      const { pName, cName } = pairNames(order, `pre-rec-auto-${order}`)
      const pPath = `${PART_DIR}/${pName}`
      const cPath = `${PART_DIR}/${cName}`
      const pText = packFiles([dlLine('spill', idA, 'A'), dlLine('spill', idB, 'B')])[0]!
      const cText = packFiles([dlLine('retry', idB, 'B'), dlLine('retry', idC, 'C')], pName)[0]!
      h.files.set(pPath, pText)
      h.files.set(cPath, cText)
      const pSize = utf8Length(pText)
      const v1Key = `replayed:${TABLE}/${pName}`
      const v2Key = `replayed:v2:${TABLE}/${pName}`
      // Stale v1 and pre-force v2 conflict on fates while BOTH name C, so `force`
      // replays P[A,B] fresh; crashing before record() reproduces Shape B if the
      // pre-dispatch guard isn't bound to the specific replay attempt.
      h.store.set(v1Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 2, files: [cName], written: [true] })
      h.store.set(v2Key, { fates: 'WW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true], uncertain: [true] })

      h.setStoreSet(async k => {
        if (k === v1Key || k === v2Key) throw new Error('crash before record')
      })
      h.setStoreDelete(async k => {
        if (k === v1Key) throw new Error('v1 stuck')
      })
      h.setWrite(async p => {
        if (p.includes('/outcome2-')) throw new Error('crash before record file')
      })
      await h.newCurrent(`cur-pre-auto-1-${order}`).backfill(['spill', 'retry'], 'force')
      expect(h.count('A')).toBe(1)
      expect(h.count('B')).toBe(1)
      expect(h.count('C')).toBe(0)

      // Lease expires; dist runs auto (holds C and standalone backup B_c; 0.1.3 may retire P from stale v1).
      h.advance(15 * 60 * 1000)
      h.setStoreSet(async k => {
        if (k === v1Key) throw new Error('v1 stuck')
      })
      h.setWrite(null)
      const beforeDist = h.sentTags.length
      await h.newDist(`dist-pre-auto-1-${order}`).backfill(['spill', 'retry'], 'auto')
      await h.newDist(`dist-pre-auto-2-${order}`).backfill(['spill', 'retry'], 'auto')
      expect(h.sentTags.length - beforeDist).toBe(0)
      expect(h.files.get(cPath)).toBe(cText)

      // Current auto MUST NOT pick pre-force v2 (or 0.1.3's stale v1 retirement) to duplicate B!
      h.setStoreSet(null)
      h.setStoreDelete(null)
      const rAuto = await h.newCurrent(`cur-pre-auto-2-${order}`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('A')).toBe(1)
      expect(h.count('B')).toBe(1)
      expect(h.count('C')).toBe(0)
      expect(rAuto.held ?? '').toContain('/bqaa-backfill force')

      // Explicit force delivers C (once) and drops the standalone backup cleanly.
      await h.newCurrent(`cur-pre-auto-3-${order}`).backfill(['spill', 'retry'], 'force')
      await h.newCurrent(`cur-pre-auto-4-${order}`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('C')).toBe(1)
      expect(new Set(h.sentTags)).toEqual(new Set(['A', 'B', 'C']))
      expect(h.liveDataFiles()).toEqual([])
    }

    // Arm B: crash before record() -> dist force (with stale v1 files:[]) MUST NEVER lose row C (standalone backup delivers it, deduped by event_id).
    {
      const h = makeInteropHarness()
      const { pName, cName } = pairNames(order, `pre-rec-force-${order}`)
      const pPath = `${PART_DIR}/${pName}`
      const cPath = `${PART_DIR}/${cName}`
      const pText = packFiles([dlLine('spill', idA, 'A'), dlLine('spill', idB, 'B')])[0]!
      const cText = packFiles([dlLine('retry', idB, 'B'), dlLine('retry', idC, 'C')], pName)[0]!
      h.files.set(pPath, pText)
      h.files.set(cPath, cText)
      const pSize = utf8Length(pText)
      const v1Key = `replayed:${TABLE}/${pName}`
      const v2Key = `replayed:v2:${TABLE}/${pName}`
      h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
      h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })

      h.setStoreSet(async k => {
        if (k === v1Key || k === v2Key) throw new Error('crash before record')
      })
      h.setStoreDelete(async k => {
        if (k === v1Key) throw new Error('v1 stuck')
      })
      h.setWrite(async p => {
        if (p.includes('/outcome2-')) throw new Error('crash before record file')
      })
      await h.newCurrent(`cur-pre-force-1-${order}`).backfill(['spill', 'retry'], 'force')

      h.advance(15 * 60 * 1000)
      h.setStoreSet(null)
      h.setStoreDelete(null)
      h.setWrite(null)
      await h.newDist(`dist-pre-force-1-${order}`).backfill(['spill', 'retry'], 'force')
      await h.newDist(`dist-pre-force-2-${order}`).backfill(['spill', 'retry'], 'force')
      await h.newCurrent(`cur-pre-force-2-${order}`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('A') >= 1).toBe(true)
      expect(h.count('B') >= 1).toBe(true)
      expect(h.count('C') >= 1).toBe(true)
      expect(new Set(h.sentInsertIds)).toEqual(new Set([idA, idB, idC]))
      expect(h.liveDataFiles()).toEqual([])
    }
  }
})

test('interop: crash after record() before Phase 3 delivers mixed child exactly once on auto and never loses rows on dist force', async () => {
  const idA = '1'.repeat(32)
  const idB = '2'.repeat(32)
  const idC = '3'.repeat(32)

  for (const order of ORDERS) {
    // Arm A: unkeyed rows, crash after record() before Phase 3 -> dist auto (0 rows) -> current auto delivers ONLY C (1/1/1) and drops backup!
    {
      const h = makeInteropHarness()
      const { pName, cName } = pairNames(order, `pre-p3-auto-${order}`)
      const pPath = `${PART_DIR}/${pName}`
      const cPath = `${PART_DIR}/${cName}`
      const pText = packFiles([dlLine('spill', null, 'A'), dlLine('spill', null, 'B')])[0]!
      const cText = packFiles([dlLine('retry', null, 'B', `${pName}#1`), dlLine('retry', null, 'C')], pName)[0]!
      h.files.set(pPath, pText)
      h.files.set(cPath, cText)
      const pSize = utf8Length(pText)
      const v1Key = `replayed:${TABLE}/${pName}`
      const v2Key = `replayed:v2:${TABLE}/${pName}`
      h.store.set(v1Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 2, files: [cName], written: [true] })
      h.store.set(v2Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 5, files: [], written: [] })

      let v2Writes = 0
      h.setStoreSet(async k => {
        if (k === v1Key) throw new Error('v1 stuck')
        if (k === v2Key) {
          v2Writes += 1
          if (v2Writes >= 2) throw new Error('crash in Phase 3 staging')
        }
      })
      h.setStoreDelete(async k => {
        if (k === v1Key) throw new Error('v1 stuck')
      })
      h.setWrite(async p => {
        if (v2Writes >= 2 && p.includes('/outcome2-')) throw new Error('crash in Phase 3 file')
      })
      await h.newCurrent(`cur-p3-auto-1-${order}`).backfill(['spill', 'retry'], 'force')

      h.advance(15 * 60 * 1000)
      h.setStoreSet(async k => {
        if (k === v1Key) throw new Error('v1 stuck')
      })
      h.setWrite(null)
      const beforeDist = h.sentTags.length
      await h.newDist(`dist-p3-auto-1-${order}`).backfill(['spill', 'retry'], 'auto')
      await h.newDist(`dist-p3-auto-2-${order}`).backfill(['spill', 'retry'], 'auto')
      expect(h.sentTags.length - beforeDist).toBe(0)

      h.setStoreSet(null)
      h.setStoreDelete(null)
      await h.newCurrent(`cur-p3-auto-2-${order}`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-p3-auto-3-${order}`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('A')).toBe(1)
      expect(h.count('B')).toBe(1)
      expect(h.count('C')).toBe(1)
      expect(h.liveDataFiles()).toEqual([])
    }

    // Arm B: keyed rows, crash after record() before Phase 3 -> dist force delivers C via standalone backup with zero loss in both name orders.
    {
      const h = makeInteropHarness()
      const { pName, cName } = pairNames(order, `pre-p3-force-${order}`)
      const pPath = `${PART_DIR}/${pName}`
      const cPath = `${PART_DIR}/${cName}`
      const pText = packFiles([dlLine('spill', idA, 'A'), dlLine('spill', idB, 'B')])[0]!
      const cText = packFiles([dlLine('retry', idB, 'B'), dlLine('retry', idC, 'C')], pName)[0]!
      h.files.set(pPath, pText)
      h.files.set(cPath, cText)
      const pSize = utf8Length(pText)
      const v1Key = `replayed:${TABLE}/${pName}`
      const v2Key = `replayed:v2:${TABLE}/${pName}`
      h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
      h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })

      let v2Writes = 0
      h.setStoreSet(async k => {
        if (k === v1Key) throw new Error('v1 stuck')
        if (k === v2Key) {
          v2Writes += 1
          if (v2Writes >= 2) throw new Error('crash before Phase 3')
        }
      })
      h.setStoreDelete(async k => {
        if (k === v1Key) throw new Error('v1 stuck')
      })
      h.setWrite(async p => {
        if (v2Writes >= 2 && p.includes('/outcome2-')) throw new Error('crash before Phase 3 file')
      })
      await h.newCurrent(`cur-p3-force-1-${order}`).backfill(['spill', 'retry'], 'force')

      h.advance(15 * 60 * 1000)
      h.setStoreSet(null)
      h.setStoreDelete(null)
      h.setWrite(null)
      await h.newDist(`dist-p3-force-1-${order}`).backfill(['spill', 'retry'], 'force')
      await h.newDist(`dist-p3-force-2-${order}`).backfill(['spill', 'retry'], 'force')
      await h.newCurrent(`cur-p3-force-2-${order}`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('A') >= 1).toBe(true)
      expect(h.count('B') >= 1).toBe(true)
      expect(h.count('C') >= 1).toBe(true)
      expect(new Set(h.sentInsertIds)).toEqual(new Set([idA, idB, idC]))
      expect(h.liveDataFiles()).toEqual([])
    }
  }

  // Arm C: crash after record() before Phase 3 -> dist force retires P and drops C unsent, then fails before delivering B_c -> current auto delivers ONLY C via v2 accountedKeys (1/1/1).
  {
    const h = makeInteropHarness()
    const { pName, cName } = pairNames('parent-first', 'pre-p3-partial-dist')
    const pPath = `${PART_DIR}/${pName}`
    const cPath = `${PART_DIR}/${cName}`
    const pText = packFiles([dlLine('spill', idA, 'A'), dlLine('spill', idB, 'B')])[0]!
    const cText = packFiles([dlLine('retry', idB, 'B'), dlLine('retry', idC, 'C')], pName)[0]!
    h.files.set(pPath, pText)
    h.files.set(cPath, cText)
    const pSize = utf8Length(pText)
    const v1Key = `replayed:${TABLE}/${pName}`
    const v2Key = `replayed:v2:${TABLE}/${pName}`
    h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })

    let v2Writes = 0
    h.setStoreSet(async k => {
      if (k === v1Key) throw new Error('v1 stuck')
      if (k === v2Key) {
        v2Writes += 1
        if (v2Writes >= 2) throw new Error('crash before Phase 3')
      }
    })
    h.setStoreDelete(async k => {
      if (k === v1Key) throw new Error('v1 stuck')
    })
    h.setWrite(async p => {
      if (v2Writes >= 2 && p.includes('/outcome2-')) throw new Error('crash before Phase 3 file')
    })
    await h.newCurrent('cur-p3-part-1').backfill(['spill', 'retry'], 'force')

    const backupPath = h.liveDataFiles().find(p => p !== pPath && p !== cPath)
    expect(backupPath).toBeDefined()
    h.advance(15 * 60 * 1000)
    h.setStoreSet(null)
    h.setStoreDelete(null)
    h.setWrite(null)
    // Simulate dist force retiring P and dropping C unsent while B_c is leased/unreached.
    const backupName = backupPath!.slice(backupPath!.lastIndexOf('/') + 1)
    h.store.set(`lease:${TABLE}/${backupName}`, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })
    await h.newDist('dist-p3-part-1').backfill(['spill', 'retry'], 'force')
    expect(h.files.get(pPath)).toBe('')

    // Lease expires; current auto recovers via v2 accountedKeys so ONLY C is sent (1/1/1).
    h.advance(10 * 60 * 1000)
    await h.newCurrent('cur-p3-part-2').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-p3-part-3').backfill(['spill', 'retry'], 'auto')
    expect(h.count('A')).toBe(1)
    expect(h.count('B')).toBe(1)
    expect(h.count('C')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: restored exact copy of reconciled child is never resent by dist auto and is dropped by current auto, while repopulations are delivered', async () => {
  const idA = '4'.repeat(32)
  const idB = '5'.repeat(32)
  const idD = '6'.repeat(32)
  const idE = '7'.repeat(32)

  // Arm A: exact restored copy of reconciled child -> dist auto sends 0 rows, current auto drops it (0 resends).
  {
    const h = makeInteropHarness()
    const { pName, cName } = pairNames('parent-first', 'reconciled-exact')
    const pPath = `${PART_DIR}/${pName}`
    const cPath = `${PART_DIR}/${cName}`
    const pText = packFiles([dlLine('spill', idA, 'A'), dlLine('spill', idB, 'B')])[0]!
    const oldC = packFiles([dlLine('retry', idB, 'B')], pName)[0]!
    h.files.set(pPath, pText)
    h.files.set(cPath, oldC)
    const pSize = utf8Length(pText)
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 9, files: [cName], written: [true] })

    await h.newCurrent('cur-exact-1').backfill(['spill', 'retry'], 'force')
    expect(h.count('A')).toBe(1)
    expect(h.count('B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])

    // Before any restore (within WRITE_PENDING_MS), shipped dist auto must NOT
    // emit a false "is empty, perhaps still being written" notice on emptied C.
    const rDistEmpty = await h.newDist('dist-exact-empty').backfill(['spill', 'retry'], 'auto')
    expect(rDistEmpty.skippedFiles).toBe(0)
    expect(rDistEmpty.held).toBeNull()

    // Late write restores the exact original bytes of reconciled child C.
    h.files.set(cPath, oldC)
    h.advance(15 * 60 * 1000)
    const beforeDist = h.sentTags.length
    await h.newDist('dist-exact-1').backfill(['spill', 'retry'], 'auto')
    expect(h.sentTags.length - beforeDist).toBe(0)

    await h.newCurrent('cur-exact-2').backfill(['spill', 'retry'], 'auto')
    expect(h.count('B')).toBe(1)
    expect(h.files.get(cPath)).toBe('')
  }

  // Arm B: different-size repopulation at reconciled child -> dist auto delivers it directly with zero loss.
  {
    const h = makeInteropHarness()
    const { pName, cName } = pairNames('parent-first', 'reconciled-diffsize')
    const pPath = `${PART_DIR}/${pName}`
    const cPath = `${PART_DIR}/${cName}`
    const pText = packFiles([dlLine('spill', idA, 'A'), dlLine('spill', idB, 'B')])[0]!
    const oldC = packFiles([dlLine('retry', idB, 'B')], pName)[0]!
    const newC = packFiles([dlLine('retry', idD, 'D'), dlLine('retry', idE, 'E')], pName)[0]!
    h.files.set(pPath, pText)
    h.files.set(cPath, oldC)
    const pSize = utf8Length(pText)
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 9, files: [cName], written: [true] })

    await h.newCurrent('cur-diff-1').backfill(['spill', 'retry'], 'force')
    h.files.set(cPath, newC)
    h.advance(15 * 60 * 1000)
    await h.newDist('dist-diff-1').backfill(['spill', 'retry'], 'auto')
    expect(h.count('D')).toBe(1)
    expect(h.count('E')).toBe(1)
    expect(h.files.get(cPath)).toBe('')
  }

  // Arm C: same-size different-content repopulation -> dist auto never drops it (holds or delivers), and current auto delivers it once.
  {
    const h = makeInteropHarness()
    const { pName, cName } = pairNames('parent-first', 'reconciled-samesize')
    const pPath = `${PART_DIR}/${pName}`
    const cPath = `${PART_DIR}/${cName}`
    const pText = packFiles([dlLine('spill', idA, 'A'), dlLine('spill', idB, 'B')])[0]!
    const oldC = packFiles([dlLine('retry', idB, 'B')], pName)[0]!
    const newC = packFiles([dlLine('retry', idD, 'D')], pName)[0]!
    expect(utf8Length(newC)).toBe(utf8Length(oldC))
    h.files.set(pPath, pText)
    h.files.set(cPath, oldC)
    const pSize = utf8Length(pText)
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 9, files: [cName], written: [true] })

    await h.newCurrent('cur-same-1').backfill(['spill', 'retry'], 'force')
    h.files.set(cPath, newC)
    h.advance(15 * 60 * 1000)
    await h.newDist('dist-same-1').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-same-2').backfill(['spill', 'retry'], 'auto')
    expect(h.count('D')).toBe(1)
    expect(h.files.get(cPath)).toBe('')
  }
})

test('interop: equal-size repopulation after dist fallback record and current completion never unmasks superseded digest-less dist record', async () => {
  const idA = '8'.repeat(32)
  const idB = '9'.repeat(32)
  const idX = 'a'.repeat(32)
  const idY = 'b'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'retry-20200101T000000001Z-interop-unmask-p.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const p1Text = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
  const p2Text = packFiles([dlLine('retry', idX, 'X'), dlLine('retry', idY, 'Y')])[0]!
  expect(utf8Length(p2Text)).toBe(utf8Length(p1Text))
  h.files.set(pPath, p1Text)

  // Step 1: Shipped dist Writer runs under store-quota fallback (writes digest-less
  // `outcome-<pName>` with fates 'LL') and crashes before markDone / truncation.
  h.setStoreSet(async k => {
    if (k.startsWith('replayed:')) throw new Error('store quota exceeded')
  })
  h.setWrite(async (p, text) => {
    if ((p.includes('/outcome-done-') && text.includes('"retired":true')) || (p === pPath && text === '')) {
      throw new Error('crash before dist markDone / truncate')
    }
  })
  await h.newDist('dist-unmask-g1').backfill(['retry'], 'auto')
  expect(h.count('A')).toBe(1)
  expect(h.count('B')).toBe(1)
  expect(h.files.get(pPath)).toBe(p1Text)

  // Step 2: Current Writer cleanly retires generation 1 on force (writing a
  // `sourceFnv1a`-stamped retired done mark while dist's `outcome-` file remains).
  h.advance(15 * 60 * 1000)
  h.setStoreSet(null)
  h.setWrite(null)
  await h.newCurrent('cur-unmask-g1').backfill(['retry'], 'force')
  expect(h.files.get(pPath)).toBe('')

  // Step 3: Brand-new equal-size generation 2 [X, Y] replaces pPath; current
  // auto MUST NOT unmask dist's superseded digest-less `outcome-` record to drop it!
  // Because dist's own foreign sending mark from Step 1 still stands at the same
  // size, auto holds p2Text intact (zero silent loss) and force delivers [X, Y].
  h.files.set(pPath, p2Text)
  const rAuto = await h.newCurrent('cur-unmask-g2').backfill(['retry'], 'auto')
  expect(h.files.get(pPath)).toBe(p2Text)
  expect(rAuto.held ?? '').toContain('/bqaa-backfill force')
  await h.newCurrent('cur-unmask-g2-force').backfill(['retry'], 'force')
  expect(h.count('X')).toBe(1)
  expect(h.count('Y')).toBe(1)
  expect(h.files.get(pPath)).toBe('')

  // Step 4: Same equal-size repopulation when no foreign sending mark stands
  // (only dist's leftover `outcome-` record + current's `sourceFnv1a` done mark):
  // current auto delivers [Z1, Z2] directly without unmasking dist's record.
  const idZ1 = 'c'.repeat(32)
  const idZ2 = 'd'.repeat(32)
  const p3Text = packFiles([dlLine('retry', idZ1, 'P'), dlLine('retry', idZ2, 'Q')])[0]!
  expect(utf8Length(p3Text)).toBe(utf8Length(p1Text))
  // Clear dist's stale Step 1 sending mark while leaving dist's `outcome-` record intact.
  for (const [k, v] of h.files.entries()) {
    if (k.includes('/outcome-done-') && v.includes('"sending":true')) h.files.set(k, '')
  }
  h.files.set(pPath, p3Text)
  const rAutoClean = await h.newCurrent('cur-unmask-g3').backfill(['retry'], 'auto')
  expect(rAutoClean.held).toBeNull()
  expect(h.count('P')).toBe(1)
  expect(h.count('Q')).toBe(1)
  expect(h.files.get(pPath)).toBe('')
})

test('interop: foreign lease on guarded child fails closed before dispatch, and once cleared backup protects 0.1.3 force recovery in both file orders', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  const idC = 'c'.repeat(32)

  for (const order of ORDERS) {
    // Arm A: pre-existing foreign lease on child C -> current force fails closed
    // (0 rows sent, 0 guards left, 0 backups written, P and C untouched). Once
    // lease expires, current force stages the backup; even if it crashes before
    // record(), 0.1.3 force delivers A/B/C with zero loss in both file orders.
    {
      const h = makeInteropHarness()
      const { pName, cName } = pairNames(order, `foreign-lease-${order}`)
      const pPath = `${PART_DIR}/${pName}`
      const cPath = `${PART_DIR}/${cName}`
      const pText = packFiles([dlLine('spill', idA, 'A'), dlLine('spill', idB, 'B')])[0]!
      const cText = packFiles([dlLine('retry', idB, 'B'), dlLine('retry', idC, 'C')], pName)[0]!
      h.files.set(pPath, pText)
      h.files.set(cPath, cText)
      const pSize = utf8Length(pText)
      const v1Key = `replayed:${TABLE}/${pName}`
      const v2Key = `replayed:v2:${TABLE}/${pName}`
      h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
      h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })
      h.store.set(`lease:${TABLE}/${cName}`, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })

      const sName = `spill-20200101T000000999Z-independent-${order}.jsonl`
      const sPath = `${PART_DIR}/${sName}`
      const idS = '9'.repeat(32)
      h.files.set(sPath, packFiles([dlLine('spill', idS, 'S')])[0]!)

      const rLeased = await h.newCurrent(`cur-lease-1-${order}`).backfill(['spill', 'retry'], 'force')
      expect(rLeased.error).toBeNull()
      expect(rLeased.held ?? '').toContain(cName)
      expect((rLeased.heldFiles ?? 0) >= 2).toBe(true)
      // Independent later file S must NOT be stalled by the leased family.
      expect(h.count('S')).toBe(1)
      expect(h.files.get(sPath)).toBe('')
      expect(h.count('A')).toBe(0)
      expect(h.count('B')).toBe(0)
      expect(h.count('C')).toBe(0)
      expect(h.files.get(pPath)).toBe(pText)
      expect(h.files.get(cPath)).toBe(cText)
      expect(h.liveDataFiles().sort()).toEqual([cPath, pPath].sort())
      const standingChildGuards = [...h.files.entries()].filter(([p, t]) => p.includes('/outcome-done-') && p.endsWith(`-${cName}`) && t !== '')
      expect(standingChildGuards.length).toBe(0)

      // Lease expires -> current force stages guard + backup, dispatches P, and crashes before record().
      h.advance(15 * 60 * 1000)
      h.setStoreSet(async k => {
        if (k === v1Key || k === v2Key) throw new Error('crash before record')
      })
      h.setStoreDelete(async k => {
        if (k === v1Key) throw new Error('v1 stuck')
      })
      h.setWrite(async p => {
        if (p.includes('/outcome2-')) throw new Error('crash before record file')
      })
      await h.newCurrent(`cur-lease-2-${order}`).backfill(['spill', 'retry'], 'force')
      expect(h.count('A')).toBe(1)
      expect(h.count('B')).toBe(1)
      expect(h.liveDataFiles().length).toBe(3)

      // Lease expires -> dist 0.1.3 force runs and delivers all rows (deduped by event_id/insertId) with zero loss.
      h.advance(15 * 60 * 1000)
      h.setStoreSet(null)
      h.setStoreDelete(null)
      h.setWrite(null)
      await h.newDist(`dist-lease-1-${order}`).backfill(['spill', 'retry'], 'force')
      await h.newDist(`dist-lease-2-${order}`).backfill(['spill', 'retry'], 'force')
      await h.newCurrent(`cur-lease-3-${order}`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('A') >= 1).toBe(true)
      expect(h.count('B') >= 1).toBe(true)
      expect(h.count('C') >= 1).toBe(true)
      expect(new Set(h.sentInsertIds)).toEqual(new Set([idA, idB, idC, idS]))
      expect(h.liveDataFiles()).toEqual([])
    }

    // Arm B: ID-less rows staged in standalone backup receive deterministic fallback
    // event_id + insertId so 0.1.3 force replays carry matching insertIds across
    // parent dispatch, leftover child, and standalone backup (dedupable by BigQuery & views).
    {
      const h = makeInteropHarness()
      const { pName, cName } = pairNames(order, `idless-backup-${order}`)
      const pPath = `${PART_DIR}/${pName}`
      const cPath = `${PART_DIR}/${cName}`
      const pText = packFiles([dlLine('spill', null, 'A'), dlLine('spill', null, 'B')])[0]!
      const cText = packFiles(
        [
          dlLine('retry', `dl:${pName}#1`, 'B', `${pName}#1`),
          dlLine('retry', `dl:${cName}#1`, 'C', `${cName}#1`),
        ],
        pName,
      )[0]!
      h.files.set(pPath, pText)
      h.files.set(cPath, cText)
      const pSize = utf8Length(pText)
      const v1Key = `replayed:${TABLE}/${pName}`
      const v2Key = `replayed:v2:${TABLE}/${pName}`
      h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
      h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })

      h.setStoreSet(async k => {
        if (k === v1Key || k === v2Key) throw new Error('crash before record')
      })
      h.setStoreDelete(async k => {
        if (k === v1Key) throw new Error('v1 stuck')
      })
      h.setWrite(async p => {
        if (p.includes('/outcome2-')) throw new Error('crash before record file')
      })
      await h.newCurrent(`cur-idless-1-${order}`).backfill(['spill', 'retry'], 'force')

      h.advance(15 * 60 * 1000)
      h.setStoreSet(null)
      h.setStoreDelete(null)
      h.setWrite(null)
      await h.newDist(`dist-idless-1-${order}`).backfill(['spill', 'retry'], 'force')
      await h.newDist(`dist-idless-2-${order}`).backfill(['spill', 'retry'], 'force')
      await h.newCurrent(`cur-idless-2-${order}`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('A') >= 1).toBe(true)
      expect(h.count('B') >= 1).toBe(true)
      expect(h.count('C') >= 1).toBe(true)
      // Every single sent row must have a non-empty deterministic fallback insertId.
      expect(h.sentInsertIds.every(id => id !== '')).toBe(true)
      expect(new Set(h.sentInsertIds)).toEqual(new Set([`dl:${pName}#0`, `dl:${pName}#1`, `dl:${cName}#1`]))
      expect(h.liveDataFiles()).toEqual([])
    }
  }

  // Arm C: pre-existing legacy ID-less child on disk (no row.event_id) in BOTH
  // parent-first AND child-first orders:
  // - parent-first: 0.1.3 drops C unsent and defers linked backup B; both 0.1.4
  //   auto and 0.1.3 force Pass 2 deliver B once with deterministic `dl:` IDs.
  // - child-first: 0.1.3 delivers C once, retires C, and drops linked backup B
  //   via `parent: C`, so unique legacy ID-less row C is NEVER sent twice.
  for (const order of ORDERS) {
    const h = makeInteropHarness()
    const { pName, cName } = pairNames(order, `idless-preexisting-${order}`)
    const pPath = `${PART_DIR}/${pName}`
    const cPath = `${PART_DIR}/${cName}`
    const pText = packFiles([dlLine('spill', null, 'A'), dlLine('spill', null, 'B')])[0]!
    const cText = packFiles([dlLine('retry', null, 'B', `${pName}#1`), dlLine('retry', null, 'C')], pName)[0]!
    h.files.set(pPath, pText)
    h.files.set(cPath, cText)
    const pSize = utf8Length(pText)
    const v1Key = `replayed:${TABLE}/${pName}`
    const v2Key = `replayed:v2:${TABLE}/${pName}`
    h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })
    h.setStoreSet(async k => {
      if (k === v1Key || k === v2Key) throw new Error('crash before record')
    })
    h.setStoreDelete(async k => {
      if (k === v1Key) throw new Error('v1 stuck')
    })
    h.setWrite(async p => {
      if (p.includes('/outcome2-')) throw new Error('crash before record file')
    })
    await h.newCurrent(`cur-idless-pre-1-${order}`).backfill(['spill', 'retry'], 'force')

    h.advance(15 * 60 * 1000)
    h.setStoreSet(null)
    h.setStoreDelete(null)
    h.setWrite(null)
    await h.newDist(`dist-idless-pre-1-${order}`).backfill(['spill', 'retry'], 'force')
    await h.newCurrent(`cur-idless-pre-2-${order}`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('A')).toBe(1)
    expect(h.count('B') >= 1).toBe(true)
    expect(h.count('C')).toBe(1)
    if (order === 'parent-first') {
      expect(h.sentInsertIds.every(id => id !== '')).toBe(true)
      expect(new Set(h.sentInsertIds)).toEqual(new Set([`dl:${pName}#0`, `dl:${pName}#1`, `dl:${cName}#1`]))
    }
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: same-length parent retirement carries live child from unretired earlier-digest journal so 0.1.3 force never empties it', async () => {
  const idA = 'e'.repeat(32)
  const idB = 'f'.repeat(32)
  const idC = '1'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'spill-20200101T000000001Z-same-len-gen-p.jsonl'
  const cName = 'retry-20200101T000000002Z-same-len-gen-c.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const cPath = `${PART_DIR}/${cName}`
  const pGen1 = packFiles([dlLine('spill', idA, 'A')])[0]!
  const pGen2 = packFiles([dlLine('spill', idB, 'B')])[0]!
  expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
  const cText = packFiles([dlLine('retry', idC, 'C')], pName)[0]!
  h.files.set(pPath, pGen2)
  h.files.set(cPath, cText)
  const pSize = utf8Length(pGen2)
  // Unretired earlier-generation v2 journal at the exact same byte size with a different sourceFnv1a.
  h.store.set(`replayed:v2:${TABLE}/${pName}`, {
    fates: 'W',
    reasons: [],
    refusals: [],
    size: pSize,
    sourceFnv1a: '11111111',
    waits: true,
    seq: 4,
    files: [cName],
    written: [true],
  })
  // Lease child C so current writer retires P_gen2 first without yet replaying C.
  h.store.set(`lease:${TABLE}/${cName}`, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })

  await h.newCurrent('cur-gen2-1').backfill(['spill'], 'auto')
  expect(h.count('B')).toBe(1)
  expect(h.files.get(pPath)).toBe('')
  expect(h.files.get(cPath)).toBe(cText)

  // Lease expires -> dist 0.1.3 force sees C carried in P's new retired done mark and delivers C instead of dropping it!
  h.advance(15 * 60 * 1000)
  await h.newDist('dist-gen2-1').backfill(['spill', 'retry'], 'force')
  expect(h.count('C')).toBe(1)
  expect(h.files.get(cPath)).toBe('')
})

test('interop: multi-part ID-less leftover checkpoint never loses rows across 0.1.3/0.1.4 resume in either direction', async () => {
  const pad = 'x'.repeat(280)
  const bigRows = Array.from({ length: 3900 }, (_, i) =>
    JSON.stringify({
      v: 1,
      kind: 'spill',
      reason: 'retry',
      attempts: 0,
      failed_at: '2026-10-13T20:01:02.003Z',
      table: TABLE,
      row: rowOf(null, `R${String(i).padStart(4, '0')}-${pad}`),
    }),
  )
  const sealedBigParts = packFiles(bigRows)
  expect(sealedBigParts.length).toBe(1)
  const sealedBig = sealedBigParts[0]!
  expect(utf8Length(sealedBig) < 3 * 1024 * 1024).toBe(true)

  // Arm 1: 0.1.4 refuses all 3,900 ID-less rows, writes a 2-part checkpoint (v2, stampedIds: true)
  // and fails on part 2 ([true, false]). 0.1.3 command holds P instead of mis-resuming with 0.1.3
  // packing, and 0.1.4 command finishes and delivers all 3,900 distinct rows with zero loss.
  {
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-idless-2part-cur.jsonl'
    const pPath = `${PART_DIR}/${pName}`
    h.files.set(pPath, sealedBig)
    h.setFetch(async tags => ({
      status: 200,
      text: JSON.stringify({
        insertErrors: tags.map((_, index) => ({ index, errors: [{ reason: 'invalid', message: 'bad row' }] })),
      }),
    }))
    let rejectedWrites = 0
    h.setWrite(async p => {
      if (p.includes('/rejected-') && !p.includes('/outcome')) {
        rejectedWrites += 1
        if (rejectedWrites === 2) throw new Error('disk full on part 2')
      }
    })
    await h.newCurrent('cur-2p-1', { maxBatchRows: 500 }).backfill(['spill'], 'auto')
    expect(rejectedWrites).toBe(2)
    // Must be isolated in v2 with stampedIds: true (never exposed in v1).
    expect(h.store.has(`replayed:${TABLE}/${pName}`)).toBe(false)
    const v2Journal = h.store.get(`replayed:v2:${TABLE}/${pName}`) as { files?: string[]; written?: boolean[]; stampedIds?: boolean } | undefined
    expect(v2Journal?.stampedIds).toBe(true)
    expect(v2Journal?.written).toEqual([true, false])

    // 0.1.3 command sees standing sending mark, holds P, and loses 0 rows.
    h.setWrite(null)
    h.setFetch(null)
    h.advance(15 * 60 * 1000)
    await h.newDist('dist-2p-cmd', { maxBatchRows: 500 }).backfill(['spill', 'retry', 'rejected'], 'command')
    expect(h.files.get(pPath)).toBe(sealedBig)
    expect(h.sentTags.length).toBe(0)

    // 0.1.4 command resumes v2, writes part 2, retires P, and delivers all 3,900 distinct rows.
    await h.newCurrent('cur-2p-2', { maxBatchRows: 500 }).backfill(['spill', 'retry', 'rejected'], 'command')
    await h.newCurrent('cur-2p-3', { maxBatchRows: 500 }).backfill(['spill', 'retry', 'rejected'], 'command')
    expect(h.sentTags.length).toBe(3900)
    expect(new Set(h.sentTags).size).toBe(3900)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 2: 0.1.3 creates a 2-part v1 partial checkpoint [true, false] on a 3,900-row ID-less
  // file whose rejected lines exceed 3 MiB even without fallback IDs, and 0.1.4 command resumes
  // that v1 checkpoint with exact 0.1.3 packing -> all 3,900 distinct rows delivered, 0 lost/dup.
  {
    const h = makeInteropHarness()
    const padWide = 'y'.repeat(280)
    const wideRows = Array.from({ length: 3900 }, (_, i) =>
      JSON.stringify({
        v: 1,
        kind: 'spill',
        reason: 'retry',
        attempts: 0,
        failed_at: '2026-10-13T20:01:02.003Z',
        table: TABLE,
        row: rowOf(null, `W${String(i).padStart(4, '0')}-${padWide}`),
      }),
    )
    const sealedWideParts = packFiles(wideRows)
    expect(sealedWideParts.length).toBe(1)
    const sealedWide = sealedWideParts[0]!
    expect(utf8Length(sealedWide) < 3 * 1024 * 1024).toBe(true)
    const pName = 'spill-20200101T000000002Z-idless-2part-dist.jsonl'
    const pPath = `${PART_DIR}/${pName}`
    h.files.set(pPath, sealedWide)
    const longErr = 'e'.repeat(180)
    h.setFetch(async tags => ({
      status: 200,
      text: JSON.stringify({
        insertErrors: tags.map((_, index) => ({ index, errors: [{ reason: 'invalid', message: longErr }] })),
      }),
    }))
    let rejectedWrites = 0
    h.setWrite(async p => {
      if (p.includes('/rejected-') && !p.includes('/outcome')) {
        rejectedWrites += 1
        if (rejectedWrites === 2) throw new Error('disk full on dist part 2')
      }
    })
    await h.newDist('dist-v1-1', { maxBatchRows: 500 }).backfill(['spill'], 'auto')
    expect(rejectedWrites).toBe(2)
    const v1Journal = h.store.get(`replayed:${TABLE}/${pName}`) as { written?: boolean[] } | undefined
    expect(v1Journal?.written).toEqual([true, false])

    // 0.1.4 command resumes 0.1.3's v1 checkpoint using exact 0.1.3 boundaries, then delivers both parts.
    h.setWrite(null)
    h.setFetch(null)
    h.advance(15 * 60 * 1000)
    await h.newCurrent('cur-v1-resume-1', { maxBatchRows: 500 }).backfill(['spill', 'retry', 'rejected'], 'command')
    await h.newCurrent('cur-v1-resume-2', { maxBatchRows: 500 }).backfill(['spill', 'retry', 'rejected'], 'command')
    expect(h.sentTags.length).toBe(3900)
    expect(new Set(h.sentTags).size).toBe(3900)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: equal-length child replacement during lease lookup or backup write never loses new row D on 0.1.3 force', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  const idC = 'c'.repeat(32)
  const idD = 'd'.repeat(32)
  // Name P as `retry-` and C as `spill-` so P sorts before C and the lease-lookup
  // hook fires inside `stageChildBackups` (after `placeChildGuards`), not in C's scan loop.
  const pName = 'retry-20200101T000000001Z-lease-swap-p.jsonl'
  const cName = 'spill-20200101T000000002Z-lease-swap-c.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const cPath = `${PART_DIR}/${cName}`
  const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
  const cOld = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', idC, 'C')], pName)[0]!
  const cNew = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', idD, 'D')], pName)[0]!
  expect(utf8Length(cNew)).toBe(utf8Length(cOld))
  const pSize = utf8Length(pText)
  const v1Key = `replayed:${TABLE}/${pName}`
  const v2Key = `replayed:v2:${TABLE}/${pName}`

  // Arm 1: Owner swaps C -> equal-length cNew (row D) and drops lease during stageChildBackups storeGet('lease:...').
  {
    const h = makeInteropHarness()
    h.files.set(pPath, pText)
    h.files.set(cPath, cOld)
    h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })
    const childLeaseKey = `lease:${TABLE}/${cName}`
    h.store.set(childLeaseKey, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })
    let swapped = false
    h.setStoreGet(async k => {
      if (
        k === childLeaseKey &&
        !swapped &&
        [...h.files.keys()].some(f => f.includes('/outcome-done-') && f.endsWith(`-${cName}`))
      ) {
        swapped = true
        h.files.set(cPath, cNew)
        h.store.delete(childLeaseKey)
      }
    })
    h.setStoreSet(async k => {
      if (k === v1Key || k === v2Key) throw new Error('crash before record')
    })
    h.setStoreDelete(async k => {
      if (k === v1Key) throw new Error('v1 stuck')
    })
    h.setWrite(async p => {
      if (p.includes('/outcome2-')) throw new Error('crash before record file')
    })
    await h.newCurrent('cur-swap-1').backfill(['spill', 'retry'], 'force')
    expect(swapped).toBe(true)

    h.advance(15 * 60 * 1000)
    h.setStoreGet(null)
    h.setStoreSet(null)
    h.setStoreDelete(null)
    h.setWrite(null)
    await h.newDist('dist-swap-1').backfill(['spill', 'retry'], 'force')
    await h.newDist('dist-swap-2').backfill(['spill', 'retry'], 'force')
    await h.newCurrent('cur-swap-2').backfill(['spill', 'retry'], 'auto')
    expect(h.count('D') >= 1).toBe(true)
    expect(h.count('C')).toBe(0)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 2: C is swapped to equal-length cNew (row D) AFTER initial read while backup file is being written.
  // Post-loop digest re-check must abort dispatch, roll back stale backup & guard, and deliver D on retry.
  {
    const h = makeInteropHarness()
    h.files.set(pPath, pText)
    h.files.set(cPath, cOld)
    h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })
    const sName = 'spill-20200101T000000099Z-lease-swap-independent.jsonl'
    const sPath = `${PART_DIR}/${sName}`
    h.files.set(sPath, packFiles([dlLine('spill', '9'.repeat(32), 'S')])[0]!)
    let swappedOnBackupWrite = false
    h.setWrite(async p => {
      if (!swappedOnBackupWrite && p.includes('/spill-') && !p.includes('/outcome') && p !== cPath && p !== sPath) {
        swappedOnBackupWrite = true
        h.files.set(cPath, cNew)
      }
    })
    const rAborted = await h.newCurrent('cur-midwrite-1').backfill(['spill', 'retry'], 'force')
    expect(swappedOnBackupWrite).toBe(true)
    expect(rAborted.error).toBeNull()
    expect(rAborted.held ?? '').toContain(cName)
    expect(h.count('S')).toBe(1)
    expect(h.files.get(sPath)).toBe('')
    expect(h.count('A')).toBe(0)
    expect(h.count('C')).toBe(0)
    expect(h.count('D')).toBe(0)
    // Stale backup & guard rolled back; next force + crash + 0.1.3 force delivers D cleanly.
    h.setWrite(async p => {
      if (p.includes('/outcome2-')) throw new Error('crash before record file')
    })
    h.setStoreSet(async k => {
      if (k === v1Key || k === v2Key) throw new Error('crash before record')
    })
    h.setStoreDelete(async k => {
      if (k === v1Key) throw new Error('v1 stuck')
    })
    await h.newCurrent('cur-midwrite-2').backfill(['spill', 'retry'], 'force')
    h.advance(15 * 60 * 1000)
    h.setWrite(null)
    h.setStoreSet(null)
    h.setStoreDelete(null)
    await h.newDist('dist-midwrite-1').backfill(['spill', 'retry'], 'force')
    await h.newDist('dist-midwrite-2').backfill(['spill', 'retry'], 'force')
    await h.newCurrent('cur-midwrite-3').backfill(['spill', 'retry'], 'auto')
    expect(h.count('D') >= 1).toBe(true)
    expect(h.count('C')).toBe(0)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: same-length parent retirement preserves child named only in pendingReconcile across both v1 and v2 rewrites', async () => {
  const idA = '1'.repeat(32)
  const idB = '2'.repeat(32)
  const idC = '3'.repeat(32)
  const idU = '4'.repeat(32)

  for (const mode of ['v1-rewrite', 'v2-rewrite'] as const) {
    const h = makeInteropHarness()
    const pName = `spill-20200101T000000001Z-pend-ret-${mode}.jsonl`
    const cName = `retry-20200101T000000002Z-pend-ret-${mode}.jsonl`
    const bName = `retry-20200101T000000003Z-pend-ret-bk-${mode}.jsonl`
    const pPath = `${PART_DIR}/${pName}`
    const cPath = `${PART_DIR}/${cName}`
    const bPath = `${PART_DIR}/${bName}`
    const padBig = mode === 'v2-rewrite' ? 'p'.repeat(460_000) : ''
    const pGen1 =
      mode === 'v2-rewrite'
        ? packFiles([dlLine('spill', idA, `A0-${padBig}`), dlLine('spill', idB, `A1-${padBig}`)])[0]!
        : packFiles([dlLine('spill', idA, 'A')])[0]!
    const pGen2 =
      mode === 'v2-rewrite'
        ? packFiles([dlLine('spill', null, `B0-${padBig}`), dlLine('spill', null, `B1-${padBig}`)])[0]!
        : packFiles([dlLine('spill', idB, 'B')])[0]!
    const pGen2Sized =
      mode === 'v2-rewrite'
        ? packFiles([
            dlLine('spill', null, `B0-${padBig}`),
            dlLine('spill', null, `B1-${padBig}${'x'.repeat(utf8Length(pGen1) - utf8Length(pGen2))}`),
          ])[0]!
        : pGen2
    expect(utf8Length(pGen2Sized)).toBe(utf8Length(pGen1))
    const cOld = packFiles([dlLine('retry', idC, 'C')], pName)[0]!
    const cNew = packFiles([dlLine('retry', idU, 'U')], pName)[0]!
    expect(utf8Length(cNew)).toBe(utf8Length(cOld))
    const bText = packFiles([dlLine('retry', idC, 'C')])[0]!
    const pSize = utf8Length(pGen2Sized)
    const cSize = utf8Length(cNew)
    const bSize = utf8Length(bText)

    h.files.set(pPath, pGen2Sized)
    h.files.set(cPath, cNew)
    h.files.set(bPath, bText)
    h.files.set(
      `${PART_DIR}/outcome-done-oldg-${bName}`,
      sealFile(
        `${JSON.stringify({
          size: bSize,
          sending: true,
          by: 'oldg',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: cName,
          backup: true,
          backupForSize: cSize,
          backupForFnv1a: fnv1a(cOld),
          backupFnv1a: fnv1a(bText),
          attempt: 'old-attempt',
        })}\n`,
      ),
    )
    // Prior-generation v2 checkpoint names cName ONLY in pendingReconcile (`files: []`).
    h.store.set(`replayed:v2:${TABLE}/${pName}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pGen1),
      waits: true,
      seq: 6,
      files: [],
      written: [],
      pendingReconcile: [{ name: cName, size: cSize, fnv1a: fnv1a(cOld) }],
      backupFiles: [{ name: bName, size: bSize, fnv1a: fnv1a(bText), replaces: cName, replacesSize: cSize, replacesFnv1a: fnv1a(cOld) }],
    })
    h.store.set(`lease:${TABLE}/${cName}`, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })

    if (mode === 'v2-rewrite') {
      // Force multi-part stamped v2 rewrite (`stampedIds: true`, 2 leftover parts > 1)
      // with an initial refusal + crash before retirement, then resume.
      let refusedOnce = false
      h.setFetch(async tags => {
        if (!refusedOnce && tags.some(t => t.startsWith('B0') || t.startsWith('B1'))) {
          refusedOnce = true
          return {
            status: 200,
            text: JSON.stringify({
              insertErrors: tags.map((_, index) => ({ index, errors: [{ reason: 'invalid', message: 'bad' }] })),
            }),
          }
        }
        return null
      })
      let failDoneOnce = true
      h.setWrite(async p => {
        if (failDoneOnce && p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && p.includes('d-')) {
          failDoneOnce = false
          throw new Error('crash before markDone')
        }
      })
      await h.newCurrent(`cur-pend-v2-1`).backfill(['spill'], 'auto')
      h.setWrite(null)
      h.setFetch(null)
      await h.newCurrent(`cur-pend-v2-2`).backfill(['spill'], 'auto')
    } else {
      await h.newCurrent(`cur-pend-v1-1`).backfill(['spill'], 'auto')
    }
    expect(h.files.get(pPath)).toBe('')
    expect(h.files.get(cPath)).toBe(cNew)

    // Lease expires -> 0.1.3 force must see cName carried in P's retired done mark and deliver U!
    h.advance(15 * 60 * 1000)
    await h.newDist(`dist-pend-1-${mode}`).backfill(['spill', 'retry', 'rejected'], 'force')
    await h.newCurrent(`cur-pend-3-${mode}`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count('U')).toBe(1)
    expect(h.files.get(cPath)).toBe('')
  }
})

test('interop: missing recorded backup file in intact checkpoint is treated as uncovered and recovers cleanly', async () => {
  const idA = '5'.repeat(32)
  const idB = '6'.repeat(32)
  const idC = '7'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'spill-20200101T000000001Z-missing-bk-p.jsonl'
  const cName = 'retry-20200101T000000002Z-missing-bk-c.jsonl'
  const missingBkName = 'retry-20200101T000000003Z-missing-bk-gone.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const cPath = `${PART_DIR}/${cName}`
  const pText = packFiles([dlLine('spill', idA, 'A'), dlLine('spill', idB, 'B')])[0]!
  const cText = packFiles([dlLine('retry', idB, 'B'), dlLine('retry', idC, 'C')], pName)[0]!
  const missingBkText = packFiles([dlLine('retry', idB, 'B'), dlLine('retry', idC, 'C')])[0]!
  const pSize = utf8Length(pText)
  const cSize = utf8Length(cText)
  const bSize = utf8Length(missingBkText)

  h.files.set(pPath, pText)
  h.files.set(cPath, cText)
  // Note: missingBkName is intentionally ABSENT from h.files (readFile throws ENOENT, exists returns false).
  h.store.set(`replayed:v2:${TABLE}/${pName}`, {
    fates: 'LL',
    reasons: [],
    refusals: [],
    size: pSize,
    sourceFnv1a: fnv1a(pText),
    waits: true,
    seq: 4,
    files: [],
    written: [],
    pendingReconcile: [{ name: cName, size: cSize, fnv1a: fnv1a(cText) }],
    backupFiles: [
      {
        name: missingBkName,
        size: bSize,
        fnv1a: fnv1a(missingBkText),
        replaces: cName,
        replacesSize: cSize,
        replacesFnv1a: fnv1a(cText),
      },
    ],
    accountedKeys: [idA, idB],
    attempt: 'prev-a1',
    attempts: ['prev-a1'],
  })

  // Auto recovery must treat the absent backup as uncovered, stage a fresh backup, reconcile C, and deliver C once.
  await h.newCurrent('cur-missing-bk-1').backfill(['spill', 'retry'], 'auto')
  await h.newCurrent('cur-missing-bk-2').backfill(['spill', 'retry'], 'auto')
  expect(h.count('C')).toBe(1)
  expect(h.count('A')).toBe(0)
  expect(h.count('B')).toBe(0)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: v1 shadow on stuck v1 & defer-before-dispatch on protected v1 prevent 0.1.3 from dropping new leftovers (pre-clock 2020 fixtures)', async () => {
  const idA = 'a'.repeat(32)
  const idC1 = 'c'.repeat(32)
  const padBig = 'z'.repeat(460_000)

  // Arm 1: Protected same-size v1 record + failure on first leftover write (writer.ts:7139):
  // 0.1.4 defers P_gen2 behind unleased live c1, delivers & empties c1, clears v1 cleanly,
  // so a leftover write failure never lets 0.1.3 retire P_gen2 unsent.
  {
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-v1-defer-p.jsonl'
    const c1Name = 'retry-20200101T000000002Z-v1-defer-c1.jsonl'
    const pPath = `${PART_DIR}/${pName}`
    const c1Path = `${PART_DIR}/${c1Name}`

    const pGen1Text = packFiles([dlLine('spill', idA, `G1A-${padBig}`), dlLine('spill', null, `G1B-${padBig}`)])[0]!
    const pGen2Text = packFiles([dlLine('spill', idA, `G2A-${padBig}`), dlLine('spill', null, `G2B-${padBig}`)])[0]!
    expect(utf8Length(pGen2Text)).toBe(utf8Length(pGen1Text))
    const pSize = utf8Length(pGen2Text)
    const c1Text = packFiles([dlLine('retry', idC1, 'C1')], pName)[0]!

    h.files.set(pPath, pGen2Text)
    h.files.set(c1Path, c1Text)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'LW',
      reasons: ['', 'retry'],
      refusals: ['', ''],
      size: pSize,
      sourceFnv1a: fnv1a(pGen1Text),
      waits: true,
      seq: 2,
      files: [c1Name],
      written: [true],
    })
    // Row 0 of P_gen2 lands; row 1 gets 503; first leftover write fails.
    h.setFetch(async tags => {
      if (tags.some(t => t.startsWith('G2B'))) return { status: 503, text: 'upstream unavailable' }
      return null
    })
    let failedLeftoverWrite = false
    h.setWrite(async p => {
      if (p.includes('/spill-') && !p.includes('/outcome') && p !== pPath) {
        failedLeftoverWrite = true
        throw new Error('EIO: leftover write failed')
      }
    })

    await h.newCurrent('cur-v1defer-1', { maxBatchRows: 1 }).backfill(['spill', 'retry'], 'auto')
    expect(failedLeftoverWrite).toBe(true)
    expect(h.count('C1')).toBe(1)
    expect(h.files.get(c1Path)).toBe('')
    // v1 was cleared after c1 finished, so 0.1.3 auto MUST NOT retire P_gen2 unsent!
    h.setWrite(null)
    h.setFetch(null)
    h.advance(15 * 60 * 1000)
    await h.newDist('dist-v1defer-1').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-v1defer-2').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-v1defer-3').backfill(['spill', 'retry'], 'auto')
    expect(h.count(`G2B-${padBig}`)).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 2: Protected same-size v1 record with leased c1 replays P_gen2 immediately in v2
  // (carrying c1 into P's retired done mark) so a subsequent 0.1.3 auto scan cannot retire
  // P_gen2 unsent while c1 is still leased; after lease expiry, c1 delivers cleanly.
  {
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-v1-hold-p.jsonl'
    const c1Name = 'retry-20200101T000000002Z-v1-hold-c1.jsonl'
    const sName = 'spill-20200101T000000099Z-v1-hold-s.jsonl'
    const pPath = `${PART_DIR}/${pName}`
    const c1Path = `${PART_DIR}/${c1Name}`
    const sPath = `${PART_DIR}/${sName}`
    const pGen1Text = packFiles([dlLine('spill', idA, 'G1A'), dlLine('spill', null, 'G1B')])[0]!
    const pGen2Text = packFiles([dlLine('spill', idA, 'G2A'), dlLine('spill', null, 'G2B')])[0]!
    expect(utf8Length(pGen2Text)).toBe(utf8Length(pGen1Text))
    const pSize = utf8Length(pGen2Text)
    h.files.set(pPath, pGen2Text)
    h.files.set(c1Path, packFiles([dlLine('retry', idC1, 'C1')], pName)[0]!)
    h.files.set(sPath, packFiles([dlLine('spill', '9'.repeat(32), 'S')])[0]!)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'LW',
      reasons: ['', 'retry'],
      refusals: ['', ''],
      size: pSize,
      sourceFnv1a: fnv1a(pGen1Text),
      waits: true,
      seq: 2,
      files: [c1Name],
      written: [true],
    })
    h.store.set(`lease:${TABLE}/${c1Name}`, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })

    const r = await h.newCurrent('cur-v1hold-1').backfill(['spill', 'retry'], 'auto')
    expect(r.error).toBeNull()
    expect(h.count('G2A')).toBe(1)
    expect(h.count('G2B')).toBe(1)
    expect(h.count('S')).toBe(1)
    expect(h.files.get(pPath)).toBe('')
    expect(h.files.get(sPath)).toBe('')
    // A 0.1.3 auto scan while c1 is still leased cannot lose G2B or drop c1.
    await h.newDist('dist-v1hold-legacy').backfill(['spill', 'retry'], 'auto')

    h.advance(15 * 60 * 1000)
    await h.newCurrent('cur-v1hold-2').backfill(['spill', 'retry'], 'auto')
    expect(h.count('C1')).toBe(1)
    expect(h.count('G2A')).toBe(1)
    expect(h.count('G2B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 3: Multi-part stamped v2 rewrite (where stamped vs unstamped part boundaries differ,
  // forcing v2) with stuck v1 store (delete & neutralize both fail) and pre-clock 2020 fixture
  // names so newly written 2023 leftovers sort AFTER P in 0.1.3 force: v1ShadowNeeded emits
  // leftovers standalone (`parent: null`), so 0.1.3 force delivers all rows.
  {
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-v1-shadow-p.jsonl'
    const c1Name = 'retry-20200101T000000002Z-v1-shadow-c1.jsonl'
    const pPath = `${PART_DIR}/${pName}`
    const c1Path = `${PART_DIR}/${c1Name}`
    // 3,900 ID-less rows (~2.85 MiB unstamped = 1 part, ~3.35 MiB stamped = 2 parts ->
    // layoutsDiffer === true -> forces v2 rewrite!).
    const padV2 = 'x'.repeat(280)
    const pGen1Text = sealFile(
      `${[
        dlLine('spill', idA, 'G1A'),
        ...Array.from({ length: 3900 }, (_, i) => dlLine('spill', null, `G1-${String(i).padStart(4, '0')}-${padV2}`)),
      ].join('\n')}\n`,
    )
    const pGen2Text = sealFile(
      `${[
        dlLine('spill', idA, 'G2A'),
        ...Array.from({ length: 3900 }, (_, i) => dlLine('spill', null, `G2-${String(i).padStart(4, '0')}-${padV2}`)),
      ].join('\n')}\n`,
    )
    expect(utf8Length(pGen2Text)).toBe(utf8Length(pGen1Text))
    const pSize = utf8Length(pGen2Text)
    const v1Key = `replayed:${TABLE}/${pName}`
    h.files.set(pPath, pGen2Text)
    h.files.set(c1Path, '')
    // Stuck different-digest v1 store record (child c1 already emptied; storeDelete & storeSet on v1 both fail).
    h.store.set(v1Key, {
      fates: 'L' + 'W'.repeat(3900),
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pGen1Text),
      waits: true,
      seq: 2,
      files: [c1Name],
      written: [true],
    })
    h.setStoreDelete(async k => {
      if (k === v1Key) throw new Error('v1 delete blocked')
    })
    h.setStoreSet(async k => {
      if (k === v1Key) throw new Error('v1 neutralize blocked')
    })
    // Row 0 lands; remaining 3,900 ID-less rows get 503 -> stamped=2 parts vs unstamped=1 part -> useV2 = true!
    h.setFetch(async tags => {
      if (tags.some(t => t.startsWith('G2-'))) return { status: 503, text: 'upstream unavailable' }
      return null
    })
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) {
        throw new Error('EIO: markDone failed')
      }
    })

    await h.newCurrent('cur-v1shadow-1', { maxBatchRows: 1 }).backfill(['spill', 'retry'], 'auto')
    expect(h.count('G2A')).toBe(1)
    // Confirm multi-part v2 checkpoint was written and new leftovers are standalone (no parent header).
    const v2Saved = h.store.get(`replayed:v2:${TABLE}/${pName}`) as { files?: string[] } | undefined
    expect(v2Saved?.files?.length).toBe(2)
    for (const lf of v2Saved?.files ?? []) {
      const text = h.files.get(`${PART_DIR}/${lf}`) ?? ''
      expect(text.length > 0).toBe(true)
      expect(text.includes(`"parent":"${pName}"`)).toBe(false)
    }

    h.setWrite(null)
    h.setFetch(null)
    h.setStoreDelete(null)
    h.setStoreSet(null)
    h.advance(15 * 60 * 1000)
    // 2020 P sorts strictly before 2023 leftovers; 0.1.3 force retires P via stuck v1 first,
    // and standalone leftovers survive parentFate and deliver all 3,900 G2-* rows!
    await h.newDist('dist-v1shadow-1', { maxBatchRows: 5000 }).backfill(['spill', 'retry'], 'force')
    await h.newCurrent('cur-v1shadow-2', { maxBatchRows: 5000 }).backfill(['spill', 'retry'], 'auto')
    expect(new Set(h.sentTags.filter(t => t.startsWith('G2-'))).size).toBe(3900)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 4: Retired v1 companion file (`outcome-<parent>`, retired: true, earlier sourceFnv1a)
  // protecting live c1 + single-part stamped P_gen2:
  // - When c1 is unleased: backfillRun defers P_gen2 behind c1, clears `outcome-<parent>` before
  //   dispatching P_gen2, so even leftover-write EIO + 0.1.3 auto preserves G2B.
  // - When c1 is leased: backfillRun forces v2 so P_gen2 writes G2B standalone (`parent: null`),
  //   carries c1 in P's retired mark, and 0.1.3 auto delivers G2B without dropping c1.
  for (const leaseChild of [false, true] as const) {
    const h = makeInteropHarness()
    const pName = `spill-20200101T000000001Z-retv1-${leaseChild ? 'leased' : 'free'}-p.jsonl`
    const c1Name = `retry-20200101T000000002Z-retv1-${leaseChild ? 'leased' : 'free'}-c1.jsonl`
    const sName = `spill-20200101T000000099Z-retv1-${leaseChild ? 'leased' : 'free'}-s.jsonl`
    const pPath = `${PART_DIR}/${pName}`
    const c1Path = `${PART_DIR}/${c1Name}`
    const sPath = `${PART_DIR}/${sName}`
    const pGen1Text = packFiles([dlLine('spill', idA, 'G1A'), dlLine('spill', null, 'G1B')])[0]!
    const pGen2Text = packFiles([dlLine('spill', idA, 'G2A'), dlLine('spill', null, 'G2B')])[0]!
    expect(utf8Length(pGen2Text)).toBe(utf8Length(pGen1Text))
    const pSize = utf8Length(pGen2Text)
    h.files.set(pPath, pGen2Text)
    h.files.set(c1Path, packFiles([dlLine('retry', idC1, 'C1')], pName)[0]!)
    h.files.set(sPath, packFiles([dlLine('spill', '9'.repeat(32), 'S')])[0]!)
    h.files.set(
      `${PART_DIR}/outcome-${pName}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LW',
          reasons: ['', 'retry'],
          refusals: ['', ''],
          size: pSize,
          sourceFnv1a: fnv1a(pGen1Text),
          waits: true,
          seq: 2,
          files: [c1Name],
          written: [true],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    if (leaseChild) {
      h.store.set(`lease:${TABLE}/${c1Name}`, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })
    }
    h.setFetch(async tags => {
      if (tags.includes('G2B')) return { status: 503, text: 'upstream unavailable' }
      return null
    })
    if (!leaseChild) {
      h.setWrite(async p => {
        if (p.includes('/spill-') && !p.includes('/outcome') && p !== pPath && p !== sPath) {
          throw new Error('EIO: leftover write failed')
        }
      })
    }
    await h.newCurrent(`cur-retv1-${leaseChild ? 'l' : 'f'}-1`, { maxBatchRows: 1 }).backfill(['spill', 'retry'], 'auto')
    if (leaseChild) {
      expect(h.count('G2A')).toBe(1)
      expect(h.count('G2B')).toBe(0)
      expect(h.files.get(pPath)).toBe('')
      // Standalone leftover for G2B is live without parent header, and c1 stays intact.
      const standaloneLeftovers = [...h.files.entries()].filter(
        ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && k !== pPath && k !== sPath && v !== '',
      )
      expect(standaloneLeftovers.length).toBe(1)
      expect(standaloneLeftovers[0]![1].includes(`"parent":"${pName}"`)).toBe(false)
    } else {
      expect(h.count('C1')).toBe(1)
      expect(h.files.get(c1Path)).toBe('')
      expect(h.files.get(`${PART_DIR}/outcome-${pName}`)).toBe('')
    }

    h.setWrite(null)
    h.setFetch(null)
    // Run 0.1.3 auto BEFORE lease expiry in the leased arm (and right after EIO in the free arm).
    await h.newDist(`dist-retv1-${leaseChild ? 'l' : 'f'}-1`).backfill(['spill', 'retry'], 'auto')
    h.advance(15 * 60 * 1000)
    await h.newCurrent(`cur-retv1-${leaseChild ? 'l' : 'f'}-2`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-retv1-${leaseChild ? 'l' : 'f'}-3`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('C1')).toBe(1)
    expect(h.count('S')).toBe(1)
    expect(h.count('G2A')).toBe(1)
    expect(h.count('G2B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 5: Earlier-digest v1 record protecting a live `rejected-*` child during `auto`
  // replays P_gen2 immediately in v2 (carrying `rejName` into P's retired mark so 0.1.3
  // never drops `rejName`), and explicit `/bqaa-backfill` later drains `rejName`.
  {
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-v1-rej-p.jsonl'
    const rejName = 'rejected-20200101T000000002Z-v1-rej-c.jsonl'
    const sName = 'spill-20200101T000000099Z-v1-rej-s.jsonl'
    const pGen1Text = packFiles([dlLine('spill', idA, 'G1A'), dlLine('spill', null, 'G1B')])[0]!
    const pGen2Text = packFiles([dlLine('spill', idA, 'G2A'), dlLine('spill', null, 'G2B')])[0]!
    expect(utf8Length(pGen2Text)).toBe(utf8Length(pGen1Text))
    const pSize = utf8Length(pGen2Text)
    h.files.set(`${PART_DIR}/${pName}`, pGen2Text)
    h.files.set(
      `${PART_DIR}/${rejName}`,
      packFiles([JSON.stringify({ v: 1, kind: 'rejected', reason: 'invalid', attempts: 1, failed_at: '2020-01-01T00:00:00.002Z', table: TABLE, row: rowOf(idC1, 'REJ1') })], pName)[0]!,
    )
    h.files.set(`${PART_DIR}/${sName}`, packFiles([dlLine('spill', '9'.repeat(32), 'S')])[0]!)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'LR',
      reasons: ['invalid'],
      refusals: [0],
      size: pSize,
      sourceFnv1a: fnv1a(pGen1Text),
      waits: false,
      seq: 2,
      files: [rejName],
      written: [true],
    })
    const rAuto = await h.newCurrent('cur-v1rej-auto').backfill(['spill', 'retry'], 'auto')
    expect(rAuto.error).toBeNull()
    expect(h.count('S')).toBe(1)
    expect(h.count('G2A')).toBe(1)
    expect(h.count('G2B')).toBe(1)
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    // 0.1.3 auto/force on spill+retry must not drop the carried rejected child.
    await h.newDist('dist-v1rej').backfill(['spill', 'retry'], 'force')
    expect((h.files.get(`${PART_DIR}/${rejName}`) ?? '').length > 0).toBe(true)

    const rCmd = await h.newCurrent('cur-v1rej-cmd').backfill(['spill', 'retry', 'rejected'], 'command')
    expect(rCmd.error).toBeNull()
    expect(h.count('REJ1')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: parent-linked backup does NOT auto-deliver if 0.1.3 emptied legacy child via safeWithoutDoneMark leaving v1 store record', async () => {
  const idA = '8'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'spill-20200101T000000001Z-nodone-p.jsonl'
  const cName = 'retry-20200101T000000002Z-nodone-c.jsonl'
  const bkName = 'retry-20200101T000000003Z-nodone-bk.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const cPath = `${PART_DIR}/${cName}`
  const bkPath = `${PART_DIR}/${bkName}`

  const pText = packFiles([dlLine('spill', idA, 'A')])[0]!
  const cText = packFiles([dlLine('retry', null, 'C')], pName)[0]!
  const bkText = packFiles([dlLine('retry', `dl:${cName}#0`, 'C')], cName)[0]!
  const pSize = utf8Length(pText)
  const cSize = utf8Length(cText)
  const bkSize = utf8Length(bkText)

  // Simulate P already retired without naming C, C already emptied by 0.1.3 via safeWithoutDoneMark
  // (v1 store record present, zero done marks on disk), and linked backup bk still on disk.
  h.files.set(pPath, '')
  h.files.set(cPath, '')
  h.files.set(bkPath, bkText)
  h.files.set(
    `${PART_DIR}/outcome-done-p1d-${pName}`,
    sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
  )
  h.files.set(
    `${PART_DIR}/outcome-done-p1g-${bkName}`,
    sealFile(
      `${JSON.stringify({
        size: bkSize,
        sending: true,
        by: 'p1g',
        stagedFor: pName,
        stagedForSize: pSize,
        replaces: cName,
        backup: true,
        backupForSize: cSize,
        backupForFnv1a: fnv1a(cText),
        backupFnv1a: fnv1a(bkText),
        attempt: 'a-nodone',
      })}\n`,
    ),
  )
  h.store.set(`replayed:${TABLE}/${cName}`, {
    fates: 'L',
    reasons: [],
    refusals: [],
    size: cSize,
    waits: false,
    seq: 2,
    files: [],
    written: [],
  })

  // 0.1.4 auto must hold bk in wait rather than auto-delivering and duplicating C.
  const r = await h.newCurrent('cur-nodone-1').backfill(['spill', 'retry'], 'auto')
  expect(h.count('C')).toBe(0)
  expect(h.files.get(bkPath)).toBe(bkText)
  expect(r.held ?? '').toContain(bkName)
})

test('interop: ID-less child row survives stop-before-retired-mark -> 0.1.3 force -> current auto', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  for (const runAutoBeforeDist of [false, true] as const) {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-linked-loss-parent.jsonl'
    const cName = 'spill-20200101T000000002Z-linked-loss-child.jsonl'
    const pText = packFiles([dlLine('spill', idA, 'A'), dlLine('spill', idB, 'B')])[0]!
    const cText = packFiles([dlLine('retry', idB, 'B'), dlLine('retry', null, 'C')], pName)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${cName}`, cText)
    const pSize = utf8Length(pText)
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before the retired mark')
    })
    await h.newCurrent('cur-linked-loss-1').backfill(['spill', 'retry'], 'force')
    expect(h.count('C')).toBe(0)
    if (runAutoBeforeDist) {
      // Even if a current auto scan visits C and B_bk (`['spill']`) while P (`retry`)
      // is still live and unretired, B_bk must NOT be dropped while R_c carries parent: P.
      await h.newCurrent('cur-linked-loss-mid').backfill(['spill'], 'auto')
      expect(h.count('C')).toBe(0)
      expect(h.liveDataFiles().some(n => n.includes('/spill-') && !n.endsWith(`/${cName}`))).toBe(true)
    }
    h.setWrite(null)
    h.advance(15 * 60 * 1000)
    await h.newDist('dist-linked-loss-1').backfill(['spill', 'retry'], 'force')
    await h.newCurrent('cur-linked-loss-2').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-linked-loss-3').backfill(['spill', 'retry'], 'auto')
    expect(h.count('C')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: refreshed companion check after child lease release refuses parent-linking, and size-0 emptied sentinel never drops linked backup', async () => {
  // Arm 1: A different-size retirement mark for C is published right as C's prior lease is
  // released during stageChildBackups storeGet('lease:...'). Name P as `retry-` and C as `spill-`
  // so P sorts first and the hook fires inside stageChildBackups (after placeChildGuards);
  // stageChildBackups must acquire C's lease, refresh companions post-lease, refuse parent: C
  // linking (emit standalone backup), and deliver C via 0.1.3 force.
  {
    const idA = 'a'.repeat(32)
    const idB = 'b'.repeat(32)
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-fresh-comp-p.jsonl'
    const cName = 'spill-20200101T000000002Z-fresh-comp-c.jsonl'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const cText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C')], pName)[0]!
    const pSize = utf8Length(pText)
    const cSize = utf8Length(cText)
    const v1Key = `replayed:${TABLE}/${pName}`
    const v2Key = `replayed:v2:${TABLE}/${pName}`
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${cName}`, cText)
    h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })
    const childLeaseKey = `lease:${TABLE}/${cName}`
    h.store.set(childLeaseKey, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })
    let releasedWithMark = false
    h.setStoreGet(async k => {
      if (
        k === childLeaseKey &&
        !releasedWithMark &&
        [...h.files.keys()].some(f => f.includes('/outcome-done-') && f.endsWith(`-${cName}`))
      ) {
        releasedWithMark = true
        // Publish a different-size retirement mark for C right as the foreign lease releases inside stageChildBackups.
        h.files.set(
          `${PART_DIR}/outcome-done-old9-${cName}`,
          sealFile(
            `${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: cSize + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`,
          ),
        )
        h.store.delete(childLeaseKey)
      }
    })
    h.setStoreSet(async k => {
      if (k === v1Key || k === v2Key) throw new Error('crash before record')
    })
    h.setStoreDelete(async k => {
      if (k === v1Key) throw new Error('v1 stuck')
    })
    let firstBackupWriteText: string | null = null
    let backupDataWrites = 0
    h.setWrite(async (p, text) => {
      if (p.includes('/spill-') && !p.includes('/outcome') && p !== `${PART_DIR}/${cName}` && text !== '') {
        backupDataWrites += 1
        if (firstBackupWriteText === null) firstBackupWriteText = text
      }
      if (p.includes('/outcome2-')) throw new Error('crash before record file')
    })
    await h.newCurrent('cur-fresh-comp-1').backfill(['spill', 'retry'], 'force')
    expect(releasedWithMark).toBe(true)
    expect(backupDataWrites).toBe(1)
    expect(firstBackupWriteText).not.toBeNull()
    expect(firstBackupWriteText!.includes(`"parent":"${cName}"`)).toBe(false)
    const stagedBackups = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${cName}`) && v !== '',
    )
    expect(stagedBackups.length).toBe(1)
    expect(stagedBackups[0]![1].includes(`"parent":"${cName}"`)).toBe(false)

    h.setStoreGet(null)
    h.setStoreSet(null)
    h.setStoreDelete(null)
    h.setWrite(null)
    h.advance(15 * 60 * 1000)
    await h.newDist('dist-fresh-comp-1').backfill(['spill', 'retry'], 'force')
    await h.newCurrent('cur-fresh-comp-2').backfill(['spill', 'retry'], 'auto')
    expect(h.count('C') >= 1).toBe(true)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 2: A size-0 emptied sentinel (`outcome-done-<mark>d-C`, size: 0, fates: '') beside empty C
  // must NOT be treated by 0.1.4 parentFate or stagedGuardState as proof C's rows were sent.
  {
    const idA = 'a'.repeat(32)
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-sent-p.jsonl'
    const cName = 'retry-20200101T000000002Z-sent-c.jsonl'
    const bkName = 'retry-20200101T000000003Z-sent-bk.jsonl'
    const pText = packFiles([dlLine('spill', idA, 'A')])[0]!
    const cText = packFiles([dlLine('retry', null, 'C')], pName)[0]!
    const bkText = packFiles([dlLine('retry', `dl:${cName}#0`, 'C')], cName)[0]!
    const pSize = utf8Length(pText)
    const cSize = utf8Length(cText)
    const bkSize = utf8Length(bkText)
    h.files.set(`${PART_DIR}/${pName}`, '')
    h.files.set(`${PART_DIR}/${cName}`, '')
    h.files.set(`${PART_DIR}/${bkName}`, bkText)
    h.files.set(
      `${PART_DIR}/outcome-done-p1d-${pName}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-c1d-${cName}`,
      sealFile(`${JSON.stringify({ fates: '', reasons: [], refusals: [], size: 0, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-p1g-${bkName}`,
      sealFile(
        `${JSON.stringify({
          size: bkSize,
          sending: true,
          by: 'p1g',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: cName,
          backup: true,
          backupForSize: cSize,
          backupForFnv1a: fnv1a(cText),
          backupFnv1a: fnv1a(bkText),
          attempt: 'a-sent',
        })}\n`,
      ),
    )

    await h.newCurrent('cur-sent-1').backfill(['spill', 'retry'], 'auto')
    expect(h.count('C')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 2b: Size-0 emptied sentinel on empty parent C must NOT cause parentFate (with no
  // backup guard bypass) to drop a live child carrying `parent: C`.
  {
    const h = makeInteropHarness()
    const cName = 'retry-20200101T000000002Z-sent2b-c.jsonl'
    const childName = 'retry-20200101T000000003Z-sent2b-ch.jsonl'
    h.files.set(`${PART_DIR}/${cName}`, '')
    h.files.set(`${PART_DIR}/${childName}`, packFiles([dlLine('retry', null, 'C_SENT2B')], cName)[0]!)
    h.files.set(
      `${PART_DIR}/outcome-done-c1d-${cName}`,
      sealFile(`${JSON.stringify({ fates: '', reasons: [], refusals: [], size: 0, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    await h.newCurrent('cur-sent-2b').backfill(['retry'], 'auto')
    expect(h.count('C_SENT2B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 2c: Size-0 emptied sentinel beside an empty adopted replacement must NOT satisfy
  // `unretiredV2ReplacementsAccounted` and drop the last backup of C.
  {
    const idA = 'a'.repeat(32)
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-sent2c-p.jsonl'
    const cName = 'retry-20200101T000000002Z-sent2c-c.jsonl'
    const rName = 'retry-20200101T000000003Z-sent2c-r.jsonl'
    const bkName = 'retry-20200101T000000004Z-sent2c-bk.jsonl'
    const pText = packFiles([dlLine('spill', idA, 'A')])[0]!
    const cText = packFiles([dlLine('retry', null, 'C_SENT2C')], pName)[0]!
    const bkText = packFiles([dlLine('retry', `dl:${cName}#0`, 'C_SENT2C')], cName)[0]!
    const pSize = utf8Length(pText)
    const cSize = utf8Length(cText)
    const bkSize = utf8Length(bkText)
    h.files.set(`${PART_DIR}/${pName}`, '')
    h.files.set(`${PART_DIR}/${cName}`, '')
    h.files.set(`${PART_DIR}/${rName}`, '')
    h.files.set(`${PART_DIR}/${bkName}`, bkText)
    // Unretired v2 record listing adopted replacement rName (no deliverableRefs, simulating
    // a pre-deliverableRefs checkpoint); rName has ONLY a size-0 emptied sentinel.
    h.files.set(
      `${PART_DIR}/outcome-done-p1d-${pName}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:v2:${TABLE}/${pName}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: true,
      seq: 5,
      files: [rName],
      written: [true],
      adopted: [rName],
      reconciled: [{ name: cName, size: cSize, fnv1a: fnv1a(cText) }],
      attempt: 'a-sent2c',
    })
    h.files.set(
      `${PART_DIR}/outcome-done-r1d-${rName}`,
      sealFile(`${JSON.stringify({ fates: '', reasons: [], refusals: [], size: 0, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-p1g-${bkName}`,
      sealFile(
        `${JSON.stringify({
          size: bkSize,
          sending: true,
          by: 'p1g',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: cName,
          backup: true,
          backupForSize: cSize,
          backupForFnv1a: fnv1a(cText),
          backupFnv1a: fnv1a(bkText),
          attempt: 'a-sent2c',
        })}\n`,
      ),
    )
    await h.newCurrent('cur-sent-2c').backfill(['spill', 'retry'], 'auto')
    expect(h.count('C_SENT2C')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: pre-flag main v1 multi-part stamped checkpoint resumes without row loss, and mismatched written part holds safely', async () => {
  // 3,900 ID-less rows (~3.2 MiB source < 4 MiB HOST_FILE_BYTES) pack into 2 parts
  // under BOTH 0.1.3 unstamped and pre-flag main stamped layouts, with DIFFERENT
  // split boundaries (~400-row gap if resumed under the wrong layout).
  const pad = 'x'.repeat(400)
  const pName = 'spill-20200101T000000001Z-preflag-main.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const bigRows = Array.from({ length: 3900 }, (_, i) =>
    dlLine('spill', null, `R${String(i).padStart(4, '0')}-${pad}`),
  )
  const pText = sealFile(`${bigRows.join('\n')}\n`)
  const pSize = utf8Length(pText)
  // Build exact 0.1.3 unstamped and pre-flag main stamped parts (note key follows row).
  const unstampedLines = Array.from({ length: 3900 }, (_, i) =>
    dlLine('spill', null, `R${String(i).padStart(4, '0')}-${pad}`, `${pName}#${i}`),
  )
  const stampedLines = Array.from({ length: 3900 }, (_, i) =>
    dlLine('spill', `dl:${pName}#${i}`, `R${String(i).padStart(4, '0')}-${pad}`, `${pName}#${i}`),
  )
  const unstampedParts = packFiles(unstampedLines, pName)
  const stampedParts = packFiles(stampedLines, pName)
  expect(unstampedParts.length).toBe(2)
  expect(stampedParts.length).toBe(2)
  const unstampedPart0Count = unstampedParts[0]!.trim().split('\n').length - 1
  const stampedPart0Count = stampedParts[0]!.trim().split('\n').length - 1
  expect(stampedPart0Count < unstampedPart0Count).toBe(true)

  // Arm 1: Pre-flag main v1 checkpoint (`sourceFnv1a` set, NO `stampedIds` flag), part 0 live on disk,
  // AND Arm 2: part 0 already emptied on disk -> both deliver all 3,900 distinct rows without loss.
  for (const part0State of ['live', 'emptied'] as const) {
    const h = makeInteropHarness()
    const part0Name = `spill-20200101T000000002Z-preflag-p0-${part0State}.jsonl`
    const part1Name = `spill-20200101T000000003Z-preflag-p1-${part0State}.jsonl`
    h.files.set(pPath, pText)
    h.files.set(`${PART_DIR}/${part0Name}`, part0State === 'live' ? stampedParts[0]! : '')
    // Pre-flag main v1 record: has sourceFnv1a, NO stampedIds field, written: [true, false].
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'W'.repeat(3900),
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pText),
      waits: true,
      seq: 2,
      files: [part0Name, part1Name],
      written: [true, false],
    })
    await h.newCurrent(`cur-preflag-${part0State}-1`, { maxBatchRows: 5000 }).backfill(['spill'], 'auto')
    await h.newCurrent(`cur-preflag-${part0State}-2`, { maxBatchRows: 5000 }).backfill(['spill'], 'auto')
    expect(h.files.get(pPath)).toBe('')
    if (part0State === 'live') {
      expect(new Set(h.sentTags).size).toBe(3900)
    } else {
      // Part 0 was already emptied prior to resume; part 1 must deliver the exact remaining stamped tail!
      expect(new Set(h.sentTags).size).toBe(3900 - stampedPart0Count)
    }
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 3: Already-written part 0 on disk matches NEITHER 0.1.3 unstamped NOR stamped packing ->
  // resumeRewrite fails closed ('unaccounted') and holds P safely instead of guessing and losing rows.
  {
    const h = makeInteropHarness()
    const part0Name = 'spill-20200101T000000002Z-preflag-alien-p0.jsonl'
    const part1Name = 'spill-20200101T000000003Z-preflag-alien-p1.jsonl'
    h.files.set(pPath, pText)
    h.files.set(`${PART_DIR}/${part0Name}`, packFiles([dlLine('spill', 'f'.repeat(32), 'ALIEN')], pName)[0]!)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'W'.repeat(3900),
      reasons: [],
      refusals: [],
      size: pSize,
      waits: true,
      seq: 2,
      files: [part0Name, part1Name],
      written: [true, false],
    })
    const r = await h.newCurrent('cur-preflag-alien').backfill(['spill'], 'auto')
    expect(h.files.get(pPath)).toBe(pText)
    expect(r.held ?? '').toContain(pName)
  }
})

test('interop: single-part stamped outcome stays in v1 so 0.1.3 force after interrupted replay never re-sends landed ID-less row', async () => {
  const h = makeInteropHarness()
  const pName = 'spill-20200101T000000001Z-single-v1-p.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const pText = packFiles([dlLine('spill', null, 'LANDED_IDLESS'), dlLine('spill', null, 'RETRY_IDLESS')])[0]!
  h.files.set(pPath, pText)

  // Row 0 lands; row 1 gets 503 (1 leftover part); crash before writing leftover file.
  let calls = 0
  h.setFetch(async () => {
    calls += 1
    if (calls === 2) return { status: 503, text: 'upstream unavailable' }
    return null
  })
  h.setWrite(async p => {
    if (p.includes('/spill-') && !p.includes('/outcome') && p !== pPath) {
      throw new Error('interrupted before leftover write')
    }
  })
  await h.newCurrent('cur-single-v1-1', { maxBatchRows: 1 }).backfill(['spill'], 'auto')
  expect(h.count('LANDED_IDLESS')).toBe(1)
  expect(h.count('RETRY_IDLESS')).toBe(0)
  // Single-part outcome must be recorded in v1 (not hidden in v2).
  expect(h.store.get(`replayed:${TABLE}/${pName}`)).toBeDefined()
  expect(h.store.get(`replayed:v2:${TABLE}/${pName}`)).toBeUndefined()

  // 0.1.3 force resumes the v1 checkpoint, writes ONLY RETRY_IDLESS, and never duplicates LANDED_IDLESS!
  h.setFetch(null)
  h.setWrite(null)
  h.advance(15 * 60 * 1000)
  await h.newDist('dist-single-v1-1').backfill(['spill', 'retry'], 'force')
  await h.newDist('dist-single-v1-2').backfill(['spill', 'retry'], 'force')
  expect(h.count('LANDED_IDLESS')).toBe(1)
  expect(h.count('RETRY_IDLESS')).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: a legacy auto scan cannot retire the new parent while its old child is leased', async () => {
  const h = makeInteropHarness()
  const p = 'spill-20200101T000000001Z-protected-p.jsonl'
  const c = 'spill-20200101T000000002Z-protected-c.jsonl'
  const oldRow = 'a'.repeat(32)
  const landed = dlLine('spill', 'f'.repeat(32), 'already landed')
  const old = packFiles([landed, dlLine('spill', oldRow, 'old')])[0]!
  const fresh = packFiles([landed, dlLine('spill', 'b'.repeat(32), 'new')])[0]!
  expect(utf8Length(old)).toBe(utf8Length(fresh))
  h.files.set(`${PART_DIR}/${p}`, fresh)
  h.files.set(`${PART_DIR}/${c}`, packFiles([dlLine('spill', oldRow, 'old')], p)[0]!)
  h.store.set(`replayed:${TABLE}/${p}`, {
    fates: 'LW',
    reasons: [],
    refusals: [],
    size: utf8Length(old),
    sourceFnv1a: fnv1a(old),
    waits: true,
    seq: 2,
    files: [c],
    written: [true],
  })
  h.store.set(`lease:${TABLE}/${c}`, { by: 'child-owner', until: h.io.now() + 300_000 })
  const kinds = ['spill', 'retry'] as const
  await h.newCurrent('upgraded').backfill([...kinds], 'auto')
  await h.newDist('legacy').backfill([...kinds], 'auto')
  h.advance(15 * 60 * 1000)
  await h.newCurrent('after-expiry').backfill([...kinds], 'auto')
  await h.newCurrent('final').backfill([...kinds], 'force')
  expect(h.liveDataFiles()).toEqual([])
  expect(h.count('new')).toBe(1)
  expect(h.count('old')).toBe(1)
})

test('interop: repopulating a dropped replacement must preserve the backup of the preceding generation', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  for (const deliverRepopFirst of [true, false] as const) {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-linked-loss-parent.jsonl'
    const cName = 'spill-20200101T000000002Z-linked-loss-child.jsonl'
    const pText = packFiles([dlLine('spill', idA, 'A'), dlLine('spill', idB, 'B')])[0]!
    const cText = packFiles([dlLine('retry', idB, 'B'), dlLine('retry', null, 'C')], pName)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${cName}`, cText)
    const pSize = utf8Length(pText)
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before the retired mark')
    })
    await h.newCurrent('cur-linked-loss-1').backfill(['spill', 'retry'], 'force')
    expect(h.count('C')).toBe(0)
    const journal = h.store.get(`replayed:v2:${TABLE}/${pName}`) as { adopted: string[] }
    const replacement = `${PART_DIR}/${journal.adopted[0]}`
    h.setWrite(null)
    h.advance(15 * 60 * 1000)
    await h.newDist('dist-linked-loss-1').backfill(['spill', 'retry'], 'force')
    expect(h.files.get(replacement)).toBe('')
    // Repopulate the dropped replacement basename with a different file (both standalone and live/retired orders).
    h.files.set(replacement, packFiles([dlLine('retry', 'e'.repeat(32), 'new generation')])[0]!)
    if (!deliverRepopFirst) {
      // Run spill-only first so backup sees the live repopulated file at the same basename before it retires.
      await h.newCurrent('cur-linked-loss-spill').backfill(['spill'], 'auto')
    }
    await h.newCurrent('cur-linked-loss-2').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-linked-loss-3').backfill(['spill', 'retry'], 'auto')
    expect(h.count('new generation')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
    expect(h.count('C')).toBe(1)
  }
})

test('interop: second resume of unstamped 0.1.3 multi-part checkpoint keeps stampedIds=false and never duplicates rows', async () => {
  const pad = 'x'.repeat(400)
  const pName = 'spill-20200101T000000001Z-double-resume-013.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const rawRows = Array.from({ length: 3900 }, (_, i) => dlLine('spill', null, `D${String(i).padStart(4, '0')}-${pad}`))
  const pText = sealFile(`${rawRows.join('\n')}\n`)
  const pSize = utf8Length(pText)
  const unstampedLines = Array.from({ length: 3900 }, (_, i) => dlLine('spill', null, `D${String(i).padStart(4, '0')}-${pad}`, `${pName}#${i}`))
  const unstampedParts = packFiles(unstampedLines, pName)
  expect(unstampedParts.length).toBe(2)

  const h = makeInteropHarness()
  const part0Name = 'spill-20200101T000000002Z-double-resume-p0.jsonl'
  const part1Name = 'spill-20200101T000000003Z-double-resume-p1.jsonl'
  h.files.set(pPath, pText)
  h.files.set(`${PART_DIR}/${part0Name}`, unstampedParts[0]!)
  // Legacy 0.1.3 v1 checkpoint: NO sourceFnv1a, NO stampedIds, written: [true, false].
  h.store.set(`replayed:${TABLE}/${pName}`, {
    fates: 'W'.repeat(3900),
    reasons: [],
    refusals: [],
    size: pSize,
    waits: true,
    seq: 2,
    files: [part0Name, part1Name],
    written: [true, false],
  })

  // Resume #1: fails when writing part 1, AFTER recording sourceFnv1a + stampedIds: false!
  h.setWrite(async p => {
    if (p.endsWith(`/${part1Name}`)) throw new Error('EIO on part 1')
  })
  await h.newCurrent('cur-dr-1', { maxBatchRows: 5000 }).backfill(['spill'], 'auto')
  const savedAfterR1 = h.store.get(`replayed:${TABLE}/${pName}`) as { sourceFnv1a?: string; stampedIds?: boolean } | undefined
  expect(savedAfterR1?.sourceFnv1a).toBe(fnv1a(pText))
  expect(savedAfterR1?.stampedIds).toBe(false)
  // Part 0 was delivered and emptied during Resume #1 (leaving only P and written: [true, false]).
  expect(h.files.get(`${PART_DIR}/${part0Name}`)).toBe('')

  // Resume #2: must honor stampedIds: false and write unstamped part 1 with ZERO duplicates!
  h.setWrite(null)
  await h.newCurrent('cur-dr-2', { maxBatchRows: 5000 }).backfill(['spill'], 'auto')
  await h.newCurrent('cur-dr-3', { maxBatchRows: 5000 }).backfill(['spill'], 'auto')
  expect(h.sentTags.length).toBe(3900)
  expect(new Set(h.sentTags).size).toBe(3900)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: earlier-digest v1 record with unwritten live child (written: [false]) never deadlocks auto or force', async () => {
  const idA = 'a'.repeat(32)
  const idC = 'c'.repeat(32)
  for (const trigger of ['auto', 'force'] as const) {
    const h = makeInteropHarness()
    const pName = `spill-20200101T000000001Z-unwritten-${trigger}-p.jsonl`
    const cName = `retry-20200101T000000002Z-unwritten-${trigger}-c.jsonl`
    const pGen1 = packFiles([dlLine('spill', idA, 'G1A'), dlLine('spill', null, 'G1B')])[0]!
    const pGen2 = packFiles([dlLine('spill', idA, 'G2A'), dlLine('spill', null, 'G2B')])[0]!
    expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
    h.files.set(`${PART_DIR}/${pName}`, pGen2)
    h.files.set(`${PART_DIR}/${cName}`, packFiles([dlLine('retry', idC, 'OLD_CHILD')], pName)[0]!)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: utf8Length(pGen1),
      sourceFnv1a: fnv1a(pGen1),
      waits: true,
      seq: 2,
      files: [cName],
      written: [false],
    })
    await h.newCurrent(`cur-unw-${trigger}-1`).backfill(['spill', 'retry'], trigger)
    await h.newCurrent(`cur-unw-${trigger}-2`).backfill(['spill', 'retry'], trigger)
    expect(h.count('G2A')).toBe(1)
    expect(h.count('G2B')).toBe(1)
    expect(h.count('OLD_CHILD')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: live holderless same-session lease is treated as occupied during staging, and temporary staging lease blocks concurrent delivery', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  // Arm 1: Live holderless lease with OUR session id (`by: 'same-sid'`, no `holder`) must be treated as occupied.
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-same-sid-p.jsonl'
    const cName = 'spill-20200101T000000002Z-same-sid-c.jsonl'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const cText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C')], pName)[0]!
    const pSize = utf8Length(pText)
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${cName}`, cText)
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })
    const childLeaseKey = `lease:${TABLE}/${cName}`
    const originalLease = { by: 'same-sid', until: h.io.now() + 300_000 }
    h.store.set(childLeaseKey, originalLease)

    const r = await h.newCurrent('same-sid').backfill(['retry'], 'force')
    expect(r.error).toBeNull()
    expect(r.held ?? '').toContain(cName)
    expect(h.count('A')).toBe(0)
    // Original holderless lease must remain untouched (neither overwritten nor deleted).
    expect(h.store.get(childLeaseKey)).toEqual(originalLease)
  }

  // Arm 2: Temporary child lease held by stageChildBackups blocks a concurrent session from
  // dispatching C mid-staging and is released cleanly in `finally`.
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-temp-lease-p.jsonl'
    const cName = 'spill-20200101T000000002Z-temp-lease-c.jsonl'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const cText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C')], pName)[0]!
    const pSize = utf8Length(pText)
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${cName}`, cText)
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })
    const childLeaseKey = `lease:${TABLE}/${cName}`
    let sawHolderLease = false
    let ranConcurrent = false
    h.setWrite(async p => {
      if (!ranConcurrent && p.includes('/spill-') && !p.includes('/outcome') && !p.endsWith(`/${cName}`)) {
        ranConcurrent = true
        const curLease = h.store.get(childLeaseKey) as { by?: string; holder?: string; until?: number } | undefined
        sawHolderLease = Boolean(curLease?.by === 'cur-temp-1' && typeof curLease.holder === 'string' && curLease.holder.length > 0)
        // Both a foreign session AND a concurrent writer sharing the same session id must
        // respect the temporary staging `holder` lease and skip C without clobbering it.
        await h.newCurrent('concurrent-other').backfill(['spill'], 'auto')
        await h.newCurrent('cur-temp-1').backfill(['spill'], 'auto')
        expect(h.count('C')).toBe(0)
        expect(h.store.get(childLeaseKey)).toEqual(curLease)
      }
    })
    await h.newCurrent('cur-temp-1').backfill(['retry'], 'force')
    expect(ranConcurrent).toBe(true)
    expect(sawHolderLease).toBe(true)
    expect(h.store.get(childLeaseKey)).toBeUndefined()
  }
})

test('interop: split by kind with identical packing stays in v1 so 0.1.3 force never duplicates landed ID-less row', async () => {
  const h = makeInteropHarness()
  const pName = 'spill-20200101T000000001Z-split-kind-v1-p.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const pText = packFiles([
    dlLine('spill', null, 'LANDED_IDLESS'),
    dlLine('spill', null, 'REFUSED_IDLESS'),
    dlLine('spill', null, 'RETRY_IDLESS'),
  ])[0]!
  h.files.set(pPath, pText)

  // Row 0 lands; row 1 refused (rejected); row 2 gets 503 (retry) -> 2 parts with identical membership in both layouts.
  h.setFetch(async tags => {
    if (tags.includes('REFUSED_IDLESS')) {
      return { status: 200, text: JSON.stringify({ insertErrors: [{ index: 0, errors: [{ reason: 'invalid', message: 'bad' }] }] }) }
    }
    if (tags.includes('RETRY_IDLESS')) return { status: 503, text: 'upstream unavailable' }
    return null
  })
  h.setWrite(async p => {
    if ((p.includes('/spill-') || p.includes('/rejected-')) && !p.includes('/outcome') && p !== pPath) {
      throw new Error('interrupted before leftover write')
    }
  })
  await h.newCurrent('cur-kind-v1-1', { maxBatchRows: 1 }).backfill(['spill'], 'auto')
  expect(h.count('LANDED_IDLESS')).toBe(1)
  expect(h.store.get(`replayed:${TABLE}/${pName}`)).toBeDefined()
  expect(h.store.get(`replayed:v2:${TABLE}/${pName}`)).toBeUndefined()

  // 0.1.3 force resumes v1, writes only REFUSED_IDLESS and RETRY_IDLESS, and never duplicates LANDED_IDLESS.
  h.setFetch(null)
  h.setWrite(null)
  h.advance(15 * 60 * 1000)
  await h.newDist('dist-kind-v1-1').backfill(['spill', 'retry', 'rejected'], 'force')
  await h.newDist('dist-kind-v1-2').backfill(['spill', 'retry', 'rejected'], 'force')
  expect(h.count('LANDED_IDLESS')).toBe(1)
  expect(h.count('REFUSED_IDLESS')).toBe(1)
  expect(h.count('RETRY_IDLESS')).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: post-staging retirement mark on one child selectively repacks only that backup standalone without rolling back sibling linked backups', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'retry-20200101T000000001Z-repack-p.jsonl'
  const c1Name = 'spill-20200101T000000002Z-repack-c1.jsonl'
  const c2Name = 'spill-20200101T000000003Z-repack-c2.jsonl'
  const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
  const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_ROW')], pName)[0]!
  const c2Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C2_ROW')], pName)[0]!
  const pSize = utf8Length(pText)
  const c1Size = utf8Length(c1Text)
  const v1Key = `replayed:${TABLE}/${pName}`
  const v2Key = `replayed:v2:${TABLE}/${pName}`
  h.files.set(`${PART_DIR}/${pName}`, pText)
  h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
  h.files.set(`${PART_DIR}/${c2Name}`, c2Text)
  h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
  h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name, c2Name], written: [true, true] })

  let injectedLateMark = false
  h.setWrite(async (p, text) => {
    if (p.includes('/outcome2-')) throw new Error('crash before record file')
    // Right when C1's linked backup data file is written, inject a late retirement mark on C1.
    if (!injectedLateMark && p.includes('/spill-') && !p.includes('/outcome') && text.includes('C1_ROW') && text.includes(`"parent":"${c1Name}"`)) {
      injectedLateMark = true
      h.files.set(
        `${PART_DIR}/outcome-done-late1-${c1Name}`,
        sealFile(
          `${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`,
        ),
      )
    }
  })
  h.setStoreSet(async k => {
    if (k === v1Key || k === v2Key) throw new Error('crash before record')
  })
  h.setStoreDelete(async k => {
    if (k === v1Key) throw new Error('v1 stuck')
  })
  await h.newCurrent('cur-repack-1').backfill(['spill', 'retry'], 'force')
  expect(injectedLateMark).toBe(true)
  // C1's backup must have been repacked standalone (no parent header), while C2's linked backup stays intact!
  const liveBackups = [...h.files.entries()].filter(
    ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && !k.endsWith(`/${c2Name}`) && v !== '',
  )
  const c1LiveBk = liveBackups.filter(([, v]) => v.includes('C1_ROW'))
  const c2LiveBk = liveBackups.filter(([, v]) => v.includes('C2_ROW'))
  expect(c1LiveBk.length).toBe(1)
  expect(c1LiveBk[0]![1].includes(`"parent":"${c1Name}"`)).toBe(false)
  expect(c2LiveBk.length).toBe(1)
  expect(c2LiveBk[0]![1].includes(`"parent":"${c2Name}"`)).toBe(true)

  h.setWrite(null)
  h.setStoreSet(null)
  h.setStoreDelete(null)
  h.advance(15 * 60 * 1000)
  await h.newDist('dist-repack-1').backfill(['spill', 'retry'], 'force')
  await h.newCurrent('cur-repack-2').backfill(['spill', 'retry'], 'auto')
  await h.newCurrent('cur-repack-3').backfill(['spill', 'retry'], 'auto')
  expect(h.count('C1_ROW') >= 1).toBe(true)
  expect(h.count('C2_ROW') >= 1).toBe(true)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: clearOppositeSlot sets ok=false for store live-child, retired v1 file, and unretired v1 file so leftovers emit standalone', async () => {
  const idA = 'a'.repeat(32)
  const idC1 = 'c'.repeat(32)
  const idNew = 'b'.repeat(32)
  for (const mode of ['store-live-child', 'file-retired-v1', 'file-live-child'] as const) {
    const h = makeInteropHarness()
    const pName = `spill-20200101T000000001Z-clearopp-${mode}-p.jsonl`
    const c1Name = `retry-20200101T000000002Z-clearopp-${mode}-c1.jsonl`
    const lName = `spill-20200101T000000003Z-clearopp-${mode}-l.jsonl`
    const pPath = `${PART_DIR}/${pName}`
    const c1Path = `${PART_DIR}/${c1Name}`
    const lPath = `${PART_DIR}/${lName}`
    const pGen1 = packFiles([dlLine('spill', idA, 'OLD_ROW')])[0]!
    const pGen2 = packFiles([dlLine('spill', idNew, 'NEW_ROW')])[0]!
    expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
    const pSize = utf8Length(pGen2)
    h.files.set(pPath, pGen2)

    const v1Record =
      mode === 'file-retired-v1'
        ? {
            fates: 'L',
            reasons: [],
            refusals: [],
            size: pSize,
            sourceFnv1a: fnv1a(pGen1),
            waits: false,
            seq: 2,
            files: [],
            written: [],
            retired: true,
            retiredAt: h.io.now(),
          }
        : {
            fates: 'W',
            reasons: [],
            refusals: [],
            size: pSize,
            waits: true,
            seq: 2,
            files: [c1Name],
            written: [true],
          }

    if (mode === 'store-live-child') {
      h.files.set(c1Path, packFiles([dlLine('retry', idC1, 'C1')], pName)[0]!)
      h.store.set(`replayed:${TABLE}/${pName}`, v1Record)
      h.store.set(`lease:${TABLE}/${c1Name}`, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })
    } else if (mode === 'file-retired-v1') {
      h.files.set(`${PART_DIR}/outcome-${pName}`, sealFile(`${JSON.stringify(v1Record)}\n`))
    } else {
      h.files.set(c1Path, packFiles([dlLine('retry', idC1, 'C1')], pName)[0]!)
      h.files.set(`${PART_DIR}/outcome-${pName}`, sealFile(`${JSON.stringify(v1Record)}\n`))
      h.store.set(`lease:${TABLE}/${c1Name}`, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })
    }

    h.store.set(`replayed:v2:${TABLE}/${pName}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pGen2),
      waits: true,
      seq: 5,
      files: [lName],
      written: [false],
      ...(mode !== 'file-retired-v1' ? { supersedesV1: { size: pSize, seq: 2, fates: 'W', files: [c1Name] } } : {}),
    })

    // Fail markDone so P_gen2 remains live alongside stale v1 and leftover lName.
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) {
        throw new Error('EIO: markDone failed')
      }
    })
    await h.newCurrent(`cur-opp-${mode}-1`).backfill(['spill', 'retry'], 'auto')
    const lText = h.files.get(lPath) ?? ''
    expect(lText.length > 0).toBe(true)
    // Must be written standalone (`parent: null`) because clearOppositeSlot returned ok=false.
    expect(lText.includes(`"parent":"${pName}"`)).toBe(false)

    h.setWrite(null)
    h.advance(15 * 60 * 1000)
    await h.newDist(`dist-opp-${mode}-1`).backfill(['spill', 'retry'], 'force')
    await h.newCurrent(`cur-opp-${mode}-2`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('NEW_ROW') >= 1).toBe(true)
    if (mode !== 'file-retired-v1') expect(h.count('C1') >= 1).toBe(true)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: stale v1 checkpoint with leased written child plus unwritten part holds parent so 0.1.3 never resends new row without insertId', async () => {
  const h = makeInteropHarness()
  const pName = 'spill-20200101T000000001Z-v1-partunw-p.jsonl'
  const c1Name = 'rejected-20200101T000000002Z-v1-partunw-c1.jsonl'
  const c2Name = 'spill-20200101T000000003Z-v1-partunw-c2.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('spill', null, 'OLD_B')])[0]!
  const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('spill', null, 'NEW_B')])[0]!
  expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
  h.files.set(pPath, pGen2)
  h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
  const v1Key = `replayed:${TABLE}/${pName}`
  const v2Key = `replayed:v2:${TABLE}/${pName}`
  h.store.set(v1Key, {
    fates: 'RW',
    reasons: ['bad row'],
    refusals: [0],
    size: utf8Length(pGen1),
    sourceFnv1a: fnv1a(pGen1),
    waits: true,
    seq: 2,
    files: [c1Name, c2Name],
    written: [true, false],
  })
  h.store.set(`lease:${TABLE}/${c1Name}`, { by: 'child-owner', until: h.io.now() + 5 * 60 * 1000 })

  // Fail both v2 persistence paths after dispatch (would expose P_gen2 if 0.1.4 dispatched).
  h.setStoreSet(async k => {
    if (k === v2Key) throw new Error('v2 store unavailable')
  })
  h.setWrite(async p => {
    if (p.includes('/outcome2-')) throw new Error('v2 companion file unavailable')
  })

  const r1 = await h.newCurrent('cur-partunw-1').backfill(['spill', 'retry', 'rejected'], 'auto')
  expect(r1.error).toBeNull()
  expect(r1.held ?? '').toContain(c1Name)
  expect(h.count('NEW_A')).toBe(0)
  expect(h.count('NEW_B')).toBe(0)
  const skippedStashes1 = [...h.files.entries()].filter(
    ([k, v]) => k.startsWith(`${PART_DIR}/v1skip-`) && k.endsWith(`-${pName}`) && v.includes('NEW_A') && !v.includes('NEW_B'),
  )
  expect(skippedStashes1.length).toBe(1)
  // Stashed outside 0.1.3's replay filename namespace (zero spill-* backup files).
  expect(
    [...h.files.entries()].filter(([k, v]) => k.startsWith(`${PART_DIR}/spill-`) && k !== pPath && v !== '').length,
  ).toBe(0)

  // A repeated 0.1.4 hold pass is idempotent and does not stage duplicate stashes.
  const r1b = await h.newCurrent('cur-partunw-1b').backfill(['spill', 'retry', 'rejected'], 'auto')
  expect(r1b.error).toBeNull()
  expect(r1b.held ?? '').toContain(c1Name)
  const skippedStashes2 = [...h.files.entries()].filter(
    ([k, v]) => k.startsWith(`${PART_DIR}/v1skip-`) && k.endsWith(`-${pName}`) && v.includes('NEW_A') && !v.includes('NEW_B'),
  )
  expect(skippedStashes2.length).toBe(1)

  // Two legacy 0.1.3 auto passes rebuild c2 from P_gen2 once and deliver NEW_B once (never twice),
  // ignoring the v1skip-* stash completely.
  h.setStoreSet(null)
  h.setWrite(null)
  await h.newDist('dist-partunw-1').backfill(['spill', 'retry'], 'auto')
  await h.newDist('dist-partunw-2').backfill(['spill', 'retry'], 'auto')
  expect(h.count('NEW_B')).toBe(1)
  expect(h.count('NEW_A')).toBe(0)

  // After lease expiry, command backfill drains BOTH the old rejected child AND NEW_A cleanly.
  h.advance(15 * 60 * 1000)
  await h.newCurrent('cur-partunw-2').backfill(['spill', 'retry', 'rejected'], 'command')
  expect(h.count('OLD_A')).toBe(1)
  expect(h.count('NEW_A')).toBe(1)
  expect(h.count('NEW_B')).toBe(1)
  expect(h.files.get(skippedStashes1[0]![0])).toBe('')
  expect(h.liveDataFiles()).toEqual([])

  // Arm 2: When c1 clears without a legacy 0.1.3 auto pass preempting the held parent,
  // 0.1.4 delivers BOTH NEW_A and NEW_B exactly once and drops the v1skip-* stash unsent.
  const h2 = makeInteropHarness()
  h2.files.set(pPath, pGen2)
  h2.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
  h2.store.set(v1Key, {
    fates: 'RW',
    reasons: ['bad row'],
    refusals: [0],
    size: utf8Length(pGen1),
    sourceFnv1a: fnv1a(pGen1),
    waits: true,
    seq: 2,
    files: [c1Name, c2Name],
    written: [true, false],
  })
  h2.store.set(`lease:${TABLE}/${c1Name}`, { by: 'child-owner', until: h2.io.now() + 5 * 60 * 1000 })
  const rHold = await h2.newCurrent('cur-partunw2-1').backfill(['spill', 'retry', 'rejected'], 'auto')
  expect(rHold.held ?? '').toContain(c1Name)
  expect(h2.count('NEW_A')).toBe(0)
  expect(h2.count('NEW_B')).toBe(0)
  const h2SkippedStashes = [...h2.files.entries()].filter(
    ([k, v]) => k.startsWith(`${PART_DIR}/v1skip-`) && k.endsWith(`-${pName}`) && v.includes('NEW_A') && !v.includes('NEW_B'),
  )
  expect(h2SkippedStashes.length).toBe(1)
  h2.advance(15 * 60 * 1000)
  await h2.newCurrent('cur-partunw2-2').backfill(['spill', 'retry', 'rejected'], 'command')
  await h2.newCurrent('cur-partunw2-3').backfill(['spill', 'retry', 'rejected'], 'auto')
  expect(h2.count('OLD_A')).toBe(1)
  expect(h2.count('NEW_A')).toBe(1)
  expect(h2.count('NEW_B')).toBe(1)
  expect(h2.files.get(h2SkippedStashes[0]![0])).toBe('')
  expect(h2.liveDataFiles()).toEqual([])
})

test('interop: alternating 0.1.4 and 0.1.3 writers on identical-boundary v1 multi-part checkpoint resume without stranding retry row behind rejected files', async () => {
  const h = makeInteropHarness()
  const pName = 'spill-20200101T000000001Z-alt-writers-p.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  // Two ~1.575 MiB rejected rows (> BODY_BYTES combined -> 2 rejected parts) plus 1 small retry row
  // (< 4 MiB HOST_FILE_BYTES total): stamped and unstamped boundaries agree (3 identical parts -> v1).
  const bigPad = 'x'.repeat(1_575_000)
  const pText = sealFile(
    `${[
      dlLine('spill', null, `REJ0-${bigPad}`),
      dlLine('spill', null, `REJ1-${bigPad}`),
      dlLine('spill', null, 'RETRY_SURVIVOR'),
    ].join('\n')}\n`,
  )
  h.files.set(pPath, pText)

  // Pass 1 (0.1.4 auto): rows 0 & 1 refused, row 2 gets 503; fail right before writing part 1 (2nd rejected file).
  h.setFetch(async tags => {
    if (tags.some(t => t.startsWith('REJ0-') || t.startsWith('REJ1-'))) {
      return { status: 200, text: JSON.stringify({ insertErrors: [{ index: 0, errors: [{ reason: 'invalid', message: 'bad' }] }] }) }
    }
    if (tags.includes('RETRY_SURVIVOR')) return { status: 503, text: 'upstream unavailable' }
    return null
  })
  let rejectedWrites = 0
  h.setWrite(async p => {
    if (p.includes('/rejected-') && !p.includes('/outcome')) {
      rejectedWrites += 1
      if (rejectedWrites === 2) throw new Error('interrupted before rejected part 1')
    }
  })
  await h.newCurrent('cur-alt-1', { maxBatchRows: 1 }).backfill(['spill', 'retry'], 'auto')
  const v1AfterCur = h.store.get(`replayed:${TABLE}/${pName}`) as { files?: string[]; written?: boolean[]; stampedIds?: boolean } | undefined
  expect(v1AfterCur?.files?.length).toBe(3)
  expect(v1AfterCur?.written).toEqual([true, false, false])
  expect(v1AfterCur?.stampedIds).toBe(true)

  // Pass 2 (0.1.3 auto): writes rejected part 1 unstamped, fails before retry part 2, strips stampedIds.
  const retryPartName = v1AfterCur!.files![2]!
  h.setWrite(async p => {
    if (p.endsWith(`/${retryPartName}`)) throw new Error('interrupted before retry part 2')
  })
  await h.newDist('dist-alt-1').backfill(['spill', 'retry'], 'auto')
  const v1AfterDist = h.store.get(`replayed:${TABLE}/${pName}`) as { written?: boolean[]; stampedIds?: boolean } | undefined
  expect(v1AfterDist?.written).toEqual([true, true, false])
  expect(v1AfterDist?.stampedIds).toBeUndefined()

  // Passes 3–5 (0.1.4 auto, skipping rejected): must resume despite mixed stamped/unstamped rejected parts.
  h.setFetch(null)
  h.setWrite(null)
  await h.newCurrent('cur-alt-2').backfill(['spill', 'retry'], 'auto')
  await h.newCurrent('cur-alt-3').backfill(['spill', 'retry'], 'auto')
  await h.newCurrent('cur-alt-4').backfill(['spill', 'retry'], 'auto')
  expect(h.files.get(pPath)).toBe('')
  expect(h.count('RETRY_SURVIVOR')).toBe(1)
})

test('interop: reusing a live replacement basename after 0.1.4 delivery still honors the retirement mark and never replays the backup', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  for (const sameSize of [false, true] as const) {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-repop-live-${sameSize ? 'eq' : 'diff'}-p.jsonl`
    const cName = `spill-20200101T000000002Z-repop-live-${sameSize ? 'eq' : 'diff'}-c.jsonl`
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const cText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C_ORIG')], pName)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${cName}`, cText)
    const pSize = utf8Length(pText)
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before retired mark')
    })
    await h.newCurrent(`cur-repop-live-${sameSize ? 'eq' : 'diff'}-1`).backfill(['spill', 'retry'], 'force')
    expect(h.count('C_ORIG')).toBe(0)
    const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as { adopted: string[]; backupFiles: { name: string }[] }
    const repName = v2.adopted[0]!
    const bkName = v2.backupFiles[0]!.name
    const repPath = `${PART_DIR}/${repName}`
    const origRepText = h.files.get(repPath)!

    // Hold backup with a lease, let 0.1.3 retire P (retry only), then let 0.1.4 deliver R_rep (spill).
    h.setWrite(null)
    h.store.set(`lease:${TABLE}/${bkName}`, { by: 'hold-bk', until: h.io.now() + 10 * 60 * 1000 })
    await h.newDist(`dist-repop-live-${sameSize ? 'eq' : 'diff'}-1`).backfill(['retry'], 'force')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    await h.newCurrent(`cur-repop-live-${sameSize ? 'eq' : 'diff'}-2`).backfill(['spill'], 'auto')
    expect(h.count('C_ORIG')).toBe(1)
    expect(h.files.get(repPath)).toBe('')

    // Repopulate the delivered replacement's basename with a live file, then release backup lease.
    const liveNewTag = sameSize ? 'NEW_EQ' : 'NEW_DIFF_LONGER_PAYLOAD'
    const liveNewId = 'e'.repeat(32)
    let repopText = packFiles([dlLine('spill', liveNewId, liveNewTag)])[0]!
    if (sameSize) {
      const diff = utf8Length(origRepText) - utf8Length(repopText)
      expect(diff >= 0).toBe(true)
      repopText = packFiles([dlLine('spill', liveNewId, `${liveNewTag}${'z'.repeat(diff)}`)])[0]!
      expect(utf8Length(repopText)).toBe(utf8Length(origRepText))
    }
    h.files.set(repPath, repopText)
    h.advance(15 * 60 * 1000)

    await h.newCurrent(`cur-repop-live-${sameSize ? 'eq' : 'diff'}-3`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-repop-live-${sameSize ? 'eq' : 'diff'}-4`).backfill(['spill', 'retry'], 'auto')
    // Backup must be dropped via R_rep's matching retirement mark (C_ORIG sent ONCE, never twice).
    expect(h.count('C_ORIG')).toBe(1)
    expect(h.sentTags.filter(t => t.startsWith(liveNewTag)).length).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: repacking a disk-reused linked backup truncates the reused copy so recovery dispatches the child row once', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'retry-20200101T000000001Z-reused-repack-p.jsonl'
  const c1Name = 'spill-20200101T000000002Z-reused-repack-c1.jsonl'
  const c2Name = 'spill-20200101T000000003Z-reused-repack-c2.jsonl'
  const bReusedName = 'spill-20200101T000000004Z-reused-repack-bk.jsonl'
  const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
  const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_REUSED')], pName)[0]!
  const c2Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C2_SIB')], pName)[0]!
  const pSize = utf8Length(pText)
  const c1Size = utf8Length(c1Text)
  const bReusedText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_REUSED', `${c1Name}#1`)], c1Name)[0]!
  const bReusedSize = utf8Length(bReusedText)
  const v1Key = `replayed:${TABLE}/${pName}`
  const v2Key = `replayed:v2:${TABLE}/${pName}`
  h.files.set(`${PART_DIR}/${pName}`, pText)
  h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
  h.files.set(`${PART_DIR}/${c2Name}`, c2Text)
  // Pre-seed a disk-reusable linked backup for C1 from an earlier crashed attempt.
  h.files.set(`${PART_DIR}/${bReusedName}`, bReusedText)
  h.files.set(
    `${PART_DIR}/outcome-done-old1g-${bReusedName}`,
    sealFile(
      `${JSON.stringify({
        size: bReusedSize,
        sending: true,
        by: 'old1g',
        stagedFor: pName,
        stagedForSize: pSize,
        replaces: c1Name,
        backup: true,
        backupForSize: c1Size,
        backupForFnv1a: fnv1a(c1Text),
        backupFnv1a: fnv1a(bReusedText),
        attempt: 'old-att-1',
      })}\n`,
    ),
  )
  h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
  h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name, c2Name], written: [true, true] })

  let injectedLateMark = false
  let c1Phase2Writes = 0
  h.setWrite(async (p, text) => {
    if (p.includes('/outcome2-')) throw new Error('crash before record file')
    if (!injectedLateMark && p.includes('/spill-') && !p.includes('/outcome') && text.includes('C1_REUSED')) {
      c1Phase2Writes += 1
    }
    // When C2's linked backup is written in Phase 2, publish a late retirement mark on C1.
    if (!injectedLateMark && p.includes('/spill-') && !p.includes('/outcome') && text.includes('C2_SIB')) {
      injectedLateMark = true
      h.files.set(
        `${PART_DIR}/outcome-done-late1-${c1Name}`,
        sealFile(
          `${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`,
        ),
      )
    }
  })
  h.setStoreSet(async k => {
    if (k === v1Key || k === v2Key) throw new Error('crash before record')
  })
  h.setStoreDelete(async k => {
    if (k === v1Key) throw new Error('v1 stuck')
  })

  await h.newCurrent('cur-reused-repack-1').backfill(['spill', 'retry'], 'force')
  expect(c1Phase2Writes).toBe(0)
  expect(injectedLateMark).toBe(true)
  // Reused linked backup must be truncated on disk, leaving exactly one standalone backup for C1.
  expect(h.files.get(`${PART_DIR}/${bReusedName}`)).toBe('')
  const liveBackups = [...h.files.entries()].filter(
    ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && !k.endsWith(`/${c2Name}`) && v !== '',
  )
  const c1LiveBk = liveBackups.filter(([, v]) => v.includes('C1_REUSED'))
  const c2LiveBk = liveBackups.filter(([, v]) => v.includes('C2_SIB'))
  expect(c1LiveBk.length).toBe(1)
  expect(c1LiveBk[0]![1].includes(`"parent":"${c1Name}"`)).toBe(false)
  expect(c2LiveBk.length).toBe(1)
  expect(c2LiveBk[0]![1].includes(`"parent":"${c2Name}"`)).toBe(true)

  h.setWrite(null)
  h.setStoreSet(null)
  h.setStoreDelete(null)
  h.advance(15 * 60 * 1000)
  await h.newDist('dist-reused-repack-1').backfill(['spill', 'retry'], 'force')
  await h.newCurrent('cur-reused-repack-2').backfill(['spill', 'retry'], 'auto')
  await h.newCurrent('cur-reused-repack-3').backfill(['spill', 'retry'], 'auto')
  expect(h.count('C1_REUSED')).toBe(1)
  expect(h.count('C2_SIB') >= 1).toBe(true)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: Phase 3a rechecks leases and bytes before Phase 3b snapshot so sibling retirement mark published during C1 read repacks C2', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'retry-20200101T000000001Z-sib-recheck-p.jsonl'
  const c1Name = 'spill-20200101T000000002Z-sib-recheck-c1.jsonl'
  const c2Name = 'spill-20200101T000000003Z-sib-recheck-c2.jsonl'
  const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
  const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_SIBR')], pName)[0]!
  const c2Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C2_SIBR')], pName)[0]!
  const pSize = utf8Length(pText)
  const c2Size = utf8Length(c2Text)
  const v1Key = `replayed:${TABLE}/${pName}`
  const v2Key = `replayed:v2:${TABLE}/${pName}`
  h.files.set(`${PART_DIR}/${pName}`, pText)
  h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
  h.files.set(`${PART_DIR}/${c2Name}`, c2Text)
  h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
  h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name, c2Name], written: [true, true] })

  let c2BackupStaged = false
  let injectedDuringC1Recheck = false
  h.setWrite(async (p, text) => {
    if (p.includes('/outcome2-')) throw new Error('crash before record file')
    if (p.includes('/spill-') && !p.includes('/outcome') && text.includes('C2_SIBR') && text.includes(`"parent":"${c2Name}"`)) {
      c2BackupStaged = true
    }
  })
  h.setRead(async p => {
    // Once Phase 2 has staged C2's linked backup, the next read of C1 is Phase 3a's byte check.
    if (c2BackupStaged && !injectedDuringC1Recheck && p === `${PART_DIR}/${c1Name}`) {
      injectedDuringC1Recheck = true
      h.files.set(
        `${PART_DIR}/outcome-done-late2-${c2Name}`,
        sealFile(
          `${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c2Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`,
        ),
      )
    }
    return undefined
  })
  h.setStoreSet(async k => {
    if (k === v1Key || k === v2Key) throw new Error('crash before record')
  })
  h.setStoreDelete(async k => {
    if (k === v1Key) throw new Error('v1 stuck')
  })

  await h.newCurrent('cur-sibr-1').backfill(['spill', 'retry'], 'force')
  expect(injectedDuringC1Recheck).toBe(true)
  const liveBackups = [...h.files.entries()].filter(
    ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && !k.endsWith(`/${c2Name}`) && v !== '',
  )
  const c1LiveBk = liveBackups.filter(([, v]) => v.includes('C1_SIBR'))
  const c2LiveBk = liveBackups.filter(([, v]) => v.includes('C2_SIBR'))
  expect(c1LiveBk.length).toBe(1)
  expect(c1LiveBk[0]![1].includes(`"parent":"${c1Name}"`)).toBe(true)
  expect(c2LiveBk.length).toBe(1)
  expect(c2LiveBk[0]![1].includes(`"parent":"${c2Name}"`)).toBe(false)

  h.setWrite(null)
  h.setRead(null)
  h.setStoreSet(null)
  h.setStoreDelete(null)
  h.advance(15 * 60 * 1000)
  await h.newDist('dist-sibr-1').backfill(['spill', 'retry'], 'force')
  await h.newCurrent('cur-sibr-2').backfill(['spill', 'retry'], 'auto')
  await h.newCurrent('cur-sibr-3').backfill(['spill', 'retry'], 'auto')
  expect(h.count('C1_SIBR') >= 1).toBe(true)
  expect(h.count('C2_SIBR')).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: legacy 0.1.3 delivery of a same-size reused replacement basename must not discard the preceding generation backup', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'retry-20200101T000000001Z-legacy-repop-parent.jsonl'
  const cName = 'spill-20200101T000000002Z-legacy-repop-child.jsonl'
  const pText = packFiles([dlLine('spill', idA, 'A'), dlLine('spill', idB, 'B')])[0]!
  const cText = packFiles([dlLine('retry', idB, 'B'), dlLine('retry', null, 'C_LEGACY_REPOP')], pName)[0]!
  h.files.set(`${PART_DIR}/${pName}`, pText)
  h.files.set(`${PART_DIR}/${cName}`, cText)
  const pSize = utf8Length(pText)
  h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
  h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [cName], written: [true] })
  h.setWrite(async (p, text) => {
    if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before retired mark')
  })
  await h.newCurrent('cur-leg-repop-1').backfill(['spill', 'retry'], 'force')
  expect(h.count('C_LEGACY_REPOP')).toBe(0)
  const journal = h.store.get(`replayed:v2:${TABLE}/${pName}`) as { adopted: string[] }
  const replacement = `${PART_DIR}/${journal.adopted[0]}`
  const origRepSize = utf8Length(h.files.get(replacement)!)
  h.setWrite(null)
  h.advance(15 * 60 * 1000)
  // 0.1.3 force drops the adopted replacement unsent.
  await h.newDist('dist-leg-repop-1').backfill(['spill', 'retry'], 'force')
  expect(h.files.get(replacement)).toBe('')

  // Repopulate the dropped replacement basename with an EXACT SAME-SIZE different file and deliver it via 0.1.3 (digest-less done mark).
  const repopPrefix = 'LEGACY_SAME_SIZE_'
  const repopBase = packFiles([dlLine('retry', 'e'.repeat(32), repopPrefix)])[0]!
  const padLen = origRepSize - utf8Length(repopBase)
  expect(padLen >= 0).toBe(true)
  const sameSizeRepop = packFiles([dlLine('retry', 'e'.repeat(32), `${repopPrefix}${'q'.repeat(padLen)}`)])[0]!
  expect(utf8Length(sameSizeRepop)).toBe(origRepSize)
  h.files.set(replacement, sameSizeRepop)
  await h.newDist('dist-leg-repop-2').backfill(['spill', 'retry'], 'auto')
  expect(h.files.get(replacement)).toBe('')

  // 0.1.4 auto must NOT accept the digest-less 0.1.3 done mark as proof the original replacement was delivered.
  await h.newCurrent('cur-leg-repop-2').backfill(['spill', 'retry'], 'auto')
  await h.newCurrent('cur-leg-repop-3').backfill(['spill', 'retry'], 'auto')
  expect(h.sentTags.filter(t => t.startsWith(repopPrefix)).length).toBe(1)
  expect(h.count('C_LEGACY_REPOP')).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: shadowed partial v1 store does not hold equal-size parent when completed outcome- or done mark is visible to 0.1.3', async () => {
  for (const mode of ['done-mark', 'filed-complete'] as const) {
    const h = makeInteropHarness()
    const pName = `spill-20200101T000000001Z-v1-shadow-${mode}-p.jsonl`
    const c1Name = `rejected-20200101T000000002Z-v1-shadow-${mode}-c1.jsonl`
    const c2Name = `spill-20200101T000000003Z-v1-shadow-${mode}-c2.jsonl`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('spill', null, 'OLD_B')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('spill', null, 'NEW_B')])[0]!
    expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
    const pSize = utf8Length(pGen1)
    h.files.set(`${PART_DIR}/${pName}`, pGen2)
    h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
    const v1Key = `replayed:${TABLE}/${pName}`
    // Stale partial v1 store record left behind after storeDelete failure.
    h.store.set(v1Key, {
      fates: 'RW',
      reasons: ['bad row'],
      refusals: [0],
      size: pSize,
      sourceFnv1a: fnv1a(pGen1),
      waits: true,
      seq: 2,
      files: [c1Name, c2Name],
      written: [true, false],
    })
    if (mode === 'done-mark') {
      h.files.set(
        `${PART_DIR}/outcome-done-m1-${pName}`,
        sealFile(
          `${JSON.stringify({
            fates: 'RW',
            reasons: ['bad row'],
            refusals: [0],
            size: pSize,
            sourceFnv1a: fnv1a(pGen1),
            waits: true,
            seq: 3,
            files: [c1Name, c2Name],
            written: [true, true],
            retired: true,
            retiredAt: h.io.now(),
          })}\n`,
        ),
      )
    } else {
      h.files.set(
        `${PART_DIR}/outcome-${pName}`,
        sealFile(
          `${JSON.stringify({
            fates: 'RW',
            reasons: ['bad row'],
            refusals: [0],
            size: pSize,
            sourceFnv1a: fnv1a(pGen1),
            waits: true,
            seq: 3,
            files: [c1Name, c2Name],
            written: [true, true],
          })}\n`,
        ),
      )
    }
    // 0.1.4 auto must dispatch P_gen2 with forceV2 instead of holding and letting 0.1.3 truncate it unsent.
    const r1 = await h.newCurrent(`cur-shadow-${mode}-1`).backfill(['spill', 'retry'], 'auto')
    expect(r1.error).toBeNull()
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    // Subsequent 0.1.3 auto sees P_gen2 already delivered and cannot lose rows.
    await h.newDist(`dist-shadow-${mode}-1`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    // Command backfill drains the old rejected child cleanly.
    await h.newCurrent(`cur-shadow-${mode}-2`).backfill(['spill', 'retry', 'rejected'], 'command')
    expect(h.count('OLD_A')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: orphaned childGuard on live written v1 child does not deadlock with unwritten v1 parent hold on force or command', async () => {
  for (const mode of ['force', 'command', 'force-with-parent-sending'] as const) {
    const trigger = mode === 'command' ? 'command' : 'force'
    const h = makeInteropHarness()
    const pName = `spill-20200101T000000001Z-v1-cg-${mode}-p.jsonl`
    const c1Name = `rejected-20200101T000000002Z-v1-cg-${mode}-c1.jsonl`
    const c2Name = `spill-20200101T000000003Z-v1-cg-${mode}-c2.jsonl`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('spill', null, 'OLD_B')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('spill', null, 'NEW_B')])[0]!
    expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
    const pSize = utf8Length(pGen1)
    const c1Text = packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!
    const c1Size = utf8Length(c1Text)
    h.files.set(`${PART_DIR}/${pName}`, pGen2)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'RW',
      reasons: ['bad row'],
      refusals: [0],
      size: pSize,
      sourceFnv1a: fnv1a(pGen1),
      waits: true,
      seq: 2,
      files: [c1Name, c2Name],
      written: [true, false],
    })
    h.files.set(
      `${PART_DIR}/outcome-done-oldg-${c1Name}`,
      sealFile(
        `${JSON.stringify({
          size: c1Size,
          sending: true,
          by: 'oldg',
          stagedFor: pName,
          stagedForSize: pSize,
          childGuard: true,
          attempt: 'att-orph-1',
        })}\n`,
      ),
    )
    if (mode === 'force-with-parent-sending') {
      // Simulate the crashed force run's parent sending mark standing alongside c1Name's childGuard.
      h.files.set(
        `${PART_DIR}/outcome-done-old-${pName}`,
        sealFile(`${JSON.stringify({ size: pSize, sending: true, by: 'old' })}\n`),
      )
      // Non-force command must continue holding while the parent sending mark stands.
      const rCmd = await h.newCurrent(`cur-cg-${mode}-cmd`).backfill(['spill', 'retry', 'rejected'], 'command')
      expect(rCmd.error).toBeNull()
      expect(h.count('OLD_A')).toBe(0)
      expect(h.count('NEW_A')).toBe(0)
    }
    const r = await h.newCurrent(`cur-cg-${mode}-1`).backfill(['spill', 'retry', 'rejected'], trigger)
    expect(r.error).toBeNull()
    expect(r.held).toBeNull()
    expect(h.count('OLD_A')).toBe(1)
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: commit-point backup retirement preserves predecessor on rollback, promotes replacement on HTTP 503, and retires prior standalone on linked transition', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)

  // Arm 1: Phase 3b sibling failure leaves pre-existing linked backup intact and rolls back newly staged standalone copy.
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-commit-arm1-p.jsonl'
    const c1Name = 'spill-20200101T000000002Z-commit-arm1-c1.jsonl'
    const c2Name = 'spill-20200101T000000003Z-commit-arm1-c2.jsonl'
    const bOld1Name = 'spill-20200101T000000004Z-commit-arm1-bk1.jsonl'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_ARM1')], pName)[0]!
    const c2Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C2_ARM1')], pName)[0]!
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const bOld1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_ARM1', `${c1Name}#1`)], c1Name)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${c2Name}`, c2Text)
    h.files.set(`${PART_DIR}/${bOld1Name}`, bOld1Text)
    h.files.set(
      `${PART_DIR}/outcome-done-old1g-${bOld1Name}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bOld1Text),
          sending: true,
          by: 'old1g',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: c1Name,
          backup: true,
          backupForSize: c1Size,
          backupForFnv1a: fnv1a(c1Text),
          backupFnv1a: fnv1a(bOld1Text),
          attempt: 'old-arm1',
        })}\n`,
      ),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name, c2Name], written: [true, true] })
    let injected = false
    let poisonedC2Lease = false
    h.setWrite(async (p, text) => {
      if (!injected && p.includes('/spill-') && !p.includes('/outcome') && text.includes('C2_ARM1')) {
        injected = true
        h.files.set(
          `${PART_DIR}/outcome-done-latea1-${c1Name}`,
          sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
        )
      }
      // Once C1's standalone repack backup is written in Phase 3b, assign C2's lease to a foreign session so Phase 3b throws.
      if (injected && !poisonedC2Lease && p.includes('/spill-') && !p.includes('/outcome') && text.includes('C1_ARM1') && !text.includes(`"parent":"${c1Name}"`)) {
        poisonedC2Lease = true
        h.store.set(`lease:${TABLE}/${c2Name}`, { by: 'other-sess', holder: 'other-h', until: h.io.now() + 5 * 60 * 1000 })
      }
    })
    await h.newCurrent('cur-arm1-1').backfill(['spill', 'retry'], 'force')
    expect(poisonedC2Lease).toBe(true)
    // Pre-existing bOld1 must remain intact on disk; newly staged standalone copy must be rolled back.
    expect(h.files.get(`${PART_DIR}/${bOld1Name}`)).toBe(bOld1Text)
    const liveC1Bks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && !k.endsWith(`/${c2Name}`) && v.includes('C1_ARM1'),
    )
    expect(liveC1Bks.length).toBe(1)
    expect(liveC1Bks[0]![0]).toBe(`${PART_DIR}/${bOld1Name}`)
  }

  // Arm 2: HTTP 503 after Phase 4 replaces pre-existing bOld1 with bStand1 must NOT roll back bStand1.
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-commit-arm2-p.jsonl'
    const c1Name = 'spill-20200101T000000002Z-commit-arm2-c1.jsonl'
    const bOld1Name = 'spill-20200101T000000003Z-commit-arm2-bk1.jsonl'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_ARM2')], pName)[0]!
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const bOld1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_ARM2', `${c1Name}#1`)], c1Name)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${bOld1Name}`, bOld1Text)
    h.files.set(
      `${PART_DIR}/outcome-done-old2g-${bOld1Name}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bOld1Text),
          sending: true,
          by: 'old2g',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: c1Name,
          backup: true,
          backupForSize: c1Size,
          backupForFnv1a: fnv1a(c1Text),
          backupFnv1a: fnv1a(bOld1Text),
          attempt: 'old-arm2',
        })}\n`,
      ),
    )
    // Pre-existing retirement mark on C1 forces standalone backup in Phase 2.
    h.files.set(
      `${PART_DIR}/outcome-done-prev-${c1Name}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
    h.setFetch(async () => ({ status: 503, text: 'transient upstream failure' }))

    await h.newCurrent('cur-arm2-1').backfill(['spill', 'retry'], 'force')
    expect(h.files.get(`${PART_DIR}/${bOld1Name}`)).toBe('')
    const liveC1Bks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && v.includes('C1_ARM2'),
    )
    expect(liveC1Bks.length).toBe(1)
    expect(liveC1Bks[0]![1].includes(`"parent":"${c1Name}"`)).toBe(false)

    // Recovery after 0.1.3 force drops C1 unsent delivers C1_ARM2 exactly once via the promoted standalone backup.
    h.setFetch(null)
    h.advance(15 * 60 * 1000)
    await h.newDist('dist-arm2-1').backfill(['spill', 'retry'], 'force')
    await h.newCurrent('cur-arm2-2').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-arm2-3').backfill(['spill', 'retry'], 'auto')
    expect(h.count('C1_ARM2')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 3: Standalone -> linked transition retires pre-existing standalone backup so child-first 0.1.3 force does not duplicate.
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-commit-arm3-p.jsonl'
    const c1Name = 'spill-20200101T000000002Z-commit-arm3-c1.jsonl'
    const bStandOldName = 'spill-20200101T000000003Z-commit-arm3-bk1.jsonl'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_ARM3')], pName)[0]!
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const bStandOldText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_ARM3', `${c1Name}#1`)])[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${bStandOldName}`, bStandOldText)
    h.files.set(
      `${PART_DIR}/outcome-done-old3g-${bStandOldName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bStandOldText),
          sending: true,
          by: 'old3g',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: c1Name,
          backup: true,
          backupForSize: c1Size,
          backupForFnv1a: fnv1a(c1Text),
          backupFnv1a: fnv1a(bStandOldText),
          attempt: 'old-arm3',
        })}\n`,
      ),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
    h.setFetch(async () => ({ status: 503, text: 'transient upstream failure' }))

    await h.newCurrent('cur-arm3-1').backfill(['spill', 'retry'], 'force')
    expect(h.files.get(`${PART_DIR}/${bStandOldName}`)).toBe('')
    const liveC1Bks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && v.includes('C1_ARM3'),
    )
    expect(liveC1Bks.length).toBe(1)
    expect(liveC1Bks[0]![1].includes(`"parent":"${c1Name}"`)).toBe(true)
  }
})

test('interop: 0.1.3 digest-less delivery of an adopted sibling does not cause a reconciled child backup whose own replacement was 0.1.4-delivered to double-send', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  const h = makeInteropHarness()
  // C2 (retry) sorts before P (retry) so 0.1.3 force(['retry']) delivers unmodified adopted C2
  // (digest-less done mark) and retires P via stale v1, leaving spill R_rep1 for 0.1.4 auto.
  const c2Name = 'retry-20200101T000000001Z-sib-iso-c2.jsonl'
  const pName = 'retry-20200101T000000002Z-sib-iso-p.jsonl'
  const c1Name = 'spill-20200101T000000003Z-sib-iso-c1.jsonl'
  const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
  const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_SIB_ISO')], pName)[0]!
  const c2Text = packFiles([dlLine('retry', null, 'C2_SIB_ISO')], pName)[0]!
  const pSize = utf8Length(pText)
  h.files.set(`${PART_DIR}/${pName}`, pText)
  h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
  h.files.set(`${PART_DIR}/${c2Name}`, c2Text)
  const v1Key = `replayed:${TABLE}/${pName}`
  h.store.set(v1Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 2, files: [c2Name], written: [true] })
  h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name, c2Name], written: [true, true] })
  h.setStoreSet(async k => {
    if (k === v1Key) throw new Error('v1 stuck')
  })
  h.setStoreDelete(async k => {
    if (k === v1Key) throw new Error('v1 delete failed')
  })
  h.setWrite(async (p, text) => {
    if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before retired mark')
  })
  await h.newCurrent('cur-sib-iso-1').backfill(['spill', 'retry'], 'force')
  expect(h.count('C1_SIB_ISO')).toBe(0)
  const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
    files: string[]
    adopted: string[]
    backupFiles: { name: string; replaces: string }[]
  }
  expect(v2.adopted.includes(c2Name)).toBe(true)
  expect(v2.files.includes(c2Name)).toBe(true)
  const rep1Name = v2.adopted.find(n => n !== c2Name)!
  const bk1Name = v2.backupFiles.find(b => b.replaces === c1Name)!.name

  // Hold BK1; 0.1.3 force(['retry']) delivers unmodified adopted C2 (writing a
  // digest-less 0.1.3 done mark alongside 0.1.4's childGuard) and retires P via v1;
  // then 0.1.4 auto(['spill']) delivers R_rep1 (full sourceFnv1a retirement mark).
  h.setWrite(null)
  h.setStoreSet(null)
  h.setStoreDelete(null)
  h.store.set(`lease:${TABLE}/${bk1Name}`, { by: 'hold-bk1', until: h.io.now() + 10 * 60 * 1000 })
  await h.newDist('dist-sib-iso-1').backfill(['retry'], 'force')
  expect(h.count('C2_SIB_ISO')).toBe(1)
  expect(h.files.get(`${PART_DIR}/${c2Name}`)).toBe('')
  expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
  expect(h.files.get(`${PART_DIR}/${rep1Name}`) !== '').toBe(true)
  await h.newCurrent('cur-sib-iso-2').backfill(['spill'], 'auto')
  expect(h.count('C1_SIB_ISO')).toBe(1)
  expect(h.files.get(`${PART_DIR}/${rep1Name}`)).toBe('')

  // Release BK1's lease: 0.1.4 auto must drop BK1 cleanly via R_rep1's verified mark despite C2's digest-less 0.1.3 mark.
  h.advance(15 * 60 * 1000)
  await h.newCurrent('cur-sib-iso-3').backfill(['spill', 'retry'], 'auto')
  await h.newCurrent('cur-sib-iso-4').backfill(['spill', 'retry'], 'auto')
  expect(h.count('C1_SIB_ISO')).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: resumed writeOut and childGuard marks on a parent-linked synthesized replacement never drop or duplicate the last backup', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  for (const mode of ['resumed-writeout', 'preexisting-childguard-on-rep'] as const) {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-resrep-${mode}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-resrep-${mode}-c1.jsonl`
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_RESUMED_UNIQUE')], pName)[0]!
    const pSize = utf8Length(pText)
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    // Seed conflicting v1 + v2 so 0.1.4 force re-dispatches P and reconciles c1Name;
    // v1 clears cleanly during writeOut so v1ShadowNeeded() === false and R_rep1 gets `parent: pName`.
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before retired mark')
      if (p === `${PART_DIR}/${pName}` && text === '') throw new Error('stopped before truncating parent')
    })

    // Pass 1 (0.1.4 force): stages linked bk1, clears v1, synthesizes parent-linked rep1, records v2, fails at markDone.
    await h.newCurrent(`cur-resrep-${mode}-1`).backfill(['spill', 'retry'], 'force')
    expect(h.count('C1_RESUMED_UNIQUE')).toBe(0)
    const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
      adopted: string[]
      deliverableRefs?: { name: string; replaces?: string }[]
      backupFiles: { name: string; replaces: string }[]
    }
    const rep1Name = v2.adopted[0]!
    const bk1Name = v2.backupFiles.find(b => b.replaces === c1Name)!.name
    const rep1Text = h.files.get(`${PART_DIR}/${rep1Name}`)!
    expect(rep1Text.includes(`"parent":"${pName}"`)).toBe(true)
    expect(v2.deliverableRefs?.find(d => d.name === rep1Name)?.replaces).toBe(c1Name)

    if (mode === 'resumed-writeout') {
      // Pass 2 (0.1.4 auto with markDone still failing): must NOT stage a duplicate backup for rep1Name.
      await h.newCurrent(`cur-resrep-${mode}-2`).backfill(['spill', 'retry'], 'auto')
      const v2After = h.store.get(`replayed:v2:${TABLE}/${pName}`) as { backupFiles: { name: string; replaces: string }[] }
      expect(v2After.backupFiles.length).toBe(1)
      expect(v2After.backupFiles[0]!.name).toBe(bk1Name)
    } else {
      // Simulate a preexisting childGuard mark stamped onto parent-linked rep1Name from an earlier build/session.
      h.files.set(
        `${PART_DIR}/outcome-done-pre2g-${rep1Name}`,
        sealFile(
          `${JSON.stringify({
            size: utf8Length(rep1Text),
            sending: true,
            by: 'pre2g',
            stagedFor: pName,
            stagedForSize: pSize,
            childGuard: true,
            attempt: 'pre2-att',
          })}\n`,
        ),
      )
    }

    // Pass 3 (0.1.3 force after lease expiry): retires pName with files: [] and drops c1Name and rep1Name unsent.
    h.setWrite(null)
    h.advance(15 * 60 * 1000)
    await h.newDist(`dist-resrep-${mode}-1`).backfill(['spill', 'retry'], 'force')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe('')
    expect(h.files.get(`${PART_DIR}/${rep1Name}`)).toBe('')
    expect(h.files.get(`${PART_DIR}/${bk1Name}`) !== '').toBe(true)

    // Pass 4 (0.1.4 auto): must recognize rep1Name belongs to c1Name via deliverableRefs.replaces and deliver bk1Name once.
    await h.newCurrent(`cur-resrep-${mode}-3`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-resrep-${mode}-4`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('C1_RESUMED_UNIQUE')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: resumed writeOut verifies replacement, child, and leased backup fingerprints across reuse, mid-check truncation, and backup v1 records', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  for (const bkMode of [
    'empty-backup',
    'mismatched-backup',
    'linked-backup',
    'diff-size-retired-linked-backup',
    'v1-store-linked-backup',
    'reused-rep-same-size',
    'backup-truncated-after-read',
    'backup-v1-store-record',
    'live-orig-backup-v1-slot',
    'live-orig-late-backup-v1-slot',
    'live-orig-late-backup-v1-and-rep-swap',
    'live-orig-late-backup-v1-and-foreign-rep-swap',
    'rep-emptied-on-last-read',
    'rep-already-empty-orig-empty',
    'late-rep-swap-syncs-v2',
  ] as const) {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-reused-orig-${bkMode}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-reused-orig-${bkMode}-c1.jsonl`
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_ORIG_UNIQUE')], pName)[0]!
    const c1Gen2Text =
      bkMode === 'linked-backup'
        ? packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_REUSED_GEN2')])[0]!
        : bkMode === 'diff-size-retired-linked-backup'
          ? packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_REUSED_GEN2_DIFFERENT_SIZE_PAYLOAD')])[0]!
          : packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_REUSED_GEN2')], pName)[0]!
    if (bkMode === 'empty-backup' || bkMode === 'mismatched-backup') expect(utf8Length(c1Gen2Text)).toBe(utf8Length(c1Text))
    if (bkMode === 'diff-size-retired-linked-backup') expect(utf8Length(c1Gen2Text)).not.toBe(utf8Length(c1Text))
    const pSize = utf8Length(pText)
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before retired mark')
      if (p === `${PART_DIR}/${pName}` && text === '') throw new Error('stopped before truncating parent')
    })

    // Pass 1 (0.1.4 force): stages linked bk1, clears v1, synthesizes parent-linked rep1, records v2, fails at markDone.
    await h.newCurrent(`cur-rorig-${bkMode}-1`).backfill(['spill', 'retry'], 'force')
    expect(h.count('C1_ORIG_UNIQUE')).toBe(0)
    const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
      adopted: string[]
      backupFiles: { name: string; replaces: string }[]
    }
    const rep1Name = v2.adopted[0]!
    const bk1Name = v2.backupFiles.find(b => b.replaces === c1Name)!.name
    const origRep1Text = h.files.get(`${PART_DIR}/${rep1Name}`)!
    const origBk1Text = h.files.get(`${PART_DIR}/${bk1Name}`)!
    expect(origRep1Text.includes(`"parent":"${pName}"`)).toBe(true)

    let truncatedBkAfterRead = false
    let foreignRepText = ''
    // Mutate c1Name / bk1Name / rep1Name according to mode before resuming writeOut.
    let attemptedParentRetiredMark = false
    if (bkMode === 'empty-backup') {
      h.files.set(`${PART_DIR}/${c1Name}`, c1Gen2Text)
      h.files.set(`${PART_DIR}/${bk1Name}`, '')
    } else if (bkMode === 'mismatched-backup') {
      h.files.set(`${PART_DIR}/${c1Name}`, c1Gen2Text)
      const bkDataLines = origBk1Text
        .trimEnd()
        .split('\n')
        .slice(0, -1)
        .map(line => line.replace('C1_ORIG_UNIQUE', 'C1_MISMATCH_BK'))
      const mismatchedBk = packFiles(bkDataLines, c1Name)[0]!
      expect(utf8Length(mismatchedBk)).toBe(utf8Length(origBk1Text))
      h.files.set(`${PART_DIR}/${bk1Name}`, mismatchedBk)
    } else if (bkMode === 'linked-backup') {
      h.files.set(`${PART_DIR}/${c1Name}`, c1Gen2Text)
      expect(origBk1Text.includes(`"parent":"${c1Name}"`)).toBe(true)
    } else if (bkMode === 'diff-size-retired-linked-backup') {
      // Different-size standalone generation reuses c1Name; 0.1.3 auto delivers and retires it,
      // emptying c1Name and leaving a different-size retired done mark that 0.1.3 parentFate(-1) matches.
      expect(origBk1Text.includes(`"parent":"${c1Name}"`)).toBe(true)
      h.files.set(`${PART_DIR}/${c1Name}`, c1Gen2Text)
      h.advance(15 * 60 * 1000)
      await h.newDist(`dist-rorig-pre-${bkMode}`).backfill(['spill'], 'auto')
      expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe('')
      expect(h.count('C1_REUSED_GEN2_DIFFERENT_SIZE_PAYLOAD')).toBe(1)
      expect(h.files.get(`${PART_DIR}/${bk1Name}`) !== '').toBe(true)
    } else if (bkMode === 'v1-store-linked-backup') {
      // c1Name is empty on disk with a v1 store tombstone `{ cleared: true, size: -1 }`
      // that shipped 0.1.3 parentFate(-1) treats as matching and drops linked bk1Name on.
      expect(origBk1Text.includes(`"parent":"${c1Name}"`)).toBe(true)
      h.files.set(`${PART_DIR}/${c1Name}`, '')
      h.store.set(`replayed:${TABLE}/${c1Name}`, { cleared: true, size: -1, files: [], written: [] })
    } else if (bkMode === 'reused-rep-same-size') {
      // Original c1Name and bk1Name remain intact, but rep1Name itself was overwritten
      // by a different same-size generation carrying REP1_GEN2_UNIQ.
      const repDataLines = origRep1Text
        .trimEnd()
        .split('\n')
        .slice(0, -1)
        .map(line => line.replace('C1_ORIG_UNIQUE', 'REP1_GEN2_UNIQ'))
      const swappedRep1 = packFiles(repDataLines, pName)[0]!
      expect(utf8Length(swappedRep1)).toBe(utf8Length(origRep1Text))
      h.files.set(`${PART_DIR}/${rep1Name}`, swappedRep1)
    } else if (bkMode === 'backup-truncated-after-read') {
      // c1Name is empty; bk1Name is intact on first read inside hasVerifiedOrigOrBackup
      // and then truncated immediately after that read returns.
      h.files.set(`${PART_DIR}/${c1Name}`, '')
      h.setRead(async p => {
        if (!truncatedBkAfterRead && p === `${PART_DIR}/${bk1Name}`) {
          truncatedBkAfterRead = true
          h.files.set(p, '')
          return origBk1Text
        }
        return undefined
      })
    } else if (bkMode === 'backup-v1-store-record') {
      // c1Name is empty; bk1Name is intact on disk, but carries an unfinished v1 store record.
      h.files.set(`${PART_DIR}/${c1Name}`, '')
      h.store.set(`replayed:${TABLE}/${bk1Name}`, {
        fates: 'LL',
        reasons: [],
        refusals: [],
        size: utf8Length(origBk1Text),
        waits: false,
        seq: 1,
        files: [],
        written: [],
      })
    } else if (bkMode === 'live-orig-backup-v1-slot') {
      // c1Name stays live on disk (skippedByOrig path), while bk1Name already carries
      // an unfinished v1 store record: stageChildBackups must NOT accept bk1Name as clean
      // coverage, and instead stage a clean replacement backup (or guard rep1Name).
      h.store.set(`replayed:${TABLE}/${bk1Name}`, {
        fates: 'LL',
        reasons: [],
        refusals: [],
        size: utf8Length(origBk1Text),
        waits: false,
        seq: 1,
        files: [],
        written: [],
      })
    } else if (bkMode === 'live-orig-late-backup-v1-slot') {
      // c1Name stays live and bk1Name starts clean through stageChildBackups, then
      // gains an unfinished v1 store record right before post-staging backup lease
      // verification: writeOut must fall back to guarding & backing up rep1Name in
      // the SAME pass before calling record().
      let injectedLateV1 = false
      h.setStoreSet(async k => {
        if (!injectedLateV1 && k === `lease:${TABLE}/${bk1Name}`) {
          injectedLateV1 = true
          h.store.set(`replayed:${TABLE}/${bk1Name}`, {
            fates: 'LL',
            reasons: [],
            refusals: [],
            size: utf8Length(origBk1Text),
            waits: false,
            seq: 1,
            files: [],
            written: [],
          })
        }
      })
    } else if (bkMode === 'live-orig-late-backup-v1-and-rep-swap' || bkMode === 'live-orig-late-backup-v1-and-foreign-rep-swap') {
      // Combined failure: bk1Name gains a late v1 store record AND rep1Name swaps
      // (to either a same-parent generation or a foreign-parent file) right before
      // checkFinalSkippedItem, with markDone ALLOWED. Pass 2 must NOT retire pName
      // or empty c1Name, preserving C1_ORIG_UNIQUE (and REP1_GEN2_UNIQ / foreignRep).
      h.setWrite(async (p, text) => {
        if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) {
          attemptedParentRetiredMark = true
        }
      })
      let injectedLateV1 = false
      h.setStoreSet(async k => {
        if (!injectedLateV1 && k === `lease:${TABLE}/${bk1Name}`) {
          injectedLateV1 = true
          h.store.set(`replayed:${TABLE}/${bk1Name}`, {
            fates: 'LL',
            reasons: [],
            refusals: [],
            size: utf8Length(origBk1Text),
            waits: false,
            seq: 1,
            files: [],
            written: [],
          })
        }
      })
      const otherParentName = `retry-20200101T000000009Z-foreign-${bkMode}-op.jsonl`
      if (bkMode === 'live-orig-late-backup-v1-and-foreign-rep-swap') {
        const otherParentText = packFiles([dlLine('retry', 'f'.repeat(32), 'OTHER_P')])[0]!
        h.files.set(`${PART_DIR}/${otherParentName}`, otherParentText)
        h.store.set(`replayed:${TABLE}/${otherParentName}`, {
          fates: 'W',
          reasons: [],
          refusals: [],
          size: utf8Length(otherParentText),
          waits: true,
          seq: 1,
          files: [rep1Name],
          written: [false],
        })
        h.store.set(`lease:${TABLE}/${otherParentName}`, { by: 'other-parent-owner', until: h.io.now() + 60 * 60 * 1000 })
      }
      const repDataLines = origRep1Text
        .trimEnd()
        .split('\n')
        .slice(0, -1)
        .map(line => line.replace('C1_ORIG_UNIQUE', bkMode === 'live-orig-late-backup-v1-and-foreign-rep-swap' ? 'REP1_FOREIGN_UNIQ' : 'REP1_GEN2_UNIQ'))
      const swappedRep =
        bkMode === 'live-orig-late-backup-v1-and-foreign-rep-swap'
          ? packFiles(repDataLines, otherParentName)[0]!
          : packFiles(repDataLines, pName)[0]!
      if (bkMode === 'live-orig-late-backup-v1-and-foreign-rep-swap') foreignRepText = swappedRep
      let repReads = 0
      h.setRead(async p => {
        if (p === `${PART_DIR}/${rep1Name}`) {
          repReads += 1
          if (repReads === 2) {
            h.files.set(p, swappedRep)
            return swappedRep
          }
        }
        return undefined
      })
    } else if (bkMode === 'rep-emptied-on-last-read') {
      // c1Name stays live; allow markDone to succeed if Pass 2 fails to abort on ''
      // so the test strictly fails without the empty-read rejection.
      h.setWrite(async (p, text) => {
        if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) {
          attemptedParentRetiredMark = true
        }
      })
      let repReads = 0
      h.setRead(async p => {
        if (p === `${PART_DIR}/${rep1Name}`) {
          repReads += 1
          if (repReads === 2) {
            h.files.set(p, '')
            return ''
          }
        }
        return undefined
      })
    } else if (bkMode === 'rep-already-empty-orig-empty') {
      // Both rep1Name and c1Name are already empty unsent before Pass 2 with ONLY bk1Name live;
      // allow markDone to succeed so writeOut must preserve bk1Name instead of dropping it on retirement.
      h.setWrite(null)
      h.files.set(`${PART_DIR}/${c1Name}`, '')
      h.files.set(`${PART_DIR}/${rep1Name}`, '')
    } else {
      // c1Name stays live and enters guardTargets; bk1Name is repacked standalone during
      // stageChildBackups Phase 4, and rep1Name is swapped to REP1_GEN2_UNIQ right before
      // the post-staging check so writeOut must guard & stage rep1Backup for the swapped
      // generation IN THE SAME PASS and persist both to v2.
      h.files.set(
        `${PART_DIR}/outcome-done-prev8-${c1Name}`,
        sealFile(
          `${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: utf8Length(c1Text) + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`,
        ),
      )
      const repDataLines = origRep1Text
        .trimEnd()
        .split('\n')
        .slice(0, -1)
        .map(line => line.replace('C1_ORIG_UNIQUE', 'REP1_GEN2_UNIQ'))
      const swappedRep1 = packFiles(repDataLines, pName)[0]!
      expect(utf8Length(swappedRep1)).toBe(utf8Length(origRep1Text))
      let repReads = 0
      h.setRead(async p => {
        if (p === `${PART_DIR}/${rep1Name}`) {
          repReads += 1
          // Read 1 (initial dRef check) returns origRep1Text; read 2 (post-staging check) sees swappedRep1.
          if (repReads === 2) {
            h.files.set(p, swappedRep1)
            return swappedRep1
          }
        }
        return undefined
      })
    }
    // Make delivery fail with HTTP 503 while markDone still fails on resume so rep1/bk1 stay live on disk.
    h.setFetch(async tags =>
      tags.includes('C1_ORIG_UNIQUE') || tags.includes('REP1_GEN2_UNIQ') || (bkMode === 'rep-already-empty-orig-empty' && tags.includes('B'))
        ? { status: 503, text: 'upstream 503' }
        : null,
    )

    // Pass 2 (0.1.4 auto resume): must protect rep1Name / c1Name in a single pass before failing markDone.
    await h
      .newCurrent(`cur-rorig-${bkMode}-2`)
      .backfill(bkMode === 'rep-already-empty-orig-empty' ? ['retry'] : ['spill', 'retry'], 'auto')
    h.setRead(null)
    h.setStoreSet(null)
    if (bkMode === 'late-rep-swap-syncs-v2') {
      const v2Mid = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
        backupFiles: { name: string; replaces: string }[]
        attempts?: string[]
      }
      const repackedC1Bk = v2Mid.backupFiles.find(b => b.replaces === c1Name)
      expect(repackedC1Bk).not.toBeUndefined()
      expect(repackedC1Bk!.name).not.toBe(bk1Name)
      expect(h.files.get(`${PART_DIR}/${bk1Name}`)).toBe('')
      expect(h.files.get(`${PART_DIR}/${repackedC1Bk!.name}`)?.includes(`"parent":"${c1Name}"`)).toBe(false)
      // Swapped rep1Name MUST already be guarded & backed up in Pass 2a itself (not deferred to a later pass).
      const rep1BkSamePass = v2Mid.backupFiles.find(b => b.replaces === rep1Name)
      expect(rep1BkSamePass).not.toBeUndefined()
      expect(h.files.get(`${PART_DIR}/${rep1BkSamePass!.name}`)?.includes('REP1_GEN2_UNIQ')).toBe(true)
    }
    if (bkMode === 'backup-truncated-after-read') expect(truncatedBkAfterRead).toBe(true)
    const v2After = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
      backupFiles: { name: string; replaces: string }[]
    }
    const expectedTag = bkMode === 'reused-rep-same-size' || bkMode === 'late-rep-swap-syncs-v2' ? 'REP1_GEN2_UNIQ' : 'C1_ORIG_UNIQUE'
    if (bkMode === 'live-orig-backup-v1-slot') {
      // A fresh clean backup (not the v1-poisoned bk1Name) must now cover c1Name.
      const cleanC1Bk = v2After.backupFiles.find(b => b.replaces === c1Name && b.name !== bk1Name)
      expect(cleanC1Bk).not.toBeUndefined()
      expect(v2After.backupFiles.some(b => b.name === bk1Name)).toBe(false)
    } else if (bkMode === 'live-orig-late-backup-v1-and-rep-swap' || bkMode === 'live-orig-late-backup-v1-and-foreign-rep-swap') {
      // Aborted BEFORE markDone without emptying pName or c1Name.
      expect(attemptedParentRetiredMark).toBe(false)
      expect(h.files.get(`${PART_DIR}/${pName}`)).toBe(pText)
      expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe(c1Text)
      if (bkMode === 'live-orig-late-backup-v1-and-rep-swap') {
        const rep1BkSamePass = v2After.backupFiles.find(b => b.replaces === rep1Name)
        expect(rep1BkSamePass).not.toBeUndefined()
        expect(h.files.get(`${PART_DIR}/${rep1BkSamePass!.name}`)?.includes('REP1_GEN2_UNIQ')).toBe(true)
      } else {
        expect(h.files.get(`${PART_DIR}/${rep1Name}`)).toBe(foreignRepText)
      }
      // Subsequent 0.1.4 auto passes reconcile c1Name cleanly and deliver C1_ORIG_UNIQUE without losing it.
      h.setWrite(null)
      h.setFetch(null)
      await h.newCurrent(`cur-rorig-${bkMode}-3`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-rorig-${bkMode}-4`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('C1_ORIG_UNIQUE')).toBe(1)
      if (bkMode === 'live-orig-late-backup-v1-and-rep-swap') {
        expect(h.count('REP1_GEN2_UNIQ')).toBe(1)
        expect(h.liveDataFiles()).toEqual([])
      } else {
        // Foreign-parent rep1Name remains intact (waiting for its own parent) and was not truncated.
        expect(h.files.get(`${PART_DIR}/${rep1Name}`)).toBe(foreignRepText)
      }
      continue
    } else if (bkMode === 'rep-emptied-on-last-read') {
      // Aborted BEFORE markDone without dropping pName, c1Name, or bk1Name when rep1Name vanished on the final read.
      expect(attemptedParentRetiredMark).toBe(false)
      expect(h.files.get(`${PART_DIR}/${pName}`)).toBe(pText)
      expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe(c1Text)
      expect(h.files.get(`${PART_DIR}/${bk1Name}`)).toBe(origBk1Text)
      // A subsequent 0.1.4 auto pass (without 0.1.3) must NOT drop c1Name and bk1Name together:
      // it restores c1Name out of reconciledFiles and delivers C1_ORIG_UNIQUE exactly once.
      h.setWrite(null)
      h.setFetch(null)
      await h.newCurrent(`cur-rorig-${bkMode}-3`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-rorig-${bkMode}-4`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('C1_ORIG_UNIQUE')).toBe(1)
      expect(h.liveDataFiles()).toEqual([])
      continue
    } else if (bkMode === 'rep-already-empty-orig-empty') {
      // Pass 2 retired pName while keeping bk1Name alive (did NOT drop bk1Name in cleanupBackups).
      expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
      expect(h.files.get(`${PART_DIR}/${bk1Name}`)).toBe(origBk1Text)
      // Next 0.1.4 auto pass delivers C1_ORIG_UNIQUE exactly once from bk1Name WITHOUT re-sending already-landed B.
      h.setFetch(null)
      await h.newCurrent(`cur-rorig-${bkMode}-3`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-rorig-${bkMode}-4`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('C1_ORIG_UNIQUE')).toBe(1)
      expect(h.count('B')).toBe(1)
      expect(h.liveDataFiles()).toEqual([])
      continue
    } else {
      const rep1Backup = v2After.backupFiles.find(b => b.replaces === rep1Name)
      expect(rep1Backup).not.toBeUndefined()
      expect(h.files.get(`${PART_DIR}/${rep1Backup!.name}`)?.includes(expectedTag)).toBe(true)
    }

    // Pass 3 (0.1.3 force after lease expiry): retires pName with files: [] and drops rep1Name unsent.
    h.setWrite(null)
    h.setFetch(null)
    h.advance(15 * 60 * 1000)
    await h.newDist(`dist-rorig-${bkMode}-1`).backfill(['spill', 'retry'], 'force')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    expect(h.files.get(`${PART_DIR}/${rep1Name}`)).toBe('')
    if (
      bkMode === 'linked-backup' ||
      bkMode === 'diff-size-retired-linked-backup' ||
      bkMode === 'v1-store-linked-backup' ||
      bkMode === 'backup-truncated-after-read' ||
      bkMode === 'backup-v1-store-record' ||
      bkMode === 'live-orig-backup-v1-slot' ||
      bkMode === 'live-orig-late-backup-v1-slot' ||
      bkMode === 'late-rep-swap-syncs-v2'
    ) {
      expect(h.files.get(`${PART_DIR}/${bk1Name}`)).toBe('')
      if (bkMode === 'linked-backup') expect(h.count('C1_REUSED_GEN2')).toBe(1)
    }

    // Pass 4 (0.1.4 auto): recovers expectedTag exactly once from the verified backup.
    await h.newCurrent(`cur-rorig-${bkMode}-3`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-rorig-${bkMode}-4`).backfill(['spill', 'retry'], 'auto')
    expect(h.count(expectedTag)).toBe(1)
    if (bkMode === 'reused-rep-same-size' || bkMode === 'late-rep-swap-syncs-v2') expect(h.count('C1_ORIG_UNIQUE')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: Phase 4 promotes replacement before truncating pre-existing backup and re-checks backup lease before writing', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)

  // Arm 1: writeFile(bOld, '') truncates on disk and then throws -> kept replacement must NOT be rolled back.
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-p4-throw-p.jsonl'
    const c1Name = 'spill-20200101T000000002Z-p4-throw-c1.jsonl'
    const bOldName = 'spill-20200101T000000003Z-p4-throw-bk.jsonl'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_P4_THROW')], pName)[0]!
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const bOldText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4_THROW', `${c1Name}#1`)], c1Name)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${bOldName}`, bOldText)
    h.files.set(
      `${PART_DIR}/outcome-done-old4g-${bOldName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bOldText),
          sending: true,
          by: 'old4g',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: c1Name,
          backup: true,
          backupForSize: c1Size,
          backupForFnv1a: fnv1a(c1Text),
          backupFnv1a: fnv1a(bOldText),
          attempt: 'old-p4',
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-prev4-${c1Name}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
    let truncatedThenThrew = false
    h.setWrite(async (p, text) => {
      if (p === `${PART_DIR}/${bOldName}` && text === '') {
        // Simulate truncation landing on disk before the syscall/close returns an error.
        h.files.set(p, '')
        truncatedThenThrew = true
        throw new Error('EIO after truncate landed')
      }
    })
    await h.newCurrent('cur-p4-throw-1').backfill(['spill', 'retry'], 'force')
    expect(truncatedThenThrew).toBe(true)
    expect(h.files.get(`${PART_DIR}/${bOldName}`)).toBe('')
    const liveBks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && v.includes('C1_P4_THROW'),
    )
    expect(liveBks.length).toBe(1)
    expect(liveBks[0]![1].includes(`"parent":"${c1Name}"`)).toBe(false)
  }

  // Arm 2: Foreign lease taken on old backup strictly AFTER Phase 4 pre-flight (during post-preflight readIfPresent) blocks truncation.
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-p4-lease-p.jsonl'
    const c1Name = 'spill-20200101T000000002Z-p4-lease-c1.jsonl'
    const bOldName = 'spill-20200101T000000003Z-p4-lease-bk.jsonl'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_P4_LEASE')], pName)[0]!
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const bOldText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4_LEASE', `${c1Name}#1`)], c1Name)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${bOldName}`, bOldText)
    h.files.set(
      `${PART_DIR}/outcome-done-old5g-${bOldName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bOldText),
          sending: true,
          by: 'old5g',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: c1Name,
          backup: true,
          backupForSize: c1Size,
          backupForFnv1a: fnv1a(c1Text),
          backupFnv1a: fnv1a(bOldText),
          attempt: 'old-p4-lease',
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-prev5-${c1Name}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
    let standaloneWritten = false
    let preflightChecked = false
    let leasedAfterPreflight = false
    h.setWrite(async (p, text) => {
      if (p.includes('/spill-') && !p.includes('/outcome') && text.includes('C1_P4_LEASE') && !text.includes(`"parent":"${c1Name}"`)) {
        standaloneWritten = true
      }
    })
    h.setStoreGet(async k => {
      if (standaloneWritten && !preflightChecked && k === `lease:${TABLE}/${bOldName}`) {
        preflightChecked = true
      }
    })
    h.setRead(async p => {
      if (preflightChecked && !leasedAfterPreflight && p === `${PART_DIR}/${bOldName}`) {
        leasedAfterPreflight = true
        h.store.set(`lease:${TABLE}/${bOldName}`, { by: 'foreign-bk', holder: 'fh', until: h.io.now() + 5 * 60 * 1000 })
      }
      return undefined
    })
    await h.newCurrent('cur-p4-lease-1').backfill(['spill', 'retry'], 'force')
    expect(standaloneWritten).toBe(true)
    expect(preflightChecked).toBe(true)
    expect(leasedAfterPreflight).toBe(true)
    // Foreign-leased bOld must remain untouched on disk and newly staged standalone copy rolled back.
    expect(h.files.get(`${PART_DIR}/${bOldName}`)).toBe(bOldText)
    const liveBks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && v.includes('C1_P4_LEASE'),
    )
    expect(liveBks.length).toBe(1)
    expect(liveBks[0]![0]).toBe(`${PART_DIR}/${bOldName}`)
  }

  // Arm 3: Different same-size generation swapped into bOldName during Phase 4's post-read lease lookup is NOT truncated.
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-p4-swap-p.jsonl'
    const c1Name = 'spill-20200101T000000002Z-p4-swap-c1.jsonl'
    const bOldName = 'spill-20200101T000000003Z-p4-swap-bk.jsonl'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_P4_SWAP1')], pName)[0]!
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const bOldText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4_SWAP1', `${c1Name}#1`)], c1Name)[0]!
    const bSwappedText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4_SWAP2', `${c1Name}#1`)], c1Name)[0]!
    expect(utf8Length(bSwappedText)).toBe(utf8Length(bOldText))
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${bOldName}`, bOldText)
    h.files.set(
      `${PART_DIR}/outcome-done-old6g-${bOldName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bOldText),
          sending: true,
          by: 'old6g',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: c1Name,
          backup: true,
          backupForSize: c1Size,
          backupForFnv1a: fnv1a(c1Text),
          backupFnv1a: fnv1a(bOldText),
          attempt: 'old-p4-swap',
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-prev6-${c1Name}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
    let standaloneWritten = false
    let leaseLookups = 0
    let swappedDuringLeaseCheck = false
    h.setWrite(async (p, text) => {
      if (p.includes('/spill-') && !p.includes('/outcome') && text.includes('C1_P4_SWAP1') && !text.includes(`"parent":"${c1Name}"`)) {
        standaloneWritten = true
      }
    })
    h.setStoreGet(async k => {
      if (standaloneWritten && k === `lease:${TABLE}/${bOldName}`) {
        leaseLookups += 1
        // Lookup 1 is Phase 4 pre-flight; lookup 2 is the post-read `bLeaseNow` check right before truncate.
        if (leaseLookups === 2 && !swappedDuringLeaseCheck) {
          swappedDuringLeaseCheck = true
          h.files.set(`${PART_DIR}/${bOldName}`, bSwappedText)
        }
      }
    })
    await h.newCurrent('cur-p4-swap-1').backfill(['retry'], 'force')
    expect(swappedDuringLeaseCheck).toBe(true)
    expect(h.files.get(`${PART_DIR}/${bOldName}`)).toBe(bSwappedText)
    expect(h.count('C1_P4_SWAP2')).toBe(0)
  }

  // Arm 4: writeFile(bOld, '') throws BEFORE modifying bytes -> newly staged replacement IS rolled back (no duplicate).
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-p4-preerr-p.jsonl'
    const c1Name = 'spill-20200101T000000002Z-p4-preerr-c1.jsonl'
    const bOldName = 'spill-20200101T000000003Z-p4-preerr-bk.jsonl'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_P4_PREERR')], pName)[0]!
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const bOldText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4_PREERR', `${c1Name}#1`)], c1Name)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${bOldName}`, bOldText)
    h.files.set(
      `${PART_DIR}/outcome-done-old7g-${bOldName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bOldText),
          sending: true,
          by: 'old7g',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: c1Name,
          backup: true,
          backupForSize: c1Size,
          backupForFnv1a: fnv1a(c1Text),
          backupFnv1a: fnv1a(bOldText),
          attempt: 'old-p4-preerr',
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-prev7-${c1Name}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
    let threwBeforeTruncate = false
    h.setWrite(async (p, text) => {
      if (p === `${PART_DIR}/${bOldName}` && text === '') {
        threwBeforeTruncate = true
        throw new Error('EACCES before modifying disk bytes')
      }
    })
    await h.newCurrent('cur-p4-preerr-1').backfill(['spill', 'retry'], 'force')
    expect(threwBeforeTruncate).toBe(true)
    expect(h.files.get(`${PART_DIR}/${bOldName}`)).toBe(bOldText)
    const liveBks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && v.includes('C1_P4_PREERR'),
    )
    // Only the untouched bOld survives; the newly staged standalone replacement was rolled back.
    expect(liveBks.length).toBe(1)
    expect(liveBks[0]![0]).toBe(`${PART_DIR}/${bOldName}`)
  }
})

test('interop: parent lease holds childGuard on auto/command and Phase 3b happy-path sibling lease aborts before dispatch', async () => {
  // Arm 1: auto/command must NOT clear childGuard via parentHeldForUnwrittenV1Child while another session holds parent lease.
  {
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-cg-please-p.jsonl'
    const c1Name = 'rejected-20200101T000000002Z-cg-please-c1.jsonl'
    const c2Name = 'spill-20200101T000000003Z-cg-please-c2.jsonl'
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('spill', null, 'OLD_B')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('spill', null, 'NEW_B')])[0]!
    const pSize = utf8Length(pGen1)
    const c1Text = packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pGen2)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'RW',
      reasons: ['bad row'],
      refusals: [0],
      size: pSize,
      sourceFnv1a: fnv1a(pGen1),
      waits: true,
      seq: 2,
      files: [c1Name, c2Name],
      written: [true, false],
    })
    h.files.set(
      `${PART_DIR}/outcome-done-oldg-${c1Name}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(c1Text),
          sending: true,
          by: 'oldg',
          stagedFor: pName,
          stagedForSize: pSize,
          childGuard: true,
          attempt: 'att-pl-1',
        })}\n`,
      ),
    )
    h.store.set(`lease:${TABLE}/${pName}`, { by: 'other-parent-owner', holder: 'oph', until: h.io.now() + 5 * 60 * 1000 })
    const rCmd = await h.newCurrent('cur-cg-pl-1').backfill(['spill', 'retry', 'rejected'], 'command')
    expect(rCmd.error).toBeNull()
    expect(h.count('OLD_A')).toBe(0)
    expect(h.count('NEW_A')).toBe(0)
  }

  // Arm 2: Foreign sibling lease acquired during Phase 3b happy-path link check aborts staging before dispatch.
  {
    const idA = 'a'.repeat(32)
    const idB = 'b'.repeat(32)
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-p3b-lease-p.jsonl'
    const c1Name = 'spill-20200101T000000002Z-p3b-lease-c1.jsonl'
    const c2Name = 'spill-20200101T000000003Z-p3b-lease-c2.jsonl'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_P3BL')], pName)[0]!
    const c2Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C2_P3BL')], pName)[0]!
    const pSize = utf8Length(pText)
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${c2Name}`, c2Text)
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name, c2Name], written: [true, true] })
    let c2Staged = false
    let c2Phase3aRead = false
    let injectedLease = false
    h.setWrite(async (p, text) => {
      if (p.includes('/spill-') && !p.includes('/outcome') && text.includes('C2_P3BL')) c2Staged = true
    })
    h.setRead(async p => {
      if (c2Staged && p === `${PART_DIR}/${c2Name}`) c2Phase3aRead = true
      return undefined
    })
    h.setStoreGet(async k => {
      // Right after Phase 3a finishes reading C2, Phase 3b calls canLinkBackupToChild(C1) -> storeGet(replayed:.../C1).
      if (c2Phase3aRead && !injectedLease && k === `replayed:${TABLE}/${c1Name}`) {
        injectedLease = true
        h.store.set(`lease:${TABLE}/${c2Name}`, { by: 'late-sib-owner', holder: 'lsh', until: h.io.now() + 5 * 60 * 1000 })
      }
    })
    const r = await h.newCurrent('cur-p3b-lease-1').backfill(['spill', 'retry'], 'force')
    expect(injectedLease).toBe(true)
    // Must abort before HTTP dispatch of P (A/B not sent) and roll back newly staged backups.
    expect(h.count('A')).toBe(0)
    expect(r.held ?? '').toContain(c2Name)
  }
})

test('interop: unrelated parent leftover delivered by 0.1.3 does not release a reconciled child backup whose rows only overlapped landed parent rows', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  const idX = 'c'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'retry-20200101T000000001Z-unrel-lp-p.jsonl'
  const c1Name = 'spill-20200101T000000002Z-unrel-lp-c1.jsonl'
  const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B'), dlLine('retry', idX, 'X_LEFTOVER')])[0]!
  // C1 overlaps ONLY landed row B (not X_LEFTOVER), plus its unique ID-less row.
  const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_UNREL_LP')], pName)[0]!
  const pSize = utf8Length(pText)
  h.files.set(`${PART_DIR}/${pName}`, pText)
  h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
  h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LLL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
  h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LLW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
  // Fail X_LEFTOVER with 503 during Pass 1 so P emits parent leftover L_p containing [X_LEFTOVER].
  h.setFetch(async tags => (tags.includes('X_LEFTOVER') ? { status: 503, text: 'transient 503 on X' } : null))
  h.setWrite(async (p, text) => {
    if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before retired mark')
  })

  await h.newCurrent('cur-unrel-lp-1', { maxBatchRows: 1 }).backfill(['spill', 'retry'], 'force')
  expect(h.count('C1_UNREL_LP')).toBe(0)
  const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
    files: string[]
    adopted: string[]
    reconciled: { name: string; needsLeftovers?: boolean }[]
    backupFiles: { name: string; replaces: string }[]
  }
  const rep1Name = v2.adopted[0]!
  const lpName = v2.files.find(n => !v2.adopted.includes(n))!
  const bk1Name = v2.backupFiles.find(b => b.replaces === c1Name)!.name
  expect(lpName).not.toBeUndefined()
  expect(v2.reconciled.find(rec => rec.name === c1Name)?.needsLeftovers).toBe(false)

  // Hold BK1; 0.1.3 retires P and delivers parent leftover L_p (digest-less 0.1.3 done mark);
  // 0.1.4 auto delivers R_rep1 (explicit sourceFnv1a retirement mark).
  h.setFetch(null)
  h.setWrite(null)
  h.store.set(`lease:${TABLE}/${bk1Name}`, { by: 'hold-bk1', until: h.io.now() + 10 * 60 * 1000 })
  await h.newDist('dist-unrel-lp-1').backfill(['retry'], 'force')
  expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
  expect(h.files.get(`${PART_DIR}/${lpName}`)).toBe('')
  expect(h.count('X_LEFTOVER')).toBe(1)
  await h.newCurrent('cur-unrel-lp-2').backfill(['spill'], 'auto')
  expect(h.count('C1_UNREL_LP')).toBe(1)
  expect(h.files.get(`${PART_DIR}/${rep1Name}`)).toBe('')

  // Release BK1's lease: 0.1.4 auto must drop BK1 via R_rep1's verified mark despite L_p's digest-less 0.1.3 mark.
  h.advance(15 * 60 * 1000)
  await h.newCurrent('cur-unrel-lp-3').backfill(['spill', 'retry'], 'auto')
  await h.newCurrent('cur-unrel-lp-4').backfill(['spill', 'retry'], 'auto')
  expect(h.count('C1_UNREL_LP')).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: per-leftover scoping keeps unrelated 0.1.3-delivered parent leftover part from releasing a reconciled child backup', async () => {
  const idA = 'a'.repeat(32)
  const idR = 'd'.repeat(32)
  const idX = 'e'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'retry-20200101T000000001Z-part-scope-p.jsonl'
  const c1Name = 'spill-20200101T000000002Z-part-scope-c1.jsonl'
  // P emits TWO non-adopted leftover parts: L_rej (rejected row R_OVERLAP) and L_retry (503 row X_UNREL).
  const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idR, 'R_OVERLAP'), dlLine('retry', idX, 'X_UNREL')])[0]!
  // C1 overlaps ONLY R_OVERLAP (in L_rej), NOT X_UNREL (in L_retry), plus its unique ID-less row.
  const c1Text = packFiles([dlLine('spill', idR, 'R_OVERLAP'), dlLine('spill', null, 'C1_PART_SCOPED')], pName)[0]!
  const pSize = utf8Length(pText)
  h.files.set(`${PART_DIR}/${pName}`, pText)
  h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
  h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LLL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
  h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LLW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
  h.setFetch(async tags => {
    if (tags.includes('R_OVERLAP')) {
      return { status: 200, text: JSON.stringify({ insertErrors: [{ index: 0, errors: [{ reason: 'invalid', message: 'bad schema' }] }] }) }
    }
    if (tags.includes('X_UNREL')) return { status: 503, text: 'transient 503 on X_UNREL' }
    return null
  })
  h.setStoreDelete(async k => {
    if (k === `replayed:${TABLE}/${pName}`) throw new Error('v1 delete unavailable')
  })
  h.setStoreSet(async k => {
    if (k === `replayed:${TABLE}/${pName}`) throw new Error('v1 neutralize unavailable')
  })
  h.setWrite(async (p, text) => {
    // Block every retired write on pName (both outcome-done- and v1 shadow outcome-) so only
    // the unretired v2 record carries `reconciled` + `leftoverParts` when 0.1.3 retires pName.
    if (p.includes('/outcome') && p.endsWith(pName) && text.includes('"retired":true')) throw new Error('stopped before retired mark')
    // Keep the staged backup alive across the simulated crash before backup cleanup finishes
    // so the test exercises live backup release via `leftoverParts` rather than an already-empty file.
    if (p !== `${PART_DIR}/${c1Name}` && p.includes('/spill-') && text === '') throw new Error('stopped before backup cleanup')
  })

  await h.newCurrent('cur-pscope-1', { maxBatchRows: 1 }).backfill(['spill', 'retry'], 'force')
  expect(h.count('C1_PART_SCOPED')).toBe(0)
  const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
    files: string[]
    adopted: string[]
    reconciled: { name: string; needsLeftovers?: boolean; leftoverParts?: string[] }[]
    backupFiles: { name: string; replaces: string }[]
  }
  const rep1Name = v2.adopted[0]!
  const lRejName = v2.files.find(n => !v2.adopted.includes(n) && n.startsWith('rejected-'))!
  const lRetryName = v2.files.find(n => !v2.adopted.includes(n) && n.startsWith('retry-'))!
  const bk1Name = v2.backupFiles.find(b => b.replaces === c1Name)!.name
  expect(lRejName).not.toBeUndefined()
  expect(lRetryName).not.toBeUndefined()
  expect(v2.reconciled.find(rec => rec.name === c1Name)?.leftoverParts).toEqual([lRejName])
  expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe('')
  expect(h.files.get(`${PART_DIR}/${bk1Name}`) ?? '').not.toBe('')

  // Hold BK1; 0.1.3 force(['retry']) retires P via stuck v1 and genuinely delivers
  // standalone unrelated L_retry (writing a digest-less 0.1.3 done mark for L_retry);
  // 0.1.4 delivers R_rep1 and L_rej (explicit sourceFnv1a retirement marks).
  h.setFetch(null)
  h.setWrite(null)
  h.setStoreDelete(null)
  h.setStoreSet(null)
  h.store.set(`lease:${TABLE}/${bk1Name}`, { by: 'hold-bk1', until: h.io.now() + 10 * 60 * 1000 })
  await h.newDist('dist-pscope-1').backfill(['retry'], 'force')
  expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
  expect(h.files.get(`${PART_DIR}/${lRetryName}`)).toBe('')
  expect(h.count('X_UNREL')).toBe(1)
  const lRetryDoneMarks = [...h.files.entries()].filter(
    ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${lRetryName}`) && v.includes('"retired":true'),
  )
  expect(lRetryDoneMarks.length).toBeGreaterThan(0)
  expect(lRetryDoneMarks.every(([, v]) => !v.includes('"sourceFnv1a"'))).toBe(true)

  const rOverlapBefore = h.count('R_OVERLAP')
  await h.newCurrent('cur-pscope-2').backfill(['spill', 'rejected'], 'command')
  expect(h.count('C1_PART_SCOPED')).toBe(1)
  expect(h.count('R_OVERLAP')).toBe(rOverlapBefore + 1)
  expect(h.files.get(`${PART_DIR}/${rep1Name}`)).toBe('')
  expect(h.files.get(`${PART_DIR}/${lRejName}`)).toBe('')
  expect(h.files.get(`${PART_DIR}/${bk1Name}`) ?? '').not.toBe('')

  // Release BK1's lease: 0.1.4 auto must drop BK1 via R_rep1 + L_rej's verified marks despite L_retry's digest-less 0.1.3 mark.
  h.advance(15 * 60 * 1000)
  await h.newCurrent('cur-pscope-3').backfill(['spill', 'retry', 'rejected'], 'auto')
  await h.newCurrent('cur-pscope-4').backfill(['spill', 'retry', 'rejected'], 'auto')
  expect(h.count('C1_PART_SCOPED')).toBe(1)
  expect(h.count('R_OVERLAP')).toBe(rOverlapBefore + 1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: disk-candidate backup reuse rejects candidates with unfinished v1 replay slots so Phase 4 never drops good backup for poisoned copy', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'retry-20200101T000000001Z-diskslot-p.jsonl'
  const c1Name = 'spill-20200101T000000002Z-diskslot-c1.jsonl'
  const bGoodName = 'spill-20200101T000000003Z-diskslot-bgood.jsonl'
  const bPoisonName = 'spill-20200101T000000004Z-diskslot-bpoison.jsonl'
  const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
  const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_DISKSLOT_UNIQ')], pName)[0]!
  const pSize = utf8Length(pText)
  const c1Size = utf8Length(c1Text)
  const bGoodText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_DISKSLOT_UNIQ', `${c1Name}#1`)])[0]!
  const bPoisonText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_DISKSLOT_UNIQ', `${c1Name}#1`)], c1Name)[0]!
  h.files.set(`${PART_DIR}/${pName}`, pText)
  h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
  h.files.set(`${PART_DIR}/${bGoodName}`, bGoodText)
  h.files.set(`${PART_DIR}/${bPoisonName}`, bPoisonText)
  const markFor = (by: string, text: string, attempt: string) =>
    sealFile(
      `${JSON.stringify({
        size: utf8Length(text),
        sending: true,
        by,
        stagedFor: pName,
        stagedForSize: pSize,
        replaces: c1Name,
        backup: true,
        backupForSize: c1Size,
        backupForFnv1a: fnv1a(c1Text),
        backupFnv1a: fnv1a(text),
        attempt,
      })}\n`,
    )
  h.files.set(`${PART_DIR}/outcome-done-gd1g-${bGoodName}`, markFor('gd1g', bGoodText, 'att-good'))
  h.files.set(`${PART_DIR}/outcome-done-ps1g-${bPoisonName}`, markFor('ps1g', bPoisonText, 'att-poison'))
  // Poison bPoisonName with an unfinished v1 store checkpoint that 0.1.3 would resume and empty unsent.
  h.store.set(`replayed:${TABLE}/${bPoisonName}`, {
    fates: 'LL',
    reasons: [],
    refusals: [],
    size: utf8Length(bPoisonText),
    waits: false,
    seq: 1,
    files: [],
    written: [],
  })
  h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
  h.store.set(`replayed:v2:${TABLE}/${pName}`, {
    fates: 'LW',
    reasons: [],
    refusals: [],
    size: pSize,
    waits: true,
    seq: 5,
    files: [c1Name],
    written: [true],
    backupFiles: [{ name: bGoodName, size: utf8Length(bGoodText), fnv1a: fnv1a(bGoodText), replaces: c1Name, replacesSize: c1Size, replacesFnv1a: fnv1a(c1Text) }],
  })
  // Fail markDone so 0.1.3 force exercises the staged backup after v2 persists.
  h.setWrite(async (p, text) => {
    if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before retired mark')
    if (p === `${PART_DIR}/${pName}` && text === '') throw new Error('stopped before truncating parent')
  })

  await h.newCurrent('cur-diskslot-1').backfill(['spill', 'retry'], 'force')
  const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as { backupFiles: { name: string; replaces: string }[] }
  // Must NOT reuse bPoisonName; must stage a fresh clean backup for c1Name.
  expect(v2.backupFiles.some(b => b.name === bPoisonName)).toBe(false)
  const freshBk = v2.backupFiles.find(b => b.replaces === c1Name && b.name !== bGoodName && b.name !== bPoisonName)
  expect(freshBk).not.toBeUndefined()
  expect(h.files.get(`${PART_DIR}/${freshBk!.name}`)?.includes('C1_DISKSLOT_UNIQ')).toBe(true)

  // 0.1.3 force retires P, drops c1Name, and consumes bPoisonName via its stale v1 record;
  // 0.1.4 auto still delivers C1_DISKSLOT_UNIQ exactly once from freshBk.
  h.setWrite(null)
  h.advance(15 * 60 * 1000)
  await h.newDist('dist-diskslot-1').backfill(['spill', 'retry'], 'force')
  expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
  expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe('')
  expect(h.files.get(`${PART_DIR}/${bPoisonName}`)).toBe('')
  await h.newCurrent('cur-diskslot-2').backfill(['spill', 'retry'], 'auto')
  await h.newCurrent('cur-diskslot-3').backfill(['spill', 'retry'], 'auto')
  expect(h.count('C1_DISKSLOT_UNIQ')).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: Phase 4 tracks per-part old-to-new rollback coverage, promotes already-empty old part against 503, and claims backup lease before final read', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)

  // Arm 1: Pre-existing old backup is already empty when Phase 4 reads it -> replacement MUST be promoted
  // out of newlyStaged so a subsequent HTTP 503 rollback in backfillFile leaves 1 live backup (never 0).
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-p4-alremp-p.jsonl'
    const c1Name = 'spill-20200101T000000002Z-p4-alremp-c1.jsonl'
    const bOldName = 'spill-20200101T000000003Z-p4-alremp-bk.jsonl'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_P4_ALREMP')], pName)[0]!
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const bOldText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4_ALREMP', `${c1Name}#1`)], c1Name)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${bOldName}`, bOldText)
    h.files.set(
      `${PART_DIR}/outcome-done-old7g-${bOldName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bOldText),
          sending: true,
          by: 'old7g',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: c1Name,
          backup: true,
          backupForSize: c1Size,
          backupForFnv1a: fnv1a(c1Text),
          backupFnv1a: fnv1a(bOldText),
          attempt: 'old-p4-alremp',
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-prev7-${c1Name}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
    let standaloneWritten = false
    let emptiedBeforePhase4Read = false
    h.setWrite(async (p, text) => {
      if (p.includes('/spill-') && !p.includes('/outcome') && text.includes('C1_P4_ALREMP') && !text.includes(`"parent":"${c1Name}"`)) {
        standaloneWritten = true
      }
    })
    h.setRead(async p => {
      if (standaloneWritten && !emptiedBeforePhase4Read && p === `${PART_DIR}/${bOldName}`) {
        emptiedBeforePhase4Read = true
        h.files.set(p, '')
        return ''
      }
      return undefined
    })
    h.setFetch(async () => ({ status: 503, text: 'upstream 503 after Phase 4' }))
    await h.newCurrent('cur-p4-alremp-1').backfill(['retry'], 'force')
    expect(emptiedBeforePhase4Read).toBe(true)
    expect(h.files.get(`${PART_DIR}/${bOldName}`)).toBe('')
    const liveBks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && v.includes('C1_P4_ALREMP'),
    )
    expect(liveBks.length).toBe(1)
    expect(liveBks[0]![1].includes(`"parent":"${c1Name}"`)).toBe(false)
  }

  // Arm 2: Multi-part backup transition (oldPart0, oldPart1 -> newPart0, newPart1):
  // truncating oldPart0 succeeds, then truncating oldPart1 fails before modifying bytes.
  // newPart0 MUST survive (promoted), while newPart1 MUST roll back so part 1 is not duplicated!
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-p4-mpart-p.jsonl'
    const c1Name = 'spill-20200101T000000002Z-p4-mpart-c1.jsonl'
    const bOld0Name = 'spill-20200101T000000003Z-p4-mpart-bk0.jsonl'
    const bOld1Name = 'spill-20200101T000000004Z-p4-mpart-bk1.jsonl'
    const bigPad = 'p'.repeat(1_575_000)
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = sealFile(`${[dlLine('spill', null, `MP0-${bigPad}`), dlLine('spill', null, `MP1-${bigPad}`)].join('\n')}\n`, pName)
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const oldLinkedParts = packFiles(
      [
        dlLine('spill', `dl:${c1Name}#0`, `MP0-${bigPad}`, `${c1Name}#0`),
        dlLine('spill', `dl:${c1Name}#1`, `MP1-${bigPad}`, `${c1Name}#1`),
      ],
      c1Name,
    )
    expect(oldLinkedParts.length).toBe(2)
    const bOld0Text = oldLinkedParts[0]!
    const bOld1Text = oldLinkedParts[1]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${bOld0Name}`, bOld0Text)
    h.files.set(`${PART_DIR}/${bOld1Name}`, bOld1Text)
    const seedOldMark = (name: string, text: string, by: string) =>
      h.files.set(
        `${PART_DIR}/outcome-done-${by}-${name}`,
        sealFile(
          `${JSON.stringify({
            size: utf8Length(text),
            sending: true,
            by,
            stagedFor: pName,
            stagedForSize: pSize,
            replaces: c1Name,
            backup: true,
            backupForSize: c1Size,
            backupForFnv1a: fnv1a(c1Text),
            backupFnv1a: fnv1a(text),
            attempt: 'old-mpart',
          })}\n`,
        ),
      )
    seedOldMark(bOld0Name, bOld0Text, 'mp0g')
    seedOldMark(bOld1Name, bOld1Text, 'mp1g')
    h.files.set(
      `${PART_DIR}/outcome-done-prevmp-${c1Name}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
    let blockedOld1 = false
    h.setWrite(async (p, text) => {
      if (p === `${PART_DIR}/${bOld1Name}` && text === '') {
        blockedOld1 = true
        throw new Error('EIO before truncating old part 1')
      }
    })
    await h.newCurrent('cur-p4-mpart-1').backfill(['retry'], 'force')
    expect(blockedOld1).toBe(true)
    expect(h.files.get(`${PART_DIR}/${bOld0Name}`)).toBe('')
    expect(h.files.get(`${PART_DIR}/${bOld1Name}`)).toBe(bOld1Text)
    const liveMp0Bks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && v.includes('MP0-'),
    )
    const liveMp1Bks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && v.includes('MP1-'),
    )
    // Part 0 has exactly 1 live backup (newPart0 promoted); Part 1 has exactly 1 live backup (oldPart1 intact, newPart1 rolled back).
    expect(liveMp0Bks.length).toBe(1)
    expect(liveMp0Bks[0]![1].includes(`"parent":"${c1Name}"`)).toBe(false)
    expect(liveMp1Bks.length).toBe(1)
    expect(liveMp1Bks[0]![0]).toBe(`${PART_DIR}/${bOld1Name}`)
  }

  // Arm 3: Phase 4 claims a temporary backup lease BEFORE its final read (`resFinal`),
  // catches a racing lease overwrite before truncating, and releases its lease on completion.
  // Arm 3: Phase 4 claims temporary backup lease before resFinal and aborts truncation
  // if the lease is overwritten by a foreign session, deleted, or expired during resFinal.
  for (const leaseLossMode of ['foreign-overwrite', 'deleted-lease', 'expired-lease'] as const) {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-p4-claim-${leaseLossMode}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-p4-claim-${leaseLossMode}-c1.jsonl`
    const bOldName = `spill-20200101T000000003Z-p4-claim-${leaseLossMode}-bk.jsonl`
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_P4_CLAIM')], pName)[0]!
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const bOldText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4_CLAIM', `${c1Name}#1`)], c1Name)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${bOldName}`, bOldText)
    h.files.set(
      `${PART_DIR}/outcome-done-old8g-${bOldName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bOldText),
          sending: true,
          by: 'old8g',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: c1Name,
          backup: true,
          backupForSize: c1Size,
          backupForFnv1a: fnv1a(c1Text),
          backupFnv1a: fnv1a(bOldText),
          attempt: 'old-p4-claim',
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-prev8-${c1Name}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })
    let sawOwnLeaseDuringFinalRead = false
    let disruptedLeaseDuringFinalRead = false
    let phase4ReadCount = 0
    let standaloneWritten = false
    h.setWrite(async (p, text) => {
      if (p.includes('/spill-') && !p.includes('/outcome') && text.includes('C1_P4_CLAIM') && !text.includes(`"parent":"${c1Name}"`)) {
        standaloneWritten = true
      }
    })
    h.setRead(async p => {
      if (standaloneWritten && p === `${PART_DIR}/${bOldName}`) {
        phase4ReadCount += 1
        // Read 1 is pre-claim read; Read 2 is `resFinal` under our claimed backup lease.
        if (phase4ReadCount === 2) {
          const leaseKey = `lease:${TABLE}/${bOldName}`
          const lease = h.store.get(leaseKey) as { by?: string; holder?: string; until?: number } | undefined
          if (lease?.by === `cur-p4-claim-${leaseLossMode}-1` && typeof lease.holder === 'string' && lease.holder !== '' && (lease.until ?? 0) > h.io.now()) {
            sawOwnLeaseDuringFinalRead = true
          }
          disruptedLeaseDuringFinalRead = true
          if (leaseLossMode === 'foreign-overwrite') {
            h.store.set(leaseKey, { by: 'racer', holder: 'rh', until: h.io.now() + 5 * 60 * 1000 })
          } else if (leaseLossMode === 'deleted-lease') {
            h.store.delete(leaseKey)
          } else {
            h.advance(15 * 60 * 1000)
          }
        }
      }
      return undefined
    })
    await h.newCurrent(`cur-p4-claim-${leaseLossMode}-1`).backfill(['retry'], 'force')
    expect(sawOwnLeaseDuringFinalRead).toBe(true)
    expect(disruptedLeaseDuringFinalRead).toBe(true)
    // Foreign overwrite, deleted lease, or expired lease during `resFinal` blocked truncation of bOldName.
    expect(h.files.get(`${PART_DIR}/${bOldName}`)).toBe(bOldText)
    // After any foreign lease expires, a clean pass claims, truncates bOldName, and releases its temporary lease.
    h.setRead(null)
    h.setWrite(null)
    h.advance(15 * 60 * 1000)
    await h.newCurrent(`cur-p4-claim-${leaseLossMode}-2`).backfill(['retry'], 'force')
    expect(h.files.get(`${PART_DIR}/${bOldName}`)).toBe('')
    expect(h.store.get(`lease:${TABLE}/${bOldName}`)).toBeUndefined()
  }
})

test('interop: resumed writeOut batches directory listing across many synthesized replacements and backups', async () => {
  const measureBatch = async (N: number): Promise<number> => {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-batchlist-${N}-p.jsonl`
    const pText = packFiles([dlLine('retry', 'a'.repeat(32), 'A')])[0]!
    const pSize = utf8Length(pText)
    h.files.set(`${PART_DIR}/${pName}`, pText)
    const adopted: string[] = []
    const reconciled: { name: string; size: number; fnv1a: string }[] = []
    const deliverableRefs: { name: string; size: number; fnv1a: string; replaces: string }[] = []
    const backupFiles: { name: string; size: number; fnv1a: string; replaces: string; replacesSize: number; replacesFnv1a: string }[] = []
    for (let i = 0; i < N; i += 1) {
      const idx = String(i).padStart(2, '0')
      const cName = `spill-20200101T0000001${idx}Z-batchlist-c${idx}.jsonl`
      const repName = `spill-20200101T0000002${idx}Z-batchlist-r${idx}.jsonl`
      const bkName = `spill-20200101T0000003${idx}Z-batchlist-b${idx}.jsonl`
      const cText = packFiles([dlLine('spill', null, `BATCH_ROW_${idx}`)], pName)[0]!
      const repText = packFiles([dlLine('spill', `dl:${cName}#0`, `BATCH_ROW_${idx}`, `${cName}#0`)], pName)[0]!
      const bkText = packFiles([dlLine('spill', `dl:${cName}#0`, `BATCH_ROW_${idx}`, `${cName}#0`)])[0]!
      h.files.set(`${PART_DIR}/${cName}`, '')
      h.files.set(`${PART_DIR}/${repName}`, repText)
      h.files.set(`${PART_DIR}/${bkName}`, bkText)
      h.files.set(
        `${PART_DIR}/outcome-done-bg${idx}g-${bkName}`,
        sealFile(
          `${JSON.stringify({
            size: utf8Length(bkText),
            sending: true,
            by: `bg${idx}g`,
            stagedFor: pName,
            stagedForSize: pSize,
            replaces: cName,
            backup: true,
            backupForSize: utf8Length(cText),
            backupForFnv1a: fnv1a(cText),
            backupFnv1a: fnv1a(bkText),
            attempt: 'att-batch',
          })}\n`,
        ),
      )
      adopted.push(repName)
      reconciled.push({ name: cName, size: utf8Length(cText), fnv1a: fnv1a(cText) })
      deliverableRefs.push({ name: repName, size: utf8Length(repText), fnv1a: fnv1a(repText), replaces: cName })
      backupFiles.push({
        name: bkName,
        size: utf8Length(bkText),
        fnv1a: fnv1a(bkText),
        replaces: cName,
        replacesSize: utf8Length(cText),
        replacesFnv1a: fnv1a(cText),
      })
    }
    h.store.set(`replayed:v2:${TABLE}/${pName}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pText),
      waits: true,
      seq: 4,
      files: adopted,
      written: adopted.map(() => true),
      adopted,
      reconciled,
      deliverableRefs,
      backupFiles,
      attempts: ['att-batch'],
    })
    // Fail retired mark so only resumed writeOut's guard/backup verification runs on pName.
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before retired mark')
      if (p === `${PART_DIR}/${pName}` && text === '') throw new Error('stopped before truncating parent')
    })
    let listDirCalls = 0
    h.setListDir(async dir => {
      if (dir === PART_DIR) listDirCalls += 1
    })
    let backupLeaseWrites = 0
    h.setStoreSet(async k => {
      if (k.startsWith(`lease:${TABLE}/spill-`) && k.includes('-batchlist-b')) backupLeaseWrites += 1
    })
    await h.newCurrent(`cur-batchlist-${N}`).backfill(['retry'], 'auto')
    h.setListDir(null)
    h.setStoreSet(null)
    // Every one of the N predecessor backups must actually be leased & verified (not skipped via invalid adopted[]).
    expect(backupLeaseWrites).toBe(N)
    for (const bk of backupFiles) {
      expect(h.store.get(`lease:${TABLE}/${bk.name}`)).toBeUndefined()
    }
    const v2After = h.store.get(`replayed:v2:${TABLE}/${pName}`) as { backupFiles: { name: string }[] }
    expect(v2After.backupFiles.length).toBe(N)
    return listDirCalls
  }
  const callsFor4 = await measureBatch(4)
  const callsFor12 = await measureBatch(12)
  // Batched verification must be strictly O(1) in directory listings regardless of backup count.
  expect(callsFor12).toBe(callsFor4)
  expect(callsFor12).toBeLessThanOrEqual(8)
})

test('interop: v1SkippedBackup survives 0.1.3 advance stopping before retirement, reports backup write failure with held parent lease, and reuses leased backup without duplication', async () => {
  // Arm 1: 0.1.3 advances stale v1 to written: [true, true] (dropping sourceFnv1a) and
  // stops right before retirement -> 0.1.4 auto retires P_gen2 WITHOUT certifying P_gen2's
  // digest, preserving the staged v1SkippedBackup so NEW_A is delivered exactly once.
  {
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-v1adv-stop-p.jsonl'
    const c1Name = 'rejected-20200101T000000002Z-v1adv-stop-c1.jsonl'
    const c2Name = 'spill-20200101T000000003Z-v1adv-stop-c2.jsonl'
    const pPath = `${PART_DIR}/${pName}`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('spill', null, 'OLD_B')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('spill', null, 'NEW_B')])[0]!
    expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
    h.files.set(pPath, pGen2)
    h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'RW',
      reasons: ['bad row'],
      refusals: [0],
      size: utf8Length(pGen1),
      sourceFnv1a: fnv1a(pGen1),
      waits: true,
      seq: 2,
      files: [c1Name, c2Name],
      written: [true, false],
    })
    h.store.set(`lease:${TABLE}/${c1Name}`, { by: 'child-owner', until: h.io.now() + 5 * 60 * 1000 })

    // Pass 1 (0.1.4 auto): stages v1skip-* stash for NEW_A and holds P_gen2.
    await h.newCurrent('cur-v1adv-1').backfill(['spill', 'retry', 'rejected'], 'auto')
    const stagedStashes = [...h.files.entries()].filter(
      ([k, v]) => k.startsWith(`${PART_DIR}/v1skip-`) && k.endsWith(`-${pName}`) && v.includes('NEW_A') && !v.includes('NEW_B'),
    )
    expect(stagedStashes.length).toBe(1)

    // Arm 1b: a foreign lease on the staged v1skip-* stash must NOT make
    // the next 0.1.4 hold pass stage a second duplicate stash.
    const stagedStashName = stagedStashes[0]![0].slice(`${PART_DIR}/`.length)
    h.store.set(`lease:${TABLE}/${stagedStashName}`, { by: 'other-scanner', until: h.io.now() + 5 * 60 * 1000 })
    await h.newCurrent('cur-v1adv-1b').backfill(['spill', 'retry', 'rejected'], 'auto')
    const stagedStashesAfterLease = [...h.files.entries()].filter(
      ([k, v]) => k.startsWith(`${PART_DIR}/v1skip-`) && k.endsWith(`-${pName}`) && v.includes('NEW_A') && !v.includes('NEW_B'),
    )
    expect(stagedStashesAfterLease.length).toBe(1)
    h.store.delete(`lease:${TABLE}/${stagedStashName}`)

    // Pass 2 (0.1.3 auto): writes c2Name (NEW_B) and advances v1 to written: [true, true]
    // (dropping sourceFnv1a!), then stops right before writing P's retired done mark / truncating P.
    h.setWrite(async (p, text) => {
      if ((p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) || (p === pPath && text === '')) {
        throw new Error('0.1.3 stopped before retirement')
      }
    })
    await h.newDist('dist-v1adv-1').backfill(['spill', 'retry'], 'auto')
    expect(h.files.get(pPath)).toBe(pGen2)
    expect(h.files.get(`${PART_DIR}/${c2Name}`)?.includes('NEW_B')).toBe(true)
    const v1AfterDist = h.store.get(`replayed:${TABLE}/${pName}`) as { sourceFnv1a?: string; written?: boolean[] }
    expect(v1AfterDist.sourceFnv1a).toBeUndefined()
    expect(v1AfterDist.written).toEqual([true, true])

    // Pass 3 (0.1.4 auto): resumes digest-less v1, retires P_gen2 WITHOUT certifying fnv1a(pGen2),
    // keeps v1SkippedBackup alive, and delivers NEW_A + NEW_B (and OLD_A after lease expiry).
    h.setWrite(null)
    await h.newCurrent('cur-v1adv-2').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-v1adv-3').backfill(['spill', 'retry'], 'auto')
    expect(h.files.get(pPath)).toBe('')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    h.advance(15 * 60 * 1000)
    await h.newCurrent('cur-v1adv-4').backfill(['spill', 'retry', 'rejected'], 'command')
    expect(h.count('OLD_A')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 2: Write failure inside stageV1SkippedBackups surfaces report.error and keeps the
  // parent lease so an immediate 0.1.3 auto pass cannot preempt P_gen2 and lose NEW_A.
  {
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-v1fail-p.jsonl'
    const c1Name = 'rejected-20200101T000000002Z-v1fail-c1.jsonl'
    const c2Name = 'spill-20200101T000000003Z-v1fail-c2.jsonl'
    const pPath = `${PART_DIR}/${pName}`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('spill', null, 'OLD_B')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('spill', null, 'NEW_B')])[0]!
    h.files.set(pPath, pGen2)
    h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'RW',
      reasons: ['bad row'],
      refusals: [0],
      size: utf8Length(pGen1),
      sourceFnv1a: fnv1a(pGen1),
      waits: true,
      seq: 2,
      files: [c1Name, c2Name],
      written: [true, false],
    })
    h.store.set(`lease:${TABLE}/${c1Name}`, { by: 'child-owner', until: h.io.now() + 5 * 60 * 1000 })

    // Fail the stash write inside stageV1SkippedBackups.
    h.setWrite(async (p, text) => {
      if (p.startsWith(`${PART_DIR}/v1skip-`) && text.includes('NEW_A')) {
        throw new Error('ENOSPC writing v1SkippedBackup')
      }
    })
    const rErr = await h.newCurrent('cur-v1fail-1').backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(rErr.error ?? '').toContain('ENOSPC')
    // Parent lease must remain held so 0.1.3 auto cannot immediately grab P_gen2 and drop NEW_A!
    const keptLease = h.store.get(`lease:${TABLE}/${pName}`) as { by?: string; until?: number } | undefined
    expect(keptLease?.by).toBe('cur-v1fail-1')
    expect((keptLease?.until ?? 0) > h.io.now()).toBe(true)

    h.setWrite(null)
    await h.newDist('dist-v1fail-preempt').backfill(['spill', 'retry'], 'auto')
    expect(h.files.get(pPath)).toBe(pGen2)
    expect(h.count('NEW_B')).toBe(0)

    // Once disk error clears, the same 0.1.4 session stages the stash and releases the lease cleanly.
    const rOk = await h.newCurrent('cur-v1fail-1').backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(rOk.error).toBeNull()
    expect(h.store.get(`lease:${TABLE}/${pName}`)).toBeUndefined()
    const stagedStashes = [...h.files.entries()].filter(
      ([k, v]) => k.startsWith(`${PART_DIR}/v1skip-`) && k.endsWith(`-${pName}`) && v.includes('NEW_A') && !v.includes('NEW_B'),
    )
    expect(stagedStashes.length).toBe(1)
  }
})

test('interop: Phase 4 leases and rechecks reused disk candidate replay slots before truncating old backup', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  for (const poisonMode of ['v1-store-record', 'done-mark-file'] as const) {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-p4-reuse-${poisonMode}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-p4-reuse-${poisonMode}-c1.jsonl`
    const bOldName = `spill-20200101T000000003Z-p4-reuse-${poisonMode}-old.jsonl`
    const bReuseName = `spill-20200101T000000004Z-p4-reuse-${poisonMode}-cand.jsonl`
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_P4_REUSE')], pName)[0]!
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const bOldText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4_REUSE', `${c1Name}#1`)], c1Name)[0]!
    const bReuseText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4_REUSE', `${c1Name}#1`)])[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${bOldName}`, bOldText)
    h.files.set(`${PART_DIR}/${bReuseName}`, bReuseText)
    for (const [bName, bText, byMark] of [
      [bOldName, bOldText, 'old9g'],
      [bReuseName, bReuseText, 'cand9g'],
    ] as const) {
      h.files.set(
        `${PART_DIR}/outcome-done-${byMark}-${bName}`,
        sealFile(
          `${JSON.stringify({
            size: utf8Length(bText),
            sending: true,
            by: byMark,
            stagedFor: pName,
            stagedForSize: pSize,
            replaces: c1Name,
            backup: true,
            backupForSize: c1Size,
            backupForFnv1a: fnv1a(c1Text),
            backupFnv1a: fnv1a(bText),
            attempt: `att-${byMark}`,
          })}\n`,
        ),
      )
    }
    // Force standalone packing for c1Name via a different-size done mark on c1Name.
    h.files.set(
      `${PART_DIR}/outcome-done-prev9-${c1Name}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })

    // Inject a legacy outcome (store record or retired done mark on disk) onto bReuseName
    // right after stageMissingParts leases and reads it (before Phase 4 truncates bOldName).
    let poisonedReuseCandidate = false
    let sawLeaseOnReuseCandidate = false
    h.setStoreSet(async (k, v) => {
      if (k === `lease:${TABLE}/${bReuseName}`) {
        const lease = v as { by?: string; holder?: string; until?: number } | undefined
        if (lease?.by === `cur-p4-reuse-${poisonMode}-1` && typeof lease.holder === 'string' && lease.holder !== '' && (lease.until ?? 0) > h.io.now()) {
          sawLeaseOnReuseCandidate = true
        }
      }
    })
    h.setRead(async p => {
      if (sawLeaseOnReuseCandidate && !poisonedReuseCandidate && p === `${PART_DIR}/${bReuseName}`) {
        poisonedReuseCandidate = true
        if (poisonMode === 'v1-store-record') {
          h.store.set(`replayed:${TABLE}/${bReuseName}`, {
            fates: 'LL',
            reasons: [],
            refusals: [],
            size: utf8Length(bReuseText),
            waits: false,
            seq: 1,
            files: [],
            written: [],
          })
        } else {
          h.files.set(
            `${PART_DIR}/outcome-done-leg013-${bReuseName}`,
            sealFile(
              `${JSON.stringify({
                fates: 'LL',
                reasons: [],
                refusals: [],
                size: utf8Length(bReuseText),
                waits: false,
                seq: 1,
                files: [],
                written: [],
                retired: true,
                retiredAt: h.io.now(),
              })}\n`,
            ),
          )
        }
      }
      return undefined
    })

    await h.newCurrent(`cur-p4-reuse-${poisonMode}-1`).backfill(['retry'], 'force')
    expect(sawLeaseOnReuseCandidate).toBe(true)
    expect(poisonedReuseCandidate).toBe(true)
    // Phase 4 must have rechecked bReuseName's replay slots under lease and aborted WITHOUT truncating bOldName!
    expect(h.files.get(`${PART_DIR}/${bOldName}`)).toBe(bOldText)
    expect(h.store.get(`lease:${TABLE}/${bReuseName}`)).toBeUndefined()

    // Next pass skips the now-unclean bReuseName, stages a clean standalone backup, truncates bOldName,
    // and delivers C1_P4_REUSE exactly once.
    h.setRead(null)
    h.setStoreSet(null)
    await h.newCurrent(`cur-p4-reuse-${poisonMode}-2`).backfill(['spill', 'retry'], 'force')
    await h.newCurrent(`cur-p4-reuse-${poisonMode}-3`).backfill(['spill', 'retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${bOldName}`)).toBe('')
    expect(h.count('C1_P4_REUSE')).toBe(1)
  }
})

test('interop: empty synthesized replacement never re-submits parent-rejected row while rejected file stays parked', async () => {
  const idA = 'a'.repeat(32)
  const idRej = 'r'.repeat(32)
  for (const arm of ['live-orig', 'empty-orig-backup', 'empty-orig-with-deferred-pending-sibling'] as const) {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-emptrep-${arm}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-emptrep-${arm}-c1.jsonl`
    const c2Name = `spill-20200101T000000003Z-emptrep-${arm}-c2.jsonl`
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idRej, 'R_OVERLAP')])[0]!
    const c1Text = packFiles([dlLine('spill', idRej, 'R_OVERLAP'), dlLine('spill', null, 'C1_UNIQUE')], pName)[0]!
    const c2Text = packFiles([dlLine('spill', idRej, 'R_OVERLAP'), dlLine('spill', null, 'C2_UNIQUE')], pName)[0]!
    const pSize = utf8Length(pText)
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    const childNames = arm === 'empty-orig-with-deferred-pending-sibling' ? [c1Name, c2Name] : [c1Name]
    if (arm === 'empty-orig-with-deferred-pending-sibling') {
      h.files.set(`${PART_DIR}/${c2Name}`, c2Text)
    }
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: true,
      seq: 5,
      files: childNames,
      written: childNames.map(() => true),
    })

    let rOverlapAttempts = 0
    h.setFetch(async tags => {
      if (tags.includes('R_OVERLAP')) {
        rOverlapAttempts += 1
        const idx = tags.indexOf('R_OVERLAP')
        return {
          status: 200,
          text: JSON.stringify({
            insertErrors: [{ index: idx, errors: [{ reason: 'invalid', message: 'schema refusal' }] }],
          }),
        }
      }
      return null
    })
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before retired mark')
      if (p === `${PART_DIR}/${pName}` && text === '') throw new Error('stopped before truncating parent')
    })

    // Pass 1 (0.1.4 force): refuses R_OVERLAP into rejected-* file, reconciles child(ren) into rep(s), stops before markDone.
    await h.newCurrent(`cur-emptrep-${arm}-1`).backfill(['spill', 'retry'], 'force')
    expect(rOverlapAttempts).toBe(1)
    const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
      files: string[]
      adopted: string[]
      deliverableRefs: { name: string; replaces?: string }[]
      backupFiles: { name: string; replaces: string }[]
    }
    const rep1Name = v2.deliverableRefs.find(d => d.replaces === c1Name)!.name
    const rejFileName = v2.files.find(f => f.startsWith('rejected-'))!
    expect(rejFileName).not.toBeUndefined()
    expect(h.files.get(`${PART_DIR}/${rejFileName}`)?.includes('R_OVERLAP')).toBe(true)
    expect(h.files.get(`${PART_DIR}/${rep1Name}`)?.includes('C1_UNIQUE')).toBe(true)
    expect(h.files.get(`${PART_DIR}/${rep1Name}`)?.includes('R_OVERLAP')).toBe(false)

    // Empty rep1Name unsent (and in Arm 2 / Arm 3 also empty c1Name so recovery must come from bk1).
    h.files.set(`${PART_DIR}/${rep1Name}`, '')
    if (arm !== 'live-orig') {
      h.files.set(`${PART_DIR}/${c1Name}`, '')
    }
    if (arm === 'empty-orig-with-deferred-pending-sibling') {
      const rep2Name = v2.deliverableRefs.find(d => d.replaces === c2Name)!.name
      // Empty rep2Name while c2Name stays live, and hold c2Name under a foreign lease so Phase 3
      // defers c2Name AFTER recording v2 with BOTH pendingReconcile: [c2Name] and emitRetiredAccountedKeys: true.
      h.files.set(`${PART_DIR}/${rep2Name}`, '')
      h.store.set(`lease:${TABLE}/${c2Name}`, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })
      h.setWrite(null)
      await h.newCurrent(`cur-emptrep-${arm}-2`).backfill(['spill', 'retry'], 'auto')
      expect(h.files.get(`${PART_DIR}/${pName}`)).toBe(pText)
      const v2Deferred = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
        pendingReconcile?: { name: string }[]
        emitRetiredAccountedKeys?: boolean
      }
      expect(v2Deferred.pendingReconcile?.some(p => p.name === c2Name)).toBe(true)
      expect(v2Deferred.emitRetiredAccountedKeys).toBe(true)
      // Clear foreign lease on c2Name and finish recovery in a fresh session (resuming v2 with pendingReconcile non-empty!).
      h.store.delete(`lease:${TABLE}/${c2Name}`)
      await h.newCurrent(`cur-emptrep-${arm}-3`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-emptrep-${arm}-4`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('C1_UNIQUE')).toBe(1)
      expect(h.count('C2_UNIQUE')).toBe(1)
      expect(rOverlapAttempts).toBe(1)
      expect(h.files.get(`${PART_DIR}/${rejFileName}`)?.includes('R_OVERLAP')).toBe(true)
      expect(h.liveDataFiles()).toEqual([`${PART_DIR}/${rejFileName}`])
      continue
    }

    // Pass 2 + 3 (0.1.4 auto): recovers C1_UNIQUE exactly once WITHOUT re-submitting R_OVERLAP while rejected-* stays parked!
    h.setWrite(null)
    await h.newCurrent(`cur-emptrep-${arm}-2`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-emptrep-${arm}-3`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('C1_UNIQUE')).toBe(1)
    expect(rOverlapAttempts).toBe(1)
    expect(h.files.get(`${PART_DIR}/${rejFileName}`)?.includes('R_OVERLAP')).toBe(true)
    expect(h.liveDataFiles()).toEqual([`${PART_DIR}/${rejFileName}`])
  }
})

test('interop: Phase 4 checks kept backup leases before final read and lease confirmation so a lease move plus same-size swap during kept-lease check never truncates newer generation', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  for (const mode of ['swap-same-size-and-lease', 'lease-move-only'] as const) {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-p4kwin-${mode}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-p4kwin-${mode}-c1.jsonl`
    const bOldName = `spill-20200101T000000003Z-p4kwin-${mode}-old.jsonl`
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
    const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_P4K_OLD')], pName)[0]!
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const bOldText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4K_OLD', `${c1Name}#1`)], c1Name)[0]!
    const bNewGenText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4K_NEW', `${c1Name}#1`)], c1Name)[0]!
    expect(utf8Length(bNewGenText)).toBe(utf8Length(bOldText))
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${bOldName}`, bOldText)
    h.files.set(
      `${PART_DIR}/outcome-done-oldk1g-${bOldName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bOldText),
          sending: true,
          by: 'oldk1g',
          stagedFor: pName,
          stagedForSize: pSize,
          replaces: c1Name,
          backup: true,
          backupForSize: c1Size,
          backupForFnv1a: fnv1a(c1Text),
          backupFnv1a: fnv1a(bOldText),
          attempt: 'old-p4k',
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-prevk1-${c1Name}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })

    let keptName = ''
    let oldLeaseClaimed = false
    let injectedDuringKeptLeaseCheck = false
    h.setWrite(async (p, text) => {
      if (p.includes('/spill-') && !p.includes('/outcome') && text.includes('C1_P4K_OLD') && !text.includes(`"parent":"${c1Name}"`)) {
        keptName = p.slice(`${PART_DIR}/`.length)
      }
    })
    h.setStoreSet(async k => {
      if (k === `lease:${TABLE}/${bOldName}`) oldLeaseClaimed = true
    })
    h.setStoreGet(async k => {
      if (oldLeaseClaimed && keptName !== '' && !injectedDuringKeptLeaseCheck && k === `lease:${TABLE}/${keptName}`) {
        injectedDuringKeptLeaseCheck = true
        h.store.set(`lease:${TABLE}/${bOldName}`, { by: 'foreign-owner', holder: 'fh', until: h.io.now() + 5 * 60 * 1000 })
        if (mode === 'swap-same-size-and-lease') {
          h.files.set(`${PART_DIR}/${bOldName}`, bNewGenText)
        }
      }
    })

    await h.newCurrent(`cur-p4k-${mode}-1`).backfill(['retry'], 'force')
    expect(keptName).not.toBe('')
    expect(oldLeaseClaimed).toBe(true)
    expect(injectedDuringKeptLeaseCheck).toBe(true)
    // Neither mode may truncate bOldName or overwrite the foreign session's lease.
    expect(h.files.get(`${PART_DIR}/${bOldName}`)).toBe(mode === 'swap-same-size-and-lease' ? bNewGenText : bOldText)
    const remainingLease = h.store.get(`lease:${TABLE}/${bOldName}`) as { by?: string; holder?: string } | undefined
    expect(remainingLease?.by).toBe('foreign-owner')
    expect(remainingLease?.holder).toBe('fh')
  }
})

test('interop: sibling retirement mark published during the second child sweep repacks that sibling standalone before dispatch', async () => {
  const idA = 'a'.repeat(32)
  const idB = 'b'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'retry-20200101T000000001Z-sib-sweep2-p.jsonl'
  const c1Name = 'spill-20200101T000000002Z-sib-sweep2-c1.jsonl'
  const c2Name = 'spill-20200101T000000003Z-sib-sweep2-c2.jsonl'
  const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
  const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_SIBR2')], pName)[0]!
  const c2Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C2_SIBR2')], pName)[0]!
  const pSize = utf8Length(pText)
  const c2Size = utf8Length(c2Text)
  const v1Key = `replayed:${TABLE}/${pName}`
  const v2Key = `replayed:v2:${TABLE}/${pName}`
  h.files.set(`${PART_DIR}/${pName}`, pText)
  h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
  h.files.set(`${PART_DIR}/${c2Name}`, c2Text)
  h.store.set(v1Key, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
  h.store.set(v2Key, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name, c2Name], written: [true, true] })

  let c2BackupStaged = false
  let postStageC1Reads = 0
  let injectedDuringSecondSweep = false
  let sawParentFetch = false
  let c2StandaloneAtFetch = false
  h.setWrite(async (p, text) => {
    if (p.includes('/outcome2-')) throw new Error('crash before record file')
    if (p.includes('/spill-') && !p.includes('/outcome') && text.includes('C2_SIBR2') && text.includes(`"parent":"${c2Name}"`)) {
      c2BackupStaged = true
    }
  })
  h.setRead(async p => {
    if (c2BackupStaged && p === `${PART_DIR}/${c1Name}`) {
      postStageC1Reads += 1
      // Read 1 is Phase 3a; Read 2 is the second child sweep after Phase 3b's first listing.
      if (postStageC1Reads === 2 && !injectedDuringSecondSweep) {
        injectedDuringSecondSweep = true
        h.files.set(
          `${PART_DIR}/outcome-done-late3-${c2Name}`,
          sealFile(
            `${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c2Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`,
          ),
        )
      }
    }
    return undefined
  })
  h.setStoreSet(async k => {
    if (k === v1Key || k === v2Key) throw new Error('crash before record')
  })
  h.setStoreDelete(async k => {
    if (k === v1Key) throw new Error('v1 stuck')
  })
  h.setFetch(async tags => {
    if (tags.includes('A')) {
      sawParentFetch = true
      const c2LiveAtFetch = [...h.files.entries()].filter(
        ([k, v]) =>
          k.includes('/spill-') &&
          !k.includes('/outcome') &&
          !k.endsWith(`/${c1Name}`) &&
          !k.endsWith(`/${c2Name}`) &&
          v !== '' &&
          v.includes('C2_SIBR2'),
      )
      c2StandaloneAtFetch = c2LiveAtFetch.length === 1 && !c2LiveAtFetch[0]![1].includes(`"parent":"${c2Name}"`)
    }
    return null
  })

  await h.newCurrent('cur-sibr2-1').backfill(['retry'], 'force')
  expect(injectedDuringSecondSweep).toBe(true)
  expect(sawParentFetch).toBe(true)
  expect(c2StandaloneAtFetch).toBe(true)
  const liveBackups = [...h.files.entries()].filter(
    ([k, v]) => k.includes('/spill-') && !k.includes('/outcome') && !k.endsWith(`/${c1Name}`) && !k.endsWith(`/${c2Name}`) && v !== '',
  )
  const c1LiveBk = liveBackups.filter(([, v]) => v.includes('C1_SIBR2'))
  const c2LiveBk = liveBackups.filter(([, v]) => v.includes('C2_SIBR2'))
  expect(c1LiveBk.length).toBe(1)
  expect(c1LiveBk[0]![1].includes(`"parent":"${c1Name}"`)).toBe(true)
  expect(c2LiveBk.length).toBe(1)
  expect(c2LiveBk[0]![1].includes(`"parent":"${c2Name}"`)).toBe(false)

  h.setWrite(null)
  h.setRead(null)
  h.setStoreSet(null)
  h.setStoreDelete(null)
  h.setFetch(null)
  h.advance(15 * 60 * 1000)
  await h.newDist('dist-sibr2-1').backfill(['spill', 'retry'], 'force')
  await h.newCurrent('cur-sibr2-2').backfill(['spill', 'retry'], 'auto')
  await h.newCurrent('cur-sibr2-3').backfill(['spill', 'retry'], 'auto')
  expect(h.count('C1_SIBR2') >= 1).toBe(true)
  expect(h.count('C2_SIBR2')).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: repairing one missing multi-part replacement subtracts surviving or delivered sibling part rows across both live-orig and backup recovery', async () => {
  const idA = 'a'.repeat(32)
  const idRej = 'r'.repeat(32)
  for (const arm of [
    'live-orig-surviving-sibling',
    'empty-orig-backup-surviving-sibling',
    'empty-orig-backup-delivered-sibling',
    'empty-orig-backup-then-surviving-sibling-emptied-unsent',
    'cascading-both-parts-emptied-after-deferral',
  ] as const) {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-mpart-${arm}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-mpart-${arm}-c1.jsonl`
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idRej, 'R_OVERLAP')])[0]!
    // Child carries 1 overlapping refused row plus 2 unique rows of distinct kinds (spill + retry),
    // causing Phase 3 to synthesize TWO replacement parts (`repSpill` and `repRetry`) for `c1Name`.
    const c1Text = packFiles(
      [dlLine('spill', idRej, 'R_OVERLAP'), dlLine('spill', null, 'C1_PART1'), dlLine('retry', null, 'C1_PART2')],
      pName,
    )[0]!
    const pSize = utf8Length(pText)
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })

    let rOverlapAttempts = 0
    h.setFetch(async tags => {
      if (tags.includes('R_OVERLAP')) {
        rOverlapAttempts += 1
        const idx = tags.indexOf('R_OVERLAP')
        return {
          status: 200,
          text: JSON.stringify({
            insertErrors: [{ index: idx, errors: [{ reason: 'invalid', message: 'schema refusal' }] }],
          }),
        }
      }
      return null
    })
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before retired mark')
      if (p === `${PART_DIR}/${pName}` && text === '') throw new Error('stopped before truncating parent')
    })

    await h.newCurrent(`cur-mpart-${arm}-1`).backfill(['spill', 'retry'], 'force')
    expect(rOverlapAttempts).toBe(1)
    const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
      files: string[]
      deliverableRefs: { name: string; size: number; fnv1a: string; replaces?: string; rowKeys?: string[] }[]
    }
    const c1Reps = v2.deliverableRefs.filter(d => d.replaces === c1Name && d.name !== c1Name)
    expect(c1Reps.length).toBe(2)
    const repPart1 = c1Reps.find(d => h.files.get(`${PART_DIR}/${d.name}`)?.includes('C1_PART1'))!
    const repPart2 = c1Reps.find(d => h.files.get(`${PART_DIR}/${d.name}`)?.includes('C1_PART2'))!
    expect(repPart1).not.toBeUndefined()
    expect(repPart2).not.toBeUndefined()
    expect(repPart1.rowKeys?.length).toBe(1)
    expect(repPart2.rowKeys?.length).toBe(1)
    const rejFileName = v2.files.find(f => f.startsWith('rejected-'))!

    // Empty part 1 unsent while part 2 survives (or is already delivered in arm 3).
    h.files.set(`${PART_DIR}/${repPart1.name}`, '')
    if (arm === 'empty-orig-backup-delivered-sibling') {
      // Simulate part 2 already delivered by 0.1.4 with matching sourceFnv1a retired done mark.
      h.files.set(`${PART_DIR}/${repPart2.name}`, '')
      h.files.set(
        `${PART_DIR}/outcome-done-deliv2-${repPart2.name}`,
        sealFile(
          `${JSON.stringify({
            fates: 'L',
            reasons: [],
            refusals: [],
            size: repPart2.size,
            sourceFnv1a: repPart2.fnv1a,
            waits: false,
            seq: 1,
            files: [],
            written: [],
            retired: true,
            retiredAt: h.io.now(),
          })}\n`,
        ),
      )
      h.files.set(`${PART_DIR}/${c1Name}`, '')
    } else if (arm === 'empty-orig-backup-surviving-sibling') {
      h.files.set(`${PART_DIR}/${c1Name}`, '')
    } else if (arm === 'empty-orig-backup-then-surviving-sibling-emptied-unsent') {
      // Both repPart1 and c1 are emptied unsent before P retires while repPart2 is still live.
      // P retires (recording repPart2 dynamically in retired deliverableRefs, NOT baking C1_PART2
      // into retired accountedKeys). Then repPart2 ALSO gets emptied unsent before bk_c1 runs:
      // bk_c1 must recover BOTH C1_PART1 and C1_PART2 (zero data loss) while still skipping R_OVERLAP.
      h.files.set(`${PART_DIR}/${c1Name}`, '')
      h.setWrite(null)
      // Lease repPart2 and run a full ['spill', 'retry'] pass: P retires, and bk_c1 MUST hold while
      // live sibling repPart2 is undelivered (never subtracting live repPart2 and emptying itself early).
      h.store.set(`lease:${TABLE}/${repPart2.name}`, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })
      await h.newCurrent(`cur-mpart-${arm}-2`).backfill(['spill', 'retry'], 'auto')
      expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
      expect(h.count('C1_PART1')).toBe(0)
      expect(h.count('C1_PART2')).toBe(0)
      // Now repPart2 is emptied unsent after P already retired!
      h.store.delete(`lease:${TABLE}/${repPart2.name}`)
      h.files.set(`${PART_DIR}/${repPart2.name}`, '')
      await h.newCurrent(`cur-mpart-${arm}-3`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('C1_PART1')).toBe(1)
      expect(h.count('C1_PART2')).toBe(1)
      expect(rOverlapAttempts).toBe(1)
      expect(h.files.get(`${PART_DIR}/${rejFileName}`)?.includes('R_OVERLAP')).toBe(true)
      expect(h.liveDataFiles()).toEqual([`${PART_DIR}/${rejFileName}`])
      continue
    } else if (arm === 'cascading-both-parts-emptied-after-deferral') {
      // Hold c1Name under a foreign lease so Pass 2 queues c1Name into pendingReconcile and defers,
      // then empty repPart2 too before Pass 3 so Pass 3 must regenerate BOTH C1_PART1 and C1_PART2.
      h.store.set(`lease:${TABLE}/${c1Name}`, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })
      h.setWrite(null)
      await h.newCurrent(`cur-mpart-${arm}-2`).backfill(['spill', 'retry'], 'auto')
      expect(h.files.get(`${PART_DIR}/${pName}`)).toBe(pText)
      h.files.set(`${PART_DIR}/${repPart2.name}`, '')
      h.store.delete(`lease:${TABLE}/${c1Name}`)
      await h.newCurrent(`cur-mpart-${arm}-3`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-mpart-${arm}-4`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('C1_PART1')).toBe(1)
      expect(h.count('C1_PART2')).toBe(1)
      expect(rOverlapAttempts).toBe(1)
      expect(h.liveDataFiles()).toEqual([`${PART_DIR}/${rejFileName}`])
      continue
    }

    h.setWrite(null)
    await h.newCurrent(`cur-mpart-${arm}-2`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-mpart-${arm}-3`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('C1_PART1')).toBe(1)
    expect(h.count('C1_PART2')).toBe(arm === 'empty-orig-backup-delivered-sibling' ? 0 : 1)
    expect(rOverlapAttempts).toBe(1)
    expect(h.files.get(`${PART_DIR}/${rejFileName}`)?.includes('R_OVERLAP')).toBe(true)
    expect(h.liveDataFiles()).toEqual([`${PART_DIR}/${rejFileName}`])
  }
})

test('interop: 0.1.3 force cannot deliver v1skip-* stash while parent is leased by another session, and 0.1.4 delivers NEW_A exactly once after lease expiry', async () => {
  const h = makeInteropHarness()
  const pName = 'spill-20200101T000000001Z-v1force-lease-p.jsonl'
  const c1Name = 'rejected-20200101T000000002Z-v1force-lease-c1.jsonl'
  const c2Name = 'spill-20200101T000000003Z-v1force-lease-c2.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('spill', null, 'OLD_B')])[0]!
  const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('spill', null, 'NEW_B')])[0]!
  expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
  h.files.set(pPath, pGen2)
  h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
  h.store.set(`replayed:${TABLE}/${pName}`, {
    fates: 'RW',
    reasons: ['bad row'],
    refusals: [0],
    size: utf8Length(pGen1),
    sourceFnv1a: fnv1a(pGen1),
    waits: true,
    seq: 2,
    files: [c1Name, c2Name],
    written: [true, false],
  })
  h.store.set(`lease:${TABLE}/${c1Name}`, { by: 'child-owner', until: h.io.now() + 5 * 60 * 1000 })

  // Pass 1 (0.1.4 auto): stages v1skip-* stash outside 0.1.3's replay namespace and holds P_gen2.
  await h.newCurrent('cur-v1force-1').backfill(['spill', 'retry', 'rejected'], 'auto')
  const stashes = [...h.files.entries()].filter(
    ([k, v]) => k.startsWith(`${PART_DIR}/v1skip-`) && k.endsWith(`-${pName}`) && v.includes('NEW_A'),
  )
  expect(stashes.length).toBe(1)

  // Another session holds P_gen2's lease while 0.1.3 runs `/bqaa-backfill force`.
  h.store.set(`lease:${TABLE}/${pName}`, { by: 'other-session', until: h.io.now() + 5 * 60 * 1000 })
  await h.newDist('dist-v1force-1').backfill(['spill', 'retry', 'rejected'], 'force')
  expect(h.count('NEW_A')).toBe(0)
  expect(h.count('NEW_B')).toBe(0)
  expect(h.files.get(stashes[0]![0])?.includes('NEW_A')).toBe(true)

  // After leases expire, 0.1.4 drains c1 and P_gen2 cleanly, sending NEW_A exactly once and dropping the stash.
  h.advance(15 * 60 * 1000)
  await h.newCurrent('cur-v1force-2').backfill(['spill', 'retry', 'rejected'], 'command')
  await h.newCurrent('cur-v1force-3').backfill(['spill', 'retry', 'rejected'], 'auto')
  expect(h.count('OLD_A')).toBe(1)
  expect(h.count('NEW_A')).toBe(1)
  expect(h.count('NEW_B')).toBe(1)
  expect(h.files.get(stashes[0]![0])).toBe('')
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: interrupted 0.1.3 advance on 3-part checkpoint [true,true,false] completes automatically on 0.1.4 auto without manual force', async () => {
  const h = makeInteropHarness()
  const pName = 'spill-20200101T000000001Z-v1adv3-p.jsonl'
  const c1Name = 'rejected-20200101T000000002Z-v1adv3-c1.jsonl'
  const c2Name = 'spill-20200101T000000003Z-v1adv3-c2.jsonl'
  const c3Name = 'retry-20200101T000000004Z-v1adv3-c3.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('spill', null, 'OLD_B'), dlLine('retry', null, 'OLD_C')])[0]!
  const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('spill', null, 'NEW_B'), dlLine('retry', null, 'NEW_C')])[0]!
  expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
  h.files.set(pPath, pGen2)
  h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
  h.store.set(`replayed:${TABLE}/${pName}`, {
    fates: 'RWW',
    reasons: ['bad row'],
    refusals: [0],
    size: utf8Length(pGen1),
    sourceFnv1a: fnv1a(pGen1),
    waits: true,
    seq: 2,
    files: [c1Name, c2Name, c3Name],
    written: [true, false, false],
  })
  h.store.set(`lease:${TABLE}/${c1Name}`, { by: 'child-owner', until: h.io.now() + 5 * 60 * 1000 })

  // Pass 1 (0.1.4 auto): stages v1skip-* stash for NEW_A with c1's earlier-gen fingerprint and holds P_gen2.
  const r1 = await h.newCurrent('cur-v1adv3-1').backfill(['spill', 'retry', 'rejected'], 'auto')
  expect(r1.error).toBeNull()
  expect(r1.held ?? '').toContain(c1Name)

  // Pass 2 (0.1.3 auto): writes c2 (NEW_B) and advances v1 to [true,true,false] (dropping sourceFnv1a), then fails before writing c3.
  h.setWrite(async p => {
    if (p === `${PART_DIR}/${c3Name}`) throw new Error('0.1.3 stopped before writing c3')
  })
  await h.newDist('dist-v1adv3-1').backfill(['spill', 'retry'], 'auto')
  expect(h.files.get(pPath)).toBe(pGen2)
  expect(h.files.get(`${PART_DIR}/${c2Name}`)?.includes('NEW_B')).toBe(true)
  expect(h.files.get(`${PART_DIR}/${c3Name}`)).toBeUndefined()
  const v1Mid = h.store.get(`replayed:${TABLE}/${pName}`) as { sourceFnv1a?: string; written?: boolean[] }
  expect(v1Mid.sourceFnv1a).toBeUndefined()
  expect(v1Mid.written).toEqual([true, true, false])

  // Pass 3+ (0.1.4 auto ONLY — no manual force!): finishes c3 (NEW_C), retires P_gen2 without certifying
  // sourceFnv1a, promotes v1skip-* (NEW_A), and delivers NEW_A, NEW_B, and NEW_C automatically.
  h.setWrite(null)
  const r2 = await h.newCurrent('cur-v1adv3-2').backfill(['spill', 'retry'], 'auto')
  expect(r2.held).toBeNull()
  await h.newCurrent('cur-v1adv3-3').backfill(['spill', 'retry'], 'auto')
  expect(h.files.get(pPath)).toBe('')
  expect(h.count('NEW_A')).toBe(1)
  expect(h.count('NEW_B')).toBe(1)
  expect(h.count('NEW_C')).toBe(1)

  // After c1's lease expires, command backfill drains OLD_A cleanly.
  h.advance(15 * 60 * 1000)
  await h.newCurrent('cur-v1adv3-4').backfill(['spill', 'retry', 'rejected'], 'command')
  expect(h.count('OLD_A')).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: digest-less resumes index skipped-row guards once per run in O(N) instead of O(N^2)', async () => {
  const measureGuardReads = async (N: number, mode: 'v1skip-stash' | 'legacy-gmark'): Promise<{ guardReads: number; listDirCalls: number }> => {
    const h = makeInteropHarness()
    for (let i = 0; i < N; i += 1) {
      const idx = String(i).padStart(2, '0')
      const pName = `spill-20200101T0000001${idx}Z-scale-${mode}-p.jsonl`
      const cName = `spill-20200101T0000002${idx}Z-scale-${mode}-c.jsonl`
      const pText = packFiles([dlLine('spill', null, `ROW_${idx}`)])[0]!
      const pSize = utf8Length(pText)
      h.files.set(`${PART_DIR}/${pName}`, pText)
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'W',
        reasons: [],
        refusals: [],
        size: pSize,
        waits: true,
        seq: 2,
        files: [cName],
        written: [true],
      })
      const otherParent = `spill-20200101T0000003${idx}Z-scale-other-p.jsonl`
      const partText = packFiles([dlLine('spill', null, `OTHER_${idx}`)])[0]!
      if (mode === 'v1skip-stash') {
        const partBody = partText.slice(0, partText.lastIndexOf('\n', partText.length - 2) + 1)
        const stashHeader = JSON.stringify({
          v1SkippedStash: true,
          parent: otherParent,
          parentSize: pSize,
          parentFnv1a: fnv1a(pText),
          partKind: 'spill',
          deliverName: `spill-20200101T0000004${idx}Z-scale-deliv.jsonl`,
          partSize: utf8Length(partText),
          partFnv1a: fnv1a(partText),
        })
        h.files.set(`${PART_DIR}/v1skip-st${idx}-${otherParent}`, sealFile(`${stashHeader}\n${partBody}`))
        h.files.set(`${PART_DIR}/${otherParent}`, pText)
        h.store.set(`lease:${TABLE}/${otherParent}`, { by: 'other-owner', until: h.io.now() + 5 * 60 * 1000 })
      } else {
        const bkName = `retry-20200101T0000004${idx}Z-scale-bk.jsonl`
        h.files.set(`${PART_DIR}/${bkName}`, partText)
        h.files.set(
          `${PART_DIR}/outcome-done-bk${idx}g-${bkName}`,
          sealFile(
            `${JSON.stringify({
              size: utf8Length(partText),
              sending: true,
              by: `bk${idx}g`,
              stagedFor: otherParent,
              stagedForSize: pSize,
              replaces: otherParent,
              backup: true,
              v1SkippedBackup: true,
              backupForSize: pSize,
              backupForFnv1a: fnv1a(pText),
              backupFnv1a: fnv1a(partText),
            })}\n`,
          ),
        )
        h.files.set(`${PART_DIR}/${otherParent}`, pText)
        h.store.set(`lease:${TABLE}/${otherParent}`, { by: 'other-owner', until: h.io.now() + 5 * 60 * 1000 })
      }
    }
    let guardReads = 0
    let listDirCalls = 0
    h.setRead(async p => {
      if (p.includes('/v1skip-') || (p.includes('/outcome-done-bk') && p.includes('g-'))) guardReads += 1
      return undefined
    })
    h.setListDir(async dir => {
      if (dir === PART_DIR) listDirCalls += 1
    })
    await h.newCurrent(`cur-scale-${mode}-${N}`).backfill(['spill'], 'auto')
    return { guardReads, listDirCalls }
  }

  // New v1skip-* stashes read each held stash at most once (N reads total in pre-loop reconcile,
  // ZERO unrelated stash reads across the N digest-less resumes — O(N), not O(N^2)), and negative
  // revalidation hands its fresh post-certification listing directly to writeOut's initial scan with
  // ZERO extra listDir calls (17 / 49, not 21 / 61).
  const stash4 = await measureGuardReads(4, 'v1skip-stash')
  const stash12 = await measureGuardReads(12, 'v1skip-stash')
  expect(stash4.guardReads).toBe(4)
  expect(stash12.guardReads).toBe(12)
  expect(stash4.listDirCalls).toBe(17)
  expect(stash12.listDirCalls).toBe(49)

  // Legacy g-marked v1SkippedBackups are indexed ONCE per run (exactly N reads, NOT N^2 = 16 / 144),
  // with ZERO extra listDir calls on negative revalidation (17 / 49, not 21 / 61).
  const legacy4 = await measureGuardReads(4, 'legacy-gmark')
  const legacy12 = await measureGuardReads(12, 'legacy-gmark')
  expect(legacy4.guardReads).toBe(4)
  expect(legacy12.guardReads).toBe(12)
  expect(legacy4.listDirCalls).toBe(17)
  expect(legacy12.listDirCalls).toBe(49)
})

test('interop: first parent deferral stages v1skip-* before releasing parent lease so 0.1.3 cannot preempt and lose NEW_A', async () => {
  const h = makeInteropHarness()
  // Sort pName BEFORE c1Name so c1Name is still in `pendingLiveFiles` on visit 1 of pName, triggering first deferral.
  // Use distinct kinds (spill + retry) so `fates: 'WW'` produces two parts (`[c1Name, c2Name]`).
  const pName = 'retry-20200101T000000001Z-defer1-p.jsonl'
  const c1Name = 'spill-20200101T000000002Z-defer1-c1.jsonl'
  const c2Name = 'retry-20200101T000000003Z-defer1-c2.jsonl'
  const pPath = `${PART_DIR}/${pName}`
  const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('retry', null, 'OLD_B')])[0]!
  const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
  expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
  h.files.set(pPath, pGen2)
  h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
  h.store.set(`replayed:${TABLE}/${pName}`, {
    fates: 'WW',
    reasons: [],
    refusals: [],
    size: utf8Length(pGen1),
    sourceFnv1a: fnv1a(pGen1),
    waits: true,
    seq: 2,
    files: [c1Name, c2Name],
    written: [true, false],
  })

  let stashPresentBeforeLeaseRelease = false
  let distPreemptedOnDeferral = false
  h.setStoreDelete(async k => {
    if (k === `lease:${TABLE}/${pName}` && !distPreemptedOnDeferral) {
      stashPresentBeforeLeaseRelease = [...h.files.entries()].some(
        ([fk, fv]) => fk.startsWith(`${PART_DIR}/v1skip-`) && fk.endsWith(`-${pName}`) && fv.includes('NEW_A'),
      )
      distPreemptedOnDeferral = true
      // Remove the lease first, then let 0.1.3 auto preempt P_gen2 right between visit 1 deferral and visit 2.
      h.store.delete(k)
      await h.newDist('dist-defer1-preempt').backfill(['spill', 'retry'], 'auto')
    }
  })

  await h.newCurrent('cur-defer1-1').backfill(['spill', 'retry'], 'auto')
  h.setStoreDelete(null)
  await h.newCurrent('cur-defer1-2').backfill(['spill', 'retry'], 'auto')
  expect(distPreemptedOnDeferral).toBe(true)
  expect(stashPresentBeforeLeaseRelease).toBe(true)
  expect(h.count('OLD_A')).toBe(1)
  expect(h.count('NEW_A')).toBe(1)
  expect(h.count('NEW_B')).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: digest-less same-size 0.1.3 done mark on a reused original child must not truncate its preceding generation backup', async () => {
  const idA = 'a'.repeat(32)
  const h = makeInteropHarness()
  const pName = 'retry-20200101T000000001Z-origreuse-p.jsonl'
  const c1Name = 'spill-20200101T000000002Z-origreuse-c1.jsonl'
  const pText = packFiles([dlLine('retry', idA, 'A')])[0]!
  const c1Gen1 = packFiles([dlLine('spill', null, 'C1_ORIG_GEN1')], pName)[0]!
  const baseGen2 = packFiles([dlLine('spill', null, 'C1_REUS_GEN2')])[0]!
  const padLen = utf8Length(c1Gen1) - utf8Length(baseGen2)
  const c1Gen2Tag = `C1_REUS_GEN2${'x'.repeat(padLen)}`
  const c1Gen2 = packFiles([dlLine('spill', null, c1Gen2Tag)])[0]!
  expect(utf8Length(c1Gen2)).toBe(utf8Length(c1Gen1))
  const pSize = utf8Length(pText)
  const c1Size = utf8Length(c1Gen1)
  h.files.set(`${PART_DIR}/${pName}`, pText)
  h.files.set(`${PART_DIR}/${c1Name}`, c1Gen1)
  h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'L', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
  h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'W', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })

  // Pass 1 (0.1.4 force): stages pre-dispatch backup bk1 for c1Gen1, adopts c1Name cleanly, stops before markDone.
  h.setWrite(async (p, text) => {
    if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stopped before retired mark')
    if (p === `${PART_DIR}/${pName}` && text === '') throw new Error('stopped before truncating parent')
  })
  await h.newCurrent('cur-origreuse-1').backfill(['spill', 'retry'], 'force')
  expect(h.count('C1_ORIG_GEN1')).toBe(0)
  const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
    backupFiles: { name: string; replaces: string; replacesSize: number; replacesFnv1a?: string }[]
  }
  const bk1 = v2.backupFiles.find(b => b.replaces === c1Name)!
  expect(bk1).not.toBeUndefined()
  expect(bk1.replacesSize).toBe(c1Size)
  expect(bk1.replacesFnv1a).toBe(fnv1a(c1Gen1))

  // c1Gen1 is emptied unsent, then c1Name is reused at the exact same byte length by c1Gen2
  // and delivered by shipped 0.1.3 (writing a digest-less retired done mark at c1Size).
  h.setWrite(null)
  h.files.set(`${PART_DIR}/${c1Name}`, c1Gen2)
  // Clear childGuard so 0.1.3 auto delivers the unrelated reused c1Gen2 and writes its digest-less done mark.
  for (const k of [...h.files.keys()]) {
    if (k.includes('/outcome-done-') && k.endsWith(`g-${c1Name}`)) h.files.set(k, '')
  }
  await h.newDist('dist-origreuse-1').backfill(['spill'], 'auto')
  expect(h.count(c1Gen2Tag)).toBe(1)
  expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe('')

  // Pass 2 (0.1.4 auto on ['retry'] only): finishes P — cleanupBackups must NOT truncate bk1
  // on the digest-less 0.1.3 done mark!
  await h.newCurrent('cur-origreuse-2').backfill(['retry'], 'auto')
  expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
  expect(h.files.get(`${PART_DIR}/${bk1.name}`)).not.toBe('')
  expect(h.count('C1_ORIG_GEN1')).toBe(0)

  // Pass 3 (0.1.4 auto on ['spill']): stagedGuardState must NOT drop bk1 either — delivers C1_ORIG_GEN1 once.
  await h.newCurrent('cur-origreuse-3').backfill(['spill'], 'auto')
  expect(h.count('C1_ORIG_GEN1')).toBe(1)
  expect(h.count(c1Gen2Tag)).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: stagedGuardState subtracts surviving sibling replacement rows across childGuard and backup recovery after 0.1.3 retires parent', async () => {
  const idA = 'a'.repeat(32)
  const idRej = 'r'.repeat(32)
  for (const arm of ['childGuard-live-c1-idless', 'childGuard-live-c1-with-ids', 'backup-emptied-c1-via-v2-reconciled'] as const) {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-sgm-${arm}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-sgm-${arm}-c1.jsonl`
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idRej, 'R_OVERLAP')])[0]!
    const id1 = arm === 'childGuard-live-c1-with-ids' ? '1'.repeat(32) : null
    const id2 = arm === 'childGuard-live-c1-with-ids' ? '2'.repeat(32) : null
    const c1Text = packFiles(
      [dlLine('spill', idRej, 'R_OVERLAP'), dlLine('spill', id1, 'C1_PART1'), dlLine('retry', id2, 'C1_PART2')],
      pName,
    )[0]!
    const pSize = utf8Length(pText)
    const v1Key = `replayed:${TABLE}/${pName}`
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.store.set(v1Key, { fates: 'WW', reasons: [], refusals: [], size: pSize, waits: true, seq: 2, files: [c1Name], written: [true] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })

    let rOverlapAttempts = 0
    h.setFetch(async tags => {
      if (tags.includes('R_OVERLAP')) {
        rOverlapAttempts += 1
        const idx = tags.indexOf('R_OVERLAP')
        return {
          status: 200,
          text: JSON.stringify({
            insertErrors: [{ index: idx, errors: [{ reason: 'invalid', message: 'schema refusal' }] }],
          }),
        }
      }
      return null
    })
    h.setStoreDelete(async k => {
      if (k === v1Key) throw new Error('v1 stuck')
    })
    h.setStoreSet(async k => {
      if (k === v1Key) throw new Error('v1 stuck')
    })
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stop before retired mark')
      if (p === `${PART_DIR}/${pName}` && text === '') throw new Error('stop before truncating P')
      if (p === `${PART_DIR}/${c1Name}` && text === '') throw new Error('stop before truncating c1')
      if (arm === 'backup-emptied-c1-via-v2-reconciled' && p.includes('/spill-') && text === '') throw new Error('crash before cleanupBackups')
    })

    await h.newCurrent(`cur-sgm-${arm}-1`).backfill(['spill', 'retry'], 'force')
    expect(rOverlapAttempts).toBe(1)
    const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
      files: string[]
      deliverableRefs: { name: string; size: number; fnv1a: string; replaces?: string; rowKeys?: string[] }[]
      backupFiles?: { name: string; replaces: string }[]
    }
    const c1Reps = v2.deliverableRefs.filter(d => d.replaces === c1Name && d.name !== c1Name)
    expect(c1Reps.length).toBe(2)
    if (arm === 'backup-emptied-c1-via-v2-reconciled') {
      const bkForC1 = (v2.backupFiles ?? []).find(b => b.replaces === c1Name)
      expect(bkForC1).not.toBeUndefined()
      expect(h.files.get(`${PART_DIR}/${bkForC1!.name}`)).not.toBe('')
    }
    const repPart1 = c1Reps.find(d => h.files.get(`${PART_DIR}/${d.name}`)?.includes('C1_PART1'))!
    const repPart2 = c1Reps.find(d => h.files.get(`${PART_DIR}/${d.name}`)?.includes('C1_PART2'))!
    const rejFileName = v2.files.find(f => f.startsWith('rejected-'))!

    // Empty repPart1 unsent while repPart2 stays live; let 0.1.3 auto retire P from stuck v1!
    h.setWrite(null)
    h.setStoreDelete(null)
    h.setStoreSet(null)
    h.files.set(`${PART_DIR}/${repPart1.name}`, '')
    if (arm === 'backup-emptied-c1-via-v2-reconciled') {
      h.files.set(`${PART_DIR}/${c1Name}`, '')
    }
    // Remove P's sending mark so 0.1.3 auto retires P via stale v1 (writing a digest-less 0.1.3 done mark without accountedKeys).
    for (const k of [...h.files.keys()]) {
      if (k.includes('/outcome-done-') && k.endsWith(`-${pName}`)) h.files.set(k, '')
    }
    await h.newDist(`dist-sgm-${arm}-1`).backfill(['retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    expect(rOverlapAttempts).toBe(1)

    // Subsequent 0.1.4 auto passes must subtract R_OVERLAP and surviving repPart2 (C1_PART2) on both childGuard and backup paths.
    await h.newCurrent(`cur-sgm-${arm}-2`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-sgm-${arm}-3`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('C1_PART1')).toBe(1)
    expect(h.count('C1_PART2')).toBe(1)
    expect(rOverlapAttempts).toBe(1)
    expect(h.liveDataFiles()).toEqual([`${PART_DIR}/${rejFileName}`])
  }
})

test('interop: post-emptying reconcileV1SkippedStashes runs even when the last file in files hits continue, and handles concurrent retirement TOCTOU without duplicating', async () => {
  // Arm 1: Leased child sorts AFTER parent in `files` -> last file hits `continue`, yet v1skip-* still promotes in the same run.
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-tailcont-p.jsonl'
    const c1Name = 'spill-20200101T000000009Z-tailcont-c1.jsonl'
    const c2Name = 'spill-20200101T000000003Z-tailcont-c2.jsonl'
    const c3Name = 'retry-20200101T000000004Z-tailcont-c3.jsonl'
    const pPath = `${PART_DIR}/${pName}`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('spill', null, 'OLD_B'), dlLine('retry', null, 'OLD_C')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('spill', null, 'NEW_B'), dlLine('retry', null, 'NEW_C')])[0]!
    expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
    h.files.set(pPath, pGen2)
    h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'RWW',
      reasons: ['bad row'],
      refusals: [0],
      size: utf8Length(pGen1),
      sourceFnv1a: fnv1a(pGen1),
      waits: true,
      seq: 2,
      files: [c1Name, c2Name, c3Name],
      written: [true, false, false],
    })
    h.store.set(`lease:${TABLE}/${c1Name}`, { by: 'child-owner', until: h.io.now() + 5 * 60 * 1000 })

    // Stage v1skip-* stash, then have 0.1.3 advance to [true,true,false] and stop before c3.
    await h.newCurrent('cur-tailcont-1').backfill(['spill', 'retry'], 'auto')
    h.setWrite(async p => {
      if (p === `${PART_DIR}/${c3Name}`) throw new Error('stop before c3')
    })
    await h.newDist('dist-tailcont-1').backfill(['spill', 'retry'], 'auto')
    h.setWrite(null)

    // Single 0.1.4 auto pass: pName finishes & empties, c1Name (last in files!) is leased -> hits continue,
    // yet outer loop STILL runs reconcileV1SkippedStashes(true) and delivers NEW_A in the same pass!
    await h.newCurrent('cur-tailcont-2').backfill(['spill', 'retry'], 'auto')
    expect(h.files.get(pPath)).toBe('')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    const liveStashes = [...h.files.entries()].filter(([k, v]) => k.startsWith(`${PART_DIR}/v1skip-`) && v !== '')
    expect(liveStashes.length).toBe(0)
    // Next auto pass drains newly written c3Name (NEW_C).
    await h.newCurrent('cur-tailcont-3').backfill(['spill', 'retry'], 'auto')
    expect(h.count('NEW_C')).toBe(1)
  }

  // Arm 2: Concurrent 0.1.4 finishes and truncates P with sourceFnv1a between reconcileV1SkippedStashes's listDir and readFile(pName).
  {
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-toctou-p.jsonl'
    const pPath = `${PART_DIR}/${pName}`
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('spill', null, 'NEW_B')])[0]!
    const pSize = utf8Length(pGen2)
    const pDigest = fnv1a(pGen2)
    const partText = packFiles([dlLine('spill', null, 'NEW_A')])[0]!
    const partBody = partText.slice(0, partText.lastIndexOf('\n', partText.length - 2) + 1)
    const deliverName = 'spill-20200101T000000009Z-toctou-deliv.jsonl'
    const stashPath = `${PART_DIR}/v1skip-toct1-${pName}`
    const header = JSON.stringify({
      v1SkippedStash: true,
      parent: pName,
      parentSize: pSize,
      parentFnv1a: pDigest,
      partKind: 'spill',
      deliverName,
      partSize: utf8Length(partText),
      partFnv1a: fnv1a(partText),
    })
    h.files.set(stashPath, sealFile(`${header}\n${partBody}`))
    // Start with pName at a different size so fast-check falls through, then simulate concurrent 0.1.4 retiring P during readFile(pName).
    h.files.set(pPath, pGen2)
    let pReads = 0
    let injectedConcurrentRetire = false
    h.setRead(async p => {
      if (p === pPath) {
        pReads += 1
        if (pReads === 1) return '' // Fast-check sees mismatch -> acquires stash lease and runs listDir + readFile(pName).
        if (pReads === 2) {
          injectedConcurrentRetire = true
          // Concurrent 0.1.4 publishes sourceFnv1a-certified retired done mark and empties pName right here!
          h.files.set(
            `${PART_DIR}/outcome-done-concur1-${pName}`,
            sealFile(
              `${JSON.stringify({
                fates: 'LL',
                reasons: [],
                refusals: [],
                size: pSize,
                sourceFnv1a: pDigest,
                waits: false,
                seq: 3,
                files: [],
                written: [],
                retired: true,
                retiredAt: h.io.now(),
              })}\n`,
            ),
          )
          h.files.set(pPath, '')
          return ''
        }
      }
      return undefined
    })

    await h.newCurrent('cur-toctou-1').backfill(['spill'], 'auto')
    expect(injectedConcurrentRetire).toBe(true)
    expect(h.count('NEW_A')).toBe(0)
    expect(h.files.get(stashPath)).toBe('')
    expect(h.files.get(`${PART_DIR}/${deliverName}`)).toBeUndefined()
  }
})

test('interop: live v1skip-* stash protects parent and deliverName marks across 24h retention and surfaces torn or leased stashes in backfill report', async () => {
  // Arm 1: 24h+ in-process retention protects parent, deliverName, AND -r1 fallback retired marks
  // while a live v1skip-* stash exists, and DOES empty those identical >24h marks when the stash is absent.
  for (const withLiveStash of [false, true] as const) {
    const h = makeInteropHarness()
    const pName = `spill-20200101T000000001Z-retst-${withLiveStash ? 'with' : 'no'}-p.jsonl`
    const deliverName = `spill-20200101T000000002Z-retst-${withLiveStash ? 'with' : 'no'}-deliv.jsonl`
    const deliverR1 = deliverName.replace(/\.jsonl$/, '-r1.jsonl')
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A')])[0]!
    const partText = packFiles([dlLine('spill', null, 'NEW_A')])[0]!
    const partBody = partText.slice(0, partText.lastIndexOf('\n', partText.length - 2) + 1)
    const stashName = `v1skip-ret1-${pName}`
    const stashPath = `${PART_DIR}/${stashName}`
    const pPath = `${PART_DIR}/${pName}`
    const dPath = `${PART_DIR}/${deliverName}`
    const dR1Path = `${PART_DIR}/${deliverR1}`
    const pDonePath = `${PART_DIR}/outcome-done-p1-${pName}`
    const dDonePath = `${PART_DIR}/outcome-done-d1-${deliverName}`
    const dR1DonePath = `${PART_DIR}/outcome-done-r1-${deliverR1}`
    const oldAt = h.io.now() - 48 * 60 * 60 * 1000
    h.files.set(pPath, '')
    h.files.set(dPath, '')
    h.files.set(dR1Path, '')
    h.files.set(
      pDonePath,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: utf8Length(pGen2), waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: oldAt })}\n`),
    )
    h.files.set(
      dDonePath,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(partText),
          sourceFnv1a: fnv1a(partText),
          waits: false,
          seq: 1,
          files: [],
          written: [],
          retired: true,
          retiredAt: oldAt,
        })}\n`,
      ),
    )
    h.files.set(
      dR1DonePath,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(partText),
          sourceFnv1a: fnv1a(partText),
          waits: false,
          seq: 1,
          files: [],
          written: [],
          retired: true,
          retiredAt: oldAt,
        })}\n`,
      ),
    )
    for (const p of [pPath, dPath, dR1Path, pDonePath, dDonePath, dR1DonePath]) {
      h.mtimes.set(p, oldAt)
    }
    if (withLiveStash) {
      h.files.set(
        stashPath,
        sealFile(
          `${JSON.stringify({
            v1SkippedStash: true,
            parent: pName,
            parentSize: utf8Length(pGen2),
            parentFnv1a: fnv1a(pGen2),
            partKind: 'spill',
            deliverName,
            partSize: utf8Length(partText),
            partFnv1a: fnv1a(partText),
          })}\n${partBody}`,
        ),
      )
      h.mtimes.set(stashPath, oldAt)
      // Hold stash under a foreign lease so reconcile skips it while 24h+ retention runs at the end of backfillRun.
      h.store.set(`lease:${TABLE}/${stashName}`, { by: 'other-owner', until: h.io.now() + 5 * 60 * 1000 })
      const rLeased = await h.newCurrent('cur-retst-1').backfill(['spill'], 'auto')
      expect(rLeased.skippedFiles).toBe(1)
      expect(h.files.get(pDonePath)).not.toBe('')
      expect(h.files.get(dDonePath)).not.toBe('')
      expect(h.files.get(dR1DonePath)).not.toBe('')

      // Once the foreign lease clears, reconcile sees dDonePath (alreadyDelivered!) and drops stash without double-sending.
      h.store.delete(`lease:${TABLE}/${stashName}`)
      await h.newCurrent('cur-retst-2').backfill(['spill'], 'auto')
      expect(h.count('NEW_A')).toBe(0)
      expect(h.files.get(stashPath)).toBe('')
    } else {
      // Control: without the live v1skip-* stash, 24h+ retention empties all three >48h-old retired marks.
      await h.newCurrent('cur-retst-ctrl').backfill(['spill'], 'auto')
      expect(h.files.get(pDonePath)).toBe('')
      expect(h.files.get(dDonePath)).toBe('')
      expect(h.files.get(dR1DonePath)).toBe('')
    }
  }

  // Arm 2: Torn v1skip-* stash beside an emptied parent is visibly reported in report.incompleteFiles.
  {
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-tornst-p.jsonl'
    const stashName = `v1skip-torn1-${pName}`
    h.files.set(`${PART_DIR}/${pName}`, '')
    h.files.set(
      `${PART_DIR}/outcome-done-p1-${pName}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: 100, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.files.set(`${PART_DIR}/${stashName}`, '{"v1SkippedStash":true')
    const rTorn = await h.newCurrent('cur-tornst-1').backfill(['spill'], 'auto')
    expect(rTorn.incompleteFiles).toContain(stashName)
  }
})

test('interop: skippedRowKeys forces v2 persistence against 0.1.3 resume, honors digest shadowing in stagedGuardState, and holds backups until skipped sibling rows deliver', async () => {
  const idA = 'a'.repeat(32)
  const idRej = 'r'.repeat(32)

  const buildPartialSiblingFixture = async (tag: string) => {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-skg-${tag}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-skg-${tag}-c1.jsonl`
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idRej, 'R_OVERLAP')])[0]!
    const c1Text = packFiles(
      [dlLine('spill', idRej, 'R_OVERLAP'), dlLine('spill', null, 'C1_PART1'), dlLine('retry', null, 'C1_PART2')],
      pName,
    )[0]!
    const pSize = utf8Length(pText)
    const v1Key = `replayed:${TABLE}/${pName}`
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.store.set(v1Key, { fates: 'WW', reasons: [], refusals: [], size: pSize, waits: true, seq: 2, files: [c1Name], written: [true] })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })

    let rOverlapAttempts = 0
    h.setFetch(async tags => {
      if (tags.includes('R_OVERLAP')) {
        rOverlapAttempts += 1
        const idx = tags.indexOf('R_OVERLAP')
        return {
          status: 200,
          text: JSON.stringify({
            insertErrors: [{ index: idx, errors: [{ reason: 'invalid', message: 'schema refusal' }] }],
          }),
        }
      }
      return null
    })
    h.setStoreDelete(async k => {
      if (k === v1Key) throw new Error('v1 stuck')
    })
    h.setStoreSet(async k => {
      if (k === v1Key) throw new Error('v1 stuck')
    })
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) throw new Error('stop before retired mark')
      if (p === `${PART_DIR}/${pName}` && text === '') throw new Error('stop before truncating P')
      if (p === `${PART_DIR}/${c1Name}` && text === '') throw new Error('stop before truncating c1')
    })

    await h.newCurrent(`cur-skg-${tag}-1`).backfill(['spill', 'retry'], 'force')
    const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
      files: string[]
      deliverableRefs: { name: string; size: number; fnv1a: string; replaces?: string; rowKeys?: string[] }[]
      backupFiles?: { name: string; replaces: string }[]
    }
    const c1Reps = v2.deliverableRefs.filter(d => d.replaces === c1Name && d.name !== c1Name)
    const repPart1 = c1Reps.find(d => h.files.get(`${PART_DIR}/${d.name}`)?.includes('C1_PART1'))!
    const repPart2 = c1Reps.find(d => h.files.get(`${PART_DIR}/${d.name}`)?.includes('C1_PART2'))!
    const bkForC1 = (v2.backupFiles ?? []).find(b => b.replaces === c1Name)!
    const rejFileName = v2.files.find(f => f.startsWith('rejected-'))!

    // Empty repPart1 unsent while repPart2 + bkForC1 + c1 stay live; let 0.1.3 auto retire P from stuck v1.
    h.setWrite(null)
    h.setStoreDelete(null)
    h.setStoreSet(null)
    h.files.set(`${PART_DIR}/${repPart1.name}`, '')
    for (const k of [...h.files.keys()]) {
      if (k.includes('/outcome-done-') && k.endsWith(`-${pName}`)) h.files.set(k, '')
    }
    await h.newDist(`dist-skg-${tag}-1`).backfill(['retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    return { h, pName, c1Name, c1Text, repPart2, bkForC1, rejFileName, getROverlapAttempts: () => rOverlapAttempts }
  }

  // Arm A: 0.1.4 processes c1 (skipping R_OVERLAP + C1_PART2) and crashes before markDone(c1).
  // c1's journal must land in v2 (not v1) so 0.1.3 auto cannot resume it and strip skippedRowKeys.
  {
    const { h, c1Name, repPart2, rejFileName, getROverlapAttempts } = await buildPartialSiblingFixture('v2crash')
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome-done-') && p.endsWith(`-${c1Name}`) && text.includes('"retired":true')) {
        throw new Error('crash before c1 markDone')
      }
      if (p === `${PART_DIR}/${c1Name}` && text === '') {
        throw new Error('crash before c1 truncate')
      }
    })
    await h.newCurrent('cur-skg-v2crash-2').backfill(['spill'], 'auto')
    expect(h.store.get(`replayed:${TABLE}/${c1Name}`)).toBeUndefined()
    const c1V2 = h.store.get(`replayed:v2:${TABLE}/${c1Name}`) as { skippedRowKeys?: string[] } | undefined
    expect(c1V2?.skippedRowKeys?.length ?? 0).toBeGreaterThan(0)
    expect(h.files.get(`${PART_DIR}/${c1Name}`)).not.toBe('')

    // Interleaved 0.1.3 auto must NOT resume or empty c1 (standing childGuard blocks it, v1 slot is empty).
    h.setWrite(null)
    await h.newDist('dist-skg-v2crash-2').backfill(['spill', 'retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${c1Name}`)).not.toBe('')

    // Subsequent 0.1.4 auto completes c1 with skippedRowKeys and delivers repPart2 cleanly without dropping it.
    await h.newCurrent('cur-skg-v2crash-3').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-skg-v2crash-4').backfill(['spill', 'retry'], 'auto')
    expect(h.count('C1_PART1')).toBe(1)
    expect(h.count('C1_PART2')).toBe(1)
    expect(getROverlapAttempts()).toBe(1)
    expect(h.files.get(`${PART_DIR}/${repPart2.name}`)).toBe('')
    expect(h.liveDataFiles()).toEqual([`${PART_DIR}/${rejFileName}`])
  }

  // Arm B: Older digest-less 0.1.3 done mark beside c1 must NOT bypass newer exact-digest skippedRowKeys
  // or a newer explicit-mismatch 0.1.4 mark in stagedGuardState.
  for (const mode of ['exact-skipped', 'shadowed-mismatch'] as const) {
    const { h, c1Name, c1Text, repPart2, rejFileName, getROverlapAttempts } = await buildPartialSiblingFixture(`shadow-${mode}`)
    const c1Size = utf8Length(c1Text)
    if (mode === 'exact-skipped') {
      // Spill-only 0.1.4 replays c1 first (writing exact-digest done mark with skippedRowKeys).
      await h.newCurrent('cur-skg-shadow-exact-2').backfill(['spill'], 'auto')
      expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe('')
      // Seed an older digest-less 0.1.3 retired done mark (seq: 1) beside c1's exact-digest 0.1.4 mark.
      h.files.set(
        `${PART_DIR}/outcome-done-old013-${c1Name}`,
        sealFile(`${JSON.stringify({ fates: 'LLL', reasons: [], refusals: [], size: c1Size, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
      )
    } else {
      // Seed an older digest-less 0.1.3 mark (seq: 1) shadowed by a newer seq: 2 explicit-mismatch 0.1.4 mark.
      h.files.set(
        `${PART_DIR}/outcome-done-old013-${c1Name}`,
        sealFile(`${JSON.stringify({ fates: 'LLL', reasons: [], refusals: [], size: c1Size, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
      )
      h.files.set(`${PART_DIR}/${c1Name}`, '')
      h.files.set(
        `${PART_DIR}/outcome-done-new014d-${c1Name}`,
        sealFile(
          `${JSON.stringify({
            fates: 'LLL',
            reasons: [],
            refusals: [],
            size: c1Size,
            sourceFnv1a: 'deadbeef',
            waits: false,
            seq: 2,
            files: [],
            written: [],
            retired: true,
            retiredAt: h.io.now(),
          })}\n`,
        ),
      )
    }
    // Retry-only pass over repPart2 must NOT drop repPart2 unsent!
    await h.newCurrent(`cur-skg-shadow-${mode}-3`).backfill(['retry'], 'auto')
    expect(h.count('C1_PART2')).toBe(1)
    expect(h.files.get(`${PART_DIR}/${repPart2.name}`)).toBe('')
    expect(getROverlapAttempts()).toBe(1)
    if (mode === 'exact-skipped') {
      await h.newCurrent('cur-skg-shadow-exact-4').backfill(['spill', 'retry'], 'auto')
      expect(h.count('C1_PART1')).toBe(1)
      expect(h.liveDataFiles()).toEqual([`${PART_DIR}/${rejFileName}`])
    }
  }

  // Arm C: Spill-only 0.1.4 empties c1 with skippedRowKeys while repPart2 (retry) is still live.
  // bkForC1 (spill) must be HELD (not dropped); if repPart2 is later emptied unsent, bkForC1 rescues C1_PART2,
  // whereas if repPart2 delivers normally, bkForC1 is cleanly dropped without duplicating C1_PART1.
  for (const emptySiblingUnsent of [true, false] as const) {
    const { h, c1Name, repPart2, bkForC1, rejFileName, getROverlapAttempts } = await buildPartialSiblingFixture(
      emptySiblingUnsent ? 'bkrescue' : 'bkdrop',
    )
    await h.newCurrent(`cur-skg-bk-${emptySiblingUnsent}-2`).backfill(['spill'], 'auto')
    expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe('')
    expect(h.count('C1_PART1')).toBe(1)
    expect(h.count('C1_PART2')).toBe(0)
    // Backup MUST still be live while repPart2 is undelivered.
    expect(h.files.get(`${PART_DIR}/${bkForC1.name}`)).not.toBe('')

    if (emptySiblingUnsent) {
      h.files.set(`${PART_DIR}/${repPart2.name}`, '')
      await h.newCurrent('cur-skg-bk-rescue-3').backfill(['spill', 'retry'], 'auto')
      expect(h.count('C1_PART1')).toBe(1)
      expect(h.count('C1_PART2')).toBe(1)
      expect(getROverlapAttempts()).toBe(1)
      expect(h.files.get(`${PART_DIR}/${bkForC1.name}`)).toBe('')
    } else {
      await h.newCurrent('cur-skg-bk-drop-3').backfill(['retry'], 'auto')
      expect(h.count('C1_PART2')).toBe(1)
      await h.newCurrent('cur-skg-bk-drop-4').backfill(['spill', 'retry'], 'auto')
      expect(h.count('C1_PART1')).toBe(1)
      expect(h.count('C1_PART2')).toBe(1)
      expect(getROverlapAttempts()).toBe(1)
      expect(h.files.get(`${PART_DIR}/${bkForC1.name}`)).toBe('')
    }
    expect(h.liveDataFiles()).toEqual([`${PART_DIR}/${rejFileName}`])
  }
})

test('interop: stale negative stash lookup revalidates under parent lease before certifying digest-less v1 outcome', async () => {
  for (const mode of ['v1skip-stash', 'legacy-gmark'] as const) {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-reval-${mode}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-reval-${mode}-c1.jsonl`
    const c2Name = `retry-20200101T000000003Z-reval-${mode}-c2.jsonl`
    const pPath = `${PART_DIR}/${pName}`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('retry', null, 'OLD_B')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
    expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
    h.files.set(pPath, pGen2)
    h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'WW',
      reasons: [],
      refusals: [],
      size: utf8Length(pGen1),
      sourceFnv1a: fnv1a(pGen1),
      waits: true,
      seq: 2,
      files: [c1Name, c2Name],
      written: [true, false],
    })

    // Session A lists the partition BEFORE any stash/legacy g-mark exists.
    // Right before Session A acquires `lease:${TABLE}/${pName}`, Session B stages
    // the skipped-row backup (either v1skip-* or legacy g-mark) and 0.1.3 advances
    // v1 to written:[true,true] while stopping before retirement.
    let interleaved = false
    h.setStoreGet(async key => {
      if (interleaved || key !== `lease:${TABLE}/${pName}`) return
      interleaved = true
      h.setStoreGet(null)
      if (mode === 'v1skip-stash') {
        await h.newCurrent(`cur-reval-b-${mode}`).backfill(['retry'], 'auto')
        const stashes = [...h.files.entries()].filter(([k, v]) => k.includes(`/v1skip-`) && k.endsWith(`-${pName}`) && v !== '')
        expect(stashes.length).toBe(1)
      } else {
        const bkName = `spill-20200101T000000004Z-reval-legbk.jsonl`
        const bkText = packFiles([dlLine('spill', `dl:${pName}#0`, 'NEW_A', `${pName}#0`)])[0]!
        h.files.set(`${PART_DIR}/${bkName}`, bkText)
        h.files.set(
          `${PART_DIR}/outcome-done-oldleg1g-${bkName}`,
          sealFile(
            `${JSON.stringify({
              size: utf8Length(bkText),
              sending: true,
              by: 'oldleg1g',
              stagedFor: pName,
              stagedForSize: utf8Length(pGen2),
              replaces: pName,
              backup: true,
              v1SkippedBackup: true,
              backupForSize: utf8Length(pGen2),
              backupForFnv1a: fnv1a(pGen2),
              backupFnv1a: fnv1a(bkText),
            })}\n`,
          ),
        )
      }
      // 0.1.3 advances v1 to write c2 (NEW_B) and stops before retiring pName.
      h.setWrite(async (p, text) => {
        if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) {
          throw new Error('0.1.3 stops before markDone')
        }
        if (p === pPath && text === '') throw new Error('0.1.3 stops before truncate')
      })
      await h.newDist(`dist-reval-${mode}`).backfill(['retry'], 'auto')
      h.setWrite(null)
      const v1Now = h.store.get(`replayed:${TABLE}/${pName}`) as { written?: boolean[] } | undefined
      expect(v1Now?.written).toEqual([true, true])
      expect(h.files.get(pPath)).toBe(pGen2)
    })

    await h.newCurrent(`cur-reval-a-${mode}`).backfill(['retry'], 'auto')
    expect(interleaved).toBe(true)
    expect(h.files.get(pPath)).toBe('')
    // Finish delivering spill + retry rows across subsequent auto passes.
    await h.newCurrent(`cur-reval-c-${mode}`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-reval-d-${mode}`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Multi-parent arm: after p0 completes a clean negative resume earlier in the SAME pass,
  // a stash staged for p1 right before Session A acquires p1's lease is still detected via
  // p1's own fresh certification listing (never reusing a stale listing from p0).
  for (const mode of ['v1skip-stash', 'legacy-gmark'] as const) {
    const h = makeInteropHarness()
    const p0Name = `retry-20200101T000000000Z-reval2-${mode}-p0.jsonl`
    const c0Name = `retry-20200101T000000000Z-reval2-${mode}-c0.jsonl`
    const p0Text = packFiles([dlLine('retry', null, 'P0_ROW')])[0]!
    h.files.set(`${PART_DIR}/${p0Name}`, p0Text)
    h.store.set(`replayed:${TABLE}/${p0Name}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: utf8Length(p0Text),
      waits: true,
      seq: 2,
      files: [c0Name],
      written: [true],
    })

    const p1Name = `retry-20200101T000000001Z-reval2-${mode}-p1.jsonl`
    const c1Name = `spill-20200101T000000002Z-reval2-${mode}-c1.jsonl`
    const c2Name = `retry-20200101T000000003Z-reval2-${mode}-c2.jsonl`
    const p1Path = `${PART_DIR}/${p1Name}`
    const p1Gen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('retry', null, 'OLD_B')])[0]!
    const p1Gen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
    expect(utf8Length(p1Gen2)).toBe(utf8Length(p1Gen1))
    h.files.set(p1Path, p1Gen2)
    h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], p1Name)[0]!)
    h.store.set(`replayed:${TABLE}/${p1Name}`, {
      fates: 'WW',
      reasons: [],
      refusals: [],
      size: utf8Length(p1Gen1),
      sourceFnv1a: fnv1a(p1Gen1),
      waits: true,
      seq: 2,
      files: [c1Name, c2Name],
      written: [true, false],
    })

    let interleavedP1 = false
    let p0EmptiedBeforeP1 = false
    let stashesAfterB = 0
    let v1WrittenAfterD: boolean[] | undefined
    let parentAfterD: string | undefined
    h.setStoreGet(async key => {
      if (interleavedP1 || key !== `lease:${TABLE}/${p1Name}`) return
      // Capture preconditions inside the hook and assert after backfill returns
      // (backfillRun's lease try/catch swallows errors thrown during lease storeGet).
      p0EmptiedBeforeP1 = h.files.get(`${PART_DIR}/${p0Name}`) === ''
      interleavedP1 = true
      h.setStoreGet(null)
      if (mode === 'v1skip-stash') {
        await h.newCurrent(`cur-reval2-b-${mode}`).backfill(['retry'], 'auto')
        stashesAfterB = [...h.files.entries()].filter(([k, v]) => k.includes(`/v1skip-`) && k.endsWith(`-${p1Name}`) && v !== '').length
      } else {
        const bkName = `spill-20200101T000000004Z-reval2-legbk.jsonl`
        const bkText = packFiles([dlLine('spill', `dl:${p1Name}#0`, 'NEW_A', `${p1Name}#0`)])[0]!
        h.files.set(`${PART_DIR}/${bkName}`, bkText)
        h.files.set(
          `${PART_DIR}/outcome-done-oldleg2g-${bkName}`,
          sealFile(
            `${JSON.stringify({
              size: utf8Length(bkText),
              sending: true,
              by: 'oldleg2g',
              stagedFor: p1Name,
              stagedForSize: utf8Length(p1Gen2),
              replaces: p1Name,
              backup: true,
              v1SkippedBackup: true,
              backupForSize: utf8Length(p1Gen2),
              backupForFnv1a: fnv1a(p1Gen2),
              backupFnv1a: fnv1a(bkText),
            })}\n`,
          ),
        )
      }
      h.setWrite(async (p, text) => {
        if (p.includes('/outcome-done-') && p.endsWith(`-${p1Name}`) && text.includes('"retired":true')) {
          throw new Error('0.1.3 stops before markDone')
        }
        if (p === p1Path && text === '') throw new Error('0.1.3 stops before truncate')
      })
      await h.newDist(`dist-reval2-${mode}`).backfill(['retry'], 'auto')
      h.setWrite(null)
      v1WrittenAfterD = (h.store.get(`replayed:${TABLE}/${p1Name}`) as { written?: boolean[] } | undefined)?.written
      parentAfterD = h.files.get(p1Path)
    })

    await h.newCurrent(`cur-reval2-a-${mode}`).backfill(['retry'], 'auto')
    expect(interleavedP1).toBe(true)
    expect(p0EmptiedBeforeP1).toBe(true)
    if (mode === 'v1skip-stash') expect(stashesAfterB).toBe(1)
    expect(v1WrittenAfterD).toEqual([true, true])
    expect(parentAfterD).toBe(p1Gen2)
    expect(h.files.get(p1Path)).toBe('')
    await h.newCurrent(`cur-reval2-c-${mode}`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-reval2-d-${mode}`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: negative stash lookup re-lists fresh after parent read and guard indexing under overlapping writers', async () => {
  const seedSkippedBackup = (
    h: ReturnType<typeof makeInteropHarness>,
    mode: 'v1skip-stash' | 'legacy-gmark',
    tag: string,
    pName: string,
    pGen2: string,
  ): void => {
    const bkName = `spill-20200101T000000004Z-${tag}-bk.jsonl`
    const bkText = packFiles([dlLine('spill', `dl:${pName}#0`, 'NEW_A', `${pName}#0`)])[0]!
    if (mode === 'v1skip-stash') {
      const partBody = bkText.slice(0, bkText.lastIndexOf('\n', bkText.length - 2) + 1)
      const header = JSON.stringify({
        v1SkippedStash: true,
        parent: pName,
        parentSize: utf8Length(pGen2),
        parentFnv1a: fnv1a(pGen2),
        partKind: 'spill',
        deliverName: bkName,
        partSize: utf8Length(bkText),
        partFnv1a: fnv1a(bkText),
      })
      h.files.set(`${PART_DIR}/v1skip-${tag}-${pName}`, sealFile(`${header}\n${partBody}`))
    } else {
      h.files.set(`${PART_DIR}/${bkName}`, bkText)
      h.files.set(
        `${PART_DIR}/outcome-done-${tag}g-${bkName}`,
        sealFile(
          `${JSON.stringify({
            size: utf8Length(bkText),
            sending: true,
            by: `${tag}g`,
            stagedFor: pName,
            stagedForSize: utf8Length(pGen2),
            replaces: pName,
            backup: true,
            v1SkippedBackup: true,
            backupForSize: utf8Length(pGen2),
            backupForFnv1a: fnv1a(pGen2),
            backupFnv1a: fnv1a(bkText),
          })}\n`,
        ),
      )
    }
  }

  for (const mode of ['v1skip-stash', 'legacy-gmark'] as const) {
    // Arm A: non-atomic lease race — Session A acquires lease (clock does NOT expire),
    // then right before Session A's readJournalSlot reads `replayed:.../pName`, Session B
    // overwrites the lease, stages the skipped-row backup, and 0.1.3 advances v1 to
    // digest-less written:[true,true]. Because certification re-lists fresh after the
    // parent read, Session A still sees the backup and never certifies sourceFnv1a.
    {
      const h = makeInteropHarness()
      const pName = `retry-20200101T000000001Z-causalA-${mode}-p.jsonl`
      const c1Name = `spill-20200101T000000002Z-causalA-${mode}-c1.jsonl`
      const c2Name = `retry-20200101T000000003Z-causalA-${mode}-c2.jsonl`
      const pPath = `${PART_DIR}/${pName}`
      const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('retry', null, 'OLD_B')])[0]!
      const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
      expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
      h.files.set(pPath, pGen2)
      h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'WW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen1),
        sourceFnv1a: fnv1a(pGen1),
        waits: true,
        seq: 2,
        files: [c1Name, c2Name],
        written: [true, false],
      })

      let leaseSetByA = false
      let interleaved = false
      let stashesAfterB = 0
      let v1WrittenAfterD: boolean[] | undefined
      let parentAfterD: string | undefined
      h.setStoreSet(async key => {
        if (key === `lease:${TABLE}/${pName}`) leaseSetByA = true
      })
      h.setStoreGet(async key => {
        if (!leaseSetByA || interleaved || key !== `replayed:${TABLE}/${pName}`) return
        interleaved = true
        h.setStoreGet(null)
        h.setStoreSet(null)
        // Model the non-atomic lease overwrite: B passed lease check before A's storeSet.
        h.store.delete(`lease:${TABLE}/${pName}`)
        if (mode === 'v1skip-stash') {
          await h.newCurrent(`cur-causalA-b-${mode}`).backfill(['retry'], 'auto')
          stashesAfterB = [...h.files.entries()].filter(([k, v]) => k.includes(`/v1skip-`) && k.endsWith(`-${pName}`) && v !== '').length
        } else {
          // Writer id in legacy `outcome-done-<id>g-...` marks must match `[0-9a-z]+`.
          seedSkippedBackup(h, mode, 'causala', pName, pGen2)
        }
        h.setWrite(async (p, text) => {
          if (p.includes('/outcome-done-') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) {
            throw new Error('0.1.3 stops before markDone')
          }
          if (p === pPath && text === '') throw new Error('0.1.3 stops before truncate')
        })
        await h.newDist(`dist-causalA-${mode}`).backfill(['retry'], 'auto')
        h.setWrite(null)
        v1WrittenAfterD = (h.store.get(`replayed:${TABLE}/${pName}`) as { written?: boolean[] } | undefined)?.written
        parentAfterD = h.files.get(pPath)
      })

      await h.newCurrent(`cur-causalA-a-${mode}`).backfill(['retry'], 'auto')
      expect(leaseSetByA).toBe(true)
      expect(interleaved).toBe(true)
      if (mode === 'v1skip-stash') expect(stashesAfterB).toBe(1)
      expect(v1WrittenAfterD).toEqual([true, true])
      expect(parentAfterD).toBe(pGen2)
      expect(h.files.get(pPath)).toBe('')
      await h.newCurrent(`cur-causalA-c-${mode}`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-causalA-d-${mode}`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('NEW_A')).toBe(1)
      expect(h.count('NEW_B')).toBe(1)
      expect(h.liveDataFiles()).toEqual([])
    }

    // Arm B (unleased storeSet failure), Arm C (lease expires during resumeRewrite readFile),
    // Arm D (overlapping writer already past lease check publishes backup after readLiveJournal
    // snapshot and before parent readFile, while Session A's lease is still live/unexpired),
    // and Arm E (overlapping writer publishes backup during awaited ensureLegacyV1SkippedIndex
    // guard indexing, after parent readFile completes).
    // In every case, certification MUST use a fresh directory listing after both the parent read
    // and awaited guard indexing so `sourceFnv1a` is NOT certified and `NEW_A` is delivered once.
    for (const fault of [
      'unleased-storeSet-throws',
      'lease-expired-during-readFile',
      'overlapping-live-lease-before-parent-read',
      'overlapping-live-lease-during-guard-indexing',
    ] as const) {
      const h = makeInteropHarness()
      const suffix = mode === 'v1skip-stash' ? 's' : 'g'
      const tag =
        fault === 'unleased-storeSet-throws'
          ? `unl${suffix}`
          : fault === 'lease-expired-during-readFile'
            ? `exp${suffix}`
            : fault === 'overlapping-live-lease-before-parent-read'
              ? `ovp${suffix}`
              : `ovg${suffix}`
      const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
      const c1Name = `spill-20200101T000000002Z-${tag}-c1.jsonl`
      const c2Name = `retry-20200101T000000003Z-${tag}-c2.jsonl`
      const pPath = `${PART_DIR}/${pName}`
      const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
      h.files.set(pPath, pGen2)
      h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
      h.files.set(`${PART_DIR}/${c2Name}`, packFiles([dlLine('retry', null, 'NEW_B')], pName)[0]!)
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'WW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        waits: true,
        seq: 3,
        files: [c1Name, c2Name],
        written: [true, true],
      })

      let unrelatedMarkPath = ''
      if (fault === 'overlapping-live-lease-during-guard-indexing') {
        // Seed an unrelated legacy g-mark so getStashesForParent awaits
        // ensureLegacyV1SkippedIndex() after the parent readFile completes.
        const otherParent = `spill-20200101T000000009Z-${tag}-other-p.jsonl`
        const otherBk = `retry-20200101T000000008Z-${tag}-other-bk.jsonl`
        const otherText = packFiles([dlLine('retry', null, 'OTHER_ROW')])[0]!
        h.files.set(`${PART_DIR}/${otherParent}`, otherText)
        h.files.set(`${PART_DIR}/${otherBk}`, otherText)
        h.store.set(`lease:${TABLE}/${otherParent}`, { by: 'other-owner', until: h.io.now() + 5 * 60 * 1000 })
        h.store.set(`lease:${TABLE}/${otherBk}`, { by: 'other-owner', until: h.io.now() + 5 * 60 * 1000 })
        unrelatedMarkPath = `${PART_DIR}/outcome-done-unrel${tag}g-${otherBk}`
        h.files.set(
          unrelatedMarkPath,
          sealFile(
            `${JSON.stringify({
              size: utf8Length(otherText),
              sending: true,
              by: `unrel${tag}g`,
              stagedFor: otherParent,
              stagedForSize: utf8Length(otherText),
              replaces: otherParent,
              backup: true,
              v1SkippedBackup: true,
              backupForSize: utf8Length(otherText),
              backupForFnv1a: fnv1a(otherText),
              backupFnv1a: fnv1a(otherText),
            })}\n`,
          ),
        )
      }

      let leaseFailed = false
      let leaseSucceeded = false
      h.setStoreSet(async key => {
        if (key !== `lease:${TABLE}/${pName}`) return
        if (fault === 'unleased-storeSet-throws') {
          leaseFailed = true
          throw new Error('store quota exceeded on lease write')
        }
        leaseSucceeded = true
      })

      const triggerPath = fault === 'overlapping-live-lease-during-guard-indexing' ? unrelatedMarkPath : pPath
      let stagedAtHook = false
      h.setRead(async p => {
        if (stagedAtHook || p !== triggerPath) return undefined
        stagedAtHook = true
        h.setRead(null)
        if (fault === 'lease-expired-during-readFile') {
          h.advance(10 * 60 * 1000 + 1)
        }
        seedSkippedBackup(h, mode, tag, pName, pGen2)
        return undefined
      })

      await h.newCurrent(`cur-${tag}-a`).backfill(['retry'], 'auto')
      h.setStoreSet(null)
      if (fault === 'unleased-storeSet-throws') {
        expect(leaseFailed).toBe(true)
      } else {
        expect(leaseSucceeded).toBe(true)
      }
      expect(stagedAtHook).toBe(true)
      expect(h.files.get(pPath)).toBe('')
      // Verify the retired done mark did NOT certify `sourceFnv1a` for `pGen2`.
      const retiredMarks = [...h.files.entries()].filter(
        ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
      )
      expect(retiredMarks.length).toBeGreaterThan(0)
      for (const [, rawMark] of retiredMarks) {
        const markObj = JSON.parse(rawMark.split('\n')[0]!) as { sourceFnv1a?: string }
        expect(markObj.sourceFnv1a).toBeUndefined()
      }
      await h.newCurrent(`cur-${tag}-b`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-${tag}-c`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('NEW_A')).toBe(1)
      expect(h.count('NEW_B')).toBe(1)
      if (fault !== 'overlapping-live-lease-during-guard-indexing') {
        expect(h.liveDataFiles()).toEqual([])
      }
    }
  }
})

test('interop: upgrading held parent migrates legacy v1SkippedBackup spill under lease without creating duplicate copies', async () => {
  const buildUpgradeFixture = (tag: string) => {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-upg-${tag}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-upg-${tag}-c1.jsonl`
    const c2Name = `retry-20200101T000000003Z-upg-${tag}-c2.jsonl`
    const bkName = `spill-20200101T000000004Z-upg-${tag}-legbk.jsonl`
    const pPath = `${PART_DIR}/${pName}`
    const bkPath = `${PART_DIR}/${bkName}`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('retry', null, 'OLD_B')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
    expect(utf8Length(pGen2)).toBe(utf8Length(pGen1))
    const bkText = packFiles([dlLine('spill', `dl:${pName}#0`, 'NEW_A', `${pName}#0`)])[0]!
    h.files.set(pPath, pGen2)
    h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
    h.files.set(bkPath, bkText)
    h.files.set(
      `${PART_DIR}/outcome-done-preupg1g-${bkName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bkText),
          sending: true,
          by: 'preupg1g',
          stagedFor: pName,
          stagedForSize: utf8Length(pGen2),
          replaces: pName,
          backup: true,
          v1SkippedBackup: true,
          backupForSize: utf8Length(pGen2),
          backupForFnv1a: fnv1a(pGen2),
          backupFnv1a: fnv1a(bkText),
        })}\n`,
      ),
    )
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'WW',
      reasons: [],
      refusals: [],
      size: utf8Length(pGen1),
      sourceFnv1a: fnv1a(pGen1),
      waits: true,
      seq: 2,
      files: [c1Name, c2Name],
      written: [true, false],
    })
    return { h, pName, c1Name, c2Name, bkName, pPath, bkPath, bkText }
  }

  // Arm A: Normal upgrade migrates legacy spill into v1skip-* and retires old spill before 0.1.3 retires parent -> NEW_A delivered ONCE.
  {
    const { h, pName, bkPath } = buildUpgradeFixture('migrate')
    await h.newCurrent('cur-upg-migrate-1').backfill(['retry'], 'auto')
    expect(h.files.get(bkPath)).toBe('')
    const liveStashes = [...h.files.entries()].filter(([k, v]) => k.includes('/v1skip-') && k.endsWith(`-${pName}`) && v !== '')
    expect(liveStashes.length).toBe(1)

    // 0.1.3 auto retires pName and writes c2 (NEW_B).
    await h.newDist('dist-upg-migrate-1').backfill(['spill', 'retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')

    // 0.1.4 auto promotes v1skip-* and delivers NEW_A exactly once (not twice).
    await h.newCurrent('cur-upg-migrate-2').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-upg-migrate-3').backfill(['spill', 'retry'], 'auto')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm B: Failing to truncate the intact legacy spill rolls back the newly staged v1skip-* so 2 copies never coexist.
  {
    const { h, pName, bkPath, bkText } = buildUpgradeFixture('rollback')
    h.setWrite(async (p, text) => {
      if (p === bkPath && text === '') throw new Error('disk error truncating legacy spill')
    })
    await h.newCurrent('cur-upg-rollback-1').backfill(['retry'], 'auto')
    expect(h.files.get(bkPath)).toBe(bkText)
    const liveStashes = [...h.files.entries()].filter(([k, v]) => k.includes('/v1skip-') && k.endsWith(`-${pName}`) && v !== '')
    expect(liveStashes.length).toBe(0)

    // After transient error clears, migration succeeds cleanly and NEW_A delivers once.
    h.setWrite(null)
    h.advance(11 * 60 * 1000)
    await h.newCurrent('cur-upg-rollback-2').backfill(['retry'], 'auto')
    expect(h.files.get(bkPath)).toBe('')
    await h.newDist('dist-upg-rollback-1').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-upg-rollback-3').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-upg-rollback-4').backfill(['spill', 'retry'], 'auto')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
  }

  // Arm C: Foreign unexpired lease on legacy spill skips staging a duplicate v1skip-* copy.
  {
    const { h, pName, bkName, bkPath, bkText } = buildUpgradeFixture('leased')
    h.store.set(`lease:${TABLE}/${bkName}`, { by: 'other-session', holder: 'oh', until: h.io.now() + 5 * 60 * 1000 })
    await h.newCurrent('cur-upg-leased-1').backfill(['retry'], 'auto')
    expect(h.files.get(bkPath)).toBe(bkText)
    const liveStashes = [...h.files.entries()].filter(([k, v]) => k.includes('/v1skip-') && k.endsWith(`-${pName}`) && v !== '')
    expect(liveStashes.length).toBe(0)
  }

  // Arm D: Unrelated cut-off/torn or unreadable g-marks (both different-size and same-size as a skipped part)
  // never abort staging or block unrelated files.
  {
    const { h, pName, bkPath, bkText } = buildUpgradeFixture('torng')
    const unrelatedName = 'retry-20200101T000000099Z-unrelated.jsonl'
    const unrelatedText = packFiles([dlLine('retry', null, 'UNRELATED_ROW')])[0]!
    const tornTargetName = 'spill-20200101T000000098Z-tornhost.jsonl'
    const tornTargetText = packFiles([dlLine('spill', null, 'TORN_HOST_EXTRA_LONGER_PAYLOAD_ROW')])[0]!
    const sameSizeTornName = 'spill-20200101T000000097Z-samesizetorn.jsonl'
    const sameSizeTornText = packFiles([dlLine('spill', `dl:${pName}#0`, 'OTH_1', `${pName}#0`)])[0]!
    const sameSizeUnreadableName = 'spill-20200101T000000096Z-samesizeeio.jsonl'
    const sameSizeUnreadableText = packFiles([dlLine('spill', `dl:${pName}#0`, 'OTH_2', `${pName}#0`)])[0]!
    expect(utf8Length(sameSizeTornText)).toBe(utf8Length(bkText))
    expect(utf8Length(sameSizeUnreadableText)).toBe(utf8Length(bkText))
    h.files.set(`${PART_DIR}/${unrelatedName}`, unrelatedText)
    h.files.set(`${PART_DIR}/${tornTargetName}`, tornTargetText)
    h.files.set(`${PART_DIR}/outcome-done-cutoff1g-${tornTargetName}`, '{"size":123,"sending":true')
    h.files.set(`${PART_DIR}/${sameSizeTornName}`, sameSizeTornText)
    h.files.set(`${PART_DIR}/outcome-done-cutoff2g-${sameSizeTornName}`, '{"size":123,"sending":true')
    h.files.set(`${PART_DIR}/${sameSizeUnreadableName}`, sameSizeUnreadableText)
    const unreadableGMarkPath = `${PART_DIR}/outcome-done-cutoff3g-${sameSizeUnreadableName}`
    h.files.set(unreadableGMarkPath, '{"size":123,"sending":true')
    h.setRead(async p => {
      if (p === unreadableGMarkPath) throw new Error('simulated EIO on unrelated same-size g-mark')
      return undefined
    })
    const rep = await h.newCurrent('cur-upg-torng-1').backfill(['retry'], 'auto')
    h.setRead(null)
    expect(rep.error).toBeNull()
    expect(h.files.get(bkPath)).toBe('')
    expect(h.count('UNRELATED_ROW')).toBe(1)
    await h.newDist('dist-upg-torng-1').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-upg-torng-2').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-upg-torng-3').backfill(['spill', 'retry'], 'auto')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
  }

  // Arm E: Crash after writing migrated v1skip-* before truncating legacy spill (so both coexist when 0.1.3 retires P)
  // deduplicates in reconcileV1SkippedStashes so NEW_A still delivers exactly once.
  {
    const { h, pName, bkPath, bkText } = buildUpgradeFixture('crashmid')
    let wroteStash = false
    let blockedRollback = false
    h.setWrite(async (p, text) => {
      if (p.includes('/v1skip-') && p.endsWith(`-${pName}`) && text !== '') {
        wroteStash = true
        return
      }
      if (wroteStash && p === bkPath && text === '') {
        throw new Error('simulated crash before retiring legacy spill')
      }
      if (wroteStash && p.includes('/v1skip-') && p.endsWith(`-${pName}`) && text === '' && !blockedRollback) {
        blockedRollback = true
        throw new Error('process killed before rollback could run')
      }
    })
    await h.newCurrent('cur-upg-crashmid-1').backfill(['retry'], 'auto')
    h.setWrite(null)
    // Both the migrated v1skip-* stash and the legacy spill coexist on disk.
    expect(h.files.get(bkPath)).toBe(bkText)
    const liveStashes = [...h.files.entries()].filter(([k, v]) => k.includes('/v1skip-') && k.endsWith(`-${pName}`) && v !== '')
    expect(liveStashes.length).toBe(1)

    // 0.1.3 auto retires P digest-less after lease expires while both copies coexist.
    h.advance(11 * 60 * 1000)
    await h.newDist('dist-upg-crashmid-1').backfill(['retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')

    // 0.1.4 auto deduplicates the stash against the live legacy spill and delivers NEW_A ONCE.
    await h.newCurrent('cur-upg-crashmid-2').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-upg-crashmid-3').backfill(['spill', 'retry'], 'auto')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm F: Half-written throw when writing replacement v1skip-* during legacy migration cleans up
  // the torn stash so recovery reports zero incompleteFiles and delivers NEW_A once.
  {
    const { h, pName, bkPath, bkText } = buildUpgradeFixture('halfmig')
    let injectedHalf = false
    let halfPath = ''
    h.setWrite(async (p, text) => {
      if (!injectedHalf && p.includes('/v1skip-') && p.endsWith(`-${pName}`) && text !== '') {
        injectedHalf = true
        halfPath = p
        h.files.set(p, text.slice(0, Math.floor(text.length / 2)))
        throw new Error('simulated half-write during legacy migration')
      }
    })
    await h.newCurrent('cur-upg-halfmig-1').backfill(['retry'], 'auto')
    h.setWrite(null)
    expect(injectedHalf).toBe(true)
    expect(h.files.get(halfPath)).toBe('')
    expect(h.files.get(bkPath)).toBe(bkText)

    h.advance(11 * 60 * 1000)
    const rep2 = await h.newCurrent('cur-upg-halfmig-2').backfill(['retry'], 'auto')
    expect(rep2.error).toBeNull()
    expect(rep2.incompleteFiles).toEqual([])
    expect(h.files.get(bkPath)).toBe('')
    await h.newDist('dist-upg-halfmig-1').backfill(['spill', 'retry'], 'auto')
    const rep3 = await h.newCurrent('cur-upg-halfmig-3').backfill(['spill', 'retry'], 'auto')
    const rep4 = await h.newCurrent('cur-upg-halfmig-4').backfill(['spill', 'retry'], 'auto')
    expect(rep3.incompleteFiles).toEqual([])
    expect(rep4.incompleteFiles).toEqual([])
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: unchanged original child retains childGuard when backup cleanup fails or is leased so 0.1.3 auto cannot trigger backup resend', async () => {
  for (const mode of ['cleanup-write-error', 'backup-foreign-lease'] as const) {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-cguard-${mode}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-cguard-${mode}-c1.jsonl`
    const idA = '11111111-1111-4111-8111-111111111111'
    const idC1 = '22222222-2222-4222-8222-222222222222'
    const pText = packFiles([dlLine('retry', idA, 'P_ROW')])[0]!
    const c1Text = packFiles([dlLine('spill', idC1, 'C1_UNIQ')], pName)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    // Conflicting earlier v1 journal on pName triggers forced child discovery, guarding, and pre-dispatch backup of unchanged c1.
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: utf8Length(pText),
      waits: false,
      seq: 2,
      files: [],
      written: [],
    })

    let bkName = ''
    let injected = false
    h.setWrite(async (p, text) => {
      if (p.includes('/spill-') && !p.includes('/outcome') && !p.endsWith(`/${c1Name}`) && text.includes('C1_UNIQ')) {
        bkName = p.slice(`${PART_DIR}/`.length)
        return
      }
      if (mode === 'cleanup-write-error' && bkName !== '' && p === `${PART_DIR}/${bkName}` && text === '' && !injected) {
        injected = true
        throw new Error('transient failure emptying redundant backup')
      }
      if (mode === 'backup-foreign-lease' && bkName !== '' && p === `${PART_DIR}/${pName}` && text === '' && !injected) {
        injected = true
        h.store.set(`lease:${TABLE}/${bkName}`, { by: 'other-bk-holder', holder: 'obh', until: h.io.now() + 5 * 60 * 1000 })
      }
    })

    await h.newCurrent(`cur-cg-${mode}-1`).backfill(['retry'], 'force')
    h.setWrite(null)
    expect(bkName).not.toBe('')
    expect(injected).toBe(true)
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe(c1Text)
    expect(h.files.get(`${PART_DIR}/${bkName}`)).not.toBe('')

    // 0.1.3 auto MUST hold c1 (childGuard still stands while bkName awaits cleanup) instead of writing a digest-less receipt.
    await h.newDist(`dist-cg-${mode}-1`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('C1_UNIQ')).toBe(0)
    expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe(c1Text)

    // Once transient error clears / backup lease expires, 0.1.4 auto delivers c1 in v2 mode with exact sourceFnv1a and drops bkName cleanly.
    if (mode === 'backup-foreign-lease') h.advance(6 * 60 * 1000)
    await h.newCurrent(`cur-cg-${mode}-2`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-cg-${mode}-3`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('C1_UNIQ')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
    // Verify forceV2ForChildGuard persisted c1's retired completion mark in v2 (`d`-suffixed) with exact sourceFnv1a.
    const c1V2DoneMarks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${c1Name}`) && /outcome-done-[0-9a-z]+d-/.test(k) && v.includes('"retired":true'),
    )
    expect(c1V2DoneMarks.length).toBeGreaterThan(0)
    expect(c1V2DoneMarks.some(([, v]) => v.includes(`"sourceFnv1a":"${fnv1a(c1Text)}"`))).toBe(true)
  }
})

test('interop: older v2 checkpoints lacking rowKeys reconstruct delivered sibling coverage on backup recovery and writeOut repair', async () => {
  const buildLegacyV2Fixture = async (tag: string) => {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-norow-${tag}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-norow-${tag}-c1.jsonl`
    const idA = '00000000-0000-4000-8000-000000000000'
    const idOverlap = '11111111-1111-4111-8111-111111111111'
    const idPart1 = '22222222-2222-4222-8222-222222222222'
    const idPart2 = '33333333-3333-4333-8333-333333333333'
    const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idOverlap, 'R_OVERLAP')])[0]!
    const c1Text = packFiles(
      [dlLine('spill', idOverlap, 'R_OVERLAP'), dlLine('spill', idPart1, 'C1_PART1'), dlLine('retry', idPart2, 'C1_PART2')],
      pName,
    )[0]!
    const pSize = utf8Length(pText)
    const v1Key = `replayed:${TABLE}/${pName}`
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.store.set(v1Key, {
      fates: 'WW',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: true,
      seq: 2,
      files: [c1Name],
      written: [true],
    })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: true,
      seq: 5,
      files: [c1Name],
      written: [true],
    })
    h.setFetch(async tags => {
      if (tags.includes('R_OVERLAP')) {
        const idx = tags.indexOf('R_OVERLAP')
        return { status: 200, text: JSON.stringify({ insertErrors: [{ index: idx, errors: [{ reason: 'invalid', message: 'bad field' }] }] }) }
      }
      return null
    })
    h.setStoreDelete(async key => {
      if (key === v1Key) throw new Error('keep stuck v1')
    })
    h.setStoreSet(async key => {
      if (key === v1Key) throw new Error('keep stuck v1')
    })
    h.setWrite(async (p, text) => {
      if (p.includes('/outcome') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) {
        throw new Error('stop before parent retirement')
      }
      if (p === `${PART_DIR}/${pName}` && text === '') throw new Error('stop before truncating P')
      if (p === `${PART_DIR}/${c1Name}` && text === '') throw new Error('stop before truncating c1')
    })
    await h.newCurrent(`cur-norow-${tag}-1`).backfill(['spill', 'retry'], 'force')
    h.setWrite(null)
    h.setStoreDelete(null)
    h.setStoreSet(null)

    // Strip rowKeys, unreadableLines, and accountedKeys to simulate an authentic older pre-#62 v2 checkpoint.
    const v2Key = `replayed:v2:${TABLE}/${pName}`
    const v2 = h.store.get(v2Key) as {
      files: string[]
      accountedKeys?: string[]
      deliverableRefs: { name: string; size: number; fnv1a: string; replaces?: string; rowKeys?: string[]; unreadableLines?: string[] }[]
      backupFiles?: { name: string; replaces: string }[]
    }
    const strippedRefs = v2.deliverableRefs.map(({ rowKeys: _rk, unreadableLines: _ul, ...rest }) => rest)
    const { accountedKeys: _ak, ...v2WithoutAccounted } = v2
    h.store.set(v2Key, { ...v2WithoutAccounted, deliverableRefs: strippedRefs })
    const c1Reps = strippedRefs.filter(d => d.replaces === c1Name && d.name !== c1Name)
    const repPart1 = c1Reps.find(d => h.files.get(`${PART_DIR}/${d.name}`)?.includes('C1_PART1'))!
    const repPart2 = c1Reps.find(d => h.files.get(`${PART_DIR}/${d.name}`)?.includes('C1_PART2'))!
    const bkForC1 = (v2.backupFiles ?? []).find(b => b.replaces === c1Name)!
    const rejFileName = v2.files.find(f => f.startsWith('rejected-'))!
    return { h, pName, c1Name, repPart1, repPart2, bkForC1, rejFileName }
  }

  // Arm A: Delivered sibling repPart1 (lacking rowKeys) is NOT resent when backup recovers lost repPart2.
  {
    const { h, pName, c1Name, repPart1, repPart2, bkForC1, rejFileName } = await buildLegacyV2Fixture('bk')
    // Clear repPart1's temp mark so it delivers first, empty repPart2 and c1 unsent, and let 0.1.3 retire P.
    for (const k of [...h.files.keys()]) {
      if (k.includes('/outcome-done-') && (k.endsWith(`-${repPart1.name}`) || k.endsWith(`-${pName}`))) {
        h.files.set(k, '')
      }
    }
    await h.newCurrent('cur-norow-bk-2').backfill(['spill'], 'auto')
    expect(h.count('C1_PART1')).toBe(1)
    expect(h.files.get(`${PART_DIR}/${repPart1.name}`)).toBe('')

    h.files.set(`${PART_DIR}/${repPart2.name}`, '')
    h.files.set(`${PART_DIR}/${c1Name}`, '')
    await h.newDist('dist-norow-bk-1').backfill(['retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')

    await h.newCurrent('cur-norow-bk-3').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-norow-bk-4').backfill(['spill', 'retry'], 'auto')
    expect(h.count('C1_PART1')).toBe(1)
    expect(h.count('C1_PART2')).toBe(1)
    expect(h.files.get(`${PART_DIR}/${bkForC1.name}`)).toBe('')
    expect(h.liveDataFiles()).toEqual([`${PART_DIR}/${rejFileName}`])
  }

  // Arm B: Delivered sibling repPart1 (lacking rowKeys) is NOT regenerated when writeOut repairs lost repPart2 from live c1.
  {
    const { h, pName, repPart1, repPart2, rejFileName } = await buildLegacyV2Fixture('repair')
    for (const k of [...h.files.keys()]) {
      if (k.includes('/outcome-done-') && k.endsWith(`-${repPart1.name}`)) h.files.set(k, '')
    }
    await h.newCurrent('cur-norow-repair-2').backfill(['spill'], 'auto')
    expect(h.count('C1_PART1')).toBe(1)
    expect(h.files.get(`${PART_DIR}/${repPart1.name}`)).toBe('')

    // Empty repPart2 unsent while P and c1 are still live -> writeOut reconstructs repPart1 keys and repairs only repPart2.
    h.files.set(`${PART_DIR}/${repPart2.name}`, '')
    await h.newCurrent('cur-norow-repair-3').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-norow-repair-4').backfill(['spill', 'retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    expect(h.count('C1_PART1')).toBe(1)
    expect(h.count('C1_PART2')).toBe(1)
    expect(h.liveDataFiles()).toEqual([`${PART_DIR}/${rejFileName}`])
  }
})

test('interop: partially replayed child releases backup on auto when only parked rejected sibling remains live', async () => {
  const h = makeInteropHarness()
  const pName = 'retry-20200101T000000001Z-parkrej-p.jsonl'
  const c1Name = 'spill-20200101T000000002Z-parkrej-c1.jsonl'
  const idA = '00000000-0000-4000-8000-000000000000'
  const idOverlap = '11111111-1111-4111-8111-111111111111'
  const idSpill = '22222222-2222-4222-8222-222222222222'
  const idRej = '33333333-3333-4333-8333-333333333333'
  const rejLine = JSON.stringify({
    v: 1,
    kind: 'rejected',
    reason: 'bad schema',
    attempts: 1,
    failed_at: '2026-10-13T20:01:02.003Z',
    table: TABLE,
    row: rowOf(idRej, 'C1_PARKED_REJ'),
  })
  const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idOverlap, 'R_OVERLAP')])[0]!
  const c1Text = packFiles([dlLine('spill', idOverlap, 'R_OVERLAP'), dlLine('spill', idSpill, 'C1_SPILL_OK'), rejLine], pName)[0]!
  const pSize = utf8Length(pText)
  const v1Key = `replayed:${TABLE}/${pName}`
  h.files.set(`${PART_DIR}/${pName}`, pText)
  h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
  h.store.set(v1Key, {
    fates: 'WW',
    reasons: [],
    refusals: [],
    size: pSize,
    waits: true,
    seq: 2,
    files: [c1Name],
    written: [true],
  })
  h.store.set(`replayed:v2:${TABLE}/${pName}`, {
    fates: 'LW',
    reasons: [],
    refusals: [],
    size: pSize,
    waits: true,
    seq: 5,
    files: [c1Name],
    written: [true],
  })
  h.setFetch(async tags => {
    if (tags.includes('R_OVERLAP')) {
      const idx = tags.indexOf('R_OVERLAP')
      return { status: 200, text: JSON.stringify({ insertErrors: [{ index: idx, errors: [{ reason: 'invalid', message: 'bad field' }] }] }) }
    }
    return null
  })
  h.setStoreDelete(async key => {
    if (key === v1Key) throw new Error('keep stuck v1')
  })
  h.setStoreSet(async key => {
    if (key === v1Key) throw new Error('keep stuck v1')
  })
  h.setWrite(async (p, text) => {
    if (p.includes('/outcome') && p.endsWith(`-${pName}`) && text.includes('"retired":true')) {
      throw new Error('stop before parent retirement')
    }
    if (p === `${PART_DIR}/${pName}` && text === '') throw new Error('stop before truncating P')
    if (p === `${PART_DIR}/${c1Name}` && text === '') throw new Error('stop before truncating c1')
  })
  await h.newCurrent('cur-parkrej-1').backfill(['spill', 'retry'], 'force')
  h.setWrite(null)
  h.setStoreDelete(null)
  h.setStoreSet(null)

  const v2 = h.store.get(`replayed:v2:${TABLE}/${pName}`) as {
    files: string[]
    deliverableRefs: { name: string; replaces?: string }[]
    backupFiles?: { name: string; replaces: string }[]
  }
  const c1Reps = v2.deliverableRefs.filter(d => d.replaces === c1Name && d.name !== c1Name)
  const repSpill = c1Reps.find(d => d.name.startsWith('spill-'))!
  const repRej = c1Reps.find(d => d.name.startsWith('rejected-'))!
  const bkForC1 = (v2.backupFiles ?? []).find(b => b.replaces === c1Name)!
  const pRejFile = v2.files.find(f => f.startsWith('rejected-'))!

  // Empty repSpill unsent while repRej stays parked; let 0.1.3 retire P from stuck v1.
  h.files.set(`${PART_DIR}/${repSpill.name}`, '')
  for (const k of [...h.files.keys()]) {
    if (k.includes('/outcome-done-') && k.endsWith(`-${pName}`)) h.files.set(k, '')
  }
  await h.newDist('dist-parkrej-1').backfill(['retry'], 'auto')
  expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')

  // Auto pass 1 replays c1 (skips R_OVERLAP + C1_PARKED_REJ, delivers C1_SPILL_OK);
  // auto pass 2 must release bkForC1 cleanly rather than stranding it behind parked repRej.
  await h.newCurrent('cur-parkrej-2').backfill(['spill', 'retry'], 'auto')
  await h.newCurrent('cur-parkrej-3').backfill(['spill', 'retry'], 'auto')
  expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe('')
  expect(h.files.get(`${PART_DIR}/${bkForC1.name}`)).toBe('')
  expect(h.count('C1_SPILL_OK')).toBe(1)
  expect(h.count('C1_PARKED_REJ')).toBe(0)
  expect(h.files.get(`${PART_DIR}/${repRej.name}`)).not.toBe('')

  // Manual command backfill delivers the parked rejected sibling exactly once.
  h.setFetch(null)
  await h.newCurrent('cur-parkrej-4').backfill(['spill', 'retry', 'rejected'], 'command')
  expect(h.count('C1_PARKED_REJ')).toBe(1)
  expect(h.count('C1_SPILL_OK')).toBe(1)
  expect(h.files.get(`${PART_DIR}/${repRej.name}`)).toBe('')
  expect(h.files.get(`${PART_DIR}/${pRejFile}`)).toBe('')

  // Arm B: When the parked rejected sibling is parent-linked (`parent: P`) and 0.1.3 retired P
  // without naming it, auto MUST hold bkForC1 (not drop it) so 0.1.3 command parentFate cannot lose C1_PARKED_REJ.
  {
    const h2 = makeInteropHarness()
    const pName2 = 'retry-20200101T000000001Z-parkrej-vuln-p.jsonl'
    const c1Name2 = 'spill-20200101T000000002Z-parkrej-vuln-c1.jsonl'
    const pText2 = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idOverlap, 'R_OVERLAP')])[0]!
    const c1Text2 = packFiles([dlLine('spill', idOverlap, 'R_OVERLAP'), dlLine('spill', idSpill, 'C1_SPILL_V'), rejLine], pName2)[0]!
    const pSize2 = utf8Length(pText2)
    h2.files.set(`${PART_DIR}/${pName2}`, pText2)
    h2.files.set(`${PART_DIR}/${c1Name2}`, c1Text2)
    h2.store.set(`replayed:${TABLE}/${pName2}`, {
      fates: 'WW',
      reasons: [],
      refusals: [],
      size: pSize2,
      waits: true,
      seq: 2,
      files: [c1Name2],
      written: [true],
    })
    h2.store.set(`replayed:v2:${TABLE}/${pName2}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: pSize2,
      waits: true,
      seq: 5,
      files: [c1Name2],
      written: [true],
    })
    h2.setFetch(async tags => {
      if (tags.includes('R_OVERLAP')) {
        const idx = tags.indexOf('R_OVERLAP')
        return { status: 200, text: JSON.stringify({ insertErrors: [{ index: idx, errors: [{ reason: 'invalid', message: 'bad field' }] }] }) }
      }
      return null
    })
    h2.setWrite(async (p, text) => {
      if (p.includes('/outcome') && p.endsWith(`-${pName2}`) && text.includes('"retired":true')) {
        throw new Error('crash before P retirement')
      }
      if (p === `${PART_DIR}/${pName2}` && text === '') throw new Error('crash before truncating P')
      if (p === `${PART_DIR}/${c1Name2}` && text === '') throw new Error('crash before truncating c1')
    })
    await h2.newCurrent('cur-parkrej-v-1').backfill(['spill', 'retry'], 'force')
    h2.setWrite(null)

    const v2b = h2.store.get(`replayed:v2:${TABLE}/${pName2}`) as {
      deliverableRefs: { name: string; replaces?: string }[]
      backupFiles?: { name: string; replaces: string }[]
    }
    const reps2 = v2b.deliverableRefs.filter(d => d.replaces === c1Name2 && d.name !== c1Name2)
    const repSpill2 = reps2.find(d => d.name.startsWith('spill-'))!
    const repRej2 = reps2.find(d => d.name.startsWith('rejected-'))!
    const bkForC12 = (v2b.backupFiles ?? []).find(b => b.replaces === c1Name2)!
    // Confirm repRej2 is parent-linked (`parent: pName2`).
    expect(h2.files.get(`${PART_DIR}/${repRej2.name}`)).toContain(`"parent":"${pName2}"`)

    // 0.1.3 force retires P without naming repSpill2 or repRej2, then 0.1.3 auto drops repSpill2.
    await h2.newDist('dist-parkrej-v-1').backfill(['retry'], 'force')
    await h2.newDist('dist-parkrej-v-2').backfill(['spill', 'retry'], 'auto')
    expect(h2.files.get(`${PART_DIR}/${pName2}`)).toBe('')
    expect(h2.files.get(`${PART_DIR}/${repSpill2.name}`)).toBe('')
    expect(h2.files.get(`${PART_DIR}/${repRej2.name}`)).not.toBe('')

    // 0.1.4 auto delivers c1 (C1_SPILL_V) and MUST KEEP bkForC12 alive because repRej2 is vulnerable to 0.1.3 parentFate.
    await h2.newCurrent('cur-parkrej-v-2').backfill(['spill', 'retry'], 'auto')
    await h2.newCurrent('cur-parkrej-v-3').backfill(['spill', 'retry'], 'auto')
    expect(h2.count('C1_SPILL_V')).toBe(1)
    expect(h2.files.get(`${PART_DIR}/${c1Name2}`)).toBe('')
    expect(h2.files.get(`${PART_DIR}/${bkForC12.name}`)).not.toBe('')

    // Even if 0.1.3 command subsequently drops parent-linked repRej2 unsent, 0.1.4 command rescues C1_PARKED_REJ from bkForC12!
    h2.setFetch(null)
    await h2.newDist('dist-parkrej-v-3').backfill(['spill', 'retry', 'rejected'], 'command')
    expect(h2.files.get(`${PART_DIR}/${repRej2.name}`)).toBe('')
    expect(h2.count('C1_PARKED_REJ')).toBe(0)
    await h2.newCurrent('cur-parkrej-v-4').backfill(['spill', 'retry', 'rejected'], 'command')
    expect(h2.count('C1_PARKED_REJ')).toBe(1)
    expect(h2.count('C1_SPILL_V')).toBe(1)
  }
})

test('interop: Phase 4 re-checks backup bytes after bLeaseConfirm so same-size swap during storeGet without lease change is never truncated', async () => {
  const h = makeInteropHarness()
  const idA = '11111111-1111-4111-8111-111111111111'
  const idB = '22222222-2222-4222-8222-222222222222'
  const pName = 'retry-20200101T000000001Z-p4postlease-p.jsonl'
  const c1Name = 'spill-20200101T000000002Z-p4postlease-c1.jsonl'
  const bOldName = 'spill-20200101T000000003Z-p4postlease-bk.jsonl'
  const pText = packFiles([dlLine('retry', idA, 'A'), dlLine('retry', idB, 'B')])[0]!
  const c1Text = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', null, 'C1_P4_POST1')], pName)[0]!
  const pSize = utf8Length(pText)
  const c1Size = utf8Length(c1Text)
  const bOldText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4_POST1', `${c1Name}#1`)], c1Name)[0]!
  const bSwappedText = packFiles([dlLine('spill', idB, 'B'), dlLine('spill', `dl:${c1Name}#1`, 'C1_P4_POST2', `${c1Name}#1`)], c1Name)[0]!
  expect(utf8Length(bSwappedText)).toBe(utf8Length(bOldText))
  h.files.set(`${PART_DIR}/${pName}`, pText)
  h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
  h.files.set(`${PART_DIR}/${bOldName}`, bOldText)
  h.files.set(
    `${PART_DIR}/outcome-done-oldplg-${bOldName}`,
    sealFile(
      `${JSON.stringify({
        size: utf8Length(bOldText),
        sending: true,
        by: 'oldplg',
        stagedFor: pName,
        stagedForSize: pSize,
        replaces: c1Name,
        backup: true,
        backupForSize: c1Size,
        backupForFnv1a: fnv1a(c1Text),
        backupFnv1a: fnv1a(bOldText),
        attempt: 'old-p4-postlease',
      })}\n`,
    ),
  )
  h.files.set(
    `${PART_DIR}/outcome-done-prevpl-${c1Name}`,
    sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: c1Size + 77, waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
  )
  h.store.set(`replayed:${TABLE}/${pName}`, { fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [] })
  h.store.set(`replayed:v2:${TABLE}/${pName}`, { fates: 'LW', reasons: [], refusals: [], size: pSize, waits: true, seq: 5, files: [c1Name], written: [true] })

  let standaloneWritten = false
  let leaseAcquiredInPhase4 = false
  let sawResFinalRead = false
  let swappedDuringConfirm = false
  h.setWrite(async (p, text) => {
    if (p.includes('/spill-') && !p.includes('/outcome') && text.includes('C1_P4_POST1') && !text.includes(`"parent":"${c1Name}"`)) {
      standaloneWritten = true
    }
  })
  h.setStoreSet(async k => {
    if (standaloneWritten && k === `lease:${TABLE}/${bOldName}`) {
      leaseAcquiredInPhase4 = true
    }
  })
  h.setRead(async p => {
    if (leaseAcquiredInPhase4 && !sawResFinalRead && p === `${PART_DIR}/${bOldName}`) {
      sawResFinalRead = true
    }
    return undefined
  })
  h.setStoreGet(async k => {
    if (sawResFinalRead && !swappedDuringConfirm && k === `lease:${TABLE}/${bOldName}`) {
      swappedDuringConfirm = true
      h.files.set(`${PART_DIR}/${bOldName}`, bSwappedText)
    }
  })
  await h.newCurrent('cur-p4-postlease-1').backfill(['retry'], 'force')
  expect(sawResFinalRead).toBe(true)
  expect(swappedDuringConfirm).toBe(true)
  expect(h.files.get(`${PART_DIR}/${bOldName}`)).toBe(bSwappedText)
  expect(h.count('C1_P4_POST2')).toBe(0)
})

test('interop: colliding digest-less 0.1.3 mark never discards never-published v1skip-* stash while post-promotion 0.1.3 mark is honored', async () => {
  const buildStashFixture = (tag: string) => {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-col-${tag}-p.jsonl`
    const dName = `spill-20200101T000000002Z-col-${tag}-d.jsonl`
    const stashName = `v1skip-st1-${pName}`
    const partText = packFiles([dlLine('spill', `dl:${pName}#0`, 'NEW_A', `${pName}#0`)])[0]!
    const partBody = partText.slice(0, partText.lastIndexOf('\n', partText.length - 2) + 1)
    const pText = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
    const pSize = utf8Length(pText)
    // Parent already retired by 0.1.3 with digest-less done mark.
    h.files.set(`${PART_DIR}/${pName}`, '')
    h.files.set(
      `${PART_DIR}/outcome-done-old013p-${pName}`,
      sealFile(`${JSON.stringify({ fates: 'WW', reasons: [], refusals: [], size: pSize, waits: true, seq: 2, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    const header = JSON.stringify({
      v1SkippedStash: true,
      parent: pName,
      parentSize: pSize,
      parentFnv1a: fnv1a(pText),
      partKind: 'spill',
      deliverName: dName,
      partSize: utf8Length(partText),
      partFnv1a: fnv1a(partText),
      stagedAt: h.io.now(),
    })
    h.files.set(`${PART_DIR}/${stashName}`, sealFile(`${header}\n${partBody}`))
    return { h, pName, dName, stashName, partText }
  }

  // Arm A: Never-published stash with pre-existing colliding digest-less 0.1.3 mark on deliverName promotes to -r1 instead of discarding.
  {
    const { h, dName, stashName, partText } = buildStashFixture('neverpub')
    h.files.set(`${PART_DIR}/${dName}`, '')
    h.files.set(
      `${PART_DIR}/outcome-done-coll013-${dName}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: utf8Length(partText), waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() - 1000 })}\n`),
    )
    await h.newCurrent('cur-col-neverpub-1').backfill(['spill'], 'auto')
    expect(h.files.get(`${PART_DIR}/${stashName}`)).toBe('')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm B: Immutable stamped stash copy (never rewriting original stash in place) honors subsequent 0.1.3 digest-less delivery without promoting -r1.
  {
    const { h, pName, dName, stashName } = buildStashFixture('postprom')
    let inPlaceNonEmptyRewrite = false
    let promotedWritten = false
    let stampedStashPath = ''
    h.setWrite(async (p, text) => {
      if (p === `${PART_DIR}/${stashName}` && text !== '') inPlaceNonEmptyRewrite = true
      if (p.includes('/v1skip-') && p.endsWith(`-${pName}`) && p !== `${PART_DIR}/${stashName}` && text !== '') {
        stampedStashPath = p
      }
      if (p === `${PART_DIR}/${dName}` && text !== '') promotedWritten = true
      if (promotedWritten && p === stampedStashPath && text === '') {
        throw new Error('crash right after promoting targetPath')
      }
    })
    await h.newCurrent('cur-col-postprom-1').backfill(['spill'], 'auto')
    h.setWrite(null)
    expect(inPlaceNonEmptyRewrite).toBe(false)
    expect(stampedStashPath).not.toBe('')
    expect(h.files.get(`${PART_DIR}/${stashName}`)).toBe('')
    expect(h.files.get(`${PART_DIR}/${dName}`)).not.toBe('')
    expect(h.files.get(stampedStashPath)).toContain(`"promotedName":"${dName}"`)

    // 0.1.3 delivers promoted dName and writes a digest-less done mark.
    h.advance(1000)
    await h.newDist('dist-col-postprom-1').backfill(['spill'], 'auto')
    expect(h.files.get(`${PART_DIR}/${dName}`)).toBe('')
    expect(h.count('NEW_A')).toBe(1)

    // 0.1.4 reconciles the surviving stamped stash without duplicating NEW_A onto -r1.
    await h.newCurrent('cur-col-postprom-2').backfill(['spill'], 'auto')
    expect(h.files.get(stampedStashPath)).toBe('')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm C: Cut-off empty or half-written failure when writing the new immutable stamped stash
  // leaves the original stash untouched, reports zero incomplete files on recovery, and delivers NEW_A once.
  for (const cutMode of ['empty', 'half-written'] as const) {
    const { h, pName, stashName } = buildStashFixture(`cut-${cutMode}`)
    const origStashText = h.files.get(`${PART_DIR}/${stashName}`)!
    let injected = false
    h.setWrite(async (p, text) => {
      if (!injected && p.includes('/v1skip-') && p.endsWith(`-${pName}`) && p !== `${PART_DIR}/${stashName}` && text !== '') {
        injected = true
        h.files.set(p, cutMode === 'empty' ? '' : text.slice(0, Math.floor(text.length / 2)))
        throw new Error(`simulated ${cutMode} write on stamped stash`)
      }
    })
    await h.newCurrent(`cur-col-cut-${cutMode}-1`).backfill(['spill'], 'auto')
    h.setWrite(null)
    expect(injected).toBe(true)
    expect(h.files.get(`${PART_DIR}/${stashName}`)).toBe(origStashText)

    const rep = await h.newCurrent(`cur-col-cut-${cutMode}-2`).backfill(['spill'], 'auto')
    expect(rep.incompleteFiles).toEqual([])
    expect(h.count('NEW_A')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm D: When deliverName and all -r1..-r7 candidates collide, promotion picks a fresh custom promotedName,
  // TS 24h retention protects that custom promotedName while the stamped stash lives, and recovery honors 0.1.3 delivery on it.
  {
    const { h, pName, dName, stashName, partText } = buildStashFixture('beyondr7')
    const stem = dName.slice(0, -'.jsonl'.length)
    for (const cName of [dName, ...[1, 2, 3, 4, 5, 6, 7].map(i => `${stem}-r${i}.jsonl`)]) {
      h.files.set(`${PART_DIR}/${cName}`, '')
      h.files.set(
        `${PART_DIR}/outcome-done-coll013-${cName}`,
        sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: utf8Length(partText), waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() - 1000 })}\n`),
      )
    }
    let stampedPath = ''
    let promotedCustomName = ''
    h.setWrite(async (p, text) => {
      if (p.includes('/v1skip-') && p.endsWith(`-${pName}`) && p !== `${PART_DIR}/${stashName}` && text !== '') {
        stampedPath = p
        const firstLine = JSON.parse(text.slice(0, text.indexOf('\n'))) as { promotedName?: string }
        promotedCustomName = firstLine.promotedName ?? ''
      }
      if (promotedCustomName !== '' && p === stampedPath && text === '' && (h.files.get(`${PART_DIR}/${promotedCustomName}`) ?? '') !== '') {
        throw new Error('crash before truncating stamped stash for custom promotedName')
      }
    })
    await h.newCurrent('cur-col-beyondr7-1').backfill(['spill'], 'auto')
    h.setWrite(null)
    expect(promotedCustomName).not.toBe('')
    expect(promotedCustomName).not.toBe(dName)
    expect(h.files.get(`${PART_DIR}/${promotedCustomName}`)).toBe(partText)

    // 0.1.3 delivers promotedCustomName with digest-less done mark.
    h.advance(1000)
    await h.newDist('dist-col-beyondr7-1').backfill(['spill'], 'auto')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.files.get(`${PART_DIR}/${promotedCustomName}`)).toBe('')

    // Even after 25h (past retention window), while stamped stash is held by a foreign lease,
    // TS retention MUST NOT wipe promotedCustomName's done mark; once lease clears, recovery honors it with 0 duplicate.
    const stampedBase = stampedPath.slice(`${PART_DIR}/`.length)
    h.store.set(`lease:${TABLE}/${stampedBase}`, { by: 'other-holder', holder: 'oh', until: h.io.now() + 26 * 60 * 60 * 1000 })
    h.advance(25 * 60 * 60 * 1000)
    await h.newCurrent('cur-col-beyondr7-ret').backfill(['spill'], 'auto')
    const customMarksAfterRet = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${promotedCustomName}`) && v !== '',
    )
    expect(customMarksAfterRet.length).toBeGreaterThan(0)

    h.store.delete(`lease:${TABLE}/${stampedBase}`)
    await h.newCurrent('cur-col-beyondr7-2').backfill(['spill'], 'auto')
    expect(h.files.get(stampedPath)).toBe('')
    expect(h.count('NEW_A')).toBe(1)
  }

  // Arm E: Concurrent lease expiry during CoW stamped-stash handoff (old-lease-expired-only
  // and both-leases-expired) plus post-commit write error never drop the sole copy of NEW_A.
  for (const stallMode of ['old-only', 'both'] as const) {
    const { h, pName, stashName } = buildStashFixture(`stall-${stallMode}`)
    let newStashName = ''
    let sawReadBack = false
    let interleaved = false
    let oldStillAliveDuringB = false
    let newStillAliveDuringB = false
    h.setStoreSet(async k => {
      if (k === `lease:${TABLE}/${stashName}`) {
        // Advance 5s after oldStash's lease is written so newStash's lease
        // (acquired later in this pass) outlives oldStash's lease by 5s.
        h.advance(5_000)
      } else if (k.startsWith(`lease:${TABLE}/v1skip-`) && newStashName === '') {
        newStashName = k.slice(`lease:${TABLE}/`.length)
      }
    })
    h.setRead(async p => {
      if (newStashName !== '' && p === `${PART_DIR}/${newStashName}`) {
        sawReadBack = true
      }
      return undefined
    })
    h.setStoreGet(async k => {
      if (
        sawReadBack &&
        !interleaved &&
        (k === `lease:${TABLE}/${stashName}` || k === `lease:${TABLE}/${newStashName}`)
      ) {
        interleaved = true
        h.setStoreSet(null)
        h.setRead(null)
        h.setStoreGet(null)
        // Clock is at t0+5s (oldLease expires at t0+10m, newLease at t0+10m+5s).
        // Advance to t0+10m+2s for 'old-only' (old expired, new still valid),
        // or t0+10m+10s for 'both' (both expired).
        h.advance(stallMode === 'old-only' ? 10 * 60 * 1000 - 3_000 : 10 * 60 * 1000 + 5_000)
        await h.newCurrent(`cur-stall-${stallMode}-b`).backfill(['spill'], 'auto')
        oldStillAliveDuringB = (h.files.get(`${PART_DIR}/${stashName}`) ?? '') !== ''
        newStillAliveDuringB = (h.files.get(`${PART_DIR}/${newStashName}`) ?? '') !== ''
      }
    })
    await h.newCurrent(`cur-stall-${stallMode}-a`).backfill(['spill'], 'auto')
    h.setStoreSet(null)
    h.setRead(null)
    h.setStoreGet(null)
    expect(interleaved).toBe(true)
    if (stallMode === 'old-only') {
      // While A still holds newStash's lease, B must neither drop oldStash nor double-promote.
      expect(oldStillAliveDuringB).toBe(true)
      expect(newStillAliveDuringB).toBe(true)
      // A exited on expired oldStash lease without truncating verified newStashPath.
      expect(h.files.get(`${PART_DIR}/${newStashName}`)).not.toBe('')
    }
    h.advance(10_000)
    const finRep = await h.newCurrent(`cur-stall-${stallMode}-c`).backfill(['spill'], 'auto')
    expect(finRep.error).toBeNull()
    expect(finRep.incompleteFiles).toEqual([])
    expect(h.count('NEW_A')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
    const liveStashes = [...h.files.entries()].filter(
      ([k, v]) => k.startsWith(`${PART_DIR}/v1skip-`) && k.endsWith(`-${pName}`) && v !== '',
    )
    expect(liveStashes).toEqual([])
  }

  // Arm F: If writeFile(newStashPath) persists a complete valid stamped copy before throwing
  // (e.g. close error), catch preserves it instead of truncating and recovery delivers NEW_A once.
  {
    const { h, pName, stashName } = buildStashFixture('post-commit-err')
    let newStashPath = ''
    h.setWrite(async (p, text) => {
      if (newStashPath === '' && p.includes('/v1skip-') && p.endsWith(`-${pName}`) && p !== `${PART_DIR}/${stashName}` && text !== '') {
        newStashPath = p
        h.files.set(p, text)
        throw new Error('simulated EIO on close after durable stamped write')
      }
    })
    await h.newCurrent('cur-post-commit-1').backfill(['spill'], 'auto')
    h.setWrite(null)
    expect(newStashPath).not.toBe('')
    expect(h.files.get(newStashPath)).not.toBe('')
    const rep = await h.newCurrent('cur-post-commit-2').backfill(['spill'], 'auto')
    expect(rep.error).toBeNull()
    expect(rep.incompleteFiles).toEqual([])
    expect(h.count('NEW_A')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm G: A stamped sibling MUST defer while a matching live unstamped predecessor still exists
  // (both when oldStash is foreign-leased and when retiring oldStash hits a transient write error),
  // preventing duplicate delivery under 0.1.3 digest-less delivery or custom beyond-r7 names.
  for (const mode of ['foreign-leased-old', 'retire-old-eio'] as const) {
    const { h, pName, dName, stashName } = buildStashFixture(`stamped-defers-${mode}`)
    // Create both oldStash and a valid unleased stamped newStash via post-commit write error.
    let newStashPath = ''
    h.setWrite(async (p, text) => {
      if (newStashPath === '' && p.includes('/v1skip-') && p.endsWith(`-${pName}`) && p !== `${PART_DIR}/${stashName}` && text !== '') {
        newStashPath = p
        h.files.set(p, text)
        throw new Error('simulated close error leaving both oldStash and newStash on disk')
      }
    })
    await h.newCurrent(`cur-sdef-${mode}-1`).backfill(['spill'], 'auto')
    h.setWrite(null)
    expect(h.files.get(`${PART_DIR}/${stashName}`)).not.toBe('')
    expect(h.files.get(newStashPath)).not.toBe('')

    if (mode === 'foreign-leased-old') {
      // Hold foreign lease on oldStash while newStash is unleased: newStash must NOT promote/truncate!
      h.store.set(`lease:${TABLE}/${stashName}`, { by: 'other-session', holder: 'oh', until: h.io.now() + 5 * 60 * 1000 })
      await h.newCurrent(`cur-sdef-${mode}-2`).backfill(['spill'], 'auto')
      expect(h.files.get(`${PART_DIR}/${dName}`) ?? '').toBe('')
      expect(h.files.get(newStashPath)).not.toBe('')
      expect(h.count('NEW_A')).toBe(0)
      h.store.delete(`lease:${TABLE}/${stashName}`)
    } else {
      // Fail the truncation of oldStash once: rank-1 newStash must defer instead of promoting while oldStash lives!
      let failedRetire = false
      h.setWrite(async (p, text) => {
        if (!failedRetire && p === `${PART_DIR}/${stashName}` && text === '') {
          failedRetire = true
          throw new Error('simulated transient EIO truncating superseded oldStash')
        }
      })
      await h.newCurrent(`cur-sdef-${mode}-2`).backfill(['spill'], 'auto')
      h.setWrite(null)
      expect(failedRetire).toBe(true)
      expect(h.files.get(`${PART_DIR}/${stashName}`)).not.toBe('')
      expect(h.files.get(newStashPath)).not.toBe('')
      expect(h.files.get(`${PART_DIR}/${dName}`) ?? '').toBe('')
      expect(h.count('NEW_A')).toBe(0)
    }

    // Once oldStash can settle, rank-0 retires oldStash and rank-1 promotes newStash ONCE.
    await h.newCurrent(`cur-sdef-${mode}-3`).backfill(['spill'], 'auto')
    expect(h.files.get(`${PART_DIR}/${stashName}`)).toBe('')
    expect(h.files.get(newStashPath)).toBe('')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm H: Under old-lease-only expiry while Session A has a half-written ('torn') foreign-leased
  // newStashA on disk (with deliverName..-r7 colliding), Session B defers oldStash instead of racing
  // to create a competing custom-named newStashB -> NEW_A delivers exactly once.
  {
    const { h, pName, dName, stashName, partText } = buildStashFixture('torn-leased-sib')
    const stem = dName.slice(0, -'.jsonl'.length)
    for (const cName of [dName, ...[1, 2, 3, 4, 5, 6, 7].map(i => `${stem}-r${i}.jsonl`)]) {
      h.files.set(`${PART_DIR}/${cName}`, '')
      h.files.set(
        `${PART_DIR}/outcome-done-coll013-${cName}`,
        sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: utf8Length(partText), waits: false, seq: 1, files: [], written: [], retired: true, retiredAt: h.io.now() - 1000 })}\n`),
      )
    }
    let newStashNameA = ''
    let interleaved = false
    let oldAliveAfterB = false
    h.setStoreSet(async k => {
      if (k === `lease:${TABLE}/${stashName}`) {
        h.advance(5_000)
      } else if (k.startsWith(`lease:${TABLE}/v1skip-`) && newStashNameA === '') {
        newStashNameA = k.slice(`lease:${TABLE}/`.length)
      }
    })
    h.setWrite(async (p, text) => {
      if (!interleaved && newStashNameA !== '' && p === `${PART_DIR}/${newStashNameA}` && text !== '') {
        interleaved = true
        h.setStoreSet(null)
        h.setWrite(null)
        // Simulate non-atomic mid-write: partial ('torn') bytes on disk while A still holds newStashNameA's lease,
        // and oldStash's lease has just expired.
        h.files.set(p, text.slice(0, Math.floor(text.length / 2)))
        h.advance(10 * 60 * 1000 - 3_000)
        await h.newCurrent('cur-torn-sib-b').backfill(['spill'], 'auto')
        oldAliveAfterB = (h.files.get(`${PART_DIR}/${stashName}`) ?? '') !== ''
        // Now let A finish writing the full stamped text (default write runs after hook returns).
      }
    })
    await h.newCurrent('cur-torn-sib-a').backfill(['spill'], 'auto')
    h.setStoreSet(null)
    h.setWrite(null)
    expect(interleaved).toBe(true)
    expect(oldAliveAfterB).toBe(true)
    expect(h.count('NEW_A')).toBe(0)

    h.advance(10_000)
    const finRep = await h.newCurrent('cur-torn-sib-c').backfill(['spill'], 'auto')
    expect(finRep.error).toBeNull()
    expect(finRep.incompleteFiles).toEqual([])
    expect(h.count('NEW_A')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: split backup with mixed child fates skips child-landed rows on double-fault rescue via landedRowKeys and legacy index fallback', async () => {
  for (const mode of ['landed-row-keys', 'legacy-stamped-index'] as const) {
    const h = makeInteropHarness()
    const pName = `retry-20200101T000000001Z-split-${mode}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-split-${mode}-c1.jsonl`
    const rep2Name = `retry-20200101T000000003Z-split-${mode}-rep2.jsonl`
    const bk1Name = `spill-20200101T000000004Z-split-${mode}-bk1.jsonl`
    const bk2Name = `spill-20200101T000000005Z-split-${mode}-bk2.jsonl`
    const idLanded = mode === 'landed-row-keys' ? '11111111-1111-4111-8111-111111111111' : `dl:${c1Name}#0`
    const idKept = mode === 'landed-row-keys' ? '22222222-2222-4222-8222-222222222222' : `dl:${c1Name}#1`
    const idSkipped = mode === 'landed-row-keys' ? '33333333-3333-4333-8333-333333333333' : `dl:${c1Name}#2`
    const key0 = mode === 'landed-row-keys' ? undefined : `${c1Name}#0`
    const key1 = mode === 'landed-row-keys' ? undefined : `${c1Name}#1`
    const key2 = mode === 'landed-row-keys' ? undefined : `${c1Name}#2`
    const lineLanded = dlLine('spill', idLanded, 'C1_LANDED', key0)
    const lineKept = JSON.stringify({
      v: 1,
      kind: 'rejected',
      reason: 'kept rejected row',
      attempts: 1,
      failed_at: '2026-10-13T20:01:02.003Z',
      table: TABLE,
      row: rowOf(idKept, 'C1_KEPT_REJ'),
      ...(key1 !== undefined ? { key: key1 } : {}),
    })
    const lineSkipped = dlLine('spill', idSkipped, 'C1_SKIPPED', key2)

    const c1Text = packFiles([lineLanded, lineKept, lineSkipped], pName)[0]!
    const rep2Text = packFiles([lineSkipped])[0]!
    const bk1Text = packFiles([lineLanded, lineSkipped])[0]!
    const bk2Text = packFiles([lineKept])[0]!
    const pText = packFiles([dlLine('retry', '99999999-9999-4999-8999-999999999999', 'P_ONLY')])[0]!
    const pSize = utf8Length(pText)
    const c1Size = utf8Length(c1Text)
    const c1Digest = fnv1a(c1Text)

    // Retired parent naming c1 and rep2 (live sibling covering C1_SKIPPED), plus split backups bk1 (2 lines) + bk2 (1 line).
    h.files.set(`${PART_DIR}/${pName}`, '')
    h.files.set(
      `${PART_DIR}/outcome-done-p1d-${pName}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: pSize,
          sourceFnv1a: fnv1a(pText),
          waits: true,
          seq: 5,
          files: [c1Name, rep2Name],
          written: [true, true],
          retired: true,
          retiredAt: h.io.now(),
          attempt: 'att-split',
          attempts: ['att-split'],
          deliverableRefs: [
            {
              name: rep2Name,
              size: utf8Length(rep2Text),
              fnv1a: fnv1a(rep2Text),
              replaces: c1Name,
              rowKeys: [mode === 'landed-row-keys' ? `id:${TABLE}\0${idSkipped}` : `key:${TABLE}\0${c1Name}#2`],
            },
          ],
        })}\n`,
      ),
    )
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(
      `${PART_DIR}/outcome-done-cg1g-${c1Name}`,
      sealFile(
        `${JSON.stringify({
          size: c1Size,
          sending: true,
          by: 'cg1g',
          stagedFor: pName,
          stagedForSize: pSize,
          childGuard: true,
          attempt: 'att-split',
          attempts: ['att-split'],
        })}\n`,
      ),
    )
    h.files.set(`${PART_DIR}/${rep2Name}`, rep2Text)
    for (const [bName, bText] of [
      [bk1Name, bk1Text],
      [bk2Name, bk2Text],
    ] as const) {
      h.files.set(`${PART_DIR}/${bName}`, bText)
      h.files.set(
        `${PART_DIR}/outcome-done-bk1g-${bName}`,
        sealFile(
          `${JSON.stringify({
            size: utf8Length(bText),
            sending: true,
            by: 'bk1g',
            stagedFor: pName,
            stagedForSize: pSize,
            replaces: c1Name,
            backup: true,
            backupForSize: c1Size,
            backupForFnv1a: c1Digest,
            backupFnv1a: fnv1a(bText),
            attempt: 'att-split',
            attempts: ['att-split'],
          })}\n`,
        ),
      )
    }

    // Spill-only auto pass delivers c1: lands C1_LANDED (L), keeps C1_KEPT_REJ (K -> rejected leftover), skips C1_SKIPPED (L).
    await h.newCurrent(`cur-split-${mode}-1`).backfill(['spill'], 'auto')
    expect(h.files.get(`${PART_DIR}/${c1Name}`)).toBe('')
    expect(h.count('C1_LANDED')).toBe(1)
    expect(h.count('C1_SKIPPED')).toBe(0)

    if (mode === 'legacy-stamped-index') {
      // Strip landedRowKeys from c1's done mark to verify fallback on older marks using stamped `${c1Name}#<idx>`.
      for (const [k, v] of [...h.files.entries()]) {
        if (k.includes('/outcome-done-') && k.endsWith(`-${c1Name}`) && v.includes('"retired":true')) {
          const cut = v.lastIndexOf('\n', v.length - 2)
          const parsed = JSON.parse(v.slice(0, cut)) as Record<string, unknown>
          delete parsed.landedRowKeys
          h.files.set(k, sealFile(`${JSON.stringify(parsed)}\n`))
        }
      }
    }

    // Double fault: rep2 is emptied unsent. bk1 (2 lines vs 3 fates) must rescue C1_SKIPPED WITHOUT resending C1_LANDED!
    h.files.set(`${PART_DIR}/${rep2Name}`, '')
    await h.newCurrent(`cur-split-${mode}-2`).backfill(['spill'], 'auto')
    expect(h.count('C1_LANDED')).toBe(1)
    expect(h.count('C1_SKIPPED')).toBe(1)
    expect(h.files.get(`${PART_DIR}/${bk1Name}`)).toBe('')
  }
})

test('interop: writeOut supplied-listing fallback recovers concurrent retired mark during store outage without extra normal-path listings', async () => {
  // Arm 1: Normal path keeps exact reduced listing count (zero extra listDir calls).
  {
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-outage-norm-p.jsonl'
    const cName = 'spill-20200101T000000002Z-outage-norm-c.jsonl'
    const pPath = `${PART_DIR}/${pName}`
    const pText = packFiles([dlLine('spill', null, 'NORM_ROW')])[0]!
    const pSize = utf8Length(pText)
    h.files.set(pPath, pText)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: true,
      seq: 2,
      files: [cName],
      written: [true],
    })
    let listDirCalls = 0
    h.setListDir(async dir => {
      if (dir === PART_DIR) listDirCalls += 1
    })
    const r = await h.newCurrent('cur-outage-norm').backfill(['spill'], 'auto')
    expect(r.error).toBeNull()
    expect(h.files.get(pPath)).toBe('')
    // 1 initial scan + 1 readLiveJournal + 1 getStashesForParent (reused by writeOut) + 1 stillOurs + 1 markDone = 5.
    expect(listDirCalls).toBe(5)
  }

  // Arm 1b: Healthy partial legacy resume (`RW`, `written: [true, false]`) pre-reads written
  // parts BEFORE certification listing so `postCertEntries` stays valid and `writeOut` reuses it
  // (`6` listings instead of `7`, across both ID-less and pre-stamped event IDs).
  for (const idMode of ['idless', 'stamped'] as const) {
    const h = makeInteropHarness()
    const tag = `outage-part-${idMode}`
    const pName = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const rejName = `rejected-20200101T000000002Z-${tag}-r.jsonl`
    const retName = `retry-20200101T000000003Z-${tag}-w.jsonl`
    const pPath = `${PART_DIR}/${pName}`
    const ev0 = idMode === 'stamped' ? '1'.repeat(32) : null
    const ev1 = idMode === 'stamped' ? '2'.repeat(32) : null
    const line0 = dlLine('spill', ev0, `PART_REF_${idMode}`)
    const line1 = dlLine('retry', ev1, `PART_RET_${idMode}`)
    const pText = packFiles([line0, line1])[0]!
    const rejLine = JSON.stringify({
      ...(JSON.parse(line0) as Record<string, unknown>),
      kind: 'rejected',
      reason: 'bad row',
      attempts: 1,
      ...(ev0 === null ? { key: `${pName}#0` } : {}),
    })
    const rejText = sealFile(`${rejLine}\n`, pName)
    h.files.set(pPath, pText)
    h.files.set(`${PART_DIR}/${rejName}`, rejText)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'RW',
      reasons: ['bad row'],
      refusals: [0],
      size: utf8Length(pText),
      waits: true,
      seq: 2,
      files: [rejName, retName],
      written: [true, false],
    })
    let listDirCalls = 0
    h.setListDir(async dir => {
      if (dir === PART_DIR) listDirCalls += 1
    })
    const r = await h.newCurrent(`cur-${tag}`).backfill(['spill'], 'auto')
    expect(r.error).toBeNull()
    expect(h.files.get(pPath)).toBe('')
    expect((h.files.get(`${PART_DIR}/${retName}`) ?? '').length).toBeGreaterThan(0)
    // 1 initial scan + 1 readLiveJournal + 1 getStashesForParent (reused by writeOut)
    // + 1 stillOurs (before writing retName) + 1 stillOurs (before markDone) + 1 markDone = 6.
    expect(listDirCalls).toBe(6)
    await h.newCurrent(`cur-${tag}-drain`).backfill(['retry'], 'auto')
    expect(h.count(`PART_RET_${idMode}`)).toBe(1)
  }

  // Arm 2: Concurrent writer publishes a matching retired mark AFTER the supplied
  // certification listing AND journal slot read fails due to a store outage ->
  // readJournal lists once more, discovers the matching done mark, and empties the parent cleanly.
  {
    const h = makeInteropHarness()
    const pName = 'spill-20200101T000000001Z-outage-rec-p.jsonl'
    const cName = 'spill-20200101T000000002Z-outage-rec-c.jsonl'
    const pPath = `${PART_DIR}/${pName}`
    const pText = packFiles([dlLine('spill', null, 'RECOVER_ROW')])[0]!
    const pSize = utf8Length(pText)
    h.files.set(pPath, pText)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: true,
      seq: 2,
      files: [cName],
      written: [true],
    })
    let readParent = false
    let injectedMark = false
    let outageActive = false
    let outageHits = 0
    let listDirCalls = 0
    h.setRead(async p => {
      if (p === pPath) readParent = true
      return undefined
    })
    h.setListDir(async dir => {
      if (dir === PART_DIR) listDirCalls += 1
    })
    h.setPostListDir(async dir => {
      if (dir !== PART_DIR || !readParent || injectedMark) return
      injectedMark = true
      outageActive = true
      h.files.set(
        `${PART_DIR}/outcome-done-peer1-${pName}`,
        sealFile(
          `${JSON.stringify({
            fates: 'W',
            reasons: [],
            refusals: [],
            size: pSize,
            sourceFnv1a: fnv1a(pText),
            waits: true,
            seq: 3,
            files: [cName],
            written: [true],
            retired: true,
            retiredAt: h.io.now(),
          })}\n`,
        ),
      )
    })
    h.setStoreGet(async key => {
      if (outageActive && (key === `replayed:${TABLE}/${pName}` || key === `replayed:v2:${TABLE}/${pName}`)) {
        outageHits += 1
        throw new Error('store outage during writeOut slot read')
      }
    })
    const r = await h.newCurrent('cur-outage-rec').backfill(['spill'], 'auto')
    expect(injectedMark).toBe(true)
    expect(outageHits).toBeGreaterThan(0)
    expect(r.error).toBeNull()
    expect(r.held).toBeNull()
    expect(r.skippedFiles).toBe(0)
    expect(h.files.get(pPath)).toBe('')
    // 1 initial + 1 readLiveJournal + 1 getStashesForParent + 1 fallback listDir + 1 stillOurs (markDone skipped) = 5.
    expect(listDirCalls).toBe(5)
  }

  // Arm 2b: During store outage on `legacyResumed` (`expectedDigest` known), `fallbackDoneAccounts`
  // must REJECT both higher-seq digest-less 0.1.3 marks and higher-seq unverified `legacyResumed` marks
  // so stale Gen 1 completions can never empty an equal-size Gen 2 parent unsent.
  for (const kind of ['digestless-013', 'unverified-legacy-resumed'] as const) {
    const h = makeInteropHarness()
    const pName = `spill-20200101T000000001Z-outage-rej-${kind}-p.jsonl`
    const cName = `spill-20200101T000000002Z-outage-rej-${kind}-c.jsonl`
    const pPath = `${PART_DIR}/${pName}`
    const pText = packFiles([dlLine('spill', null, `REJ_ROW_${kind}`)])[0]!
    const pSize = utf8Length(pText)
    h.files.set(pPath, pText)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: true,
      seq: 2,
      files: [cName],
      written: [true],
    })
    let readParent = false
    let injected = false
    let outageActive = false
    h.setRead(async p => {
      if (p === pPath) readParent = true
      return undefined
    })
    h.setPostListDir(async dir => {
      if (dir !== PART_DIR || !readParent || injected) return
      injected = true
      outageActive = true
      h.files.set(
        `${PART_DIR}/outcome-done-bad-${pName}`,
        sealFile(
          `${JSON.stringify({
            fates: 'W',
            reasons: [],
            refusals: [],
            size: pSize,
            ...(kind === 'unverified-legacy-resumed' ? { sourceFnv1a: fnv1a(pText), legacyResumed: true } : {}),
            waits: true,
            seq: 5,
            files: [cName],
            written: [true],
            retired: true,
            retiredAt: h.io.now(),
          })}\n`,
        ),
      )
    })
    h.setStoreGet(async key => {
      if (outageActive && (key === `replayed:${TABLE}/${pName}` || key === `replayed:v2:${TABLE}/${pName}`)) {
        throw new Error(`outage-${kind}`)
      }
    })
    const rHold = await h.newCurrent(`cur-outage-rej-${kind}`).backfill(['spill'], 'auto')
    expect(injected).toBe(true)
    expect(rHold.held ?? '').toContain(`outage-${kind}`)
    expect(rHold.skippedFiles).toBe(1)
    expect(h.files.get(pPath)).toBe(pText)
  }

  // Arm 3: Supplied listing + journal slot read fails + NO matching done mark
  // (none, wrong-size/torn mark, or fallback listDir error) -> re-raises original error
  // and keeps the parent live on disk.
  for (const variant of ['none', 'non-matching-and-torn', 'fallback-list-throws'] as const) {
    const h = makeInteropHarness()
    const pName = `spill-20200101T000000001Z-outage-err-${variant}-p.jsonl`
    const cName = `spill-20200101T000000002Z-outage-err-${variant}-c.jsonl`
    const pPath = `${PART_DIR}/${pName}`
    const pText = packFiles([dlLine('spill', null, `ERR_ROW_${variant}`)])[0]!
    const pSize = utf8Length(pText)
    h.files.set(pPath, pText)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: true,
      seq: 2,
      files: [cName],
      written: [true],
    })
    let readParent = false
    let armed = false
    let outageHits = 0
    let fallbackListCount = 0
    h.setRead(async p => {
      if (p === pPath) readParent = true
      return undefined
    })
    h.setListDir(async dir => {
      if (dir === PART_DIR && armed && outageHits > 0) {
        fallbackListCount += 1
        if (variant === 'fallback-list-throws') throw new Error('secondary listDir outage')
      }
    })
    h.setPostListDir(async dir => {
      if (dir !== PART_DIR || !readParent || armed) return
      armed = true
      if (variant === 'non-matching-and-torn') {
        h.files.set(
          `${PART_DIR}/outcome-done-wrongsz-${pName}`,
          sealFile(
            `${JSON.stringify({
              fates: 'W',
              reasons: [],
              refusals: [],
              size: pSize + 1,
              waits: true,
              seq: 3,
              files: [cName],
              written: [true],
              retired: true,
              retiredAt: h.io.now(),
            })}\n`,
          ),
        )
        h.files.set(`${PART_DIR}/outcome-done-torn1-${pName}`, '{"truncated":true')
      }
    })
    h.setStoreGet(async key => {
      if (armed && (key === `replayed:${TABLE}/${pName}` || key === `replayed:v2:${TABLE}/${pName}`)) {
        outageHits += 1
        throw new Error(`original slot outage (${variant})`)
      }
    })
    const r = await h.newCurrent(`cur-outage-err-${variant}`).backfill(['spill'], 'auto')
    expect(armed).toBe(true)
    expect(outageHits).toBeGreaterThan(0)
    expect(fallbackListCount).toBe(1)
    expect(r.held ?? '').toContain(`original slot outage (${variant})`)
    expect(r.held ?? '').not.toContain('secondary listDir outage')
    expect(r.skippedFiles).toBe(1)
    expect(h.files.get(pPath)).toBe(pText)
  }

  // Arm 4: Pending rewrite (with or without explicit `sourceFnv1a`) + store slot outage
  // alongside an older same-size digest-less 0.1.3 retired mark must keep the original
  // slot outage error and deliver the pending row once after store recovery:
  //   - explicit-mismatch-plus-older-013: newer explicit `D1` mismatch hides older 0.1.3 mark
  //   - explicit-mismatch-supplied-list: all-written digest-less v1 checkpoint triggers supplied-list fallback + `doneMarksAll` filter
  //   - olderseq-fallback: older digest-less done mark (seq 2 <= seq 4) cannot complete checkpoint during outage
  //   - sole-late-013: unrelated Gen 1 0.1.3 mark (`files: [c1Gen1]`) never hides Gen 2's store checkpoint
  //   - digestless-v1-pending-outage: `initialEntries` fallback via `canFallbackRetire` rejects digest-less 0.1.3 mark
  for (const variant of [
    'explicit-mismatch-plus-older-013',
    'explicit-mismatch-supplied-list',
    'olderseq-fallback',
    'sole-late-013',
    'digestless-v1-pending-outage',
  ] as const) {
    const h = makeInteropHarness()
    const tag =
      variant === 'explicit-mismatch-plus-older-013'
        ? 'outgen-exp'
        : variant === 'explicit-mismatch-supplied-list'
          ? 'outgen-expsl'
          : variant === 'olderseq-fallback'
            ? 'outgen-oldseq'
            : variant === 'sole-late-013'
              ? 'outgen-sole'
              : 'outgen-dlv1'
    const pName = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cName = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const c1Gen1Name = `retry-20200101T000000000Z-${tag}-g1.jsonl`
    const pPath = `${PART_DIR}/${pName}`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_GEN1_ROW')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_GEN2_ROW')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const pSize = utf8Length(pGen2)
    expect(fnv1a(pGen1)).not.toBe(fnv1a(pGen2))
    h.files.set(pPath, pGen2)
    const isSuppliedListFallback =
      variant === 'digestless-v1-pending-outage' ||
      variant === 'explicit-mismatch-supplied-list' ||
      variant === 'olderseq-fallback'
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: pSize,
      ...(!isSuppliedListFallback ? { sourceFnv1a: fnv1a(pGen2) } : {}),
      waits: true,
      seq: variant === 'olderseq-fallback' ? 4 : variant === 'explicit-mismatch-supplied-list' ? 1 : 2,
      files: [cName],
      written: [variant === 'explicit-mismatch-supplied-list' || variant === 'olderseq-fallback'],
    })

    let readParent = false
    let injectedLate = false
    let outageActive = false
    let outageHits = 0
    const injectFallbackMarks = (): void => {
      if (injectedLate) return
      injectedLate = true
      outageActive = true
      if (variant === 'explicit-mismatch-plus-older-013' || variant === 'explicit-mismatch-supplied-list') {
        h.files.set(
          `${PART_DIR}/outcome-done-zexp-${pName}`,
          sealFile(
            `${JSON.stringify({
              fates: 'W',
              reasons: [],
              refusals: [],
              size: pSize,
              sourceFnv1a: fnv1a(pGen1),
              waits: true,
              seq: variant === 'explicit-mismatch-supplied-list' ? 3 : 2,
              files: [cName],
              written: [true],
              retired: true,
              retiredAt: h.io.now(),
            })}\n`,
          ),
        )
      }
      h.files.set(
        `${PART_DIR}/outcome-done-aold-${pName}`,
        sealFile(
          `${JSON.stringify({
            fates: 'W',
            reasons: [],
            refusals: [],
            size: pSize,
            waits: true,
            seq: variant === 'explicit-mismatch-plus-older-013' ? 1 : variant === 'explicit-mismatch-supplied-list' || variant === 'olderseq-fallback' ? 2 : 3,
            files: variant === 'sole-late-013' ? [c1Gen1Name] : [cName],
            written: [true],
            retired: true,
            retiredAt: h.io.now(),
          })}\n`,
        ),
      )
    }
    h.setRead(async p => {
      if (p === pPath) readParent = true
      return undefined
    })
    if (isSuppliedListFallback) {
      // Inject inside `storeGet` during `writeOut`'s `readJournalSlot` (AFTER
      // `resumeRewrite`'s `lookupV1SkippedInfo` built `initialEntries`), forcing
      // `readJournal`'s `catch` fallback + `canFallbackRetire` to execute!
      let seenSlotReadCount = 0
      h.setStoreGet(async key => {
        if (key === `replayed:${TABLE}/${pName}` || key === `replayed:v2:${TABLE}/${pName}`) {
          seenSlotReadCount += 1
          if (readParent && seenSlotReadCount >= 3) {
            injectFallbackMarks()
          }
          if (outageActive) {
            outageHits += 1
            throw new Error(`store outage (${variant})`)
          }
        }
      })
    } else {
      h.setPostListDir(async dir => {
        if (dir !== PART_DIR || !readParent || injectedLate) return
        injectFallbackMarks()
      })
      h.setStoreGet(async key => {
        if (outageActive && (key === `replayed:${TABLE}/${pName}` || key === `replayed:v2:${TABLE}/${pName}`)) {
          outageHits += 1
          throw new Error(`store outage (${variant})`)
        }
      })
    }

    const r1 = await h.newCurrent(`cur-${tag}-1`).backfill(['spill'], 'auto')
    expect(injectedLate).toBe(true)
    expect(outageHits).toBeGreaterThan(0)
    expect(r1.skippedFiles).toBe(1)
    expect(r1.held ?? '').toContain(`store outage (${variant})`)
    expect(h.files.get(pPath)).toBe(pGen2)

    // Store recovers -> for variants with a `sourceFnv1a = D2` store checkpoint, pending gen 2 row
    // is delivered cleanly without loss or duplication.
    if (!isSuppliedListFallback) {
      outageActive = false
      h.setPostListDir(null)
      h.setRead(null)
      h.setStoreGet(null)
      await h.newCurrent(`cur-${tag}-2`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-${tag}-3`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('NEW_GEN2_ROW')).toBe(1)
      expect(h.files.get(pPath)).toBe('')
      expect(h.liveDataFiles()).toEqual([])
    }
  }
})

test('interop: stash or legacy backup published after certification listing is never certified past or dropped', async () => {
  const seedLateBackup = (
    h: ReturnType<typeof makeInteropHarness>,
    mode: 'v1skip-stash' | 'legacy-gmark',
    tag: string,
    pName: string,
    pGen2: string,
    rowTag: string,
  ): void => {
    const partText = packFiles([dlLine('spill', `dl:${pName}#0`, rowTag, `${pName}#0`)])[0]!
    if (mode === 'v1skip-stash') {
      const partBody = partText.slice(0, partText.lastIndexOf('\n', partText.length - 2) + 1)
      const header = JSON.stringify({
        v1SkippedStash: true,
        parent: pName,
        parentSize: utf8Length(pGen2),
        parentFnv1a: fnv1a(pGen2),
        partKind: 'spill',
        deliverName: `spill-20200101T000000004Z-${tag}-deliv.jsonl`,
        partSize: utf8Length(partText),
        partFnv1a: fnv1a(partText),
      })
      h.files.set(`${PART_DIR}/v1skip-${tag}-${pName}`, sealFile(`${header}\n${partBody}`))
    } else {
      const bkName = `spill-20200101T000000004Z-${tag}-legbk.jsonl`
      h.files.set(`${PART_DIR}/${bkName}`, partText)
      h.files.set(
        `${PART_DIR}/outcome-done-${tag}g-${bkName}`,
        sealFile(
          `${JSON.stringify({
            size: utf8Length(partText),
            sending: true,
            by: `${tag}g`,
            stagedFor: pName,
            stagedForSize: utf8Length(pGen2),
            replaces: pName,
            backup: true,
            v1SkippedBackup: true,
            backupForSize: utf8Length(pGen2),
            backupForFnv1a: fnv1a(pGen2),
            backupFnv1a: fnv1a(partText),
          })}\n`,
        ),
      )
    }
  }

  for (const mode of ['v1skip-stash', 'legacy-gmark'] as const) {
    const sfx = mode === 'v1skip-stash' ? 's' : 'g'

    // Arm 1 (Site 2, written: [true, true], c1 = OLD_A mismatched) &
    // Arm 2 (Site 2, written: [true, true], c1 already emptied):
    // Late stash/backup published right AFTER getStashesForParent's certification listDir
    // and BEFORE digest assignment must NEVER be certified past or dropped.
    for (const c1State of ['mismatched', 'emptied'] as const) {
      const h = makeInteropHarness()
      const tag = `late2${c1State === 'mismatched' ? 'm' : 'e'}${sfx}`
      const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
      const c1Name = `spill-20200101T000000002Z-${tag}-c1.jsonl`
      const c2Name = `retry-20200101T000000003Z-${tag}-c2.jsonl`
      const pPath = `${PART_DIR}/${pName}`
      const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
      h.files.set(pPath, pGen2)
      h.files.set(`${PART_DIR}/${c1Name}`, c1State === 'mismatched' ? packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]! : '')
      h.files.set(`${PART_DIR}/${c2Name}`, packFiles([dlLine('retry', null, 'NEW_B')], pName)[0]!)
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'WW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        waits: true,
        seq: 3,
        files: [c1Name, c2Name],
        written: [true, true],
      })

      let readParent = false
      let seededLate = false
      h.setRead(async p => {
        if (p === pPath) readParent = true
        return undefined
      })
      h.setPostListDir(async dir => {
        if (dir !== PART_DIR || !readParent || seededLate) return
        seededLate = true
        seedLateBackup(h, mode, tag, pName, pGen2, 'NEW_A')
      })

      await h.newCurrent(`cur-${tag}-a`).backfill(['retry'], 'auto')
      expect(seededLate).toBe(true)
      expect(h.files.get(pPath)).toBe('')
      const retiredMarks = [...h.files.entries()].filter(
        ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
      )
      expect(retiredMarks.length).toBeGreaterThan(0)
      for (const [, rawMark] of retiredMarks) {
        const markObj = JSON.parse(rawMark.split('\n')[0]!) as { sourceFnv1a?: string; legacyResumed?: boolean }
        expect(markObj.sourceFnv1a).toBe(fnv1a(pGen2))
        expect(markObj.legacyResumed).toBe(true)
      }
      await h.newCurrent(`cur-${tag}-b`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-${tag}-c`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('NEW_A')).toBe(1)
      expect(h.count('NEW_B')).toBe(1)
      if (c1State === 'mismatched') expect(h.count('OLD_A')).toBe(1)
      expect(h.liveDataFiles()).toEqual([])
    }

    // Arm 3 (Site 2 adversarial identical-row-0): pGen1 and pGen2 share identical ID-less ROW_A
    // in part 0 so c1 on disk matches pGen2's expected part 0, yet a writer already past its
    // lease check publishes a skipped-row stash/backup right AFTER the certification listDir.
    // The resumed legacy retired mark must NOT discard the still-live stash/backup.
    {
      const h = makeInteropHarness()
      const tag = `late2id${sfx}`
      const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
      const c1Name = `spill-20200101T000000002Z-${tag}-c1.jsonl`
      const c2Name = `retry-20200101T000000003Z-${tag}-c2.jsonl`
      const pPath = `${PART_DIR}/${pName}`
      const pGen2 = packFiles([dlLine('spill', null, 'ROW_A'), dlLine('retry', null, 'NEW_B')])[0]!
      h.files.set(pPath, pGen2)
      h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'ROW_A', `${pName}#0`)], pName)[0]!)
      h.files.set(`${PART_DIR}/${c2Name}`, packFiles([dlLine('retry', null, 'NEW_B', `${pName}#1`)], pName)[0]!)
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'WW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        waits: true,
        seq: 3,
        files: [c1Name, c2Name],
        written: [true, true],
      })

      let readParent = false
      let seededLate = false
      h.setRead(async p => {
        if (p === pPath) readParent = true
        return undefined
      })
      h.setPostListDir(async dir => {
        if (dir !== PART_DIR || !readParent || seededLate) return
        seededLate = true
        seedLateBackup(h, mode, tag, pName, pGen2, 'ROW_A')
      })

      await h.newCurrent(`cur-${tag}-a`).backfill(['retry'], 'auto')
      expect(seededLate).toBe(true)
      expect(h.files.get(pPath)).toBe('')
      const retiredMarks = [...h.files.entries()].filter(
        ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
      )
      expect(retiredMarks.length).toBeGreaterThan(0)
      for (const [, rawMark] of retiredMarks) {
        const markObj = JSON.parse(rawMark.split('\n')[0]!) as { sourceFnv1a?: string; legacyResumed?: boolean }
        expect(markObj.sourceFnv1a).toBe(fnv1a(pGen2))
        expect(markObj.legacyResumed).toBe(true)
      }
      await h.newCurrent(`cur-${tag}-b`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-${tag}-c`).backfill(['spill', 'retry'], 'auto')
      // Both pGen1's c1 copy AND pGen2's late skipped-row backup survive.
      expect(h.count('ROW_A')).toBe(2)
      expect(h.count('NEW_B')).toBe(1)
      expect(h.liveDataFiles()).toEqual([])
    }

    // Arm 4 (Site 3, fates: 'LW', written: [false]): row 0 was landed in pGen1 ('L') and skipped
    // by 0.1.3; late stash/backup for NEW_A published right AFTER certification listDir must survive.
    {
      const h = makeInteropHarness()
      const tag = `late3lw${sfx}`
      const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
      const c2Name = `retry-20200101T000000003Z-${tag}-c2.jsonl`
      const pPath = `${PART_DIR}/${pName}`
      const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
      h.files.set(pPath, pGen2)
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'LW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        waits: true,
        seq: 2,
        files: [c2Name],
        written: [false],
      })

      let readParent = false
      let seededLate = false
      h.setRead(async p => {
        if (p === pPath) readParent = true
        return undefined
      })
      h.setPostListDir(async dir => {
        if (dir !== PART_DIR || !readParent || seededLate) return
        seededLate = true
        seedLateBackup(h, mode, tag, pName, pGen2, 'NEW_A')
      })

      await h.newCurrent(`cur-${tag}-a`).backfill(['retry'], 'auto')
      expect(seededLate).toBe(true)
      expect(h.files.get(pPath)).toBe('')
      const retiredMarks = [...h.files.entries()].filter(
        ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
      )
      expect(retiredMarks.length).toBeGreaterThan(0)
      for (const [, rawMark] of retiredMarks) {
        const markObj = JSON.parse(rawMark.split('\n')[0]!) as {
          sourceFnv1a?: string
          legacyResumed?: boolean
          legacyPartsVerified?: boolean
        }
        expect(markObj.sourceFnv1a).toBe(fnv1a(pGen2))
        expect(markObj.legacyResumed).toBe(true)
        expect(markObj.legacyPartsVerified).toBeUndefined()
      }
      await h.newCurrent(`cur-${tag}-b`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-${tag}-c`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('NEW_A')).toBe(1)
      expect(h.count('NEW_B')).toBe(1)
      expect(h.liveDataFiles()).toEqual([])
    }

    // Arm 5 (Site 1, prepareHeldForForce): held digest-less rewrite resumed under 'force' while
    // a late stash/backup is published right AFTER the certification listDir inside prepareHeldForForce.
    {
      const h = makeInteropHarness()
      const tag = `late1hf${sfx}`
      const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
      const c2Name = `retry-20200101T000000003Z-${tag}-c2.jsonl`
      const pPath = `${PART_DIR}/${pName}`
      const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
      h.files.set(pPath, pGen2)
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'LW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        waits: true,
        seq: 2,
        files: [c2Name],
        written: [false],
      })

      const w = h.newCurrent(`cur-${tag}-held`)
      // Pass 1 (auto): fail listDir inside getStashesForParent (keeping held sourceFnv1a undefined)
      // and fail writing c2 so `w` retains `held` in memory without `accountedRowKeys`.
      let readParentP1 = false
      let failedCertList = false
      h.setRead(async p => {
        if (p === pPath) readParentP1 = true
        return undefined
      })
      h.setListDir(async dir => {
        if (dir === PART_DIR && readParentP1 && !failedCertList) {
          failedCertList = true
          throw new Error('transient listDir error during pass 1')
        }
      })
      h.setWrite(async p => {
        if (p === `${PART_DIR}/${c2Name}`) throw new Error('stop pass 1 with held rewrite')
      })
      await w.backfill(['retry'], 'auto')
      expect(failedCertList).toBe(true)
      expect(h.files.get(pPath)).toBe(pGen2)

      // Pass 2 (force on the same writer): prepareHeldForForce runs on the held digest-less
      // rewrite; publish the late stash/backup right AFTER its certification listDir!
      h.setListDir(null)
      h.setWrite(null)
      let readParentP2 = false
      let seededLate = false
      h.setRead(async p => {
        if (p === pPath) readParentP2 = true
        return undefined
      })
      h.setPostListDir(async dir => {
        if (dir !== PART_DIR || !readParentP2 || seededLate) return
        seededLate = true
        seedLateBackup(h, mode, tag, pName, pGen2, 'NEW_A')
      })
      await w.backfill(['retry'], 'force')
      expect(seededLate).toBe(true)
      expect(h.files.get(pPath)).toBe('')
      // Verify force writeOut's cleanupBackups did NOT discard the late stash/backup.
      const survivingLate =
        mode === 'v1skip-stash'
          ? [...h.files.entries()].filter(([k, v]) => k.startsWith(`${PART_DIR}/v1skip-`) && k.endsWith(`-${pName}`) && v !== '')
          : [...h.files.entries()].filter(([k, v]) => k.startsWith(`${PART_DIR}/spill-`) && k.endsWith(`-${tag}-legbk.jsonl`) && v !== '')
      expect(survivingLate.length).toBe(1)
      const retiredMarks = [...h.files.entries()].filter(
        ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
      )
      expect(retiredMarks.length).toBeGreaterThan(0)
      for (const [, rawMark] of retiredMarks) {
        const markObj = JSON.parse(rawMark.split('\n')[0]!) as {
          sourceFnv1a?: string
          legacyResumed?: boolean
          legacyPartsVerified?: boolean
        }
        expect(markObj.sourceFnv1a).toBe(fnv1a(pGen2))
        expect(markObj.legacyResumed).toBe(true)
        expect(markObj.legacyPartsVerified).toBeUndefined()
      }
      await h.newCurrent(`cur-${tag}-b`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-${tag}-c`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('NEW_A')).toBe(1)
      expect(h.count('NEW_B')).toBe(1)
      expect(h.liveDataFiles()).toEqual([])
    }

    // Arm 6 (Cross-session propagation): Session A resumes digest-less v1, records
    // `sourceFnv1a + legacyResumed: true` to store, and crashes before finishing;
    // a late stash/backup arrives before Session C resumes and retires P.
    // Session C must preserve `legacyResumed: true` onto P's retired done mark so
    // the late stash/backup is still delivered.
    {
      const h = makeInteropHarness()
      const tag = `late6pr${sfx}`
      const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
      const c2Name = `spill-20200101T000000002Z-${tag}-c2.jsonl`
      const c3Name = `retry-20200101T000000003Z-${tag}-c3.jsonl`
      const pPath = `${PART_DIR}/${pName}`
      const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('spill', null, 'NEW_B'), dlLine('retry', null, 'NEW_C')])[0]!
      h.files.set(pPath, pGen2)
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'LWW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        waits: true,
        seq: 2,
        files: [c2Name, c3Name],
        written: [false, false],
      })

      h.setWrite(async p => {
        if (p === `${PART_DIR}/${c3Name}`) throw new Error('crash after recording c2')
      })
      await h.newCurrent(`cur-${tag}-a`).backfill(['retry'], 'auto')
      const midStore = h.store.get(`replayed:${TABLE}/${pName}`) as { sourceFnv1a?: string; legacyResumed?: boolean; written?: boolean[] } | undefined
      expect(midStore?.sourceFnv1a).toBe(fnv1a(pGen2))
      expect(midStore?.legacyResumed).toBe(true)
      expect(midStore?.written).toEqual([true, false])

      // Late stash/backup published between Session A and Session C.
      h.setWrite(null)
      seedLateBackup(h, mode, tag, pName, pGen2, 'NEW_A')
      await h.newCurrent(`cur-${tag}-c`).backfill(['retry'], 'auto')
      expect(h.files.get(pPath)).toBe('')
      const retiredMarks = [...h.files.entries()].filter(
        ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
      )
      expect(retiredMarks.length).toBeGreaterThan(0)
      for (const [, rawMark] of retiredMarks) {
        const markObj = JSON.parse(rawMark.split('\n')[0]!) as {
          sourceFnv1a?: string
          legacyResumed?: boolean
          legacyPartsVerified?: boolean
        }
        expect(markObj.sourceFnv1a).toBe(fnv1a(pGen2))
        expect(markObj.legacyResumed).toBe(true)
        expect(markObj.legacyPartsVerified).toBeUndefined()
      }
      await h.newCurrent(`cur-${tag}-d`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-${tag}-e`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('NEW_A')).toBe(1)
      expect(h.count('NEW_B')).toBe(1)
      expect(h.count('NEW_C')).toBe(1)
      expect(h.liveDataFiles()).toEqual([])
    }

    // Arm 7 (Site 2b — fresh writer `force` with `written: [true]`, `fates: 'LW'`, `held === undefined`):
    // Late stash/backup published right AFTER the certification listDir inside the
    // `needsForceChildAudit` branch must survive without being discarded.
    {
      const h = makeInteropHarness()
      const tag = `late2bf${sfx}`
      const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
      const c2Name = `retry-20200101T000000003Z-${tag}-c2.jsonl`
      const pPath = `${PART_DIR}/${pName}`
      const pGen2 = packFiles([dlLine('spill', null, 'F2B_A'), dlLine('retry', null, 'F2B_B')])[0]!
      h.files.set(pPath, pGen2)
      h.files.set(`${PART_DIR}/${c2Name}`, packFiles([dlLine('retry', null, 'F2B_B')], pName)[0]!)
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'LW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        waits: true,
        seq: 2,
        files: [c2Name],
        written: [true],
      })
      let readParent = false
      let seededLate = false
      h.setRead(async p => {
        if (p === pPath) readParent = true
        return undefined
      })
      h.setPostListDir(async dir => {
        if (dir !== PART_DIR || !readParent || seededLate) return
        seededLate = true
        seedLateBackup(h, mode, tag, pName, pGen2, 'F2B_A')
      })
      await h.newCurrent(`cur-${tag}-a`).backfill(['retry'], 'force')
      expect(seededLate).toBe(true)
      expect(h.files.get(pPath)).toBe('')
      const retiredMarks = [...h.files.entries()].filter(
        ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
      )
      expect(retiredMarks.length).toBeGreaterThan(0)
      for (const [, rawMark] of retiredMarks) {
        const markObj = JSON.parse(rawMark.split('\n')[0]!) as {
          sourceFnv1a?: string
          legacyResumed?: boolean
          legacyPartsVerified?: boolean
        }
        expect(markObj.sourceFnv1a).toBe(fnv1a(pGen2))
        expect(markObj.legacyResumed).toBe(true)
        expect(markObj.legacyPartsVerified).toBeUndefined()
      }
      await h.newCurrent(`cur-${tag}-b`).backfill(['spill', 'retry'], 'auto')
      await h.newCurrent(`cur-${tag}-c`).backfill(['spill', 'retry'], 'auto')
      expect(h.count('F2B_A')).toBe(1)
      expect(h.count('F2B_B')).toBe(1)
      expect(h.liveDataFiles()).toEqual([])
    }
  }
})

test('interop: legacyResumed marks never drop pre-dispatch backups, v1skip-* deliverName stashes, live children during force reconciliation, digest-less catchUp advances, or legacy backup dedup', async () => {
  // Arm 1: Standalone pre-dispatch backup (`backup: true, replaces: cName`) must NOT be dropped
  // when `cName` retires from a digest-less 'LW' checkpoint with unverified `legacyResumed: true`.
  {
    const h = makeInteropHarness()
    const pName = 'retry-20200101T000000001Z-legbk-p.jsonl'
    const cName = 'spill-20200101T000000002Z-legbk-c.jsonl'
    const cLeftName = 'retry-20200101T000000003Z-legbk-cl.jsonl'
    const bkName = 'spill-20200101T000000004Z-legbk-bk.jsonl'
    const cText = packFiles([dlLine('spill', null, 'CHILD_A'), dlLine('retry', null, 'CHILD_B')], pName)[0]!
    const bkText = packFiles([dlLine('spill', `dl:${cName}#0`, 'CHILD_A'), dlLine('retry', `dl:${cName}#1`, 'CHILD_B')])[0]!
    h.files.set(`${PART_DIR}/${pName}`, '')
    h.files.set(
      `${PART_DIR}/outcome-done-p1-${pName}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: 120,
          waits: false,
          seq: 2,
          files: [cName],
          written: [true],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    h.files.set(`${PART_DIR}/${cName}`, cText)
    h.files.set(`${PART_DIR}/${cLeftName}`, packFiles([dlLine('retry', null, 'CHILD_B')], cName)[0]!)
    h.store.set(`replayed:${TABLE}/${cName}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: utf8Length(cText),
      waits: true,
      seq: 2,
      files: [cLeftName],
      written: [true],
    })
    h.files.set(`${PART_DIR}/${bkName}`, bkText)
    h.files.set(
      `${PART_DIR}/outcome-done-legb1g-${bkName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bkText),
          sending: true,
          by: 'legb1g',
          stagedFor: pName,
          stagedForSize: 120,
          replaces: cName,
          backup: true,
          backupForSize: utf8Length(cText),
          backupForFnv1a: fnv1a(cText),
          backupFnv1a: fnv1a(bkText),
        })}\n`,
      ),
    )

    await h.newCurrent('cur-legbk-1').backfill(['spill', 'retry'], 'auto')
    await h.newCurrent('cur-legbk-2').backfill(['spill', 'retry'], 'auto')
    const cMarks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${cName}`) && v.includes('"retired":true'),
    )
    expect(cMarks.length).toBeGreaterThan(0)
    const cMarkObj = JSON.parse(cMarks[0]![1].split('\n')[0]!) as {
      sourceFnv1a?: string
      legacyResumed?: boolean
      legacyPartsVerified?: boolean
    }
    expect(cMarkObj.sourceFnv1a).toBe(fnv1a(cText))
    expect(cMarkObj.legacyResumed).toBe(true)
    expect(cMarkObj.legacyPartsVerified).toBeUndefined()
    expect(h.count('CHILD_A')).toBe(1)
    expect(h.count('CHILD_B')).toBeGreaterThanOrEqual(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 2: v1skip-* stash `deliverName` retired with `legacyResumed: true` (even if
  // `legacyPartsVerified: true`) must NOT match `strictDelivered` in reconcileV1SkippedStashes.
  for (const verifiedFlag of [false, true] as const) {
    const h = makeInteropHarness()
    const tag = verifiedFlag ? 'legstv' : 'legstu'
    const pName = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const dName = `spill-20200101T000000002Z-${tag}-deliv.jsonl`
    const pGen2 = packFiles([dlLine('spill', null, 'STASH_A'), dlLine('retry', null, 'STASH_B')])[0]!
    const partText = packFiles([dlLine('spill', `dl:${pName}#0`, 'STASH_A', `${pName}#0`)])[0]!
    const partBody = partText.slice(0, partText.lastIndexOf('\n', partText.length - 2) + 1)
    h.files.set(`${PART_DIR}/${pName}`, '')
    h.files.set(
      `${PART_DIR}/outcome-done-p1-${pName}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: utf8Length(pGen2),
          waits: false,
          seq: 1,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now() - 1000,
        })}\n`,
      ),
    )
    h.files.set(`${PART_DIR}/${dName}`, '')
    h.files.set(
      `${PART_DIR}/outcome-done-d1-${dName}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(partText),
          sourceFnv1a: fnv1a(partText),
          legacyResumed: true,
          ...(verifiedFlag ? { legacyPartsVerified: true } : {}),
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    const stashPath = `${PART_DIR}/v1skip-${tag}-${pName}`
    const header = JSON.stringify({
      v1SkippedStash: true,
      parent: pName,
      parentSize: utf8Length(pGen2),
      parentFnv1a: fnv1a(pGen2),
      partKind: 'spill',
      deliverName: dName,
      partSize: utf8Length(partText),
      partFnv1a: fnv1a(partText),
    })
    h.files.set(stashPath, sealFile(`${header}\n${partBody}`))

    await h.newCurrent(`cur-${tag}-1`).backfill(['spill'], 'auto')
    await h.newCurrent(`cur-${tag}-2`).backfill(['spill'], 'auto')
    expect(h.count('STASH_A')).toBe(1)
    expect(h.files.get(stashPath)).toBe('')
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 3: classifyChild on forced parent replay must NOT treat an unverified `legacyResumed: true`
  // retired mark on live child `cName` as proof of delivery when `cName` holds rows absent from P.
  {
    const h = makeInteropHarness()
    const idP = 'a'.repeat(32)
    const idExtra = 'b'.repeat(32)
    const pName = 'retry-20200101T000000001Z-legch-p.jsonl'
    const cName = 'spill-20200101T000000002Z-legch-c.jsonl'
    const pText = packFiles([dlLine('retry', idP, 'PARENT_ROW')])[0]!
    const cText = packFiles([dlLine('spill', idExtra, 'CHILD_EXTRA')], pName)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${cName}`, cText)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: utf8Length(pText),
      waits: false,
      seq: 2,
      files: [],
      written: [],
    })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: utf8Length(pText),
      waits: true,
      seq: 5,
      files: [cName],
      written: [true],
    })
    h.files.set(
      `${PART_DIR}/outcome-done-legc1-${cName}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(cText),
          sourceFnv1a: fnv1a(cText),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    // Disjoint child without generation-mismatch evidence is kept behind the uncertain-replay
    // guard on `auto` and drained only on explicit `force`; with generation-mismatch evidence,
    // `unverifiedAdopted` replays automatically across all scan orders.
    for (const hasGenEvidence of [false, true] as const) {
      for (const seqMode of ['single-3kind-force', 'retry-force-then-3kind-auto', 'single-3kind-force-transient-send-fail'] as const) {
        if (!hasGenEvidence && seqMode === 'single-3kind-force-transient-send-fail') continue
        const h2 = makeInteropHarness()
        const t2 = `legch-${hasGenEvidence ? 'gen' : 'hold'}-${seqMode}`
        const pN = `retry-20200101T000000001Z-${t2}-p.jsonl`
        const cN = `spill-20200101T000000002Z-${t2}-c.jsonl`
        const pT = packFiles([dlLine('retry', idP, 'PARENT_ROW')])[0]!
        const cGen1 = packFiles([dlLine('spill', idExtra, 'CHILD_GEN1X')], pN)[0]!
        const cT = packFiles([dlLine('spill', idExtra, 'CHILD_EXTRA')], pN)[0]!
        expect(utf8Length(cGen1)).toBe(utf8Length(cT))
        h2.files.set(`${PART_DIR}/${pN}`, pT)
        h2.files.set(`${PART_DIR}/${cN}`, cT)
        h2.store.set(`replayed:${TABLE}/${pN}`, {
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(pT),
          waits: false,
          seq: 2,
          files: [],
          written: [],
        })
        h2.store.set(`replayed:v2:${TABLE}/${pN}`, {
          fates: 'W',
          reasons: [],
          refusals: [],
          size: utf8Length(pT),
          waits: true,
          seq: 5,
          files: [cN],
          written: [true],
          ...(hasGenEvidence
            ? {
                unverifiedAdopted: [cN],
                deliverableRefs: [
                  {
                    name: cN,
                    size: utf8Length(cGen1),
                    fnv1a: fnv1a(cGen1),
                    replaces: cN,
                    observedRetiredSeq: 2,
                    observedRetiredAt: h2.io.now(),
                    observedRetiredFates: 'L',
                    observedMarkBy: 'legc1',
                  },
                ],
              }
            : {}),
        })
        h2.files.set(
          `${PART_DIR}/outcome-done-legc1-${cN}`,
          sealFile(
            `${JSON.stringify({
              fates: 'L',
              reasons: [],
              refusals: [],
              size: utf8Length(cT),
              sourceFnv1a: fnv1a(cT),
              legacyResumed: true,
              waits: false,
              seq: 2,
              files: [],
              written: [],
              retired: true,
              retiredAt: h2.io.now(),
            })}\n`,
          ),
        )
        if (!hasGenEvidence) {
          await h2
            .newCurrent(`cur-${t2}-1`)
            .backfill(seqMode === 'single-3kind-force' ? ['spill', 'retry', 'rejected'] : ['retry'], 'force')
          expect(h2.count('PARENT_ROW')).toBe(1)
          expect(h2.count('CHILD_EXTRA')).toBe(0)
          expect(h2.files.get(`${PART_DIR}/${pN}`)).toBe('')
          expect(h2.files.get(`${PART_DIR}/${cN}`)).toBe(cT)
          const rAuto = await h2.newCurrent(`cur-${t2}-2`).backfill(['spill', 'retry', 'rejected'], 'auto')
          expect(rAuto.skippedFiles).toBe(1)
          expect(h2.count('CHILD_EXTRA')).toBe(0)
          await h2.newCurrent(`cur-${t2}-3`).backfill(['spill', 'retry', 'rejected'], 'force')
          expect(h2.count('PARENT_ROW')).toBe(1)
          expect(h2.count('CHILD_EXTRA')).toBe(1)
          expect(h2.liveDataFiles()).toEqual([])
        } else if (seqMode === 'single-3kind-force') {
          await h2.newCurrent(`cur-${t2}-1`).backfill(['spill', 'retry', 'rejected'], 'force')
          expect(h2.count('PARENT_ROW')).toBe(1)
          expect(h2.count('CHILD_EXTRA')).toBe(1)
          expect(h2.liveDataFiles()).toEqual([])
        } else if (seqMode === 'retry-force-then-3kind-auto') {
          await h2.newCurrent(`cur-${t2}-1`).backfill(['retry'], 'force')
          expect(h2.files.get(`${PART_DIR}/${pN}`)).toBe('')
          expect(h2.files.get(`${PART_DIR}/${cN}`)).toBe(cT)
          await h2.newCurrent(`cur-${t2}-2`).backfill(['spill', 'retry', 'rejected'], 'auto')
          expect(h2.count('PARENT_ROW')).toBe(1)
          expect(h2.count('CHILD_EXTRA')).toBe(1)
          expect(h2.liveDataFiles()).toEqual([])
        } else {
          // When delivering `CHILD_EXTRA` fails transiently during the 3-kind force scan,
          // `cN` stays recoverable on disk and delivers `CHILD_EXTRA` once transport recovers.
          h2.setFetch(async tags => {
            if (tags.includes('CHILD_EXTRA')) return { status: 503, text: 'child transient outage' }
            return null
          })
          await h2.newCurrent(`cur-${t2}-1`).backfill(['spill', 'retry', 'rejected'], 'force')
          expect(h2.count('PARENT_ROW')).toBe(1)
          expect(h2.count('CHILD_EXTRA')).toBe(0)
          expect(h2.files.get(`${PART_DIR}/${cN}`)).toBe(cT)
          h2.setFetch(null)
          await h2.newCurrent(`cur-${t2}-2`).backfill(['spill', 'retry', 'rejected'], 'auto')
          expect(h2.count('PARENT_ROW')).toBe(1)
          expect(h2.count('CHILD_EXTRA')).toBe(1)
          expect(h2.liveDataFiles()).toEqual([])
        }
      }
    }

    // Mixed child `[PARENT_ROW, MIXED_EXTRA]` (both ID-less) with an unverified retired mark:
    // forced 3-kind scan strips `PARENT_ROW` instead of duplicating it and delivers `MIXED_EXTRA` once.
    {
      const hMix = makeInteropHarness()
      const pM = 'retry-20200101T000000001Z-legchmix-p.jsonl'
      const cM = 'spill-20200101T000000002Z-legchmix-c.jsonl'
      const pMT = packFiles([dlLine('retry', null, 'MIX_PARENT_ROW')])[0]!
      const cMT = packFiles(
        [dlLine('spill', null, 'MIX_PARENT_ROW', `${pM}#0`), dlLine('spill', null, 'MIX_CHILD_EXTRA')],
        pM,
      )[0]!
      hMix.files.set(`${PART_DIR}/${pM}`, pMT)
      hMix.files.set(`${PART_DIR}/${cM}`, cMT)
      hMix.store.set(`replayed:${TABLE}/${pM}`, {
        fates: 'L',
        reasons: [],
        refusals: [],
        size: utf8Length(pMT),
        waits: false,
        seq: 2,
        files: [],
        written: [],
      })
      hMix.store.set(`replayed:v2:${TABLE}/${pM}`, {
        fates: 'W',
        reasons: [],
        refusals: [],
        size: utf8Length(pMT),
        waits: true,
        seq: 5,
        files: [cM],
        written: [true],
      })
      hMix.files.set(
        `${PART_DIR}/outcome-done-legmix-${cM}`,
        sealFile(
          `${JSON.stringify({
            fates: 'LL',
            reasons: [],
            refusals: [],
            size: utf8Length(cMT),
            sourceFnv1a: fnv1a(cMT),
            legacyResumed: true,
            waits: false,
            seq: 2,
            files: [],
            written: [],
            retired: true,
            retiredAt: hMix.io.now(),
          })}\n`,
        ),
      )
      await hMix.newCurrent('cur-legchmix-1').backfill(['spill', 'retry', 'rejected'], 'force')
      expect(hMix.count('MIX_PARENT_ROW')).toBe(1)
      expect(hMix.count('MIX_CHILD_EXTRA')).toBe(0)
      expect(hMix.files.get(`${PART_DIR}/${cM}`)).toBe('')
      // Auto holds the uncertain replacement (`repC`) rather than duplicating rows without insertId.
      await hMix.newCurrent('cur-legchmix-2').backfill(['spill', 'retry', 'rejected'], 'auto')
      expect(hMix.count('MIX_CHILD_EXTRA')).toBe(0)
      // Explicit second force drains `MIX_CHILD_EXTRA` once without ever duplicating `MIX_PARENT_ROW`.
      await hMix.newCurrent('cur-legchmix-3').backfill(['spill', 'retry', 'rejected'], 'force')
      expect(hMix.count('MIX_PARENT_ROW')).toBe(1)
      expect(hMix.count('MIX_CHILD_EXTRA')).toBe(1)
      expect(hMix.liveDataFiles()).toEqual([])
    }
  }

  // Arm 4: Fresh certified 0.1.4 rewrite (`written: [false, false]`, `fates: 'WW'`) absorbs
  // `written: [true, true]` from a concurrent digest-less 0.1.3 peer (with `OLD_A` in `c1`) ->
  // `Writer.catchUp` must set `legacyResumed = true` and clear `legacyPartsVerified` so a late
  // `v1skip-*` stash for `NEW_A` survives.
  {
    const h = makeInteropHarness()
    const tag = 'legcu'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-${tag}-c1.jsonl`
    const c2Name = `retry-20200101T000000003Z-${tag}-c2.jsonl`
    const pPath = `${PART_DIR}/${pName}`
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
    h.files.set(pPath, pGen2)
    // Start with a certified 0.1.4 v1 checkpoint (sourceFnv1a set, legacyResumed absent)
    // with written:[false,false], then let a concurrent digest-less 0.1.3 peer advance it.
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'WW',
      reasons: [],
      refusals: [],
      size: utf8Length(pGen2),
      sourceFnv1a: fnv1a(pGen2),
      waits: true,
      seq: 2,
      files: [c1Name, c2Name],
      written: [false, false],
    })
    let recordGets = 0
    let peerAdvanced = false
    h.setStoreGet(async key => {
      if (key !== `replayed:${TABLE}/${pName}`) return
      recordGets += 1
      if (recordGets === 2 && !peerAdvanced) {
        peerAdvanced = true
        h.files.set(`${PART_DIR}/${c1Name}`, packFiles([dlLine('spill', null, 'OLD_A')], pName)[0]!)
        h.files.set(`${PART_DIR}/${c2Name}`, packFiles([dlLine('retry', null, 'NEW_B')], pName)[0]!)
        h.store.set(`replayed:${TABLE}/${pName}`, {
          fates: 'WW',
          reasons: [],
          refusals: [],
          size: utf8Length(pGen2),
          waits: true,
          seq: 3,
          files: [c1Name, c2Name],
          written: [true, true],
        })
        const bkName = `spill-20200101T000000004Z-${tag}-bk.jsonl`
        const bkText = packFiles([dlLine('spill', `dl:${pName}#0`, 'NEW_A', `${pName}#0`)])[0]!
        const partBody = bkText.slice(0, bkText.lastIndexOf('\n', bkText.length - 2) + 1)
        const header = JSON.stringify({
          v1SkippedStash: true,
          parent: pName,
          parentSize: utf8Length(pGen2),
          parentFnv1a: fnv1a(pGen2),
          partKind: 'spill',
          deliverName: bkName,
          partSize: utf8Length(bkText),
          partFnv1a: fnv1a(bkText),
        })
        h.files.set(`${PART_DIR}/v1skip-${tag}-${pName}`, sealFile(`${header}\n${partBody}`))
      }
    })
    await h.newCurrent(`cur-${tag}-1`).backfill(['retry'], 'auto')
    h.setStoreGet(null)
    expect(peerAdvanced).toBe(true)
    expect(h.files.get(pPath)).toBe('')
    const retiredMarks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
    )
    expect(retiredMarks.length).toBeGreaterThan(0)
    for (const [, rawMark] of retiredMarks) {
      const markObj = JSON.parse(rawMark.split('\n')[0]!) as {
        sourceFnv1a?: string
        legacyResumed?: boolean
        legacyPartsVerified?: boolean
      }
      expect(markObj.sourceFnv1a).toBe(fnv1a(pGen2))
      expect(markObj.legacyResumed).toBe(true)
      expect(markObj.legacyPartsVerified).toBeUndefined()
    }
    await h.newCurrent(`cur-${tag}-2`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-${tag}-3`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 5: Non-strict `matchesDoneMarks(..., 'strict-non-legacy')` in legacy backup dedup
  // (`reconcileV1SkippedStashes`) must neither accept a `legacyResumed: true` mark at seq 2
  // NOR unmask an older digest-less 0.1.3 mark at seq 1 on the same legacy backup basename.
  {
    const h = makeInteropHarness()
    const tag = 'legded'
    const pName = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const legName = `spill-20200101T000000002Z-${tag}-leg.jsonl`
    const dName = `spill-20200101T000000003Z-${tag}-deliv.jsonl`
    const pGen2 = packFiles([dlLine('spill', null, 'LEG_NEW_A'), dlLine('retry', null, 'LEG_NEW_B')])[0]!
    const partText = packFiles([dlLine('spill', `dl:${pName}#0`, 'LEG_NEW_A', `${pName}#0`)])[0]!
    const partBody = partText.slice(0, partText.lastIndexOf('\n', partText.length - 2) + 1)
    h.files.set(`${PART_DIR}/${pName}`, '')
    h.files.set(
      `${PART_DIR}/outcome-done-p1-${pName}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: utf8Length(pGen2),
          waits: false,
          seq: 1,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now() - 2000,
        })}\n`,
      ),
    )
    h.files.set(`${PART_DIR}/${legName}`, '')
    h.files.set(
      `${PART_DIR}/outcome-done-l1g-${legName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(partText),
          sending: true,
          by: 'l1g',
          stagedFor: pName,
          stagedForSize: utf8Length(pGen2),
          replaces: pName,
          backup: true,
          v1SkippedBackup: true,
          backupForSize: utf8Length(pGen2),
          backupForFnv1a: fnv1a(pGen2),
          backupFnv1a: fnv1a(partText),
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-l1-${legName}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(partText),
          waits: false,
          seq: 1,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now() - 1000,
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-l2-${legName}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(partText),
          sourceFnv1a: fnv1a(partText),
          legacyResumed: true,
          legacyPartsVerified: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    const stashPath = `${PART_DIR}/v1skip-${tag}-${pName}`
    const header = JSON.stringify({
      v1SkippedStash: true,
      parent: pName,
      parentSize: utf8Length(pGen2),
      parentFnv1a: fnv1a(pGen2),
      partKind: 'spill',
      deliverName: dName,
      partSize: utf8Length(partText),
      partFnv1a: fnv1a(partText),
    })
    h.files.set(stashPath, sealFile(`${header}\n${partBody}`))

    await h.newCurrent(`cur-${tag}-1`).backfill(['spill'], 'auto')
    await h.newCurrent(`cur-${tag}-2`).backfill(['spill'], 'auto')
    expect(h.count('LEG_NEW_A')).toBe(1)
    expect(h.files.get(stashPath)).toBe('')
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: absent-digest fallback guards, cross-digest slot isolation, catchUp liveDigest check, and duplicate-basename verification', async () => {
  // Arm 1 (P1 #1a): `v1SkippedBackup` with absent `backupForFnv1a` (e.g. conflict-cleared mark)
  // must NOT be dropped when the parent's only retired mark has `legacyResumed: true`.
  {
    const h = makeInteropHarness()
    const tag = 'nodigv1b'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const bkName = `spill-20200101T000000002Z-${tag}-bk.jsonl`
    const pText = packFiles([dlLine('spill', null, 'NODIG_A'), dlLine('retry', null, 'NODIG_B')])[0]!
    const bkText = packFiles([dlLine('spill', `dl:${pName}#0`, 'NODIG_A', `${pName}#0`)])[0]!
    h.files.set(`${PART_DIR}/${pName}`, '')
    h.files.set(
      `${PART_DIR}/outcome-done-p1-${pName}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: utf8Length(pText),
          sourceFnv1a: fnv1a(pText),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    h.files.set(`${PART_DIR}/${bkName}`, bkText)
    h.files.set(
      `${PART_DIR}/outcome-done-${tag}g-${bkName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bkText),
          sending: true,
          by: `${tag}g`,
          stagedFor: pName,
          stagedForSize: utf8Length(pText),
          replaces: pName,
          backup: true,
          v1SkippedBackup: true,
          backupForSize: utf8Length(pText),
          backupFnv1a: fnv1a(bkText),
        })}\n`,
      ),
    )

    await h.newCurrent(`cur-${tag}-1`).backfill(['spill'], 'auto')
    expect(h.count('NODIG_A')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 2 (P1 #1b): Older v2 checkpoint lacking `deliverableRefs` (`hasExpected === false`)
  // reconciling child `C` via replacement `R`, where `R` is emptied with ONLY an unverified
  // `legacyResumed: true` retired mark -> must NOT drop `C`'s pre-dispatch backup.
  {
    const h = makeInteropHarness()
    const tag = 'nodigrep'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cName = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const rName = `spill-20200101T000000003Z-${tag}-r.jsonl`
    const bkName = `spill-20200101T000000004Z-${tag}-bk.jsonl`
    const pText = packFiles([dlLine('retry', null, 'P_ROW')])[0]!
    const cText = packFiles([dlLine('spill', null, 'C_LOST_ROW')], pName)[0]!
    const rText = packFiles([dlLine('spill', `dl:${cName}#0`, 'C_LOST_ROW', `${cName}#0`)])[0]!
    const bkText = packFiles([dlLine('spill', `dl:${cName}#0`, 'C_LOST_ROW', `${cName}#0`)])[0]!
    // Parent P was emptied (e.g. retired by 0.1.3 v1 without reconciled) while v2 remains unretired.
    h.files.set(`${PART_DIR}/${pName}`, '')
    h.files.set(`${PART_DIR}/${cName}`, '')
    h.files.set(`${PART_DIR}/${rName}`, '')
    h.files.set(`${PART_DIR}/${bkName}`, bkText)
    // Unretired v2 on P (no deliverableRefs!) reconciling C via adopted replacement R.
    h.store.set(`replayed:v2:${TABLE}/${pName}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: utf8Length(pText),
      sourceFnv1a: fnv1a(pText),
      waits: false,
      seq: 3,
      files: [rName],
      written: [true],
      adopted: [rName],
      reconciled: [{ name: cName, size: utf8Length(cText), fnv1a: fnv1a(cText) }],
      attempt: 'att1',
      attempts: ['att1'],
    })
    // R is emptied with ONLY an unverified legacyResumed:true retired mark.
    h.files.set(
      `${PART_DIR}/outcome-done-r1-${rName}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(rText),
          sourceFnv1a: fnv1a(rText),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    // Standalone pre-dispatch backup of C.
    h.files.set(
      `${PART_DIR}/outcome-done-${tag}g-${bkName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bkText),
          sending: true,
          by: `${tag}g`,
          stagedFor: pName,
          stagedForSize: utf8Length(pText),
          replaces: cName,
          attempt: 'att1',
          backup: true,
          backupForSize: utf8Length(cText),
          backupForFnv1a: fnv1a(cText),
          backupFnv1a: fnv1a(bkText),
        })}\n`,
      ),
    )

    // Auto on spill only: P stays live/unretired (retry not scanned), so bkName runs
    // unretiredV2ReplacementsAccounted (`:3974`) and MUST deliver C_LOST_ROW rather than drop!
    await h.newCurrent(`cur-${tag}-1`).backfill(['spill'], 'auto')
    expect(h.count('C_LOST_ROW')).toBe(1)
  }

  // Arm 3a (P1 #2a — `pickJournalSlots` cross-digest isolation) &
  // Arm 3b (P1 #2b — `readJournalSlot` cross-digest isolation):
  // Same-size, same-fates, same-files journals with DISTINCT `sourceFnv1a` digests (`D1` vs `D2`)
  // must NEVER OR `written: [true, true]` from `D1` into `D2`!
  for (const mode of ['pickJournalSlots', 'readJournalSlot'] as const) {
    const h = makeInteropHarness()
    const tag = mode === 'pickJournalSlots' ? 'xpick' : 'xslot'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-${tag}-c1.jsonl`
    const c2Name = `retry-20200101T000000003Z-${tag}-c2.jsonl`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('retry', null, 'OLD_B')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const d1 = fnv1a(pGen1)
    const d2 = fnv1a(pGen2)
    expect(d1).not.toBe(d2)
    h.files.set(`${PART_DIR}/${pName}`, pGen2)
    if (mode === 'pickJournalSlots') {
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'WW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        sourceFnv1a: d1,
        legacyResumed: true,
        legacyPartsVerified: true,
        waits: true,
        seq: 2,
        files: [c1Name, c2Name],
        written: [true, true],
      })
      h.store.set(`replayed:v2:${TABLE}/${pName}`, {
        fates: 'WW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        sourceFnv1a: d2,
        legacyResumed: true,
        legacyPartsVerified: true,
        waits: true,
        seq: 5,
        files: [c1Name, c2Name],
        written: [false, false],
      })
    } else {
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'WW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        sourceFnv1a: d2,
        legacyResumed: true,
        legacyPartsVerified: true,
        waits: true,
        seq: 5,
        files: [c1Name, c2Name],
        written: [false, false],
      })
      h.files.set(
        `${PART_DIR}/outcome-${pName}`,
        sealFile(
          `${JSON.stringify({
            fates: 'WW',
            reasons: [],
            refusals: [],
            size: utf8Length(pGen2),
            sourceFnv1a: d1,
            legacyResumed: true,
            legacyPartsVerified: true,
            waits: true,
            seq: 2,
            files: [c1Name, c2Name],
            written: [true, true],
          })}\n`,
        ),
      )
    }

    await h.newCurrent(`cur-${tag}-1`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-${tag}-2`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 4 (P2 #1): `Writer.catchUp` must check `rewrite.liveDigest` when `rewrite.sourceFnv1a`
  // is `undefined` (resumed from digest-less checkpoint while a `v1skip-*` stash exists) so a
  // concurrent `D1` record (`written: [true]`) cannot overwrite `D2` and skip writing `c2`.
  {
    const h = makeInteropHarness()
    const tag = 'culive'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const c2Name = `retry-20200101T000000003Z-${tag}-c2.jsonl`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('retry', null, 'OLD_B')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const d1 = fnv1a(pGen1)
    const d2 = fnv1a(pGen2)
    h.files.set(`${PART_DIR}/${pName}`, pGen2)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: utf8Length(pGen2),
      waits: true,
      seq: 2,
      files: [c2Name],
      written: [false],
    })
    // Pre-existing v1skip-* stash for pGen2 keeps rewrite.sourceFnv1a === undefined (only liveDigest = d2).
    const stashPart = packFiles([dlLine('spill', `dl:${pName}#0`, 'NEW_A', `${pName}#0`)])[0]!
    const stashBody = stashPart.slice(0, stashPart.lastIndexOf('\n', stashPart.length - 2) + 1)
    const stashHdr = JSON.stringify({
      v1SkippedStash: true,
      parent: pName,
      parentSize: utf8Length(pGen2),
      parentFnv1a: d2,
      partKind: 'spill',
      deliverName: `spill-20200101T000000004Z-${tag}-deliv.jsonl`,
      partSize: utf8Length(stashPart),
      partFnv1a: fnv1a(stashPart),
    })
    h.files.set(`${PART_DIR}/v1skip-${tag}-${pName}`, sealFile(`${stashHdr}\n${stashBody}`))

    // Right before writeOut's readJournal, inject a D1 record (`written: [true]`) into `replayed:`.
    let recordGets = 0
    let injectedD1 = false
    h.setStoreGet(async key => {
      if (key !== `replayed:${TABLE}/${pName}`) return
      recordGets += 1
      if (recordGets === 2 && !injectedD1) {
        injectedD1 = true
        h.store.set(`replayed:${TABLE}/${pName}`, {
          fates: 'LW',
          reasons: [],
          refusals: [],
          size: utf8Length(pGen2),
          sourceFnv1a: d1,
          waits: true,
          seq: 3,
          files: [c2Name],
          written: [true],
        })
      }
    })

    await h.newCurrent(`cur-${tag}-1`).backfill(['retry'], 'auto')
    h.setStoreGet(null)
    expect(injectedD1).toBe(true)
    // D1 must NOT have been stamped onto P's retired mark or emptied P without delivering NEW_B.
    const d1RetiredMarks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes(`"sourceFnv1a":"${d1}"`),
    )
    expect(d1RetiredMarks).toEqual([])
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe(pGen2)
  }

  // Arm 5 (P2 #2): Corrupt digest-less journal repeating the same filename `[c1, c1]` with
  // `written: [true, true]` when `c1` only contains ONE copy of a duplicated ID-less row must
  // NOT double-count `c1` in `liveWrittenPartsCoverAllRows` and set `legacyPartsVerified: true`.
  {
    const h = makeInteropHarness()
    const tag = 'dupb'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-${tag}-c1.jsonl`
    const dupLine = dlLine('spill', null, 'DUP_ROW')
    const pText = packFiles([dupLine, dupLine])[0]!
    const c1Text = packFiles([dupLine], pName)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'LLLL',
      reasons: [],
      refusals: [],
      size: utf8Length(pText),
      waits: true,
      seq: 2,
      files: [c1Name, c1Name],
      written: [true, true],
    })

    await h.newCurrent(`cur-${tag}-1`).backfill(['retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    const retiredMarks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
    )
    expect(retiredMarks.length).toBeGreaterThan(0)
    for (const [, rawMark] of retiredMarks) {
      const markObj = JSON.parse(rawMark.split('\n')[0]!) as {
        sourceFnv1a?: string
        legacyResumed?: boolean
        legacyPartsVerified?: boolean
      }
      expect(markObj.sourceFnv1a).toBe(fnv1a(pText))
      expect(markObj.legacyResumed).toBe(true)
      expect(markObj.legacyPartsVerified).toBeUndefined()
    }
  }
})

test('interop: one-sided digest slot merges, supersedesV1 precedence, retired-bit legacy taint, exact-match duplicate basenames, and empty-fnv1a areReplacementsAccountedFor', async () => {
  // Arm 1: One-sided `sourceFnv1a` merge (`D1` + digest-less higher-seq record) beside live
  // `pGen2` (`D2`) must preserve `D1` on the merged journal so `readLiveJournal` detects
  // `D1 !== D2` instead of dropping `sourceFnv1a` and emptying `pGen2` unsent (across
  // `pickJournalSlots`, `readJournalSlot`, and `pickJournalSlots` retired v1 shadow).
  for (const mode of ['pickJournalSlots', 'readJournalSlot', 'pickJournalSlots-v1shadow'] as const) {
    const h = makeInteropHarness()
    const tag = mode === 'pickJournalSlots' ? 'ospick' : mode === 'readJournalSlot' ? 'osslot' : 'osshad'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-${tag}-c1.jsonl`
    const c2Name = `retry-20200101T000000003Z-${tag}-c2.jsonl`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_A'), dlLine('retry', null, 'OLD_B')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A'), dlLine('retry', null, 'NEW_B')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const d1 = fnv1a(pGen1)
    expect(d1).not.toBe(fnv1a(pGen2))
    h.files.set(`${PART_DIR}/${pName}`, pGen2)
    if (mode === 'pickJournalSlots') {
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'WW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        sourceFnv1a: d1,
        waits: true,
        seq: 2,
        files: [c1Name, c2Name],
        written: [true, true],
      })
      h.store.set(`replayed:v2:${TABLE}/${pName}`, {
        fates: 'WW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        waits: true,
        seq: 5,
        files: [c1Name, c2Name],
        written: [false, false],
      })
    } else if (mode === 'readJournalSlot') {
      h.store.set(`replayed:${TABLE}/${pName}`, {
        fates: 'WW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        sourceFnv1a: d1,
        waits: true,
        seq: 2,
        files: [c1Name, c2Name],
        written: [true, true],
      })
      h.files.set(
        `${PART_DIR}/outcome-${pName}`,
        sealFile(
          `${JSON.stringify({
            fates: 'WW',
            reasons: [],
            refusals: [],
            size: utf8Length(pGen2),
            waits: true,
            seq: 5,
            files: [c1Name, c2Name],
            written: [false, false],
          })}\n`,
        ),
      )
    } else {
      // Retired digest-less v1 companion shadow (`seq: 5, files: [c1, c2]`) merged with
      // digested unretired v2 (`sourceFnv1a: d1, seq: 2, files: [c1]`).
      h.store.set(`replayed:v2:${TABLE}/${pName}`, {
        fates: 'WW',
        reasons: [],
        refusals: [],
        size: utf8Length(pGen2),
        sourceFnv1a: d1,
        waits: true,
        seq: 2,
        files: [c1Name],
        written: [true],
        retired: false,
      })
      h.files.set(
        `${PART_DIR}/outcome-${pName}`,
        sealFile(
          `${JSON.stringify({
            fates: 'WW',
            reasons: [],
            refusals: [],
            size: utf8Length(pGen2),
            waits: true,
            seq: 5,
            files: [c1Name, c2Name],
            written: [true, true],
            retired: true,
          })}\n`,
        ),
      )
    }

    await h.newCurrent(`cur-${tag}-1`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-${tag}-2`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('NEW_A')).toBe(1)
    expect(h.count('NEW_B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 2: `pickJournalSlots` must check `matchesSupersededV1` BEFORE merging same-size,
  // same-fates, same-files records so a `v2` checkpoint explicitly superseding a stale
  // digest-less `v1` (`written: [true, true]`) never inherits `v1`'s `written` bits.
  {
    const h = makeInteropHarness()
    const tag = 'supord'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-${tag}-c1.jsonl`
    const c2Name = `retry-20200101T000000003Z-${tag}-c2.jsonl`
    const pGen2 = packFiles([dlLine('spill', null, 'SUP_A'), dlLine('retry', null, 'SUP_B')])[0]!
    h.files.set(`${PART_DIR}/${pName}`, pGen2)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'WW',
      reasons: [],
      refusals: [],
      size: utf8Length(pGen2),
      waits: true,
      seq: 2,
      files: [c1Name, c2Name],
      written: [true, true],
    })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, {
      fates: 'WW',
      reasons: [],
      refusals: [],
      size: utf8Length(pGen2),
      sourceFnv1a: fnv1a(pGen2),
      waits: true,
      seq: 5,
      files: [c1Name, c2Name],
      written: [false, false],
      supersedesV1: { size: utf8Length(pGen2), seq: 2, fates: 'WW', files: [c1Name, c2Name] },
    })

    await h.newCurrent(`cur-${tag}-1`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-${tag}-2`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('SUP_A')).toBe(1)
    expect(h.count('SUP_B')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // Arm 3: Absorbing `retired: true` from a digest-less record — or letting a digest-less
  // primary inherit a secondary's `sourceFnv1a` — across `readJournalSlot`, `pickJournalSlots`
  // (`sameNames`), and `pickJournalSlots` (retired v1 companion shadow) must set
  // `legacyResumed: true` so `classifyChild` on forced parent replay adopts live child `cName`
  // instead of marking it reconciled when `cName` holds a row absent from `pName`.
  for (const mode of [
    'readJournalSlot',
    'readJournalSlot-digestless-primary',
    'pickJournalSlots',
    'pickJournalSlots-digestless-primary',
    'pickJournalSlots-v1shadow',
  ] as const) {
    const h = makeInteropHarness()
    const tag =
      mode === 'readJournalSlot'
        ? 'retslot'
        : mode === 'readJournalSlot-digestless-primary'
          ? 'retdlp'
          : mode === 'pickJournalSlots'
            ? 'retpick'
            : mode === 'pickJournalSlots-digestless-primary'
              ? 'retpdp'
              : 'retshad'
    const idP = 'c'.repeat(32)
    const idExtra = 'd'.repeat(32)
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cName = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const g1Name = `spill-20200101T000000003Z-${tag}-g1.jsonl`
    const g2Name = `spill-20200101T000000004Z-${tag}-g2.jsonl`
    const pText = packFiles([dlLine('retry', idP, 'RET_P_ROW')])[0]!
    const cText = packFiles([dlLine('spill', idExtra, 'RET_CHILD_EXTRA')], pName)[0]!
    const cDigest = fnv1a(cText)
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${cName}`, cText)
    // Conflicting v1/v2 on P forces `classifyChild` to inspect live child `cName`.
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: utf8Length(pText),
      waits: false,
      seq: 2,
      files: [],
      written: [],
    })
    h.store.set(`replayed:v2:${TABLE}/${pName}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: utf8Length(pText),
      waits: true,
      seq: 5,
      files: [cName],
      written: [true],
    })
    if (mode === 'readJournalSlot') {
      h.store.set(`replayed:${TABLE}/${cName}`, {
        fates: 'L',
        reasons: [],
        refusals: [],
        size: utf8Length(cText),
        sourceFnv1a: cDigest,
        waits: false,
        seq: 5,
        files: [],
        written: [],
        retired: false,
      })
      h.files.set(
        `${PART_DIR}/outcome-${cName}`,
        sealFile(
          `${JSON.stringify({
            fates: 'L',
            reasons: [],
            refusals: [],
            size: utf8Length(cText),
            waits: false,
            seq: 2,
            files: [],
            written: [],
            retired: true,
          })}\n`,
        ),
      )
    } else if (mode === 'readJournalSlot-digestless-primary') {
      // Higher-seq filed record is digest-less (`newest`) and lower-seq stored record has
      // `sourceFnv1a: cDigest` (`other`), isolating `newestIsDigestLessWithOtherDigest`.
      h.store.set(`replayed:${TABLE}/${cName}`, {
        fates: 'L',
        reasons: [],
        refusals: [],
        size: utf8Length(cText),
        sourceFnv1a: cDigest,
        waits: false,
        seq: 2,
        files: [],
        written: [],
        retired: false,
      })
      h.files.set(
        `${PART_DIR}/outcome-${cName}`,
        sealFile(
          `${JSON.stringify({
            fates: 'L',
            reasons: [],
            refusals: [],
            size: utf8Length(cText),
            waits: false,
            seq: 5,
            files: [],
            written: [],
            retired: true,
          })}\n`,
        ),
      )
    } else if (mode === 'pickJournalSlots') {
      h.store.set(`replayed:v2:${TABLE}/${cName}`, {
        fates: 'L',
        reasons: [],
        refusals: [],
        size: utf8Length(cText),
        sourceFnv1a: cDigest,
        waits: false,
        seq: 5,
        files: [],
        written: [],
        retired: false,
      })
      h.store.set(`replayed:${TABLE}/${cName}`, {
        fates: 'L',
        reasons: [],
        refusals: [],
        size: utf8Length(cText),
        waits: false,
        seq: 2,
        files: [],
        written: [],
        retired: true,
      })
    } else if (mode === 'pickJournalSlots-digestless-primary') {
      // Higher-seq retired v1 is digest-less (`base = a`) and lower-seq unretired v2 has
      // `sourceFnv1a: cDigest` (`other = b`), isolating `baseIsDigestLessWithOtherDigest`.
      h.store.set(`replayed:v2:${TABLE}/${cName}`, {
        fates: 'L',
        reasons: [],
        refusals: [],
        size: utf8Length(cText),
        sourceFnv1a: cDigest,
        waits: false,
        seq: 2,
        files: [],
        written: [],
        retired: false,
      })
      h.store.set(`replayed:${TABLE}/${cName}`, {
        fates: 'L',
        reasons: [],
        refusals: [],
        size: utf8Length(cText),
        waits: false,
        seq: 5,
        files: [],
        written: [],
        retired: true,
      })
    } else {
      // Retired digest-less v1 companion shadow (`a.retired === true, filed, seq 5 > 2, files [g1, g2]`)
      // merged with digested unretired v2 (`b.sourceFnv1a === cDigest, files [g1]`).
      h.store.set(`replayed:v2:${TABLE}/${cName}`, {
        fates: 'W',
        reasons: [],
        refusals: [],
        size: utf8Length(cText),
        sourceFnv1a: cDigest,
        waits: true,
        seq: 2,
        files: [g1Name],
        written: [true],
        retired: false,
      })
      h.files.set(
        `${PART_DIR}/outcome-${cName}`,
        sealFile(
          `${JSON.stringify({
            fates: 'W',
            reasons: [],
            refusals: [],
            size: utf8Length(cText),
            waits: true,
            seq: 5,
            files: [g1Name, g2Name],
            written: [true, true],
            retired: true,
          })}\n`,
        ),
      )
    }

    await h.newCurrent(`cur-${tag}-1`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    expect(h.count('RET_P_ROW')).toBe(1)
    expect(h.count('RET_CHILD_EXTRA')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
    const pMarks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
    )
    expect(pMarks.length).toBeGreaterThan(0)
    for (const [, rawMark] of pMarks) {
      const markObj = JSON.parse(rawMark.split('\n')[0]!) as { files?: string[]; reconciled?: { name: string }[] }
      expect(markObj.files ?? []).toContain(cName)
      expect((markObj.reconciled ?? []).some(r => r.name === cName)).toBe(false)
    }
  }

  // Arm 4: Duplicate basenames `[c1, c1]` in a digest-less checkpoint must NOT pass the
  // exact-match branches in `writtenPartsAccountForParent` even when two ~1.6 MiB identical
  // ID-less rows split into two identical expected parts (`fates: 'KK'`, `stampedIds: false`).
  {
    const h = makeInteropHarness()
    const tag = 'dupexact'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const c1Name = `retry-20200101T000000002Z-${tag}-c1.jsonl`
    const pad = 'x'.repeat(1_600_000)
    const bigLine = JSON.stringify({
      v: 1,
      kind: 'retry',
      reason: 'retry',
      attempts: 0,
      failed_at: '2020-01-01T00:00:00.000Z',
      table: TABLE,
      row: {
        timestamp: '2020-01-01T00:00:00.000Z',
        event_type: 'TOOL_COMPLETED',
        agent: 'claude_code',
        session_id: 's-dupexact',
        invocation_id: 's-dupexact',
        user_id: 'u',
        trace_id: 't',
        span_id: 's',
        parent_span_id: null,
        content: JSON.stringify({ tag: 'BIG_DUP', pad }),
        content_parts: [],
        attributes: '{}',
        latency_ms: null,
        status: 'OK',
        error_message: null,
        is_truncated: false,
      },
    })
    const pText = sealFile(`${bigLine}\n${bigLine}\n`)
    const c1Text = sealFile(`${bigLine}\n`, pName)
    expect(utf8Length(pText)).toBeGreaterThan(3 * 1024 * 1024)
    expect(utf8Length(pText)).toBeLessThan(4 * 1024 * 1024)
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'KK',
      reasons: [],
      refusals: [],
      size: utf8Length(pText),
      stampedIds: false,
      waits: true,
      seq: 2,
      files: [c1Name, c1Name],
      written: [true, true],
    })

    await h.newCurrent(`cur-${tag}-1`).backfill(['retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    const retiredMarks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
    )
    expect(retiredMarks.length).toBeGreaterThan(0)
    for (const [, rawMark] of retiredMarks) {
      const markObj = JSON.parse(rawMark.split('\n')[0]!) as {
        sourceFnv1a?: string
        legacyResumed?: boolean
        legacyPartsVerified?: boolean
      }
      expect(markObj.sourceFnv1a).toBe(fnv1a(pText))
      expect(markObj.legacyResumed).toBe(true)
      expect(markObj.legacyPartsVerified).toBeUndefined()
    }
  }

  // Arm 4b: Malformed duplicate basenames `[c1, c1]` with mixed `written: [true, false]` where
  // `c1` initially holds BOTH ~1.6 MiB rows (`BIG_DUP_1`, `BIG_DUP_2`) must NOT fall through
  // to `liveWrittenPartsCoverAllRows()` and stamp `legacyPartsVerified: true` before `writeOut`
  // overwrites `c1` with only `BIG_DUP_2`.
  {
    const h = makeInteropHarness()
    const tag = 'dupmix'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const c1Name = `retry-20200101T000000002Z-${tag}-c1.jsonl`
    const pad = 'x'.repeat(1_600_000)
    const makeBigLine = (rowTag: string): string =>
      JSON.stringify({
        v: 1,
        kind: 'retry',
        reason: 'retry',
        attempts: 0,
        failed_at: '2020-01-01T00:00:00.000Z',
        table: TABLE,
        row: {
          timestamp: '2020-01-01T00:00:00.000Z',
          event_type: 'TOOL_COMPLETED',
          agent: 'claude_code',
          session_id: 's-dupmix',
          invocation_id: 's-dupmix',
          user_id: 'u',
          trace_id: 't',
          span_id: 's',
          parent_span_id: null,
          content: JSON.stringify({ tag: rowTag, pad }),
          content_parts: [],
          attributes: '{}',
          latency_ms: null,
          status: 'OK',
          error_message: null,
          is_truncated: false,
        },
      })
    const big1 = makeBigLine('BIG_DUP_1')
    const big2 = makeBigLine('BIG_DUP_2')
    const pText = sealFile(`${big1}\n${big2}\n`)
    const c1Text = sealFile(`${big1}\n${big2}\n`, pName)
    expect(utf8Length(pText)).toBeGreaterThan(3 * 1024 * 1024)
    expect(utf8Length(pText)).toBeLessThan(4 * 1024 * 1024)
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'KK',
      reasons: [],
      refusals: [],
      size: utf8Length(pText),
      stampedIds: false,
      waits: true,
      seq: 2,
      files: [c1Name, c1Name],
      written: [true, false],
    })

    await h.newCurrent(`cur-${tag}-1`).backfill(['retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    const retiredMarks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
    )
    expect(retiredMarks.length).toBeGreaterThan(0)
    for (const [, rawMark] of retiredMarks) {
      const markObj = JSON.parse(rawMark.split('\n')[0]!) as {
        sourceFnv1a?: string
        legacyResumed?: boolean
        legacyPartsVerified?: boolean
      }
      expect(markObj.sourceFnv1a).toBe(fnv1a(pText))
      expect(markObj.legacyResumed).toBe(true)
      expect(markObj.legacyPartsVerified).toBeUndefined()
    }
  }

  // Arm 4c: Malformed self-referencing checkpoint (`files: [pName]`, `written: [true]`) must
  // NOT stamp `legacyPartsVerified: true` because `writeOut` truncates `pName` on retirement.
  {
    const h = makeInteropHarness()
    const tag = 'selfref'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const pText = packFiles([dlLine('retry', null, 'SELF_REF_ROW')], pName)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'K',
      reasons: [],
      refusals: [],
      size: utf8Length(pText),
      stampedIds: false,
      waits: true,
      seq: 2,
      files: [pName],
      written: [true],
    })

    await h.newCurrent(`cur-${tag}-1`).backfill(['retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    const retiredMarks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
    )
    expect(retiredMarks.length).toBeGreaterThan(0)
    for (const [, rawMark] of retiredMarks) {
      const markObj = JSON.parse(rawMark.split('\n')[0]!) as {
        sourceFnv1a?: string
        legacyResumed?: boolean
        legacyPartsVerified?: boolean
      }
      expect(markObj.sourceFnv1a).toBe(fnv1a(pText))
      expect(markObj.legacyResumed).toBe(true)
      expect(markObj.legacyPartsVerified).toBeUndefined()
    }
  }

  // Arm 5: `areReplacementsAccountedFor` during `writeOut` backup cleanup must NOT treat an
  // unverified `legacyResumed: true` retired mark on an adopted replacement whose
  // `deliverableRefs` entry has `fnv1a: ''` as proof of delivery and truncate `C`'s backup.
  {
    const h = makeInteropHarness()
    const tag = 'areempty'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cName = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const rName = `spill-20200101T000000003Z-${tag}-r.jsonl`
    const bkName = `spill-20200101T000000004Z-${tag}-bk.jsonl`
    const pText = packFiles([dlLine('retry', null, 'ARE_P_ROW')])[0]!
    const cText = packFiles([dlLine('spill', null, 'ARE_LOST_ROW')], pName)[0]!
    const rText = packFiles([dlLine('spill', `dl:${cName}#0`, 'ARE_LOST_ROW', `${cName}#0`)])[0]!
    const bkText = packFiles([dlLine('spill', `dl:${cName}#0`, 'ARE_LOST_ROW', `${cName}#0`)])[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${cName}`, '')
    h.files.set(`${PART_DIR}/${rName}`, '')
    h.files.set(`${PART_DIR}/${bkName}`, bkText)
    h.files.set(
      `${PART_DIR}/outcome-done-${tag}g-${bkName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bkText),
          sending: true,
          by: `${tag}g`,
          stagedFor: pName,
          stagedForSize: utf8Length(pText),
          replaces: cName,
          attempt: 'att-are',
          backup: true,
          backupForSize: utf8Length(cText),
          backupForFnv1a: fnv1a(cText),
          backupFnv1a: fnv1a(bkText),
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-r1-${rName}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(rText),
          sourceFnv1a: fnv1a(rText),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    // Unretired v2 on P with `backupFiles`, `reconciled: [cName]`, `deliverableRefs` with `fnv1a: ''`.
    // Use `v2` writeOut where `markDone` fails (keep `dropAll = false` so `isBackupReplacesAccounted`
    // evaluates `areReplacementsAccountedFor` via `v1ShadowNeeded()` / `done`)!
    // Even simpler: let `markDone` succeed (`done = true`) while `replacesName` is emptied with no
    // done mark, so `isBackupReplacesAccounted` enters `areReplacementsAccountedFor` FIRST!
    h.store.set(`replayed:v2:${TABLE}/${pName}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: utf8Length(pText),
      sourceFnv1a: fnv1a(pText),
      waits: false,
      seq: 3,
      files: [rName],
      written: [true],
      adopted: [rName],
      deliverableRefs: [{ name: rName, size: utf8Length(rText), fnv1a: '', replaces: cName }],
      reconciled: [{ name: cName, size: utf8Length(cText), fnv1a: fnv1a(cText) }],
      backupFiles: [
        {
          name: bkName,
          size: utf8Length(bkText),
          fnv1a: fnv1a(bkText),
          replaces: cName,
          replacesSize: utf8Length(cText),
          replacesFnv1a: fnv1a(cText),
        },
      ],
      attempt: 'att-are',
      attempts: ['att-are'],
    })

    // Retiring P runs `cleanupStagedAndBackups` -> `isBackupReplacesAccounted` -> `areReplacementsAccountedFor`!
    // Because `rName` only has an unverified `legacyResumed: true` mark, `bkName` must NOT be truncated!
    await h.newCurrent(`cur-${tag}-1`).backfill(['retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    expect(h.files.get(`${PART_DIR}/${bkName}`)).toBe(bkText)
  }

  // Arm 6 (Positive control): When all written leftover parts on disk match the parent rows
  // verbatim (unique deliverable basenames, no `'L'` fates), `writtenPartsAccountForParent`
  // MUST certify `legacyPartsVerified: true` alongside `legacyResumed: true` and deliver
  // every row cleanly once.
  {
    const h = makeInteropHarness()
    const tag = 'posctrl'
    const pName = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const c1Name = `spill-20200101T000000002Z-${tag}-c1.jsonl`
    const c2Name = `retry-20200101T000000003Z-${tag}-c2.jsonl`
    const pText = packFiles([dlLine('spill', null, 'POS_ROW_1'), dlLine('retry', null, 'POS_ROW_2')])[0]!
    const c1Text = packFiles([dlLine('spill', null, 'POS_ROW_1', `${pName}#0`)], pName)[0]!
    const c2Text = packFiles([dlLine('retry', null, 'POS_ROW_2', `${pName}#1`)], pName)[0]!
    h.files.set(`${PART_DIR}/${pName}`, pText)
    h.files.set(`${PART_DIR}/${c1Name}`, c1Text)
    h.files.set(`${PART_DIR}/${c2Name}`, c2Text)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'WW',
      reasons: [],
      refusals: [],
      size: utf8Length(pText),
      stampedIds: false,
      waits: true,
      seq: 2,
      files: [c1Name, c2Name],
      written: [true, true],
    })

    await h.newCurrent(`cur-${tag}-1`).backfill(['retry'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pName}`)).toBe('')
    const retiredMarks = [...h.files.entries()].filter(
      ([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pName}`) && v.includes('"retired":true'),
    )
    expect(retiredMarks.length).toBeGreaterThan(0)
    for (const [, rawMark] of retiredMarks) {
      const markObj = JSON.parse(rawMark.split('\n')[0]!) as {
        sourceFnv1a?: string
        legacyResumed?: boolean
        legacyPartsVerified?: boolean
      }
      expect(markObj.sourceFnv1a).toBe(fnv1a(pText))
      expect(markObj.legacyResumed).toBe(true)
      expect(markObj.legacyPartsVerified).toBe(true)
    }
    await h.newCurrent(`cur-${tag}-2`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('POS_ROW_1')).toBe(1)
    expect(h.count('POS_ROW_2')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: unverifiedAdopted recovery (held retry, v2 crash, auto mutex, same-scan live companions, v1ShadowNeeded mixed strip, and legit 0.1.3 continuation)', async () => {
  // 1. Same-writer `held` retry + crashed new-writer `v2` recovery on `unverifiedAdopted` child:
  // when leftover write fails after `v2` store checkpoint lands, neither same-writer retry nor
  // fresh-writer crash recovery loses unwritten leftovers or duplicates already-landed rows.
  for (const recovery of ['same-writer-held', 'fresh-writer-crash'] as const) {
    const h = makeInteropHarness()
    const tag = `unvrec-${recovery}`
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('retry', null, `P_OK_${tag}`)])[0]!
    const cGen1 = packFiles([dlLine('spill', null, `C_OLD1_${tag}`), dlLine('spill', null, `C_OLD2_${tag}`)], pN)[0]!
    const cT = packFiles([dlLine('spill', null, `C_ROW1_${tag}`), dlLine('spill', null, `C_ROW2_${tag}`)], pN)[0]!
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.store.set(`replayed:${TABLE}/${pN}`, { fates: 'L', reasons: [], refusals: [], size: utf8Length(pT), waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: utf8Length(pT),
      waits: true,
      seq: 5,
      files: [cN],
      written: [true],
      unverifiedAdopted: [cN],
      deliverableRefs: [
        {
          name: cN,
          size: utf8Length(cGen1),
          fnv1a: fnv1a(cGen1),
          replaces: cN,
          observedRetiredSeq: 2,
          observedRetiredAt: h.io.now(),
          observedRetiredFates: 'LL',
          observedMarkBy: 'legc',
        },
      ],
    })
    h.files.set(
      `${PART_DIR}/outcome-done-legc-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: utf8Length(cT),
          sourceFnv1a: fnv1a(cT),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    let failedChildLeftover = false
    h.setFetch(async tags => {
      if (tags.includes(`C_ROW2_${tag}`)) return { status: 503, text: 'transient row2 fail' }
      return null
    })
    h.setWrite(async (p, txt) => {
      if (p.includes(`/${cN}`) || !p.endsWith('.jsonl') || !txt.includes(`C_ROW2_${tag}`)) return
      failedChildLeftover = true
      throw new Error('simulated mid-writeOut leftover failure')
    })

    const w1 = h.newCurrent(`cur-${tag}-1`)
    await w1.backfill(['spill', 'retry', 'rejected'], 'force')
    expect(failedChildLeftover).toBe(true)
    expect(h.count(`C_ROW1_${tag}`)).toBe(1)
    expect(h.count(`C_ROW2_${tag}`)).toBe(0)
    expect(h.files.get(`${PART_DIR}/${cN}`)).toBe(cT)

    h.setFetch(null)
    h.setWrite(null)
    const w2 = recovery === 'same-writer-held' ? w1 : h.newCurrent(`cur-${tag}-2`)
    await w2.backfill(['spill', 'retry', 'rejected'], 'auto')
    await h.newCurrent(`cur-${tag}-3`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count(`P_OK_${tag}`)).toBe(1)
    expect(h.count(`C_ROW1_${tag}`)).toBe(1)
    expect(h.count(`C_ROW2_${tag}`)).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 2. Concurrent `auto` mutual exclusion / foreign `uncertain: true` mark on `unverifiedAdopted` child:
  // `markSending` must still inspect `marksDetailed` rather than short-circuiting on `legc1`.
  {
    const h = makeInteropHarness()
    const tag = 'unvmutex'
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const cT = packFiles([dlLine('spill', null, 'MUTEX_CHILD_ROW')], pN)[0]!
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.files.set(
      `${PART_DIR}/outcome-done-p-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'W',
          reasons: [],
          refusals: [],
          size: 128,
          waits: true,
          seq: 5,
          files: [cN],
          written: [true],
          unverifiedAdopted: [cN],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-legc-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(cT),
          sourceFnv1a: fnv1a(cT),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-peer-${cN}`,
      sealFile(`${JSON.stringify({ size: utf8Length(cT), sending: true, uncertain: true, by: 'peer' })}\n`),
    )

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(rAuto.skippedFiles).toBe(1)
    expect(h.count('MUTEX_CHILD_ROW')).toBe(0)
    expect(h.files.get(`${PART_DIR}/${cN}`)).toBe(cT)

    await h.newCurrent(`cur-${tag}-force`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('MUTEX_CHILD_ROW')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 3. Single `'auto'` scan where `P` retires with `unverifiedAdopted` and deletes `store[v2]` in step 1,
  // and `cName` runs later in the SAME scan -> live `doneMarksAll` detects `unverifiedAdopted`.
  {
    const h = makeInteropHarness()
    const tag = 'unvsamescan'
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('retry', null, 'SAME_SCAN_P')])[0]!
    const cT = packFiles([dlLine('spill', null, 'SAME_SCAN_C')], pN)[0]!
    const tNow = h.io.now()
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: utf8Length(pT),
      sourceFnv1a: fnv1a(pT),
      waits: true,
      seq: 5,
      files: [cN],
      written: [true],
      adopted: [cN],
      unverifiedAdopted: [cN],
      diffGenAdopted: [cN],
      deliverableRefs: [
        {
          name: cN,
          size: utf8Length(cT),
          fnv1a: fnv1a(cT),
          replaces: cN,
          observedRetiredSeq: 2,
          observedRetiredAt: tNow,
          observedRetiredFates: 'L',
          observedMarkBy: 'legc',
        },
      ],
    })
    h.files.set(
      `${PART_DIR}/outcome-done-legc-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(cT),
          sourceFnv1a: fnv1a(cT),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: tNow,
        })}\n`,
      ),
    )

    await h.newCurrent(`cur-${tag}-1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count('SAME_SCAN_C')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 4. `v1ShadowNeeded()` + mixed unverified retired child `[MIX_P, MIX_C_EXTRA]` strips `MIX_P`
  // into a standalone replacement (`parent: null`) without duplicating `MIX_P`.
  {
    const h = makeInteropHarness()
    const tag = 'v1shadmix'
    const pM = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cM = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const gOther = `spill-20200101T000000000Z-${tag}-other.jsonl`
    const pMT = packFiles([dlLine('retry', null, 'SHAD_MIX_P')])[0]!
    const cMT = packFiles([dlLine('spill', null, 'SHAD_MIX_P', `${pM}#0`), dlLine('spill', null, 'SHAD_MIX_C')], pM)[0]!
    h.files.set(`${PART_DIR}/${pM}`, pMT)
    h.files.set(`${PART_DIR}/${cM}`, cMT)
    h.files.set(`${PART_DIR}/${gOther}`, packFiles([dlLine('spill', null, 'SHAD_OTHER')])[0]!)
    // Stale v1 record that refuses deletion/clearing so `v1ShadowNeeded()` triggers, naming `gOther`
    // while `cM` is omitted from `v1` and has an unverified retired mark.
    const v1Key = `replayed:${TABLE}/${pM}`
    h.store.set(v1Key, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: utf8Length(pMT),
      waits: true,
      seq: 2,
      files: [gOther],
      written: [true],
    })
    h.store.set(`replayed:v2:${TABLE}/${pM}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: utf8Length(pMT),
      waits: true,
      seq: 5,
      files: [cM],
      written: [true],
    })
    h.files.set(
      `${PART_DIR}/outcome-done-legmix-${cM}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: utf8Length(cMT),
          sourceFnv1a: fnv1a(cMT),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    h.setStoreDelete(async k => {
      if (k === v1Key) throw new Error('EACCES v1 store delete')
    })

    await h.newCurrent(`cur-${tag}-1`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('SHAD_MIX_P')).toBe(1)
    expect(h.count('SHAD_MIX_C')).toBe(0)
    expect(h.files.get(`${PART_DIR}/${cM}`)).toBe('')

    h.setStoreDelete(null)
    await h.newCurrent(`cur-${tag}-2`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('SHAD_MIX_P')).toBe(1)
    expect(h.count('SHAD_MIX_C')).toBe(1)
    expect(h.count('SHAD_OTHER')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 5. Legitimate `0.1.3` (`DistWriter`) store-fallback continuation of `0.1.4`'s `v1` checkpoint
  // (`sourceFnv1a: D, written: [false], seq: 1`) must NOT be overridden by `readLiveJournal`.
  {
    const h = makeInteropHarness()
    const tag = 'distcont013'
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('retry', null, 'CONT_013_ROW')])[0]!
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: utf8Length(pT),
      sourceFnv1a: fnv1a(pT),
      stampedIds: true,
      waits: true,
      seq: 1,
      files: [cN],
      written: [false],
    })
    // Simulate `0.1.3` finishing `pN` via companion file + digest-less done mark while `v1` store remained stale.
    h.files.set(
      `${PART_DIR}/outcome-${pN}`,
      sealFile(`${JSON.stringify({ fates: 'W', reasons: [], refusals: [], size: utf8Length(pT), waits: true, seq: 2, files: [cN], written: [true] })}\n`),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-dist013-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'W',
          reasons: [],
          refusals: [],
          size: utf8Length(pT),
          waits: true,
          seq: 3,
          files: [cN],
          written: [true],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    const r = await h.newCurrent(`cur-${tag}-1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(r.error).toBeNull()
    expect(h.files.get(`${PART_DIR}/${pN}`)).toBe('')
    expect(h.count('CONT_013_ROW')).toBe(0)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 6. Pending `pendingReconcile` on `P` protects an unverified retired mixed child during `'auto'`
  // and `['spill']`-only scans until `P` completes Phase 3 stripping + drains cleanly.
  {
    const h = makeInteropHarness()
    const tag = 'pendreconc'
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('retry', null, 'PEND_REC_P')])[0]!
    const cT = packFiles([dlLine('spill', null, 'PEND_REC_P', `${pN}#0`), dlLine('spill', null, 'PEND_REC_C')], pN)[0]!
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: utf8Length(pT),
      sourceFnv1a: fnv1a(pT),
      waits: true,
      seq: 5,
      files: [],
      written: [],
      pendingReconcile: [{ name: cN, size: utf8Length(cT), fnv1a: fnv1a(cT) }],
    })
    h.files.set(
      `${PART_DIR}/outcome-done-legmix-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: utf8Length(cT),
          sourceFnv1a: fnv1a(cT),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    // `spill`-only `'auto'` scan must hold `cN` cleanly because `P` still holds `pendingReconcile: [cN]`.
    await h.newCurrent(`cur-${tag}-auto`).backfill(['spill'], 'auto')
    expect(h.files.get(`${PART_DIR}/${cN}`)).toBe(cT)
    expect(h.count('PEND_REC_C')).toBe(0)

    // Full `'force'` passes complete `P` Phase 3 strip and drain `PEND_REC_C` once without duplicating `PEND_REC_P`.
    await h.newCurrent(`cur-${tag}-force1`).backfill(['spill', 'retry', 'rejected'], 'force')
    await h.newCurrent(`cur-${tag}-force2`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('PEND_REC_P')).toBe(0)
    expect(h.count('PEND_REC_C')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 7. Multiple unverified records on `cN`:
  //   - `two-done-marks`: older 0.1.3 digest-less seq 1 + newer 0.1.4 legacyResumed seq 2
  //   - `v1-store-plus-legc`: surviving unretired 0.1.3 `store[v1]` checkpoint + newer legacyResumed done mark
  // Superseding the retired mark must NEVER unmask the sibling record and empty `cN` unsent.
  for (const subMode of ['two-done-marks', 'v1-store-plus-legc'] as const) {
    const h = makeInteropHarness()
    const tag = subMode === 'two-done-marks' ? 'multimark' : 'v1legc'
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('retry', null, 'MULTI_P')])[0]!
    const cGen1 = packFiles([dlLine('spill', null, 'MULTI_OLDXX')], pN)[0]!
    const cT = packFiles([dlLine('spill', null, 'MULTI_EXTRA')], pN)[0]!
    expect(utf8Length(cGen1)).toBe(utf8Length(cT))
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.store.set(`replayed:${TABLE}/${pN}`, { fates: 'L', reasons: [], refusals: [], size: utf8Length(pT), waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: utf8Length(pT),
      waits: true,
      seq: 5,
      files: [cN],
      written: [true],
      unverifiedAdopted: [cN],
      deliverableRefs: [
        {
          name: cN,
          size: utf8Length(cGen1),
          fnv1a: fnv1a(cGen1),
          replaces: cN,
          observedRetiredSeq: 2,
          observedRetiredAt: h.io.now(),
          observedRetiredFates: 'L',
          observedMarkBy: 'bleg',
        },
      ],
    })
    if (subMode === 'two-done-marks') {
      h.files.set(
        `${PART_DIR}/outcome-done-a013-${cN}`,
        sealFile(
          `${JSON.stringify({
            fates: 'L',
            reasons: [],
            refusals: [],
            size: utf8Length(cT),
            waits: false,
            seq: 1,
            files: [],
            written: [],
            retired: true,
            retiredAt: h.io.now(),
          })}\n`,
        ),
      )
    } else {
      h.store.set(`replayed:${TABLE}/${cN}`, {
        fates: 'L',
        reasons: [],
        refusals: [],
        size: utf8Length(cT),
        waits: false,
        seq: 1,
        files: [],
        written: [],
      })
    }
    h.files.set(
      `${PART_DIR}/outcome-done-bleg-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(cT),
          sourceFnv1a: fnv1a(cT),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    await h.newCurrent(`cur-${tag}-1`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('MULTI_P')).toBe(1)
    expect(h.count('MULTI_EXTRA')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 8. Unverified retired 0-overlap child with a live retired grandchild defers instead of
  // adopting `cN` and duplicating `gc1` on a subsequent `'auto'` pass.
  {
    const h = makeInteropHarness()
    const tag = 'livegc'
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const gcN = `spill-20200101T000000003Z-${tag}-gc1.jsonl`
    const pT = packFiles([dlLine('retry', null, 'GC_P_ROW')])[0]!
    const cT = packFiles([dlLine('spill', null, 'GC_CHILD_ROW')], pN)[0]!
    const gcT = packFiles([dlLine('spill', null, 'GC_GRANDCHILD_ROW')], cN)[0]!
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.files.set(`${PART_DIR}/${gcN}`, gcT)
    h.store.set(`replayed:${TABLE}/${pN}`, { fates: 'L', reasons: [], refusals: [], size: utf8Length(pT), waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pN}`, { fates: 'W', reasons: [], refusals: [], size: utf8Length(pT), waits: true, seq: 5, files: [cN], written: [true] })
    h.files.set(
      `${PART_DIR}/outcome-done-cgc-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'W',
          reasons: [],
          refusals: [],
          size: utf8Length(cT),
          sourceFnv1a: fnv1a(cT),
          legacyResumed: true,
          waits: true,
          seq: 2,
          files: [gcN],
          written: [true],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    // Pass 1 defers `P` (since `cN` has live grandchild `gcN`) and delivers `gcN` once.
    const r1 = await h.newCurrent(`cur-${tag}-1`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(r1.skippedFiles).toBe(1)
    expect(h.count('GC_GRANDCHILD_ROW')).toBe(1)
    expect(h.files.get(`${PART_DIR}/${gcN}`)).toBe('')

    // Once `gcN` drains cleanly, `P` retires and `cN` clears cleanly without duplicating `GC_GRANDCHILD_ROW`.
    await h.newCurrent(`cur-${tag}-2`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('GC_P_ROW')).toBe(1)
    expect(h.count('GC_CHILD_ROW')).toBe(1)
    expect(h.count('GC_GRANDCHILD_ROW')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 9. Transient `storeGet` outage during `readLiveJournal`'s digest contradiction check
  // beside a stale digest-less `0.1.3` done mark must fail closed (hold `pName`), never
  // truncate Gen 2 unsent.
  {
    const h = makeInteropHarness()
    const tag = 'rljoutage'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const pGen1 = packFiles([dlLine('spill', null, 'RLJ_OLD_GEN1')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'RLJ_NEW_GEN2')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    h.files.set(pPath, pGen2)
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: utf8Length(pGen2),
      sourceFnv1a: fnv1a(pGen2),
      waits: true,
      seq: 2,
      files: [cN],
      written: [false],
    })
    h.files.set(
      `${PART_DIR}/outcome-done-aold-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(pGen2),
          waits: false,
          seq: 5,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    h.setStoreGet(async k => {
      if (k === `replayed:v2:${TABLE}/${pN}` || k === `replayed:${TABLE}/${pN}`) {
        throw new Error('transient store outage in readLiveJournal')
      }
      return undefined
    })

    const r1 = await h.newCurrent(`cur-${tag}-outage`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(r1.skippedFiles).toBe(1)
    expect(h.files.get(pPath)).toBe(pGen2)
    expect(h.count('RLJ_NEW_GEN2')).toBe(0)

    h.setStoreGet(null)
    await h.newCurrent(`cur-${tag}-recover`).backfill(['spill', 'retry', 'rejected'], 'auto')
    await h.newCurrent(`cur-${tag}-recover2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count('RLJ_NEW_GEN2')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 10. Gen 2 `v1` store checkpoint with all-`true` `written: [true]` (`c2Gen2`) beside a
  // Gen 1 digest-less `0.1.3` done mark (`c1Gen1`), plus `strictFound === 'conflict'` when a
  // contradicting `liveDigest` record exists: `readLiveJournal` must NOT accept Gen 1's mark.
  for (const variant of ['v1-written-true', 'v1-written-true-spill-first', 'strict-conflict'] as const) {
    const h = makeInteropHarness()
    const tag =
      variant === 'v1-written-true'
        ? 'rljwrit'
        : variant === 'v1-written-true-spill-first'
          ? 'rljwspf'
          : 'rljconf'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const c1Gen1 = `retry-20200101T000000000Z-${tag}-g1.jsonl`
    const c2Gen2 = `retry-20200101T000000002Z-${tag}-g2.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_G1_WROW')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_G2_WROW')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const pSize = utf8Length(pGen2)
    const d2 = fnv1a(pGen2)
    h.files.set(pPath, pGen2)
    const c2Text = packFiles([dlLine('retry', null, 'NEW_G2_WROW')], pN)[0]!
    h.files.set(`${PART_DIR}/${c2Gen2}`, c2Text)
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: d2,
      waits: true,
      seq: 2,
      files: [c2Gen2],
      written: [true],
    })
    if (variant === 'strict-conflict') {
      h.store.set(`replayed:v2:${TABLE}/${pN}`, {
        fates: 'R',
        reasons: ['bad row'],
        refusals: ['bad row'],
        size: pSize,
        sourceFnv1a: d2,
        waits: true,
        seq: 3,
        files: [`rejected-20200101T000000003Z-${tag}-r.jsonl`],
        written: [false],
      })
    }
    h.files.set(
      `${PART_DIR}/outcome-done-old013-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'W',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: true,
          seq: 5,
          files: [c1Gen1],
          written: [true],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    const r1 = await h
      .newCurrent(`cur-${tag}-auto`)
      .backfill(variant === 'v1-written-true-spill-first' ? ['spill'] : ['spill', 'retry', 'rejected'], 'auto')
    if (variant === 'strict-conflict') {
      expect(r1.skippedFiles).toBe(2)
      expect(h.files.get(pPath)).toBe(pGen2)
      expect(h.files.get(`${PART_DIR}/${c2Gen2}`)).toBe(c2Text)
      expect(h.count('NEW_G2_WROW')).toBe(0)
    } else if (variant === 'v1-written-true-spill-first') {
      expect(h.files.get(pPath)).toBe('')
      const d2DoneMarks = [...h.files.entries()].filter(
        ([k, v]) => k.includes(`/outcome-done-`) && k.endsWith(`-${pN}`) && v.includes(`"sourceFnv1a":"${d2}"`),
      )
      expect(d2DoneMarks.length).toBe(1)
      expect(d2DoneMarks[0]![1]).toContain(c2Gen2)
      await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry', 'rejected'], 'auto')
      expect(h.count('NEW_G2_WROW')).toBe(1)
      expect(h.liveDataFiles()).toEqual([])
    } else {
      await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry', 'rejected'], 'auto')
      expect(h.count('NEW_G2_WROW')).toBe(1)
      expect(h.liveDataFiles()).toEqual([])
    }
  }

  // 11. `fallbackDoneAccounts` with `sourceFnv1a === undefined` (legacy `g`-marked stash backup
  // alongside unwritten leftover `cN`) must NOT accept a digest-less `0.1.3` done mark during outage.
  {
    const h = makeInteropHarness()
    const tag = 'fbguard'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const r0 = dlLine('spill', null, 'FB_LANDED_0')
    const r1 = dlLine('spill', null, 'FB_UNWRITTEN_1')
    const pT = packFiles([r0, r1])[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    h.files.set(pPath, pT)
    const stashName = `retry-20200101T000000000Z-v1skip-g-${tag}-s.jsonl`
    const stashText = packFiles([r0])[0]!
    h.files.set(`${PART_DIR}/${stashName}`, stashText)
    h.files.set(
      `${PART_DIR}/outcome-done-bkupg-${stashName}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(stashText),
          sending: true,
          by: 'bkupg',
          stagedFor: pN,
          stagedForSize: pSize,
          backup: true,
          v1SkippedBackup: true,
          backupForSize: pSize,
          backupForFnv1a: pDigest,
          backupFnv1a: fnv1a(stashText),
        })}\n`,
      ),
    )
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: true,
      seq: 2,
      files: [cN],
      written: [false],
    })
    let readParent = false
    let injectedFallback = false
    let outageHits = 0
    let seenSlotReads = 0
    h.setRead(async p => {
      if (p === pPath) readParent = true
      return undefined
    })
    h.setStoreGet(async k => {
      if (k === `replayed:${TABLE}/${pN}` || k === `replayed:v2:${TABLE}/${pN}`) {
        seenSlotReads += 1
        // After `readLiveJournal` passes and `resumeRewrite` (`lookupV1SkippedInfo`)
        // reads `pPath` + populates `initialEntries`, trigger outage on `writeOut`'s slot read.
        if (readParent && seenSlotReads >= 3) {
          if (!injectedFallback) {
            injectedFallback = true
            h.files.set(
              `${PART_DIR}/outcome-done-aold-${pN}`,
              sealFile(
                `${JSON.stringify({
                  fates: 'LW',
                  reasons: [],
                  refusals: [],
                  size: pSize,
                  waits: true,
                  seq: 3,
                  files: [cN],
                  written: [true],
                  retired: true,
                  retiredAt: h.io.now(),
                })}\n`,
              ),
            )
          }
          outageHits += 1
          throw new Error('writeOut slot outage during fallbackDoneAccounts')
        }
      }
      return undefined
    })

    const res1 = await h.newCurrent(`cur-${tag}-out`).backfill(['spill'], 'auto')
    expect(res1.error).toBeNull()
    expect(injectedFallback).toBe(true)
    expect(outageHits).toBeGreaterThan(0)
    expect(res1.held ?? '').toContain('writeOut slot outage during fallbackDoneAccounts')
    expect(h.files.get(pPath)).toBe(pT)
    expect(h.count('FB_UNWRITTEN_1')).toBe(0)

    h.setStoreGet(null)
    h.setRead(null)
    h.files.delete(`${PART_DIR}/outcome-done-aold-${pN}`)
    await h.newCurrent(`cur-${tag}-ok1`).backfill(['spill'], 'auto')
    await h.newCurrent(`cur-${tag}-ok2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count('FB_LANDED_0')).toBeLessThanOrEqual(1)
    expect(h.count('FB_UNWRITTEN_1')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 12. Mixed unverified retired child `cM` (`[P_ROW, C_EXTRA]`) survives Phase 3 replacement
  // write failure during 3-kind `force` (and delivers `C_EXTRA` once after recovery).
  {
    const h = makeInteropHarness()
    const tag = 'ph3failmix'
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('retry', null, 'PH3_MIX_P')])[0]!
    const cT = packFiles([dlLine('spill', null, 'PH3_MIX_P', `${pN}#0`), dlLine('spill', null, 'PH3_MIX_C')], pN)[0]!
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.store.set(`replayed:${TABLE}/${pN}`, { fates: 'L', reasons: [], refusals: [], size: utf8Length(pT), waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pN}`, { fates: 'W', reasons: [], refusals: [], size: utf8Length(pT), waits: true, seq: 5, files: [cN], written: [true] })
    h.files.set(
      `${PART_DIR}/outcome-done-legmix-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: utf8Length(cT),
          sourceFnv1a: fnv1a(cT),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    let failRepWrite = true
    h.setWrite(async (p, txt) => {
      if (failRepWrite && p.startsWith(`${PART_DIR}/spill-`) && p !== `${PART_DIR}/${cN}` && txt !== '') {
        throw new Error('ENOSPC creating Phase 3 replacement')
      }
      return undefined
    })

    await h.newCurrent(`cur-${tag}-fail`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.files.get(`${PART_DIR}/${cN}`)).toBe(cT)
    expect(h.count('PH3_MIX_P')).toBe(1)
    expect(h.count('PH3_MIX_C')).toBe(0)

    failRepWrite = false
    await h.newCurrent(`cur-${tag}-rec1`).backfill(['spill', 'retry', 'rejected'], 'force')
    await h.newCurrent(`cur-${tag}-rec2`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('PH3_MIX_P')).toBe(1)
    expect(h.count('PH3_MIX_C')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 13. Stale `pendingReconcile: [cN]` left in `store[v2]` after `P` already retired & emptied
  // (`!isSourceLive(P)`) must NOT livelock unverified child `cN` across `auto` or `force`.
  {
    const h = makeInteropHarness()
    const tag = 'stalepend'
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const cGen1 = packFiles([dlLine('spill', null, 'STALE_PEND_X')], pN)[0]!
    const cT = packFiles([dlLine('spill', null, 'STALE_PEND_C')], pN)[0]!
    expect(utf8Length(cGen1)).toBe(utf8Length(cT))
    h.files.set(`${PART_DIR}/${pN}`, '')
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: 64,
      waits: true,
      seq: 1,
      files: [],
      written: [],
      pendingReconcile: [{ name: cN, size: utf8Length(cT), fnv1a: fnv1a(cT) }],
    })
    h.files.set(
      `${PART_DIR}/outcome-done-p-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'W',
          reasons: [],
          refusals: [],
          size: 64,
          sourceFnv1a: '12345678',
          waits: true,
          seq: 3,
          files: [cN],
          written: [true],
          adopted: [cN],
          unverifiedAdopted: [cN],
          deliverableRefs: [
            {
              name: cN,
              size: utf8Length(cGen1),
              fnv1a: fnv1a(cGen1),
              replaces: cN,
              observedRetiredSeq: 2,
              observedRetiredAt: h.io.now(),
              observedRetiredFates: 'L',
              observedMarkBy: 'legc',
            },
          ],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-legc-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(cT),
          sourceFnv1a: fnv1a(cT),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count('STALE_PEND_C')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 14. Rolling upgrade corroboration: when `0.1.4` leaves an unretired pre-send `v2` checkpoint
  // matching live bytes while `0.1.3` finishes sending all rows (`LL`) and writes matching `v1` +
  // `outcome-done` before truncating, subsequent automatic scans must honor `0.1.3` (no duplicate).
  {
    const h = makeInteropHarness()
    const tag = 'corrob013'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const idOne = 'e'.repeat(32)
    const idTwo = 'f'.repeat(32)
    const pT = packFiles([dlLine('spill', idOne, 'CORROB_ONE'), dlLine('spill', idTwo, 'CORROB_TWO')])[0]!
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: utf8Length(pT),
      sourceFnv1a: fnv1a(pT),
      waits: true,
      seq: 1,
      files: [cN],
      written: [false],
    })
    // Simulate `0.1.3` (`DistWriter`) sending both rows and crashing before truncating `pN`.
    h.files.set(`${PART_DIR}/replayed-${pN}`, '')
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'LL',
      reasons: [],
      refusals: [],
      size: utf8Length(pT),
      waits: false,
      seq: 1,
      files: [],
      written: [],
    })
    h.files.set(
      `${PART_DIR}/outcome-done-dist013-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: utf8Length(pT),
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    const r1 = await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(r1.skippedFiles).toBe(1)
    expect(r1.held ?? '').toContain('conflicting replay records')
    expect(h.files.get(`${PART_DIR}/${pN}`)).toBe(pT)
    expect(h.count('CORROB_ONE')).toBe(0)
    expect(h.count('CORROB_TWO')).toBe(0)
    expect(h.liveDataFiles()).toEqual([`${PART_DIR}/${pN}`])
  }

  // 14a. Equal-size Gen 2 uncommitted `v1` row (`fates: 'WW'`, `written: [false]`, `seq: 1`)
  // beside stale Gen 1 digest-less `outcome-done` (`0.1.3` `LL`, `seq: 2`) must NOT be masked by
  // `corroboratesLegacyDone`; `auto` recovers `NEW_GEN2_ROW` & `NEW_GEN2_TWO` with 0 loss.
  {
    const h = makeInteropHarness()
    const tag = 'corrobA'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_GEN1_ROW'), dlLine('spill', null, 'OLD_GEN1_TWO')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_GEN2_ROW'), dlLine('spill', null, 'NEW_GEN2_TWO')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const pSize = utf8Length(pGen2)
    h.files.set(`${PART_DIR}/${pN}`, pGen2)
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'WW',
      reasons: ['503'],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pGen2),
      waits: true,
      seq: 2,
      files: [cN],
      written: [false],
    })
    h.files.set(
      `${PART_DIR}/outcome-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: false,
          seq: 1,
          files: [],
          written: [],
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-dist013-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: false,
          seq: 5,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count('NEW_GEN2_ROW')).toBe(1)
    expect(h.count('NEW_GEN2_TWO')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 14b. Equal-size Gen 2 uncommitted `v2` checkpoint (`written: [false]`) beside Gen 1 `0.1.3`
  // `(outcome-..., outcome-done)` fails closed on `'auto'` (`conflict`) and recovers on `'force'`.
  {
    const h = makeInteropHarness()
    const tag = 'corrobB'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_GEN1_ROW'), dlLine('spill', null, 'OLD_GEN1_TWO')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_GEN2_ROW'), dlLine('spill', null, 'NEW_GEN2_TWO')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const pSize = utf8Length(pGen2)
    h.files.set(`${PART_DIR}/${pN}`, pGen2)
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pGen2),
      waits: true,
      seq: 1,
      files: [cN],
      written: [false],
    })
    h.files.set(
      `${PART_DIR}/outcome-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: false,
          seq: 1,
          files: [],
          written: [],
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-dist013-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(rAuto.skippedFiles).toBe(1)
    expect(rAuto.held ?? '').toContain('conflicting replay records')
    expect(h.count('NEW_GEN2_ROW')).toBe(0)
    expect(h.files.get(`${PART_DIR}/${pN}`)).toBe(pGen2)

    await h.newCurrent(`cur-${tag}-force`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('NEW_GEN2_ROW')).toBe(1)
    expect(h.count('NEW_GEN2_TWO')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 14a2. Contradicting Gen 2 `v1` (`WW`, `seq: 3`) + older uncommitted Gen 2 `v2` (`WW`, `seq: 1`, `written: [false]`)
  // beside Gen 1 `0.1.3` `(outcome-, outcome-done seq: 5 LL)` must skip `corroboratesLegacyDone` via the `v1`
  // contradiction check and recover directly on `'auto'` (`skippedFiles === 0`, killing `M-R11-1`).
  {
    const h = makeInteropHarness()
    const tag = 'corrobA2'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_A2_ROW'), dlLine('spill', null, 'OLD_A2_TWO')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_A2_ROW'), dlLine('spill', null, 'NEW_A2_TWO')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const pSize = utf8Length(pGen2)
    h.files.set(`${PART_DIR}/${pN}`, pGen2)
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'WW',
      reasons: ['503'],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pGen2),
      waits: true,
      seq: 3,
      files: [cN],
      written: [false],
    })
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'WW',
      reasons: ['503'],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pGen2),
      waits: true,
      seq: 1,
      files: [cN],
      written: [false],
    })
    h.files.set(
      `${PART_DIR}/outcome-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: false,
          seq: 1,
          files: [],
          written: [],
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-dist013-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: false,
          seq: 5,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    const r1 = await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(r1.skippedFiles).toBe(0)
    await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count('NEW_A2_ROW')).toBe(1)
    expect(h.count('NEW_A2_TWO')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 14b1. Corroborated `0.1.3` (`WW` `[c1Gen1]`) vs uncommitted Gen 2 `v2` (`LW` `[cN]`):
  // `'auto'` fails closed on `'conflict'`, `'force'` delivering `'LL'` (`fates !== 'WW'`) still
  // writes `markDone`, empties `pN`, and never duplicates on subsequent `'force'`.
  {
    const h = makeInteropHarness()
    const tag = 'corrobB-ww'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const c1Gen1 = `retry-20200101T000000000Z-${tag}-g1.jsonl`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_BWW_1'), dlLine('spill', null, 'OLD_BWW_2')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_BWW_1'), dlLine('spill', null, 'NEW_BWW_2')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const pSize = utf8Length(pGen2)
    h.files.set(`${PART_DIR}/${pN}`, pGen2)
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pGen2),
      waits: true,
      seq: 1,
      files: [cN],
      written: [false],
    })
    h.files.set(
      `${PART_DIR}/outcome-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'WW',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: true,
          seq: 1,
          files: [c1Gen1],
          written: [true],
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-dist013-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'WW',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: true,
          seq: 2,
          files: [c1Gen1],
          written: [true],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(rAuto.skippedFiles).toBe(1)
    expect(h.count('NEW_BWW_1')).toBe(0)

    await h.newCurrent(`cur-${tag}-force1`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.files.get(`${PART_DIR}/${pN}`)).toBe('')
    expect(h.count('NEW_BWW_1')).toBe(1)
    expect(h.count('NEW_BWW_2')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])

    await h.newCurrent(`cur-${tag}-force2`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('NEW_BWW_1')).toBe(1)
    expect(h.count('NEW_BWW_2')).toBe(1)
  }

  // 14b2. Corroborated `0.1.3` (`LL`) vs uncommitted Gen 2 `v2` (`LW`) where `'force'` hits a transient
  // `503` (`LW` -> splits `cNew`): `writeOut` must persist `cNew` + `markDone` instead of failing `catchUp`,
  // allowing `'auto2'` to drain `cNew` with 0 duplication on subsequent `'force'`.
  {
    const h = makeInteropHarness()
    const tag = 'corrobB-503'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_B503_1'), dlLine('spill', null, 'OLD_B503_2')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_B503_1'), dlLine('spill', null, 'NEW_B503_2')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const pSize = utf8Length(pGen2)
    h.files.set(`${PART_DIR}/${pN}`, pGen2)
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pGen2),
      waits: true,
      seq: 1,
      files: [cN],
      written: [false],
    })
    h.files.set(
      `${PART_DIR}/outcome-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: false,
          seq: 1,
          files: [],
          written: [],
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-dist013-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    const rAuto1 = await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(rAuto1.skippedFiles).toBe(1)
    expect(h.count('NEW_B503_1')).toBe(0)

    h.setFetch(async tags => (tags.includes('NEW_B503_2') ? { status: 503, text: 'transient 503 on force' } : null))
    await h.newCurrent(`cur-${tag}-force1`).backfill(['spill', 'retry', 'rejected'], 'force')
    h.setFetch(null)
    expect(h.files.get(`${PART_DIR}/${pN}`)).toBe('')
    expect(h.count('NEW_B503_1')).toBe(1)
    expect(h.count('NEW_B503_2')).toBe(0)
    expect(h.liveDataFiles().length).toBe(1)

    await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count('NEW_B503_1')).toBe(1)
    expect(h.count('NEW_B503_2')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])

    await h.newCurrent(`cur-${tag}-force2`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('NEW_B503_1')).toBe(1)
    expect(h.count('NEW_B503_2')).toBe(1)
  }

  // 14c. Equal-size Gen 2 `v2` checkpoint with `supersedesV1` (`written: [false]`, `seq: 2 === 2`)
  // beside stale Gen 1 `store[v1]` + `outcome-done` recovers Gen 2 directly on `'auto'` (`0` data loss).
  {
    const h = makeInteropHarness()
    const tag = 'corrobC'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pGen1 = packFiles([dlLine('spill', null, 'OLD_C1_ROW'), dlLine('spill', null, 'OLD_C1_TWO')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'NEW_C2_ROW'), dlLine('spill', null, 'NEW_C2_TWO')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const pSize = utf8Length(pGen2)
    h.files.set(`${PART_DIR}/${pN}`, pGen2)
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'LL',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: false,
      seq: 1,
      files: [],
      written: [],
    })
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'WW',
      reasons: ['503'],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pGen2),
      waits: true,
      seq: 2,
      files: [cN],
      written: [false],
      supersedesV1: { size: pSize, seq: 1, fates: 'LL', files: [] },
    })
    h.files.set(
      `${PART_DIR}/outcome-done-dist013-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count('NEW_C2_ROW')).toBe(1)
    expect(h.count('NEW_C2_TWO')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 15. `0.1.3` (`DistWriter`) child `[first, retry]` sends `first`, gets 503 on `retry`, writes
  // real grandchild retry file `[retry]`, writes `LW` `[gcN]` done mark, and fails truncation:
  // draining `gcN` must NOT make `cN` eligible for unverified adoption & double delivery.
  for (const gcOrder of ['force-with-live-gc', 'already-drained-gc'] as const) {
    const h = makeInteropHarness()
    const tag = gcOrder === 'force-with-live-gc' ? 'gcretryf' : 'gcretryd'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('spill', null, 'GC_REAL_P')])[0]!
    const cT = packFiles([dlLine('spill', null, 'GC_REAL_FIRST'), dlLine('spill', null, 'GC_REAL_RETRY')], pN)[0]!
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.store.set(`replayed:${TABLE}/${pN}`, { fates: 'L', reasons: [], refusals: [], size: utf8Length(pT), waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pN}`, { fates: 'W', reasons: [], refusals: [], size: utf8Length(pT), waits: true, seq: 5, files: [cN], written: [true] })

    // Run real `0.1.3` (`DistWriter`) on `cN` only (`pN` held by foreign lease briefly) with `503` on
    // `GC_REAL_RETRY` and truncation failure on `cN` so `0.1.3` writes `[gcN]` + `outcome-done` cleanly.
    const pLeaseKey = `lease:${TABLE}/${pN}`
    h.store.set(pLeaseKey, { by: 'other', until: h.io.now() + 60_000 })
    h.setFetch(async tags => (tags.includes('GC_REAL_RETRY') ? { status: 503, text: 'transient retry fail' } : null))
    h.setWrite(async (p, txt) => {
      if (p === `${PART_DIR}/${cN}` && txt === '') throw new Error('EIO truncating 0.1.3 child after retirement')
      return undefined
    })
    await h.newDist(`dist-${tag}`).backfill(['spill', 'retry', 'rejected'], 'auto')
    h.store.delete(pLeaseKey)
    h.setFetch(null)
    h.setWrite(null)
    expect(h.count('GC_REAL_FIRST')).toBe(1)
    expect(h.count('GC_REAL_RETRY')).toBe(0)
    expect(h.files.get(`${PART_DIR}/${cN}`)).toBe(cT)

    if (gcOrder === 'already-drained-gc') {
      // Drain `gcN` before `P` runs `force` (holding `pN` under a lease during the `auto` scan).
      h.store.set(pLeaseKey, { by: 'other', until: h.io.now() + 60_000 })
      await h.newCurrent(`cur-${tag}-drain-gc`).backfill(['spill', 'retry', 'rejected'], 'auto')
      h.store.delete(pLeaseKey)
      expect(h.count('GC_REAL_RETRY')).toBe(1)
    }

    await h.newCurrent(`cur-${tag}-f1`).backfill(['spill', 'retry', 'rejected'], 'force')
    const rA2 = await h.newCurrent(`cur-${tag}-a2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    const rHold = gcOrder === 'force-with-live-gc'
      ? await h.newCurrent(`cur-${tag}-a3`).backfill(['spill', 'retry', 'rejected'], 'auto')
      : rA2
    expect(h.count('GC_REAL_P')).toBe(1)
    expect(h.count('GC_REAL_FIRST')).toBe(1)
    expect(h.count('GC_REAL_RETRY')).toBe(1)
    expect(h.files.get(`${PART_DIR}/${cN}`)).toBe('')
    // `cN` is replaced by a standalone file containing ONLY the unverified `'L'` row (`GC_REAL_FIRST`),
    // never duplicating `GC_REAL_RETRY`: held cleanly on `'auto'`, then drained on `'force'`.
    const leftLive = h.liveDataFiles()
    expect(leftLive.length).toBe(1)
    const repC = leftLive[0]!
    const repTxt = h.files.get(repC) ?? ''
    expect(repTxt).toContain('GC_REAL_FIRST')
    expect(repTxt).not.toContain('GC_REAL_RETRY')
    expect(rHold.skippedFiles).toBe(1)
    await h.newCurrent(`cur-${tag}-f2`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('GC_REAL_P')).toBe(1)
    expect(h.count('GC_REAL_FIRST')).toBe(2)
    expect(h.count('GC_REAL_RETRY')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 15a. Equal-size Gen 2 swap (`[NEW_ROW_ZERO, SHARED_ROW_1]`) beside `0.1.3` grandchild `[SHARED_ROW_1]`:
  // after `gcN` drains and `cN` reconciles, `NEW_ROW_ZERO` is preserved in `repC` (`0` data loss!) and
  // `'force'` delivers `NEW_ROW_ZERO` once without duplicating `SHARED_ROW_1`.
  {
    const h = makeInteropHarness()
    const tag = 'gcretry-swap'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('spill', null, 'SWAP_REAL_P')])[0]!
    const cGen1 = packFiles([dlLine('spill', null, 'OLD_ROW_ZERO'), dlLine('spill', null, 'SHARED_ROW_1')], pN)[0]!
    const cGen2 = packFiles([dlLine('spill', null, 'NEW_ROW_ZERO'), dlLine('spill', null, 'SHARED_ROW_1')], pN)[0]!
    expect(utf8Length(cGen1)).toBe(utf8Length(cGen2))
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cGen1)
    h.store.set(`replayed:${TABLE}/${pN}`, { fates: 'L', reasons: [], refusals: [], size: utf8Length(pT), waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pN}`, { fates: 'W', reasons: [], refusals: [], size: utf8Length(pT), waits: true, seq: 5, files: [cN], written: [true] })

    // Run real `0.1.3` (`DistWriter`) on `cGen1` with 503 on `SHARED_ROW_1` and EIO truncating `cN`, then
    // overwrite `cN` with equal-size Gen 2 `cGen2` (`[NEW_ROW_ZERO, SHARED_ROW_1]`).
    const pLeaseKey = `lease:${TABLE}/${pN}`
    h.store.set(pLeaseKey, { by: 'other', until: h.io.now() + 60_000 })
    h.setFetch(async tags => (tags.includes('SHARED_ROW_1') ? { status: 503, text: 'transient retry fail' } : null))
    h.setWrite(async (p, txt) => {
      if (p === `${PART_DIR}/${cN}` && txt === '') throw new Error('EIO truncating 0.1.3 child after retirement')
      return undefined
    })
    await h.newDist(`dist-${tag}`).backfill(['spill', 'retry', 'rejected'], 'auto')
    h.store.delete(pLeaseKey)
    h.setFetch(null)
    h.setWrite(null)
    expect(h.count('OLD_ROW_ZERO')).toBe(1)
    expect(h.count('SHARED_ROW_1')).toBe(0)
    h.files.set(`${PART_DIR}/${cN}`, cGen2)

    // Drain `gcN` first (`SHARED_ROW_1` delivered once) while `pN` is under another writer's lease.
    h.store.set(pLeaseKey, { by: 'other', until: h.io.now() + 60_000 })
    await h.newCurrent(`cur-${tag}-drain-gc`).backfill(['spill', 'retry', 'rejected'], 'auto')
    h.store.delete(pLeaseKey)
    expect(h.count('SHARED_ROW_1')).toBe(1)

    // Reconcile `P` cleanly: `SHARED_ROW_1` (`'W'`) is skipped, while `NEW_ROW_ZERO` (`'L'`) is preserved (`repC` -> `'force'`).
    await h.newCurrent(`cur-${tag}-f1`).backfill(['spill', 'retry', 'rejected'], 'force')
    const rHold = await h.newCurrent(`cur-${tag}-a2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    const leftSwap = h.liveDataFiles()
    expect(leftSwap.length).toBe(1)
    const swapTxt = h.files.get(leftSwap[0]!) ?? ''
    expect(swapTxt).toContain('NEW_ROW_ZERO')
    expect(swapTxt).not.toContain('SHARED_ROW_1')
    expect(rHold.skippedFiles).toBe(1)
    await h.newCurrent(`cur-${tag}-f2`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('SWAP_REAL_P')).toBe(1)
    expect(h.count('OLD_ROW_ZERO')).toBe(1)
    expect(h.count('NEW_ROW_ZERO')).toBe(1)
    expect(h.count('SHARED_ROW_1')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 15b. Real `0.1.3` child `[GC_MIX_FIRST, GC_MIX_REF, GC_MIX_RETRY]` (`fates: 'LRW'`, two drained
  // grandchild parts: `rejected` + `retry`): skips both `'R'` and `'W'` without duplicating `GC_MIX_RETRY` or `GC_MIX_REF`.
  {
    const h = makeInteropHarness()
    const tag = 'gcretry-mix'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('spill', null, 'GC_MIX_P')])[0]!
    const cT = packFiles([dlLine('spill', null, 'GC_MIX_FIRST'), dlLine('spill', null, 'GC_MIX_REF'), dlLine('spill', null, 'GC_MIX_RETRY')], pN)[0]!
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.store.set(`replayed:${TABLE}/${pN}`, { fates: 'L', reasons: [], refusals: [], size: utf8Length(pT), waits: false, seq: 2, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${pN}`, { fates: 'W', reasons: [], refusals: [], size: utf8Length(pT), waits: true, seq: 5, files: [cN], written: [true] })

    const pLeaseKey = `lease:${TABLE}/${pN}`
    h.store.set(pLeaseKey, { by: 'other', until: h.io.now() + 60_000 })
    h.setFetch(async tags => {
      if (tags.includes('GC_MIX_REF')) return { status: 200, text: JSON.stringify({ insertErrors: [{ index: 0, errors: [{ reason: 'invalid', message: 'bad row' }] }] }) }
      if (tags.includes('GC_MIX_RETRY')) return { status: 503, text: 'transient retry fail' }
      return null
    })
    h.setWrite(async (p, txt) => {
      if (p === `${PART_DIR}/${cN}` && txt === '') throw new Error('EIO truncating 0.1.3 mixed child')
      return undefined
    })
    await h.newDist(`dist-${tag}`).backfill(['spill', 'retry', 'rejected'], 'auto')
    h.store.delete(pLeaseKey)
    h.setFetch(null)
    h.setWrite(null)
    const distMixDone = [...h.files.entries()].find(([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${cN}`) && v.includes('"retired":true'))
    expect(distMixDone).toBeTruthy()
    expect((JSON.parse(distMixDone![1].split('\n')[0]!) as { fates?: string }).fates).toBe('LRW')
    expect(h.count('GC_MIX_FIRST')).toBe(1)
    expect(h.count('GC_MIX_RETRY')).toBe(0)
    expect(h.count('GC_MIX_REF')).toBe(0)

    await h.newCurrent(`cur-${tag}-f1`).backfill(['spill', 'retry', 'rejected'], 'force')
    await h.newCurrent(`cur-${tag}-a2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    const rHold = await h.newCurrent(`cur-${tag}-a3`).backfill(['spill', 'retry', 'rejected'], 'auto')
    const leftMix = h.liveDataFiles()
    expect(leftMix.length).toBe(1)
    const mixTxt = h.files.get(leftMix[0]!) ?? ''
    expect(mixTxt).toContain('GC_MIX_FIRST')
    expect(mixTxt).not.toContain('GC_MIX_RETRY')
    expect(mixTxt).not.toContain('GC_MIX_REF')
    expect(rHold.skippedFiles).toBe(1)
    await h.newCurrent(`cur-${tag}-f2`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.count('GC_MIX_P')).toBe(1)
    expect(h.count('GC_MIX_FIRST')).toBe(2)
    expect(h.count('GC_MIX_RETRY')).toBe(1)
    expect(h.count('GC_MIX_REF')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 16. Conflicting `sub.v1Filed` companion files (`outcome-a-` + `outcome-b-`) beside a Gen 1
  // digest-less `done` mark (`c1Gen1`) must still inspect all `sub.v1Filed` entries (`...sub.v1Filed`)
  // so `c2Gen2` is delivered rather than dropped by `parentFate`.
  {
    const h = makeInteropHarness()
    const tag = 'multiv1f'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const c1Gen1 = `retry-20200101T000000000Z-${tag}-g1.jsonl`
    const c2Gen2 = `retry-20200101T000000002Z-${tag}-g2.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const pGen1 = packFiles([dlLine('spill', null, 'MV1F_OLD_G1')])[0]!
    const pGen2 = packFiles([dlLine('spill', null, 'MV1F_NEW_G2')])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const pSize = utf8Length(pGen2)
    h.files.set(pPath, '')
    h.files.set(`${PART_DIR}/${c2Gen2}`, packFiles([dlLine('retry', null, 'MV1F_NEW_G2')], pN)[0]!)
    h.files.set(
      `${PART_DIR}/outcome-done-old013-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'W',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: true,
          seq: 5,
          files: [c1Gen1],
          written: [true],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'W',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: true,
          seq: 1,
          files: [c1Gen1],
          written: [true],
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-b-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'W',
          reasons: [],
          refusals: [],
          size: pSize,
          sourceFnv1a: fnv1a(pGen2),
          waits: true,
          seq: 2,
          files: [c2Gen2],
          written: [true],
        })}\n`,
      ),
    )

    await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count('MV1F_NEW_G2')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: R13 hardening (M_leg vs J_v2, empty-v1 conflict, matchesSupersededRecord, legacyResumed 0.1.3 continuation, legacyPartsVerified preservation, torn parent done fail-closed, conflict v2 guard, markSending conflict)', async () => {
  // 1a. Unverified `M_leg` `.done` mark never masks an uncommitted certified `v2` checkpoint `J_v2`.
  {
    const h = makeInteropHarness()
    const tag = 'r13-mleg-done'
    const cN = `spill-20200101T000000001Z-${tag}-c.jsonl`
    const partN = `retry-20200101T000000002Z-${tag}-part.jsonl`
    const cT = packFiles([dlLine('spill', null, 'R13_R2_ROW1')])[0]!
    const d = fnv1a(cT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.files.set(
      `${PART_DIR}/outcome-done-mleg-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'W',
          reasons: [],
          refusals: [],
          size: utf8Length(cT),
          sourceFnv1a: d,
          legacyResumed: true,
          waits: true,
          seq: 2,
          files: [partN],
          written: [true],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    h.store.set(`replayed:v2:${TABLE}/${cN}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: utf8Length(cT),
      sourceFnv1a: d,
      waits: true,
      seq: 3,
      files: [partN],
      written: [false],
      retired: false,
    })
    await h.newCurrent(`cur-${tag}-1`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-${tag}-2`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('R13_R2_ROW1')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 1b. `pickJournalSlots` fails closed as `'conflict'` for slot `M_leg` vs `J_v2`, empty `v1` vs `J_v2`,
  // and `v1` retired shadow vs empty-`files` uncommitted `v2`.
  for (const mode of ['slot-mleg', 'empty-v1', 'empty-v2-files'] as const) {
    const h = makeInteropHarness()
    const tag = `r13-slot-${mode}`
    const cN = `spill-20200101T000000001Z-${tag}-c.jsonl`
    const partN = `retry-20200101T000000002Z-${tag}-part.jsonl`
    const cT = packFiles([dlLine('spill', null, `R13_SLOT_ROW_${mode}`)])[0]!
    const d = fnv1a(cT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    if (mode === 'slot-mleg') {
      h.store.set(`replayed:${TABLE}/${cN}`, {
        fates: 'W',
        reasons: [],
        refusals: [],
        size: utf8Length(cT),
        sourceFnv1a: d,
        legacyResumed: true,
        waits: true,
        seq: 5,
        files: [partN],
        written: [true],
        retired: true,
      })
      h.store.set(`replayed:v2:${TABLE}/${cN}`, {
        fates: 'W',
        reasons: [],
        refusals: [],
        size: utf8Length(cT),
        sourceFnv1a: d,
        waits: true,
        seq: 3,
        files: [partN],
        written: [false],
        retired: false,
      })
    } else if (mode === 'empty-v1') {
      h.store.set(`replayed:${TABLE}/${cN}`, {
        fates: 'W',
        reasons: [],
        refusals: [],
        size: utf8Length(cT),
        waits: true,
        seq: 6,
        files: [],
        written: [],
        retired: true,
      })
      h.store.set(`replayed:v2:${TABLE}/${cN}`, {
        fates: 'W',
        reasons: [],
        refusals: [],
        size: utf8Length(cT),
        sourceFnv1a: d,
        waits: true,
        seq: 2,
        files: [],
        written: [],
        stagedFiles: [{ name: partN, size: utf8Length(cT), fnv1a: d }],
        retired: false,
      })
    } else {
      h.files.set(
        `${PART_DIR}/outcome-${cN}`,
        sealFile(
          `${JSON.stringify({
            fates: 'W',
            reasons: [],
            refusals: [],
            size: utf8Length(cT),
            waits: true,
            seq: 6,
            files: [partN],
            written: [true],
            retired: true,
          })}\n`,
        ),
      )
      h.store.set(`replayed:v2:${TABLE}/${cN}`, {
        fates: 'W',
        reasons: [],
        refusals: [],
        size: utf8Length(cT),
        sourceFnv1a: d,
        waits: true,
        seq: 2,
        files: [],
        written: [],
        stagedFiles: [{ name: partN, size: utf8Length(cT), fnv1a: d }],
        retired: false,
      })
    }
    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry'], 'auto')
    expect(rAuto.skippedFiles).toBe(1)
    expect(rAuto.held ?? '').toMatch(/conflicting replay records/i)
    expect(h.files.get(`${PART_DIR}/${cN}`)).toBe(cT)
    expect(h.count(`R13_SLOT_ROW_${mode}`)).toBe(0)
  }

  // 2. `matchesSupersededRecord` never suppresses newer written `store[v1]` under older `M_leg` `.done`.
  {
    const h = makeInteropHarness()
    const tag = 'r13-sup-store'
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const gcN = `retry-20200101T000000003Z-${tag}-gc.jsonl`
    const pT = packFiles([dlLine('retry', null, 'R13_SUP_P')])[0]!
    const cT = packFiles([dlLine('spill', null, 'R13_SUP_LANDED1'), dlLine('retry', null, 'R13_SUP_GC2')], pN)[0]!
    const gcT = packFiles([dlLine('retry', null, 'R13_SUP_GC2')], cN)[0]!
    h.files.set(`${PART_DIR}/${pN}`, '')
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.files.set(`${PART_DIR}/${gcN}`, gcT)
    h.files.set(
      `${PART_DIR}/outcome-done-p-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'W',
          reasons: [],
          refusals: [],
          size: utf8Length(pT),
          sourceFnv1a: fnv1a(pT),
          waits: true,
          seq: 3,
          files: [cN],
          written: [true],
          unverifiedAdopted: [cN],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-mleg-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'LL',
          reasons: [],
          refusals: [],
          size: utf8Length(cT),
          sourceFnv1a: fnv1a(cT),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    h.store.set(`replayed:${TABLE}/${cN}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: utf8Length(cT),
      waits: true,
      seq: 5,
      files: [gcN],
      written: [true],
    })
    await h.newCurrent(`cur-${tag}-1`).backfill(['spill', 'retry'], 'auto')
    await h.newCurrent(`cur-${tag}-2`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('R13_SUP_LANDED1')).toBe(0)
    expect(h.count('R13_SUP_GC2')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 3. `readLiveJournal` & `parentFate`: `legacyResumed === true` still enforces `isLegit013Continuation`
  // against stale equal-size Gen 1 `0.1.3` `.done` marks.
  for (const mode of ['readLiveJournal', 'parentFate'] as const) {
    const h = makeInteropHarness()
    const tag = `r13-leg013-${mode}`
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const c1N = `retry-20200101T000000000Z-${tag}-c1.jsonl`
    const c2N = `retry-20200101T000000002Z-${tag}-c2.jsonl`
    const pGen1 = packFiles([dlLine('spill', null, `GEN1_OLD_${mode}`)])[0]!
    const pGen2 = packFiles([dlLine('spill', null, `GEN2_NEW_${mode}`)])[0]!
    expect(utf8Length(pGen1)).toBe(utf8Length(pGen2))
    const pSize = utf8Length(pGen2)
    h.files.set(`${PART_DIR}/${pN}`, mode === 'readLiveJournal' ? pGen2 : '')
    h.files.set(`${PART_DIR}/${c2N}`, packFiles([dlLine('retry', null, `GEN2_ROW_${mode}`)], pN)[0]!)
    h.files.set(
      `${PART_DIR}/outcome-done-013-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'W',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: true,
          seq: 5,
          files: [c1N],
          written: [true],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: fnv1a(pGen2),
      legacyResumed: true,
      waits: true,
      seq: 2,
      files: [c2N],
      written: [true],
    })
    await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry'], 'auto')
    expect(h.count(`GEN2_ROW_${mode}`)).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 5. `readJournalSlot` & `pickJournalSlots` never strip `legacyPartsVerified` or taint certified slots
  // when an unverified companion contributes zero new `written`/`retired` bits.
  for (const mode of ['readJournalSlot-verified', 'pickJournalSlots-certified'] as const) {
    const h = makeInteropHarness()
    const tag = `r13-trust-${mode}`
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('spill', null, `ROW_${mode}`)])[0]!
    const cT = packFiles([dlLine('retry', null, `ROW_${mode}`)], pN)[0]!
    const d = fnv1a(pT)
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    if (mode === 'readJournalSlot-verified') {
      h.store.set(`replayed:v2:${TABLE}/${pN}`, {
        fates: 'W',
        reasons: [],
        refusals: [],
        size: utf8Length(pT),
        sourceFnv1a: d,
        legacyResumed: true,
        legacyPartsVerified: true,
        waits: true,
        seq: 3,
        files: [cN],
        written: [true],
      })
      h.files.set(
        `${PART_DIR}/outcome2-${pN}`,
        sealFile(
          `${JSON.stringify({
            fates: 'W',
            reasons: [],
            refusals: [],
            size: utf8Length(pT),
            sourceFnv1a: d,
            legacyResumed: true,
            waits: true,
            seq: 2,
            files: [cN],
            written: [false],
          })}\n`,
        ),
      )
    } else {
      h.store.set(`replayed:v2:${TABLE}/${pN}`, {
        fates: 'W',
        reasons: [],
        refusals: [],
        size: utf8Length(pT),
        sourceFnv1a: d,
        waits: true,
        seq: 3,
        files: [cN],
        written: [true],
      })
      h.files.set(
        `${PART_DIR}/outcome-${pN}`,
        sealFile(
          `${JSON.stringify({
            fates: 'W',
            reasons: [],
            refusals: [],
            size: utf8Length(pT),
            sourceFnv1a: d,
            legacyResumed: true,
            waits: true,
            seq: 2,
            files: [cN],
            written: [false],
          })}\n`,
        ),
      )
    }
    await h.newCurrent(`cur-${tag}-1`).backfill(['spill'], 'auto')
    const mark = [...h.files.entries()].find(([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pN}`) && v.includes('"retired":true'))
    expect(mark).toBeTruthy()
    const parsed = JSON.parse(mark![1].split('\n')[0]!) as { legacyResumed?: boolean; legacyPartsVerified?: boolean }
    if (mode === 'readJournalSlot-verified') {
      expect(parsed.legacyResumed).toBe(true)
      expect(parsed.legacyPartsVerified).toBe(true)
    } else {
      expect(parsed.legacyResumed).not.toBe(true)
    }
    await h.newCurrent(`cur-${tag}-2`).backfill(['spill', 'retry'], 'auto')
    expect(h.count(`ROW_${mode}`)).toBe(1)
  }

  // 6. `backfillRun`: torn parent `.done` mark fails closed (`holdParentLookupError`) on unverified retired child lookup.
  {
    const h = makeInteropHarness()
    const tag = 'r13-ptorn'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const cT = packFiles([dlLine('retry', null, 'R13_TORN_P_ROW')], pN)[0]!
    h.files.set(`${PART_DIR}/${pN}`, '')
    h.mtimes.set(`${PART_DIR}/${pN}`, h.io.now() - 20 * 60_000)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.files.set(`${PART_DIR}/outcome-done-torn-${pN}`, '{"fates":"W","unverifiedAdopted":[')
    h.files.set(
      `${PART_DIR}/outcome-done-mleg-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(cT),
          sourceFnv1a: fnv1a(cT),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    const r = await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry'], 'auto')
    expect(r.skippedFiles).toBe(1)
    expect(r.held ?? '').toContain(`torn completion mark for ${pN}`)
    expect(h.files.get(`${PART_DIR}/${cN}`)).toBe(cT)
    expect(h.count('R13_TORN_P_ROW')).toBe(0)
  }

  // 7. `matchesConflictV2Snapshot` requires active-state parity (`stagedFiles` and `uncertainLines`) on the concurrent `v2` snapshot.
  for (const mutField of ['stagedFiles', 'uncertainLines'] as const) {
    const h = makeInteropHarness()
    const tag = `r13-conv2-${mutField}`
    const cN = `spill-20200101T000000001Z-${tag}-c.jsonl`
    const gcN = `retry-20200101T000000002Z-${tag}-gc.jsonl`
    const cT = packFiles([dlLine('spill', null, `R13_CONV2_ROW_${mutField}`)])[0]!
    const gcT = packFiles([dlLine('retry', null, `R13_CONV2_STAGED_${mutField}`)])[0]!
    const d = fnv1a(cT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.files.set(
      `${PART_DIR}/outcome-done-013-${cN}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: utf8Length(cT), waits: false, seq: 2, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${cN}`, { fates: 'L', reasons: [], refusals: [], size: utf8Length(cT), waits: false, seq: 1, files: [], written: [] })
    h.store.set(`replayed:v2:${TABLE}/${cN}`, { fates: 'W', reasons: [], refusals: [], size: utf8Length(cT), sourceFnv1a: d, waits: true, seq: 1, files: [gcN], written: [false] })

    let upgradedV2 = false
    let markSendingRead = false
    h.setWrite(async p => {
      if (p.includes('/outcome-done-') && p.endsWith(`-${cN}`)) markSendingRead = true
      return undefined
    })
    h.setStoreGet(async key => {
      if (markSendingRead && !upgradedV2 && key === `replayed:v2:${TABLE}/${cN}`) {
        // Inside markSending (after backfillRun captured empty supersededConflictV2),
        // another writer mutates `stagedFiles` or `uncertainLines` on `replayed:v2` at the exact same `(size, seq, fates, files)`.
        upgradedV2 = true
        h.store.set(`replayed:v2:${TABLE}/${cN}`, {
          fates: 'W',
          reasons: [],
          refusals: [],
          size: utf8Length(cT),
          sourceFnv1a: d,
          waits: true,
          seq: 1,
          files: [gcN],
          written: [false],
          ...(mutField === 'stagedFiles'
            ? { stagedFiles: [{ name: gcN, size: utf8Length(gcT), fnv1a: fnv1a(gcT) }] }
            : { uncertainLines: [0] }),
        })
      }
      return undefined
    })
    const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['spill', 'retry'], 'force')
    expect(upgradedV2).toBe(true)
    expect(rForce.rowsSent).toBe(0)
    expect(h.files.get(`${PART_DIR}/${cN}`)).toBe(cT)
    expect(h.count(`R13_CONV2_ROW_${mutField}`)).toBe(0)
    const curV2 = h.store.get(`replayed:v2:${TABLE}/${cN}`) as { stagedFiles?: unknown[]; uncertainLines?: number[] } | undefined
    if (mutField === 'stagedFiles') expect((curV2?.stagedFiles ?? []).length).toBe(1)
    else expect(curV2?.uncertainLines).toEqual([0])
  }

  // 8. `markSending` invokes `readLiveJournal` on `'conflict'` even when `ignoreSupersededDone` is set.
  {
    const h = makeInteropHarness()
    const tag = 'r13-msend-con'
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const gcN = `retry-20200101T000000003Z-${tag}-gc.jsonl`
    const pT = packFiles([dlLine('retry', null, 'R13_MS_P')])[0]!
    const cGen1 = packFiles([dlLine('spill', null, 'R13_MS_G1')], pN)[0]!
    const cGen2 = packFiles([dlLine('spill', null, 'R13_MS_G2')], pN)[0]!
    expect(utf8Length(cGen1)).toBe(utf8Length(cGen2))
    const cSize = utf8Length(cGen2)
    h.files.set(`${PART_DIR}/${pN}`, '')
    h.mtimes.set(`${PART_DIR}/${pN}`, h.io.now() - 20 * 60_000)
    h.files.set(`${PART_DIR}/${cN}`, cGen2)
    h.files.set(
      `${PART_DIR}/outcome-done-p-${pN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'W',
          reasons: [],
          refusals: [],
          size: utf8Length(pT),
          sourceFnv1a: fnv1a(pT),
          waits: true,
          seq: 5,
          files: [cN],
          written: [true],
          adopted: [cN],
          unverifiedAdopted: [cN],
          deliverableRefs: [
            {
              name: cN,
              size: cSize,
              fnv1a: fnv1a(cGen1),
              replaces: cN,
              observedRetiredSeq: 2,
              observedRetiredAt: h.io.now(),
              observedRetiredFates: 'L',
              observedMarkBy: 'mleg',
            },
          ],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    // Unverified `.done` mark gives cN `supersededUnaccounted = M_leg` (`ignoreSupersededDone !== undefined`);
    // inject stale `v1` vs `v2` (`fnv1a(cGen1) !== fnv1a(cGen2)`) when `markSending` writes its sending mark
    // so `markSending`'s own `rawRead === 'conflict'` path must invoke `readLiveJournal`.
    h.files.set(
      `${PART_DIR}/outcome-done-mleg-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: cSize,
          sourceFnv1a: fnv1a(cGen2),
          legacyResumed: true,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    let injectedStaleConflict = false
    h.setWrite(async p => {
      if (!injectedStaleConflict && p.includes('/outcome-done-') && p.endsWith(`-${cN}`) && !p.includes('-mleg-')) {
        injectedStaleConflict = true
        h.store.set(`replayed:${TABLE}/${cN}`, {
          fates: 'W',
          reasons: [],
          refusals: [],
          size: cSize,
          sourceFnv1a: fnv1a(cGen1),
          waits: true,
          seq: 3,
          files: [gcN],
          written: [false],
        })
        h.store.set(`replayed:v2:${TABLE}/${cN}`, {
          fates: 'L',
          reasons: [],
          refusals: [],
          size: cSize,
          sourceFnv1a: fnv1a(cGen1),
          waits: false,
          seq: 3,
          files: [],
          written: [],
        })
      }
      return undefined
    })
    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry'], 'auto')
    expect(injectedStaleConflict).toBe(true)
    expect(rAuto.skippedFiles).toBe(0)
    expect(h.count('R13_MS_G2')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: disjoint retired 0.1.3 child uncertain-replay guard vs generation mismatch, interrupted v2 uncertainLines vs corroborated 0.1.3 LLL, and non-string sourceFnv1a outage rejection', async () => {
  // 1a. Already-delivered disjoint retired 0.1.3 child (`DistWriter` insert with `""` insertId +
  // retirement mark before truncation) is NEVER resent on `auto` after either saved parent
  // reconciliation (`pendingReconcile` / `unverifiedAdopted`) OR forced parent recovery (`1`-kind or `3`-kind).
  for (const parentMode of ['saved-pending-reconcile', 'saved-unverified-adopted', 'forced-parent-1kind', 'forced-parent-3kind'] as const) {
    const h = makeInteropHarness()
    const tag = `b1-${parentMode}`
    const pN = `retry-20200101T000000001Z-${tag}-parent.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-child.jsonl`
    const pT = packFiles([dlLine('retry', null, `B1_P_${parentMode}`)])[0]!
    // Child carries `key: "${pN}#1"` and `eventId: null` so `DistWriter` (0.1.3) sends `insertId: ""`
    // while `CurrentWriter` would stamp `dl:${pN}#1` (no downstream dedup if resent).
    const cT = packFiles([dlLine('spill', null, `B1_C_${parentMode}`, `${pN}#1`)], pN)[0]!
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cT)

    // Hold `pN` under a foreign lease while `DistWriter` (0.1.3) delivers `cN`, writes its
    // retirement mark, and stops before truncating `cN`.
    const pLeaseKey = `lease:${TABLE}/${pN}`
    h.store.set(pLeaseKey, { by: 'other', until: h.io.now() + 60_000 })
    h.setWrite(async (p, txt) => {
      if (p === `${PART_DIR}/${cN}` && txt === '') throw new Error('EIO before 0.1.3 child truncation')
      return undefined
    })
    await h.newDist(`dist-${tag}`).backfill(['spill', 'retry', 'rejected'], 'auto')
    h.store.delete(pLeaseKey)
    h.setWrite(null)
    expect(h.count(`B1_C_${parentMode}`)).toBe(1)
    expect(h.sentInsertIds).toEqual([''])
    expect(h.files.get(`${PART_DIR}/${cN}`)).toBe(cT)

    if (parentMode === 'saved-pending-reconcile') {
      h.store.set(`replayed:v2:${TABLE}/${pN}`, {
        fates: 'L',
        reasons: [],
        refusals: [],
        size: utf8Length(pT),
        sourceFnv1a: fnv1a(pT),
        waits: true,
        seq: 3,
        files: [],
        written: [],
        pendingReconcile: [{ name: cN, size: utf8Length(cT), fnv1a: fnv1a(cT) }],
      })
    } else if (parentMode === 'saved-unverified-adopted') {
      h.store.set(`replayed:v2:${TABLE}/${pN}`, {
        fates: 'W',
        reasons: [],
        refusals: [],
        size: utf8Length(pT),
        sourceFnv1a: fnv1a(pT),
        waits: true,
        seq: 3,
        files: [cN],
        written: [true],
        adopted: [cN],
        unverifiedAdopted: [cN],
        deliverableRefs: [{ name: cN, size: utf8Length(cT), fnv1a: fnv1a(cT), replaces: cN }],
      })
    } else {
      h.store.set(`replayed:${TABLE}/${pN}`, {
        fates: 'L',
        reasons: [],
        refusals: [],
        size: utf8Length(pT),
        waits: false,
        seq: 2,
        files: [],
        written: [],
      })
      h.store.set(`replayed:v2:${TABLE}/${pN}`, {
        fates: 'W',
        reasons: [],
        refusals: [],
        size: utf8Length(pT),
        waits: true,
        seq: 5,
        files: [cN],
        written: [true],
      })
      await h
        .newCurrent(`cur-${tag}-force-p`)
        .backfill(parentMode === 'forced-parent-1kind' ? ['retry'] : ['spill', 'retry', 'rejected'], 'force')
      expect(h.count(`B1_P_${parentMode}`)).toBe(1)
      expect(h.count(`B1_C_${parentMode}`)).toBe(1)
    }

    // Automatic scans must hold `cN` behind the uncertain-replay guard (`1` send, never `2`; `dl:${pN}#1` never sent).
    const rAuto1 = await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    const rAuto2 = await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.files.get(`${PART_DIR}/${pN}`)).toBe('')
    expect(h.count(`B1_C_${parentMode}`)).toBe(1)
    expect(h.sentInsertIds.includes(`dl:${pN}#1`)).toBe(false)
    expect(rAuto2.skippedFiles).toBe(1)
    expect(rAuto1.held ?? rAuto2.held ?? '').toMatch(/sent rows and has recorded no outcome/i)
  }

  // 1b. With positive evidence of a different child generation (parent digest mismatch, structural
  // `LL` vs 1-line mismatch, or unretired child `v2` checkpoint), `auto` replays the new child automatically.
  for (const genEvidence of ['parent-digest-mismatch', 'fates-line-count-mismatch', 'child-unretired-v2'] as const) {
    const h = makeInteropHarness()
    const tag = `b1gen-${genEvidence}`
    const pN = `retry-20200101T000000001Z-${tag}-parent.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-child.jsonl`
    const pT = packFiles([dlLine('retry', null, `B1G_P_${genEvidence}`)])[0]!
    const cGen1Two = packFiles([dlLine('spill', null, 'G1_A'), dlLine('spill', null, 'G1_B')], pN)[0]!
    const cGen1One = packFiles([dlLine('spill', null, `G1_OLD_${genEvidence}`)], pN)[0]!
    const cGen2 =
      genEvidence === 'fates-line-count-mismatch'
        ? packFiles(
            [dlLine('spill', null, `G2_${'X'.repeat(Math.max(0, utf8Length(cGen1Two) - utf8Length(packFiles([dlLine('spill', null, 'G2_')], pN)[0]!)))}`)],
            pN,
          )[0]!
        : packFiles([dlLine('spill', null, `G2_NEW_${genEvidence}`)], pN)[0]!
    if (genEvidence === 'fates-line-count-mismatch') {
      expect(utf8Length(cGen2)).toBe(utf8Length(cGen1Two))
    } else {
      expect(utf8Length(cGen2)).toBe(utf8Length(cGen1One))
    }
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cGen2)
    h.files.set(
      `${PART_DIR}/outcome-done-013-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: genEvidence === 'fates-line-count-mismatch' ? 'LL' : 'L',
          reasons: [],
          refusals: [],
          size: utf8Length(cGen2),
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    if (genEvidence === 'child-unretired-v2') {
      h.store.set(`replayed:v2:${TABLE}/${cN}`, {
        fates: 'W',
        reasons: ['503'],
        refusals: [],
        size: utf8Length(cGen2),
        sourceFnv1a: fnv1a(cGen2),
        waits: true,
        seq: 1,
        files: [`retry-20200101T000000003Z-${tag}-gc.jsonl`],
        written: [false],
      })
    }
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: utf8Length(pT),
      sourceFnv1a: fnv1a(pT),
      waits: true,
      seq: 3,
      files: genEvidence === 'parent-digest-mismatch' ? [cN] : [],
      written: genEvidence === 'parent-digest-mismatch' ? [true] : [],
      ...(genEvidence === 'parent-digest-mismatch'
        ? {
            adopted: [cN],
            unverifiedAdopted: [cN],
            deliverableRefs: [
              {
                name: cN,
                size: utf8Length(cGen2),
                fnv1a: fnv1a(cGen1One),
                replaces: cN,
                observedRetiredSeq: 2,
                observedRetiredAt: h.io.now(),
                observedRetiredFates: 'L',
                observedMarkBy: '013',
              },
            ],
          }
        : {
            pendingReconcile: [{ name: cN, size: utf8Length(cGen2), fnv1a: fnv1a(cGen2) }],
          }),
    })
    await h.newCurrent(`cur-${tag}-a1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    await h.newCurrent(`cur-${tag}-a2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.sentTags.some(t => t.startsWith('G2_'))).toBe(true)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 2a. Interrupted `v2` exit replay (`LWW` with `uncertainLines: [1]`, row 3 never sent) + expired
  // lease + real `0.1.3` (`DistWriter`) recovery (`LLL`, interrupted before truncation) + two `auto`
  // scans: held as `'conflict'` with row 3 at 1 confirmed send (not 2), and resolved cleanly on `force`.
  {
    const h = makeInteropHarness()
    const tag = 'b2-lww-lll'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const id1 = '1'.repeat(32)
    const id2 = '2'.repeat(32)
    const id3 = '3'.repeat(32)
    const pT = packFiles([dlLine('spill', id1, 'B2_ROW1'), dlLine('spill', id2, 'B2_ROW2'), dlLine('spill', id3, 'B2_ROW3')])[0]!
    const wExit = h.newCurrent(`cur-${tag}-exit`)
    h.files.set(pPath, pT)

    // Step 1: `CurrentWriter` exits partway through replay with `LWW` (row 1 OK, row 2 hangs past exit
    // cutoff -> `uncertainLines: [1]`, row 3 never sent, leftover write interrupted after v2 storeSet).
    let pendingRow2Resolve: () => void = () => undefined
    let notifyRow2Started: () => void = () => undefined
    const row2Started = new Promise<void>(resolve => {
      notifyRow2Started = resolve
    })
    h.setFetch(async tags => {
      if (tags.includes('B2_ROW2')) {
        notifyRow2Started()
        await new Promise<void>(resolve => {
          pendingRow2Resolve = resolve
        })
        return { status: 503, text: 'connection closed at exit' }
      }
      return null
    })
    h.setWrite(async (p, txt) => {
      if (!p.includes('/outcome') && p !== pPath && p.endsWith('.jsonl') && txt !== '') {
        throw new Error('exit interrupted before writing LWW leftover files')
      }
      return undefined
    })
    const replayPromise = wExit.backfill(['spill', 'retry', 'rejected'], 'auto')
    await row2Started
    const exitPromise = wExit.spillForExit(800, { replaySpills: true })
    // Advance past `replay` cutoff (`700ms`) while keeping `replayPost` (`775ms`) open for `writeOut`.
    h.advance(710)
    for (let k = 0; k < 25; k += 1) await Promise.resolve()
    h.advance(100)
    await Promise.all([replayPromise, exitPromise])
    pendingRow2Resolve()
    h.setFetch(null)
    h.setWrite(null)

    const savedV2 = h.store.get(`replayed:v2:${TABLE}/${pN}`) as { fates?: string; uncertainLines?: number[]; written?: boolean[] } | undefined
    expect(savedV2?.fates).toBe('LWW')
    expect(savedV2?.uncertainLines).toEqual([1])
    expect(savedV2?.written).toEqual([false, false])
    expect(h.count('B2_ROW1')).toBe(1)
    expect(h.count('B2_ROW2')).toBe(0)
    expect(h.count('B2_ROW3')).toBe(0)

    // Step 2: Lease expires -> `DistWriter` (`0.1.3`) recovers `pN` (`force`), gets OK for all 3 rows
    // (`LLL`), writes `v1` + `outcome-done`, and is interrupted before truncating `pN`.
    h.advance(11 * 60_000)
    h.setWrite(async (p, txt) => {
      if (p === pPath && txt === '') throw new Error('EIO before 0.1.3 truncation')
      return undefined
    })
    await h.newDist(`dist-${tag}`).backfill(['spill', 'retry', 'rejected'], 'force')
    h.setWrite(null)
    expect(h.count('B2_ROW1')).toBe(2)
    expect(h.count('B2_ROW2')).toBe(1)
    expect(h.count('B2_ROW3')).toBe(1)
    expect(h.files.get(pPath)).toBe(pT)

    // Step 3: Two normal `auto` scans must hold `pN` as `'conflict'` with ZERO resends of `B2_ROW3`.
    const rAuto1 = await h.newCurrent(`cur-${tag}-a1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    const rAuto2 = await h.newCurrent(`cur-${tag}-a2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(rAuto1.skippedFiles).toBe(1)
    expect(rAuto2.skippedFiles).toBe(1)
    expect(rAuto1.held ?? '').toMatch(/conflicting replay records/i)
    expect(h.count('B2_ROW3')).toBe(1)
    expect(h.files.get(pPath)).toBe(pT)
    expect(h.store.get(`replayed:v2:${TABLE}/${pN}`)).toBeDefined()
    expect(h.store.get(`replayed:${TABLE}/${pN}`)).toBeDefined()

    // Explicit `/bqaa-backfill force` cleanly supersedes the conflict without deadlocking on `uncertainLines`.
    await h.newCurrent(`cur-${tag}-force-resolve`).backfill(['spill', 'retry', 'rejected'], 'force')
    expect(h.files.get(pPath)).toBe('')
    expect(h.liveDataFiles()).toEqual([])
  }

  // 2b. Sibling older interrupted `v2` shapes (`written: [true, false]` with live `wPart` on disk, and
  // `seq: 4 > seqOf(0.1.3 done) = 2` with `attempt`) before corroborated `0.1.3` `LLL` completion:
  // two `auto` scans hold both `pN` (`conflict`) and `wPart` (`parentFate` `'wait'`), `0` resends of row 3.
  {
    const h = makeInteropHarness()
    const tag = 'b2-sib-wpart'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const uPart = `retry-20200101T000000002Z-${tag}-u.jsonl`
    const wPart = `retry-20200101T000000003Z-${tag}-w.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const pT = packFiles([dlLine('spill', null, 'B2S_R1'), dlLine('spill', null, 'B2S_R2'), dlLine('spill', null, 'B2S_R3')])[0]!
    const uT = packFiles([dlLine('retry', null, 'B2S_R2', `${pN}#1`)], pN)[0]!
    h.files.set(pPath, pT)
    h.files.set(`${PART_DIR}/${uPart}`, uT)
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'LWW',
      uncertainLines: [1],
      reasons: [],
      refusals: [],
      size: utf8Length(pT),
      sourceFnv1a: fnv1a(pT),
      waits: true,
      seq: 4,
      files: [uPart, wPart],
      written: [true, false],
      attempt: 'old-att-1',
      attempts: ['old-att-1'],
    })
    h.store.set(`replayed:${TABLE}/${pN}`, { fates: 'LLL', reasons: [], refusals: [], size: utf8Length(pT), waits: false, seq: 1, files: [], written: [] })
    h.files.set(
      `${PART_DIR}/outcome-done-dist-${pN}`,
      sealFile(`${JSON.stringify({ fates: 'LLL', reasons: [], refusals: [], size: utf8Length(pT), waits: false, seq: 2, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    const rA1 = await h.newCurrent(`cur-${tag}-a1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    const rA2 = await h.newCurrent(`cur-${tag}-a2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(rA1.skippedFiles).toBe(2)
    expect(rA2.skippedFiles).toBe(2)
    expect(h.count('B2S_R2')).toBe(0)
    expect(h.count('B2S_R3')).toBe(0)
    expect(h.files.get(pPath)).toBe(pT)
  }

  // 3. Present non-string (`12345`) or empty-string (`""`) `sourceFnv1a` on a concurrent `.done` mark
  // is REJECTED by `fallbackDoneAccounts` during a store outage (keeping the original slot error),
  // whereas a genuinely omitted `sourceFnv1a` on a verified legacy-resumed parent recovers cleanly.
  for (const digestShape of ['numeric', 'empty-string', 'omitted-valid-013'] as const) {
    const h = makeInteropHarness()
    const tag = `s1-${digestShape}`
    const pName = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cName = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pPath = `${PART_DIR}/${pName}`
    const pText = packFiles([dlLine('spill', null, `S1_ROW_${digestShape}`)])[0]!
    const cText = packFiles([dlLine('retry', null, `S1_ROW_${digestShape}`, `${pName}#0`)], pName)[0]!
    const pSize = utf8Length(pText)
    h.files.set(pPath, pText)
    h.files.set(`${PART_DIR}/${cName}`, cText)
    h.store.set(`replayed:${TABLE}/${pName}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: true,
      seq: 2,
      files: [cName],
      written: [true],
    })
    let readParent = false
    let injected = false
    let outageActive = false
    h.setRead(async p => {
      if (p === pPath) readParent = true
      return undefined
    })
    h.setPostListDir(async dir => {
      if (dir !== PART_DIR || !readParent || injected) return
      injected = true
      outageActive = true
      h.files.set(
        `${PART_DIR}/outcome-done-peer-${pName}`,
        sealFile(
          `${JSON.stringify({
            fates: 'W',
            reasons: [],
            refusals: [],
            size: pSize,
            ...(digestShape === 'numeric'
              ? { sourceFnv1a: 12345 }
              : digestShape === 'empty-string'
                ? { sourceFnv1a: '' }
                : {}),
            waits: true,
            seq: 5,
            files: [cName],
            written: [true],
            retired: true,
            retiredAt: h.io.now(),
          })}\n`,
        ),
      )
    })
    h.setStoreGet(async key => {
      if (outageActive && (key === `replayed:${TABLE}/${pName}` || key === `replayed:v2:${TABLE}/${pName}`)) {
        throw new Error(`slot-outage-${digestShape}`)
      }
    })
    const r = await h.newCurrent(`cur-${tag}`).backfill(['spill'], 'auto')
    expect(injected).toBe(true)
    if (digestShape === 'omitted-valid-013') {
      expect(r.error).toBeNull()
      expect(r.skippedFiles).toBe(0)
      expect(h.files.get(pPath)).toBe('')
    } else {
      expect(r.skippedFiles).toBe(1)
      expect(r.held ?? '').toContain(`slot-outage-${digestShape}`)
      expect(h.files.get(pPath)).toBe(pText)
    }
  }

  // 4. Post-retirement equal-size child replacement (`C_gen1` -> `P` retires via `markDone` -> `C_gen2`):
  // `markDone` persists `deliverableRefs` (`fnv1a(C_gen1)`) onto `P`'s `.done` mark alongside
  // `unverifiedAdopted: [C]`, so `auto` holds unchanged `C_gen1` (`AAAA`) yet automatically replays
  // an equal-size `C_gen2` (`BBBB`, `parent: P`) swapped in after `P` retired and cleared `store[v2]`.
  {
    const h = makeInteropHarness()
    const tag = 'b1-postret-gen2'
    const pN = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const cPath = `${PART_DIR}/${cN}`
    const pT = packFiles([dlLine('spill', null, 'P_ONLY')])[0]!
    const cGen1 = packFiles([dlLine('retry', null, 'AAAA', `${pN}#1`)], pN)[0]!
    const cGen2 = packFiles([dlLine('retry', null, 'BBBB', `${pN}#1`)], pN)[0]!
    expect(utf8Length(cGen1)).toBe(utf8Length(cGen2))
    expect(fnv1a(cGen1)).not.toBe(fnv1a(cGen2))
    h.files.set(pPath, pT)
    h.files.set(cPath, cGen1)

    // Step 1: `DistWriter` (`0.1.3`) delivers `C_gen1` (`AAAA`), writes its retirement mark, and fails before truncating `cN`.
    const pLeaseKey = `lease:${TABLE}/${pN}`
    h.store.set(pLeaseKey, { by: 'other', until: h.io.now() + 60_000 })
    h.setWrite(async (p, txt) => {
      if (p === cPath && txt === '') throw new Error('EIO before 0.1.3 child truncation')
      return undefined
    })
    await h.newDist(`dist-${tag}`).backfill(['spill', 'retry', 'rejected'], 'auto')
    h.store.delete(pLeaseKey)
    h.setWrite(null)
    expect(h.sentTags).toEqual(['AAAA'])
    expect(h.files.get(cPath)).toBe(cGen1)

    // Step 2: `CurrentWriter` runs `backfill(['spill'], 'force')` on `P`, retiring `P` via `markDone` (`pPath === ''` and `store[v2]` cleared).
    await h.newCurrent(`cur-${tag}-force-p`).backfill(['spill'], 'force')
    expect(h.files.get(pPath)).toBe('')
    expect(h.store.get(`replayed:v2:${TABLE}/${pN}`)).toBeUndefined()
    expect(h.sentTags).toEqual(['AAAA', 'P_ONLY'])

    // Step 3: `auto` holds unchanged `C_gen1` (`AAAA` is NOT resent).
    const rHold = await h.newCurrent(`cur-${tag}-auto-hold`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(rHold.skippedFiles).toBe(1)
    expect(h.sentTags).toEqual(['AAAA', 'P_ONLY'])
    expect(h.files.get(cPath)).toBe(cGen1)

    // Step 4: Replace `cN` with equal-size `C_gen2` (`BBBB`, `parent: P`); `auto` detects the `deliverableRefs`
    // digest mismatch on `P`'s `.done` mark and delivers `BBBB` automatically!
    h.files.set(cPath, cGen2)
    const rGen2 = await h.newCurrent(`cur-${tag}-auto-gen2`).backfill(['retry'], 'auto')
    expect(rGen2.rowsSent).toBe(1)
    expect(rGen2.skippedFiles).toBe(0)
    expect(h.sentTags).toEqual(['AAAA', 'P_ONLY', 'BBBB'])
    expect(h.files.get(cPath)).toBe('')
  }
})

test('interop: parentFate live-conflict wait and v2 resolveSubGroup hold, merged file-backed conflict v2 force resume, strict supersedesV1 corroboration, and suppressed stuck v1 shadow', async () => {
  // 1a. Live parent with contradicting live-digest v1+v2 behind a file-backed digest-less 0.1.3 done mark
  // must return `'wait'` from `parentFate` instead of falling through to multi-gen / delivering or dropping.
  {
    const h = makeInteropHarness()
    const tag = 'pf-live-con'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('spill', null, 'PF_LIVE_P')])[0]!
    const cT = packFiles([dlLine('retry', null, 'PF_LIVE_C')], pN)[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.files.set(
      `${PART_DIR}/outcome-done-013-${pN}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: pSize, waits: false, seq: 5, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: pDigest,
      waits: false,
      seq: 2,
      files: [],
      written: [],
    })
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: pDigest,
      waits: true,
      seq: 3,
      files: [cN],
      written: [false],
    })

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['retry'], 'auto')
    expect(rAuto.skippedFiles).toBe(1)
    expect(rAuto.held ?? '').toMatch(/waits until the replay of the file it came from/i)
    expect(h.files.get(`${PART_DIR}/${cN}`)).toBe(cT)
    expect(h.count('PF_LIVE_C')).toBe(0)

    await h.newCurrent(`cur-${tag}-force`).backfill(['spill', 'retry'], 'force')
    expect(h.count('PF_LIVE_C')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 1b. Emptied parent with corroborated digest-less 0.1.3 done mark + uncommitted v2 record
  // must scan v2 in `resolveSubGroup` so an unlisted live child is preserved as `'ambiguous'`, not dropped.
  {
    const h = makeInteropHarness()
    const tag = 'pf-emp-v2'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const uPart = `retry-20200101T000000003Z-${tag}-u.jsonl`
    const wPart = `retry-20200101T000000004Z-${tag}-w.jsonl`
    const pT = packFiles([dlLine('spill', null, 'PF_EMP_P')])[0]!
    const cT = packFiles([dlLine('retry', null, 'PF_EMP_C')], pN)[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    h.files.set(`${PART_DIR}/${pN}`, '')
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.files.set(
      `${PART_DIR}/outcome-done-013-${pN}`,
      sealFile(`${JSON.stringify({ fates: 'LLL', reasons: [], refusals: [], size: pSize, waits: false, seq: 5, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'LLL',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: false,
      seq: 1,
      files: [],
      written: [],
    })
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'LWW',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: pDigest,
      waits: true,
      seq: 4,
      files: [uPart, wPart],
      written: [true, false],
      uncertainLines: [1],
    })

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['retry'], 'auto')
    expect(rAuto.skippedFiles).toBe(1)
    expect(rAuto.held ?? '').toMatch(/conflicting replay records/i)
    expect(h.files.get(`${PART_DIR}/${cN}`)).toBe(cT)
    expect(h.count('PF_EMP_C')).toBe(0)

    await h.newCurrent(`cur-${tag}-force`).backfill(['retry'], 'force')
    expect(h.count('PF_EMP_C')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 2. File-backed & split store/file `supersededConflictV2` (`outcome2-` + `replayed:v2`)
  // alongside a retired v1 record must pass `stillOurs()`, write leftovers, clear stale `outcome2-`,
  // and let higher-seq `replayed:v2` in store beat lower-seq `outcome2-` even when `fates` differ.
  for (const layout of ['file-only', 'split-store-and-file'] as const) {
    const h = makeInteropHarness()
    const tag = `conv2-fb-${layout}`
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const uPart = `retry-20200101T000000002Z-${tag}-u.jsonl`
    const wPart = `retry-20200101T000000003Z-${tag}-w.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const pT = packFiles([dlLine('spill', null, `CV2_R1_${layout}`), dlLine('spill', null, `CV2_R2_${layout}`)])[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    h.files.set(pPath, pT)
    h.files.set(
      `${PART_DIR}/outcome-done-013-${pN}`,
      sealFile(`${JSON.stringify({ fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    if (layout === 'file-only') {
      h.store.set(`replayed:${TABLE}/${pN}`, {
        fates: 'LL',
        reasons: [],
        refusals: [],
        size: pSize,
        waits: false,
        seq: 1,
        files: [],
        written: [],
        retired: true,
      })
      h.files.set(
        `${PART_DIR}/outcome2-${pN}`,
        sealFile(
          `${JSON.stringify({
            fates: 'WW',
            reasons: [],
            refusals: [],
            size: pSize,
            sourceFnv1a: pDigest,
            waits: true,
            seq: 4,
            files: [wPart],
            written: [false],
            uncertainLines: [1],
          })}\n`,
        ),
      )
    } else {
      h.files.set(
        `${PART_DIR}/outcome-${pN}`,
        sealFile(
          `${JSON.stringify({
            fates: 'LL',
            reasons: [],
            refusals: [],
            size: pSize,
            waits: false,
            seq: 1,
            files: [],
            written: [],
            retired: true,
          })}\n`,
        ),
      )
      h.store.set(`replayed:v2:${TABLE}/${pN}`, {
        fates: 'WW',
        reasons: [],
        refusals: [],
        size: pSize,
        sourceFnv1a: pDigest,
        waits: true,
        seq: 4,
        files: [uPart, wPart],
        written: [false, true],
        uncertainLines: [0],
      })
      h.files.set(
        `${PART_DIR}/outcome2-${pN}`,
        sealFile(
          `${JSON.stringify({
            fates: 'WW',
            reasons: [],
            refusals: [],
            size: pSize,
            sourceFnv1a: pDigest,
            waits: true,
            seq: 3,
            files: [uPart, wPart],
            written: [true, false],
            uncertainLines: [0],
          })}\n`,
        ),
      )
    }

    // Force pass 1: R1 succeeds, R2 gets 503 so writeOut writes leftover `L` (calling `stillOurs()` BEFORE `record()`).
    h.setFetch(async tags => {
      if (tags.includes(`CV2_R2_${layout}`)) return { status: 503, text: 'transient r2 error' }
      return null
    })
    const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['spill', 'retry'], 'force')
    expect(rForce.error).toContain('transient r2 error')
    expect(h.count(`CV2_R1_${layout}`)).toBe(1)
    expect(h.count(`CV2_R2_${layout}`)).toBe(0)
    // Parent emptied cleanly (did NOT abort in stillOurs) and stale `outcome2-` was cleared.
    expect(h.files.get(pPath)).toBe('')
    expect(h.files.get(`${PART_DIR}/outcome2-${pN}`)).toBe('')

    // Next `auto` delivers R2 once without duplicating R1.
    h.setStoreDelete(null)
    h.setFetch(null)
    await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry'], 'auto')
    expect(h.count(`CV2_R1_${layout}`)).toBe(1)
    expect(h.count(`CV2_R2_${layout}`)).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 2b. `readJournalSlot` prefers higher-seq `replayed:v2` in `store` over lower-seq `outcome2-` file
  // even when `fates` and `files` differ across rewrites.
  {
    const h = makeInteropHarness()
    const tag = 'slot-v2-fates'
    const cN = `retry-20200101T000000001Z-${tag}-c.jsonl`
    const oldL = `retry-20200101T000000002Z-${tag}-old.jsonl`
    const newL = `retry-20200101T000000003Z-${tag}-new.jsonl`
    const cT = packFiles([dlLine('retry', null, 'SLOT_FATES_R1'), dlLine('retry', null, 'SLOT_FATES_R2')])[0]!
    const newLT = packFiles([dlLine('retry', null, 'SLOT_FATES_R2')], cN)[0]!
    const cSize = utf8Length(cT)
    const cDigest = fnv1a(cT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.files.set(`${PART_DIR}/${newL}`, newLT)
    h.store.set(`replayed:v2:${TABLE}/${cN}`, {
      fates: 'LW',
      reasons: [],
      refusals: [],
      size: cSize,
      sourceFnv1a: cDigest,
      waits: true,
      seq: 5,
      files: [newL],
      written: [true],
    })
    h.files.set(
      `${PART_DIR}/outcome2-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'WW',
          reasons: [],
          refusals: [],
          size: cSize,
          sourceFnv1a: cDigest,
          waits: true,
          seq: 4,
          files: [oldL],
          written: [false],
          uncertainLines: [0],
        })}\n`,
      ),
    )

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['retry'], 'auto')
    expect(rAuto.skippedFiles).toBe(0)
    expect(h.count('SLOT_FATES_R1')).toBe(0)
    expect(h.count('SLOT_FATES_R2')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 3. `childContentOrSlotsProveDifferentGen()` requires `supersedesV1` to match ALL `corroboratingV1` records
  // before stamping `diffGenAdopted` onto a retired parent mark.
  for (const matchSupV1 of [false, true]) {
    const h = makeInteropHarness()
    const tag = `supv1-corrob-${matchSupV1}`
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const gcN = `retry-20200101T000000003Z-${tag}-gc.jsonl`
    const pT = packFiles([dlLine('retry', null, `SV1_P_${matchSupV1}`)])[0]!
    const cT = packFiles([dlLine('spill', null, `SV1_C_${matchSupV1}`)], pN)[0]!
    const cSize = utf8Length(cT)
    h.files.set(`${PART_DIR}/${pN}`, pT)
    h.files.set(`${PART_DIR}/${cN}`, cT)
    h.files.set(
      `${PART_DIR}/outcome-done-013-${cN}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: cSize, waits: false, seq: 5, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.store.set(`replayed:${TABLE}/${cN}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: cSize,
      waits: false,
      seq: 3,
      files: [],
      written: [],
    })
    // Second corroborating v1 record on disk (`seq: 4` when `matchSupV1 === false`) ensures
    // `supersedesV1` (`seq: 3`) matching only one of the two records fails `every` vs `some`.
    h.files.set(
      `${PART_DIR}/outcome-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: cSize,
          waits: false,
          seq: matchSupV1 ? 3 : 4,
          files: [],
          written: [],
        })}\n`,
      ),
    )
    h.store.set(`replayed:v2:${TABLE}/${cN}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: cSize,
      sourceFnv1a: fnv1a(cT),
      waits: true,
      seq: 1,
      files: [gcN],
      written: [false],
      supersedesV1: { size: cSize, seq: 3, fates: 'L', files: [] },
    })

    // Force `P` only (`['retry']`): `classifyChild` evaluates `childContentOrSlotsProveDifferentGen` for `cN`.
    await h.newCurrent(`cur-${tag}-force-p`).backfill(['retry'], 'force')
    const pDone = [...h.files.entries()].find(([k, v]) => k.includes('/outcome-done-') && k.endsWith(`-${pN}`) && v.includes('"retired":true'))
    expect(pDone).toBeDefined()
    const pDoneParsed = JSON.parse(pDone![1].split('\n')[0]!) as { diffGenAdopted?: string[] }
    if (matchSupV1) {
      expect(pDoneParsed.diffGenAdopted).toEqual([cN])
    } else {
      expect(pDoneParsed.diffGenAdopted ?? []).toEqual([])
    }
  }

  // 4. `v1ShadowNeeded()` tracks `hasRawStuckV1` even when `v1Now.found` is suppressed by `ignoreSupersededDone`
  // (`retired: true` stuck `v1` record): leftovers emit standalone (`parent: null`) and `markDone` writes
  // the `fallbackV1Shadow` (`outcome-b-`) when `outcome-done-<mark>d-` fails.
  {
    const h = makeInteropHarness()
    const tag = 'raw-stuck-v1'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const pT = packFiles([dlLine('spill', null, 'STUCK_V1_R1'), dlLine('spill', null, 'STUCK_V1_R2')])[0]!
    const pSize = utf8Length(pT)
    h.files.set(pPath, pT)
    // Stuck retired `v1` file (`outcome-pN`) with `EIO` preventing clear/overwrite, plus `outcome-done-d` failure
    // so `markDone` must rely on `v1ShadowNeeded()` -> `fallbackV1Shadow` (`outcome-b-pN`), and `R2` leftover
    // must be emitted standalone (`parent: null`) so 0.1.3 `auto` delivers `R2` instead of dropping it.
    const liveChild = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const liveChildT = packFiles([dlLine('retry', null, 'STUCK_V1_C')], pN)[0]!
    h.files.set(`${PART_DIR}/${liveChild}`, liveChildT)
    h.files.set(
      `${PART_DIR}/outcome-${pN}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: pSize, waits: true, seq: 1, files: [liveChild], written: [false], retired: true, retiredAt: h.io.now() })}\n`),
    )
    h.setFetch(async tags => {
      if (tags.includes('STUCK_V1_R2')) return { status: 503, text: 'transient r2 fail' }
      return null
    })
    h.setWrite(async (p, txt) => {
      if (p === `${PART_DIR}/outcome-${pN}` && txt === '') throw new Error('EACCES cannot clear stuck v1')
      if (p.includes('/outcome-done-') && p.includes('d-') && p.endsWith(`-${pN}`) && txt.includes('"retired":true')) {
        throw new Error('EIO cannot write v2 done mark')
      }
      return undefined
    })

    await h.newCurrent(`cur-${tag}-force`).backfill(['spill', 'retry'], 'force')
    expect(h.count('STUCK_V1_R1')).toBe(1)
    expect(h.count('STUCK_V1_R2')).toBe(0)
    // `markDone` fell back to `outcome-b-` (`fallbackV1Shadow` = true) because `hasRawStuckV1` armed `v1ShadowNeeded()`.
    const v1ShadowText = h.files.get(`${PART_DIR}/outcome-b-${pN}`) ?? ''
    expect(v1ShadowText).toContain('"retired":true')
    // Leftover file carries `parent: null` (standalone), NOT `parent: pN`.
    const leftoverEntry = [...h.files.entries()].find(([p, t]) => p.startsWith(`${PART_DIR}/retry-`) && p !== `${PART_DIR}/${liveChild}` && t !== '')
    expect(leftoverEntry).toBeDefined()
    expect(leftoverEntry![1]).not.toContain(`"parent":"${pN}"`)

    // `DistWriter` (0.1.3) `auto` delivers standalone leftover R2 cleanly instead of dropping it against stuck `v1`.
    h.setFetch(null)
    h.setWrite(null)
    await h.newDist(`dist-${tag}-auto`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('STUCK_V1_R1')).toBe(1)
    expect(h.count('STUCK_V1_R2')).toBe(1)
    expect(h.count('STUCK_V1_C')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 5. `record()` keeps `rewrite.filed = true` after first-write store fallback writes `activeFile`
  // so a subsequent `record()` in the same `writeOut` that succeeds in `storeSet` (here `:12546`
  // persisting `supersedesV1` after `:12487` fell back to disk) clears the stale lower-seq
  // `outcome2-` file before Phase 3 defers prior to `markDone`.
  {
    const h = makeInteropHarness()
    const tag = 'filed-cleared-on-store-recovery'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('spill', null, 'FILERECOV_P')])[0]!
    const pSize = utf8Length(pT)
    h.files.set(`${PART_DIR}/${pN}`, pT)
    // Linked child hits a transient EIO during Phase 3 (`v2StoreSetCalls >= 2`), deferring Phase 3
    // (`reconcileBlocked = true`) so `writeOut` exits before `markDone` and only `record()`'s
    // `clearStaleActiveFiles` can remove the fallback `outcome2-` file.
    h.files.set(`${PART_DIR}/${cN}`, packFiles([dlLine('retry', null, 'FILERECOV_CHILD')], pN)[0]!)
    // Stuck non-retired `v1` file (`outcome-pN`) that cannot be cleared keeps `!clearedOppositeSlot`
    // true so `:12546` immediately runs a second `record()` after `:12487` fell back to `outcome2-`.
    h.files.set(
      `${PART_DIR}/outcome-${pN}`,
      sealFile(`${JSON.stringify({ fates: 'L', reasons: [], refusals: [], size: pSize, waits: false, seq: 1, files: [], written: [] })}\n`),
    )

    let v2StoreSetCalls = 0
    h.setRead(async p => {
      if (p === `${PART_DIR}/${cN}` && v2StoreSetCalls >= 2) throw new Error('EIO reading child in Phase 3')
      return undefined
    })
    h.setWrite(async (p, txt) => {
      if (p === `${PART_DIR}/outcome-${pN}` && txt === '') throw new Error('EACCES cannot clear stuck v1')
    })
    h.setStoreSet(async key => {
      if (key === `replayed:v2:${TABLE}/${pN}`) {
        v2StoreSetCalls += 1
        if (v2StoreSetCalls === 1) throw new Error('transient storeSet outage')
      }
    })

    const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['spill', 'retry'], 'force')
    expect(v2StoreSetCalls).toBeGreaterThanOrEqual(2)
    expect(rForce.error).toBeNull()
    expect([
      h.files.get(`${PART_DIR}/outcome2-${pN}`) ?? '',
      h.files.get(`${PART_DIR}/outcome2-b-${pN}`) ?? '',
    ]).toEqual(['', ''])
    const storedV2 = h.store.get(`replayed:v2:${TABLE}/${pN}`) as { seq?: number; supersedesV1?: unknown } | undefined
    expect(storedV2?.seq ?? 0).toBeGreaterThanOrEqual(2)
    expect(storedV2?.supersedesV1).toBeDefined()

    // Clear hooks and verify clean delivery without duplicating rows (`FILERECOV_P` already counted in prior v1 `fates: 'L'`).
    h.setRead(null)
    h.setWrite(null)
    h.setStoreSet(null)
    await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry'], 'auto')
    expect(h.count('FILERECOV_P')).toBe(0)
    expect(h.count('FILERECOV_CHILD')).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: interrupted parent reconciliation holds 0.1.3 replacement delivery, rolling-restart all-landed journal retires locally, and stale peer plan never hides slot-read errors', async () => {
  // 1. End-to-end interrupted parent reconciliation (`pendingReconcile` saved before Phase 3
  // defers) -> different-size replacement child arrives -> `DistWriter` (0.1.3) inserts replacement
  // with empty insertId and fails to truncate -> resumed `CurrentWriter` (0.1.4) force + auto
  // scans MUST hold the replacement behind the uncertain-replay guard instead of resending it.
  {
    const h = makeInteropHarness()
    const tag = 'interrupted-reconcile-013-rep'
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const cPath = `${PART_DIR}/${cN}`
    const pT = packFiles([dlLine('retry', null, 'IR013_PARENT', `${pN}#0`)])[0]!
    const cGen1 = packFiles(
      [dlLine('retry', null, 'IR013_PARENT', `${pN}#0`), dlLine('spill', null, 'IR013_OLDGEN1', `${pN}#1`)],
      pN,
    )[0]!
    const cRep = packFiles([dlLine('spill', null, 'IR013_NEW_REP', `${pN}#1`)], pN)[0]!
    expect(utf8Length(cRep)).not.toBe(utf8Length(cGen1))
    h.files.set(pPath, pT)
    h.files.set(cPath, cGen1)
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: utf8Length(pT),
      waits: false,
      seq: 2,
      files: [],
      written: [],
    })

    // Step 1: `CurrentWriter` resumes `pN` on `force`, checkpoints `pendingReconcile: [cN (cGen1)]`
    // in `replayed:v2` (and clears v1 `replayed`), then Phase 3 hits transient `EIO` reading `cN`
    // and pauses before replacing.
    let v2Checkpointed = false
    h.setStoreSet(async key => {
      if (key === `replayed:v2:${TABLE}/${pN}`) v2Checkpointed = true
    })
    h.setRead(async p => {
      if (p === cPath && v2Checkpointed) throw new Error('EIO interrupting Phase 3 classifyChild')
      return undefined
    })
    await h.newCurrent(`cur-${tag}-interrupt`).backfill(['spill', 'retry'], 'force')
    expect(v2Checkpointed).toBe(true)
    expect(h.files.get(pPath)).toBe(pT)

    // Step 2: Replacement `cRep` replaces `cGen1` at `cPath`, and `DistWriter` (0.1.3) runs `auto`
    // while `pN` is held by another session's lease, inserts `IR013_NEW_REP` (insertId `""`), writes
    // `outcome-done-013-`, and fails to truncate `cN`.
    h.setRead(null)
    h.setStoreSet(null)
    h.files.set(cPath, cRep)
    const pLeaseKey = `lease:${TABLE}/${pN}`
    h.store.set(pLeaseKey, { by: 'other', until: h.io.now() + 60_000 })
    h.setWrite(async (p, txt) => {
      if (p === cPath && txt === '') throw new Error('EIO before 0.1.3 replacement truncation')
      return undefined
    })
    await h.newDist(`dist-${tag}`).backfill(['spill', 'retry', 'rejected'], 'auto')
    h.store.delete(pLeaseKey)
    h.setWrite(null)
    expect(h.count('IR013_NEW_REP')).toBe(1)
    expect(h.sentInsertIds.filter(id => id === '').length).toBe(1)
    expect(h.files.get(cPath)).toBe(cRep)

    // Step 3: Resume parent with `force` (retiring `pN`), then run `auto` scans: `cRep` MUST stay
    // held behind the uncertain-replay guard (`1` send, never `2`; `dl:${pN}#1` never sent).
    await h.newCurrent(`cur-${tag}-resume-p`).backfill(['retry'], 'force')
    expect(h.files.get(pPath)).toBe('')
    const rAuto1 = await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    const rAuto2 = await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count('IR013_NEW_REP')).toBe(1)
    expect(h.sentInsertIds.includes(`dl:${pN}#1`)).toBe(false)
    expect(rAuto1.heldFiles).toBe(1)
    expect(rAuto2.heldFiles).toBe(1)
    expect(rAuto1.skippedFiles > 0).toBe(true)
    expect(rAuto2.skippedFiles > 0).toBe(true)
    expect(rAuto1.held ?? rAuto2.held ?? '').toMatch(/sent rows and has recorded no outcome/i)
    expect(h.files.get(cPath)).toBe(cRep)
  }

  // 2. Rolling-restart all-landed journal (`v2` checkpoint with every row `'L'` and nothing pending
  // alongside corroborated digest-less `0.1.3` completion with identical all-`'L'` fates) retires
  // locally on `auto` without holding as `'conflict'` or resending rows on `force`.
  {
    const h = makeInteropHarness()
    const tag = 'rolling-all-landed'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const pT = packFiles([dlLine('spill', null, 'ALL_LANDED_R1'), dlLine('spill', null, 'ALL_LANDED_R2')])[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    h.files.set(pPath, pT)
    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'LL',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: pDigest,
      waits: false,
      seq: 1,
      files: [],
      written: [],
    })
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'LL',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: false,
      seq: 1,
      files: [],
      written: [],
    })
    h.files.set(
      `${PART_DIR}/outcome-done-013-${pN}`,
      sealFile(`${JSON.stringify({ fates: 'LL', reasons: [], refusals: [], size: pSize, waits: false, seq: 2, files: [], written: [], retired: true, retiredAt: h.io.now() })}\n`),
    )

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['spill'], 'auto')
    expect(rAuto.error).toBeNull()
    expect(rAuto.held).toBeNull()
    expect(rAuto.skippedFiles).toBe(0)
    expect(h.files.get(pPath)).toBe('')
    expect(h.count('ALL_LANDED_R1')).toBe(0)
    expect(h.count('ALL_LANDED_R2')).toBe(0)
    expect(h.store.get(`replayed:v2:${TABLE}/${pN}`)).toBeUndefined()
    expect(h.store.get(`replayed:${TABLE}/${pN}`)).toBeUndefined()
  }

  // 3. Stale same-digest peer `.done` mark with incompatible `files`/`fates`/`seq` during a
  // `writeOut` slot-read outage must NOT satisfy `fallbackDoneAccounts` (which would drop `rewrite`
  // at `catchUp` with `error: null`); the original slot-read outage error surfaces and keeps the file.
  {
    const h = makeInteropHarness()
    const tag = 'stale-peer-plan-outage'
    const pN = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const curChild = `spill-20200101T000000002Z-${tag}-cur.jsonl`
    const staleChild = `spill-20200101T000000003Z-${tag}-stale.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const pT = packFiles([dlLine('spill', null, 'STALE_PEER_ROW')])[0]!
    const pSize = utf8Length(pT)
    h.files.set(pPath, pT)
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: true,
      seq: 2,
      files: [curChild],
      written: [true],
    })
    let readParent = false
    let injectedStale = false
    let outageActive = false
    let outageHits = 0
    h.setRead(async p => {
      if (p === pPath) readParent = true
      return undefined
    })
    h.setPostListDir(async dir => {
      if (dir !== PART_DIR || !readParent || injectedStale) return
      injectedStale = true
      outageActive = true
      h.files.set(
        `${PART_DIR}/outcome-done-peerstale-${pN}`,
        sealFile(
          `${JSON.stringify({
            fates: 'W',
            reasons: [],
            refusals: [],
            size: pSize,
            sourceFnv1a: fnv1a(pT),
            waits: true,
            seq: 3,
            files: [staleChild],
            written: [true],
            retired: true,
            retiredAt: h.io.now(),
          })}\n`,
        ),
      )
    })
    h.setStoreGet(async key => {
      if (outageActive && (key === `replayed:${TABLE}/${pN}` || key === `replayed:v2:${TABLE}/${pN}`)) {
        outageHits += 1
        throw new Error('store outage during writeOut slot read')
      }
    })

    const rOutage = await h.newCurrent(`cur-${tag}-outage`).backfill(['spill'], 'auto')
    expect(injectedStale).toBe(true)
    expect(outageHits).toBeGreaterThan(0)
    expect(rOutage.skippedFiles).toBe(1)
    expect(rOutage.held ?? '').toContain('store outage during writeOut slot read')
    expect(h.files.get(pPath)).toBe(pT)
  }
})

test('interop: unretired v2 unverifiedAdopted or Phase-1-to-markDone TOCTOU never lets stale child digest invalidate later 0.1.3 delivery', async () => {
  for (const mode of ['different-size', 'equal-size', 'phase1-to-markdone-toctou'] as const) {
    const h = makeInteropHarness()
    const tag = `unv-gen-bind-${mode}`
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const pPath = `${PART_DIR}/${pN}`
    const cPath = `${PART_DIR}/${cN}`
    const gen2Tag = `UNV_GEN2_${mode}`
    const pT = packFiles([dlLine('retry', null, `UNV_P_${mode}`, `${pN}#0`)])[0]!
    const cGen1 = packFiles([dlLine('spill', null, 'UNV_GEN1_AAAA', `${pN}#1`)], pN)[0]!
    const cGen2 =
      mode === 'different-size'
        ? packFiles([dlLine('spill', null, `${gen2Tag}_EXTRA_BYTES_DIFFERENT_SIZE`, `${pN}#1`)], pN)[0]!
        : packFiles([dlLine('spill', null, 'UNV_GEN2_BBBB', `${pN}#1`)], pN)[0]!
    if (mode === 'different-size') {
      expect(utf8Length(cGen2)).not.toBe(utf8Length(cGen1))
    } else {
      expect(utf8Length(cGen2)).toBe(utf8Length(cGen1))
    }

    h.files.set(pPath, pT)
    h.files.set(cPath, cGen1)
    h.store.set(`replayed:${TABLE}/${pN}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: utf8Length(pT),
      waits: false,
      seq: 2,
      files: [],
      written: [],
    })

    // Step 1: `dist1` (0.1.3) delivers `cGen1`, writes M1, and fails truncation while `pN` is leased.
    const dist1 = h.newDist(`dist1-${tag}`)
    const pLeaseKey = `lease:${TABLE}/${pN}`
    h.store.set(pLeaseKey, { by: 'other', until: h.io.now() + 60_000 })
    h.setWrite(async (p, txt) => {
      if (p === cPath && txt === '') throw new Error('EIO before 0.1.3 gen1 truncation')
      return undefined
    })
    await dist1.backfill(['spill', 'retry', 'rejected'], 'auto')
    h.store.delete(pLeaseKey)
    h.setWrite(null)
    expect(h.files.get(cPath)).toBe(cGen1)

    // Step 2: `cur1` (0.1.4) runs `force` on `pN`, observes M1 in Phase 1 `classifyChild`, and either
    // pauses right after saving unretired `replayed:v2` (`retiredAt: undefined`) OR races with `cGen2`
    // + `dist2` delivery in the same ms between Phase 1 and `markDone`.
    const clearGen1Marks = (): void => {
      for (const k of h.files.keys()) {
        if (k.includes('/outcome-done-') && k.endsWith(`-${cN}`)) h.files.set(k, '')
      }
      h.store.delete(`replayed:${TABLE}/${cN}`)
    }
    const runDist2SameMs = async (): Promise<void> => {
      if (mode !== 'different-size') clearGen1Marks()
      h.files.set(cPath, cGen2)
      h.store.set(pLeaseKey, { by: 'other', until: h.io.now() + 60_000 })
      h.setWrite(async (p, txt) => {
        if (p === cPath && txt === '') throw new Error('EIO before 0.1.3 gen2 truncation')
        return undefined
      })
      await (mode === 'different-size' ? dist1 : h.newDist(`dist2-${tag}`)).backfill(['spill', 'retry', 'rejected'], 'auto')
      h.store.delete(pLeaseKey)
      h.setWrite(null)
    }

    if (mode === 'phase1-to-markdone-toctou') {
      let racedToctou = false
      h.setWrite(async (p, txt) => {
        if (!racedToctou && p.includes('/outcome-done-') && p.endsWith(`-${pN}`) && txt.includes('"retired":true')) {
          racedToctou = true
          h.setWrite(null)
          await runDist2SameMs()
        }
        return undefined
      })
      await h.newCurrent(`cur1-${tag}`).backfill(['retry'], 'force')
      expect(racedToctou).toBe(true)
      expect(h.files.get(pPath)).toBe('')
    } else {
      h.setWrite(async (p, txt) => {
        if (p.includes('/outcome-done-') && p.endsWith(`-${pN}`) && txt.includes('"retired":true')) {
          throw new Error('EIO pausing force before markDone')
        }
        return undefined
      })
      await h.newCurrent(`cur1-${tag}`).backfill(['retry'], 'force')
      h.setWrite(null)
      const savedV2 = h.store.get(`replayed:v2:${TABLE}/${pN}`) as { unverifiedAdopted?: string[]; retired?: boolean } | undefined
      expect(savedV2?.unverifiedAdopted).toEqual([cN])
      expect(savedV2?.retired).not.toBe(true)
      await runDist2SameMs()
    }

    const expectedGen2Tag = mode === 'different-size' ? `${gen2Tag}_EXTRA_BYTES_DIFFERENT_SIZE` : 'UNV_GEN2_BBBB'
    expect(h.count(expectedGen2Tag)).toBe(1)
    expect(h.files.get(cPath)).toBe(cGen2)

    // Step 3: `0.1.4` `auto` scans MUST hold `cGen2` behind the uncertain-replay guard (`count === 1`, NOT `2`).
    const rAuto1 = await h.newCurrent(`cur2-${tag}-auto1`).backfill(['spill', 'retry', 'rejected'], 'auto')
    const rAuto2 = await h.newCurrent(`cur2-${tag}-auto2`).backfill(['spill', 'retry', 'rejected'], 'auto')
    expect(h.count(expectedGen2Tag)).toBe(1)
    expect(h.sentInsertIds.some(id => id.startsWith(`dl:${pN}#`))).toBe(false)
    expect(rAuto1.heldFiles).toBe(1)
    expect(rAuto2.heldFiles).toBe(1)
    expect(rAuto1.held ?? rAuto2.held ?? '').toMatch(/sent rows and has recorded no outcome/i)
    expect(h.files.get(cPath)).toBe(cGen2)
  }
})

test('interop: mergeStagedRef enforces atomic content-bound observation tuples and fails closed in childHasDifferentGenEvidence', async () => {
  // 1. Unit contract: cross-digest / cross-size grafting is refused, partial observation tuples
  // never hybridize via per-field backfill, and unbound -> observed matching content promotes atomically.
  {
    const unboundH1 = { name: 'child.jsonl', size: 100, fnv1a: 'aaaa1111' }
    const observedH2 = {
      name: 'child.jsonl',
      size: 100,
      fnv1a: 'bbbb2222',
      observedRetiredSeq: 2,
      observedRetiredAt: 1_700_000_000_000,
      observedRetiredFates: 'L',
      observedMarkBy: 'dist1',
    }
    expect(mergeStagedRef(unboundH1, observedH2)).toEqual(unboundH1)

    const unboundDiffSize = { name: 'child.jsonl', size: 99, fnv1a: '' }
    expect(mergeStagedRef(unboundDiffSize, observedH2)).toEqual(unboundDiffSize)

    const observedPartial = {
      name: 'child.jsonl',
      size: 100,
      fnv1a: 'bbbb2222',
      observedRetiredSeq: 2,
      observedRetiredFates: 'L',
    }
    const observedSecond = {
      name: 'child.jsonl',
      size: 100,
      fnv1a: 'bbbb2222',
      observedRetiredSeq: 5,
      observedRetiredAt: 1_700_000_000_999,
      observedRetiredFates: 'L',
      observedMarkBy: 'dist2',
    }
    expect(mergeStagedRef(observedPartial, observedSecond)).toEqual(observedPartial)

    const unboundMatching = { name: 'child.jsonl', size: 100, fnv1a: 'bbbb2222' }
    expect(mergeStagedRef(unboundMatching, observedSecond)).toEqual({
      name: 'child.jsonl',
      size: 100,
      fnv1a: 'bbbb2222',
      observedRetiredSeq: 5,
      observedRetiredAt: 1_700_000_000_999,
      observedRetiredFates: 'L',
      observedMarkBy: 'dist2',
    })
    const emptyCur = { name: 'child.jsonl', size: -1, fnv1a: '' }
    expect(mergeStagedRef(emptyCur, observedSecond)).toEqual(observedSecond)

    const incompleteObserved = {
      name: 'child.jsonl',
      size: 100,
      fnv1a: '',
      observedRetiredSeq: 1,
      observedRetiredAt: 1_700_000_000_001,
      observedRetiredFates: 'L',
      observedMarkBy: 'dist1',
    }
    const incomingDigestWithReplaces = {
      name: 'child.jsonl',
      size: 100,
      fnv1a: 'bbbb2222',
      replaces: 'old.jsonl',
      rowKeys: ['k1'],
      unreadableLines: ['bad'],
    }
    expect(mergeStagedRef(incompleteObserved, incomingDigestWithReplaces)).toEqual(incompleteObserved)
    expect(
      mergeStagedRef(
        { name: 'child.jsonl', size: 100, fnv1a: 'bbbb2222' },
        { name: 'child.jsonl', size: 100, fnv1a: '', replaces: 'old.jsonl' },
      ),
    ).toEqual({ name: 'child.jsonl', size: 100, fnv1a: 'bbbb2222' })
    expect(
      mergeStagedRef(
        { name: 'child.jsonl', size: 100, fnv1a: 'bbbb2222' },
        { name: 'child.jsonl', size: 100, fnv1a: 'cccc3333', replaces: 'old.jsonl' },
      ),
    ).toEqual({ name: 'child.jsonl', size: 100, fnv1a: 'bbbb2222' })
    expect(
      mergeStagedRef(
        { name: 'child.jsonl', size: -1, fnv1a: 'bbbb2222' },
        {
          name: 'child.jsonl',
          size: 120,
          fnv1a: 'bbbb2222',
          replaces: 'old.jsonl',
          rowKeys: ['k1'],
          unreadableLines: ['bad'],
        },
      ),
    ).toEqual({
      name: 'child.jsonl',
      size: 120,
      fnv1a: 'bbbb2222',
      replaces: 'old.jsonl',
      rowKeys: ['k1'],
      unreadableLines: ['bad'],
    })
    expect(
      mergeStagedRef(
        { name: 'child.jsonl', size: -1, fnv1a: 'bbbb2222' },
        { name: 'child.jsonl', size: 120, fnv1a: 'bbbb2222' },
      ),
    ).toEqual({ name: 'child.jsonl', size: 120, fnv1a: 'bbbb2222' })
    expect(
      mergeStagedRef(
        { name: 'child.jsonl', size: -1, fnv1a: 'bbbb2222' },
        { name: 'child.jsonl', size: 0, fnv1a: 'bbbb2222' },
      ),
    ).toEqual({ name: 'child.jsonl', size: 0, fnv1a: 'bbbb2222' })
  }

  // 2. End-to-end `Writer` verification: duplicate `deliverableRefs` with mismatched digest or a
  // partial-vs-second-mark tuple fail closed on `auto`, while unbound -> observed matching content promotes.
  for (const mergeCase of ['cross-digest-no-graft', 'partial-obs-no-hybrid', 'matching-content-promotes'] as const) {
    const h = makeInteropHarness()
    const tag = `mergeref-${mergeCase}`
    const pN = `retry-20200101T000000001Z-${tag}-p.jsonl`
    const cN = `spill-20200101T000000002Z-${tag}-c.jsonl`
    const cPath = `${PART_DIR}/${cN}`
    const cGen1 = packFiles([dlLine('spill', null, 'MERGE_G1_AAAA', `${pN}#1`)], pN)[0]!
    const cLive = packFiles([dlLine('spill', null, 'MERGE_G2_BBBB', `${pN}#1`)], pN)[0]!
    const cSize = utf8Length(cLive)
    expect(utf8Length(cGen1)).toBe(cSize)

    h.files.set(`${PART_DIR}/${pN}`, '')
    h.files.set(cPath, cLive)
    const deliverableRefs =
      mergeCase === 'cross-digest-no-graft'
        ? [
            { name: cN, size: cSize, fnv1a: fnv1a(cGen1), replaces: cN },
            {
              name: cN,
              size: cSize,
              fnv1a: fnv1a(cLive),
              replaces: cN,
              observedRetiredSeq: 2,
              observedRetiredAt: h.io.now(),
              observedRetiredFates: 'L',
              observedMarkBy: 'm2',
            },
          ]
        : mergeCase === 'partial-obs-no-hybrid'
          ? [
              {
                name: cN,
                size: cSize,
                fnv1a: fnv1a(cGen1),
                replaces: cN,
                observedRetiredSeq: 2,
                observedRetiredFates: 'L',
              },
              {
                name: cN,
                size: cSize,
                fnv1a: fnv1a(cGen1),
                replaces: cN,
                observedRetiredSeq: 2,
                observedRetiredAt: h.io.now(),
                observedRetiredFates: 'L',
                observedMarkBy: 'm2',
              },
            ]
          : [
              { name: cN, size: cSize, fnv1a: fnv1a(cGen1), replaces: cN },
              {
                name: cN,
                size: cSize,
                fnv1a: fnv1a(cGen1),
                replaces: cN,
                observedRetiredSeq: 2,
                observedRetiredAt: h.io.now(),
                observedRetiredFates: 'L',
                observedMarkBy: 'm2',
              },
            ]

    h.store.set(`replayed:v2:${TABLE}/${pN}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: 64,
      waits: true,
      seq: 5,
      files: [cN],
      written: [true],
      adopted: [cN],
      unverifiedAdopted: [cN],
      deliverableRefs,
    })
    h.files.set(
      `${PART_DIR}/outcome-done-m2-${cN}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: cSize,
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry', 'rejected'], 'auto')
    if (mergeCase === 'matching-content-promotes') {
      expect(rAuto.skippedFiles).toBe(0)
      expect(h.count('MERGE_G2_BBBB')).toBe(1)
      expect(h.files.get(cPath)).toBe('')
    } else {
      expect(rAuto.heldFiles).toBe(1)
      expect(h.count('MERGE_G2_BBBB')).toBe(0)
      expect(h.files.get(cPath)).toBe(cLive)
    }
  }
})

test('rolling restart preserves a replaced child while a v2 companion is pending', async () => {
  const h = makeInteropHarness()
  const p = 'spill-20200101T000000001Z-parent.jsonl'
  const c = 'retry-20200101T000000002Z-child.jsonl'
  const parentPath = PART_DIR + '/' + p
  const childPath = PART_DIR + '/' + c
  const v1Key = 'replayed:' + TABLE + '/' + p
  const v2Key = 'replayed:v2:' + TABLE + '/' + p
  const row = dlLine('spill', null, 'PARENT', p + '#0')
  const parent = packFiles([row])[0]!
  const oldChild = packFiles([row, dlLine('retry', null, 'OLD', p + '#1')], p)[0]!
  const newChild = packFiles([dlLine('retry', null, 'NEW_ONLY', p + '#2')], p)[0]!
  const legacy = {size: utf8Length(parent), fates: 'L', reasons: [], refusals: [],
    waits: false, seq: 1, files: [], written: []}
  const exact = {...legacy, sourceFnv1a: fnv1a(parent)}
  h.files.set(parentPath, parent)
  h.files.set(childPath, oldChild)
  h.store.set(v1Key, exact)
  h.setRead(async path => {
    if (path === childPath && h.store.has(v2Key)) throw new Error('child read interrupted')
    return undefined
  })
  await h.newCurrent('interrupted').backfill(['spill'], 'force')
  h.setRead(null)
  const pending = h.store.get(v2Key) as {seq: number; pendingReconcile: {name: string}[]}
  expect(pending.pendingReconcile.map(ref => ref.name)).toEqual([c])
  h.advance(700_000)
  h.files.set(childPath, newChild)
  const put = (name: string, value: unknown) =>
    h.files.set(PART_DIR + '/' + name, sealFile(JSON.stringify(value) + '\n'))
  h.store.set(v1Key, legacy)
  put('outcome-done-013-' + p, {...legacy, seq: 2, retired: true, retiredAt: h.io.now()})
  put('outcome2-' + p, {...exact, seq: pending.seq})
  await h.newCurrent('restart').backfill(['spill'], 'auto')
  await h.newCurrent('next').backfill(['spill', 'retry'], 'auto')
  const sent = h.count('NEW_ONLY')
  const recoverable = h.liveDataFiles().some(path => h.files.get(path)?.includes('NEW_ONLY'))
  expect(sent === 1 || recoverable).toBe(true)
})

test('interop: rolling-restart all-landed shortcut inspects all v2 store and both companion files and fails closed on unresolved work, metadata, fate disagreement, digestless v2, or I/O errors', async () => {
  for (const variant of [
    'companion1-pending',
    'companion2-pending',
    'companion2-backup',
    'companion2-fates-mismatch',
    'companion2-io-error',
    'companion1-digestless-pending',
    'companion2-skipped-keys',
    'companion2-accounted-keys',
    'companion2-attempts',
    'companion2-landed-keys',
    'companion2-supersedesv1-mismatch',
    'v2-store-all-landed-fates-count-mismatch',
    'v2-companion2-all-landed-fates-count-mismatch',
    'v1-companion2-all-landed-fates-count-mismatch',
  ] as const) {
    const h = makeInteropHarness()
    const tag = `rr-allv2-${variant}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const childPath = `${PART_DIR}/${c}`
    const v1Key = `replayed:${TABLE}/${p}`
    const v2Key = `replayed:v2:${TABLE}/${p}`
    const pRow = dlLine('spill', null, `P_${tag}`, `${p}#0`)
    const parent =
      variant.endsWith('all-landed-fates-count-mismatch')
        ? packFiles([pRow, dlLine('spill', null, `P2_${tag}`, `${p}#1`)])[0]!
        : packFiles([pRow])[0]!
    const newChild = packFiles([dlLine('retry', null, `C_NEW_${tag}`, `${p}#2`)], p)[0]!
    const legacy = {
      size: utf8Length(parent),
      fates: variant.endsWith('all-landed-fates-count-mismatch') ? 'LL' : 'L',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 1,
      files: [],
      written: [],
    }
    const exact = { ...legacy, sourceFnv1a: fnv1a(parent) }
    h.files.set(parentPath, parent)
    h.store.set(v1Key, legacy)
    const put = (name: string, value: unknown) =>
      h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))
    put(`outcome-done-013-${p}`, { ...legacy, seq: 2, retired: true, retiredAt: h.io.now() })

    // Store slot holds the empty all-landed v2 plan at `seq: 4`, while one of the two v2
    // companion files (`outcome2-` or `outcome2-b-`) carries unresolved work, digest-less v2
    // state, metadata (`skippedRowKeys` / `accountedKeys` / `attempts` / `landedRowKeys` /
    // `supersedesV1`), disagreeing fates, or fails to read.
    h.store.set(v2Key, { ...exact, seq: 4 })
    if (variant === 'companion1-pending') {
      put(`outcome2-${p}`, {
        ...exact,
        seq: 3,
        waits: true,
        pendingReconcile: [{ name: c, size: utf8Length(newChild), fnv1a: fnv1a(newChild) }],
      })
    } else if (variant === 'companion2-pending') {
      put(`outcome2-${p}`, { ...exact, seq: 4 })
      put(`outcome2-b-${p}`, {
        ...exact,
        seq: 3,
        waits: true,
        pendingReconcile: [{ name: c, size: utf8Length(newChild), fnv1a: fnv1a(newChild) }],
      })
    } else if (variant === 'companion2-backup') {
      put(`outcome2-b-${p}`, {
        ...exact,
        seq: 4,
        backupFiles: [{ name: c, size: utf8Length(newChild), fnv1a: fnv1a(newChild), replaces: c, replacesSize: utf8Length(newChild) }],
      })
    } else if (variant === 'companion2-fates-mismatch') {
      put(`outcome2-b-${p}`, {
        ...exact,
        fates: 'W',
        waits: true,
        seq: 4,
      })
    } else if (variant === 'companion1-digestless-pending') {
      put(`outcome2-${p}`, {
        ...legacy,
        seq: 3,
        waits: true,
        pendingReconcile: [{ name: c, size: utf8Length(newChild), fnv1a: fnv1a(newChild) }],
      })
    } else if (variant === 'companion2-skipped-keys') {
      put(`outcome2-b-${p}`, {
        ...exact,
        seq: 3,
        skippedRowKeys: [`key:${TABLE}\0${p}#0`],
      })
    } else if (variant === 'companion2-accounted-keys') {
      put(`outcome2-b-${p}`, {
        ...exact,
        seq: 3,
        emitRetiredAccountedKeys: true,
        accountedKeys: [`key:${TABLE}\0${p}#0`],
      })
    } else if (variant === 'companion2-attempts') {
      put(`outcome2-b-${p}`, {
        ...exact,
        seq: 3,
        attempt: 'att-1',
        attempts: ['att-1'],
      })
    } else if (variant === 'companion2-landed-keys') {
      put(`outcome2-b-${p}`, {
        ...exact,
        seq: 3,
        landedRowKeys: [`key:${TABLE}\0${p}#0`],
      })
    } else if (variant === 'companion2-supersedesv1-mismatch') {
      put(`outcome2-b-${p}`, {
        ...exact,
        seq: 3,
        supersedesV1: { size: utf8Length(parent), seq: 99, fates: 'L', files: [] },
      })
    } else if (variant === 'v2-store-all-landed-fates-count-mismatch') {
      h.store.set(v2Key, { ...exact, fates: 'L', waits: false, seq: 4 })
    } else if (variant === 'v2-companion2-all-landed-fates-count-mismatch') {
      put(`outcome2-b-${p}`, { ...exact, fates: 'L', waits: false, seq: 3 })
    } else if (variant === 'v1-companion2-all-landed-fates-count-mismatch') {
      put(`outcome-b-${p}`, { ...legacy, fates: 'L', waits: false, seq: 1 })
    } else {
      put(`outcome2-b-${p}`, { ...exact, seq: 4 })
      h.setRead(async path => {
        if (path === `${PART_DIR}/outcome2-b-${p}`) throw new Error('EIO reading second v2 companion')
        return undefined
      })
    }

    const rAlone = await h.newCurrent(`cur-${tag}-alone`).backfill(['spill'], 'auto')
    expect(rAlone.skippedFiles).toBe(1)
    expect(h.files.get(parentPath)).toBe(parent)

    h.files.set(childPath, newChild)
    const r1 = await h.newCurrent(`cur-${tag}-restart`).backfill(['spill'], 'auto')
    const r2 = await h.newCurrent(`cur-${tag}-next`).backfill(['spill', 'retry'], 'auto')
    expect(r1.skippedFiles).toBe(1)
    expect(r2.skippedFiles > 0).toBe(true)
    expect(h.files.get(parentPath)).toBe(parent)
    const sent = h.count(`C_NEW_${tag}`)
    const recoverable = h.liveDataFiles().some(path => h.files.get(path)?.includes(`C_NEW_${tag}`))
    expect(sent === 1 || recoverable).toBe(true)
  }
})

test('interop: rolling-restart shortcut holds when an earlier parent generation v2 checkpoint protects a live child', async () => {
  for (const genCase of ['diff-size-store', 'equal-size-diff-digest-companion2'] as const) {
    const h = makeInteropHarness()
    const tag = `rr-prevgen-${genCase}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const childPath = `${PART_DIR}/${c}`
    const v1Key = `replayed:${TABLE}/${p}`
    const v2Key = `replayed:v2:${TABLE}/${p}`
    const pRow1 = dlLine('spill', null, `PREV_P1_${tag}`, `${p}#0`)
    const gen1P = packFiles([pRow1])[0]!
    const gen2P =
      genCase === 'diff-size-store'
        ? packFiles([dlLine('spill', null, `PREV_P2_LONGER_BYTES_${tag}`, `${p}#0`)])[0]!
        : packFiles([dlLine('spill', null, `PREV_P2_${tag}`, `${p}#0`)])[0]!
    if (genCase === 'diff-size-store') expect(utf8Length(gen2P)).not.toBe(utf8Length(gen1P))
    else expect(utf8Length(gen2P)).toBe(utf8Length(gen1P))
    const cGen1 = packFiles([pRow1, dlLine('retry', null, `GEN1_CHILD_${tag}`, `${p}#1`)], p)[0]!
    const cT = packFiles([dlLine('retry', null, 'LANDED', `${p}#0`), dlLine('retry', null, 'EXTRA', `${p}#1`)], p)[0]!
    expect(utf8Length(cT)).not.toBe(utf8Length(cGen1))

    h.files.set(parentPath, gen1P)
    h.files.set(childPath, cGen1)
    h.store.set(v1Key, {
      size: utf8Length(gen1P),
      sourceFnv1a: fnv1a(gen1P),
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 1,
      files: [],
      written: [],
    })
    h.setRead(async path => {
      if (path === childPath && h.store.has(v2Key)) throw new Error('EIO interrupting gen1 child reconcile')
      return undefined
    })
    await h.newCurrent(`cur-${tag}-gen1-int`).backfill(['spill'], 'force')
    h.setRead(null)
    const gen1V2 = h.store.get(v2Key) as { pendingReconcile?: { name: string }[] } | undefined
    expect(gen1V2?.pendingReconcile?.map(r => r.name)).toEqual([c])

    // Gen 2 parent (`gen2P`) and new child (`cT`) arrive; legacy 0.1.3 delivers `cT` once (insertId `""`)
    // under a temporary lease on `p`, fails to truncate `c`, and later finishes `gen2P` via 0.1.3 while
    // gen1's v2 `pendingReconcile` checkpoint still sits in the other v2 slot.
    const put = (name: string, value: unknown) =>
      h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))
    h.files.set(parentPath, gen2P)
    h.files.set(childPath, cT)
    const pLeaseKey = `lease:${TABLE}/${p}`
    h.store.set(pLeaseKey, { by: 'other', until: h.io.now() + 60_000 })
    h.setWrite(async (path, txt) => {
      if (path === childPath && txt === '') throw new Error('EIO before 0.1.3 child truncate')
      return undefined
    })
    await h.newDist(`dist-${tag}`).backfill(['retry'], 'auto')
    h.store.delete(pLeaseKey)
    h.setWrite(null)
    expect(h.count('LANDED')).toBe(1)
    expect(h.count('EXTRA')).toBe(1)

    const leg2 = {
      size: utf8Length(gen2P),
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 1,
      files: [],
      written: [],
    }
    const exact2 = { ...leg2, sourceFnv1a: fnv1a(gen2P) }
    h.store.set(v1Key, leg2)
    put(`outcome-done-013-${p}`, { ...leg2, seq: 2, retired: true, retiredAt: h.io.now() })
    if (genCase === 'equal-size-diff-digest-companion2') {
      put(`outcome2-b-${p}`, gen1V2)
      h.store.set(v2Key, { ...exact2, seq: 1 })
    } else {
      put(`outcome2-${p}`, { ...exact2, seq: 1 })
    }

    // Isolate the older generation's v2 checkpoint on its own (no child, backup,
    // `stagedFor` guard, or prior sending marker on disk) so this assertion proves
    // `v2OtherGenClean` alone holds `p` in `'conflict'`.
    const hAlone = makeInteropHarness()
    const putAlone = (name: string, value: unknown) =>
      hAlone.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))
    hAlone.files.set(parentPath, gen2P)
    hAlone.store.set(v1Key, leg2)
    putAlone(`outcome-done-013-${p}`, { ...leg2, seq: 2, retired: true, retiredAt: hAlone.io.now() })
    if (genCase === 'equal-size-diff-digest-companion2') {
      putAlone(`outcome2-b-${p}`, gen1V2)
      hAlone.store.set(v2Key, { ...exact2, seq: 1 })
    } else {
      hAlone.store.set(v2Key, gen1V2)
      putAlone(`outcome2-${p}`, { ...exact2, seq: 1 })
    }
    const rAlone = await hAlone.newCurrent(`cur-${tag}-alone`).backfill(['spill'], 'auto')
    expect(rAlone.skippedFiles).toBe(1)
    expect(rAlone.held ?? '').toContain('conflict')
    expect(hAlone.files.get(parentPath)).toBe(gen2P)

    // Subsequent `0.1.4` `auto` scans with `cT` on disk MUST also keep `'conflict'` on `p`
    // and NEVER emit duplicate `LANDED` or `EXTRA`.
    const r1 = await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill'], 'auto')
    const r2 = await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry'], 'auto')
    expect(r1.skippedFiles).toBe(1)
    expect(r2.skippedFiles > 0).toBe(true)
    expect(h.files.get(parentPath)).toBe(gen2P)
    expect(h.count('LANDED')).toBe(1)
    expect(h.count('EXTRA')).toBe(1)
    expect(h.files.get(childPath)).toBe(cT)
  }
})

test('interop: rolling-restart shortcut holds when a corroborating v1 record coexists with a contradictory v1 retry plan', async () => {
  for (const companionFile of ['outcome', 'outcome-b'] as const) {
    const h = makeInteropHarness()
    const tag = `rr-v1contra-${companionFile}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const childPath = `${PART_DIR}/${c}`
    const pT = packFiles([dlLine('spill', null, `V1C_P_${tag}`, `${p}#0`)])[0]!
    const cT = packFiles([dlLine('retry', null, 'LANDED_ONCE', `${p}#1`)], p)[0]!
    h.files.set(parentPath, pT)
    const put = (name: string, value: unknown) =>
      h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))
    const legL = {
      size: utf8Length(pT),
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 1,
      files: [],
      written: [],
    }
    // Store holds corroborating `L` (`files: []`), while a companion v1 file holds a
    // contradictory `W` retry plan naming `c` as written.
    h.store.set(`replayed:${TABLE}/${p}`, legL)
    put(`${companionFile}-${p}`, {
      size: utf8Length(pT),
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: true,
      seq: 1,
      files: [c],
      written: [true],
    })
    put(`outcome-done-013-${p}`, { ...legL, seq: 2, retired: true, retiredAt: h.io.now() })
    h.store.set(`replayed:v2:${TABLE}/${p}`, { ...legL, sourceFnv1a: fnv1a(pT), seq: 1 })

    const rAlone = await h.newCurrent(`cur-${tag}-alone`).backfill(['spill'], 'auto')
    expect(rAlone.skippedFiles).toBe(1)
    expect(h.files.get(parentPath)).toBe(pT)

    h.files.set(childPath, cT)
    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry'], 'auto')
    expect(rAuto.skippedFiles).toBe(2)
    expect(h.files.get(parentPath)).toBe(pT)
    expect(h.files.get(childPath)).toBe(cT)
    expect(h.count('LANDED_ONCE')).toBe(0)
  }
})

test('interop: rolling-restart shortcut fails closed on 0-byte torn v1 and v2 companion files across both slots', async () => {
  for (const companionPrefix of ['outcome', 'outcome-b', 'outcome2', 'outcome2-b'] as const) {
    const h = makeInteropHarness()
    const tag = `rr-zerotorn-${companionPrefix}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const childPath = `${PART_DIR}/${c}`
    const pT = packFiles([dlLine('spill', null, `ZT_P_${tag}`, `${p}#0`)])[0]!
    const cT = packFiles([dlLine('retry', null, `ZT_UNSENT_${tag}`, `${p}#1`)], p)[0]!
    h.files.set(parentPath, pT)
    const put = (name: string, value: unknown) =>
      h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))
    const leg = {
      size: utf8Length(pT),
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 1,
      files: [],
      written: [],
    }
    const exact = { ...leg, sourceFnv1a: fnv1a(pT) }
    h.store.set(`replayed:${TABLE}/${p}`, leg)
    put(`outcome-done-013-${p}`, { ...leg, seq: 2, retired: true, retiredAt: h.io.now() })
    h.store.set(`replayed:v2:${TABLE}/${p}`, { ...exact, seq: 1 })
    if (companionPrefix.startsWith('outcome2')) {
      h.files.set(`${PART_DIR}/${companionPrefix}-${p}`, '')
    } else {
      put(`outcome2-${p}`, { ...exact, seq: 1 })
      h.files.set(`${PART_DIR}/${companionPrefix}-${p}`, '')
    }

    const rAlone = await h.newCurrent(`cur-${tag}-alone`).backfill(['spill'], 'auto')
    expect(rAlone.skippedFiles).toBe(1)
    expect(h.files.get(parentPath)).toBe(pT)

    h.files.set(childPath, cT)
    const r1 = await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill'], 'auto')
    const r2 = await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry'], 'auto')
    expect(r1.skippedFiles).toBe(1)
    expect(r2.skippedFiles).toBe(2)
    expect(h.files.get(parentPath)).toBe(pT)
    expect(h.files.get(childPath)).toBe(cT)
    expect(h.count(`ZT_UNSENT_${tag}`)).toBe(0)
  }
})

test('interop: rolling-restart shortcut returns single-snapshot verified v2 record without TOCTOU drift', async () => {
  const h = makeInteropHarness()
  const tag = 'rr-v2-toctou'
  const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
  const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
  const parentPath = `${PART_DIR}/${p}`
  const pT = packFiles([dlLine('spill', null, `TCT_P_${tag}`, `${p}#0`)])[0]!
  const cT = packFiles([dlLine('retry', null, `TCT_C_${tag}`, `${p}#1`)], p)[0]!
  h.files.set(parentPath, pT)
  const leg = {
    size: utf8Length(pT),
    fates: 'L',
    reasons: [],
    refusals: [],
    waits: false,
    seq: 1,
    files: [],
    written: [],
  }
  const exact = { ...leg, sourceFnv1a: fnv1a(pT) }
  const v1Key = `replayed:${TABLE}/${p}`
  const v2Key = `replayed:v2:${TABLE}/${p}`
  h.store.set(v1Key, leg)
  h.files.set(`${PART_DIR}/outcome-done-013-${p}`, sealFile(`${JSON.stringify({ ...leg, seq: 2, retired: true, retiredAt: h.io.now() })}\n`))
  h.store.set(v2Key, { ...exact, seq: 4 })
  h.files.set(`${PART_DIR}/outcome2-${p}`, sealFile(`${JSON.stringify({ ...exact, seq: 3 })}\n`))

  let v2StoreReads = 0
  h.setStoreGet(async key => {
    if (key === v2Key) {
      v2StoreReads += 1
      if (v2StoreReads === 2) {
        h.store.set(v2Key, {
          ...exact,
          seq: 5,
          fates: 'LW',
          waits: true,
          pendingReconcile: [{ name: c, size: utf8Length(cT), fnv1a: fnv1a(cT) }],
        })
      }
    }
  })

  const cur = h.newCurrent(`cur-${tag}`)
  const reader = cur as unknown as {
    readLiveJournal: (
      path: string,
      source: {
        dir: string
        name: string
        kind: 'spill' | 'retry' | 'rejected'
        size: number
        recordKey: string
        recordFiles: readonly string[]
        v2RecordKey: string
        v2RecordFiles: readonly string[]
        live: boolean
      },
    ) => Promise<{
      found?: { journal?: { seq?: number; fates?: string; waits?: boolean; pendingReconcile?: unknown[] }; filed?: boolean; v2?: boolean }
    }>
  }
  const res = await reader.readLiveJournal(parentPath, {
    dir: PART_DIR,
    name: p,
    kind: 'spill',
    size: utf8Length(pT),
    recordKey: v1Key,
    recordFiles: [`${PART_DIR}/outcome-${p}`, `${PART_DIR}/outcome-b-${p}`],
    v2RecordKey: v2Key,
    v2RecordFiles: [`${PART_DIR}/outcome2-${p}`, `${PART_DIR}/outcome2-b-${p}`],
    live: true,
  })
  expect(v2StoreReads).toBe(1)
  expect(res.found?.v2).toBe(true)
  expect(res.found?.journal?.seq).toBe(4)
  expect(res.found?.journal?.fates).toBe('L')
  expect(res.found?.journal?.waits).toBe(false)
  expect(res.found?.journal?.pendingReconcile).toBeUndefined()
})

test('interop: rolling-restart shortcut fails closed when ignoreSuperseded suppresses a retired legacyResumed v2 half', async () => {
  for (const retiredIn of [
    'store',
    'file',
    'store-file-merged-seq',
    'companion-pingpong',
    'equal-seq-tie',
    'newer-live-above-superseded',
  ] as const) {
    const h = makeInteropHarness()
    const tag = `rr-unmask-${retiredIn}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const pT = packFiles([dlLine('spill', null, `UNMASK_P_${tag}`, `${p}#0`)])[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    h.files.set(parentPath, pT)
    const leg = {
      size: pSize,
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 1,
      files: [],
      written: [],
    }
    const v1Key = `replayed:${TABLE}/${p}`
    const v2Key = `replayed:v2:${TABLE}/${p}`
    const done013 = { ...leg, seq: 2, retired: true, retiredAt: h.io.now() }
    h.store.set(v1Key, leg)
    h.files.set(`${PART_DIR}/outcome-done-013-${p}`, sealFile(`${JSON.stringify(done013)}\n`))

    const retiredV2 = {
      size: pSize,
      sourceFnv1a: pDigest,
      seq: 2,
      retired: true,
      legacyResumed: true,
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      files: [],
      written: [],
    }
    const unretiredHalf = {
      size: pSize,
      sourceFnv1a: pDigest,
      seq:
        retiredIn === 'newer-live-above-superseded'
          ? 3
          : retiredIn === 'store-file-merged-seq' || retiredIn === 'equal-seq-tie'
            ? 2
            : 1,
      retired: false,
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      files: [],
      written: [],
    }
    if (retiredIn === 'store') {
      h.store.set(v2Key, retiredV2)
      h.files.set(`${PART_DIR}/outcome2-${p}`, sealFile(`${JSON.stringify(unretiredHalf)}\n`))
    } else if (retiredIn === 'file') {
      h.store.set(v2Key, unretiredHalf)
      h.files.set(`${PART_DIR}/outcome2-${p}`, sealFile(`${JSON.stringify(retiredV2)}\n`))
    } else if (retiredIn === 'store-file-merged-seq') {
      h.store.set(v2Key, { ...retiredV2, seq: 1 })
      h.files.set(`${PART_DIR}/outcome2-${p}`, sealFile(`${JSON.stringify(unretiredHalf)}\n`))
    } else if (retiredIn === 'companion-pingpong') {
      h.files.set(`${PART_DIR}/outcome2-${p}`, sealFile(`${JSON.stringify(retiredV2)}\n`))
      h.files.set(`${PART_DIR}/outcome2-b-${p}`, sealFile(`${JSON.stringify(unretiredHalf)}\n`))
    } else if (retiredIn === 'equal-seq-tie') {
      h.files.set(`${PART_DIR}/outcome2-${p}`, sealFile(`${JSON.stringify(unretiredHalf)}\n`))
      h.files.set(`${PART_DIR}/outcome2-b-${p}`, sealFile(`${JSON.stringify(retiredV2)}\n`))
    } else {
      h.files.set(`${PART_DIR}/outcome2-b-${p}`, sealFile(`${JSON.stringify(retiredV2)}\n`))
      h.files.set(`${PART_DIR}/outcome2-${p}`, sealFile(`${JSON.stringify(unretiredHalf)}\n`))
    }

    const cur = h.newCurrent(`cur-${tag}`)
    const reader = cur as unknown as {
      readLiveJournal: (
        path: string,
        source: {
          dir: string
          name: string
          kind: 'spill' | 'retry' | 'rejected'
          size: number
          recordKey: string
          recordFiles: readonly string[]
          v2RecordKey: string
          v2RecordFiles: readonly string[]
          live: boolean
        },
        held?: undefined,
        prefetched?: { journal: unknown; filed: boolean },
        ignoreSuperseded?: unknown,
      ) => Promise<{
        found?: { journal?: { seq?: number; retired?: boolean }; v2?: boolean } | 'conflict'
        supersededConflictDone?: { seq?: number }
        supersededConflictV2?: { seq?: number; retired?: boolean; legacyResumed?: boolean }
      }>
    }
    const res = await reader.readLiveJournal(
      parentPath,
      {
        dir: PART_DIR,
        name: p,
        kind: 'spill',
        size: pSize,
        recordKey: v1Key,
        recordFiles: [`${PART_DIR}/outcome-${p}`, `${PART_DIR}/outcome-b-${p}`],
        v2RecordKey: v2Key,
        v2RecordFiles: [`${PART_DIR}/outcome2-${p}`, `${PART_DIR}/outcome2-b-${p}`],
        live: true,
      },
      undefined,
      { journal: done013, filed: true },
      retiredV2,
    )
    if (retiredIn === 'newer-live-above-superseded') {
      expect(typeof res.found === 'object' && res.found !== null).toBe(true)
      const f = res.found as { journal?: { seq?: number; retired?: boolean }; v2?: boolean }
      expect(f.v2).toBe(true)
      expect(f.journal?.seq).toBe(3)
      expect(f.journal?.retired).toBe(false)
    } else {
      expect(res.found).toBe('conflict')
      expect(res.supersededConflictDone?.seq).toBe(2)
      expect(res.supersededConflictV2?.retired).toBe(true)
      expect(res.supersededConflictV2?.legacyResumed).toBe(true)
    }
  }
})

test('interop: rolling-restart shortcut blocks retirement and parentFate go when a live sealed child references the parent, and fails closed on torn child or listDir error', async () => {
  // 1. Parent processed first with an unlisted live sealed child: must hold in conflict
  // (never truncate unsent child), then force delivers the unsent row once.
  {
    const h = makeInteropHarness()
    const tag = 'rr-livechild-fm1'
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const childPath = `${PART_DIR}/${c}`
    const pT = packFiles([dlLine('spill', null, `LC1_LANDED_${tag}`, `${p}#0`)])[0]!
    const cT = packFiles([dlLine('retry', null, `LC1_UNSENT_${tag}`, `${p}#1`)], p)[0]!
    h.files.set(parentPath, pT)
    h.files.set(childPath, cT)
    const leg = {
      size: utf8Length(pT),
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 1,
      files: [],
      written: [],
    }
    h.store.set(`replayed:${TABLE}/${p}`, leg)
    h.files.set(`${PART_DIR}/outcome-done-013-${p}`, sealFile(`${JSON.stringify({ ...leg, seq: 2, retired: true, retiredAt: h.io.now() })}\n`))
    h.store.set(`replayed:v2:${TABLE}/${p}`, { ...leg, sourceFnv1a: fnv1a(pT), seq: 1 })

    const r1 = await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill'], 'auto')
    const r2 = await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry'], 'auto')
    expect(r1.skippedFiles).toBe(1)
    expect(r2.skippedFiles).toBe(2)
    expect(h.files.get(parentPath)).toBe(pT)
    expect(h.files.get(childPath)).toBe(cT)
    expect(h.count(`LC1_UNSENT_${tag}`)).toBe(0)

    await h.newCurrent(`cur-${tag}-force`).backfill(['spill', 'retry'], 'force')
    expect(h.count(`LC1_UNSENT_${tag}`)).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }

  // 2. Peer holds parent lease with an unlisted leftover child: parentFate must wait
  // rather than returning 'go' and re-delivering an already-landed row.
  {
    const h = makeInteropHarness()
    const tag = 'rr-livechild-fm2'
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const childPath = `${PART_DIR}/${c}`
    const pT = packFiles([dlLine('spill', null, `LC2_ALREADY_${tag}`, `${p}#0`)])[0]!
    const cT = packFiles([dlLine('retry', null, `LC2_ALREADY_${tag}`, `${p}#0`)], p)[0]!
    h.files.set(parentPath, pT)
    h.files.set(childPath, cT)
    const leg = {
      size: utf8Length(pT),
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 1,
      files: [],
      written: [],
    }
    h.store.set(`replayed:${TABLE}/${p}`, leg)
    h.files.set(`${PART_DIR}/outcome-done-013-${p}`, sealFile(`${JSON.stringify({ ...leg, seq: 2, retired: true, retiredAt: h.io.now() })}\n`))
    h.store.set(`replayed:v2:${TABLE}/${p}`, { ...leg, sourceFnv1a: fnv1a(pT), seq: 1 })
    h.store.set(`lease:${TABLE}/${p}`, { by: 'peer', holder: 'peerMark', until: h.io.now() + 60_000 })

    await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry'], 'auto')
    expect(h.files.get(parentPath)).toBe(pT)
    expect(h.files.get(childPath)).toBe(cT)
    expect(h.count(`LC2_ALREADY_${tag}`)).toBe(0)
  }

  // 3. Torn/unreadable candidate sibling or listDir failure fails closed; unrelated live siblings still allow clean retirement.
  for (const variant of ['torn-sibling', 'read-error', 'listdir-error', 'unrelated-siblings'] as const) {
    const h = makeInteropHarness()
    const tag = `rr-livechild-${variant}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const sibSpill = `spill-20200101T000000000Z-${tag}-other.jsonl`
    const otherParent = `spill-20200101T000000000Z-${tag}-unrelated-p.jsonl`
    const sibChild = `retry-20200101T000000002Z-${tag}-other-child.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const sibPath = `${PART_DIR}/${sibChild}`
    const pT = packFiles([dlLine('spill', null, `LC3_P_${tag}`, `${p}#0`)])[0]!
    h.files.set(parentPath, pT)
    const leg = {
      size: utf8Length(pT),
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 1,
      files: [],
      written: [],
    }
    h.store.set(`replayed:${TABLE}/${p}`, leg)
    h.files.set(`${PART_DIR}/outcome-done-013-${p}`, sealFile(`${JSON.stringify({ ...leg, seq: 2, retired: true, retiredAt: h.io.now() })}\n`))
    h.store.set(`replayed:v2:${TABLE}/${p}`, { ...leg, sourceFnv1a: fnv1a(pT), seq: 1 })

    if (variant === 'torn-sibling') {
      h.files.set(sibPath, '{"partial":true\n')
    } else if (variant === 'read-error') {
      h.files.set(sibPath, packFiles([dlLine('retry', null, `LC3_READERR_${tag}`, `${otherParent}#0`)], otherParent)[0]!)
      h.setRead(async path => {
        if (path === sibPath) throw new Error('EIO reading sibling seal')
        return undefined
      })
    } else if (variant === 'listdir-error') {
      let calls = 0
      h.setListDir(async () => {
        calls += 1
        if (calls >= 2) throw new Error('EIO listing dir in readLiveJournal')
      })
    } else {
      h.files.set(`${PART_DIR}/${sibSpill}`, packFiles([dlLine('spill', null, `LC3_OTHER_${tag}`, `${sibSpill}#0`)])[0]!)
      h.files.set(sibPath, packFiles([dlLine('retry', null, `LC3_OTHER_C_${tag}`, `${otherParent}#0`)], otherParent)[0]!)
    }

    const cur = h.newCurrent(`cur-${tag}`)
    const reader = cur as unknown as {
      readLiveJournal: (
        path: string,
        source: {
          dir: string
          name: string
          kind: 'spill' | 'retry' | 'rejected'
          size: number
          recordKey: string
          recordFiles: readonly string[]
          v2RecordKey: string
          v2RecordFiles: readonly string[]
          live: boolean
        },
      ) => Promise<{ found?: { journal?: { seq?: number }; v2?: boolean } | 'conflict' }>
    }
    const res = await reader.readLiveJournal(parentPath, {
      dir: PART_DIR,
      name: p,
      kind: 'spill',
      size: utf8Length(pT),
      recordKey: `replayed:${TABLE}/${p}`,
      recordFiles: [`${PART_DIR}/outcome-${p}`, `${PART_DIR}/outcome-b-${p}`],
      v2RecordKey: `replayed:v2:${TABLE}/${p}`,
      v2RecordFiles: [`${PART_DIR}/outcome2-${p}`, `${PART_DIR}/outcome2-b-${p}`],
      live: true,
    })
    if (variant === 'unrelated-siblings') {
      expect(typeof res.found === 'object' && res.found !== null).toBe(true)
      expect((res.found as { v2?: boolean }).v2).toBe(true)
    } else {
      expect(res.found).toBe('conflict')
    }
  }
})

test('interop: zero-byte companion detection still fails closed when io.exists is omitted', async () => {
  for (const companionPrefix of ['outcome', 'outcome2'] as const) {
    const h = makeInteropHarness()
    const tag = `rr-noexists-${companionPrefix}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const childPath = `${PART_DIR}/${c}`
    const pT = packFiles([dlLine('spill', null, `NE_P_${tag}`, `${p}#0`)])[0]!
    const cT = packFiles([dlLine('retry', null, `NE_UNSENT_${tag}`, `${p}#1`)], p)[0]!
    h.files.set(parentPath, pT)
    const put = (name: string, value: unknown) =>
      h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))
    const leg = {
      size: utf8Length(pT),
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 1,
      files: [],
      written: [],
    }
    const exact = { ...leg, sourceFnv1a: fnv1a(pT) }
    h.store.set(`replayed:${TABLE}/${p}`, leg)
    put(`outcome-done-013-${p}`, { ...leg, seq: 2, retired: true, retiredAt: h.io.now() })
    h.store.set(`replayed:v2:${TABLE}/${p}`, { ...exact, seq: 1 })
    if (companionPrefix === 'outcome') {
      put(`outcome2-${p}`, { ...exact, seq: 1 })
    }
    h.files.set(`${PART_DIR}/${companionPrefix}-${p}`, '')

    const { exists: _dropExists, ...baseNoExists } = h.io
    const ioWithoutExists: Io = {
      ...baseNoExists,
      readFile: async path => {
        if (!h.files.has(path)) return ''
        return h.files.get(path) as string
      },
    }
    const writer = new CurrentWriter(ioWithoutExists, () => currentCfg, () => `cur-${tag}`)
    const rAlone = await writer.backfill(['spill'], 'auto')
    expect(rAlone.skippedFiles).toBe(1)
    expect(h.files.get(parentPath)).toBe(pT)

    h.files.set(childPath, cT)
    const rAuto = await writer.backfill(['spill', 'retry'], 'auto')
    expect(rAuto.skippedFiles).toBe(2)
    expect(h.files.get(parentPath)).toBe(pT)
    expect(h.files.get(childPath)).toBe(cT)
    expect(h.count(`NE_UNSENT_${tag}`)).toBe(0)
  }
})

test('interop: rolling-restart shortcut fails closed on stagedFor backup/standalone guards, recent 0-byte siblings, and post-listDir empty readParentInfo', async () => {
  // 1. Live backup whose seal names emptied child C while its guard mark carries `stagedFor: P`
  // must block shortcut retirement of P across repeated auto scans (no duplicate row resend).
  {
    const h = makeInteropHarness()
    const tag = 'rr-staged-backup'
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const b = `retry-20200101T000000002Z-${tag}-child-b1.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const backupPath = `${PART_DIR}/${b}`
    const pT = packFiles([dlLine('spill', null, `SB_LANDED_${tag}`, `${p}#0`)])[0]!
    const cT = packFiles([dlLine('retry', null, `SB_LANDED_${tag}`, `${p}#0`)], p)[0]!
    const bT = packFiles([dlLine('retry', null, `SB_LANDED_${tag}`, `${p}#0`)], c)[0]!
    const pSize = utf8Length(pT)
    h.files.set(parentPath, pT)
    h.files.set(backupPath, bT)
    h.files.set(`${PART_DIR}/${c}`, '')
    h.mtimes.set(`${PART_DIR}/${c}`, h.io.now() - 20 * 60_000)
    h.files.set(
      `${PART_DIR}/outcome-done-guard1g-${b}`,
      sealFile(
        `${JSON.stringify({
          size: utf8Length(bT),
          sending: true,
          by: 'guard1g',
          stagedFor: p,
          stagedForSize: pSize,
          replaces: c,
          backup: true,
          backupForSize: utf8Length(cT),
          backupForFnv1a: fnv1a(cT),
          backupFnv1a: fnv1a(bT),
          attempt: 'att1',
        })}\n`,
      ),
    )
    const leg = { size: pSize, fates: 'L', reasons: [], refusals: [], waits: false, seq: 1, files: [], written: [] }
    h.store.set(`replayed:${TABLE}/${p}`, leg)
    h.files.set(`${PART_DIR}/outcome-done-013-${p}`, sealFile(`${JSON.stringify({ ...leg, seq: 2, retired: true, retiredAt: h.io.now() })}\n`))
    h.store.set(`replayed:v2:${TABLE}/${p}`, { ...leg, sourceFnv1a: fnv1a(pT), seq: 1 })

    const r1 = await h.newCurrent(`cur-${tag}-1`).backfill(['spill', 'retry'], 'auto')
    const r2 = await h.newCurrent(`cur-${tag}-2`).backfill(['spill', 'retry'], 'auto')
    expect(r1.held).toContain('conflict')
    expect(r2.held).toContain('conflict')
    expect(h.files.get(parentPath)).toBe(pT)
    expect(h.files.get(backupPath)).toBe(bT)
    expect(h.count(`SB_LANDED_${tag}`)).toBe(0)
  }

  // 2. Standalone stagedFor replacement, conflicting guards, torn guard mark, recent pre-data companion,
  // recent 0-byte sibling, stale 0-byte sibling, and concurrent readParentInfo `'empty'`.
  for (const mode of [
    'standalone-staged',
    'conflicting-guards',
    'torn-guard',
    'recent-pre-data-guard',
    'recent-empty-sibling',
    'stale-empty-sibling',
    'read-empty-after-stat',
  ] as const) {
    const h = makeInteropHarness()
    const tag = `rr-guard-${mode}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const s = `retry-20200101T000000002Z-${tag}-sib.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const sibPath = `${PART_DIR}/${s}`
    const pT = packFiles([dlLine('spill', null, `GM_P_${tag}`, `${p}#0`)])[0]!
    const sT = packFiles([dlLine('retry', null, `GM_S_${tag}`, `${s}#0`)])[0]!
    const pSize = utf8Length(pT)
    const sSize = utf8Length(sT)
    h.files.set(parentPath, pT)
    const leg = { size: pSize, fates: 'L', reasons: [], refusals: [], waits: false, seq: 1, files: [], written: [] }
    h.store.set(`replayed:${TABLE}/${p}`, leg)
    h.files.set(`${PART_DIR}/outcome-done-013-${p}`, sealFile(`${JSON.stringify({ ...leg, seq: 2, retired: true, retiredAt: h.io.now() })}\n`))
    h.store.set(`replayed:v2:${TABLE}/${p}`, { ...leg, sourceFnv1a: fnv1a(pT), seq: 1 })

    if (mode === 'standalone-staged') {
      h.files.set(sibPath, sT)
      h.files.set(
        `${PART_DIR}/outcome-done-g1g-${s}`,
        sealFile(`${JSON.stringify({ size: sSize, sending: true, by: 'g1g', stagedFor: p, stagedForSize: pSize })}\n`),
      )
    } else if (mode === 'conflicting-guards') {
      h.files.set(sibPath, sT)
      h.files.set(
        `${PART_DIR}/outcome-done-g1g-${s}`,
        sealFile(`${JSON.stringify({ size: sSize, sending: true, by: 'g1g', stagedFor: p, stagedForSize: pSize })}\n`),
      )
      h.files.set(
        `${PART_DIR}/outcome-done-g2g-${s}`,
        sealFile(`${JSON.stringify({ size: sSize, sending: true, by: 'g2g', stagedFor: 'other.jsonl', stagedForSize: 99 })}\n`),
      )
    } else if (mode === 'torn-guard') {
      h.files.set(sibPath, sT)
      h.files.set(`${PART_DIR}/outcome-done-g1g-${s}`, '{"size":10,"sending":true')
    } else if (mode === 'recent-pre-data-guard') {
      h.files.set(
        `${PART_DIR}/outcome-done-g1g-${s}`,
        sealFile(`${JSON.stringify({ size: sSize, sending: true, by: 'g1g', stagedFor: p, stagedForSize: pSize })}\n`),
      )
    } else if (mode === 'recent-empty-sibling') {
      h.files.set(sibPath, '')
    } else if (mode === 'stale-empty-sibling') {
      h.files.set(sibPath, '')
      h.mtimes.set(sibPath, h.io.now() - 20 * 60_000)
    } else {
      h.files.set(sibPath, sT)
      h.setRead(async path => (path === sibPath ? '' : undefined))
    }

    const cur = h.newCurrent(`cur-${tag}`)
    const reader = cur as unknown as {
      readLiveJournal: (
        path: string,
        source: {
          dir: string
          name: string
          kind: 'spill' | 'retry' | 'rejected'
          size: number
          recordKey: string
          recordFiles: readonly string[]
          v2RecordKey: string
          v2RecordFiles: readonly string[]
          live: boolean
        },
      ) => Promise<{ found?: { v2?: boolean } | 'conflict' }>
    }
    const res = await reader.readLiveJournal(parentPath, {
      dir: PART_DIR,
      name: p,
      kind: 'spill',
      size: pSize,
      recordKey: `replayed:${TABLE}/${p}`,
      recordFiles: [`${PART_DIR}/outcome-${p}`, `${PART_DIR}/outcome-b-${p}`],
      v2RecordKey: `replayed:v2:${TABLE}/${p}`,
      v2RecordFiles: [`${PART_DIR}/outcome2-${p}`, `${PART_DIR}/outcome2-b-${p}`],
      live: true,
    })
    if (mode === 'stale-empty-sibling') {
      expect(typeof res.found === 'object' && res.found !== null).toBe(true)
      expect((res.found as { v2?: boolean }).v2).toBe(true)
    } else {
      expect(res.found).toBe('conflict')
    }
  }
})

test('interop: readParentInfo empty after size>0 fails closed in force discovery, guard placement, torn markDone, and unowned child check', async () => {
  // 1. discoverLiveChildrenForForce returns null when candidate child returns '' on readParentInfo.
  {
    const h = makeInteropHarness()
    const tag = 'empty-read-force-disc'
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const pT = packFiles([dlLine('spill', null, `EM_P_${tag}`)])[0]!
    const cT = packFiles([dlLine('retry', null, `EM_C_${tag}`)], p)[0]!
    const pSize = utf8Length(pT)
    h.files.set(`${PART_DIR}/${p}`, pT)
    h.files.set(`${PART_DIR}/${c}`, cT)
    h.store.set(`replayed:v2:${TABLE}/${p}`, {
      size: pSize,
      sourceFnv1a: fnv1a(pT),
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: true,
      seq: 1,
      files: [c],
      written: [true],
    })
    h.setRead(async path => (path === `${PART_DIR}/${c}` ? '' : undefined))

    const writer = h.newCurrent(`cur-${tag}`) as unknown as {
      discoverLiveChildrenForForce: (
        source: {
          dir: string
          name: string
          kind: 'spill' | 'retry' | 'rejected'
          size: number
          recordKey: string
          recordFiles: readonly string[]
          v2RecordKey: string
          v2RecordFiles: readonly string[]
          live: boolean
        },
        c: typeof currentCfg,
        parentIndex?: unknown,
        includeUnreferencedChildren?: boolean,
      ) => Promise<unknown>
    }
    const discovered = await writer.discoverLiveChildrenForForce(
      {
        dir: PART_DIR,
        name: p,
        kind: 'spill',
        size: pSize,
        recordKey: `replayed:${TABLE}/${p}`,
        recordFiles: [`${PART_DIR}/outcome-${p}`, `${PART_DIR}/outcome-b-${p}`],
        v2RecordKey: `replayed:v2:${TABLE}/${p}`,
        v2RecordFiles: [`${PART_DIR}/outcome2-${p}`, `${PART_DIR}/outcome2-b-${p}`],
        live: true,
      },
      currentCfg,
      undefined,
      false,
    )
    expect(discovered).toBeNull()

    // With no v2 shortcut (fresh parent force dispatch), discoverLiveChildrenForForce(..., true)
    // sees c returning '' on readParentInfo and fails closed with report.error before HTTP dispatch.
    h.store.delete(`replayed:v2:${TABLE}/${p}`)
    const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['spill'], 'force')
    expect(rForce.error ?? '').toContain('could not inspect live children')
    expect(h.files.get(`${PART_DIR}/${p}`)).toBe(pT)
    expect(h.count(`EM_P_${tag}`)).toBe(0)
  }

  // 2a. Sibling returning '' during pre-dispatch backup staging holds with rForce.held and keeps P intact.
  {
    const h = makeInteropHarness()
    const tag = 'empty-read-staging'
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const s = `retry-20200101T000000002Z-${tag}-sib.jsonl`
    const pT = packFiles([dlLine('spill', null, `EMU_P_${tag}`)])[0]!
    const sT = packFiles([dlLine('retry', null, `EMU_S_${tag}`)], p)[0]!
    h.files.set(`${PART_DIR}/${p}`, pT)
    h.files.set(`${PART_DIR}/${s}`, sT)
    h.files.set(`${PART_DIR}/outcome2-${p}`, '{"notValid":')
    let sReads = 0
    h.setRead(async path => {
      if (path !== `${PART_DIR}/${s}`) return undefined
      sReads += 1
      return sReads >= 2 ? '' : undefined
    })
    const rForce = await h.newCurrent(`cur-${tag}`).backfill(['spill'], 'force')
    expect(rForce.held ?? '').toContain('changed while staging backups')
    expect(h.files.get(`${PART_DIR}/${p}`)).toBe(pT)
  }

  // 2b. Guard placement (`addToGuardTargetsIfEligible`) on a resumed v2 checkpoint with adopted `s`:
  // returning '' strictly on the guard-placement `readParentInfo` read (while later reads in
  // `stageChildBackups` return full `sT`) must fail closed and keep P intact.
  {
    const h = makeInteropHarness()
    const tag = 'empty-read-guard-v2'
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const s = `retry-20200101T000000002Z-${tag}-sib.jsonl`
    const pT = packFiles([dlLine('spill', null, `EMG_P_${tag}`)])[0]!
    const sT = packFiles([dlLine('retry', null, `EMG_S_${tag}`)], p)[0]!
    const pSize = utf8Length(pT)
    h.files.set(`${PART_DIR}/${p}`, pT)
    h.files.set(`${PART_DIR}/${s}`, sT)
    h.store.set(`replayed:v2:${TABLE}/${p}`, {
      size: pSize,
      sourceFnv1a: fnv1a(pT),
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: true,
      seq: 1,
      files: [s],
      written: [true],
      adopted: [s],
    })
    let sReads = 0
    h.setRead(async path => {
      if (path !== `${PART_DIR}/${s}`) return undefined
      sReads += 1
      return sReads === 1 ? '' : undefined
    })
    const cur = h.newCurrent(`cur-${tag}`)
    const rForce = await cur.backfill(['spill'], 'force')
    const status = (cur as unknown as { lastError?: { message: string } }).lastError
    expect(sReads).toBe(1)
    expect(rForce.held).toBeNull()
    expect(status?.message ?? '').toContain(`could not inspect parent header for child ${s}`)
    expect(h.files.get(`${PART_DIR}/${p}`)).toBe(pT)
  }

  // 2c. Fresh `force` where pre-dispatch backup staging reads `s` normally (full `sT`), a late
  // child `s2` (named in the prior v1 store record) arrives during HTTP dispatch, `classifyChild`
  // reads `s2` normally (reads 1-2, bypassing `parentIndex`), and `addToGuardTargetsIfEligible`
  // observes '' strictly on read 3 (while reads >= 4 return `s2T`): guard placement must fail
  // closed and keep P intact.
  {
    const h = makeInteropHarness()
    const tag = 'empty-read-guard-fresh'
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const s = `retry-20200101T000000002Z-${tag}-sib.jsonl`
    const s2 = `retry-20200101T000000003Z-${tag}-late.jsonl`
    const pT = packFiles([dlLine('spill', null, `EMGF_P_${tag}`)])[0]!
    const sT = packFiles([dlLine('retry', null, `EMGF_S_${tag}`)], p)[0]!
    const s2T = packFiles([dlLine('retry', null, `EMGF_S2_${tag}`)], p)[0]!
    h.files.set(`${PART_DIR}/${p}`, pT)
    h.files.set(`${PART_DIR}/${s}`, sT)
    h.store.set(`replayed:${TABLE}/${p}`, {
      size: utf8Length(pT),
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: true,
      seq: 1,
      files: [s2],
      written: [true],
    })
    h.store.set(`replayed:v2:${TABLE}/${p}`, {
      size: utf8Length(pT),
      sourceFnv1a: fnv1a(pT),
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 1,
      files: [],
      written: [],
    })
    let sReads = 0
    let s2Reads = 0
    h.setFetch(async tags => {
      if (tags.includes(`EMGF_P_${tag}`)) {
        h.files.set(`${PART_DIR}/${s2}`, s2T)
      }
      return null
    })
    h.setRead(async path => {
      if (path === `${PART_DIR}/${s}`) {
        sReads += 1
        return undefined
      }
      if (path === `${PART_DIR}/${s2}`) {
        s2Reads += 1
        return s2Reads === 3 ? '' : undefined
      }
      return undefined
    })
    const cur = h.newCurrent(`cur-${tag}`)
    const rForce = await cur.backfill(['spill'], 'force')
    const status = (cur as unknown as { lastError?: { message: string } }).lastError
    expect(sReads >= 2).toBe(true)
    expect(s2Reads).toBe(3)
    expect(rForce.held).toBeNull()
    expect(status?.message ?? '').toContain(`could not inspect parent header for child ${s2}`)
    expect(h.files.get(`${PART_DIR}/${p}`)).toBe(pT)
  }

  // 3. Torn parent slot/done mark + uncached sibling returning '' on readParentInfo during writeOut/markDone
  // (`hasUnownedLiveChild` / `sawTorn`) must fail closed and keep P intact instead of truncating P.
  for (const tornIn of ['slot', 'done'] as const) {
    const h = makeInteropHarness()
    const tag = `empty-read-torn-${tornIn}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const s = `retry-20200101T000000002Z-${tag}-sib.jsonl`
    const pT = packFiles([dlLine('spill', null, `EMT_P_${tag}`)])[0]!
    const sT = packFiles([dlLine('retry', null, `EMT_S_${tag}`)])[0]!
    h.files.set(`${PART_DIR}/${p}`, pT)
    h.files.set(`${PART_DIR}/${s}`, sT)
    if (tornIn === 'slot') {
      h.files.set(`${PART_DIR}/outcome2-${p}`, '{"notValid":')
    } else {
      h.files.set(`${PART_DIR}/outcome-done-torn-${p}`, '{"fates":"L"')
    }
    let sReads = 0
    h.setRead(async path => {
      if (path !== `${PART_DIR}/${s}`) return undefined
      sReads += 1
      // Reads 1-2 (discoverLiveChildrenForForce and writeOut force scan): return unsealed prefix so parentIndex does not cache `s`.
      // Subsequent reads (hasUnownedLiveChild / markDone sawTorn): return '' after listDir size > 0.
      return sReads <= 2 ? sT.slice(0, 12) : ''
    })
    const rForce = await h.newCurrent(`cur-${tag}`).backfill(['spill'], 'force')
    expect(rForce.files).toBe(1)
    expect(h.files.get(`${PART_DIR}/${p}`)).toBe(pT)
  }
})

test('interop: saved positive diffGenAdopted decision is invalidated by a later legacy completion on child or parent', async () => {
  // 1. Later legacy completion on child (seq / retiredAt / markBy mismatch vs observed* and retiredAt > parent retiredAt).
  {
    const h = makeInteropHarness()
    const tag = 'diffgen-stale-child'
    const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('spill', null, `DG_P_${tag}`)])[0]!
    const cT = packFiles([dlLine('retry', null, `DG_C_${tag}`)], p)[0]!
    const pSize = utf8Length(pT)
    const cSize = utf8Length(cT)
    const t1 = h.io.now() - 60_000
    const t2 = h.io.now()
    h.files.set(`${PART_DIR}/${p}`, '')
    h.mtimes.set(`${PART_DIR}/${p}`, t1)
    h.files.set(`${PART_DIR}/${c}`, cT)
    h.files.set(
      `${PART_DIR}/outcome-done-014d-${p}`,
      sealFile(
        `${JSON.stringify({
          size: pSize,
          sourceFnv1a: fnv1a(pT),
          fates: 'W',
          reasons: [],
          refusals: [],
          waits: false,
          seq: 3,
          files: [c],
          written: [true],
          adopted: [c],
          unverifiedAdopted: [c],
          diffGenAdopted: [c],
          deliverableRefs: [
            {
              name: c,
              size: cSize,
              fnv1a: fnv1a(cT),
              replaces: c,
              observedRetiredSeq: 1,
              observedRetiredAt: t1,
              observedRetiredFates: 'L',
              observedMarkBy: '013old',
            },
          ],
          retired: true,
          retiredAt: t1,
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-013new-${c}`,
      sealFile(
        `${JSON.stringify({
          size: cSize,
          fates: 'L',
          reasons: [],
          refusals: [],
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: t2,
        })}\n`,
      ),
    )

    const r = await h.newCurrent(`cur-${tag}`).backfill(['spill', 'retry'], 'auto')
    expect(r.held).not.toBeNull()
    expect(h.count(`DG_C_${tag}`)).toBe(0)
    expect(h.files.get(`${PART_DIR}/${c}`)).toBe(cT)
  }

  // 2. Later legacy completion on parent (in pDoneAll) supersedes stale diffGenAdopted in pSlotJournals or pDoneAll,
  // even when child's retiredAt does not exceed parent's (isolated seq supersession).
  for (const inStore of [false, true] as const) {
    const h = makeInteropHarness()
    const tag = `diffgen-stale-parent-${inStore}`
    const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('spill', null, `DGP_P_${tag}`)])[0]!
    const cT = packFiles([dlLine('retry', null, `DGP_C_${tag}`)], p)[0]!
    const pSize = utf8Length(pT)
    const cSize = utf8Length(cT)
    const tSame = h.io.now() - 30_000
    h.files.set(`${PART_DIR}/${p}`, '')
    h.mtimes.set(`${PART_DIR}/${p}`, tSame)
    h.files.set(`${PART_DIR}/${c}`, cT)
    const oldParentRec = {
      size: pSize,
      sourceFnv1a: fnv1a(pT),
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 3,
      files: [c],
      written: [true],
      adopted: [c],
      unverifiedAdopted: [c],
      diffGenAdopted: [c],
      deliverableRefs: [
        {
          name: c,
          size: cSize,
          fnv1a: fnv1a(cT),
          replaces: c,
          observedRetiredSeq: 2,
          observedRetiredAt: tSame,
          observedRetiredFates: 'L',
          observedMarkBy: '013c',
        },
      ],
      ...(inStore ? {} : { retired: true, retiredAt: tSame }),
    }
    if (inStore) {
      h.store.set(`replayed:v2:${TABLE}/${p}`, oldParentRec)
    } else {
      h.files.set(`${PART_DIR}/outcome-done-014d-${p}`, sealFile(`${JSON.stringify(oldParentRec)}\n`))
    }
    h.files.set(
      `${PART_DIR}/outcome-done-013p-${p}`,
      sealFile(
        `${JSON.stringify({
          size: pSize,
          fates: 'L',
          reasons: [],
          refusals: [],
          waits: false,
          seq: 4,
          files: [c],
          written: [true],
          retired: true,
          retiredAt: tSame,
        })}\n`,
      ),
    )
    h.files.set(
      `${PART_DIR}/outcome-done-013c-${c}`,
      sealFile(
        `${JSON.stringify({
          size: cSize,
          fates: 'L',
          reasons: [],
          refusals: [],
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: tSame,
        })}\n`,
      ),
    )

    const r = await h.newCurrent(`cur-${tag}`).backfill(['spill', 'retry'], 'auto')
    expect(r.held).not.toBeNull()
    expect(h.count(`DGP_C_${tag}`)).toBe(0)
    expect(h.files.get(`${PART_DIR}/${c}`)).toBe(cT)
  }

  // 3. Torn parent done mark, torn parent v1/v2 slot files, low-seq/clockless legacy parent completion,
  // partial/present-but-unbound observed* tuple, mismatched live child size/fnv1a, mismatched child fates,
  // and unbound deliverableRefs all invalidate saved diffGenAdopted.
  for (const mode of [
    'torn-p-done',
    'torn-v1-slot',
    'torn-v2-slot',
    'low-seq-same-tick-p',
    'clockless-p',
    'partial-observed',
    'present-unbound-ref',
    'empty-child-digest',
    'mismatched-child-digest',
    'mismatched-child-size',
    'mismatched-child-fates',
    'unbound-ref',
  ] as const) {
    const h = makeInteropHarness()
    const tag = `diffgen-tight-${mode}`
    const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-c.jsonl`
    const pT = packFiles([dlLine('spill', null, `DGT_P_${tag}`)])[0]!
    const cT = packFiles([dlLine('retry', null, `DGT_C_${tag}`)], p)[0]!
    const cOther = packFiles([dlLine('retry', null, `DGT_O_${tag}`)], p)[0]!
    const pSize = utf8Length(pT)
    const cSize = utf8Length(cT)
    const tSame = h.io.now() - 30_000
    h.files.set(`${PART_DIR}/${p}`, '')
    h.mtimes.set(`${PART_DIR}/${p}`, tSame)
    h.files.set(`${PART_DIR}/${c}`, cT)

    const baseRef =
      mode === 'unbound-ref'
        ? undefined
        : mode === 'present-unbound-ref'
          ? [{ name: c, size: cSize, fnv1a: fnv1a(cT), replaces: c }]
          : mode === 'partial-observed'
            ? [{ name: c, size: cSize, fnv1a: fnv1a(cT), replaces: c, observedRetiredSeq: 2, observedRetiredAt: tSame, observedMarkBy: '013c' }]
            : [
                {
                  name: c,
                  size: mode === 'mismatched-child-size' ? cSize + 5 : cSize,
                  fnv1a: mode === 'empty-child-digest' ? '' : mode === 'mismatched-child-digest' ? fnv1a(cOther) : fnv1a(cT),
                  replaces: c,
                  observedRetiredSeq: 2,
                  observedRetiredAt: tSame,
                  observedRetiredFates: mode === 'mismatched-child-fates' ? 'W' : 'L',
                  observedMarkBy: '013c',
                },
              ]
    const parentRec = {
      size: pSize,
      sourceFnv1a: fnv1a(pT),
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 3,
      files: [c],
      written: [true],
      adopted: [c],
      ...(mode === 'mismatched-child-digest' ? {} : { unverifiedAdopted: [c] }),
      diffGenAdopted: [c],
      ...(baseRef !== undefined ? { deliverableRefs: baseRef } : {}),
      retired: true,
      retiredAt: tSame,
    }
    h.store.set(`replayed:v2:${TABLE}/${p}`, parentRec)
    if (mode === 'mismatched-child-digest') {
      h.files.set(
        `${PART_DIR}/outcome-done-014a-${p}`,
        sealFile(
          `${JSON.stringify({
            size: pSize,
            sourceFnv1a: fnv1a(pT),
            fates: 'W',
            reasons: [],
            refusals: [],
            waits: false,
            seq: 2,
            files: [c],
            written: [true],
            adopted: [c],
            unverifiedAdopted: [c],
            retired: true,
            retiredAt: tSame - 10_000,
          })}\n`,
        ),
      )
    }

    if (mode === 'torn-p-done') {
      h.files.set(`${PART_DIR}/outcome-done-torn-${p}`, '{"fates":"L"')
    } else if (mode === 'torn-v1-slot') {
      h.files.set(`${PART_DIR}/outcome-${p}`, '{"fates":"L"')
    } else if (mode === 'torn-v2-slot') {
      h.files.set(`${PART_DIR}/outcome2-${p}`, '{"fates":"W"')
    } else if (mode === 'low-seq-same-tick-p' || mode === 'clockless-p') {
      h.files.set(
        `${PART_DIR}/outcome-done-013p-${p}`,
        sealFile(
          `${JSON.stringify({
            size: pSize,
            fates: 'L',
            reasons: [],
            refusals: [],
            waits: false,
            seq: 1,
            files: [c],
            written: [true],
            retired: true,
            ...(mode === 'low-seq-same-tick-p' ? { retiredAt: tSame } : {}),
          })}\n`,
        ),
      )
    }

    h.files.set(
      `${PART_DIR}/outcome-done-013c-${c}`,
      sealFile(
        `${JSON.stringify({
          size: cSize,
          fates: 'L',
          reasons: [],
          refusals: [],
          waits: false,
          seq: 2,
          files: [],
          written: [],
          retired: true,
          retiredAt: tSame,
        })}\n`,
      ),
    )

    const r = await h.newCurrent(`cur-${tag}`).backfill(['spill', 'retry'], 'auto')
    expect(r.held).not.toBeNull()
    expect(h.count(`DGT_C_${tag}`)).toBe(0)
    expect(h.files.get(`${PART_DIR}/${c}`)).toBe(cT)
  }
})

test('interop: writeOut fails closed on readParentInfo empty in adopted-to-standalone and force discovery, and shortcut honors WRITE_PENDING_MS on 0-byte companions', async () => {
  // 1. Adopted child returning '' on readParentInfo inside writeOut toStandalone loop retries cleanly
  // rather than falling into keepAdopted and rewriting sibling adopted entries against a stale snapshot.
  {
    const h = makeInteropHarness()
    const tag = 'writeout-adopt-empty'
    const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const c0 = `retry-20200101T000000002Z-${tag}-c0.jsonl`
    const c1 = `retry-20200101T000000003Z-${tag}-c1.jsonl`
    const c2 = `retry-20200101T000000004Z-${tag}-c2.jsonl`
    const pT = packFiles([dlLine('spill', null, `WAE_P0_${tag}`), dlLine('retry', null, `WAE_C1_${tag}`)])[0]!
    const c1T = packFiles([dlLine('retry', null, `WAE_C1_${tag}`)], p)[0]!
    const c2T = packFiles([dlLine('retry', null, `WAE_C2_${tag}`)], p)[0]!
    const pSize = utf8Length(pT)
    h.files.set(`${PART_DIR}/${p}`, pT)
    h.files.set(`${PART_DIR}/${c1}`, c1T)
    h.files.set(`${PART_DIR}/${c2}`, c2T)
    h.files.set(
      `${PART_DIR}/outcome-${p}`,
      sealFile(
        `${JSON.stringify({ size: pSize, fates: 'WL', reasons: ['retry'], refusals: [], waits: true, seq: 1, files: [c0], written: [false] })}\n`,
      ),
    )
    h.store.set(`replayed:v2:${TABLE}/${p}`, {
      size: pSize,
      sourceFnv1a: fnv1a(pT),
      fates: 'WL',
      reasons: ['retry'],
      refusals: [],
      waits: true,
      seq: 2,
      files: [c0, c1, c2],
      written: [false, true, true],
      adopted: [c1, c2],
      supersedesV1: { size: pSize, seq: 1, fates: 'WL', files: [c0] },
    })
    h.setWrite(async (path, text) => {
      if (path === `${PART_DIR}/outcome-${p}` && text === '') throw new Error('v1 file clear blocked')
      return undefined
    })
    let c2Reads = 0
    h.setRead(async path => {
      if (path !== `${PART_DIR}/${c2}`) return undefined
      c2Reads += 1
      return c2Reads === 1 ? c2T.slice(0, 12) : c2Reads <= 4 ? c2T : ''
    })
    const cur = h.newCurrent(`cur-${tag}`)
    await cur.backfill(['spill'], 'auto')
    const status = (cur as unknown as { lastError?: { message: string } }).lastError
    expect(status?.message ?? '').toContain(`could not inspect parent header for adopted child ${c2}`)
    expect(h.files.get(`${PART_DIR}/${p}`)).toBe(pT)
    expect((h.store.get(`replayed:v2:${TABLE}/${p}`) as { adopted?: string[] }).adopted).toEqual([c1, c2])
  }

  // 2. Sibling returning unsealed prefix during discoverLiveChildrenForForce and '' inside writeOut force discovery fails closed.
  {
    const h = makeInteropHarness()
    const tag = 'writeout-force-empty'
    const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const s = `retry-20200101T000000002Z-${tag}-s.jsonl`
    const pT = packFiles([dlLine('spill', null, `WFE_P_${tag}`)])[0]!
    const sT = packFiles([dlLine('retry', null, `WFE_S_${tag}`)], p)[0]!
    h.files.set(`${PART_DIR}/${p}`, pT)
    h.files.set(`${PART_DIR}/${s}`, sT)
    let sReads = 0
    h.setRead(async path => {
      if (path !== `${PART_DIR}/${s}`) return undefined
      sReads += 1
      return sReads === 1 ? sT.slice(0, 12) : ''
    })
    const cur = h.newCurrent(`cur-${tag}`)
    await cur.backfill(['spill'], 'force')
    const status = (cur as unknown as { lastError?: { message: string } }).lastError
    expect(status?.message ?? '').toContain(`could not inspect parent header for sibling ${s}`)
    expect(h.files.get(`${PART_DIR}/${p}`)).toBe(pT)
  }

  // 3. 0-byte companion marker blocks rolling-restart shortcut within WRITE_PENDING_MS and releases once stale.
  for (const variant of ['fresh-done', 'fresh-sending', 'stale-done'] as const) {
    const h = makeInteropHarness()
    const tag = `rr-zerobyte-comp-${variant}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const s = `retry-20200101T000000002Z-${tag}-sib.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const pT = packFiles([dlLine('spill', null, `ZBC_P_${tag}`, `${p}#0`)])[0]!
    const pSize = utf8Length(pT)
    h.files.set(parentPath, pT)
    const leg = { size: pSize, fates: 'L', reasons: [], refusals: [], waits: false, seq: 1, files: [], written: [] }
    h.store.set(`replayed:${TABLE}/${p}`, leg)
    h.files.set(`${PART_DIR}/outcome-done-013-${p}`, sealFile(`${JSON.stringify({ ...leg, seq: 2, retired: true, retiredAt: h.io.now() })}\n`))
    h.store.set(`replayed:v2:${TABLE}/${p}`, { ...leg, sourceFnv1a: fnv1a(pT), seq: 1 })
    const compPath =
      variant === 'fresh-sending' ? `${PART_DIR}/outcome-sending-g1g-${s}` : `${PART_DIR}/outcome-done-g1g-${s}`
    h.files.set(compPath, '')
    if (variant === 'stale-done') {
      h.mtimes.set(compPath, h.io.now() - 20 * 60_000)
    }
    const reader = h.newCurrent(`cur-${tag}`) as unknown as {
      readLiveJournal: (
        path: string,
        source: {
          dir: string
          name: string
          kind: 'spill' | 'retry' | 'rejected'
          size: number
          recordKey: string
          recordFiles: readonly string[]
          v2RecordKey: string
          v2RecordFiles: readonly string[]
          live: boolean
        },
      ) => Promise<{ found?: { v2?: boolean } | 'conflict' }>
    }
    const res = await reader.readLiveJournal(parentPath, {
      dir: PART_DIR,
      name: p,
      kind: 'spill',
      size: pSize,
      recordKey: `replayed:${TABLE}/${p}`,
      recordFiles: [`${PART_DIR}/outcome-${p}`, `${PART_DIR}/outcome-b-${p}`],
      v2RecordKey: `replayed:v2:${TABLE}/${p}`,
      v2RecordFiles: [`${PART_DIR}/outcome2-${p}`, `${PART_DIR}/outcome2-b-${p}`],
      live: true,
    })
    if (variant === 'stale-done') {
      expect(typeof res.found === 'object' && res.found !== null).toBe(true)
      expect((res.found as { v2?: boolean }).v2).toBe(true)
    } else {
      expect(res.found).toBe('conflict')
    }
  }
})

test('interop: rolling-restart shortcut keeps conflict when a reloaded older writer holds a standing sending marker for an HTTP 503 retry row', async () => {
  for (const genMode of ['diff-size', 'equal-size', 'equal-size-parent-truncated'] as const) {
    const h = makeInteropHarness()
    const tag = `rr-reloaded-503-${genMode}`
    const sid = `sess-${tag}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const gen1P =
      genMode === 'diff-size'
        ? packFiles([
            dlLine('spill', null, `OLD1_OK_${tag}`, `${p}#0`),
            dlLine('retry', null, `OLD1_503_${tag}`, `${p}#1`),
          ])[0]!
        : packFiles([
            dlLine('spill', `ev-old1-0-${tag}`, `OLD1_OK_${tag}`),
            dlLine('retry', `ev-old1-1-${tag}`, `OLD1_503_${tag}`),
          ])[0]!
    const gen2P =
      genMode === 'diff-size'
        ? packFiles([dlLine('spill', null, `NEW2_OK_${tag}`, `${p}#0`)])[0]!
        : packFiles([
            dlLine('spill', `ev-new2-0-${tag}`, `NEW2_OK_${tag}`),
            dlLine('retry', `ev-new2-1-${tag}`, `NEW2_200_${tag}`),
          ])[0]!
    if (genMode === 'diff-size') expect(utf8Length(gen2P)).not.toBe(utf8Length(gen1P))
    else expect(utf8Length(gen2P)).toBe(utf8Length(gen1P))
    expect(fnv1a(gen2P)).not.toBe(fnv1a(gen1P))

    h.files.set(parentPath, gen1P)
    let failOld503 = true
    h.setFetch(async tags => {
      if (failOld503 && tags.includes(`OLD1_503_${tag}`)) {
        return { status: 503, text: '{"error":{"message":"backend unavailable"}}' }
      }
      return null
    })

    let childPath = ''
    let childText = ''
    let markChildWriteStarted!: () => void
    const childWriteStarted = new Promise<void>(resolve => {
      markChildWriteStarted = resolve
    })
    let releaseChildWrite!: () => void
    const childWriteGate = new Promise<void>(resolve => {
      releaseChildWrite = resolve
    })
    let blockOld1AfterChild = false
    let blockOld2Truncate = false
    h.setWrite(async (path, text) => {
      if (path.startsWith(`${PART_DIR}/retry-`) && text !== '' && childPath === '') {
        childPath = path
        childText = text
        markChildWriteStarted()
        await childWriteGate
        return
      }
      if (blockOld1AfterChild) {
        throw new Error('reloaded older writer stopped after child write')
      }
      if (blockOld2Truncate && path === parentPath && text === '') {
        throw new Error('EIO before 0.1.3 parent truncate')
      }
    })
    h.setStoreSet(async key => {
      if (blockOld1AfterChild && key === `replayed:${TABLE}/${p}`) {
        throw new Error('reloaded older writer stopped after child write')
      }
    })

    // 1. Older 0.1.3 writer acquires lease for `sid`, writes its sending marker on `p`,
    // lands row 0, gets HTTP 503 on row 1, and pauses mid-flight while writing the retry child.
    const old1Done = h.newDist(sid, { maxBatchRows: 1 }).backfill(['spill', 'retry'], 'auto')
    await childWriteStarted
    expect(h.count(`OLD1_OK_${tag}`)).toBe(1)
    expect(h.count(`OLD1_503_${tag}`)).toBe(0)
    expect(h.files.has(childPath)).toBe(false)
    expect(
      [...h.files.entries()].some(
        ([k, v]) => k.startsWith(`${PART_DIR}/outcome-done-`) && k.endsWith(`-${p}`) && v.includes('"sending":true'),
      ),
    ).toBe(true)

    // 2. Gen 2 replaces `p`; a reloaded older writer in the same session reuses `sid`'s lease,
    // lands Gen 2, and writes v1 + retired done mark. In `equal-size-parent-truncated`, `old2`
    // truncates `p` to 0 bytes normally; in the other arms `old2` fails before truncating `p`
    // and a matching all-landed v2 journal sits alongside it.
    failOld503 = false
    h.files.set(parentPath, gen2P)
    if (genMode !== 'diff-size') {
      // Simulate `old2` starting before `old1`'s equal-size v1 journal was visible.
      h.store.delete(`replayed:${TABLE}/${p}`)
    }
    blockOld2Truncate = genMode !== 'equal-size-parent-truncated'
    await h.newDist(sid).backfill(['spill', 'retry'], genMode === 'diff-size' ? 'auto' : 'force')
    blockOld2Truncate = false
    if (genMode === 'equal-size-parent-truncated') {
      expect(h.files.get(parentPath)).toBe('')
    } else {
      const gen2Fates = genMode === 'diff-size' ? 'L' : 'LL'
      h.store.set(`replayed:v2:${TABLE}/${p}`, {
        size: utf8Length(gen2P),
        sourceFnv1a: fnv1a(gen2P),
        fates: gen2Fates,
        reasons: [],
        refusals: [],
        waits: false,
        seq: 1,
        files: [],
        written: [],
      })
      expect(h.files.get(parentPath)).toBe(gen2P)
    }
    expect(h.files.has(childPath)).toBe(false)

    // 3. When `p` is still live, current `auto` before the retry child appears MUST keep `'conflict'`
    // on `p` because `old1`'s standing sending marker on `p` is visible and unaccounted for.
    if (genMode !== 'equal-size-parent-truncated') {
      const rBeforeChild = await h.newCurrent(`cur-${tag}-before`).backfill(['spill'], 'auto')
      expect(rBeforeChild.skippedFiles).toBe(1)
      expect(rBeforeChild.held ?? '').toContain('conflict')
      expect(h.files.get(parentPath)).toBe(gen2P)
    }

    // 4. `old1`'s in-flight write of the retry child completes and `old1` stops before retiring.
    blockOld1AfterChild = true
    releaseChildWrite()
    await old1Done
    h.setWrite(null)
    h.setStoreSet(null)
    expect(h.files.get(childPath)).toBe(childText)
    expect(childText).toContain(`OLD1_503_${tag}`)

    // 5. Subsequent current `auto` MUST preserve the retry child untouched (never drop as an
    // unlisted late copy — even when `p` was already emptied after equal-size Gen 2), and
    // `force` MUST deliver the unsent HTTP 503 row once.
    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['spill', 'retry'], 'auto')
    expect(rAuto.skippedFiles > 0).toBe(true)
    expect(h.files.get(parentPath)).toBe(genMode === 'equal-size-parent-truncated' ? '' : gen2P)
    expect(h.files.get(childPath)).toBe(childText)
    expect(h.count(`OLD1_503_${tag}`)).toBe(0)

    const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['spill', 'retry'], 'force')
    expect(rForce.error).toBeNull()
    expect(h.count(`OLD1_503_${tag}`)).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: rolling-restart shortcut checks parent sending, completion, torn, zero-byte, and stash markers across generations, and parentFate preserves unlisted child beside standing, fresh zero-byte, and malformed parent markers', async () => {
  for (const variant of [
    'diff-size-nonlanded-done',
    'same-size-lower-seq-nonlanded-done',
    'same-size-fates-mismatch-done',
    'same-size-diff-digest-done',
    'torn-parent-done',
    'malformed-null-parent-mark',
    'legacy-outcome-sending',
    'fresh-zero-byte-parent-mark',
    'stale-zero-byte-parent-mark',
    'clean-diff-size-all-landed-done',
    'clean-diff-size-preserve-unlisted-done',
    'live-v1skip-stash',
  ] as const) {
    const h = makeInteropHarness()
    const tag = `rr-parent-markers-${variant}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const pT = packFiles([dlLine('spill', null, `PM_P_${tag}`, `${p}#0`)])[0]!
    const pSize = utf8Length(pT)
    h.files.set(parentPath, pT)
    const put = (name: string, value: unknown) =>
      h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))
    const leg = { size: pSize, fates: 'L', reasons: [], refusals: [], waits: false, seq: 1, files: [], written: [] }
    h.store.set(`replayed:${TABLE}/${p}`, leg)
    put(`outcome-done-013-${p}`, { ...leg, seq: 2, retired: true, retiredAt: h.io.now() })
    h.store.set(`replayed:v2:${TABLE}/${p}`, { ...leg, sourceFnv1a: fnv1a(pT), seq: 1 })

    if (variant === 'diff-size-nonlanded-done') {
      put(`outcome-done-old1-${p}`, {
        size: pSize + 19,
        fates: 'LW',
        reasons: [],
        refusals: [],
        waits: true,
        seq: 2,
        files: [c],
        written: [true],
        retired: true,
        retiredAt: h.io.now(),
      })
    } else if (variant === 'same-size-lower-seq-nonlanded-done') {
      put(`outcome-done-old1-${p}`, {
        size: pSize,
        fates: 'LW',
        reasons: [],
        refusals: [],
        waits: true,
        seq: 1,
        files: [c],
        written: [true],
        retired: true,
        retiredAt: h.io.now(),
      })
    } else if (variant === 'same-size-fates-mismatch-done') {
      put(`outcome-done-old1-${p}`, {
        size: pSize,
        fates: 'LL',
        reasons: [],
        refusals: [],
        waits: false,
        seq: 1,
        files: [],
        written: [],
        retired: true,
        retiredAt: h.io.now(),
      })
    } else if (variant === 'same-size-diff-digest-done') {
      const otherDigest = fnv1a(pT) === 'deadbeef' ? 'cafebabe' : 'deadbeef'
      put(`outcome-done-old1-${p}`, {
        size: pSize,
        sourceFnv1a: otherDigest,
        fates: 'L',
        reasons: [],
        refusals: [],
        waits: false,
        seq: 1,
        files: [],
        written: [],
        retired: true,
        retiredAt: h.io.now(),
      })
    } else if (variant === 'torn-parent-done') {
      h.files.set(`${PART_DIR}/outcome-done-old1-${p}`, '{"size":123,"retired":tr')
    } else if (variant === 'malformed-null-parent-mark') {
      h.files.set(`${PART_DIR}/outcome-done-old1-${p}`, sealFile('null\n'))
    } else if (variant === 'legacy-outcome-sending') {
      put(`outcome-sending-old1-${p}`, { size: pSize, sending: true, by: 'old1' })
    } else if (variant === 'fresh-zero-byte-parent-mark') {
      h.files.set(`${PART_DIR}/outcome-done-old1-${p}`, '')
    } else if (variant === 'stale-zero-byte-parent-mark') {
      h.files.set(`${PART_DIR}/outcome-done-old1-${p}`, '')
      h.mtimes.set(`${PART_DIR}/outcome-done-old1-${p}`, h.io.now() - 20 * 60_000)
    } else if (variant === 'clean-diff-size-all-landed-done' || variant === 'clean-diff-size-preserve-unlisted-done') {
      put(`outcome-done-old1-${p}`, {
        size: pSize + 19,
        fates: 'LL',
        reasons: [],
        refusals: [],
        waits: false,
        seq: 2,
        files: [],
        written: [],
        retired: true,
        retiredAt: h.io.now(),
        ...(variant === 'clean-diff-size-preserve-unlisted-done' ? { preserveUnlistedChildren: true } : {}),
      })
    } else {
      h.files.set(`${PART_DIR}/v1skip-abc123-${p}`, sealFile('{"v1SkippedStash":true}\n'))
    }

    const reader = h.newCurrent(`cur-${tag}`) as unknown as {
      readLiveJournal: (
        path: string,
        source: {
          dir: string
          name: string
          kind: 'spill' | 'retry' | 'rejected'
          size: number
          recordKey: string
          recordFiles: readonly string[]
          v2RecordKey: string
          v2RecordFiles: readonly string[]
          live: boolean
        },
      ) => Promise<{ found?: { v2?: boolean } | 'conflict' }>
    }
    const res = await reader.readLiveJournal(parentPath, {
      dir: PART_DIR,
      name: p,
      kind: 'spill',
      size: pSize,
      recordKey: `replayed:${TABLE}/${p}`,
      recordFiles: [`${PART_DIR}/outcome-${p}`, `${PART_DIR}/outcome-b-${p}`],
      v2RecordKey: `replayed:v2:${TABLE}/${p}`,
      v2RecordFiles: [`${PART_DIR}/outcome2-${p}`, `${PART_DIR}/outcome2-b-${p}`],
      live: true,
    })
    if (
      variant === 'stale-zero-byte-parent-mark' ||
      variant === 'clean-diff-size-all-landed-done' ||
      variant === 'clean-diff-size-preserve-unlisted-done'
    ) {
      expect(typeof res.found === 'object' && res.found !== null).toBe(true)
      expect((res.found as { v2?: boolean }).v2).toBe(true)
    } else {
      expect(res.found).toBe('conflict')
    }
  }

  // Defense-in-depth in parentFate: preserve unlisted retry child as `'ambiguous'` (never `'drop'`)
  // beside any standing sending marker (different-size or equal-size), fresh 0-byte marker on a live
  // parent or legacy `outcome-sending-*` file, or malformed non-object marker; allow stale 0-byte
  // markers to release cleanly.
  for (const pfCase of [
    'diffsize-sending',
    'equalsize-sending',
    'fresh-zero-live-parent',
    'stale-zero-live-parent',
    'fresh-zero-legacy-sending',
    'stale-zero-legacy-sending',
    'malformed-null-legacy',
    'malformed-primitive-legacy',
    'malformed-array-legacy',
    'malformed-nonstring-legacy',
  ] as const) {
    const h = makeInteropHarness()
    const tag = `pf-${pfCase}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const childPath = `${PART_DIR}/${c}`
    const pT = packFiles([dlLine('spill', null, `PF_P_${tag}`, `${p}#0`)])[0]!
    const liveParentCase = pfCase === 'fresh-zero-live-parent' || pfCase === 'stale-zero-live-parent'
    const doneSize = liveParentCase ? utf8Length(pT) : 400
    const rowTag = pfCase === 'equalsize-sending' ? `PF_EQ_UNSENT_${tag}` : `PF_UNSENT_${tag}`
    const cT = packFiles([dlLine('retry', null, rowTag, `${p}#1`)], p)[0]!
    const put = (name: string, value: unknown) =>
      h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))
    h.files.set(parentPath, liveParentCase ? pT : '')
    h.files.set(childPath, cT)
    put(`outcome-done-013-${p}`, {
      size: doneSize,
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 2,
      files: [],
      written: [],
      retired: true,
      retiredAt: h.io.now(),
    })
    if (pfCase === 'diffsize-sending') {
      put(`outcome-done-old1-${p}`, { size: 750, sending: true, by: 'old1' })
    } else if (pfCase === 'equalsize-sending') {
      put(`outcome-done-old1-${p}`, { size: 400, sending: true, by: 'old1' })
    } else if (pfCase === 'fresh-zero-live-parent') {
      h.files.set(`${PART_DIR}/outcome-done-old1-${p}`, '')
    } else if (pfCase === 'stale-zero-live-parent') {
      h.files.set(`${PART_DIR}/outcome-done-old1-${p}`, '')
      h.mtimes.set(`${PART_DIR}/outcome-done-old1-${p}`, h.io.now() - 20 * 60_000)
    } else if (pfCase === 'fresh-zero-legacy-sending') {
      h.files.set(`${PART_DIR}/outcome-sending-old1-${p}`, '')
    } else if (pfCase === 'stale-zero-legacy-sending') {
      h.files.set(`${PART_DIR}/outcome-sending-old1-${p}`, '')
      h.mtimes.set(`${PART_DIR}/outcome-sending-old1-${p}`, h.io.now() - 20 * 60_000)
    } else if (pfCase === 'malformed-null-legacy') {
      h.files.set(`${PART_DIR}/outcome-sending-old1-${p}`, sealFile('null\n'))
    } else if (pfCase === 'malformed-primitive-legacy') {
      h.files.set(`${PART_DIR}/outcome-sending-old1-${p}`, sealFile('123\n'))
    } else if (pfCase === 'malformed-array-legacy') {
      h.files.set(`${PART_DIR}/outcome-sending-old1-${p}`, sealFile('[]\n'))
    } else {
      const legacyPath = `${PART_DIR}/outcome-sending-old1-${p}`
      h.files.set(legacyPath, sealFile('{"size":400,"sending":true,"by":"old1"}\n'))
      h.setRead(async path => (path === legacyPath ? (null as unknown as string) : undefined))
    }

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['retry'], 'auto')
    if (pfCase === 'stale-zero-live-parent' || pfCase === 'stale-zero-legacy-sending') {
      expect(rAuto.skippedFiles).toBe(0)
      expect(h.files.get(childPath)).toBe('')
      expect(h.count(rowTag)).toBe(0)
    } else {
      expect(rAuto.skippedFiles).toBe(1)
      expect(rAuto.held ?? '').toContain('conflicting replay records')
      expect(h.files.get(childPath)).toBe(cT)
      expect(h.count(rowTag)).toBe(0)

      const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['retry'], 'force')
      expect(rForce.error).toBeNull()
      expect(h.count(rowTag)).toBe(1)
      expect(h.files.get(childPath)).toBe('')
    }
  }
})

test('interop: retry child published by a resumed 0.1.3 writer (without a sending marker) after shortcut retirement is preserved and delivered once on force', async () => {
  for (const mode of [
    'diff-size',
    'equal-size',
    'done-mark-eio',
    'v2-preserve-v1-still-present',
    'v2-equal-seq-stored-filed',
  ] as const) {
    const h = makeInteropHarness()
    const tag = `resumed-013-shortcut-${mode}`
    const sid = `sid-${tag}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const gen1P = packFiles([
      dlLine('spill', null, `R013_OK_${tag}`, `${p}#0`),
      dlLine('spill', null, `R013_UNSENT_${tag}`, `${p}#1`),
    ])[0]!
    const gen2P =
      mode === 'equal-size'
        ? packFiles([
            dlLine('spill', null, `R013_G2_${tag}`, `${p}#0`),
            dlLine('spill', null, `R013_GEN2BB_${tag}`, `${p}#1`),
          ])[0]!
        : packFiles([dlLine('spill', null, `R013_G2_${tag}`, `${p}#0`)])[0]!
    if (mode === 'equal-size') {
      expect(utf8Length(gen2P)).toBe(utf8Length(gen1P))
      expect(fnv1a(gen2P)).not.toBe(fnv1a(gen1P))
    } else {
      expect(utf8Length(gen2P)).not.toBe(utf8Length(gen1P))
    }
    h.files.set(parentPath, gen1P)

    let fail503 = true
    h.setFetch(async tags => {
      if (fail503 && tags.some(t => t.includes(`R013_UNSENT_${tag}`))) {
        return { status: 503, text: 'service unavailable' }
      }
      return null
    })

    // 1. First shipped 0.1.3 writer (`old1`) lands row 0, gets HTTP 503 on `R013_UNSENT`, saves
    // the v1 `LW` plan, and has its retry-child write interrupted before the file is created.
    let childPath = ''
    h.setWrite(async path => {
      if (path !== parentPath && path.startsWith(`${PART_DIR}/spill-`)) {
        childPath = path
        throw new Error('EIO interrupted initial 0.1.3 retry write')
      }
    })
    const old1 = h.newDist(sid, { maxBatchRows: 1 })
    await old1.backfill(['spill', 'retry'], 'auto')
    expect(h.count(`R013_OK_${tag}`)).toBe(1)
    expect(h.count(`R013_UNSENT_${tag}`)).toBe(0)
    expect(childPath).not.toBe('')
    expect(h.files.has(childPath)).toBe(false)

    // 2. Second shipped 0.1.3 writer (`old2`) resumes the saved `LW` plan directly into `writeOut`
    // WITHOUT creating its own sending marker, and pauses just before publishing `childPath`.
    let releaseChildWrite!: () => void
    let childText = ''
    const childWriteStarted = new Promise<void>(resolve => {
      h.setWrite(async (path, text) => {
        if (path === childPath) {
          childText = text
          resolve()
          await new Promise<void>(r => {
            releaseChildWrite = r
          })
        }
      })
    })
    const old2Done = h.newDist(sid, { maxBatchRows: 1 }).backfill(['spill', 'retry'], 'auto')
    await childWriteStarted

    // 3. Replacement Gen 2 lands at `p`; `old1` (same instance/mark, overwriting its earlier
    // sending marker and v1 store entry) completes Gen 2 with a blocked truncate, leaving a
    // corroborated retired 0.1.3 done mark + matching all-landed v2 store entry and zero sending
    // markers or live children visible at scan time.
    fail503 = false
    h.files.set(parentPath, gen2P)
    if (mode === 'equal-size') {
      h.store.delete(`replayed:${TABLE}/${p}`)
      ;(old1 as unknown as { rewrites: Map<string, unknown> }).rewrites.clear()
    }
    let blockOld1Truncate = true
    let blockCurDoneMark = false
    let blockOld2Record = false
    h.setWrite(async (path, text) => {
      if (blockOld1Truncate && path === parentPath && text === '') {
        throw new Error('EIO before 0.1.3 Gen 2 truncate')
      }
      if (blockCurDoneMark && path.startsWith(`${PART_DIR}/outcome-done-`) && path.endsWith(`-${p}`) && text.includes('"retired":true')) {
        throw new Error('EIO persisting shortcut retired done mark')
      }
      if (blockOld2Record && path.includes('outcome-')) {
        throw new Error('old2 stopped before step-2 fallback record')
      }
    })
    h.setStoreSet(async key => {
      if (blockOld2Record && key === `replayed:${TABLE}/${p}`) {
        throw new Error('old2 stopped before step-2 store record')
      }
    })
    await old1.backfill(['spill', 'retry'], mode === 'equal-size' ? 'force' : 'auto')
    blockOld1Truncate = false
    const gen2Fates = mode === 'equal-size' ? 'LL' : 'L'
    const gen2V2Base = {
      size: utf8Length(gen2P),
      sourceFnv1a: fnv1a(gen2P),
      fates: gen2Fates,
      reasons: [],
      refusals: [],
      waits: false,
      seq: mode === 'v2-equal-seq-stored-filed' ? 2 : 1,
      files: [],
      written: [],
    }
    h.store.set(`replayed:v2:${TABLE}/${p}`, {
      ...gen2V2Base,
      ...(mode === 'v2-preserve-v1-still-present' || mode === 'v2-equal-seq-stored-filed'
        ? { preserveUnlistedChildren: true }
        : {}),
    })
    if (mode === 'v2-equal-seq-stored-filed') {
      // Simulate post-clearOppositeSlot recovery where v1 was already cleared, stored v2 carries
      // `preserveUnlistedChildren: true` at seq 2, and an un-cleared companion file ties at seq 2
      // without `preserveUnlistedChildren`: `readJournalSlot` must OR-preserve the flag.
      h.store.delete(`replayed:${TABLE}/${p}`)
      h.files.set(`${PART_DIR}/outcome2-${p}`, sealFile(`${JSON.stringify(gen2V2Base)}\n`))
    }
    expect(h.files.get(parentPath)).toBe(gen2P)
    expect(h.files.has(childPath)).toBe(false)
    expect(
      [...h.files.entries()].some(
        ([k, v]) => k.startsWith(`${PART_DIR}/outcome-done-`) && k.endsWith(`-${p}`) && v.includes('"sending":true'),
      ),
    ).toBe(false)

    // 4. Current `auto` scans `p` before `old2` publishes `childPath`: when `markDone` succeeds,
    // the shortcut persists `preserveUnlistedChildren: true` onto its retired done mark before
    // emptying `p`; when `markDone` fails (EIO), `p` stays intact on disk.
    blockCurDoneMark = mode === 'done-mark-eio'
    const rAuto1 = await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill', 'retry'], 'auto')
    blockCurDoneMark = false
    if (mode === 'done-mark-eio') {
      expect(h.files.get(parentPath)).toBe(gen2P)
    } else {
      expect(rAuto1.error).toBeNull()
      expect(rAuto1.held).toBeNull()
      expect(rAuto1.skippedFiles).toBe(0)
      expect(h.files.get(parentPath)).toBe('')
      expect(h.store.get(`replayed:${TABLE}/${p}`)).toBeUndefined()
      expect(
        [...h.files.entries()].some(
          ([k, v]) =>
            k.startsWith(`${PART_DIR}/outcome-done-`) &&
            k.endsWith(`-${p}`) &&
            v.includes('"preserveUnlistedChildren":true'),
        ),
      ).toBe(true)
    }

    // 5. `old2` finishes step 1 (`writeFile(childPath)`) and stops before step 2 (`record()`).
    blockOld2Record = true
    releaseChildWrite()
    await old2Done
    h.setWrite(null)
    h.setStoreSet(null)
    expect(h.files.get(childPath)).toBe(childText)
    expect(childText).toContain(`R013_UNSENT_${tag}`)

    // 6. Current `auto` MUST preserve `childPath` untouched (never empty it as an already-accounted
    // late copy), and `force` MUST deliver `R013_UNSENT` exactly once and drain all live files.
    const rAuto2 = await h.newCurrent(`cur-${tag}-auto2`).backfill(['spill', 'retry'], 'auto')
    expect(rAuto2.skippedFiles > 0).toBe(true)
    expect(h.files.get(childPath)).toBe(childText)
    expect(h.count(`R013_UNSENT_${tag}`)).toBe(0)

    const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['spill', 'retry'], 'force')
    expect(rForce.error).toBeNull()
    expect(h.count(`R013_UNSENT_${tag}`)).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: readLiveJournal requires supersedesV1 to match every corroborating digest-less v1 record', async () => {
  for (const matchAll of [false, true]) {
    const h = makeInteropHarness()
    const tag = `rlj-supv1-every-${matchAll}`
    const p = `spill-20200101T000000001Z-${tag}-parent.jsonl`
    const c = `retry-20200101T000000002Z-${tag}-child.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const pT = packFiles([dlLine('spill', null, `RLJ_SV1_${tag}`, `${p}#0`)])[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    h.files.set(parentPath, pT)
    h.files.set(
      `${PART_DIR}/outcome-done-013-${p}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: false,
          seq: 5,
          files: [],
          written: [],
          retired: true,
          retiredAt: h.io.now(),
        })}\n`,
      ),
    )
    // Two digest-less corroborating v1 records: store at seq 3 and companion file at seq 4 (when
    // `matchAll === false`) or seq 3 (when `matchAll === true`). `supersedesV1` names only seq 3.
    h.store.set(`replayed:${TABLE}/${p}`, {
      fates: 'L',
      reasons: [],
      refusals: [],
      size: pSize,
      waits: false,
      seq: 3,
      files: [],
      written: [],
    })
    h.files.set(
      `${PART_DIR}/outcome-${p}`,
      sealFile(
        `${JSON.stringify({
          fates: 'L',
          reasons: [],
          refusals: [],
          size: pSize,
          waits: false,
          seq: matchAll ? 3 : 4,
          files: [],
          written: [],
        })}\n`,
      ),
    )
    h.store.set(`replayed:v2:${TABLE}/${p}`, {
      fates: 'W',
      reasons: [],
      refusals: [],
      size: pSize,
      sourceFnv1a: pDigest,
      waits: true,
      seq: 1,
      files: [c],
      written: [false],
      supersedesV1: { size: pSize, seq: 3, fates: 'L', files: [] },
    })

    const reader = h.newCurrent(`cur-${tag}-reader`) as unknown as {
      readLiveJournal: (
        path: string,
        source: {
          dir: string
          name: string
          kind: 'spill' | 'retry' | 'rejected'
          size: number
          recordKey: string
          recordFiles: readonly string[]
          v2RecordKey: string
          v2RecordFiles: readonly string[]
          live: boolean
        },
      ) => Promise<{ found?: { v2?: boolean; journal?: { fates?: string; files?: string[] } } | 'conflict' }>
    }
    const res = await reader.readLiveJournal(parentPath, {
      dir: PART_DIR,
      name: p,
      kind: 'spill',
      size: pSize,
      recordKey: `replayed:${TABLE}/${p}`,
      recordFiles: [`${PART_DIR}/outcome-${p}`, `${PART_DIR}/outcome-b-${p}`],
      v2RecordKey: `replayed:v2:${TABLE}/${p}`,
      v2RecordFiles: [`${PART_DIR}/outcome2-${p}`, `${PART_DIR}/outcome2-b-${p}`],
      live: true,
    })

    if (matchAll) {
      expect(typeof res.found === 'object' && res.found !== null).toBe(true)
      expect((res.found as { v2?: boolean }).v2).toBe(true)
      expect((res.found as { journal?: { fates?: string } }).journal?.fates).toBe('W')
    } else {
      expect(res.found).toBe('conflict')
      const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['spill'], 'auto')
      expect(rAuto.skippedFiles).toBe(1)
      expect(rAuto.held ?? '').toContain('conflict')
      expect(h.files.get(parentPath)).toBe(pT)
      expect(h.files.has(`${PART_DIR}/${c}`)).toBe(false)
    }
  }
})

type SlotSourceForTest = {
  dir: string
  name: string
  kind: 'spill' | 'retry' | 'rejected'
  size: number
  fnv1a?: string
  strictFnv1a?: boolean
  recordKey: string
  recordFiles: readonly string[]
  v2RecordKey: string
  v2RecordFiles: readonly string[]
  live: boolean
}
type SlotResultForTest = { found?: { journal: Record<string, unknown>; filed: boolean; v2?: boolean } }
type SlotReaderForTest = {
  readJournalSlot: (
    source: SlotSourceForTest,
    key: string,
    files: readonly string[],
    v2: boolean,
  ) => Promise<SlotResultForTest>
  readJournal: (source: SlotSourceForTest) => Promise<{ journal: Record<string, unknown>; filed: boolean; markBy?: string } | 'torn' | 'conflict' | undefined>
  doneMarks: (
    source: SlotSourceForTest,
    entries: readonly { name: string; kind?: string; size: number }[],
  ) => Promise<{ done?: Record<string, unknown>; markBy?: string; torn: boolean }>
}

const makeSlotSourceForTest = (p: string, size: number, digest?: string): SlotSourceForTest => ({
  dir: PART_DIR,
  name: p,
  kind: 'spill',
  size,
  ...(digest !== undefined ? { fnv1a: digest } : {}),
  recordKey: `replayed:${TABLE}/${p}`,
  recordFiles: [`${PART_DIR}/outcome-${p}`, `${PART_DIR}/outcome-b-${p}`],
  v2RecordKey: `replayed:v2:${TABLE}/${p}`,
  v2RecordFiles: [`${PART_DIR}/outcome2-${p}`, `${PART_DIR}/outcome2-b-${p}`],
  live: true,
})

test('interop: readJournalSlot differing files winner preserves preserveUnlistedChildren without mutating stored record', async () => {
  for (const subcase of ['v2-stored-wins', 'v2-filed-wins', 'v1-filed-wins'] as const) {
    const h = makeInteropHarness()
    const tag = `winner-files-${subcase}`
    const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const c1 = `retry-20200101T000000002Z-${tag}-c1.jsonl`
    const c2 = `retry-20200101T000000003Z-${tag}-c2.jsonl`
    const pT = packFiles([dlLine('spill', null, `WF_${tag}`, `${p}#0`)])[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    const isV2 = subcase !== 'v1-filed-wins'
    const storedRec: Record<string, unknown> =
      subcase === 'v2-stored-wins'
        ? { size: pSize, sourceFnv1a: pDigest, fates: 'W', reasons: [], refusals: [], waits: true, seq: 3, files: [c1, c2], written: [true, false] }
        : {
            size: pSize,
            ...(isV2 ? { sourceFnv1a: pDigest } : {}),
            fates: 'W',
            reasons: [],
            refusals: [],
            waits: true,
            seq: 2,
            files: [c1],
            written: [true],
            preserveUnlistedChildren: true,
          }
    const filedRec: Record<string, unknown> =
      subcase === 'v2-stored-wins'
        ? {
            size: pSize,
            sourceFnv1a: pDigest,
            fates: 'W',
            reasons: [],
            refusals: [],
            waits: true,
            seq: 2,
            files: [c1],
            written: [true],
            preserveUnlistedChildren: true,
          }
        : {
            size: pSize,
            ...(isV2 ? { sourceFnv1a: pDigest } : {}),
            fates: 'W',
            reasons: [],
            refusals: [],
            waits: true,
            seq: 3,
            files: [c1, c2],
            written: [true, false],
          }
    const src = makeSlotSourceForTest(p, pSize, isV2 ? pDigest : undefined)
    h.store.set(isV2 ? src.v2RecordKey : src.recordKey, storedRec)
    h.files.set((isV2 ? src.v2RecordFiles[0] : src.recordFiles[0])!, sealFile(`${JSON.stringify(filedRec)}\n`))

    const reader = h.newCurrent(`cur-${tag}`) as unknown as SlotReaderForTest
    const res = await reader.readJournalSlot(src, isV2 ? src.v2RecordKey : src.recordKey, isV2 ? src.v2RecordFiles : src.recordFiles, isV2)
    expect(res.found?.journal.preserveUnlistedChildren).toBe(true)
    expect(res.found?.journal.seq).toBe(3)
    if (subcase === 'v2-stored-wins') {
      // Must return a shallow copy rather than mutating the cached stored record in place.
      expect(res.found?.journal).not.toBe(storedRec)
      expect(storedRec.preserveUnlistedChildren).toBeUndefined()
    }
  }
})

test('interop: readJournalSlot differing fates and sourceFnv1a winner preserves preserveUnlistedChildren without mutating stored record', async () => {
  for (const subcase of ['v2-diff-fates', 'v2-diff-digest'] as const) {
    const h = makeInteropHarness()
    const tag = `winner-meta-${subcase}`
    const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const pT = packFiles([dlLine('spill', null, `WM_${tag}`, `${p}#0`)])[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    const otherDigest = pDigest === 'deadbeef' ? 'cafebabe' : 'deadbeef'
    const storedRec: Record<string, unknown> =
      subcase === 'v2-diff-fates'
        ? { size: pSize, sourceFnv1a: pDigest, fates: 'LL', reasons: [], refusals: [], waits: false, seq: 3, files: [], written: [] }
        : {
            size: pSize,
            sourceFnv1a: pDigest,
            fates: 'L',
            reasons: [],
            refusals: [],
            waits: false,
            seq: 2,
            files: [],
            written: [],
            preserveUnlistedChildren: true,
          }
    const filedRec: Record<string, unknown> =
      subcase === 'v2-diff-fates'
        ? {
            size: pSize,
            sourceFnv1a: pDigest,
            fates: 'LW',
            reasons: [],
            refusals: [],
            waits: false,
            seq: 2,
            files: [],
            written: [],
            preserveUnlistedChildren: true,
          }
        : { size: pSize, sourceFnv1a: otherDigest, fates: 'L', reasons: [], refusals: [], waits: false, seq: 3, files: [], written: [] }
    const src = makeSlotSourceForTest(p, pSize, subcase === 'v2-diff-fates' ? pDigest : undefined)
    h.store.set(src.v2RecordKey, storedRec)
    h.files.set(src.v2RecordFiles[0]!, sealFile(`${JSON.stringify(filedRec)}\n`))

    const reader = h.newCurrent(`cur-${tag}`) as unknown as SlotReaderForTest
    const res = await reader.readJournalSlot(src, src.v2RecordKey, src.v2RecordFiles, true)
    expect(res.found?.journal.preserveUnlistedChildren).toBe(true)
    expect(res.found?.journal.seq).toBe(3)
    if (subcase === 'v2-diff-fates') {
      expect(res.found?.journal).not.toBe(storedRec)
      expect(storedRec.preserveUnlistedChildren).toBeUndefined()
    }
  }
})

test('interop: pickJournalSlots matchesSupersededV1 carries preserveUnlistedChildren without mutating inputs and persists end-to-end', async () => {
  const h = makeInteropHarness()
  const tag = 'winner-pick-supv1'
  const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
  const c = `retry-20200101T000000002Z-${tag}-c.jsonl`
  const parentPath = `${PART_DIR}/${p}`
  const childPath = `${PART_DIR}/${c}`
  const pT = packFiles([dlLine('spill', null, `WP_P_${tag}`, `${p}#0`)])[0]!
  const cT = packFiles([dlLine('retry', null, `WP_UNSENT_${tag}`, `${p}#1`)], p)[0]!
  const pSize = utf8Length(pT)
  const pDigest = fnv1a(pT)

  const v1Journal: Record<string, unknown> = {
    size: pSize,
    fates: 'L',
    reasons: [],
    refusals: [],
    waits: false,
    seq: 2,
    files: [],
    written: [],
    preserveUnlistedChildren: true,
  }
  const v2Journal: Record<string, unknown> = {
    size: pSize,
    sourceFnv1a: pDigest,
    fates: 'L',
    reasons: [],
    refusals: [],
    waits: false,
    seq: 3,
    files: [],
    written: [],
    supersedesV1: { size: pSize, seq: 2, fates: 'L', files: [] },
  }
  const v1Found = { journal: v1Journal, filed: false }
  const v2Found = { journal: v2Journal, filed: false, v2: true }
  const pick = (CurrentWriter as unknown as {
    pickJournalSlots: (
      v1: { found?: typeof v1Found; torn: boolean },
      v2: { found?: typeof v2Found; torn: boolean },
    ) => { journal: Record<string, unknown>; filed: boolean; v2?: boolean } | 'conflict' | undefined
  }).pickJournalSlots
  const picked = pick({ found: v1Found, torn: false }, { found: v2Found, torn: false })
  expect(typeof picked === 'object' && picked !== null).toBe(true)
  const pickedObj = picked as { journal: Record<string, unknown>; filed: boolean; v2?: boolean }
  expect(pickedObj.journal.preserveUnlistedChildren).toBe(true)
  expect(pickedObj).not.toBe(v2Found)
  expect(pickedObj.journal).not.toBe(v2Journal)
  expect(v2Journal.preserveUnlistedChildren).toBeUndefined()

  // End-to-end persistence through `auto` retirement -> `parentFate` preserves late unlisted child.
  h.files.set(parentPath, pT)
  h.store.set(`replayed:${TABLE}/${p}`, { ...v1Journal })
  h.store.set(`replayed:v2:${TABLE}/${p}`, { ...v2Journal })
  const rAuto1 = await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill'], 'auto')
  expect(rAuto1.error).toBeNull()
  expect(rAuto1.held).toBeNull()
  expect(h.files.get(parentPath)).toBe('')
  expect(
    [...h.files.entries()].some(
      ([k, v]) => k.startsWith(`${PART_DIR}/outcome-done-`) && k.endsWith(`-${p}`) && v.includes('"preserveUnlistedChildren":true'),
    ),
  ).toBe(true)

  h.files.set(childPath, cT)
  const rAuto2 = await h.newCurrent(`cur-${tag}-auto2`).backfill(['retry'], 'auto')
  expect(rAuto2.skippedFiles).toBe(1)
  expect(rAuto2.held ?? '').toContain('conflicting replay records')
  expect(h.files.get(childPath)).toBe(cT)
  expect(h.count(`WP_UNSENT_${tag}`)).toBe(0)

  const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['retry'], 'force')
  expect(rForce.error).toBeNull()
  expect(h.count(`WP_UNSENT_${tag}`)).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})

test('interop: readJournalSlot multi-file companion selection carries preserveUnlistedChildren to higher-seq winner', async () => {
  const h = makeInteropHarness()
  const tag = 'winner-companions'
  const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
  const pT = packFiles([dlLine('spill', null, `WC_${tag}`, `${p}#0`)])[0]!
  const pSize = utf8Length(pT)
  const pDigest = fnv1a(pT)
  const src = makeSlotSourceForTest(p, pSize, pDigest)
  h.files.set(
    src.v2RecordFiles[0]!,
    sealFile(
      `${JSON.stringify({
        size: pSize,
        sourceFnv1a: pDigest,
        fates: 'L',
        reasons: [],
        refusals: [],
        waits: false,
        seq: 1,
        files: [],
        written: [],
        preserveUnlistedChildren: true,
      })}\n`,
    ),
  )
  h.files.set(
    src.v2RecordFiles[1]!,
    sealFile(
      `${JSON.stringify({
        size: pSize,
        sourceFnv1a: pDigest,
        fates: 'L',
        reasons: [],
        refusals: [],
        waits: false,
        seq: 2,
        files: [],
        written: [],
      })}\n`,
    ),
  )
  const reader = h.newCurrent(`cur-${tag}`) as unknown as SlotReaderForTest
  const res = await reader.readJournalSlot(src, src.v2RecordKey, src.v2RecordFiles, true)
  expect(res.found?.journal.seq).toBe(2)
  expect(res.found?.journal.preserveUnlistedChildren).toBe(true)
})

// Guards `mergeSameSlot`'s differing-files preserve carry directly now that `resolveSubGroup` reads merged slot outputs instead of a raw subgroup scan.
test('interop: parentFate mergeSameSlot preserves preserveUnlistedChildren across disagreeing v2 companion files in both seq orders', async () => {
  for (const order of ['b-higher-seq', 'a-higher-seq'] as const) {
    const h = makeInteropHarness()
    const tag = `pf-merge-v2-${order}`
    const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const c1 = `retry-20200101T000000002Z-${tag}-c1.jsonl`
    const c2 = `retry-20200101T000000003Z-${tag}-c2.jsonl`
    const unlisted = `retry-20200101T000000004Z-${tag}-unlisted.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const unlistedPath = `${PART_DIR}/${unlisted}`
    const pT = packFiles([dlLine('spill', null, `PFM_P_${tag}`, `${p}#0`)])[0]!
    const uT = packFiles([dlLine('retry', null, `PFM_UNSENT_${tag}`, `${p}#1`)], p)[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    const put = (name: string, value: unknown) =>
      h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))

    // Emptied parent with a certified retired done mark lacking `preserveUnlistedChildren`,
    // plus two v2 companion files disagreeing on `files` where ONLY the lower-seq losing
    // companion carries `preserveUnlistedChildren: true`.
    h.files.set(parentPath, '')
    h.files.set(unlistedPath, uT)
    put(`outcome-done-curd-${p}`, {
      size: pSize,
      sourceFnv1a: pDigest,
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 3,
      files: [c1, c2],
      written: [true, true],
      retired: true,
      retiredAt: h.io.now(),
    })
    const loserV2 = {
      size: pSize,
      sourceFnv1a: pDigest,
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: true,
      seq: 1,
      files: [c1],
      written: [true],
      preserveUnlistedChildren: true,
    }
    const winnerV2 = {
      size: pSize,
      sourceFnv1a: pDigest,
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: true,
      seq: 2,
      files: [c1, c2],
      written: [true, true],
    }
    if (order === 'b-higher-seq') {
      put(`outcome2-${p}`, loserV2)
      put(`outcome2-b-${p}`, winnerV2)
    } else {
      put(`outcome2-${p}`, winnerV2)
      put(`outcome2-b-${p}`, loserV2)
    }

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['retry'], 'auto')
    expect(rAuto.skippedFiles).toBe(1)
    expect(rAuto.held ?? '').toContain('conflicting replay records')
    expect(h.files.get(unlistedPath)).toBe(uT)
    expect(h.count(`PFM_UNSENT_${tag}`)).toBe(0)

    const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['retry'], 'force')
    expect(rForce.error).toBeNull()
    expect(h.count(`PFM_UNSENT_${tag}`)).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: parentFate resolveSubGroup carries preserveUnlistedChildren across done-record seq and digest tie-breaks', async () => {
  for (const mode of ['ds-gt-bs', 'ds-lt-bs', 'eq-seq-dhas', 'eq-seq-bhas-only'] as const) {
    const h = makeInteropHarness()
    const tag = `pf-done-carry-${mode}`
    const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const unlisted = `retry-20200101T000000002Z-${tag}-unlisted.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const unlistedPath = `${PART_DIR}/${unlisted}`
    const pT = packFiles([dlLine('spill', null, `PFDC_P_${tag}`, `${p}#0`)])[0]!
    const uT = packFiles([dlLine('retry', null, `PFDC_UNSENT_${tag}`, `${p}#1`)], p)[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    const put = (name: string, value: unknown) =>
      h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))

    h.files.set(parentPath, '')
    h.files.set(unlistedPath, uT)
    const baseDone = {
      size: pSize,
      fates: 'L',
      reasons: [],
      refusals: [],
      waits: false,
      files: [],
      written: [],
      retired: true,
      retiredAt: h.io.now(),
    }
    if (mode === 'ds-gt-bs') {
      put(`outcome-done-a1-${p}`, { ...baseDone, sourceFnv1a: pDigest, seq: 1, preserveUnlistedChildren: true })
      put(`outcome-done-b2-${p}`, { ...baseDone, sourceFnv1a: pDigest, seq: 2 })
    } else if (mode === 'ds-lt-bs') {
      put(`outcome-done-a1-${p}`, { ...baseDone, sourceFnv1a: pDigest, seq: 2 })
      put(`outcome-done-b2-${p}`, { ...baseDone, sourceFnv1a: pDigest, seq: 1, preserveUnlistedChildren: true })
    } else if (mode === 'eq-seq-dhas') {
      put(`outcome-done-a1-${p}`, { ...baseDone, sourceFnv1a: pDigest, seq: 2, preserveUnlistedChildren: true })
      put(`outcome-done-b2-${p}`, { ...baseDone, sourceFnv1a: pDigest, seq: 2 })
    } else {
      put(`outcome-done-a1-${p}`, { ...baseDone, sourceFnv1a: pDigest, seq: 2 })
      put(`outcome-done-b2-${p}`, { ...baseDone, seq: 2, preserveUnlistedChildren: true })
    }

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['retry'], 'auto')
    expect(rAuto.skippedFiles).toBe(1)
    expect(rAuto.held ?? '').toContain('conflicting replay records')
    expect(h.files.get(unlistedPath)).toBe(uT)
    expect(h.count(`PFDC_UNSENT_${tag}`)).toBe(0)

    const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['retry'], 'force')
    expect(rForce.error).toBeNull()
    expect(h.count(`PFDC_UNSENT_${tag}`)).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: parentFate mergeDoneRecords preserves preserveUnlistedChildren through an equal-seq tie superseded by a higher-seq done mark', async () => {
  for (const order of ['other-first', 'winner-first'] as const) {
    const h = makeInteropHarness()
    const tag = `pf-merge-done-${order}`
    const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const c1 = `retry-20200101T000000002Z-${tag}-c1.jsonl`
    const c2 = `retry-20200101T000000003Z-${tag}-c2.jsonl`
    const unlisted = `retry-20200101T000000004Z-${tag}-unlisted.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const unlistedPath = `${PART_DIR}/${unlisted}`
    const pT = packFiles([dlLine('spill', null, `PFMD_P_${tag}`, `${p}#0`)])[0]!
    const uT = packFiles([dlLine('retry', null, `PFMD_UNSENT_${tag}`, `${p}#1`)], p)[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    const put = (name: string, value: unknown) =>
      h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))

    // Two equal-seq (seq: 2) cross-version marks disagree on `files`, invoking `mergeDoneRecords`
    // where ONLY the digest-less losing mark carries `preserveUnlistedChildren: true`. A third
    // higher-seq (seq: 3) mark clears `doneConflict`, so only `mergeDoneRecords`'s OR preserves
    // `preserveUnlistedChildren` and keeps the unlisted retry child from being dropped.
    h.files.set(parentPath, '')
    h.files.set(unlistedPath, uT)
    const flaggedOther = {
      size: pSize,
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 2,
      files: [c1],
      written: [true],
      retired: true,
      retiredAt: h.io.now(),
      preserveUnlistedChildren: true,
    }
    const unflaggedWinner = {
      size: pSize,
      sourceFnv1a: pDigest,
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 2,
      files: [c1, c2],
      written: [true, true],
      retired: true,
      retiredAt: h.io.now(),
    }
    if (order === 'other-first') {
      put(`outcome-done-a1-${p}`, flaggedOther)
      put(`outcome-done-a2-${p}`, unflaggedWinner)
    } else {
      put(`outcome-done-a1-${p}`, unflaggedWinner)
      put(`outcome-done-a2-${p}`, flaggedOther)
    }
    put(`outcome-done-z3-${p}`, {
      size: pSize,
      sourceFnv1a: pDigest,
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 3,
      files: [c1, c2],
      written: [true, true],
      retired: true,
      retiredAt: h.io.now(),
    })

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['retry'], 'auto')
    expect(rAuto.skippedFiles).toBe(1)
    expect(rAuto.held ?? '').toContain('conflicting replay records')
    expect(h.files.get(unlistedPath)).toBe(uT)
    expect(h.count(`PFMD_UNSENT_${tag}`)).toBe(0)

    const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['retry'], 'force')
    expect(rForce.error).toBeNull()
    expect(h.count(`PFMD_UNSENT_${tag}`)).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: parentFate carries preserveUnlistedChildren across v1 retired-shadow companions and v1 stored-to-filed retirement', async () => {
  for (const mode of ['f-retired-wins', 'v1filed-retired-wins', 'stored-to-filed-shadow'] as const) {
    const h = makeInteropHarness()
    const tag = `pf-v1-shadow-${mode}`
    const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const c1 = `retry-20200101T000000002Z-${tag}-c1.jsonl`
    const c2 = `retry-20200101T000000003Z-${tag}-c2.jsonl`
    const unlisted = `retry-20200101T000000004Z-${tag}-unlisted.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const unlistedPath = `${PART_DIR}/${unlisted}`
    const pT = packFiles([dlLine('spill', null, `PFV1_P_${tag}`, `${p}#0`)])[0]!
    const uT = packFiles([dlLine('retry', null, `PFV1_UNSENT_${tag}`, `${p}#1`)], p)[0]!
    const pSize = utf8Length(pT)
    const put = (name: string, value: unknown) =>
      h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))

    h.files.set(parentPath, '')
    h.files.set(unlistedPath, uT)
    const unretiredFlagged = {
      size: pSize,
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: true,
      seq: 1,
      files: [c1],
      written: [true],
      preserveUnlistedChildren: true,
    }
    const retiredShadow = {
      size: pSize,
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 2,
      files: [c1, c2],
      written: [true, true],
      retired: true,
      retiredAt: h.io.now(),
    }
    if (mode === 'f-retired-wins') {
      put(`outcome-${p}`, unretiredFlagged)
      put(`outcome-b-${p}`, retiredShadow)
    } else if (mode === 'v1filed-retired-wins') {
      put(`outcome-${p}`, retiredShadow)
      put(`outcome-b-${p}`, unretiredFlagged)
    } else {
      h.store.set(`replayed:${TABLE}/${p}`, unretiredFlagged)
      put(`outcome-${p}`, retiredShadow)
    }

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['retry'], 'auto')
    expect(rAuto.skippedFiles).toBe(1)
    expect(rAuto.held ?? '').toContain('conflicting replay records')
    expect(h.files.get(unlistedPath)).toBe(uT)
    expect(h.count(`PFV1_UNSENT_${tag}`)).toBe(0)

    const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['retry'], 'force')
    expect(rForce.error).toBeNull()
    expect(h.count(`PFV1_UNSENT_${tag}`)).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: parentFate mergeSameSlot preserves preserveUnlistedChildren across same-files v2 companions and stored-vs-filed merges', async () => {
  for (const mode of ['b-higher-seq', 'a-higher-seq', 'stored-vs-filed'] as const) {
    const h = makeInteropHarness()
    const tag = `pf-same-files-v2-${mode}`
    const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
    const c1 = `retry-20200101T000000002Z-${tag}-c1.jsonl`
    const unlisted = `retry-20200101T000000003Z-${tag}-unlisted.jsonl`
    const parentPath = `${PART_DIR}/${p}`
    const unlistedPath = `${PART_DIR}/${unlisted}`
    const pT = packFiles([dlLine('spill', null, `PFSF_P_${tag}`, `${p}#0`)])[0]!
    const uT = packFiles([dlLine('retry', null, `PFSF_UNSENT_${tag}`, `${p}#1`)], p)[0]!
    const pSize = utf8Length(pT)
    const pDigest = fnv1a(pT)
    const put = (name: string, value: unknown) =>
      h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))

    h.files.set(parentPath, '')
    h.files.set(unlistedPath, uT)
    put(`outcome-done-curd-${p}`, {
      size: pSize,
      sourceFnv1a: pDigest,
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: false,
      seq: 3,
      files: [c1],
      written: [true],
      retired: true,
      retiredAt: h.io.now(),
    })
    const loserV2 = {
      size: pSize,
      sourceFnv1a: pDigest,
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: true,
      seq: 1,
      files: [c1],
      written: [true],
      preserveUnlistedChildren: true,
    }
    const winnerV2 = {
      size: pSize,
      sourceFnv1a: pDigest,
      fates: 'W',
      reasons: [],
      refusals: [],
      waits: true,
      seq: 2,
      files: [c1],
      written: [true],
    }
    if (mode === 'b-higher-seq') {
      put(`outcome2-${p}`, loserV2)
      put(`outcome2-b-${p}`, winnerV2)
    } else if (mode === 'a-higher-seq') {
      put(`outcome2-${p}`, winnerV2)
      put(`outcome2-b-${p}`, loserV2)
    } else {
      h.store.set(`replayed:v2:${TABLE}/${p}`, loserV2)
      put(`outcome2-${p}`, winnerV2)
    }

    const rAuto = await h.newCurrent(`cur-${tag}-auto`).backfill(['retry'], 'auto')
    expect(rAuto.skippedFiles).toBe(1)
    expect(rAuto.held ?? '').toContain('conflicting replay records')
    expect(h.files.get(unlistedPath)).toBe(uT)
    expect(h.count(`PFSF_UNSENT_${tag}`)).toBe(0)

    const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['retry'], 'force')
    expect(rForce.error).toBeNull()
    expect(h.count(`PFSF_UNSENT_${tag}`)).toBe(1)
    expect(h.liveDataFiles()).toEqual([])
  }
})

test('interop: doneMarks and readJournal carry preserveUnlistedChildren from lower-seq and lower-digestRank marks without mutating inputs', async () => {
  // Higher-seq mark and higher-digestRank marks (both with `source.fnv1a` via `legacyResumed`
  // rank 1 vs certified rank 3, and without `source.fnv1a` via digest-less rank 0 vs certified
  // rank 3) carry `preserveUnlistedChildren: true` from the losing candidate in both filename
  // sort orders without losing `markBy` or mutating inputs.
  for (const mode of ['higher-seq', 'higher-digest-rank', 'higher-digest-rank-no-fnv1a'] as const) {
    for (const order of ['low-first', 'high-first'] as const) {
      const h = makeInteropHarness()
      const tag = `donemarks-preserve-${mode}-${order}`
      const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
      const pT = packFiles([dlLine('spill', null, `DMP_${tag}`, `${p}#0`)])[0]!
      const pSize = utf8Length(pT)
      const pDigest = fnv1a(pT)
      const put = (name: string, value: unknown) =>
        h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))

      const lowMarkBy = order === 'low-first' ? 'alow' : 'zlow'
      const highMarkBy = order === 'low-first' ? 'zhigh' : 'ahigh'
      put(`outcome-done-${lowMarkBy}-${p}`, {
        size: pSize,
        ...(mode !== 'higher-digest-rank-no-fnv1a' ? { sourceFnv1a: pDigest } : {}),
        ...(mode === 'higher-digest-rank' ? { legacyResumed: true } : {}),
        fates: 'L',
        reasons: [],
        refusals: [],
        waits: false,
        seq: 2,
        files: [],
        written: [],
        retired: true,
        retiredAt: h.io.now(),
        preserveUnlistedChildren: true,
      })
      put(`outcome-done-${highMarkBy}-${p}`, {
        size: pSize,
        sourceFnv1a: pDigest,
        fates: 'L',
        reasons: [],
        refusals: [],
        waits: false,
        seq: mode === 'higher-seq' ? 3 : 2,
        files: [],
        written: [],
        retired: true,
        retiredAt: h.io.now(),
      })

      const src = makeSlotSourceForTest(p, pSize, mode === 'higher-digest-rank-no-fnv1a' ? undefined : pDigest)
      const reader = h.newCurrent(`cur-${tag}`) as unknown as SlotReaderForTest & {
        doneMarksAll: (
          source: SlotSourceForTest,
          entries: readonly { name: string; kind?: string; size: number }[],
        ) => Promise<{ records: Record<string, unknown>[]; torn: boolean; markBys: (string | undefined)[] }>
      }
      const entries = await h.io.listDir(PART_DIR)

      // Freeze every record returned by `doneMarksAll` so any in-place mutation throws.
      const origDoneMarksAll = reader.doneMarksAll.bind(reader)
      const frozenRecords: Record<string, unknown>[] = []
      reader.doneMarksAll = async (s, e) => {
        const res = await origDoneMarksAll(s, e)
        for (const rec of res.records) {
          Object.freeze(rec)
          frozenRecords.push(rec)
        }
        return res
      }

      const dm = await reader.doneMarks(src, entries)
      expect(dm.torn).toBe(false)
      expect(dm.done?.seq).toBe(mode === 'higher-seq' ? 3 : 2)
      expect(dm.done?.preserveUnlistedChildren).toBe(true)
      expect(dm.markBy).toBe(highMarkBy)
      const rawHigh = frozenRecords.find(r => r.preserveUnlistedChildren !== true)
      expect(rawHigh).toBeDefined()
      expect(rawHigh?.preserveUnlistedChildren).toBeUndefined()
      expect(dm.done).not.toBe(rawHigh)

      reader.doneMarksAll = origDoneMarksAll
      const rj = await reader.readJournal(src)
      expect(typeof rj === 'object' && rj !== null).toBe(true)
      const found = rj as { journal: Record<string, unknown>; filed: boolean; markBy?: string }
      expect(found.journal.seq).toBe(mode === 'higher-seq' ? 3 : 2)
      expect(found.journal.preserveUnlistedChildren).toBe(true)
      expect(found.markBy).toBe(highMarkBy)
    }
  }
})

test('interop: doneMarks preserves preserveUnlistedChildren across rewrite recovery when lower-seq mark disappears', async () => {
  // `readLiveJournal` reads `seq: 2` (`preserveUnlistedChildren: true`) alongside `seq: 3` (no
  // flag). When the `seq: 2` mark is removed before `writeOut` checks the retired marks,
  // `writeOut` still holds `rewrite.preserveUnlistedChildren === true`, writes a new done mark
  // carrying `preserveUnlistedChildren: true`, empties `p`, preserves a late unlisted retry child
  // under `auto`, and delivers it once under `force`.
  const h = makeInteropHarness()
  const tag = 'donemarks-preserve-e2e'
  const p = `spill-20200101T000000001Z-${tag}-p.jsonl`
  const c = `retry-20200101T000000002Z-${tag}-c.jsonl`
  const parentPath = `${PART_DIR}/${p}`
  const childPath = `${PART_DIR}/${c}`
  const lowMarkPath = `${PART_DIR}/outcome-done-low-${p}`
  const pT = packFiles([dlLine('spill', null, `DMPE_P_${tag}`, `${p}#0`)])[0]!
  const cT = packFiles([dlLine('retry', null, `DMPE_UNSENT_${tag}`, `${p}#1`)], p)[0]!
  const pSize = utf8Length(pT)
  const pDigest = fnv1a(pT)
  const put = (name: string, value: unknown) =>
    h.files.set(`${PART_DIR}/${name}`, sealFile(`${JSON.stringify(value)}\n`))

  h.files.set(parentPath, pT)
  put(`outcome-done-low-${p}`, {
    size: pSize,
    sourceFnv1a: pDigest,
    fates: 'L',
    reasons: [],
    refusals: [],
    waits: false,
    seq: 2,
    files: [],
    written: [],
    retired: true,
    retiredAt: h.io.now(),
    preserveUnlistedChildren: true,
  })
  put(`outcome-done-high-${p}`, {
    size: pSize,
    sourceFnv1a: pDigest,
    fates: 'L',
    reasons: [],
    refusals: [],
    waits: false,
    seq: 3,
    files: [],
    written: [],
    retired: true,
    retiredAt: h.io.now(),
  })

  // Simulate concurrent cleanup removing the older `seq: 2` done mark immediately after
  // `readLiveJournal` has read it (leaving only `seq: 3` without `preserveUnlistedChildren`).
  let lowReads = 0
  h.setRead(async path => {
    if (path === lowMarkPath) {
      lowReads += 1
      if (lowReads === 1) {
        const text = h.files.get(lowMarkPath)
        h.files.delete(lowMarkPath)
        return text
      }
    }
    return undefined
  })

  const rAuto1 = await h.newCurrent(`cur-${tag}-auto1`).backfill(['spill'], 'auto')
  h.setRead(null)
  expect(lowReads).toBe(1)
  expect(rAuto1.error).toBeNull()
  expect(rAuto1.held).toBeNull()
  expect(h.files.get(parentPath)).toBe('')
  expect(h.files.has(lowMarkPath)).toBe(false)
  expect(
    [...h.files.entries()].some(
      ([k, v]) => k.startsWith(`${PART_DIR}/outcome-done-`) && k.endsWith(`-${p}`) && v.includes('"preserveUnlistedChildren":true'),
    ),
  ).toBe(true)

  h.files.set(childPath, cT)
  const rAuto2 = await h.newCurrent(`cur-${tag}-auto2`).backfill(['retry'], 'auto')
  expect(rAuto2.skippedFiles).toBe(1)
  expect(rAuto2.held ?? '').toContain('conflicting replay records')
  expect(h.files.get(childPath)).toBe(cT)
  expect(h.count(`DMPE_UNSENT_${tag}`)).toBe(0)

  const rForce = await h.newCurrent(`cur-${tag}-force`).backfill(['retry'], 'force')
  expect(rForce.error).toBeNull()
  expect(h.count(`DMPE_UNSENT_${tag}`)).toBe(1)
  expect(h.liveDataFiles()).toEqual([])
})
