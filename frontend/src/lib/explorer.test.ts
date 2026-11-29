import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, expect } from 'vitest'
import {
  layout, kindsPresent, neighborhood, COL_W, MAX_COLS, MAX_ROWS,
  questionChip, questionFailed, questionFilter, questionNote, questionOk,
} from './explorer'
import type { GraphFull } from '../api/types'

// explorer.ts is the Graph Explorer's whole layout brain. It must be deterministic
// (a shared ?node=/?focus= link reproduces the view) and must never render a dangling
// half-edge. Validated on a synthetic graph AND the real sample fixture so fixture
// drift fails the build — the same guarantee blast.test.ts holds for blast radius.
const SAMPLE = join(process.cwd(), 'public', 'sample')
const read = (f: string): GraphFull => JSON.parse(readFileSync(join(SAMPLE, f), 'utf-8'))

function synthetic(): GraphFull {
  return {
    directed: true,
    multigraph: false,
    nodes: [
      { id: 'internet', kind: 'InternetSource' },
      { id: 'ec2', kind: 'EC2Instance', name: 'web-1' },
      { id: 'role', kind: 'IAMRole' },
      { id: 'admin', kind: 'AdminCapability' },
      { id: 'bucket', kind: 'S3Bucket', crown_jewel: true, public: false },
      { id: 'orphan', kind: 'S3Bucket' }, // no edges
    ],
    edges: [
      { source: 'internet', target: 'ec2', kind: 'EXPOSED_TO' },
      { source: 'ec2', target: 'role', kind: 'HAS_ROLE' },
      { source: 'role', target: 'admin', kind: 'CAN_PRIVESC_TO' },
      { source: 'role', target: 'bucket', kind: 'CAN_READ_DATA' },
    ],
  }
}

describe('layout — basics', () => {
  it('lays out every node when unfiltered, and reports pre-filter totals', () => {
    const g = synthetic()
    const l = layout(g)
    expect(l.nodes).toHaveLength(6)
    expect(l.edges).toHaveLength(4)
    expect(l.total).toEqual({ nodes: 6, edges: 4 })
  })

  it('is deterministic — same input lays out byte-identically', () => {
    const g = synthetic()
    expect(JSON.stringify(layout(g))).toEqual(JSON.stringify(layout(g)))
  })

  it('orders bands by the attack narrative (internet left, data right)', () => {
    const g = synthetic()
    const kinds = layout(g).bands.map((b) => b.kind)
    expect(kinds.indexOf('InternetSource')).toBeLessThan(kinds.indexOf('EC2Instance'))
    expect(kinds.indexOf('IAMRole')).toBeLessThan(kinds.indexOf('AdminCapability'))
    expect(kinds.indexOf('AdminCapability')).toBeLessThan(kinds.indexOf('S3Bucket'))
  })

  it('assigns one x-column per kind', () => {
    const g = synthetic()
    const l = layout(g)
    const xByKind = new Map<string, Set<number>>()
    for (const n of l.nodes) {
      if (!xByKind.has(n.kind)) xByKind.set(n.kind, new Set())
      xByKind.get(n.kind)!.add(n.x)
    }
    for (const xs of xByKind.values()) expect(xs.size).toBe(1)
  })

  // One column per kind in ONE row made a ten-kind graph a strip the canvas shrank to a
  // quarter size to fit, and no label could be read. The bands wrap instead.
  it('never lays out wider than MAX_COLS columns, however many kinds there are', () => {
    const kinds = ['InternetSource', 'ApiGateway', 'EC2Instance', 'ECRImage', 'InstanceProfile',
                   'IAMRole', 'Vulnerability', 'S3Bucket', 'NetworkInterface', 'Route53Record']
    const l = layout({ directed: true, multigraph: false, edges: [],
                       nodes: kinds.map((kind, i) => ({ id: `n${i}`, kind })) })
    expect(l.bands).toHaveLength(10)
    expect(Math.max(...l.nodes.map((n) => n.x))).toBe((MAX_COLS - 1) * COL_W)
    expect(new Set(l.nodes.map((n) => n.y)).size).toBe(3)            // 4 + 4 + 2 bands
    // reading order is kept: the first band is top-left, the last is in the last lane
    const at = (id: string) => l.nodes.find((n) => n.id === id)!
    expect([at('n0').x, at('n0').y]).toEqual([0, 0])
    expect(at('n9').y).toBe(Math.max(...l.nodes.map((n) => n.y)))
  })

  it('continues a band taller than MAX_ROWS in the next column', () => {
    const n = MAX_ROWS * 2 + 1
    const l = layout({ directed: true, multigraph: false, edges: [],
                       nodes: Array.from({ length: n }, (_, i) => ({ id: `i${String(i).padStart(2, '0')}`, kind: 'EC2Instance' })) })
    expect(new Set(l.nodes.map((x) => x.x))).toEqual(new Set([0, COL_W, 2 * COL_W]))
    expect(Math.max(...l.nodes.map((x) => x.y)) / (l.nodes[1].y - l.nodes[0].y)).toBe(MAX_ROWS - 1)
  })

  it('never puts two nodes in the same place', () => {
    const g = read('account_123456789012_graph.json')
    const seen = new Set(layout(g).nodes.map((n) => `${n.x},${n.y}`))
    expect(seen.size).toBe(g.nodes.length)
  })
})

describe('layout — filtering', () => {
  it('keeps only the selected kinds', () => {
    const g = synthetic()
    const l = layout(g, { kinds: new Set(['EC2Instance', 'IAMRole']) })
    expect(l.nodes.map((n) => n.id).sort()).toEqual(['ec2', 'role'])
  })

  it('drops edges whose endpoint was filtered out (no dangling half-edge)', () => {
    const g = synthetic()
    const l = layout(g, { kinds: new Set(['EC2Instance', 'IAMRole']) })
    // ec2->role survives; internet->ec2 and role->admin/bucket do not
    expect(l.edges.map((e) => `${e.source}->${e.target}`)).toEqual(['ec2->role'])
  })

  it('intersects a kind filter with an id set (e.g. a WQL result)', () => {
    const g = synthetic()
    const l = layout(g, { kinds: new Set(['S3Bucket']), idset: new Set(['bucket']) })
    expect(l.nodes.map((n) => n.id)).toEqual(['bucket'])
  })

  it('an empty kind set means "all", not "none"', () => {
    const g = synthetic()
    expect(layout(g, { kinds: new Set() }).nodes).toHaveLength(6)
  })
})

describe('layout — focus / pivot', () => {
  it('flags the focus node and its 1-hop neighbours, dims the rest', () => {
    const g = synthetic()
    const l = layout(g, { focus: 'role' })
    const byId = Object.fromEntries(l.nodes.map((n) => [n.id, n]))
    expect(byId.role.focused).toBe(true)
    expect(byId.ec2.neighbor).toBe(true)     // ec2 -> role
    expect(byId.admin.neighbor).toBe(true)   // role -> admin
    expect(byId.bucket.neighbor).toBe(true)  // role -> bucket
    expect(byId.internet.dimmed).toBe(true)  // 2 hops away
    expect(byId.orphan.dimmed).toBe(true)
  })

  it('marks edges incident to the focus', () => {
    const g = synthetic()
    const incident = layout(g, { focus: 'role' }).edges.filter((e) => e.incident)
    expect(incident).toHaveLength(3) // ec2->role, role->admin, role->bucket
  })

  it('focusOnly prunes everything outside the neighbourhood', () => {
    const g = synthetic()
    const l = layout(g, { focus: 'role', focusOnly: true })
    expect(l.nodes.map((n) => n.id).sort()).toEqual(['admin', 'bucket', 'ec2', 'role'])
    expect(l.nodes.every((n) => !n.dimmed)).toBe(true)
    expect(l.total.nodes).toBe(6) // totals still reflect the whole estate
  })

  it('an unknown / filtered-out focus id is ignored (no focus applied)', () => {
    const g = synthetic()
    const l = layout(g, { focus: 'does-not-exist' })
    expect(l.nodes.every((n) => !n.focused && !n.dimmed)).toBe(true)
  })
})

describe('neighborhood', () => {
  it('is undirected — includes both in- and out-edges of the focus', () => {
    const g = synthetic()
    const near = neighborhood(g.edges, 'role')
    expect([...near].sort()).toEqual(['admin', 'bucket', 'ec2', 'role'])
  })
})

describe('kindsPresent', () => {
  it('counts each kind and orders them by band', () => {
    const g = synthetic()
    const kp = kindsPresent(g)
    expect(kp.find((k) => k.kind === 'S3Bucket')?.count).toBe(2)
    const names = kp.map((k) => k.kind)
    expect(names.indexOf('InternetSource')).toBeLessThan(names.indexOf('S3Bucket'))
  })
})

describe('against the real sample fixture', () => {
  const g = read('account_123456789012_graph.json')

  it('lays out the whole fixture with no dangling edges', () => {
    const l = layout(g)
    const ids = new Set(l.nodes.map((n) => n.id))
    expect(l.nodes).toHaveLength(g.nodes.length)
    for (const e of l.edges) {
      expect(ids.has(e.source)).toBe(true)
      expect(ids.has(e.target)).toBe(true)
    }
  })

  it('every fixture kind is offered as a filter chip', () => {
    const chips = new Set(kindsPresent(g).map((k) => k.kind))
    for (const n of g.nodes) expect(chips.has(n.kind)).toBe(true)
  })

  it('focusing any node never throws and keeps that node', () => {
    for (const n of g.nodes) {
      const l = layout(g, { focus: n.id, focusOnly: true })
      expect(l.nodes.some((x) => x.id === n.id && x.focused)).toBe(true)
    }
  })
})

// ── adversarial review 2026-11-22, C-22 ───────────────────────────────────────
describe('a saved question’s outcome', () => {
  it('an empty id set keeps nothing: a question that matched no node does not draw every node', () => {
    const l = layout(synthetic(), { idset: new Set() })
    expect(l.nodes).toEqual([])
    expect(l.edges).toEqual([])
    expect(l.total.nodes).toBe(6)
  })

  it('no id set at all still means the whole graph', () => {
    expect(layout(synthetic(), { idset: null }).nodes).toHaveLength(6)
  })

  it('a FAILED question filters nothing, shows no chip, and is said with its reason', () => {
    const run = questionFailed('Unencrypted', new Error('HTTP 503'))
    expect(questionFilter(run)).toBeNull()
    expect(questionChip(run)).toBeNull()
    expect(questionNote(run)).toEqual({
      tone: 'error',
      text: 'The saved question "Unencrypted" did not run: HTTP 503. The graph is not filtered by it.',
    })
    // the whole graph is drawn, and nothing claims it is the answer to the question
    expect(layout(synthetic(), { idset: questionFilter(run) }).nodes).toHaveLength(6)
  })

  it('a question that ran filters by its result and carries its chip', () => {
    const run = questionOk('Crown jewels', { count: 1, nodes: [{ id: 'bucket' }] })
    expect(questionChip(run)).toBe('Crown jewels')
    expect(layout(synthetic(), { idset: questionFilter(run) }).nodes.map((n) => n.id)).toEqual(['bucket'])
    expect(questionNote(run)).toBeNull()
  })

  it('a question that matched nothing says so beside an empty canvas', () => {
    const run = questionOk('Public', { count: 0, nodes: [] })
    expect(layout(synthetic(), { idset: questionFilter(run) }).nodes).toEqual([])
    expect(questionNote(run)).toEqual({ tone: 'info', text: 'No node in this graph matches "Public".' })
  })

  it('a result the hub cut says how many it matched', () => {
    const run = questionOk('Public', { count: 900, nodes: [{ id: 'bucket' }] })
    expect(questionNote(run)!.text).toBe('"Public" matched 900 nodes; the hub returned 1 of them, and only those are drawn.')
  })

  it('no question, no note', () => {
    expect(questionNote(null)).toBeNull()
    expect(questionFilter(null)).toBeNull()
  })
})
