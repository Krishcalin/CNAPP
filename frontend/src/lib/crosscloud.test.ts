import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import {
  basisLabel, computedLine, coverageNotes, coverageStatements, emptyStatement, groupReach, hops, laneOf, lanesOf, nodeName,
  tileQualifier, unscannedNote,
  type CrossCloudView, type XcGroup, type XcNode, type XcPath,
} from './crosscloud'

const NODES: Record<string, XcNode> = {
  'k8s:c1:app:Pod:p': { kind: 'KubePod', provider: 'kubernetes' },
  'k8s:c1:app:ServiceAccount:sa': { kind: 'KubeServiceAccount', provider: 'kubernetes', name: 'sa' },
  'ow:azure:principal:x': { kind: 'AzureManagedIdentity', provider: 'azure' },
  'ow:azure:admin:sub': { kind: 'AdminCapability', provider: 'azure' },
}
const PATH: XcPath = {
  entry: 'k8s:c1:app:Pod:p', terminal: 'ow:azure:admin:sub', terminal_kind: 'admin',
  nodes: ['k8s:c1:app:Pod:p', 'k8s:c1:app:ServiceAccount:sa', 'ow:azure:principal:x', 'ow:azure:admin:sub'],
  edges: [
    ['k8s:c1:app:Pod:p', 'k8s:c1:app:ServiceAccount:sa', 'HAS_ROLE'],
    ['k8s:c1:app:ServiceAccount:sa', 'ow:azure:principal:x', 'CAN_ASSUME'],
    ['ow:azure:principal:x', 'ow:azure:admin:sub', 'CAN_PRIVESC_TO'],
  ],
  score: 80, severity: 'CRITICAL', conditioned: false,
}

describe('laneOf', () => {
  it('is the answer the hub gave', () => {
    expect(laneOf('ow:azure:principal:x', NODES)).toBe('azure')
    expect(laneOf('k8s:c1:app:Pod:p', NODES)).toBe('kubernetes')
  })
  it('never sorts an undescribed id into a cloud by its spelling', () => {
    expect(laneOf('ow:azure:principal:other', NODES)).toBe('unknown')
    expect(laneOf('arn:aws:iam::1:role/r', undefined)).toBe('unknown')
    expect(laneOf('x', { x: { kind: 'K', provider: 'somewhere-new' } })).toBe('unknown')
  })
})

describe('hops', () => {
  it('marks exactly the step that leaves one cloud for another', () => {
    const hs = hops(PATH, NODES)
    expect(hs.map((h) => h.crosses)).toEqual([false, false, true, false])
    expect(hs.map((h) => h.rel)).toEqual(['', 'HAS_ROLE', 'CAN_ASSUME', 'CAN_PRIVESC_TO'])
    expect(lanesOf(hs)).toEqual(['kubernetes', 'azure'])
    expect(hs[1].name).toBe('sa')
  })
  it('marks no crossing into or out of a hop whose cloud is not stated', () => {
    const { 'ow:azure:principal:x': _dropped, ...rest } = NODES
    void _dropped
    const hs = hops(PATH, rest)
    expect(hs.map((h) => h.crosses)).toEqual([false, false, false, false])
    expect(hs[2].lane).toBe('unknown')
  })
})

describe('nodeName', () => {
  it('uses the hub name, else the tail of the id', () => {
    expect(nodeName('k8s:c1:app:ServiceAccount:sa', NODES)).toBe('sa')
    expect(nodeName('ow:azure:principal:x', NODES)).toBe('x')
    expect(nodeName('internet', {})).toBe('Internet')
  })
})

const view = (over: Partial<CrossCloudView>): CrossCloudView => ({
  scopes: [], accounts: [], workload_identity_edges: [], federation_edges: [], shared_subjects: [],
  shared_groups: [], open_boundaries: [], paths: [], choke_points: [], note: '', ...over,
})
const COV = {
  complete: true, incomplete_scopes: [], aws_accounts_without_federation_facts: [],
  identity_center: { read: true, instances: 1, gaps: [], note: '' }, truncated: [],
}

describe('coverageNotes', () => {
  it('is empty only when the hub says the view is complete', () => {
    expect(coverageNotes(view({ coverage: COV }))).toEqual([])
  })
  it('names every reason the hub gives', () => {
    const notes = coverageNotes(view({ coverage: {
      ...COV, complete: false, incomplete_scopes: ['azure.tenant.t'],
      aws_accounts_without_federation_facts: ['111111111111'],
      identity_center: { read: true, instances: 1, gaps: ['account 1: ListGroups failed'], note: '' },
      truncated: ['c1'],
    } }))
    expect(notes).toHaveLength(4)
    expect(notes.join(' ')).toContain('azure.tenant.t')
    expect(notes.join(' ')).toContain('111111111111')
    expect(notes.join(' ')).toContain('ListGroups failed')
  })
  it('says so when the hub calls the view incomplete and gives no reason', () => {
    expect(coverageNotes(view({ coverage: { ...COV, complete: false } }))).toHaveLength(1)
  })
  it('does not read a missing coverage block as complete', () => {
    expect(coverageNotes(view({}))).toHaveLength(1)
    expect(coverageNotes(view({ note: 'needs two scopes' }))).toEqual([])
  })
  it('states what was never read without calling it a gap', () => {
    const v = view({ coverage: { ...COV, identity_center: { read: false, instances: 0, gaps: [], note: 'no scan read IAM Identity Center' } } })
    expect(coverageNotes(v)).toEqual([])
    expect(coverageStatements(v)).toEqual(['No scan read IAM Identity Center.'])
  })
})

describe('groupReach', () => {
  const g: XcGroup = {
    node: 'g', group_id: 'gid', tenant_id: 't', members_read: true, member_count: 3, user_count: 3,
    granted_in: [], providers: ['aws', 'azure'], providers_conditioned: ['gcp'],
    undetermined: { azure: 'ignored: already proven', kubernetes: 'a role could not be decided' },
    reaches_admin: [], reaches_admin_conditioned: [],
  }
  it('keeps proven, conditioned and undetermined apart', () => {
    const r = groupReach(g)
    expect(r.filter((x) => x.state === 'proven').map((x) => x.lane)).toEqual(['aws', 'azure'])
    expect(r.filter((x) => x.state === 'conditioned').map((x) => x.lane)).toEqual(['gcp'])
    expect(r.filter((x) => x.state === 'undetermined').map((x) => x.lane)).toEqual(['kubernetes'])
  })
})

describe('basisLabel', () => {
  it('names the known bases and passes an unknown one through readably', () => {
    expect(basisLabel('azure-federated-credential')).toBe('Azure federated credential')
    expect(basisLabel('some-new-basis')).toBe('some new basis')
  })
})

describe('the sample fixture', () => {
  const file = path.resolve(__dirname, '../../public/sample/org_cross-cloud.json')
  const v = JSON.parse(fs.readFileSync(file, 'utf8')) as CrossCloudView
  it('is the hub answer this module reads: every path hop has a stated cloud', () => {
    expect(v.paths.length).toBeGreaterThan(0)
    for (const p of v.paths) {
      const hs = hops(p, v.nodes)
      expect(hs.every((h) => h.lane !== 'unknown')).toBe(true)
      expect(hs.some((h) => h.crosses)).toBe(true)
    }
  })
  it('describes every node its edges, boundaries and choke points name', () => {
    const ids = [
      ...v.federation_edges.flatMap((e) => [e.source, e.target]),
      ...v.open_boundaries.map((b) => b.target),
      ...v.choke_points.map((c) => c.node_id),
    ]
    for (const id of ids) expect(v.nodes?.[id], id).toBeTruthy()
  })
})

describe('computedLine', () => {
  it("says how old the materialised view is, or that the hub did not say", () => {
    expect(computedLine({ computed_at: 1000 }, 1000 + 2 * 3600)).toBe('Computed 2 h ago from the stored scans; it changes when a scan does.')
    expect(computedLine({ computed_at: 1000 }, 1030)).toMatch(/^Computed just now/)
    expect(computedLine({}, 1000)).toBe('The hub did not say when this view was computed.')
  })
})

// ── review 2026-11-29, CB-5 / CB-15 ───────────────────────────────────────────
describe('connected scopes that were never scanned (CB-5)', () => {
  it('are a gap: the view is not "every connected scope was joined"', () => {
    const v = view({ coverage: { ...COV, complete: false }, scopes_without_scan: ['azure.sub.b', '222222222222'], scopes_without_scan_total: 2 })
    const notes = coverageNotes(v)
    expect(notes).toHaveLength(1)
    expect(notes[0]).toMatch(/^2 connected account\(s\) or scope\(s\) have no stored scan, so they were not joined/)
    expect(notes[0]).toContain('azure.sub.b, 222222222222')
  })

  it('says when the hub cut the list', () => {
    expect(unscannedNote({ scopes_without_scan: ['a'], scopes_without_scan_total: 70 })).toMatch(/: a, \+69 more\.$/)
  })

  it('is stated even where the view could not be built and carries no coverage block', () => {
    expect(coverageNotes(view({ note: 'needs two scanned scopes', scopes_without_scan: ['a'], scopes_without_scan_total: 1 }))).toHaveLength(1)
  })

  it('a hub that names none leaves a complete view complete', () => {
    expect(coverageNotes(view({ coverage: COV, scopes_without_scan: [], scopes_without_scan_total: 0 }))).toEqual([])
    expect(unscannedNote({})).toBeNull()
  })
})

describe('empty statements under an incomplete view (CB-15)', () => {
  it('are flat only when the view is complete', () => {
    const whole = view({ coverage: COV })
    expect(emptyStatement(whole, 'No path crosses from one cloud into another')).toBe('No path crosses from one cloud into another.')
    expect(tileQualifier(whole)).toBe('')
  })

  it('say "in what was read" when it is not', () => {
    const part = view({ coverage: { ...COV, complete: false, truncated: ['c1'] } })
    expect(emptyStatement(part, 'No path crosses from one cloud into another.')).toBe(
      'No path crosses from one cloud into another in what was read. The view is incomplete, so this is not a statement about the whole estate.')
    expect(emptyStatement(part, 'Every trust that was read is matched')).toMatch(/in what was read\. The view is incomplete/)
    expect(tileQualifier(part)).toBe('in what was read')
    const unscanned = view({ coverage: { ...COV, complete: false }, scopes_without_scan: ['a'], scopes_without_scan_total: 1 })
    expect(tileQualifier(unscanned)).toBe('in what was read')
  })
})
