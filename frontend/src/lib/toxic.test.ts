import { describe, it, expect } from 'vitest'
import { toxicCoverage, toxicRisks, pathFactors, toxicTier } from './toxic'
import type { AttackPath } from '../api/types'

function path(over: Partial<AttackPath>): AttackPath {
  return {
    entry: 'i-entry', terminal: 'db-crown', terminal_kind: 'data',
    nodes: ['i-entry', 'db-crown'], edges: [], score: 50, severity: 'HIGH',
    conditioned: false, vuln_pivot: false, kev: false, active_threat: false,
    direct_public_crown: false, hard_floor_applied: false, factors: {},
    driving_findings: [], rationale: 'r', ...over,
  }
}

describe('pathFactors', () => {
  it('maps each toxic property to its model field', () => {
    const f = pathFactors(path({
      direct_public_crown: true, kev: true, terminal_kind: 'data', conditioned: false,
    }))
    expect(f).toEqual({
      exposed: true, exploitable: true, sensitiveData: true, privilege: false, reachable: true,
    })
  })
  it('treats a conditioned path as not-confirmed-reachable, and admin as privilege', () => {
    const f = pathFactors(path({ terminal_kind: 'admin', conditioned: true, vuln_pivot: true }))
    expect(f.privilege).toBe(true)
    expect(f.sensitiveData).toBe(false)
    expect(f.reachable).toBe(false)
    expect(f.exploitable).toBe(true)   // vuln_pivot counts
  })
})

describe('toxicRisks', () => {
  it('unions factors across a resource’s paths — data+admin needs two paths', () => {
    const paths = [
      path({ entry: 'i-1', terminal: 'db', terminal_kind: 'data', direct_public_crown: true,
             kev: true, conditioned: false, score: 80 }),
      path({ entry: 'i-1', terminal: 'role-admin', terminal_kind: 'admin', conditioned: false, score: 60 }),
    ]
    const { risks } = toxicRisks(paths)
    expect(risks).toHaveLength(1)
    const r = risks[0]
    expect(r.factorCount).toBe(5)                // exposed+exploitable+data+admin+reachable
    expect(r.factors).toEqual({
      exposed: true, exploitable: true, sensitiveData: true, privilege: true, reachable: true })
    expect(r.score).toBe(80)                     // worst path score
    expect(r.pathCount).toBe(2)
    expect(r.dataPaths).toBe(1)
    expect(r.adminPaths).toBe(1)
    expect(r.kev).toBe(true)
  })

  it('drops resources that stack fewer than minFactors', () => {
    // one plain data path, nothing else toxic -> only {sensitiveData, reachable} = 2
    const paths = [path({ entry: 'i-weak', terminal_kind: 'data', conditioned: false })]
    expect(toxicRisks(paths, { minFactors: 3 }).risks).toHaveLength(0)
    expect(toxicRisks(paths, { minFactors: 2 }).risks).toHaveLength(1)
  })

  it('ranks by factor count, then score', () => {
    const paths = [
      // resource A: 3 factors, score 40
      path({ entry: 'A', terminal_kind: 'data', kev: true, conditioned: false, score: 40 }),
      // resource B: 2 factors, score 95
      path({ entry: 'B', terminal_kind: 'data', conditioned: false, score: 95 }),
      // resource C: 3 factors, score 70
      path({ entry: 'C', terminal_kind: 'data', kev: true, conditioned: false, score: 70 }),
    ]
    const ids = toxicRisks(paths, { minFactors: 2 }).risks.map((r) => r.resource)
    expect(ids).toEqual(['C', 'A', 'B'])   // 3-factor (C>A by score) before 2-factor (B)
  })

  it('keys resources by account so the same entry in two accounts stays separate', () => {
    const paths = [
      path({ entry: 'i-x', account: 'acct-1', kev: true, conditioned: false }),
      path({ entry: 'i-x', account: 'acct-2', kev: true, conditioned: false }),
    ]
    expect(toxicRisks(paths, { minFactors: 2 }).risks).toHaveLength(2)
  })

  it('counts the crown jewels and exposed-to-data combinations', () => {
    const paths = [
      path({ entry: 'A', terminal_kind: 'data', direct_public_crown: true, kev: true, conditioned: false }),
      path({ entry: 'A', terminal_kind: 'admin', conditioned: false }),  // -> A is 5/5
      path({ entry: 'B', terminal_kind: 'data', direct_public_crown: true, conditioned: false }), // exposed+data+reachable
    ]
    const { counts } = toxicRisks(paths, { minFactors: 2 })
    expect(counts.total).toBe(2)
    expect(counts.five).toBe(1)
    expect(counts.exposedToData).toBe(2)
  })

  it('is empty and safe on no paths', () => {
    expect(toxicRisks([]).risks).toEqual([])
    expect(toxicRisks(undefined as unknown as AttackPath[]).counts.total).toBe(0)
  })
})

describe('toxicTier', () => {
  it('escalates with the factor count', () => {
    expect(toxicTier(5).label).toBe('Crown jewel')
    expect(toxicTier(4).sev).toBe('CRITICAL')
    expect(toxicTier(3).label).toBe('Toxic combination')
    expect(toxicTier(2).sev).toBe('MEDIUM')
  })
})

describe('toxicRisks production shape (internet-entry paths)', () => {
  it('groups per resource by the first hop (not one internet blob) and marks exposed', () => {
    // Every production path enters at the literal "internet" node. L5: these must
    // group per RESOURCE (the first hop), not collapse onto one "::internet" blob.
    // L4: the exposed factor fires off the internet origin, not only direct_public_crown.
    const paths = [
      path({ entry: 'internet', nodes: ['internet', 'i-web', 'db'], terminal: 'db',
             terminal_kind: 'data', kev: true, score: 80 }),
      path({ entry: 'internet', nodes: ['internet', 'i-api', 'role-admin'], terminal: 'role-admin',
             terminal_kind: 'admin', score: 70 }),
    ]
    const { risks } = toxicRisks(paths, { minFactors: 1 })
    expect(new Set(risks.map((r) => r.resource))).toEqual(new Set(['i-web', 'i-api']))
    expect(risks.every((r) => r.factors.exposed)).toBe(true)
  })
})

describe('the Toxic Risks screen arrangement', async () => {
  const { byTier, factorCounts, filterRisks, NO_TOXIC_FILTERS, riskKey, tierCounts, tierOf, toxicFiltersActive } = await import('./toxic')
  const mk = (resource: string, on: string[], over: Record<string, unknown> = {}) => {
    const factors = { exposed: false, exploitable: false, sensitiveData: false, privilege: false, reachable: false } as Record<string, boolean>
    for (const k of on) factors[k] = true
    return {
      resource, account: '111', factors, factorCount: on.length, score: 80, severity: 'HIGH', kev: false,
      activeThreat: false, pathCount: 1, dataPaths: 0, adminPaths: 0, terminals: ['bucket-x'],
      drivingFindings: ['ATTACK-02'], rationale: 'because', topPath: {}, topPathId: 'p', ...over,
    } as unknown as import('./toxic').ToxicRisk
  }
  const risks = [
    mk('a', ['exposed', 'exploitable', 'sensitiveData', 'privilege', 'reachable'], { kev: true }),
    mk('b', ['exposed', 'exploitable', 'sensitiveData', 'reachable'], { account: '222', activeThreat: true }),
    mk('c', ['exposed', 'reachable', 'sensitiveData']),
    mk('d', ['exposed', 'reachable']),
  ]

  it('puts every resource in exactly one tier', () => {
    expect([5, 4, 3, 2, 7, 1].map(tierOf)).toEqual([5, 4, 3, 2, 5, 2])
    const t = tierCounts(risks)
    expect(t).toEqual({ 5: 1, 4: 1, 3: 1, 2: 1 })
    expect(Object.values(t).reduce((a, b) => a + b, 0)).toBe(risks.length)
    expect(byTier(risks).map((s) => [s.tier, s.items.map((r) => r.resource)])).toEqual([[5, ['a']], [4, ['b']], [3, ['c']], [2, ['d']]])
    expect(byTier([risks[3]]).map((s) => s.tier)).toEqual([2])
  })

  it('counts how many resources carry each property', () => {
    expect(factorCounts(risks)).toEqual({ exposed: 4, exploitable: 2, sensitiveData: 3, privilege: 1, reachable: 4 })
  })

  it('filters by tier, by properties that must all be carried, and by the flags', () => {
    const f = (over: object) => filterRisks(risks, { ...NO_TOXIC_FILTERS, ...over }).map((r) => r.resource)
    expect(f({})).toEqual(['a', 'b', 'c', 'd'])
    expect(f({ tiers: new Set([4, 2]) })).toEqual(['b', 'd'])
    expect(f({ factors: new Set(['exploitable', 'sensitiveData']) })).toEqual(['a', 'b'])
    expect(f({ kev: true })).toEqual(['a'])
    expect(f({ active: true })).toEqual(['b'])
    expect(f({ account: '222' })).toEqual(['b'])
    expect(f({ q: 'ATTACK-02' })).toEqual(['a', 'b', 'c', 'd'])
    expect(f({ q: 'zzz' })).toEqual([])
  })

  it('knows when a filter is on, and keys a resource by its account', () => {
    expect(toxicFiltersActive(NO_TOXIC_FILTERS)).toBe(false)
    expect(toxicFiltersActive({ ...NO_TOXIC_FILTERS, q: ' x ' })).toBe(true)
    expect(toxicFiltersActive({ ...NO_TOXIC_FILTERS, kev: true })).toBe(true)
    expect(riskKey(risks[1])).toBe('222::b')
  })
})

// ── adversarial review 2026-11-22, C-7 ────────────────────────────────────────
describe('toxicCoverage', () => {
  const whole = { pathsComplete: true, crossCut: false, crossError: null, unscannedAccounts: 0, caveats: 0 }

  it('the counts are the scope’s own only when every path is held and every account scanned', () => {
    expect(toxicCoverage(whole).lowerBound).toBe(false)
    expect(toxicCoverage({ ...whole, pathsComplete: false }).lowerBound).toBe(true)
    expect(toxicCoverage({ ...whole, crossCut: true }).lowerBound).toBe(true)
    expect(toxicCoverage({ ...whole, crossError: 'HTTP 503' }).lowerBound).toBe(true)
    expect(toxicCoverage({ ...whole, unscannedAccounts: 2 }).lowerBound).toBe(true)
    expect(toxicCoverage({ ...whole, caveats: 1 }).lowerBound).toBe(true)
  })

  it('an empty list says "this scope" only when the scope was covered', () => {
    expect(toxicCoverage(whole).emptyText).toBe('No resource in this scope has two or more risk properties on its attack paths.')
    for (const partial of [
      { ...whole, pathsComplete: false }, { ...whole, crossCut: true }, { ...whole, crossError: 'HTTP 503' },
      { ...whole, unscannedAccounts: 1 }, { ...whole, caveats: 1 },
    ]) {
      expect(toxicCoverage(partial).emptyText).not.toMatch(/in this scope has/)
    }
  })

  it('a failed cross-account read is named in the empty text, ahead of every other reason', () => {
    const t = toxicCoverage({ ...whole, crossError: 'HTTP 503', pathsComplete: false, unscannedAccounts: 3 }).emptyText
    expect(t).toMatch(/cross-account paths did not load/)
    expect(t).toMatch(/not the whole organization/)
  })
})
