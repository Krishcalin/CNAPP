/**
 * R-38: Attack Paths, the Findings on-path markers and the Overview tiles were computed
 * over the summary's top-ten cap and asserted completeness — "10 of 10 ranked paths" for
 * an account that has 47, and a finding that drove only path eleven shown as on no path.
 */
import { describe, it, expect } from 'vitest'
import { fullList, serverCapped, rankedOf, rankedCount, partialPathsNote, loadPathView, loadPaths, mergeOrgPaths, type PathSources } from './pathset'
import { pathLinks } from './deeplink'
import type { AccountSummary, AttackPath, ChokePoint, OrgOverview, OrgScopePaths, ScopePaths } from '../api/types'

const ACCT = '111111111111'

const mkPath = (i: number, sev = i < 12 ? 'CRITICAL' : 'HIGH'): AttackPath => ({
  entry: 'internet', terminal: `t${i}`, terminal_kind: 'admin', nodes: ['internet', `i-${i}`, `t${i}`],
  edges: [], score: 100 - i, severity: sev, conditioned: false, vuln_pivot: false, kev: false,
  active_threat: false, direct_public_crown: false, hard_floor_applied: false, factors: {},
  driving_findings: [`CHK-${i}`], rationale: '',
} as unknown as AttackPath)

const mkChoke = (i: number): ChokePoint => ({ node_id: `n${i}`, label: `n${i}` } as unknown as ChokePoint)

// An account with 47 ranked paths (12 CRITICAL) and 14 choke points, served the way the
// hub serves it: the summary caps both at ten and declares the totals.
const ALL = Array.from({ length: 47 }, (_, i) => mkPath(i))
const CHOKES = Array.from({ length: 14 }, (_, i) => mkChoke(i))
const summary = {
  account: ACCT, attack_paths: ALL.slice(0, 10), attack_paths_total: 47, attack_paths_truncated: true,
  choke_points: CHOKES.slice(0, 10), choke_points_total: 14, choke_points_truncated: true,
} as unknown as AccountSummary
const overview = {
  accounts_scanned: 1, critical_attack_paths: 12, top_attack_paths: ALL.slice(0, 10),
  top_attack_paths_total: 47, top_choke_points: CHOKES.slice(0, 10), top_choke_points_total: 14,
} as unknown as OrgOverview
const src: PathSources = {
  orgOverview: async () => overview,
  accountSummary: async () => summary,
  accountPaths: async () => ALL,
  scopePaths: async (uid) => ({ scope_uid: uid, provider: 'azure', scanned: true, attack_paths: ALL, choke_points: CHOKES } as ScopePaths),
}

describe('the org list across every cloud', () => {
  const AZ = 'azure.sub.x'
  const other = (over: Partial<OrgScopePaths> = {}): OrgScopePaths => ({
    attack_paths: [{ ...mkPath(0), score: 100.5, provider: 'azure', scope_uid: AZ, account: AZ }],
    attack_paths_total: 1, attack_paths_truncated: false, scopes_scanned: 1, scopes_partial: 0,
    critical_attack_paths: 1, ...over,
  })

  it('ranks every cloud by score and counts both halves', async () => {
    const v = await loadPathView('org', { ...src, orgScopePaths: async () => other() })
    expect(v.paths.items[0].provider).toBe('azure')            // 100.5 outranks AWS's best, 100
    expect(v.paths.items[1].provider).toBe('aws')
    expect(v.paths.total).toBe(48)
    expect(v.critical).toBe(13)
    expect(v.paths.complete).toBe(false)                      // the AWS half is still the top ten
  })

  it('an org with only another cloud scanned is scanned', async () => {
    const v = await loadPathView('org', { ...src,
      orgOverview: async () => ({ ...overview, accounts_scanned: 0, top_attack_paths: [], top_attack_paths_total: 0 }),
      orgScopePaths: async () => other() })
    expect(v.scanned).toBe(true)
    expect(v.paths.complete).toBe(true)
  })

  it('a scope whose own scan cut its list makes the merged list partial, and says why', async () => {
    const whole = fullList<AttackPath>([])
    expect(mergeOrgPaths(whole, other({ scopes_partial: 1 })).complete).toBe(false)
    const v = await loadPathView('org', { ...src, orgScopePaths: async () => other({ scopes_partial: 2 }) })
    expect(v.caveats[0]).toMatch(/2 scopes' own scan cut/)
  })
})

describe('R-38: a capped path list is never presented as complete', () => {
  it('an AWS account reads every ranked path, not the summary top ten', async () => {
    const v = await loadPathView(ACCT, src)
    expect(v.paths.items).toHaveLength(47)
    expect(v.paths.complete).toBe(true)
    expect(rankedOf(v.paths.items.length, v.paths)).toBe('47 of 47')
    expect(v.critical).toBe(12)
  })

  it("an AWS account's choke points are still capped, and say so with the hub total", async () => {
    const v = await loadPathView(ACCT, src)
    expect(v.chokes).toMatchObject({ total: 14, complete: false })
    expect(v.chokes.items).toHaveLength(10)
  })

  it('the org roll-up is capped: "top 10 of 47", never "10 of 10"', async () => {
    const v = await loadPathView('org', src)
    expect(v.paths.complete).toBe(false)
    expect(rankedOf(10, v.paths)).toBe('10 of the top 10 of 47')
    expect(rankedOf(10, v.paths)).not.toBe('10 of 10')
    // the critical count is the hub's, over all 47
    expect(v.critical).toBe(12)
  })

  it('a non-AWS scope reads its full lists', async () => {
    const v = await loadPathView('azure.tenant.x', src)
    expect(v.paths.items).toHaveLength(47)
    expect(v.chokes.items).toHaveLength(14)
    expect(v.paths.complete && v.chokes.complete).toBe(true)
  })

  it('an org with no scanned account is not scanned, rather than an empty clean list', async () => {
    const v = await loadPathView('org', { ...src, orgOverview: async () => ({ ...overview, accounts_scanned: 0, top_attack_paths: [], top_attack_paths_total: 0 }) })
    expect(v.scanned).toBe(false)
  })

  it('a finding that drives only path #11 is on a path (the markers read the full list)', async () => {
    const links = pathLinks((await loadPaths(ACCT, src)).items)
    expect(links['CHK-10']).toBeTruthy()          // path #11, beyond the summary's ten
    // what the old code saw: the summary's ten, where CHK-10 is on no path at all
    expect(pathLinks(summary.attack_paths)['CHK-10']).toBeUndefined()
  })

  it('markers computed over a capped list say so; over a full list they say nothing', async () => {
    expect(partialPathsNote(await loadPaths('org', src), 'On-path markers')).toBe('On-path markers cover the top 10 of 47 ranked paths only.')
    expect(partialPathsNote(await loadPaths(ACCT, src), 'On-path markers')).toBeNull()
  })

  it('the tiles count what the hub ranked, not the ten it sent', () => {
    expect(rankedCount(serverCapped(summary.attack_paths, summary.attack_paths_total))).toEqual({ value: 47, exact: true })
    expect(rankedCount(serverCapped(summary.choke_points, summary.choke_points_total))).toEqual({ value: 14, exact: true })
  })

  it('an undeclared total is never guessed as complete', () => {
    const r = serverCapped(ALL.slice(0, 10), undefined)
    expect(r).toMatchObject({ total: null, complete: false })
    expect(rankedOf(4, r)).toBe('4 of the top 10 (the hub did not say how many it ranked)')
    expect(rankedCount(r)).toEqual({ value: 10, exact: false })
  })

  it('a full list states one plain count', () => {
    expect(rankedOf(3, fullList(ALL.slice(0, 5)))).toBe('3 of 5')
    expect(serverCapped(ALL.slice(0, 5), 5).complete).toBe(true)
  })
})

describe('a scope whose scan says its ranking did not cover it (P0.10 caveats)', () => {
  const caveat = 'the step budget ran out in 1 of 3 connected component(s) searched'
  const capped: PathSources = {
    ...src,
    scopePaths: async (uid) => ({ scope_uid: uid, provider: 'gcp', scanned: true,
      attack_paths: ALL, choke_points: CHOKES, caveats: [caveat] } as ScopePaths),
  }
  it('is not presented as complete, and the caveat travels in the hub\'s words', async () => {
    const v = await loadPathView('gcp.project.demo', capped)
    expect(v.paths.complete).toBe(false)
    expect(v.chokes.complete).toBe(false)
    expect(v.caveats).toEqual([caveat])
    expect(rankedOf(v.paths.items.length, v.paths)).toContain('the hub did not say how many it ranked')
  })
  it('the on-path markers say they are partial too', async () => {
    const r = await loadPaths('gcp.project.demo', capped)
    expect(partialPathsNote(r, 'Markers')).not.toBeNull()
  })
  it('without a caveat the scope list is still whole', async () => {
    const v = await loadPathView('gcp.project.demo', src)
    expect(v.paths.complete).toBe(true)
    expect(v.caveats).toEqual([])
  })
})
