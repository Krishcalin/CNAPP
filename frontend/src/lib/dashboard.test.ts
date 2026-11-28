import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { arrange, fixLine, move, orderedSources, panelState, sourceLine, trendsByCloud, PANELS, type OrgCoverage, type OrgTrends } from './dashboard'

describe('panelState', () => {
  it('tells the five states apart, never a bare "no data"', () => {
    expect(panelState({ error: '500 boom' })).toEqual({ kind: 'error', text: 'Could not load: 500 boom' })
    expect(panelState({ why: 'this hub has no detection store' }).kind).toBe('withheld')
    expect(panelState({ connected: false, hint: 'Import a report.' })).toEqual({ kind: 'not_connected', text: 'Not connected. Import a report.' })
    expect(panelState({ connected: true, reached: false }).kind).toBe('never_scanned')
    expect(panelState({ connected: true, reached: true, count: 0, emptyText: 'Scanned: nothing found.' }))
      .toEqual({ kind: 'empty', text: 'Scanned: nothing found.' })
    expect(panelState({ connected: true, reached: true, count: 3 }).kind).toBe('ok')
  })
})

const cov = (over: Record<string, boolean>): OrgCoverage => ({
  computed_at: 1,
  sources: ['cloud:aws', 'cloud:azure', 'runtime', 'dast', 'repositories'].map((s) => ({
    source: s, connected: over[s] ?? false, count: over[s] ? 1 : 0, scanned: 1, covered: 1,
  })),
})

describe('arrange', () => {
  it('without a saved layout, hides what has no connected source and says so', () => {
    const a = arrange(null, cov({ 'cloud:aws': true }))
    expect(a.map((p) => p.id)).toEqual(PANELS.map((p) => p.id))
    const dast = a.find((p) => p.id === 'dast')!
    expect([dast.hidden, dast.available]).toEqual([true, false])
    expect(a.find((p) => p.id === 'trends')!.hidden).toBe(false)
  })
  it('a saved layout wins, and a panel it does not know is appended', () => {
    const a = arrange([{ id: 'dast', hidden: false }, { id: 'compliance', hidden: true }], cov({}))
    expect(a.slice(0, 2).map((p) => [p.id, p.hidden])).toEqual([['dast', false], ['compliance', true]])
    expect(a).toHaveLength(PANELS.length)
  })
  it('moves within bounds', () => {
    expect(move([1, 2, 3], 0, -1)).toEqual([1, 2, 3])
    expect(move([1, 2, 3], 0, 1)).toEqual([2, 1, 3])
  })
})

describe('coverage lines', () => {
  it('says how much is scanned, or that a source is not connected, or why', () => {
    expect(sourceLine({ source: 'cloud:azure', connected: true, count: 4, covered: 3 })).toBe('3 of 4 scopes scanned')
    expect(sourceLine({ source: 'dast', connected: false, count: 0 })).toBe('not connected')
    expect(sourceLine({ source: 'runtime', connected: false, count: null, why: 'this hub has no detection store' }))
      .toBe('this hub has no detection store')
  })
  it('the sample fixture is what the hub serves, clouds first', () => {
    const file = path.resolve(__dirname, '../../public/sample/org_coverage.json')
    const c = JSON.parse(fs.readFileSync(file, 'utf8')) as OrgCoverage
    const o = orderedSources(c)
    expect(o[0].source).toBe('cloud:aws')
    expect(o.some((s) => s.source === 'dast')).toBe(true)
  })
})

describe('trends by cloud', () => {
  it('sums each cloud, leaves a nested scope out of the sums, and counts scopes with no scan', () => {
  const w = (n: number) => ({ scans: 1, new: n, resolved: 0, open: n, posture_from: null, posture_to: null, first_scan_in_window: true })
    const t: OrgTrends = { days: 7, computed_at: 1, totals: { new: 0, resolved: 0, open: 0, scans: 0 }, not_recorded: [], accounts: [
      { scope_uid: 'a', provider: 'aws', window: w(2), why: null },
      { scope_uid: 'k', provider: 'kubernetes', window: w(3), why: null },
      { scope_uid: 'k/ns', provider: 'kubernetes', window: w(1), why: null, nested: true },
      { scope_uid: 'z', provider: 'azure', window: null, why: 'no scan finished in the window' }] }
    expect(trendsByCloud(t)).toEqual([
      { provider: 'aws', scopes: 1, scanned: 1, new: 2, resolved: 0, open: 2 },
      { provider: 'azure', scopes: 1, scanned: 0, new: 0, resolved: 0, open: 0 },
      { provider: 'kubernetes', scopes: 2, scanned: 2, new: 3, resolved: 0, open: 3 }])
    expect(PANELS.find((p) => p.id === 'trends')!.needs).toBeNull()
  })
})

describe('running images with known vulnerabilities', () => {
  it('the sample says no registry is scanned rather than "none running"', () => {
    const file = path.resolve(__dirname, '../../public/sample/org_running-vulnerable-images.json')
    const r = JSON.parse(fs.readFileSync(file, 'utf8')) as { registries_scanned: number; images_total: number }
    expect(r.registries_scanned).toBe(0)
    // with no registry scanned the panel reads "not connected", never "nothing found"
    expect(panelState({ connected: r.registries_scanned > 0, reached: true, count: r.images_total, hint: 'h' }).kind).toBe('not_connected')
    expect(PANELS.some((p) => p.id === 'running-vulnerable')).toBe(true)
  })
})

describe('fix guidance and the new coverage sources', () => {
  it('lists the fixed versions the advisories name, and says when none is named', () => {
    expect(fixLine({ package: 'openssl', installed: '3.0.1', fixed_versions: ['3.0.7', '3.0.9'], cves: 2, unfixed: 0 }))
      .toBe('openssl 3.0.1 → 3.0.7 or 3.0.9 (the versions the advisories name for its 2 CVEs)')
    expect(fixLine({ package: 'zlib', installed: '1.2.11', fixed_versions: [], cves: 1, unfixed: 1 }))
      .toBe('zlib 1.2.11: no advisory names a fixed version (1 CVE)')
  })
  it('names the registries and runtime AI sources', () => {
    expect(sourceLine({ source: 'registries', connected: true, count: 3, scanned: 2 })).toBe('2 of 3 scanned')
    expect(sourceLine({ source: 'ai-runtime', connected: true, count: 1 })).toBe('1 account reporting')
    expect(PANELS.find((p) => p.id === 'running-vulnerable')!.needs).toBe('registries')
  })
})
