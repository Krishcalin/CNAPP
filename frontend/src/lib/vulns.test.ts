import { describe, it, expect } from 'vitest'
import {
  reachChip, isMuted, noPathText, epssText, exploitText, kevText, facetRows, unmappedCount,
  emptyText, vulnCutNote, asVulnListView, isUnmapped,
} from './vulns'
import type { IngestedVuln } from '../api/types'

function row(over: Partial<IngestedVuln> = {}): IngestedVuln {
  return { node_id: 'n', node_kind: 'EC2Instance', cve: 'CVE-1', package: 'p', installed_version: '1',
    fixed_version: null, severity: 'HIGH', cvss_base: 7, epss: null, kev: false, exploit_available: null,
    sources: [], suppressed: false, reachable_from_internet: false, on_attack_path: false,
    reaches_crown: false, terminal_kinds: [], priority_score: 1, priority_band: 'HIGH', driving_path: null,
    mapping_status: 'resolved', first_ingested_epoch: 0, last_seen_epoch: 0, doc_id: 'd', ...over }
}
const unmapped = row({ node_id: 'ingest:image:sha256:orphan', mapping_status: 'unmapped' })

// CA-3
describe('reachChip', () => {
  it('an unmapped owner is "not evaluated", never "not reachable"', () => {
    const c = reachChip(unmapped)
    expect(c.kind).toBe('unmapped')
    expect(c.label).toBe('owner not mapped · reachability not evaluated')
    expect(c.label).not.toMatch(/not reachable/)
  })
  it('a mapped owner with no path is not reachable', () => {
    expect(reachChip(row()).label).toBe('not reachable')
  })
  it('keeps the order of the positive states', () => {
    expect(reachChip(row({ suppressed: true, reaches_crown: true })).kind).toBe('suppressed')
    expect(reachChip(row({ reaches_crown: true, on_attack_path: true })).kind).toBe('crown')
    expect(reachChip(row({ on_attack_path: true })).kind).toBe('path')
    expect(reachChip(row({ reachable_from_internet: true })).kind).toBe('internet')
  })
})

describe('isMuted / noPathText', () => {
  it('does not mute a row whose reachability was never evaluated', () => {
    expect(isMuted(unmapped)).toBe(false)
    expect(isMuted(row())).toBe(true)
    expect(isMuted(row({ on_attack_path: true }))).toBe(false)
    expect(isMuted({ ...unmapped, suppressed: true })).toBe(true)
  })
  it('says why there is no path for an unmapped owner', () => {
    expect(noPathText(unmapped)).toMatch(/could not be mapped .* reachability was not evaluated/)
    expect(noPathText(row())).toMatch(/^No end-to-end attack path/)
  })
})

// rule 16: a withheld figure shows its reason, never a dash
describe('epssText / exploitText / kevText', () => {
  it('never prints a dash', () => {
    for (const s of [epssText(row()), exploitText(row()), exploitText(row({ exploit_available: 'NO' })),
      kevText(row(), null), kevText(row(), { kev_count: 0 })]) {
      expect(s).not.toMatch(/—|^-$/)
      expect(s.length).toBeGreaterThan(5)
    }
  })
  it('prints the values it has', () => {
    expect(epssText(row({ epss: 0.975 }))).toBe('EPSS 98%')
    expect(exploitText(row({ exploit_available: 'YES' }))).toBe('available')
    expect(exploitText(row({ exploit_available: 'NO' }))).toBe('none known to the hub')
    expect(exploitText(row())).toBe('not recorded by the hub')
  })
  it('tells "not listed" from "this hub holds no KEV catalog"', () => {
    expect(kevText(row({ kev: true }), { kev_count: 0 })).toBe('yes, known exploited')
    expect(kevText(row(), { kev_count: 0 })).toMatch(/not evaluated: this hub holds no KEV catalog/)
    expect(kevText(row(), { kev_count: 1200 })).toBe('not listed (KEV catalog: 1,200 entries)')
    expect(kevText(row(), null)).toMatch(/could not be read/)
  })
})

describe('facets', () => {
  const all = [row({ cve: 'A', on_attack_path: true }), row({ cve: 'B', kev: true }), row({ cve: 'C' }),
    { ...unmapped, cve: 'U' }, row({ cve: 'S', suppressed: true, mapping_status: 'unmapped' })]
  it('counts the unmapped rows the default facet leaves out', () => {
    expect(facetRows(all, 'reachable', false).map((v) => v.cve)).toEqual(['A', 'B'])
    expect(unmappedCount(all)).toBe(1)             // the suppressed one is not waiting on anything
    expect(facetRows(all, 'unmapped', false).map((v) => v.cve)).toEqual(['U'])
    expect(facetRows(all, 'unmapped', true).map((v) => v.cve)).toEqual(['U', 'S'])
    expect(isUnmapped(all[3])).toBe(true)
  })
  it('keeps the deep-linked row through any facet', () => {
    expect(facetRows(all, 'kev', false, (v) => v.cve === 'C').map((v) => v.cve)).toEqual(['B', 'C'])
  })
  it('"all" drops only suppressed rows', () => {
    expect(facetRows(all, 'all', false)).toHaveLength(4)
    expect(facetRows(all, 'all', true)).toHaveLength(5)
  })
})

describe('emptyText', () => {
  it('says "no CVE in this scope" only when the hub returned none', () => {
    expect(emptyText('reachable', 0, 0)).toMatch(/^No externally-reported CVEs in this scope/)
  })
  it('names the facet and the unmapped rows when the list is not empty', () => {
    const t = emptyText('reachable', 1, 1)
    expect(t).toContain('“Reachable + KEV”')
    expect(t).toMatch(/1 of them has an owner that is not mapped/)
    expect(t).not.toMatch(/^No externally-reported/)
    expect(emptyText('kev', 12, 0)).toBe('No CVE matches “KEV only”. 12 CVEs are in this scope: choose “All” to see them.')
  })
})

// CA-4
describe('vulnCutNote', () => {
  const rows = (n: number) => Array.from({ length: n }, () => 0)
  it('is null when the hub declares the list whole', () => {
    expect(vulnCutNote({ vulns: rows(5), vulns_total: 5, vulns_truncated: false })).toBeNull()
  })
  it('states the cut the hub declared', () => {
    const t = vulnCutNote({ vulns: rows(2000), vulns_total: 5300, vulns_truncated: true })!
    expect(t).toContain('2,000 highest-priority CVE rows of 5,300 (+3300 more)')
    expect(t).toContain('cover those 2,000 only')
  })
  it('does not call an undeclared list of the limit size complete', () => {
    expect(vulnCutNote({ vulns: rows(2000) })).toMatch(/did not say whether more exist/)
    expect(vulnCutNote({ vulns: rows(10) })).toBeNull()
  })
  it('reads an older hub\'s bare list as undeclared', () => {
    expect(asVulnListView([row()])).toEqual({ vulns: [row()] })
    const v = { vulns: [row()], vulns_total: 9, vulns_truncated: true }
    expect(asVulnListView(v)).toBe(v)
  })
})
