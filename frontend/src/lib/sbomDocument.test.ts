import { describe, expect, it } from 'vitest'
import {
  componentsCapNote, coverageRows, coverageTile, cvesByComponent, dependencyText, estateNotes, estateUnscannedNote,
  exportFileName, FIELD_HELP, licenseText, matchesComponent, metaRows, noMetaReason, NOT_RUN_HERE, NOT_STATED,
  subjectText, typeText,
} from './sbomDocument'
import type { SbomComponentRow, SbomDocument, SbomEstate } from '../api/types'

function comp(over: Partial<SbomComponentRow> = {}): SbomComponentRow {
  return {
    snapshot_id: 's', purl_identity: 'pkg:npm/a', name: 'a', version: '1.0', ecosystem: 'npm', origin: '',
    purl: 'pkg:npm/a@1.0', license_raw: 'MIT', license_spdx: 'MIT', license_category: 'permissive', detail: null, ...over,
  }
}

function doc(over: Partial<SbomDocument> = {}): SbomDocument {
  return {
    snapshot: { snapshot_id: 's', account: '1', node_id: 'n', subject_key: 'pkg:oci/shop/api', source_format: 'cyclonedx', source_tool: 'syft', component_count: 2, ingested_epoch: 1_700_000_000 },
    meta: {
      spec_version: '1.5', serial_number: 'urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79', bom_version: 3,
      timestamp: '2026-11-20T10:00:00Z', tools: [{ name: 'syft', version: '1.2.0' }],
      subject: { type: 'container', name: 'shop/api', version: '1.4.0' }, lifecycles: ['build'],
    },
    coverage: {
      components: 2, type_not_stated: 1, types: { library: 1 },
      fields: [{ field: 'version', with: 2, without: 0 }, { field: 'hashes', with: 1, without: 1 }, { field: 'cpe', with: 0, without: 2 }],
    },
    license_categories: { permissive: 2 }, ecosystems: { npm: 2 },
    dependencies: { entries: 3, edges: 4 }, cve_count: 1,
    vulnerabilities: [
      { cve: 'CVE-2024-1', purl_identity: 'pkg:npm/a', fixed_version: '2.0', vex_status: null },
      { cve: 'CVE-2024-2', purl_identity: '*', fixed_version: null, vex_status: 'not_affected' },
    ],
    vulnerabilities_total: 2, vulnerabilities_truncated: false,
    components: [comp()], components_total: 1, components_truncated: false, ...over,
  }
}

describe('the document about itself', () => {
  it('names its subject as the document does, else the resource it is filed under', () => {
    expect(subjectText(doc())).toBe('shop/api 1.4.0 (container)')
    expect(subjectText(doc({ meta: null }))).toBe('pkg:oci/shop/api')
  })

  it('lists what the document states, each with what the field means', () => {
    const rows = Object.fromEntries(metaRows(doc()).map((r) => [r.label, r]))
    expect(rows['Format'].value).toBe('cyclonedx 1.5')
    expect(rows['Document version'].value).toBe('3')
    expect(rows['Made by'].value).toBe('syft 1.2.0')
    expect(rows['Received by MonitorCloud'].value).toBe('2023-11-14 22:13:20 UTC')
    expect(metaRows(doc()).every((r) => r.help.length > 0)).toBe(true)
  })

  it('says "Not stated" for what the document does not say, never an empty value', () => {
    const rows = Object.fromEntries(metaRows(doc({ meta: null })).map((r) => [r.label, r]))
    for (const k of ['Describes', 'Serial number', 'Document version', 'Created', 'Lifecycle phase']) {
      expect(rows[k]).toMatchObject({ value: NOT_STATED, stated: false })
    }
    // the tool the hub recorded at ingest still stands in for the document's own list
    expect(rows['Made by'].value).toBe('syft')
  })

  it('says why a document has no metadata, by its source', () => {
    expect(noMetaReason(doc())).toBeNull()
    expect(noMetaReason(doc({ meta: null }))).toMatch(/Send the SBOM again/)
    const spdx = doc({ meta: null })
    spdx.snapshot.source_format = 'spdx'
    expect(noMetaReason(spdx)).toMatch(/spdx source/)
  })
})

describe('field coverage', () => {
  it('gives each field its share and its explanation', () => {
    const rows = coverageRows(doc())
    expect(rows.map((r) => [r.field, r.with, r.pct])).toEqual([['version', 2, 100], ['hashes', 1, 50], ['cpe', 0, 0]])
    expect(rows[1].label).toBe('Hash')
    expect(rows.every((r) => r.what && r.why)).toBe(true)
  })

  it('gives no share for a document with no components', () => {
    const d = doc()
    d.coverage = { components: 0, type_not_stated: 0, types: {}, fields: [{ field: 'version', with: 0, without: 0 }] }
    expect(coverageRows(d)[0].pct).toBeNull()
  })

  it('explains every field the hub counts', () => {
    expect(Object.keys(FIELD_HELP).sort()).toEqual(['cpe', 'hashes', 'license', 'purl', 'supplier', 'type', 'version'])
  })
})

describe('components', () => {
  it('words a type that was not stated as such', () => {
    expect(typeText(comp())).toBe('not stated')
    expect(typeText(comp({ detail: { type: 'framework' } }))).toBe('framework')
  })

  it('gives the license as the document wrote it, else the string that was kept', () => {
    expect(licenseText(comp({ detail: { licenses: [{ id: 'Apache-2.0' }, { name: 'Custom' }] } }))).toBe('Apache-2.0, Custom')
    expect(licenseText(comp({ detail: { licenses: [{ expression: 'MIT OR Apache-2.0' }] } }))).toBe('MIT OR Apache-2.0')
    expect(licenseText(comp())).toBe('MIT')
    expect(licenseText(comp({ license_raw: null }))).toBeNull()
  })

  it('searches the fields a reader would type', () => {
    const c = comp({ detail: { supplier: 'Apache Software Foundation', cpe: 'cpe:2.3:a:x:y' } })
    expect(matchesComponent(c, 'apache')).toBe(true)
    expect(matchesComponent(c, 'CPE:2.3')).toBe(true)
    expect(matchesComponent(c, 'pkg:npm/a@1')).toBe(true)
    expect(matchesComponent(c, 'zzz')).toBe(false)
    expect(matchesComponent(c, '  ')).toBe(true)
  })

  it('files each CVE under its component, and a product-wide one under none', () => {
    const m = cvesByComponent(doc())
    expect(m.get('pkg:npm/a')?.map((v) => v.cve)).toEqual(['CVE-2024-1'])
    expect(m.get('*')?.map((v) => v.cve)).toEqual(['CVE-2024-2'])
  })
})

describe('dependencies and the export', () => {
  it('says what the dependency graph holds, or that the document declares none', () => {
    expect(dependencyText(doc())).toBe('3 entries and 4 links in the document’s dependency graph.')
    expect(dependencyText(doc({ dependencies: null }))).toMatch(/declares no dependency graph/)
  })

  it('names the download after the subject, with only safe characters', () => {
    expect(exportFileName(doc())).toBe('shop-api.cdx.json')
    expect(exportFileName(doc({ meta: null }))).toBe('pkg-oci-shop-api.cdx.json')
    const odd = doc({ meta: null })
    odd.snapshot.subject_key = '///'
    expect(exportFileName(odd)).toBe('sbom.cdx.json')
  })
})

describe('estateNotes', () => {
  const estate = (over: Partial<SbomEstate['totals']> = {}, uploaded = true): SbomEstate => ({
    services: [
      { service: 'EC2', category: 'workload', resources: 4, with_sbom: 0, components: 0, status: 'none' },
      ...(uploaded ? [{ service: 'Ingested (uploaded)', category: 'ingested' as const, resources: '' as const, with_sbom: 8, components: 37, status: 'ingested' as const }] : []),
    ],
    managed_gaps: [],
    totals: { sbom_subjects: 8, components: 37, workloads_total: 4, workloads_with_sbom: 0, managed_resources: 0, coverage_pct: 0, ...over },
  })

  it('says uploaded SBOMs do not raise the coverage figure', () => {
    const notes = estateNotes(estate())
    expect(notes[0]).toMatch(/^Coverage is the share of scannable workloads \(4 /)
    expect(notes[1]).toBe('8 uploaded SBOMs (37 components) are listed in a row of their own. Uploaded SBOMs do not raise the coverage figure, even when they describe one of those workloads.')
    expect(notes[2]).toMatch(/has not been side-scanned/)
  })

  it('says there is nothing to measure when no workload is in the scan', () => {
    expect(estateNotes(estate({ workloads_total: 0, coverage_pct: null }, false))[0]).toMatch(/no workload to measure coverage over/)
  })

  it('explains managed resources only when there are some', () => {
    expect(estateNotes(estate()).join(' ')).not.toMatch(/fully managed/)
    expect(estateNotes(estate({ managed_resources: 3 })).join(' ')).toMatch(/3 fully managed resources/)
  })
})

// ── review 2026-11-29, CB-2 / CB-10 / CB-16 ───────────────────────────────────
describe('componentsCapNote (CB-2)', () => {
  const rows = (n: number) => Array.from({ length: n }, () => comp())

  it('says the list is cut, by how much, and that the cut removes the last categories', () => {
    const note = componentsCapNote({ components: rows(5), components_total: 5103 })
    expect(note).toMatch(/^Showing 5 of 5,103 components \(\+5098 more\)\./)
    expect(note).toMatch(/sorted by license category/)
    expect(note).toMatch(/license policy figures are calculated over every component/)
  })

  it('says nothing for a whole list, and nothing when the hub declares no total', () => {
    expect(componentsCapNote({ components: rows(3), components_total: 3 })).toBeNull()
    expect(componentsCapNote({ components: rows(3) })).toBeNull()
  })
})

describe('the estate figures (CB-16)', () => {
  const totals = { sbom_subjects: 1, components: 9, workloads_total: 4, workloads_with_sbom: 2, managed_resources: 0, coverage_pct: 50 }

  it('a withheld coverage figure carries its reason, never a dash', () => {
    const t = coverageTile({ totals: { ...totals, workloads_total: 0, workloads_with_sbom: 0, coverage_pct: null } })
    expect(t.value).toBeNull()
    expect(t.why).toMatch(/^no figure: no EC2 instance, Lambda function or container/)
    expect(coverageTile({ totals })).toEqual({ value: '50%', why: '' })
  })

  it('an organization figure over scanned accounts only says so and names the rest', () => {
    const est = { totals, accounts_total: 3, accounts_without_scan: ['222222222222'], accounts_without_scan_total: 1 }
    expect(coverageTile(est)).toEqual({ value: '50%', why: 'over the scanned accounts only' })
    expect(estateUnscannedNote(est)).toBe(
      '1 of 3 accounts has no stored scan (222222222222). Its workloads are not in any figure here: the coverage is over the scanned accounts only.')
    const cut = estateUnscannedNote({ accounts_total: 80, accounts_without_scan: ['a', 'b'], accounts_without_scan_total: 60 })
    expect(cut).toMatch(/^60 of 80 accounts have no stored scan \(a, b, \+58 more\)\. Their workloads/)
  })

  it('says nothing when every account is scanned or the hub does not say', () => {
    expect(estateUnscannedNote({ accounts_total: 3, accounts_without_scan: [], accounts_without_scan_total: 0 })).toBeNull()
    expect(estateUnscannedNote({})).toBeNull()
  })

  it('estateNotes leads with the unscanned accounts', () => {
    const notes = estateNotes({ services: [], managed_gaps: [], totals, accounts_total: 2, accounts_without_scan: ['9'], accounts_without_scan_total: 1 })
    expect(notes[0]).toMatch(/^1 of 2 accounts has no stored scan \(9\)/)
  })
})

describe('registry wording (CB-10)', () => {
  it('does not call an image unreachable on the strength of one account’s scan', () => {
    expect(NOT_RUN_HERE).toBe('no workload in this account’s scan runs it')
    expect(NOT_RUN_HERE).not.toMatch(/reachable/)
  })
})
