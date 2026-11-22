import { describe, expect, it } from 'vitest'
import { buildCsf, catOf, funcOf, rollupStatus, type AwsCsfInput, type ScopeCsfInput } from './csf'
import type { ComplianceFramework, CrosswalkEdge, FindingCatalogEntry } from '../api/types'

const edge = (nist: string, targets: string[], confidence = 'high', note = 'n'): CrosswalkEdge => ({
  nist, framework: 'NIST-CSF-2', targets, confidence, note, sources: [`src:${nist}`],
})
function find(check_id: string, nist: string, severity = 'HIGH', over: Partial<FindingCatalogEntry> = {}): FindingCatalogEntry {
  return {
    check_id, section: 'IAM', severity, status: 'FAIL', compliance: { NIST: nist }, remediation_cmd: '',
    risk: '', impact: '', steps: [], affected: ['r1'], count: 1, distinct: 1, ...over,
  }
}
const card = (over: Partial<ComplianceFramework>): ComplianceFramework => ({
  controls_total: 0, controls_passed: 0, controls_failed: 0, ...over,
})

// AC-6 → PR.AA-05 (high), AC-3 → PR.AA-05 (high), AU-6(1) → DE.AE-03 (medium), CP-9 → PR.DS-11 (high)
const EDGES = [edge('AC-6', ['PR.AA-05']), edge('AC-3', ['PR.AA-05']), edge('AU-6(1)', ['DE.AE-03'], 'medium'), edge('CP-9', ['PR.DS-11'])]

describe('ids', () => {
  it('splits a subcategory into its function and category', () => {
    expect(funcOf('PR.AA-05')).toBe('PR')
    expect(catOf('PR.AA-05')).toBe('PR.AA')
    expect(funcOf('DE.AE-03')).toBe('DE')
  })
})

describe('buildCsf — the universe', () => {
  const v = buildCsf({ edges: EDGES, catalogSize: 106, aws: [], nonAws: [], unread: [] })
  it('reaches only the subcategories the spine maps, and reports the gap', () => {
    expect(v.subcats.map((s) => s.id).sort()).toEqual(['DE.AE-03', 'PR.AA-05', 'PR.DS-11'])
    expect(v.mappedSubcats).toBe(3)
    expect(v.catalogSize).toBe(106)
  })
  it('collects the spine controls behind each subcategory and the best confidence', () => {
    const s = v.subcats.find((x) => x.id === 'PR.AA-05')!
    expect(s.viaNist).toEqual(['AC-3', 'AC-6'])
    expect(s.confidence).toBe('high')
  })
  it('groups subcategories under their CSF functions in canonical order (PR before DE)', () => {
    expect(v.functions.map((f) => f.id)).toEqual(['PR', 'DE'])
  })
})

describe('AWS status is authoritative (pass / fail / not-established)', () => {
  const aws: AwsCsfInput[] = [{
    scope: '111', label: 'prod', findings: [find('IAM-01', 'AC-6')],
    card: card({
      // the engine's shape: provenance for FAILED controls only, the passed ones by name
      failed_controls: ['PR.AA-05'], not_evaluated_controls: ['DE.AE-03'], passed_controls: ['PR.DS-11'],
      control_provenance: { 'PR.AA-05': { control: 'PR.AA-05', via_nist: ['AC-6', 'AC-3'], confidence: 'high', note: '', sources: [] } },
    }),
  }]
  const v = buildCsf({ edges: EDGES, catalogSize: 106, aws, nonAws: [], unread: [] })

  it('fails a subcategory the native scorecard failed, and attaches the finding behind it', () => {
    const s = v.subcats.find((x) => x.id === 'PR.AA-05')!
    expect(s.status).toBe('FAIL')
    expect(s.findings.map((f) => f.check_id)).toEqual(['IAM-01'])
    expect(s.findings[0].via).toBe('AC-6')
    expect(s.failingScopes).toEqual(['prod'])
  })
  it('passes a subcategory assessed with no failure, and marks a not-evaluated one', () => {
    expect(v.subcats.find((x) => x.id === 'PR.DS-11')!.status).toBe('PASS')
    expect(v.subcats.find((x) => x.id === 'DE.AE-03')!.status).toBe('NOT_ESTABLISHED')
  })
  it('counts the function rollup', () => {
    const pr = v.functions.find((f) => f.id === 'PR')!
    expect(pr.counts).toMatchObject({ fail: 1, pass: 1, total: 2 })
  })
})

describe('a non-AWS scope has no passed baseline', () => {
  const nonAws: ScopeCsfInput[] = [{ scope: 'gcp.x', provider: 'gcp', label: 'gcp-prod', findings: [find('GCP-IAM-01', 'AC-3', 'CRITICAL')] }]
  const v = buildCsf({ edges: EDGES, catalogSize: 106, aws: [], nonAws, unread: [] })

  it('fails on a finding but never shows a clean subcategory as pass', () => {
    expect(v.subcats.find((x) => x.id === 'PR.AA-05')!.status).toBe('FAIL')
    // DS-11 has no finding on GCP, and GCP carries no passed baseline → not established, not pass
    expect(v.subcats.find((x) => x.id === 'PR.DS-11')!.status).toBe('NOT_ESTABLISHED')
    expect(v.totals.pass).toBe(0)
  })
  it('rolls the provider up with its failing findings', () => {
    const s = v.subcats.find((x) => x.id === 'PR.AA-05')!
    expect(s.byProvider).toEqual([{ provider: 'gcp', status: 'FAIL', failingFindings: 1, scopesAssessed: 1, scopesFailing: 1 }])
  })
})

describe('across clouds, a failure anywhere fails the subcategory', () => {
  const v = buildCsf({
    edges: EDGES, catalogSize: 106,
    aws: [{ scope: '111', label: 'prod', findings: [], card: card({ passed_controls: ['PR.AA-05'], failed_controls: [], not_evaluated_controls: [] }) }],
    nonAws: [{ scope: 'az.y', provider: 'azure', label: 'az-corp', findings: [find('AZ-01', 'AC-6', 'CRITICAL')] }],
    unread: [],
  })
  it('AWS passes it but Azure fails it, so the subcategory fails and lists both providers', () => {
    const s = v.subcats.find((x) => x.id === 'PR.AA-05')!
    expect(s.status).toBe('FAIL')
    expect(s.byProvider.map((p) => [p.provider, p.status])).toEqual([['aws', 'PASS'], ['azure', 'FAIL']])
    expect(s.failingScopes).toEqual(['az-corp'])
  })
})

describe('coverage and unread', () => {
  it('counts clouds present and carries the unread list through', () => {
    const v = buildCsf({
      edges: EDGES, catalogSize: 106,
      aws: [{ scope: '111', label: 'prod', findings: [], card: card({}) }],
      nonAws: [{ scope: 'gcp.x', provider: 'gcp', label: 'g', findings: [] }, { scope: 'k.z', provider: 'kubernetes', label: 'k', findings: [] }],
      unread: [{ scope: '222', label: 'sandbox', provider: 'aws', error: 'HTTP 500' }],
    })
    expect(v.clouds).toEqual([{ provider: 'aws', scopes: 1 }, { provider: 'gcp', scopes: 1 }, { provider: 'kubernetes', scopes: 1 }])
    expect(v.unread).toEqual([{ scope: '222', label: 'sandbox', provider: 'aws', error: 'HTTP 500' }])
  })
})

describe('rollupStatus', () => {
  it('is the worst present: fail, then not-established; it passes only when every part passed', () => {
    const mk = (status: 'FAIL' | 'PASS' | 'NOT_ESTABLISHED') => ({ status } as never)
    // review 2026-11-22 follow-up, CSF-3: one pass must not hide a part nobody evaluated
    expect(rollupStatus([mk('PASS'), mk('NOT_ESTABLISHED')])).toBe('NOT_ESTABLISHED')
    expect(rollupStatus([mk('PASS'), mk('PASS')])).toBe('PASS')
    expect(rollupStatus([])).toBe('NOT_ESTABLISHED')
    expect(rollupStatus([mk('PASS'), mk('FAIL')])).toBe('FAIL')
    expect(rollupStatus([mk('NOT_ESTABLISHED')])).toBe('NOT_ESTABLISHED')
  })
})

// review 2026-11-22 follow-up, CSF-1
describe('a check the scan could not run is not a failing finding', () => {
  const ne = { resource: 'vm', status: 'WARN', message: 'NOT EVALUATED — the Defender plans do not list VirtualMachines' }
  const v = buildCsf({
    edges: EDGES, catalogSize: 106, aws: [], unread: [],
    nonAws: [{ scope: 'az.y', provider: 'azure', label: 'az-corp',
               findings: [find('AZ-DEF-07', 'AC-3', 'HIGH', { status: 'WARN', evidence: [ne] })] }],
  })
  it('leaves the subcategory not established, not failing', () => {
    expect(v.subcats.find((x) => x.id === 'PR.AA-05')!.status).toBe('NOT_ESTABLISHED')
  })
})

// review 2026-11-22 follow-up, CSF-2 and CSF-4
describe('a pass needs the hub to name it', () => {
  it('without passed_controls an account cannot show a pass', () => {
    const v = buildCsf({ edges: EDGES, catalogSize: 106, unread: [], nonAws: [],
      aws: [{ scope: '111', label: 'prod', findings: [], card: card({ failed_controls: [], not_evaluated_controls: [] }) }] })
    expect(v.totals.pass).toBe(0)
  })
  it('counts as assessed only what has a verdict or a finding', () => {
    const v = buildCsf({ edges: EDGES, catalogSize: 106, aws: [], nonAws: [], unread: [] })
    expect(v.mappedSubcats).toBe(3)
    expect(v.assessedSubcats).toBe(0)
  })
})
