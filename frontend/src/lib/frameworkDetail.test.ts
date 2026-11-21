import { describe, expect, it } from 'vitest'
import {
  controlRows, controlsCsvRows, effectiveCheckIds, posture, quickWins, relatedStandards,
  severityMix, topResources,
} from './frameworkDetail'
import type { CustomFramework, CustomFrameworkScorecard, FindingCatalogEntry } from '../api/types'

const DEF: CustomFramework = {
  id: 'fw-1', name: 'ACME Baseline', description: '', version: '1.0',
  controls: [
    { id: 'ACME-1', title: 'No public storage', requirement: 'Buckets are private.', check_ids: ['S3-01', 'S3-03'], control_ids: [] },
    { id: 'ACME-2', title: 'Encrypted databases', check_ids: ['RDS-02'], control_ids: [] },
    { id: 'ACME-3', title: 'Least privilege', check_ids: ['IAM-01'], control_ids: ['c9'] },
    { id: 'ACME-4', title: 'Hardened compute', check_ids: ['EC2-04'], control_ids: [] },
    { id: 'ACME-5', title: 'Vendor review', check_ids: [], control_ids: [] },
  ],
}

const CARD = {
  framework_id: 'fw-1', name: 'ACME Baseline', version: '1.0', custom: true,
  controls_total: 5, controls_passed: 1, controls_failed: 2, pass_rate: 33.3, failed_controls: ['ACME-1', 'ACME-2'],
  failed_detail: [
    { id: 'ACME-1', title: 'No public storage', failing: ['S3-01', 'S3-03'] },
    { id: 'ACME-2', title: 'Encrypted databases', failing: ['RDS-02'] },
  ],
  not_evaluated_controls: ['ACME-4'], controls_not_evaluated: 1, unmapped_controls: 1,
} as CustomFrameworkScorecard

function entry(check_id: string, over: Partial<FindingCatalogEntry> = {}): FindingCatalogEntry {
  return {
    check_id, section: 'S', severity: 'HIGH', status: 'FAIL', compliance: {}, remediation_cmd: '',
    risk: '', impact: '', steps: [], affected: [], count: 1, distinct: 1, ...over,
  }
}

const CATALOG = [
  entry('S3-01', { severity: 'CRITICAL', distinct: 2, affected: ['logs', 'data'], account: '1',
                   compliance: { CIS: '3.1.4', 'PCI-DSS': '1.3.1' } }),
  entry('S3-03', { severity: 'MEDIUM', distinct: 1, affected: ['logs'], account: '1', compliance: { CIS: '3.1.1' } }),
  entry('RDS-02', { severity: 'HIGH', distinct: 1, account: '1',
                    evidence: [{ resource: 'db-1', status: 'FAIL', message: 'not encrypted' }] }),
  entry('RDS-02', { severity: 'HIGH', distinct: 3, affected: ['db-9'], account: '2' }),
  entry('EC2-99', { affected: ['i-1'] }),                       // not in the framework
  entry('S3-01', { status: 'PASS' }),                           // never a failing entry
]

describe('controlRows', () => {
  const rows = controlRows(DEF, CARD, CATALOG)
  const by = Object.fromEntries(rows.map((r) => [r.id, r]))

  it('gives every control the status the hub decided', () => {
    expect(Object.fromEntries(rows.map((r) => [r.id, r.status]))).toEqual({
      'ACME-1': 'failed', 'ACME-2': 'failed', 'ACME-3': 'passed',
      'ACME-4': 'not_evaluated', 'ACME-5': 'unmapped' })
  })

  it('orders failing first, worst severity first, then not evaluated, unmapped, passing', () => {
    expect(rows.map((r) => r.id)).toEqual(['ACME-1', 'ACME-2', 'ACME-4', 'ACME-5', 'ACME-3'])
  })

  it('joins a failing check to its findings across accounts', () => {
    expect(by['ACME-2'].failing.map((k) => [k.id, k.entries.length, k.resources])).toEqual([['RDS-02', 2, 4]])
    expect(by['ACME-1'].severity).toBe('CRITICAL')
    expect(by['ACME-1'].resources).toBe(3)
    // a passing control names its checks and carries none of the catalog
    expect(by['ACME-3'].checks.map((k) => [k.id, k.failing])).toEqual([['IAM-01', false], ['CONTROL-c9', false]])
  })

  it('without a scorecard, nothing is passed', () => {
    const none = controlRows(DEF, undefined, CATALOG)
    expect(new Set(none.map((r) => r.status))).toEqual(new Set(['not_evaluated', 'unmapped']))
  })
})

describe('summaries', () => {
  const rows = controlRows(DEF, CARD, CATALOG)

  it('posture counts the four states and rates only what was assessed', () => {
    expect(posture(rows)).toEqual({
      total: 5, passed: 1, failed: 2, notEvaluated: 1, unmapped: 1, passRate: 33.3, automatedPct: 80 })
    expect(posture([]).passRate).toBeNull()
    expect(posture([]).automatedPct).toBeNull()
  })

  it('severityMix counts each failing check once', () => {
    expect(severityMix(rows)).toEqual({ CRITICAL: 1, HIGH: 1, MEDIUM: 1, LOW: 0, UNRATED: 0 })
  })

  it('quickWins ranks the fix that clears a control outright first', () => {
    const wins = quickWins(rows)
    expect(wins.map((w) => [w.check.id, w.clears, w.controls])).toEqual([
      ['RDS-02', ['ACME-2'], ['ACME-2']],     // the only failing check of ACME-2
      ['S3-01', [], ['ACME-1']],              // ACME-1 also needs S3-03
      ['S3-03', [], ['ACME-1']],
    ])
  })

  it('topResources ranks a resource by how many of the framework\'s checks it fails', () => {
    const top = topResources(rows)
    expect(top[0]).toEqual({ resource: 'logs', account: '1', checks: ['S3-01', 'S3-03'] })
    expect(top.map((r) => `${r.account}/${r.resource}`).sort()).toEqual(['1/data', '1/db-1', '1/logs', '2/db-9'])
  })

  it('relatedStandards lists the published controls the same failures count against', () => {
    expect(relatedStandards(rows)).toEqual([
      { framework: 'CIS', controls: ['3.1.1', '3.1.4'] },
      { framework: 'PCI-DSS', controls: ['1.3.1'] }])
  })

  it('exports one row per control under a header', () => {
    const csv = controlsCsvRows(DEF, rows, 'Organization')
    expect(csv).toHaveLength(6)
    expect(csv[1]).toEqual(['ACME Baseline', '1.0', 'Organization', 'ACME-1', 'No public storage',
                            'Buckets are private.', 'Failing', 'S3-01 S3-03', 'S3-01 S3-03', 'CRITICAL', 3])
  })
})

describe('effectiveCheckIds', () => {
  it('names a saved control as the engine does, without duplicates', () => {
    expect(effectiveCheckIds({ check_ids: ['A', 'A'], control_ids: ['x'] })).toEqual(['A', 'CONTROL-x'])
  })
})
