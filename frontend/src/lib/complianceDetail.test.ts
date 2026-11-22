import { describe, expect, it } from 'vitest'
import {
  controlDetails, drivingFindings, filterControls, groupDrivers, providerOf, summarize, NO_FILTERS,
} from './complianceDetail'
import type { ComplianceFramework, FindingCatalogEntry } from '../api/types'

function entry(over: Partial<FindingCatalogEntry> = {}): FindingCatalogEntry {
  return {
    check_id: 'IAMPE-19', section: 'IAMPRIVESC', severity: 'CRITICAL', status: 'FAIL',
    compliance: { CIS: '2.14', NIST: 'AC-6' }, remediation_cmd: 'aws iam detach', risk: 'Admin.',
    impact: 'Account takeover.', steps: ['Detach it.'], affected: ['alice'], count: 1, distinct: 1,
    account: '111', ...over,
  }
}
const card = (over: Partial<ComplianceFramework> = {}): ComplianceFramework => ({
  controls_total: 3, controls_passed: 1, controls_failed: 2, pass_rate: 33,
  failed_controls: ['2.15', '2.14', '2.14'], ...over,
})

const A1 = entry({ evidence: [{ resource: 'alice', status: 'FAIL', message: 'Action:* on *' }] })
const A2 = entry({ account: '222', affected: ['bob', 'carol'], distinct: 2, count: 2 })
const SUPPORT = entry({ check_id: 'IAM-13', section: 'IAM', severity: 'LOW', compliance: { CIS: '2.15' }, affected: [], distinct: 0, risk: 'No support role.' })
const VULN = entry({ check_id: 'VULN-02', section: 'VULN', severity: 'HIGH', compliance: { CIS: '2.14' }, affected: ['i-1'] })
const PASSING = entry({ check_id: 'S3-01', status: 'PASS' })
const ALL = [A1, A2, SUPPORT, VULN, PASSING]

describe('drivingFindings', () => {
  it('is the failing entries tagged with the control', () => {
    expect(drivingFindings(ALL, 'CIS', card(), '2.14').map((e) => `${e.check_id}/${e.account}`))
      .toEqual(['IAMPE-19/111', 'IAMPE-19/222', 'VULN-02/111'])
  })

  it('follows the NIST mapping for a crosswalk-derived framework', () => {
    const derived = card({ derived: true, control_provenance: {
      'A.5': { control: 'A.5', via_nist: ['AC-6'], confidence: 'high', note: '', sources: [] } } })
    expect(drivingFindings(ALL, 'ISO', derived, 'A.5').map((e) => e.check_id))
      .toEqual(['IAMPE-19', 'IAMPE-19'])   // the two that carry NIST AC-6; the others carry no NIST tag
  })
})

describe('groupDrivers', () => {
  const [d] = groupDrivers([A1, A2])

  it('makes one finding of a check found in several accounts', () => {
    expect(groupDrivers([A1, A2])).toHaveLength(1)
    expect(d.accounts).toEqual(['111', '222'])
    expect(d.count).toBe(3)
  })

  it('lists every account and resource, with what the scan saw where it is recorded', () => {
    expect(d.resources).toEqual([
      { account: '111', resource: 'alice', status: 'FAIL', message: 'Action:* on *' },
      { account: '222', resource: 'bob', status: '', message: '' },
      { account: '222', resource: 'carol', status: '', message: '' },
    ])
    expect(d.noEvidenceReason).toBe('')
  })

  it('says why, when no resource carries what the scan saw', () => {
    expect(groupDrivers([A2])[0].noEvidenceReason).not.toBe('')
  })

  it('counts the resources an entry does not list', () => {
    expect(groupDrivers([entry({ affected: ['a'], distinct: 30 })])[0].unlisted).toBe(29)
  })

  it('says what kind of finding it is and which cloud it is in', () => {
    expect(d.type).toBe('misconfig')
    expect(groupDrivers([VULN])[0].type).toBe('vuln')
    expect(d.provider).toBe('aws')
    expect(providerOf({ provider: 'Azure' })).toBe('azure')
  })

  it('keeps the same check in two clouds apart', () => {
    expect(groupDrivers([A1, entry({ provider: 'azure', scope_uid: 'azure.sub.1', account: undefined })])).toHaveLength(2)
  })

  it('takes the worst severity and FAIL over WARN', () => {
    const [m] = groupDrivers([entry({ severity: 'LOW', status: 'WARN' }), entry({ account: '222', severity: 'HIGH' })])
    expect([m.severity, m.status]).toEqual(['HIGH', 'FAIL'])
  })

  it('names the scope for an entry that carries no account', () => {
    expect(groupDrivers([entry({ account: undefined })], '999')[0].accounts).toEqual(['999'])
  })
})

describe('controlDetails', () => {
  const controls = controlDetails('CIS', card(), ALL)

  it('is one row per failing control, worst first, with no control twice', () => {
    expect(controls.map((c) => [c.control, c.worst, c.drivers.map((d) => d.check_id)])).toEqual([
      ['2.14', 'CRITICAL', ['IAMPE-19', 'VULN-02']],
      ['2.15', 'LOW', ['IAM-13']],
    ])
  })

  it('keeps a failing control that no finding is mapped to', () => {
    const got = controlDetails('CIS', card({ failed_controls: ['9.9'] }), ALL)
    expect(got).toEqual([{ control: '9.9', provenance: null, drivers: [], worst: '' }])
    expect(summarize(got).controlsWithoutFindings).toBe(1)
  })

  it('summarises findings once each, and resources per account', () => {
    expect(summarize(controls)).toMatchObject({
      controls: 2, controlsWithoutFindings: 0, findings: 3, resources: 4, accounts: 2,
      bySeverity: { CRITICAL: 1, HIGH: 1, LOW: 1 },
      byType: { misconfig: 2, vuln: 1, data: 0, code: 0 }, byProvider: { aws: 3 },
    })
  })

  it('counts the resources an entry does not list apart from the ones it names', () => {
    // 400 affected, 25 listed: the tile said 25 with no note while the row said 400
    const many = entry({ check_id: 'S3-01', compliance: { CIS: '2.14' }, affected: ['a', 'b'], distinct: 40 })
    const got = summarize(controlDetails('CIS', card({ failed_controls: ['2.14'] }), [many]))
    expect([got.resources, got.unlisted]).toEqual([2, 38])
    expect(summarize(controls).unlisted).toBe(0)
  })

  it('filters to the findings that match, and drops a control left with none', () => {
    const ids = (f: Partial<typeof NO_FILTERS>) =>
      filterControls(controls, { ...NO_FILTERS, ...f }).map((c) => `${c.control}:${c.drivers.map((d) => d.check_id).join(',')}`)
    expect(ids({})).toEqual(['2.14:IAMPE-19,VULN-02', '2.15:IAM-13'])
    expect(ids({ type: 'vuln' })).toEqual(['2.14:VULN-02'])
    expect(ids({ sev: 'LOW' })).toEqual(['2.15:IAM-13'])
    expect(ids({ q: 'carol' })).toEqual(['2.14:IAMPE-19'])
    expect(ids({ q: '2.15' })).toEqual(['2.15:IAM-13'])
    expect(ids({ provider: 'azure' })).toEqual([])
  })
})
