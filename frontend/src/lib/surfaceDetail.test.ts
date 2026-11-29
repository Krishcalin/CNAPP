import { describe, expect, it } from 'vitest'
import { assetDetail, assetHref, instanceDetail, instanceHref, seg, vulnFix, detailLimits, mayClaimNoFix } from './surfaceDetail'
import type { AttackPath, ChokePoint, FindingCatalogEntry, IngestedVuln } from '../api/types'

const ENI = 'arn:aws:ec2:us-east-1:111111111111:network-interface/eni-1'
const INST = 'arn:aws:ec2:us-east-1:111111111111:instance/i-1'
const ROLE = 'arn:aws:iam::111111111111:role/app-role'

function path(over: Partial<AttackPath> = {}): AttackPath {
  return {
    entry: 'internet', terminal: 'cap:admin:1', terminal_kind: 'admin',
    nodes: ['internet', ENI, INST, ROLE, 'cap:admin:1'],
    edges: [['internet', ENI, 'EXPOSED_TO'], [ENI, INST, 'ATTACHED_TO']],
    score: 80, severity: 'CRITICAL', conditioned: false, vuln_pivot: false, kev: false,
    active_threat: false, direct_public_crown: false, hard_floor_applied: false, factors: {},
    driving_findings: ['ATTACK-01'], rationale: 'r', ...over,
  }
}

function entry(check_id: string, over: Partial<FindingCatalogEntry> = {}): FindingCatalogEntry {
  return {
    check_id, section: 'S', severity: 'HIGH', status: 'FAIL', compliance: {}, remediation_cmd: '',
    risk: 'r', impact: 'i', steps: ['a', 'b'], affected: [], count: 1, distinct: 1, ...over,
  }
}

function vuln(over: Partial<IngestedVuln> = {}): IngestedVuln {
  return {
    node_id: INST, node_kind: 'EC2Instance', cve: 'CVE-2024-0001', package: 'openssl',
    installed_version: '1.0', fixed_version: '1.1', severity: 'HIGH', cvss_base: 7.5, epss: 0.1,
    kev: false, exploit_available: null, sources: [], suppressed: false,
    reachable_from_internet: true, on_attack_path: true, reaches_crown: false, terminal_kinds: [],
    priority_score: 50, priority_band: 'HIGH', driving_path: null, mapping_status: 'resolved',
    first_ingested_epoch: 1, last_seen_epoch: 1, doc_id: 'd', ...over,
  }
}

describe('assetDetail', () => {
  it('keeps only the paths that start at the asset, highest score first', () => {
    const other = path({ nodes: ['internet', 'eni-2', 'x'], edges: [['internet', 'eni-2', 'EXPOSED_TO']] })
    const low = path({ score: 40 })
    const d = assetDetail(ENI, [low, other, path()], [], [], [])
    expect(d.attacks.map((p) => p.score)).toEqual([80, 40])
    expect(d.nodes).toEqual([ENI, INST, ROLE, 'cap:admin:1'])
  })

  it('lists a misconfiguration found on a resource the paths cross, with what was found', () => {
    const sg = entry('VPC-01', {
      affected: ['i-1', 'i-9'],
      evidence: [{ resource: 'i-1', status: 'FAIL', message: 'port 22 open to 0.0.0.0/0' },
                 { resource: 'i-9', status: 'FAIL', message: 'elsewhere' }] })
    const unrelated = entry('S3-01', { affected: ['some-bucket'] })
    const d = assetDetail(ENI, [path()], [], [sg, unrelated], [])
    expect(d.misconfigurations.map((m) => m.entry.check_id)).toEqual(['VPC-01'])
    expect(d.misconfigurations[0].found).toEqual([
      { resource: 'i-1', status: 'FAIL', message: 'port 22 open to 0.0.0.0/0' }])
    expect(d.misconfigurations[0].drives).toBe(false)
  })

  it('lists a check the engine names as a driver even when it names no resource on the path', () => {
    const d = assetDetail(ENI, [path()], [], [entry('ATTACK-01', { severity: 'LOW' }), entry('VPC-01', {
      severity: 'CRITICAL', affected: ['app-role'] })], [])
    // a driver ranks above a higher-severity bystander
    expect(d.misconfigurations.map((m) => [m.entry.check_id, m.drives])).toEqual([
      ['ATTACK-01', true], ['VPC-01', false]])
  })

  it('knows a driver written CHECK:detail as that check', () => {
    // the hub writes a CVE-driven path's driver as "VULN-02:CVE-..."; it was compared whole
    // with the check id, so the check that drives the path was not marked as driving it
    const d = assetDetail(ENI, [path({ driving_findings: ['VULN-02:CVE-2021-44228'] })], [],
      [entry('VULN-02', { affected: ['somewhere-else'] })], [])
    expect(d.misconfigurations.map((m) => [m.entry.check_id, m.drives])).toEqual([['VULN-02', true]])
  })

  it('matches an entry that carries no evidence by its resource names alone', () => {
    const d = assetDetail(ENI, [path()], [], [entry('IAM-09', { affected: ['app-role'] })], [])
    expect(d.misconfigurations[0].found).toEqual([{ resource: 'app-role', status: '', message: '' }])
  })

  it('never lists a PASS or INFO entry', () => {
    const d = assetDetail(ENI, [path()], [], [entry('VPC-01', { status: 'PASS', affected: ['i-1'] })], [])
    expect(d.misconfigurations).toEqual([])
  })

  it('lists vulnerabilities on the path nodes: known-exploited first, suppressed last', () => {
    const d = assetDetail(ENI, [path()], [], [], [
      vuln({ cve: 'CVE-A', priority_score: 90 }),
      vuln({ cve: 'CVE-B', kev: true, priority_score: 10 }),
      vuln({ cve: 'CVE-C', suppressed: true, kev: true }),
      vuln({ cve: 'CVE-D', node_id: 'arn:aws:ec2:us-east-1:111111111111:instance/i-other' }),
    ])
    expect(d.vulnerabilities.map((v) => v.cve)).toEqual(['CVE-B', 'CVE-A', 'CVE-C'])
  })

  it('lists a vulnerability that drives a path from the asset, though its node is not on the path', () => {
    const p = path()
    const image = vuln({ cve: 'CVE-IMG', node_id: 'registry/app@sha256:abc', driving_path: p.nodes.join(' -> ') })
    const elsewhere = vuln({ cve: 'CVE-X', node_id: 'registry/other@sha256:def', driving_path: 'internet -> eni-9' })
    expect(assetDetail(ENI, [p], [], [], [image, elsewhere]).vulnerabilities.map((v) => v.cve)).toEqual(['CVE-IMG'])
  })

  it('does not match an account-level finding through the admin capability node', () => {
    const p = path({ nodes: ['internet', ENI, 'capability:admin:111111111111'] })
    const d = assetDetail(ENI, [p], [], [entry('IAM-01', { affected: ['111111111111'] })], [])
    expect(d.misconfigurations).toEqual([])
  })

  it('keeps the choke points that sit on the asset\'s paths', () => {
    const choke = (node_id: string) => ({ node_id, label: node_id } as ChokePoint)
    const d = assetDetail(ENI, [path()], [choke(ROLE), choke('arn:other')], [], [])
    expect(d.chokes.map((c) => c.node_id)).toEqual([ROLE])
  })

  it('an asset with no path still reports what is on the asset itself', () => {
    const d = assetDetail(ENI, [], [], [entry('EXPOSURE-01', { affected: ['eni-1'] })], [])
    expect(d.attacks).toEqual([])
    expect(d.nodes).toEqual([ENI])
    expect(d.misconfigurations.map((m) => m.entry.check_id)).toEqual(['EXPOSURE-01'])
  })
})

describe('helpers', () => {
  it('seg takes the last segment of an ARN, an id or a path', () => {
    expect(seg(ENI)).toBe('eni-1')
    expect(seg('sg/sg-open')).toBe('sg-open')
    expect(seg('App-Role')).toBe('app-role')
  })

  it('assetHref carries the account and the id as query values', () => {
    expect(assetHref({ id: ENI, account: '111111111111' }, 'org')).toBe(
      `/attack-surface/asset?account=111111111111&id=${encodeURIComponent(ENI)}`)
    expect(assetHref({ id: 'apigw/x' }, '222222222222')).toBe(
      '/attack-surface/asset?account=222222222222&id=apigw%2Fx')
  })

  it('vulnFix states the upgrade, or nothing when no fixed version is known', () => {
    expect(vulnFix(vuln())).toBe('Upgrade openssl from 1.0 to 1.1.')
    expect(vulnFix(vuln({ fixed_version: null }))).toBeNull()
  })
})

describe('instanceDetail', () => {
  it('keeps only what names the machine itself', () => {
    const onMachine = entry('EC2-01', {
      affected: ['i-1', 'i-9'],
      evidence: [{ resource: 'i-1', status: 'FAIL', message: 'IMDSv1 is allowed' },
                 { resource: 'i-9', status: 'FAIL', message: 'another machine' }] })
    const byName = entry('EC2-07', { affected: ['prod-web-01'] })
    const onRole = entry('IAMPE-03', { affected: ['app-role'] })       // on the path, not the machine
    const other = path({ nodes: ['internet', 'eni-2', 'x'], edges: [['internet', 'eni-2', 'EXPOSED_TO']] })
    const d = instanceDetail('i-1', ['prod-web-01'], [path(), other], [], [onMachine, byName, onRole], [
      vuln({ cve: 'CVE-ON' }), vuln({ cve: 'CVE-OFF', node_id: 'arn:aws:ec2:us-east-1:1:instance/i-9' })])
    expect(d.attacks).toHaveLength(1)
    expect(d.nodes).toEqual([INST])
    expect(d.misconfigurations.map((m) => m.entry.check_id)).toEqual(['EC2-01', 'EC2-07'])
    expect(d.misconfigurations[0].found).toEqual([
      { resource: 'i-1', status: 'FAIL', message: 'IMDSv1 is allowed' }])
    expect(d.vulnerabilities.map((v) => v.cve)).toEqual(['CVE-ON'])
  })

  it('reports nothing for a machine the scan holds nothing on, without failing', () => {
    const d = instanceDetail('i-absent', ['ghost'], [path()], [], [entry('EC2-01', { affected: ['i-1'] })], [vuln()])
    expect(d).toEqual({ attacks: [], nodes: [], vulnerabilities: [], misconfigurations: [], chokes: [] })
  })

  it('instanceHref carries the account and the instance id', () => {
    expect(instanceHref({ id: 'i-1', account: '111111111111' })).toBe(
      '/patch-management/instance?account=111111111111&id=i-1')
  })
})

// CA-5: the detail pages filtered the summary's top-10 choke points and said nothing.
describe('detailLimits', () => {
  const choke = (id: string) => ({ node_id: id }) as unknown as ChokePoint
  it('a whole choke-point list has no note and allows the "no recorded fix" line', () => {
    const l = detailLimits({ choke_points: [choke('a')], choke_points_total: 1, choke_points_truncated: false })
    expect(l).toEqual({ chokesCut: false, chokesNote: null, pathsPartial: false, pathsNote: null })
    expect(mayClaimNoFix(l, { summaryUnread: false, vulnsCut: false })).toBe(true)
  })
  it('a cut list says the page checked the top ten only', () => {
    const l = detailLimits({ choke_points: Array.from({ length: 10 }, (_x, i) => choke(String(i))),
      choke_points_total: 37, choke_points_truncated: true })
    expect(l.chokesCut).toBe(true)
    expect(l.chokesNote).toBe('This page checked the top 10 choke points only, of 37 (+27 more). This resource may be a choke point that is not among them.')
    expect(mayClaimNoFix(l, { summaryUnread: false, vulnsCut: false })).toBe(false)
  })
  it('a truncated flag with no total still counts as cut', () => {
    const l = detailLimits({ choke_points: [choke('a')], choke_points_truncated: true })
    expect(l.chokesCut).toBe(true)
    expect(l.chokesNote).toMatch(/^This page checked the top 1 choke points only\./)
  })
  it('an unread summary checked nothing, so nothing may be claimed', () => {
    const l = detailLimits(null)
    expect(l.chokesCut).toBe(true)
    expect(mayClaimNoFix(l, { summaryUnread: true, vulnsCut: false })).toBe(false)
  })
  it('a cut vulnerability list also withholds the claim', () => {
    const l = detailLimits({ choke_points: [], choke_points_total: 0, choke_points_truncated: false })
    expect(mayClaimNoFix(l, { summaryUnread: false, vulnsCut: true })).toBe(false)
  })
  it('reads the partial-paths flag and quotes the caveat the scan gave', () => {
    const l = detailLimits({ choke_points: [], choke_points_total: 0, choke_points_truncated: false,
      attack_paths_partial: true, caveats: ['x', 'The ranked attack paths are partial: the search budget ran out.'] })
    expect(l.pathsPartial).toBe(true)
    expect(l.pathsNote).toContain('a path that is not listed here may exist')
    expect(l.pathsNote).toContain('the search budget ran out')
    expect(detailLimits({ choke_points: [] }).pathsNote).toBeNull()
  })
})
