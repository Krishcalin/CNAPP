import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, expect } from 'vitest'
import {
  surfaceCoverage, coverageGaps, emptySurfaceText, surfaceEmptyText, EXPOSURE_CHECKS, NOT_MODELLED, MODEL_LIMITS,
  computeExternalSurface, rankAssets, FACTORS, WHY_HOPS_CAP,
} from './easm'
import type { GraphFull } from '../api/types'

// The mirror of aws_easm.surface_coverage (tests/test_easm_coverage.py holds the Python
// side with the same cases). An empty surface may claim "nothing reachable" only when
// the coverage is complete (CLAUDE.md rule 2).
const row = (check_id: string, status: string, message: string, resource = 'r') =>
  ({ check_id, status, message, resource })
const PY = readFileSync(join(process.cwd(), '..', 'engine', 'aws_easm.py'), 'utf-8')

describe('surfaceCoverage', () => {
  it('reads a clean scan as complete', () => {
    const c = surfaceCoverage('aws', [row('EXPOSURE-02', 'PASS', 'ok')], { unscanned_regions: [] })
    expect(c.complete).toBe(true)
    expect(c.exposure_read).toBe(true)
  })

  it('lists failed exposure reads, not findings and not other checks', () => {
    const c = surfaceCoverage('aws', [
      row('EXPOSURE-02', 'PASS', 'ok'),
      row('EXPOSURE-03', 'INFO', 'NOT EVALUATED — Could not enumerate ALB/NLB: denied', 'elbv2'),
      row('R53-06', 'WARN', 'CNAME a.zone.com -> missing bucket (dangling)', 'a.zone.com'),
      row('IAM-04', 'WARN', 'IAM-04 NOT EVALUATED — denied'),
    ], {})
    expect(c.complete).toBe(false)
    expect(c.not_read?.map((r) => [r.check_id, r.resource])).toEqual([['EXPOSURE-03', 'elbv2']])
  })

  it('adds ledger entries and unscanned regions', () => {
    const c = surfaceCoverage('aws', [row('EXPOSURE-02', 'PASS', 'ok')], {
      not_evaluated: { 'EXPOSURE-01': 'AccessDenied', 'IAM-04': 'AccessDenied' },
      unscanned_regions: ['us-west-2'],
    })
    expect(c.not_read).toEqual([{ check_id: 'EXPOSURE-01', resource: '', reason: 'AccessDenied' }])
    expect(c.unscanned_regions).toEqual(['us-west-2'])
    expect(c.complete).toBe(false)
  })

  it('does not call a scan whose exposure checks never ran clean', () => {
    const c = surfaceCoverage('aws', [row('IAM-01', 'PASS', 'ok')], {})
    expect(c.complete).toBe(false)
    expect(c.notes?.[0]).toContain('did not run')
  })

  it('in sample mode, uses the graph internet node for "the checks ran"', () => {
    expect(surfaceCoverage('aws', null, {}, true).complete).toBe(true)
    expect(surfaceCoverage('aws', null, {}, false).complete).toBe(false)
  })

  it('says Kubernetes exposure is not modelled', () => {
    const c = surfaceCoverage('kubernetes', [], {})
    expect(c.complete).toBe(false)
    expect(c.notes?.[0]).toContain('not modelled')
  })

  it('names the same exposure checks as the Python engine', () => {
    for (const [prov, names] of Object.entries(EXPOSURE_CHECKS)) {
      expect(PY).toContain(`"${prov}": (${names.map((n) => `"${n}"`).join(', ')}${names.length === 1 ? ',' : ''})`)
    }
    expect(Object.keys(NOT_MODELLED)).toEqual(['kubernetes'])
  })
})

describe('what an empty surface may say', () => {
  it('claims nothing reachable only when complete', () => {
    expect(emptySurfaceText({ complete: true })).toContain('every exposure check completed')
    expect(emptySurfaceText({ complete: false })).toContain('does not mean nothing is reachable')
    expect(emptySurfaceText(undefined)).not.toContain('nothing is')
  })

  // CA-7: the screen swallowed two failed reads and still ended on the clean sentence.
  it('withholds the clean sentence when a side read of the screen failed', () => {
    expect(surfaceEmptyText({ complete: true }, [])).toBe(emptySurfaceText({ complete: true }))
    const one = surfaceEmptyText({ complete: true }, ['The outside-in scan results'])
    expect(one).not.toContain('every exposure check completed')
    expect(one).toContain('The outside-in scan results could not be read')
    const two = surfaceEmptyText({ complete: true }, ['The outside-in scan results', 'the records that point outside what is scanned'])
    expect(two).toContain('The outside-in scan results and the records that point outside what is scanned could not be read')
    expect(two).toContain('not the whole view from outside')
  })

  it('names each gap, account and fleet', () => {
    expect(coverageGaps({ complete: false, unscanned_regions: ['us-west-2'], notes: [] }))
      .toEqual(['Not scanned: 1 region(s) (us-west-2).'])
    expect(coverageGaps({
      complete: false,
      incomplete_accounts: [{ account: '111111111111', exposure_read: true, not_read_total: 2, unscanned_regions: [], notes: [] }],
      unscanned_accounts: ['333333333333'],
    })).toEqual([
      'Account 111111111111: 2 exposure read(s) failed.',
      'Not scanned yet: 1 account(s) (333333333333).',
    ])
  })
})

describe('one surface for every cloud (feature 2)', () => {
  const graph = (edge: Record<string, unknown>): GraphFull => ({
    nodes: [{ id: 'internet', kind: 'InternetSource' }, { id: 'b', kind: 'GcsBucket', name: 'leak' }],
    edges: [{ source: 'internet', target: 'b', kind: 'EXPOSED_TO', ...edge }],
  } as unknown as GraphFull)

  it("describes an edge without a basis in the cloud's own terms", () => {
    expect(computeExternalSurface(graph({}), [], 'aws').assets[0].exposure.basis).toBe('4-gate-reachable')
    expect(computeExternalSurface(graph({}), [], 'gcp').assets[0].exposure.basis).toBe('config-reachable')
    expect(computeExternalSurface(graph({}), []).assets[0].exposure.basis).toBe('4-gate-reachable')
  })

  it("carries the provider's own wording", () => {
    const a = computeExternalSurface(graph({ via: 'allUsers as roles/storage.objectViewer' }), [], 'gcp').assets[0]
    expect(a.exposure.via).toBe('allUsers as roles/storage.objectViewer')
  })

  it("states each cloud's modelling limits, the same as the Python engine", () => {
    expect(surfaceCoverage('aws', [], {}).limits).toEqual([])
    for (const [prov, limits] of Object.entries(MODEL_LIMITS)) {
      expect(surfaceCoverage(prov, [], {}).limits).toEqual(limits)
      for (const sentence of limits.join(' ').split('. ')) {
        const tail = sentence.split(' ').slice(-4).join(' ').replace(/\.$/, '')
        expect(PY.replace(/"\s+"/g, ''), `${prov}: ${tail}`).toContain(tail)
      }
    }
  })

  it('an empty but complete surface still names what is not modelled', () => {
    expect(emptySurfaceText({ complete: true, limits: ['x'] })).toContain('among what MonitorCloud models')
  })
})

// Features 7, 11 and 12: the mirror of aws_easm._kubernetes / _why / _factors / rank
// (tests/test_surface_quick_wins.py holds the Python side with the same cases).
describe('why exposed, ranking factors and Kubernetes (features 7, 11, 12)', () => {
  const g = (nodes: object[], edges: object[]) => ({
    nodes: [{ id: 'internet', kind: 'InternetSource' }, ...nodes], edges,
  }) as unknown as GraphFull
  const exposed = (target: string, ports = 'tcp/443') =>
    ({ source: 'internet', target, kind: 'EXPOSED_TO', ports })

  it('names the same factors, with the same labels, as the Python engine', () => {
    for (const [key, [group, label]] of Object.entries(FACTORS)) {
      expect(PY).toContain(`"${key}": ("${group}", "${label}")`)
    }
    expect(PY).toContain(`WHY_HOPS_CAP = ${WHY_HOPS_CAP}`)
  })

  it('lists the facts an asset is ordered by', () => {
    const s = computeExternalSurface(g([
      { id: 'eni-ssh', kind: 'NetworkInterface' },
      { id: 'apigw/open', kind: 'ApiGateway', authless: true, auth_posture: 'unauthenticated' },
      { id: 'lb/login', kind: 'LoadBalancer', auth_posture: 'authenticated', authless: false },
      { id: 'agent-1', kind: 'BedrockAgent' },
    ], [exposed('eni-ssh', 'tcp/22'), exposed('apigw/open'), exposed('lb/login'), exposed('agent-1')]), [])
    const by = Object.fromEntries(s.assets.map((a) => [a.id, a.factors!.map((f) => f.factor)]))
    expect(by).toEqual({
      'eni-ssh': ['sensitive_port'], 'apigw/open': ['no_edge_auth'],
      'lb/login': ['login_surface'], 'agent-1': ['ai_endpoint'],
    })
  })

  it('orders by factors within a severity, never across one, and hides nothing', () => {
    const s = computeExternalSurface(g([
      { id: 'a-plain', kind: 'NetworkInterface' }, { id: 'z-ai', kind: 'BedrockAgent' },
      { id: 'm-ssh', kind: 'NetworkInterface' },
    ], [exposed('a-plain'), exposed('z-ai'), exposed('m-ssh', 'tcp/22')]), [])
    expect(s.assets.map((a) => [a.id, a.severity])).toEqual(
      [['m-ssh', 'HIGH'], ['z-ai', 'MEDIUM'], ['a-plain', 'MEDIUM']])
    expect(s.counts.total).toBe(3)
    expect(rankAssets(s.assets).map((a) => a.id)).toEqual(s.assets.map((a) => a.id))
  })

  it('draws the certificate factor only against a clock, and says it read the record', () => {
    const now = 1_800_000_000
    const graph = g([
      { id: 'lb/a', kind: 'LoadBalancer', cert_ids: 'arn:soon', cert_not_after: now + 7 * 86400, cert_expiry_read: true },
      { id: 'cf/c', kind: 'CloudFrontDistribution', cert_ids: 'X', cert_not_after: now - 10 * 86400 },
      { id: 'lb/b', kind: 'LoadBalancer', cert_ids: 'arn:x', cert_expiry_read: false },
      { id: 'lb/d', kind: 'LoadBalancer' },
    ], [exposed('lb/a'), exposed('cf/c'), exposed('lb/b'), exposed('lb/d')])
    const by = Object.fromEntries(computeExternalSurface(graph, [], 'aws', now).assets.map((a) => [a.id, a]))
    const ev = (id: string) => by[id].factors!.filter((f) => f.factor === 'certificate_expiring').map((f) => f.evidence)
    expect(ev('lb/a')[0]).toContain('expires in 7 day(s)')
    expect(ev('lb/a')[0]).toContain('not from what the endpoint serves')
    expect(ev('cf/c')[0]).toContain('expired 10 day(s) ago')
    expect(ev('lb/b')).toEqual([])
    expect(by['lb/b'].certificate).toEqual({ not_after: null, read: false })
    expect(by['lb/d'].certificate).toBeNull()
    const plain = computeExternalSurface(graph, []).assets
    expect(plain.some((a) => a.factors!.some((f) => f.factor === 'certificate_expiring'))).toBe(false)
  })

  it('follows TARGETS edges for the chain behind a front', () => {
    const s = computeExternalSurface(g([
      { id: 'lb/1', kind: 'LoadBalancer', name: 'shop' }, { id: 'i-1', kind: 'EC2Instance', name: 'web' },
    ], [exposed('lb/1'), { source: 'lb/1', target: 'i-1', kind: 'TARGETS' }]), [])
    expect(s.assets[0].why).toEqual({
      hops: [{ from: 'lb/1', id: 'i-1', kind: 'EC2Instance', label: 'web' }],
      hops_total: 1, hops_truncated: false,
    })
  })

  it('reads controller tags, and unread tags are never "not Kubernetes"', () => {
    const s = computeExternalSurface(g([
      { id: 'lb/k', kind: 'LoadBalancer', k8s_cluster: 'prod-eks', k8s_service: 'shop/checkout',
        k8s_controller: 'aws-load-balancer-controller' },
      { id: 'lb/u', kind: 'LoadBalancer', k8s_tags_read: false },
      { id: 'lb/n', kind: 'LoadBalancer' },
    ], [exposed('lb/k'), exposed('lb/u'), exposed('lb/n')]), [])
    const by = Object.fromEntries(s.assets.map((a) => [a.id, a.kubernetes]))
    expect(by['lb/k']).toEqual({
      read: true, cluster: 'prod-eks', service: 'shop/checkout', ingress: null,
      controller: 'aws-load-balancer-controller',
    })
    expect(by['lb/u']?.read).toBe(false)
    expect(by['lb/n']).toBeNull()
  })
})
