import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, expect } from 'vitest'
import {
  surfaceCoverage, coverageGaps, emptySurfaceText, EXPOSURE_CHECKS, NOT_MODELLED, MODEL_LIMITS,
  computeExternalSurface,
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
