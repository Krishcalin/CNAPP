import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { asOfBanner, eventText, frameworkLine, imageCoverageLine, tileText, type ClusterDetail } from './clusterDetail'

describe('tileText', () => {
  it('a count, or the reason it is not held, never 0', () => {
    expect(tileText({ check_id: 'K8S-WL-01', severity: 'LOW', title: '', failing: 0, why: null })).toEqual({ text: '0 failing', held: true })
    expect(tileText({ check_id: 'K8S-WL-01', severity: 'LOW', title: '', failing: null, why: 'this check is newer than the stored scan: scan again' }))
      .toEqual({ text: 'this check is newer than the stored scan: scan again', held: false })
  })
})

describe('frameworkLine', () => {
  it('names the denominator and leaves out the zero tail', () => {
    expect(frameworkLine({ framework: 'CIS-K8S', mapped: 28, failing: 9, passing: 15, not_evaluated: 2, not_established: 0,
      not_applicable: 2, not_in_scan: 0, failing_checks: [] }))
      .toBe('28 checks mapped · 9 failing · 15 passing · 2 not evaluated · 2 nothing to judge')
  })
})

describe('asOfBanner', () => {
  const base = { scope_uid: 'k8s.cluster.x', provider: 'kubernetes', applies: true, scanned: true }
  it('says a stale cluster figures are as of its scan', () => {
    const d = { ...base, as_of: 1_798_761_600, cluster: { stale: true, stale_reason: 'its last scan is older than seven days' } } as unknown as ClusterDetail
    expect(asOfBanner(d)).toBe('These figures are as of 2027-01-01 00:00 UTC: its last scan is older than seven days.')
  })
  it('an unscanned cluster is never clean, a fresh one has no banner', () => {
    expect(asOfBanner({ ...base, scanned: false })).toMatch(/Nothing here is clean/)
    expect(asOfBanner({ ...base, cluster: { stale: false } } as unknown as ClusterDetail)).toBeNull()
  })
})

describe('eventText', () => {
  it('says what changed', () => {
    expect(eventText({ at: 1, status_from: null, status_to: 'pending', health_from: null, health_to: 'unknown', detail: 'connection created' }))
      .toBe('connection created')
    expect(eventText({ at: 2, status_from: 'active', status_to: 'active', health_from: 'healthy', health_to: 'unauthorized', detail: null }))
      .toBe('health healthy → unauthorized')
  })
})

describe('the sample fixture is what the hub serves', () => {
  it('holds tiles, frameworks with their denominators, and the history', () => {
    const file = path.resolve(__dirname, '../../public/sample/scope_k8s.cluster.6f1d2c3b-4a5e-4f60-8a7b-9c0d1e2f3a4b_cluster.json')
    const d = JSON.parse(fs.readFileSync(file, 'utf8')) as ClusterDetail
    expect(d.applies && d.scanned).toBe(true)
    expect(d.hygiene).toHaveLength(7)
    for (const f of d.frameworks ?? []) {
      expect(f.mapped).toBe(f.failing + f.passing + f.not_evaluated + f.not_established + f.not_applicable + f.not_in_scan)
    }
    expect(d.history?.events.length).toBeGreaterThan(0)
  })
})

describe('running-image coverage', () => {
  it('says how many images had their CVEs read, by what, and never hides the unknown', () => {
    expect(imageCoverageLine(undefined)).toMatch(/scan the cluster again/)
    expect(imageCoverageLine({ read: false, why: 'scanned before the inventory was stored' })).toBe('scanned before the inventory was stored')
    expect(imageCoverageLine({ read: true, images: 4, images_total: 4, images_truncated: false, by_runner: 1, by_registry: 1,
      by_both: 1, unknown: 1, no_digest: 2, runner_state: 'read', unknown_images: ['x'], unknown_images_total: 1, unknown_images_truncated: false }))
      .toBe('CVEs read for 3 of 4 running images (2 by the in-cluster runner, 2 by a registry scan); 1 unknown; 2 running containers report no digest and cannot be matched.')
  })
})
