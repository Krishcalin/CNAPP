import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { allTags, bulkSummary, figure, nodesLine, parseTags, totalFindings, withTags, type OrgClusters } from './clusters'

describe('figure', () => {
  it('shows a count, or the reason it is not held, never 0', () => {
    expect(figure(3)).toEqual({ text: '3', held: true, why: null })
    expect(figure(0)).toEqual({ text: '0', held: true, why: null })
    expect(figure(null, 'not scanned')).toEqual({ text: 'not held', held: false, why: 'not scanned' })
    expect(figure(undefined).why).toMatch(/does not hold/)
  })
})

describe('nodesLine', () => {
  it('says readiness, cordoned nodes and kubelet versions', () => {
    expect(nodesLine({ ready: 1, not_ready: 1, unknown: 1, unschedulable: 1, kubelet_versions: { 'v1.29.8': 1, 'v1.30.4': 2 } }))
      .toBe('1 Ready · 1 not Ready · 1 unknown · 1 cordoned · kubelet v1.29.8, v1.30.4')
    expect(nodesLine(null)).toBeNull()
  })
})

describe('tags', () => {
  const rows = [{ tags: ['env=prod', 'team/payments'] }, { tags: ['env=dev'] }, { tags: [] }]
  it('lists every label and filters on all chosen ones', () => {
    expect(allTags(rows)).toEqual(['env=dev', 'env=prod', 'team/payments'])
    expect(withTags(rows, ['env=prod', 'team/payments'])).toHaveLength(1)
    expect(withTags(rows, [])).toHaveLength(3)
  })
  it('parses the editor and names what the hub would refuse', () => {
    expect(parseTags('env=prod, team/payments env=prod')).toEqual({ tags: ['env=prod', 'team/payments'], bad: [] })
    expect(parseTags('ok semi;colon').bad).toEqual(['semi;colon'])
  })
})

describe('bulkSummary', () => {
  it('never hides a refusal behind a total', () => {
    expect(bulkSummary([{ scope_uid: 'a', ok: true, text: '' }, { scope_uid: 'b', ok: true, text: '' }])).toBe('Done for all 2.')
    expect(bulkSummary([{ scope_uid: 'a', ok: true, text: '' }, { scope_uid: 'b', ok: false, text: 'x' }]))
      .toBe('Done for 1 of 2; 1 refused (listed below).')
  })
})

describe('the sample fixture is what the hub serves', () => {
  it('holds the cluster with its reasons, not zeros', () => {
    const file = path.join(__dirname, '..', '..', 'public', 'sample', 'org_clusters.json')
    const v = JSON.parse(fs.readFileSync(file, 'utf-8')) as OrgClusters
    expect(v.clusters.length).toBeGreaterThan(0)
    const c = v.clusters[0]
    expect(totalFindings(c.findings)).toBeGreaterThan(0)
    // the sample hub has no detection store: the alerts say so rather than 0
    expect(c.alerts.detections).toBeNull()
    expect(c.alerts.why).toMatch(/detection store/)
  })
})
