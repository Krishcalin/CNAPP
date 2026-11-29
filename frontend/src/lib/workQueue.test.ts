import { describe, expect, it } from 'vitest'
import { filterQueue, NO_FILTER, ownerText, slaTone } from './workQueue'
import type { WorkItem } from '../api/types'

const row = (rank: number, over: Partial<WorkItem> = {}): WorkItem => ({
  rank, tier: 'severity', why: [], account: '111', finding_key: `K${rank}|r`, check_id: `K${rank}`,
  section: 'IAM', resource: 'r', severity: 'HIGH', first_seen_epoch: 0, path: null, path_why: null,
  exploited: 0, sla: { state: 'within', due_epoch: null, remaining_seconds: null, pct_elapsed: null, reason: '' },
  owner: { app_id: null, name: null, owner: null, basis: '' }, ...over,
})

describe('filterQueue', () => {
  const rows = [
    row(1, { tier: 'path' }), row(2, { tier: 'sla', sla: { ...row(0).sla, state: 'breached' } }),
    row(3, { owner: { app_id: 'pay', name: 'Payments', owner: 'pay-team', basis: '' } }), row(4, { check_id: 'S3-01' }),
  ]
  it('keeps the hub’s order whatever the filter', () => {
    expect(filterQueue(rows, NO_FILTER).map((r) => r.rank)).toEqual([1, 2, 3, 4])
    expect(filterQueue(rows, { ...NO_FILTER, unowned: true }).map((r) => r.rank)).toEqual([1, 2, 4])
  })
  it('filters by tier, SLA state and text', () => {
    expect(filterQueue(rows, { ...NO_FILTER, tier: 'path' }).map((r) => r.rank)).toEqual([1])
    expect(filterQueue(rows, { ...NO_FILTER, sla: 'breached' }).map((r) => r.rank)).toEqual([2])
    expect(filterQueue(rows, { ...NO_FILTER, q: 's3-01' }).map((r) => r.rank)).toEqual([4])
    expect(filterQueue(rows, { ...NO_FILTER, q: 'pay-team' }).map((r) => r.rank)).toEqual([3])
  })
})

describe('ownerText', () => {
  it('names the owner, or says why nobody is named', () => {
    expect(ownerText({ app_id: 'pay', name: 'Payments', owner: 'pay-team', basis: '' }, true)).toEqual({ text: 'pay-team · Payments', known: true })
    expect(ownerText({ app_id: 'pay', name: 'Payments', owner: null, basis: '' }, true).text).toBe('Payments · the application names no owner')
    expect(ownerText({ app_id: null, name: null, owner: null, basis: 'two applications claim it' }, true).text).toBe('Unowned: two applications claim it')
    expect(ownerText({ app_id: null, name: null, owner: null, basis: '' }, true).text).toBe('Unowned: no application claims this resource')
    expect(ownerText({ app_id: null, name: null, owner: null, basis: 'x' }, false)).toEqual({ text: 'Ownership not established: no application registry', known: false })
  })
})

describe('slaTone', () => {
  it('marks a breach, an approach and a held clock apart', () => {
    expect(['breached', 'approaching', 'paused', 'within', 'no-policy'].map(slaTone)).toEqual(['bad', 'warn', 'held', 'plain', 'plain'])
  })
})
