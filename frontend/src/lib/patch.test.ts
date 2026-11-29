import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, expect } from 'vitest'
import {
  summarize, ageDays, ageBucketKey, heatLevel, AGE_BUCKETS, PATCH_SEVERITIES,
  patchCollection, orgPatchCoverage, oldestAmong,
  type PatchDataset, type PatchSeverity, type PatchInstance,
} from './patch'

const DAY = 86400
const AS_OF = 1_700_000 * DAY

function patch(severity: PatchSeverity, ageD: number) {
  return { id: 'x', title: 't', severity, classification: 'Security', released_epoch: AS_OF - ageD * DAY, cve: null }
}

describe('ageBucketKey', () => {
  it('maps day counts to the right bucket (inclusive upper bounds)', () => {
    expect(ageBucketKey(0)).toBe('le30')
    expect(ageBucketKey(30)).toBe('le30')
    expect(ageBucketKey(31)).toBe('d31_60')
    expect(ageBucketKey(90)).toBe('d61_90')
    expect(ageBucketKey(180)).toBe('d91_180')
    expect(ageBucketKey(365)).toBe('d181_365')
    expect(ageBucketKey(366)).toBe('gt365')
    expect(ageBucketKey(5000)).toBe('gt365')
  })
})

describe('heatLevel', () => {
  it('thresholds at 0 and 10 (matches the legend)', () => {
    expect(heatLevel(0)).toBe('none')
    expect(heatLevel(1)).toBe('warn')
    expect(heatLevel(10)).toBe('warn')
    expect(heatLevel(11)).toBe('hot')
  })
})

describe('summarize', () => {
  const ds: PatchDataset = {
    as_of_epoch: AS_OF,
    instances: [
      { id: 'i-1', name: 'prod-a', account: 'A', environment: 'Production', os_family: 'RHEL 9', patch_group: 'g', state: 'NON_COMPLIANT', last_scan_epoch: AS_OF, reboot_pending: false, note: null,
        missing: [patch('CRITICAL', 5), patch('CRITICAL', 400), patch('HIGH', 100), patch('LOW', 10)] },
      { id: 'i-2', name: 'dev-b', account: 'B', environment: 'Development', os_family: 'Ubuntu 22.04', patch_group: 'g', state: 'NON_COMPLIANT', last_scan_epoch: AS_OF, reboot_pending: true, note: null,
        missing: [patch('MEDIUM', 20), patch('MEDIUM', 20)] },
      { id: 'i-3', name: 'ok-c', account: 'A', environment: 'Production', os_family: 'RHEL 9', patch_group: 'g', state: 'COMPLIANT', last_scan_epoch: AS_OF, reboot_pending: false, note: null, missing: [] },
      { id: 'i-4', name: 'bad-d', account: 'B', environment: 'Staging', os_family: 'SUSE 15', patch_group: 'g', state: 'SCAN_FAILED', last_scan_epoch: AS_OF, reboot_pending: false, note: 'agent down', missing: [] },
    ],
  }
  const s = summarize(ds)

  it('tallies severity totals', () => {
    expect(s.totals).toEqual({ CRITICAL: 2, HIGH: 1, MEDIUM: 2, LOW: 1 })
    expect(s.totalMissing).toBe(6)
  })
  it('places each patch in the right (severity, age) cell', () => {
    expect(s.matrix.CRITICAL.le30).toBe(1)   // age 5
    expect(s.matrix.CRITICAL.gt365).toBe(1)  // age 400
    expect(s.matrix.HIGH.d91_180).toBe(1)    // age 100
    expect(s.matrix.LOW.le30).toBe(1)        // age 10
    expect(s.matrix.MEDIUM.le30).toBe(2)     // two at age 20
  })
  it('rolls up by environment (prod first), counting patches not instances', () => {
    expect(s.byEnvironment).toEqual([
      { environment: 'Production', count: 4 },
      { environment: 'Development', count: 2 },
    ])   // Staging has no missing patches → absent from the bars
  })
  it('rolls up OS families by missing count, including 0-missing instances', () => {
    expect(s.osFamilies[0]).toEqual({ os_family: 'RHEL 9', instances: 2, missing: 4 })
    expect(s.osFamilies.find((o) => o.os_family === 'SUSE 15')).toEqual({ os_family: 'SUSE 15', instances: 1, missing: 0 })
  })
  it('counts compliance states', () => {
    expect(s.compliant).toBe(1)
    expect(s.nonCompliant).toBe(2)
    expect(s.scanFailed).toBe(1)
    expect(s.unmanaged).toBe(0)
    expect(s.instanceCount).toBe(4)
  })
  it('orders cards worst-first and computes per-card age', () => {
    expect(s.cards[0].instance.id).toBe('i-1')  // most criticals leads
    const c = s.cards[0]
    expect(c.total).toBe(4)
    expect(c.oldestAgeDays).toBe(400)
    const ok = s.cards.find((x) => x.instance.id === 'i-3')!
    expect(ok.total).toBe(0)
    expect(ok.oldestAgeDays).toBeNull()
  })
})

function inst(id: string, over: Partial<PatchInstance> = {}): PatchInstance {
  return { id, name: id, account: 'A', environment: 'Production', os_family: 'RHEL 9', patch_group: 'g',
    state: 'NON_COMPLIANT', last_scan_epoch: AS_OF, reboot_pending: false, note: null, missing: [], ...over }
}

// CA-1: "no patch data" is one of three states the hub names, and never an empty fleet.
describe('patchCollection', () => {
  it('a scan that collected nothing is not_collected, with the reason the hub gave', () => {
    const c = patchCollection({ as_of_epoch: 0, instances: [], collected: false, reason: 'not read' })
    expect(c.state).toBe('not_collected')
    expect(c.reason).toBe('not read')
  })
  it('a gap alone carries its missing permissions and regions', () => {
    const c = patchCollection({ as_of_epoch: 0, instances: [], collected: false, reason: 'denied',
      gap: { reason: 'denied', missing_actions: ['ssm:DescribeInstancePatchStates'], regions: ['us-east-1'] } })
    expect(c).toEqual({ state: 'not_collected', reason: 'denied',
      missingActions: ['ssm:DescribeInstancePatchStates'], regions: ['us-east-1'] })
  })
  it('collected with zero instances is a stated zero', () => {
    expect(patchCollection({ as_of_epoch: AS_OF, instances: [], collected: true }).state).toBe('collected')
  })
  it('data beside a gap is partial', () => {
    const c = patchCollection({ as_of_epoch: AS_OF, instances: [inst('i-1')], collected: true,
      gap: { reason: 'throttled', missing_actions: [], regions: ['eu-west-1'] } })
    expect(c.state).toBe('partial')
    expect(c.regions).toEqual(['eu-west-1'])
  })
  it('an older hub that says nothing and lists nothing establishes nothing', () => {
    const c = patchCollection({ as_of_epoch: 0, instances: [] })
    expect(c.state).toBe('not_collected')
    expect(c.reason).toMatch(/did not say/)
  })
  it('an older hub that lists instances is read as data', () => {
    expect(patchCollection({ as_of_epoch: AS_OF, instances: [inst('i-1')] }).state).toBe('collected')
  })
})

describe('orgPatchCoverage', () => {
  it('is empty when the hub declares no gap', () => {
    expect(orgPatchCoverage({ as_of_epoch: AS_OF, instances: [], collected: true })).toEqual([])
  })
  it('names each kind of account the merged list does not cover, by the declared totals', () => {
    const lines = orgPatchCoverage({
      as_of_epoch: AS_OF, instances: [], collected: true,
      accounts_without_scan: ['1'], accounts_without_scan_total: 60,
      accounts_not_collected: [{ account: '2', reason: 'r' }], accounts_not_collected_total: 1,
      accounts_partial: [{ account: '3', gap: { reason: 'r', missing_actions: [], regions: ['eu-west-1'] } }],
      accounts_partial_total: 1,
    })
    expect(lines).toHaveLength(3)
    expect(lines[0]).toMatch(/^60 active AWS accounts have no completed scan/)
    expect(lines[1]).toMatch(/^1 active AWS account was scanned without patch compliance/)
    expect(lines[2]).toMatch(/eu-west-1 not read/)
  })
})

// CA-9
describe('summarize: ages', () => {
  it('reports the oldest patch per severity, not one age for every row', () => {
    const s = summarize({ as_of_epoch: AS_OF, instances: [
      inst('i-1', { missing: [patch('CRITICAL', 5), patch('LOW', 400), patch('MEDIUM', 30)] })] })
    const c = s.cards[0]
    expect(c.oldestBySeverity).toEqual({ CRITICAL: 5, HIGH: null, MEDIUM: 30, LOW: 400 })
    expect(oldestAmong(c, ['MEDIUM', 'LOW'])).toBe(400)
    expect(oldestAmong(c, ['HIGH'])).toBeNull()
    expect(c.oldestAgeDays).toBe(400)
  })
  it('withholds ages when there is no scan time, instead of filing every patch under <=30', () => {
    const s = summarize({ as_of_epoch: 0, instances: [
      inst('i-1', { missing: [patch('CRITICAL', 5), patch('LOW', 400)] })] })
    expect(s.totals.CRITICAL).toBe(1)
    expect(s.totalMissing).toBe(2)
    expect(s.unaged).toBe(2)
    for (const sev of PATCH_SEVERITIES) for (const b of AGE_BUCKETS) expect(s.matrix[sev][b.key]).toBe(0)
    const c = s.cards[0]
    expect(c.agesWithheld).toBe(true)
    expect(c.oldestAgeDays).toBeNull()
    expect(c.avgAgeDays).toBeNull()
    expect(c.oldestBySeverity.CRITICAL).toBeNull()
  })
  it('measures each instance against the scan time of its own account in the org view', () => {
    const released = AS_OF - 100 * DAY
    const p = { id: 'x', title: 't', severity: 'HIGH' as const, classification: 'Security', released_epoch: released, cve: null }
    const s = summarize({ as_of_epoch: AS_OF + 300 * DAY, instances: [
      inst('old', { as_of_epoch: AS_OF, missing: [p] }),
      inst('new', { as_of_epoch: AS_OF + 300 * DAY, missing: [p] })] })
    const by = Object.fromEntries(s.cards.map((c) => [c.instance.id, c.oldestAgeDays]))
    expect(by).toEqual({ old: 100, new: 400 })
    expect(s.unaged).toBe(0)
  })
  it('does not count an unmanaged instance as managed', () => {
    const s = summarize({ as_of_epoch: AS_OF, instances: [inst('a'), inst('b', { state: 'UNMANAGED' })] })
    expect(s.instanceCount).toBe(2)
    expect(s.managedCount).toBe(1)
    expect(s.unmanaged).toBe(1)
  })
})

// Guard the bundled demo fixture so a bad edit to patch_org.json fails CI, and so the
// derived dashboard's invariants (matrix/bars reconcile to the totals) always hold.
describe('sample fixture patch_org.json', () => {
  const fx: PatchDataset = JSON.parse(
    readFileSync(join(process.cwd(), 'public', 'sample', 'patch_org.json'), 'utf-8'))
  const s = summarize(fx)

  it('is non-trivial', () => {
    expect(fx.instances.length).toBeGreaterThanOrEqual(10)
    expect(s.totalMissing).toBeGreaterThan(50)
  })
  it('matrix rows reconcile to the per-severity totals', () => {
    for (const sev of PATCH_SEVERITIES) {
      const rowSum = AGE_BUCKETS.reduce((a, b) => a + s.matrix[sev][b.key], 0)
      expect(rowSum).toBe(s.totals[sev])
    }
  })
  it('environment bars reconcile to the total missing', () => {
    const envSum = s.byEnvironment.reduce((a, r) => a + r.count, 0)
    expect(envSum).toBe(s.totalMissing)
  })
  it('every instance os_family appears in the tab roll-up', () => {
    const fams = new Set(s.osFamilies.map((o) => o.os_family))
    for (const i of fx.instances) expect(fams.has(i.os_family)).toBe(true)
  })
  it('no patch is released after the scan as_of (non-negative age)', () => {
    for (const i of fx.instances)
      for (const p of i.missing)
        expect(ageDays(p.released_epoch, fx.as_of_epoch)).toBeGreaterThanOrEqual(0)
  })
})
