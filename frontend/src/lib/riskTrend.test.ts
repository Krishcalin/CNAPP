import { describe, expect, it } from 'vitest'
import { axisTicks, coverageNote, dayLabel, riskDelta, riskTrend, riskTrendWithheld } from './riskTrend'
import type { TrendRow } from '../api/types'

const DAY = 86400
const NOW = 20_000 * DAY + 3600           // an hour into a UTC day
const D0 = 20_000 * DAY
const row = (ts: number, crit: number, high = 0, med = 0, low = 0): TrendRow => ({
  scan_id: `s${ts}`, ts_epoch: ts, ts_iso: '', posture_score: 50, grade: 'C', crit, high, med, low,
  total_open: 0, new_count: 0, resolved_count: 0, reopened_count: 0, suppressed_count: 0, delta: null,
})

describe('riskTrend', () => {
  it('adds each account’s latest scan up to the day, and carries an unscanned day forward', () => {
    const t = riskTrend([
      { account: 'a', rows: [row(D0 - 5 * DAY + 60, 7, 16, 19, 8), row(D0 - 1 * DAY + 60, 5, 16, 19, 8)] },
      { account: 'b', rows: [row(D0 - 3 * DAY + 60, 2, 1, 0, 4)] },
    ], NOW, 30)
    expect(t.points.map((p) => [(p.day - D0) / DAY, p.counts.CRITICAL, p.counts.LOW, p.accounts])).toEqual([
      [-5, 7, 8, 1],      // only a has been scanned
      [-3, 9, 12, 2],     // b joins; a carried forward
      [-1, 7, 12, 2],     // a rescanned; b carried forward
    ])
    expect(t.accounts).toBe(2)
  })

  it('takes the last scan of a day, and counts the day’s scans', () => {
    const t = riskTrend([{ account: 'a', rows: [row(D0 - DAY + 7200, 4), row(D0 - DAY + 60, 9)] }], NOW, 30)
    expect(t.points).toHaveLength(1)
    expect(t.points[0]).toMatchObject({ scans: 2, counts: { CRITICAL: 4 } })
  })

  it('draws no point outside the window, but lets an older scan stand for its account', () => {
    const t = riskTrend([
      { account: 'old', rows: [row(D0 - 60 * DAY, 3)] },
      { account: 'new', rows: [row(D0 - 2 * DAY, 1)] },
    ], NOW, 30)
    expect(t.points.map((p) => [p.counts.CRITICAL, p.accounts])).toEqual([[4, 2]])
    expect(riskTrend([{ account: 'old', rows: [row(D0 - 60 * DAY, 3)] }], NOW, null).points).toHaveLength(1)
  })

  it('never draws a point for today that no scan measured', () => {
    const t = riskTrend([{ account: 'a', rows: [row(D0 - 4 * DAY, 3)] }], NOW, 30)
    expect(t.points.map((p) => p.day)).toEqual([D0 - 4 * DAY])
  })

  it('leaves an unread account out and names it', () => {
    const t = riskTrend([{ account: 'a', rows: [row(D0, 1)] }, { account: 'b', error: 'HTTP 500' }], NOW, 30)
    expect(t.unread).toEqual([{ account: 'b', error: 'HTTP 500' }])
    expect(t.points[0].accounts).toBe(1)
  })
})

describe('when there is nothing to draw', () => {
  it('says which nothing it is', () => {
    expect(riskTrendWithheld(riskTrend([{ account: 'a', rows: [row(D0 - 60 * DAY, 3)] }], NOW, 30))).toBe('No scan completed in the last 30 days.')
    expect(riskTrendWithheld(riskTrend([{ account: 'a', rows: [] }], NOW, null))).toBe('No scan has completed yet.')
    expect(riskTrendWithheld(riskTrend([{ account: 'a', error: 'x' }], NOW, 30))).toBe('The scan history could not be read.')
    expect(riskTrendWithheld(riskTrend([{ account: 'a', rows: [row(D0, 0)] }], NOW, 30))).toBeNull()
  })
})

describe('reading the movement', () => {
  const t = riskTrend([
    { account: 'a', rows: [row(D0 - 5 * DAY, 7), row(D0 - DAY, 5)] },
    { account: 'b', rows: [row(D0 - 3 * DAY, 2)] },
  ], NOW, 30)

  it('says when the accounts counted changed', () => {
    expect(coverageNote(t)).toMatch(/^The accounts counted go from 1 to 2 across this window/)
    expect(coverageNote(riskTrend([{ account: 'a', rows: [row(D0 - 5 * DAY, 7), row(D0 - DAY, 5)] }], NOW, 30))).toBeNull()
  })

  it('gives the change first to last, and none from a single point', () => {
    expect(riskDelta(t, 'CRITICAL')).toBe(0)
    expect(riskDelta(riskTrend([{ account: 'a', rows: [row(D0, 7)] }], NOW, 30), 'CRITICAL')).toBeNull()
  })
})

describe('the axis', () => {
  it('ends on a round number at or above the largest value, in whole steps', () => {
    expect(axisTicks(0)).toEqual([0, 1])
    expect(axisTicks(3)).toEqual([0, 1, 2, 3])
    expect(axisTicks(19)).toEqual([0, 5, 10, 15, 20])
    expect(axisTicks(130)).toEqual([0, 50, 100, 150])
  })

  it('labels a day in UTC', () => {
    expect(dayLabel(1_700_000_000 - (1_700_000_000 % DAY))).toBe('14 Nov 2023')
    expect(dayLabel(1_700_000_000 - (1_700_000_000 % DAY), false)).toBe('14 Nov')
  })
})

// review 2026-11-22 follow-up, RT-1
describe('a withheld scan is not a fall to zero', () => {
  it('leaves the account out of the day and says so', () => {
    const row = (ts: number, grade: string, crit: number) => ({ scan_id: String(ts), ts_epoch: ts, ts_iso: '',
      posture_score: 0, grade, crit, high: 0, med: 0, low: 0, total_open: 0, new_count: 0, resolved_count: 0,
      reopened_count: 0, suppressed_count: 0, delta: null })
    const t = riskTrend([{ account: 'a', rows: [row(86400 * 10, 'C', 6), row(86400 * 11, 'withheld', 0)] }], 86400 * 12, null)
    // the withheld day measured nothing: no point is drawn for it
    expect(t.points.map((p) => p.counts.CRITICAL)).toEqual([6])
    expect(t.withheld).toBe(1)
    expect(coverageNote(t)).toMatch(/read too little/)
  })
})

// review 2026-11-22 follow-up, RT-2
describe('one-region scans of different regions are not one total', () => {
  const row = (ts: number, region: string, crit: number) => ({ scan_id: String(ts), ts_epoch: ts, ts_iso: '',
    posture_score: 0, grade: 'C', crit, high: 0, med: 0, low: 0, total_open: 0, new_count: 0, resolved_count: 0,
    reopened_count: 0, suppressed_count: 0, delta: null, region })
  it('leaves the account out, and says why', () => {
    const t = riskTrend([{ account: 'a', rows: [row(86400 * 10, 'us-east-1', 4), row(86400 * 11, 'eu-west-1', 1)] }], 86400 * 12, null)
    expect(t.points.map((p) => p.counts.CRITICAL)).toEqual([4])
    expect(t.regionMixed).toBe(1)
    expect(coverageNote(t)).toMatch(/not established/)
  })
  it('counts an account always scanned in the same region, or as a whole', () => {
    const one = riskTrend([{ account: 'a', rows: [row(86400 * 10, 'us-east-1', 4), row(86400 * 11, 'us-east-1', 2)] }], 86400 * 12, null)
    expect(one.points.map((p) => p.counts.CRITICAL)).toEqual([4, 2])
    const whole = riskTrend([{ account: 'a', rows: [row(86400 * 10, 'us-east-1', 4), row(86400 * 11, 'all', 7)] }], 86400 * 12, null)
    expect(whole.points.map((p) => p.counts.CRITICAL)).toEqual([4, 7])
  })
})
