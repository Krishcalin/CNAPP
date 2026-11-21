import { describe, expect, it } from 'vitest'
import {
  appHref, byCheck, dateOf, filterFindings, filtersActive, findingHref, ruleLabel, siblings, stateCounts,
  stateOf, typeOf, DEFAULT_FILTERS,
} from './appFindings'
import type { AppFinding } from '../api/types'

function f(over: Partial<AppFinding> = {}): AppFinding {
  return {
    key: '111|IAM-01|root', account: '111', region: 'global', check_id: 'IAM-01', section: 'IAM',
    resource: 'root', message: 'Root has no MFA', severity: 'CRITICAL', result_status: 'FAIL',
    open: true, excepted: false, first_seen_epoch: 1_700_000_000, last_seen_epoch: 1_700_086_400,
    resolved_epoch: null, times_seen: 2, reopen_count: 0, rule: 'account', basis: 'account 111',
    candidates: [], ...over,
  }
}
const OPEN = f()
const WAIVED = f({ key: '111|S3-01|b', check_id: 'S3-01', section: 'S3', resource: 'bucket-b', severity: 'HIGH', excepted: true })
const DONE = f({ key: '111|S3-01|c', check_id: 'S3-01', section: 'S3', resource: 'bucket-c', severity: 'HIGH', open: false, excepted: true, resolved_epoch: 1_700_100_000 })
const VULN = f({ key: '222|VULN-02|i-1', account: '222', check_id: 'VULN-02', section: 'VULN', resource: 'i-1', severity: 'HIGH' })
const ALL = [OPEN, WAIVED, DONE, VULN]

describe('stateOf', () => {
  it('is open, excepted or resolved, and resolved wins over an old waiver', () => {
    expect(ALL.map(stateOf)).toEqual(['open', 'excepted', 'resolved', 'open'])
    expect(stateCounts(ALL)).toEqual({ open: 2, excepted: 1, resolved: 1 })
  })
})

describe('typeOf and ruleLabel', () => {
  it('says what kind of finding it is, by the Findings screen’s own rule', () => {
    expect(ALL.map(typeOf)).toEqual(['misconfig', 'misconfig', 'misconfig', 'vuln'])
    expect(typeOf(f({ section: null, check_id: 'DSPM-01' }))).toBe('data')
  })

  it('names the attribution rule, and passes an unknown one through', () => {
    expect(ruleLabel('account')).toBe('Account ownership')
    expect(ruleLabel('something-new')).toBe('something-new')
  })
})

describe('filterFindings', () => {
  const keys = (x: Partial<typeof DEFAULT_FILTERS>) =>
    filterFindings(ALL, { ...DEFAULT_FILTERS, ...x }).map((r) => r.resource)

  it('shows every finding by default, resolved and excepted included', () => {
    expect(keys({})).toEqual(['root', 'bucket-b', 'bucket-c', 'i-1'])
    expect(filtersActive(DEFAULT_FILTERS)).toBe(false)
  })

  it('filters by state, severity, kind, check and text', () => {
    expect(keys({ state: 'open' })).toEqual(['root', 'i-1'])
    expect(keys({ state: 'excepted' })).toEqual(['bucket-b'])
    expect(keys({ sev: 'HIGH' })).toEqual(['bucket-b', 'bucket-c', 'i-1'])
    expect(keys({ type: 'vuln' })).toEqual(['i-1'])
    expect(keys({ check: 'S3-01' })).toEqual(['bucket-b', 'bucket-c'])
    expect(keys({ q: 'BUCKET-B' })).toEqual(['bucket-b'])
    expect(keys({ q: '222' })).toEqual(['i-1'])
    expect(filtersActive({ ...DEFAULT_FILTERS, q: '  ' })).toBe(false)
  })
})

describe('byCheck', () => {
  it('counts open apart from the total, and puts a check with nothing open last', () => {
    expect(byCheck(ALL)).toEqual([
      { check_id: 'IAM-01', severity: 'CRITICAL', open: 1, total: 1 },
      { check_id: 'VULN-02', severity: 'HIGH', open: 1, total: 1 },
      { check_id: 'S3-01', severity: 'HIGH', open: 0, total: 2 },
    ])
  })
})

describe('siblings', () => {
  it('is the other findings of the same check, never the finding itself', () => {
    expect(siblings(ALL, WAIVED).map((r) => r.resource)).toEqual(['bucket-c'])
    expect(siblings(ALL, OPEN)).toEqual([])
  })
})

describe('links and dates', () => {
  it('carries the finding key as a query value, encoded', () => {
    expect(appHref('app-1')).toBe('/scorecards/app/app-1')
    expect(findingHref('app-1', '111|IAM-01|arn:aws:iam::111:user/a b'))
      .toBe('/scorecards/app/app-1/finding?f=111%7CIAM-01%7Carn%3Aaws%3Aiam%3A%3A111%3Auser%2Fa%20b')
  })

  it('writes an epoch as a UTC date, and nothing for no epoch', () => {
    expect(dateOf(1_700_000_000)).toBe('2023-11-14 22:13 UTC')
    expect(dateOf(null)).toBe('')
    expect(dateOf(0)).toBe('')
  })
})
