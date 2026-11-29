import { describe, expect, it } from 'vitest'
import { findingBreakdown, firstSentence, resourceCounts, shortlist, trendWindow, trendWithheld, vulnCard } from './overview'
import type { AttackPath, FindingCatalogEntry, TrendRow } from '../api/types'

function entry(check_id: string, section: string, severity: string, account = '111', over: Partial<FindingCatalogEntry> = {}): FindingCatalogEntry {
  return {
    check_id, section, severity, status: 'FAIL', compliance: {}, remediation_cmd: '',
    risk: `${check_id} is risky. More detail follows.`, impact: '', steps: [], affected: ['r1'],
    count: 1, distinct: 1, account, ...over,
  }
}

describe('findingBreakdown', () => {
  const rows = [
    entry('IAM-01', 'IAM', 'CRITICAL'), entry('IAM-09', 'IAM', 'HIGH'), entry('S3-01', 'S3', 'LOW'),
    entry('S3-02', 'S3', 'LOW'), entry('ATTACK-01', 'EXPOSURE', 'CRITICAL'),
  ]
  const b = findingBreakdown(rows)

  it('counts each severity and its share of all findings', () => {
    expect(b.total).toBe(5)
    expect(b.severities).toEqual([
      { sev: 'CRITICAL', count: 2, pct: 40 }, { sev: 'HIGH', count: 1, pct: 20 },
      { sev: 'MEDIUM', count: 0, pct: 0 }, { sev: 'LOW', count: 2, pct: 40 },
    ])
  })

  it('lists every category in the order the Findings screen draws them, and loses no finding', () => {
    expect(b.categories.map((c) => [c.key, c.count, c.worst])).toEqual([
      ['IAM', 2, 'CRITICAL'], ['EXPOSURE', 1, 'CRITICAL'], ['S3', 2, 'LOW']])
    expect(b.categories.reduce((n, c) => n + c.count, 0)).toBe(b.total)
  })

  it('has no shares to give when there are no findings', () => {
    const none = findingBreakdown([])
    expect(none.total).toBe(0)
    expect(none.severities.every((s) => s.count === 0 && s.pct === 0)).toBe(true)
    expect(none.categories).toEqual([])
  })
})

describe('resourceCounts', () => {
  it('counts resources by type, most first, and leaves out nodes that are not resources', () => {
    const nodes = [
      { kind: 'S3Bucket' }, { kind: 'IAMRole' }, { kind: 'IAMRole' }, { kind: 'IAMRole' },
      { kind: 'InternetSource' }, { kind: 'Vulnerability' }, { kind: 'AdminCapability' }, { kind: '' },
    ]
    const got = resourceCounts(nodes)
    expect(got.total).toBe(4)
    expect(got.kinds.map((k) => [k.kind, k.count])).toEqual([['IAMRole', 3], ['S3Bucket', 1]])
    expect(got.kinds[0].label).toBe('IAM role')
  })
})

describe('trendWindow', () => {
  const NOW = 2_000_000_000
  const DAY = 86400
  const row = (daysAgo: number, n: number, r: number, re = 0): TrendRow => ({
    scan_id: 's', ts_epoch: NOW - daysAgo * DAY, ts_iso: '', posture_score: 50, grade: 'C',
    crit: 0, high: 0, med: 0, low: 0, total_open: 0, new_count: n, resolved_count: r,
    reopened_count: re, suppressed_count: 0, delta: null,
  })

  it('sums what the scans inside the window reported, and ignores older ones', () => {
    const t = trendWindow([
      { account: '111', rows: [row(40, 99, 99), row(10, 5, 2, 1), row(1, 3, 4)] },
      { account: '222', rows: [row(29, 1, 0)] },
    ], NOW)
    expect(t).toMatchObject({ days: 30, scans: 3, accounts: 2, opened: 9, closed: 6, reopened: 1, unread: [] })
    expect(trendWithheld(t)).toBeNull()
  })

  it('gives no figure, and says why, when no scan completed in the window', () => {
    const t = trendWindow([{ account: '111', rows: [row(45, 7, 7)] }], NOW)
    expect([t.opened, t.closed, t.reopened]).toEqual([null, null, null])
    expect(trendWithheld(t)).toBe('No scan completed in the last 30 days.')
  })

  it('names an account whose history could not be read and counts the rest', () => {
    const t = trendWindow([
      { account: '111', rows: [row(2, 4, 1)] }, { account: '222', error: '500 boom' },
    ], NOW)
    expect(t.opened).toBe(4)
    expect(t.unread).toEqual([{ account: '222', error: '500 boom' }])
  })

  it('says the history could not be read when no account answered', () => {
    const t = trendWindow([{ account: '111', error: 'x' }], NOW)
    expect(t.opened).toBeNull()
    expect(trendWithheld(t)).toBe('The scan history could not be read.')
  })
})

describe('shortlist', () => {
  const path = { entry: 'internet', terminal: 't', nodes: ['internet', 'a'], score: 91, severity: 'CRITICAL',
                 driving_findings: ['EXPOSURE-01'], rationale: '' } as unknown as AttackPath
  const catalog = [
    entry('S3-01', 'S3', 'CRITICAL'),
    entry('EXPOSURE-01', 'EXPOSURE', 'HIGH'),
    entry('IAM-09', 'IAM', 'LOW', '222'),
    entry('IAM-09', 'IAM', 'LOW', '111'),
  ]
  const got = shortlist(catalog, [path])

  it('puts a finding on a real attack path above a more severe one that is on none', () => {
    expect(got[0]).toMatchObject({ check_id: 'EXPOSURE-01', basis: 'path', score: 91 })
    expect(got[1].check_id).toBe('S3-01')
  })

  it('lists each finding once per account, with its own first sentence', () => {
    expect(got).toHaveLength(4)
    expect(new Set(got.map((r) => r.key)).size).toBe(4)
    expect(got[0].risk).toBe('EXPOSURE-01 is risky.')
  })

  it('is empty for an empty catalog', () => {
    expect(shortlist([], [path])).toEqual([])
  })
})

describe('firstSentence', () => {
  it('is the first sentence, or the whole text when there is no full stop', () => {
    expect(firstSentence('One. Two.')).toBe('One.')
    expect(firstSentence('no stop here')).toBe('no stop here')
    expect(firstSentence(null)).toBe('')
  })
})

// ── adversarial review 2026-11-22, C-22 ───────────────────────────────────────
describe('vulnCard', () => {
  const v = (kev: boolean, on_attack_path: boolean, suppressed = false) => ({ kev, on_attack_path, suppressed })

  it('a failed read is its own state with the reason, never the hidden "none"', () => {
    expect(vulnCard({ data: null, loading: false, error: 'HTTP 503' })).toEqual({ state: 'failed', error: 'HTTP 503' })
  })

  it('is hidden only when the read succeeded and holds no CVE', () => {
    expect(vulnCard({ data: [], loading: false, error: null })).toEqual({ state: 'none' })
    expect(vulnCard({ data: null, loading: true, error: null })).toEqual({ state: 'loading' })
  })

  it('counts reachable and reachable-KEV CVEs, leaving suppressed ones out', () => {
    expect(vulnCard({ data: [v(true, true), v(false, true), v(true, false), v(true, true, true)], loading: false, error: null }))
      .toEqual({ state: 'shown', total: 4, reachable: 2, kevReachable: 1 })
  })
})
