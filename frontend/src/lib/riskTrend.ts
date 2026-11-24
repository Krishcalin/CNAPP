/**
 * riskTrend — the organization's failed checks by severity, over time, for the Overview graph.
 *
 * Each scan stores how many of its checks failed at each severity (GET /accounts/{id}/trend).
 * Accounts are scanned at different moments, so there is no single organization scan to plot.
 * A point is therefore a UTC day on which at least one scan completed, and its value is the
 * sum, over the accounts, of each account's most recent scan up to the end of that day. An
 * account with no scan yet by that day is not in the sum, and the point says how many are:
 * a line that rises because a new account was scanned is not risk that appeared overnight.
 *
 * Nothing is drawn between or beyond what was measured: the last point is the last day a
 * scan completed, never "today".
 */
import type { TrendRow } from '../api/types'

export const RISK_SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const
export type RiskSev = (typeof RISK_SEVS)[number]

export const RISK_LABEL: Record<RiskSev, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }
const FIELD: Record<RiskSev, 'crit' | 'high' | 'med' | 'low'> = { CRITICAL: 'crit', HIGH: 'high', MEDIUM: 'med', LOW: 'low' }

/** The windows the graph offers; null is every scan the hub holds. */
export const RISK_RANGES: { days: number | null; label: string }[] = [
  { days: 30, label: '30 days' }, { days: 90, label: '90 days' }, { days: null, label: 'All' },
]

const DAY = 86400

export interface RiskPoint {
  /** the UTC day, as the epoch second it starts */
  day: number
  counts: Record<RiskSev, number>
  /** accounts with a scan on or before this day: the ones the counts add up */
  accounts: number
  /** scans that completed on this day */
  scans: number
  /** accounts whose latest scan by this day had its grade withheld: left out of the counts */
  withheld: number
  /** accounts whose latest scans by this day each covered a different single region: their
   *  total is not established, so they are left out of the counts */
  regionMixed: number
}

export interface RiskTrend {
  days: number | null
  points: RiskPoint[]
  /** accounts whose history was read, with or without a scan in it */
  accounts: number
  /** accounts whose history could not be read: the points leave them out */
  unread: { account: string; error: string }[]
  /** the most accounts left out of any day because their latest scan's grade was withheld */
  withheld?: number
  /** the most accounts left out of any day because their scans covered different regions */
  regionMixed?: number
}

/** A scan filed for the whole account: a sweep of every region, or a row from a hub that
 *  does not say. */
const wholeAccount = (r: TrendRow): boolean => !r.region || r.region === 'all' || r.region === 'global'


export type RiskHistory = { account: string; rows?: TrendRow[]; error?: string }

export function riskTrend(histories: RiskHistory[], nowEpoch: number, days: number | null): RiskTrend {
  const since = days === null ? -Infinity : nowEpoch - days * DAY
  const unread: RiskTrend['unread'] = []
  const read: TrendRow[][] = []
  for (const h of histories) {
    if (h.error !== undefined || !h.rows) { unread.push({ account: h.account, error: h.error ?? 'no history returned' }); continue }
    read.push(h.rows.filter((r) => r.ts_epoch <= nowEpoch).sort((a, b) => a.ts_epoch - b.ts_epoch))
  }
  const scansOn = new Map<number, number>()
  for (const rows of read) {
    for (const r of rows) {
      if (r.ts_epoch < since) continue
      const day = Math.floor(r.ts_epoch / DAY) * DAY
      scansOn.set(day, (scansOn.get(day) ?? 0) + 1)
    }
  }
  const all: RiskPoint[] = [...scansOn.keys()].sort((a, b) => a - b).map((day) => {
    const counts: Record<RiskSev, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
    let accounts = 0
    let withheld = 0
    let regionMixed = 0
    for (const rows of read) {
      // the account's latest scan by the end of the day; a scan before the window still counts
      let last: TrendRow | null = null
      for (const r of rows) { if (r.ts_epoch < day + DAY) last = r; else break }
      if (!last) continue
      // A one-region scan counts that region and the account's global checks. When the
      // latest scans cover different single regions, taking the newest drops the others'
      // findings and adding them counts the global ones twice: the total is not
      // established (review 2026-11-22 follow-up, RT-2).
      if (!wholeAccount(last)) {
        const sinceWhole: TrendRow[] = []
        for (const r of rows) {
          if (r.ts_epoch >= day + DAY) break
          if (wholeAccount(r)) sinceWhole.length = 0
          else sinceWhole.push(r)
        }
        const regions = new Set(sinceWhole.map((r) => r.region))
        const hadWhole = rows.some((r) => r.ts_epoch < last!.ts_epoch && wholeAccount(r))
        if (regions.size > 1 || hadWhole) { regionMixed += 1; continue }
      }
      // A scan that read too little for a grade counts too little to add: summed, an
      // account that lost its read permissions drew a fall from 6 criticals to 0
      // (review 2026-11-22 follow-up, RT-1).
      if (last.grade === 'withheld') { withheld += 1; continue }
      accounts += 1
      for (const s of RISK_SEVS) counts[s] += last[FIELD[s]] || 0
    }
    return { day, counts, accounts, scans: scansOn.get(day) ?? 0, withheld, regionMixed }
  })
  // a day on which every counted account's latest scan was withheld measured nothing
  const points = all.filter((p) => p.accounts > 0 || (p.withheld === 0 && p.regionMixed === 0))
  const withheld = Math.max(0, ...all.map((p) => p.withheld))
  const regionMixed = Math.max(0, ...all.map((p) => p.regionMixed))
  return { days, points, accounts: read.length, unread, withheld, regionMixed }
}

/** Why there is no graph, in words; null when there is one. */
export function riskTrendWithheld(t: RiskTrend): string | null {
  if (t.points.length > 0) return null
  if (t.accounts === 0 && t.unread.length > 0) return 'The scan history could not be read.'
  if (t.withheld) return 'Every scan in this window read too little for a posture grade, so nothing is drawn.'
  if (t.regionMixed) return 'Every account in this window was last scanned one region at a time, in different regions. No total is established, so nothing is drawn.'
  return t.days === null ? 'No scan has completed yet.' : `No scan completed in the last ${t.days} days.`
}

/**
 * Said when the accounts counted change inside the window: part of the movement is then
 * coverage, not risk.
 */
export function coverageNote(t: RiskTrend): string | null {
  const mixed = t.regionMixed ?? 0
  if (mixed > 0) {
    return `On some days up to ${mixed} account${mixed === 1 ? ' was' : 's were'} last scanned one region at a time, in different regions. ${mixed === 1 ? 'Its' : 'Their'} total is not established and is left out of those days' counts.`
  }
  const held = t.withheld ?? 0
  if (held > 0) {
    return `On some days up to ${held} account${held === 1 ? "'s latest scan" : "s' latest scans"} read too little for a posture grade. ${held === 1 ? 'It is' : 'They are'} left out of those days' counts. ${held === 1 ? 'It is' : 'They are'} not counted as having no failed checks.`
  }
  if (t.points.length < 2) return null
  const first = t.points[0].accounts, last = t.points[t.points.length - 1].accounts
  if (first === last) return null
  return `The accounts counted go from ${first} to ${last} across this window. Part of the change is accounts being scanned for the first time, not new risk.`
}

/** The change in one severity from the first point to the last; null with fewer than two. */
export function riskDelta(t: RiskTrend, sev: RiskSev): number | null {
  if (t.points.length < 2) return null
  return t.points[t.points.length - 1].counts[sev] - t.points[0].counts[sev]
}

/** A round axis top at or above `max`, and its whole-number ticks from zero. */
export function axisTicks(max: number, want = 4): number[] {
  const top = Math.max(1, max)
  const raw = top / want
  const pow = 10 ** Math.floor(Math.log10(raw))
  const step = Math.max(1, [1, 2, 5, 10].map((m) => m * pow).find((s) => s >= raw) ?? 10 * pow)
  const out: number[] = []
  for (let v = 0; v < top + step; v += step) { out.push(v); if (v >= top) break }
  return out
}

/** "9 Nov 2026", in UTC, the zone the days are cut in. */
export function dayLabel(day: number, year = true): string {
  return new Date(day * 1000).toLocaleDateString('en-GB', {
    day: 'numeric', month: 'short', ...(year ? { year: 'numeric' } : {}), timeZone: 'UTC',
  })
}
