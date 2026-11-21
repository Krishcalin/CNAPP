/**
 * appFindings — the findings behind one application's scorecard: what state each is in,
 * what kind of finding it is, why it belongs to the application, and the filters and
 * groupings the application page draws.
 *
 * The hub attributes and counts (GET /scorecards/{app_id}/findings); nothing here decides
 * ownership, severity or whether a finding is open. This only names and arranges.
 */
import type { AppFinding } from '../api/types'
import { sourceOf, sevRank, SEV_ORDER, type Source } from './findingsView'

export const UNOWNED = '__unattributed__'

export type FindingState = 'open' | 'excepted' | 'resolved'
export const STATE_ORDER: FindingState[] = ['open', 'excepted', 'resolved']
export const STATE_LABEL: Record<FindingState, string> = { open: 'Open', excepted: 'Excepted', resolved: 'Resolved' }
export const STATE_MEANING: Record<FindingState, string> = {
  open: 'Reported by the latest scan and not waived.',
  excepted: 'Still present, set aside by an active waiver. It is not counted as open and it is not fixed.',
  resolved: 'No longer reported by the scan. Listed because it was resolved in this period.',
}

/** A resolved finding is resolved whatever waiver it once had. */
export function stateOf(f: Pick<AppFinding, 'open' | 'excepted'>): FindingState {
  if (!f.open) return 'resolved'
  return f.excepted ? 'excepted' : 'open'
}

export type FindingType = Exclude<Source, 'all'>
export const TYPE_LABEL: Record<FindingType, string> = {
  misconfig: 'Misconfiguration', vuln: 'Vulnerability', data: 'Data risk', code: 'Code weakness',
}
export const typeOf = (f: Pick<AppFinding, 'check_id' | 'section'>): FindingType =>
  sourceOf({ check_id: f.check_id, section: f.section ?? '' })

/** Why a finding is on this application's page, in words. */
export const RULE_LABEL: Record<string, string> = {
  'explicit-resource': 'Pinned resource',
  tag: 'Tag selector',
  account: 'Account ownership',
  ambiguous: 'Claimed by more than one application',
  none: 'No application claims it',
}
export const RULE_MEANING: Record<string, string> = {
  'explicit-resource': 'The application names this resource directly.',
  tag: 'The resource carries a tag one of the application’s tag selectors matches.',
  account: 'The application owns the whole account the resource is in.',
  ambiguous: 'More than one application claims this resource, so it is given to none of them rather than to a guess.',
  none: 'No application names the resource, matches its tags or owns its account.',
}
export const ruleLabel = (rule: string): string => RULE_LABEL[rule] ?? rule

/** The link to a finding's own page. The key holds a `|` and whatever the resource holds,
 *  so it travels as a query value, never as a path segment. */
export function findingHref(appId: string, key: string): string {
  return `/scorecards/app/${encodeURIComponent(appId)}/finding?f=${encodeURIComponent(key)}`
}
export const appHref = (appId: string): string => `/scorecards/app/${encodeURIComponent(appId)}`

export interface AppFilters {
  q: string
  sev: string | null
  state: FindingState | null
  type: FindingType | null
  check: string | null
}
/** Open findings first: they are what the card counts and what there is to do. */
export const DEFAULT_FILTERS: AppFilters = { q: '', sev: null, state: null, type: null, check: null }
export const filtersActive = (f: AppFilters): boolean =>
  Boolean(f.q.trim() || f.sev || f.state || f.type || f.check)

export function filterFindings(rows: AppFinding[], f: AppFilters): AppFinding[] {
  const q = f.q.trim().toLowerCase()
  return rows.filter((r) => {
    if (f.sev && r.severity !== f.sev) return false
    if (f.state && stateOf(r) !== f.state) return false
    if (f.type && typeOf(r) !== f.type) return false
    if (f.check && r.check_id !== f.check) return false
    if (q && !`${r.check_id} ${r.section ?? ''} ${r.resource} ${r.account} ${r.message ?? ''}`.toLowerCase().includes(q)) return false
    return true
  })
}

export function stateCounts(rows: AppFinding[]): Record<FindingState, number> {
  const c: Record<FindingState, number> = { open: 0, excepted: 0, resolved: 0 }
  for (const r of rows) c[stateOf(r)] += 1
  return c
}

export interface CheckRow { check_id: string; severity: string; open: number; total: number }

/** Findings per check, the check with the worst open finding first. `open` leaves out the
 *  excepted and the resolved, as the card's counts do. */
export function byCheck(rows: AppFinding[]): CheckRow[] {
  const m = new Map<string, CheckRow>()
  for (const r of rows) {
    const row = m.get(r.check_id) ?? { check_id: r.check_id, severity: r.severity, open: 0, total: 0 }
    row.total += 1
    if (stateOf(r) === 'open') row.open += 1
    if (sevRank(r.severity) < sevRank(row.severity)) row.severity = r.severity
    m.set(r.check_id, row)
  }
  return [...m.values()].sort((a, b) => Number(b.open > 0) - Number(a.open > 0)
    || sevRank(a.severity) - sevRank(b.severity) || b.open - a.open || a.check_id.localeCompare(b.check_id))
}

/** The other findings of the same check on this application: the same fix, elsewhere. */
export function siblings(rows: AppFinding[], f: AppFinding): AppFinding[] {
  return rows.filter((r) => r.check_id === f.check_id && r.key !== f.key)
}

/** An epoch as a date a person reads; '' when there is none. UTC, so it reads the same
 *  for everyone looking at the page. */
export function dateOf(epoch: number | null | undefined): string {
  if (!epoch) return ''
  // substring, not a list cut: the first sixteen characters of an ISO timestamp are its date and minute
  return new Date(epoch * 1000).toISOString().substring(0, 16).replace('T', ' ') + ' UTC'
}

export { SEV_ORDER, sevRank }
