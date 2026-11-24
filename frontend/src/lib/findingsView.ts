/**
 * findingsView — the Findings screen's arrangement: which source tab a finding sits under,
 * and the category sections the list is drawn in.
 *
 * A category is the finding's own `section` as the scanner set it (IAM, EXPOSURE, S3 …).
 * Nothing here reclassifies a finding; it only groups, counts and orders what the catalog
 * already says.
 */
import type { FindingCatalogEntry } from '../api/types'

export type Source = 'all' | 'misconfig' | 'vuln' | 'data' | 'code'

/** What a screen says when the catalog for a scope is empty. An AWS account or an
 *  organization answers an empty list both when it is clean and when no scan has reached
 *  it, and the catalog does not say which. The screens said "clean across this scope" for
 *  both (adversarial review 2026-11-22). */
export const NO_FINDINGS_TEXT = 'No findings are recorded for this scope. This is a clean result only '
  + 'if the scope has been scanned. A scope that no scan has reached also has no findings.'

const NOT_EVALUATED = /not evaluated/i

/** Is this catalog entry a finding the scan made, rather than a pass or a check it could
 *  not run? A FAIL is. A PASS or an INFO is not. A WARN is not when every one of its
 *  evidence rows is carried and each says NOT EVALUATED: the scan could not look, which is
 *  neither a failure nor a pass. When the evidence is cut or absent, which rows were
 *  NOT EVALUATED is not known, so the entry is kept (review 2026-11-22 follow-up, CSF-1,
 *  PT-1). */
export function isFinding(e: Pick<FindingCatalogEntry, 'status' | 'count' | 'evidence'>): boolean {
  const st = (e.status || '').toUpperCase()
  if (st === 'FAIL') return true
  if (st !== 'WARN') return false
  const ev = e.evidence ?? []
  const whole = ev.length > 0 && ev.length >= (e.count || 0) && ev.every((r) => !r.more)
  return !(whole && ev.every((r) => NOT_EVALUATED.test(r.message || '')))
}

export function sourceOf(e: Pick<FindingCatalogEntry, 'section' | 'check_id'>): Exclude<Source, 'all'> {
  const s = (e.section || '').toUpperCase()
  const c = (e.check_id || '').toUpperCase()
  if (s === 'CODE' || /^SAST/.test(c)) return 'code'
  if (['VULN', 'WINVULN', 'CWPP', 'THREAT'].includes(s) || /^(VULN|CWPP|WINVULN|CNT-02)/.test(c)) return 'vuln'
  if (s === 'DATA' || /^(DSPM|EXTACCESS)/.test(c)) return 'data'
  return 'misconfig'
}

export const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const
const RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }
export const sevRank = (s: string): number => RANK[(s || '').toUpperCase()] ?? 9

/** The heading a finding with no section is filed under: said, not hidden. */
export const NO_CATEGORY = 'UNCATEGORIZED'
export const categoryOf = (e: Pick<FindingCatalogEntry, 'section'>): string =>
  (e.section || '').trim().toUpperCase() || NO_CATEGORY

export function sevCounts(rows: Pick<FindingCatalogEntry, 'severity'>[]): Record<string, number> {
  const c: Record<string, number> = {}
  for (const e of rows) {
    const s = (e.severity || '').toUpperCase()
    c[s] = (c[s] ?? 0) + 1
  }
  return c
}

export interface Category<T> {
  key: string
  /** worst first, then by check id and account */
  items: T[]
  counts: Record<string, number>
  worst: string
}

/** The findings in category sections: the section holding the worst finding first, then
 *  the larger section, then by name. */
export function byCategory<T extends FindingCatalogEntry>(rows: T[]): Category<T>[] {
  const m = new Map<string, T[]>()
  for (const e of rows) {
    const k = categoryOf(e)
    m.set(k, [...(m.get(k) ?? []), e])
  }
  return [...m.entries()].map(([key, list]) => {
    const items = [...list].sort((a, b) => sevRank(a.severity) - sevRank(b.severity)
      || a.check_id.localeCompare(b.check_id) || (a.account ?? '').localeCompare(b.account ?? ''))
    return { key, items, counts: sevCounts(items), worst: (items[0].severity || '').toUpperCase() }
  }).sort((a, b) => sevRank(a.worst) - sevRank(b.worst)
    || b.items.length - a.items.length || a.key.localeCompare(b.key))
}

/** The key the detail panel opens on. In the organization view the same check exists once
 *  per account, so the account is part of it; a bare check id (an older link, the tour,
 *  the command palette) still opens the first match. */
export const findingKey = (e: Pick<FindingCatalogEntry, 'check_id' | 'account'>, org: boolean): string =>
  org && e.account ? `${e.account}::${e.check_id}` : e.check_id

export function findOpen<T extends FindingCatalogEntry>(rows: T[], openId: string | null): T | null {
  if (!openId) return null
  return rows.find((e) => e.account && `${e.account}::${e.check_id}` === openId)
    ?? rows.find((e) => e.check_id === openId) ?? null
}
