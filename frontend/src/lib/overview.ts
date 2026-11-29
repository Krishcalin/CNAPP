/**
 * overview — the figures the organization Overview's insight panels show, worked out from
 * what the hub already serves. Nothing here is a new measurement: each function counts or
 * ranks something another screen already reads (the finding catalog, the graph, the scan
 * history, the ranked paths), so the Overview and the screen it links to cannot disagree.
 *
 * The rule each one keeps: a figure that could not be worked out is `null` with a reason,
 * never a zero. No scan in the window is not "0 opened"; an account whose history did not
 * load is named, not left out.
 */
import type { AttackPath, FindingCatalogEntry, GNode, IngestedVuln, TrendRow } from '../api/types'
import { byCategory, sevCounts, SEV_ORDER } from './findingsView'
import { nodeMeta } from './nodes'
import { rankRows, topRisks, type TopRiskRow } from './toprisks'

// ── open findings ──────────────────────────────────────────────────────────────
export interface SeverityShare { sev: string; count: number; pct: number }
export interface CategoryCount { key: string; count: number; worst: string; counts: Record<string, number> }
export interface FindingBreakdown {
  total: number
  severities: SeverityShare[]
  /** every category, the one holding the worst finding first (the Findings screen's order) */
  categories: CategoryCount[]
}

export function findingBreakdown(rows: FindingCatalogEntry[]): FindingBreakdown {
  const counts = sevCounts(rows)
  const total = rows.length
  return {
    total,
    severities: SEV_ORDER.map((sev) => ({
      sev, count: counts[sev] ?? 0, pct: total ? Math.round((100 * (counts[sev] ?? 0)) / total) : 0,
    })),
    categories: byCategory(rows).map((c) => ({ key: c.key, count: c.items.length, worst: c.worst, counts: c.counts })),
  }
}

// ── resources by type ─────────────────────────────────────────────────────────
/** Graph nodes that are not resources of the estate (the same set Cloud Assets leaves out). */
const NOT_RESOURCES = new Set(['InternetSource', 'AdminCapability', 'Vulnerability', 'ThreatFinding', 'InstanceProfile'])

export interface KindCount { kind: string; label: string; count: number }

/** Resources per type, most first. The total is over every type, not only those returned. */
export function resourceCounts(nodes: Pick<GNode, 'kind'>[]): { total: number; kinds: KindCount[] } {
  const m = new Map<string, number>()
  for (const n of nodes) {
    if (!n.kind || NOT_RESOURCES.has(n.kind)) continue
    m.set(n.kind, (m.get(n.kind) ?? 0) + 1)
  }
  const kinds = [...m.entries()].map(([kind, count]) => ({ kind, label: nodeMeta(kind).label, count }))
    .sort((a, b) => b.count - a.count || a.label.localeCompare(b.label))
  return { total: kinds.reduce((n, k) => n + k.count, 0), kinds }
}

// ── trends ────────────────────────────────────────────────────────────────────
export const TREND_DAYS = 30

export interface TrendWindow {
  days: number
  /** scans that completed inside the window, across the accounts that answered */
  scans: number
  accounts: number
  /** null when no scan completed in the window: there is nothing to count, not zero */
  opened: number | null
  closed: number | null
  reopened: number | null
  /** accounts whose history could not be read: the figures above leave them out */
  unread: { account: string; error: string }[]
}

/**
 * What changed across the organization in the last `days`: the findings each scan in the
 * window reported as new, resolved and reopened, summed. `histories` holds one account's
 * scan history each, or the error that kept it from being read.
 */
export function trendWindow(
  histories: { account: string; rows?: TrendRow[]; error?: string }[], nowEpoch: number, days = TREND_DAYS,
): TrendWindow {
  const since = nowEpoch - days * 86400
  let scans = 0, opened = 0, closed = 0, reopened = 0, accounts = 0
  const unread: TrendWindow['unread'] = []
  for (const h of histories) {
    if (h.error !== undefined || !h.rows) { unread.push({ account: h.account, error: h.error ?? 'no history returned' }); continue }
    accounts += 1
    for (const r of h.rows) {
      if (!(r.ts_epoch >= since && r.ts_epoch <= nowEpoch)) continue
      scans += 1
      opened += r.new_count || 0
      closed += r.resolved_count || 0
      reopened += r.reopened_count || 0
    }
  }
  const any = scans > 0
  return { days, scans, accounts, opened: any ? opened : null, closed: any ? closed : null,
           reopened: any ? reopened : null, unread }
}

/** Why a trend figure is withheld, in words; null when it is not. */
export function trendWithheld(t: TrendWindow): string | null {
  if (t.scans > 0) return null
  if (t.accounts === 0 && t.unread.length > 0) return 'The scan history could not be read.'
  return `No scan completed in the last ${t.days} days.`
}

// ── the shortlist ─────────────────────────────────────────────────────────────
export interface ShortlistItem extends TopRiskRow { risk: string }

/**
 * The few findings to look at first: every finding ranked the way Top Risks ranks within
 * a category (a real attack-path score first, then severity, then how many resources),
 * across all categories at once, each once. `risk` is the finding's own first sentence.
 */
export function shortlist(catalog: FindingCatalogEntry[], paths: AttackPath[]): ShortlistItem[] {
  const seen = new Map<string, TopRiskRow>()
  for (const cat of topRisks(catalog, paths, [], Number.MAX_SAFE_INTEGER)) {
    for (const r of cat.rows) if (!seen.has(r.key)) seen.set(r.key, r)
  }
  const text = new Map(catalog.map((e) => [`${e.account ?? ''}::${e.check_id}`, firstSentence(e.risk)]))
  return rankRows([...seen.values()]).map((r) => ({ ...r, risk: text.get(r.key) ?? '' }))
}

export function firstSentence(s: string | null | undefined): string {
  const t = (s || '').trim()
  const m = t.match(/^.*?[.](?:\s|$)/)
  return m ? m[0].trim() : t
}

// ── the account Overview's external-vulnerability card ──────────────────────────
/**
 * What the card shows. It is hidden for an account with no ingested scanner output, so it
 * adds no noise there; but a read that FAILED was hidden the same way, and a missing card
 * reads as "no external CVE reaches anything" (adversarial review 2026-11-22, C-22). A
 * failed read is its own state and is shown with its reason.
 */
export type VulnCard =
  | { state: 'loading' }
  | { state: 'failed'; error: string }
  | { state: 'none' }
  | { state: 'shown'; total: number; reachable: number; kevReachable: number }

export function vulnCard(read: {
  data: readonly Pick<IngestedVuln, 'kev' | 'on_attack_path' | 'suppressed'>[] | null
  loading: boolean
  error: string | null
}): VulnCard {
  if (read.error) return { state: 'failed', error: read.error }
  if (read.loading || !read.data) return { state: 'loading' }
  const rows = read.data
  if (rows.length === 0) return { state: 'none' }
  const live = rows.filter((v) => v.on_attack_path && !v.suppressed)
  return { state: 'shown', total: rows.length, reachable: live.length, kevReachable: live.filter((v) => v.kev).length }
}
