/**
 * aiDetections — the AI Detections screen as a list of verdicts, laid out like Cloud Assets.
 *
 * A verdict is what a runtime detector decided about one kind of request: it blocked it,
 * flagged it, or allowed it. MonitorCloud holds the verdict and never the prompt. This only
 * counts, groups and filters the verdicts the hub serves; it decides nothing about them.
 */
import type { AidrDecision } from '../api/types'

/** A verdict with the account it was read from (the organization view reads several). */
export type Verdict = AidrDecision & { account: string }

export const VERDICT_ORDER = ['ALLOWED', 'FLAGGED', 'BLOCKED'] as const
export type VerdictKind = (typeof VERDICT_ORDER)[number]

/** Worst first: an attack that was let through, then one that was only flagged, then a
 *  control that held. A verdict the console does not know is treated as flagged, never as
 *  blocked: it is not evidence that a control worked. */
export function kindOf(d: Pick<AidrDecision, 'verdict'>): VerdictKind {
  const v = String(d.verdict || '').toUpperCase()
  return v === 'BLOCKED' || v === 'ALLOWED' ? v : 'FLAGGED'
}

export const NO_CATEGORY = 'uncategorized'
export const categoryOf = (d: Pick<AidrDecision, 'category'>): string => (d.category || '').trim() || NO_CATEGORY

/** A verdict's id is unique within an account, so the account is part of its key. */
export const verdictKey = (d: Verdict): string => `${d.account}|${d.detection_id}`

export const withAccount = (rows: AidrDecision[], account: string): Verdict[] =>
  rows.map((d) => ({ ...d, account: d.account || account }))

/** How many requests a verdict stands for (the detector folds repeats into one row). */
const weight = (d: AidrDecision): number => (d.count > 0 ? d.count : 1)

export function kindCounts(rows: AidrDecision[]): Record<VerdictKind, number> {
  const c: Record<VerdictKind, number> = { ALLOWED: 0, FLAGGED: 0, BLOCKED: 0 }
  for (const d of rows) c[kindOf(d)] += 1
  return c
}

export interface Posture {
  /** verdict rows */
  verdicts: number
  /** requests those rows stand for */
  requests: number
  blocked: number
  reached: number
  /** blocked / (blocked + reached), a whole percentage; null when there is neither */
  blockRate: number | null
}

/** The posture of a set of verdict rows, counted the way the hub counts its summary: one
 *  per row. Used for the rows on screen; the headline figures are the hub's own. */
export function postureOf(rows: AidrDecision[]): Posture {
  const blocked = rows.filter((d) => kindOf(d) === 'BLOCKED').length
  const reached = rows.filter((d) => d.reached_model).length
  return {
    verdicts: rows.length, requests: rows.reduce((n, d) => n + weight(d), 0), blocked, reached,
    blockRate: blocked + reached > 0 ? Math.round((100 * blocked) / (blocked + reached)) : null,
  }
}

export interface CategoryRow { category: string; total: number; reached: number; counts: Record<VerdictKind, number> }

/** Verdicts per category: the category with a verdict that reached the model first, then
 *  the larger, then by name. */
export function byCategory(rows: AidrDecision[]): CategoryRow[] {
  const m = new Map<string, AidrDecision[]>()
  for (const d of rows) m.set(categoryOf(d), [...(m.get(categoryOf(d)) ?? []), d])
  return [...m.entries()].map(([category, list]) => ({
    category, total: list.length, reached: list.filter((d) => d.reached_model).length, counts: kindCounts(list),
  })).sort((a, b) => b.reached - a.reached || b.total - a.total || a.category.localeCompare(b.category))
}

export interface AidrFilters {
  q: string
  kind: VerdictKind | null
  /** only verdicts where the request reached the model */
  reached: boolean
  category: string | null
  account: string | null
}
export const NO_FILTERS: AidrFilters = { q: '', kind: null, reached: false, category: null, account: null }
export const filtersActive = (f: AidrFilters): boolean =>
  Boolean(f.q.trim() || f.kind || f.reached || f.category || f.account)

const KIND_RANK: Record<VerdictKind, number> = { ALLOWED: 0, FLAGGED: 1, BLOCKED: 2 }

/** The verdicts a filter leaves, the ones that reached the model first, then worst verdict,
 *  then most recent. */
export function filterVerdicts(rows: Verdict[], f: AidrFilters): Verdict[] {
  const q = f.q.trim().toLowerCase()
  return rows.filter((d) => {
    if (f.kind && kindOf(d) !== f.kind) return false
    if (f.reached && !d.reached_model) return false
    if (f.category && categoryOf(d) !== f.category) return false
    if (f.account && d.account !== f.account) return false
    if (q && !`${d.category ?? ''} ${d.detector ?? ''} ${d.rule ?? ''} ${d.target ?? ''} ${d.principal ?? ''} ${d.account}`.toLowerCase().includes(q)) return false
    return true
  }).sort((a, b) => Number(Boolean(b.reached_model)) - Number(Boolean(a.reached_model))
    || KIND_RANK[kindOf(a)] - KIND_RANK[kindOf(b)]
    || (b.last_seen_epoch || 0) - (a.last_seen_epoch || 0)
    || verdictKey(a).localeCompare(verdictKey(b)))
}

/** The filtered verdicts in category sections, in `byCategory`'s order. */
export function sections(rows: Verdict[]): { category: string; items: Verdict[] }[] {
  return byCategory(rows).map((c) => ({ category: c.category, items: rows.filter((d) => categoryOf(d) === c.category) }))
}
