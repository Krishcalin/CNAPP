/**
 * complianceHeatmap — the Compliance screen's heatmap: one row per account (and, across the
 * organization, one for all of them together), one column per framework, each cell coloured
 * by that account's pass rate for that framework.
 *
 * A cell is one of three things, and they are kept apart: a pass rate; a framework in which
 * no control could be evaluated for that account (not a zero, and not a pass); and no
 * scorecard at all. Only the first is coloured on the score scale.
 */
import type { AccountCompliance, ComplianceFramework, ComplianceFrameworkMeta } from '../api/types'
import { assessedControls } from './crosswalk'

export type CellState = 'scored' | 'unassessed' | 'none'

export interface HeatCell {
  state: CellState
  /** the pass rate, 0–100; null unless scored */
  rate: number | null
  passed: number
  failed: number
  notEvaluated: number
}

export interface HeatColumn {
  id: string
  name: string
  /** directly tested (per-check control tags) rather than derived through the crosswalk */
  native: boolean
}

export interface HeatRow {
  /** an account id, or ALL for the organization's merged scorecard */
  id: string
  label: string
  cells: HeatCell[]
}

export interface Heatmap { columns: HeatColumn[]; rows: HeatRow[] }

export const ALL = '*'

export function cellOf(card: ComplianceFramework | undefined): HeatCell {
  if (!card) return { state: 'none', rate: null, passed: 0, failed: 0, notEvaluated: 0 }
  const base = {
    passed: card.controls_passed, failed: card.controls_failed,
    notEvaluated: card.controls_not_evaluated ?? 0,
  }
  if (assessedControls(card) === 0) return { state: 'unassessed', rate: null, ...base }
  return { state: 'scored', rate: card.pass_rate, ...base }
}

/** What a cell says in words (its tooltip and its accessible name). */
export function cellText(c: HeatCell): string {
  if (c.state === 'none') return 'no scorecard for this framework'
  const ne = c.notEvaluated ? `, ${c.notEvaluated} not evaluated` : ''
  if (c.state === 'unassessed') return `not evaluated: no control could be evaluated${ne}`
  return `${Math.round(c.rate ?? 0)}% · ${c.passed} of ${c.passed + c.failed} assessed controls pass${ne}`
}

const cardOf = (c: AccountCompliance, id: string) => c.native[id] ?? c.derived[id]

/**
 * `accounts` are the per-account scorecards; `merged` is the scorecard the cards below the
 * heatmap show. With more than one account the merged row comes first, labelled as all of
 * them. Columns: the directly tested frameworks, then the derived ones, each group ordered
 * worst first by the merged pass rate (unassessed last), so the hot end is on the left.
 */
export function buildHeatmap(
  accounts: { id: string; comp: AccountCompliance }[], merged: AccountCompliance,
  meta: Map<string, ComplianceFrameworkMeta>,
): Heatmap {
  const order = (ids: string[]) => [...ids].sort((a, b) => {
    const ca = cellOf(cardOf(merged, a)), cb = cellOf(cardOf(merged, b))
    return (ca.rate ?? 101) - (cb.rate ?? 101) || a.localeCompare(b)
  })
  const nativeIds = order(Object.keys(merged.native))
  const derivedIds = order(Object.keys(merged.derived).filter((id) => !(id in merged.native)))
  const columns: HeatColumn[] = [
    ...nativeIds.map((id) => ({ id, name: meta.get(id)?.name ?? id, native: true })),
    ...derivedIds.map((id) => ({ id, name: meta.get(id)?.name ?? id, native: false })),
  ]
  const row = (id: string, label: string, comp: AccountCompliance): HeatRow =>
    ({ id, label, cells: columns.map((c) => cellOf(cardOf(comp, c.id))) })
  const rows = accounts.map((a) => row(a.id, a.id, a.comp))
  return { columns, rows: accounts.length > 1 ? [row(ALL, 'All accounts', merged), ...rows] : rows }
}
