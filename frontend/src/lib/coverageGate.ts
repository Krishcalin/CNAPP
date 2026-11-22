/**
 * coverageGate — reading the hub's coverage verdicts (GET /org/coverage-gate).
 *
 * The hub gives each account one verdict from the two records its scan already stores: what
 * the scan withheld, and whether the risk model's grade survived it (engine/cnapp_coverage_gate).
 * This words them for the screens that quote a figure. It decides nothing: a state is the
 * hub's, and the only thing added here is how sure a reader should feel, in three steps.
 */
import type { CoverageRollup, CoverageVerdict } from '../api/types'

export const STATE_LABEL: Record<string, string> = {
  not_scanned: 'Never scanned', no_record: 'No coverage record', withheld: 'Grade withheld',
  provisional: 'Grade provisional', partial: 'Checks not evaluated', complete: 'Nothing withheld',
}

/** 'full' only for a scan that withheld nothing; 'none' when there is nothing to stand on. */
export function stateTone(state: string): 'full' | 'caveat' | 'none' {
  if (state === 'complete') return 'full'
  if (state === 'not_scanned' || state === 'no_record') return 'none'
  return 'caveat'
}

/** Whether the roll-up has anything a reader of a headline figure needs to be told. */
export function needsCaveat(r: Pick<CoverageRollup, 'scanned' | 'qualified' | 'total'>): boolean {
  return r.total > 0 && (r.scanned === 0 || r.qualified < r.scanned || r.scanned < r.total)
}

/** "137 of 146 checks · 93.8%", or what the record does not say. */
export function checksText(v: Pick<CoverageVerdict, 'checks' | 'state'>): string {
  const c = v.checks
  if (!c) return v.state === 'not_scanned' ? 'No scan' : 'Not recorded'
  if (c.evaluated === null || c.evaluated === undefined) {
    return `${c.not_evaluated} not evaluated · the number evaluated is not recorded`
  }
  const total = c.evaluated + c.not_evaluated
  const pct = c.coverage_pct === null || c.coverage_pct === undefined ? '' : ` · ${c.coverage_pct}%`
  return `${c.evaluated.toLocaleString()} of ${total.toLocaleString()} checks${pct}`
}

/** The grade as the risk model left it: a letter, a letter marked provisional, or withheld. */
export function gradeText(v: Pick<CoverageVerdict, 'grade' | 'state'>): string {
  const g = v.grade
  if (!g) return 'No scan'
  if (g.withheld) return 'Withheld'
  if (!g.letter) return 'Not graded'
  return g.provisional ? `${g.letter} · provisional` : g.letter
}
