/**
 * posture.ts — what the posture panel may say, and what it must say instead of a grade.
 *
 * A posture panel has three honest states, and the console used to render only one:
 *
 *   graded    a score and the letter the hub gave it
 *   withheld  a score, but the hub withheld the letter because too little of the estate
 *             was evaluated for a letter to mean anything (aws_riskscore.qualify)
 *   unscored  no score at all: nothing was scanned, or the scan carries no posture
 *
 * The defects this replaces (R-36, R-37): an organisation with no scanned account came
 * back from the hub as 100.0 and was drawn as a green A; a withheld grade (null) was drawn
 * as a red dial with no letter — the colour of an F — and no reason. Both read as a verdict
 * nobody had reached. A withheld figure renders its REASON in place of the number, never a
 * dash, because a dash reads as zero or as nothing to see.
 */
import type { AccountSummary, OrgOverview } from '../api/types'

/** engine/aws_riskscore.POSTURE_COVERAGE_FLOOR as a percentage. Pinned to the engine by
 *  tests/test_console_scopes.py, so the reason the console states is the engine's rule. */
export const POSTURE_COVERAGE_FLOOR_PCT = 90

export const scoreToGrade = (s: number): string =>
  (s >= 90 ? 'A' : s >= 80 ? 'B' : s >= 70 ? 'C' : s >= 60 ? 'D' : 'F')

export type PostureView =
  | { state: 'graded'; score: number; grade: string; note: string | null }
  | { state: 'withheld'; score: number; reason: string }
  | { state: 'unscored'; reason: string }

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

/** An account's (or any scope's) posture, from its summary. */
export function accountPosture(
  s: Pick<AccountSummary, 'posture_score' | 'posture_grade' | 'posture_coverage' | 'coverage'>,
): PostureView {
  // The type says number; a stored scan with no posture says otherwise, and the hub
  // forwards it as null. Never call toFixed on it.
  const score = s.posture_score as number | null | undefined
  if (score == null) {
    return { state: 'unscored', reason: 'This scan carries no posture score, so there is nothing to grade.' }
  }
  const pc = s.posture_coverage ?? null
  if (!s.posture_grade) {
    if (pc) {
      const n = pc.checks_not_evaluated
      return {
        state: 'withheld', score,
        reason: `Grade withheld: ${pc.coverage_pct}% of checks were evaluated (${plural(n, 'check')} `
          + `not evaluated), below the ${POSTURE_COVERAGE_FLOOR_PCT}% floor for a letter grade. `
          + 'The score counts only what was observed.',
      }
    }
    const n = Object.keys(s.coverage?.not_evaluated ?? {}).length
    return {
      state: 'withheld', score,
      reason: n
        ? `Grade withheld: ${plural(n, 'check')} could not be evaluated. The score counts only what was observed.`
        : 'Grade withheld by the hub, which did not send its reason. The score counts only what was observed.',
    }
  }
  const note = pc?.posture_grade_provisional
    ? `Provisional: ${plural(pc.checks_not_evaluated, 'check')} not evaluated (${pc.coverage_pct}% coverage).`
    : null
  return { state: 'graded', score, grade: s.posture_grade, note }
}

/** The organisation's posture, from the org overview. */
export function orgPosture(
  o: Pick<OrgOverview, 'org_posture_score' | 'org_posture_reason' | 'accounts_scanned' | 'accounts'>,
): PostureView {
  const scored = o.accounts.filter((a) => a.posture_score != null).length
  // An older hub sends 100.0 for an estate with no scanned account. A number with no
  // scan behind it is not a posture, whatever the hub says.
  if (o.org_posture_score == null || o.accounts_scanned === 0 || scored === 0) {
    const reason = o.accounts_scanned === 0
      ? 'No account has a completed scan yet, so there is no posture to grade.'
      : o.org_posture_reason
        ? `No posture: ${o.org_posture_reason}.`
        : `None of the ${plural(o.accounts_scanned, 'scanned account')} carries a posture score.`
    return { state: 'unscored', reason }
  }
  const note = scored < o.accounts.length
    ? `Mean of the ${scored} of ${plural(o.accounts.length, 'scanned account')} that carry a score.`
    : null
  return { state: 'graded', score: o.org_posture_score, grade: scoreToGrade(o.org_posture_score), note }
}
