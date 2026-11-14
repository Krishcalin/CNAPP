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
import { gradeColor, scoreColor } from './format'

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

// ── an account row on the Overview (R-62) ───────────────────────────────────────
// The org overview lists only accounts with a stored scan (cnapp_service.org_overview
// drops the rest), so a null score in a row is a scan that carries no posture score.
// It used to render as an em-dash on a card with a perfect score's green border
// (scoreColor(score ?? 100)), and the grade distribution, which iterated A-F only,
// dropped it. It is "not scored" now, in neutral ink with its reason, and the
// distribution counts it in a bucket of its own.

/** The distribution bucket of an account that carries no posture score. */
export const NOT_SCORED = 'not-scored'
const NEUTRAL = 'var(--ink3)'
const GRADE_ORDER = ['A', 'B', 'C', 'D', 'F'] as const

export type AccountRowView = {
  state: 'scored' | 'unscored'
  /** the distribution bucket: a grade letter, or NOT_SCORED */
  bucket: string
  /** the badge text: the grade letter, or 'n/s' */
  badge: string
  /** the figure: the score, or 'not scored' */
  label: string
  tone: string
  reason: string | null
  /** the score bar; empty when there is no score, rather than a bar that reads as zero */
  bar: { value: number; color: string }[]
}

export function accountRowPosture(score: number | null | undefined): AccountRowView {
  if (score == null) {
    return {
      state: 'unscored', bucket: NOT_SCORED, badge: 'n/s', label: 'not scored', tone: NEUTRAL,
      reason: 'Its latest scan carries no posture score, so there is nothing to grade.', bar: [],
    }
  }
  const grade = scoreToGrade(score)
  const tone = scoreColor(score)
  return {
    state: 'scored', bucket: grade, badge: grade, label: score.toFixed(0), tone, reason: null,
    bar: [{ value: score, color: tone }, { value: 100 - score, color: 'var(--line)' }],
  }
}

export type GradeBucket = { key: string; label: string; count: number; color: string }

/** Accounts per grade, A to F, then the unscored: every account is counted once. */
export function gradeDistribution(accounts: { posture_score: number | null }[]): GradeBucket[] {
  const n: Record<string, number> = {}
  for (const a of accounts) {
    const b = accountRowPosture(a.posture_score).bucket
    n[b] = (n[b] ?? 0) + 1
  }
  const out: GradeBucket[] = GRADE_ORDER.filter((g) => n[g])
    .map((g) => ({ key: g, label: `grade ${g}`, count: n[g], color: gradeColor(g) }))
  if (n[NOT_SCORED]) out.push({ key: NOT_SCORED, label: 'not scored', count: n[NOT_SCORED], color: NEUTRAL })
  return out
}

/** The organisation's posture, from the org overview. */
export function orgPosture(
  o: Pick<OrgOverview, 'org_posture_score' | 'org_posture_reason' | 'accounts_scanned' | 'accounts'
    | 'org_posture_grade' | 'org_posture_grade_reason'>,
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
  // The hub qualifies the organisation's letter with the org report's rule (P0.6): withheld
  // when any scanned account has no qualified grade or an active account never scanned.
  // An older hub sends neither field, and the console's own letter stands.
  if (o.org_posture_grade === null) {
    return {
      state: 'withheld', score: o.org_posture_score,
      reason: `Grade withheld: ${o.org_posture_grade_reason ?? 'the hub did not send its reason'}.`,
    }
  }
  return { state: 'graded', score: o.org_posture_score,
    grade: o.org_posture_grade ?? scoreToGrade(o.org_posture_score), note }
}
