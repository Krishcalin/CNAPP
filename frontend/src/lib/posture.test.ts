/**
 * The posture panel's three honest states (lib/posture.ts).
 *
 * R-36: an organisation with zero scanned accounts came back as 100.0 and was drawn as a
 *       green A. It has no posture, and the panel says why.
 * R-37: a withheld grade (null) was drawn as a red, letterless dial with no reason. It is
 *       neutral, and the reason is the engine's coverage qualification.
 */
import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { accountPosture, orgPosture, scoreToGrade, POSTURE_COVERAGE_FLOOR_PCT } from './posture'
import { gradeColor } from './format'
import type { AccountSummary, OrgOverview, PostureCoverage } from '../api/types'

const SAMPLE = path.resolve(__dirname, '../../public/sample')
const read = <T>(f: string): T => JSON.parse(fs.readFileSync(path.join(SAMPLE, f), 'utf8'))

const org = (over: Partial<OrgOverview>): OrgOverview => ({
  accounts_scanned: 0, summary: { PASS: 0, FAIL: 0, WARN: 0, INFO: 0 }, org_posture_score: null,
  critical_attack_paths: 0, crown_jewels_at_risk: 0, accounts: [], top_attack_paths: [],
  top_choke_points: [], ...over,
})

const qual = (over: Partial<PostureCoverage>): PostureCoverage => ({
  posture_score: 72, posture_grade: null, posture_grade_provisional: false,
  posture_grade_withheld: true, checks_evaluated: 17, checks_not_evaluated: 3, coverage_pct: 85,
  unassessed_penalty: 20, unassessed_penalty_is_lower_bound: false, unassessed_unknown_severity: 0,
  worst_case_score: 52, caveat: '3 of 20 checks were not evaluated (85% coverage).', ...over,
})

describe('R-36: an organisation with no scanned account has no posture', () => {
  it('the hub sends null and a reason: unscored, with the reason, never a grade', () => {
    const v = orgPosture(org({ org_posture_score: null, org_posture_reason: 'no account has a completed scan' }))
    expect(v.state).toBe('unscored')
    if (v.state === 'unscored') expect(v.reason).toMatch(/no account has a completed scan/i)
  })

  it('an older hub sends 100.0 for zero scanned accounts: still unscored, never an A', () => {
    const v = orgPosture(org({ org_posture_score: 100.0, accounts_scanned: 0 }))
    expect(v.state).toBe('unscored')
    expect(JSON.stringify(v)).not.toMatch(/"grade":"A"/)
  })

  it('scanned accounts, none scored: unscored, and the reason names them', () => {
    const v = orgPosture(org({
      accounts_scanned: 2, org_posture_score: null,
      accounts: [{ account: '1', region: 'r', posture_score: null, critical_paths: 0 },
                 { account: '2', region: 'r', posture_score: null, critical_paths: 0 }],
    }))
    expect(v.state).toBe('unscored')
    if (v.state === 'unscored') expect(v.reason).toMatch(/2 scanned accounts/)
  })

  it('a scored estate is graded, and a partial mean says it is partial', () => {
    const v = orgPosture(org({
      accounts_scanned: 2, org_posture_score: 61.3,
      accounts: [{ account: '1', region: 'r', posture_score: 61.3, critical_paths: 0 },
                 { account: '2', region: 'r', posture_score: null, critical_paths: 0 }],
    }))
    expect(v).toMatchObject({ state: 'graded', score: 61.3, grade: 'D' })
    if (v.state === 'graded') expect(v.note).toMatch(/1 of 2/)
  })

  it('the shipped org sample is graded as before', () => {
    const v = orgPosture(read<OrgOverview>('org_overview.json'))
    expect(v).toMatchObject({ state: 'graded', grade: scoreToGrade(61.3) })
  })
})

describe('R-37: a withheld grade is neutral and carries its reason', () => {
  const base = read<AccountSummary>('account_123456789012_summary.json')

  it('a null grade with the engine qualification states the coverage and the floor', () => {
    const v = accountPosture({ ...base, posture_score: 72, posture_grade: null, posture_coverage: qual({}) })
    expect(v.state).toBe('withheld')
    if (v.state === 'withheld') {
      expect(v.score).toBe(72)
      expect(v.reason).toContain('85%')
      expect(v.reason).toContain(`${POSTURE_COVERAGE_FLOOR_PCT}%`)
      expect(v.reason).toMatch(/3 checks not evaluated/)
    }
  })

  it('a null grade from a hub that sent no qualification still gives a reason, never a blank', () => {
    const v = accountPosture({ ...base, posture_grade: null, posture_coverage: undefined })
    expect(v.state).toBe('withheld')
    // the shipped sample's coverage record names two checks it could not evaluate
    if (v.state === 'withheld') expect(v.reason).toMatch(/2 checks could not be evaluated/)
  })

  it('no grade is not an F: the withheld colour is neutral, the F stays critical', () => {
    expect(gradeColor(null)).not.toBe(gradeColor('F'))
    expect(gradeColor(undefined)).toBe('var(--ink3)')
    expect(gradeColor('F')).toBe('var(--crit)')
  })

  it('a provisional grade is graded, with a note', () => {
    const v = accountPosture({ ...base, posture_score: 72, posture_grade: 'C',
      posture_coverage: qual({ posture_grade: 'C', posture_grade_withheld: false, posture_grade_provisional: true, coverage_pct: 95, checks_not_evaluated: 1 }) })
    expect(v).toMatchObject({ state: 'graded', grade: 'C' })
    if (v.state === 'graded') expect(v.note).toMatch(/Provisional: 1 check not evaluated/)
  })

  it('a summary with no score at all is unscored, never toFixed on null', () => {
    const v = accountPosture({ ...base, posture_score: null as unknown as number })
    expect(v.state).toBe('unscored')
  })

  it('the shipped AWS sample keeps its F and its incomplete coverage record', () => {
    expect(accountPosture(base)).toMatchObject({ state: 'graded', grade: 'F' })
    expect(base.coverage?.complete).toBe(false)
  })
})
