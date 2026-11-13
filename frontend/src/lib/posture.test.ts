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
import {
  accountPosture, orgPosture, scoreToGrade, POSTURE_COVERAGE_FLOOR_PCT,
  accountRowPosture, gradeDistribution, NOT_SCORED,
} from './posture'
import { gradeColor, scoreColor } from './format'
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

/**
 * R-62: on the Overview, an account with no posture score was a card with an em-dash
 * and the border of a perfect score (scoreColor(score ?? 100)), and the grade
 * distribution iterated A-F only, so the account vanished from it.
 *
 * The org overview lists only accounts with a stored scan (cnapp_service.org_overview
 * drops the rest), so a null score there is a scan that carries no posture score: the
 * card says "not scored", with the reason, and the distribution counts it.
 */
describe('R-62 an account card with no posture score', () => {
  it('renders the reason in neutral ink, never a dash and never a perfect-score tone', () => {
    const v = accountRowPosture(null)
    expect(v.state).toBe('unscored')
    expect(v.tone).toBe('var(--ink3)')
    expect(v.tone).not.toBe(scoreColor(100))
    expect(v.label).toBe('not scored')
    expect(v.reason).toMatch(/no posture score/)
    expect(`${v.label} ${v.reason} ${v.badge}`).not.toMatch(/—/)
    expect(v.bucket).toBe(NOT_SCORED)
    expect(v.bar).toEqual([])     // no bar, rather than an empty one that reads as zero
  })

  it('undefined is treated as null', () => {
    expect(accountRowPosture(undefined).state).toBe('unscored')
  })

  it('a scored account keeps its grade, tone and bar', () => {
    const v = accountRowPosture(86)
    expect(v).toMatchObject({ state: 'scored', bucket: 'B', badge: 'B', label: '86', tone: scoreColor(86) })
    expect(v.bar.map((p) => p.value)).toEqual([86, 14])
    expect(accountRowPosture(0)).toMatchObject({ state: 'scored', bucket: 'F', label: '0' })
  })
})

describe('R-62 the grade distribution counts every account', () => {
  const rows = (scores: (number | null)[]) => scores.map((posture_score) => ({ posture_score }))

  it('an unscored account is its own bucket, never omitted and never an A', () => {
    const d = gradeDistribution(rows([95, 86, null, 10, null]))
    expect(d.map((b) => [b.key, b.count])).toEqual([['A', 1], ['B', 1], ['F', 1], [NOT_SCORED, 2]])
    expect(d.reduce((n, b) => n + b.count, 0)).toBe(5)
    const ns = d.find((b) => b.key === NOT_SCORED)!
    expect(ns.color).toBe('var(--ink3)')
    expect(ns.label).toBe('not scored')
  })

  it('all unscored: one bucket, the whole estate', () => {
    expect(gradeDistribution(rows([null, null]))).toEqual([
      { key: NOT_SCORED, label: 'not scored', count: 2, color: 'var(--ink3)' },
    ])
  })

  it('the shipped sample is all scored, and every account is counted', () => {
    const o = read<OrgOverview>('org_overview.json')
    expect(gradeDistribution(o.accounts).reduce((n, b) => n + b.count, 0)).toBe(o.accounts.length)
  })

  it('Overview reads the account card and the distribution from these helpers', () => {
    const src = fs.readFileSync(path.resolve(__dirname, '../routes/Overview.tsx'), 'utf8')
    expect(src).toMatch(/accountRowPosture\(/)
    expect(src).toMatch(/gradeDistribution\(/)
    expect(src).not.toMatch(/scoreColor\(score \?\? 100\)/)
  })
})

describe('P0.6: the organisation letter follows the hub, which follows the org report', () => {
  const scored = [{ account: '1', region: 'us-east-1', posture_score: 88, posture_grade: 'B', critical_paths: 0 }]
  it('a letter the hub withheld is withheld here, with its reason', () => {
    const v = orgPosture(org({ org_posture_score: 88, accounts_scanned: 1, accounts: scored,
      org_posture_grade: null,
      org_posture_grade_reason: '1 active account(s) has never completed a scan, so a letter '
        + 'for the organisation would claim more than its scans established' }))
    expect(v.state).toBe('withheld')
    if (v.state === 'withheld') expect(v.reason).toContain('never completed a scan')
  })
  it("the hub's letter is used when it sends one", () => {
    const v = orgPosture(org({ org_posture_score: 88, accounts_scanned: 1, accounts: scored,
      org_posture_grade: 'B', org_posture_grade_reason: null }))
    expect(v).toMatchObject({ state: 'graded', grade: 'B' })
  })
  it('an older hub without the field keeps the console letter', () => {
    const v = orgPosture(org({ org_posture_score: 88, accounts_scanned: 1, accounts: scored }))
    expect(v).toMatchObject({ state: 'graded', grade: 'B' })
  })
})
