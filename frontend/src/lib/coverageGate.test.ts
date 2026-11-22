import { describe, expect, it } from 'vitest'
import { checksText, gradeText, needsCaveat, stateTone } from './coverageGate'

describe('stateTone', () => {
  it('is full only for a scan that withheld nothing', () => {
    expect(['complete', 'partial', 'provisional', 'withheld', 'no_record', 'not_scanned'].map(stateTone))
      .toEqual(['full', 'caveat', 'caveat', 'caveat', 'none', 'none'])
  })
})

describe('needsCaveat', () => {
  it('is quiet only when every account is scanned and every scan withheld nothing', () => {
    expect(needsCaveat({ total: 3, scanned: 3, qualified: 3 })).toBe(false)
    expect(needsCaveat({ total: 3, scanned: 3, qualified: 2 })).toBe(true)
    expect(needsCaveat({ total: 3, scanned: 2, qualified: 2 })).toBe(true)   // one never scanned
    expect(needsCaveat({ total: 3, scanned: 0, qualified: 0 })).toBe(true)
    expect(needsCaveat({ total: 0, scanned: 0, qualified: 0 })).toBe(false)  // nothing connected
  })
})

describe('checksText', () => {
  it('gives the count with its share, or says what is not recorded', () => {
    expect(checksText({ state: 'partial', checks: { evaluated: 137, not_evaluated: 9, coverage_pct: 93.8, worst_case_score: 0 } }))
      .toBe('137 of 146 checks · 93.8%')
    expect(checksText({ state: 'partial', checks: { evaluated: null, not_evaluated: 4, coverage_pct: null, worst_case_score: null } }))
      .toBe('4 not evaluated · the number evaluated is not recorded')
    expect(checksText({ state: 'no_record', checks: null })).toBe('Not recorded')
    expect(checksText({ state: 'not_scanned', checks: null })).toBe('No scan')
  })
})

describe('gradeText', () => {
  it('keeps the risk model’s qualification beside the letter', () => {
    expect(gradeText({ state: 'partial', grade: { letter: 'C', provisional: false, withheld: false } })).toBe('C')
    expect(gradeText({ state: 'provisional', grade: { letter: 'F', provisional: true, withheld: false } })).toBe('F · provisional')
    expect(gradeText({ state: 'withheld', grade: { letter: null, provisional: false, withheld: true } })).toBe('Withheld')
    expect(gradeText({ state: 'no_record', grade: { letter: null, provisional: false, withheld: false } })).toBe('Not graded')
    expect(gradeText({ state: 'not_scanned', grade: null })).toBe('No scan')
  })
})
