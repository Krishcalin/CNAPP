import { describe, expect, it } from 'vitest'
import {
  bandOf, bandSpans, bandText, coverageNotes, factorFill, gaugeArc, gaugePoint, rankFactors,
  signals, worstBandLine,
} from './cloudRisk'
import type { CloudRisk, CloudRiskFactor } from '../api/types'

const BANDS = [
  { grade: 'A', risk_from: 0, risk_to: 10 }, { grade: 'B', risk_from: 11, risk_to: 20 },
  { grade: 'C', risk_from: 21, risk_to: 30 }, { grade: 'D', risk_from: 31, risk_to: 40 },
  { grade: 'E', risk_from: 41, risk_to: 100 },
]

function factor(key: string, over: Partial<CloudRiskFactor> = {}): CloudRiskFactor {
  return {
    key, label: key, inputs: '', available: true, value: 0.5, basis: 'b', reason: '',
    weight_normalised_pct: 20, weight_used_pct: 40, points: 20, ...over,
  }
}

function risk(over: Partial<CloudRisk> = {}): CloudRisk {
  return {
    name: 'CloudRisk Score', scope: 'estate', direction: '0 to 100, higher is worse',
    score: {
      scope: 'estate', scope_id: '', model_version: 'm1', risk: 55, posture: 45, grade: 'E',
      raw_risk: 55.2, weight_coverage_pct: 84.21, excluded: [], contributions: [], refused: false,
      caveat: '', credit_gated: false, gate_reason: '',
    },
    factors: [], exposure_gate: { tripped: false, reason: '' },
    signals: {
      open_findings: { CRITICAL: 4, HIGH: 9, MEDIUM: 1, LOW: 0 },
      vulnerabilities: { known: 30, kev_listed: 2, exploitable: 5, epss_exploitable_at: 0.5, lower_bound: false },
      attack_paths: { stored: 12, unconditioned: 7, lower_bound: false },
    },
    coverage: {
      accounts_active: 3, accounts_scanned: 3, accounts_without_scan: 0, accounts_scored: 3,
      accounts_in_worst_band: 2, accounts_with_findings: 3, accounts_with_graph: 3,
      accounts_with_vulnerability_data: 3, non_aws_scopes_not_scored: 0,
    },
    bands: BANDS, worst_band: 'E',
    methodology: { label: 'L', model_version: 'm1', direction: '', factors: [], normalisation: '', unavailable_factors: '', saturation: {} },
    accounts: [], accounts_total: 0, accounts_truncated: false, ...over,
  }
}

describe('bands', () => {
  it('finds the band of a risk, and none for no risk', () => {
    expect(bandOf(0, BANDS)?.grade).toBe('A')
    expect(bandOf(10, BANDS)?.grade).toBe('A')
    expect(bandOf(11, BANDS)?.grade).toBe('B')
    expect(bandOf(100, BANDS)?.grade).toBe('E')
    expect(bandOf(null, BANDS)).toBeNull()
  })

  it('words a band with its range, and names the two ends of the scale', () => {
    expect(bandText(BANDS[0], BANDS)).toBe('Band A · risk 0 to 10, the lowest-risk band')
    expect(bandText(BANDS[2], BANDS)).toBe('Band C · risk 21 to 30')
    expect(bandText(BANDS[4], BANDS)).toBe('Band E · risk 41 to 100, the highest-risk band')
  })

  it('draws the bands as spans that cover the scale once, with no gap', () => {
    const s = bandSpans(BANDS)
    expect(s[0].from).toBe(0)
    expect(s[s.length - 1].to).toBe(100)
    s.slice(1).forEach((b, i) => expect(b.from).toBe(s[i].to))
    expect(s[0].to).toBe(10.5)
  })
})

describe('the gauge', () => {
  it('puts 0 at the left end, 50 at the top and 100 at the right end', () => {
    const at = (p: number) => gaugePoint(p, 100, 100, 80)
    expect(at(0).x).toBeCloseTo(20); expect(at(0).y).toBeCloseTo(100)
    expect(at(50).x).toBeCloseTo(100); expect(at(50).y).toBeCloseTo(20)
    expect(at(100).x).toBeCloseTo(180); expect(at(100).y).toBeCloseTo(100)
  })

  it('keeps a value outside the scale on the scale', () => {
    expect(gaugePoint(140, 100, 100, 80)).toEqual(gaugePoint(100, 100, 100, 80))
    expect(gaugePoint(-5, 100, 100, 80)).toEqual(gaugePoint(0, 100, 100, 80))
  })

  it('draws an arc between two values', () => {
    expect(gaugeArc(0, 100, 100, 100, 80)).toBe('M 20.00 100.00 A 80 80 0 0 1 180.00 100.00')
  })
})

describe('factors', () => {
  it('lists measured factors by the points they carry, then the unmeasured', () => {
    const got = rankFactors([
      factor('criticality', { available: false, value: null, points: null, weight_used_pct: null, reason: 'r' }),
      factor('exposure', { points: 12 }), factor('findings', { points: 31 }),
    ])
    expect(got.map((f) => f.key)).toEqual(['findings', 'exposure', 'criticality'])
  })

  it('fills a factor by its points over the points it could carry, and not at all when unmeasured', () => {
    expect(factorFill(factor('f', { points: 10, weight_used_pct: 40 }))).toBe(25)
    expect(factorFill(factor('f', { points: 50, weight_used_pct: 40 }))).toBe(100)
    expect(factorFill(factor('f', { available: false, points: null, weight_used_pct: null }))).toBe(0)
  })
})

describe('signals', () => {
  it('gives the counts the hub sent', () => {
    const got = Object.fromEntries(signals(risk()).map((s) => [s.key, s.value]))
    expect(got).toEqual({ kev: 2, exploitable: 5, critical: 4, paths: 7 })
  })

  it('gives no count, and a reason, for what the hub has no data on', () => {
    const got = signals(risk({ signals: { open_findings: null, vulnerabilities: null, attack_paths: null } }))
    expect(got.every((s) => s.value === null && s.why.length > 0)).toBe(true)
  })

  it('marks a count read from a cut list as a lower bound', () => {
    const c = risk()
    c.signals.attack_paths!.lower_bound = true
    expect(signals(c).find((s) => s.key === 'paths')?.atLeast).toBe(true)
    expect(coverageNotes(c).join(' ')).toMatch(/exposure factor is a lower bound/)
  })
})

describe('coverageNotes', () => {
  it('is empty when the score leaves nothing out', () => {
    expect(coverageNotes(risk())).toEqual([])
  })

  it('names the accounts with no scan and the scopes of other clouds', () => {
    const c = risk()
    c.coverage = { ...c.coverage, accounts_active: 4, accounts_without_scan: 1, non_aws_scopes_not_scored: 2 }
    expect(coverageNotes(c)).toEqual([
      '1 active account of 4 has no completed scan and is not in this score.',
      '2 Azure, Google Cloud or Kubernetes scopes are not in this score. The score covers AWS accounts only.',
    ])
  })

  it('says when scanned accounts carry no findings or no vulnerability data', () => {
    const c = risk()
    c.coverage = { ...c.coverage, accounts_with_findings: 2, accounts_with_vulnerability_data: 1 }
    const notes = coverageNotes(c)
    expect(notes[0]).toMatch(/^1 scanned account has no findings in the lifecycle store/)
    expect(notes[1]).toMatch(/^2 scanned accounts have no ingested vulnerability data\. Exploitability uses only the 1 that does/)
  })
})

describe('worstBandLine', () => {
  it('counts the accounts in the highest-risk band, of those scored', () => {
    expect(worstBandLine(risk())).toBe('2 of 3 scored accounts are in band E, the highest-risk band.')
  })

  it('has nothing to say when no account is scored', () => {
    const c = risk()
    c.coverage = { ...c.coverage, accounts_scored: 0, accounts_in_worst_band: 0 }
    expect(worstBandLine(c)).toBeNull()
  })
})
