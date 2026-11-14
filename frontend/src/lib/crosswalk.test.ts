// Review R-17: a control nobody could evaluate was counted as passed. Every one of these
// folds used `passed = total - failed`, so a scan that could assess nothing read 100%.
import { describe, expect, it } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { assessedControls, deriveCrosswalk, edgeSources, mergeScorecard, frameworkRate } from './crosswalk'
import type { ComplianceScorecard, CrosswalkData } from '../api/types'

const card = (passed: number, failed: number, notEval: number, failedIds: string[] = [], notEvalIds: string[] = []) => ({
  controls_total: passed + failed + notEval, controls_passed: passed, controls_failed: failed,
  controls_not_evaluated: notEval,
  pass_rate: passed + failed ? Math.round((1000 * passed) / (passed + failed)) / 10 : 0,
  failed_controls: failedIds, not_evaluated_controls: notEvalIds,
})

describe('R-17 compliance folds do not count not-evaluated controls as passed', () => {
  it('org merge divides by assessed controls, not by the universe', () => {
    const acc: ComplianceScorecard = {}
    mergeScorecard(acc, { CIS: card(2, 2, 6, ['1.1', '1.2']) })
    mergeScorecard(acc, { CIS: card(0, 0, 10, [], ['2.1']) })
    expect(acc.CIS.controls_total).toBe(20)
    expect(acc.CIS.controls_not_evaluated).toBe(16)
    expect(assessedControls(acc.CIS)).toBe(4)
    expect(acc.CIS.pass_rate).toBe(50)            // 2 of 4 assessed, not 18 of 20
    expect(acc.CIS.not_evaluated_controls).toEqual(['2.1'])
  })

  it('an org where nothing was assessed has no pass rate to show', () => {
    const acc: ComplianceScorecard = {}
    mergeScorecard(acc, { CIS: card(0, 0, 10) })
    expect(assessedControls(acc.CIS)).toBe(0)
    expect(acc.CIS.pass_rate).toBe(0)             // never the old 100
  })

  it('a derived control whose every NIST source was not evaluated is not evaluated', () => {
    const native: ComplianceScorecard = {
      NIST: card(1, 1, 1, ['AC-2'], ['AU-2']),
    }
    const cw = {
      frameworks: [{ id: 'X', name: 'X', native: false, sources: [] }],
      crosswalk: {
        'AC-2': { X: { targets: ['x.1'], confidence: 'high', note: '' } },
        'AU-2': { X: { targets: ['x.2'], confidence: 'high', note: '' } },
        'CM-6': { X: { targets: ['x.3'], confidence: 'high', note: '' } },
      },
    } as unknown as CrosswalkData
    const out = deriveCrosswalk(native, cw)
    expect(out.X.failed_controls).toEqual(['x.1'])
    expect(out.X.not_evaluated_controls).toEqual(['x.2'])
    expect(out.X.controls_passed).toBe(1)           // x.3 only
    expect(out.X.pass_rate).toBe(50)                // 1 of 2 assessed
  })
})

// The R-17 residual: the Overview's compliance mini-card still printed pass_rate as a
// percentage when nothing in the framework was assessed. frameworkRate is what both the
// Overview and the Compliance screen render.
describe('R-17 residual: a framework nothing assessed renders "not evaluated", never a percentage', () => {
  it('no assessed control: not evaluated, with the count that could not be', () => {
    const r = frameworkRate(card(0, 0, 12))
    expect(r.assessed).toBe(false)
    expect(r.text).toBe('not evaluated')
    expect(r.text).not.toMatch(/%/)
    expect(r.detail).toBe('0 assessed controls · 12 not evaluated')
  })

  it('an assessed framework keeps its rate over what was assessed', () => {
    const r = frameworkRate(card(3, 1, 6))
    expect(r).toMatchObject({ assessed: true, text: '75%', pct: 75 })
    expect(r.detail).toBe('3/4 assessed controls · 1 failing · 6 not evaluated')
  })

  it('the Overview mini-card reads frameworkRate, not pass_rate directly', () => {
    const src = fs.readFileSync(path.resolve(__dirname, '../routes/Overview.tsx'), 'utf8')
    expect(src).toMatch(/frameworkRate\(/)
    expect(src).not.toMatch(/c\.pass_rate\.toFixed/)
  })
})

// P0.9: an edge that cites its own source (the RBI paragraphs, EU CRA) keeps it in the
// provenance, as the Python fold does (`edge.get("sources") or meta.get("sources")`).
describe('P0.9 crosswalk provenance follows the edge, and the RBI directions derive offline', () => {
  it('prefers the edge citation and falls back to the framework list when it has none', () => {
    expect(edgeSources({ sources: ['edge'] }, { sources: ['fw'] })).toEqual(['edge'])
    expect(edgeSources({ sources: [] }, { sources: ['fw'] })).toEqual(['fw'])
    expect(edgeSources({}, {})).toEqual([])
  })

  it('folds the bundled sample crosswalk onto the RBI paragraphs a failing NIST control reaches', () => {
    const cw = JSON.parse(fs.readFileSync(
      path.resolve(__dirname, '../../public/sample/crosswalk.json'), 'utf8')) as CrosswalkData
    const out = deriveCrosswalk({ NIST: card(0, 1, 0, ['IA-2(1)']) }, cw)
    expect(out['RBI-CTRRA-CB-2026'].failed_controls).toContain('110')
    expect(out['RBI-MD-ITF-2023'].failed_controls).toContain('19(c)')
    expect(out['RBI-CTRRA-CB-2026'].control_provenance?.['110'].sources).toEqual(
      ['https://www.rbi.org.in/scripts/BS_ViewMasDirections.aspx?id=13643'])
    // the STIG is native: hand-tagged per check, never derived in the browser
    expect(out['DISA-STIG-K8S']).toBeUndefined()
  })
})
