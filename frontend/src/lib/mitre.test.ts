import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, expect } from 'vitest'
import { rollup, baseControl, type AttackMap } from './mitre'
import type { FindingCatalogEntry } from '../api/types'

// mitre.ts must mirror engine/aws_mitre.py so SAMPLE mode shows the SAME alignment the hub
// computes. Validated against the SAME bundled maps the backend uses (served under public/sample)
// and the real findings fixture, so map or fixture drift fails the build.
const SAMPLE = join(process.cwd(), 'public', 'sample')
const readMap = (f: string): AttackMap => JSON.parse(readFileSync(join(SAMPLE, f), 'utf-8'))
const readFindings = (f: string): FindingCatalogEntry[] => JSON.parse(readFileSync(join(SAMPLE, f), 'utf-8'))

const ATTACK = readMap('attack_map.json')
const D3FEND = readMap('d3fend_map.json')

const f = (check_id: string, nist: string, severity = 'HIGH', status = 'FAIL'): FindingCatalogEntry =>
  ({ check_id, severity, status, section: 'X', compliance: { NIST: nist } } as FindingCatalogEntry)

describe('baseControl', () => {
  it('normalizes an enhancement to its base', () => {
    expect(baseControl('RA-5(2)')).toBe('RA-5')
    expect(baseControl('AC-6(1)')).toBe('AC-6')
    expect(baseControl('SC-7')).toBe('SC-7')
  })
})

describe('rollup — ATT&CK', () => {
  it('a failing SC-7 exposes Initial Access technique T1190', () => {
    const r = rollup([f('S3-01', 'SC-7', 'CRITICAL')], ATTACK)
    const t = r.techniques.find((t) => t.id === 'T1190')
    expect(t).toBeTruthy()
    expect(t!.severity).toBe('CRITICAL')
    expect(t!.findings[0].check_id).toBe('S3-01')
  })

  it('only open (FAIL/WARN) findings count', () => {
    const r = rollup([f('A', 'SC-7', 'HIGH', 'PASS'), f('B', 'SC-7', 'HIGH', 'FAIL')], ATTACK)
    const t = r.techniques.find((t) => t.id === 'T1190')!
    expect(t.findings.map((x) => x.check_id)).toEqual(['B'])
  })

  it('worst severity wins per technique', () => {
    const r = rollup([f('A', 'SC-7', 'LOW'), f('B', 'SC-7', 'CRITICAL')], ATTACK)
    const t = r.techniques.find((t) => t.id === 'T1190')!
    expect(t.severity).toBe('CRITICAL')
    expect(t.count).toBe(2)
  })

  it('an unmapped control is skipped, not crashed', () => {
    const r = rollup([f('Z', 'ZZ-99')], ATTACK)
    expect(r.techniques).toEqual([])
    expect(r.stats.findings_aligned).toBe(0)
  })

  it('matrix columns are the declared tactics in order', () => {
    const r = rollup([f('A', 'SC-7')], ATTACK)
    expect(r.matrix.map((c) => c.tactic.id)).toEqual(ATTACK.tactics.map((t) => t.id))
  })

  it('graph is three-layer and every edge endpoint resolves', () => {
    const r = rollup([f('A', 'SC-7'), f('B', 'AC-6', 'CRITICAL')], ATTACK)
    const kinds = new Set(r.graph.nodes.map((n) => n.kind))
    expect(kinds).toEqual(new Set(['tactic', 'technique', 'finding']))
    const ids = new Set(r.graph.nodes.map((n) => n.id))
    for (const e of r.graph.edges) {
      expect(ids.has(e.source)).toBe(true)
      expect(ids.has(e.target)).toBe(true)
    }
  })
})

describe('rollup — D3FEND', () => {
  it('a failing SC-7 is a Network Traffic Filtering gap', () => {
    const r = rollup([f('S3-01', 'SC-7', 'CRITICAL')], D3FEND)
    expect(r.techniques.some((t) => t.id === 'D3-NTF')).toBe(true)
  })
})

describe('parity against the real findings fixture', () => {
  const findings = readFindings('account_123456789012_findings.json')
  it('aligns the fixture to both frameworks without dangling nodes', () => {
    for (const map of [ATTACK, D3FEND]) {
      const r = rollup(findings, map)
      expect(r.stats.findings_aligned).toBeGreaterThan(0)
      const ids = new Set(r.graph.nodes.map((n) => n.id))
      for (const e of r.graph.edges) expect(ids.has(e.source) && ids.has(e.target)).toBe(true)
    }
  })
  it('ATT&CK alignment matches the backend (17 techniques, 10 tactics on the demo account)', () => {
    const r = rollup(findings, ATTACK)
    expect(r.stats.techniques_hit).toBe(17)
    expect(r.stats.tactics_hit).toBe(10)
  })
})
