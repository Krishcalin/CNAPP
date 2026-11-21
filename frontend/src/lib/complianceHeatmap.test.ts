import { describe, expect, it } from 'vitest'
import { buildHeatmap, cellOf, cellText, ALL } from './complianceHeatmap'
import type { AccountCompliance, ComplianceFramework, ComplianceFrameworkMeta } from '../api/types'

const card = (passed: number, failed: number, ne = 0): ComplianceFramework => ({
  controls_total: passed + failed + ne, controls_passed: passed, controls_failed: failed,
  pass_rate: passed + failed ? (100 * passed) / (passed + failed) : 0,
  failed_controls: [], controls_not_evaluated: ne,
})
const comp = (native: Record<string, ComplianceFramework>, derived: Record<string, ComplianceFramework> = {}): AccountCompliance =>
  ({ native, derived, crosswalk_version: '1' })
const META = new Map<string, ComplianceFrameworkMeta>([
  ['CIS', { id: 'CIS', name: 'CIS AWS Foundations', version: '7', authority: 'CIS', family: 'cloud', native: true, near_identity: false, description: '', catalog_size: 1, sources: [] }],
])

describe('cellOf', () => {
  it('is a pass rate when something was assessed', () => {
    expect(cellOf(card(1, 3))).toMatchObject({ state: 'scored', rate: 25, passed: 1, failed: 3 })
  })

  it('is not a zero when nothing could be evaluated', () => {
    const c = cellOf(card(0, 0, 9))
    expect(c).toMatchObject({ state: 'unassessed', rate: null, notEvaluated: 9 })
    expect(cellText(c)).toMatch(/^not evaluated/)
  })

  it('is its own state when there is no scorecard', () => {
    expect(cellOf(undefined).state).toBe('none')
    expect(cellText(cellOf(undefined))).toBe('no scorecard for this framework')
  })

  it('says the rate and what it is a rate of', () => {
    expect(cellText(cellOf(card(1, 3, 2)))).toBe('25% · 1 of 4 assessed controls pass, 2 not evaluated')
  })
})

describe('buildHeatmap', () => {
  const a = comp({ CIS: card(1, 3), PCI: card(4, 0) }, { ISO: card(1, 1), NIS2: card(0, 0, 5) })
  const b = comp({ CIS: card(3, 1) }, { ISO: card(0, 2) })
  const merged = comp({ CIS: card(4, 4), PCI: card(4, 0) }, { ISO: card(1, 3), NIS2: card(0, 0, 5) })
  const h = buildHeatmap([{ id: '111', comp: a }, { id: '222', comp: b }], merged, META)

  it('puts the directly tested frameworks first, each group worst first, unassessed last', () => {
    expect(h.columns.map((c) => `${c.id}${c.native ? '' : '*'}`)).toEqual(['CIS', 'PCI', 'ISO*', 'NIS2*'])
    expect(h.columns[0].name).toBe('CIS AWS Foundations')
    expect(h.columns[1].name).toBe('PCI')
  })

  it('has a row for all accounts, then one per account', () => {
    expect(h.rows.map((r) => r.id)).toEqual([ALL, '111', '222'])
    expect(h.rows[0].label).toBe('All accounts')
  })

  it('keeps a framework an account has no scorecard for apart from a scored one', () => {
    const states = (i: number) => h.rows[i].cells.map((c) => c.state)
    expect(states(1)).toEqual(['scored', 'scored', 'scored', 'unassessed'])
    expect(states(2)).toEqual(['scored', 'none', 'scored', 'none'])
    expect(h.rows[2].cells[0].rate).toBe(75)
  })

  it('is one row, with no all-accounts row, for a single account', () => {
    const one = buildHeatmap([{ id: '111', comp: a }], a, META)
    expect(one.rows.map((r) => r.id)).toEqual(['111'])
  })
})
