/**
 * The ASPM screen's reading of the hub's view (P1.8 / P1.10), checked against the hub's
 * own sample answers (frontend/public/sample/aspm_*.json, written by
 * scripts/gen_aspm_samples.py from the real service).
 */
import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import type { AspmFinding, AspmView, KraMetricView } from '../api/types'
import {
  TIER_ORDER, TIER_LABEL, basis, BASIS_LABEL, filterFindings, kraValue, kraCells, days,
  rankKey, short, NO_REPO,
} from './aspm'

const SAMPLE = path.resolve(__dirname, '..', '..', 'public', 'sample')
const load = (name: string): AspmView => JSON.parse(fs.readFileSync(path.join(SAMPLE, name), 'utf8'))
const ORG = load('aspm_org.json')

describe('tiers', () => {
  it('rank unknown above built-not-seen-running, never below it', () => {
    expect(TIER_ORDER.indexOf('unknown')).toBeLessThan(TIER_ORDER.indexOf('built_not_seen_running'))
    expect(TIER_ORDER[0]).toBe('running_on_path')
  })

  it('cover every tier the hub sends', () => {
    for (const t of ORG.tiers) expect(TIER_LABEL[t.tier]).toBeTruthy()
  })
})

describe('basis', () => {
  it('tells a verified join from an unverified one and from none', () => {
    const tiers = new Set(ORG.findings.map((f) => basis(f)))
    expect(tiers).toEqual(new Set(['verified', 'unverified', 'none']))
    expect(BASIS_LABEL.unverified).toMatch(/UNVERIFIED/)
  })
})

describe('the hub order is kept', () => {
  it('rankKey reproduces the rank the hub assigned', () => {
    const sorted = [...ORG.findings].sort((a, b) => {
      const ka = rankKey(a), kb = rankKey(b)
      for (let i = 0; i < ka.length; i++) if (ka[i] !== kb[i]) return ka[i] < kb[i] ? -1 : 1
      return 0
    })
    expect(sorted.map((f) => f.rank)).toEqual(ORG.findings.map((f) => f.rank))
  })

  it('filtering never reorders', () => {
    const open = filterFindings(ORG.findings, { openOnly: true })
    expect(open.map((f) => f.rank)).toEqual([...open.map((f) => f.rank)].sort((a, b) => a - b))
    expect(open.every((f) => f.status === 'open')).toBe(true)
  })

  it('a finding with no repository is found under the no-repository bucket', () => {
    const none = filterFindings(ORG.findings, { repo: NO_REPO })
    expect(none.length).toBeGreaterThan(0)
    expect(none.every((f: AspmFinding) => f.repos.length === 0)).toBe(true)
  })
})

describe('withheld figures read as their reason', () => {
  const ne: KraMetricView = { ...ORG.kra.metrics[0], value: null, verdict: 'NOT_ESTABLISHED', reason: 'the population is empty' }

  it('a KRA with no value says why, never a dash or a zero', () => {
    expect(kraValue(ne)).toBe('not established: the population is empty')
    expect(days(null, 'nothing closed')).toBe('nothing closed')
    expect(days(3.25, 'x')).toBe('3.3 d')
  })

  it('exactly one verdict column speaks, and not-established has its own', () => {
    for (const m of [...ORG.kra.metrics, ne]) {
      const c = kraCells(m)
      expect([c.met, c.notMet, c.notEstablished !== null].filter(Boolean)).toHaveLength(1)
    }
    expect(kraCells(ne).notEstablished).toBe('the population is empty')
  })

  it('every KRA in the sample has a definition and a population statement', () => {
    for (const m of ORG.kra.metrics) {
      expect(m.definition.length).toBeGreaterThan(40)
      expect(m.population.described.length).toBeGreaterThan(10)
    }
  })
})

describe('the sample tells the whole story', () => {
  it('declares its caps and its trust root', () => {
    expect(ORG.findings_total).toBe(ORG.findings.length)
    expect(ORG.findings_truncated).toBe(false)
    expect(ORG.trust.configured).toBe(true)
  })

  it('an account with no code finding is not presented as clean', () => {
    const idle = load('aspm_345678901234.json')
    expect(idle.findings_total).toBe(0)
    expect(idle.kra.metrics.find((m) => m.id === 'CODE-A')?.verdict).toBe('NOT_ESTABLISHED')
  })

  it('short() keeps the full value recoverable and marks the cut', () => {
    expect(short('sha256:' + 'a'.repeat(64))).toBe('aaaaaaaaaaaa…')
    expect(short('abc')).toBe('abc')
  })
})
