import { describe, it, expect } from 'vitest'
import { computeThreatIntel, iocTile } from './threatintel'
import type { GraphFull, ThreatIntelSummary } from '../api/types'

const FEED = { cve: {}, ioc: { domains: ['malicious-c2.example.com'], hashes: [] } }
const graph = (nodes: object[]): GraphFull => ({ directed: true, multigraph: false, nodes, edges: [] }) as unknown as GraphFull
const summary = (ioc_matches: number | null): ThreatIntelSummary => ({
  enriched: 0, actively_exploited: 0, top_actors: [], top_ransomware: [], top_campaigns: [],
  curated_through: null, ioc_matches })

// A scope with no resource graph was not matched against the indicator lists. The screen
// used to print "IOC matches 0" for it.
describe('computeThreatIntel (the sample mirror of the hub)', () => {
  it('no graph: IOC matching is not evaluated, and the count is withheld', () => {
    const v = computeThreatIntel(FEED, [], null)
    expect(v.ioc_evaluated).toBe(false)
    expect(v.summary.ioc_matches).toBeNull()
    expect(v.counts.ioc_matches).toBeNull()
    expect(v.ioc_reason).toMatch(/No resource graph/)
  })
  it('a graph with no hit is a stated zero', () => {
    const v = computeThreatIntel(FEED, [], graph([{ id: 'n', kind: 'X', name: 'fine.example.org' }]))
    expect(v.ioc_evaluated).toBe(true)
    expect(v.counts.ioc_matches).toBe(0)
    expect(v.ioc_reason).toBeUndefined()
  })
  it('declares its CVE list whole, as the hub declares its own', () => {
    const v = computeThreatIntel(FEED, [], null)
    expect(v.cves_total).toBe(v.cves.length)
    expect(v.cves_truncated).toBe(false)
  })
})

describe('iocTile', () => {
  it('shows the reason in place of a number when matching was not evaluated', () => {
    expect(iocTile({ ioc_evaluated: false, ioc_reason: 'no graph', summary: summary(null) }))
      .toEqual({ value: null, note: 'no graph' })
    expect(iocTile({ ioc_evaluated: false, summary: summary(null) }).note).toMatch(/were not matched/)
    // a null count is withheld even if the flag is missing
    expect(iocTile({ summary: summary(null) }).value).toBeNull()
  })
  it('shows the count, and names the accounts it does not cover', () => {
    expect(iocTile({ ioc_evaluated: true, summary: summary(3) })).toEqual({ value: 3, note: null })
    const t = iocTile({ ioc_evaluated: true, summary: summary(0), ioc_unread_accounts: ['333'], ioc_unread_accounts_total: 1 })
    expect(t.value).toBe(0)
    expect(t.note).toContain('Not matched in 1 account whose scan stored no resource graph (333)')
  })
  it('reads an older hub that sent only a number as that hub meant it', () => {
    expect(iocTile({ summary: summary(2) })).toEqual({ value: 2, note: null })
  })
})
