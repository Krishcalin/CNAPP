import { describe, expect, it } from 'vitest'
import { ago, kindLabel, provenanceOf, skippedNotes, statusLine, threatLevel } from './threatFeeds'
import type { ThreatIntelSource, ThreatIntelStatus } from '../api/types'

const NOW = 1_700_000_000

function status(over: Partial<ThreatIntelStatus> = {}): ThreatIntelStatus {
  return {
    enabled: true, refreshing: false, last_error: null, fetched_at_epoch: NOW - 7200,
    triggered_by: 'root', auto_refresh_minutes: null, feed_sha256: 'abc',
    counts: { cves: 1, actors: 1, domains: 0, cidrs: 0, hashes: 0 },
    sources: [], reports: [], reports_total: 0, reports_truncated: false, any_source_failed: false,
    pack: { name: 'MonitorCloud curated pack', curated_through: '2026-10', cves: 18, indicators: 5 },
    total: { cves: 19, indicators: 5 }, ...over,
  }
}

function source(over: Partial<ThreatIntelSource> = {}): ThreatIntelSource {
  return {
    name: 'CIRCL', kind: 'misp-feed', host: 'feeds.example.org', provenance: 'live', ok: true,
    detail: '', fetched_at_epoch: NOW, cves: 3, indicators: 40, ...over,
  }
}

describe('statusLine', () => {
  it('says when it was refreshed, by whom, and that it is manual', () => {
    expect(statusLine(status(), NOW)).toBe('Last refreshed 2 h ago (by root) · refreshes only when a platform administrator asks')
  })

  it('says a scheduled refresh was scheduled, and how often', () => {
    expect(statusLine(status({ triggered_by: 'schedule', auto_refresh_minutes: 60 }), NOW))
      .toBe('Last refreshed 2 h ago (on schedule) · refreshes every 60 minutes')
  })

  it('does not call a hub that has never refreshed refreshed', () => {
    expect(statusLine(status({ fetched_at_epoch: null, triggered_by: '' }), NOW)).toMatch(/^Not refreshed yet/)
  })

  it('says a hub with no live source is showing the shipped pack', () => {
    expect(statusLine(status({ enabled: false }), NOW)).toMatch(/not enabled.*pack shipped with the release/)
  })
})

describe('provenanceOf', () => {
  it('never words a failed or unfetched source as live', () => {
    expect(provenanceOf(source()).label).toBe('live')
    expect(provenanceOf(source({ provenance: 'stale' })).label).toBe('stale')
    expect(provenanceOf(source({ provenance: 'unavailable' })).tone).toBe('var(--crit)')
    expect(provenanceOf(source({ provenance: 'never fetched' })).label).toBe('not fetched yet')
    expect(provenanceOf(source({ provenance: 'persisted' })).meaning).toMatch(/kept across a hub restart/)
  })

  it('passes through a provenance it does not know rather than guessing', () => {
    expect(provenanceOf(source({ provenance: 'mirrored' })).label).toBe('mirrored')
  })
})

describe('skippedNotes', () => {
  it('says what a source left out, most first', () => {
    expect(skippedNotes(source({
      skipped: { 'not marked actionable (to_ids is false)': 12, 'a domain value that is not a domain': 2, nothing: 0 },
      unparsed_patterns: 1,
    }))).toEqual([
      '12 not marked actionable (to_ids is false)',
      '2 a domain value that is not a domain',
      '1 indicator pattern that name no domain, address or file hash',
    ])
    expect(skippedNotes(source())).toEqual([])
  })
})

describe('small labels', () => {
  it('names the kinds and passes an unknown one through', () => {
    expect(kindLabel('misp-feed')).toBe('MISP feed')
    expect(kindLabel('opencti')).toBe('OpenCTI')
    expect(kindLabel('taxii')).toBe('taxii')
  })

  it('words an age, and "never" for none', () => {
    expect(ago(NOW - 30, NOW)).toBe('just now')
    expect(ago(NOW - 600, NOW)).toBe('10 min ago')
    expect(ago(NOW - 3 * 86400, NOW)).toBe('3 d ago')
    expect(ago(null, NOW)).toBe('never')
  })

  it('reads a MISP threat level, and gives none for undefined', () => {
    expect(threatLevel('1')?.label).toBe('High')
    expect(threatLevel('3')?.label).toBe('Low')
    expect(threatLevel('4')).toBeNull()
    expect(threatLevel(undefined)).toBeNull()
  })
})
