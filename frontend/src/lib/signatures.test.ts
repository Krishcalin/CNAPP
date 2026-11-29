import { describe, it, expect } from 'vitest'
import { failedSources, noSignaturesNote, offlineBundleNote } from './signatures'

describe('noSignaturesNote (CB-18)', () => {
  it('says no CVE is being matched when the hub holds no record', () => {
    expect(noSignaturesNote({ has_signatures: false, record_count: 0 })).toMatch(/^No signatures are loaded: no CVE is being matched/)
    // a bundle held with no vulnerability record (only KEV fetched) matches nothing either
    expect(noSignaturesNote({ has_signatures: true, record_count: 0 })).toMatch(/not a clean result/)
  })

  it('is silent when records are loaded', () => {
    expect(noSignaturesNote({ has_signatures: true, record_count: 12 })).toBeNull()
  })
})

describe('failedSources (CB-18)', () => {
  it('names each source the update could not fetch, with the reason', () => {
    expect(failedSources({ sources: [
      { name: 'kev', ok: true, detail: 'fetched', bytes: 1 },
      { name: 'osv:Debian', ok: false, detail: 'timed out', bytes: 0 },
      { name: 'epss', ok: false, detail: '', bytes: 0 },
    ] })).toEqual(['osv:Debian (timed out)', 'epss'])
    expect(failedSources({ sources: [] })).toEqual([])
  })
})

describe('offlineBundleNote (CB-1, CB-18)', () => {
  const b = { path: '/data/feed.json', loaded: false, signed: false, error: null, ignored: null }
  it('says how to load one when the setting is absent', () => {
    const n = offlineBundleNote({ enabled: false, offline_bundle: null })
    expect(n.text).toMatch(/^Not set\./)
    expect(n.text).toMatch(/CNAPP_VULN_DB/)
  })
  it('reports a bundle that did not load as an error with the reason', () => {
    const n = offlineBundleNote({ enabled: false, offline_bundle: { ...b, error: 'feed.json.sig is missing' } })
    expect(n.tone).toBe('crit')
    expect(n.text).toBe('/data/feed.json was not loaded: feed.json.sig is missing. The hub holds no signature from it.')
  })
  it('says whether a loaded bundle was verified', () => {
    expect(offlineBundleNote({ enabled: false, offline_bundle: { ...b, loaded: true, signed: true } }).text).toMatch(/signature verified/)
    expect(offlineBundleNote({ enabled: false, offline_bundle: { ...b, loaded: true } }).text).toMatch(/not signature-checked/)
  })
  it('says when live fetch makes the hub ignore it', () => {
    expect(offlineBundleNote({ enabled: true, offline_bundle: { ...b, ignored: 'live fetch is on' } }).text).toBe('/data/feed.json is not in use: live fetch is on.')
  })
})
