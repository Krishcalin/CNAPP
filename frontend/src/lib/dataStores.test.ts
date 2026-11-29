import { describe, expect, it } from 'vitest'
import {
  byDataType, encryptionNotEstablished, encryptionOf, encryptionReason, encryptionText, filterStores,
  filtersActive, NO_ENCRYPTION_REASON, NO_FILTERS, STATE_LABEL, STATE_MEANING, STATE_ORDER, stateCounts,
  stateOf, basisText, publicOf, storeHeadline, storeIssues, storeTiles, type Store,
} from './dataStores'

function store(over: Partial<Store> = {}): Store {
  return {
    node_id: 'arn:aws:s3:::b', kind: 'S3Bucket', label: 'b', data_types: ['PII'],
    sensitivity_tier: 'restricted', classifier: 'tag', public: false, encrypted: true,
    reachable_from_internet: false, reader_count: 1, exposure_rank: 0, account: '1', ...over,
  }
}

const EXPOSED = store({ label: 'pub', node_id: 'a', public: true, exposure_rank: 2 })
const REACH = store({ label: 'reach', node_id: 'b', reachable_from_internet: true, encrypted: false, exposure_rank: 2 })
const PLAIN = store({ label: 'plain', node_id: 'c', encrypted: false, data_types: ['PCI', 'PII'] })
const GAP = store({ label: 'gap', node_id: 'd', data_types: [], kind: 'RDSInstance', account: '2' })
const OK = store({ label: 'ok', node_id: 'e', content_confirmed: true })
const ALL = [OK, GAP, PLAIN, REACH, EXPOSED]

describe('stateOf', () => {
  it('colours a store by its worst state: exposed, then unencrypted, then type unknown', () => {
    expect(ALL.map(stateOf)).toEqual(['protected', 'gap', 'unencrypted', 'exposed', 'exposed'])
    expect(stateCounts(ALL)).toEqual({ exposed: 2, unencrypted: 1, unverified: 0, gap: 1, unread: 0, protected: 1 })
  })

  it('does not call a store unencrypted when it does not say so, and not encrypted either', () => {
    // "protected" reads "Not exposed, encrypted, ...": a store that does not state its
    // encryption cannot be that, any more than it can be "unencrypted".
    expect(stateOf(store({ encrypted: undefined as unknown as boolean }))).toBe('unverified')
  })
})

// Review 2026-11-22, C-18: the hub sent `false` for "not known" and the store read
// "Unencrypted". It now sends `null` with `encrypted_reason`.
describe('encryption that is not established', () => {
  const WHY = 'The scan record of this store does not state whether it is encrypted at rest.'
  const UNKNOWN = store({ label: 'unk', node_id: 'u', encrypted: null, encrypted_reason: WHY })
  const BARE = store({ label: 'bare', node_id: 'v', encrypted: null })
  const WITH = [...ALL, UNKNOWN, BARE]

  it('is a third state: never Unencrypted, never encrypted', () => {
    expect(encryptionOf(UNKNOWN)).toBe('not_established')
    expect(encryptionOf(store({ encrypted: true }))).toBe('encrypted')
    expect(encryptionOf(store({ encrypted: false }))).toBe('unencrypted')
    expect(stateOf(UNKNOWN)).toBe('unverified')
    expect(STATE_LABEL[stateOf(UNKNOWN)]).toBe('Encryption not established')
    expect(STATE_LABEL[stateOf(UNKNOWN)]).not.toMatch(/unencrypted/i)
    expect(STATE_ORDER).toContain('unverified')
    expect(STATE_MEANING.protected).toMatch(/encrypted/)   // which is why unknown is not "protected"
  })

  it('carries its reason, and says so when the hub gave none: never a dash', () => {
    expect(encryptionReason(UNKNOWN)).toBe(WHY)
    expect(encryptionText(UNKNOWN)).toEqual({ label: 'Not established', reason: WHY })
    expect(encryptionReason(BARE)).toBe(NO_ENCRYPTION_REASON)
    expect(encryptionText(store({ encrypted: null, encrypted_reason: '  ' })).reason).toBe(NO_ENCRYPTION_REASON)
    for (const s of [UNKNOWN, BARE]) {
      const t = encryptionText(s)
      expect(t.label).not.toMatch(/^(No|Yes|-|—|–)?$/)
      expect(t.reason).toBeTruthy()
    }
    expect(encryptionText(store({ encrypted: true }))).toEqual({ label: 'Yes', reason: null })
    expect(encryptionText(store({ encrypted: false }))).toEqual({ label: 'No', reason: null })
  })

  it('is counted on its own, with each distinct reason once', () => {
    expect(stateCounts(WITH)).toEqual({ exposed: 2, unencrypted: 1, unverified: 2, gap: 1, unread: 0, protected: 1 })
    expect(encryptionNotEstablished(WITH)).toEqual({ count: 2, reasons: [WHY, NO_ENCRYPTION_REASON].sort() })
    expect(encryptionNotEstablished(ALL)).toEqual({ count: 0, reasons: [] })
    // an exposed store with unknown encryption is coloured exposed and still counted here
    const both = store({ public: true, encrypted: null, encrypted_reason: WHY })
    expect(stateOf(both)).toBe('exposed')
    expect(encryptionNotEstablished([both]).count).toBe(1)
  })

  it('is left out of the Unencrypted filter and has a filter of its own', () => {
    expect(filterStores(WITH, { ...NO_FILTERS, unencrypted: true }).map((s) => s.label)).toEqual(['reach', 'plain'])
    expect(filterStores(WITH, { ...NO_FILTERS, unverified: true }).map((s) => s.label)).toEqual(['bare', 'unk'])
    expect(filtersActive({ ...NO_FILTERS, unverified: true })).toBe(true)
    // ranked after the known-unencrypted stores and before the untyped ones
    expect(filterStores(WITH, NO_FILTERS).map((s) => s.label)).toEqual(['pub', 'reach', 'plain', 'bare', 'unk', 'gap', 'ok'])
  })
})

describe('byDataType', () => {
  it('counts a store under each of its types, and an untyped one under Unknown', () => {
    const rows = byDataType(ALL)
    expect(rows.map((r) => [r.type, r.total])).toEqual([['PII', 4], ['PCI', 1], ['Unknown', 1]])
    expect(rows[0].counts).toEqual({ exposed: 2, unencrypted: 1, unverified: 0, gap: 0, unread: 0, protected: 1 })
  })
})

describe('filterStores', () => {
  it('ranks the worst first when nothing is filtered', () => {
    expect(filterStores(ALL, NO_FILTERS).map((s) => s.label)).toEqual(['pub', 'reach', 'plain', 'gap', 'ok'])
  })

  it('filters compose', () => {
    expect(filterStores(ALL, { ...NO_FILTERS, exposed: true, unencrypted: true }).map((s) => s.label)).toEqual(['reach'])
    expect(filterStores(ALL, { ...NO_FILTERS, type: 'PCI' }).map((s) => s.label)).toEqual(['plain'])
    expect(filterStores(ALL, { ...NO_FILTERS, type: 'Unknown' }).map((s) => s.label)).toEqual(['gap'])
    expect(filterStores(ALL, { ...NO_FILTERS, gaps: true, kind: 'RDSInstance' }).map((s) => s.label)).toEqual(['gap'])
    expect(filterStores(ALL, { ...NO_FILTERS, verified: true }).map((s) => s.label)).toEqual(['ok'])
    expect(filterStores(ALL, { ...NO_FILTERS, q: 'rdsinstance' }).map((s) => s.label)).toEqual(['gap'])
  })

  it('knows when a filter is on', () => {
    expect(filtersActive(NO_FILTERS)).toBe(false)
    expect(filtersActive({ ...NO_FILTERS, q: '  ' })).toBe(false)
    expect(filtersActive({ ...NO_FILTERS, verified: true })).toBe(true)
  })
})

describe('what the scan did not record', () => {
  // the store behind the redesign: no encryption record and no public-access record
  const BARE = store({ label: 'bare', data_types: [], classifier: 'unclassified', sensitivity_tier: '', encrypted: false, encryption_known: false, public_known: false })

  it('is not called unencrypted, and not called not-public', () => {
    expect(encryptionOf(BARE)).toBe('not_established')
    expect(publicOf(BARE)).toBe('unknown')
    expect(storeIssues(BARE)).toEqual(['unverified', 'gap', 'unread'])
    expect(filterStores([BARE], { ...NO_FILTERS, unencrypted: true })).toEqual([])
  })

  it('is never "no issue found" just because nothing was read', () => {
    expect(stateOf(store({ encryption_known: false, encrypted: false }))).toBe('unverified')
    expect(stateOf(store({ encrypted: null }))).toBe('unverified')
    expect(stateOf(store({ public_known: false }))).toBe('unread')
  })

  it('still reads a recorded value as recorded, and an older hub as before', () => {
    expect(encryptionOf(store({ encrypted: false, encryption_known: true }))).toBe('unencrypted')
    expect(encryptionOf(store({ encrypted: false }))).toBe('unencrypted')     // no flag sent
    expect(publicOf(store({ public: true, public_known: false }))).toBe('public')
  })

  it('says so in its tiles and its sentence', () => {
    const tiles = Object.fromEntries(storeTiles(BARE).map((t) => [t.key, t]))
    expect(tiles.encryption).toMatchObject({ value: 'Not established', tone: 'unknown' })
    expect(tiles.exposure).toMatchObject({ value: 'Not recorded', tone: 'unknown' })
    expect(tiles.data).toMatchObject({ value: 'Not known', tone: 'unknown' })
    expect(storeHeadline(BARE)).toEqual({
      text: 'No attack path from the internet reaches this store, whether it is encrypted at rest is not established, and 1 role can read it. Which kind of data it holds is not known.',
      tone: 'unknown',
    })
  })
})

describe('the detail page', () => {
  it('lists every state that applies, not only the worst', () => {
    expect(storeIssues(store({ public: true, encrypted: false, data_types: [] }))).toEqual(['exposed', 'unencrypted', 'gap'])
    expect(storeIssues(store())).toEqual([])
  })

  it('says a clean store in one sentence and tones it ok', () => {
    expect(storeHeadline(store({ reader_count: 3 }))).toEqual({
      text: 'This store is not exposed to the internet, it is encrypted at rest, and 3 roles can read it.', tone: 'ok' })
    expect(storeHeadline(store({ reachable_from_internet: true })).tone).toBe('bad')
    expect(storeHeadline(store({ encrypted: false })).tone).toBe('warn')
  })

  it('words the read-access tile as grants to verify', () => {
    const t = storeTiles(store({ reader_count: 2 })).find((x) => x.key === 'readers')!
    expect(t.value).toBe('2 roles')
    expect(t.meaning).toMatch(/a grant to verify, not a confirmed read/)
    expect(storeTiles(store({ reader_count: 0 })).find((x) => x.key === 'readers')!.meaning).toMatch(/found no role/)
  })

  it('says what the sensitivity rests on', () => {
    expect(basisText(store({ crown_basis: 'tag', crown_tag: 'DataClassification=confidential' })))
      .toBe('A tag on the resource marks it sensitive (DataClassification=confidential). A tag is its owner’s statement; nothing read the contents.')
    expect(basisText(store({ crown_basis: 'macie', sensitivity_score: 92, data_categories: ['FINANCIAL_INFORMATION', 'CREDENTIALS'] })))
      .toBe('Amazon Macie classifies it as sensitive (sensitivity score 92), and its findings report financial information, credentials.')
    expect(basisText(store({ crown_basis: 'macie', sensitivity_score: 80, macie_findings: 'not_read' }))).toMatch(/could not be read/)
    // an older scan: the classifier is all there is to go on
    expect(basisText(store({ classifier: 'macie-auto' }))).toMatch(/^Amazon Macie classifies it as sensitive\./)
    expect(basisText(store({ classifier: 'unclassified' }))).toMatch(/did not record what that rests on/)
  })
})
