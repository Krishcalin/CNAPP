import { describe, expect, it } from 'vitest'
import { byDataType, filterStores, filtersActive, NO_FILTERS, stateCounts, stateOf, type Store } from './dataStores'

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
    expect(stateCounts(ALL)).toEqual({ exposed: 2, unencrypted: 1, gap: 1, protected: 1 })
  })

  it('does not call a store unencrypted when it does not say so', () => {
    expect(stateOf(store({ encrypted: undefined as unknown as boolean }))).toBe('protected')
  })
})

describe('byDataType', () => {
  it('counts a store under each of its types, and an untyped one under Unknown', () => {
    const rows = byDataType(ALL)
    expect(rows.map((r) => [r.type, r.total])).toEqual([['PII', 4], ['PCI', 1], ['Unknown', 1]])
    expect(rows[0].counts).toEqual({ exposed: 2, unencrypted: 1, gap: 0, protected: 1 })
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
