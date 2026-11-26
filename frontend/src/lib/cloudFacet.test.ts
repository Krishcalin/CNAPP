import { describe, it, expect } from 'vitest'
import { byProvider, cloudFacets, rowProvider } from './cloudFacet'
import type { CloudRollup } from '../api/types'

const roll = (provider: string, scopes: number, covered: number): CloudRollup => ({
  provider, scopes, scanned: covered, covered,
  summary: { PASS: 0, FAIL: 0, WARN: 0, INFO: 0 },
  severity_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 },
  attack_paths: 0, critical_attack_paths: 0, coverage_incomplete: 0, posture_score: null,
  crown_jewels_at_risk: 0, scopes_by_posture: [], scopes_by_posture_total: 0, scopes_by_posture_truncated: false,
} as unknown as CloudRollup)

const AZ = 'azure.sub.0b1f6471-1bf0-4dda-aec3-111122223333'
const rows = [
  { account: '111111111111' },                                  // an AWS v1 row: account only
  { account: '111111111111', provider: 'aws', scope_uid: '111111111111' },
  { account: AZ, provider: 'azure', scope_uid: AZ },
]

describe('rowProvider', () => {
  it('reads the row, or the cloud its id names', () => {
    expect(rows.map(rowProvider)).toEqual(['aws', 'aws', 'azure'])
    expect(rowProvider({ account: 'k8s.cluster.abc' })).toBe('kubernetes')
  })
})

describe('cloudFacets', () => {
  it('lists every cloud in the hub order with its count', () => {
    const f = cloudFacets(rows, [roll('aws', 1, 1), roll('azure', 2, 2)])
    expect(f.map((x) => [x.provider, x.items, x.note])).toEqual([['aws', 2, null], ['azure', 1, null]])
  })

  it('a cloud with no findings because nothing was scanned says so, never reads as clean', () => {
    const f = cloudFacets(rows, [roll('aws', 1, 1), roll('azure', 2, 2), roll('gcp', 3, 0), roll('kubernetes', 1, 0)])
    expect(f.find((x) => x.provider === 'gcp')).toMatchObject({ items: 0, note: 'no scope of 3 scanned yet' })
    expect(f.find((x) => x.provider === 'kubernetes')?.note).toBe('no scope scanned yet')
    const partial = cloudFacets(rows, [roll('azure', 3, 1)])
    expect(partial.find((x) => x.provider === 'azure')?.note).toBe('2 of 3 scopes not scanned')
  })

  it('says when the coverage could not be read rather than showing none', () => {
    expect(cloudFacets(rows, null)[0].note).toBe('scan coverage could not be read')
  })
})

describe('byProvider', () => {
  it('narrows to one cloud, or keeps every row', () => {
    expect(byProvider(rows, 'azure')).toHaveLength(1)
    expect(byProvider(rows, null)).toHaveLength(3)
  })
})
