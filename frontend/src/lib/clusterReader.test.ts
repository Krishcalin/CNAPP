import { describe, it, expect } from 'vitest'
import { ORACLE_POLICY_FILE, READER_FILE, missingClusterReads, missingOracleGrants } from './clusterReader'

const detail = `cluster 6f1d, eks v1.30: the token cannot list services, list ingresses.networking.k8s.io; apply ${READER_FILE}`

describe('missingClusterReads', () => {
  it('names the reads a stale reader role is missing', () => {
    expect(missingClusterReads({ provider: 'kubernetes', health: 'degraded', health_detail: detail }))
      .toEqual(['services', 'ingresses.networking.k8s.io'])
  })

  it('is null for another cloud, a healthy cluster, or another problem', () => {
    expect(missingClusterReads({ provider: 'azure', health: 'degraded', health_detail: detail })).toBeNull()
    expect(missingClusterReads({ provider: 'kubernetes', health: 'healthy', health_detail: null })).toBeNull()
    expect(missingClusterReads({ provider: 'kubernetes', health: 'degraded',
      health_detail: 'cluster 6f1d: these reads failed: pods (timeout)' })).toBeNull()
  })

  it('reads the grants an Oracle Cloud tenancy is missing', () => {
    const detail = `the key cannot read public-ips, inspect dns-zones; apply the policy in ${ORACLE_POLICY_FILE}`
    expect(missingOracleGrants({ provider: 'oracle', health: 'degraded', health_detail: detail }))
      .toEqual(['read public-ips', 'inspect dns-zones'])
    expect(missingOracleGrants({ provider: 'kubernetes', health: 'degraded', health_detail: detail })).toBeNull()
    expect(missingOracleGrants({ provider: 'oracle', health: 'healthy', health_detail: '3 compartment(s) visible' })).toBeNull()
  })

  it('still flags the role when the wording around the reads changes', () => {
    expect(missingClusterReads({ provider: 'kubernetes', health: 'degraded',
      health_detail: `re-apply ${READER_FILE}` })).toEqual([])
  })
})
