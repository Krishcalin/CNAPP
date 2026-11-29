import { describe, it, expect } from 'vitest'
import { EMPTY_ORACLE_FORM, oracleConnectBody, oracleFormProblems, oraclePolicySnippet, type OracleForm } from './oracleOnboarding'

const PEM = '-----BEGIN PRIVATE KEY-----\nNOT-A-REAL-KEY\n-----END PRIVATE KEY-----\n'
const good = (over: Partial<OracleForm> = {}): OracleForm => ({
  ...EMPTY_ORACLE_FORM, tenancy: 'ocid1.tenancy.oc1..aaaaaaaatenancy0001',
  user: 'ocid1.user.oc1..aaaaaaaascanner', fingerprint: Array(16).fill('AB').join(':'),
  region: 'us-ashburn-1', privateKey: PEM, ...over,
})

describe('oracleFormProblems', () => {
  it('accepts a complete API-key form', () => {
    expect(oracleFormProblems(good())).toEqual({})
  })

  it('names each field the hub would refuse', () => {
    const p = oracleFormProblems(good({
      tenancy: 'ocid1.compartment.oc1..aaaa', user: 'alice', fingerprint: 'nope',
      region: 'evil.com/x', privateKey: '-----BEGIN ENCRYPTED PRIVATE KEY-----\nx\n',
    }))
    expect(Object.keys(p).sort()).toEqual(['fingerprint', 'privateKey', 'region', 'tenancy', 'user'])
    expect(p.privateKey).toMatch(/passphrase/)
  })
})

describe('oracleConnectBody', () => {
  it('sends the fields the hub reads, the fingerprint in lower case', () => {
    const b = oracleConnectBody(good())
    expect(b.fingerprint).toBe(Array(16).fill('ab').join(':'))
    expect(b.environment).toBe('oc1')
    expect(Object.keys(b).sort()).toEqual(['display_name', 'environment', 'fingerprint',
      'private_key_pem', 'region', 'tenancy_ocid', 'user_ocid'])
  })
})

describe('oraclePolicySnippet', () => {
  it('lists every grant the scan reads with', () => {
    const s = oraclePolicySnippet()
    for (const g of ['inspect compartments', 'inspect users', 'read users', 'inspect tenancies',
      'inspect security-lists', 'inspect buckets', 'read buckets', 'inspect cloud-guard-config',
      'read public-ips', 'inspect private-ips', 'inspect dns-zones', 'read dns-zones',
      'read dns-records', 'inspect policies', 'inspect dynamic-groups', 'inspect groups',
      'read instances', 'inspect instances', 'inspect subnets', 'inspect route-tables',
      'inspect internet-gateways', 'inspect vnic-attachments', 'inspect vnics']) {
      expect(s).toContain(`Allow group monitorcloud-readers to ${g} in tenancy`)
    }
    expect(s.split('\n')).toHaveLength(23)
  })
})
