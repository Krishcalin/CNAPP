import { describe, it, expect } from 'vitest'
import { EMPTY_K8S_FORM, k8sConnectBody, k8sFormProblems, type K8sForm } from './k8sOnboarding'

const PEM = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n'
const good = (over: Partial<K8sForm> = {}): K8sForm => ({
  ...EMPTY_K8S_FORM, apiServer: 'https://10.0.0.1:6443', caData: PEM, token: 'eyJhbGciOi.x.y', ...over,
})

describe('k8sFormProblems', () => {
  it('accepts a complete form, with the CA as PEM or as kubeconfig base64', () => {
    expect(k8sFormProblems(good())).toEqual({})
    expect(k8sFormProblems(good({ caData: 'LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t' }))).toEqual({})
  })

  it('refuses an address the hub would refuse', () => {
    expect(k8sFormProblems(good({ apiServer: 'http://10.0.0.1:6443' })).apiServer).toMatch(/https/)
    expect(k8sFormProblems(good({ apiServer: 'not a url' })).apiServer).toMatch(/address/)
    expect(k8sFormProblems(good({ apiServer: 'https://u:p@k8s.example.com' })).apiServer).toMatch(/credentials/)
    expect(k8sFormProblems(good({ apiServer: 'https://k8s.example.com/?x=1' })).apiServer).toMatch(/query/)
    expect(k8sFormProblems(good({ apiServer: 'https://rancher.example.com/k8s/clusters/c-1' })).apiServer).toBeUndefined()
  })

  it('refuses a missing or cut-short CA and a missing token', () => {
    expect(k8sFormProblems(good({ caData: '' })).caData).toBeDefined()
    expect(k8sFormProblems(good({ caData: '-----BEGIN CERTIFICATE-----\nMIIB' })).caData).toMatch(/cut short/)
    expect(k8sFormProblems(good({ caData: 'not base64 !!' })).caData).toBeDefined()
    expect(k8sFormProblems(good({ token: '  ' })).token).toBeDefined()
  })
})

describe('k8sConnectBody', () => {
  it('trims, drops a trailing slash, and names the fields the hub reads', () => {
    expect(k8sConnectBody(good({ apiServer: ' https://k8s.example.com:6443/ ', token: ' t ', displayName: ' prod ' })))
      .toEqual({ api_server: 'https://k8s.example.com:6443', ca_data: PEM.trim(), token: 't', display_name: 'prod' })
  })
})
