import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import {
  EMPTY_GCP_FORM, gcpConnectBody, gcpFormProblems, gcpTerraformSnippet, keyAccount, type GcpForm,
} from './gcpOnboarding'

const EMAIL = 'overwatch-scanner@acme-sec.iam.gserviceaccount.com'
const AUD = '//iam.googleapis.com/projects/123456789012/locations/global/workloadIdentityPools/overwatch/providers/overwatch-hub'
const KEY = JSON.stringify({ type: 'service_account', client_email: EMAIL, private_key: 'NOT-A-KEY' })

const keyless = (over: Partial<GcpForm> = {}): GcpForm => ({
  ...EMPTY_GCP_FORM, rootId: '999999999999', serviceAccountEmail: EMAIL, audience: AUD, ...over,
})
const keyed = (over: Partial<GcpForm> = {}): GcpForm => ({
  ...keyless({ auth: 'service_account_key', audience: '', keyJson: KEY }), ...over,
})

describe('gcpFormProblems', () => {
  it('accepts a keyless organization connection', () => {
    expect(gcpFormProblems(keyless())).toEqual({})
  })
  it('takes a project by id or by number, and an organization or folder by number only', () => {
    expect(gcpFormProblems(keyless({ rootKind: 'project', rootId: 'acme-prod-1' }))).toEqual({})
    expect(gcpFormProblems(keyless({ rootKind: 'project', rootId: '123456789012' }))).toEqual({})
    expect(gcpFormProblems(keyless({ rootKind: 'folder', rootId: 'my-folder' })).rootId).toBeTruthy()
    expect(gcpFormProblems(keyless({ rootId: 'acme.example' })).rootId).toBeTruthy()
  })
  it('refuses an audience that is not a pool provider name', () => {
    for (const bad of ['', 'https:' + AUD, AUD + '/x', AUD.replace('123456789012', 'my-project')])
      expect(gcpFormProblems(keyless({ audience: bad })).audience, bad).toBeTruthy()
  })
  it('refuses an address that is not a service account', () => {
    expect(gcpFormProblems(keyless({ serviceAccountEmail: 'someone@example.com' })).serviceAccountEmail).toBeTruthy()
  })
  it('refuses a key for another account before it is ever sent', () => {
    const other = JSON.stringify({ type: 'service_account', client_email: 'x@other.iam.gserviceaccount.com' })
    expect(gcpFormProblems(keyed({ keyJson: other })).keyJson).toMatch(/another service account/)
    expect(gcpFormProblems(keyed({ keyJson: 'not json' })).keyJson).toBeTruthy()
    expect(gcpFormProblems(keyed())).toEqual({})
  })
  it('needs both halves of the Workspace opt-in, or neither', () => {
    expect(gcpFormProblems(keyed({ workspaceCustomerId: 'my_customer' })).workspaceAdminSubject).toBeTruthy()
    expect(gcpFormProblems(keyed({ workspaceAdminSubject: 'a@acme.example' })).workspaceCustomerId).toBeTruthy()
    expect(gcpFormProblems(keyed({ workspaceCustomerId: 'C01abcd23', workspaceAdminSubject: 'a@acme.example' }))).toEqual({})
  })
})

describe('keyAccount', () => {
  it('reads the account and nothing else', () => {
    expect(keyAccount(KEY)).toBe(EMAIL)
    expect(keyAccount(JSON.stringify({ type: 'authorized_user', client_email: EMAIL }))).toBeNull()
    expect(keyAccount('[]')).toBeNull()
    expect(keyAccount('')).toBeNull()
  })
})

describe('gcpConnectBody', () => {
  it('sends no key and no Workspace fields on a keyless connection', () => {
    const b = gcpConnectBody(keyless({ keyJson: KEY, workspaceCustomerId: 'my_customer', workspaceAdminSubject: 'a@b.c' }))
    expect(b).toEqual({
      root_scope_kind: 'org', root_scope_native_id: '999999999999', service_account_email: EMAIL,
      auth_method: 'workload_identity_federation', audience: AUD,
    })
  })
  it('sends the key and no audience on a key connection', () => {
    const b = gcpConnectBody(keyed({ audience: AUD, displayName: ' Acme ' }))
    expect(b.key_json).toBe(KEY)
    expect(b.audience).toBeUndefined()
    expect(b.display_name).toBe('Acme')
    expect(b.workspace_customer_id).toBeUndefined()
  })
})

describe('the hub agrees', () => {
  // The form mirrors the hub's rules; the hub's are the ones that count. These pin the
  // two to the same patterns, read from the hub's own source.
  const svc = fs.readFileSync(path.resolve(__dirname, '../../../hub/cnapp_service_onboarding.py'), 'utf8')
  const fed = fs.readFileSync(path.resolve(__dirname, '../../../hub/cnapp_federation.py'), 'utf8')
  const own = fs.readFileSync(path.resolve(__dirname, 'gcpOnboarding.ts'), 'utf8')
  it('on the service account pattern', () => {
    expect(svc).toContain('^[a-z0-9][a-z0-9.-]{2,62}@[a-z0-9.-]+\\.gserviceaccount\\.com$')
    expect(own).toContain('/^[a-z0-9][a-z0-9.-]{2,62}@[a-z0-9.-]+\\.gserviceaccount\\.com$/')
  })
  it('on the scope patterns', () => {
    expect(svc).toContain('\\d{6,20}|[a-z][a-z0-9-]{4,28}[a-z0-9]')
    expect(own).toContain('(\\d{6,20}|[a-z][a-z0-9-]{4,28}[a-z0-9])')
  })
  it('on the audience pattern', () => {
    expect(fed).toContain('workloadIdentityPools/"')
    expect(fed).toContain('[a-z0-9-]{4,32}/providers/[a-z0-9-]{4,32}$')
    expect(own).toContain('[a-z0-9-]{4,32}\\/providers\\/[a-z0-9-]{4,32}$/')
  })
})

describe('gcpTerraformSnippet', () => {
  it('names the module, the root and the two inputs that are never derived', () => {
    const tf = gcpTerraformSnippet({ rootKind: 'folder', rootId: '4455667788' })
    expect(tf).toContain('root_scope_kind      = "folder"')
    expect(tf).toContain('root_scope_native_id = "4455667788"')
    for (const name of ['hub_token_issuer', 'hub_token_subject', 'service_account_email', 'audience'])
      expect(tf).toContain(name)
    const vars = fs.readFileSync(path.resolve(__dirname, '../../../deploy/gcp/terraform/variables.tf'), 'utf8')
    const inputs = [...tf.split('output')[0].matchAll(/^ {2}(\w+)\s+=/gm)].map((m) => m[1]).filter((n) => n !== 'source')
    expect(inputs.length).toBeGreaterThan(3)
    for (const name of inputs) expect(vars, name).toContain(`variable "${name}"`)
  })
})
