import { describe, expect, it } from 'vitest'
import {
  CONSENT_TTL_SECONDS, DEFAULT_WORKSPACE, connectionTone, explainCompletion, forgetConsent,
  isConsentUrl, parseConsentReturn, peekConsent, readerGrantCommands, rememberConsent, takeConsent,
  terraformSnippet,
  workspaceChoices, type KeyValueStore, type PendingConsent,
} from './azureOnboarding'

function memoryStore(): KeyValueStore & { data: Map<string, string> } {
  const data = new Map<string, string>()
  return {
    data,
    getItem: (k) => data.get(k) ?? null,
    setItem: (k, v) => { data.set(k, v) },
    removeItem: (k) => { data.delete(k) },
  }
}

const pending = (state: string, startedAt: number, workspace = 'ws-a'): PendingConsent =>
  ({ state, workspace, environment: 'public', startedAt })

describe('the workspace a consent is started in', () => {
  it('prefers a workspace the user administers', () => {
    expect(workspaceChoices({ memberships: { 'ws-b': 'auditor', 'ws-a': 'admin' } }))
      .toEqual({ options: ['ws-a', 'ws-b'], initial: 'ws-a' })
  })
  it('gives a platform admin with no memberships the default workspace', () => {
    expect(workspaceChoices({ is_superadmin: true, memberships: {} }))
      .toEqual({ options: [DEFAULT_WORKSPACE], initial: DEFAULT_WORKSPACE })
  })
  it('falls back to the default workspace when the user is unknown', () => {
    expect(workspaceChoices(null).initial).toBe(DEFAULT_WORKSPACE)
  })
  it('offers a platform admin the default workspace beside their own', () => {
    expect(workspaceChoices({ is_superadmin: true, memberships: { 'ws-a': 'admin' } }).options)
      .toEqual(['ws-a', DEFAULT_WORKSPACE])
  })
})

describe('remembering a consent across the trip to Microsoft', () => {
  it('returns the workspace the consent was started in, once', () => {
    const s = memoryStore()
    rememberConsent(s, pending('st-1', 1000), 1000)
    expect(takeConsent(s, 'st-1', 1100)?.workspace).toBe('ws-a')
    expect(takeConsent(s, 'st-1', 1100)).toBeNull()
    expect(s.data.size).toBe(0)
  })
  it('can be read twice before it is forgotten (a render may run twice)', () => {
    const s = memoryStore()
    rememberConsent(s, pending('st-1', 1000), 1000)
    expect(peekConsent(s, 'st-1', 1000)?.workspace).toBe('ws-a')
    expect(peekConsent(s, 'st-1', 1000)?.workspace).toBe('ws-a')
    forgetConsent(s, 'st-1')
    expect(peekConsent(s, 'st-1', 1000)).toBeNull()
    expect(() => forgetConsent(s, 'st-1')).not.toThrow()
  })
  it('knows nothing of a state this browser did not start', () => {
    const s = memoryStore()
    rememberConsent(s, pending('mine', 1000), 1000)
    expect(takeConsent(s, 'theirs', 1000)).toBeNull()
    expect(takeConsent(s, 'mine', 1000)).not.toBeNull()
  })
  it('forgets a consent once the hub would have expired it', () => {
    const s = memoryStore()
    rememberConsent(s, pending('st-1', 1000), 1000)
    expect(takeConsent(s, 'st-1', 1000 + CONSENT_TTL_SECONDS + 1)).toBeNull()
  })
  it('drops expired entries when a new one is remembered', () => {
    const s = memoryStore()
    rememberConsent(s, pending('old', 1000), 1000)
    rememberConsent(s, pending('new', 5000), 5000)
    expect(Object.keys(JSON.parse(s.data.get('ow.azureConsent')!))).toEqual(['new'])
  })
  it('survives storage that refuses or holds junk', () => {
    const refusing: KeyValueStore = {
      getItem: () => { throw new Error('denied') },
      setItem: () => { throw new Error('denied') },
      removeItem: () => { throw new Error('denied') },
    }
    expect(() => rememberConsent(refusing, pending('st', 1), 1)).not.toThrow()
    expect(takeConsent(refusing, 'st', 1)).toBeNull()
    const junk = memoryStore()
    junk.setItem('ow.azureConsent', '{not json')
    expect(takeConsent(junk, 'st', 1)).toBeNull()
  })
})

describe('leaving for Microsoft', () => {
  const url = (host: string, path: string, state: string) =>
    `https://${host}${path}?client_id=c&scope=s&redirect_uri=r&state=${state}`
  it('follows the admin-consent link for this state', () => {
    expect(isConsentUrl(url('login.microsoftonline.com', '/organizations/v2.0/adminconsent', 'abc'), 'abc')).toBe(true)
    expect(isConsentUrl(url('login.microsoftonline.us', '/organizations/v2.0/adminconsent', 'abc'), 'abc')).toBe(true)
  })
  it('refuses a link for another state, another path, or plain http', () => {
    expect(isConsentUrl(url('login.microsoftonline.com', '/organizations/v2.0/adminconsent', 'x'), 'abc')).toBe(false)
    expect(isConsentUrl(url('login.microsoftonline.com', '/organizations/oauth2/v2.0/authorize', 'abc'), 'abc')).toBe(false)
    expect(isConsentUrl('http://login.microsoftonline.com/organizations/v2.0/adminconsent?state=abc', 'abc')).toBe(false)
    expect(isConsentUrl('javascript:alert(1)', 'abc')).toBe(false)
    expect(isConsentUrl('not a url', 'abc')).toBe(false)
  })
})

describe('coming back from Microsoft', () => {
  it('reads a consent', () => {
    expect(parseConsentReturn('?admin_consent=True&tenant=0c5e8f3a&state=st-1&scope=x')).toEqual({
      state: 'st-1', tenant: '0c5e8f3a', adminConsent: 'True', error: '', errorDescription: '',
    })
  })
  it('reads a refusal', () => {
    const r = parseConsentReturn('?error=access_denied&error_description=AADSTS65004%3A+declined&state=st-1')
    expect(r?.error).toBe('access_denied')
    expect(r?.errorDescription).toBe('AADSTS65004: declined')
  })
  it('is nothing without a state', () => {
    expect(parseConsentReturn('?tenant=x&admin_consent=True')).toBeNull()
    expect(parseConsentReturn('')).toBeNull()
  })
  it('bounds what it keeps of an error description', () => {
    expect(parseConsentReturn(`?state=s&error=e&error_description=${'a'.repeat(2000)}`)!.errorDescription)
      .toHaveLength(500)
  })
})

describe('explaining a refused completion', () => {
  it.each([
    [404, '', 'not started from this workspace'],
    [409, 'this consent request has already been used', 'already been used'],
    [409, 'scope azure.tenant.x is already connected', 'already connected'],
    [410, '', 'expired'],
    [403, '', 'admin'],
    [501, '', 'not enabled'],
    [400, 'the administrator did not consent', 'not connected'],
  ])('%i %s', (status, detail, says) => {
    expect(explainCompletion(status, detail).title).toContain(says)
  })
})

describe("a connection's state", () => {
  it('puts the trust before the last attempt', () => {
    expect(connectionTone({ status: 'denied', health: 'unauthorized' }).label).toBe('Wrong tenant')
    expect(connectionTone({ status: 'disabled', health: 'healthy' }).label).toBe('Disabled')
    expect(connectionTone({ status: 'active', health: 'healthy' }).tone).toBe('ok')
    expect(connectionTone({ status: 'pending', health: 'degraded' }).tone).toBe('warn')
  })
  it('says a new connection has not been validated', () => {
    expect(connectionTone({ status: 'pending', health: 'unknown' }).label).toBe('Not validated')
  })
})

describe('granting Reader', () => {
  const TENANT = '0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55'
  const APP = '5f1c3e2a-9b47-4d1e-8c0a-6e2f7b9d4a13'
  it('targets the right cloud and the Tenant Root Group', () => {
    const [cloud, login, grant] = readerGrantCommands('usgov', TENANT, APP)
    expect(cloud).toBe('az cloud set --name AzureUSGovernment')
    expect(login).toBe(`az login --tenant ${TENANT}`)
    expect(grant).toContain(`az ad sp show --id ${APP}`)
    expect(grant).toContain('--role Reader')
    expect(grant).toContain(`--scope /providers/Microsoft.Management/managementGroups/${TENANT}`)
  })
  it('grants nothing but Reader', () => {
    const all = readerGrantCommands('public', TENANT, APP).join('\n')
    expect(all).not.toMatch(/Owner|Contributor|Administrator/)
  })
  it('points Terraform at the module and the app', () => {
    expect(terraformSnippet(APP)).toContain('//deploy/azure/terraform')
    expect(terraformSnippet(APP)).toContain(`overwatch_client_id = "${APP}"`)
  })
})
