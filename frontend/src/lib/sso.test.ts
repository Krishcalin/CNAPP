import { describe, it, expect } from 'vitest'
import {
  SSO_ERROR_MESSAGES, ssoErrorMessage, safeReturnTo, ssoLoginHref, redirectUriFor,
  validateIdpForm, type IdpForm,
} from './sso'

describe('ssoErrorMessage', () => {
  it('renders our sentence for a known code', () => {
    expect(ssoErrorMessage('unmapped')).toBe(SSO_ERROR_MESSAGES.unmapped)
  })

  it('never echoes an unknown value back into the page', () => {
    const evil = '<img src=x onerror=alert(1)>'
    const msg = ssoErrorMessage(evil)
    expect(msg).not.toContain(evil)
    expect(msg).toMatch(/did not complete/)
    expect(ssoErrorMessage('__proto__')).not.toBeUndefined()
    expect(ssoErrorMessage('constructor')).toMatch(/did not complete/)
  })

  it('is null when there is no error', () => {
    expect(ssoErrorMessage(null)).toBeNull()
    expect(ssoErrorMessage('')).toBeNull()
  })
})

describe('safeReturnTo', () => {
  it.each([
    '//evil.example', '/\\evil.example', 'https://evil.example', 'javascript:alert(1)',
    '/api/admin/sso/idps', '/login', '/login?x=1', '/\tx', '', 'x'.repeat(600),
  ])('refuses %s', (v) => {
    expect(safeReturnTo(v)).toBe('/')
  })

  it('keeps a console path and its query', () => {
    expect(safeReturnTo('/findings?sev=HIGH')).toBe('/findings?sev=HIGH')
    expect(safeReturnTo('/attack-paths#x')).toBe('/attack-paths')
  })
})

describe('links', () => {
  it('builds the login navigation with an encoded, safe return_to', () => {
    expect(ssoLoginHref('/api', 'okta', '/findings?a=1&b=2'))
      .toBe('/api/auth/sso/okta/login?return_to=%2Ffindings%3Fa%3D1%26b%3D2')
    expect(ssoLoginHref('/api', 'okta', '//evil.example')).toBe('/api/auth/sso/okta/login?return_to=%2F')
  })

  it('derives the redirect URI to register at the provider', () => {
    expect(redirectUriFor('https://hub.corp/', '/api', 'okta'))
      .toBe('https://hub.corp/api/auth/sso/okta/callback')
  })
})

describe('validateIdpForm', () => {
  const good: IdpForm = {
    idp_id: 'okta', display_name: 'Okta', issuer: 'https://corp.okta.com/oauth2/default',
    client_id: 'abc', client_secret: 'twelve-chars', scopes: 'profile email groups',
    redirect_uri: 'https://hub.corp/api/auth/sso/okta/callback', groups_claim: 'groups',
    allowed_algs: ['RS256'], token_auth_method: 'client_secret_basic',
  }

  it('accepts a complete form', () => {
    expect(validateIdpForm(good, { isNew: true })).toEqual({})
  })

  it('names each problem', () => {
    const errs = validateIdpForm({
      ...good, idp_id: 'Bad_Id', issuer: 'http://x', client_secret: '', groups_claim: 'preferred_username',
      allowed_algs: [], redirect_uri: 'https://hub.corp/elsewhere',
    }, { isNew: true })
    expect(Object.keys(errs).sort()).toEqual(
      ['allowed_algs', 'client_secret', 'groups_claim', 'idp_id', 'issuer', 'redirect_uri'])
  })

  it('lets an edit keep the stored secret', () => {
    expect(validateIdpForm({ ...good, client_secret: '' }, { isNew: false })).toEqual({})
  })
})
