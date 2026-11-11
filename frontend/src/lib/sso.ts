/**
 * Single sign-on, the console's half (P0.3). Pure: no fetch, no DOM.
 *
 * THE ERROR VOCABULARY IS THE HUB'S. A sign-in that fails lands on
 * `/login?sso_error=<code>`, and the code is one of `cnapp_sso.ERROR_MESSAGES` —
 * `tests/test_sso.py::test_the_console_explains_every_error_code` holds this map and
 * that one together. Anything else in the URL is ignored, never rendered: the
 * parameter is attacker-controllable, so the page shows OUR sentence for a code we
 * know, or a generic one.
 *
 * RETURN_TO IS CHECKED ON BOTH SIDES. The hub refuses anything that is not a path on
 * this site; `safeReturnTo` mirrors that rule so the console never even asks for one.
 */
import { pathSegment } from './urlpath'

export const SSO_ERROR_MESSAGES: Record<string, string> = {
  sso_unavailable: 'That sign-in option is not available. Ask an administrator.',
  idp_unavailable: 'The identity provider could not be reached. Try again shortly.',
  idp_misconfigured: "The identity provider's configuration was refused. Ask an administrator to test it.",
  idp_host_refused: "The identity provider's address is not allowed from this hub. Ask an administrator.",
  idp_secret_unavailable: "This hub could not read the identity provider's client secret. Ask an administrator.",
  state_invalid: 'That sign-in link has expired or was already used. Start again.',
  idp_error: 'The identity provider did not sign you in.',
  token_exchange_failed: 'The identity provider refused to complete the sign-in.',
  token_invalid: "The identity provider's answer failed verification.",
  crypto_unavailable: 'This hub cannot verify signatures. Ask an administrator.',
  unmapped: 'Your account is not mapped to any workspace here. Ask an administrator to map one of your groups.',
  groups_overage: 'Your account belongs to too many groups for the identity provider to list them in the token. Ask an administrator to filter the groups claim or map an app role.',
  account_disabled: 'Your account here is disabled.',
  account_conflict: 'Your identity conflicts with an existing account. Ask an administrator.',
  busy: 'Too many sign-ins are in progress. Try again shortly.',
}

const GENERIC = 'Single sign-on did not complete. Try again, or ask an administrator.'

/** The sentence for a `?sso_error=` value. Never echoes the value itself. */
export function ssoErrorMessage(code: string | null | undefined): string | null {
  if (code == null || code === '') return null
  return Object.prototype.hasOwnProperty.call(SSO_ERROR_MESSAGES, code)
    ? SSO_ERROR_MESSAGES[code] : GENERIC
}

/** A path on this console, or `/`. The hub applies the same rule (cnapp_oidc.safe_return_to). */
export function safeReturnTo(value: string | null | undefined): string {
  if (typeof value !== 'string' || value === '' || value.length > 512) return '/'
  if (!/^[\x21-\x7e]+$/.test(value) || value.includes('\\')) return '/'
  if (!value.startsWith('/') || value.startsWith('//')) return '/'
  const path = value.split(/[?#]/)[0]
  if (path === '/api' || path.startsWith('/api/') || path === '/login' || path.startsWith('/login/')) return '/'
  return value.split('#')[0]
}

/** Where the "Sign in with …" button goes. A full navigation, not a fetch: the hub
 *  answers with a redirect to the identity provider. */
export function ssoLoginHref(apiBase: string, idpId: string, returnTo?: string | null): string {
  const q = new URLSearchParams({ return_to: safeReturnTo(returnTo) })
  return `${apiBase}/auth/sso/${pathSegment(idpId)}/login?${q.toString()}`
}

/** The redirect URI to register at the identity provider for this hub. */
export function redirectUriFor(origin: string, apiBase: string, idpId: string): string {
  return `${origin.replace(/\/+$/, '')}${apiBase}/auth/sso/${idpId}/callback`
}

export const ASSIGNABLE_ROLES = ['auditor', 'ingest', 'analyst', 'admin'] as const

/** Claims a user can edit at most providers. The hub refuses them as mapping keys;
 *  the form says so before the request. */
export const UNMAPPABLE_CLAIMS = new Set([
  'preferred_username', 'upn', 'unique_name', 'name', 'given_name', 'family_name',
  'middle_name', 'nickname', 'email_verified',
])

export interface IdpForm {
  idp_id: string
  display_name: string
  issuer: string
  client_id: string
  client_secret: string
  redirect_uri: string
  scopes: string
  groups_claim: string
  allowed_algs: string[]
  token_auth_method: 'client_secret_basic' | 'client_secret_post'
}

/** Field -> problem, for what the console can tell before asking the hub. The hub
 *  re-checks everything; this only saves a round trip. */
export function validateIdpForm(f: IdpForm, { isNew }: { isNew: boolean }): Record<string, string> {
  const out: Record<string, string> = {}
  if (!/^[a-z0-9][a-z0-9-]{0,31}$/.test(f.idp_id)) out.idp_id = 'Lowercase letters, digits and hyphens (1-32).'
  if (!/^https:\/\/[^/\s?#@]+(\/[^\s?#]*)?$/.test(f.issuer)) out.issuer = 'The issuer is an https URL with no query.'
  if (!/^[\x21-\x7e]{1,256}$/.test(f.client_id)) out.client_id = 'Required.'
  if (isNew && f.client_secret.length < 8) out.client_secret = 'At least 8 characters.'
  if (!isNew && f.client_secret !== '' && f.client_secret.length < 8) out.client_secret = 'At least 8 characters, or leave empty to keep the stored one.'
  if (!f.redirect_uri.endsWith(`/auth/sso/${f.idp_id}/callback`)) {
    out.redirect_uri = `Must end with /auth/sso/${f.idp_id || '<id>'}/callback.`
  }
  if (UNMAPPABLE_CLAIMS.has(f.groups_claim) || !/^[\x21-\x7e]{1,128}$/.test(f.groups_claim)) {
    out.groups_claim = 'Name a groups or roles claim; this one can be edited by the user.'
  }
  if (f.allowed_algs.length === 0 || f.allowed_algs.some((a) => a !== 'RS256' && a !== 'ES256')) {
    out.allowed_algs = 'Choose RS256, ES256 or both.'
  }
  return out
}
