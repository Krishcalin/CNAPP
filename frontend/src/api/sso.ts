/**
 * Single sign-on: the public provider list the sign-in page reads, and the
 * platform-superadmin configuration API.
 *
 * NO SAMPLE FALLBACK, for the reason api/connections.ts gives: sign-in configuration
 * decides who gets in, and a form that "worked" against a fixture is the worst thing
 * to demo. In sample mode the screen says a hub is needed and calls nothing here.
 *
 * SECRETS ARE WRITE-ONLY. A client secret is sent once; the hub stores a reference and
 * only ever answers whether one is set (`client_secret_configured`).
 */
import { DATA_MODE } from './client'
import { safePath } from '../lib/urlpath'

const API_BASE = (import.meta.env.VITE_API_BASE as string) ?? '/api'
export const SSO_API_BASE = API_BASE
export const LIVE = DATA_MODE === 'live'

export class SsoApiError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.name = 'SsoApiError'
    this.status = status
  }
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  if (!LIVE) throw new SsoApiError(0, 'Single sign-on is configured on a live hub; this console is showing sample data.')
  const r = await fetch(`${API_BASE}${path}`, {
    credentials: 'same-origin',
    ...init,
    headers: { Accept: 'application/json', 'Content-Type': 'application/json' },
  })
  if (!r.ok) {
    let message = `${r.status} ${r.statusText}`
    try {
      const d = (await r.json()).detail
      if (typeof d === 'string') message = d
      else if (d && typeof d.message === 'string') message = d.message
    } catch { /* keep the status line */ }
    throw new SsoApiError(r.status, message)
  }
  if (r.status === 204) return undefined as T
  return (await r.json()) as T
}

export interface SsoProviders {
  providers: { idp_id: string; display_name: string }[]
  /** 'break_glass_only' when single sign-on is required for everyone else. */
  password_login: 'all' | 'break_glass_only'
}

/** Public. A hub without SSO routes (or an older one) answers 404: no providers. */
export async function ssoProviders(): Promise<SsoProviders> {
  const none: SsoProviders = { providers: [], password_login: 'all' }
  if (!LIVE) return none
  try {
    const r = await fetch(`${API_BASE}/auth/sso/providers`, { headers: { Accept: 'application/json' } })
    if (!r.ok) return none
    return (await r.json()) as SsoProviders
  } catch {
    return none
  }
}

export interface Idp {
  idp_id: string
  protocol: 'oidc'
  display_name: string
  issuer: string
  client_id: string
  token_auth_method: 'client_secret_basic' | 'client_secret_post'
  redirect_uri: string
  scopes: string
  groups_claim: string
  allowed_algs: string[]
  clock_skew_seconds: number
  enabled: boolean
  client_secret_configured: boolean
  created_by: string | null
  updated_at: number
}

export interface Mapping {
  mapping_id: number
  idp_id: string
  claim: string
  value: string
  workspace_id: string
  role: string
  /** Visibility groups (P0.4) the mapping restricts the people it signs in to; empty
   *  is the whole workspace. Groups of the mapping's own workspace only. */
  group_ids?: string[]
}

export interface SsoPolicy {
  sso_required: boolean
  break_glass: string[]
  updated_by: string | null
  updated_at: number | null
}

export interface IdpTest {
  issuer: string
  authorization_endpoint: string
  token_endpoint: string
  jwks_uri: string
  hosts: string[]
  signing_keys: number
}

export const sso = {
  listIdps: () => call<Idp[]>('/admin/sso/idps'),
  putIdp: (idpId: string, body: Record<string, unknown>) =>
    call<Idp>(safePath`/admin/sso/idps/${idpId}`, { method: 'PUT', body: JSON.stringify(body) }),
  setEnabled: (idpId: string, enabled: boolean) =>
    call<Idp>(safePath`/admin/sso/idps/${idpId}/enabled`, { method: 'POST', body: JSON.stringify({ enabled }) }),
  testIdp: (idpId: string) => call<IdpTest>(safePath`/admin/sso/idps/${idpId}/test`, { method: 'POST' }),
  deleteIdp: (idpId: string) => call<void>(safePath`/admin/sso/idps/${idpId}`, { method: 'DELETE' }),
  listMappings: (idpId: string) => call<Mapping[]>(safePath`/admin/sso/idps/${idpId}/mappings`),
  addMapping: (idpId: string, body: { claim?: string; value: string; workspace_id: string; role: string; group_ids?: string[] }) =>
    call<Mapping>(safePath`/admin/sso/idps/${idpId}/mappings`, { method: 'POST', body: JSON.stringify(body) }),
  deleteMapping: (idpId: string, mappingId: number) =>
    call<void>(safePath`/admin/sso/idps/${idpId}/mappings/${mappingId}`, { method: 'DELETE' }),
  getPolicy: () => call<SsoPolicy>('/admin/sso/policy'),
  putPolicy: (body: { sso_required: boolean; break_glass: string[] }) =>
    call<SsoPolicy>('/admin/sso/policy', { method: 'PUT', body: JSON.stringify(body) }),
}
