/**
 * Cloud connections (the v2 API) and Azure onboarding.
 *
 * SEPARATE FROM api/client.ts, AND WITH NO SAMPLE FALLBACK, for the reason
 * api/roles.ts gives: connecting a tenant grants MonitorCloud access to it, and a
 * flow that "worked" against a fixture would be the worst thing to demo. In sample
 * mode the screens say a hub is needed and call nothing here.
 *
 * EVERY CALL NAMES ITS WORKSPACE. A consent is bound to the workspace that started
 * it, and a platform admin with no memberships has no implicit one, so the
 * workspace is always sent rather than left for the hub to infer.
 *
 * ERRORS KEEP THE STATUS. The consent flow answers 404, 409 and 410 for different
 * reasons, and the page explains each (lib/azureOnboarding.explainCompletion).
 */
import { DATA_MODE } from './client'
import { safePath } from '../lib/urlpath'
import type { AzureCloud } from '../lib/azureOnboarding'
import type { GcpConnectBody } from '../lib/gcpOnboarding'
import type { OracleConnectBody } from '../lib/oracleOnboarding'
import type { K8sConnectBody } from '../lib/k8sOnboarding'
import type { ScopeSchedule } from '../lib/scopeSchedule'
import type { Claim } from '../lib/claims'

const API_BASE = (import.meta.env.VITE_API_BASE as string) ?? '/api'
export const LIVE = DATA_MODE === 'live'

export class ApiError extends Error {
  readonly status: number
  readonly detail: string
  constructor(status: number, detail: string) {
    super(detail || `HTTP ${status}`)
    this.name = 'ApiError'
    this.status = status
    this.detail = detail
  }
}

/** The hub's own words for an error, when it gave some. */
export function errorText(e: unknown): string {
  return e instanceof ApiError ? e.detail : String((e as Error)?.message ?? e)
}

async function call<T>(workspace: string, path: string, init?: RequestInit): Promise<T> {
  if (!LIVE) throw new ApiError(0, 'Cloud connections need a live hub. This console is showing sample data.')
  const r = await fetch(`${API_BASE}${path}`, {
    credentials: 'include',
    ...init,
    headers: {
      Accept: 'application/json', 'Content-Type': 'application/json', 'X-Workspace-Id': workspace,
    },
  })
  if (!r.ok) {
    let detail = `${r.status} ${r.statusText}`
    try {
      const d = (await r.json()).detail
      if (d) detail = typeof d === 'string' ? d : JSON.stringify(d)
    } catch { /* keep the status line */ }
    throw new ApiError(r.status, detail)
  }
  return (await r.json()) as T
}

export interface Connection {
  connection_id: string
  workspace_id: string
  provider: string
  environment: string
  root_scope_uid: string
  display_name: string
  auth_method: string
  credential_class: string | null
  credential_configured: boolean
  trust_binding: Record<string, string>
  status: string
  health: string
  health_detail: string | null
  created_by: string | null
  created_at: number
  updated_at: number
  warnings?: string[]
  /**
   * A connect route's answer when another workspace already holds the root scope without
   * having validated it (review A-6): no connection was made, `connection_id` is null at
   * run time, and `claim` is this workspace's pending claim. Read it with
   * lib/claims.pendingClaimOf before using the answer as a connection.
   */
  pending_claim?: boolean
  claim?: Claim | null
}

export interface ConsentStart {
  state: string
  expires_at: number
  consent_url: string
  grants: { graph_permissions: string[]; arm_roles: string[] }
}

export interface Validation {
  connection_id: string
  health: string
  status: string
  detail: string | null
  subscriptions?: string[]
  projects?: string[]
}

export const listConnections = (workspace: string) =>
  call<Connection[]>(workspace, '/connections')

export const startAzureConsent = (workspace: string, environment: AzureCloud) =>
  call<ConsentStart>(workspace, '/connections/azure/consent', {
    method: 'POST', body: JSON.stringify({ environment }),
  })

export const completeAzureConsent = (workspace: string, body: {
  state: string; tenant: string; admin_consent: string; error: string
}) => call<Connection>(workspace, '/connections/azure/consent/complete', {
  method: 'POST', body: JSON.stringify(body),
})

/** Connect a Google Cloud organization, folder or project. A key in the body is stored
 *  by the hub behind a secret reference; no response carries it. */
export const connectGcp = (workspace: string, body: GcpConnectBody) =>
  call<Connection>(workspace, '/connections/gcp', { method: 'POST', body: JSON.stringify(body) })

export const connectOracle = (workspace: string, body: OracleConnectBody) =>
  call<Connection>(workspace, '/connections/oracle', { method: 'POST', body: JSON.stringify(body) })

export const validateConnection = (workspace: string, connectionId: string) =>
  call<Validation>(workspace, safePath`/connections/${connectionId}/validate`, {
    method: 'POST',
  })

/** Connect a Kubernetes cluster with a reader-role token. The hub reaches the cluster
 *  once to read its kube-system UID and keeps the token behind a secret reference. */
export const connectKubernetes = (workspace: string, body: K8sConnectBody) =>
  call<Connection>(workspace, '/connections/kubernetes', { method: 'POST', body: JSON.stringify(body) })

export interface ScopeScan {
  job_id: string
  scope_uid: string
  status: string
  requested_by: string | null
  queued_at: number
}

/** Queue a scan of a scope; asking while one is queued or running returns that one. */
export const scanScope = (workspace: string, scopeUid: string) =>
  call<ScopeScan>(workspace, safePath`/scopes/${scopeUid}/scans`, { method: 'POST' })

/** A scope's labels (schema v53); PUT replaces the whole set. */
export const getScopeTags = (workspace: string, scopeUid: string) =>
  call<{ scope_uid: string; tags: string[] }>(workspace, safePath`/scopes/${scopeUid}/tags`)

export const setScopeTags = (workspace: string, scopeUid: string, tags: string[]) =>
  call<{ scope_uid: string; tags: string[] }>(workspace, safePath`/scopes/${scopeUid}/tags`, {
    method: 'PUT', body: JSON.stringify({ tags }),
  })

export const getScopeSchedule = (workspace: string, scopeUid: string) =>
  call<ScopeSchedule>(workspace, safePath`/scopes/${scopeUid}/schedule`)

export const setScopeSchedule = (workspace: string, scopeUid: string, schedule: string) =>
  call<ScopeSchedule>(workspace, safePath`/scopes/${scopeUid}/schedule`, {
    method: 'PUT', body: JSON.stringify({ schedule }),
  })
