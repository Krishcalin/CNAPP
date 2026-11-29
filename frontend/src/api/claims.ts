/**
 * Onboarding claims (review 2026-11-22, A-6): the hub's /claims routes.
 *
 * NO SAMPLE FALLBACK, for the reason api/visibility.ts gives: validating and releasing a
 * claim decide which workspace owns an account or a scope. A screen that "worked" against
 * a fixture would leave an operator believing an id was theirs. In sample mode the screen
 * says a hub is needed.
 *
 * Every call names the workspace it is about in X-Workspace-Id, so a member of several
 * workspaces is answered for the one on screen. A claim of another workspace is a 404.
 */
import { DATA_MODE } from './client'
import { safePath } from '../lib/urlpath'
import { workspaceHeaders } from '../lib/workspace'
import type { Claim, ClaimValidation } from '../lib/claims'

const API_BASE = (import.meta.env.VITE_API_BASE as string) ?? '/api'
export const CLAIMS_LIVE = DATA_MODE === 'live'

async function call<T>(workspace: string | null, path: string, init?: RequestInit): Promise<T> {
  if (!CLAIMS_LIVE) {
    throw new Error('Onboarding claims are managed on a live hub. This console is showing sample data.')
  }
  const r = await fetch(`${API_BASE}${path}`, {
    credentials: 'same-origin',
    ...init,
    headers: { Accept: 'application/json', 'Content-Type': 'application/json',
               ...workspaceHeaders(workspace) },
  })
  if (!r.ok) {
    let detail = `${r.status} ${r.statusText}`
    try {
      const d = (await r.json()).detail
      if (typeof d === 'string') detail = d
    } catch { /* keep the status */ }
    throw new Error(detail)
  }
  return (await r.json()) as T
}

/** The workspace's claims, every status. */
export const listClaims = (workspace: string | null) =>
  call<Claim[]>(workspace, '/claims')

/** Prove the claim with the trust deployed for it. A failed proof is an answer, not an error. */
export const validateClaim = (workspace: string | null, claimId: string) =>
  call<ClaimValidation>(workspace, safePath`/claims/${claimId}/validate`, { method: 'POST' })

/** Give the claim up. Answers the ended claim. */
export const releaseClaim = (workspace: string | null, claimId: string) =>
  call<Claim>(workspace, safePath`/claims/${claimId}/release`, { method: 'POST' })
