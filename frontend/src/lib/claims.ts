/**
 * claims.ts — onboarding claims, as the console words them (review 2026-11-22, A-6).
 *
 * Naming an account id or a root scope at onboarding does not bind it. The hub records a
 * CLAIM (hub/cnapp_claims.py), which is `pending` until the hub reaches the account or
 * scope with the trust deployed for that claim. Only a `validated` claim keeps another
 * workspace out (hub/cnapp_service_claims.py):
 *
 *   - the HOLDER is the workspace whose records the id's account or connection is. The
 *     first workspace to onboard an id holds it. Holding is not owning.
 *   - a workspace that is not the holder has a claim and no records. If it validates
 *     first, it takes the id over and what the earlier holder stored under it is deleted.
 *   - a claim ends `refused` (another workspace validated first), `expired` (not
 *     validated in time) or `released` (given up by its workspace's administrator).
 *
 * Everything here is pure: the screen (routes/Claims.tsx) renders what these return, and
 * each sentence is one the hub's own behaviour backs. The hub never names the other
 * workspace, and neither does anything here.
 */
import { PROVIDER_LABEL, type Provider } from './scopes'

export type ClaimStatus = 'pending' | 'validated' | 'refused' | 'expired' | 'released'

/** A claim as `GET /claims` answers it (ClaimStore.view): never its secret references. */
export interface Claim {
  claim_id: string
  /** an AWS account id, or another cloud's root scope uid */
  subject: string
  provider: string
  workspace_id: string
  /** a status this console does not know yet is shown as the hub wrote it */
  status: ClaimStatus | string
  reason: string | null
  /** epoch seconds; set on a pending claim only */
  expires_at: number | null
  created_by: string | null
  created_at: number
  updated_at: number
  validated_at: number | null
  /** the connection a scope claim made or took over, when there is one */
  connection_id?: string
  /** this workspace holds the id's account or connection records */
  holder?: boolean
}

/** What a validation answers, whichever path the hub took (an account or a scope). */
export interface ClaimValidation {
  health?: string
  status?: string
  detail?: string | null
  summary?: string
  ok?: boolean
  claim?: Claim | null
}

const LIVE: readonly string[] = ['pending', 'validated']

/** A claim that can still be validated or released. */
export const isLive = (c: Pick<Claim, 'status'>): boolean => LIVE.includes(c.status)

/** "account" for AWS, "scope" for every other cloud (cnapp_claims.noun). */
export const claimNoun = (provider: string): string => (provider === 'aws' ? 'account' : 'scope')

export const claimProviderLabel = (provider: string): string =>
  PROVIDER_LABEL[provider as Provider] ?? provider

export const STATUS_LABEL: Record<ClaimStatus, string> = {
  pending: 'Pending', validated: 'Validated', refused: 'Refused', expired: 'Expired',
  released: 'Released',
}

export const statusLabel = (status: string): string =>
  STATUS_LABEL[status as ClaimStatus] ?? status

/** Chip colours. Pending is the one that needs attention; an ended claim is muted. */
export function statusTone(status: string): { fg: string; bg: string } {
  if (status === 'validated') return { fg: 'var(--low)', bg: 'var(--lowbg)' }
  if (status === 'pending') return { fg: 'var(--med)', bg: 'var(--medbg)' }
  if (status === 'refused') return { fg: 'var(--high)', bg: 'var(--highbg)' }
  return { fg: 'var(--ink3)', bg: 'var(--line)' }
}

/**
 * When a pending claim expires, in words. Null for a claim with no expiry (every status
 * but pending). `now` is epoch seconds.
 */
export function expiryText(c: Pick<Claim, 'status' | 'expires_at'>, now: number): string | null {
  if (c.status !== 'pending' || c.expires_at == null) return null
  const left = c.expires_at - now
  if (left <= 0) return 'Its time to validate has run out. The hub marks it expired on its next read.'
  const days = Math.floor(left / 86400)
  if (days >= 2) return `Expires in ${days} days if it is not validated.`
  const hours = Math.floor(left / 3600)
  if (hours >= 1) return `Expires in ${hours} hour${hours === 1 ? '' : 's'} if it is not validated.`
  return 'Expires in less than an hour if it is not validated.'
}

/**
 * What the claim means for this workspace right now. `holder` undefined means the hub did
 * not say (an older hub), and the sentence then claims nothing about who holds the id.
 */
export function standingText(c: Claim): string {
  const thing = claimNoun(c.provider)
  if (c.status === 'validated') {
    return c.holder === false
      ? `The hub reached this ${thing} for this workspace, so no other workspace can claim it.`
      : `The hub reached this ${thing}. It belongs to this workspace, and no other workspace can claim it.`
  }
  if (c.status === 'pending') {
    if (c.holder === true) {
      return `Not proven yet. This workspace holds the ${thing}'s records, but that keeps nobody ` +
        `out: another workspace can claim the same ${thing}, and whichever validates first owns it.`
    }
    if (c.holder === false) {
      return `Not proven yet. Another workspace onboarded this ${thing} first and has not validated ` +
        `it. Whichever validates first owns it. Until then this workspace has the claim and no ` +
        `${thing} record, so it is not listed under Cloud Accounts.`
    }
    return `Not proven yet. Whichever workspace validates this ${thing} first owns it.`
  }
  // an ended claim: the hub wrote why
  return c.reason || `This claim has ended (${statusLabel(c.status).toLowerCase()}).`
}

/** What to do next, or null when there is nothing to do. */
export function nextStepText(c: Claim): string | null {
  const thing = claimNoun(c.provider)
  if (c.status === 'pending') {
    return c.provider === 'aws'
      ? 'Deploy the scanner role with the ExternalId this claim was given, then validate.'
      : 'Grant the reader access this claim was set up with, then validate.'
  }
  if (c.status === 'expired' || c.status === 'released') {
    return `Onboard the ${thing} again from Cloud Accounts to claim it again.`
  }
  return null
}

/**
 * The question asked before a release. It states what the hub does (release_claim) so
 * nothing is given up by a reader who expected something milder.
 */
export function releaseQuestion(c: Claim): string {
  const thing = claimNoun(c.provider)
  if (c.status === 'validated') {
    return `Release the validated claim on ${thing} ${c.subject}? Scanning stops. What was ` +
      `scanned stays readable in this workspace. This workspace can claim the ${thing} again, ` +
      `but no other workspace can: this version cannot delete the stored history a hand-over needs.`
  }
  if (c.holder === true) {
    return `Release the pending claim on ${thing} ${c.subject}? Scanning stops and the ${thing} ` +
      `is disabled here. Another workspace can then claim it and, once it validates, takes it over.`
  }
  return `Release the pending claim on ${thing} ${c.subject}? This workspace gives up its ` +
    `attempt to claim it. Nothing else changes.`
}

/** The notice after a validation, from the hub's own answer. Never "validated" on a guess. */
export function validationNotice(subject: string, v: ClaimValidation): { ok: boolean; text: string } {
  const status = v.claim?.status
  const said = (v.detail || v.summary || '').trim()
  if (status === 'validated') {
    return { ok: true, text: `${subject} is validated${said ? `: ${said}` : '.'}` }
  }
  const health = (v.health || '').trim()
  const why = said || (health ? `the hub reported ${health}` : 'the hub gave no reason')
  return { ok: false, text: `${subject} was not validated: ${why}. The claim is still ${status ?? 'pending'}.` }
}

const ORDER: Record<string, number> = { pending: 0, validated: 1, refused: 2, expired: 3, released: 4 }

/** Pending first (they need an action), then validated, then the ended ones; newest first. */
export function sortClaims(rows: readonly Claim[]): Claim[] {
  return [...rows].sort((a, b) =>
    (ORDER[a.status] ?? 9) - (ORDER[b.status] ?? 9)
    || b.updated_at - a.updated_at
    || a.claim_id.localeCompare(b.claim_id))
}

/** How many claims are in each status, for the line above the list. */
export function claimCounts(rows: readonly Claim[]): { status: string; count: number }[] {
  const by = new Map<string, number>()
  for (const r of rows) by.set(r.status, (by.get(r.status) ?? 0) + 1)
  return [...by.entries()]
    .sort((a, b) => (ORDER[a[0]] ?? 9) - (ORDER[b[0]] ?? 9) || a[0].localeCompare(b[0]))
    .map(([status, count]) => ({ status, count }))
}

/**
 * A connect route's answer when another workspace already holds the root scope without
 * having validated it: no connection was made (`connection_id` is null) and the caller
 * has a pending claim (PlatformService.claim_connection). The connect forms must not try
 * to validate a connection that does not exist.
 */
export function pendingClaimOf(answer: unknown): Claim | null {
  const a = answer as { pending_claim?: unknown; claim?: Claim | null } | null | undefined
  return a && a.pending_claim === true && a.claim ? a.claim : null
}
