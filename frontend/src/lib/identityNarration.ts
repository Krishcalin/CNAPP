/**
 * identityNarration — the words beside a principal on the Identity & Access screen.
 *
 * A row used to say "can escalate" and, opened, "alice -> can escalate Admin". That names
 * the verdict and none of the reasons. This builds, for one principal:
 *
 *   headline       one sentence saying what the identity can do, shown on the closed row
 *   explanations   why each flagged access matters, in plain words
 *   observations   what the scan actually found on this identity: the message of every
 *                  failing check that names it, and of the checks behind its edges
 *
 * Every sentence is built from a graph edge or a finding the hub already serves. A fact the
 * graph does not hold (who uses the identity, whether it was abused) is never written.
 */
import type { FindingCatalogEntry } from '../api/types'

export interface NarratedRel {
  /** edge kind: CAN_PRIVESC_TO, CAN_ASSUME, CAN_READ_DATA, HAS_ROLE, EXPOSED_TO ... */
  rel: string
  /** the other end of the edge */
  target: string
  dir: 'out' | 'in'
  /** the edge holds only when a policy condition is met */
  conditioned?: boolean
  /** the checks the engine drew the edge from (an escalation edge's `rules`) */
  rules?: string[]
  /** the target is classified as crown-jewel data */
  crown?: boolean
}

export interface NarratedPrincipal {
  id: string
  /** IAMUser | IAMRole */
  kind: string
  name: string
  account: string
  rels: NarratedRel[]
}

export interface Observation {
  check_id: string
  severity: string
  status: string
  /** what the scan found on this identity, in the scan's own words */
  message: string
  /** the check is one the engine drew an escalation edge from */
  drivesEscalation: boolean
}

export interface Explanation { title: string; text: string }

export interface Narration {
  headline: string
  explanations: Explanation[]
  observations: Observation[]
  /** why there are no observations, when there are none; '' otherwise */
  noObservations: string
}

const SEV_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }

const tail = (id: string): string => (id.split(/[/:]/).filter(Boolean).pop() ?? id).trim()
const isAdmin = (target: string): boolean => /^cap(ability)?:admin/.test(target)

function list(names: string[]): string {
  const u = [...new Set(names)]
  if (u.length <= 1) return u[0] ?? ''
  if (u.length === 2) return `${u[0]} and ${u[1]}`
  return `${u.slice(0, -1).join(', ')} and ${u[u.length - 1]}`
}

/**
 * Does a finding's resource string name this principal? The scanner writes a principal as
 * `alice`, `user:alice`, `role app-role` or its ARN. A `user:` row never matches a role of
 * the same name, and the reverse.
 */
export function namesPrincipal(resource: string, p: Pick<NarratedPrincipal, 'id' | 'kind' | 'name'>): boolean {
  const r = (resource || '').trim()
  if (!r) return false
  if (r === p.id) return true
  const lower = r.toLowerCase()
  const isUser = p.kind === 'IAMUser'
  if (/^(role)[:\s/]/.test(lower) && isUser) return false
  if (/^(user)[:\s/]/.test(lower) && !isUser) return false
  if (lower.startsWith('arn:')) {
    // an ARN names one identity exactly; a different ARN is a different identity
    return false
  }
  return tail(r.replace(/^(user|role)[:\s/]+/i, '')).toLowerCase() === p.name.toLowerCase()
}

/** A scanner message without the ` | resource` suffix its console line carries. */
export function cleanMessage(message: string): string {
  const parts = (message || '').split(' | ')
  return (parts.length > 1 ? parts.slice(0, -1).join(' | ') : message || '').trim()
}

export function narrate(p: NarratedPrincipal, catalog: FindingCatalogEntry[]): Narration {
  const what = p.kind === 'IAMUser' ? 'user' : 'role'
  const out = p.rels.filter((r) => r.dir === 'out')
  const inc = p.rels.filter((r) => r.dir === 'in')
  const toAdmin = out.filter((r) => r.rel === 'CAN_PRIVESC_TO' && isAdmin(r.target))
  const toOther = out.filter((r) => r.rel === 'CAN_PRIVESC_TO' && !isAdmin(r.target))
  const assumes = out.filter((r) => r.rel === 'CAN_ASSUME')
  const reads = out.filter((r) => r.rel === 'CAN_READ_DATA')
  const crownReads = reads.filter((r) => r.crown)
  const exposed = inc.some((r) => r.rel === 'EXPOSED_TO')
  const profiles = inc.filter((r) => r.rel === 'HAS_ROLE')
  const where = p.account ? ` of account ${p.account}` : ''

  // ── headline ──
  const parts: string[] = []
  if (toAdmin.length) {
    parts.push(toAdmin.every((r) => r.conditioned)
      ? `can make itself an administrator${where}, when a condition on its policy is met`
      : `can make itself an administrator${where}`)
  }
  if (toOther.length) parts.push(`can take control of ${list(toOther.map((r) => tail(r.target)))}`)
  if (assumes.length) parts.push(`can assume ${list(assumes.map((r) => tail(r.target)))}`)
  if (crownReads.length) parts.push(`can read crown-jewel data (${list(crownReads.map((r) => tail(r.target)))})`)
  if (exposed) parts.push('is reachable from the internet')
  const headline = parts.length
    ? `This ${what} ${list(parts)}.`
    : `No escalation path, crown-jewel read or internet exposure was found for this ${what}.`

  // ── why it matters ──
  const explanations: Explanation[] = []
  if (toAdmin.length) {
    explanations.push({
      title: 'Escalation to administrator',
      text: `Anyone who controls this ${what} controls the account. Its ${what === 'user' ? 'password or access keys' : 'credentials, or any workload that runs as it'} are enough to grant itself full access, read or change every resource, create new credentials and turn off logging. `
        + (toAdmin.every((r) => r.conditioned)
          ? 'The grant has a condition, so it applies only when that condition is met. Check the condition before you rely on it.'
          : 'No condition, permission boundary or organization policy that the scan could read removes the grant.'),
    })
  }
  if (toOther.length || assumes.length) {
    const names = list([...toOther, ...assumes].map((r) => tail(r.target)))
    explanations.push({
      title: 'Access to other identities',
      text: `It can act as ${names}. This ${what} can do everything ${names} is allowed to do, so its real access is both combined.`,
    })
  }
  if (crownReads.length) {
    explanations.push({
      title: 'Read access to crown-jewel data',
      text: `It is allowed to read ${list(crownReads.map((r) => tail(r.target)))}, which the scan classifies as crown-jewel data. If this ${what} is compromised, that data is breached. No further escalation is needed.`,
    })
  }
  if (profiles.length) {
    explanations.push({
      title: 'Attached to compute',
      text: `It is the role of instance profile ${list(profiles.map((r) => tail(r.target)))}. Any instance launched with that profile acts as this role, so if the instance is compromised, the role is compromised.`,
    })
  }
  if (exposed) {
    explanations.push({
      title: 'Internet exposure',
      text: `The scan drew an exposure edge from the internet to this ${what}. Its attack paths show what that edge leads to.`,
    })
  }

  // ── what the scan observed ──
  const rules = new Set(out.flatMap((r) => r.rules ?? []))
  const observations: Observation[] = []
  for (const e of catalog) {
    if (e.account && p.account && e.account !== p.account) continue
    if (e.status !== 'FAIL' && e.status !== 'WARN') continue
    for (const row of e.evidence ?? []) {
      if (!row.message || !namesPrincipal(row.resource, p)) continue
      observations.push({
        check_id: e.check_id, severity: e.severity, status: row.status,
        message: cleanMessage(row.message), drivesEscalation: rules.has(e.check_id),
      })
    }
  }
  observations.sort((a, b) => Number(b.drivesEscalation) - Number(a.drivesEscalation)
    || (SEV_RANK[a.severity] ?? 4) - (SEV_RANK[b.severity] ?? 4)
    || a.check_id.localeCompare(b.check_id))

  return {
    headline, explanations, observations,
    noObservations: observations.length ? ''
      : 'No failing check in the latest scan names this identity with a recorded message. Nothing is shown here for a scan stored before per-resource messages were recorded, or for a check whose list of resources was cut.',
  }
}
