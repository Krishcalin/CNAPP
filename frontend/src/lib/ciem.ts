/**
 * ciem — the Effective Access screen's logic: one state per principal, counts, filters.
 *
 * The hub works out each principal's effective access (engine/aws_ciem). This sorts those
 * principals into the one state a card is coloured by, counts the states, and filters the
 * list. It decides nothing about permissions.
 *
 * One distinction it keeps: a principal comes on one of two bases. On `statements` the hub
 * analysed its policy statements, so "no wildcard" and "no unused access" are findings. On
 * `graph` it only had the stored attack-path graph, so wildcard and unused access were NOT
 * analysed, and an empty list there is not a clean result.
 */
import type { CiemPrincipal } from '../api/types'

export type AccessState = 'admin' | 'escalate' | 'gated' | 'broad' | 'unused' | 'none'
export const STATE_ORDER: AccessState[] = ['admin', 'escalate', 'gated', 'broad', 'unused', 'none']

export const STATE_LABEL: Record<AccessState, string> = {
  admin: 'Effective admin', escalate: 'Can escalate', gated: 'Can escalate if a condition is met',
  broad: 'Wildcard access', unused: 'Unused access', none: 'Nothing flagged',
}
export const STATE_SHORT: Record<AccessState, string> = {
  admin: 'Admin', escalate: 'Can escalate', gated: 'Conditional', broad: 'Wildcard', unused: 'Unused', none: 'Nothing flagged',
}
export const STATE_MEANING: Record<AccessState, string> = {
  admin: 'Its effective permissions are administrator-equivalent.',
  escalate: 'Its permissions let it raise itself to administrator.',
  gated: 'It could raise itself to administrator, but only if a policy or trust condition is satisfied.',
  broad: 'It is granted every action of at least one service through a wildcard.',
  unused: 'It is granted services it did not use in the access window.',
  none: 'This scan flagged no standing over-privilege on it.',
}
export const STATE_TONE: Record<AccessState, string> = {
  admin: 'var(--crit)', escalate: 'var(--high)', gated: 'var(--med)', broad: 'var(--gold)',
  unused: 'var(--info)', none: 'var(--ink3)',
}

/** True when the hub analysed the principal's policy statements, not only the graph. */
export const analysed = (p: Pick<CiemPrincipal, 'basis'>): boolean => p.basis === 'statements'

/** The one state a principal's card is coloured by: its worst. */
export function stateOf(p: CiemPrincipal): AccessState {
  if (p.admin) return 'admin'
  if (p.privesc) return p.privesc_conditioned ? 'gated' : 'escalate'
  if ((p.wildcard_services ?? []).length > 0) return 'broad'
  if ((p.unused_services ?? []).length > 0) return 'unused'
  return 'none'
}

export function stateCounts(ps: CiemPrincipal[]): Record<AccessState, number> {
  const c: Record<AccessState, number> = { admin: 0, escalate: 0, gated: 0, broad: 0, unused: 0, none: 0 }
  for (const p of ps) c[stateOf(p)] += 1
  return c
}

/** The hub's own bar for "over-privileged": a risk score of 40 or more (cnapp_service.org_ciem). */
export const OVER_PRIVILEGED = 40
export const overPrivileged = (p: Pick<CiemPrincipal, 'risk_score'>): boolean => p.risk_score >= OVER_PRIVILEGED

export interface CiemFilters {
  q: string
  state: AccessState | null
  kind: 'IAMRole' | 'IAMUser' | null
  account: string | null
  risky: boolean
}
export const NO_FILTERS: CiemFilters = { q: '', state: null, kind: null, account: null, risky: false }
export const filtersActive = (f: CiemFilters): boolean =>
  Boolean(f.q.trim() || f.state || f.kind || f.account || f.risky)

/** The principals that match, worst state first, then by risk score. */
export function filterPrincipals(ps: CiemPrincipal[], f: CiemFilters): CiemPrincipal[] {
  const q = f.q.trim().toLowerCase()
  return ps.filter((p) => {
    if (q && !`${p.name} ${p.arn} ${p.account ?? ''}`.toLowerCase().includes(q)) return false
    if (f.state && stateOf(p) !== f.state) return false
    if (f.kind && p.kind !== f.kind) return false
    if (f.account && p.account !== f.account) return false
    if (f.risky && !overPrivileged(p)) return false
    return true
  }).sort((a, b) => STATE_ORDER.indexOf(stateOf(a)) - STATE_ORDER.indexOf(stateOf(b))
    || b.risk_score - a.risk_score || a.name.localeCompare(b.name) || a.arn.localeCompare(b.arn))
}

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`

/** The principal in one sentence, from what the hub established about it. */
export function principalHeadline(p: CiemPrincipal): { text: string; tone: 'bad' | 'warn' | 'ok' | 'unknown' } {
  const who = p.kind === 'IAMUser' ? 'This user' : 'This role'
  const st = stateOf(p)
  if (st === 'admin') return { text: `${who} is an effective administrator of the account.`, tone: 'bad' }
  if (st === 'escalate') return { text: `${who} can raise itself to administrator of the account.`, tone: 'bad' }
  if (st === 'gated') return { text: `${who} could raise itself to administrator, but only if a policy or trust condition is satisfied.`, tone: 'warn' }
  if (st === 'broad') return { text: `${who} holds wildcard access to ${plural(p.wildcard_services.length, 'service')}.`, tone: 'warn' }
  if (st === 'unused') return { text: `${who} is granted ${plural((p.unused_services ?? []).length, 'service')} it did not use.`, tone: 'warn' }
  return analysed(p)
    ? { text: `${who} has no escalation path, no wildcard service and no unused access in this scan.`, tone: 'ok' }
    : { text: `No escalation path was found for ${who.toLowerCase()} in the stored graph. Its individual permissions were not analysed, so wildcard and unused access are not known.`, tone: 'unknown' }
}

export interface AccessTile { key: string; label: string; value: string; known: boolean; meaning: string }

/** The four figures of a principal. One the hub did not analyse says so instead of zero. */
export function principalTiles(p: CiemPrincipal): AccessTile[] {
  const a = analysed(p)
  const notAnalysed = 'Not analysed on this scan: only the attack-path graph was available.'
  const unused = p.unused_services
  return [
    { key: 'score', label: 'Risk score', value: String(p.risk_score), known: true, meaning: 'Out of 100. 40 or more counts as over-privileged.' },
    a ? { key: 'services', label: 'Services it can use', value: String(p.effective_services.length), known: true, meaning: `Of ${plural(p.granted_services.length, 'service')} granted, after boundaries and SCPs.` }
      : { key: 'services', label: 'Services it can use', value: 'Not analysed', known: false, meaning: notAnalysed },
    a ? { key: 'wildcard', label: 'Wildcard services', value: String(p.wildcard_services.length), known: true, meaning: 'Services granted through a wildcard action.' }
      : { key: 'wildcard', label: 'Wildcard services', value: 'Not analysed', known: false, meaning: notAnalysed },
    a && unused !== null && unused !== undefined
      ? { key: 'unused', label: 'Unused services', value: String(unused.length), known: true, meaning: 'Granted, and not used in the access window.' }
      : { key: 'unused', label: 'Unused services', value: a ? 'No usage data' : 'Not analysed', known: false, meaning: a ? 'No last-accessed data was read for this principal, so unused access is not known.' : notAnalysed },
  ]
}
