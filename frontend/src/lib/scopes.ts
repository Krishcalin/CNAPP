/**
 * Scope uids, as engine/cnapp_ref.py defines them, for the console.
 *
 * `?scope=` has always held an AWS account id or 'org'. Every other cloud's scope is a
 * dotted uid, `<prefix>.<kind>.<native id>` (azure.tenant.<guid>, k8s.cluster.<uid>),
 * and the console tells them apart with the hub's own grammar, written out here.
 * tests/test_console_scopes.py holds these tables to cnapp_ref's, so a provider, a
 * prefix or a scope kind cannot be added on one side alone.
 */
import type { ScopeRow } from '../api/types'

export type Provider = 'aws' | 'azure' | 'gcp' | 'oracle' | 'alibaba' | 'kubernetes'

export const PROVIDER_LABEL: Record<Provider, string> = {
  aws: 'AWS', azure: 'Azure', gcp: 'Google Cloud', oracle: 'Oracle Cloud',
  alibaba: 'Alibaba Cloud', kubernetes: 'Kubernetes',
}

/** The order the hub lists providers in (cnapp_ref.PROVIDERS). */
export const PROVIDER_ORDER: Provider[] = ['aws', 'azure', 'gcp', 'oracle', 'alibaba', 'kubernetes']

/** Dotted uid prefix -> provider (cnapp_ref._SCOPE_PREFIX). */
const PREFIX: Record<string, Provider> = {
  azure: 'azure', gcp: 'gcp', oracle: 'oracle', ali: 'alibaba', k8s: 'kubernetes',
}

/** What each scope kind is called in a heading. */
export const KIND_LABEL: Record<string, string> = {
  account: 'account', tenant: 'tenant', mg: 'management group', sub: 'subscription',
  org: 'organization', folder: 'folder', project: 'project',
  tenancy: 'tenancy', compartment: 'compartment', rd: 'resource directory', cluster: 'cluster',
}

/** Dotted uid prefix -> the scope kinds it may carry (cnapp_ref._SCOPE_PREFIX). */
export const SCOPE_KINDS: Record<string, readonly string[]> = {
  azure: ['tenant', 'mg', 'sub'],
  gcp: ['org', 'folder', 'project'],
  oracle: ['tenancy', 'compartment'],
  ali: ['rd', 'folder', 'account'],
  k8s: ['cluster'],
}

/** A URL-safe native id (cnapp_ref._NATIVE, there written `:\-`): GUIDs, project numbers, OCIDs, UIDs. */
export const NATIVE_ID = /^[A-Za-z0-9._:-]+$/

const AWS_ACCOUNT = /^\d{12}$/

export const isAwsScope = (scope: string): boolean => AWS_ACCOUNT.test(scope)

/**
 * Whether a `?scope=` value is a scope at all: 'org', a 12-digit AWS account, or a uid
 * cnapp_ref.parse_scope_uid would accept (a known prefix, a kind that prefix carries,
 * a URL-safe native id). Anything else is refused where it is read, because the scope
 * is spliced into API paths (R-61): `111111111111/notify?` is not an account.
 */
export function isValidScope(scope: string): boolean {
  if (scope === 'org' || AWS_ACCOUNT.test(scope)) return true
  const i = scope.indexOf('.')
  const j = scope.indexOf('.', i + 1)
  if (i < 0 || j < 0) return false
  const prefix = scope.slice(0, i)
  // own keys only: '__proto__.x.y' or 'constructor.x.y' is not a prefix
  if (!Object.prototype.hasOwnProperty.call(SCOPE_KINDS, prefix)) return false
  return SCOPE_KINDS[prefix].includes(scope.slice(i + 1, j)) && NATIVE_ID.test(scope.slice(j + 1))
}

/** The scope a `?scope=` value selects: absent is the organization, and an invalid value
 *  falls back to it, naming what was refused so the console can say so. */
export function resolveScopeParam(raw: string | null): { scope: string; rejected: string | null } {
  if (raw == null || raw === '') return { scope: 'org', rejected: null }
  return isValidScope(raw) ? { scope: raw, rejected: null } : { scope: 'org', rejected: raw }
}

/** The provider of a `?scope=` value, or null for 'org' and anything that is not a scope uid. */
export function providerOf(scope: string): Provider | null {
  if (!scope || scope === 'org') return null
  if (AWS_ACCOUNT.test(scope)) return 'aws'
  const [prefix, kind, ...rest] = scope.split('.')
  const provider = PREFIX[prefix]
  if (!provider || !kind || rest.join('.') === '') return null
  return provider
}

/** The scope kind of a uid ('account', 'tenant', 'cluster', …), or null when it is not one. */
export function kindOf(scope: string): string | null {
  if (AWS_ACCOUNT.test(scope)) return 'account'
  return providerOf(scope) ? scope.split('.')[1] : null
}

/** What to call a scope: its display name, else its native id, else the uid itself. */
export function scopeLabel(row: Pick<ScopeRow, 'display_name' | 'native_id'> | null | undefined, uid: string): string {
  if (row?.display_name) return row.display_name
  if (row?.native_id) return row.native_id
  return kindOf(uid) && !isAwsScope(uid) ? uid.split('.').slice(2).join('.') : uid
}

/** "Azure tenant", "Kubernetes cluster", "AWS account". */
export function scopeKindLabel(uid: string): string {
  const p = providerOf(uid)
  if (!p) return 'Scope'
  const k = kindOf(uid)
  return `${PROVIDER_LABEL[p]} ${k ? (KIND_LABEL[k] ?? k) : 'scope'}`
}

export interface ScopeGroup { provider: Provider; rows: (ScopeRow & { depth: number })[] }

const byName = (a: ScopeRow, b: ScopeRow) =>
  (a.display_name || a.native_id).localeCompare(b.display_name || b.native_id) || a.scope_uid.localeCompare(b.scope_uid)

/**
 * Group scopes by provider in the hub's order; within a provider each root is followed
 * by its descendants, `depth` deep. A row whose parent was not returned to this caller
 * (another workspace's, or a scope the hub does not hold) is a root here: it is still
 * listed, never dropped for having a parent nobody can see.
 */
export function groupScopes(rows: ScopeRow[]): ScopeGroup[] {
  const children = new Map<string, ScopeRow[]>()
  const known = new Set(rows.map((r) => r.scope_uid))
  for (const r of rows) {
    if (r.parent_uid && known.has(r.parent_uid)) {
      if (!children.has(r.parent_uid)) children.set(r.parent_uid, [])
      children.get(r.parent_uid)!.push(r)
    }
  }
  const out: ScopeGroup[] = []
  for (const provider of PROVIDER_ORDER) {
    const mine = rows.filter((r) => r.provider === provider)
    if (mine.length === 0) continue
    const flat: (ScopeRow & { depth: number })[] = []
    const seen = new Set<string>()
    const walk = (r: ScopeRow, depth: number) => {
      if (seen.has(r.scope_uid)) return
      seen.add(r.scope_uid)
      flat.push({ ...r, depth })
      for (const c of (children.get(r.scope_uid) ?? []).filter((x) => x.provider === provider).sort(byName)) walk(c, depth + 1)
    }
    mine.filter((r) => !r.parent_uid || !known.has(r.parent_uid)).sort(byName).forEach((r) => walk(r, 0))
    // a parent chain that never reaches a root (a cycle in bad data) is still listed
    mine.filter((r) => !seen.has(r.scope_uid)).sort(byName).forEach((r) => walk(r, 0))
    out.push({ provider, rows: flat })
  }
  return out
}

/** The caption under a screen's title: 'Organization', 'Account <id>' (unchanged for
 *  AWS), or '<Provider kind> <name>' for any other scope. */
export function scopeCaption(scope: string): string {
  if (scope === 'org') return 'Organization'
  if (isAwsScope(scope)) return `Account ${scope}`
  return `${scopeKindLabel(scope)} ${scopeLabel(null, scope)}`
}

/**
 * The screens that read a non-AWS scope today. Every other screen reads AWS account
 * routes, and under a non-AWS scope shows a notice instead of a request that would
 * 404 and read as "no data" (components/AppShell.tsx, ScopeGate). The list grows as
 * screens are made scope-aware. The admin screens are here because they do not read
 * the scope at all, and so is /cross-cloud: it is the join ACROSS the workspace's
 * scopes, the same under every one of them.
 */
export const SCOPE_AWARE_ROUTES: ReadonlySet<string> = new Set([
  '/', '/findings', '/attack-paths', '/inventory', '/code-fixes', '/apis', '/cross-cloud',
  '/attack-surface', '/explorer', '/clusters',
  '/accounts', '/connections', '/onboarding/azure', '/settings', '/roles', '/security',
])

/** Paths under which every page is scope-aware: a cluster's detail page reads the cluster
 *  it names, whatever scope is selected. */
export const SCOPE_AWARE_PREFIXES: readonly string[] = ['/clusters/']

export function isScopeAware(pathname: string): boolean {
  return SCOPE_AWARE_ROUTES.has(pathname) || SCOPE_AWARE_PREFIXES.some((p) => pathname.startsWith(p))
}

/** The tone of a scope's status (an account's onboarding status, a connection's status). */
export function statusTone(status: string | null | undefined): { fg: string; label: string } {
  switch (status) {
    case 'active': return { fg: 'var(--low)', label: 'active' }
    case 'pending': return { fg: 'var(--info)', label: 'pending' }
    case 'denied': return { fg: 'var(--crit)', label: 'denied' }
    case 'disabled': return { fg: 'var(--ink3)', label: 'disabled' }
    default: return { fg: 'var(--ink3)', label: status || 'unknown' }
  }
}
