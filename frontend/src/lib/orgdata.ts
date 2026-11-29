import { api } from '../api/client'
import type { GraphFull, GNode, GEdge, OrgAccountCoverage } from '../api/types'

/** Ids of accounts that have scan results (the org aggregation set). */
export async function activeAccountIds(): Promise<string[]> {
  const list = await api.listAccounts()
  return list.filter((a) => a.onboarding_status === 'active').map((a) => a.account_id)
}

/**
 * The sentence an ORGANIZATION view shows under its header: these views are built from the
 * stored scans of the active AWS accounts, so they are not "the whole estate". An account
 * with no completed scan contributes nothing and must be named, never read as clean.
 *
 * `what` is the thing the view lists ("these principals", "these images"). When the hub
 * did not declare the unscanned accounts (an older hub), the sentence says that instead
 * of implying there are none.
 */
export function unscannedAccountsNote(v: OrgAccountCoverage | null | undefined, what: string): string {
  const base = 'Built from the scanned AWS accounts in view. Other clouds are not in this view.'
  if (!v || !Array.isArray(v.accounts_without_scan)) {
    return `${base} The hub did not say which active accounts have no completed scan, so ${what} may not cover every account.`
  }
  const total = v.accounts_without_scan_total ?? v.accounts_without_scan.length
  if (total === 0) return `${base} Every active AWS account in view has a completed scan.`
  const shown = v.accounts_without_scan
  const more = total - shown.length
  return `${base} ${total} active AWS account${total === 1 ? ' has' : 's have'} no completed scan and ${total === 1 ? 'is' : 'are'} not in ${what}: `
    + `${shown.join(', ')}${more > 0 ? ` (+${more} more)` : ''}.`
}

/** Load one account's graph, or the union across active accounts (org scope),
 *  tagging every node/edge with the account it came from. */
export interface LoadedGraph {
  nodes: GNode[]
  edges: GEdge[]
  /** Accounts whose graph is NOT in `nodes`: the read failed, or the account has no scan.
   *  A screen built on this graph is missing them and must say so. */
  unread: { account: string; error: string }[]
}

/** The sentence a screen shows for `unread`; null when every account was read. */
export function unreadNote(unread: LoadedGraph['unread']): string | null {
  if (unread.length === 0) return null
  return `Not shown: ${unread.length} account${unread.length === 1 ? '' : 's'} or scope${unread.length === 1 ? '' : 's'} whose graph could not be read `
    + `(${unread.map((u) => `${u.account}: ${u.error}`).join('; ')}). What is below is the rest, not the whole organization.`
}

/**
 * `clouds: 'all'` (org scope only) adds every other cloud's scopes, each tagged with its
 * scope uid. A scope under a scanned ancestor was read by that scan and is not added again;
 * one no scan has reached is listed in `unread`, so the screen says it is missing rather
 * than showing a smaller estate as the whole. The default stays the AWS accounts: Identity
 * and the Overview read AWS shapes.
 */
export async function loadGraph(scope: string, clouds: 'aws' | 'all' = 'aws'): Promise<LoadedGraph> {
  const tag = (g: GraphFull, acct: string) => ({
    nodes: g.nodes.map((n) => ({ ...n, account: acct })),
    edges: g.edges.map((e) => ({ ...e, account: acct })),
  })
  if (scope !== 'org') return { ...tag(await api.graph(scope), scope), unread: [] }
  const ids = await activeAccountIds()
  // A failed read used to become an empty graph, so the account vanished from Cloud
  // Assets and Identity with no notice: a smaller estate, shown as the estate
  // (adversarial review 2026-11-22). It is recorded instead.
  const unread: LoadedGraph['unread'] = []
  const parts = await Promise.all(ids.map(async (id) => {
    try {
      const g = await api.graph(id)
      if (!g || !Array.isArray(g.nodes)) throw new Error('no graph is stored for it (no completed scan)')
      return tag(g, id)
    } catch (e) {
      unread.push({ account: id, error: (e as Error)?.message ?? String(e) })
      return { nodes: [] as GNode[], edges: [] as GEdge[] }
    }
  }))
  if (clouds === 'all') {
    const scopes = (await api.listScopes().catch(() => [])).filter((s) => s.provider !== 'aws')
    const views = await Promise.all(scopes.map(async (s) => {
      try { return { uid: s.scope_uid, view: await api.scopeGraph(s.scope_uid), error: null as string | null } }
      catch (e) { return { uid: s.scope_uid, view: null, error: (e as Error)?.message ?? String(e) } }
    }))
    const scanned = new Set(views.filter((v) => v.view?.scanned && v.view.graph).map((v) => v.uid))
    const parent = new Map(scopes.map((s) => [s.scope_uid, s.parent_uid]))
    const under = (uid: string) => {
      for (let p = parent.get(uid); p; p = parent.get(p)) if (scanned.has(p)) return true
      return false
    }
    for (const v of views) {
      if (under(v.uid)) continue                     // its ancestor's scan stands for it
      if (v.error) unread.push({ account: v.uid, error: v.error })
      else if (!scanned.has(v.uid)) unread.push({ account: v.uid, error: 'no scan has reached it' })
      else parts.push(tag(v.view!.graph!, v.uid))
    }
  }
  return { nodes: parts.flatMap((p) => p.nodes), edges: parts.flatMap((p) => p.edges), unread }
}
