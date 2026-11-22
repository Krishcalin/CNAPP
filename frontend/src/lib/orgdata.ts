import { api } from '../api/client'
import type { GraphFull, GNode, GEdge } from '../api/types'

/** Ids of accounts that have scan results (the org aggregation set). */
export async function activeAccountIds(): Promise<string[]> {
  const list = await api.listAccounts()
  return list.filter((a) => a.onboarding_status === 'active').map((a) => a.account_id)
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
  return `Not shown: ${unread.length} account${unread.length === 1 ? '' : 's'} whose graph could not be read `
    + `(${unread.map((u) => `${u.account}: ${u.error}`).join('; ')}). What is below is the rest, not the whole organization.`
}

export async function loadGraph(scope: string): Promise<LoadedGraph> {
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
  return { nodes: parts.flatMap((p) => p.nodes), edges: parts.flatMap((p) => p.edges), unread }
}
