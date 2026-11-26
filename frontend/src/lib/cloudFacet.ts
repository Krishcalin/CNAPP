/**
 * The provider filter on the organization's lists (Findings, Attack Paths, Inventory).
 *
 * Each chip names a cloud, how many items it holds, and how much of that cloud a scan
 * covers, from GET /org/clouds. A cloud with scopes no scan has reached says so on its
 * chip: zero findings from an unscanned subscription is "not looked at", never "clean"
 * (CLAUDE.md rule 2).
 */
import type { CloudRollup } from '../api/types'
import { PROVIDER_LABEL, PROVIDER_ORDER, providerOf, type Provider } from './scopes'

export interface CloudFacet {
  provider: Provider
  label: string
  items: number
  /** How much of the cloud a scan covers, when not all of it; null when all is. */
  note: string | null
}

/** The cloud an org row belongs to: its own `provider`, else the one its scope or
 *  account id names. An AWS v1 row carries only its 12-digit account. */
export function rowProvider(r: { provider?: string; scope_uid?: string; account?: string }): Provider | null {
  if (r.provider && (PROVIDER_ORDER as string[]).includes(r.provider)) return r.provider as Provider
  return providerOf(r.scope_uid ?? r.account ?? '')
}

function coverageNote(c: CloudRollup | undefined, rollupsRead: boolean): string | null {
  if (!rollupsRead) return 'scan coverage could not be read'
  if (!c) return null
  const unscanned = c.scopes - c.covered
  if (c.scopes > 0 && c.covered === 0) return `no ${c.scopes === 1 ? 'scope' : `scope of ${c.scopes}`} scanned yet`
  if (unscanned > 0) return `${unscanned} of ${c.scopes} scopes not scanned`
  return null
}

/** One chip per cloud the rows or the workspace's scopes hold, in the hub's order. Only
 *  worth showing when more than one cloud is present. */
export function cloudFacets<T extends { provider?: string; scope_uid?: string; account?: string }>(
  rows: T[], rollups: CloudRollup[] | null,
): CloudFacet[] {
  const count = new Map<Provider, number>()
  for (const r of rows) {
    const p = rowProvider(r)
    if (p) count.set(p, (count.get(p) ?? 0) + 1)
  }
  const byProvider = new Map((rollups ?? []).map((c) => [c.provider, c]))
  const present = new Set<Provider>([...count.keys(),
    ...(rollups ?? []).map((c) => c.provider).filter((p): p is Provider => (PROVIDER_ORDER as string[]).includes(p))])
  return PROVIDER_ORDER.filter((p) => present.has(p)).map((p) => ({
    provider: p, label: PROVIDER_LABEL[p], items: count.get(p) ?? 0,
    note: coverageNote(byProvider.get(p), rollups !== null),
  }))
}

export function byProvider<T extends { provider?: string; scope_uid?: string; account?: string }>(
  rows: T[], provider: Provider | null,
): T[] {
  return provider === null ? rows : rows.filter((r) => rowProvider(r) === provider)
}
