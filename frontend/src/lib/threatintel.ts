/**
 * threatintel — TypeScript mirror of engine/aws_threatintel.py (the screen path).
 *
 * Threat-intel enrichment is a read-time overlay: it stamps actor/campaign/ransomware
 * context onto the estate's existing CVEs and matches IOC domains/hashes against graph
 * nodes. Python is the source of truth and serves live mode via cnapp_service.threat_intel;
 * this re-derives the same ThreatIntelView from the same base fixtures (vulns.json +
 * the account graph + the curated pack at /sample/threat_intel.json, which is a copy of
 * engine/threat_intel_default.json) in sample mode.
 */
import type {
  IngestedVuln, GraphFull, CveThreatIntel, IocHit, ThreatIntelView,
} from '../api/types'

export interface ThreatFeed {
  cve: Record<string, CveThreatIntel>
  domains: Set<string>
  hashes: Set<string>
}

export function normalizeFeed(raw: unknown): ThreatFeed {
  const r = (raw ?? {}) as Record<string, unknown>
  const cveRaw = (r.cve ?? {}) as Record<string, Record<string, unknown>>
  const cve: Record<string, CveThreatIntel> = {}
  for (const [k, v] of Object.entries(cveRaw)) {
    if (!v || typeof v !== 'object') continue
    cve[k.toUpperCase()] = {
      name: (v.name as string) || '',
      actors: Array.isArray(v.actors) ? (v.actors as string[]) : [],
      campaigns: Array.isArray(v.campaigns) ? (v.campaigns as string[]) : [],
      ransomware: Array.isArray(v.ransomware) ? (v.ransomware as string[]) : [],
      actively_exploited: Boolean(v.actively_exploited),
    }
  }
  const ioc = (r.ioc ?? {}) as Record<string, unknown>
  const domains = new Set((Array.isArray(ioc.domains) ? ioc.domains as string[] : [])
    .map((d) => String(d).trim().toLowerCase().replace(/\.$/, '')))
  const hashes = new Set((Array.isArray(ioc.hashes) ? ioc.hashes as string[] : [])
    .map((h) => String(h).trim().toLowerCase()))
  return { cve, domains, hashes }
}

export function cveIntel(feed: ThreatFeed, cve: string | null | undefined): CveThreatIntel | null {
  if (!cve) return null
  return feed.cve[cve.toUpperCase()] ?? null
}

function matchDomain(feed: ThreatFeed, domain: string | null | undefined): string | null {
  if (!domain) return null
  const d = String(domain).trim().toLowerCase().replace(/\.$/, '')
  if (feed.domains.has(d)) return d
  for (const b of feed.domains) if (d.endsWith('.' + b)) return b
  return null
}

export function enrichVuln(feed: ThreatFeed, row: IngestedVuln): IngestedVuln {
  const ti = cveIntel(feed, row.cve)
  return { ...row, threat_intel: ti, ti_actively_exploited: Boolean(ti && ti.actively_exploited) }
}

function iocHits(feed: ThreatFeed, graph: GraphFull | null): IocHit[] {
  const hits: IocHit[] = []
  for (const n of graph?.nodes ?? []) {
    const node = n as Record<string, unknown>
    for (const key of ['domain', 'dns', 'DomainName', 'name', 'fqdn']) {
      const dm = matchDomain(feed, node[key] as string)
      if (dm) { hits.push({ kind: 'domain', indicator: dm, node: n.id, node_kind: n.kind }); break }
    }
    const dg = (node.digest ?? node.sha256) as string | undefined
    if (dg) {
      const h = String(dg).split(':').pop() as string
      if (feed.hashes.has(h.toLowerCase())) hits.push({ kind: 'hash', indicator: h, node: n.id, node_kind: n.kind })
    }
  }
  return hits
}

function summarize(feed: ThreatFeed, rows: IngestedVuln[]) {
  let enriched = 0, exploited = 0
  const actors: Record<string, number> = {}
  const ransomware: Record<string, number> = {}
  const campaigns: Record<string, number> = {}
  const seen = new Set<string>()
  for (const r of rows) {
    const ti = cveIntel(feed, r.cve)
    if (!ti) continue
    enriched++
    if (ti.actively_exploited) exploited++
    if (seen.has(r.cve)) continue
    seen.add(r.cve)
    for (const a of ti.actors) actors[a] = (actors[a] ?? 0) + 1
    for (const rw of ti.ransomware) ransomware[rw] = (ransomware[rw] ?? 0) + 1
    for (const c of ti.campaigns) campaigns[c] = (campaigns[c] ?? 0) + 1
  }
  const top = (d: Record<string, number>) => Object.entries(d)
    .map(([name, count]) => ({ name, count }))
    .sort((a, b) => b.count - a.count || a.name.localeCompare(b.name))
  return { enriched, actively_exploited: exploited, top_actors: top(actors),
           top_ransomware: top(ransomware), top_campaigns: top(campaigns) }
}

export function computeThreatIntel(feedRaw: unknown, vulns: IngestedVuln[],
                                   graph: GraphFull | null): ThreatIntelView {
  const feed = normalizeFeed(feedRaw)
  const enriched = (vulns ?? []).map((r) => enrichVuln(feed, r))
  const cves = enriched.filter((r) => r.threat_intel).sort((a, b) =>
    Number(Boolean(b.ti_actively_exploited)) - Number(Boolean(a.ti_actively_exploited))
    || (b.priority_score || 0) - (a.priority_score || 0)
    || (a.cve || '').localeCompare(b.cve || ''))
  // No graph: indicators were not matched. That is not zero matches (the hub says the same).
  const iocEvaluated = graph != null
  const ioc = iocEvaluated ? iocHits(feed, graph) : []
  const matches = iocEvaluated ? ioc.length : null
  const s = summarize(feed, enriched)
  const summary = { ...s, curated_through: ((feedRaw ?? {}) as Record<string, unknown>).curated_through as string ?? null,
                    ioc_matches: matches }
  return { summary, cves, cves_total: cves.length, cves_truncated: false,
           ioc_hits: ioc, ioc_evaluated: iocEvaluated,
           ...(iocEvaluated ? {} : { ioc_reason: 'No resource graph could be read for this scope, so indicators of compromise were not matched against its resources.' }),
           counts: { enriched: s.enriched, actively_exploited: s.actively_exploited, ioc_matches: matches } }
}

/**
 * The IOC tile: the count, or the reason there is none. A view from an older hub carries
 * no `ioc_evaluated` and a number; it is shown as that hub meant it.
 */
export function iocTile(v: Pick<ThreatIntelView, 'ioc_evaluated' | 'ioc_reason' | 'ioc_unread_accounts' | 'ioc_unread_accounts_total' | 'summary'>):
    { value: number | null; note: string | null } {
  const n = v.summary.ioc_matches
  if (v.ioc_evaluated === false || n == null) {
    return { value: null, note: v.ioc_reason ?? 'Indicators of compromise were not matched, and the hub gave no reason.' }
  }
  const unread = v.ioc_unread_accounts_total ?? v.ioc_unread_accounts?.length ?? 0
  return { value: n, note: unread > 0
    ? `Not matched in ${unread} account${unread === 1 ? '' : 's'} whose scan stored no resource graph${v.ioc_unread_accounts?.length ? ` (${v.ioc_unread_accounts.join(', ')})` : ''}. The count covers the other accounts only.`
    : null }
}
