/**
 * surfaceDetail — everything the console holds about ONE internet-facing asset, for the
 * Attack Surface detail page: the attacks that start at it, the vulnerabilities and
 * misconfigurations on the resources those attacks cross, and what to fix.
 *
 * It derives nothing new. Every row is a path, a finding, a vulnerability or a choke point
 * the hub already serves for the asset's account; this only selects the ones that concern
 * the asset and says why each was selected.
 */
import type {
  AccountSummary, AttackPath, ChokePoint, FindingCatalogEntry, IngestedVuln, SurfaceAsset,
} from '../api/types'
import { serverCapNote } from './cap'

const SEV_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }
const rank = (s: string) => SEV_RANK[s] ?? 4

/** The last segment of an id or ARN, lower-cased: how a finding names a graph node. */
export function seg(id: string): string {
  const tail = id.split(/[/:]/).filter(Boolean).pop() ?? id
  return tail.trim().toLowerCase()
}

/** The detail page of an asset. The id is an ARN, so it travels as a query value. */
export function assetHref(a: Pick<SurfaceAsset, 'id' | 'account'>, scope: string): string {
  const account = a.account ?? scope
  return `/attack-surface/asset?account=${encodeURIComponent(account)}&id=${encodeURIComponent(a.id)}`
}

export interface FoundOn { resource: string; status: string; message: string }

export interface Misconfiguration {
  entry: FindingCatalogEntry
  /** the engine names this check as a driver of a path from the asset */
  drives: boolean
  /** what the scan found on the asset or on a resource its paths cross */
  found: FoundOn[]
}

export interface AssetDetail {
  /** the ranked paths whose first hop is this asset, highest score first */
  attacks: AttackPath[]
  /** the asset and every node those paths cross (never `internet`) */
  nodes: string[]
  vulnerabilities: IngestedVuln[]
  misconfigurations: Misconfiguration[]
  /** the choke points that sit on those paths */
  chokes: ChokePoint[]
}

export function assetDetail(
  assetId: string, paths: AttackPath[], chokes: ChokePoint[],
  catalog: FindingCatalogEntry[], vulns: IngestedVuln[],
): AssetDetail {
  // every path begins at `internet`, so edges[0] = [internet, <asset>, EXPOSED_TO]
  const attacks = paths
    .filter((p) => p.edges?.[0]?.[1] === assetId || (!p.edges?.length && p.nodes[1] === assetId))
    .sort((a, b) => b.score - a.score)
  const nodeSet = new Set<string>([assetId])
  for (const p of attacks) for (const n of p.nodes) if (n !== 'internet') nodeSet.add(n)
  const nodes = [...nodeSet]
  // A capability node (capability:admin:<account>) is a terminal, not a resource a finding
  // names: its last segment is the account id, which would match every account-level row.
  const segs = new Set(nodes.filter((n) => !/^cap(ability)?:/.test(n)).map(seg))
  // The hub records, on a vulnerability, the path it drives (the nodes joined by " -> ").
  // That is how a CVE on an image the instance runs belongs to this asset although the
  // image is not a node of the path.
  const routes = new Set(attacks.map((p) => p.nodes.join(' -> ')))
  // a driver may be written `CHECK:detail` (VULN-02:CVE-2021-44228); the check is the part before the colon
  const drivers = new Set(attacks.flatMap((p) => (p.driving_findings ?? []).map((d) => String(d).split(':')[0])))

  const vulnerabilities = vulns
    .filter((v) => nodeSet.has(v.node_id) || segs.has(seg(v.node_id))
      || (v.driving_path != null && routes.has(v.driving_path)))
    .sort((a, b) => Number(a.suppressed) - Number(b.suppressed)
      || Number(b.kev) - Number(a.kev)
      || (b.priority_score ?? 0) - (a.priority_score ?? 0)
      || a.cve.localeCompare(b.cve))

  const misconfigurations: Misconfiguration[] = []
  for (const entry of catalog) {
    if (entry.status !== 'FAIL' && entry.status !== 'WARN') continue
    const rows: FoundOn[] = (entry.evidence ?? []).map((x) => ({
      resource: x.resource, status: x.status, message: x.message }))
    const said = new Set(rows.map((r) => r.resource))
    // an entry stored before the catalog carried evidence names its resources only
    for (const r of entry.affected ?? []) {
      if (!said.has(r)) rows.push({ resource: r, status: '', message: '' })
    }
    const found = rows.filter((r) => r.resource && (nodeSet.has(r.resource) || segs.has(seg(r.resource))))
    const drives = drivers.has(entry.check_id)
    if (drives || found.length > 0) misconfigurations.push({ entry, drives, found })
  }
  misconfigurations.sort((a, b) => Number(b.drives) - Number(a.drives)
    || rank(a.entry.severity) - rank(b.entry.severity)
    || a.entry.check_id.localeCompare(b.entry.check_id))

  return {
    attacks, nodes, vulnerabilities, misconfigurations,
    chokes: chokes.filter((c) => nodeSet.has(c.node_id)),
  }
}

/** A vulnerability's fix, in words; null when no fixed version is known. */
export function vulnFix(v: Pick<IngestedVuln, 'package' | 'installed_version' | 'fixed_version'>): string | null {
  if (!v.fixed_version) return null
  return `Upgrade ${v.package} from ${v.installed_version} to ${v.fixed_version}.`
}

/**
 * The same selection for ONE virtual machine (the Patch Management instance page): only
 * what names the machine itself, never the other resources on its paths.
 *
 * ``names`` are the ways a finding may write the machine: its instance id and its Name
 * tag. A path is the machine's when the machine is a node of it.
 */
export function instanceDetail(
  instanceId: string, names: string[], paths: AttackPath[], chokes: ChokePoint[],
  catalog: FindingCatalogEntry[], vulns: IngestedVuln[],
): AssetDetail {
  const idSeg = seg(instanceId)
  const known = new Set([idSeg, ...names.filter(Boolean).map((n) => n.trim().toLowerCase())])
  const isMachine = (node: string) => seg(node) === idSeg
  const attacks = paths.filter((p) => p.nodes.some(isMachine)).sort((a, b) => b.score - a.score)
  const nodes = [...new Set(attacks.flatMap((p) => p.nodes.filter(isMachine)))]
  const routes = new Set(attacks.map((p) => p.nodes.join(' -> ')))
  // a driver may be written `CHECK:detail` (VULN-02:CVE-2021-44228); the check is the part before the colon
  const drivers = new Set(attacks.flatMap((p) => (p.driving_findings ?? []).map((d) => String(d).split(':')[0])))

  const vulnerabilities = vulns
    .filter((v) => isMachine(v.node_id) || (v.driving_path != null && routes.has(v.driving_path)))
    .sort((a, b) => Number(a.suppressed) - Number(b.suppressed)
      || Number(b.kev) - Number(a.kev)
      || (b.priority_score ?? 0) - (a.priority_score ?? 0)
      || a.cve.localeCompare(b.cve))

  const misconfigurations: Misconfiguration[] = []
  for (const entry of catalog) {
    if (entry.status !== 'FAIL' && entry.status !== 'WARN') continue
    const rows: FoundOn[] = (entry.evidence ?? []).map((x) => ({
      resource: x.resource, status: x.status, message: x.message }))
    const said = new Set(rows.map((r) => r.resource))
    for (const r of entry.affected ?? []) {
      if (!said.has(r)) rows.push({ resource: r, status: '', message: '' })
    }
    const found = rows.filter((r) => r.resource
      && (known.has(seg(r.resource)) || known.has(r.resource.trim().toLowerCase())))
    if (found.length > 0) misconfigurations.push({ entry, drives: drivers.has(entry.check_id), found })
  }
  misconfigurations.sort((a, b) => Number(b.drives) - Number(a.drives)
    || rank(a.entry.severity) - rank(b.entry.severity)
    || a.entry.check_id.localeCompare(b.entry.check_id))

  return {
    attacks, nodes, vulnerabilities, misconfigurations,
    chokes: chokes.filter((c) => isMachine(c.node_id)),
  }
}

/** The detail page of a virtual machine in the patch dataset. */
export function instanceHref(i: { id: string; account: string }): string {
  return `/patch-management/instance?account=${encodeURIComponent(i.account)}&id=${encodeURIComponent(i.id)}`
}

// ── what a detail page could NOT check ────────────────────────────────────────
// Both detail pages take choke points from the account summary, which lists the top ten
// only, and attack paths from a list the engine may have cut. A page that finds nothing
// in a cut list has not established that there is nothing.

type SummaryLimits = Pick<AccountSummary, 'choke_points' | 'choke_points_total' | 'choke_points_truncated'
  | 'attack_paths_partial' | 'caveats'>

export interface DetailLimits {
  /** the summary's choke-point list is cut, or its state is unknown (summary unread) */
  chokesCut: boolean
  /** the sentence to show in the Resolution section; null when the list was whole */
  chokesNote: string | null
  /** the scan's own ranked path list is partial */
  pathsPartial: boolean
  pathsNote: string | null
}

/**
 * `summary` is the account summary, or null when it could not be read (the page shows that
 * error itself; the choke-point check then did not happen at all).
 */
export function detailLimits(summary: SummaryLimits | null | undefined): DetailLimits {
  if (!summary) return { chokesCut: true, chokesNote: null, pathsPartial: false, pathsNote: null }
  const shown = (summary.choke_points ?? []).length
  const more = serverCapNote(shown, summary.choke_points_total)
  const cut = Boolean(summary.choke_points_truncated) || more !== null
  const caveat = (summary.caveats ?? []).find((c) => /ranked attack paths/.test(c) && /partial/.test(c))
  const partial = Boolean(summary.attack_paths_partial)
  return {
    chokesCut: cut,
    chokesNote: cut
      ? `This page checked the top ${shown} choke points only${typeof summary.choke_points_total === 'number' ? `, of ${summary.choke_points_total}` : ''}${more ? ` (${more})` : ''}. This resource may be a choke point that is not among them.`
      : null,
    pathsPartial: partial,
    pathsNote: partial
      ? `The scan's ranked attack-path list is partial, so a path that is not listed here may exist.${caveat ? ` ${caveat}` : ''}`
      : null,
  }
}

/**
 * May the Resolution section say that nothing on the page has a recorded fix? Only when
 * every list it would have drawn a fix from was read whole.
 */
export function mayClaimNoFix(l: DetailLimits, o: { summaryUnread: boolean; vulnsCut: boolean }): boolean {
  return !l.chokesCut && !o.summaryUnread && !o.vulnsCut
}
