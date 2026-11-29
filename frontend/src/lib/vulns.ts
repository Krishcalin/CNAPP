/**
 * vulns — the decisions the Vulnerabilities screen makes about one ingested CVE row, kept
 * out of the component so each has a test.
 *
 * WHY THIS EXISTS
 * ---------------
 * The screen ranks by reachability, and it used to say "not reachable" for every row that
 * was not on a path. A row whose owner could not be mapped to a resource in the scan graph
 * (`mapping_status: 'unmapped'`, node `ingest:image:<key>`) was never tested for
 * reachability at all: there is no node to start from. "Not reachable" was a verdict nobody
 * reached, and the default facet then hid the row. The same rule covers the figures the
 * row withholds: a missing EPSS score or exploit record says why, never a dash.
 */
import type { IngestedVuln, VulnDbStatus } from '../api/types'
import { serverCapNote } from './cap'

type Row = Pick<IngestedVuln, 'suppressed' | 'reaches_crown' | 'on_attack_path'
  | 'reachable_from_internet' | 'mapping_status'>

/** The owner of the CVE is not a resource in the scan graph, so nothing was evaluated. */
export function isUnmapped(v: Pick<IngestedVuln, 'mapping_status'>): boolean {
  return v.mapping_status === 'unmapped'
}

export type ReachKind = 'suppressed' | 'crown' | 'path' | 'internet' | 'unmapped' | 'none'
export interface ReachChip { kind: ReachKind; label: string; fg: string; bg: string }

/** The reachability chip of a row. `unmapped` is its own state, not "not reachable". */
export function reachChip(v: Row): ReachChip {
  if (v.suppressed) return { kind: 'suppressed', label: 'VEX suppressed', fg: 'var(--ink3)', bg: 'var(--panel2)' }
  if (v.reaches_crown) return { kind: 'crown', label: 'Internet → crown', fg: 'var(--crit)', bg: 'var(--critbg)' }
  if (v.on_attack_path) return { kind: 'path', label: 'on attack path', fg: 'var(--high)', bg: 'var(--highbg)' }
  if (v.reachable_from_internet) return { kind: 'internet', label: 'internet-reachable', fg: 'var(--med)', bg: 'var(--medbg)' }
  if (isUnmapped(v)) return { kind: 'unmapped', label: 'owner not mapped · reachability not evaluated', fg: 'var(--ink2)', bg: 'var(--panel2)' }
  return { kind: 'none', label: 'not reachable', fg: 'var(--ink3)', bg: 'var(--panel2)' }
}

/** A row is drawn muted when it is settled as low concern. An unmapped row is not settled. */
export function isMuted(v: Row): boolean {
  if (v.suppressed) return true
  if (isUnmapped(v)) return false
  return !v.on_attack_path
}

/** What the open row says when it has no driving path. */
export function noPathText(v: Row): string {
  return isUnmapped(v)
    ? 'The owner of this CVE could not be mapped to a resource in the scan graph, so reachability was not evaluated. It is ranked by intrinsic exploitability only. Upload the scan with a target resource to map it.'
    : 'No end-to-end attack path. Ranked by intrinsic exploitability only.'
}

/** The EPSS cell: the score, or why there is none. */
export function epssText(v: Pick<IngestedVuln, 'epss'>): string {
  return v.epss != null ? `EPSS ${(v.epss * 100).toFixed(0)}%` : 'no EPSS score'
}

/** The Exploit field: the hub records YES, another value, or nothing. */
export function exploitText(v: Pick<IngestedVuln, 'exploit_available'>): string {
  const x = String(v.exploit_available ?? '').toUpperCase()
  if (x === 'YES') return 'available'
  if (x === '') return 'not recorded by the hub'
  return 'none known to the hub'
}

/**
 * The KEV field. "no" cannot tell "not on the list" from "this hub holds no list", so the
 * answer names the catalog it was checked against. `status` is the hub's signature
 * database status; null when it could not be read.
 */
export function kevText(v: Pick<IngestedVuln, 'kev'>, status: Pick<VulnDbStatus, 'kev_count'> | null | undefined): string {
  if (v.kev) return 'yes, known exploited'
  if (!status) return 'not marked (the state of the hub KEV catalog could not be read)'
  if (!status.kev_count) return 'not evaluated: this hub holds no KEV catalog'
  return `not listed (KEV catalog: ${status.kev_count.toLocaleString('en-US')} entries)`
}

// ── facets ────────────────────────────────────────────────────────────────────
export type Facet = 'reachable' | 'kev' | 'onpath' | 'c2c' | 'unmapped' | 'all'

export const FACET_LABEL: Record<Facet, string> = {
  reachable: 'Reachable + KEV', kev: 'KEV only', onpath: 'On attack path',
  c2c: 'Code → cloud', unmapped: 'Owner not mapped', all: 'All',
}

type FacetRow = Pick<IngestedVuln, 'suppressed' | 'on_attack_path' | 'kev' | 'mapping_status' | 'code_to_cloud'>

/** The rows a facet shows. `keep` holds the deep-linked row through every filter. */
export function facetRows<T extends FacetRow>(all: readonly T[], facet: Facet, showSuppressed: boolean,
                                             keep: (v: T) => boolean = () => false): T[] {
  let rows = all.filter((v) => showSuppressed || !v.suppressed || keep(v))
  if (facet === 'reachable') rows = rows.filter((v) => v.on_attack_path || (v.kev && !v.suppressed) || keep(v))
  else if (facet === 'kev') rows = rows.filter((v) => v.kev || keep(v))
  else if (facet === 'onpath') rows = rows.filter((v) => v.on_attack_path || keep(v))
  else if (facet === 'c2c') rows = rows.filter((v) => (v.code_to_cloud?.rank ?? 0) >= 4 || keep(v))
  else if (facet === 'unmapped') rows = rows.filter((v) => isUnmapped(v) || keep(v))
  return rows
}

/** Rows the default facet leaves out although their reachability was never evaluated. */
export function unmappedCount(all: readonly FacetRow[]): number {
  return all.filter((v) => isUnmapped(v) && !v.suppressed).length
}

/**
 * The empty state. It names the facet, and it says "no CVE" only when the hub returned
 * none at all: an empty facet over a non-empty list is a filter result, not a clean scope.
 */
export function emptyText(facet: Facet, total: number, unmapped: number): string {
  if (total === 0) {
    return 'No externally-reported CVEs in this scope. Upload a SARIF / CycloneDX / SPDX scan to map them to resources and rank them.'
  }
  const rest = `${total.toLocaleString('en-US')} CVE${total === 1 ? ' is' : 's are'} in this scope`
  if (facet === 'reachable' && unmapped > 0) {
    return `No CVE matches “${FACET_LABEL[facet]}”. ${rest}, and ${unmapped.toLocaleString('en-US')} of them ${unmapped === 1 ? 'has' : 'have'} an owner that is not mapped to a resource, so ${unmapped === 1 ? 'its' : 'their'} reachability was not evaluated. Open “${FACET_LABEL.unmapped}” or “All”.`
  }
  return `No CVE matches “${FACET_LABEL[facet]}”. ${rest}: choose “All” to see them.`
}

// ── a list the hub cut ────────────────────────────────────────────────────────
/** The hub's declared list (`?declare=1`): the rows it sent and how many there were. */
export interface VulnListView {
  vulns: IngestedVuln[]
  /** undefined when the hub did not declare (an older hub answering a bare list) */
  vulns_total?: number
  vulns_truncated?: boolean
}

/** An older hub ignores `declare=1` and answers the bare list: keep it, with no total. */
export function asVulnListView(r: VulnListView | IngestedVuln[]): VulnListView {
  return Array.isArray(r) ? { vulns: r } : r
}

/** The hub's default list limit. A bare list of exactly this length may be a cut one. */
export const HUB_VULN_LIMIT = 2000

/**
 * The sentence shown beside the tiles when the list is not the whole inventory, or null
 * when the hub declared it complete. `what` names the thing the caller counted.
 */
export function vulnCutNote(view: Pick<VulnListView, 'vulns_total' | 'vulns_truncated'> & { vulns: readonly unknown[] },
                            what = 'The figures on this page'): string | null {
  const shown = view.vulns.length
  const more = serverCapNote(shown, view.vulns_total)
  if (more) {
    return `The hub sent the ${shown.toLocaleString('en-US')} highest-priority CVE rows of ${view.vulns_total!.toLocaleString('en-US')} (${more}). ${what} cover those ${shown.toLocaleString('en-US')} only.`
  }
  if (view.vulns_total === undefined && shown >= HUB_VULN_LIMIT) {
    return `The hub sent ${shown.toLocaleString('en-US')} CVE rows, which is its list limit, and did not say whether more exist. ${what} may not cover every row.`
  }
  return null
}
