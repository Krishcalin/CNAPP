/**
 * The Clusters screen's logic (GET /org/clusters, /org/clusters/namespaces, /workloads).
 *
 * A figure the hub does not hold arrives as null with its reason beside it, and is shown as
 * that reason, never as 0 or a dash (CLAUDE.md rules 2 and 16): an unscanned cluster, one
 * scanned before the inventory was stored, a list the token may not read. A stale cluster
 * says why it is stale. Policies the scan proposed are "proposed (audit)": MonitorCloud
 * applies none of them.
 */

export type Sev = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
export const SEVS: Sev[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

export interface ClusterNodes {
  ready: number
  not_ready: number
  unknown: number
  unschedulable: number
  kubelet_versions: Record<string, number>
}

export interface ClusterRow {
  scope_uid: string
  name: string
  distro: string | null
  status: string | null
  health: string | null
  health_detail: string | null
  onboarded_at: number | null
  last_scan_at: number | null
  last_scan_status: string | null
  scan_schedule: string | null
  next_due_at: number | null
  held: string | null
  stale: boolean
  stale_reason: string | null
  runner_last_report_at: number | null
  counts: Record<'namespaces' | 'workloads' | 'pods' | 'nodes', number | null>
  counts_why: Partial<Record<'namespaces' | 'workloads' | 'pods' | 'nodes', string>>
  nodes: ClusterNodes | null
  findings: Record<Sev, number> | null
  cis_failing: number | null
  attack_paths: number | null
  critical_paths: number | null
  alerts: { detections: number | null; incidents: number | null; why?: string; window_hours: number }
  policies: { proposed: number | null; mode: string; applied: number }
  tags: string[]
}

export interface OrgClusters {
  clusters: ClusterRow[]
  clusters_total: number
  clusters_truncated: boolean
  window_hours: number
  admission: string
  computed_at: number
}

export interface NamespaceRow {
  scope_uid: string
  cluster: string
  name: string
  system: boolean
  pods: number | null
  workloads: number | null
  findings: Record<Sev, number>
  failing: number
}

export interface WorkloadRow {
  scope_uid: string
  cluster: string
  namespace: string
  kind: string
  name: string
  inferred_from?: string
  pods: number
  findings: Record<Sev, number>
  failing: number
}

interface Listed { scope_uid: string; why?: string; total?: number }
export type OrgNamespaces = { namespaces: NamespaceRow[]; namespaces_total: number; namespaces_truncated: boolean; not_inventoried: Listed[]; cut_by_scan: Listed[] }
export type OrgWorkloads = { workloads: WorkloadRow[]; workloads_total: number; workloads_truncated: boolean; not_inventoried: Listed[]; cut_by_scan: Listed[] }

export const WINDOWS: { hours: number; label: string }[] = [
  { hours: 24, label: 'Last 24 hours' },
  { hours: 168, label: 'Last 7 days' },
  { hours: 720, label: 'Last 30 days' },
]

/** A count, or the reason the hub does not hold it. */
export function figure(value: number | null | undefined, why?: string | null): { text: string; held: boolean; why: string | null } {
  if (typeof value === 'number') return { text: String(value), held: true, why: null }
  return { text: 'not held', held: false, why: why || 'the hub does not hold this figure' }
}

/** "1 Ready · 1 not Ready · 1 unknown · 1 cordoned", or null when the nodes were not read. */
export function nodesLine(n: ClusterNodes | null): string | null {
  if (!n) return null
  const parts = [`${n.ready} Ready`]
  if (n.not_ready) parts.push(`${n.not_ready} not Ready`)
  if (n.unknown) parts.push(`${n.unknown} unknown`)
  if (n.unschedulable) parts.push(`${n.unschedulable} cordoned`)
  const versions = Object.keys(n.kubelet_versions)
  if (versions.length) parts.push(`kubelet ${versions.join(', ')}`)
  return parts.join(' · ')
}

/** Every label the rows carry, sorted, for the filter. */
export function allTags(rows: { tags: string[] }[]): string[] {
  return [...new Set(rows.flatMap((r) => r.tags))].sort()
}

/** Rows holding EVERY chosen label (an AND filter: "env=prod" and "team/payments"). */
export function withTags<T extends { tags: string[] }>(rows: T[], chosen: string[]): T[] {
  return chosen.length ? rows.filter((r) => chosen.every((t) => r.tags.includes(t))) : rows
}

/** Parse the label editor's text: comma or space separated. The hub validates again. */
export const TAG_RE = /^[A-Za-z0-9._:/=-]{1,63}$/
export function parseTags(text: string): { tags: string[]; bad: string[] } {
  const parts = [...new Set(text.split(/[\s,]+/).map((t) => t.trim()).filter(Boolean))]
  return { tags: parts.filter((t) => TAG_RE.test(t)).sort(), bad: parts.filter((t) => !TAG_RE.test(t)) }
}

/** What an action over several clusters did: each one's outcome, never one summary line
 *  that hides a refusal. */
export interface BulkOutcome { scope_uid: string; ok: boolean; text: string }
export function bulkSummary(out: BulkOutcome[]): string {
  const ok = out.filter((o) => o.ok).length
  const bad = out.length - ok
  return bad === 0 ? `Done for all ${ok}.` : `Done for ${ok} of ${out.length}; ${bad} refused (listed below).`
}

export function totalFindings(f: Record<Sev, number> | null): number | null {
  return f ? SEVS.reduce((n, s) => n + (f[s] ?? 0), 0) : null
}
