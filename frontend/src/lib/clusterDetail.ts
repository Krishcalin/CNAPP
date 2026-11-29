/**
 * One cluster's detail page (GET /scopes/{uid}/cluster).
 *
 * Every figure on the page comes from ONE stored scan, taken at `as_of`; a stale cluster's
 * banner says "these figures are as of <date>", so a month-old count is never read as
 * today's. A tile the scan does not hold says why (scan again, not evaluated), never 0.
 * Each framework names its denominator, so "9 failing" reads against how many checks the
 * mapping holds.
 */
import type { ClusterRow, NamespaceRow, WorkloadRow } from './clusters'

export interface HygieneTile {
  check_id: string
  severity: string | null
  title: string
  failing: number | null
  why: string | null
  affected?: string[]
  affected_total?: number
}

export interface FrameworkCoverage {
  framework: string
  mapped: number
  failing: number
  passing: number
  not_evaluated: number
  not_established: number
  not_applicable: number
  not_in_scan: number
  failing_checks: { check_id: string; control: string }[]
}

export interface ConnectionEvent {
  at: number
  status_from: string | null
  status_to: string
  health_from: string | null
  health_to: string
  detail: string | null
}

export type ImageCoverage =
  | { read: false; why: string }
  | { read: true; images: number; images_total: number; images_truncated: boolean
      by_runner: number; by_registry: number; by_both: number; unknown: number; no_digest: number
      runner_state: string; unknown_images: string[]; unknown_images_total: number
      unknown_images_truncated: boolean }

/** One line saying how many running images had their CVEs read, and by what. */
export function imageCoverageLine(c: ImageCoverage | undefined): string {
  if (!c) return 'Scanned before image coverage was kept: scan the cluster again.'
  if (!c.read) return c.why
  const read = c.by_runner + c.by_registry + c.by_both
  const parts = [`${c.by_runner + c.by_both} by the in-cluster runner`, `${c.by_registry + c.by_both} by a registry scan`]
  const tail = c.no_digest ? `; ${c.no_digest} running container${c.no_digest === 1 ? ' reports' : 's report'} no digest and cannot be matched` : ''
  return `CVEs read for ${read} of ${c.images} running image${c.images === 1 ? '' : 's'} (${parts.join(', ')}); ${c.unknown} unknown${tail}.`
}

export interface ClusterDetail {
  scope_uid: string
  provider: string
  applies: boolean
  scanned: boolean
  reason?: string
  as_of?: number | null
  cluster?: ClusterRow
  history?: { events: ConnectionEvent[]; events_total: number; events_truncated: boolean }
  hygiene?: HygieneTile[]
  frameworks?: FrameworkCoverage[]
  runtime?: {
    window_hours: number
    detections: { items: { detection_id: string; title?: string; type?: string; band?: string; last_seen_epoch: number; incident?: boolean }[] | null; items_total?: number; items_truncated?: boolean; why: string | null }
    runner: { state?: string; reason?: string; [k: string]: unknown }
    policies: { mode: string; applied: number; proposed: { name: string | null; namespace: string | null }[] }
  }
  inventory?: { counts: Record<string, number | null>; gaps: Record<string, string>; namespaces: Omit<NamespaceRow, 'scope_uid' | 'cluster'>[]; namespaces_total: number; namespaces_truncated: boolean; workloads: Omit<WorkloadRow, 'scope_uid' | 'cluster'>[]; workloads_total: number; workloads_truncated: boolean } | null
  inventory_why?: string | null
  // whether the CVEs of each image the pods run were read (runner, registry, both, none)
  image_coverage?: ImageCoverage
}

/** "3 failing", "0 failing", or the reason the scan does not say. */
export function tileText(t: HygieneTile): { text: string; held: boolean } {
  return t.failing === null ? { text: t.why ?? 'not held', held: false } : { text: `${t.failing} failing`, held: true }
}

/** "28 checks mapped · 9 failing · 15 passing · 2 not evaluated", the zero tail left out. */
export function frameworkLine(f: FrameworkCoverage): string {
  const parts = [`${f.mapped} check${f.mapped === 1 ? '' : 's'} mapped`, `${f.failing} failing`, `${f.passing} passing`]
  const rest: [number, string][] = [[f.not_evaluated, 'not evaluated'], [f.not_established, 'not established'],
    [f.not_applicable, 'nothing to judge'], [f.not_in_scan, 'not in this scan']]
  for (const [n, label] of rest) if (n) parts.push(`${n} ${label}`)
  return parts.join(' · ')
}

function stamp(epoch: number): string {
  return new Date(epoch * 1000).toISOString().replace('T', ' ').slice(0, 16) + ' UTC'
}

/** The banner over a cluster whose figures are not current, or null when they are. */
export function asOfBanner(d: ClusterDetail): string | null {
  if (!d.applies) return null
  if (!d.scanned) return 'No scan has reached this cluster yet, so there are no figures. Nothing here is clean.'
  const c = d.cluster
  if (c?.stale) {
    const when = d.as_of ? `as of ${stamp(d.as_of)}` : 'from a scan whose time is not recorded'
    return `These figures are ${when}: ${c.stale_reason}.`
  }
  return null
}

/** One history row: "status pending → active", "health healthy → unauthorized". */
export function eventText(e: ConnectionEvent): string {
  if (e.status_from === null && e.health_from === null) return e.detail || 'connection created'
  const parts: string[] = []
  if (e.status_from !== e.status_to) parts.push(`status ${e.status_from} → ${e.status_to}`)
  if (e.health_from !== e.health_to) parts.push(`health ${e.health_from} → ${e.health_to}`)
  return parts.join(', ') || 'recorded'
}

export function eventTone(e: ConnectionEvent): string {
  if (e.health_to === 'healthy' && e.status_to === 'active') return 'var(--low)'
  if (e.health_to === 'unauthorized' || e.status_to === 'denied' || e.status_to === 'disabled') return 'var(--crit)'
  return 'var(--med)'
}
