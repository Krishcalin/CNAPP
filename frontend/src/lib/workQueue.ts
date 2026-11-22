/**
 * workQueue — reading the hub's ordered list of open findings (GET /org/workqueue).
 *
 * The hub decides the order and says why each row is where it is (engine/cnapp_workqueue).
 * This filters the rows and words two of their fields. It never re-sorts: a list a reader
 * re-ordered by one column is no longer the queue.
 */
import type { WorkItem } from '../api/types'

export const TIER_LABEL: Record<string, string> = {
  path: 'On an attack path', exploited: 'Known exploited', sla: 'SLA at risk', severity: 'By severity',
}
export const TIERS = ['path', 'exploited', 'sla', 'severity'] as const

export const SLA_LABEL: Record<string, string> = {
  breached: 'Past SLA', approaching: 'Approaching SLA', within: 'Within SLA',
  paused: 'Paused by exception', 'no-policy': 'No SLA for this severity',
}

/** 'bad' past the window, 'warn' approaching, 'held' under an exception, else 'plain'. */
export function slaTone(state: string): 'bad' | 'warn' | 'held' | 'plain' {
  return state === 'breached' ? 'bad' : state === 'approaching' ? 'warn' : state === 'paused' ? 'held' : 'plain'
}

/** Who owns the row, or the reason nobody is named. Never a blank. */
export function ownerText(o: WorkItem['owner'], established: boolean): { text: string; known: boolean } {
  if (!established) return { text: 'Ownership not established: no application registry', known: false }
  if (!o.app_id) return { text: `Unowned: ${o.basis || 'no application claims this resource'}`, known: false }
  if (!o.owner) return { text: `${o.name ?? o.app_id} · the application names no owner`, known: false }
  return { text: `${o.owner} · ${o.name ?? o.app_id}`, known: true }
}

export interface QueueFilter { q: string; tier: string | null; sla: string | null; unowned: boolean }
export const NO_FILTER: QueueFilter = { q: '', tier: null, sla: null, unowned: false }

/** The rows that match, in the hub's order. */
export function filterQueue(rows: WorkItem[], f: QueueFilter): WorkItem[] {
  const q = f.q.trim().toLowerCase()
  return rows.filter((r) => {
    if (f.tier && r.tier !== f.tier) return false
    if (f.sla && r.sla.state !== f.sla) return false
    if (f.unowned && r.owner.app_id) return false
    if (q && !`${r.check_id} ${r.resource ?? ''} ${r.account} ${r.section ?? ''} ${r.owner.name ?? ''} ${r.owner.owner ?? ''}`.toLowerCase().includes(q)) return false
    return true
  })
}
