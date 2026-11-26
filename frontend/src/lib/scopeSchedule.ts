/**
 * A scope's scan cadence and the line Cloud Connections shows for it
 * (GET /scopes/{scope_uid}/schedule, schema v52).
 *
 * When the scheduler will not queue the scope the hub says why (`held`), and that reason
 * is shown as it is: a schedule that silently does nothing would read as a scope that is
 * being watched (CLAUDE.md rule 16: a withheld figure shows its reason).
 */

export interface ScopeSchedule {
  scope_uid: string
  scan_schedule: string
  last_queued_at: number | null
  last_scan_at: number | null
  next_due_at: number | null
  held: string | null
}

export const CADENCES: { value: string; label: string }[] = [
  { value: 'off', label: 'manual' },
  { value: 'hourly', label: 'hourly' },
  { value: 'daily', label: 'daily' },
  { value: 'weekly', label: 'weekly' },
]

/** The selector's value. A cadence the console has no option for (interval:N, set
 *  through the API) is shown as itself rather than as "manual". */
export function cadenceOptions(current: string): { value: string; label: string }[] {
  return CADENCES.some((c) => c.value === current) ? CADENCES
    : [...CADENCES, { value: current, label: current.replace('interval:', 'every ') + (current.startsWith('interval:') ? 's' : '') }]
}

function span(seconds: number): string {
  if (seconds < 90) return 'a minute'
  if (seconds < 3600) return `${Math.round(seconds / 60)} min`
  if (seconds < 86400) return `${Math.round(seconds / 3600)} h`
  return `${Math.round(seconds / 86400)} d`
}

/** "last scanned 2 h ago · next scan in 4 h", or the hub's reason it is held. */
export function scheduleLine(s: ScopeSchedule, now: number): string {
  const last = s.last_scan_at ? `last scanned ${span(Math.max(0, now - s.last_scan_at))} ago` : 'never scanned'
  if (s.held) return `${last} · ${s.held}`
  if (s.next_due_at === null) return last
  const wait = s.next_due_at - now
  return `${last} · ${wait <= 60 ? 'next scan due now' : `next scan in ${span(wait)}`}`
}
