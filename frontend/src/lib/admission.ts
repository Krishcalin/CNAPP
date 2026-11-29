// The Admission Control screen's statements (review 2026-11-29, CB-6 and CB-17).
//
// The hub answers a member restricted to visibility groups with no decision at all and a
// `withheld` reason: a decision is stored under a cluster label, and no group can select
// one. The screen ignored the reason and drew three zero tiles and "No admission decisions
// are recorded", which tells that member the webhook blocked nothing. And the roll-up was
// counted over the 500 most recent rows, with nothing saying so.

import { serverCapNote } from './cap'
import type { AdmissionLedger } from '../api/types'

export interface AdmissionState {
  /** the hub's reason for showing no decision; null when the ledger was read */
  withheld: string | null
  /** "Showing 500 of 1,234 decisions ..." or null when the list is whole */
  cut: string | null
  /** whether the roll-up counts every decision (a hub that declares a total) or only the
   *  rows listed (an older hub, which sends at most its limit) */
  countsAreTotals: boolean
}

export function admissionState(l: Pick<AdmissionLedger, 'decisions' | 'decisions_total' | 'withheld'>): AdmissionState {
  const withheld = typeof l.withheld === 'string' && l.withheld.trim()
    ? l.withheld.trim().replace(/^./, (c) => c.toUpperCase()) : null
  const more = serverCapNote(l.decisions.length, l.decisions_total)
  return {
    withheld,
    cut: more
      ? `Showing the ${l.decisions.length.toLocaleString()} most recent of ${(l.decisions_total as number).toLocaleString()} decisions (${more}). The counts above are over all of them; search and filters apply to the ones shown.`
      : null,
    countsAreTotals: typeof l.decisions_total === 'number',
  }
}
