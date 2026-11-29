// Ticket status read-back, the console half of cnapp_connectors.ticket_discrepancy and
// PlatformService.account_tickets. A ticket's state ANNOTATES its finding; it never
// resolves one (only a rescan does), so the useful thing to show is the disagreement.
import type { AccountTickets, Connector, TicketRow, TicketState } from '../api/types'

/** A ticket_status row as the hub stores it (and as the sample fixture carries it). */
export interface StoredTicket {
  connector_id: string
  account: string
  check_id: string | null
  external_ref: string
  state: TicketState
  raw_status: string | null
  synced_at: number
  error: string | null
}

export type Discrepancy = TicketRow['discrepancy']

/**
 * Port of cnapp_connectors.ticket_discrepancy — keep the two identical. `findingPresent`
 * is null when no scan established it either way (no stored scan, or the check was not
 * evaluated). That is never a disagreement: "a rescan resolved the finding" needs a scan
 * that looked (review 2026-11-29, CB-3).
 */
export function ticketDiscrepancy(state: TicketState | string, findingPresent: boolean | null): Discrepancy {
  if (findingPresent == null) return null
  if ((state === 'resolved' || state === 'closed') && findingPresent) return 'ticket_closed_finding_open'
  if ((state === 'open' || state === 'in_progress') && !findingPresent) return 'finding_resolved_ticket_open'
  return null
}

export const NO_STORED_SCAN = 'no scan of this account is stored'
export const NO_CHECK = 'the ticket names no check'

/** Port of PlatformService.account_tickets for sample mode: join stored rows to their
 *  connectors (a row whose connector is gone is dropped, as the hub drops it) and to the
 *  set of check ids present in the latest catalog. With no catalog nothing is established.
 *  The sample catalog is of a scan that evaluated every check, so a check absent from it
 *  passed; the hub decides that per check from the scan's results (cc.finding_presence). */
export function annotateTickets(account: string, rows: StoredTicket[], connectors: Connector[],
  present: Set<string>): AccountTickets {
  const byId = new Map(connectors.map((c) => [c.connector_id, c]))
  const scanned = present.size > 0
  const tickets: TicketRow[] = []
  for (const r of rows) {
    const c = byId.get(r.connector_id)
    if (!c) continue
    const fp = !scanned || r.check_id == null ? null : present.has(r.check_id)
    tickets.push({
      connector_id: r.connector_id, connector_name: c.name, connector_type: c.type,
      check_id: r.check_id, external_ref: r.external_ref, state: r.state,
      raw_status: r.raw_status, synced_at: r.synced_at, error: r.error,
      finding_present: fp, finding_reason: fp == null ? (scanned ? NO_CHECK : NO_STORED_SCAN) : '',
      discrepancy: ticketDiscrepancy(r.state, fp),
    })
  }
  return { account, scanned, tickets,
    discrepancies: tickets.filter((t) => t.discrepancy).length }
}

export const DISCREPANCY_TEXT: Record<NonNullable<Discrepancy>, string> = {
  ticket_closed_finding_open: 'The ticket is closed, but the finding is still in the latest scan',
  finding_resolved_ticket_open: 'A rescan resolved the finding, but the ticket is still open',
}

export const STATE_LABEL: Record<TicketState, string> = {
  open: 'Open', in_progress: 'In progress', resolved: 'Resolved', closed: 'Closed',
  unknown: 'Unknown',
}

/**
 * The "Latest scan" cell. The screen printed "not present" for every ticket whose check
 * was not in the catalog, including an account never scanned and a check the scan could
 * not evaluate, and then "A rescan resolved the finding" beside it (CB-3). `scanned` is
 * the hub's own statement that a scan is stored; an older hub's boolean `finding_present`
 * is not trusted without it.
 */
export function scanCell(t: Pick<TicketRow, 'finding_present' | 'finding_reason'>, scanned: boolean): { text: string; established: boolean } {
  if (!scanned) return { text: `not established: ${NO_STORED_SCAN}`, established: false }
  if (t.finding_present == null) {
    return { text: `not established: ${t.finding_reason || 'the hub did not say why'}`, established: false }
  }
  return { text: t.finding_present ? 'still present' : 'passed in the latest scan', established: true }
}

/** The "Note" cell: the disagreement, "agrees", or that there is nothing to compare with. */
export function noteCell(t: Pick<TicketRow, 'finding_present' | 'finding_reason' | 'discrepancy' | 'error'>, scanned: boolean): { text: string; tone: 'crit' | 'muted' } {
  if (t.error) return { text: `Could not read: ${t.error}`, tone: 'crit' }
  if (!scanCell(t, scanned).established) return { text: 'Nothing to compare the ticket with', tone: 'muted' }
  if (t.discrepancy) return { text: DISCREPANCY_TEXT[t.discrepancy], tone: 'crit' }
  return { text: 'agrees', tone: 'muted' }
}

/** How many tickets disagree with a scan that established something. Never counts a row
 *  of an account with no stored scan, whatever an older hub put in `discrepancies`. */
export function disagreements(v: Pick<AccountTickets, 'scanned' | 'tickets'>): number {
  return v.tickets.filter((t) => !t.error && t.discrepancy && scanCell(t, v.scanned).established).length
}
