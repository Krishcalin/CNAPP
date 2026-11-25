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

/** Port of cnapp_connectors.ticket_discrepancy — keep the two identical. */
export function ticketDiscrepancy(state: TicketState | string, findingPresent: boolean): Discrepancy {
  if ((state === 'resolved' || state === 'closed') && findingPresent) return 'ticket_closed_finding_open'
  if ((state === 'open' || state === 'in_progress') && !findingPresent) return 'finding_resolved_ticket_open'
  return null
}

/** Port of PlatformService.account_tickets for sample mode: join stored rows to their
 *  connectors (a row whose connector is gone is dropped, as the hub drops it) and to the
 *  set of check ids present in the latest catalog. */
export function annotateTickets(account: string, rows: StoredTicket[], connectors: Connector[],
  present: Set<string>): AccountTickets {
  const byId = new Map(connectors.map((c) => [c.connector_id, c]))
  const tickets: TicketRow[] = []
  for (const r of rows) {
    const c = byId.get(r.connector_id)
    if (!c) continue
    const fp = r.check_id != null && present.has(r.check_id)
    tickets.push({
      connector_id: r.connector_id, connector_name: c.name, connector_type: c.type,
      check_id: r.check_id, external_ref: r.external_ref, state: r.state,
      raw_status: r.raw_status, synced_at: r.synced_at, error: r.error,
      finding_present: fp, discrepancy: ticketDiscrepancy(r.state, fp),
    })
  }
  return { account, scanned: present.size > 0, tickets,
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
