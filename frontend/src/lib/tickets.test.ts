import { describe, expect, it } from 'vitest'
import { annotateTickets, ticketDiscrepancy, type StoredTicket } from './tickets'
import type { Connector } from '../api/types'

const conn = (id: string): Connector => ({
  connector_id: id, type: 'servicenow', name: `SN ${id}`, enabled: true, config: {},
  secret_configured: true, created_by: null, last_test_at: null, last_test_status: null,
  last_test_detail: null, created_at: 0, updated_at: 0,
})
const row = (check: string | null, state: StoredTicket['state'], cid = 'c1'): StoredTicket => ({
  connector_id: cid, account: '1', check_id: check, external_ref: 'x', state,
  raw_status: state, synced_at: 1, error: null,
})

describe('ticketDiscrepancy (port of cnapp_connectors.ticket_discrepancy)', () => {
  it('flags a closed or resolved ticket on a present finding', () => {
    expect(ticketDiscrepancy('closed', true)).toBe('ticket_closed_finding_open')
    expect(ticketDiscrepancy('resolved', true)).toBe('ticket_closed_finding_open')
  })
  it('flags an open ticket whose finding a rescan no longer sees', () => {
    expect(ticketDiscrepancy('open', false)).toBe('finding_resolved_ticket_open')
    expect(ticketDiscrepancy('in_progress', false)).toBe('finding_resolved_ticket_open')
  })
  it('says nothing when they agree, or when the state is unknown', () => {
    expect(ticketDiscrepancy('open', true)).toBeNull()
    expect(ticketDiscrepancy('closed', false)).toBeNull()
    expect(ticketDiscrepancy('unknown', true)).toBeNull()
    expect(ticketDiscrepancy('unknown', false)).toBeNull()
  })
})

describe('annotateTickets (port of PlatformService.account_tickets)', () => {
  it('joins to connectors and the present set, and counts discrepancies', () => {
    const out = annotateTickets('1', [row('A', 'closed'), row('B', 'open'), row('C', 'open', 'gone')],
      [conn('c1')], new Set(['A']))
    expect(out.tickets.map((t) => [t.check_id, t.finding_present, t.discrepancy])).toEqual([
      ['A', true, 'ticket_closed_finding_open'],
      ['B', false, 'finding_resolved_ticket_open'],
    ])
    expect(out.discrepancies).toBe(2)
    expect(out.tickets[0].connector_name).toBe('SN c1')
  })
  it('a row without a check id is never "present"', () => {
    const out = annotateTickets('1', [row(null, 'closed')], [conn('c1')], new Set(['A']))
    expect(out.tickets[0].finding_present).toBe(false)
    expect(out.tickets[0].discrepancy).toBeNull()
  })
  it('an account with no catalog is not reported as scanned', () => {
    expect(annotateTickets('1', [], [conn('c1')], new Set()).scanned).toBe(false)
  })
})
