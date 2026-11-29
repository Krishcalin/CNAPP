import { describe, expect, it } from 'vitest'
import {
  annotateTickets, disagreements, NO_CHECK, NO_STORED_SCAN, noteCell, scanCell, ticketDiscrepancy, type StoredTicket,
} from './tickets'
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
  it('a row without a check id is never "present", and never "resolved" either', () => {
    const out = annotateTickets('1', [row(null, 'closed'), row(null, 'open')], [conn('c1')], new Set(['A']))
    expect(out.tickets.map((t) => [t.finding_present, t.finding_reason, t.discrepancy])).toEqual([
      [null, NO_CHECK, null], [null, NO_CHECK, null],
    ])
  })
  it('an account with no catalog is not reported as scanned', () => {
    expect(annotateTickets('1', [], [conn('c1')], new Set()).scanned).toBe(false)
  })
})

// ── review 2026-11-29, CB-3: "resolved" needs a scan that looked ──────────────
describe('three-valued finding_present (CB-3)', () => {
  it('nothing established is never a disagreement', () => {
    expect(ticketDiscrepancy('open', null)).toBeNull()
    expect(ticketDiscrepancy('closed', null)).toBeNull()
  })

  it('an account with no stored scan establishes nothing about any ticket', () => {
    const out = annotateTickets('1', [row('A', 'open'), row('B', 'closed')], [conn('c1')], new Set())
    expect(out.scanned).toBe(false)
    expect(out.tickets.map((t) => [t.finding_present, t.finding_reason, t.discrepancy])).toEqual([
      [null, NO_STORED_SCAN, null], [null, NO_STORED_SCAN, null],
    ])
    expect(out.discrepancies).toBe(0)
  })

  it('the scan cell says "not established" with the reason, never "not present"', () => {
    expect(scanCell({ finding_present: null, finding_reason: 'the latest scan could not evaluate this check' }, true))
      .toEqual({ text: 'not established: the latest scan could not evaluate this check', established: false })
    expect(scanCell({ finding_present: null }, true).text).toBe('not established: the hub did not say why')
    expect(scanCell({ finding_present: true }, true)).toEqual({ text: 'still present', established: true })
    expect(scanCell({ finding_present: false }, true)).toEqual({ text: 'passed in the latest scan', established: true })
  })

  it('reads `scanned`: an older hub answering false for an unscanned account is not believed', () => {
    const old = { finding_present: false, discrepancy: 'finding_resolved_ticket_open' as const, error: null }
    expect(scanCell(old, false)).toEqual({ text: `not established: ${NO_STORED_SCAN}`, established: false })
    expect(noteCell(old, false)).toEqual({ text: 'Nothing to compare the ticket with', tone: 'muted' })
    expect(disagreements({ scanned: false, tickets: [{ ...old } as never] })).toBe(0)
    // the same row from a scanned account is the disagreement it says it is
    expect(noteCell(old, true)).toEqual({ text: 'A rescan resolved the finding, but the ticket is still open', tone: 'crit' })
    expect(disagreements({ scanned: true, tickets: [{ ...old } as never] })).toBe(1)
  })

  it('a ticket that could not be read shows its error first', () => {
    expect(noteCell({ finding_present: true, discrepancy: null, error: '401' }, true)).toEqual({ text: 'Could not read: 401', tone: 'crit' })
    expect(noteCell({ finding_present: true, discrepancy: null, error: null }, true)).toEqual({ text: 'agrees', tone: 'muted' })
  })
})
