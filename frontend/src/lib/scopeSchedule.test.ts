import { describe, it, expect } from 'vitest'
import { cadenceOptions, scheduleLine, type ScopeSchedule } from './scopeSchedule'

const NOW = 1_800_000_000
const state = (over: Partial<ScopeSchedule> = {}): ScopeSchedule => ({
  scope_uid: 'azure.sub.x', scan_schedule: 'daily', last_queued_at: null, last_scan_at: null,
  next_due_at: NOW, held: null, ...over,
})

describe('scheduleLine', () => {
  it('says when the next scan is due', () => {
    expect(scheduleLine(state(), NOW)).toBe('never scanned · next scan due now')
    expect(scheduleLine(state({ last_scan_at: NOW - 7200, next_due_at: NOW + 4 * 3600 }), NOW))
      .toBe('last scanned 2 h ago · next scan in 4 h')
  })

  it("shows the hub's reason a schedule is held, never a bare dash", () => {
    const held = 'the connection has not been validated yet, so scheduled scans wait until it is'
    expect(scheduleLine(state({ next_due_at: null, held }), NOW)).toBe(`never scanned · ${held}`)
  })

  it('a manual scope says only when it was last scanned', () => {
    expect(scheduleLine(state({ scan_schedule: 'off', next_due_at: null, held: null, last_scan_at: NOW - 120 }), NOW))
      .toBe('last scanned 2 min ago')
  })
})

describe('cadenceOptions', () => {
  it('keeps a cadence set through the API instead of showing it as manual', () => {
    expect(cadenceOptions('daily').map((c) => c.value)).toEqual(['off', 'hourly', 'daily', 'weekly'])
    expect(cadenceOptions('interval:900').at(-1)).toEqual({ value: 'interval:900', label: 'every 900s' })
  })
})
