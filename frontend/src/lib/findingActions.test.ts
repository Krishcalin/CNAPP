/**
 * R-39: "Raise ticket" and "Waive" were fabricated in live mode — `'SEC-' + random`, local
 * state only, no hub call — and the waiver removed the finding from the queue.
 *
 * The hub has no per-finding ticket route and no waiver route (hub/cnapp_api.py), so in
 * live mode both are unavailable with a stated reason. Sample mode keeps a labelled demo,
 * and a demo waiver marks the finding instead of hiding it.
 */
import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { ticketAction, waiverAction, withWaivers, demoTicketKey, TICKET_LIVE_REASON, WAIVER_LIVE_REASON } from './findingActions'

const SRC = path.resolve(__dirname, '..')
const src = (rel: string) => fs.readFileSync(path.join(SRC, rel), 'utf8')

describe('R-39: live mode never fabricates a ticket or a waiver', () => {
  it('live: raising a ticket is unavailable, and says why and where tickets come from', () => {
    const a = ticketAction('live')
    expect(a.available).toBe(false)
    if (!a.available) {
      expect(a.reason).toBe(TICKET_LIVE_REASON)
      expect(a.reason).toMatch(/no per-finding ticket endpoint/)
      expect(a.reason).toMatch(/Settings → Integrations/)
    }
  })

  it('live: waiving is unavailable, and says how a real waiver is recorded', () => {
    const a = waiverAction('live')
    expect(a.available).toBe(false)
    if (!a.available) {
      expect(a.reason).toBe(WAIVER_LIVE_REASON)
      expect(a.reason).toMatch(/--suppress/)
      expect(a.reason).toMatch(/--approver/)
      expect(a.reason).toMatch(/stays open, scored and visible/)
    }
  })

  it('sample: both are offered, and both are labelled as a demo', () => {
    for (const a of [ticketAction('sample'), waiverAction('sample')]) {
      expect(a).toMatchObject({ available: true, demo: true })
      if (a.available) expect(a.note).toMatch(/^Demo \(sample mode\)/)
    }
  })

  it('the demo ticket key is stable and cannot be mistaken for a real one', () => {
    expect(demoTicketKey('IAM-02')).toBe(demoTicketKey('IAM-02'))
    expect(demoTicketKey('IAM-02')).toMatch(/^DEMO-\d{4}$/)
  })

  it('the finding panel decides through these helpers and invents no ticket id', () => {
    const fd = src('components/FindingDetail.tsx')
    expect(fd).toContain('ticketAction(DATA_MODE)')
    expect(fd).toContain('waiverAction(DATA_MODE)')
    expect(fd).not.toMatch(/Math\.random/)
    expect(fd).not.toMatch(/in Jira · SecOps/)
  })
})

describe('R-39: a waiver never hides the finding', () => {
  const rows = [{ check_id: 'IAM-19' }, { check_id: 'S3-01' }, { check_id: 'EC2-01' }]

  it('a waived finding stays in the queue, marked', () => {
    const out = withWaivers(rows, new Map([['IAM-19', { reason: 'approved by CISO', expiry: '30d' }]]))
    expect(out).toHaveLength(rows.length)
    expect(out.find((r) => r.check_id === 'IAM-19')?.waiver).toEqual({ reason: 'approved by CISO', expiry: '30d' })
    expect(out.find((r) => r.check_id === 'S3-01')?.waiver).toBeNull()
  })

  it("the Findings queue's filter does not consult waivers", () => {
    const f = src('routes/Findings.tsx')
    const start = f.indexOf('const filtered = data.filter(')
    const end = f.indexOf('const toggleSev')
    expect(start).toBeGreaterThan(0)
    expect(end).toBeGreaterThan(start)
    expect(f.slice(start, end)).not.toMatch(/waiv/i)
  })
})
