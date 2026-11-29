/**
 * The Admission Control screen, rendered (review 2026-11-29, CB-6 and CB-17).
 *
 * The hub answers a member restricted to visibility groups with no decision and a reason
 * (`withheld`). The screen must draw that reason in place of the tiles and the empty
 * state: "No admission decisions are recorded" beside three zeros tells that member the
 * webhook blocked nothing. There is no DOM in this suite, so the body is rendered with
 * react-dom's server renderer, as lazyRoute.test.ts does.
 */
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { describe, expect, it } from 'vitest'
import { AdmissionBody } from './Admission'
import { admissionState } from '../lib/admission'
import type { AdmissionDecision, AdmissionLedger } from '../api/types'

const POLICY = { mode: 'enforce', allowed_registries: [], require_resource_limits: true, warn_latest_tag: true, warn_automount_sa: true }
const decision = (i: number, d: 'deny' | 'warn' = 'deny'): AdmissionDecision => ({
  id: i, cluster: 'prod', namespace: 'shop', kind: 'Pod', name: `p${i}`, decision: d,
  policy_mode: 'enforce', reasons: ['privileged container'], decided_epoch: 1_700_000_000 + i,
} as AdmissionDecision)
const ledger = (over: Partial<AdmissionLedger>): AdmissionLedger => ({
  decisions: [], summary: { total: 0, deny: 0, warn: 0 }, policy: POLICY, clusters: [], ...over,
})
const html = (l: AdmissionLedger) => renderToStaticMarkup(createElement(AdmissionBody, { data: l }))

const WITHHELD = 'admission decisions are stored under a cluster label. No visibility group can select a cluster label. A restricted member is shown no decisions.'

describe('a restricted member (CB-6)', () => {
  it('is told why no decision is shown, not that none is recorded', () => {
    const out = html(ledger({ withheld: WITHHELD }))
    expect(out).toContain('Admission decisions are not shown to you')
    expect(out).toContain('Admission decisions are stored under a cluster label.')
    expect(out).toContain('This is not a count of zero')
    expect(out).not.toContain('No admission decisions are recorded')
    // no roll-up tile is drawn over a ledger that was not read
    expect(out).not.toContain('Denied')
    expect(out).not.toContain('Warned')
  })

  it('admissionState carries the hub reason, and ignores an empty one', () => {
    expect(admissionState(ledger({ withheld: WITHHELD })).withheld).toMatch(/^Admission decisions are stored/)
    expect(admissionState(ledger({ withheld: '  ' })).withheld).toBeNull()
    expect(admissionState(ledger({})).withheld).toBeNull()
  })
})

describe('an unrestricted member', () => {
  it('sees the empty state when nothing is recorded', () => {
    const out = html(ledger({ decisions_total: 0 }))
    expect(out).toContain('No admission decisions are recorded')
    expect(out).toContain('Denied')
  })

  it('sees the decisions and the roll-up', () => {
    const out = html(ledger({ decisions: [decision(1), decision(2, 'warn')], decisions_total: 2, summary: { total: 2, deny: 1, warn: 1 }, clusters: ['prod'] }))
    expect(out).toContain('Pod p1')
    expect(out).toContain('Decisions recorded')
    expect(out).not.toContain('most recent of')
  })
})

describe('the 500-row cap (CB-17)', () => {
  it('is declared, with counts that are over the whole ledger', () => {
    const l = ledger({ decisions: [decision(1), decision(2)], decisions_total: 1234, decisions_truncated: true, summary: { total: 1234, deny: 1000, warn: 234 } })
    const st = admissionState(l)
    expect(st.cut).toBe('Showing the 2 most recent of 1,234 decisions (+1232 more). The counts above are over all of them; search and filters apply to the ones shown.')
    const out = html(l)
    expect(out).toContain('Showing the 2 most recent of 1,234 decisions')
    expect(out).toContain('1,234')
  })

  it('an older hub that declares no total is not said to be whole, and its tile says "recent"', () => {
    const st = admissionState(ledger({ decisions: [decision(1)], summary: { total: 1, deny: 1, warn: 0 } }))
    expect(st.cut).toBeNull()
    expect(st.countsAreTotals).toBe(false)
    expect(html(ledger({ decisions: [decision(1)], summary: { total: 1, deny: 1, warn: 0 } }))).toContain('Recent decisions')
  })
})
