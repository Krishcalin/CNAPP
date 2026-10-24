/**
 * The CIEM screen renders whatever the engine emits, so the contract that matters is
 * the shape of that payload. These tests read the sample fixtures (real aws_ciem output,
 * produced by the generator) and assert the invariants the screen relies on: one schema,
 * a 'statements' basis in sample mode, a generated least-privilege policy on each record,
 * and the roll-up counts. A drift in the engine's output shape fails here before it
 * reaches a reviewer looking at the demo.
 */
import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import type { CiemView, OrgCiemView, CiemPrincipal } from '../api/types'

const SAMPLE = path.resolve(__dirname, '../../public/sample')
const read = <T>(f: string): T => JSON.parse(fs.readFileSync(path.join(SAMPLE, f), 'utf8'))

const ACCT = read<CiemView>('account_123456789012_ciem.json')
const ORG = read<OrgCiemView>('ciem_org.json')

function assertPrincipal(p: CiemPrincipal) {
  expect(typeof p.arn).toBe('string')
  expect(typeof p.name).toBe('string')
  expect(['IAMRole', 'IAMUser']).toContain(p.kind)
  expect(['statements', 'graph']).toContain(p.basis)
  expect(typeof p.risk_score).toBe('number')
  expect(p.risk_score).toBeGreaterThanOrEqual(0)
  expect(p.risk_score).toBeLessThanOrEqual(100)
  expect(Array.isArray(p.over_privilege)).toBe(true)
  expect(p.rightsize).toBeTruthy()
}

describe('CIEM account fixture', () => {
  it('is statement-basis and non-empty', () => {
    expect(ACCT.basis).toBe('statements')
    expect(ACCT.principals.length).toBe(7)
    expect(ACCT.counts.principals).toBe(7)
  })

  it('every principal matches the UI contract', () => {
    for (const p of ACCT.principals) assertPrincipal(p)
  })

  it('is sorted worst-first', () => {
    const scores = ACCT.principals.map((p) => p.risk_score)
    expect(scores).toEqual([...scores].sort((a, b) => b - a))
  })

  it('has an effective admin scored critical', () => {
    const admin = ACCT.principals.find((p) => p.admin)
    expect(admin).toBeTruthy()
    expect(admin!.risk_score).toBeGreaterThanOrEqual(60)
  })

  it('generates a real least-privilege policy for a statement-basis record', () => {
    const wild = ACCT.principals.find((p) => p.wildcard_services.length > 0 && p.rightsize.reduction_pct > 0)
    expect(wild, 'expected a wildcard principal with a reduction').toBeTruthy()
    const pol = wild!.rightsize.policy as { Version: string; Statement: { Action: string[] }[] }
    expect(pol.Version).toBe('2012-10-17')
    const actions = pol.Statement.flatMap((s) => s.Action ?? [])
    expect(actions.length).toBeGreaterThan(0)
    // right-sizing must never re-emit a wildcard
    expect(actions.every((a) => a !== '*' && !a.endsWith(':*'))).toBe(true)
  })

  it('reports unused services only where usage was known', () => {
    const withUnused = ACCT.principals.filter((p) => (p.unused_services ?? []).length > 0)
    expect(withUnused.length).toBe(ACCT.counts.with_unused)
    for (const p of withUnused) expect(p.used_services).not.toBeNull()
  })
})

describe('CIEM org fixture', () => {
  it('rolls every account principal up, worst-first, account-tagged', () => {
    expect(ORG.basis).toBe('statements')
    expect(ORG.principals.length).toBe(ORG.counts.principals)
    expect(ORG.principals.length).toBeGreaterThan(ACCT.principals.length)
    for (const p of ORG.principals) {
      assertPrincipal(p)
      expect(typeof p.account).toBe('string')
    }
    const scores = ORG.principals.map((p) => p.risk_score)
    expect(scores).toEqual([...scores].sort((a, b) => b - a))
  })

  it('counts over-privileged principals (score >= 40)', () => {
    const n = ORG.principals.filter((p) => p.risk_score >= 40).length
    expect(ORG.counts.over_privileged).toBe(n)
    expect(n).toBeGreaterThan(0)
  })

  it('every org account has a per-account row', () => {
    const accts = new Set(ORG.principals.map((p) => p.account))
    expect(ORG.accounts.length).toBe(accts.size)
  })
})
