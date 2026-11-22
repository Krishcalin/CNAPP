import { describe, expect, it } from 'vitest'
import {
  filterPrincipals, filtersActive, NO_FILTERS, overPrivileged, principalHeadline, principalTiles,
  stateCounts, stateOf,
} from './ciem'
import type { CiemPrincipal } from '../api/types'

function p(over: Partial<CiemPrincipal> = {}): CiemPrincipal {
  return {
    arn: 'arn:aws:iam::1:role/r', name: 'r', kind: 'IAMRole', account: '1', admin: false, privesc: false,
    privesc_conditioned: false, granted_services: ['s3', 'ec2', 'iam'], effective_services: ['s3', 'ec2'],
    wildcard_services: [], reach: [], used_services: ['s3', 'ec2'], unused_services: [], over_privilege: [],
    risk_score: 10, rightsize: { basis: 'x', removable_services: [], reduction_pct: 0, policy: null } as unknown as CiemPrincipal['rightsize'],
    basis: 'statements', ...over,
  }
}

const ADMIN = p({ name: 'adm', arn: 'a', admin: true, privesc: true, risk_score: 95 })
const ESC = p({ name: 'esc', arn: 'b', privesc: true, risk_score: 60, kind: 'IAMUser', account: '2' })
const GATED = p({ name: 'gated', arn: 'c', privesc: true, privesc_conditioned: true, risk_score: 45 })
const BROAD = p({ name: 'broad', arn: 'd', wildcard_services: ['s3'], risk_score: 30 })
const UNUSED = p({ name: 'unused', arn: 'e', unused_services: ['ec2', 'iam'], risk_score: 15 })
const CLEAN = p({ name: 'clean', arn: 'f' })
const ALL = [CLEAN, UNUSED, BROAD, GATED, ESC, ADMIN]

describe('stateOf', () => {
  it('colours a principal by its worst state', () => {
    expect(ALL.map(stateOf)).toEqual(['none', 'unused', 'broad', 'gated', 'escalate', 'admin'])
    expect(stateCounts(ALL)).toEqual({ admin: 1, escalate: 1, gated: 1, broad: 1, unused: 1, none: 1 })
  })
  it('does not call a conditional escalation a plain one', () => {
    expect(stateOf(GATED)).toBe('gated')
  })
})

describe('filterPrincipals', () => {
  it('ranks the worst first when nothing is filtered', () => {
    expect(filterPrincipals(ALL, NO_FILTERS).map((x) => x.name)).toEqual(['adm', 'esc', 'gated', 'broad', 'unused', 'clean'])
  })
  it('filters compose', () => {
    expect(filterPrincipals(ALL, { ...NO_FILTERS, kind: 'IAMUser' }).map((x) => x.name)).toEqual(['esc'])
    expect(filterPrincipals(ALL, { ...NO_FILTERS, account: '2' }).map((x) => x.name)).toEqual(['esc'])
    expect(filterPrincipals(ALL, { ...NO_FILTERS, state: 'broad' }).map((x) => x.name)).toEqual(['broad'])
    expect(filterPrincipals(ALL, { ...NO_FILTERS, risky: true }).map((x) => x.name)).toEqual(['adm', 'esc', 'gated'])
    expect(filterPrincipals(ALL, { ...NO_FILTERS, q: 'CLEAN' }).map((x) => x.name)).toEqual(['clean'])
    expect(filtersActive(NO_FILTERS)).toBe(false)
    expect(filtersActive({ ...NO_FILTERS, risky: true })).toBe(true)
  })
  it('uses the hub’s bar for over-privileged', () => {
    expect(overPrivileged({ risk_score: 40 })).toBe(true)
    expect(overPrivileged({ risk_score: 39 })).toBe(false)
  })
})

describe('principalHeadline', () => {
  it('says the worst thing first', () => {
    expect(principalHeadline(ADMIN)).toEqual({ text: 'This role is an effective administrator of the account.', tone: 'bad' })
    expect(principalHeadline(ESC).text).toBe('This user can raise itself to administrator of the account.')
    expect(principalHeadline(GATED).tone).toBe('warn')
    expect(principalHeadline(BROAD).text).toBe('This role holds wildcard access to 1 service.')
    expect(principalHeadline(UNUSED).text).toBe('This role is granted 2 services it did not use.')
  })
  it('calls an analysed principal clean, and a graph-only one not analysed', () => {
    expect(principalHeadline(CLEAN).tone).toBe('ok')
    const g = principalHeadline(p({ basis: 'graph' }))
    expect(g.tone).toBe('unknown')
    expect(g.text).toMatch(/Its individual permissions were not analysed/)
  })
})

describe('principalTiles', () => {
  it('gives figures for an analysed principal', () => {
    const t = Object.fromEntries(principalTiles(BROAD).map((x) => [x.key, x]))
    expect(t.services).toMatchObject({ value: '2', known: true, meaning: 'Of 3 services granted, after boundaries and SCPs.' })
    expect(t.wildcard).toMatchObject({ value: '1', known: true })
    expect(t.unused).toMatchObject({ value: '0', known: true })
  })
  it('never shows a zero for what the graph basis did not analyse', () => {
    const t = Object.fromEntries(principalTiles(p({ basis: 'graph', wildcard_services: [], unused_services: null })).map((x) => [x.key, x]))
    expect(t.services).toMatchObject({ value: 'Not analysed', known: false })
    expect(t.wildcard).toMatchObject({ value: 'Not analysed', known: false })
    expect(t.unused).toMatchObject({ value: 'Not analysed', known: false })
    expect(t.score.known).toBe(true)
  })
  it('tells no usage data from zero unused', () => {
    const t = principalTiles(p({ unused_services: null })).find((x) => x.key === 'unused')!
    expect(t).toMatchObject({ value: 'No usage data', known: false })
  })
})
