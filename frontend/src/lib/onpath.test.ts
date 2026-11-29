/**
 * On-path, per resource: by account, and against the path's own nodes (adversarial review
 * 2026-11-22, C-15). The fixtures at the end are the shipped samples, so the name-to-node
 * join is tested against the ids the hub really serves.
 */
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { nodeNames, offPathText, pathIndex, pathsDrivenBy, resourceOnPath } from './onpath'
import { exposedResources } from './exposure'
import { pathId } from './deeplink'
import type { AttackPath, FindingCatalogEntry } from '../api/types'

const path = (over: Partial<AttackPath>): AttackPath => ({
  entry: 'internet', terminal: 'arn:aws:rds:us-east-1:111111111111:db:crown', terminal_kind: 'data',
  nodes: ['internet', 'arn:aws:ec2:us-east-1:111111111111:instance/i-web', 'arn:aws:rds:us-east-1:111111111111:db:crown'],
  edges: [], score: 80, severity: 'CRITICAL', conditioned: false, vuln_pivot: false, kev: false,
  active_threat: false, direct_public_crown: false, hard_floor_applied: false, factors: {},
  driving_findings: ['ATTACK-02', 'VULN-02:CVE-2021-44228'], rationale: '', ...over,
})
const A = '111111111111'
const B = '222222222222'

describe('nodeNames', () => {
  it('matches a display name against the node id and its last segment, never a substring', () => {
    expect(nodeNames('arn:aws:ec2:us-east-1:1:instance/i-web', 'i-web')).toBe(true)
    expect(nodeNames('arn:aws:rds:us-east-1:1:db:crown', 'crown')).toBe(true)
    expect(nodeNames('i-web', 'i-web')).toBe(true)
    expect(nodeNames('arn:aws:rds:us-east-1:1:db:customers-db', 'db')).toBe(false)
    expect(nodeNames('arn:aws:ec2:us-east-1:1:instance/i-web-2', 'i-web')).toBe(false)
    expect(nodeNames('internet', '')).toBe(false)
  })
})

describe('pathIndex', () => {
  const ix = pathIndex([path({ account: A }), path({ account: B, score: 40 })])

  it('keys the paths a check drives by account, with a CVE suffix dropped', () => {
    expect(pathsDrivenBy(ix, { account: A, check_id: 'VULN-02' })).toHaveLength(1)
    expect(pathsDrivenBy(ix, { account: A, check_id: 'ATTACK-02' })[0].score).toBe(80)
    expect(pathsDrivenBy(ix, { account: B, check_id: 'ATTACK-02' })[0].score).toBe(40)
  })

  it('never hands one account another account’s path', () => {
    expect(pathsDrivenBy(ix, { account: '333333333333', check_id: 'ATTACK-02' })).toEqual([])
    // an entry with no account cannot be placed in the organization list
    expect(pathsDrivenBy(ix, { check_id: 'ATTACK-02' })).toEqual([])
  })

  it('a single account’s own list names no account, and its entries match by check', () => {
    const own = pathIndex([path({})])
    expect(pathsDrivenBy(own, { check_id: 'ATTACK-02' })).toHaveLength(1)
    expect(pathsDrivenBy(own, { account: A, check_id: 'ATTACK-02' })).toHaveLength(1)
  })
})

describe('resourceOnPath', () => {
  const pA = path({ account: A })
  const ix = pathIndex([pA])
  const f = (account: string, check_id = 'ATTACK-02') => ({ account, check_id })

  it('a resource that is a node of a path its finding drives is on it, with the link', () => {
    expect(resourceOnPath(ix, { name: 'i-web', findings: [f(A)] }))
      .toEqual({ state: 'node', link: { id: pathId(pA), count: 1 } })
  })

  it('C-15: another account’s resource with the same check and name is not marked', () => {
    expect(resourceOnPath(ix, { name: 'i-web', findings: [f(B)] })).toEqual({ state: 'none', link: null })
  })

  it('a resource the check also fired on, but the path does not run through, is a driver only', () => {
    const got = resourceOnPath(ix, { name: 'i-other', findings: [f(A)] })
    expect(got.state).toBe('driver')
    expect(got.link).toEqual({ id: pathId(pA), count: 1 })
  })

  it('a finding that drives no path leaves the resource on none', () => {
    expect(resourceOnPath(ix, { name: 'i-web', findings: [f(A, 'S3-05')] }).state).toBe('none')
  })

  it('counts every path through the resource and links the highest-scored', () => {
    const low = path({ account: A, score: 30, terminal: 'x', nodes: ['internet', 'arn:x:instance/i-web', 'x'] })
    const got = resourceOnPath(pathIndex([low, pA]), { name: 'i-web', findings: [f(A), f(A, 'VULN-02')] })
    expect(got).toEqual({ state: 'node', link: { id: pathId(pA), count: 2 } })
  })
})

describe('offPathText', () => {
  it('says not known, not none, when the paths did not load or the list is cut', () => {
    expect(offPathText('none', { unknown: true, complete: false })).toMatch(/Not known/)
    expect(offPathText('none', { unknown: false, complete: false })).toMatch(/list of paths is cut/)
    expect(offPathText('none', { unknown: false, complete: true })).toBe('None of its findings drives one')
    expect(offPathText('driver', { unknown: false, complete: true })).toMatch(/not one of that path/)
  })
})

describe('the shipped samples', () => {
  const SAMPLE = join(process.cwd(), 'public', 'sample')
  const read = <T,>(f: string): T => JSON.parse(readFileSync(join(SAMPLE, f), 'utf-8')) as T
  const acct = '123456789012'
  const paths = read<AttackPath[]>(`account_${acct}_paths.json`)
  const catalog = read<FindingCatalogEntry[]>(`account_${acct}_findings.json`)

  it('the instance the sample paths run through is on a path; a bucket no path touches is not', () => {
    const rs = exposedResources(catalog).resources
    const ix = pathIndex(paths)
    const state = (name: string) => resourceOnPath(ix, rs.find((r) => r.name === name)!).state
    expect(state('i-0app01server')).toBe('node')
    expect(state('public-assets')).toBe('none')
  })

  it('in the organization view the same instance name in another account is not marked', () => {
    const orgPaths = paths.map((p) => ({ ...p, account: acct }))
    const elsewhere = exposedResources(catalog.map((e) => ({ ...e, account: '999999999999' }))).resources
    const ix = pathIndex(orgPaths)
    expect(elsewhere.filter((r) => resourceOnPath(ix, r).state !== 'none')).toEqual([])
  })
})
