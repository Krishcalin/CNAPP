import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, expect } from 'vitest'
import { pathId, lastSeg, matchPath, vulnKey, matchVuln, paramsForScope, PANEL_PARAMS, PLACE_PARAMS } from './deeplink'
import type { AttackPath, IngestedVuln } from '../api/types'

// Fixtures are the source of truth: these tests fail the moment a sample ARN, cve, or
// account id drifts out from under a deep-link/scenario that references it.
const SAMPLE = join(process.cwd(), 'public', 'sample')
const read = (f: string) => JSON.parse(readFileSync(join(SAMPLE, f), 'utf-8'))
const ACCTS = ['123456789012', '234567890123', '345678901234']

function allPaths(): AttackPath[] {
  return ACCTS.flatMap((a) => {
    const s = read(`account_${a}_summary.json`)
    return (s.attack_paths as AttackPath[]).map((p) => ({ ...p, account: a }))
  })
}

describe('lastSeg', () => {
  it('keeps internet literal', () => expect(lastSeg('internet')).toBe('internet'))
  it('takes the ARN tail after the last colon then slash', () => {
    expect(lastSeg('arn:aws:rds:us-east-1:123456789012:db:customers-db')).toBe('customers-db')
    expect(lastSeg('arn:aws:ec2:us-east-1:123456789012:instance/i-0app01server')).toBe('i-0app01server')
    expect(lastSeg('lb/arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/prod-api-alb/6d0e12')).toBe('6d0e12')
  })
})

describe('pathId over the real fixtures', () => {
  const paths = allPaths()

  it('the flagship prod-payments path encodes to a readable internet__customers-db prefix', () => {
    const flagship = paths.find((p) => p.account === '123456789012' && Math.round(p.score) === 100)
    expect(flagship).toBeTruthy()
    expect(pathId(flagship!)).toMatch(/^internet__customers-db__/)
  })

  it('is unique within every account (no two paths collide)', () => {
    for (const a of ACCTS) {
      const inAcct = paths.filter((p) => p.account === a)
      const ids = inAcct.map(pathId)
      expect(new Set(ids).size, `collision in account ${a}: ${ids}`).toBe(inAcct.length)
    }
  })

  it('distinguishes two paths that share entry+terminal but differ in their node chain', () => {
    const term = 'arn:aws:rds:us-east-1:123456789012:db:customers-db'
    const a = { entry: 'internet', terminal: term, nodes: ['internet', 'nodeA', term] }
    const b = { entry: 'internet', terminal: term, nodes: ['internet', 'nodeB', term] }
    expect(pathId(a)).not.toBe(pathId(b))                 // regression: collision opened the wrong path
    expect(pathId(a)).toBe(pathId({ ...a }))              // deterministic
  })

  it('matchPath round-trips every path back to itself', () => {
    for (const p of paths) {
      const scoped = paths.filter((q) => q.account === p.account)
      expect(matchPath(scoped, pathId(p))).toBe(p)
    }
    expect(matchPath(paths, null)).toBeNull()
    expect(matchPath(paths, 'internet__does-not-exist')).toBeNull()
  })

  it('matchPath finds a path held in a further list (the cross-account band)', () => {
    // The band's cards come from their own route and are not in the worklist. Matching the
    // worklist alone set ?path= and opened nothing for every card in the band.
    const [first, ...rest] = paths
    expect(matchPath(rest, pathId(first))).toBeNull()
    expect(matchPath(rest, pathId(first), [first])).toBe(first)
    expect(matchPath(rest, pathId(first), [], [first])).toBe(first)
    // the worklist's own copy wins when both hold the path
    const twin = { ...first }
    expect(matchPath([first], pathId(first), [twin])).toBe(first)
  })
})

describe('vuln keys over the real fixtures', () => {
  const vulns: IngestedVuln[] = read('vulns.json')

  it('vulnKey is a stable, lossless composite of account|node_id|cve', () => {
    const v = vulns.find((x) => x.cve === 'CVE-2021-44228' && x.account === '123456789012')!
    expect(vulnKey(v)).toBe(`123456789012|${v.node_id}|CVE-2021-44228`)
  })

  it('matchVuln resolves a row by its exact vulnKey and round-trips (no lossy collisions)', () => {
    const scoped = vulns.filter((v) => v.account === '123456789012')
    const log = scoped.find((v) => v.cve === 'CVE-2021-44228')!
    const v = matchVuln(scoped, vulnKey(log))
    expect(v).toBe(log)
    expect(v!.priority_score).toBe(94)
    expect(matchVuln(scoped, null)).toBeNull()
    expect(matchVuln(scoped, 'no|such|row')).toBeNull()
  })
})

// ── adversarial review 2026-11-22, C-22 ───────────────────────────────────────
describe('paramsForScope', () => {
  const after = (qs: string, scope: string) => paramsForScope(new URLSearchParams(qs), scope).toString()

  it('keeps the tab and the list/tree view across a scope switch', () => {
    expect(after('tab=connections', '123456789012')).toBe('tab=connections&scope=123456789012')
    expect(after('scope=123456789012&tab=connections&view=tree', 'org')).toBe('tab=connections&view=tree')
  })

  it('still closes every panel whose id belongs to the old account', () => {
    expect(after('scope=111111111111&detail=IAM-01&path=a__b__c&vuln=x&principal=p&tab=connections', '222222222222'))
      .toBe('scope=222222222222&tab=connections')
  })

  it('every place param is a panel param, and the rest are dropped', () => {
    for (const k of PLACE_PARAMS) expect(PANEL_PARAMS).toContain(k)
    const all = new URLSearchParams(PANEL_PARAMS.map((k) => [k, '1']))
    expect([...paramsForScope(all, 'org').keys()].sort()).toEqual([...PLACE_PARAMS].sort())
  })

  it('leaves params that are not panels alone', () => {
    expect(after('q=s3&workspace=ws-1', '123456789012')).toBe('q=s3&workspace=ws-1&scope=123456789012')
  })
})
