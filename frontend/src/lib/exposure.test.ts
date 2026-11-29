import { describe, expect, it } from 'vitest'
import {
  byCheck, evidenceOn, exposedResources, filterResources, filtersActive, findingKey,
  onAttackPath, worstCounts, NO_FILTERS,
} from './exposure'
import type { AttackPath, FindingCatalogEntry } from '../api/types'
import { pathIndex } from './onpath'

function entry(over: Partial<FindingCatalogEntry> = {}): FindingCatalogEntry {
  return {
    check_id: 'EXPOSURE-01', section: 'EXPOSURE', severity: 'HIGH', status: 'FAIL',
    compliance: {}, remediation_cmd: '', risk: 'Reachable.', impact: '', steps: [],
    affected: ['i-1'], count: 1, distinct: 1, account: '111111111111', ...over,
  }
}

const ATTACK = entry({ check_id: 'ATTACK-01', severity: 'CRITICAL',
  evidence: [{ resource: 'i-1', status: 'FAIL', message: 'Internet -> i-1 -> admin' }] })
const PORT = entry()
const SG = entry({ check_id: 'SEG-06', severity: 'LOW', affected: ['sg-open'] })
const OTHER_ACCT = entry({ account: '222222222222' })
const ROWS = [SG, PORT, ATTACK, OTHER_ACCT]

describe('exposedResources', () => {
  const ex = exposedResources(ROWS)

  it('is one row per resource per account, carrying every finding that names it', () => {
    expect(ex.resources.map((r) => [r.account, r.name, r.findings.map((f) => f.check_id)])).toEqual([
      ['111111111111', 'i-1', ['ATTACK-01', 'EXPOSURE-01']],
      ['222222222222', 'i-1', ['EXPOSURE-01']],
      ['111111111111', 'sg-open', ['SEG-06']],
    ])
  })

  it('colours a resource by its worst finding, and sorts worst first', () => {
    expect(ex.resources.map((r) => r.worst)).toEqual(['CRITICAL', 'HIGH', 'LOW'])
    expect(worstCounts(ex.resources)).toEqual({ CRITICAL: 1, HIGH: 1, LOW: 1 })
  })

  it('keeps a finding that names no resource, as a finding', () => {
    const bare = entry({ check_id: 'EXPOSURE-09', affected: [], distinct: 0 })
    const got = exposedResources([bare, PORT])
    expect(got.unnamed).toEqual([bare])
    expect(got.resources).toHaveLength(1)
  })

  it('counts the affected resources an entry does not list', () => {
    expect(exposedResources([entry({ affected: ['a', 'b'], distinct: 40 })]).unlisted).toBe(38)
    expect(ex.unlisted).toBe(0)
  })

  it('does not double a resource an entry names twice', () => {
    const got = exposedResources([entry({ affected: ['i-1', 'i-1'] })])
    expect(got.resources).toHaveLength(1)
    expect(got.resources[0].findings).toHaveLength(1)
  })
})

describe('evidenceOn', () => {
  it('is what the scan saw on that resource, and empty when it recorded nothing', () => {
    expect(evidenceOn(ATTACK, 'i-1')).toBe('Internet -> i-1 -> admin')
    expect(evidenceOn(ATTACK, 'i-2')).toBe('')
    expect(evidenceOn(PORT, 'i-1')).toBe('')
  })
})

describe('byCheck', () => {
  it('counts resources under each check that names them, worst check first', () => {
    expect(byCheck(exposedResources(ROWS).resources)).toEqual([
      { check_id: 'ATTACK-01', severity: 'CRITICAL', resources: 1 },
      { check_id: 'EXPOSURE-01', severity: 'HIGH', resources: 2 },
      { check_id: 'SEG-06', severity: 'LOW', resources: 1 },
    ])
  })
})

describe('filterResources', () => {
  const all = exposedResources(ROWS).resources
  // account 1's path, through i-1, driven by ATTACK-01
  const paths = pathIndex([{
    entry: 'internet', terminal: 'role/admin', terminal_kind: 'admin',
    nodes: ['internet', 'arn:aws:ec2:us-east-1:111111111111:instance/i-1', 'role/admin'], edges: [],
    score: 90, severity: 'CRITICAL', driving_findings: ['ATTACK-01'], account: '111111111111',
  } as unknown as AttackPath])
  const names = (f: Partial<typeof NO_FILTERS>) =>
    filterResources(all, { ...NO_FILTERS, ...f }, paths).map((r) => `${r.account.slice(0, 1)}/${r.name}`)

  it('shows everything with no filter', () => {
    expect(names({})).toEqual(['1/i-1', '2/i-1', '1/sg-open'])
    expect(filtersActive(NO_FILTERS)).toBe(false)
  })

  it('filters by worst severity, not by any severity the resource carries', () => {
    expect(names({ sev: 'HIGH' })).toEqual(['2/i-1'])
  })

  it('filters by check, by attack path and by text', () => {
    expect(names({ check: 'EXPOSURE-01' })).toEqual(['1/i-1', '2/i-1'])
    expect(names({ onPath: true })).toEqual(['1/i-1'])
    expect(names({ q: 'SG-OPEN' })).toEqual(['1/sg-open'])
    expect(names({ q: '2222' })).toEqual(['2/i-1'])
    expect(filtersActive({ ...NO_FILTERS, q: ' ' })).toBe(false)
    expect(filtersActive({ ...NO_FILTERS, onPath: true })).toBe(true)
  })

  it('a resource is on a path when its own account has a path through it that its finding drives', () => {
    expect(all.map((r) => onAttackPath(r, paths))).toEqual([true, false, false])
  })

  it('C-15: the same check and the same name in another account are not marked', () => {
    // account 2 has an ATTACK-01 finding on its own i-1; the only path is account 1's
    const other = exposedResources([entry({ check_id: 'ATTACK-01', account: '222222222222' })]).resources
    expect(other.map((r) => onAttackPath(r, paths))).toEqual([false])
  })
})

describe('findingKey', () => {
  it('names the account, so the same check in two accounts opens the right one', () => {
    expect(findingKey(PORT)).toBe('111111111111::EXPOSURE-01')
    expect(findingKey(entry({ account: undefined }))).toBe('EXPOSURE-01')
  })
})
