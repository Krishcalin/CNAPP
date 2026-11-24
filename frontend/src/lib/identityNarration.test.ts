import { describe, expect, it } from 'vitest'
import { cleanMessage, namesPrincipal, narrate, type NarratedPrincipal } from './identityNarration'
import type { FindingCatalogEntry } from '../api/types'

const ACCT = '333333333333'
const ADMIN = `capability:admin:${ACCT}`

function principal(over: Partial<NarratedPrincipal> = {}): NarratedPrincipal {
  return { id: `arn:aws:iam::${ACCT}:user/alice`, kind: 'IAMUser', name: 'alice', account: ACCT, rels: [], ...over }
}

function entry(check_id: string, evidence: FindingCatalogEntry['evidence'], over: Partial<FindingCatalogEntry> = {}): FindingCatalogEntry {
  return {
    check_id, section: 'IAM', severity: 'HIGH', status: 'FAIL', compliance: {}, remediation_cmd: '',
    risk: '', impact: '', steps: [], affected: [], count: 1, distinct: 1, evidence, account: ACCT, ...over,
  }
}

describe('narrate', () => {
  it('says in a sentence what the identity can do', () => {
    const n = narrate(principal({ rels: [{ rel: 'CAN_PRIVESC_TO', target: ADMIN, dir: 'out', rules: ['IAMPE-19'] }] }), [])
    expect(n.headline).toBe(`This user can make itself an administrator of account ${ACCT}.`)
    expect(n.explanations.map((e) => e.title)).toEqual(['Escalation to administrator'])
    expect(n.explanations[0].text).toContain('password or access keys')
  })

  it('says so when the escalation holds only under a condition', () => {
    const n = narrate(principal({ rels: [{ rel: 'CAN_PRIVESC_TO', target: ADMIN, dir: 'out', conditioned: true }] }), [])
    expect(n.headline).toContain('when a condition on its policy is met')
    expect(n.explanations[0].text).toContain('applies only when that condition is met')
  })

  it('names the data, the role and the instance profile it talks about', () => {
    const role = principal({ id: `arn:aws:iam::${ACCT}:role/app`, kind: 'IAMRole', name: 'app', rels: [
      { rel: 'CAN_READ_DATA', target: 'arn:aws:s3:::crown-bucket', dir: 'out', crown: true },
      { rel: 'CAN_READ_DATA', target: 'arn:aws:s3:::logs', dir: 'out' },
      { rel: 'CAN_ASSUME', target: `arn:aws:iam::${ACCT}:role/data-reader`, dir: 'out' },
      { rel: 'HAS_ROLE', target: `arn:aws:iam::${ACCT}:instance-profile/p-dev`, dir: 'in' },
    ] })
    const n = narrate(role, [])
    expect(n.headline).toBe('This role can assume data-reader and can read crown-jewel data (crown-bucket).')
    expect(n.explanations.map((e) => e.title)).toEqual([
      'Access to other identities', 'Read access to crown-jewel data', 'Attached to compute'])
    expect(n.explanations[2].text).toContain('p-dev')
    // a read of a store that is not classified is not narrated as a crown read
    expect(n.headline).not.toContain('logs')
  })

  it('states that nothing was found, rather than saying nothing', () => {
    const n = narrate(principal(), [])
    expect(n.headline).toBe('No escalation path, crown-jewel read or internet exposure was found for this user.')
    expect(n.explanations).toEqual([])
    expect(n.noObservations).not.toBe('')
  })

  it('lists what the scan observed on this identity, the escalation\'s own check first', () => {
    const p = principal({ rels: [{ rel: 'CAN_PRIVESC_TO', target: ADMIN, dir: 'out', rules: ['IAMPE-19'] }] })
    const n = narrate(p, [
      entry('IAM-10', [{ resource: 'alice', status: 'FAIL', message: 'access key is 400 days old | alice' }], { severity: 'CRITICAL' }),
      entry('IAMPE-19', [{ resource: 'user:alice', status: 'FAIL', message: "Full administrative access [scope: account-wide] | user alice" },
                         { resource: 'user:bob', status: 'FAIL', message: 'not hers' }]),
      entry('IAM-99', [{ resource: 'alice', status: 'FAIL', message: 'another account' }], { account: '999999999999' }),
      entry('IAM-05', [{ resource: 'alice', status: 'PASS', message: 'fine' }], { status: 'PASS' }),
    ])
    expect(n.observations.map((o) => [o.check_id, o.drivesEscalation, o.message])).toEqual([
      ['IAMPE-19', true, 'Full administrative access [scope: account-wide]'],
      ['IAM-10', false, 'access key is 400 days old'],
    ])
    expect(n.noObservations).toBe('')
  })
})

describe('namesPrincipal', () => {
  const user = { id: `arn:aws:iam::${ACCT}:user/app`, kind: 'IAMUser', name: 'app' }
  const role = { id: `arn:aws:iam::${ACCT}:role/app`, kind: 'IAMRole', name: 'app' }

  it('matches the scanner\'s spellings of a principal', () => {
    expect(namesPrincipal('app', user)).toBe(true)
    expect(namesPrincipal('user:app', user)).toBe(true)
    expect(namesPrincipal(user.id, user)).toBe(true)
    expect(namesPrincipal('App', user)).toBe(true)
  })

  it('never matches a role row to a user of the same name, or the reverse', () => {
    expect(namesPrincipal('role:app', user)).toBe(false)
    expect(namesPrincipal('user:app', role)).toBe(false)
    expect(namesPrincipal(role.id, user)).toBe(false)
    expect(namesPrincipal('role app', role)).toBe(true)
  })

  it('does not match another resource', () => {
    expect(namesPrincipal('app-role', role)).toBe(false)
    expect(namesPrincipal('', role)).toBe(false)
  })
})

describe('cleanMessage', () => {
  it('drops the resource suffix of a console line and keeps the rest', () => {
    expect(cleanMessage('A | B | res')).toBe('A | B')
    expect(cleanMessage('no suffix')).toBe('no suffix')
  })
})
