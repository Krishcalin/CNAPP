import { describe, expect, it } from 'vitest'
import { evidenceText, found, NO_EVIDENCE_REASON } from './evidence'

describe('found', () => {
  it('pairs each resource with what the scan found on it', () => {
    const f = found({
      affected: ['sg-1', 'sg-2'], distinct: 2,
      evidence: [
        { resource: 'sg-1', status: 'FAIL', message: 'port 22 open to 0.0.0.0/0' },
        { resource: 'sg-2', status: 'WARN', message: 'port 3389 open to 10.0.0.0/8', more: 2 },
      ],
    })
    expect(f.rows).toEqual([
      { resource: 'sg-1', status: 'FAIL', message: 'port 22 open to 0.0.0.0/0', more: 0 },
      { resource: 'sg-2', status: 'WARN', message: 'port 3389 open to 10.0.0.0/8', more: 2 },
    ])
    expect(f.unlisted).toBe(0)
    expect(f.reason).toBe('')
  })

  it('counts the resources the entry does not list', () => {
    const f = found({
      affected: ['a'], distinct: 40,
      evidence: [{ resource: 'a', status: 'FAIL', message: 'm' }],
    })
    expect(f.unlisted).toBe(39)
  })

  it('keeps an account-level message, which names no resource', () => {
    const f = found({
      affected: [], distinct: 0,
      evidence: [{ resource: '', status: 'FAIL', message: 'root account has no MFA' }],
    })
    expect(f.rows).toHaveLength(1)
    expect(f.rows[0].message).toBe('root account has no MFA')
    expect(f.unlisted).toBe(0)
  })

  it('lists a resource the evidence does not cover, without a message', () => {
    const f = found({
      affected: ['a', 'b'], distinct: 2,
      evidence: [{ resource: 'a', status: 'FAIL', message: 'm' }],
    })
    expect(f.rows.map((r) => r.resource)).toEqual(['a', 'b'])
    expect(f.rows[1].message).toBe('')
    expect(f.reason).toBe('')
  })

  it('says why there is no detail when the entry carries none', () => {
    const f = found({ affected: ['a', 'b'], distinct: 2 })
    expect(f.rows.map((r) => r.resource)).toEqual(['a', 'b'])
    expect(f.reason).toBe(NO_EVIDENCE_REASON)
  })

  it('gives no reason for an entry with nothing to list', () => {
    expect(found({ affected: [], distinct: 0 }).reason).toBe('')
  })
})

describe('evidenceText', () => {
  it('joins the messages for search', () => {
    expect(evidenceText({ evidence: [
      { resource: 'a', status: 'FAIL', message: 'port 22' },
      { resource: 'b', status: 'FAIL', message: 'port 3389' },
    ] })).toBe('port 22 port 3389')
    expect(evidenceText({})).toBe('')
  })
})
