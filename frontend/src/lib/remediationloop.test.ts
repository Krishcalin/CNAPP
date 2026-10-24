import { describe, it, expect } from 'vitest'
import { slaFor, ownerFor, iacFor, ticketFor, SLA_WINDOW_HOURS } from './remediationloop'
import type { FindingCatalogEntry } from '../api/types'

const entry = (over: Partial<FindingCatalogEntry> = {}): FindingCatalogEntry => ({
  check_id: 'S3-001', section: 'Data Protection', severity: 'HIGH', status: 'FAIL',
  compliance: {}, remediation_cmd: 'aws s3api put-public-access-block ...',
  risk: 'The S3 bucket allows public access.', impact: 'Data exposure.',
  steps: ['Enable public access block', 'Verify'], affected: ['arn:aws:s3:::app-logs'],
  count: 1, distinct: 1, account: '123456789012', ...over,
})

describe('slaFor', () => {
  it('returns the policy window with no open-date', () => {
    const s = slaFor('CRITICAL')
    expect(s.state).toBe('policy')
    expect(s.windowHours).toBe(SLA_WINDOW_HOURS.CRITICAL)
    expect(s.windowLabel).toBe('72 hours')
    expect(s.dueEpoch).toBeUndefined()
  })
  it('computes a live overdue clock from an open epoch', () => {
    const now = 1_000_000_000
    const since = now - 10 * 24 * 3600          // 10 days ago, HIGH window is 7 days
    const s = slaFor('HIGH', since, now)
    expect(s.state).toBe('overdue')
    expect(s.dueEpoch).toBe(since + SLA_WINDOW_HOURS.HIGH * 3600)
    expect(Math.round(s.ageHours!)).toBe(240)
    expect(s.remainingHours!).toBeLessThan(0)
  })
  it('is within SLA early in the window', () => {
    const now = 1_000_000_000
    const s = slaFor('MEDIUM', now - 3600, now)  // 1h into a 30-day window
    expect(s.state).toBe('within')
  })
  it('defaults an unknown severity to the medium window', () => {
    expect(slaFor('WEIRD').windowHours).toBe(SLA_WINDOW_HOURS.MEDIUM)
  })
})

describe('ownerFor', () => {
  it('maps the section to a team and the account to the owner', () => {
    expect(ownerFor({ account: '123', section: 'IAM & Access' }))
      .toEqual({ owner: 'account 123', team: 'Identity & Access', basis: 'cloud account' })
    expect(ownerFor({ account: '123', section: 'Network Security' }).team).toBe('Network Security')
    expect(ownerFor({ section: 'Data Protection' }).owner).toBe('org (account-wide)')
  })
  it('falls back to Cloud Security for an unmatched section', () => {
    expect(ownerFor({ account: '1', section: 'Misc' }).team).toBe('Cloud Security')
  })
})

describe('iacFor', () => {
  it('emits a native Terraform block for a known control', () => {
    const f = iacFor(entry({ check_id: 'S3-PUB-001', section: 'S3 public access', risk: 'bucket is public' }))
    expect(f.derived).toBe(true)
    expect(f.code).toContain('aws_s3_bucket_public_access_block')
    expect(f.code).toContain('app-logs')   // resource name threaded in
  })
  it('emits a security-group rule fix for an open ingress', () => {
    const f = iacFor(entry({ check_id: 'SG-001', section: 'Network', risk: 'ingress open to 0.0.0.0/0 on 22' }))
    expect(f.code).toContain('aws_security_group_rule')
    expect(f.code).toContain('10.0.0.0/8')       // the fix scopes ingress to a trusted range
  })
  it('falls back to a codified CLI step when no template matches', () => {
    const f = iacFor(entry({ check_id: 'ODD-999', section: 'Exotic', risk: 'something', remediation_cmd: 'aws odd fix' }))
    expect(f.derived).toBe(false)
    expect(f.code).toContain('null_resource')
    expect(f.code).toContain('aws odd fix')
  })
})

describe('ticketFor', () => {
  it('builds a filable ticket carrying the finding, SLA, owner and fix', () => {
    const t = ticketFor(entry(), 'jira')
    expect(t.system).toBe('jira')
    expect(t.title).toContain('S3-001')
    expect(t.title.startsWith('[HIGH]')).toBe(true)
    expect(t.body).toContain('fix within 7 days')
    expect(t.body).toContain('Data Platform')
    expect(t.body).toContain('arn:aws:s3:::app-logs')
    expect(t.body).toContain('aws s3api put-public-access-block')
    expect(t.labels).toContain('high')
  })
})
