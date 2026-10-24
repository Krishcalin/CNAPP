/**
 * The Code Fixes screen renders whatever the engine emits, so the contract that
 * matters is the shape of the code-remediation payload. These read the sample
 * fixtures (real aws_pr_remediation.plan output) and assert the invariants the
 * screen relies on: a deliverable proposal carries provenance + a real unified diff
 * + a PR envelope; an advisory one carries a reason and no diff; counts add up.
 */
import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import type { CodeRemediationView, CodeRemediationProposal } from '../api/types'

const SAMPLE = path.resolve(__dirname, '../../public/sample')
const read = (f: string): CodeRemediationView =>
  JSON.parse(fs.readFileSync(path.join(SAMPLE, f), 'utf8'))

const VIEW = read('account_123456789012_code_remediations.json')

function assertProposal(p: CodeRemediationProposal) {
  expect(typeof p.proposal_id).toBe('string')
  expect(typeof p.check_id).toBe('string')
  expect(typeof p.deliverable).toBe('boolean')
  if (p.deliverable) {
    expect(p.provenance).toBeTruthy()
    expect(p.patch).toBeTruthy()
    expect(p.pr).toBeTruthy()
  }
}

describe('code-remediation fixture', () => {
  it('has findings, some deliverable', () => {
    expect(VIEW.counts.findings).toBeGreaterThan(0)
    expect(VIEW.counts.deliverable).toBeGreaterThan(0)
    expect(VIEW.iac_connected).toBe(true)
    expect(VIEW.repo).toBeTruthy()
  })

  it('every proposal matches the UI contract', () => {
    for (const p of VIEW.proposals) assertProposal(p)
  })

  it('counts are internally consistent', () => {
    const deliverable = VIEW.proposals.filter((p) => p.deliverable).length
    expect(VIEW.counts.deliverable).toBe(deliverable)
    expect(VIEW.counts.findings).toBe(VIEW.proposals.length)
  })

  it('a deliverable proposal carries a real unified diff and a PR', () => {
    const d = VIEW.proposals.find((p) => p.deliverable)!
    expect(d.patch!.applied).toBe(true)
    expect(d.patch!.diff).toContain('@@')
    expect(d.patch!.diff.startsWith('--- a/')).toBe(true)
    expect(d.provenance!.file).toBeTruthy()
    expect(d.provenance!.line).toBeGreaterThan(0)
    expect(['high', 'medium', 'low']).toContain(d.provenance!.confidence)
    expect(d.pr!.branch).toContain('overwatch/fix-')
    expect(d.pr!.title).toBeTruthy()
    expect(Array.isArray(d.pr!.labels)).toBe(true)
  })

  it('the S3 public finding becomes an s3 public-access-block PR', () => {
    const s3 = VIEW.proposals.find((p) => p.check_id === 'S3-01')!
    expect(s3.deliverable).toBe(true)
    expect(s3.patch!.diff).toContain('aws_s3_bucket_public_access_block')
  })

  it('an unmatched finding is advisory with a reason and no PR', () => {
    const adv = VIEW.proposals.find((p) => !p.deliverable)
    if (adv) {
      expect(adv.reason.length).toBeGreaterThan(0)
      expect(adv.patch === null || adv.patch === undefined || adv.patch.applied === false).toBe(true)
    }
    // the 123456789012 fixture is built with one unmatched (EBS) finding
    expect(VIEW.counts.unmatched).toBeGreaterThanOrEqual(1)
  })
})
