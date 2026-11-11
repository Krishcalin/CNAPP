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

// Another cloud's scope (P1.3): GET /scopes/{uid}/code-remediations, written by
// scripts/gen_scope_samples.py from the hub's own answer over the demo Azure tenant with a
// demo IaC repository connected. Traced to code, advisory only: never a diff, never a PR.
describe('an Azure scope traced to its Terraform', () => {
  const AZ = read('scope_azure.tenant.0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55_code-remediations.json')

  it('is a scanned scope view with a connected repository', () => {
    expect(AZ.scanned).toBe(true)
    expect(AZ.provider).toBe('azure')
    expect(AZ.iac_connected).toBe(true)
  })

  it('traces some findings to a file and line, and opens no pull request for any', () => {
    const traced = AZ.proposals.filter((p) => p.provenance)
    expect(traced.length).toBeGreaterThan(0)
    for (const p of AZ.proposals) {
      expect(p.deliverable).toBe(false)
      expect(p.patch).toBeNull()
      expect(p.pr).toBeNull()
      expect(p.reason.length).toBeGreaterThan(0)
    }
    expect(traced[0].provenance!.file).toBe('azure/storage.tf')
    expect(traced[0].provenance!.confidence).toBe('high')
  })

  it('counts add up', () => {
    expect(AZ.counts.findings).toBe(AZ.proposals.length)
    expect(AZ.counts.deliverable).toBe(0)
    expect(AZ.counts.advisory + AZ.counts.unmatched).toBe(AZ.counts.findings)
  })
})
