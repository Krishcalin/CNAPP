import { describe, expect, it } from 'vitest'
import { byCategory, categoryOf, findOpen, findingKey, sevCounts, sourceOf, NO_CATEGORY } from './findingsView'
import type { FindingCatalogEntry } from '../api/types'

function entry(check_id: string, section: string, severity: string, account = '1'): FindingCatalogEntry {
  return {
    check_id, section, severity, status: 'FAIL', compliance: {}, remediation_cmd: '',
    risk: '', impact: '', steps: [], affected: [], count: 1, distinct: 1, account,
  }
}

describe('sourceOf', () => {
  it('files a finding under one source tab', () => {
    expect(sourceOf(entry('IAM-01', 'IAM', 'HIGH'))).toBe('misconfig')
    expect(sourceOf(entry('VULN-03', 'VULN', 'HIGH'))).toBe('vuln')
    expect(sourceOf(entry('CNT-02', 'ECR', 'HIGH'))).toBe('vuln')
    expect(sourceOf(entry('DSPM-01', 'S3', 'HIGH'))).toBe('data')
    expect(sourceOf(entry('SAST-9', 'X', 'LOW'))).toBe('code')
  })
})

describe('byCategory', () => {
  const rows = [
    entry('S3-02', 'S3', 'LOW'), entry('IAM-09', 'IAM', 'HIGH'), entry('IAM-01', 'IAM', 'CRITICAL', '2'),
    entry('IAM-01', 'IAM', 'CRITICAL', '1'), entry('ATTACK-01', 'EXPOSURE', 'CRITICAL'),
    entry('KMS-01', 'KMS', 'LOW'), entry('S3-01', 'S3', 'MEDIUM'),
  ]
  const cats = byCategory(rows)

  it('is one section per category, and loses no finding', () => {
    expect(cats.map((c) => [c.key, c.items.length])).toEqual([['IAM', 3], ['EXPOSURE', 1], ['S3', 2], ['KMS', 1]])
    expect(cats.reduce((n, c) => n + c.items.length, 0)).toBe(rows.length)
  })

  it('puts the section with the worst finding first, then the larger, then by name', () => {
    expect(cats.map((c) => c.worst)).toEqual(['CRITICAL', 'CRITICAL', 'MEDIUM', 'LOW'])
  })

  it('orders a section worst first, then by check and account', () => {
    expect(cats[0].items.map((e) => `${e.check_id}/${e.account}`)).toEqual(['IAM-01/1', 'IAM-01/2', 'IAM-09/1'])
    expect(cats[0].counts).toEqual({ CRITICAL: 2, HIGH: 1 })
  })

  it('files a finding with no section under a named heading, never drops it', () => {
    expect(categoryOf(entry('X-1', '', 'LOW'))).toBe(NO_CATEGORY)
    expect(byCategory([entry('X-1', ' ', 'LOW')]).map((c) => c.key)).toEqual([NO_CATEGORY])
  })

  it('treats section case as one category', () => {
    expect(byCategory([entry('A-1', 'iam', 'LOW'), entry('A-2', 'IAM', 'LOW')])).toHaveLength(1)
  })
})

describe('sevCounts', () => {
  it('counts by severity', () => {
    expect(sevCounts([entry('a', 'A', 'HIGH'), entry('b', 'A', 'high'), entry('c', 'A', 'LOW')])).toEqual({ HIGH: 2, LOW: 1 })
  })
})

describe('the open finding', () => {
  const rows = [entry('IAM-01', 'IAM', 'CRITICAL', '111'), entry('IAM-01', 'IAM', 'CRITICAL', '222')]

  it('names the account in the organization view, so the clicked account opens', () => {
    expect(findingKey(rows[1], true)).toBe('222::IAM-01')
    expect(findOpen(rows, '222::IAM-01')).toBe(rows[1])
  })

  it('is the bare check id in one account, and a bare id still opens the first match', () => {
    expect(findingKey(rows[1], false)).toBe('IAM-01')
    expect(findOpen(rows, 'IAM-01')).toBe(rows[0])
  })

  it('is nothing when the id matches no finding', () => {
    expect(findOpen(rows, 'S3-01')).toBeNull()
    expect(findOpen(rows, null)).toBeNull()
  })
})
