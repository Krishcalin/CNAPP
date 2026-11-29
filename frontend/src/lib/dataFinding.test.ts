import { describe, expect, it } from 'vitest'
import { isCommand, isDataFinding, storeRows } from './dataFinding'
import type { DataStore } from '../api/types'

const store = (node_id: string, over: Partial<DataStore> = {}): DataStore => ({
  node_id, kind: 'S3Bucket', label: node_id.split(':').pop() ?? node_id, data_types: [],
  sensitivity_tier: 'restricted', classifier: 'tag', public: false, encrypted: true,
  reachable_from_internet: false, reader_count: 3, exposure_rank: 0, ...over,
})

describe('isDataFinding', () => {
  it("uses the Findings screen's own rule", () => {
    expect(isDataFinding({ section: 'Data', check_id: 'DSPM-GAP' })).toBe(true)
    expect(isDataFinding({ section: 'S3', check_id: 'DSPM-01' })).toBe(true)
    expect(isDataFinding({ section: 'IAM', check_id: 'IAM-01' })).toBe(false)
  })
})

describe('isCommand', () => {
  it('tells a command from advice', () => {
    expect(isCommand('aws s3api put-public-access-block --bucket b')).toBe(true)
    expect(isCommand('  gcloud storage buckets update gs://b --pap')).toBe(true)
    expect(isCommand('Enable Amazon Macie sensitive-data discovery on these stores')).toBe(false)
    expect(isCommand('aws')).toBe(false)
    expect(isCommand(null)).toBe(false)
  })
})

describe('storeRows', () => {
  const finding = { affected: ['arn:aws:s3:::prod-crown-data', 'arn:aws:s3:::gone'], distinct: 3, evidence: [] }
  it("joins each named resource to the inventory's record of it", () => {
    const { rows, unlisted } = storeRows(finding, { stores: [store('arn:aws:s3:::prod-crown-data')] })
    expect(rows.map((r) => [r.resource, r.store?.label ?? null])).toEqual([
      ['arn:aws:s3:::prod-crown-data', 'prod-crown-data'], ['arn:aws:s3:::gone', null]])
    expect(unlisted).toBe(1)
  })
  it('keeps every resource when the inventory did not load', () => {
    expect(storeRows(finding, null).rows.every((r) => r.store === null)).toBe(true)
  })
})
