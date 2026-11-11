// P0.9: the onboarding wizard sends the region of the partition the operator picks, and
// the hub decides everything else from it. These pin the console's half of that.
import { describe, expect, it } from 'vitest'
import { AWS_PARTITIONS, partitionOfRegion, scannerRoleArn } from './awsPartition'

describe('AWS partitions offered by the onboarding wizard', () => {
  it('offers commercial first, then GovCloud and China', () => {
    expect(AWS_PARTITIONS.map((p) => p.id)).toEqual(['aws', 'aws-us-gov', 'aws-cn'])
  })

  it('maps a region to its partition, defaulting to commercial', () => {
    expect(partitionOfRegion('us-gov-west-1').id).toBe('aws-us-gov')
    expect(partitionOfRegion('us-gov-east-1').consoleHost).toBe('console.amazonaws-us-gov.com')
    expect(partitionOfRegion('cn-northwest-1').id).toBe('aws-cn')
    expect(partitionOfRegion('eu-west-1').id).toBe('aws')
  })

  it('builds the scanner role ARN in the account\'s own partition', () => {
    expect(scannerRoleArn('234567890123', 'us-gov-west-1'))
      .toBe('arn:aws-us-gov:iam::234567890123:role/CnappScannerRole')
    expect(scannerRoleArn('123456789012', 'us-east-1'))
      .toBe('arn:aws:iam::123456789012:role/CnappScannerRole')
  })
})
