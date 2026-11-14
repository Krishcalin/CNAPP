// The AWS partitions the onboarding wizard offers, mirrored from engine/aws_partition.py
// (P0.9, GovCloud onboarding). The hub decides everything from the REGION it is sent:
// us-gov-* onboards a GovCloud account (arn:aws-us-gov: role, GovCloud console, the hub's
// GovCloud identity). tests/test_console_aws_partition.py holds this table to the Python one.

export interface AwsPartitionChoice {
  id: 'aws' | 'aws-us-gov' | 'aws-cn'
  label: string
  defaultRegion: string
  regions: string[]
  consoleHost: string
}

export const AWS_PARTITIONS: AwsPartitionChoice[] = [
  { id: 'aws', label: 'AWS (commercial)', defaultRegion: 'us-east-1', regions: [],
    consoleHost: 'console.aws.amazon.com' },
  { id: 'aws-us-gov', label: 'AWS GovCloud (US)', defaultRegion: 'us-gov-west-1',
    regions: ['us-gov-west-1', 'us-gov-east-1'], consoleHost: 'console.amazonaws-us-gov.com' },
  { id: 'aws-cn', label: 'AWS China', defaultRegion: 'cn-north-1',
    regions: ['cn-north-1', 'cn-northwest-1'], consoleHost: 'console.amazonaws.cn' },
]

/** The partition a region belongs to; commercial for any region no sovereign partition lists. */
export function partitionOfRegion(region: string): AwsPartitionChoice {
  return AWS_PARTITIONS.find((p) => p.regions.includes(region)) ?? AWS_PARTITIONS[0]
}

/** The scanner role's ARN in the account's own partition. */
export function scannerRoleArn(accountId: string, region: string): string {
  return `arn:${partitionOfRegion(region).id}:iam::${accountId}:role/CnappScannerRole`
}
