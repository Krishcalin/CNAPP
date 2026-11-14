import { describe, it, expect } from 'vitest'
import { scanIac, parseIac, prComment, DEFAULT_GATE } from './iacscan'

describe('parseIac', () => {
  it('rejects non-JSON with a helpful error', () => {
    const r = parseIac('resource "aws_s3_bucket" "b" {}')   // HCL, not JSON
    expect(r.provider).toBeNull()
    expect(r.error).toMatch(/not JSON/i)
  })
  it('parses a Terraform .tf.json config', () => {
    const r = parseIac(JSON.stringify({ resource: { aws_s3_bucket: { b: { acl: 'public-read' } } } }))
    expect(r.provider).toBe('terraform')
    expect(r.resources[0].kind).toBe('s3_bucket')
    expect(r.resources[0].publicAcl).toBe(true)
  })
  it('parses a CloudFormation JSON template', () => {
    const r = parseIac(JSON.stringify({ Resources: { Db: { Type: 'AWS::RDS::DBInstance', Properties: { PubliclyAccessible: true } } } }))
    expect(r.provider).toBe('cloudformation')
    expect(r.resources[0].kind).toBe('db_instance')
    expect(r.resources[0].publiclyAccessible).toBe(true)
  })
  it('parses a terraform show -json plan', () => {
    const r = parseIac(JSON.stringify({ resource_changes: [
      { address: 'aws_db_instance.main', type: 'aws_db_instance', change: { after: { publicly_accessible: true, storage_encrypted: false } } },
    ] }))
    expect(r.provider).toBe('terraform')
    expect(r.resources[0].address).toBe('aws_db_instance.main')
  })
})

describe('scanIac checks', () => {
  it('flags a world-open sensitive port as CRITICAL', () => {
    const cfn = { Resources: { Sg: { Type: 'AWS::EC2::SecurityGroup', Properties: {
      SecurityGroupIngress: [{ CidrIp: '0.0.0.0/0', FromPort: 22, ToPort: 22, IpProtocol: 'tcp' }] } } } }
    const res = scanIac(JSON.stringify(cfn))
    const ssh = res.findings.find((f) => f.id === 'IAC-SG-WORLD-SENSITIVE')
    expect(ssh?.severity).toBe('CRITICAL')
    expect(res.gate.verdict).toBe('block')
  })
  it('flags a world-open non-sensitive port as HIGH', () => {
    const tf = { resource: { aws_security_group: { web: { ingress: [{ cidr_blocks: ['0.0.0.0/0'], from_port: 443, to_port: 443, protocol: 'tcp' }] } } } }
    const res = scanIac(JSON.stringify(tf))
    expect(res.findings[0].id).toBe('IAC-SG-WORLD')
    expect(res.findings[0].severity).toBe('HIGH')
  })
  it('flags a public bucket and missing encryption', () => {
    const tf = { resource: { aws_s3_bucket: { b: { acl: 'public-read' } } } }
    const ids = scanIac(JSON.stringify(tf)).findings.map((f) => f.id)
    expect(ids).toContain('IAC-S3-PUBLIC')
    expect(ids).toContain('IAC-S3-ENC')
  })
  it('flags wildcard-admin and public IAM statements', () => {
    const tf = { resource: { aws_iam_policy: {
      admin: { policy: JSON.stringify({ Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }) },
      open: { policy: JSON.stringify({ Statement: [{ Effect: 'Allow', Principal: '*', Action: 's3:GetObject', Resource: '*' }] }) },
    } } }
    const ids = scanIac(JSON.stringify(tf)).findings.map((f) => f.id)
    expect(ids).toContain('IAC-IAM-ADMIN')
    expect(ids).toContain('IAC-IAM-PUBLIC')
  })
  it('passes clean IaC', () => {
    const tf = { resource: { aws_db_instance: { ok: { publicly_accessible: false, storage_encrypted: true } } } }
    const res = scanIac(JSON.stringify(tf))
    expect(res.findings).toHaveLength(0)
    expect(res.gate.verdict).toBe('pass')
  })
})

describe('scanIac standalone security-group rules (H4)', () => {
  it('flags a world-open sensitive port in aws_security_group_rule (top-level fields)', () => {
    const tf = { resource: { aws_security_group_rule: { ssh: {
      type: 'ingress', from_port: 22, to_port: 22, protocol: 'tcp', cidr_blocks: ['0.0.0.0/0'] } } } }
    const res = scanIac(JSON.stringify(tf))
    expect(res.findings.find((f) => f.id === 'IAC-SG-WORLD-SENSITIVE')?.severity).toBe('CRITICAL')
    expect(res.gate.verdict).toBe('block')
  })
  it('flags aws_vpc_security_group_ingress_rule (cidr_ipv4 at top level)', () => {
    const tf = { resource: { aws_vpc_security_group_ingress_rule: { rdp: {
      from_port: 3389, to_port: 3389, ip_protocol: 'tcp', cidr_ipv4: '0.0.0.0/0' } } } }
    const res = scanIac(JSON.stringify(tf))
    expect(res.findings.find((f) => f.id === 'IAC-SG-WORLD-SENSITIVE')?.severity).toBe('CRITICAL')
  })
  it('flags a standalone CloudFormation SecurityGroupIngress', () => {
    const cfn = { Resources: { In: { Type: 'AWS::EC2::SecurityGroupIngress', Properties: {
      CidrIp: '0.0.0.0/0', FromPort: 22, ToPort: 22, IpProtocol: 'tcp' } } } }
    expect(scanIac(JSON.stringify(cfn)).gate.verdict).toBe('block')
  })
  it('does NOT flag egress rules as an inbound exposure', () => {
    const egr = { resource: { aws_security_group_rule: { out: {
      type: 'egress', from_port: 22, to_port: 22, protocol: 'tcp', cidr_blocks: ['0.0.0.0/0'] } } } }
    expect(scanIac(JSON.stringify(egr)).findings).toHaveLength(0)
    const egr2 = { resource: { aws_vpc_security_group_egress_rule: { out2: {
      from_port: 3389, to_port: 3389, ip_protocol: 'tcp', cidr_ipv4: '0.0.0.0/0' } } } }
    expect(scanIac(JSON.stringify(egr2)).findings).toHaveLength(0)
  })
})

describe('the PR gate on unparseable input (M5)', () => {
  it('blocks — never passes — a template it could not parse (e.g. YAML CloudFormation)', () => {
    const res = scanIac('Resources:\n  Bucket:\n    Type: AWS::S3::Bucket')   // YAML, not JSON
    expect(res.error).toBeTruthy()
    expect(res.gate.verdict).toBe('block')
  })
  it('prComment says the template could not be scanned, not "passed"', () => {
    const md = prComment(scanIac('not json at all'))
    expect(md).toMatch(/could not be scanned/i)
    expect(md).not.toMatch(/passed/)
  })
})

describe('the PR gate', () => {
  it('blocks on HIGH+ by default but a MEDIUM-only change passes', () => {
    const tf = { resource: { aws_ebs_volume: { v: { encrypted: false } } } }  // MEDIUM only
    const res = scanIac(JSON.stringify(tf))
    expect(res.findings[0].severity).toBe('MEDIUM')
    expect(res.gate.verdict).toBe('pass')                 // default blocks HIGH+
    const strict = scanIac(JSON.stringify(tf), { name: 'strict', blockSeverity: 'MEDIUM' })
    expect(strict.gate.verdict).toBe('block')
  })
  it('renders a PR comment that states the verdict and the fix', () => {
    const cfn = { Resources: { B: { Type: 'AWS::S3::Bucket', Properties: { AccessControl: 'PublicRead' } } } }
    const md = prComment(scanIac(JSON.stringify(cfn)))
    expect(md).toMatch(/BLOCKED/)
    expect(md).toMatch(/IAC-S3-PUBLIC/)
    expect(md).toMatch(/Fix:/)
  })
  it('defaults the gate to block HIGH and above', () => {
    expect(DEFAULT_GATE.blockSeverity).toBe('HIGH')
  })
})
