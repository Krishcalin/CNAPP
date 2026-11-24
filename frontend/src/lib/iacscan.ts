/**
 * Shift-left: scan Infrastructure-as-Code before it ships, and gate the PR.
 *
 * The cloud scanner finds a public bucket after it exists. This finds it in the
 * Terraform or CloudFormation that would CREATE it — in the pull request, before
 * apply — and returns a pass/block verdict a CI job turns into a required check.
 * Same risk vocabulary as the cloud side (public exposure, open ingress, missing
 * encryption, wildcard IAM), applied to the declared resource instead of the live
 * one, so a team sees the same finding shift-left that they would have seen in
 * production.
 *
 * Input: JSON only (no YAML parser is bundled) — `terraform show -json`, a
 * Terraform config `.tf.json`, or a CloudFormation template in JSON. Both shapes
 * are normalised to a small canonical model so one set of checks covers both.
 */
import type { Sev } from './remediationloop'

const SEV_RANK: Record<Sev, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }

export type IacProvider = 'terraform' | 'cloudformation'
export type IacKind = 's3_bucket' | 'security_group' | 'db_instance' | 'ebs_volume' | 'iam_policy' | 'other'

export interface IngressRule { cidrs: string[]; fromPort: number | null; toPort: number | null; protocol: string | null }
export interface PolicyStatement { effect: string; actions: string[]; resources: string[]; principals: string[] }

export interface IacResource {
  provider: IacProvider
  kind: IacKind
  rawType: string
  address: string
  publicAcl?: boolean
  encrypted?: boolean
  ingress?: IngressRule[]
  publiclyAccessible?: boolean
  storageEncrypted?: boolean
  statements?: PolicyStatement[]
}

export interface IacFinding {
  id: string
  severity: Sev
  rawType: string
  address: string
  title: string
  detail: string
  fix: string
}

export interface IacGatePolicy { name: string; blockSeverity: Sev }
export const DEFAULT_GATE: IacGatePolicy = { name: 'Block HIGH and above', blockSeverity: 'HIGH' }

export interface IacGate {
  verdict: 'pass' | 'block'
  policy: IacGatePolicy
  blockedBy: IacFinding[]
  counts: Record<Sev, number>
  resourcesScanned: number
}

export interface IacScanResult {
  provider: IacProvider | null
  resources: IacResource[]
  findings: IacFinding[]
  gate: IacGate
  error?: string
}

// ── tiny helpers ──────────────────────────────────────────────────────────────
const arr = <T,>(v: T | T[] | undefined | null): T[] => (v == null ? [] : Array.isArray(v) ? v : [v])
const SENSITIVE_PORTS = new Set([22, 3389, 3306, 5432, 1433, 6379, 9200, 27017])
const isWorldCidr = (c: string) => c === '0.0.0.0/0' || c === '::/0'
function portRangeHitsSensitive(from: number | null, to: number | null): boolean {
  if (from == null || to == null) return true          // "all ports" / unspecified = treat as sensitive
  if (from === 0 && to === 0) return true
  for (const p of SENSITIVE_PORTS) if (p >= from && p <= to) return true
  return from === 0 && to >= 65535
}

// ── parse: Terraform (config or plan JSON) and CloudFormation (JSON) ──────────
export function parseIac(text: string): { provider: IacProvider | null; resources: IacResource[]; error?: string } {
  let doc: unknown
  try { doc = JSON.parse(text) } catch { return { provider: null, resources: [], error: 'Input is not JSON. Paste `terraform show -json`, a .tf.json, or a CloudFormation JSON template.' } }
  if (!doc || typeof doc !== 'object') return { provider: null, resources: [], error: 'The JSON is empty or is not an object.' }
  const d = doc as Record<string, unknown>

  if (d.Resources && typeof d.Resources === 'object') {
    return { provider: 'cloudformation', resources: parseCfn(d.Resources as Record<string, unknown>) }
  }
  if (Array.isArray(d.resource_changes)) {   // terraform show -json / plan
    return { provider: 'terraform', resources: parseTfPlan(d.resource_changes as unknown[]) }
  }
  if (d.planned_values && typeof d.planned_values === 'object') {
    const rm = ((d.planned_values as Record<string, unknown>).root_module ?? {}) as Record<string, unknown>
    return { provider: 'terraform', resources: parseTfPlanModule(rm) }
  }
  if (d.resource && typeof d.resource === 'object') {   // .tf.json config
    return { provider: 'terraform', resources: parseTfConfig(d.resource as Record<string, unknown>) }
  }
  return { provider: null, resources: [], error: 'The JSON is not a recognised format. Expected CloudFormation `Resources`, or Terraform `resource` / `resource_changes` / `planned_values`.' }
}

function kindOf(rawType: string): IacKind {
  const t = rawType.toLowerCase()
  if (/s3.*bucket|::s3::bucket/.test(t)) return 's3_bucket'
  if (/security_?group|::ec2::securitygroup/.test(t)) return 'security_group'
  if (/db_?instance|::rds::dbinstance/.test(t)) return 'db_instance'
  if (/ebs_?volume|aws_instance|::ec2::volume|::ec2::instance/.test(t)) return 'ebs_volume'
  if (/iam.*(policy|role)|::iam::/.test(t)) return 'iam_policy'
  return 'other'
}

function canonTf(rawType: string, address: string, p: Record<string, unknown>): IacResource {
  const kind = kindOf(rawType)
  const r: IacResource = { provider: 'terraform', kind, rawType, address }
  if (kind === 's3_bucket') {
    r.publicAcl = typeof p.acl === 'string' && /public-read/.test(p.acl)
    r.encrypted = !!p.server_side_encryption_configuration
  } else if (kind === 'security_group') {
    const nested = arr(p.ingress as Record<string, unknown>[])
    if (nested.length) {
      r.ingress = nested.map((g) => ({
        cidrs: (arr(g.cidr_blocks as string[]) as string[]).concat(arr(g.ipv6_cidr_blocks as string[]) as string[]),
        fromPort: num(g.from_port), toPort: num(g.to_port), protocol: str(g.protocol),
      }))
    } else {
      // Standalone rule resources (aws_security_group_rule,
      // aws_vpc_security_group_ingress_rule) carry the ports + CIDRs at the TOP
      // level, not in a nested `ingress` block. Reading only `ingress` missed them,
      // so a world-open SSH/RDP rule declared this way passed the gate. Skip egress.
      const ruleType = str(p.type)                   // aws_security_group_rule: ingress|egress
      const isEgress = ruleType === 'egress' || /egress/i.test(rawType)
      const cidrs = (arr(p.cidr_blocks as string[]) as string[])
        .concat(arr(p.ipv6_cidr_blocks as string[]) as string[])
        .concat([str(p.cidr_ipv4), str(p.cidr_ipv6)].filter(Boolean) as string[])
      const isRule = cidrs.length > 0 || p.from_port !== undefined || p.to_port !== undefined
      r.ingress = (isRule && !isEgress)
        ? [{ cidrs, fromPort: num(p.from_port), toPort: num(p.to_port),
             protocol: str(p.protocol) ?? str(p.ip_protocol) }]
        : []
    }
  } else if (kind === 'db_instance') {
    r.publiclyAccessible = p.publicly_accessible === true
    r.storageEncrypted = p.storage_encrypted === true
  } else if (kind === 'ebs_volume') {
    const rbd = (p.root_block_device as Record<string, unknown>) || p
    r.encrypted = (p.encrypted === true) || (rbd && rbd.encrypted === true)
  } else if (kind === 'iam_policy') {
    r.statements = policyStatements(p.policy ?? p.assume_role_policy)
  }
  return r
}

function canonCfn(rawType: string, address: string, p: Record<string, unknown>): IacResource {
  const kind = kindOf(rawType)
  const r: IacResource = { provider: 'cloudformation', kind, rawType, address }
  if (kind === 's3_bucket') {
    r.publicAcl = typeof p.AccessControl === 'string' && /Public/.test(p.AccessControl)
    r.encrypted = !!p.BucketEncryption
  } else if (kind === 'security_group') {
    const nested = arr(p.SecurityGroupIngress as Record<string, unknown>[])
    if (nested.length) {
      r.ingress = nested.map((g) => ({
        cidrs: [str(g.CidrIp), str(g.CidrIpv6)].filter(Boolean) as string[],
        fromPort: num(g.FromPort), toPort: num(g.ToPort), protocol: str(g.IpProtocol),
      }))
    } else {
      // Standalone AWS::EC2::SecurityGroupIngress: CidrIp/ports at Properties top
      // level. Skip the egress sibling (AWS::EC2::SecurityGroupEgress).
      const isEgress = /egress/i.test(rawType)
      const cidrs = [str(p.CidrIp), str(p.CidrIpv6)].filter(Boolean) as string[]
      r.ingress = (!isEgress && (cidrs.length > 0 || p.FromPort !== undefined || p.ToPort !== undefined))
        ? [{ cidrs, fromPort: num(p.FromPort), toPort: num(p.ToPort), protocol: str(p.IpProtocol) }]
        : []
    }
  } else if (kind === 'db_instance') {
    r.publiclyAccessible = p.PubliclyAccessible === true || p.PubliclyAccessible === 'true'
    r.storageEncrypted = p.StorageEncrypted === true || p.StorageEncrypted === 'true'
  } else if (kind === 'ebs_volume') {
    r.encrypted = p.Encrypted === true || p.Encrypted === 'true'
  } else if (kind === 'iam_policy') {
    r.statements = policyStatements((p.PolicyDocument as Record<string, unknown>) ?? p.AssumeRolePolicyDocument)
  }
  return r
}

function policyStatements(policy: unknown): PolicyStatement[] {
  let doc = policy
  if (typeof doc === 'string') { try { doc = JSON.parse(doc) } catch { return [] } }
  if (!doc || typeof doc !== 'object') return []
  const stmts = arr((doc as Record<string, unknown>).Statement as unknown[])
  return stmts.map((s) => {
    const st = s as Record<string, unknown>
    const principals: string[] = []
    const pr = st.Principal
    if (pr === '*') principals.push('*')
    else if (pr && typeof pr === 'object') for (const v of Object.values(pr)) principals.push(...(arr(v as string | string[]) as string[]))
    return {
      effect: str(st.Effect) ?? 'Allow',
      actions: arr(st.Action as string | string[]) as string[],
      resources: arr(st.Resource as string | string[]) as string[],
      principals,
    }
  })
}

const num = (v: unknown): number | null => (typeof v === 'number' ? v : typeof v === 'string' && v.trim() !== '' && !isNaN(+v) ? +v : null)
const str = (v: unknown): string | null => (typeof v === 'string' ? v : null)

function parseCfn(res: Record<string, unknown>): IacResource[] {
  return Object.entries(res).map(([name, body]) => {
    const b = (body ?? {}) as Record<string, unknown>
    return canonCfn(str(b.Type) ?? 'Unknown', name, (b.Properties as Record<string, unknown>) ?? {})
  })
}
function parseTfConfig(resource: Record<string, unknown>): IacResource[] {
  const out: IacResource[] = []
  for (const [type, named] of Object.entries(resource)) {
    for (const [name, body] of Object.entries((named ?? {}) as Record<string, unknown>)) {
      const props = Array.isArray(body) ? (body[0] as Record<string, unknown>) : (body as Record<string, unknown>)
      out.push(canonTf(type, `${type}.${name}`, props ?? {}))
    }
  }
  return out
}
function parseTfPlan(changes: unknown[]): IacResource[] {
  return changes.map((c) => {
    const ch = c as Record<string, unknown>
    const after = ((ch.change as Record<string, unknown>)?.after ?? {}) as Record<string, unknown>
    return canonTf(str(ch.type) ?? 'unknown', str(ch.address) ?? str(ch.type) ?? 'unknown', after)
  })
}
function parseTfPlanModule(root: Record<string, unknown>): IacResource[] {
  const res = arr(root.resources as unknown[])
  return res.map((r) => {
    const rr = r as Record<string, unknown>
    return canonTf(str(rr.type) ?? 'unknown', str(rr.address) ?? 'unknown', (rr.values as Record<string, unknown>) ?? {})
  })
}

// ── the checks (same risk vocabulary as the cloud scanner) ────────────────────
export function checkResource(r: IacResource): IacFinding[] {
  const out: IacFinding[] = []
  const f = (severity: Sev, id: string, title: string, detail: string, fix: string) =>
    out.push({ id, severity, rawType: r.rawType, address: r.address, title, detail, fix })

  if (r.kind === 's3_bucket') {
    if (r.publicAcl) f('HIGH', 'IAC-S3-PUBLIC', 'S3 bucket is public', 'A public-read/-write ACL exposes the bucket to anyone.', 'Set a private ACL and add an aws_s3_bucket_public_access_block that blocks all public access.')
    if (r.encrypted === false) f('MEDIUM', 'IAC-S3-ENC', 'S3 bucket has no default encryption', 'No server-side encryption configuration is declared on the bucket.', 'Add a BucketEncryption / server_side_encryption_configuration block (aws:kms).')
  } else if (r.kind === 'security_group') {
    for (const g of r.ingress ?? []) {
      const world = g.cidrs.some(isWorldCidr)
      if (!world) continue
      const sensitive = portRangeHitsSensitive(g.fromPort, g.toPort)
      const portTxt = g.fromPort === g.toPort ? `port ${g.fromPort ?? 'all'}` : `ports ${g.fromPort ?? 0}-${g.toPort ?? 65535}`
      if (sensitive) f('CRITICAL', 'IAC-SG-WORLD-SENSITIVE', 'Security group opens a sensitive port to the internet', `Ingress from 0.0.0.0/0 on ${portTxt}.`, 'Restrict the ingress CIDR to a trusted range; never expose SSH/RDP/DB ports to 0.0.0.0/0.')
      else f('HIGH', 'IAC-SG-WORLD', 'Security group open to the internet', `Ingress from 0.0.0.0/0 on ${portTxt}.`, 'Restrict the ingress CIDR to the minimum trusted range.')
    }
  } else if (r.kind === 'db_instance') {
    if (r.publiclyAccessible) f('HIGH', 'IAC-RDS-PUBLIC', 'RDS instance is publicly accessible', 'publicly_accessible / PubliclyAccessible is true.', 'Set it to false and connect to the database only from inside the VPC.')
    if (r.storageEncrypted === false) f('MEDIUM', 'IAC-RDS-ENC', 'RDS storage is not encrypted', 'storage_encrypted / StorageEncrypted is false.', 'Enable storage encryption with a KMS key.')
  } else if (r.kind === 'ebs_volume') {
    if (r.encrypted === false) f('MEDIUM', 'IAC-EBS-ENC', 'EBS volume is not encrypted', 'The volume (or root block device) is not encrypted.', 'Set encrypted = true, or enable EBS encryption-by-default for the region.')
  } else if (r.kind === 'iam_policy') {
    for (const s of r.statements ?? []) {
      if ((s.effect || '').toLowerCase() !== 'allow') continue
      if (s.principals.includes('*')) f('CRITICAL', 'IAC-IAM-PUBLIC', 'IAM policy grants access to everyone', 'An Allow statement has Principal "*".', 'Scope the Principal to specific accounts/roles; never use "*".')
      if (s.actions.includes('*') && s.resources.includes('*')) f('HIGH', 'IAC-IAM-ADMIN', 'IAM policy grants wildcard admin', 'An Allow statement has Action "*" on Resource "*".', 'Replace the wildcards with the specific actions and resource ARNs the principal needs.')
    }
  }
  return out
}

/** Full scan: parse, check every resource, and apply the PR gate. */
export function scanIac(text: string, policy: IacGatePolicy = DEFAULT_GATE): IacScanResult {
  const { provider, resources, error } = parseIac(text)
  const findings = resources.flatMap(checkResource)
    .sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity])
  const counts: Record<Sev, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 }
  for (const fd of findings) counts[fd.severity]++
  const blockedBy = findings.filter((fd) => SEV_RANK[fd.severity] <= SEV_RANK[policy.blockSeverity])
  return {
    provider, resources, findings, error,
    gate: {
      // A template that could not be parsed was NOT scanned, so it must not pass the
      // gate (YAML CloudFormation has no bundled parser, for one). Fail closed.
      verdict: error || blockedBy.length ? 'block' : 'pass',
      policy, blockedBy, counts, resourcesScanned: resources.length,
    },
  }
}

/** The comment a CI job would post back on the pull request. */
export function prComment(result: IacScanResult): string {
  const g = result.gate
  if (result.error) {
    return `### ❌ MonitorCloud IaC gate: BLOCKED\nThe template could not be scanned: ${result.error}\n` +
      `A template that cannot be parsed is not a pass. Fix the input (for example, supply JSON) and run the scan again.`
  }
  const head = g.verdict === 'block'
    ? `### ❌ MonitorCloud IaC gate: BLOCKED\n${g.blockedBy.length} finding(s) at or above ${g.policy.blockSeverity} must be fixed before merge.`
    : `### ✅ MonitorCloud IaC gate: passed\nScanned ${g.resourcesScanned} resource(s); nothing at or above ${g.policy.blockSeverity}.`
  const tally = `\n\n**Findings:** ${g.counts.CRITICAL} critical · ${g.counts.HIGH} high · ${g.counts.MEDIUM} medium · ${g.counts.LOW} low`
  const rows = result.findings.slice(0, 20).map((f) =>
    `- **${f.severity}** \`${f.id}\` — ${f.title} (\`${f.address}\`)\n  - ${f.detail}\n  - _Fix:_ ${f.fix}`).join('\n')
  const more = result.findings.length > 20 ? `\n- …and ${result.findings.length - 20} more finding(s)` : ''
  return `${head}${tally}${result.findings.length ? `\n\n${rows}${more}` : ''}`
}
