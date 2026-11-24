/**
 * Closing the remediation loop.
 *
 * A finding on its own is a dead end. This turns one into an actionable, owned,
 * time-bound unit of work: the Terraform (or other IaC) to apply, the team that
 * owns it, the SLA it must be fixed within, and a ready-to-file ticket. It adds
 * nothing to the scan — it reshapes what the scan already produced
 * (FindingCatalogEntry: check_id, section, severity, account, risk, steps,
 * remediation_cmd, affected resources) into the four things an operator needs to
 * actually close it.
 *
 * Honesty about time: a finding carries no "first seen" timestamp, so its SLA is
 * shown as the POLICY WINDOW it must be fixed within (a commitment), not a fake
 * age. A write-mode ledger row DOES carry `proposed_epoch`, so there the same
 * window becomes a real due date, age and overdue flag — see slaFor(…, since).
 */
import type { FindingCatalogEntry } from '../api/types'
import { capNote } from './cap'

export type Sev = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'

// ── SLA: the remediation window a finding of each severity must be closed in ──
export const SLA_WINDOW_HOURS: Record<Sev, number> = {
  CRITICAL: 72,       // 3 days
  HIGH: 24 * 7,       // 1 week
  MEDIUM: 24 * 30,    // 30 days
  LOW: 24 * 90,       // 90 days
}
const SLA_LABEL: Record<Sev, string> = {
  CRITICAL: '72 hours', HIGH: '7 days', MEDIUM: '30 days', LOW: '90 days',
}
const sev = (s: string): Sev => (['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].includes(s) ? s : 'MEDIUM') as Sev

export interface Sla {
  windowHours: number
  windowLabel: string
  /** 'policy' when there is no open-date; otherwise the real state of the clock. */
  state: 'policy' | 'within' | 'due_soon' | 'overdue'
  dueEpoch?: number
  ageHours?: number
  remainingHours?: number
}

/** The SLA for a severity. Pass `sinceEpoch` (e.g. a ledger row's proposed_epoch)
 *  to turn the policy window into a live due date / age / overdue state. */
export function slaFor(severity: string, sinceEpoch?: number | null, nowEpoch?: number): Sla {
  const s = sev(severity)
  const windowHours = SLA_WINDOW_HOURS[s]
  const base: Sla = { windowHours, windowLabel: SLA_LABEL[s], state: 'policy' }
  if (!sinceEpoch) return base
  const now = nowEpoch ?? Math.floor(Date.now() / 1000)
  const dueEpoch = sinceEpoch + windowHours * 3600
  const ageHours = Math.max(0, (now - sinceEpoch) / 3600)
  const remainingHours = (dueEpoch - now) / 3600
  const state: Sla['state'] = remainingHours < 0 ? 'overdue' : remainingHours < windowHours * 0.25 ? 'due_soon' : 'within'
  return { ...base, state, dueEpoch, ageHours, remainingHours }
}

// ── Ownership: cloud ownership is account-scoped; the section names the team ──
const SECTION_TEAM: { re: RegExp; team: string }[] = [
  { re: /iam|identity|access|privilege|credential/i, team: 'Identity & Access' },
  { re: /network|vpc|security group|exposure|ingress|firewall/i, team: 'Network Security' },
  { re: /data|s3|rds|dynamo|encryption|dspm|storage/i, team: 'Data Platform' },
  { re: /logging|cloudtrail|guardduty|detection|monitor/i, team: 'Detection & Response' },
  { re: /compute|ec2|lambda|container|ecs|eks|patch|vuln/i, team: 'Platform Engineering' },
  { re: /supply|image|registry|code/i, team: 'AppSec' },
]
export interface Owner { owner: string; team: string; basis: string }
export function ownerFor(e: Pick<FindingCatalogEntry, 'account' | 'section'>): Owner {
  const team = (SECTION_TEAM.find((t) => t.re.test(e.section || ''))?.team) ?? 'Cloud Security'
  const owner = e.account ? `account ${e.account}` : 'org (account-wide)'
  return { owner, team, basis: e.account ? 'cloud account' : 'organization' }
}

// ── IaC fix: the Terraform to apply, keyed off the control the finding is for ──
export interface IacFix { lang: 'terraform'; title: string; code: string; derived: boolean }

interface IacRule { re: RegExp; title: string; code: (resource: string) => string }
const TF = (s: string) => s.replace(/^\n/, '')
const IAC_RULES: IacRule[] = [
  { re: /s3.*(public|block public|acl)/i, title: 'Block all public access on the bucket',
    code: (r) => TF(`
resource "aws_s3_bucket_public_access_block" "fix" {
  bucket                  = "${lastName(r) || 'BUCKET_NAME'}"
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}`) },
  { re: /s3.*(encrypt|sse|kms)/i, title: 'Enforce server-side encryption on the bucket',
    code: (r) => TF(`
resource "aws_s3_bucket_server_side_encryption_configuration" "fix" {
  bucket = "${lastName(r) || 'BUCKET_NAME'}"
  rule {
    apply_server_side_encryption_by_default { sse_algorithm = "aws:kms" }
    bucket_key_enabled = true
  }
}`) },
  { re: /(security group|ingress|0\.0\.0\.0|open port|ssh|rdp)/i, title: 'Remove the ingress rule that is open to the internet',
    code: () => TF(`
# Replace the 0.0.0.0/0 ingress with your corporate CIDR(s). Do NOT keep 22/3389 open to the internet.
resource "aws_security_group_rule" "fix" {
  type              = "ingress"
  security_group_id = "SECURITY_GROUP_ID"
  from_port         = 443
  to_port           = 443
  protocol          = "tcp"
  cidr_blocks       = ["10.0.0.0/8"]   # <- your trusted range, not 0.0.0.0/0
}`) },
  { re: /(ebs|volume).*(encrypt)/i, title: 'Encrypt EBS volumes by default in the region',
    code: () => TF(`
resource "aws_ebs_encryption_by_default" "fix" { enabled = true }`) },
  { re: /rds.*(public|publicly)/i, title: 'Make the RDS instance private',
    code: (r) => TF(`
resource "aws_db_instance" "fix" {
  identifier          = "${lastName(r) || 'DB_IDENTIFIER'}"
  publicly_accessible = false   # <- was true
  # ... keep the instance's other arguments
}`) },
  { re: /rds.*(encrypt)/i, title: 'Enable storage encryption on the RDS instance',
    code: (r) => TF(`
resource "aws_db_instance" "fix" {
  identifier        = "${lastName(r) || 'DB_IDENTIFIER'}"
  storage_encrypted = true
  kms_key_id        = "arn:aws:kms:REGION:ACCOUNT:key/KEY_ID"
}`) },
  { re: /(iam|policy).*(wildcard|admin|\*|least privilege|over.?privileg)/i, title: 'Replace the wildcard IAM policy with least privilege',
    code: () => TF(`
# Replace "*" in Action and Resource with specific values. Grant only what the principal uses.
data "aws_iam_policy_document" "fix" {
  statement {
    effect    = "Allow"
    actions   = ["s3:GetObject", "s3:ListBucket"]   # <- the actual actions used
    resources = ["arn:aws:s3:::app-bucket", "arn:aws:s3:::app-bucket/*"]
  }
}`) },
  { re: /cloudtrail|trail/i, title: 'Enable a multi-region CloudTrail',
    code: () => TF(`
resource "aws_cloudtrail" "fix" {
  name                          = "org-trail"
  s3_bucket_name                = "org-cloudtrail-logs"
  is_multi_region_trail         = true
  include_global_service_events = true
  enable_log_file_validation    = true
}`) },
]

function lastName(resource: string | null | undefined): string {
  if (!resource) return ''
  const s = String(resource)
  const slash = s.split('/').pop() || s
  return slash.split(':').pop() || slash
}

/** The IaC remediation for a finding — a real Terraform block for a known control,
 *  or a scaffold that carries the CLI fix and the manual steps when the control is
 *  one we do not have a template for (never a fabricated resource). */
export function iacFor(e: Pick<FindingCatalogEntry, 'check_id' | 'section' | 'risk' | 'remediation_cmd' | 'steps' | 'affected'>): IacFix {
  const hay = `${e.check_id} ${e.section} ${e.risk}`
  const resource = e.affected?.[0] ?? ''
  const rule = IAC_RULES.find((r) => r.re.test(hay))
  if (rule) return { lang: 'terraform', title: rule.title, code: rule.code(resource), derived: true }
  // Fallback: a null_resource that runs the exact CLI fix the scan already gives,
  // so the change is still codified and reviewable in a PR, clearly marked manual.
  const cmd = (e.remediation_cmd || '').replace(/"/g, '\\"') || '# see remediation steps'
  return {
    lang: 'terraform', derived: false,
    title: 'No Terraform template exists for this control. This block runs the CLI fix instead.',
    code: TF(`
# ${e.check_id}: there is no Terraform template for this control yet. This block runs
# the CLI fix, so the change can still be reviewed in a pull request.
resource "null_resource" "fix_${(e.check_id || 'x').replace(/[^a-z0-9]+/gi, '_').toLowerCase()}" {
  provisioner "local-exec" {
    command = "${cmd}"
  }
}`),
  }
}

// ── Ticket: a ready-to-file Jira / ServiceNow work item for the finding ───────
export interface Ticket { system: 'jira' | 'servicenow'; title: string; body: string; labels: string[] }
export function ticketFor(e: FindingCatalogEntry, system: 'jira' | 'servicenow' = 'jira'): Ticket {
  const own = ownerFor(e)
  const sla = slaFor(e.severity)
  const affected = (e.affected || []).slice(0, 10)
  const steps = (e.steps || []).map((s, i) => `${i + 1}. ${s}`).join('\n')
  const body = [
    `*Finding:* ${e.check_id} — ${e.section}`,
    `*Severity:* ${e.severity}   *SLA:* fix within ${sla.windowLabel}`,
    `*Owner:* ${own.team} (${own.owner})`,
    e.account ? `*Account:* ${e.account}` : '',
    '',
    `*Risk*`, e.risk || '', '',
    e.impact ? `*Impact*\n${e.impact}\n` : '',
    // the ticket leaves the console, so a trimmed list says so in the list itself
    affected.length ? `*Affected resources* (${e.affected.length})\n${affected.map((a) => `- ${a}`).join('\n')}\n`
      + (capNote(affected.length, e.affected.length) ? `- (${capNote(affected.length, e.affected.length)})\n` : '') : '',
    steps ? `*Remediation steps*\n${steps}\n` : '',
    e.remediation_cmd ? `*CLI fix*\n{code}\n${e.remediation_cmd}\n{code}` : '',
  ].filter(Boolean).join('\n')
  return {
    system,
    title: `[${e.severity}] ${e.check_id}: ${e.section}`.slice(0, 180),
    body,
    labels: ['overwatch', 'cloud-security', e.severity.toLowerCase(), own.team.toLowerCase().replace(/\s+/g, '-')],
  }
}
