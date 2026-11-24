/**
 * findingCard — what a finding's card on the Findings screen says, worked out from the
 * catalog entry alone: its headline, its references, whether it is on an attack path, and
 * the icon of the service it belongs to.
 *
 * Every field is the entry's own. The headline is the first sentence of the check's written
 * risk; the references are the framework controls the check maps to (`compliance`); the
 * attack-path line is the ranked paths that name the check. Nothing is looked up elsewhere,
 * and a field the entry does not carry says so instead of being filled in.
 */
import {
  Bot, Boxes, Bug, Cloud, Database, FileCode2, Globe, KeyRound, Lock, Network, ScrollText, Server,
  ShieldCheck, Waypoints, type LucideIcon,
} from 'lucide-react'
import type { FindingCatalogEntry } from '../api/types'
import type { PathLink } from './deeplink'

// ── headline ──────────────────────────────────────────────────────────────────
export const NO_DESCRIPTION = 'This check has no written description.'

export interface Headline {
  /** the first sentence of the check's risk */
  title: string
  /** what the entry says beyond the title; '' when it says nothing more */
  more: string
}

export function headline(e: Pick<FindingCatalogEntry, 'risk' | 'impact'>): Headline {
  const risk = (e.risk || '').trim()
  const impact = (e.impact || '').trim()
  if (!risk) return { title: NO_DESCRIPTION, more: impact }
  // a sentence ends at a full stop, but not the one in "e.g." or "i.e." (review
  // 2026-11-22 follow-up, FD-4: three catalogue headlines ended mid-sentence)
  const m = risk.match(/^.*?(?<!\b(?:e\.g|i\.e|etc|vs))[.](?:\s|$)/)
  const title = m ? m[0].trim() : risk
  const rest = risk.slice(title.length).trim()
  // some checks carry the same sentence as risk and impact: it is said once
  return { title, more: rest || (impact && impact !== risk ? impact : '') }
}

// ── references ────────────────────────────────────────────────────────────────
export interface Reference { framework: string; control: string }
export interface References {
  /** the benchmark the check was written against where it maps to one, else its first control */
  main: Reference | null
  others: Reference[]
}

/** CIS first (the benchmark a check is written against), then NIST, then by name. */
function refRank(framework: string): number {
  const f = framework.toUpperCase()
  if (f === 'CIS') return 0
  if (f.startsWith('CIS')) return 1
  if (f.startsWith('NIST')) return 2
  return 3
}

export function references(compliance: Record<string, string> | null | undefined): References {
  const all = Object.entries(compliance ?? {})
    .filter(([fw, control]) => fw && control)
    .map(([framework, control]) => ({ framework, control: String(control) }))
    .sort((a, b) => refRank(a.framework) - refRank(b.framework) || a.framework.localeCompare(b.framework))
  return { main: all[0] ?? null, others: all.slice(1) }
}

export const referenceText = (r: Reference): string => `${r.framework} ${r.control}`

// ── attack path ───────────────────────────────────────────────────────────────
export type PathsState = 'ok' | 'loading' | 'error'

/**
 * Whether the finding is on a ranked attack path. With no paths loaded the answer is not
 * "no", it is unknown, and the line says which.
 */
export function attackPathLine(link: PathLink | null, state: PathsState, complete = true): { text: string; on: boolean; known: boolean } {
  if (state === 'loading') return { text: 'Checking the attack paths…', on: false, known: false }
  if (state === 'error') return { text: 'Not known: the attack paths did not load', on: false, known: false }
  // Over a cut list, "none" is not established: the finding may drive a path past the
  // ones held (review 2026-11-22 follow-up, FD-2).
  if (!link && !complete) return { text: 'Not on the top-ranked attack paths held here. It is not known whether it is on a lower-ranked path', on: false, known: false }
  if (!link) return { text: 'On none of the ranked attack paths', on: false, known: true }
  return { text: link.count > 1 ? `On ${link.count} attack paths` : 'On 1 attack path', on: true, known: true }
}

// ── the service tile ──────────────────────────────────────────────────────────
// An icon for the family a scanner section belongs to. The tile's text is the section as
// the scanner named it; the icon only helps the eye, so an unlisted section gets the
// generic one rather than a guess.
const FAMILY: [LucideIcon, string[]][] = [
  [KeyRound, ['IAM', 'IAMPRIVESC', 'IDENTITY', 'IDENTITYCENTER', 'NHI', 'COGNITO', 'COGNITO_IDENTITY', 'ORGANIZATIONS', 'DIRECTORYSERVICE', 'VERIFIEDPERMISSIONS']],
  [Database, ['S3', 'S3TABLES', 'RDS', 'DYNAMODB', 'DATA', 'DATA_MOVEMENT', 'EBS', 'EFS', 'BACKUP', 'GLACIER', 'REDSHIFT', 'ELASTICACHE', 'OPENSEARCH', 'DOCDB', 'NEPTUNE', 'MEMORYDB', 'TIMESTREAM', 'AURORADSQL', 'STORAGEGATEWAY', 'VECTORSTORE', 'LAKEFORMATION', 'GLUE']],
  [Server, ['EC2', 'AMI', 'LAMBDA', 'LIGHTSAIL', 'BATCH', 'BEANSTALK', 'APPRUNNER', 'EMR', 'WORKSPACES', 'APPSTREAM', 'IMAGEBUILDER', 'AMAZONLINUX', 'DRS']],
  [Boxes, ['EKS', 'ECS', 'ECR', 'ECRPUBLIC']],
  [Network, ['VPC', 'VPCLATTICE', 'ELB', 'NETWORKFIREWALL', 'FIREWALLMANAGER', 'CLOUDWAN', 'TRANSFER']],
  [Globe, ['EXPOSURE', 'ROUTE53', 'CLOUDFRONT', 'APIGATEWAY', 'APIGATEWAYV2', 'WAF']],
  [ScrollText, ['LOGGING', 'CLOUDWATCH', 'CONFIG', 'XRAY', 'PROMETHEUS', 'MANAGEDGRAFANA', 'AI_LOGGING']],
  [Lock, ['KMS', 'SECRETS', 'ACM', 'PRIVATECA', 'CLOUDHSM', 'PAYMENTCRYPTO']],
  [Bot, ['BEDROCK', 'BEDROCK_AGENTS', 'AGENTCORE', 'SAGEMAKER', 'SHADOW_AI', 'AI_THREAT']],
  [Bug, ['VULN', 'WINVULN', 'SIDESCAN', 'THREAT', 'CWPP']],
  [Waypoints, ['CORRELATE', 'IMPACT']],
  [FileCode2, ['CODE', 'CODEBUILD', 'CODEARTIFACT', 'CLOUDFORMATION', 'CODEGURUPROFILER']],
  [ShieldCheck, ['CUSTOM']],
]
const ICON = new Map<string, LucideIcon>(FAMILY.flatMap(([icon, keys]) => keys.map((k) => [k, icon] as [string, LucideIcon])))

export const sectionIcon = (section: string | null | undefined): LucideIcon =>
  ICON.get((section || '').trim().toUpperCase()) ?? Cloud
