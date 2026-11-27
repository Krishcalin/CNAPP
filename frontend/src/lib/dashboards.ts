// Risk Dashboards — named, deep-linkable roll-up screens over the SAME finding_catalog the
// Findings screen already serves (api.findings / api.orgFindings). Pure surfacing: no new
// backend, no new scanning. Each dashboard selects findings by check_id PREFIX (primary,
// robust because _add sets section independently) with section as a secondary include.
import {
  Globe, Database, Boxes, BrainCircuit, KeyRound, UserRoundMinus, type LucideIcon,
} from 'lucide-react'

export interface DashboardSpec {
  slug: string
  title: string
  icon: LucideIcon
  blurb: string
  prefixes: string[]  // check_id prefixes (include the dash so "SEC-" ≠ "SEG-")
  sections?: string[] // optional secondary include, by uppercase section
  // which clouds the org view reads: 'aws' (the default) or 'all'
  clouds?: 'aws' | 'all'
}

// Every AI check, per cloud. The hub holds the same list (hub/cnapp_ai_dashboard.py
// AI_CHECK_PREFIXES) and tests/test_ai_dashboard.py keeps the two identical.
export const AI_CHECK_PREFIXES: Record<string, string[]> = {
  aws: ['BDR-', 'AIGRD-', 'AGT-', 'AGY-', 'TPOIS-', 'AMEM-', 'AGC-', 'MCP-', 'SM-', 'MART-',
    'VEC-', 'AILOG-', 'SHAI-', 'AITHR-', 'AIDR-', 'PENT-', 'AISPM-', 'AIPATH-', 'TFLOW-'],
  azure: ['AZ-AI-'],
  gcp: ['GCP-AI-'],
  kubernetes: ['K8S-SHAI-'],
}

export const DASHBOARDS: DashboardSpec[] = [
  {
    slug: 'exposure', title: 'External Exposure', icon: Globe,
    blurb: 'Resources the internet can reach, and the exposure paths to them. Each path is verified through 4 reachability gates. A security group open to 0.0.0.0/0 is not enough by itself.',
    prefixes: ['EXPOSURE-', 'SEG-', 'FARGATE-'], sections: ['EXPOSURE'],
  },
  {
    slug: 'data-security', title: 'Data Security', icon: Database,
    blurb: 'Crown-jewel datastores, their exposure, and which identities can reach the data (DSPM).',
    prefixes: ['DSPM-', 'EXTACCESS-'], sections: ['DATA'],
  },
  {
    slug: 'containers', title: 'Containers', icon: Boxes,
    blurb: 'EKS / ECS / Fargate posture — RBAC, Pod Security, NetworkPolicy, IRSA, and task hardening.',
    prefixes: ['EKS-', 'ECS-', 'FARGATE-', 'KSPM-', 'KIEM-', 'CNT-'], sections: ['CONTAINERS', 'EKS', 'ECS'],
  },
  {
    slug: 'ai-security', title: 'AI Security', icon: BrainCircuit,
    blurb: 'AI assets and AI findings on every cloud: Bedrock, AgentCore and SageMaker on AWS, Azure OpenAI and AI Foundry, Vertex AI, and inference servers in your clusters. Also what each AI execution role can reach.',
    prefixes: Object.values(AI_CHECK_PREFIXES).flat(),
    sections: ['SAGEMAKER', 'BEDROCK', 'BEDROCK_AGENTS', 'AGENTCORE', 'VECTORSTORE', 'AI_LOGGING',
      'SHADOW_AI', 'AI_THREAT', 'AZ-AI', 'GCP-AI', 'K8S-SHADOW-AI'],
    clouds: 'all',
  },
  {
    slug: 'secrets', title: 'Secure Use of Secrets', icon: KeyRound,
    blurb: 'Posture of secrets stored in AWS: plaintext or KMS-encrypted, how old they are, and resource policies that allow too much.',
    prefixes: ['SEC-'], sections: ['SECRETS'],
  },
  {
    slug: 'excessive-access', title: 'Excessive Access', icon: UserRoundMinus,
    blurb: 'Identities with more access than they need: access that is granted but not used, and how to reduce it to least privilege.',
    prefixes: ['CIEM-'], sections: [],
  },
]

/** True iff a finding belongs on a dashboard: check_id prefix match, or section match. */
export function findingInDashboard(e: { check_id: string; section: string }, spec: DashboardSpec): boolean {
  const c = (e.check_id || '').toUpperCase()
  if (spec.prefixes.some((p) => c.startsWith(p))) return true
  // A check_id claimed by SOME dashboard's prefix belongs to that dashboard, and the
  // section fallback must not also drag it onto another. AISPM-* findings carry
  // section 'DATA', so without this they rendered on BOTH AI Security (by prefix)
  // and Data Security (by section) — one risk, counted and shown twice.
  // Only the FALLBACK is narrowed: a prefix claimed by two dashboards on purpose
  // (FARGATE- is on both Exposure and Containers) still matches both, above.
  if (DASHBOARDS.some((d) => d !== spec && d.prefixes.some((p) => c.startsWith(p)))) return false
  const s = (e.section || '').toUpperCase()
  return !!spec.sections && spec.sections.includes(s)
}

export const dashboardBySlug = (slug: string): DashboardSpec | undefined =>
  DASHBOARDS.find((d) => d.slug === slug)
