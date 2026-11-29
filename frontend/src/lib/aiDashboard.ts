// The AI security dashboard (hub/cnapp_ai_dashboard.py): the response types and the pure
// parts of the panels. A figure the hub does not hold arrives as null with its reason, and
// these helpers keep it that way: a not-recorded count is never drawn as 0.

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW' | 'INFO'
export const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

export interface AiAsset {
  scope_uid: string
  provider: string
  kind: string
  role: string
  id: string
  name: string
  service?: string | null
  version?: string | null
  network_exposed?: boolean | null
  egress_unrestricted?: boolean | null
  unauthenticated?: boolean | null
}

export interface AiPosture {
  computed_at: number
  scopes_scanned: number
  assets: {
    total: number
    by_provider: Record<string, { total: number; by_kind: Record<string, number> }>
    by_role: Record<string, number>
    scanned_providers: Record<string, number>
    exposed: number
    kubernetes: { clusters_read: number; clusters_unread: number; servers: number; unauthenticated: number }
    not_recorded: Record<string, string>
    assets: AiAsset[]
    assets_total: number
    assets_truncated: boolean
  }
  findings: {
    checks_failing: number
    by_severity: Record<Severity, number>
    by_provider: Record<string, number>
    top_checks: { check_id: string; provider: string; severity: string | null; section?: string; status?: string; scopes: number; resources: number }[]
    top_checks_total: number
    top_checks_truncated: boolean
    top_assets: { scope_uid: string; provider: string; resource: string; findings: number; worst: Severity | null }[]
    top_assets_total: number
    top_assets_truncated: boolean
    assets_basis: string
  }
  check_prefixes: Record<string, string[]>
  inventory: AiInventory
}

// The stored AWS AI inventory (engine/cnapp_ai_inventory), rolled up by the hub. A link
// the scan could not read is null with its reason, never an empty list.
export interface AiInventory {
  scopes_with_inventory: number
  scopes_without_inventory: number
  scopes_without_why: string | null
  by_model: Record<string, number>
  knowledge_bases_total: number
  agentcore: Record<string, number>
  unread: { scope_uid: string; family: string; region: string; why: string }[]
  federated_targets: number
  agents: { scope_uid: string; name: string | null; region: string | null; status: string | null; foundation_model: string | null; guardrail_id: string | null; knowledge_bases: number | null; knowledge_bases_why: string | null; tools: number | null; tools_why: string | null }[]
  agents_total: number
  agents_truncated: boolean
  knowledge_base_links: { scope_uid: string; agent: string | null; knowledge_base: string | null; state: string | null; storage_type: string | null }[]
  knowledge_base_links_total: number
  knowledge_base_links_truncated: boolean
  agent_tools: { scope_uid: string; agent: string | null; name: string | null; executor: string | null; lambda_function: string | null; state: string | null }[]
  agent_tools_total: number
  agent_tools_truncated: boolean
  gateway_targets: { scope_uid: string; gateway: string | null; name: string | null; kind: string | null; federated: boolean; host: string | null; plaintext: boolean }[]
  gateway_targets_total: number
  gateway_targets_truncated: boolean
  // SageMaker models: served by an endpoint, not served (every endpoint read), or not
  // established (an endpoint's detail could not be read)
  sagemaker_deployment?: { deployed: number; not_deployed: number; not_established: number }
  sagemaker_models?: { scope_uid: string; name: string | null; region: string | null; deployed: boolean | null; in_service: boolean; endpoints: { endpoint: string; status: string | null }[]; deployed_why: string | null }[]
  sagemaker_models_total?: number
  sagemaker_models_truncated?: boolean
}

/** An agent's linked count, or "not read" with the reason (never a 0 the scan did not see). */
export function linkCount(n: number | null, why: string | null): { text: string; why?: string } {
  return n === null ? { text: 'not read', why: why ?? undefined } : { text: String(n) }
}

export interface RuntimeRow {
  detections: number
  blocked: number
  reached_model: number
  worst: Severity | null
}

export interface AiRuntime {
  days: number
  since: number
  detections: number
  by_verdict: { BLOCKED: number; FLAGGED: number; ALLOWED: number }
  by_severity: Record<Severity, number>
  blocked: number
  reached_model: number
  block_rate: number | null
  targets_seen: number
  principals_seen: number
  requests_in_detections: number | null
  requests_in_detections_why: string | null
  // D39: the control's own request counts; null with the reason when it sends none
  requests: number | null
  requests_blocked?: number | null
  requests_flagged?: number | null
  requests_why: string | null
  traffic_windows?: number
  traffic_note?: string | null
  dated_by: { detector: number; hub: number }
  undated: number
  trend: { day: string; detections: number; blocked: number; reached_model: number }[]
  top_rules: (RuntimeRow & { rule: string | null; targets: number })[]
  top_rules_total: number
  top_rules_truncated: boolean
  top_targets: (RuntimeRow & { account: string; target: string | null })[]
  top_targets_total: number
  top_targets_truncated: boolean
  top_principals: (RuntimeRow & { account: string; principal: string | null })[]
  top_principals_total: number
  top_principals_truncated: boolean
  accounts_reporting: number
  entitled: boolean
  computed_at: number
}

export const RUNTIME_WINDOWS = [7, 30, 60] as const

const PROVIDER_LABEL: Record<string, string> = {
  aws: 'AWS', azure: 'Azure', gcp: 'Google Cloud', kubernetes: 'Kubernetes', oracle: 'Oracle Cloud',
}
export const providerLabel = (p: string): string => PROVIDER_LABEL[p] ?? p

const KIND_LABEL: Record<string, string> = {
  BedrockAgent: 'Bedrock agent', AgentCoreRuntime: 'AgentCore runtime', AgentCoreGateway: 'AgentCore gateway',
  SageMakerNotebook: 'SageMaker notebook', SageMakerDomain: 'SageMaker domain',
  AzureAIServicesAccount: 'Azure OpenAI / AI Foundry account', AzureMLWorkspace: 'Azure ML workspace',
  AzureAIFoundryProject: 'Foundry project', AzureAgentApplication: 'Foundry agent application',
  AzureSearchService: 'Azure AI Search', VertexAiEndpoint: 'Vertex AI endpoint',
  VertexWorkbenchInstance: 'Vertex Workbench', VertexAgentEngine: 'Agent Engine agent',
  DialogflowAgent: 'Dialogflow CX agent', AIResource: 'AI resource',
}
/** A node kind in words; a runner's server is "inference:<kind>" (ollama, vllm, ...). */
export function kindLabel(kind: string): string {
  if (kind.startsWith('inference:')) return `Inference server (${kind.slice('inference:'.length)})`
  return KIND_LABEL[kind] ?? kind
}

/** The per-cloud rows of the "AI assets by cloud" panel: every scanned cloud (its 0 is a
 *  real 0), then any cloud with assets but no scanned scope (a cluster's runner). */
export function cloudRows(p: AiPosture['assets']): { provider: string; total: number; kinds: [string, number][]; scanned: boolean; note?: string }[] {
  const names = [...new Set([...Object.keys(p.scanned_providers), ...Object.keys(p.by_provider)])]
  return names.sort().map((prov) => {
    const b = p.by_provider[prov]
    return {
      provider: prov, total: b?.total ?? 0,
      kinds: Object.entries(b?.by_kind ?? {}).sort((x, y) => y[1] - x[1]),
      scanned: (p.scanned_providers[prov] ?? 0) > 0 || prov === 'kubernetes',
      note: p.not_recorded[prov],
    }
  })
}

/** "N of M" when a list was cut, else nothing: a cut list says so (lib/cap.ts rule). */
export function cutNote(shown: number, total: number, truncated: boolean, what: string): string | null {
  return truncated ? `Showing ${shown} of ${total} ${what}.` : null
}

/** The daily trend's bar heights, as a share of the busiest day (0..1). */
export function trendScale(trend: AiRuntime['trend']): number[] {
  const max = Math.max(0, ...trend.map((t) => t.detections))
  return trend.map((t) => (max ? t.detections / max : 0))
}

/** Why the runtime roll-up is empty, in words, or null when it is not. */
export function runtimeEmptyWhy(r: AiRuntime): string | null {
  if (r.detections > 0) return null
  if (!r.entitled && r.accounts_reporting === 0) return 'The AI-runtime verdict lane is not enabled for this workspace, so no runtime AI control reports here.'
  if (r.accounts_reporting === 0) return 'No runtime AI control has reported a verdict yet.'
  return `No detection was last seen in the last ${r.days} days.`
}
