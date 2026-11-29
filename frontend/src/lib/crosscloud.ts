/**
 * crosscloud.ts: the logic of the cross-cloud screen (GET /org/cross-cloud/attack-paths).
 *
 * The hub joins a workspace's AWS accounts and its other scopes on the trusts the
 * ACCEPTING cloud states, and answers with paths, the edges that prove them, the shared
 * subjects and groups, and the trusts it could not match. This module turns that answer
 * into what the screen draws. It decides nothing about the estate:
 *
 *  - a node's cloud is the hub's (`nodes[id].provider`), never guessed from an id;
 *  - an unmatched trust is "not established", never clean;
 *  - an incomplete view says why, in the hub's own terms.
 */
import { PROVIDER_LABEL, type Provider } from './scopes'
import { serverCapNote } from './cap'

export interface XcNode { kind: string; provider: string; name?: string }

export interface XcPath {
  entry: string
  terminal: string
  terminal_kind: string
  nodes: string[]
  edges: [string, string, string][]
  score: number
  severity: string
  conditioned: boolean
  rationale?: string
}

export interface XcFederationEdge {
  source: string; target: string; issuer: string; subject: string; basis: string
  conditioned: boolean; name?: string; condition?: string
}

export interface XcWorkloadEdge {
  service_account: string; managed_identity: string; issuer: string; subject: string
  fic_name: string; conditioned: boolean; condition?: string
}

export interface XcSubject {
  node: string; issuer: string; subject: string; name: string
  public_issuer: boolean; internet_exposed: boolean
  trusted_by: string[]; providers: string[]
  reaches_admin: string[]; reaches_admin_conditioned: string[]
}

export interface XcGroup {
  node: string; group_id: string | null; tenant_id: string | null
  members_read: boolean; member_count: number | null; user_count: number | null
  granted_in: string[]; providers: string[]; providers_conditioned: string[]
  undetermined: Record<string, string>
  reaches_admin: string[]; reaches_admin_conditioned: string[]
}

export interface XcBoundary {
  target: string; issuer: string; subject: string; basis: string; reason: string; name?: string
}

export interface XcChoke {
  node_id: string; node_kind: string; label: string
  paths_severed: number; total_paths: number; weighted_score: number
  targets_fully_blocked: string[]; is_true_choke: boolean; remediation_hint?: string
}

export interface XcCoverage {
  complete: boolean
  incomplete_scopes: string[]
  aws_accounts_without_federation_facts: string[]
  identity_center: { read: boolean; instances: number; gaps: string[]; note: string }
  truncated: string[]
  truncated_total?: number
  truncated_truncated?: boolean
}

export interface CrossCloudView {
  scopes: string[]
  accounts: string[]
  workload_identity_edges: XcWorkloadEdge[]
  federation_edges: XcFederationEdge[]
  federation_edges_total?: number
  shared_subjects: XcSubject[]
  shared_subjects_total?: number
  shared_groups: XcGroup[]
  shared_groups_total?: number
  open_boundaries: XcBoundary[]
  open_boundaries_total?: number
  paths: XcPath[]
  paths_total?: number
  choke_points: XcChoke[]
  choke_points_total?: number
  /** kind and cloud of every node the view names; absent on a hub older than view 3 */
  nodes?: Record<string, XcNode>
  coverage?: XcCoverage
  /** connected accounts and scopes with no stored scan: never joined (hub view 6; the
   *  list is cut at 50 by the hub, which declares the cut). Absent on an older hub. */
  scopes_without_scan?: string[]
  scopes_without_scan_total?: number
  scopes_without_scan_truncated?: boolean
  note: string
  computed_at?: number
}

/** When the hub computed the view, from the stored scans: the screen is a materialised
 *  join, so its age is part of what it says. A hub that sent no time is said to have. */
export function computedLine(v: Pick<CrossCloudView, 'computed_at'>, now: number): string {
  if (typeof v.computed_at !== 'number') return 'The hub did not say when this view was computed.'
  const d = Math.max(0, now - v.computed_at)
  const ago = d < 90 ? 'just now' : d < 3600 ? `${Math.round(d / 60)} min ago`
    : d < 86400 ? `${Math.round(d / 3600)} h ago` : `${Math.round(d / 86400)} d ago`
  return `Computed ${ago} from the stored scans; it changes when a scan does.`
}

/** A lane on the screen: a cloud, a shared issuer, or the internet. */
export type Lane = Provider | 'federation' | 'shared' | 'unknown'

export const LANE_LABEL: Record<Lane, string> = {
  ...PROVIDER_LABEL,
  federation: 'Shared issuer',
  shared: 'Internet',
  unknown: 'Not stated',
}

export const LANE_TONE: Record<Lane, string> = {
  aws: '#f59e0b', azure: '#38bdf8', gcp: '#34d399', oracle: '#f87171', alibaba: '#fb923c',
  kubernetes: '#818cf8', federation: 'var(--gold)', shared: 'var(--ink3)', unknown: 'var(--ink3)',
}

const LANES = new Set<string>(Object.keys(LANE_LABEL))

/**
 * The lane a node is drawn in: the hub's answer, or `unknown`. An id the hub did not
 * describe is never sorted into a cloud by its spelling.
 */
export function laneOf(nid: string, nodes: Record<string, XcNode> | undefined): Lane {
  const p = nodes?.[nid]?.provider
  return p && LANES.has(p) ? (p as Lane) : 'unknown'
}

/** A short name for a node: the hub's name, else the tail of its id. */
export function nodeName(nid: string, nodes: Record<string, XcNode> | undefined): string {
  const n = nodes?.[nid]?.name
  if (n) return n
  if (nid === 'internet') return 'Internet'
  const tail = nid.split(/[:/]/).filter(Boolean).pop() ?? nid
  return tail || nid
}

export interface Hop {
  id: string
  lane: Lane
  name: string
  kind: string
  /** the relation that leads INTO this hop; '' on the first */
  rel: string
  /** true when the step into this hop leaves one lane for another */
  crosses: boolean
}

/**
 * A path as hops. `crosses` marks the step that leaves one lane for another: that is a
 * trust boundary, the thing this screen exists to show. A step between two hops whose
 * lane is not stated is not marked: nothing is known about it.
 */
export function hops(path: XcPath, nodes: Record<string, XcNode> | undefined): Hop[] {
  const rel = new Map<string, string>()
  for (const [src, dst, kind] of path.edges ?? []) rel.set(`${src}\u0000${dst}`, kind)
  return path.nodes.map((id, i) => {
    const lane = laneOf(id, nodes)
    const prev = i > 0 ? laneOf(path.nodes[i - 1], nodes) : lane
    return {
      id, lane, name: nodeName(id, nodes), kind: nodes?.[id]?.kind ?? '',
      rel: i > 0 ? rel.get(`${path.nodes[i - 1]}\u0000${id}`) ?? '' : '',
      crosses: i > 0 && lane !== prev && lane !== 'unknown' && prev !== 'unknown',
    }
  })
}

/** The lanes a path passes through, in order of first appearance. */
export function lanesOf(hs: Hop[]): Lane[] {
  const seen: Lane[] = []
  for (const h of hs) if (!seen.includes(h.lane)) seen.push(h.lane)
  return seen
}

/**
 * Why the view is not the whole picture, as sentences. Empty only when the hub says the
 * view is complete. A hub that sends no coverage at all is not complete: that is said too.
 */
export function coverageNotes(v: CrossCloudView): string[] {
  const c = v.coverage
  const out: string[] = []
  // Connected, never scanned: not joined, so the view is not the connected estate's
  // (review 2026-11-29, CB-5). Stated even where the hub sent no coverage block.
  const unscanned = unscannedNote(v)
  if (unscanned) out.push(unscanned)
  if (!c) return v.note || out.length ? out : ['The hub did not state how complete this view is.']
  if (c.incomplete_scopes.length)
    out.push(`${c.incomplete_scopes.length} scope(s) were only partly read, so a trust in them may be missing: ${c.incomplete_scopes.join(', ')}.`)
  if (c.aws_accounts_without_federation_facts.length)
    out.push(`${c.aws_accounts_without_federation_facts.length} AWS account(s) were scanned without the federation facts of their roles, so their trusts in other clouds were not assessed: ${c.aws_accounts_without_federation_facts.join(', ')}.`)
  for (const g of c.identity_center.gaps) out.push(`An IAM Identity Center read did not finish: ${g}.`)
  const cut = c.truncated_total ?? c.truncated.length
  if (cut) out.push(`The path search stopped early in ${cut} part(s) of the estate, so more paths may exist.`)
  if (!c.complete && out.length === 0) out.push('The hub reports this view as incomplete.')
  return out
}

/** The connected accounts and scopes no scan has reached, as one sentence, or null. */
export function unscannedNote(v: Pick<CrossCloudView, 'scopes_without_scan' | 'scopes_without_scan_total'>): string | null {
  const ids = v.scopes_without_scan ?? []
  const n = v.scopes_without_scan_total ?? ids.length
  if (!n) return null
  const more = serverCapNote(ids.length, n)
  return `${n} connected account(s) or scope(s) have no stored scan, so they were not joined and a trust into or out of them is not in this view: ${ids.join(', ')}${more ? `, ${more}` : ''}.`
}

/**
 * An empty section's sentence. Under an incomplete view "No path crosses from one cloud
 * into another" is a statement about what was read, not about the estate, and it has to
 * say so where it is printed: the banner at the top of the screen is a scroll away from
 * the fourth section (CB-15).
 */
export function emptyStatement(v: CrossCloudView, sentence: string): string {
  const s = sentence.replace(/\.$/, '')
  return coverageNotes(v).length > 0
    ? `${s} in what was read. The view is incomplete, so this is not a statement about the whole estate.`
    : `${s}.`
}

/** The qualifier under a count tile: empty when the view is complete. */
export function tileQualifier(v: CrossCloudView): string {
  return coverageNotes(v).length > 0 ? 'in what was read' : ''
}

/** A statement that is not a gap but must still be read: what was never looked at. */
export function coverageStatements(v: CrossCloudView): string[] {
  const note = v.coverage?.identity_center.note
  return note ? [note.charAt(0).toUpperCase() + note.slice(1) + '.'] : []
}

const BASIS: Record<string, string> = {
  'azure-federated-credential': 'Azure federated credential',
  'aws-role-trust': 'AWS role trust policy',
  'gcp-workload-identity-provider': 'Google workload identity provider',
  'azure-workload-identity': 'Azure workload identity (federated credential)',
  'token-issuer': 'Token issuer',
  'gke-workload-identity': 'GKE Workload Identity binding on the service account',
  'scim-external-id': 'Provisioned group id equals the directory object id',
  'identity-center-assignment': 'IAM Identity Center account assignment',
  'workforce-pool-group': 'Google workforce pool group binding',
}

/** How a federation edge was established, in words. */
export function basisLabel(basis: string): string {
  return BASIS[basis] ?? basis.replace(/-/g, ' ')
}

/** The clouds a group is shown against, with what is known for each. */
export interface GroupReach { lane: Lane; state: 'proven' | 'conditioned' | 'undetermined'; detail: string }

export function groupReach(g: XcGroup): GroupReach[] {
  const out: GroupReach[] = []
  const lane = (p: string): Lane => (LANES.has(p) ? (p as Lane) : 'unknown')
  for (const p of g.providers) out.push({ lane: lane(p), state: 'proven', detail: 'reaches an administrator' })
  for (const p of g.providers_conditioned)
    out.push({ lane: lane(p), state: 'conditioned', detail: 'reaches an administrator only under a condition' })
  for (const [p, why] of Object.entries(g.undetermined ?? {}))
    if (!g.providers.includes(p)) out.push({ lane: lane(p), state: 'undetermined', detail: why })
  return out
}
