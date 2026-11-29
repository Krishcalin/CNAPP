/**
 * easm — TypeScript mirror of engine/aws_easm.py (build_surface).
 *
 * The external attack surface is a derivation over the estate graph + ranked attack
 * paths, exactly like blast radius (lib/blast.ts). Python is the source of truth and
 * serves live mode via cnapp_service.get_external_surface; this re-derives the SAME
 * shape from the SAME base fixtures (account_<id>_graph.json + the summary's
 * attack_paths) in sample mode, so what the screen renders is identical either way.
 *
 * Note on field access: GraphFull serialises node/edge props FLATTENED to the top
 * level (GNode = {id, kind, ...props}; GEdge = {source, target, kind, ...props}), so
 * here `edge.ports` / `node.scheme` are read directly — unlike the Python engine,
 * which reads a rehydrated SecurityGraph whose props are nested under "props".
 */
import type {
  GraphFull, GEdge, GNode, AttackPath, ExternalSurface, SurfaceAsset, SurfaceCoverage,
  SurfaceNotRead,
} from '../api/types'

// ── what the surface could not see (mirror of aws_easm.surface_coverage) ─────────
// A name ending in "-" is a prefix.
export const EXPOSURE_CHECKS: Record<string, string[]> = {
  aws: ['EXPOSURE-01', 'EXPOSURE-02', 'EXPOSURE-03', 'R53-06'],
  azure: ['AZ-PATH-'],
  gcp: ['GCP-PATH-'],
}
export const NOT_MODELLED: Record<string, string> = {
  kubernetes: 'Kubernetes exposure is not modelled: the cluster\'s Services, Ingress '
    + 'and Gateway objects are not read, so no in-cluster entry point from the internet is drawn.',
}
// What each provider's exposure model does not draw (mirror of aws_easm.MODEL_LIMITS).
export const MODEL_LIMITS: Record<string, string[]> = {
  azure: ['Azure exposure is drawn for network interfaces, the public load balancers '
    + 'and application gateways in front of them, and anonymously readable blob '
    + 'containers. Other internet-facing Azure services are not drawn.'],
  gcp: ["Google Cloud L7 fronts are not drawn: a backend service's members are not in "
    + 'Cloud Asset Inventory, so a load balancer never exposes an instance here. '
    + 'Cloud Armor and IAP are not read.'],
}
const NOT_READ_MARKERS = ['NOT EVALUATED', 'UNDETERMINED', 'could not be determined']
const NOT_READ_CAP = 200

interface ResultRow { check_id?: string; status?: string; resource?: string; message?: string }
interface StoredCoverage { not_evaluated?: Record<string, string>; unscanned_regions?: string[] }

const isExposureCheck = (cid: string, names: string[]) =>
  names.some((n) => cid === n || (n.endsWith('-') && cid.startsWith(n)))

/**
 * What an account's surface could not see. `results` are the stored v1 rows; sample
 * mode has none, so it passes `null` and says whether the graph drew an `internet` node,
 * which stands in for "the exposure checks ran".
 */
export function surfaceCoverage(
  provider: string, results: ResultRow[] | null, coverage: StoredCoverage | null | undefined,
  graphHasInternet = false,
): SurfaceCoverage {
  const names = EXPOSURE_CHECKS[provider]
  if (!names) {
    return {
      complete: false, exposure_read: false, not_read: [], not_read_total: 0,
      not_read_truncated: false, unscanned_regions: [],
      notes: [NOT_MODELLED[provider] ?? `MonitorCloud draws no internet exposure for ${provider} scopes.`],
      limits: [],
    }
  }
  const mine = (results ?? []).filter((r) => isExposureCheck(String(r.check_id ?? ''), names))
  const notRead: SurfaceNotRead[] = mine
    .filter((r) => (r.status === 'INFO' || r.status === 'WARN')
      && NOT_READ_MARKERS.some((m) => String(r.message ?? '').includes(m)))
    .map((r) => ({ check_id: String(r.check_id), resource: r.resource ?? '', reason: r.message ?? '' }))
  const listed = new Set(notRead.map((r) => r.check_id))
  for (const [cid, why] of Object.entries(coverage?.not_evaluated ?? {}).sort(([a], [b]) => a.localeCompare(b))) {
    if (isExposureCheck(cid, names) && !listed.has(cid)) notRead.push({ check_id: cid, resource: '', reason: String(why) })
  }
  const unscanned = [...(coverage?.unscanned_regions ?? [])].map(String).sort()
  const ran = results === null ? graphHasInternet : mine.length > 0
  return {
    complete: ran && notRead.length === 0 && unscanned.length === 0,
    exposure_read: ran,
    not_read: notRead.slice(0, NOT_READ_CAP),
    not_read_total: notRead.length,
    not_read_truncated: notRead.length > NOT_READ_CAP,
    unscanned_regions: unscanned,
    notes: ran ? [] : ['The exposure checks did not run in this scan, so which assets are internet-facing is not known.'],
    limits: [...(MODEL_LIMITS[provider] ?? [])],
  }
}

const SURFACE_EDGES = ['EXPOSED_TO', 'CAN_TAKEOVER', 'SHARED_IMAGE', 'SHARED_SECRET', 'CAN_ASSUME']
const PATH_EDGE = 'EXPOSED_TO'
const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0, '': 0 }
const BASIS_DEFAULT: Record<string, string> = {
  EXPOSED_TO: '4-gate-reachable', CAN_TAKEOVER: 'dangling-dns',
  SHARED_IMAGE: 'public-image', SHARED_SECRET: 'public-secret',
  CAN_ASSUME: 'internet-assumable-role',
}
// Mirror of aws_exposure.SENSITIVE_PORTS.
const SENSITIVE_PORTS: Record<number, string> = {
  22: 'SSH', 23: 'Telnet', 21: 'FTP', 3389: 'RDP', 445: 'SMB', 135: 'RPC',
  139: 'NetBIOS', 3306: 'MySQL', 5432: 'PostgreSQL', 1433: 'MSSQL', 1521: 'Oracle',
  27017: 'MongoDB', 6379: 'Redis', 11211: 'Memcached', 9200: 'Elasticsearch',
  9300: 'Elasticsearch', 5984: 'CouchDB', 2379: 'etcd', 2375: 'Docker',
  2376: 'Docker-TLS', 5900: 'VNC', 6443: 'Kubernetes-API', 10250: 'Kubelet',
  8020: 'HDFS', 7199: 'Cassandra',
}

function seg(id: string): string {
  return id.split('/').pop()!.split(':::').pop()!
}

function regionFromArn(id: string): string | null {
  if (id.startsWith('arn:')) {
    const parts = id.split(':')
    if (parts.length > 3 && parts[3]) return parts[3]
  }
  return null
}

function sensitiveServices(ports: unknown): string[] {
  if (typeof ports !== 'string' || !ports.trim()) return []
  const found = new Set<string>()
  for (const tokRaw of ports.split(',')) {
    const tok = tokRaw.trim()
    if (!tok.includes('/')) continue
    const rng = tok.split('/').slice(1).join('/').trim()
    let lo: number, hi: number
    if (rng.includes('-')) {
      const [a, b] = rng.split('-')
      lo = parseInt(a, 10); hi = parseInt(b, 10)
    } else {
      lo = hi = parseInt(rng, 10)
    }
    if (Number.isNaN(lo) || Number.isNaN(hi)) continue
    if (lo > hi) { const t = lo; lo = hi; hi = t }
    for (const [pStr, name] of Object.entries(SENSITIVE_PORTS)) {
      const p = Number(pStr)
      if (lo <= p && p <= hi) found.add(name)
    }
  }
  return [...found].sort()
}

function pathsFrom(assetId: string, paths: AttackPath[]): AttackPath[] {
  // every path begins at `internet`, so edges[0] = [internet, <asset>, EXPOSED_TO]
  return (paths ?? []).filter((p) => {
    const e0 = p.edges?.[0]
    return e0 && e0.length >= 2 && e0[1] === assetId
  })
}

function assetSeverity(worst: string, hasPaths: boolean, sensitive: boolean, edgeKind: string): string {
  if (hasPaths && worst) return worst
  if (edgeKind === 'CAN_TAKEOVER') return 'HIGH'
  if (sensitive) return 'HIGH'
  if (edgeKind === PATH_EDGE) return 'MEDIUM'
  return 'LOW'
}

// An EXPOSED_TO edge with no basis of its own, per provider (mirror of aws_easm._basis):
// AWS's four-gate oracle, every other cloud's own gates.
function basisOf(edgeKind: string, provider: string): string {
  if (edgeKind === PATH_EDGE) return provider === 'aws' ? '4-gate-reachable' : 'config-reachable'
  return BASIS_DEFAULT[edgeKind] || edgeKind
}

// ── features 7, 11 and 12 (mirror of aws_easm._kubernetes / _why / _factors / rank) ──
function kubernetesOf(props: Record<string, unknown>): SurfaceAsset['kubernetes'] {
  if (props.k8s_tags_read === false) {
    return { read: false, cluster: null, service: null, ingress: null, controller: null }
  }
  if (!props.k8s_cluster && !props.k8s_service && !props.k8s_ingress) return null
  return {
    read: true, cluster: (props.k8s_cluster as string) ?? null,
    service: (props.k8s_service as string) ?? null,
    ingress: (props.k8s_ingress as string) ?? null,
    controller: (props.k8s_controller as string) ?? null,
  }
}

const FRONT_EDGE = 'TARGETS'
const WHY_DEPTH = 4
export const WHY_HOPS_CAP = 12

interface GraphIndex { byId: Map<string, GNode>; fronts: Map<string, string[]> }

function whyOf(nid: string, ix: GraphIndex): NonNullable<SurfaceAsset['why']> {
  const hops: NonNullable<SurfaceAsset['why']>['hops'] = []
  const seen = new Set([nid])
  let frontier = [nid]
  for (let d = 0; d < WHY_DEPTH && frontier.length; d++) {
    const next: string[] = []
    for (const src of frontier) {
      for (const dst of [...(ix.fronts.get(src) ?? [])].sort()) {
        if (seen.has(dst)) continue
        seen.add(dst)
        next.push(dst)
        const n = ix.byId.get(dst) as Record<string, unknown> | undefined
        hops.push({ from: src, id: dst, kind: (n?.kind as string) || 'Unknown', label: (n?.name as string) || seg(dst) })
      }
    }
    frontier = next
  }
  const shown = hops.length > WHY_HOPS_CAP ? hops.filter((_, i) => i < WHY_HOPS_CAP) : hops
  return { hops: shown, hops_total: hops.length, hops_truncated: hops.length > WHY_HOPS_CAP }
}

// The ranking factors: key -> [group, label]. They order assets within a severity only.
export const FACTORS: Record<string, [string, string]> = {
  sensitive_port: ['attractive', 'Admin or sensitive port open'],
  no_edge_auth: ['attractive', 'No authentication at the edge'],
  login_surface: ['attractive', 'Login surface'],
  reaches_crown: ['attractive', 'A validated path reaches crown-jewel data'],
  reaches_admin: ['attractive', 'A validated path reaches admin'],
  ai_endpoint: ['attractive', 'AI endpoint'],
  certificate_expiring: ['attractive', 'Serves a certificate that expires soon'],
  public_dns_name: ['discoverable', 'Has a public DNS name'],
}
// Mirror of the cnapp_kinds registry's "AI" node class.
const AI_KINDS = new Set([
  'AIResource', 'AgentCoreGateway', 'AgentCoreRuntime', 'AzureAIFoundryProject',
  'AzureAIServicesAccount', 'AzureAgentApplication',
  'AzureMLWorkspace', 'AzureSearchService', 'BedrockAgent', 'SageMakerDomain',
  'SageMakerNotebook', 'VertexAiEndpoint', 'VertexWorkbenchInstance', 'VertexAgentEngine',
  'DialogflowAgent',
])
const factor = (key: string, evidence: string) =>
  ({ factor: key, group: FACTORS[key][0], label: FACTORS[key][1], evidence })

// A certificate this close to its expiry, or past it (mirror of aws_easm.CERT_SOON_SECONDS).
const CERT_SOON_SECONDS = 30 * 86400

function factorsOf(kind: string, props: Record<string, unknown>, sensitive: string[], mine: AttackPath[],
                   now?: number) {
  const out: NonNullable<SurfaceAsset['factors']> = []
  const notAfter = props.cert_not_after
  if (now !== undefined && typeof notAfter === 'number' && notAfter - now <= CERT_SOON_SECONDS) {
    const days = Math.floor((notAfter - now) / 86400)
    out.push(factor('certificate_expiring',
      (days < 0 ? `the certificate record expired ${Math.abs(days)} day(s) ago`
        : `the certificate record expires in ${days} day(s)`)
      + '; read from the record, not from what the endpoint serves'))
  }
  if (sensitive.length) out.push(factor('sensitive_port', sensitive.join(', ')))
  if (props.authless === true) {
    out.push(factor('no_edge_auth', `auth posture: ${(props.auth_posture as string) || 'unauthenticated'}`))
  } else if (kind === 'LoadBalancer' && props.auth_posture === 'authenticated') {
    out.push(factor('login_surface', 'the listener authenticates users (authenticate-oidc or authenticate-cognito)'))
  }
  if (mine.some((p) => p.terminal_kind === 'data')) out.push(factor('reaches_crown', 'attack path to a data store'))
  if (mine.some((p) => p.terminal_kind === 'admin')) out.push(factor('reaches_admin', 'attack path to an admin capability'))
  if (AI_KINDS.has(kind)) out.push(factor('ai_endpoint', kind))
  return out
}

/** Worst first: severity, then how many factors, then top path score, then id. */
export function rankAssets<T extends SurfaceAsset>(assets: T[]): T[] {
  return [...assets].sort((a, b) =>
    ((SEV_RANK[b.severity] ?? 0) - (SEV_RANK[a.severity] ?? 0))
    || ((b.factors?.length ?? 0) - (a.factors?.length ?? 0))
    || (b.max_path_score - a.max_path_score)
    || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0))
}

function buildAsset(edge: GEdge, node: GNode | undefined, paths: AttackPath[], provider = 'aws',
                    ix?: GraphIndex, now?: number): SurfaceAsset {
  const nid = edge.target
  const n = (node ?? { id: nid, kind: 'Unknown' }) as GNode
  const conditioned = Boolean((edge as Record<string, unknown>).conditioned
    || (edge as Record<string, unknown>).has_condition)
  const mine = edge.kind === PATH_EDGE ? pathsFrom(nid, paths) : []
  const validated = mine.some((p) => !p.conditioned)
  const maxScore = mine.reduce((m, p) => Math.max(m, p.score ?? 0), 0)
  let worst = ''
  for (const p of mine) {
    if ((SEV_RANK[p.severity] ?? 0) > (SEV_RANK[worst] ?? 0)) worst = p.severity
  }
  const ports = (edge as Record<string, unknown>).ports as string | null
  const sensitive = sensitiveServices(ports)
  const props = n as Record<string, unknown>
  return {
    id: nid,
    kind: n.kind || 'Unknown',
    label: (props.name as string) || seg(nid),
    region: (props.region as string) || (props.location as string) || regionFromArn(nid),
    exposure: {
      edge_kind: edge.kind,
      basis: ((edge as Record<string, unknown>).basis as string) || basisOf(edge.kind, provider),
      via: ((edge as Record<string, unknown>).via as string) ?? null,
      family: ((edge as Record<string, unknown>).family as string) ?? null,
      ports: ports ?? null,
      ip_kind: ((edge as Record<string, unknown>).ip_kind as string) ?? null,
      stable: Boolean((edge as Record<string, unknown>).stable),
      authoritative: Boolean((edge as Record<string, unknown>).authoritative),
      scheme: (props.scheme as string) ?? null,
      auth_posture: (props.auth_posture as string) ?? null,
      sensitive_services: sensitive,
    },
    reachability: conditioned ? 'conditioned' : 'unconditional',
    validated_exploit_path: validated,
    paths: {
      count: mine.length,
      max_score: maxScore,
      worst_severity: worst,
      reaches_admin: mine.some((p) => p.terminal_kind === 'admin'),
      reaches_crown: mine.some((p) => p.terminal_kind === 'data'),
      kev: mine.some((p) => p.kev),
      active_threat: mine.some((p) => p.active_threat),
    },
    max_path_score: maxScore,
    severity: assetSeverity(worst, mine.length > 0, sensitive.length > 0, edge.kind),
    kubernetes: kubernetesOf(props),
    why: whyOf(nid, ix ?? { byId: new Map(), fronts: new Map() }),
    factors: factorsOf(n.kind || '', props, sensitive, mine, now),
    certificate: props.cert_ids
      ? { not_after: (props.cert_not_after as number) ?? null, read: props.cert_expiry_read !== false }
      : null,
  }
}

export function surfaceCounts(assets: SurfaceAsset[]): ExternalSurface['counts'] {
  return counts(assets)
}

function counts(assets: SurfaceAsset[]): ExternalSurface['counts'] {
  const c: ExternalSurface['counts'] = {
    total: assets.length, unconditional: 0, conditioned: 0, validated_paths: 0,
    sensitive_ports: 0, reaches_crown: 0, reaches_admin: 0, by_kind: {}, by_severity: {},
  }
  for (const a of assets) {
    if (a.reachability === 'unconditional') c.unconditional++
    else c.conditioned++
    if (a.validated_exploit_path) c.validated_paths++
    if (a.exposure.sensitive_services.length) c.sensitive_ports++
    if (a.paths.reaches_crown) c.reaches_crown++
    if (a.paths.reaches_admin) c.reaches_admin++
    c.by_kind[a.kind] = (c.by_kind[a.kind] ?? 0) + 1
    c.by_severity[a.severity] = (c.by_severity[a.severity] ?? 0) + 1
  }
  return c
}

export function computeExternalSurface(graph: GraphFull | null, paths: AttackPath[], provider = 'aws',
                                       now?: number): ExternalSurface {
  if (!graph || !graph.nodes.some((n) => n.id === 'internet')) {
    return { assets: [], counts: counts([]) }
  }
  const byId = new Map<string, GNode>()
  for (const n of graph.nodes) byId.set(n.id, n)
  const fronts = new Map<string, string[]>()
  for (const e of graph.edges) {
    if (e.kind === FRONT_EDGE) fronts.set(e.source, [...(fronts.get(e.source) ?? []), e.target])
  }
  const ix: GraphIndex = { byId, fronts }

  const picked = new Map<string, SurfaceAsset>()
  for (const kind of SURFACE_EDGES) {
    for (const e of graph.edges) {
      if (e.source !== 'internet' || e.kind !== kind) continue
      const a = buildAsset(e, byId.get(e.target), paths, provider, ix, now)
      const cur = picked.get(a.id)
      if (!cur) picked.set(a.id, a)
      else if (a.validated_exploit_path && !cur.validated_exploit_path) picked.set(a.id, a)
      else if (a.validated_exploit_path === cur.validated_exploit_path
        && SEV_RANK[a.severity] > SEV_RANK[cur.severity]) picked.set(a.id, a)
    }
  }
  const assets = rankAssets([...picked.values()])
  return { assets, counts: counts(assets) }
}

/** The lines an incomplete surface owes the reader, one per gap. */
export function coverageGaps(cov: SurfaceCoverage): string[] {
  const out: string[] = []
  for (const n of cov.notes ?? []) out.push(n)
  if (cov.unscanned_regions?.length) {
    out.push(`Not scanned: ${cov.unscanned_regions.length} region(s) (${cov.unscanned_regions.join(', ')}).`)
  }
  for (const a of cov.incomplete_accounts ?? []) {
    const parts = [
      !a.exposure_read ? 'exposure checks did not run' : '',
      a.not_read_total ? `${a.not_read_total} exposure read(s) failed` : '',
      a.unscanned_regions.length ? `${a.unscanned_regions.length} region(s) not scanned` : '',
      ...a.notes.filter((n) => a.exposure_read || !n.startsWith('The exposure checks did not run')),
    ].filter(Boolean)
    out.push(`Account ${a.account}: ${parts.join('; ') || 'incomplete'}.`)
  }
  if (cov.unscanned_accounts?.length) {
    out.push(`Not scanned yet: ${cov.unscanned_accounts.length} account(s) (${cov.unscanned_accounts.join(', ')}).`)
  }
  return out
}

/** What an empty surface may honestly say. */
export function emptySurfaceText(cov?: SurfaceCoverage): string {
  if (!cov) return 'No internet-facing assets were found in the latest scan.'
  if (cov.complete && cov.limits?.length) {
    return 'No internet-facing assets among what MonitorCloud models: every exposure check completed. What it does not model is listed above.'
  }
  if (cov.complete) {
    return 'No internet-facing assets: every exposure check completed and none found an asset reachable from the internet.'
  }
  return 'No internet-facing assets among what was read. This surface is incomplete (see above), so this does not mean nothing is reachable.'
}

/**
 * The empty-list text of the Attack Surface screen, given the side reads that failed
 * (outside-in scan results, the outside-estate records). The screen builds one view from
 * several reads; when one of them failed, "every exposure check completed" is not what the
 * screen as a whole established, so the clean wording is withheld and the failure named.
 */
export function surfaceEmptyText(cov: SurfaceCoverage | undefined, failedReads: readonly string[]): string {
  if (failedReads.length === 0) return emptySurfaceText(cov)
  return `No internet-facing assets among what was read. ${failedReads.join(' and ')} could not be read (see the error above), so this page is not the whole view from outside.`
}
