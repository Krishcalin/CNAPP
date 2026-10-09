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
  GraphFull, GEdge, GNode, AttackPath, ExternalSurface, SurfaceAsset,
} from '../api/types'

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

function buildAsset(edge: GEdge, node: GNode | undefined, paths: AttackPath[]): SurfaceAsset {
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
    region: (props.region as string) || regionFromArn(nid),
    exposure: {
      edge_kind: edge.kind,
      basis: ((edge as Record<string, unknown>).basis as string) || BASIS_DEFAULT[edge.kind] || edge.kind,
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

export function computeExternalSurface(graph: GraphFull | null, paths: AttackPath[]): ExternalSurface {
  if (!graph || !graph.nodes.some((n) => n.id === 'internet')) {
    return { assets: [], counts: counts([]) }
  }
  const byId = new Map<string, GNode>()
  for (const n of graph.nodes) byId.set(n.id, n)

  const picked = new Map<string, SurfaceAsset>()
  for (const kind of SURFACE_EDGES) {
    for (const e of graph.edges) {
      if (e.source !== 'internet' || e.kind !== kind) continue
      const a = buildAsset(e, byId.get(e.target), paths)
      const cur = picked.get(a.id)
      if (!cur) picked.set(a.id, a)
      else if (a.validated_exploit_path && !cur.validated_exploit_path) picked.set(a.id, a)
      else if (a.validated_exploit_path === cur.validated_exploit_path
        && SEV_RANK[a.severity] > SEV_RANK[cur.severity]) picked.set(a.id, a)
    }
  }
  const assets = [...picked.values()].sort((a, b) =>
    (SEV_RANK[b.severity] - SEV_RANK[a.severity])
    || (b.max_path_score - a.max_path_score)
    || a.id.localeCompare(b.id))
  return { assets, counts: counts(assets) }
}
