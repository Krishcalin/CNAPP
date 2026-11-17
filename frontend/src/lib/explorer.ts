// explorer.ts -- pure layout + focus model for the interactive estate-graph Explorer.
//
// The Query screen answers a typed question and returns ROWS; the Explorer screen
// shows the whole estate security graph as a canvas you browse, filter and PIVOT
// through (click a node to re-centre on its neighbourhood). All graph math lives here,
// kept free of React and @xyflow so it is unit-testable in isolation; the route only
// maps the result onto ReactFlow nodes/edges.
//
// Determinism is a hard requirement -- the same graph + same focus must lay out
// byte-identically every render (so a shared ?node= link reproduces the view, and the
// snapshot tests are stable). Every ordering is an explicit code-point sort, never
// insertion order or Set iteration.
import type { GraphFull, GNode, GEdge } from '../api/types'
import { nodeKindOf } from './nodes'

export interface LayoutNode {
  id: string
  kind: string
  x: number
  y: number
  focused: boolean       // the pivot node
  neighbor: boolean      // 1 hop from the pivot (in or out)
  dimmed: boolean        // outside the focus neighbourhood (focus mode only)
}
export interface LayoutEdge {
  id: string
  source: string
  target: string
  kind: string
  incident: boolean      // touches the pivot node
}
export interface Layout {
  nodes: LayoutNode[]
  edges: LayoutEdge[]
  bands: { kind: string; count: number }[]   // kind -> column, left to right
  total: { nodes: number; edges: number }    // pre-filter estate size (for "showing N of M")
}

// Kind -> band order. Reads left-to-right as the attack narrative: where an attacker
// enters, through compute and identity, to the data they are after. Kinds not listed
// fall to the right in code-point order, so a new node kind never breaks the layout.
const BAND_ORDER = [
  'InternetSource', 'ObservedCidr', 'AnyPrincipal', 'FederatedPrincipal', 'FederatedSubject',
  'GcpWorkloadIdentityProvider', 'GcpAnyUser',
  'LoadBalancer', 'ApiGateway', 'CloudFrontDistribution', 'DanglingDNSRecord',
  'AzureLoadBalancer', 'AzureApplicationGateway',
  'EC2Instance', 'GceInstance', 'LambdaFunction', 'CloudRunService', 'CloudFunction',
  'ECSFargateTask', 'ECSTaskDefinition', 'KubePod', 'GkeCluster',
  'ECRImage', 'ECRRepository', 'SageMakerNotebook', 'BedrockAgent',
  'AzureAIServicesAccount', 'AzureMLWorkspace', 'AzureSearchService',
  'VertexAiEndpoint', 'VertexWorkbenchInstance',
  'InstanceProfile', 'KubeServiceAccount', 'KubeUser', 'KubeGroup', 'ServicePrincipal',
  'IAMUser', 'IAMRole', 'IAMPrincipal', 'GcpFederatedPrincipal', 'GcpServiceAccount', 'EntraUser', 'EntraServicePrincipal',
  'EntraGroup', 'IdentityCenterGroup', 'GcpWorkforceGroup', 'IdentityCenterInstance',
  'Vulnerability', 'CodeWeakness', 'ThreatFinding', 'CdrDetection', 'ToxicFlow',
  'AdminCapability', 'KubeAdminCapability',
  'KMSKey', 'SecretsManagerSecret', 'Secret',
  'S3Bucket', 'RDSInstance', 'RDSCluster', 'DynamoDBTable', 'RedshiftCluster',
  'OpenSearchDomain', 'EFSFileSystem', 'FSxFileSystem', 'MemoryDBCluster',
  'KinesisStream', 'TimestreamTable', 'SageMakerDomain',
  'AzureStorageAccount', 'AzureKeyVault', 'AzureBlobContainer',
  'GcsBucket', 'BigQueryDataset', 'CloudSqlInstance', 'GcpSecret',
]
const bandRank = (kind: string): [number, string] => {
  const i = BAND_ORDER.indexOf(kind)
  return [i === -1 ? BAND_ORDER.length : i, kind]
}

const cmp = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0)
const kindOf = (n: GNode): string => n.kind || nodeKindOf(n.id)

const COL_W = 260     // horizontal gap between kind bands
const ROW_H = 92      // vertical gap between nodes in a band

/** Undirected 1-hop neighbourhood of `focus` over the given edges. */
export function neighborhood(edges: GEdge[], focus: string): Set<string> {
  const near = new Set<string>([focus])
  for (const e of edges) {
    if (e.source === focus) near.add(e.target)
    else if (e.target === focus) near.add(e.source)
  }
  return near
}

export interface LayoutOpts {
  kinds?: Set<string> | null       // keep only these node kinds (null/empty = all)
  focus?: string | null            // pivot node id; dims everything outside its neighbourhood
  focusOnly?: boolean              // when focused, DROP non-neighbourhood nodes entirely
  idset?: Set<string> | null       // keep only these node ids (e.g. a WQL result set); null = all
}

/**
 * Lay the estate graph out into kind bands. Pure and deterministic.
 *
 * Filtering composes (kind AND idset), then focus is applied on the surviving subgraph.
 * An edge is kept only when BOTH endpoints survive -- a dangling half-edge would render
 * as an arrow into empty space, which reads as data loss rather than a filter.
 */
export function layout(graph: GraphFull, opts: LayoutOpts = {}): Layout {
  const allNodes = graph.nodes ?? []
  const allEdges = graph.edges ?? []
  const kinds = opts.kinds && opts.kinds.size ? opts.kinds : null
  const idset = opts.idset && opts.idset.size ? opts.idset : null

  // 1) node filter (kind AND idset)
  let kept = allNodes.filter((n) => {
    if (kinds && !kinds.has(kindOf(n))) return false
    if (idset && !idset.has(n.id)) return false
    return true
  })
  const keptIds = new Set(kept.map((n) => n.id))

  // 2) edges whose BOTH endpoints survive the node filter
  let edges = allEdges.filter((e) => keptIds.has(e.source) && keptIds.has(e.target))

  // 3) focus: compute the neighbourhood on the *filtered* subgraph, then optionally prune
  const focus = opts.focus && keptIds.has(opts.focus) ? opts.focus : null
  const near = focus ? neighborhood(edges, focus) : null
  if (focus && opts.focusOnly && near) {
    kept = kept.filter((n) => near.has(n.id))
    const nearIds = new Set(kept.map((n) => n.id))
    edges = edges.filter((e) => nearIds.has(e.source) && nearIds.has(e.target))
  }

  // 4) band assignment -- group by kind, order bands by BAND_ORDER then code point,
  //    order nodes within a band by id. Centre each band vertically so the canvas
  //    reads as a balanced column diagram rather than everything hugging the top.
  const byKind = new Map<string, GNode[]>()
  for (const n of kept) {
    const k = kindOf(n)
    const arr = byKind.get(k)
    if (arr) arr.push(n)
    else byKind.set(k, [n])
  }
  const orderedKinds = [...byKind.keys()].sort((a, b) => {
    const [ra, ka] = bandRank(a)
    const [rb, kb] = bandRank(b)
    return ra - rb || cmp(ka, kb)
  })
  const tallest = Math.max(1, ...orderedKinds.map((k) => byKind.get(k)!.length))

  const outNodes: LayoutNode[] = []
  const bands: { kind: string; count: number }[] = []
  orderedKinds.forEach((k, col) => {
    const members = byKind.get(k)!.slice().sort((a, b) => cmp(a.id, b.id))
    bands.push({ kind: k, count: members.length })
    const yOffset = ((tallest - members.length) * ROW_H) / 2
    members.forEach((n, row) => {
      outNodes.push({
        id: n.id,
        kind: k,
        x: col * COL_W,
        y: yOffset + row * ROW_H,
        focused: n.id === focus,
        neighbor: !!near && n.id !== focus && near.has(n.id),
        dimmed: !!near && !near.has(n.id),
      })
    })
  })

  const outEdges: LayoutEdge[] = edges.map((e, i) => ({
    id: `x${i}:${e.source}->${e.target}:${e.kind}`,
    source: e.source,
    target: e.target,
    kind: e.kind,
    incident: !!focus && (e.source === focus || e.target === focus),
  }))

  return {
    nodes: outNodes,
    edges: outEdges,
    bands,
    total: { nodes: allNodes.length, edges: allEdges.length },
  }
}

/** Distinct node kinds present in the graph, in band order then code point -- the
 *  kind-filter chip set. Derived from the live graph so it is never stale. */
export function kindsPresent(graph: GraphFull): { kind: string; count: number }[] {
  const counts = new Map<string, number>()
  for (const n of graph.nodes ?? []) {
    const k = n.kind || nodeKindOf(n.id)
    counts.set(k, (counts.get(k) ?? 0) + 1)
  }
  return [...counts.entries()]
    .map(([kind, count]) => ({ kind, count }))
    .sort((a, b) => {
      const [ra, ka] = bandRank(a.kind)
      const [rb, kb] = bandRank(b.kind)
      return ra - rb || cmp(ka, kb)
    })
}
