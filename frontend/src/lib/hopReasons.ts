/**
 * hopReasons — why a hop of an attack path is conditional, in words.
 *
 * The scan stores the reason on the graph edge itself (engine/azure_graph, gcp_graph,
 * oracle_graph, k8s_kiem): an eligible role and what activating it takes, a deny layer
 * that could not be read, a VPC Service Controls perimeter and what its ingress rules
 * admit, an Oracle route, a GKE workload that must be compromised first. This finds the
 * edge for each hop and words those fields. It adds no fact: a conditioned hop whose edge
 * stores no reason says so, and a hop the stored graph does not hold says that.
 */
import type { AttackPath, GEdge, GraphFull } from '../api/types'

export interface HopCondition {
  from: string
  to: string
  kind: string
  /** false => the stored graph holds no edge for this hop */
  known: boolean
  conditioned: boolean
  reasons: string[]
}

const LAYER: Record<string, string> = {
  'deny-assignments': 'Azure deny assignments',
  'deny-policies': 'IAM deny policies',
}

const str = (v: unknown): string => (typeof v === 'string' ? v.trim() : '')
const list = (v: unknown): string[] =>
  Array.isArray(v) ? v.map((x) => String(x)).filter(Boolean) : []

/** The plain reasons an edge stores. Empty when it stores none. */
export function edgeReasons(e: GEdge): string[] {
  const out: string[] = []
  const eligible = list(e.eligible_roles)
  if (eligible.length || e.eligible === true) {
    out.push('The role is eligible, not active: it must be activated (Privileged Identity Management) before it can be used.')
  }
  const activation = str(e.activation)
  if (activation) out.push(`Activation: ${activation}.`)
  const perimeter = str(e.perimeter)
  const ingress = str(e.ingress)
  if (perimeter) {
    out.push(ingress
      ? `Inside VPC Service Controls perimeter ${perimeter}: ${ingress}.`
      : `Inside VPC Service Controls perimeter ${perimeter}, which restricts the service, so the request needs an ingress rule.`)
  }
  const pap = str(e.public_access_prevention)
  if (pap) out.push(`Public access prevention: ${pap}.`)
  const condition = str(e.condition)
  if (condition) out.push(`Condition: ${condition}.`)
  const reason = str(e.reason)
  if (reason) out.push(`Needs: ${reason}.`)
  const why = str(e.why)
  if (why) out.push(`Why: ${why}.`)
  for (const w of list(e.why_conditioned)) out.push(`Conditional: ${w}.`)
  if (e.scopes_ceiling === true) {
    out.push("The instance's access scopes do not include cloud-platform, so they may limit what its service account can do.")
  }
  const unread = list(e.unreadable)
  if (unread.length) {
    out.push(`Not read: ${unread.map((l) => LAYER[l] ?? l).join(' and ')}, so a deny there is not ruled out.`)
  }
  return out
}

/**
 * Every hop of the path that is conditioned, holds a layer that was not read, or is not in
 * the stored graph, with why. Hops with nothing to say are left out.
 */
export function hopConditions(path: Pick<AttackPath, 'edges'>, graph: GraphFull | null): HopCondition[] {
  return conditionsByHop(path, graph).filter((h): h is HopCondition => h !== null)
}

/** The same, one entry per hop in path order: null for a hop with nothing to say. */
export function conditionsByHop(path: Pick<AttackPath, 'edges'>, graph: GraphFull | null): (HopCondition | null)[] {
  const byPair = new Map<string, GEdge[]>()
  for (const e of graph?.edges ?? []) {
    const k = `${e.source}\u0000${e.target}`
    const l = byPair.get(k)
    if (l) l.push(e)
    else byPair.set(k, [e])
  }
  const out: (HopCondition | null)[] = []
  for (const [from, to, rel] of path.edges) {
    const candidates = byPair.get(`${from}\u0000${to}`) ?? []
    const e = candidates.find((c) => c.kind === rel) ?? candidates[0]
    if (!e) {
      out.push({ from, to, kind: rel ?? '', known: false, conditioned: false,
        reasons: ['This hop is not an edge of the stored graph, so its conditions cannot be shown.'] })
      continue
    }
    const conditioned = e.conditioned === true
    const reasons = edgeReasons(e)
    if (!conditioned && !list(e.unreadable).length) {
      out.push(null)
      continue
    }
    if (conditioned && !reasons.length) {
      reasons.push('The scan marked this hop conditional but stored no reason on it.')
    }
    out.push({ from, to, kind: rel ?? e.kind, known: true, conditioned, reasons })
  }
  return out
}
