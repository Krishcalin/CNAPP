/**
 * pathProof — reading the hub's proof of an attack path (GET /accounts/{id}/paths/proof).
 *
 * The hub states, per hop, what the scan read to believe it, how firmly, and how to re-read
 * it (engine/cnapp_pathproof.py). This words the answer and finds the proof that belongs to
 * a path. It adds no fact. One thing it is careful about: "established" means the attacker's
 * step is real, which is bad news, so a strength is never coloured as good or bad. The tone
 * here says how sure the scan is, nothing more.
 */
import type { AttackPath, GEdge, HopProof, PathProof } from '../api/types'
import { edgeReasons } from './hopReasons'

/**
 * Why a hop of another cloud's path is conditional, or what of it was not read: the edge's
 * stored reasons (lib/hopReasons), read back from the hop's own facts. A conditional hop
 * whose edge stores no reason says so. Empty for a hop with nothing to say.
 */
export function hopReasons(h: Pick<HopProof, 'from' | 'to' | 'kind' | 'facts' | 'strength'>): string[] {
  const edge = { source: h.from, target: h.to, kind: h.kind } as GEdge
  for (const f of h.facts ?? []) edge[f.name] = f.value
  const out = edgeReasons(edge)
  if (!out.length && h.strength === 'conditioned') out.push('The scan marked this hop conditional but stored no reason on it.')
  return out
}

/** The proof whose node sequence is exactly the path's; null when the hub served none. */
export function findProof(proofs: PathProof[] | null | undefined, path: Pick<AttackPath, 'nodes'>): PathProof | null {
  const key = path.nodes.join('\u0000')
  return (proofs ?? []).find((p) => p.nodes.join('\u0000') === key) ?? null
}

export const STRENGTH_LABEL: Record<string, string> = {
  established: 'Established', observed: 'Observed', conditioned: 'Conditional',
  unverified: 'Unverified', assumed: 'Assumed', unknown: 'Not in the graph',
}

/** How sure the scan is: 'firm' | 'soft' | 'none'. Not whether the hop is good or bad. */
export function strengthTone(strength: string): 'firm' | 'soft' | 'none' {
  if (strength === 'established' || strength === 'observed') return 'firm'
  if (strength === 'conditioned' || strength === 'unverified' || strength === 'assumed') return 'soft'
  return 'none'
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

/** One sentence on how much of the path is proven, naming the weakest hop when there is one. */
export function proofHeadline(p: Pick<PathProof, 'hops_total' | 'hops_firm' | 'weakest_hop' | 'weakest_strength' | 'graph_held'>): string {
  if (!p.graph_held) return 'This scan stored the path without its graph, so no hop can be traced to what was read.'
  if (p.hops_total === 0) return 'The path has no hops to prove.'
  if (p.hops_firm === p.hops_total) {
    return `All ${plural(p.hops_total, 'hop')} ${p.hops_total === 1 ? 'is' : 'are'} read from configuration with no condition recorded.`
  }
  const weak = p.weakest_hop === null ? '' : ` The weakest is hop ${p.weakest_hop + 1}: ${(STRENGTH_LABEL[p.weakest_strength ?? ''] ?? p.weakest_strength ?? '').toLowerCase()}.`
  return `${p.hops_firm} of ${plural(p.hops_total, 'hop')} ${p.hops_firm === 1 ? 'is' : 'are'} read from configuration with no condition recorded.${weak}`
}

/** [["iam:PassRole"], ["a", "b"]] → "iam:PassRole, and one of a or b". */
export function requiresText(requires: string[][]): string {
  // every item is kept: the last is joined with a word, the rest with commas
  const join = (items: string[], word: string, comma: boolean) => items.reduce((acc, it, i) => (
    i === 0 ? it : i === items.length - 1 ? `${acc}${comma ? ',' : ''} ${word} ${it}` : `${acc}, ${it}`), '')
  const parts = requires.filter((alt) => alt.length > 0).map((alt) => (alt.length === 1 ? alt[0] : `one of ${join(alt, 'or', false)}`))
  return join(parts, 'and', true)
}

/** An edge property as text: a list joined, a boolean as yes/no, anything else as it is. */
export function factText(value: unknown): string {
  if (Array.isArray(value)) return value.map((v) => String(v)).join(', ')
  if (typeof value === 'boolean') return value ? 'yes' : 'no'
  if (value !== null && typeof value === 'object') return JSON.stringify(value)
  return String(value)
}

/** What to say where the re-check commands would be, when there are none. */
export function verifyNote(h: Pick<HopProof, 'known' | 'rule_written' | 'verify' | 'verify_withheld'>): string | null {
  if (!h.known) return null
  if (!h.rule_written) return 'No re-check command is written for this kind of hop yet.'
  if (h.verify.length === 0 && h.verify_withheld === 0) return 'No re-check command is given for this hop.'
  if (h.verify_withheld > 0) return `${plural(h.verify_withheld, 'command')} left out: the graph does not hold an id ${h.verify_withheld === 1 ? 'it needs' : 'they need'}. A command with a missing id would not check anything.`
  return null
}
