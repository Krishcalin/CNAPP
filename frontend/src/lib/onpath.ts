/**
 * onpath.ts — whether a RESOURCE is on an attack path, as distinct from whether a finding
 * that names it drives one.
 *
 * A path names its driving findings by check id (`ATTACK-02`, `VULN-02:CVE-…`). The
 * dashboards marked a resource "on an attack path" when any finding on it had a check id
 * that drove any path the screen held. Two things were wrong with that (adversarial review
 * 2026-11-22, C-15):
 *
 *   - in the organization view the check id was matched without its account, so account
 *     A's path marked account B's resource;
 *   - inside one account a check that fired on ten resources marked all ten, when the path
 *     runs through one of them.
 *
 * The rule here: a resource is on a path only when a finding on it drives a path OF ITS OWN
 * ACCOUNT and the resource is one of that path's nodes. A finding that drives a path the
 * resource is not a node of is reported as that ("driver"), not as on-path and not as
 * nothing: the join is by name, and a name the path spells differently cannot be matched.
 */
import type { AttackPath } from '../api/types'
import { linkKey, pathId, type PathLink } from './deeplink'

/** The paths each (account, check) drives, in the hub's rank order. */
export type PathIndex = ReadonlyMap<string, AttackPath[]>

export function pathIndex(paths: readonly AttackPath[] | null | undefined): PathIndex {
  const ix = new Map<string, AttackPath[]>()
  for (const p of paths ?? []) {
    for (const check of new Set((p.driving_findings ?? []).map((d) => d.split(':')[0]))) {
      const key = linkKey(p.account, check)
      const held = ix.get(key)
      if (held) held.push(p)
      else ix.set(key, [p])
    }
  }
  return ix
}

/** The paths a finding drives: its own account's, or, for paths that name no account (a
 *  single account's own list), the check's. Never another account's. */
export function pathsDrivenBy(ix: PathIndex, e: { account?: string | null; check_id: string }): AttackPath[] {
  return (e.account ? ix.get(linkKey(e.account, e.check_id)) : undefined) ?? ix.get(e.check_id) ?? []
}

/**
 * Does a path node name this resource? The catalog names a resource by its display name
 * (`i-0app01server`) and a path by its node id (an ARN, or `lb/<arn>`), so the name is
 * matched whole against the id and against the id's last `/` or `:` segment. Never a
 * substring: `db` must not match `customers-db`.
 */
export function nodeNames(node: string, name: string): boolean {
  if (!node || !name) return false
  if (node === name) return true
  return node.endsWith(`/${name}`) || node.endsWith(`:${name}`)
}

export type OnPathState =
  /** a finding on it drives a path of its account, and it is one of that path's nodes */
  | 'node'
  /** a finding on it drives a path of its account, but it is not among that path's nodes */
  | 'driver'
  | 'none'

export interface ResourceOnPath {
  state: OnPathState
  /** the highest-ranked path it is a node of ('node'), or its finding drives ('driver') */
  link: PathLink | null
}

/** Where one resource stands against the paths held. `ix` must come from the same scope. */
export function resourceOnPath(
  ix: PathIndex,
  r: { name: string; findings: readonly { account?: string | null; check_id: string }[] },
): ResourceOnPath {
  const through = new Map<string, AttackPath>()
  const driven = new Map<string, AttackPath>()
  for (const f of r.findings) {
    for (const p of pathsDrivenBy(ix, f)) {
      const id = pathId(p)
      driven.set(id, p)
      if (p.nodes.some((n) => nodeNames(n, r.name))) through.set(id, p)
    }
  }
  const best = (m: Map<string, AttackPath>): PathLink => {
    const [id] = [...m.entries()].sort((a, b) => (b[1].score ?? 0) - (a[1].score ?? 0))[0]
    return { id, count: m.size }
  }
  if (through.size) return { state: 'node', link: best(through) }
  if (driven.size) return { state: 'driver', link: best(driven) }
  return { state: 'none', link: null }
}

/** The line a resource's drawer shows for its attack-path standing, when it is not a node
 *  of one. `unknown` is a path list that did not load or is still loading. */
export function offPathText(state: Exclude<OnPathState, 'node'>, opts: { unknown: boolean; complete: boolean }): string {
  if (opts.unknown) return 'Not known: the attack paths did not load'
  if (state === 'driver') return 'A finding on it drives a path, but it is not one of that path’s resources'
  return opts.complete ? 'None of its findings drives one' : 'Not on a listed path; the list of paths is cut'
}
