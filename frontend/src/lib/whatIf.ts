/**
 * whatIf — asking the hub what a proposed fix would sever (POST /accounts/{id}/paths/whatif).
 *
 * The hub applies a change to a copy of the scan's stored graph, runs the scan's own path
 * search again and compares (engine/cnapp_whatif). This offers the changes a reader can try
 * on one path, and words the answer. It works nothing out about paths itself.
 */
import { shortLabel } from './nodes'
import type { AttackPath, ChokePoint, WhatIfChange, WhatIfResult } from '../api/types'

export interface Candidate { key: string; label: string; detail: string; change: WhatIfChange }

/**
 * The changes worth trying on one path: each hop as "this hop is gone", then each choke
 * point on the path as "this node is gone". A hop with no recorded kind cannot be named to
 * the hub, so it is left out rather than sent as a guess.
 */
export function candidates(path: Pick<AttackPath, 'edges' | 'nodes'>, chokes: Pick<ChokePoint, 'node_id' | 'label'>[] = []): Candidate[] {
  const out: Candidate[] = []
  path.edges.forEach(([source, target, kind], i) => {
    if (!kind) return
    out.push({
      key: `e${i}`, label: `Hop ${i + 1}: ${shortLabel(source)} → ${shortLabel(target)}`,
      detail: kind, change: { op: 'remove_edge', source, target, kind },
    })
  })
  for (const c of chokes) {
    if (!path.nodes.includes(c.node_id)) continue
    out.push({
      key: `n${c.node_id}`, label: `Choke point: ${c.label || shortLabel(c.node_id)}`,
      detail: 'the node and every edge that touches it', change: { op: 'remove_node', node: c.node_id },
    })
  }
  return out
}

/** One target after the change: cut off, still reachable with paths, or reachable with none listed. */
export function terminalText(t: WhatIfResult['terminals'][number]): { text: string; cut: boolean } {
  const paths = (n: number) => `${n} path${n === 1 ? '' : 's'}`
  if (t.reachable_before && !t.reachable_after) {
    return { text: `Cut off: ${paths(t.paths_before)} before, none after, and no route from the internet remains.`, cut: true }
  }
  if (t.paths_after === 0) {
    return { text: `No ranked path remains (${paths(t.paths_before)} before), but a route from the internet over path edges still exists.`, cut: false }
  }
  return { text: `Still reachable: ${paths(t.paths_before)} before, ${paths(t.paths_after)} after.`, cut: false }
}
