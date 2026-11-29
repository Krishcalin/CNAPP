/**
 * Why the hops of a non-AWS attack path are conditional: the reasons the scan stored on
 * each graph edge (lib/hopReasons). An AWS path has its per-hop proof (PathProof) instead.
 */
import { CircleHelp } from 'lucide-react'
import { api } from '../api/client'
import { useFetch } from '../lib/useFetch'
import { hopConditions } from '../lib/hopReasons'
import { shortLabel } from '../lib/nodes'
import { Card } from './ui'
import type { AttackPath, GraphFull } from '../api/types'

/** `scope` is the path's own cloud scope; null when the path carries none. */
export function HopConditions({ path, scope }: { path: AttackPath; scope: string | null }) {
  const { data, loading, error } = useFetch<GraphFull | null>(
    () => (scope ? api.scopeGraph(scope).then((g) => g.graph) : Promise.resolve(null)), [scope])
  const hops = data ? hopConditions(path, data) : []
  return (
    <Card dataTour="path-conditions" className="p-5">
      <div className="text-sm font-bold text-ink mb-1">Why a hop is conditional</div>
      <p className="text-[12px] text-ink3 mb-3">What the scan stored on each hop that it could not settle: a role that must be activated, a deny layer it could not read, a perimeter, a route.</p>
      {!scope ? (
        <div className="text-sm text-ink3">This path names no scope, so its graph cannot be loaded and no reasons are shown.</div>
      ) : loading ? <div className="text-sm text-ink3">Loading…</div>
        : error ? <div className="text-sm" style={{ color: 'var(--crit)' }}><b>The graph could not be read, so no reasons are shown.</b> <span className="text-ink2">{error}</span></div>
          : !data ? <div className="text-sm text-ink3">The hub holds no graph for this scope, so no reasons are shown. That says nothing about the path itself.</div>
            : hops.length === 0 ? (
              <div className="text-sm text-ink2">No hop of this path is conditional, and every deny layer on it was read.</div>
            ) : (
              <div className="flex flex-col gap-2.5">
                {hops.map((h, i) => (
                  <div key={`${h.from}${h.to}${i}`} className="rounded-xl border border-line bg-panel p-4" style={{ borderLeftWidth: 3, borderLeftColor: h.conditioned ? 'var(--med)' : 'var(--line2)', borderLeftStyle: h.known ? 'solid' : 'dashed' }}>
                    <div className="text-sm font-bold text-ink break-all" title={`${h.from} → ${h.to}`}>{shortLabel(h.from)} <span className="text-ink3 font-normal">→</span> {shortLabel(h.to)}</div>
                    <div className="font-mono text-[12px] text-ink3 mb-2">{h.kind || 'edge kind not recorded'}{h.known && !h.conditioned ? ' · not conditional' : ''}</div>
                    <ul className="flex flex-col gap-1">
                      {h.reasons.map((r) => <li key={r} className="text-[12px] text-ink2 flex items-start gap-1.5"><CircleHelp size={12} className="shrink-0 mt-0.5 text-ink3" />{r}</li>)}
                    </ul>
                  </div>
                ))}
              </div>
            )}
    </Card>
  )
}
