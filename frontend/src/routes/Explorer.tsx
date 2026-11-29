import { useEffect, useMemo, useState } from 'react'
import {
  ReactFlow, Background, Controls, MiniMap, MarkerType, Handle, Position, useReactFlow, ReactFlowProvider,
} from '@xyflow/react'
import type { Node, Edge, NodeProps } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import {
  Waypoints, X, Crosshair, Filter, RotateCcw, Radar, ArrowRight, ArrowLeft, Target, Share2,
} from 'lucide-react'
import { useScope } from '../state/scope'
import { useSearchParams } from 'react-router'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { activeAccountIds } from '../lib/orgdata'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import { capNote } from '../lib/cap'
import { BlastRadius } from '../components/BlastRadius'
import { nodeMeta, shortLabel, prettyRel, nodeKindOf } from '../lib/nodes'
import {
  layout, kindsPresent, questionChip, questionFailed, questionFilter, questionNote, questionOk,
  type LayoutNode, type QuestionRun,
} from '../lib/explorer'
import { composeQuery } from '../lib/querybuilder'
import type { GraphFull, GNode } from '../api/types'
import { isAwsScope, scopeLabel } from '../lib/scopes'

// ── canvas node ──────────────────────────────────────────────────────────────
interface EData {
  label: string
  kind: string
  focused: boolean
  neighbor: boolean
  dimmed: boolean
  [key: string]: unknown
}
function EstateNode({ data }: NodeProps) {
  const d = data as EData
  const M = nodeMeta(d.kind)
  const Icon = M.icon
  const border = d.focused ? 'var(--accent)' : d.neighbor ? 'var(--gold)' : 'var(--line)'
  return (
    <div
      className="rounded-xl border-2 bg-panel px-3 py-2 shadow-sm flex items-center gap-2.5 transition-opacity"
      style={{ borderColor: border, opacity: d.dimmed ? 0.28 : 1, borderWidth: d.focused ? 2.5 : 2 }}
    >
      <Handle type="target" position={Position.Left} style={{ opacity: 0 }} />
      <span className="h-8 w-8 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: M.tone }}>
        <Icon size={16} />
      </span>
      <div className="min-w-0">
        <div className="text-[14px] font-bold text-ink whitespace-nowrap max-w-[190px] truncate" title={d.label}>{d.label}</div>
        <div className="text-[12px] text-ink3">{M.label}</div>
      </div>
      <Handle type="source" position={Position.Right} style={{ opacity: 0 }} />
    </div>
  )
}
const nodeTypes = { estate: EstateNode }

// ── node detail panel ──────────────────────────────────────────────────────
function neighbors(g: GraphFull, id: string) {
  const out: { id: string; kind: string; rel: string; dir: 'out' | 'in' }[] = []
  for (const e of g.edges ?? []) {
    if (e.source === id) out.push({ id: e.target, kind: '', rel: e.kind, dir: 'out' })
    else if (e.target === id) out.push({ id: e.source, kind: '', rel: e.kind, dir: 'in' })
  }
  const byId = new Map((g.nodes ?? []).map((n) => [n.id, n]))
  for (const r of out) r.kind = byId.get(r.id)?.kind || nodeKindOf(r.id)
  out.sort((a, b) => (a.dir === b.dir ? (a.id < b.id ? -1 : 1) : a.dir === 'in' ? -1 : 1))
  return out
}

function NodePanel({
  graph, nodeId, onClose, onPivot, onSelect, onBlast,
}: {
  graph: GraphFull
  nodeId: string
  onClose: () => void
  onPivot: () => void
  onSelect: (id: string) => void
  onBlast: () => void
}) {
  const node = (graph.nodes ?? []).find((n) => n.id === nodeId)
  const kind = node?.kind || nodeKindOf(nodeId)
  const M = nodeMeta(kind)
  const Icon = M.icon
  const nbrs = useMemo(() => neighbors(graph, nodeId), [graph, nodeId])
  const props = node
    ? Object.entries(node).filter(([k, v]) => k !== 'id' && k !== 'kind' && v !== null && typeof v !== 'object')
    : []

  return (
    <Card className="p-4 flex flex-col gap-3 max-h-full overflow-auto">
      <div className="flex items-start gap-2">
        <span className="h-8 w-8 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: M.tone }}><Icon size={16} /></span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-ink truncate">{(node?.name as string) || shortLabel(nodeId)}</div>
          <div className="text-[12px] text-ink3">{M.label}</div>
        </div>
        <button onClick={onClose} className="text-ink3 hover:text-ink" aria-label="Close"><X size={16} /></button>
      </div>
      <div className="font-mono text-[11px] text-ink3 break-all rounded-lg bg-panel2 px-2 py-1.5">{nodeId}</div>

      <div className="flex gap-2">
        <button onClick={onPivot}
          className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-semibold"
          style={{ color: 'var(--accent)', background: 'color-mix(in srgb, var(--accent) 12%, transparent)' }}>
          <Crosshair size={13} /> Focus neighbourhood
        </button>
        <button onClick={onBlast}
          className="flex-1 inline-flex items-center justify-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-semibold border border-line text-ink2 hover:text-ink">
          <Radar size={13} /> Blast radius
        </button>
      </div>

      {props.length > 0 && (
        <div>
          <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1.5">Properties</div>
          <div className="flex flex-wrap gap-1">
            {props.map(([k, v]) => {
              const label = typeof v === 'boolean' ? (v ? k : `${k}=false`) : `${k}=${String(v)}`
              return <span key={k} className="rounded px-1.5 py-0.5 text-[12px] font-mono" style={{ color: 'var(--ink2)', background: 'var(--panel2)' }}>{label}</span>
            })}
          </div>
        </div>
      )}

      <div>
        <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1.5">
          Connections <span className="text-ink3 font-normal">({nbrs.length})</span>
        </div>
        {nbrs.length === 0 ? (
          <div className="text-xs text-ink3">No edges to or from this node.</div>
        ) : (
          <div className="flex flex-col gap-1">
            {nbrs.slice(0, 40).map((r, i) => {
              const NM = nodeMeta(r.kind)
              const NI = NM.icon
              return (
                <button key={`${r.dir}:${r.id}:${i}`} onClick={() => onSelect(r.id)}
                  className="flex items-center gap-2 rounded-lg border border-line px-2 py-1.5 text-left hover:bg-panel2 transition-colors">
                  {r.dir === 'in'
                    ? <ArrowLeft size={12} className="text-ink3 shrink-0" />
                    : <ArrowRight size={12} className="text-ink3 shrink-0" />}
                  <span className="h-5 w-5 rounded grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: NM.tone }}><NI size={11} /></span>
                  <span className="min-w-0 flex-1">
                    <span className="block text-[12px] font-semibold text-ink truncate">{shortLabel(r.id)}</span>
                    <span className="block text-[11px] text-ink3">{prettyRel(r.rel)}</span>
                  </span>
                </button>
              )
            })}
            {capNote(40, nbrs.length) && (
              <div className="text-[11px] text-ink3 pl-1">{capNote(40, nbrs.length)}</div>
            )}
          </div>
        )}
      </div>
    </Card>
  )
}

// ── canvas (needs the ReactFlow context for fitView on relayout) ─────────────
// Fit the graph, but never smaller than a node can be read at: a graph too large for the
// canvas at that size is panned (the overview map shows where you are), not shrunk to dots.
const FIT = { padding: 0.12, minZoom: 0.6, maxZoom: 1.1, duration: 300 }
// React Flow's own controls and overview are white boxes; .ow-flow (index.css) gives them
// the console's surfaces.
const CANVAS_CLASS = 'ow-flow'

function Canvas({
  rfNodes, rfEdges, focusKey, onNodeClick,
}: { rfNodes: Node[]; rfEdges: Edge[]; focusKey: string; onNodeClick: (id: string) => void }) {
  const rf = useReactFlow()
  useEffect(() => {
    // refit whenever the visible subgraph changes (filter / focus / account)
    const t = setTimeout(() => rf.fitView(FIT), 50)
    return () => clearTimeout(t)
  }, [focusKey, rf])
  return (
    <ReactFlow
      nodes={rfNodes}
      edges={rfEdges}
      nodeTypes={nodeTypes}
      fitView
      fitViewOptions={FIT}
      nodesConnectable={false}
      edgesFocusable={false}
      nodesDraggable
      onNodeClick={(_, n) => onNodeClick(n.id)}
      minZoom={0.08}
      maxZoom={1.6}
      proOptions={{ hideAttribution: true }}
      className={CANVAS_CLASS}
    >
      <Background gap={18} size={1} color="var(--line)" />
      <Controls showInteractive={false} />
      <MiniMap pannable zoomable ariaLabel="Graph overview"
               bgColor="var(--panel)" maskColor="rgba(0,0,0,0.35)" nodeColor="var(--ink3)" nodeStrokeWidth={0} />
    </ReactFlow>
  )
}

function ExplorerInner() {
  const { scope } = useScope()
  const [params, setParams] = useSearchParams()
  // Every graph the workspace holds: its active AWS accounts and every other cloud's
  // scopes. `account` is the scope uid shown (an AWS account id is one).
  const init = useFetch(async () => {
    const [accts, scopes] = await Promise.all([activeAccountIds(), api.listScopes().catch(() => [])])
    const others = scopes.filter((s) => s.provider !== 'aws')
    return { ids: [...accts, ...others.map((s) => s.scope_uid)],
             labels: new Map(others.map((s) => [s.scope_uid, `${scopeLabel(s, s.scope_uid)} (${s.provider})`])) }
  }, [])
  const [account, setAccount] = useState('')

  useEffect(() => {
    const ids = init.data?.ids ?? []
    if (!ids.length) return
    setAccount((cur) => cur || (scope !== 'org' && ids.includes(scope) ? scope : ids[0]))
  }, [init.data, scope])

  const aws = isAwsScope(account)
  // an AWS account's graph, or any other scope's stored one; a scope no scan has reached
  // answers null with scanned: false and is said to be unscanned, never "no graph"
  const graphQ = useFetch<{ graph: GraphFull | null; scanned: boolean } | null>(
    () => (!account ? Promise.resolve(null)
      : aws ? api.graph(account).then((graph) => ({ graph, scanned: true }))
        : api.scopeGraph(account).then((g) => ({ graph: g.graph, scanned: g.scanned }))), [account])

  // filter + focus state (focus/selection live in the URL so a view is shareable)
  const [kindFilter, setKindFilter] = useState<Set<string>>(new Set())
  // The saved question last run, with the account it ran against: a result is applied
  // only to the graph it was asked of. A failed run filters nothing and is said (lib/explorer).
  const [asked, setAsked] = useState<{ account: string; run: QuestionRun } | null>(null)
  const question = asked && asked.account === account ? asked.run : null
  const wqlIds = useMemo(() => questionFilter(question), [question])
  const wqlLabel = questionChip(question)
  const wqlNote = questionNote(question)
  const [focusOnly, setFocusOnly] = useState(false)
  const [blastFor, setBlastFor] = useState<string | null>(null)

  const selected = params.get('node')
  const focus = params.get('focus')
  const setParam = (k: string, v: string | null) =>
    setParams((prev) => { const p = new URLSearchParams(prev); if (v) p.set(k, v); else p.delete(k); return p }, { replace: false })

  // reset transient state when the account changes
  useEffect(() => { setKindFilter(new Set()); setAsked(null); setFocusOnly(false) }, [account])

  const graph = graphQ.data?.graph ?? null
  const kinds = useMemo(() => (graph ? kindsPresent(graph) : []), [graph])

  const lay = useMemo(() => {
    if (!graph) return null
    return layout(graph, {
      kinds: kindFilter.size ? kindFilter : null,
      idset: wqlIds,
      focus: focus,
      focusOnly,
    })
  }, [graph, kindFilter, wqlIds, focus, focusOnly])

  const rfNodes: Node[] = useMemo(() => (lay?.nodes ?? []).map((n: LayoutNode) => {
    const gn = graph?.nodes.find((x) => x.id === n.id) as GNode | undefined
    return {
      id: n.id,
      type: 'estate',
      position: { x: n.x, y: n.y },
      data: {
        label: (gn?.name as string) || shortLabel(n.id),
        kind: n.kind,
        focused: n.focused,
        neighbor: n.neighbor,
        dimmed: n.dimmed,
      } satisfies EData,
    }
  }), [lay, graph])

  const rfEdges: Edge[] = useMemo(() => (lay?.edges ?? []).map((e) => ({
    id: e.id,
    source: e.source,
    target: e.target,
    label: e.incident ? prettyRel(e.kind) : undefined,
    style: {
      stroke: e.incident ? 'var(--accent)' : 'var(--line)',
      strokeWidth: e.incident ? 1.8 : 1,
      opacity: focus && !e.incident ? 0.35 : 1,
    },
    labelStyle: { fill: 'var(--ink2)', fontSize: 10, fontWeight: 600 },
    labelBgStyle: { fill: 'var(--panel)' },
    markerEnd: { type: MarkerType.ArrowClosed, color: e.incident ? 'var(--accent)' : 'var(--line)', width: 12, height: 12 },
  })), [lay, focus])

  const toggleKind = (k: string) =>
    setKindFilter((prev) => { const n = new Set(prev); if (n.has(k)) n.delete(k); else n.add(k); return n })

  const runQuick = async (label: string, predKey: string) => {
    if (!account || !aws) return
    if (wqlLabel === label) { setAsked(null); return }
    try {
      const r = await api.graphQuery(account, composeQuery('', [predKey], 'and'))
      setAsked({ account, run: questionOk(label, r) })
    } catch (e) {
      // A failed question used to be kept as an empty result under its own chip, and the
      // empty result drew the whole graph (adversarial review 2026-11-22, C-22).
      setAsked({ account, run: questionFailed(label, e) })
    }
  }

  const clearAll = () => {
    setKindFilter(new Set()); setAsked(null); setFocusOnly(false)
    setParams((prev) => { const p = new URLSearchParams(prev); p.delete('node'); p.delete('focus'); return p })
  }

  if (init.loading) return <Loader />
  if (init.error) return <ErrorNote msg={init.error} />
  const accts = init.data?.ids ?? []
  const labelOf = (id: string) => init.data?.labels.get(id) ?? id

  const QUICK = [
    { label: 'Crown jewels', key: 'crown_jewel' },
    { label: 'Internet-reachable', key: 'internet' },
    { label: 'Reaches admin', key: 'reaches_admin' },
    { label: 'Reaches crown data', key: 'reaches_crown' },
    { label: 'Public', key: 'public' },
    { label: 'Unencrypted', key: 'unencrypted' },
  ]
  const filtered = kindFilter.size > 0 || question !== null || !!focus

  return (
    <div className="p-6 md:p-8 max-w-[1680px] mx-auto">
      <div className="mb-4 flex items-start gap-3 flex-wrap">
        <div className="flex-1 min-w-[260px]">
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
            <Share2 size={22} className="text-accent" /> Graph Explorer
          </h1>
          <p className="text-ink2 text-sm mt-1">
            Browse the security graph of the whole estate. Filter by resource kind or by a saved question. Click a node to
            inspect it. Focus a node to show only that node and its neighbours. This view is read-only and shows one account
            or cloud scope.
          </p>
        </div>
        {accts.length > 1 && (
          <select value={account} onChange={(e) => setAccount(e.target.value)}
            className="rounded-lg border border-line bg-panel2 px-3 py-2 text-sm text-ink">
            {accts.map((a) => <option key={a} value={a}>{labelOf(a)}</option>)}
          </select>
        )}
      </div>

      {accts.length === 0 ? (
        <Card><Empty icon={<Waypoints size={26} />}>No accounts or cloud scopes yet. Onboard an account or connect a cloud, then scan it to explore its graph.</Empty></Card>
      ) : graphQ.loading ? (
        <Loader label="Loading estate graph…" />
      ) : graphQ.error ? (
        <ErrorNote msg={graphQ.error} />
      ) : graphQ.data && !graphQ.data.scanned ? (
        <Card><Empty icon={<Waypoints size={26} />}>No scan has reached this scope yet, so it has no graph. Nothing here is clean; scan it from Cloud Connections.</Empty></Card>
      ) : !graph || !graph.nodes?.length ? (
        <Card><Empty icon={<Waypoints size={26} />}>This account has no graph yet. Run a scan to build one.</Empty></Card>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-[260px_1fr_320px] gap-4">
          {/* ── left rail: filters ── */}
          <div className="flex flex-col gap-4 order-2 lg:order-1">
            <Card className="p-4">
              <div className="flex items-center gap-2 mb-3">
                <Filter size={14} className="text-ink3" />
                <span className="text-xs font-bold uppercase tracking-wide text-ink3">Saved questions</span>
              </div>
              {!aws && (
                <p className="text-xs text-ink3 mb-2">
                  Saved questions run on the hub's graph query, which reads AWS account graphs only. Filter this scope's graph by resource kind instead.
                </p>
              )}
              <div className="flex flex-wrap gap-1.5">
                {QUICK.map((q) => {
                  const on = wqlLabel === q.label
                  return (
                    <button key={q.key} onClick={() => runQuick(q.label, q.key)} disabled={!aws}
                      className="rounded-full px-2 py-1 text-[12px] font-semibold border transition-colors disabled:opacity-40"
                      style={on
                        ? { color: 'var(--accent)', borderColor: 'var(--accent)', background: 'color-mix(in srgb, var(--accent) 12%, transparent)' }
                        : { color: 'var(--ink2)', borderColor: 'var(--line)', background: 'transparent' }}>
                      {q.label}
                    </button>
                  )
                })}
              </div>
            </Card>

            <Card className="p-4">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Resource kinds</div>
              <div className="flex flex-col gap-1 max-h-[340px] overflow-auto pr-1">
                {kinds.map(({ kind, count }) => {
                  const M = nodeMeta(kind)
                  const Icon = M.icon
                  const on = kindFilter.has(kind)
                  return (
                    <button key={kind} onClick={() => toggleKind(kind)}
                      className="flex items-center gap-2 rounded-lg px-2 py-1.5 text-left transition-colors"
                      style={on ? { background: 'color-mix(in srgb, var(--accent) 12%, transparent)' } : {}}>
                      <span className="h-5 w-5 rounded grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: M.tone }}><Icon size={11} /></span>
                      <span className="text-xs font-medium text-ink flex-1 truncate">{M.label}</span>
                      <span className="text-[11px] text-ink3 tabular-nums">{count}</span>
                    </button>
                  )
                })}
              </div>
            </Card>
          </div>

          {/* ── centre: the canvas ── */}
          <div className="order-1 lg:order-2 flex flex-col gap-2">
            <div className="flex items-center gap-2 text-xs text-ink2 flex-wrap">
              <span className="font-semibold">
                Showing {lay?.nodes.length ?? 0} of {lay?.total.nodes ?? 0} nodes · {lay?.edges.length ?? 0} edges
              </span>
              {wqlLabel && <Chip fg="var(--accent)" bg="var(--panel2)">{wqlLabel}</Chip>}
              {focus && (
                <>
                  <Chip fg="var(--gold)" bg="var(--panel2)">focused: {shortLabel(focus)}</Chip>
                  <label className="inline-flex items-center gap-1 cursor-pointer select-none">
                    <input type="checkbox" checked={focusOnly} onChange={(e) => setFocusOnly(e.target.checked)} />
                    <span>neighbourhood only</span>
                  </label>
                </>
              )}
              <span className="flex-1" />
              {filtered && (
                <button onClick={clearAll} className="inline-flex items-center gap-1 text-ink3 hover:text-ink font-semibold">
                  <RotateCcw size={12} /> Reset
                </button>
              )}
            </div>
            {wqlNote && (wqlNote.tone === 'error'
              ? <ErrorNote title="Saved question failed." msg={wqlNote.text} />
              : <div role="status" className="text-xs text-ink2 rounded-lg border border-line bg-panel px-3 py-2">{wqlNote.text}</div>)}
            <div className="rounded-xl border border-line overflow-hidden" style={{ height: 'calc(100vh - 240px)', minHeight: 440 }}>
              <ReactFlowProvider>
                <Canvas
                  rfNodes={rfNodes}
                  rfEdges={rfEdges}
                  onNodeClick={(id) => setParam('node', id)}
                  focusKey={`${account}|${[...kindFilter].sort().join(',')}|${wqlLabel ?? ''}|${focus ?? ''}|${focusOnly}`}
                />
              </ReactFlowProvider>
            </div>
            <div className="text-[12px] text-ink3">Tip: click a node to inspect it. A dashed gold border marks a neighbour of the focused node; a solid accent border is the focus itself.</div>
          </div>

          {/* ── right rail: node detail / hint ── */}
          <div className="order-3">
            {selected ? (
              <NodePanel
                graph={graph}
                nodeId={selected}
                onClose={() => setParam('node', null)}
                onPivot={() => { setParam('focus', selected); }}
                onSelect={(id) => setParam('node', id)}
                onBlast={() => setBlastFor(selected)}
              />
            ) : (
              <Card className="p-5">
                <Empty icon={<Target size={24} />}>Select a node on the canvas to see its properties and connections. Then you can focus on its neighbourhood.</Empty>
              </Card>
            )}
          </div>
        </div>
      )}

      {blastFor && (
        <div className="fixed inset-0 z-50 grid place-items-center bg-black/50 p-4" onClick={() => setBlastFor(null)}>
          <div className="w-full max-w-4xl" onClick={(e) => e.stopPropagation()}>
            <BlastRadius account={account} node={blastFor} onClose={() => setBlastFor(null)} />
          </div>
        </div>
      )}
    </div>
  )
}

export function Explorer() {
  return <ExplorerInner />
}
