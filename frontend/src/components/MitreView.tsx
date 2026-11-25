import { useMemo, useState } from 'react'
import {
  ReactFlow, Background, Controls, MarkerType, Handle, Position, ReactFlowProvider,
} from '@xyflow/react'
import type { Node, Edge, NodeProps } from '@xyflow/react'
import '@xyflow/react/dist/style.css'
import { LayoutGrid, Share2, X, ShieldAlert, ShieldCheck } from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip } from './ui'
import { sevColor } from '../lib/format'
import type { MitreCoverage, MitreTechnique, MitreGraphNode } from '../api/types'

type Lens = 'attack' | 'd3fend'

// heat colour for a technique cell — by worst finding severity.
function cellStyle(sev: string): React.CSSProperties {
  const c = sevColor(sev)
  return { background: `color-mix(in srgb, ${c} 20%, transparent)`, borderColor: c, color: 'var(--ink)' }
}

// ── matrix ───────────────────────────────────────────────────────────────────
function Matrix({ cov, lens, onSelect, selected }: {
  cov: MitreCoverage; lens: Lens; onSelect: (t: MitreTechnique) => void; selected: string | null
}) {
  const cols = cov.matrix.filter((c) => c.techniques.length > 0)
  if (!cols.length) return <Empty icon={<LayoutGrid size={24} />}>No findings align to {lens === 'attack' ? 'ATT&CK techniques' : 'D3FEND countermeasures'} in this scope.</Empty>
  return (
    <div className="overflow-x-auto pb-2">
      <div className="flex gap-2 min-w-max">
        {cols.map((col) => (
          <div key={col.tactic.id} className="flex flex-col gap-1.5 w-[172px] shrink-0">
            <div className="text-[12px] font-bold uppercase tracking-wide text-ink2 px-1 pb-1 border-b border-line">
              {col.tactic.name}
              <span className="text-ink3 font-normal ml-1">{col.techniques.length}</span>
            </div>
            {col.techniques.map((t) => (
              <button key={t.id} onClick={() => onSelect(t)}
                className="text-left rounded-lg border px-2 py-1.5 transition-all"
                style={{ ...cellStyle(t.severity), outline: selected === t.id ? '2px solid var(--accent)' : 'none' }}>
                <div className="text-[12px] font-mono font-bold">{t.id}</div>
                <div className="text-[12px] leading-tight truncate" title={t.name}>{t.name}</div>
                <div className="text-[11px] mt-0.5 opacity-80">{t.count} finding{t.count === 1 ? '' : 's'}</div>
              </button>
            ))}
          </div>
        ))}
      </div>
    </div>
  )
}

// ── node-link graph ───────────────────────────────────────────────────────────
function GNodeCard({ data }: NodeProps) {
  const d = data as { label: string; kind: string; severity?: string; sub?: string }
  const tone = d.kind === 'finding' ? sevColor(d.severity || '')
    : d.kind === 'tactic' ? 'var(--accent)' : 'var(--gold)'
  const Icon = d.kind === 'finding' ? ShieldAlert : d.kind === 'tactic' ? LayoutGrid : ShieldCheck
  return (
    <div className="rounded-lg border-2 bg-panel px-2.5 py-1.5 shadow-sm flex items-center gap-2" style={{ borderColor: tone }}>
      <Handle type="target" position={Position.Left} style={{ opacity: 0 }} />
      <span className="h-5 w-5 rounded grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: tone }}><Icon size={12} /></span>
      <div className="min-w-0">
        <div className="text-[12px] font-bold text-ink whitespace-nowrap max-w-[150px] truncate">{d.label}</div>
        {d.sub && <div className="text-[10px] text-ink3">{d.sub}</div>}
      </div>
      <Handle type="source" position={Position.Right} style={{ opacity: 0 }} />
    </div>
  )
}
const nodeTypes = { m: GNodeCard }

function Graph({ cov }: { cov: MitreCoverage }) {
  const { nodes, edges } = useMemo(() => {
    const cols: Record<string, number> = { tactic: 0, technique: 1, finding: 2 }
    const colCount: Record<string, number> = { tactic: 0, technique: 0, finding: 0 }
    const rfNodes: Node[] = cov.graph.nodes.map((n: MitreGraphNode) => {
      const row = colCount[n.kind]++
      return {
        id: n.id, type: 'm',
        position: { x: cols[n.kind] * 280, y: row * 64 },
        data: { label: n.label, kind: n.kind, severity: n.severity,
                sub: n.kind === 'technique' ? `${n.count} finding${n.count === 1 ? '' : 's'}` : n.section },
      }
    })
    const rfEdges: Edge[] = cov.graph.edges.map((e, i) => ({
      id: `e${i}`, source: e.source, target: e.target,
      style: { stroke: 'var(--line)', strokeWidth: 1.2 },
      markerEnd: { type: MarkerType.ArrowClosed, color: 'var(--line)', width: 12, height: 12 },
    }))
    return { nodes: rfNodes, edges: rfEdges }
  }, [cov])

  if (!nodes.length) return <Empty icon={<Share2 size={24} />}>Nothing to graph in this scope.</Empty>
  return (
    <div className="rounded-xl border border-line overflow-hidden" style={{ height: 'calc(100vh - 320px)', minHeight: 420 }}>
      <ReactFlowProvider>
        <ReactFlow nodes={nodes} edges={edges} nodeTypes={nodeTypes} fitView
          fitViewOptions={{ padding: 0.15 }} nodesConnectable={false} edgesFocusable={false}
          minZoom={0.1} maxZoom={1.5} proOptions={{ hideAttribution: true }}>
          <Background gap={18} size={1} color="var(--line)" />
          <Controls showInteractive={false} />
        </ReactFlow>
      </ReactFlowProvider>
    </div>
  )
}

// ── findings panel for a selected technique ───────────────────────────────────
function TechPanel({ t, lens, onClose }: { t: MitreTechnique; lens: Lens; onClose: () => void }) {
  return (
    <Card className="p-4 flex flex-col gap-3">
      <div className="flex items-start gap-2">
        <div className="min-w-0 flex-1">
          <div className="font-mono text-xs font-bold text-ink">{t.id}</div>
          <div className="text-sm font-bold text-ink">{t.name}</div>
        </div>
        <button onClick={onClose} className="text-ink3 hover:text-ink" aria-label="Close"><X size={16} /></button>
      </div>
      <div className="flex flex-wrap gap-1.5">
        <Chip fg={sevColor(t.severity)} bg="var(--panel2)">{t.severity}</Chip>
        <Chip fg="var(--ink2)" bg="var(--panel2)">confidence: {t.confidence}</Chip>
        <Chip fg="var(--ink2)" bg="var(--panel2)">{t.controls.join(', ')}</Chip>
      </div>
      <p className="text-xs text-ink2">
        {lens === 'attack'
          ? 'These findings mean this ATT&CK technique is not mitigated. An attacker could use it against this estate.'
          : 'These findings are gaps in this D3FEND countermeasure. The defence it describes is not fully in place.'}
      </p>
      <div>
        <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1.5">
          Aligned findings <span className="font-normal">({t.findings.length})</span>
        </div>
        <div className="flex flex-col gap-1">
          {t.findings.map((f) => (
            <div key={f.check_id} className="flex items-center gap-2 rounded-lg border border-line px-2 py-1.5">
              <span className="h-2 w-2 rounded-full shrink-0" style={{ background: sevColor(f.severity) }} />
              <span className="font-mono text-[12px] font-bold text-ink">{f.check_id}</span>
              <span className="text-[11px] text-ink3 ml-auto">{f.section} · {f.control}</span>
            </div>
          ))}
        </div>
      </div>
    </Card>
  )
}

// ── the shared view ───────────────────────────────────────────────────────────
export function MitreView({ lens }: { lens: Lens }) {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  const { data, loading, error } = useFetch<MitreCoverage>(
    () => (lens === 'attack' ? api.attackCoverage(scope) : api.d3fendCoverage(scope)), [scope, lens])
  const [view, setView] = useState<'matrix' | 'graph'>('matrix')
  const [selected, setSelected] = useState<MitreTechnique | null>(null)

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  const title = lens === 'attack' ? 'MITRE ATT&CK' : 'MITRE D3FEND'
  const subtitle = lens === 'attack'
    ? 'The adversary techniques that your findings leave open, grouped by tactic. This is the attacker view.'
    : 'The defensive countermeasures that your findings show as gaps, grouped by defensive tactic. This is the defender view.'
  const unit = lens === 'attack' ? 'technique' : 'countermeasure'

  return (
    <div className="p-6 md:p-8 max-w-[1680px] mx-auto">
      <div className="mb-4 flex items-start gap-3 flex-wrap">
        <div className="flex-1 min-w-[260px]">
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
            {lens === 'attack' ? <ShieldAlert size={22} className="text-accent" /> : <ShieldCheck size={22} className="text-accent" />}
            {title}
          </h1>
          <p className="text-ink2 text-sm mt-1">{subtitle}</p>
        </div>
        <div className="flex items-center gap-1 rounded-lg border border-line p-0.5">
          {(['matrix', 'graph'] as const).map((v) => (
            <button key={v} onClick={() => setView(v)}
              className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-xs font-semibold transition-colors"
              style={view === v ? { background: 'var(--accentdim)', color: 'var(--accent)' } : { color: 'var(--ink2)' }}>
              {v === 'matrix' ? <LayoutGrid size={13} /> : <Share2 size={13} />}{v === 'matrix' ? 'Matrix' : 'Graph'}
            </button>
          ))}
        </div>
      </div>

      <div className="flex items-center gap-2 text-xs text-ink2 mb-4 flex-wrap">
        <span className="font-semibold">{isOrg ? 'Organization' : `Account ${scope}`}</span>
        <Chip fg="var(--accent)" bg="var(--panel2)">{data.stats.techniques_hit} {unit}{data.stats.techniques_hit === 1 ? '' : 's'} hit</Chip>
        <Chip fg="var(--ink2)" bg="var(--panel2)">{data.stats.tactics_hit} tactics</Chip>
        <Chip fg="var(--ink2)" bg="var(--panel2)">{data.stats.findings_aligned} findings aligned</Chip>
      </div>

      <div className={selected ? 'grid grid-cols-1 lg:grid-cols-[1fr_320px] gap-4' : ''}>
        <div className="min-w-0">
          {view === 'matrix'
            ? <Matrix cov={data} lens={lens} onSelect={setSelected} selected={selected?.id ?? null} />
            : <Graph cov={data} />}
        </div>
        {selected && (
          <div className="order-first lg:order-last">
            <TechPanel t={selected} lens={lens} onClose={() => setSelected(null)} />
          </div>
        )}
      </div>
    </div>
  )
}
