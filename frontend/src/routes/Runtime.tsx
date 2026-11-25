import { useMemo, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import {
  Radar, ShieldCheck, Globe, Gem, AlertTriangle, ArrowRight, Bug,
  Search, RotateCcw, Server, Swords, X,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, SevDot, Chip, StackBar } from '../components/ui'
import { nodeMeta } from '../lib/nodes'
import { sevColor } from '../lib/format'
import type {
  EdrCoverage, OrgEdrCoverage, RuntimeIncident, CoverageGap, CoverageCount,
  IncidentDetail, IncidentAttack,
} from '../api/types'

function fmtTime(t: string | number | null | undefined): string {
  if (t === null || t === undefined || t === '') return '—'
  const d = typeof t === 'number' ? new Date(t * 1000) : new Date(t)
  return isNaN(d.getTime()) ? String(t) : d.toISOString().replace('T', ' ').slice(0, 19) + 'Z'
}

// exposure rank (0..3) -> label + severity tone + icon (mirrors aws_edr.compute_coverage).
const EXPOSURE = [
  { label: 'Isolated', sev: 'LOW', icon: ShieldCheck },
  { label: 'Internet-reachable', sev: 'MEDIUM', icon: Globe },
  { label: 'Reaches crown data', sev: 'HIGH', icon: Gem },
  { label: 'Exposed and reaches crown data', sev: 'CRITICAL', icon: AlertTriangle },
]
// short column headers for the gap heatmap, in exposure-rank order
const EXP_COLS = [
  { label: 'Isolated', sev: 'LOW' },
  { label: 'Internet', sev: 'MEDIUM' },
  { label: 'Crown', sev: 'HIGH' },
  { label: 'Exp+Crown', sev: 'CRITICAL' },
]

function covTone(p: number | null): string {
  if (p === null) return 'var(--ink3)'
  return p >= 90 ? 'var(--low)' : p >= 60 ? 'var(--gold)' : 'var(--crit)'
}
const pctLabel = (c: CoverageCount): string => (c.pct === null ? '—' : `${Math.round(c.pct)}%`)

// backlog heat (gap counts are small, so the bands are tighter than the patch screen's)
type Heat = 'none' | 'warn' | 'hot'
const HEAT: Record<Heat, { bg: string; fg: string; ring: string }> = {
  none: { bg: 'var(--panel2)', fg: 'var(--ink3)', ring: 'transparent' },
  warn: { bg: 'var(--medbg)', fg: 'var(--med)', ring: 'var(--med)' },
  hot: { bg: 'var(--critbg)', fg: 'var(--crit)', ring: 'var(--crit)' },
}
const heat = (n: number): Heat => (n <= 0 ? 'none' : n === 1 ? 'warn' : 'hot')

// ── shared patch-style primitives ──────────────────────────────────────────────
function KpiTile({ label, value, tone }: { label: string; value: string | number; tone: string }) {
  return (
    <Card className="p-4">
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{value}</div>
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{label}</div>
    </Card>
  )
}

interface BarRow { label: string; value: number; display?: string; tone?: string }

// vertical single-measure bars (few categories — e.g. coverage by workload kind)
function VBars({ title, rows, empty }: { title: string; rows: BarRow[]; empty: string }) {
  const max = Math.max(1, ...rows.map((r) => r.value))
  const H = 150
  return (
    <Card className="p-5">
      <div className="text-sm font-bold text-ink mb-4">{title}</div>
      {rows.length === 0
        ? <Empty icon={<Server size={22} />}>{empty}</Empty>
        : (
          <div className="flex items-end gap-4 px-1" style={{ height: H + 34 }}>
            {rows.map((r) => (
              <div key={r.label} className="flex-1 flex flex-col items-center justify-end gap-1.5 min-w-0" title={`${r.label}: ${r.display ?? r.value}`}>
                <div className="text-xs font-bold tabular-nums text-ink2">{r.display ?? r.value}</div>
                <div className="w-full max-w-[72px] rounded-t-md" style={{ height: Math.max(3, Math.round((r.value / max) * H)), background: r.tone ?? 'var(--accent)' }} />
                <div className="text-[12px] text-ink3 text-center truncate w-full" title={r.label}>{r.label}</div>
              </div>
            ))}
          </div>
        )}
    </Card>
  )
}

// horizontal single-measure bars (many categories with long labels — e.g. accounts)
function HBars({ title, rows, empty }: { title: string; rows: BarRow[]; empty: string }) {
  const max = Math.max(1, ...rows.map((r) => r.value))
  return (
    <Card className="p-5">
      <div className="text-sm font-bold text-ink mb-4">{title}</div>
      {rows.length === 0
        ? <Empty icon={<ShieldCheck size={22} />}>{empty}</Empty>
        : (
          <div className="flex flex-col gap-2">
            {rows.map((r) => (
              <div key={r.label} className="flex items-center gap-3" title={`${r.label}: ${r.display ?? r.value}`}>
                <div className="w-28 shrink-0 font-mono text-[12px] text-ink2 truncate">{r.label}</div>
                <div className="flex-1 h-5 rounded overflow-hidden" style={{ background: 'var(--panel2)' }}>
                  <div className="h-full rounded" style={{ width: `${(r.value / max) * 100}%`, background: r.tone ?? 'var(--crit)' }} />
                </div>
                <div className="w-8 text-right text-xs font-bold tabular-nums text-ink2">{r.display ?? r.value}</div>
              </div>
            ))}
          </div>
        )}
    </Card>
  )
}

// coverage-gap heatmap: workload kind (rows) × exposure band (cols), cell = gap count
function GapHeatmap({ gaps }: { gaps: CoverageGap[] }) {
  const matrix = useMemo(() => {
    const m: Record<string, number[]> = {}
    for (const g of gaps) (m[g.kind] ??= [0, 0, 0, 0])[Math.max(0, Math.min(3, g.exposure_rank))]++
    return m
  }, [gaps])
  const kinds = useMemo(
    () => Object.keys(matrix).sort((a, b) => matrix[b].reduce((x, y) => x + y, 0) - matrix[a].reduce((x, y) => x + y, 0)),
    [matrix])
  return (
    <Card className="p-5">
      <div className="text-sm font-bold text-ink mb-4">Coverage gaps by workload &amp; exposure</div>
      {kinds.length === 0
        ? <Empty icon={<ShieldCheck size={22} />}>Every runtime-hostable workload reports to a sensor.</Empty>
        : (
          <>
            <div className="grid gap-1" style={{ gridTemplateColumns: 'minmax(96px,auto) repeat(4, minmax(0,1fr))' }}>
              {kinds.map((k) => {
                const M = nodeMeta(k)
                const Icon = M.icon
                return (
                  <div key={k} className="contents">
                    <div className="flex items-center gap-1.5 pr-2 text-xs font-semibold text-ink2 min-w-0" title={M.label}>
                      <Icon size={13} style={{ color: M.tone }} className="shrink-0" />
                      <span className="truncate">{M.label}</span>
                    </div>
                    {EXP_COLS.map((c, i) => {
                      const n = matrix[k][i]
                      const h = HEAT[heat(n)]
                      return (
                        <div key={i} title={`${M.label} · ${c.label} · ${n} gap${n === 1 ? '' : 's'}`}
                          className="grid place-items-center rounded-md h-10 text-sm font-bold tabular-nums"
                          style={{ background: h.bg, color: h.fg, boxShadow: `inset 0 0 0 1px ${h.ring}` }}>
                          {n}
                        </div>
                      )
                    })}
                  </div>
                )
              })}
              <div />
              {EXP_COLS.map((c, i) => (
                <div key={i} className="text-center text-[12px] font-mono pt-1 truncate" style={{ color: sevColor(c.sev) }} title={c.label}>{c.label}</div>
              ))}
            </div>
            <div className="flex items-center gap-4 mt-4 text-[12px] text-ink3">
              {([['none', '0'], ['warn', '1'], ['hot', '≥2']] as [Heat, string][]).map(([lvl, lbl]) => (
                <span key={lvl} className="inline-flex items-center gap-1.5">
                  <span className="h-3 w-3 rounded" style={{ background: HEAT[lvl].bg, boxShadow: `inset 0 0 0 1px ${HEAT[lvl].ring}` }} />
                  {lbl}
                </span>
              ))}
            </div>
          </>
        )}
    </Card>
  )
}

function CoverageRing({ monitored, total, p }: { monitored: number; total: number; p: number | null }) {
  const frac = p === null ? 0 : p / 100
  const R = 34, C = 2 * Math.PI * R
  return (
    <div className="relative h-24 w-24 shrink-0">
      <svg viewBox="0 0 80 80" className="h-24 w-24 -rotate-90">
        <circle cx="40" cy="40" r={R} fill="none" stroke="var(--panel2)" strokeWidth="8" />
        <circle cx="40" cy="40" r={R} fill="none" stroke={covTone(p)} strokeWidth="8" strokeLinecap="round"
          strokeDasharray={`${frac * C} ${C}`} />
      </svg>
      <div className="absolute inset-0 grid place-items-center">
        <div className="text-center leading-none">
          <div className="text-xl font-extrabold tabular-nums" style={{ color: covTone(p) }}>{p === null ? '—' : `${Math.round(p)}%`}</div>
          <div className="text-[11px] text-ink3 mt-0.5 tabular-nums">{monitored}/{total}</div>
        </div>
      </div>
    </div>
  )
}

// ── cards ───────────────────────────────────────────────────────────────────
type OrgAccount = CoverageCount & { account: string; gap_count: number }

function coverageState(c: CoverageCount): { label: string; fg: string; bg: string } {
  if (c.total === 0) return { label: 'No workloads', fg: 'var(--ink3)', bg: 'var(--panel2)' }
  if (c.pct === 100) return { label: 'Fully covered', fg: 'var(--low)', bg: 'var(--lowbg)' }
  if ((c.pct ?? 0) > 0) return { label: 'Partial', fg: 'var(--med)', bg: 'var(--medbg)' }
  return { label: 'Not monitored', fg: 'var(--crit)', bg: 'var(--critbg)' }
}

function AccountCard({ a }: { a: OrgAccount }) {
  const st = coverageState(a)
  const blind = a.total - a.monitored
  return (
    <Link to={`/runtime?scope=${a.account}`} className="block">
      <Card className="p-4 flex flex-col gap-3 hover:bg-panel2 transition-colors">
        <div className="flex items-center justify-between gap-2">
          <div className="font-mono text-sm font-bold text-ink truncate">{a.account}</div>
          <span className="shrink-0 rounded-full px-2 py-0.5 text-[12px] font-semibold" style={{ color: st.fg, background: st.bg }}>{st.label}</span>
        </div>
        <StackBar parts={[{ value: a.monitored, color: 'var(--low)' }, { value: blind, color: 'var(--crit)' }]} />
        <div className="flex items-center justify-between text-[12px] font-mono">
          <span className="text-ink3">{a.monitored}/{a.total} monitored</span>
          <span className="font-bold" style={{ color: covTone(a.pct) }}>{pctLabel(a)}</span>
          <span style={{ color: a.gap_count ? 'var(--crit)' : 'var(--ink3)' }}>{a.gap_count} gap{a.gap_count === 1 ? '' : 's'}</span>
        </div>
      </Card>
    </Link>
  )
}

function GapCard({ g }: { g: CoverageGap }) {
  const M = nodeMeta(g.kind)
  const Icon = M.icon
  const ex = EXPOSURE[Math.max(0, Math.min(3, g.exposure_rank))]
  return (
    <Card className="p-4 flex flex-col gap-3">
      <div className="flex items-start gap-3">
        <span className="h-8 w-8 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: M.tone }}><Icon size={15} /></span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-ink truncate">{g.label}</div>
          <div className="font-mono text-[12px] text-ink3 truncate">{g.node_id}</div>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[12px] font-semibold" style={{ color: sevColor(ex.sev), background: 'var(--panel2)' }}>
          <ex.icon size={11} /> {ex.label}
        </span>
        {g.reachable_from_internet && <Chip fg="var(--gold)" bg="var(--goldbg)">internet</Chip>}
        {g.reaches_crown && <Chip fg="var(--crit)" bg="var(--critbg)">crown</Chip>}
      </div>
    </Card>
  )
}

function AttackChips({ attack, max = 3 }: { attack?: IncidentAttack[]; max?: number }) {
  if (!attack || attack.length === 0) return null
  return (
    <div className="flex flex-wrap items-center gap-1">
      {attack.slice(0, max).map((a) => (
        <span key={a.technique_id} className="font-mono text-[11px] font-semibold rounded px-1.5 py-0.5"
          style={{ background: 'var(--accentdim)', color: 'var(--accent)' }}
          title={`${a.technique_name}${a.tactic_name ? ` · ${a.tactic_name}` : ''}`}>
          {a.technique_id}
        </span>
      ))}
      {attack.length > max && <span className="text-[11px] text-ink3">+{attack.length - max}</span>}
    </div>
  )
}

function IncidentCard({ i, onOpen }: { i: RuntimeIncident; onOpen: (id: string) => void }) {
  const band = (i.priority_band || i.band || 'LOW').toUpperCase()
  return (
    <button type="button" onClick={() => onOpen(i.detection_id)} className="text-left w-full">
      <Card className="p-4 flex flex-col gap-3 hover:bg-panel2 transition-colors">
        <div className="flex items-start justify-between gap-2">
          <div className="min-w-0">
            <div className="text-sm font-bold text-ink truncate">{i.title || i.type}</div>
            <div className="font-mono text-[12px] text-ink3 truncate">{i.source}{i.node_id ? ` · ${String(i.node_id).split('/').pop()}` : ''}</div>
          </div>
          <span className="shrink-0 inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[12px] font-semibold" style={{ color: sevColor(band), background: 'var(--panel2)' }}>
            <SevDot sev={band} /> {band}
          </span>
        </div>
        <AttackChips attack={i.attack} />
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-2 min-w-0">
            {i.reachable_from_internet && <Globe size={13} style={{ color: 'var(--gold)' }} aria-label="internet-reachable" />}
            {i.reaches_crown && <Gem size={13} style={{ color: 'var(--crit)' }} aria-label="reaches crown" />}
            {i.category_label && <span className="text-[12px] text-ink3 truncate">{i.category_label}</span>}
          </div>
          <span className="text-xs font-mono tabular-nums font-bold shrink-0" style={{ color: sevColor(band) }}>score {i.priority_score}</span>
        </div>
      </Card>
    </button>
  )
}

// ── incident detail drawer (ATT&CK + timeline + containment runbook) ───────────
function IncidentBody({ d }: { d: IncidentDetail }) {
  const band = (d.priority_band || d.band || 'LOW').toUpperCase()
  const tl = d.timeline
  return (
    <div className="flex flex-col gap-5">
      <div>
        <div className="flex items-center gap-2 flex-wrap">
          <span className="inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[12px] font-semibold" style={{ color: sevColor(band), background: 'var(--panel2)' }}><SevDot sev={band} /> {band}</span>
          <span className="text-[12px] text-ink3">{d.category_label}</span>
          <span className="font-mono text-[12px] text-ink3">score {d.priority_score}</span>
        </div>
        <h3 className="text-lg font-bold text-ink mt-2">{d.title || d.type}</h3>
        <div className="font-mono text-[12px] text-ink3 mt-1 break-all">{d.source} · {d.node_id}</div>
      </div>

      <div>
        <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-2 flex items-center gap-1.5"><Swords size={13} /> MITRE ATT&amp;CK</div>
        <div className="flex flex-wrap gap-1.5">
          {d.attack.length === 0
            ? <span className="text-xs text-ink3">No technique mapping for this detection.</span>
            : d.attack.map((a) => (
              <span key={a.technique_id} className="inline-flex items-center gap-1.5 rounded-lg border border-line px-2 py-1 text-xs">
                <span className="font-mono font-semibold" style={{ color: 'var(--accent)' }}>{a.technique_id}</span>
                <span className="text-ink2">{a.technique_name}</span>
                {a.tactic_name && <span className="text-[11px] text-ink3">· {a.tactic_name}</span>}
              </span>
            ))}
        </div>
      </div>

      <div>
        <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-2 flex items-center gap-1.5"><Radar size={13} /> Incident timeline</div>
        {tl.path.length > 0 && (
          <div className="mb-3">
            <div className="text-[12px] text-ink3 mb-1">Entry path{tl.from_internet ? ' · internet-reachable' : ''}{tl.reaches_crown ? ' · reaches crown data' : ''}</div>
            <div className="flex flex-wrap items-center gap-1">
              {tl.path.map((h, idx) => (
                <span key={idx} className="inline-flex items-center gap-1">
                  <span className="font-mono text-[12px] rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>{h.label}</span>
                  {idx < tl.path.length - 1 && <ArrowRight size={11} className="text-ink3" />}
                </span>
              ))}
            </div>
          </div>
        )}
        <div className="rounded-lg border border-line p-3 mb-2" style={{ background: 'var(--panel2)' }}>
          <div className="flex items-center gap-2"><SevDot sev={band} /><span className="text-sm font-semibold text-ink">{tl.detection.title}</span></div>
          <div className="font-mono text-[12px] text-ink3 mt-1">{tl.detection.source} · {fmtTime(tl.detection.time)}</div>
        </div>
        {tl.activity.length > 0
          ? (
            <div className="flex flex-col">
              <div className="text-[12px] text-ink3 mb-0.5">Control-plane activity on this resource</div>
              {tl.activity.map((a, idx) => (
                <div key={idx} className="flex items-center gap-2 text-[12px] font-mono py-1 border-t border-line/60">
                  <span className="text-ink3 w-36 shrink-0 truncate">{fmtTime(a.time)}</span>
                  <span className="text-ink2 flex-1 truncate">{a.event_name}</span>
                  {a.anomaly_signals && a.anomaly_signals.length > 0 && <AlertTriangle size={11} style={{ color: 'var(--high)' }} />}
                </div>
              ))}
            </div>
          )
          : <div className="text-[12px] text-ink3">No correlated CloudTrail activity. Grant cloudtrail:LookupEvents to fill this section.</div>}
        {tl.findings.length > 0 && (
          <div className="mt-3">
            <div className="text-[12px] text-ink3 mb-1">Related posture findings</div>
            <div className="flex flex-wrap gap-1">{tl.findings.map((f) => <Chip key={f} mono>{f}</Chip>)}</div>
          </div>
        )}
      </div>

      <div>
        <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-2 flex items-center gap-1.5"><ShieldCheck size={13} /> Containment runbook</div>
        <div className="flex flex-col gap-3">
          {d.containment.phases.map((ph) => (
            <div key={ph.phase} className="rounded-lg border border-line p-3">
              <div className="flex items-baseline gap-2 flex-wrap"><span className="text-sm font-bold text-ink">{ph.phase}</span><span className="text-[12px] text-ink3">{ph.goal}</span></div>
              <ol className="mt-2 flex flex-col gap-2">
                {ph.steps.map((s, idx) => (
                  <li key={idx}>
                    <div className="text-[14px] font-semibold text-ink2">{s.action}</div>
                    <div className="text-[13px] text-ink3">{s.detail}</div>
                    {s.cli && <code className="block mt-1 font-mono text-[12px] rounded px-2 py-1 overflow-x-auto whitespace-pre" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>{s.cli}</code>}
                  </li>
                ))}
              </ol>
            </div>
          ))}
        </div>
        <div className="text-[12px] text-ink3 mt-2 italic">{d.containment.note}</div>
      </div>
    </div>
  )
}

function IncidentDrawer({ scope, id, onClose }: { scope: string; id: string; onClose: () => void }) {
  const { data, loading, error } = useFetch<IncidentDetail>(() => api.incidentDetail(scope, id), [scope, id])
  return (
    <div className="fixed inset-0 z-40 flex" role="dialog" aria-modal="true">
      <div className="flex-1 bg-black/40" onClick={onClose} />
      <div className="w-full max-w-xl h-full overflow-y-auto border-l border-line shadow-xl" style={{ background: 'var(--panel)' }}>
        <div className="sticky top-0 z-10 px-5 py-3 flex items-center justify-between border-b border-line" style={{ background: 'var(--panel)' }}>
          <div className="text-sm font-bold text-ink">Incident detail</div>
          <button onClick={onClose} className="h-7 w-7 grid place-items-center rounded-md hover:bg-panel2 text-ink3" aria-label="Close"><X size={16} /></button>
        </div>
        <div className="p-5">
          {loading ? <Loader /> : error ? <ErrorNote msg={error} /> : data ? <IncidentBody d={data} /> : null}
        </div>
      </div>
    </div>
  )
}

function BannerStat({ icon, children, tone }: { icon: ReactNode; children: ReactNode; tone?: string }) {
  return <span className="inline-flex items-center gap-1" style={tone ? { color: tone } : undefined}>{icon}{children}</span>
}

// ── org roll-up ───────────────────────────────────────────────────────────────
function OrgRuntime({ data }: { data: OrgEdrCoverage }) {
  const o = data.overall
  const blind = o.total - o.monitored
  const gaps = data.accounts.reduce((a, x) => a + x.gap_count, 0)
  const [q, setQ] = useState('')
  const [state, setState] = useState('ALL')

  const blindRows: BarRow[] = data.accounts
    .map((a) => ({ label: a.account, value: a.total - a.monitored }))
    .filter((r) => r.value > 0)
    .sort((a, b) => b.value - a.value)

  const visible = data.accounts.filter((a) =>
    (state === 'ALL' || coverageState(a).label === state) && (!q || a.account.includes(q)))
  const dirty = q !== '' || state !== 'ALL'

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-ink3">
        <span><b className="text-ink2 tabular-nums">{data.accounts.length}</b> accounts</span>
        <BannerStat icon={<ShieldCheck size={12} />} tone="var(--low)">{o.monitored}/{o.total} workloads monitored</BannerStat>
        <BannerStat icon={<AlertTriangle size={12} />} tone="var(--crit)">{blind} not monitored</BannerStat>
        <BannerStat icon={<Radar size={12} />} tone={gaps ? 'var(--crit)' : 'var(--ink3)'}>{gaps} exposure gaps</BannerStat>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3">
        <KpiTile label="Monitored" value={o.monitored} tone="var(--low)" />
        <KpiTile label="Not monitored" value={blind} tone={blind ? 'var(--crit)' : 'var(--ink)'} />
        <KpiTile label="Fleet coverage" value={pctLabel(o)} tone={covTone(o.pct)} />
        <KpiTile label="Exposure gaps" value={gaps} tone={gaps ? 'var(--crit)' : 'var(--ink)'} />
        <KpiTile label="Accounts" value={data.accounts.length} tone="var(--ink)" />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <Card className="p-5 flex items-center gap-5">
          <CoverageRing monitored={o.monitored} total={o.total} p={o.pct} />
          <div>
            <div className="text-base font-bold text-ink">Fleet runtime coverage</div>
            <p className="text-sm text-ink2 mt-1 max-w-sm">{o.monitored} of {o.total} workloads across the org report to a runtime sensor. The rest are not monitored at runtime. An attacker's actions there are not seen.</p>
          </div>
        </Card>
        <HBars title="Unmonitored workloads by account" rows={blindRows} empty="Every workload reports to a sensor." />
      </div>

      <Card className="p-3 flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[180px]">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search account…"
            className="w-full rounded-lg border border-line bg-panel2 pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 focus:outline-none focus:border-accent" />
        </div>
        <select value={state} onChange={(e) => setState(e.target.value)}
          className="rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm text-ink2 focus:outline-none focus:border-accent">
          {['ALL', 'Fully covered', 'Partial', 'Not monitored', 'No workloads'].map((s) => <option key={s} value={s}>{s === 'ALL' ? 'All states' : s}</option>)}
        </select>
        {dirty && (
          <button onClick={() => { setQ(''); setState('ALL') }} className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2">
            <RotateCcw size={13} /> Reset
          </button>
        )}
      </Card>

      {visible.length === 0
        ? <Card className="p-4"><Empty icon={<Radar size={22} />}>No accounts match these filters.</Empty></Card>
        : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {visible.map((a) => <AccountCard key={a.account} a={a} />)}
          </div>
        )}
    </div>
  )
}

// ── per-account ───────────────────────────────────────────────────────────────
type Lane = 'gaps' | 'detections' | 'malware'

function AccountRuntime({ scope, cov, incidents, malware }: { scope: string; cov: EdrCoverage; incidents: RuntimeIncident[]; malware: RuntimeIncident[] }) {
  const o = cov.overall
  const blind = o.total - o.monitored
  const [lane, setLane] = useState<Lane>('gaps')
  const [q, setQ] = useState('')
  const [exp, setExp] = useState('ALL')
  const [openId, setOpenId] = useState<string | null>(null)

  const kindRows: BarRow[] = Object.entries(cov.per_kind)
    .filter(([, v]) => v.total > 0)
    .map(([k, v]) => ({ label: nodeMeta(k).label, value: v.pct ?? 0, display: pctLabel(v), tone: covTone(v.pct) }))

  const ql = q.toLowerCase()
  const fgaps = cov.gaps.filter((g) =>
    (exp === 'ALL' || String(g.exposure_rank) === exp)
    && (!q || g.label.toLowerCase().includes(ql) || g.node_id.toLowerCase().includes(ql)))
  const matchInc = (i: RuntimeIncident) => !q
    || (i.title || i.type).toLowerCase().includes(ql) || i.source.toLowerCase().includes(ql)
    || String(i.node_id ?? '').toLowerCase().includes(ql)
  const finc = incidents.filter(matchInc)
  const fmal = malware.filter(matchInc)
  const dirty = q !== '' || exp !== 'ALL'

  const TABS: { key: Lane; label: string; count: number }[] = [
    { key: 'gaps', label: 'Coverage gaps', count: cov.gaps.length },
    { key: 'detections', label: 'Detections', count: incidents.length },
    { key: 'malware', label: 'Malware', count: malware.length },
  ]

  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-ink3">
        <BannerStat icon={<ShieldCheck size={12} />} tone="var(--low)">{o.monitored}/{o.total} monitored</BannerStat>
        <BannerStat icon={<AlertTriangle size={12} />} tone={blind ? 'var(--crit)' : 'var(--ink3)'}>{blind} not monitored</BannerStat>
        <BannerStat icon={<Radar size={12} />} tone={incidents.length ? 'var(--high)' : 'var(--ink3)'}>{incidents.length} detections</BannerStat>
        <BannerStat icon={<Bug size={12} />} tone={malware.length ? 'var(--crit)' : 'var(--ink3)'}>{malware.length} malware</BannerStat>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
        <KpiTile label="Monitored" value={o.monitored} tone="var(--low)" />
        <KpiTile label="Not monitored" value={blind} tone={blind ? 'var(--crit)' : 'var(--ink)'} />
        <KpiTile label="Coverage" value={pctLabel(o)} tone={covTone(o.pct)} />
        <KpiTile label="Gaps" value={cov.gaps.length} tone={cov.gaps.length ? 'var(--crit)' : 'var(--ink)'} />
        <KpiTile label="Detections" value={incidents.length} tone={incidents.length ? 'var(--high)' : 'var(--ink)'} />
        <KpiTile label="Malware" value={malware.length} tone={malware.length ? 'var(--crit)' : 'var(--ink)'} />
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <VBars title="Runtime coverage by workload kind" rows={kindRows} empty="No runtime-hostable workloads in this account." />
        <GapHeatmap gaps={cov.gaps} />
      </div>

      <div className="flex flex-wrap gap-1.5">
        {TABS.map((t) => {
          const on = lane === t.key
          return (
            <button key={t.key} onClick={() => { setLane(t.key); setExp('ALL') }}
              className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-semibold transition-colors ${on ? 'bg-accentdim text-accent' : 'text-ink2 hover:bg-panel2'}`}>
              {t.label}
              <span className="text-[12px] font-mono tabular-nums rounded-full px-1.5 py-0.5" style={{ background: on ? 'var(--panel)' : 'var(--panel2)', color: 'var(--ink3)' }}>{t.count}</span>
            </button>
          )
        })}
      </div>

      <Card className="p-3 flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[180px]">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search workload, source, or id…"
            className="w-full rounded-lg border border-line bg-panel2 pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 focus:outline-none focus:border-accent" />
        </div>
        {lane === 'gaps' && (
          <select value={exp} onChange={(e) => setExp(e.target.value)}
            className="rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm text-ink2 focus:outline-none focus:border-accent">
            <option value="ALL">All exposure</option>
            {EXPOSURE.map((e, i) => <option key={i} value={String(i)}>{e.label}</option>)}
          </select>
        )}
        {dirty && (
          <button onClick={() => { setQ(''); setExp('ALL') }} className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2">
            <RotateCcw size={13} /> Reset
          </button>
        )}
      </Card>

      {lane === 'gaps' && (fgaps.length === 0
        ? <Card className="p-4"><Empty icon={<ShieldCheck size={22} />}>{cov.gaps.length ? 'No gaps match these filters.' : 'Every runtime-hostable workload reports to a sensor.'}</Empty></Card>
        : <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">{fgaps.map((g) => <GapCard key={g.node_id} g={g} />)}</div>)}

      {lane === 'detections' && (finc.length === 0
        ? <Card className="p-4"><Empty icon={<Radar size={22} />}>{incidents.length ? 'No detections match these filters.' : 'No runtime incidents on reachable workloads.'}</Empty></Card>
        : <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">{finc.map((i) => <IncidentCard key={i.detection_id} i={i} onOpen={setOpenId} />)}</div>)}

      {lane === 'malware' && (fmal.length === 0
        ? <Card className="p-4"><Empty icon={<Bug size={22} />}>{malware.length ? 'No malware matches these filters.' : 'No malware on reachable resources.'}</Empty></Card>
        : <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">{fmal.map((i) => <IncidentCard key={i.detection_id} i={i} onOpen={setOpenId} />)}</div>)}

      {openId && <IncidentDrawer scope={scope} id={openId} onClose={() => setOpenId(null)} />}
    </div>
  )
}

interface RtData { org: OrgEdrCoverage | null; cov: EdrCoverage | null; inc: RuntimeIncident[]; mal: RuntimeIncident[] }

export function Runtime() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const { data, loading, error } = useFetch<RtData>(
    (): Promise<RtData> => org
      ? api.orgEdrCoverage().then((d) => ({ org: d, cov: null, inc: [], mal: [] }))
      : Promise.all([api.edrCoverage(scope), api.runtimeIncidents(scope), api.malwareIncidents(scope)])
          .then(([cov, inc, mal]) => ({ org: null, cov, inc, mal })),
    [scope])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Radar size={22} className="text-accent" /> Runtime
        </h1>
        <p className="text-ink2 text-sm mt-1">Data from your existing runtime sensor (CrowdStrike / Falco / GuardDuty-Runtime / OCSF), matched to the attack-path graph. It shows which workloads the sensor monitors, which it does not monitor, and any live detection on a reachable host. MonitorCloud reads data from your sensor. It never runs one. <Link to="/query" className="text-accent font-semibold inline-flex items-center gap-0.5">Query the gaps <ArrowRight size={12} /></Link></p>
      </div>
      {data.org
        ? <OrgRuntime data={data.org} />
        : data.cov && <AccountRuntime scope={scope} cov={data.cov} incidents={data.inc} malware={data.mal} />}
    </div>
  )
}
