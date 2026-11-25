import { useState } from 'react'
import { Link } from 'react-router'
import {
  GitMerge, Plus, Pencil, Trash2, X, Save, Layers, ShieldAlert, Clock, Boxes,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import { relTime } from '../lib/format'
import type { CorrelationRule, CorrelatedCases, CorrelatedCase, CorrelationMatchClause } from '../api/types'

// stable per-row key so a mid-list delete never reuses a DOM node across logical rows
// (which left uncontrolled defaultValue inputs showing the previous row's stale text).
let _rowKeySeq = 0
const nextRowKey = () => `r${++_rowKeySeq}`

const STRING_FIELDS = ['source', 'type', 'band', 'node_kind', 'mapping_status', 'priority_band']
const BOOL_FIELDS = ['on_attack_path', 'reaches_crown', 'hits_crown', 'reachable_from_internet']
const STRING_OPS = ['eq', 'neq', 'in', 'glob']
const BOOL_OPS = ['is_true', 'is_false']
const GROUP_KEYS = ['node_key', 'node_id', 'account', 'source']
const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
const isBool = (f: string) => BOOL_FIELDS.includes(f)

const SEV_TONE: Record<string, string> = {
  CRITICAL: 'var(--crit)', HIGH: 'var(--high)', MEDIUM: 'var(--med)', LOW: 'var(--low)',
}
const sevTone = (s: string) => SEV_TONE[s?.toUpperCase?.()] ?? 'var(--ink3)'

interface Loaded { rules: CorrelationRule[]; cases: CorrelatedCases }

// ── a correlated case ─────────────────────────────────────────────────────────
function CaseCard({ c, org }: { c: CorrelatedCase; org: boolean }) {
  return (
    <Card className="p-4 flex flex-col gap-2">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-sm font-bold text-ink truncate flex items-center gap-1.5">
            <Layers size={14} style={{ color: sevTone(c.severity) }} className="shrink-0" />
            {c.rule_name}
          </div>
          <div className="font-mono text-[12px] text-ink3 truncate">
            {c.node_kind ? `${c.node_kind} · ` : ''}{c.entity}{org && c.account ? ` · ${c.account}` : ''}
          </div>
        </div>
        <span className="shrink-0 rounded-full px-2 py-0.5 text-[12px] font-bold uppercase tracking-wide"
              style={{ color: sevTone(c.severity), background: 'var(--panel2)' }}>{c.severity}</span>
      </div>
      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        <span className="inline-flex items-center gap-1 text-ink2"><Boxes size={12} />{c.detection_count} detections</span>
        <span className="inline-flex items-center gap-1" style={{ color: c.sources_count > 1 ? 'var(--high)' : 'var(--ink3)' }}>
          <ShieldAlert size={12} />{c.sources_count} source{c.sources_count === 1 ? '' : 's'}
        </span>
        <span className="inline-flex items-center gap-1 text-ink3 ml-auto"><Clock size={12} />{relTime(c.last_epoch)}</span>
      </div>
      <div className="flex flex-wrap gap-1">{c.distinct_sources.map((s) => <Chip key={s} mono>{s}</Chip>)}</div>
      <details className="text-xs">
        <summary className="cursor-pointer text-ink3 hover:text-ink2">correlated detections</summary>
        <div className="mt-1.5 flex flex-col divide-y divide-line/60">
          {c.detections.map((d) => (
            <div key={d.id} className="py-1 flex items-center gap-2">
              <Chip mono>{d.source}</Chip>
              <span className="text-ink2 truncate flex-1">{d.title || d.type}</span>
              <span className="text-[12px] text-ink3 font-mono">{relTime(d.last_seen_epoch)}</span>
            </div>
          ))}
        </div>
      </details>
    </Card>
  )
}

// ── rule builder ────────────────────────────────────────────────────────────────
function Builder({ initial, onCancel, onSave, busy, error }: {
  initial: CorrelationRule | null; onCancel: () => void
  onSave: (d: Partial<CorrelationRule>) => void; busy: boolean; error: string | null
}) {
  const [name, setName] = useState(initial?.name ?? '')
  const [description, setDescription] = useState(initial?.description ?? '')
  const [severity, setSeverity] = useState<string>(initial?.severity ?? 'HIGH')
  const [windowMin, setWindowMin] = useState(String(Math.round((initial?.window_seconds ?? 3600) / 60)))
  const [groupBy, setGroupBy] = useState<string>(initial?.group_by ?? 'node_key')
  const [minCount, setMinCount] = useState(String(initial?.min_count ?? 2))
  const [minSources, setMinSources] = useState(String(initial?.min_distinct_sources ?? 1))
  const [op, setOp] = useState<'and' | 'or'>(initial?.match?.op ?? 'and')
  const [clauses, setClauses] = useState<(CorrelationMatchClause & { _k: string })[]>(
    initial?.match?.clauses?.length ? initial.match.clauses.map((c) => ({ ...c, _k: nextRowKey() }))
      : [{ field: 'band', op: 'in', value: ['Critical', 'High'], _k: nextRowKey() }])

  const setCl = (i: number, patch: Partial<CorrelationMatchClause>) =>
    setClauses((cs) => cs.map((c, j) => j === i ? { ...c, ...patch } : c))

  const submit = () => onSave({
    name, description, severity: severity as CorrelationRule['severity'],
    window_seconds: Math.max(60, (parseInt(windowMin, 10) || 60) * 60),
    group_by: groupBy as CorrelationRule['group_by'],
    min_count: parseInt(minCount, 10) || 2,
    min_distinct_sources: parseInt(minSources, 10) || 1,
    match: {
      op, clauses: clauses.map((c) => isBool(c.field)
        ? { field: c.field, op: c.op }
        : c.op === 'in'
          ? { field: c.field, op: 'in', value: Array.isArray(c.value) ? c.value : String(c.value ?? '').split(/[\s,]+/).filter(Boolean) }
          : { field: c.field, op: c.op, value: String(c.value ?? '') }),
    },
  })

  const field = 'rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm text-ink placeholder:text-ink3 focus:outline-none focus:border-accent'
  const valueText = (c: CorrelationMatchClause) => Array.isArray(c.value) ? c.value.join(' ') : (c.value ?? '')
  return (
    <Card className="p-4 flex flex-col gap-3 mb-4">
      <div className="flex items-center justify-between">
        <div className="text-sm font-bold text-ink">{initial ? 'Edit rule' : 'New correlation rule'}</div>
        <button onClick={onCancel} className="h-7 w-7 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2"><X size={14} /></button>
      </div>
      <input className={`${field} w-full`} placeholder="Rule name (e.g. multi-source on one workload)" value={name} onChange={(e) => setName(e.target.value)} />
      <input className={`${field} w-full`} placeholder="Description (optional)" value={description} onChange={(e) => setDescription(e.target.value)} />

      <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
        <label className="text-[12px] text-ink3 flex flex-col gap-1">Severity
          <select className={field} value={severity} onChange={(e) => setSeverity(e.target.value)}>{SEVERITIES.map((s) => <option key={s}>{s}</option>)}</select></label>
        <label className="text-[12px] text-ink3 flex flex-col gap-1">Window (min)
          <input className={field} type="number" min={1} value={windowMin} onChange={(e) => setWindowMin(e.target.value)} /></label>
        <label className="text-[12px] text-ink3 flex flex-col gap-1">Group by
          <select className={field} value={groupBy} onChange={(e) => setGroupBy(e.target.value)}>{GROUP_KEYS.map((g) => <option key={g}>{g}</option>)}</select></label>
        <label className="text-[12px] text-ink3 flex flex-col gap-1">Min detections
          <input className={field} type="number" min={1} value={minCount} onChange={(e) => setMinCount(e.target.value)} /></label>
        <label className="text-[12px] text-ink3 flex flex-col gap-1">Min sources
          <input className={field} type="number" min={1} value={minSources} onChange={(e) => setMinSources(e.target.value)} /></label>
      </div>

      <div className="flex items-center gap-2 text-[12px] font-bold uppercase tracking-wide text-ink3">
        Match <select className={field} value={op} onChange={(e) => setOp(e.target.value as 'and' | 'or')}><option value="and">all of</option><option value="or">any of</option></select>
      </div>
      <div className="flex flex-col gap-2">
        {clauses.map((c, i) => (
          <div key={c._k} className="flex items-center gap-2 flex-wrap">
            <select className={field} value={c.field} onChange={(e) => {
              const f = e.target.value
              setCl(i, { field: f, op: isBool(f) ? 'is_true' : 'eq', value: isBool(f) ? undefined : '' })
            }}>
              {STRING_FIELDS.map((f) => <option key={f}>{f}</option>)}
              {BOOL_FIELDS.map((f) => <option key={f}>{f}</option>)}
            </select>
            <select className={field} value={c.op} onChange={(e) => setCl(i, { op: e.target.value })}>
              {(isBool(c.field) ? BOOL_OPS : STRING_OPS).map((o) => <option key={o}>{o}</option>)}
            </select>
            {!isBool(c.field) && (
              <input className={`${field} flex-1 min-w-[140px]`} placeholder={c.op === 'in' ? 'values (space-separated)' : 'value'}
                defaultValue={valueText(c)} onChange={(e) => setCl(i, { value: e.target.value })} />
            )}
            <button onClick={() => setClauses((cs) => cs.filter((_, j) => j !== i))}
              className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2 shrink-0"><Trash2 size={13} /></button>
          </div>
        ))}
        <button onClick={() => setClauses((cs) => [...cs, { field: 'source', op: 'eq', value: '', _k: nextRowKey() }])}
          className="inline-flex items-center gap-1.5 rounded-lg border border-dashed border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2 self-start"><Plus size={14} /> Add condition</button>
      </div>

      {error && <div className="text-xs" style={{ color: 'var(--crit)' }}>{error}</div>}
      <div className="flex items-center gap-2">
        <button onClick={submit} disabled={busy || !name.trim()}
          className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-semibold text-white disabled:opacity-50" style={{ background: 'var(--accent)' }}>
          <Save size={14} /> {busy ? 'Saving…' : 'Save rule'}
        </button>
        <button onClick={onCancel} className="rounded-lg border border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2">Cancel</button>
      </div>
    </Card>
  )
}

export function Correlation() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const [nonce, setNonce] = useState(0)
  const [editing, setEditing] = useState<CorrelationRule | null | undefined>(undefined)
  const [busy, setBusy] = useState(false)
  const [formErr, setFormErr] = useState<string | null>(null)

  const { data, loading, error } = useFetch<Loaded>(async () => {
    const [rules, cases] = await Promise.all([
      api.listCorrelationRules(),
      org ? api.orgCorrelated() : api.accountCorrelated(scope),
    ])
    return { rules, cases }
  }, [scope, nonce])

  const reload = () => setNonce((n) => n + 1)
  const save = async (body: Partial<CorrelationRule>) => {
    setBusy(true); setFormErr(null)
    try {
      if (editing) await api.updateCorrelationRule(editing.id, body)
      else await api.createCorrelationRule(body)
      setEditing(undefined); reload()
    } catch (e) { setFormErr(String((e as Error)?.message ?? e)) }
    finally { setBusy(false) }
  }
  const del = async (id: string) => {
    if (!window.confirm('Delete this correlation rule? This cannot be undone.')) return
    try { await api.deleteCorrelationRule(id); reload() } catch { /* surfaced on reload */ }
  }

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />

  const rules = data?.rules ?? []
  const cases = data?.cases?.cases ?? []

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5 flex items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
            <GitMerge size={22} className="text-accent" /> Correlation
          </h1>
          <p className="text-ink2 text-sm mt-1">
            SIEM-style correlation of the detections in your {org ? 'estate' : `account ${scope}`}. Write
            rules that group several detections on the same entity within a time window into one
            <b> case</b>. A case can show a problem across sources that the per-detection <Link to="/runtime" className="text-accent font-semibold">Runtime</Link> view
            can miss. Cases are calculated when you open this page. They are for display only and never change the posture score.
          </p>
        </div>
        {editing === undefined && (
          <button onClick={() => { setEditing(null); setFormErr(null) }}
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm font-semibold text-white shrink-0" style={{ background: 'var(--accent)' }}>
            <Plus size={15} /> New rule
          </button>
        )}
      </div>

      {editing !== undefined && (
        <Builder initial={editing} busy={busy} error={formErr} onCancel={() => setEditing(undefined)} onSave={save} />
      )}

      <div className="flex flex-wrap gap-2 mb-4">
        {([
          [cases.length, 'Cases', cases.length ? 'var(--high)' : 'var(--ok)'],
          [cases.filter((c) => c.sources_count > 1).length, 'Multi-source', cases.some((c) => c.sources_count > 1) ? 'var(--crit)' : 'var(--ink)'],
          [rules.filter((r) => r.enabled).length, 'Active rules', 'var(--ink)'],
        ] as [number, string, string][]).map(([n, l, tone]) => (
          <div key={l} className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[96px]">
            <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{n}</div>
            <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{l}</div>
          </div>
        ))}
      </div>

      <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-2">
        Correlated cases {cases.length ? `(${cases.length})` : ''}
      </div>
      {cases.length === 0
        ? <Card className="p-4 mb-5"><Empty icon={<Layers size={22} />}>No correlated cases. {rules.length ? 'No group of detections matches your rules now.' : 'Create a rule to start grouping detections into cases.'}</Empty></Card>
        : <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-3 mb-6">{cases.map((c, i) => <CaseCard key={`${c.rule_id}:${c.entity}:${i}`} c={c} org={org} />)}</div>}

      <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-2">Rules {rules.length ? `(${rules.length})` : ''}</div>
      {rules.length === 0
        ? <Card className="p-4"><Empty icon={<GitMerge size={22} />}>No correlation rules yet. An admin can create one. Everyone in the workspace sees the cases it creates.</Empty></Card>
        : (
          <div className="flex flex-col gap-2">
            {rules.map((r) => (
              <Card key={r.id} className="p-3 flex items-center gap-3">
                <span className="rounded-full px-2 py-0.5 text-[12px] font-bold uppercase tracking-wide shrink-0"
                      style={{ color: sevTone(r.severity), background: 'var(--panel2)' }}>{r.severity}</span>
                <div className="min-w-0 flex-1">
                  <div className="text-sm font-semibold text-ink truncate flex items-center gap-1.5">
                    {r.name}{!r.enabled && <span className="text-[11px] text-ink3 uppercase">disabled</span>}
                  </div>
                  <div className="text-[12px] text-ink3">
                    ≥{r.min_count} detections · ≥{r.min_distinct_sources} source{r.min_distinct_sources === 1 ? '' : 's'} · per {r.group_by} · within {Math.round(r.window_seconds / 60)}m · {r.match.op === 'and' ? 'all' : 'any'} of {r.match.clauses.length} condition{r.match.clauses.length === 1 ? '' : 's'}
                  </div>
                </div>
                <button onClick={() => { setEditing(r); setFormErr(null) }} className="h-7 w-7 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2"><Pencil size={13} /></button>
                <button onClick={() => del(r.id)} className="h-7 w-7 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2"><Trash2 size={13} /></button>
              </Card>
            ))}
          </div>
        )}
    </div>
  )
}
