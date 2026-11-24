import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import {
  ListChecks, Plus, Pencil, Trash2, X, CircleCheck, CircleAlert, AlertTriangle, Save, ArrowRight,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import type { CustomFramework, CustomFrameworkScorecard, CustomFrameworkControl } from '../api/types'

interface Loaded { defs: CustomFramework[]; cards: Record<string, CustomFrameworkScorecard> }

const toList = (s: string): string[] =>
  s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)

function rateTone(r: number | null): string {
  if (r == null) return 'var(--ink3)'
  if (r >= 90) return 'var(--low)'
  if (r >= 70) return 'var(--med)'
  return 'var(--crit)'
}

// ── one framework: its scorecard + definition + admin actions ───────────────────
function FrameworkCard({ def, card, onEdit, onDelete }: {
  def: CustomFramework; card?: CustomFrameworkScorecard; onEdit: () => void; onDelete: () => void
}) {
  const rate = card?.pass_rate ?? null
  const failed = card?.failed_detail ?? []
  return (
    <Card className="p-4 flex flex-col gap-3">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-sm font-bold text-ink truncate flex items-center gap-1.5">
            <ListChecks size={15} className="text-accent shrink-0" />
            {def.name}{def.version ? <span className="text-ink3 font-normal">v{def.version}</span> : null}
          </div>
          {def.description && <div className="text-xs text-ink3 mt-0.5 line-clamp-2">{def.description}</div>}
        </div>
        <div className="flex items-center gap-1 shrink-0">
          <button onClick={onEdit} title="Edit framework"
            className="h-7 w-7 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2"><Pencil size={13} /></button>
          <button onClick={onDelete} title="Delete framework"
            className="h-7 w-7 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2"><Trash2 size={13} /></button>
        </div>
      </div>

      {card ? (
        <>
          <div className="flex items-center gap-3">
            <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: rateTone(rate) }}>
              {rate == null ? 'n/a' : `${rate}%`}
            </div>
            <div className="flex-1">
              <div className="h-2 rounded-full overflow-hidden" style={{ background: 'var(--panel2)' }}>
                <div className="h-full rounded-full" style={{ width: `${rate ?? 0}%`, background: rateTone(rate) }} />
              </div>
              <div className="text-[12px] text-ink3 mt-1 tabular-nums">
                {card.controls_passed}/{card.controls_total} controls passing
                {card.controls_not_evaluated ? ` · ${card.controls_not_evaluated} not evaluated` : ''}
                {card.unmapped_controls ? ` · ${card.unmapped_controls} unmapped` : ''}
              </div>
            </div>
          </div>
          {failed.length > 0 && (
            <div className="flex flex-col gap-1">
              <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 flex items-center gap-1"><CircleAlert size={12} style={{ color: 'var(--crit)' }} /> Failing controls</div>
              {failed.map((f) => (
                <div key={f.id} className="text-xs text-ink2 flex items-center gap-1.5">
                  <span className="font-mono text-[12px] text-ink3">{f.id}</span> {f.title}
                  <span className="ml-auto flex flex-wrap gap-1">{f.failing.map((cid) => <Chip key={cid} mono>{cid}</Chip>)}</span>
                </div>
              ))}
            </div>
          )}
          {failed.length === 0 && card.controls_total > 0 && (
            <div className="text-xs inline-flex items-center gap-1" style={{ color: 'var(--low)' }}><CircleCheck size={13} /> All controls passing</div>
          )}
        </>
      ) : <div className="text-xs text-ink3">No scorecard in this scope.</div>}

      {(def.warnings?.length ?? 0) > 0 && (
        <div className="text-[12px] rounded-lg px-2 py-1.5 flex flex-col gap-0.5" style={{ background: 'var(--medbg)', color: 'var(--med)' }}>
          {def.warnings!.map((w, i) => <div key={i} className="flex items-start gap-1"><AlertTriangle size={11} className="mt-0.5 shrink-0" />{w}</div>)}
        </div>
      )}

      <Link to={`/frameworks/detail?id=${encodeURIComponent(def.id)}`} className="text-xs font-semibold text-accent hover:underline inline-flex items-center gap-1 self-start">
        Controls, failing resources, fixes and export <ArrowRight size={12} />
      </Link>

      <details className="text-xs">
        <summary className="cursor-pointer text-ink3 hover:text-ink2">{def.controls.length} control{def.controls.length === 1 ? '' : 's'}</summary>
        <div className="mt-2 flex flex-col divide-y divide-line/60">
          {def.controls.map((c) => (
            <div key={c.id} className="py-1.5">
              <div className="text-ink2"><span className="font-mono text-[12px] text-ink3">{c.id}</span> {c.title}</div>
              <div className="flex flex-wrap gap-1 mt-0.5">
                {c.check_ids.map((x) => <Chip key={`chk:${x}`} mono>{x}</Chip>)}
                {c.control_ids.map((x) => <Chip key={`ctl:${x}`} mono>CONTROL-{x}</Chip>)}
              </div>
            </div>
          ))}
        </div>
      </details>
    </Card>
  )
}

// ── create / edit builder form ──────────────────────────────────────────────────
// stable per-row key (see Correlation.tsx) so a mid-list delete doesn't leave uncontrolled
// inputs showing the previous control's stale check-ids.
let _rowKeySeq = 0
const nextRowKey = () => `r${++_rowKeySeq}`
type ControlRow = CustomFrameworkControl & { _k: string }
const emptyControl = (): ControlRow => ({ id: '', title: '', requirement: '', check_ids: [], control_ids: [], _k: nextRowKey() })

function Builder({ initial, onCancel, onSave, busy, error }: {
  initial: CustomFramework | null; onCancel: () => void
  onSave: (d: Partial<CustomFramework>) => void; busy: boolean; error: string | null
}) {
  const [name, setName] = useState(initial?.name ?? '')
  const [version, setVersion] = useState(initial?.version ?? '')
  const [description, setDescription] = useState(initial?.description ?? '')
  const [controls, setControls] = useState<ControlRow[]>(
    initial ? initial.controls.map((c) => ({ ...c, _k: nextRowKey() })) : [emptyControl()])

  const setC = (i: number, patch: Partial<CustomFrameworkControl>) =>
    setControls((cs) => cs.map((c, j) => j === i ? { ...c, ...patch } : c))

  const submit = () => onSave({
    name, version, description,
    controls: controls.filter((c) => c.title.trim()).map((c) => ({
      id: c.id || undefined, title: c.title, requirement: c.requirement,
      check_ids: c.check_ids, control_ids: c.control_ids,
    })) as CustomFrameworkControl[],
  })

  const field = 'w-full rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm text-ink placeholder:text-ink3 focus:outline-none focus:border-accent'
  return (
    <Card className="p-4 flex flex-col gap-3 mb-4" >
      <div className="flex items-center justify-between">
        <div className="text-sm font-bold text-ink">{initial ? 'Edit framework' : 'New framework'}</div>
        <button onClick={onCancel} className="h-7 w-7 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2"><X size={14} /></button>
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-[1fr_140px] gap-2">
        <input className={field} placeholder="Framework name (e.g. ACME Baseline)" value={name} onChange={(e) => setName(e.target.value)} />
        <input className={field} placeholder="Version" value={version} onChange={(e) => setVersion(e.target.value)} />
      </div>
      <input className={field} placeholder="Description (optional)" value={description} onChange={(e) => setDescription(e.target.value)} />

      <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mt-1">Controls</div>
      <div className="flex flex-col gap-2">
        {controls.map((c, i) => (
          <div key={c._k} className="rounded-lg border border-line p-2.5 flex flex-col gap-2" style={{ background: 'var(--panel2)' }}>
            <div className="flex items-center gap-2">
              <input className={field} placeholder="Control title (e.g. No public buckets)" value={c.title} onChange={(e) => setC(i, { title: e.target.value })} />
              <button onClick={() => setControls((cs) => cs.filter((_, j) => j !== i))}
                className="h-7 w-7 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel shrink-0"><Trash2 size={13} /></button>
            </div>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <input className={field} placeholder="Check ids (e.g. S3-01 RDS-02)"
                defaultValue={c.check_ids.join(' ')} onChange={(e) => setC(i, { check_ids: toList(e.target.value) })} />
              <input className={field} placeholder="Custom control ids (optional)"
                defaultValue={c.control_ids.join(' ')} onChange={(e) => setC(i, { control_ids: toList(e.target.value) })} />
            </div>
          </div>
        ))}
        <button onClick={() => setControls((cs) => [...cs, emptyControl()])}
          className="inline-flex items-center gap-1.5 rounded-lg border border-dashed border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2 self-start">
          <Plus size={14} /> Add control
        </button>
      </div>

      {error && <div className="text-xs" style={{ color: 'var(--crit)' }}>{error}</div>}
      <div className="flex items-center gap-2">
        <button onClick={submit} disabled={busy || !name.trim()}
          className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-semibold text-white disabled:opacity-50"
          style={{ background: 'var(--accent)' }}>
          <Save size={14} /> {busy ? 'Saving…' : 'Save framework'}
        </button>
        <button onClick={onCancel} className="rounded-lg border border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2">Cancel</button>
      </div>
    </Card>
  )
}

export function CustomFrameworks() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const [nonce, setNonce] = useState(0)
  const [editing, setEditing] = useState<CustomFramework | null | undefined>(undefined)  // undefined=closed, null=new
  const [busy, setBusy] = useState(false)
  const [formErr, setFormErr] = useState<string | null>(null)

  const { data, loading, error } = useFetch<Loaded>(async () => {
    const [defs, comp] = await Promise.all([
      api.listCustomFrameworks(),
      org ? api.orgCustomCompliance() : api.accountCustomCompliance(scope),
    ])
    const cards: Record<string, CustomFrameworkScorecard> = {}
    for (const c of comp.frameworks) cards[c.framework_id] = c
    return { defs, cards }
  }, [scope, nonce])

  const reload = () => setNonce((n) => n + 1)

  const save = async (body: Partial<CustomFramework>) => {
    setBusy(true); setFormErr(null)
    try {
      if (editing) await api.updateCustomFramework(editing.id, body)
      else await api.createCustomFramework(body)
      setEditing(undefined); reload()
    } catch (e) { setFormErr(String((e as Error)?.message ?? e)) }
    finally { setBusy(false) }
  }

  const del = async (id: string) => {
    if (!window.confirm('Delete this framework? This cannot be undone.')) return
    try { await api.deleteCustomFramework(id); reload() } catch { /* surfaced on reload */ }
  }

  const defs = useMemo(() => data?.defs ?? [], [data])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5 flex items-start justify-between gap-3">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
            <ListChecks size={22} className="text-accent" /> Frameworks
          </h1>
          <p className="text-ink2 text-sm mt-1">
            Build your own compliance framework from existing checks and saved controls, and grade
            your {org ? 'estate' : `account ${scope}`} against it. A control fails when any check it
            maps to is failing. Custom frameworks are evaluated each time you open them. They never change
            the built-in native/derived frameworks on <span className="font-semibold">Compliance</span>.
          </p>
        </div>
        {editing === undefined && (
          <button onClick={() => { setEditing(null); setFormErr(null) }}
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm font-semibold text-white shrink-0"
            style={{ background: 'var(--accent)' }}>
            <Plus size={15} /> New framework
          </button>
        )}
      </div>

      {editing !== undefined && (
        <Builder initial={editing} busy={busy} error={formErr}
          onCancel={() => setEditing(undefined)} onSave={save} />
      )}

      {defs.length > 0 && (() => {
        const cards = defs.map((d) => data?.cards[d.id]).filter(Boolean) as { pass_rate: number | null; controls_failed: number }[]
        const rated = cards.filter((c) => c.pass_rate != null)
        const avg = rated.length ? Math.round(rated.reduce((n, c) => n + (c.pass_rate ?? 0), 0) / rated.length) : null
        const failing = cards.reduce((n, c) => n + (c.controls_failed ?? 0), 0)
        const tiles: [number | string, string, string][] = [
          [defs.length, 'Frameworks', 'var(--ink)'],
          [avg == null ? '—' : `${avg}%`, 'Avg pass rate', 'var(--info)'],
          [failing, 'Failing controls', failing ? 'var(--crit)' : 'var(--ok)'],
        ]
        return (
          <div className="flex flex-wrap gap-2 mb-4">
            {tiles.map(([n, l, tone]) => (
              <div key={l} className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[96px]">
                <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{n}</div>
                <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{l}</div>
              </div>
            ))}
          </div>
        )
      })()}

      {defs.length === 0
        ? <Card className="p-4"><Empty icon={<ListChecks size={22} />}>No custom frameworks yet. Build one from your checks and saved controls. An admin can create it, and everyone in the workspace sees the scorecard.</Empty></Card>
        : (
          <div className="grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-3">
            {defs.map((d) => (
              <FrameworkCard key={d.id} def={d} card={data?.cards[d.id]}
                onEdit={() => { setEditing(d); setFormErr(null) }} onDelete={() => del(d.id)} />
            ))}
          </div>
        )}
    </div>
  )
}
