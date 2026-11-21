import { useEffect, useState, type ReactNode } from 'react'
import { Tag, UserRound, Users, Moon, ClipboardList, History } from 'lucide-react'
import { Chip } from './ui'
import { relTime } from '../lib/format'
import { closureProblem, isoDate, MAX_SNOOZE_DAYS, parseList, type Annotation, type FindingWorkflow, type WorkflowStatus } from '../lib/workflow'
import { workflowApi, type AnnotationChange } from '../api/workflow'

/**
 * The workflow annotation chips for one finding row. They sit BESIDE the row's
 * scan-verified facts (severity, section, check), are drawn outlined and dashed so they
 * never read as the scan's own state, and each title says so.
 */
export function WorkflowChips({ a, now }: { a: Annotation | null | undefined; now: number }) {
  if (!a) return null
  const live = !!a.snoozed_until && a.snoozed_until > now
  const note = 'Workflow annotation: it does not change the finding’s scan-verified state.'
  return (
    <span className="hidden md:flex items-center gap-1 shrink-0">
      {a.custom_status && (
        <span title={`Custom status (annotation). ${note}`} className="inline-flex items-center gap-1 rounded-md border border-dashed px-1.5 py-0.5 text-[11px] font-semibold"
          style={{ borderColor: 'var(--accent)', color: 'var(--accent)' }}>
          <ClipboardList size={10} /> {a.custom_status.name}
        </span>
      )}
      {a.assignee && (
        <span title={`Assignee (annotation). ${note}`} className="inline-flex items-center gap-1 rounded-md border border-dashed border-line px-1.5 py-0.5 text-[11px] text-ink2">
          {a.assignee_kind === 'team' ? <Users size={10} /> : <UserRound size={10} />} {a.assignee}
        </span>
      )}
      {a.labels.map((l) => (
        <span key={l} title={`Label (annotation). ${note}`} className="inline-flex items-center gap-0.5 rounded-md border border-dashed border-line px-1.5 py-0.5 text-[11px] text-ink3">
          <Tag size={9} /> {l}
        </span>
      ))}
      {live && (
        <span title={`Snoozed until ${isoDate(a.snoozed_until!)}: hidden from the default view only, still counted and scored.`}
          className="inline-flex items-center gap-1 rounded-md border border-dashed border-line px-1.5 py-0.5 text-[11px] text-ink3">
          <Moon size={10} /> until {isoDate(a.snoozed_until!)}
        </span>
      )}
    </span>
  )
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return <label className="flex flex-col gap-1 text-xs text-ink3"><span className="font-semibold uppercase tracking-wide">{label}</span>{children}</label>
}
const INPUT = 'rounded-lg border border-line bg-panel px-2.5 py-1.5 text-sm text-ink outline-none focus:border-accent/50'

/**
 * The triage panel inside a finding's detail: the scan-verified state first and labelled as
 * such, then the annotation a person may change, then its audit trail.
 */
export function WorkflowPanel({ ws, account, checkId, scanStatus, onChanged }: {
  ws: string | null; account: string; checkId: string; scanStatus: string; onChanged: () => void
}) {
  const [data, setData] = useState<FindingWorkflow | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [assignee, setAssignee] = useState('')
  const [labels, setLabels] = useState('')
  const [statusId, setStatusId] = useState('')
  const [snooze, setSnooze] = useState('0')
  const [reason, setReason] = useState('')
  const [busy, setBusy] = useState(false)
  useEffect(() => {
    let alive = true
    setErr(null)
    workflowApi.finding(ws, account, checkId).then((d) => {
      if (!alive) return
      setData(d)
      setAssignee(d.annotation.assignee ?? '')
      setLabels(d.annotation.labels.join(', '))
      setStatusId(d.annotation.custom_status?.id ?? '')
      setSnooze('0')
      setReason('')
    }).catch((e) => alive && setErr(String(e?.message ?? e)))
    return () => { alive = false }
  }, [ws, account, checkId])

  if (err) return <div className="rounded-xl border border-line p-4 text-xs text-ink3">Triage is unavailable: {err}</div>
  if (!data) return null
  const a = data.annotation
  const statuses: WorkflowStatus[] = data.statuses
  const wantLabels = parseList(labels.toLowerCase())
  const labelProblem = wantLabels.map(closureProblem).find((p) => p) ?? null

  const save = async () => {
    const body: AnnotationChange = {}
    if (assignee !== (a.assignee ?? '')) body.assignee = assignee
    const cur = new Set(a.labels)
    const add = wantLabels.filter((l) => !cur.has(l))
    const remove = a.labels.filter((l) => !wantLabels.includes(l))
    if (add.length) body.labels_add = add
    if (remove.length) body.labels_remove = remove
    if (statusId !== (a.custom_status?.id ?? '')) body.status_id = statusId
    const days = Number(snooze)
    if (snooze !== '0') body.snooze_days = days
    if (reason.trim()) body.reason = reason.trim()
    setBusy(true); setErr(null)
    try {
      const d = await workflowApi.annotate(ws, account, checkId, body)
      setData(d); setReason(''); setSnooze('0'); onChanged()
    } catch (e) {
      setErr(String((e as Error)?.message ?? e))
    } finally { setBusy(false) }
  }
  const clearSnooze = async () => {
    setBusy(true); setErr(null)
    try {
      const d = await workflowApi.annotate(ws, account, checkId, { snooze_days: 0, reason: reason.trim() || 'snooze cleared' })
      setData(d); onChanged()
    } catch (e) { setErr(String((e as Error)?.message ?? e)) } finally { setBusy(false) }
  }

  return (
    <div className="rounded-xl border border-line p-4 flex flex-col gap-3" data-tour="finding-triage">
      <div className="flex items-center gap-2 flex-wrap">
        <span className="text-xs font-semibold uppercase tracking-wide text-ink3">Triage</span>
        <Chip>scan-verified: {scanStatus}</Chip>
        {a.custom_status && <span className="text-xs text-ink3">status <b className="text-ink2">{a.custom_status.name}</b> (annotation)</span>}
        {a.snoozed && a.snoozed_until && <span className="text-xs text-ink3">snoozed until {isoDate(a.snoozed_until)}</span>}
      </div>
      <p className="text-[12px] text-ink3 leading-relaxed">{data.note}</p>
      <div className="grid sm:grid-cols-2 gap-3">
        <Field label="Assignee"><input className={INPUT} value={assignee} onChange={(e) => setAssignee(e.target.value)} placeholder="alice@acme.example or team:secops" /></Field>
        <Field label="Labels"><input className={INPUT} value={labels} onChange={(e) => setLabels(e.target.value)} placeholder="pci, sprint-42" /></Field>
        <Field label="Custom status">
          <select className={INPUT} value={statusId} onChange={(e) => setStatusId(e.target.value)}>
            <option value="">(none)</option>
            {statuses.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>
        </Field>
        <Field label={`Snooze (max ${MAX_SNOOZE_DAYS} days)`}>
          <select className={INPUT} value={snooze} onChange={(e) => setSnooze(e.target.value)}>
            <option value="0">{a.snoozed ? 'keep current snooze' : 'not snoozed'}</option>
            {[1, 3, 7, 14, 30, 60, 90].map((d) => <option key={d} value={String(d)}>{d} day{d === 1 ? '' : 's'}</option>)}
          </select>
        </Field>
      </div>
      <Field label="Reason (required for a status or snooze change)">
        <input className={INPUT} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="why, for the audit trail" />
      </Field>
      {labelProblem && <div className="text-xs" style={{ color: 'var(--crit)' }}>{labelProblem}</div>}
      <div className="flex gap-2">
        <button disabled={busy || !!labelProblem} onClick={save}
          className="rounded-lg px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50" style={{ background: 'var(--accent)' }}>Save triage</button>
        {a.snoozed && <button disabled={busy} onClick={clearSnooze} className="rounded-lg border border-line px-3 py-1.5 text-xs font-semibold text-ink2">Clear snooze</button>}
      </div>
      {data.events.length > 0 && (
        <div className="flex flex-col gap-1">
          <div className="flex items-center gap-1 text-xs font-semibold uppercase tracking-wide text-ink3"><History size={11} /> History</div>
          {data.events.map((ev) => (
            <div key={ev.id} className="text-[12px] text-ink3">
              <span className="text-ink2">{ev.source === 'rule' ? `rule ${ev.rule_id}` : ev.actor}</span> set {ev.field} to{' '}
              <span className="font-mono text-ink2">{fmt(ev.field, ev.new, statuses)}</span>
              {ev.reason && <> · {ev.reason}</>} · {relTime(ev.created_at)}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

function fmt(field: string, v: unknown, statuses: WorkflowStatus[]): string {
  if (v === null || v === undefined || (Array.isArray(v) && !v.length)) return '(none)'
  if (field === 'status') return statuses.find((s) => s.id === v)?.name ?? String(v)
  if (field === 'snooze') return `until ${isoDate(Number(v))}`
  if (Array.isArray(v)) return v.join(', ')
  return String(v)
}
