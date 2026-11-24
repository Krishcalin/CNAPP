// Scheduled report delivery (P0.6): a report rendered on a cadence and mailed as an
// attachment through an email connector. Live-only, like the report files themselves.
import { useCallback, useState } from 'react'
import { CalendarClock, Send, Trash2, Plus } from 'lucide-react'
import { api } from '../api/client'
import { useFetch } from '../lib/useFetch'
import { Card, ErrorNote } from './ui'
import { REPORT_TEMPLATES, REPORT_FORMATS, type ReportFormat, type ReportTemplate } from '../lib/reportFiles'
import type { Connector, ReportSchedule } from '../api/types'

const CADENCES = ['daily', 'weekly', 'monthly'] as const
const inputCls = 'rounded-lg border border-line bg-panel px-2.5 py-1.5 text-xs text-ink outline-none focus:border-accent/50'

function statusColor(s: string | null): string {
  return s === 'sent' ? 'var(--low)' : s === 'failed' ? 'var(--crit)' : s === 'skipped' ? 'var(--med)' : 'var(--ink3)'
}

export function ReportSchedules({ scope, isOrg, enabled, reason }:
  { scope: string; isOrg: boolean; enabled: boolean; reason: string | null }) {
  const [nonce, setNonce] = useState(0)
  const bump = useCallback(() => setNonce((n) => n + 1), [])
  const { data, error } = useFetch<ReportSchedule[]>(() => api.listReportSchedules(), [nonce])
  const { data: conns } = useFetch<Connector[]>(() => api.listConnectors(), [])
  const carriers = (conns ?? []).filter((c) => c.type === 'email')
  const [name, setName] = useState('')
  const [template, setTemplate] = useState<ReportTemplate>(REPORT_TEMPLATES[0].id)
  const [fmt, setFmt] = useState<ReportFormat>('pdf')
  const [cadence, setCadence] = useState<string>('weekly')
  const [connector, setConnector] = useState('')
  const [msg, setMsg] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const act = async (fn: () => Promise<unknown>, ok: string) => {
    setBusy(true); setMsg(null)
    try { await fn(); setMsg(ok); bump() } catch (e) { setMsg(`Failed: ${String((e as Error)?.message ?? e)}`) } finally { setBusy(false) }
  }
  const create = () => act(() => api.createReportSchedule({
    name: name.trim() || `${template} report`, template, fmt, cadence,
    connector_id: connector || carriers[0]?.connector_id || '',
    account_id: isOrg ? null : scope,
  }), 'Schedule created.')

  return (
    <Card className="p-5">
      <div className="text-sm font-bold text-ink mb-1 flex items-center gap-2">
        <CalendarClock size={16} className="text-accent" /> Scheduled delivery
      </div>
      <div className="text-xs text-ink3 mb-4">
        Send a report by email on a schedule. The report is an attachment and goes through an email connector.
        It is sent once per day, ISO week or month. If the mail relay fails, the hub tries again on the next hourly pass.
        An account with no scan is skipped, and the schedule says so. No empty report is sent.
      </div>
      {!enabled && <div className="mb-3 text-xs text-ink2">{reason}</div>}
      {error && <ErrorNote msg={error} />}
      {enabled && (
        <div className="flex flex-wrap items-end gap-2 mb-4">
          <input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} placeholder="Name" />
          <select className={inputCls} value={template} onChange={(e) => setTemplate(e.target.value as ReportTemplate)}>
            {REPORT_TEMPLATES.map((t) => <option key={t.id} value={t.id}>{t.label}</option>)}
          </select>
          <select className={inputCls} value={fmt} onChange={(e) => setFmt(e.target.value as ReportFormat)}>
            {REPORT_FORMATS.map((f) => <option key={f} value={f}>{f.toUpperCase()}</option>)}
          </select>
          <select className={inputCls} value={cadence} onChange={(e) => setCadence(e.target.value)}>
            {CADENCES.map((c) => <option key={c} value={c}>{c}</option>)}
          </select>
          <select className={inputCls} value={connector} onChange={(e) => setConnector(e.target.value)}>
            {carriers.length === 0 && <option value="">no email connector — add one in Settings</option>}
            {carriers.map((c) => <option key={c.connector_id} value={c.connector_id}>{c.name}</option>)}
          </select>
          <button disabled={busy || carriers.length === 0} onClick={create}
            className="flex items-center gap-1 rounded-lg px-3 py-1.5 text-xs font-semibold text-white ow-grad disabled:opacity-50">
            <Plus size={13} /> {isOrg ? 'Schedule org report' : `Schedule for ${scope}`}
          </button>
        </div>
      )}
      {msg && <div className="mb-3 text-xs text-ink2">{msg}</div>}
      {data && data.length > 0 ? (
        <div className="flex flex-col gap-1.5">
          {data.map((s) => (
            <div key={s.schedule_id} className="flex flex-wrap items-center gap-2 rounded-lg border border-line px-3 py-2 text-xs">
              <span className="font-semibold text-ink">{s.name}</span>
              <span className="text-ink3">{s.template} · {s.fmt.toUpperCase()} · {s.cadence} · {s.account_id ?? 'organisation'}</span>
              {!s.enabled && <span className="text-ink3">(disabled)</span>}
              <span className="font-semibold" style={{ color: statusColor(s.last_status) }}>{s.last_status ?? 'not sent yet'}</span>
              {s.last_detail && <span className="text-ink3 truncate max-w-[360px]" title={s.last_detail}>{s.last_detail}</span>}
              <span className="ml-auto flex gap-1">
                <button disabled={!enabled || busy} onClick={() => act(() => api.sendReportNow(s.schedule_id), 'Sent.')}
                  title="Send now (the scheduled send still happens)"
                  className="h-7 px-2 flex items-center gap-1 rounded-md border border-line text-ink2 disabled:opacity-40"><Send size={12} /> Send now</button>
                <button disabled={!enabled || busy} onClick={() => act(() => api.deleteReportSchedule(s.schedule_id), 'Deleted.')}
                  title="Delete" className="h-7 w-7 grid place-items-center rounded-md border border-line text-ink3 hover:text-crit disabled:opacity-40"><Trash2 size={12} /></button>
              </span>
            </div>
          ))}
        </div>
      ) : enabled && <div className="text-xs text-ink3">No schedules yet.</div>}
    </Card>
  )
}
