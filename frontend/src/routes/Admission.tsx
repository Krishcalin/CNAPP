import { useMemo, useState } from 'react'
import { ShieldHalf, Search, RotateCcw, Ban, TriangleAlert, Boxes, Lock, EyeOff } from 'lucide-react'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import { relTime } from '../lib/format'
import { admissionState } from '../lib/admission'
import type { AdmissionDecision, AdmissionLedger } from '../api/types'

const DEC: Record<string, { label: string; fg: string; bg: string; icon: typeof Ban }> = {
  deny: { label: 'Denied', fg: 'var(--crit)', bg: 'var(--critbg)', icon: Ban },
  warn: { label: 'Warned', fg: 'var(--med)', bg: 'var(--medbg)', icon: TriangleAlert },
}

function Kpi({ label, value, tone, active, onClick }: {
  label: string; value: number; tone: string; active?: boolean; onClick?: () => void
}) {
  const Tag = onClick ? 'button' : 'div'
  return (
    <Tag onClick={onClick}
      className={`text-left rounded-2xl border bg-panel shadow-sm px-4 py-3 transition-all ${
        active ? 'border-transparent' : 'border-line'} ${onClick ? 'hover:bg-panel2' : ''}`}
      style={active ? { boxShadow: `0 0 0 2px ${tone}` } : undefined}>
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{value.toLocaleString()}</div>
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{label}</div>
    </Tag>
  )
}

function Row({ d }: { d: AdmissionDecision }) {
  const dk = DEC[d.decision] ?? DEC.warn
  const nowEpoch = Math.floor(Date.now() / 1000)
  return (
    <Card className="p-4 flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <span className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[12px] font-bold uppercase tracking-wide" style={{ color: dk.fg, background: dk.bg }}>
          <dk.icon size={11} /> {dk.label}
        </span>
        <span className="font-mono text-sm font-bold text-ink">{d.kind} {d.name}</span>
        <Chip mono>{d.cluster}</Chip>
        {d.namespace && <Chip mono>{d.namespace}</Chip>}
        <span className="ml-auto text-[12px] text-ink3 font-mono">{relTime(nowEpoch - Math.max(0, nowEpoch - d.decided_epoch))}</span>
      </div>
      <div className="flex flex-col gap-1">
        {d.reasons.map((reason, i) => (
          <div key={i} className="text-xs text-ink2 flex items-start gap-1.5">
            <span className="mt-0.5 shrink-0" style={{ color: dk.fg }}>•</span> {reason}
          </div>
        ))}
      </div>
    </Card>
  )
}

export function Admission() {
  const { data, loading, error } = useFetch(() => api.admissionDecisions(), [])
  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  return <AdmissionBody data={data} />
}

/** The screen over a ledger the hub answered. Exported for Admission.test.ts. */
export function AdmissionBody({ data }: { data: AdmissionLedger }) {
  const [q, setQ] = useState('')
  const [only, setOnly] = useState<string | null>(null)
  const st = admissionState(data)

  const rows = useMemo(() => data.decisions ?? [], [data])
  const visible = useMemo(() => rows.filter((d) => {
    if (only && d.decision !== only) return false
    if (q) {
      const t = q.toLowerCase()
      const hay = [d.kind, d.name, d.cluster, d.namespace, ...d.reasons].filter(Boolean).join(' ').toLowerCase()
      if (!hay.includes(t)) return false
    }
    return true
  }), [rows, q, only])
  const dirty = q !== '' || only !== null

  const s = data.summary
  const p = data.policy

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <ShieldHalf size={22} className="text-accent" /> Admission Control
          <span className="ml-1 inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide"
                style={{ color: 'var(--med)', background: 'var(--medbg)' }}>opt-in</span>
        </h1>
        <p className="text-ink2 text-sm mt-1">
          KSPM enforced at admission time. This needs a component that runs inside the cluster.
          The validating webhook stops a workload <b>before it runs</b> when the workload is
          privileged, uses host namespaces, has too many capabilities, or comes from an untrusted
          registry. It is off by default. The webhook sends each AdmissionReview to the hub. The
          hub decides, and records every block and warning here. Policy mode: <b>{p.mode}</b>.
        </p>
      </div>

      {st.withheld ? (
        // A restricted member: the hub shows no decision and says why. Zero tiles and "no
        // decisions are recorded" would say the webhook blocked nothing (CB-6).
        <Card className="p-5">
          <div className="flex items-start gap-3 text-sm text-ink2">
            <EyeOff size={18} className="mt-0.5 shrink-0" style={{ color: 'var(--med)' }} />
            <div>
              <div className="font-semibold text-ink">Admission decisions are not shown to you</div>
              <p className="mt-1">{st.withheld}</p>
              <p className="mt-1 text-ink3">This is not a count of zero: decisions may be recorded. Ask a workspace administrator who is not restricted to visibility groups.</p>
            </div>
          </div>
        </Card>
      ) : (<>
      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 mb-4">
        <Kpi label={st.countsAreTotals ? 'Decisions recorded' : 'Recent decisions'} value={s.total} tone="var(--ink)" />
        <Kpi label="Denied" value={s.deny} tone="var(--crit)"
             active={only === 'deny'} onClick={() => setOnly((o) => o === 'deny' ? null : 'deny')} />
        <Kpi label="Warned" value={s.warn} tone="var(--med)"
             active={only === 'warn'} onClick={() => setOnly((o) => o === 'warn' ? null : 'warn')} />
      </div>

      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 mb-4 text-xs text-ink3">
        <span className="inline-flex items-center gap-1" style={{ color: 'var(--low)' }}>
          <Lock size={12} /> in-cluster component · the hub only receives the AdmissionReview
        </span>
        {data.clusters.map((cl) => <Chip key={cl} mono>{cl}</Chip>)}
      </div>

      <Card className="p-3 mb-4 flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[180px]">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={q} onChange={(e) => setQ(e.target.value)}
            placeholder="Search workload, cluster, namespace, reason…"
            className="w-full rounded-lg border border-line bg-panel2 pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 focus:outline-none focus:border-accent" />
        </div>
        {dirty && (
          <button onClick={() => { setQ(''); setOnly(null) }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2">
            <RotateCcw size={13} /> Reset
          </button>
        )}
      </Card>

      {st.cut && <p role="status" className="text-xs text-ink2 mb-3">{st.cut}</p>}
      {rows.length === 0
        ? <Card className="p-4"><Empty icon={<Boxes size={22} />}>No admission decisions are recorded. The webhook is opt-in. To see decisions here, enable it on a workspace and deploy the in-cluster component.</Empty></Card>
        : visible.length === 0
          ? <Card className="p-4"><Empty icon={<ShieldHalf size={22} />}>No decisions match these filters{st.cut ? ' among the decisions shown' : ''}.</Empty></Card>
          : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {visible.map((d, i) => <Row key={d.id ?? i} d={d} />)}
            </div>
          )}
      </>)}
    </div>
  )
}
