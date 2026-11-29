import { useMemo, useState } from 'react'
import {
  Cpu, Search, RotateCcw, CircleCheck, CircleAlert, Clock, Server, ShieldCheck,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import { relTime } from '../lib/format'
import type { OwnedSensor } from '../api/types'

const HEALTH: Record<string, { label: string; fg: string; bg: string; icon: typeof CircleCheck }> = {
  healthy: { label: 'Healthy', fg: 'var(--low)', bg: 'var(--lowbg)', icon: CircleCheck },
  stale: { label: 'Stale', fg: 'var(--med)', bg: 'var(--medbg)', icon: Clock },
  unhealthy: { label: 'Unhealthy', fg: 'var(--crit)', bg: 'var(--critbg)', icon: CircleAlert },
}
const hk = (h: string) => HEALTH[h] ?? HEALTH.stale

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

function SensorRow({ s, org }: { s: OwnedSensor; org: boolean }) {
  const h = hk(s.health)
  const nowEpoch = Math.floor(Date.now() / 1000)
  return (
    <Card className="p-4 flex flex-col gap-3">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 flex items-start gap-2.5">
          <span className="grid place-items-center h-8 w-8 rounded-lg shrink-0" style={{ background: 'var(--panel2)', color: 'var(--info)' }}>
            <Cpu size={16} />
          </span>
          <div className="min-w-0">
            <div className="text-sm font-bold text-ink truncate">{s.hostname || s.sensor_id}</div>
            <div className="font-mono text-[12px] text-ink3 truncate">
              {s.sensor_id}{s.node_key ? ` · ${s.node_key}` : ''}{org && s.account ? ` · ${s.account}` : ''}
            </div>
          </div>
        </div>
        <span className="shrink-0 inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[12px] font-bold uppercase tracking-wide"
              style={{ color: h.fg, background: h.bg }}>
          <h.icon size={11} /> {h.label}
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        {s.platform && <Chip mono>{s.platform}</Chip>}
        {s.version && <Chip mono>v{s.version}</Chip>}
        {s.status && <Chip>{s.status}</Chip>}
        <span className="ml-auto text-[12px] text-ink3 font-mono">
          last heartbeat {relTime(nowEpoch - s.last_seen_ago_seconds)}
        </span>
      </div>
    </Card>
  )
}

export function Sensors() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const { data, loading, error } = useFetch(
    () => (org ? api.orgSensors() : api.sensors(scope)), [scope])
  const [q, setQ] = useState('')
  const [health, setHealth] = useState<string | null>(null)

  const sensors = useMemo(() => data?.sensors ?? [], [data])
  const visible = useMemo(() => sensors.filter((s) => {
    if (health && s.health !== health) return false
    if (q) {
      const t = q.toLowerCase()
      if (!(s.hostname || '').toLowerCase().includes(t) && !s.sensor_id.toLowerCase().includes(t)
        && !(s.node_key || '').toLowerCase().includes(t)) return false
    }
    return true
  }), [sensors, q, health])
  const dirty = q !== '' || health !== null

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  const sm = data.summary

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Cpu size={22} className="text-accent" /> Sensors
        </h1>
        <p className="text-ink2 text-sm mt-1">
          The owned eBPF runtime sensors enrolled for {org ? 'the active AWS accounts in view' : `account ${scope}`}.
          This is an <b>opt-in SKU</b> that adds kernel-level runtime detail. Enrolled sensors send
          process, syscall and network telemetry to your own hub. The data only comes in to your hub,
          so the zero-telemetry rule still holds. Their runtime detections go into the same
          reachability-ranked incidents as every other source. A sensor that sends no heartbeat
          for more than {Math.round(sm.fresh_seconds / 3600)}h is shown as Stale.
        </p>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-4">
        <Kpi label="Enrolled" value={sm.total} tone="var(--ink)" />
        <Kpi label="Healthy" value={sm.by_health.healthy} tone="var(--low)"
             active={health === 'healthy'} onClick={() => setHealth((h) => h === 'healthy' ? null : 'healthy')} />
        <Kpi label="Stale" value={sm.by_health.stale} tone="var(--med)"
             active={health === 'stale'} onClick={() => setHealth((h) => h === 'stale' ? null : 'stale')} />
        <Kpi label="Unhealthy" value={sm.by_health.unhealthy} tone="var(--crit)"
             active={health === 'unhealthy'} onClick={() => setHealth((h) => h === 'unhealthy' ? null : 'unhealthy')} />
      </div>

      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 mb-4 text-xs text-ink3">
        <span className="inline-flex items-center gap-1" style={{ color: 'var(--low)' }}>
          <ShieldCheck size={12} /> inbound-only push · zero-telemetry preserved
        </span>
        {Object.entries(sm.by_platform).sort((a, b) => b[1] - a[1]).map(([p, n]) => (
          <span key={p}><b className="text-ink2 tabular-nums">{n}</b> {p}</span>
        ))}
      </div>

      <Card className="p-3 mb-4 flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[180px]">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={q} onChange={(e) => setQ(e.target.value)}
            placeholder="Search host, sensor id, or workload…"
            className="w-full rounded-lg border border-line bg-panel2 pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 focus:outline-none focus:border-accent" />
        </div>
        {dirty && (
          <button onClick={() => { setQ(''); setHealth(null) }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2">
            <RotateCcw size={13} /> Reset
          </button>
        )}
      </Card>

      {sensors.length === 0
        ? <Card className="p-4"><Empty icon={<Server size={22} />}>No sensors are enrolled. The owned-sensor SKU is opt-in. A workspace admin enables it, and then sensors enroll with the hub.</Empty></Card>
        : visible.length === 0
          ? <Card className="p-4"><Empty icon={<Cpu size={22} />}>No sensors match these filters.</Empty></Card>
          : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {visible.map((s) => <SensorRow key={`${s.account ?? ''}:${s.sensor_id}`} s={s} org={org} />)}
            </div>
          )}
    </div>
  )
}
