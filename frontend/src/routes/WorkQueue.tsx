/**
 * Work Queue — every open finding of the workspace in one order: what to fix first.
 *
 * The hub decides the order and says why each row is where it is (engine/cnapp_workqueue):
 * findings that drive a ranked attack path, then known-exploited vulnerabilities, then the
 * SLA clock, then severity and age. This screen shows the rows as numbered, filters them, and
 * never re-sorts them. What the queue could not establish (accounts with no path list, open
 * checks with no answer, missing ownership) is said beside the list.
 */
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { ListOrdered, Search, Waypoints, Flame, Clock, UserRound, UserRoundX, X } from 'lucide-react'
import { api } from '../api/client'
import { useFetch } from '../lib/useFetch'
import { Card, Loader, ErrorNote, Empty } from '../components/ui'
import { SeverityChip } from '../components/paths'
import { CoverageBanner } from '../components/CoverageGate'
import { sevColor } from '../lib/format'
import { serverCapNote } from '../lib/cap'
import {
  filterQueue, NO_FILTER, ownerText, slaTone, SLA_LABEL, TIER_LABEL, TIERS, type QueueFilter,
} from '../lib/workQueue'
import type { WorkItem, WorkQueue as Queue } from '../api/types'

const SLA_TONE = {
  bad: { fg: 'var(--crit)', bg: 'var(--critbg)' }, warn: { fg: 'var(--high)', bg: 'var(--highbg)' },
  held: { fg: 'var(--ink2)', bg: 'var(--panel2)' }, plain: { fg: 'var(--ink3)', bg: 'var(--panel2)' },
}
const TIER_ICON = { path: Waypoints, exploited: Flame, sla: Clock, severity: ListOrdered } as const

function Tile({ n, label, tone, active, onClick }: { n: number; label: string; tone?: string; active?: boolean; onClick?: () => void }) {
  const Tag = onClick ? 'button' : 'div'
  return (
    <Tag onClick={onClick} aria-pressed={onClick ? !!active : undefined}
      className={`text-left rounded-xl border bg-panel px-3.5 py-2.5 min-w-[118px] ${onClick ? 'hover:bg-panel2' : ''} ${active ? 'border-transparent' : 'border-line'}`}
      style={active ? { boxShadow: `0 0 0 2px ${tone ?? 'var(--accent)'}` } : undefined}>
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: n > 0 && tone ? tone : 'var(--ink)' }}>{n.toLocaleString()}</div>
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
    </Tag>
  )
}

function Row({ r, established }: { r: WorkItem; established: boolean }) {
  const owner = ownerText(r.owner, established)
  const tone = SLA_TONE[slaTone(r.sla.state)]
  const TierIcon = TIER_ICON[r.tier as keyof typeof TIER_ICON] ?? ListOrdered
  return (
    <div className="rounded-xl border border-line bg-panel p-3.5 flex gap-3" style={{ borderLeftWidth: 3, borderLeftColor: sevColor(r.severity) }}>
      <span title={`Number ${r.rank} in the queue`} className="shrink-0 h-8 min-w-8 px-1.5 rounded-full bg-accentdim text-accent text-sm font-bold tabular-nums inline-flex items-center justify-center">{r.rank}</span>
      <div className="min-w-0 flex-1 flex flex-col gap-1.5">
        <div className="flex items-center gap-2 flex-wrap">
          <SeverityChip sev={r.severity} />
          <Link to={`/findings?detail=${encodeURIComponent(`${r.account}::${r.check_id}`)}`} className="font-mono text-sm font-bold text-ink hover:text-accent hover:underline">{r.check_id}</Link>
          <span className="font-mono text-[12px] text-ink2 truncate max-w-[26rem]" title={r.resource ?? ''}>{r.resource || 'account-level'}</span>
          <span className="font-mono text-[12px] text-ink3">{r.account}</span>
          <span className="ml-auto inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-bold whitespace-nowrap" style={{ color: tone.fg, background: tone.bg }}>
            <Clock size={11} />{SLA_LABEL[r.sla.state] ?? r.sla.state}
          </span>
        </div>
        <ul className="flex flex-col gap-0.5">
          {r.why.map((w, i) => (
            <li key={w} className={`text-sm flex items-start gap-1.5 ${i === 0 ? 'text-ink' : 'text-ink2'}`}>
              {i === 0 ? <TierIcon size={13} className="shrink-0 mt-0.5 text-ink3" /> : <span className="w-[13px] shrink-0" />}{w}
            </li>
          ))}
          {r.path === null && r.path_why && (
            <li className="text-[12px] flex items-start gap-1.5" style={{ color: 'var(--high)' }}><span className="w-[13px] shrink-0" />Whether it drives an attack path is not established: {r.path_why}.</li>
          )}
        </ul>
        <div className="text-[12px] flex items-center gap-1.5" style={{ color: owner.known ? 'var(--ink2)' : 'var(--ink3)' }}>
          {owner.known ? <UserRound size={12} /> : <UserRoundX size={12} />}{owner.text}
        </div>
      </div>
    </div>
  )
}

export function WorkQueue() {
  const { data, loading, error } = useFetch<Queue>(() => api.workQueue(), [])
  const [f, setF] = useState<QueueFilter>(NO_FILTER)
  const rows = useMemo(() => (data ? filterQueue(data.items, f) : []), [data, f])

  const head = (
    <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
      <ListOrdered size={22} className="text-accent" /> Work Queue
    </h1>
  )
  if (loading) return <Loader />
  if (error) return <div className="p-6 md:p-8 max-w-[1440px] mx-auto"><div className="mb-4">{head}</div><ErrorNote msg={error} /></div>
  if (!data) return null

  const s = data.summary
  const cut = serverCapNote(data.items.length, data.items_total)
  const dirty = !!f.q || !!f.tier || !!f.sla || f.unowned
  const toggle = (patch: Partial<QueueFilter>) => setF((cur) => ({ ...cur, ...patch }))

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="flex items-start justify-between gap-4 mb-1 flex-wrap">
        {head}
        <div className="relative">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={f.q} onChange={(e) => toggle({ q: e.target.value })} placeholder="Search check, resource, account, owner…" className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-72" />
        </div>
      </div>
      <p className="text-ink2 text-sm mb-3">Every open finding in the workspace, in the order to fix it. {s.total.toLocaleString()} in the queue.</p>

      <CoverageBanner what="the queue’s findings" />

      <div className="flex flex-wrap gap-2 mb-4">
        <Tile n={s.total} label="In the queue" />
        <Tile n={s.on_path} label="On an attack path" tone="var(--crit)" active={f.tier === 'path'} onClick={() => toggle({ tier: f.tier === 'path' ? null : 'path' })} />
        <Tile n={s.exploited} label="Known exploited" tone="var(--crit)" active={f.tier === 'exploited'} onClick={() => toggle({ tier: f.tier === 'exploited' ? null : 'exploited' })} />
        <Tile n={s.breached} label="Past SLA" tone="var(--crit)" active={f.sla === 'breached'} onClick={() => toggle({ sla: f.sla === 'breached' ? null : 'breached' })} />
        <Tile n={s.approaching} label="Approaching SLA" tone="var(--high)" active={f.sla === 'approaching'} onClick={() => toggle({ sla: f.sla === 'approaching' ? null : 'approaching' })} />
        <Tile n={s.unowned} label="Unowned" tone="var(--high)" active={f.unowned} onClick={() => toggle({ unowned: !f.unowned })} />
      </div>

      <Card className="p-4 mb-4">
        <div className="text-sm font-bold text-ink mb-1.5">How this is ordered</div>
        <ol className="list-decimal pl-5 text-sm text-ink2 flex flex-col gap-0.5">
          {data.order.map((o) => <li key={o}>{o}</li>)}
        </ol>
        <div className="text-[12px] text-ink3 mt-2">
          No blended score is computed: each step is a fact the hub already holds. SLA windows: {Object.entries(data.sla_days).map(([k, v]) => `${k.toLowerCase()} ${v} days`).join(', ')}.
        </div>
      </Card>

      {(s.not_established > 0 || s.accounts_without_paths.length > 0 || s.paused > 0 || !data.ownership_established) && (
        <Card className="p-3 mb-4 text-sm text-ink2 flex flex-col gap-1">
          <b className="text-ink">What the queue does not cover</b>
          {s.not_established > 0 && <span>{s.not_established.toLocaleString()} open check{s.not_established === 1 ? '' : 's'} could not establish an answer. {s.not_established === 1 ? 'It is' : 'They are'} not ranked as work and not counted as fine; see <Link to="/coverage" className="text-accent hover:underline">Coverage</Link>.</span>}
          {s.accounts_without_paths.length > 0 && <span>{s.accounts_without_paths.length} account{s.accounts_without_paths.length === 1 ? ' has' : 's have'} no ranked path list ({s.accounts_without_paths.join(', ')}), so {s.path_not_established.toLocaleString()} of {s.accounts_without_paths.length === 1 ? 'its' : 'their'} findings are ordered without the first step.</span>}
          {s.paused > 0 && <span>{s.paused.toLocaleString()} finding{s.paused === 1 ? ' is' : 's are'} under an approved exception. {s.paused === 1 ? 'It stays' : 'They stay'} on the list, last in {s.paused === 1 ? 'its' : 'their'} step.</span>}
          {!data.ownership_established && <span>No application registry is configured, so no row names an owner.</span>}
        </Card>
      )}

      <div className="flex flex-wrap items-center gap-2 mb-3">
        <span className="text-[12px] font-bold uppercase tracking-wide text-ink3 mr-0.5">Step</span>
        {TIERS.map((t) => (
          <button key={t} onClick={() => toggle({ tier: f.tier === t ? null : t })} aria-pressed={f.tier === t}
            className="rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
            style={f.tier === t ? { color: 'var(--accent)', background: 'var(--accentdim)', borderColor: 'var(--accent)' } : { color: 'var(--ink2)', background: 'var(--panel)', borderColor: 'var(--line)' }}>
            {TIER_LABEL[t]}
          </button>
        ))}
        {dirty && <button onClick={() => setF(NO_FILTER)} className="text-xs text-ink3 hover:text-ink2 ml-1 inline-flex items-center gap-1"><X size={11} />Reset</button>}
        <span className="text-xs text-ink3 ml-auto tabular-nums">{rows.length.toLocaleString()} of {data.items.length.toLocaleString()} shown</span>
      </div>

      {s.total === 0 ? (
        <Card><Empty icon={<ListOrdered size={26} />}>No open finding is recorded for this workspace. That covers accounts with a completed scan; an account never scanned contributes nothing here.</Empty></Card>
      ) : rows.length === 0 ? (
        <Card><Empty icon={<ListOrdered size={26} />}>Nothing in the queue matches these filters.</Empty></Card>
      ) : (
        <div className="flex flex-col gap-2" data-tour="work-queue-rows">
          {rows.map((r) => <Row key={`${r.account}|${r.finding_key}`} r={r} established={data.ownership_established} />)}
        </div>
      )}
      {cut && <div className="text-[12px] text-ink3 mt-3">{cut}. The hub sends the first {data.items.length.toLocaleString()} of the queue; the counts above are over all {data.items_total.toLocaleString()}.</div>}
    </div>
  )
}
