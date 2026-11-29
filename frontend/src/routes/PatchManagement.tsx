import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import {
  ShieldPlus, Search, RotateCcw, Server, RefreshCw, CircleCheck, CircleAlert,
  TriangleAlert, HelpCircle, ArrowRight, ScanSearch,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import { sevColor, relTime } from '../lib/format'
import { instanceHref } from '../lib/surfaceDetail'
import {
  summarize, AGE_BUCKETS, PATCH_SEVERITIES, heatLevel, patchCollection, orgPatchCoverage, oldestAmong, AGE_WITHHELD,
  type PatchSeverity, type PatchSummary, type PatchState, type InstanceCard, type HeatLevel, type PatchCollection,
} from '../lib/patch'

const SEV_LABEL: Record<PatchSeverity, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }

// threshold heat for a cell — ink-on-soft-surface + a coloured ring, the app's own
// severity-chip idiom, so it stays legible in light AND dark (a solid amber fill with
// white text would fail the dark-mode gold). The cell always shows its number.
const HEAT: Record<HeatLevel, { bg: string; fg: string; ring: string }> = {
  none: { bg: 'var(--panel2)', fg: 'var(--ink3)', ring: 'transparent' },
  warn: { bg: 'var(--medbg)', fg: 'var(--med)', ring: 'var(--med)' },
  hot: { bg: 'var(--critbg)', fg: 'var(--crit)', ring: 'var(--crit)' },
}

const STATE: Record<PatchState, { label: string; fg: string; bg: string; icon: typeof CircleCheck }> = {
  COMPLIANT: { label: 'Compliant', fg: 'var(--low)', bg: 'var(--lowbg)', icon: CircleCheck },
  NON_COMPLIANT: { label: 'Non-compliant', fg: 'var(--crit)', bg: 'var(--critbg)', icon: CircleAlert },
  SCAN_FAILED: { label: 'Scan failed', fg: 'var(--high)', bg: 'var(--highbg)', icon: TriangleAlert },
  UNMANAGED: { label: 'Unmanaged', fg: 'var(--ink3)', bg: 'var(--panel2)', icon: HelpCircle },
}

// ── KPI tiles (clickable → severity filter; "Total" clears it) ─────────────────
function Kpi({ label, value, tone, active, dim, onClick }: {
  label: string; value: number; tone: string; active: boolean; dim: boolean; onClick: () => void
}) {
  return (
    <button
      onClick={onClick}
      className={`text-left rounded-2xl border bg-panel shadow-sm px-4 py-3 transition-all ${
        active ? 'border-transparent' : 'border-line hover:bg-panel2'
      } ${dim ? 'opacity-45' : ''}`}
      style={active ? { boxShadow: `0 0 0 2px ${tone}` } : undefined}
    >
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{value.toLocaleString()}</div>
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{label}</div>
    </button>
  )
}

// ── severity × age heatmap ─────────────────────────────────────────────────────
function Heatmap({ summary, sev }: { summary: PatchSummary; sev: PatchSeverity | null }) {
  return (
    <Card className="p-5">
      <div className="text-sm font-bold text-ink mb-4">Pending patches by age <span className="text-ink3 font-normal">(days since release)</span></div>
      <div className="grid gap-1" style={{ gridTemplateColumns: `minmax(64px,auto) repeat(${AGE_BUCKETS.length}, minmax(0,1fr))` }}>
        {PATCH_SEVERITIES.map((s) => (
          <div key={s} className="contents">
            <div className={`flex items-center gap-1.5 pr-2 text-xs font-semibold ${sev && sev !== s ? 'opacity-40' : ''}`} style={{ color: sevColor(s) }}>
              <span className="h-2 w-2 rounded-full shrink-0" style={{ background: sevColor(s) }} />
              {SEV_LABEL[s]}
            </div>
            {AGE_BUCKETS.map((b) => {
              const n = summary.matrix[s][b.key]
              const h = HEAT[heatLevel(n)]
              return (
                <div
                  key={b.key}
                  title={`${SEV_LABEL[s]} · ${b.label} days · ${n} missing patch${n === 1 ? '' : 'es'}`}
                  className={`grid place-items-center rounded-md h-10 text-sm font-bold tabular-nums transition-opacity ${sev && sev !== s ? 'opacity-30' : ''}`}
                  style={{ background: h.bg, color: h.fg, boxShadow: `inset 0 0 0 1px ${h.ring}` }}
                >
                  {n}
                </div>
              )
            })}
          </div>
        ))}
        {/* x-axis labels */}
        <div />
        {AGE_BUCKETS.map((b) => (
          <div key={b.key} className="text-center text-[12px] text-ink3 font-mono pt-1">{b.label}</div>
        ))}
      </div>
      {/* legend */}
      <div className="flex items-center gap-4 mt-4 text-[12px] text-ink3">
        {([['none', '0'], ['warn', '1–10'], ['hot', '>10']] as [HeatLevel, string][]).map(([lvl, lbl]) => (
          <span key={lvl} className="inline-flex items-center gap-1.5">
            <span className="h-3 w-3 rounded" style={{ background: HEAT[lvl].bg, boxShadow: `inset 0 0 0 1px ${HEAT[lvl].ring}` }} />
            {lbl}
          </span>
        ))}
      </div>
      {summary.unaged > 0 && (
        <div className="mt-3 text-xs text-ink2">
          {summary.unaged} missing patch{summary.unaged === 1 ? ' is' : 'es are'} not in this grid: the hub sent no scan time to measure {summary.unaged === 1 ? 'its' : 'their'} age against.
        </div>
      )}
    </Card>
  )
}

// ── missing patches by environment (single-measure bar chart) ──────────────────
function EnvBars({ summary, partial }: { summary: PatchSummary; partial: boolean }) {
  const rows = summary.byEnvironment
  const max = Math.max(1, ...rows.map((r) => r.count))
  const H = 150
  return (
    <Card className="p-5">
      <div className="text-sm font-bold text-ink mb-4">Missing patches by environment</div>
      {rows.length === 0
        ? <Empty icon={<Server size={22} />}>{partial
            ? 'No missing patches on the instances that were read. Some regions or accounts were not read (see the note above), so this is not the whole scope.'
            : 'No missing patches in scope.'}</Empty>
        : (
          <div className="flex items-end gap-4 px-1" style={{ height: H + 34 }}>
            {rows.map((r) => (
              <div key={r.environment} className="flex-1 flex flex-col items-center justify-end gap-1.5 min-w-0" title={`${r.environment}: ${r.count} missing`}>
                <div className="text-xs font-bold tabular-nums text-ink2">{r.count}</div>
                <div
                  className="w-full max-w-[72px] rounded-t-md"
                  style={{ height: Math.max(3, Math.round((r.count / max) * H)), background: 'var(--accent)' }}
                />
                <div className="text-[12px] text-ink3 text-center truncate w-full" title={r.environment}>{r.environment}</div>
              </div>
            ))}
          </div>
        )}
    </Card>
  )
}

// ── per-instance card ──────────────────────────────────────────────────────────
function CardRow({ label, count, sevKey, oldest, withheld }: { label: string; count: number; sevKey: PatchSeverity; oldest: number | null; withheld: boolean }) {
  const up = count === 0
  return (
    <div className="flex items-center justify-between text-xs py-1 border-t border-line/60 first:border-t-0">
      <span className="text-ink2">{label}</span>
      {up
        ? <span className="font-semibold" style={{ color: 'var(--low)' }}>Up to date</span>
        : (
          <span className="font-semibold tabular-nums" style={{ color: sevColor(sevKey) }}>
            {count} missing{oldest != null ? <span className="text-ink3 font-normal"> · oldest {oldest}d</span>
              : withheld ? <span className="text-ink3 font-normal" title={AGE_WITHHELD}> · age not shown</span> : null}
          </span>
        )}
    </div>
  )
}

function InstanceCardView({ c }: { c: InstanceCard }) {
  const i = c.instance
  const st = STATE[i.state]
  const assessable = i.state === 'NON_COMPLIANT' || i.state === 'COMPLIANT'
  const other = c.counts.MEDIUM + c.counts.LOW
  // The whole card opens the machine's own page: asset, patches, vulnerabilities,
  // misconfigurations, attack paths and fixes.
  return (
    <Link to={instanceHref(i)} className="group block rounded-2xl focus:outline-none focus-visible:ring-2 focus-visible:ring-accent" aria-label={`Open ${i.name}`}>
    <Card className="p-4 flex flex-col gap-3 h-full transition-colors group-hover:border-accent/50">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          <div className="text-sm font-bold text-ink truncate flex items-center gap-1.5">
            {i.name}
            {i.reboot_pending && <RefreshCw size={12} style={{ color: 'var(--high)' }} aria-label="reboot pending" />}
          </div>
          <div className="font-mono text-[12px] text-ink3 truncate">{i.id} · {i.account}</div>
        </div>
        <span className="shrink-0 inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[12px] font-semibold" style={{ color: st.fg, background: st.bg }}>
          <st.icon size={11} /> {st.label}
        </span>
      </div>

      <div className="flex flex-wrap gap-1.5">
        <Chip>{i.environment}</Chip>
        <Chip mono>{i.os_family}</Chip>
        <Chip mono>{i.patch_group}</Chip>
      </div>

      {assessable ? (
        <div className="rounded-lg bg-panel2 px-3 py-1.5">
          <CardRow label="Critical" count={c.counts.CRITICAL} sevKey="CRITICAL" oldest={c.oldestBySeverity.CRITICAL} withheld={c.agesWithheld} />
          <CardRow label="High severity" count={c.counts.HIGH} sevKey="HIGH" oldest={c.oldestBySeverity.HIGH} withheld={c.agesWithheld} />
          <CardRow label="Other (med / low)" count={other} sevKey="MEDIUM" oldest={oldestAmong(c, ['MEDIUM', 'LOW'])} withheld={c.agesWithheld} />
        </div>
      ) : (
        <div className="rounded-lg px-3 py-2 text-xs" style={{ background: st.bg, color: st.fg }}>
          {i.note ?? st.label}
        </div>
      )}

      <div className="text-[12px] text-ink3 font-mono flex items-center justify-between">
        <span title={c.agesWithheld ? AGE_WITHHELD : undefined}>{c.total ? (c.avgAgeDays != null ? `${c.total} missing · avg ${c.avgAgeDays}d` : `${c.total} missing · age not shown`) : assessable ? 'fully patched' : 'not assessed'}</span>
        <span>scanned {relTime(i.last_scan_epoch)}</span>
      </div>
      <div className="text-xs font-semibold text-accent inline-flex items-center gap-1">Asset, patches, vulnerabilities and misconfigurations <ArrowRight size={12} /></div>
    </Card>
    </Link>
  )
}

// ── filter bar ─────────────────────────────────────────────────────────────────
interface Filters { tab: string; env: string; sev: PatchSeverity | null; q: string }
const BLANK: Filters = { tab: 'ALL', env: 'ALL', sev: null, q: '' }

function matches(c: InstanceCard, f: Filters): boolean {
  const i = c.instance
  if (f.tab !== 'ALL' && i.os_family !== f.tab) return false
  if (f.env !== 'ALL' && i.environment !== f.env) return false
  if (f.sev && c.counts[f.sev] === 0) return false
  if (f.q) {
    const q = f.q.toLowerCase()
    if (!i.name.toLowerCase().includes(q) && !i.id.toLowerCase().includes(q) && !i.patch_group.toLowerCase().includes(q)) return false
  }
  return true
}

// Patch state was not read. Drawn IN PLACE OF the dashboard (the NotScanned pattern):
// a row of zero tiles would read as a patched fleet, and nothing was looked at.
function NotCollected({ col, org }: { col: PatchCollection; org: boolean }) {
  return (
    <Card className="p-6">
      <div className="flex items-start gap-3">
        <ScanSearch size={20} className="text-accent mt-0.5 shrink-0" />
        <div className="text-sm text-ink2 flex flex-col gap-2">
          <div className="font-semibold text-ink">Patch compliance was not collected{org ? ' for any account in view' : ' by this scan'}</div>
          <p>{col.reason}</p>
          {col.missingActions.length > 0 && (
            <p>Permissions the scanner role lacked: <span className="font-mono text-ink">{col.missingActions.join(', ')}</span></p>
          )}
          {col.regions.length > 0 && (
            <p>Regions not read: <span className="font-mono text-ink">{col.regions.join(', ')}</span></p>
          )}
          <p className="text-xs text-ink3">Nothing here is patched and nothing is missing: there is no patch data until a scan reads AWS Systems Manager Patch Manager.</p>
        </div>
      </div>
    </Card>
  )
}

function Notes({ lines }: { lines: string[] }) {
  if (lines.length === 0) return null
  return (
    <div className="mb-4 rounded-xl border px-4 py-3 text-xs text-ink2 flex flex-col gap-1" style={{ borderColor: 'var(--med)', background: 'var(--medbg)' }}>
      {lines.map((l) => <div key={l} className="flex items-start gap-1.5"><TriangleAlert size={12} className="mt-0.5 shrink-0" style={{ color: 'var(--med)' }} /> {l}</div>)}
    </div>
  )
}

export function PatchManagement() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const { data, loading, error } = useFetch(() => api.patchOverview(scope), [scope])
  const summary = useMemo(() => (data ? summarize(data) : null), [data])
  const [f, setF] = useState<Filters>(BLANK)

  const environments = useMemo(
    () => (summary ? [...new Set(summary.cards.map((c) => c.instance.environment))].sort() : []),
    [summary])
  const visible = useMemo(() => (summary ? summary.cards.filter((c) => matches(c, f)) : []), [summary, f])
  const dirty = f.tab !== 'ALL' || f.env !== 'ALL' || f.sev !== null || f.q !== ''

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!summary || !data) return null

  const col = patchCollection(data)
  const coverage = org ? orgPatchCoverage(data) : []
  const notes = [
    ...(col.state === 'partial'
      ? [`This scan read patch compliance in part${col.regions.length ? `: ${col.regions.join(', ')} not read` : ''}. ${col.reason}${col.missingActions.length ? ` Missing permissions: ${col.missingActions.join(', ')}.` : ''} Instances there are missing from these figures.`]
      : []),
    ...coverage,
  ]
  const header = (
    <div className="mb-5">
      <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
        <ShieldPlus size={22} className="text-accent" /> Patch Management
      </h1>
      <p className="text-ink2 text-sm mt-1">
        Security patches missing on the SSM-managed instances across {org ? 'the scanned AWS accounts in view' : `account ${scope}`},
        from AWS Systems Manager Patch Manager. They are shown by severity, by how long they have been missing, and by workload.
      </p>
    </div>
  )
  if (col.state === 'not_collected') {
    return (
      <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
        {header}
        <Notes lines={coverage} />
        <NotCollected col={col} org={org} />
      </div>
    )
  }

  const KPIS: { key: PatchSeverity | 'ALL'; label: string; value: number; tone: string }[] = [
    { key: 'ALL', label: 'Total missing', value: summary.totalMissing, tone: 'var(--ink)' },
    { key: 'CRITICAL', label: 'Critical', value: summary.totals.CRITICAL, tone: sevColor('CRITICAL') },
    { key: 'HIGH', label: 'High', value: summary.totals.HIGH, tone: sevColor('HIGH') },
    { key: 'MEDIUM', label: 'Medium', value: summary.totals.MEDIUM, tone: sevColor('MEDIUM') },
    { key: 'LOW', label: 'Low', value: summary.totals.LOW, tone: sevColor('LOW') },
  ]

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      {header}
      <Notes lines={notes} />

      {/* fleet state banner */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 mb-4 text-xs text-ink3">
        <span><b className="text-ink2 tabular-nums">{summary.managedCount}</b> managed instance{summary.managedCount === 1 ? '' : 's'}</span>
        <span className="inline-flex items-center gap-1" style={{ color: 'var(--crit)' }}><CircleAlert size={12} /> {summary.nonCompliant} non-compliant</span>
        <span className="inline-flex items-center gap-1" style={{ color: 'var(--low)' }}><CircleCheck size={12} /> {summary.compliant} compliant</span>
        {summary.scanFailed > 0 && <span className="inline-flex items-center gap-1" style={{ color: 'var(--high)' }}><TriangleAlert size={12} /> {summary.scanFailed} scan failed</span>}
        {summary.unmanaged > 0 && <span className="inline-flex items-center gap-1"><HelpCircle size={12} /> {summary.unmanaged} unmanaged</span>}
      </div>

      {/* KPI row */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3 mb-5">
        {KPIS.map((k) => (
          <Kpi
            key={k.key} label={k.label} value={k.value} tone={k.tone}
            active={k.key === 'ALL' ? f.sev === null : f.sev === k.key}
            dim={f.sev !== null && k.key !== 'ALL' && f.sev !== k.key}
            onClick={() => setF((p) => ({ ...p, sev: k.key === 'ALL' ? null : (p.sev === k.key ? null : (k.key as PatchSeverity)) }))}
          />
        ))}
      </div>

      {/* charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 mb-5">
        <Heatmap summary={summary} sev={f.sev} />
        <EnvBars summary={summary} partial={notes.length > 0} />
      </div>

      {/* filter bar */}
      <Card className="p-3 mb-4 flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[180px]">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input
            value={f.q} onChange={(e) => setF((p) => ({ ...p, q: e.target.value }))}
            placeholder="Search instance, id, or patch group…"
            className="w-full rounded-lg border border-line bg-panel2 pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 focus:outline-none focus:border-accent"
          />
        </div>
        <select
          value={f.env} onChange={(e) => setF((p) => ({ ...p, env: e.target.value }))}
          className="rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm text-ink2 focus:outline-none focus:border-accent"
        >
          <option value="ALL">All environments</option>
          {environments.map((e) => <option key={e} value={e}>{e}</option>)}
        </select>
        {dirty && (
          <button onClick={() => setF(BLANK)} className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2">
            <RotateCcw size={13} /> Reset
          </button>
        )}
      </Card>

      {/* OS-family tabs */}
      <div className="flex flex-wrap gap-1.5 mb-4">
        {[{ os_family: 'ALL', instances: summary.instanceCount, missing: summary.totalMissing }, ...summary.osFamilies].map((o) => {
          const on = f.tab === o.os_family
          return (
            <button
              key={o.os_family}
              onClick={() => setF((p) => ({ ...p, tab: o.os_family }))}
              className={`inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-semibold transition-colors ${
                on ? 'bg-accentdim text-accent' : 'text-ink2 hover:bg-panel2'
              }`}
            >
              {o.os_family === 'ALL' ? 'All' : o.os_family}
              <span className="text-[12px] font-mono tabular-nums rounded-full px-1.5 py-0.5" style={{ background: on ? 'var(--panel)' : 'var(--panel2)', color: 'var(--ink3)' }}>{o.missing}</span>
            </button>
          )
        })}
      </div>

      {/* instance cards */}
      {visible.length === 0
        ? <Card className="p-4"><Empty icon={<ShieldPlus size={22} />}>No instances match these filters.</Empty></Card>
        : (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
            {visible.map((c) => <InstanceCardView key={c.instance.id} c={c} />)}
          </div>
        )}
    </div>
  )
}
