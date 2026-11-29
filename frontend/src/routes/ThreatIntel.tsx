import { useCallback, useMemo, useState } from 'react'
import {
  Crosshair, Flame, ShieldAlert, Search, RotateCcw, Globe, Users, Bug, FileWarning, ArrowRight,
} from 'lucide-react'
import { Link } from 'react-router'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import { ThreatIntelSources } from '../components/ThreatIntelSources'
import { cveHref } from '../lib/cveDetail'
import { iocTile } from '../lib/threatintel'
import { unscannedAccountsNote } from '../lib/orgdata'
import { serverCapNote } from '../lib/cap'
import type { IngestedVuln, IocHit, ThreatIntelView } from '../api/types'

const SEV: Record<string, { fg: string; bg: string }> = {
  CRITICAL: { fg: 'var(--crit)', bg: 'var(--critbg)' },
  HIGH: { fg: 'var(--high)', bg: 'var(--highbg)' },
  MEDIUM: { fg: 'var(--med)', bg: 'var(--medbg)' },
  LOW: { fg: 'var(--low)', bg: 'var(--lowbg)' },
}
const band = (b: string | undefined) => SEV[(b || '').toUpperCase()] ?? { fg: 'var(--ink3)', bg: 'var(--panel2)' }

// `value: null` is a figure the hub withheld: the tile prints the reason, never a zero.
function Kpi({ label, value, tone, active, onClick, note }: {
  label: string; value: number | null; tone: string; active?: boolean; onClick?: () => void; note?: string | null
}) {
  const Tag = onClick ? 'button' : 'div'
  return (
    <Tag onClick={onClick}
      className={`text-left rounded-2xl border bg-panel shadow-sm px-4 py-3 transition-all ${
        active ? 'border-transparent' : 'border-line'} ${onClick ? 'hover:bg-panel2' : ''}`}
      style={active ? { boxShadow: `0 0 0 2px ${tone}` } : undefined}>
      {value == null
        ? <div className="text-sm font-bold leading-tight text-ink2">not evaluated</div>
        : <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{value.toLocaleString()}</div>}
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{label}</div>
      {note && <div className="text-[12px] text-ink2 mt-1.5 leading-snug">{note}</div>}
    </Tag>
  )
}

function CveRow({ v }: { v: IngestedVuln }) {
  const ti = v.threat_intel
  if (!ti) return null
  const b = band(v.priority_band || v.severity)
  return (
    <Card className="p-4 flex flex-col gap-2.5 hover:border-accent/40 transition-colors">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0">
          {/* the CVE opens its own page: what it is, who exploits it, where it is */}
          <Link to={cveHref(v.cve)} title={`Open ${v.cve}`}
            className="text-sm font-bold text-ink truncate flex items-center gap-1.5 hover:text-accent hover:underline">
            <Bug size={14} className="shrink-0 text-ink3" />
            {v.cve}{ti.name ? <span className="text-ink3 font-normal"> · {ti.name}</span> : null}
          </Link>
          <div className="font-mono text-[12px] text-ink3 truncate">
            {v.package}{v.account ? ` · ${v.account}` : ''}
          </div>
        </div>
        <div className="flex items-center gap-1.5 shrink-0">
          {v.ti_actively_exploited && (
            <span className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[12px] font-bold"
                  style={{ color: 'var(--crit)', background: 'var(--critbg)' }}>
              <Flame size={11} /> ACTIVELY EXPLOITED
            </span>)}
          <span className="inline-flex items-center rounded-full px-2 py-0.5 text-[12px] font-bold uppercase"
                style={{ color: b.fg, background: b.bg }}>{v.priority_band || v.severity}</span>
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        {ti.actors.map((a) => <Chip key={`a${a}`} fg="var(--info)" bg="var(--panel2)"><Users size={10} className="inline -mt-0.5 mr-0.5" />{a}</Chip>)}
        {ti.ransomware.map((r) => <Chip key={`r${r}`} fg="var(--crit)" bg="var(--critbg)">{r}</Chip>)}
        {(ti.malware ?? []).map((m) => <Chip key={`m${m}`} fg="var(--high)" bg="var(--highbg)">{m}</Chip>)}
        {ti.campaigns.map((c) => <Chip key={`c${c}`} mono>{c}</Chip>)}
      </div>
      {(ti.reports ?? []).length > 0 && (
        <div className="text-[12px] text-ink3">
          Mentioned in: {(ti.reports ?? []).join(' · ')}
          {(ti.reports_total ?? 0) > (ti.reports ?? []).length && ` · and ${(ti.reports_total ?? 0) - (ti.reports ?? []).length} more`}
        </div>
      )}
      {/* whose statement this is: the pack, an operator feed, a MISP feed, OpenCTI */}
      <div className="flex items-end justify-between gap-3">
        <span className="text-[12px] text-ink3">{(ti.sources ?? []).length > 0 ? `Reported by: ${(ti.sources ?? []).join(', ')}` : ''}</span>
        <Link to={cveHref(v.cve)} className="text-xs font-semibold text-accent hover:underline inline-flex items-center gap-1 shrink-0">Details <ArrowRight size={12} /></Link>
      </div>
    </Card>
  )
}

function IocCard({ hits }: { hits: IocHit[] }) {
  if (!hits.length) return null
  return (
    <Card className="p-4 mb-4">
      <div className="text-sm font-bold text-ink mb-3 flex items-center gap-1.5">
        <FileWarning size={15} style={{ color: 'var(--crit)' }} /> IOC matches
        <span className="text-ink3 font-normal">— estate identifiers on a threat-intel blocklist</span>
      </div>
      <div className="flex flex-col gap-1.5">
        {hits.map((h, i) => (
          <div key={i} className="flex items-center gap-2 text-xs">
            {h.kind === 'domain' ? <Globe size={12} style={{ color: 'var(--crit)' }} /> : <FileWarning size={12} style={{ color: 'var(--crit)' }} />}
            <span className="font-mono text-ink2">{h.indicator}</span>
            <span className="text-ink3">{h.kind}</span>
            <span className="font-mono text-[12px] text-ink3 truncate">{h.node_kind} {h.node}{h.account ? ` · ${h.account}` : ''}</span>
            {(h.sources ?? []).length > 0 && <span className="text-[12px] text-ink3 shrink-0">listed by {(h.sources ?? []).join(', ')}</span>}
          </div>
        ))}
      </div>
    </Card>
  )
}

export function ThreatIntel() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  // `feedTick` moves when the hub's live feed changes (the sources panel says when), and
  // the estate's CVEs are read again against the new intelligence.
  const [feedTick, setFeedTick] = useState(0)
  const onFeedChanged = useCallback(() => setFeedTick((n) => n + 1), [])
  const fetched = useFetch(
    () => (org ? api.orgThreatIntel() : api.threatIntel(scope)), [scope, feedTick])
  // While a re-read is in flight the page keeps showing what it had, rather than blanking
  // to a spinner once a minute. A change of scope is a different question and does blank.
  const [kept, setKept] = useState<{ scope: string; view: ThreatIntelView } | null>(null)
  if (fetched.data && kept?.view !== fetched.data) setKept({ scope, view: fetched.data })
  const data = fetched.data ?? (kept && kept.scope === scope ? kept.view : null)
  const loading = fetched.loading && !data
  const error = fetched.error
  const [q, setQ] = useState('')
  const [activeOnly, setActiveOnly] = useState(false)

  const cves = useMemo(() => data?.cves ?? [], [data])
  const visible = useMemo(() => cves.filter((v) => {
    if (activeOnly && !v.ti_actively_exploited) return false
    if (q) {
      const s = q.toLowerCase()
      const ti = v.threat_intel
      const hay = [v.cve, ti?.name, ...(ti?.actors ?? []), ...(ti?.ransomware ?? []), ...(ti?.campaigns ?? []),
        ...(ti?.malware ?? []), ...(ti?.reports ?? []), ...(ti?.sources ?? [])]
        .filter(Boolean).join(' ').toLowerCase()
      if (!hay.includes(s)) return false
    }
    return true
  }), [cves, q, activeOnly])
  const dirty = q !== '' || activeOnly

  if (loading) return <Loader />
  if (error && !data) return <ErrorNote msg={error} />
  if (!data) return null
  const s = data.summary
  const ioc = iocTile(data)
  const cvesCut = serverCapNote(data.cves.length, data.cves_total)

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Crosshair size={22} className="text-accent" /> Threat Intel
        </h1>
        <p className="text-ink2 text-sm mt-1">
          Threat actor information for {org ? 'the scanned AWS accounts in view' : `account ${scope}`}. It shows which threat actors,
          campaigns and ransomware families exploit the CVEs you have, which CVEs are being exploited
          now, and which estate identifiers match an indicator blocklist. KEV says a vulnerability is
          exploited. This page says who exploits it, and the sources below say who reported it.
        </p>
        {org && <p className="text-ink3 text-xs mt-1">{unscannedAccountsNote(data, 'these figures')}</p>}
      </div>

      <ThreatIntelSources onFeedChanged={onFeedChanged} />
      {error && data && <div className="mb-4"><ErrorNote msg={`The latest read failed. This page shows the previous read: ${error}`} /></div>}

      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3 mb-4">
        <Kpi label="Actively exploited" value={s.actively_exploited} tone="var(--crit)"
             active={activeOnly} onClick={() => setActiveOnly((v) => !v)} />
        <Kpi label="CVEs with intel" value={s.enriched} tone="var(--ink)" />
        <Kpi label="IOC matches" value={ioc.value} note={ioc.note} tone="var(--high)" />
      </div>
      {cvesCut && (
        <div className="mb-4 text-xs text-ink2">
          The list below holds the first {data.cves.length.toLocaleString()} of {data.cves_total?.toLocaleString()} CVEs with threat actor information ({cvesCut}). The figures above count all of them.
        </div>
      )}

      {(s.top_actors.length > 0 || s.top_ransomware.length > 0) && (
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 mb-4 text-xs">
          {s.top_actors.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-ink3 font-semibold uppercase tracking-wide">Top actors</span>
              {s.top_actors.map((a) => <Chip key={a.name} fg="var(--info)" bg="var(--panel2)">{a.name} ({a.count})</Chip>)}
            </div>)}
          {s.top_ransomware.length > 0 && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-ink3 font-semibold uppercase tracking-wide">Ransomware</span>
              {s.top_ransomware.map((r) => <Chip key={r.name} fg="var(--crit)" bg="var(--critbg)">{r.name} ({r.count})</Chip>)}
            </div>)}
        </div>
      )}

      <IocCard hits={data.ioc_hits} />

      <Card className="p-3 mb-4 flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[180px]">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={q} onChange={(e) => setQ(e.target.value)}
            placeholder="Search CVE, actor, ransomware, campaign…"
            className="w-full rounded-lg border border-line bg-panel2 pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 focus:outline-none focus:border-accent" />
        </div>
        <button onClick={() => setActiveOnly((v) => !v)}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-semibold transition-colors ${
            activeOnly ? 'bg-accentdim text-accent' : 'text-ink2 hover:bg-panel2 border border-line'}`}>
          <Flame size={13} /> Actively exploited
        </button>
        {dirty && (
          <button onClick={() => { setQ(''); setActiveOnly(false) }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2">
            <RotateCcw size={13} /> Reset
          </button>
        )}
      </Card>

      {cves.length === 0
        ? <Card className="p-4"><Empty icon={<Crosshair size={22} />}>No CVE in this scope has threat actor information in the sources above. This alone is not a clean result: the page shows the same message when no image or host inventory has been ingested for the scope.</Empty></Card>
        : visible.length === 0
          ? <Card className="p-4"><Empty icon={<ShieldAlert size={22} />}>No CVEs match these filters.</Empty></Card>
          : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {visible.map((v) => <CveRow key={`${v.account ?? ''}:${v.node_id}:${v.cve}`} v={v} />)}
            </div>
          )}
    </div>
  )
}
