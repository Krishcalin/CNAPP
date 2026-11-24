/**
 * The organization Overview's insight panels: the estate by cloud, resources by type, open
 * findings by severity and category, what changed in the last thirty days, compliance,
 * toxic combinations and a shortlist of what to look at first.
 *
 * Every figure is one another screen already shows, read from the same hub routes, and each
 * panel links to that screen. Each panel loads on its own: a slow or failed read leaves the
 * rest of the Overview up, and the panel says what it could not read rather than drawing a
 * zero. Charts follow the console's rules for them: severity keeps its reserved status
 * colours with a label beside every one, ranked categories are one hue (their length is the
 * encoding, their names and counts are text), and a ratio is a meter, not a pie.
 */
import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import {
  ArrowRight, Biohazard, CircleAlert, Cloud, RotateCcw,
  ShieldCheck, BellOff, CheckCircle2,
} from 'lucide-react'
import { api } from '../api/client'
import { workflowApi } from '../api/workflow'
import { useFetch } from '../lib/useFetch'
import { useWorkspace } from '../state/workspaceContext'
import { Card, SevDot, StackBar } from './ui'
import { sevColor, scoreColor } from '../lib/format'
import { cap, serverCapNote } from '../lib/cap'
import { loadGraph, unreadNote } from '../lib/orgdata'
import { nodeMeta } from '../lib/nodes'
import { frameworkRate } from '../lib/crosswalk'
import { mergeAll } from '../lib/complianceDetail'
import { toxicRisks } from '../lib/toxic'
import { isSnoozed } from '../lib/workflow'
import { NO_FINDINGS_TEXT } from '../lib/findingsView'
import { PROVIDER_LABEL, type Provider } from '../lib/scopes'
import {
  findingBreakdown, resourceCounts, shortlist, trendWindow, trendWithheld, TREND_DAYS,
} from '../lib/overview'
import { RiskTrendChart } from './RiskTrendChart'
import type { RiskHistory } from '../lib/riskTrend'
import type { Clouds, FindingCatalogEntry, OrgOverview } from '../api/types'

const SEV_LABEL: Record<string, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }
const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`

function Panel({ title, to, cta, sub, children, className = '' }: {
  title: string; to?: string; cta?: string; sub?: ReactNode; children: ReactNode; className?: string
}) {
  return (
    <Card className={`flex flex-col ${className}`}>
      <div className="flex items-start justify-between gap-3 px-5 pt-4 pb-3">
        <div className="min-w-0">
          <h2 className="text-[16px] font-bold text-ink">{title}</h2>
          {sub && <div className="text-[12px] text-ink3 mt-0.5">{sub}</div>}
        </div>
        {to && <Link to={to} className="text-xs font-semibold text-accent hover:underline flex items-center gap-1 shrink-0 mt-0.5">{cta ?? 'View all'} <ArrowRight size={12} /></Link>}
      </div>
      <div className="px-5 pb-5 flex-1">{children}</div>
    </Card>
  )
}

/** A panel's body while it loads, and when its read failed: said, never a blank or a zero. */
function Waiting() { return <div className="text-sm text-ink3 py-2">Loading…</div> }
function Unread({ what, error }: { what: string; error: string }) {
  return <div className="text-sm py-1" style={{ color: 'var(--crit)' }}><b>{what} could not be read.</b> <span className="text-ink2">{error}</span></div>
}
function Quiet({ children }: { children: ReactNode }) {
  return <div className="text-sm text-ink3 py-2">{children}</div>
}

// ── 1. the estate, by cloud ────────────────────────────────────────────────────
function EstatePanel({ o, clouds }: { o: OrgOverview; clouds: Clouds | null }) {
  return (
    <Panel title="Cloud estate" to="/accounts" cta="Manage" sub="What is connected, and how much of it a scan covers">
      {!clouds ? (
        <Quiet>The per-cloud summary did not load. {plural(o.accounts_scanned, 'AWS account')} scanned; see Cloud Accounts for the rest.</Quiet>
      ) : clouds.providers.length === 0 ? (
        <Quiet>Nothing is connected yet.</Quiet>
      ) : (
        <div className="grid grid-cols-2 sm:grid-cols-3 gap-2.5">
          {clouds.providers.map((c) => {
            const uncovered = Math.max(0, c.scopes - c.covered)
            return (
              <Link key={c.provider} to={c.provider === 'aws' ? '/accounts' : '/accounts?tab=connections'}
                className="rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors px-3.5 py-3 flex flex-col gap-1.5">
                <div className="text-sm font-bold text-ink flex items-center gap-1.5"><Cloud size={14} className="text-ink3" />{PROVIDER_LABEL[c.provider as Provider] ?? c.provider}</div>
                <div className="text-2xl font-extrabold tabular-nums leading-none text-ink">{c.scopes.toLocaleString()}</div>
                <div className="text-[12px] text-ink3">{c.provider === 'aws' ? (c.scopes === 1 ? 'account' : 'accounts') : (c.scopes === 1 ? 'scope' : 'scopes')}</div>
                <div className="flex flex-wrap gap-x-2.5 gap-y-0.5 text-[12px] mt-0.5">
                  <span className="inline-flex items-center gap-1" style={{ color: 'var(--low)' }}><CheckCircle2 size={11} />{c.covered} covered</span>
                  {uncovered > 0 && <span className="inline-flex items-center gap-1" style={{ color: 'var(--high)' }}><CircleAlert size={11} />{uncovered} not scanned</span>}
                  {c.coverage_incomplete > 0 && <span className="inline-flex items-center gap-1" style={{ color: 'var(--med)' }}><CircleAlert size={11} />{c.coverage_incomplete} incomplete</span>}
                </div>
              </Link>
            )
          })}
        </div>
      )}
    </Panel>
  )
}

// ── 2. resources by type ───────────────────────────────────────────────────────
const RESOURCE_TILES = 8

function ResourcesPanel() {
  const { data, loading, error } = useFetch(() => loadGraph('org'), [])
  const counts = data ? resourceCounts(data.nodes) : null
  const tiles = counts ? cap(counts.kinds, RESOURCE_TILES) : null
  return (
    <Panel title="Resources by type" to="/inventory" cta="Cloud Assets"
      sub={counts ? `${plural(counts.total, 'resource')} across ${plural(counts.kinds.length, 'type')} in the AWS accounts' graphs` : 'From the scanned accounts’ graphs'}>
      {loading ? <Waiting /> : error ? <Unread what="The resource graph" error={error} /> : !counts || counts.total === 0 ? (
        <Quiet>No resource is in a stored graph yet. This means no scan has reached the estate. It does not mean the estate is empty.</Quiet>
      ) : (
        <>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            {tiles!.shown.map((k) => {
              const M = nodeMeta(k.kind)
              return (
                <Link key={k.kind} to="/inventory" title={`${k.count.toLocaleString()} ${k.label}`}
                  className="rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors px-3 py-2.5">
                  <div className="text-xl font-extrabold tabular-nums leading-none text-ink">{k.count.toLocaleString()}</div>
                  <div className="text-[12px] text-ink3 mt-1.5 flex items-center gap-1 truncate"><M.icon size={12} className="shrink-0" style={{ color: M.tone }} /><span className="truncate">{k.label}</span></div>
                </Link>
              )
            })}
          </div>
          {tiles!.note && <div className="text-[12px] text-ink3 mt-2">{tiles!.note} types, in Cloud Assets.</div>}
          {unreadNote(data!.unread) && <div className="text-[12px] mt-2" style={{ color: 'var(--high)' }}>{unreadNote(data!.unread)}</div>}
        </>
      )}
    </Panel>
  )
}

// ── 3. open findings ───────────────────────────────────────────────────────────
const CATEGORY_ROWS = 8

function FindingsPanel({ rows, error, loading, none }: {
  rows: FindingCatalogEntry[] | null; error: string | null; loading: boolean; none: boolean
}) {
  const [hover, setHover] = useState<string | null>(null)
  const b = rows ? findingBreakdown(rows) : null
  const cats = b ? cap(b.categories, CATEGORY_ROWS) : null
  const max = b ? Math.max(1, ...b.categories.map((c) => c.count)) : 1
  return (
    <Panel title="Open findings" to="/findings" sub={b ? `${plural(b.total, 'finding')} in ${plural(b.categories.length, 'category', 'categories')}` : undefined}>
      {loading ? <Waiting /> : error ? <Unread what="The findings" error={error} /> : none ? (
        <Quiet>No account has a completed scan, so there are no findings to count.</Quiet>
      ) : !b || b.total === 0 ? <Quiet>{NO_FINDINGS_TEXT}</Quiet> : (
        <>
          {/* severity: a headline number each, in the reserved status colour, always labelled */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 mb-3">
            {b.severities.map((s) => (
              <Link key={s.sev} to="/findings" className="rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors px-3 py-2.5"
                style={{ borderLeftWidth: 3, borderLeftColor: sevColor(s.sev) }}>
                <div className="text-2xl font-extrabold tabular-nums leading-none text-ink">{s.count.toLocaleString()}</div>
                <div className="text-[12px] text-ink2 mt-1.5 flex items-center gap-1.5"><SevDot sev={s.sev} />{SEV_LABEL[s.sev]} <span className="text-ink3">· {s.pct}%</span></div>
              </Link>
            ))}
          </div>
          <StackBar height={8} parts={b.severities.filter((s) => s.count).map((s) => ({ value: s.count, color: sevColor(s.sev) }))} />

          {/* categories: ranked bars in one hue; the name and the count are the text */}
          <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mt-4 mb-1.5">By category</div>
          <div className="flex flex-col gap-0.5">
            {cats!.shown.map((c) => (
              <Link key={c.key} to={`/findings?q=${encodeURIComponent(c.key)}`}
                onMouseEnter={() => setHover(c.key)} onMouseLeave={() => setHover(null)}
                onFocus={() => setHover(c.key)} onBlur={() => setHover(null)}
                title={`${c.key}: ${plural(c.count, 'finding')} (${Object.entries(c.counts).map(([k, n]) => `${n} ${k.toLowerCase()}`).join(', ')})`}
                className="grid items-center gap-x-3 rounded-lg px-1.5 py-1 hover:bg-panel2 transition-colors"
                style={{ gridTemplateColumns: 'minmax(7rem, 10rem) minmax(0, 1fr) 2.5rem' }}>
                <span className="text-xs font-semibold text-ink2 truncate flex items-center gap-1.5"><SevDot sev={c.worst} size={6} />{c.key}</span>
                <span className="block h-2.5 rounded-r" style={{ background: 'var(--line2)' }}>
                  <span className="block h-full rounded-r transition-opacity" style={{ width: `${Math.max(2, (100 * c.count) / max)}%`, background: 'var(--accent)', opacity: hover && hover !== c.key ? 0.45 : 1 }} />
                </span>
                <span className="text-xs font-bold tabular-nums text-ink text-right">{c.count.toLocaleString()}</span>
              </Link>
            ))}
          </div>
          {cats!.note && <div className="text-[12px] text-ink3 mt-1.5">{cats!.note} categories, on Findings.</div>}
          <div className="text-[12px] text-ink3 mt-1.5">The dot shows the worst severity in the category. Hover over a row to see the count for each severity.</div>
        </>
      )}
    </Panel>
  )
}

// ── 4. the last thirty days ────────────────────────────────────────────────────
function Stat({ icon, value, label, why, tone }: { icon: ReactNode; value: number | null; label: string; why?: string | null; tone?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-3.5 py-3">
      <span className="h-7 w-7 rounded-lg grid place-items-center mb-2" style={{ background: 'var(--panel2)', color: tone ?? 'var(--ink2)' }}>{icon}</span>
      {value === null
        ? <div className="text-[12px] font-semibold leading-tight text-ink3">{why}</div>
        : <div className="text-2xl font-extrabold tabular-nums leading-none text-ink">{value.toLocaleString()}</div>}
      <div className="text-[12px] text-ink3 mt-1.5">{label}</div>
    </div>
  )
}

function TrendsPanel({ accounts, histories }: {
  accounts: string[]; histories: { data: RiskHistory[] | null; loading: boolean; error: string | null }
}) {
  const { active: ws } = useWorkspace()
  const [now] = useState(() => Math.floor(Date.now() / 1000))
  const trends = { ...histories, data: histories.data ? trendWindow(histories.data, now) : null }
  // snoozed is a count of NOW, read from the workflow annotations; it fails on its own
  const snoozed = useFetch(async () => {
    const view = await workflowApi.annotations(ws, 'org', true)
    const now = Math.floor(Date.now() / 1000)
    return view.annotations.filter((a) => isSnoozed(a, now)).length
  }, [ws])
  const t = trends.data
  const why = t ? trendWithheld(t) : null
  return (
    <Panel title="Trends" to="/findings" sub={`The last ${TREND_DAYS} days${t && t.scans ? ` · ${plural(t.scans, 'scan')} across ${plural(t.accounts, 'account')}` : ''}`}>
      {accounts.length === 0 ? <Quiet>No account has a completed scan, so there is no history to count.</Quiet>
        : trends.loading ? <Waiting /> : trends.error ? <Unread what="The scan history" error={trends.error} /> : t && (
          <>
            <div className="grid grid-cols-2 gap-2.5">
              <Stat icon={<CircleAlert size={15} />} value={t.opened} label="Findings opened" why={why} tone="var(--high)" />
              <Stat icon={<CheckCircle2 size={15} />} value={t.closed} label="Findings closed" why={why} tone="var(--low)" />
              <Stat icon={<RotateCcw size={15} />} value={t.reopened} label="Reopened" why={why} tone="var(--med)" />
              <Stat icon={<BellOff size={15} />} value={snoozed.error || snoozed.loading ? null : (snoozed.data ?? 0)} label="Snoozed now"
                why={snoozed.loading ? 'Loading…' : 'The workflow annotations could not be read.'} />
            </div>
            <div className="text-[12px] text-ink3 mt-2">Opened, closed and reopened are the totals that the scans in this period reported. Snoozed is the number of findings that are snoozed now.</div>
            {t.unread.length > 0 && <div className="text-[12px] mt-1.5" style={{ color: 'var(--high)' }}>Not counted: {plural(t.unread.length, 'account')} whose history could not be read ({t.unread.map((u) => u.account).join(', ')}).</div>}
          </>
        )}
    </Panel>
  )
}

// ── 5. compliance ──────────────────────────────────────────────────────────────
function CompliancePanel({ accounts }: { accounts: string[] }) {
  const key = accounts.join(',')
  const { data, loading, error } = useFetch(async () => {
    const [cards, fw] = await Promise.all([
      Promise.all(accounts.map((a) => api.accountCompliance(a))),
      api.complianceFrameworks(),
    ])
    return { comp: mergeAll(cards), names: new Map(fw.frameworks.map((m) => [m.id, m.name])) }
  }, [key])
  const rows = data ? Object.entries(data.comp.native).map(([id, c]) => ({ id, c, r: frameworkRate(c) }))
    // assessed frameworks first, the lowest pass rate at the top; the unassessed after them
    .sort((a, b) => Number(b.r.assessed) - Number(a.r.assessed)
      || (a.r.assessed ? a.r.pct : 0) - (b.r.assessed ? b.r.pct : 0) || a.id.localeCompare(b.id)) : []
  return (
    <Panel title="Compliance" to="/compliance" sub="Directly tested frameworks · share of assessed controls that pass">
      {accounts.length === 0 ? <Quiet>No account has a completed scan, so no control has been assessed.</Quiet>
        : loading ? <Waiting /> : error ? <Unread what="The compliance scorecards" error={error} /> : rows.length === 0 ? (
          <Quiet>No framework scorecard in the scanned accounts.</Quiet>
        ) : (
          <div className="flex flex-col gap-3">
            {rows.map(({ id, c, r }) => (
              <Link key={id} to={`/compliance/framework/${encodeURIComponent(id)}`} className="block group" title={r.detail}>
                <div className="flex items-center justify-between gap-3 mb-1">
                  <span className="text-sm font-semibold text-ink flex items-center gap-1.5 min-w-0"><ShieldCheck size={13} className="text-ink3 shrink-0" /><span className="truncate group-hover:text-accent">{data!.names.get(id) ?? id}</span></span>
                  {r.assessed
                    ? <span className="text-sm font-bold tabular-nums text-ink shrink-0">{r.text}</span>
                    : <span className="text-xs font-semibold text-ink3 shrink-0">{r.text}</span>}
                </div>
                {/* a meter: the track is the unfilled part of the same bar, not a second series */}
                {r.assessed && <StackBar height={7} parts={[{ value: c.controls_passed, color: scoreColor(r.pct) }, { value: c.controls_failed, color: 'var(--line)' }]} />}
                <div className="text-[12px] text-ink3 mt-1">{r.detail}</div>
              </Link>
            ))}
          </div>
        )}
    </Panel>
  )
}

// ── 6. toxic combinations ──────────────────────────────────────────────────────
function ToxicPanel({ o }: { o: OrgOverview }) {
  const none = o.accounts_scanned === 0
  const t = toxicRisks(o.top_attack_paths).counts
  const note = serverCapNote(o.top_attack_paths.length, o.top_attack_paths_total)
  const lines: { n: number; text: ReactNode }[] = [
    { n: t.exposedToData, text: <><b>publicly exposed</b> and can reach <b>sensitive data</b></> },
    { n: t.kev, text: <>on a path through a <b>known-exploited vulnerability</b></> },
    { n: t.five, text: <>with <b>all five</b> toxic properties at once</> },
    { n: t.fourPlus, text: <>with <b>four or more</b> toxic properties</> },
    { n: t.total, text: <>with <b>two or more</b> toxic properties</> },
  ]
  return (
    <Panel title="Toxic combinations" to="/toxic-risks" sub="Resources that have several risk properties on one attack path">
      {none ? <Quiet>No account has a completed scan, so no path has been ranked.</Quiet> : (
        <>
          <div className="flex flex-col divide-y divide-line/60">
            {lines.map((l, i) => (
              <Link key={i} to="/toxic-risks" className="flex items-center gap-3 py-2 hover:bg-panel2 rounded-lg px-1.5 -mx-1.5 transition-colors">
                <span className="h-7 w-7 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: l.n ? 'var(--crit)' : 'var(--ink3)' }}><Biohazard size={14} /></span>
                <span className="text-sm text-ink2"><b className="text-ink tabular-nums">{l.n.toLocaleString()}</b> resource{l.n === 1 ? '' : 's'} {l.text}</span>
              </Link>
            ))}
          </div>
          {/* the organization roll-up is the hub's top-ranked paths, not all of them */}
          <div className="text-[12px] text-ink3 mt-2">
            Calculated from {note ? `the ${o.top_attack_paths.length} highest-ranked of ${o.top_attack_paths_total} attack paths, so the real counts can be higher` : `the ${plural(o.top_attack_paths.length, 'ranked attack path')} the hub lists for the organization`}.
          </div>
        </>
      )}
    </Panel>
  )
}

// ── 7. the shortlist ───────────────────────────────────────────────────────────
const SHORTLIST = 5

function ShortlistPanel({ rows, error, loading, o }: {
  rows: FindingCatalogEntry[] | null; error: string | null; loading: boolean; o: OrgOverview
}) {
  const items = rows ? cap(shortlist(rows, o.top_attack_paths), SHORTLIST) : null
  return (
    <Panel title="What to open first" to="/top-risks" cta="Top Risks" sub="The findings to open first: on an attack path, then by severity">
      {loading ? <Waiting /> : error ? <Unread what="The findings" error={error} /> : o.accounts_scanned === 0 ? (
        <Quiet>No account has a completed scan yet.</Quiet>
      ) : !items || items.total === 0 ? <Quiet>{NO_FINDINGS_TEXT}</Quiet> : (
        <>
          <div className="flex flex-col gap-2">
            {items.shown.map((r) => (
              <Link key={r.key} to={`/findings?detail=${encodeURIComponent(r.account ? `${r.account}::${r.check_id}` : r.check_id)}`}
                className="block rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors px-3 py-2.5"
                style={{ borderLeftWidth: 3, borderLeftColor: sevColor(r.severity) }}>
                <div className="flex items-center gap-2 flex-wrap">
                  <SevDot sev={r.severity} />
                  <span className="font-mono text-sm font-bold text-ink">{r.check_id}</span>
                  <span className="text-[12px] text-ink3">{SEV_LABEL[r.severity] ?? r.severity}</span>
                  {r.basis === 'path' && <span className="text-[12px] font-semibold" style={{ color: 'var(--crit)' }}>on an attack path · score {Math.round(r.score ?? 0)}</span>}
                </div>
                <div className="text-xs text-ink2 mt-1 line-clamp-2">{r.risk || 'This check has no written risk description.'}</div>
                <div className="text-[12px] text-ink3 mt-1 font-mono truncate">{r.asset || 'account-level'}{r.account ? ` · ${r.account}` : ''}{r.assetCount > 1 ? ` · ${r.assetCount} resources` : ''}</div>
              </Link>
            ))}
          </div>
          {items.note && <div className="text-[12px] text-ink3 mt-2">{items.note}, ranked on Top Risks.</div>}
        </>
      )}
    </Panel>
  )
}

/** The panels, laid out. `o` and `clouds` are what the Overview already read. */
export function OverviewInsights({ o, clouds }: { o: OrgOverview; clouds: Clouds | null }) {
  const findings = useFetch<FindingCatalogEntry[]>(() => api.orgFindings(), [])
  const accounts = o.accounts.map((a) => a.account)
  const none = o.accounts_scanned === 0
  // each account's scan history, read once for the Trends tiles and the risk-trend graph;
  // one account failing is recorded against it, not thrown
  const key = accounts.join(',')
  const histories = useFetch<RiskHistory[]>(() => Promise.all(accounts.map((account) => api.trend(account)
    .then((rows): RiskHistory => ({ account, rows }))
    .catch((e: unknown): RiskHistory => ({ account, error: (e as Error)?.message ?? String(e) })))), [key])
  return (
    <div className="flex flex-col gap-4 mb-4" data-tour="overview-insights">
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-4">
        <EstatePanel o={o} clouds={clouds} />
        <ResourcesPanel />
      </div>
      <div className="grid grid-cols-1 xl:grid-cols-[1.4fr_1fr] gap-4">
        <FindingsPanel rows={findings.data} error={findings.error} loading={findings.loading} none={none} />
        <TrendsPanel accounts={accounts} histories={histories} />
      </div>
      <RiskTrendChart histories={histories.data} loading={histories.loading} error={histories.error} none={accounts.length === 0} />
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <CompliancePanel accounts={accounts} />
        <ToxicPanel o={o} />
        <ShortlistPanel rows={findings.data} error={findings.error} loading={findings.loading} o={o} />
      </div>
    </div>
  )
}

