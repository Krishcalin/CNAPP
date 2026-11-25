/**
 * An application's findings, and one finding on a page of its own.
 *
 * Scorecards gives an application its counts. Its name opens `ApplicationFindings`: the
 * findings those counts are made of, each with what the scan found, where, what kind of
 * finding it is and what state it is in. A finding there opens `ApplicationFinding`: the
 * whole of one finding (the resource, the timeline, why this application owns it, the risk,
 * the impact, the fix, the compliance controls, and the same finding elsewhere in the
 * application).
 *
 * Both read GET /scorecards/{app_id}/findings, which runs the scorecard's own attribution,
 * so the page lists exactly what the card counted. An excepted finding is listed and marked,
 * never counted as open and never shown as fixed.
 */
import { useState, type ReactNode } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import {
  ArrowLeft, ChevronRight, ClipboardCheck, Crown, Search, Users, X, Cloud, AlertTriangle,
  Bug, Settings2, Database, Code2, type LucideIcon,
} from 'lucide-react'
import { api } from '../api/client'
import type { AppFinding, AppFindings } from '../api/types'
import { useFetch } from '../lib/useFetch'
import { Card, Chip, CopyField, Empty, ErrorNote, Loader, SevDot, StackBar } from '../components/ui'
import { sevBg, sevColor, relTime } from '../lib/format'
import {
  appHref, byCheck, dateOf, filterFindings, filtersActive, findingHref, ruleLabel, siblings,
  stateCounts, stateOf, typeOf, DEFAULT_FILTERS, RULE_MEANING, SEV_ORDER, STATE_LABEL,
  STATE_MEANING, STATE_ORDER, TYPE_LABEL, UNOWNED,
  type AppFilters, type FindingState, type FindingType,
} from '../lib/appFindings'

const SEV_SHORT: Record<string, string> = { CRITICAL: 'Crit', HIGH: 'High', MEDIUM: 'Med', LOW: 'Low' }
const SEV_LABEL: Record<string, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }
const STATE_TONE: Record<FindingState, { fg: string; bg: string }> = {
  open: { fg: 'var(--crit)', bg: 'var(--critbg)' },
  excepted: { fg: 'var(--med)', bg: 'var(--medbg)' },
  resolved: { fg: 'var(--low)', bg: 'var(--lowbg)' },
}
const TYPE_ICON: Record<FindingType, LucideIcon> = { misconfig: Settings2, vuln: Bug, data: Database, code: Code2 }
const PAGE = 'p-6 md:p-8 max-w-[1440px] mx-auto'
/** The scorecard is computed over the workspace's AWS accounts only (the hub's
 *  `scorecards` and `application_findings`), so every finding here is an AWS one. */
const CLOUD = 'AWS'

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`
const sevParts = (c: Record<string, number>) =>
  SEV_ORDER.filter((s) => c[s]).map((s) => ({ value: c[s], color: sevColor(s) }))

function Tile({ n, label, tone }: { n: number | string; label: string; tone?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[92px]">
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{n}</div>
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
    </div>
  )
}

function SevBadge({ sev }: { sev: string }) {
  return (
    <span className="inline-flex items-center gap-1 text-xs font-bold px-2 py-0.5 rounded-full whitespace-nowrap" style={{ color: sevColor(sev), background: sevBg(sev) }}>
      <SevDot sev={sev} />{SEV_LABEL[sev] ?? sev}
    </span>
  )
}

function StateBadge({ s }: { s: FindingState }) {
  return <span title={STATE_MEANING[s]} className="inline-flex rounded-full px-2 py-0.5 text-xs font-bold whitespace-nowrap" style={{ color: STATE_TONE[s].fg, background: STATE_TONE[s].bg }}>{STATE_LABEL[s]}</span>
}

function TypeChip({ t }: { t: FindingType }) {
  const Icon = TYPE_ICON[t]
  return <Chip><Icon size={11} className="mr-1" />{TYPE_LABEL[t]}</Chip>
}

/** The application's name line, shared by both pages. The unattributed bucket is not an
 *  application and is never dressed as one. */
function AppLine({ d }: { d: AppFindings }) {
  if (d.app.app_id === UNOWNED) {
    return <span className="text-[12px] font-semibold rounded px-1.5 py-0.5" style={{ background: 'var(--highbg)', color: 'var(--high)' }}>no owner — not an application</span>
  }
  return (
    <>
      <span className="inline-flex items-center gap-1"><Users size={12} />{d.app.owner || 'no owner recorded'}</span>
      {d.app.criticality === 'crown-jewel' && <span className="inline-flex items-center gap-1 font-semibold" style={{ color: 'var(--gold)' }}><Crown size={11} />crown jewel</span>}
      {d.app.criticality && d.app.criticality !== 'crown-jewel' && <span>· {d.app.criticality}</span>}
      {d.app.portfolio && <span>· {d.app.portfolio}</span>}
    </>
  )
}
const appName = (d: AppFindings) => d.app.name ?? 'Unowned findings'

function useAppFindings(appId: string) {
  return useFetch<AppFindings>(() => api.applicationFindings(appId), [appId])
}

function NotFound({ back, children }: { back: ReactNode; children: ReactNode }) {
  return <div className={PAGE}>{back}<Card><Empty icon={<ClipboardCheck size={26} />}>{children}</Empty></Card></div>
}

// ── the application: every finding its scorecard counts ─────────────────────────
function FindingRow({ f, appId }: { f: AppFinding; appId: string }) {
  const s = stateOf(f)
  return (
    <Link to={findingHref(appId, f.key)}
      className="block rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors p-3"
      style={{ borderLeftWidth: 3, borderLeftColor: s === 'open' ? sevColor(f.severity) : 'var(--line)' }}>
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-mono text-sm font-bold text-ink">{f.check_id}</span>
            <SevBadge sev={f.severity} />
            <StateBadge s={s} />
            <TypeChip t={typeOf(f)} />
            {f.section && <Chip>{f.section}</Chip>}
            {f.result_status === 'WARN' && <span title="The scan could not confirm this either way; the record does not state the fact."><Chip fg="var(--med)" bg="var(--medbg)">warning</Chip></span>}
          </div>
          <div className="text-sm text-ink2 mt-1.5">{f.message || 'What the scan saw on this resource was not recorded.'}</div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 mt-2 text-[12px] text-ink3">
            <span className="font-mono text-ink2 break-all">{f.resource || 'the account itself'}</span>
            <span className="font-mono">{f.account}</span>
            {f.region && f.region !== 'global' && <span>{f.region}</span>}
            <span>first seen {f.first_seen_epoch ? relTime(f.first_seen_epoch) : 'not recorded'}</span>
            {s === 'resolved' && <span>resolved {f.resolved_epoch ? relTime(f.resolved_epoch) : '(date not recorded)'}</span>}
            <span title={RULE_MEANING[f.rule]}>{ruleLabel(f.rule)}</span>
          </div>
        </div>
        <ChevronRight size={16} className="mt-1 shrink-0 text-ink3" />
      </div>
    </Link>
  )
}

export function ApplicationFindings() {
  const { appId = '' } = useParams()
  const { data, loading, error } = useAppFindings(appId)
  const [f, setF] = useState<AppFilters>(DEFAULT_FILTERS)

  const back = <Link to="/scorecards" className="inline-flex items-center gap-1 text-sm text-accent hover:underline mb-3"><ArrowLeft size={15} /> Scorecards</Link>
  if (loading) return <Loader />
  if (error) return <div className={PAGE}>{back}<ErrorNote msg={error} /></div>
  if (!data) return null

  const rows = data.findings
  const shown = filterFindings(rows, f)
  const states = stateCounts(rows)
  const checks = byCheck(rows)
  const sev = data.counts.open_by_severity
  const dirty = filtersActive(f)
  const unowned = data.app.app_id === UNOWNED
  // open findings set aside by an exception; the scorecard's own figure also counts
  // resolved findings that still carry one, and the difference is said below the tiles
  const exceptedOpen = data.counts.excepted_open ?? data.counts.excepted

  const chip = (on: boolean, onClick: () => void, children: ReactNode, tone = 'var(--accent)', bg = 'var(--panel2)') => (
    <button onClick={onClick} aria-pressed={on}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={on ? { color: tone, background: bg, borderColor: tone }
        : { color: 'var(--ink2)', background: 'var(--panel)', borderColor: 'var(--line)' }}>
      {children}
    </button>
  )

  return (
    <div className={PAGE}>
      {back}
      <div className="mb-4">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          {unowned ? <AlertTriangle size={22} style={{ color: 'var(--high)' }} /> : <ClipboardCheck size={22} className="text-accent" />} {appName(data)}
        </h1>
        <p className="text-ink2 text-sm mt-1 flex items-center gap-2 flex-wrap">
          <AppLine d={data} />
          <span>· {plural(data.counts.total, 'finding')}</span>
          {data.app.accounts.length > 0 && <span>· owns {plural(data.app.accounts.length, 'account')}</span>}
        </p>
        {unowned && <p className="text-xs text-ink3 mt-1">No application claims these findings. Under Applications, define one that names the account, a tag or the resource. The findings then move to its scorecard.</p>}
      </div>

      {data.findings_truncated && (
        <Card className="p-3 mb-4 text-sm" >
          <span style={{ color: 'var(--high)' }} className="font-semibold">This list is cut.</span>{' '}
          <span className="text-ink2">It shows the first {rows.length} of {data.findings_total} findings, open and worst first. The five tiles count all {data.findings_total}. The by-check panel, the filter counts and the list cover only the {rows.length} listed.</span>
        </Card>
      )}

      {data.counts.total === 0 ? (
        <Card><Empty icon={<ClipboardCheck size={26} />}>{unowned ? 'Every finding is claimed by an application.' : 'No finding is attributed to this application in this period. This does not mean the application is clean. It means no scanned finding matched its accounts, tags or pinned resources.'}</Empty></Card>
      ) : (
        <>
          {/* ── summary ── */}
          <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-3 mb-4">
            <Card className="p-4">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">What the scorecard counts</div>
              <div className="flex flex-wrap gap-2 mb-3">
                <Tile n={data.counts.open} label="Open" tone={data.counts.open ? 'var(--crit)' : 'var(--low)'} />
                <Tile n={sev.CRITICAL ?? 0} label="Critical" tone={sev.CRITICAL ? sevColor('CRITICAL') : 'var(--ink3)'} />
                <Tile n={sev.HIGH ?? 0} label="High" tone={sev.HIGH ? sevColor('HIGH') : 'var(--ink3)'} />
                <Tile n={exceptedOpen} label="Excepted" tone={exceptedOpen ? 'var(--med)' : 'var(--ink3)'} />
                <Tile n={data.counts.resolved} label="Resolved" tone={data.counts.resolved ? 'var(--low)' : 'var(--ink3)'} />
              </div>
              <StackBar parts={sevParts(sev).length ? sevParts(sev) : [{ value: 1, color: 'var(--line)' }]} height={10} />
              <div className="mt-2 flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3">
                {SEV_ORDER.map((s) => (
                  <span key={s} className="inline-flex items-center gap-1">
                    <i className="inline-block h-2 w-2 rounded-sm" style={{ background: sevColor(s) }} />{SEV_LABEL[s]} {sev[s] ?? 0}
                  </span>
                ))}
                <span>Open findings only. Excepted and resolved findings are counted separately.</span>
              </div>
              {data.counts.excepted > exceptedOpen && (
                <div className="mt-2 text-[12px] text-ink3">
                  The scorecard shows {data.counts.excepted} excepted: it also counts {data.counts.excepted - exceptedOpen} resolved finding{data.counts.excepted - exceptedOpen === 1 ? '' : 's'} that still carr{data.counts.excepted - exceptedOpen === 1 ? 'ies' : 'y'} an active exception.
                </div>
              )}
              {Object.keys(data.by_rule).length > 0 && (
                <div className="mt-3 pt-3 border-t border-line2 text-[12px] text-ink3 flex flex-wrap gap-x-3 gap-y-1">
                  <span className="font-semibold text-ink2">{unowned ? 'Why they are unowned' : 'Why they are here'}</span>
                  {Object.entries(data.by_rule).map(([rule, n]) => <span key={rule} title={RULE_MEANING[rule]}>{ruleLabel(rule)} <b className="text-ink2">{n}</b></span>)}
                </div>
              )}
            </Card>

            <Card className="p-2">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 px-2 pt-2 pb-1">Findings by check{data.findings_truncated && ` · of the ${rows.length} listed`}</div>
              <div className="max-h-[220px] overflow-y-auto">
                {checks.map((c) => {
                  const active = f.check === c.check_id
                  return (
                    <button key={c.check_id} onClick={() => setF({ ...f, check: active ? null : c.check_id })} aria-pressed={active}
                      className="w-full grid grid-cols-[1fr_auto] items-center gap-x-3 px-2 py-1.5 rounded-lg hover:bg-panel2 transition-colors text-left"
                      style={active ? { background: 'var(--panel2)', boxShadow: 'inset 2px 0 0 var(--accent)' } : undefined}>
                      <div className="min-w-0 flex items-center gap-2">
                        <SevDot sev={c.open ? c.severity : ''} />
                        <span className="font-mono text-sm font-semibold text-ink truncate">{c.check_id}</span>
                      </div>
                      <span className="text-xs tabular-nums text-ink3">
                        <b style={{ color: c.open ? sevColor(c.severity) : 'var(--ink3)' }}>{c.open} open</b>{c.total > c.open && ` · ${c.total} in all`}
                      </span>
                    </button>
                  )
                })}
              </div>
            </Card>
          </div>

          {/* ── filters ── */}
          <div className="flex flex-wrap items-center gap-2 mb-4">
            <div className="relative">
              <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
              <input value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} placeholder="Search check, resource, account…"
                className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-64" />
            </div>
            {STATE_ORDER.filter((s) => states[s] > 0).map((s) => chip(f.state === s, () => setF({ ...f, state: f.state === s ? null : s }),
              <>{STATE_LABEL[s]} {states[s]}</>, STATE_TONE[s].fg, STATE_TONE[s].bg))}
            <span className="w-px h-5" style={{ background: 'var(--line)' }} />
            {SEV_ORDER.map((s) => chip(f.sev === s, () => setF({ ...f, sev: f.sev === s ? null : s }),
              <><SevDot sev={s} />{SEV_SHORT[s]}</>, sevColor(s), sevBg(s)))}
            {f.check && (
              <button onClick={() => setF({ ...f, check: null })} className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border font-mono" style={{ color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }}>
                {f.check}<X size={11} />
              </button>
            )}
            {dirty && <button onClick={() => setF(DEFAULT_FILTERS)} className="text-xs text-ink3 hover:text-ink2 ml-1">Reset</button>}
            <span className="text-xs text-ink3 ml-auto tabular-nums">{shown.length} of {rows.length}</span>
          </div>

          {shown.length === 0
            ? <Card><Empty icon={<ClipboardCheck size={26} />}>No findings match these filters.</Empty></Card>
            : <div className="flex flex-col gap-2">{shown.map((r) => <FindingRow key={r.key} f={r} appId={appId} />)}</div>}
        </>
      )}
    </div>
  )
}

// ── one finding, in full ─────────────────────────────────────────────────────────
function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <Card className="p-4">
      <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-2.5">{title}</div>
      {children}
    </Card>
  )
}

function Fact({ k, children }: { k: string; children: ReactNode }) {
  return (
    <div className="flex justify-between gap-4 py-1.5 border-b border-line/50 last:border-0 text-sm">
      <span className="text-ink3 shrink-0">{k}</span>
      <span className="text-ink2 text-right min-w-0 break-words">{children}</span>
    </div>
  )
}

export function ApplicationFinding() {
  const { appId = '' } = useParams()
  const [params] = useSearchParams()
  const key = params.get('f') ?? ''
  const { data, loading, error } = useAppFindings(appId)

  const back = <Link to={appHref(appId)} className="inline-flex items-center gap-1 text-sm text-accent hover:underline mb-3"><ArrowLeft size={15} /> {data ? appName(data) : 'Application'}</Link>
  if (loading) return <Loader />
  if (error) return <div className={PAGE}>{back}<ErrorNote msg={error} /></div>
  if (!data) return null

  const f = data.findings.find((r) => r.key === key)
  if (!f) {
    return (
      <NotFound back={back}>
        This finding is not in the list for {appName(data)}.
        {data.findings_truncated
          ? ` The list is cut at ${data.findings.length} of ${data.findings_total}, so it may be one of those not listed.`
          : ' It may have been resolved before this period, or re-attributed to another application.'}
      </NotFound>
    )
  }

  const s = stateOf(f)
  const type = typeOf(f)
  const w = data.checks[f.check_id]
  const same = siblings(data.findings, f)
  const frameworks = Object.entries(w?.compliance ?? {})

  return (
    <div className={PAGE}>
      {back}
      <div className="mb-5">
        <div className="flex items-center gap-2 flex-wrap">
          <h1 className="text-2xl font-extrabold tracking-tight text-ink font-mono">{f.check_id}</h1>
          <SevBadge sev={f.severity} />
          <StateBadge s={s} />
          <TypeChip t={type} />
          <Chip><Cloud size={11} className="mr-1" />{CLOUD}</Chip>
          {f.section && <Chip>{f.section}</Chip>}
        </div>
        <p className="text-ink text-base mt-2">{f.message || 'What the scan saw on this resource was not recorded.'}</p>
        <p className="text-ink3 text-xs mt-1">{STATE_MEANING[s]}{f.result_status === 'WARN' && ' The scan reported this as a warning: it could not confirm the fact either way.'}</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,2fr)_minmax(0,1fr)] gap-4">
        <div className="flex flex-col gap-4 min-w-0">
          <Section title="Why it matters">
            <p className="text-sm text-ink2">{w?.risk || 'No risk description is recorded for this check.'}</p>
          </Section>
          <Section title="Business impact">
            <p className="text-sm text-ink2">{w?.impact || 'No impact description is recorded for this check.'}</p>
          </Section>
          <Section title="How to fix it">
            {w && w.steps.length > 0
              ? <ol className="list-decimal pl-5 text-sm text-ink2 flex flex-col gap-1.5 mb-3">{w.steps.map((step, i) => <li key={i}>{step}</li>)}</ol>
              : !w?.remediation_cmd && <p className="text-sm text-ink3">No remediation is recorded for this check.</p>}
            {w?.remediation_cmd && <CopyField text={w.remediation_cmd} />}
          </Section>
          <Section title={`The same finding elsewhere in ${appName(data)} · ${same.length}`}>
            {same.length === 0
              ? <p className="text-sm text-ink3">This is the only resource of this application with this finding.</p>
              : (
                <div className="flex flex-col divide-y divide-line/60 max-h-[320px] overflow-y-auto">
                  {same.map((r) => (
                    <Link key={r.key} to={findingHref(appId, r.key)} className="flex items-center gap-3 py-2 px-2 -mx-2 rounded-lg hover:bg-panel2 transition-colors">
                      <StateBadge s={stateOf(r)} />
                      <span className="min-w-0 flex-1">
                        <span className="font-mono text-[12px] text-ink block break-all">{r.resource || 'the account itself'}</span>
                        <span className="text-[12px] text-ink3">{r.account}{r.region && r.region !== 'global' ? ` · ${r.region}` : ''}</span>
                      </span>
                      <ChevronRight size={14} className="text-ink3 shrink-0" />
                    </Link>
                  ))}
                </div>
              )}
          </Section>
        </div>

        <div className="flex flex-col gap-4 min-w-0">
          <Section title="Affected resource">
            <Fact k="Resource"><span className="font-mono text-[12px] break-all">{f.resource || 'the account itself'}</span></Fact>
            <Fact k="Cloud">{CLOUD}</Fact>
            <Fact k="Account"><span className="font-mono">{f.account}</span></Fact>
            <Fact k="Region">{f.region || 'not recorded'}</Fact>
            <Fact k="Service">{f.section || 'not recorded'}</Fact>
            <Fact k="Kind of finding">{TYPE_LABEL[type]}</Fact>
          </Section>
          <Section title="Timeline">
            <Fact k="First seen">{dateOf(f.first_seen_epoch) || 'not recorded'}</Fact>
            <Fact k="Last seen">{dateOf(f.last_seen_epoch) || 'not recorded'}</Fact>
            <Fact k="Scans it appeared in">{f.times_seen ?? 'not recorded'}</Fact>
            <Fact k="Reopened">{f.reopen_count == null ? 'not recorded' : f.reopen_count === 0 ? 'never' : plural(f.reopen_count, 'time')}</Fact>
            <Fact k="Resolved">{f.open ? 'not resolved' : dateOf(f.resolved_epoch) || 'date not recorded'}</Fact>
            <Fact k="Waiver">{f.excepted ? 'an active waiver covers it' : 'none active'}</Fact>
          </Section>
          <Section title={data.app.app_id === UNOWNED ? 'Why no application owns it' : `Why ${appName(data)} owns it`}>
            <div className="text-sm font-semibold text-ink">{ruleLabel(f.rule)}</div>
            <p className="text-sm text-ink2 mt-1">{RULE_MEANING[f.rule] ?? 'The attribution rule is not one this console knows.'}</p>
            {f.basis && <p className="text-[12px] text-ink3 mt-2">Basis: <span className="font-mono">{f.basis}</span></p>}
            {f.candidates.length > 0 && <p className="text-[12px] text-ink3 mt-1">Applications that claim it: <span className="font-mono">{f.candidates.join(', ')}</span></p>}
          </Section>
          <Section title="Compliance controls">
            {frameworks.length === 0
              ? <p className="text-sm text-ink3">This check is not mapped to a framework control.</p>
              : <div className="flex flex-wrap gap-1.5">{frameworks.map(([fw, c]) => (
                  <span key={fw} className="text-[12px] font-semibold text-ink2 rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)' }}>{fw} <span className="font-mono">{c}</span></span>
                ))}</div>}
          </Section>
        </div>
      </div>
    </div>
  )
}
