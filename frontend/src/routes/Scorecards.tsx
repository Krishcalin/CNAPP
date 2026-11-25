/**
 * Scorecards — FR-2, rendered so that what the backend refuses to say stays refused.
 *
 * WHY THIS SCREEN IS MOSTLY ABOUT ABSENCE
 * ---------------------------------------
 * The assembler spends most of its effort withholding: a grade with no risk model
 * behind it, a rank with no asset count to normalise by, a trend with no prior
 * month, a closure rate quoted without the approvals that produced it. Every one
 * of those arrives here as `null` plus a sentence explaining itself.
 *
 * A screen that renders those as "—" would undo all of it. An em-dash reads as
 * "zero", or as "nothing to see", and the reader moves on. So a withheld figure
 * gets the reason in its place — that discipline is preserved under the richer
 * card layout, never traded for it.
 *
 * THE UNOWNED ROW
 * ---------------
 * Findings no application claims appear as a card with no owner and no grade,
 * styled so it cannot be mistaken for an application, pinned below the owned ones.
 * It is the single most useful line on the page for anyone deciding whether the
 * registry is finished, which is why it is on the page rather than in a footnote.
 */
import { useState, type ReactNode } from 'react'
import {
  ClipboardCheck, AlertTriangle, Crown, Info, ShieldQuestion, Users, Search, ShieldAlert, ChevronRight,
} from 'lucide-react'
import { api } from '../api/client'
import type { Scorecard, ScorecardPack } from '../api/types'
import { useFetch } from '../lib/useFetch'
import { Card, Empty, ErrorNote, Loader, StackBar } from '../components/ui'
import { Link } from 'react-router'
import { appHref } from '../lib/appFindings'

const UNOWNED = '__unattributed__'
const GRADE_TONE: Record<string, string> = {
  A: 'var(--ok)', B: 'var(--ok)', C: 'var(--med)', D: 'var(--high)', E: 'var(--crit)',
}
const riskTone = (c: Scorecard) => c.open_critical > 0 ? 'var(--crit)' : c.open_high > 0 ? 'var(--high)' : 'var(--line)'

/** A figure the backend declined to produce, with the decline shown in its place. */
function Withheld({ what, why }: { what: string; why: string }) {
  return (
    <div className="flex items-start gap-1.5 text-[12px] leading-snug text-ink3">
      <ShieldQuestion size={12} className="mt-px shrink-0" />
      <span><span className="font-semibold">{what} withheld.</span> {why}</span>
    </div>
  )
}

function GradeBlock({ c }: { c: Scorecard }) {
  if (c.grade === null) {
    return (
      <div className="shrink-0 text-center">
        <div className="text-2xl font-black leading-none text-ink3">··</div>
        <div className="text-[11px] text-ink3 mt-1">no grade</div>
      </div>
    )
  }
  return (
    <div className="shrink-0 text-center">
      <div className="text-3xl font-black leading-none" style={{ color: GRADE_TONE[c.grade] ?? 'var(--ink2)' }}>{c.grade}</div>
      <div className="text-[12px] text-ink3 mt-0.5 tabular-nums">posture {c.posture}</div>
    </div>
  )
}

function Counts({ c }: { c: Scorecard }) {
  return (
    <div className="flex items-center gap-4 text-xs tabular-nums">
      <span><b className="text-base" style={{ color: 'var(--crit)' }}>{c.open_critical}</b><span className="text-ink3 ml-1">critical</span></span>
      <span><b className="text-base" style={{ color: 'var(--high)' }}>{c.open_high}</b><span className="text-ink3 ml-1">high</span></span>
      {c.excepted > 0 && (
        // Segregated, never merged (OW2-SC-008). A different tone so it reads as
        // "set aside by decision", not "fixed".
        <span className="rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)' }}>
          <b>{c.excepted}</b><span className="text-ink3 ml-1">excepted</span>
        </span>
      )}
    </div>
  )
}

function AppCard({ c }: { c: Scorecard }) {
  const unowned = c.app_id === UNOWNED
  return (
    <div className="rounded-2xl border bg-panel shadow-sm p-4 flex flex-col gap-3"
      style={{
        borderColor: unowned ? 'var(--high)' : 'var(--line)',
        borderLeftWidth: 3, borderLeftColor: unowned ? 'var(--high)' : riskTone(c),
        background: unowned ? 'var(--panel2)' : 'var(--panel)',
      }}>
      <div className="flex items-start gap-4">
        <GradeBlock c={c} />
        <div className="flex-1 min-w-0 flex flex-col gap-1.5">
          <div className="flex items-center gap-2 flex-wrap">
            {/* the name opens the findings these counts are made of */}
            <Link to={appHref(c.app_id)} className="font-bold text-ink hover:text-accent hover:underline inline-flex items-center gap-1">{c.name}<ChevronRight size={14} className="text-ink3" /></Link>
            {unowned ? (
              <span className="text-[11px] font-semibold rounded px-1.5 py-0.5" style={{ background: 'var(--highbg)', color: 'var(--high)' }}>no owner — not an application</span>
            ) : (
              <>
                <span className="text-xs text-ink3 flex items-center gap-1"><Users size={11} />{c.owner || 'unassigned'}</span>
                {c.criticality === 'crown-jewel' && (
                  <span className="text-[11px] font-semibold rounded px-1.5 py-0.5 flex items-center gap-1" style={{ background: 'var(--goldbg)', color: 'var(--gold)' }}><Crown size={9} />crown jewel</span>
                )}
                {c.portfolio && <span className="text-[11px] text-ink3 rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)' }}>{c.portfolio}</span>}
              </>
            )}
          </div>
          <Counts c={c} />
          <div className="text-[12px] text-ink2 leading-snug">{c.sla_line}</div>
        </div>
        {(c.rank !== null || c.trend) && (
          <div className="shrink-0 flex flex-col gap-1 items-end text-right">
            {c.rank !== null && (
              <div className="text-xs text-ink2 tabular-nums">rank <b className="text-ink">{c.rank}</b> of {c.peers}
                <div className="text-[11px] text-ink3">{c.per_100_assets} per 100 assets</div></div>
            )}
            {c.trend && <div className="text-[12px]" style={{ color: c.trend.direction === 'worsened' ? 'var(--crit)' : 'var(--ok)' }}>{c.trend.render}</div>}
          </div>
        )}
      </div>

      {/* Every withheld figure states itself here rather than rendering as a dash. */}
      {(c.grade_withheld || c.score_caveat || c.rank_withheld || (!c.trend && !unowned)) && (
        <div className="flex flex-col gap-1 pt-2 border-t" style={{ borderColor: 'var(--line2)' }}>
          {c.grade_withheld && <Withheld what="Grade" why={c.grade_withheld} />}
          {/* A grade scored on part of the model says so beside the letter. */}
          {!c.grade_withheld && c.score_caveat && (
            <div className="text-[12px] leading-snug text-ink3"><span className="font-semibold">What this grade is based on.</span> {c.score_caveat}</div>
          )}
          {c.rank_withheld && <Withheld what="Peer rank" why={c.rank_withheld} />}
          {!c.trend && !unowned && <Withheld what="Trend" why="There is no earlier period to compare with. This is a first scorecard. It is not a month with no change." />}
        </div>
      )}
    </div>
  )
}

function Tile({ n, label, tone }: { n: number | string; label: string; tone?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[96px]">
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{n}</div>
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
    </div>
  )
}

function Summary({ pack, apps }: { pack: ScorecardPack; apps: Scorecard[] }) {
  const cov = pack.coverage
  const totalCrit = pack.scorecards.reduce((n, c) => n + c.open_critical, 0)
  const totalHigh = pack.scorecards.reduce((n, c) => n + c.open_high, 0)
  const bad = !cov.complete && cov.total > 0
  const parts = [
    { value: cov.attributed, color: 'var(--ok)' },
    { value: cov.unattributed, color: 'var(--high)' },
    { value: cov.ambiguous, color: 'var(--med)' },
  ].filter((p) => p.value > 0)
  return (
    <Card className="p-4">
      <div className="flex items-center gap-2 text-xs font-bold uppercase tracking-wide text-ink3 mb-3">
        {bad ? <AlertTriangle size={13} style={{ color: 'var(--high)' }} /> : <Info size={13} />} Portfolio attribution
      </div>
      <div className="flex flex-wrap gap-2 mb-3">
        <Tile n={apps.length} label="Applications" />
        <Tile n={`${cov.pct.toFixed(0)}%`} label="Attributed" tone={cov.complete ? 'var(--ok)' : 'var(--high)'} />
        <Tile n={totalCrit} label="Open critical" tone={totalCrit ? 'var(--crit)' : 'var(--ink)'} />
        <Tile n={totalHigh} label="Open high" tone={totalHigh ? 'var(--high)' : 'var(--ink)'} />
      </div>
      <StackBar height={10} parts={parts.length ? parts : [{ value: 1, color: 'var(--line)' }]} />
      <div className="flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3 mt-2">
        <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--ok)' }} /><b className="text-ink2">{cov.attributed}</b> attributed</span>
        <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--high)' }} /><b className="text-ink2">{cov.unattributed}</b> unowned</span>
        {cov.ambiguous > 0 && <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--med)' }} /><b className="text-ink2">{cov.ambiguous}</b> ambiguous</span>}
      </div>
      <p className="text-xs text-ink2 leading-snug mt-3 pt-3 border-t" style={{ borderColor: 'var(--line2)' }}>{pack.headline}</p>
    </Card>
  )
}

export function Scorecards() {
  const { data, loading, error } = useFetch<ScorecardPack>(() => api.scorecards(), [])
  const [q, setQ] = useState('')
  const [crownOnly, setCrownOnly] = useState(false)
  const [critOnly, setCritOnly] = useState(false)

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  const note = api.sampleFr2Note()
  const apps = data.scorecards.filter((c) => c.app_id !== UNOWNED)
  const unowned = data.scorecards.find((c) => c.app_id === UNOWNED)

  const ql = q.trim().toLowerCase()
  const shown = apps.filter((c) => {
    if (ql && !`${c.name} ${c.owner} ${c.portfolio}`.toLowerCase().includes(ql)) return false
    if (crownOnly && c.criticality !== 'crown-jewel') return false
    if (critOnly && c.open_critical === 0) return false
    return true
  })
  const dirty = !!ql || crownOnly || critOnly

  const chip = (on: boolean, set: (v: boolean) => void, icon: ReactNode, label: string) => (
    <button onClick={() => set(!on)} aria-pressed={on}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={on ? { color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' } : { color: 'var(--ink2)', background: 'var(--panel)', borderColor: 'var(--line)' }}>
      {icon}{label}
    </button>
  )

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-4">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><ClipboardCheck size={22} className="text-accent" /> Scorecards</h1>
        <p className="text-ink2 text-sm mt-1">One card per application · {data.period || 'current period'} · {data.coverage.total} finding{data.coverage.total === 1 ? '' : 's'} · each thing the scan could not establish is stated, not left blank.</p>
      </div>

      {note ? (
        <Card className="p-4 text-sm text-ink2 flex items-start gap-3"><Info size={16} className="mt-0.5 shrink-0 text-ink3" /><span>{note}</span></Card>
      ) : (
        <>
          <div className="mb-4"><Summary pack={data} apps={apps} /></div>

          {apps.length > 0 && (
            <div className="flex flex-wrap items-center gap-2 mb-4">
              <div className="relative">
                <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
                <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search applications…" className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-52" />
              </div>
              {chip(crownOnly, setCrownOnly, <Crown size={11} />, 'Crown jewels')}
              {chip(critOnly, setCritOnly, <ShieldAlert size={11} />, 'Has critical')}
              {dirty && <button onClick={() => { setQ(''); setCrownOnly(false); setCritOnly(false) }} className="text-xs text-ink3 hover:text-ink2 ml-1">Reset</button>}
              <span className="text-xs text-ink3 ml-auto tabular-nums">{shown.length} of {apps.length}</span>
            </div>
          )}

          <div className="flex items-center gap-2 mb-3">
            <span className="h-[3px] w-6 rounded ow-grad" />
            <span className="text-sm font-bold text-ink">Applications</span>
          </div>

          {apps.length === 0 ? (
            <Card className="p-5"><Empty icon={<Users size={22} />}>No applications are defined yet. Findings cannot be attributed to an owner until the registry holds at least one application. Define one under Applications. The unowned findings are shown below.</Empty></Card>
          ) : shown.length === 0 ? (
            <Card className="p-5"><Empty icon={<ClipboardCheck size={22} />}>No applications match these filters.</Empty></Card>
          ) : (
            <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">{shown.map((c) => <AppCard key={c.app_id} c={c} />)}</div>
          )}

          {unowned && (
            <div className="mt-5">
              <div className="flex items-center gap-2 mb-2">
                <AlertTriangle size={13} style={{ color: 'var(--high)' }} />
                <span className="text-sm font-bold text-ink">Unowned findings</span>
                <span className="text-xs text-ink3">— no application claims these. That is a finding in itself.</span>
              </div>
              <AppCard c={unowned} />
            </div>
          )}
        </>
      )}
    </div>
  )
}
