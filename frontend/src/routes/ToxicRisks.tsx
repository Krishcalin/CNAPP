/**
 * ToxicRisks — the resources where several independent risk properties stack: publicly
 * exposed, exploitable, reaching sensitive data, reaching admin, on a confirmed path.
 *
 * Laid out like Cloud Assets: a posture summary, a panel that filters (here, by property),
 * filter chips, then the resources as cards in tier sections, each opening a panel with
 * what stacks on it and why. Everything is fused from the attack paths MonitorCloud already
 * computes (lib/toxic.ts); this screen invents no score.
 *
 * Two things it will not do. With no scan behind it, it does not say "nothing toxic": it
 * says nothing was scanned. And where the hub serves only its top-ranked paths (the
 * organization view), every count here is a lower bound, and the screen says so.
 */
import { useMemo, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { useScopedTo } from '../lib/deeplink'
import { ArrowRight, Biohazard, Bug, Database, Flame, Globe, KeyRound, Search, Waypoints, X, Zap } from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Chip, Empty, ErrorNote, Loader, StackBar } from '../components/ui'
import { NotScanned } from '../components/NotScanned'
import { sevBg, sevColor } from '../lib/format'
import { shortLabel } from '../lib/nodes'
import { capNote } from '../lib/cap'
import { isAwsScope, scopeCaption } from '../lib/scopes'
import { loadPathView, partialPathsNote, type PathView } from '../lib/pathset'
import {
  byTier, factorCounts, filterRisks, NO_TOXIC_FILTERS, riskKey, tierCounts, TIER_ORDER, TOXIC_FACTORS,
  toxicCoverage, toxicFiltersActive, toxicRisks, toxicTier,
  type TierCount, type ToxicFactorKey, type ToxicFilters, type ToxicRisk,
} from '../lib/toxic'
import type { AttackPath, OrgAttackPaths } from '../api/types'

const FACTOR_ICON: Record<ToxicFactorKey, typeof Globe> = {
  exposed: Globe, exploitable: Bug, sensitiveData: Database, privilege: KeyRound, reachable: Waypoints,
}
const tierTone = (t: TierCount) => sevColor(toxicTier(t).sev)
const tierBg = (t: TierCount) => sevBg(toxicTier(t).sev)
const tierLabel = (t: TierCount) => `${toxicTier(t).label} · ${t} of 5`
// 5 and 4 are both critical: the track separates them with the surface gap, and the legend names each
const tierParts = (c: Record<TierCount, number>) =>
  TIER_ORDER.filter((t) => c[t]).map((t) => ({ value: c[t], color: tierTone(t) }))

interface Loaded { view: PathView; cross: AttackPath[]; crossError: string | null; crossTotal: number | null }

function Tile({ n, label, tone, atLeast }: { n: number; label: string; tone?: string; atLeast?: boolean }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[92px] max-w-[190px]">
      {/* a count over paths the console does not hold in full is a lower bound, said on the tile */}
      {atLeast && <div className="text-[11px] font-semibold text-ink3 leading-none mb-1">at least</div>}
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{n.toLocaleString()}</div>
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
    </div>
  )
}

/** The five properties as marks: filled when the resource carries it. The label is the title. */
function FactorMarks({ r }: { r: ToxicRisk }) {
  return (
    <span className="inline-flex items-center gap-1">
      {TOXIC_FACTORS.map((f) => {
        const Icon = FACTOR_ICON[f.key]
        const on = r.factors[f.key]
        return (
          <span key={f.key} title={`${f.label}: ${on ? 'yes' : 'no'}`} aria-label={`${f.label}: ${on ? 'yes' : 'no'}`}
            className="h-6 w-6 rounded-md grid place-items-center border"
            style={on ? { color: 'var(--ink)', background: 'var(--panel2)', borderColor: 'var(--line)' }
              : { color: 'var(--ink3)', background: 'transparent', borderColor: 'var(--line2)', opacity: 0.45 }}>
            <Icon size={12} />
          </span>
        )
      })}
    </span>
  )
}

function RiskCard({ r, org, onOpen }: { r: ToxicRisk; org: boolean; onOpen: () => void }) {
  const tier = toxicTier(r.factorCount)
  return (
    <button onClick={onOpen}
      className="text-left rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors p-3 flex flex-col gap-2.5"
      style={{ borderLeftWidth: 3, borderLeftColor: sevColor(tier.sev) }}>
      <div className="flex items-start gap-2.5">
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-ink truncate" title={r.resource}>{shortLabel(r.resource)}</div>
          <div className="text-[12px] text-ink3 mt-0.5">
            {r.pathCount} path{r.pathCount === 1 ? '' : 's'}
            {r.dataPaths > 0 && ` · ${r.dataPaths} to data`}
            {r.adminPaths > 0 && ` · ${r.adminPaths} to admin`}
          </div>
        </div>
        <span className="shrink-0 inline-flex items-center gap-1 text-xs font-bold px-2 py-0.5 rounded-full tabular-nums"
          style={{ color: sevColor(tier.sev), background: sevBg(tier.sev) }}
          title={`This resource has ${r.factorCount} of the 5 toxic properties`}>
          {r.factorCount} of 5
        </span>
      </div>
      <FactorMarks r={r} />
      <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
        {org && r.account && <Chip mono>{r.account}</Chip>}
        {r.kev && <Chip fg="var(--crit)" bg="var(--critbg)">KEV</Chip>}
        {r.activeThreat && <Chip fg="var(--high)" bg="var(--highbg)"><Zap size={10} /> active threat</Chip>}
        {r.drivingFindings.slice(0, 3).map((f) => <span key={f} className="font-mono text-[11px] rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>{f}</span>)}
        {capNote(3, r.drivingFindings.length) && <span className="text-[11px] text-ink3">{capNote(3, r.drivingFindings.length)}</span>}
        <span className="ml-auto text-xs text-ink3">worst path <b className="text-ink tabular-nums">{Math.round(r.score)}</b></span>
      </div>
    </button>
  )
}

function Drawer({ r, onClose }: { r: ToxicRisk; onClose: () => void }) {
  // the scope lives only in the URL (review 2026-11-22 follow-up, SC-4)
  const scopedTo = useScopedTo()
  const tier = toxicTier(r.factorCount)
  const tone = sevColor(tier.sev)
  return (
    <>
      <div className="fixed inset-0 z-40 bg-black/40" onClick={onClose} />
      <aside className="ow-fullpanel fixed inset-0 z-50 h-full w-full bg-panel border-l border-line shadow-2xl flex flex-col" role="dialog" aria-label="Toxic risk">
        <div className="flex items-start gap-3 p-4 border-b border-line">
          <span className="h-9 w-9 rounded-lg grid place-items-center shrink-0" style={{ background: sevBg(tier.sev), color: tone }}><Biohazard size={17} /></span>
          <div className="min-w-0 flex-1">
            <div className="text-sm font-bold text-ink break-all">{shortLabel(r.resource)}</div>
            <div className="text-[12px] text-ink3 break-all">{r.resource}{r.account ? ` · ${r.account}` : ''}</div>
          </div>
          <button onClick={onClose} aria-label="Close" className="h-7 w-7 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2 shrink-0"><X size={15} /></button>
        </div>
        <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-4">
          <div className="rounded-lg px-3 py-2.5 text-sm" style={{ color: tone, background: sevBg(tier.sev) }}>
            <b>{tier.label}.</b> This resource has {r.factorCount} of the 5 toxic properties.
          </div>

          <div>
            <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-1.5">Properties of this resource</div>
            <ul className="flex flex-col gap-1.5">
              {TOXIC_FACTORS.map((f) => {
                const Icon = FACTOR_ICON[f.key]
                const on = r.factors[f.key]
                return (
                  <li key={f.key} className="flex items-start gap-2.5 rounded-lg border border-line px-3 py-2" style={{ background: on ? 'var(--panel2)' : 'transparent', opacity: on ? 1 : 0.6 }}>
                    <Icon size={15} className="mt-0.5 shrink-0" style={{ color: on ? 'var(--ink)' : 'var(--ink3)' }} />
                    <div className="min-w-0 flex-1">
                      <div className="text-sm font-semibold text-ink">{f.label}</div>
                      <div className="text-[12px] text-ink3">{f.hint}</div>
                    </div>
                    <span className="text-xs font-bold shrink-0" style={{ color: on ? tone : 'var(--ink3)' }}>{on ? 'Yes' : 'No'}</span>
                  </li>
                )
              })}
            </ul>
          </div>

          {r.rationale && (
            <div>
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-1">Why its worst path has this rank</div>
              <p className="text-sm text-ink2 leading-relaxed break-words">{r.rationale}</p>
            </div>
          )}

          <div className="grid grid-cols-2 gap-2.5">
            <div className="rounded-lg border border-line px-3 py-2">
              <div className="text-xl font-extrabold tabular-nums text-ink">{Math.round(r.score)}</div>
              <div className="text-[12px] text-ink3">worst attack-path score</div>
            </div>
            <div className="rounded-lg border border-line px-3 py-2">
              <div className="text-xl font-extrabold tabular-nums text-ink">{r.pathCount}</div>
              <div className="text-[12px] text-ink3">path{r.pathCount === 1 ? '' : 's'} · {r.dataPaths} to data · {r.adminPaths} to admin</div>
            </div>
          </div>

          <div>
            <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-1">What it can reach · {r.terminals.length}</div>
            <div className="flex flex-wrap gap-1.5">
              {r.terminals.map((t) => <span key={t} title={t} className="font-mono text-[11px] rounded-md px-2 py-1 max-w-full truncate" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>{shortLabel(t)}</span>)}
            </div>
          </div>

          <div>
            <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-1">Findings that drive its paths · {r.drivingFindings.length}</div>
            {r.drivingFindings.length === 0 ? <p className="text-xs text-ink3">The paths name no driving finding.</p> : (
              <div className="flex flex-wrap gap-1.5">
                {r.drivingFindings.map((f) => (
                  <Link key={f} to={scopedTo(`/findings?q=${encodeURIComponent(f.split(':')[0])}`)} className="font-mono text-[11px] rounded-md px-2 py-1 hover:underline" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>{f}</Link>
                ))}
              </div>
            )}
          </div>
        </div>
        <div className="p-4 border-t border-line">
          <Link to={scopedTo(`/attack-paths?path=${encodeURIComponent(r.topPathId)}`)}
            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-2 text-sm font-semibold text-white ow-grad">
            Open its worst path <ArrowRight size={14} />
          </Link>
        </div>
      </aside>
    </>
  )
}

export function ToxicRisks() {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  const [f, setF] = useState<ToxicFilters>(NO_TOXIC_FILTERS)
  const [openKey, setOpenKey] = useState<string | null>(null)

  const { data, loading, error } = useFetch<Loaded>(async () => {
    const [view, xa] = await Promise.all([
      loadPathView(scope, {
        orgOverview: api.orgOverview, accountSummary: api.accountSummary,
        accountPaths: api.paths, scopePaths: api.scopePaths,
        // every other cloud's ranked paths too, as Attack Paths reads them: without them
        // the organization's list was the AWS estate's alone and did not say so
        orgScopePaths: api.orgScopePaths,
      }),
      // paths that span accounts exist only in the organization view; a failure is said
      isOrg ? api.orgAttackPaths().then((x: OrgAttackPaths) => ({ paths: x.paths ?? [], error: null as string | null,
        // a cut cross-account list was read as whole (review 2026-11-22 follow-up, SC-2)
        total: x.paths_truncated ? (x.paths_total ?? null) : (x.paths ?? []).length }))
        .catch((e: unknown) => ({ paths: [] as AttackPath[], error: (e as Error)?.message ?? String(e), total: 0 }))
        : Promise.resolve({ paths: [] as AttackPath[], error: null as string | null, total: 0 }),
    ])
    return { view, cross: xa.paths, crossError: xa.error, crossTotal: xa.total }
  }, [scope])

  const result = useMemo(
    () => toxicRisks([...(data?.view.paths.items ?? []), ...(data?.cross ?? [])], { minFactors: 2 }), [data])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  const head = (
    <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
      <Biohazard size={22} style={{ color: 'var(--crit)' }} /> Toxic Risks
    </h1>
  )
  // No scan behind the list: an empty list here would read as "nothing toxic", and is not.
  if (!data.view.scanned) {
    return (
      <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
        <div className="mb-4">{head}</div>
        {isOrg || isAwsScope(scope)
          ? <Card><Empty icon={<Biohazard size={26} />}>{isOrg ? 'No account or cloud scope' : 'This account'} has no completed scan, so no attack path has been ranked and there is nothing to combine. This does not mean there is no toxic risk.</Empty></Card>
          : <NotScanned uid={scope} what="toxic risks" />}
      </div>
    )
  }

  const all = result.risks
  const shown = filterRisks(all, f)
  const tiers = tierCounts(all)
  const factors = factorCounts(all)
  const accounts = [...new Set(all.map((r) => r.account).filter((a): a is string => !!a))].sort()
  const dirty = toxicFiltersActive(f)
  const open = openKey ? (all.find((r) => riskKey(r) === openKey) ?? null) : null
  const crossCut = data.cross.length > 0 && data.crossTotal !== data.cross.length
    ? (data.crossTotal == null
      ? `Cross-account paths cover the top ${data.cross.length} the hub listed. The hub did not say how many it found.`
      : `Cross-account paths cover the top ${data.cross.length} of ${data.crossTotal}.`)
    : null
  const partial = [partialPathsNote(data.view.paths, 'These figures'), crossCut].filter(Boolean).join(' ') || null
  const unscanned = data.view.unscanned && data.view.unscanned.total > 0 ? data.view.unscanned : null
  const maxFactor = Math.max(1, ...Object.values(factors))
  const cover = toxicCoverage({
    pathsComplete: data.view.paths.complete, crossCut: crossCut !== null, crossError: data.crossError,
    unscannedAccounts: unscanned?.total ?? 0, caveats: data.view.caveats.length,
  })
  const atLeast = cover.lowerBound

  const toggle = <T,>(set: Set<T>, v: T): Set<T> => { const n = new Set(set); if (n.has(v)) n.delete(v); else n.add(v); return n }
  const chip = (on: boolean, onClick: () => void, children: ReactNode, tone = 'var(--accent)', bg = 'var(--panel2)') => (
    <button onClick={onClick} aria-pressed={on}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={on ? { color: tone, background: bg, borderColor: tone }
        : { color: 'var(--ink2)', background: 'var(--panel)', borderColor: 'var(--line)' }}>
      {children}
    </button>
  )

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="flex items-start justify-between gap-4 mb-1 flex-wrap">
        {head}
        <div className="relative">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} placeholder="Search resource, finding, target…"
            className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-64" />
        </div>
      </div>
      <p className="text-ink2 text-sm">
        The resources that have several risk properties at once: publicly exposed, exploitable, reaching sensitive data, reaching admin, on a confirmed path. One property alone matters little. Fix first the resources that have several.
      </p>
      <p className="text-ink3 text-xs mt-1 mb-4">
        {scopeCaption(scope)} · {atLeast ? 'at least ' : ''}{all.length} resource{all.length === 1 ? '' : 's'} with two or more properties
        {isOrg && accounts.length > 0 && ` · ${accounts.length} account${accounts.length === 1 ? '' : 's'}`}
      </p>

      {(partial || unscanned || data.crossError || data.view.caveats.length > 0) && (
        <Card className="p-3 mb-4 text-sm flex flex-col gap-1">
          {unscanned && <div><span className="font-semibold" style={{ color: 'var(--high)' }}>Not the whole organization.</span> <span className="text-ink2">{unscanned.total} active account{unscanned.total === 1 ? ' has' : 's have'} no completed scan and {unscanned.total === 1 ? 'is' : 'are'} not in these figures: {unscanned.accounts.join(', ')}{unscanned.accounts.length < unscanned.total ? ` and ${unscanned.total - unscanned.accounts.length} more` : ''}.</span></div>}
          {partial && <div><span className="font-semibold" style={{ color: 'var(--high)' }}>Lower bounds.</span> <span className="text-ink2">{partial} A resource on a path that the hub did not list is missing here, and a listed resource may have more properties than shown.</span></div>}
          {data.crossError && <div><span className="font-semibold" style={{ color: 'var(--high)' }}>Cross-account paths did not load.</span> <span className="text-ink2">{data.crossError}. Resources whose toxic path spans two accounts are not counted.</span></div>}
          {data.view.caveats.map((c) => <div key={c} className="text-ink2">{c}</div>)}
        </Card>
      )}

      {all.length === 0 ? (
        <Card><Empty icon={<Biohazard size={26} />}>
          {cover.emptyText}
        </Empty></Card>
      ) : (
        <>
          {/* ── summary ── */}
          <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-3 mb-4">
            <Card className="p-4">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Toxic posture</div>
              <div className="flex flex-wrap gap-2 mb-3">
                <Tile atLeast={atLeast} n={all.length} label="Resources" />
                <Tile atLeast={atLeast} n={result.counts.five} label="All five" tone={result.counts.five ? 'var(--crit)' : 'var(--ink3)'} />
                <Tile atLeast={atLeast} n={result.counts.fourPlus} label="Four or more" tone={result.counts.fourPlus ? 'var(--crit)' : 'var(--ink3)'} />
                <Tile atLeast={atLeast} n={result.counts.exposedToData} label="Exposed to data" tone={result.counts.exposedToData ? 'var(--high)' : 'var(--ink3)'} />
                <Tile atLeast={atLeast} n={result.counts.kev} label="Exploited CVE" tone={result.counts.kev ? 'var(--crit)' : 'var(--ink3)'} />
              </div>
              <StackBar parts={tierParts(tiers)} height={10} />
              <div className="mt-2 flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3">
                {TIER_ORDER.map((t) => (
                  <span key={t} className="inline-flex items-center gap-1">
                    <i className="inline-block h-2 w-2 rounded-sm" style={{ background: tierTone(t) }} />{tierLabel(t)} <b className="text-ink2">{tiers[t]}</b>
                  </span>
                ))}
              </div>
            </Card>

            <Card className="p-2">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 px-2 pt-2 pb-1">Resources by property · click a property to filter by it</div>
              <div>
                {TOXIC_FACTORS.map((fd) => {
                  const Icon = FACTOR_ICON[fd.key]
                  const active = f.factors.has(fd.key)
                  return (
                    <button key={fd.key} onClick={() => setF({ ...f, factors: toggle(f.factors, fd.key) })} aria-pressed={active} title={fd.hint}
                      className="w-full grid items-center gap-x-3 px-2 py-1.5 rounded-lg hover:bg-panel2 transition-colors text-left"
                      style={{ gridTemplateColumns: 'minmax(9rem, 11rem) minmax(0, 1fr) 2rem', ...(active ? { background: 'var(--panel2)', boxShadow: 'inset 2px 0 0 var(--accent)' } : {}) }}>
                      <span className="text-sm font-semibold text-ink flex items-center gap-2 truncate"><Icon size={13} className="text-ink3 shrink-0" />{fd.label}</span>
                      <span className="block h-2 rounded-r" style={{ background: 'var(--line2)' }}>
                        <span className="block h-full rounded-r" style={{ width: `${Math.max(2, (100 * factors[fd.key]) / maxFactor)}%`, background: 'var(--accent)' }} />
                      </span>
                      <span className="text-xs font-bold tabular-nums text-ink text-right">{factors[fd.key]}</span>
                    </button>
                  )
                })}
              </div>
            </Card>
          </div>

          {/* ── filters ── */}
          <div className="flex flex-wrap items-center gap-2 mb-4">
            <span className="text-[12px] font-bold uppercase tracking-wide text-ink3 mr-0.5">Filter</span>
            {TIER_ORDER.map((t) => (
              <span key={t}>{chip(f.tiers.has(t), () => setF({ ...f, tiers: toggle(f.tiers, t) }),
                <><i className="inline-block h-2 w-2 rounded-full" style={{ background: tierTone(t) }} />{t} of 5 · {tiers[t]}</>, tierTone(t), tierBg(t))}</span>
            ))}
            {chip(f.kev, () => setF({ ...f, kev: !f.kev }), <><Flame size={11} />Exploited CVE</>, 'var(--crit)', 'var(--critbg)')}
            {chip(f.active, () => setF({ ...f, active: !f.active }), <><Zap size={11} />Active threat</>, 'var(--high)', 'var(--highbg)')}
            {isOrg && accounts.length > 1 && (
              <select value={f.account ?? ''} onChange={(e) => setF({ ...f, account: e.target.value || null })} aria-label="Account"
                className="rounded-full border border-line bg-panel px-2.5 py-1 text-xs font-semibold text-ink2">
                <option value="">All accounts</option>
                {accounts.map((a) => <option key={a} value={a}>{a}</option>)}
              </select>
            )}
            {[...f.factors].map((k) => (
              <button key={k} onClick={() => setF({ ...f, factors: toggle(f.factors, k) })} className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border" style={{ color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }}>
                {TOXIC_FACTORS.find((x) => x.key === k)!.label}<X size={11} />
              </button>
            ))}
            {dirty && <button onClick={() => setF(NO_TOXIC_FILTERS)} className="text-xs text-ink3 hover:text-ink2 ml-1">Reset</button>}
            <span className="text-xs text-ink3 ml-auto tabular-nums">{shown.length} of {all.length}</span>
          </div>

          {/* ── body: one section per tier ── */}
          {shown.length === 0 ? (
            <Card><Empty icon={<Biohazard size={26} />}>No resource matches these filters.</Empty></Card>
          ) : (
            <div className="flex flex-col gap-5">
              {byTier(shown).map((sec) => (
                <section key={sec.tier} aria-label={tierLabel(sec.tier)}>
                  <div className="flex items-center gap-2 mb-2">
                    <i className="inline-block h-2.5 w-2.5 rounded-full" style={{ background: tierTone(sec.tier) }} />
                    <span className="text-sm font-bold text-ink">{tierLabel(sec.tier)}</span>
                    <span className="text-xs text-ink3 tabular-nums">{sec.items.length}</span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                    {sec.items.map((r) => <RiskCard key={riskKey(r)} r={r} org={isOrg} onOpen={() => setOpenKey(riskKey(r))} />)}
                  </div>
                </section>
              ))}
            </div>
          )}

          <p className="text-[12px] text-ink3 leading-relaxed mt-4">
            Ranked by how many of the five properties one resource has, then by its worst attack-path score. The properties come from the attack-path correlator. This screen groups them per resource and adds no score of its own.
          </p>
        </>
      )}

      {open && <Drawer r={open} onClose={() => setOpenKey(null)} />}
    </div>
  )
}
