import { Fragment, useMemo, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { Waypoints, Gem, ShieldCheck, CircleAlert, Cloud, ArrowRight, Scissors, ShieldAlert, Flame, Radar, Search, ArrowUpDown, Settings2 } from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, GradeDial, Loader, ErrorNote, Empty, SevDot, StackBar } from '../components/ui'
import { SeverityChip, PathBadges, PathChain, ChokeRow } from '../components/paths'
import { DriftCard } from '../components/DriftCard'
import { OverviewInsights } from '../components/OverviewInsights'
import { CloudRiskScore } from '../components/CloudRiskScore'
import { CodeSecretsPanel, CompliancePanel, CoverageStrip as SourcesStrip, CustomizePanels, DastPanel, RunningVulnerablePanel, RuntimePanel, TrendsPanel } from '../components/DashboardPanels'
import { AiOverviewPanel } from '../components/AiPanels'
import { arrange, type ArrangedPanel } from '../lib/dashboard'
import { CoverageBanner } from '../components/CoverageGate'
import { SEVERITIES, sevColor, scoreColor, gradeColor } from '../lib/format'
import { serverCapNote } from '../lib/cap'
import type { OrgOverview as TOrg, AccountSummary, AttackPath, IngestedVuln, ScopeRow, Clouds, CloudRollup } from '../api/types'
import { isAwsScope, scopeKindLabel, scopeLabel, PROVIDER_LABEL, KIND_LABEL, type Provider } from '../lib/scopes'
import { NotScanned } from '../components/NotScanned'
import { accountPosture, orgPosture, scoreToGrade, accountRowPosture, gradeDistribution, type PostureView } from '../lib/posture'
import { frameworkRate } from '../lib/crosswalk'
import { rankedCount, serverCapped } from '../lib/pathset'
import { vulnCard } from '../lib/overview'

/** External-CVE reachability roll-up — renders only when the account has ingested
 *  scanner output, so it never adds noise to accounts with no external scans. */
function VulnRollup({ id }: { id: string }) {
  // The read's failure used to be turned into an empty list, and an empty list hides the
  // card: a hub that could not serve the CVEs looked like an account with none (C-22).
  const card = vulnCard(useFetch<IngestedVuln[]>(() => api.listVulns(id), [id]))
  if (card.state === 'loading' || card.state === 'none') return null
  if (card.state === 'failed') {
    return (
      <Card className="p-4 flex items-center gap-4">
        <span className="h-10 w-10 rounded-xl grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: 'var(--ink3)' }}><ShieldAlert size={20} /></span>
        <div className="flex-1 min-w-0">
          <div className="text-sm font-bold text-ink">External vulnerabilities · not loaded</div>
          <div className="text-xs mt-0.5" style={{ color: 'var(--crit)' }}>
            The uploaded CVEs for this account could not be read ({card.error}), so their reachability is not known. This is not a count of zero.
          </div>
        </div>
      </Card>
    )
  }
  const { total, reachable, kevReachable: kevReach } = card
  return (
    <Link to="/vulnerabilities" className="group block">
      <Card className="p-4 flex items-center gap-4 hover:border-accent/40 transition-colors">
        <span className="h-10 w-10 rounded-xl grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: 'var(--crit)' }}><ShieldAlert size={20} /></span>
        <div className="flex-1 min-w-0">
          <div className="text-sm font-bold text-ink">External vulnerabilities · ranked by reachability</div>
          <div className="text-xs text-ink3 mt-0.5">{total} CVE{total === 1 ? '' : 's'} from SARIF/CycloneDX/SPDX uploads</div>
        </div>
        <div className="flex items-center gap-5">
          <div className="text-center"><div className="text-2xl font-extrabold tabular-nums" style={{ color: 'var(--high)' }}>{reachable}</div><div className="text-[11px] text-ink3 flex items-center gap-1"><Waypoints size={10} /> reachable</div></div>
          <div className="text-center"><div className="text-2xl font-extrabold tabular-nums" style={{ color: 'var(--crit)' }}>{kevReach}</div><div className="text-[11px] text-ink3 flex items-center gap-1"><Flame size={10} /> reachable KEV</div></div>
          <ArrowRight size={16} className="text-ink3 opacity-0 group-hover:opacity-100 transition-opacity" />
        </div>
      </Card>
    </Link>
  )
}

/** The posture hero: a dial and a number, or the reason there is no grade or no number.
 *  A withheld or unscored posture renders neutral, with its reason in words (R-36, R-37). */
function PostureCard({ view, label, decimals, tone, dataTour, children }: {
  view: PostureView; label: string; decimals: number; tone: string; dataTour?: string; children?: ReactNode
}) {
  const grade = view.state === 'graded' ? view.grade : null
  const score = view.state === 'unscored' ? null : view.score
  return (
    <Card dataTour={dataTour} className="p-5 flex items-center gap-5">
      <GradeDial score={score} grade={grade} />
      <div className="min-w-0 max-w-sm">
        <div className="text-xs font-semibold uppercase tracking-wide text-ink3">{label}</div>
        {score != null
          ? <div className="text-4xl font-extrabold tabular-nums" style={{ color: grade ? tone : 'var(--ink3)' }}>{score.toFixed(decimals)}</div>
          : <div className="text-lg font-bold text-ink3 mt-1">Not scored</div>}
        {view.state !== 'graded' && <p className="text-xs text-ink2 mt-1 leading-relaxed">{view.reason}</p>}
        {view.state === 'graded' && view.note && <p className="text-xs text-ink3 mt-1 leading-relaxed">{view.note}</p>}
        {children}
      </div>
    </Card>
  )
}

function Page({ title, sub, children }: { title: string; sub: ReactNode; children: ReactNode }) {
  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-6">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink">{title}</h1>
        <p className="text-ink2 text-sm mt-1">{sub}</p>
      </div>
      {children}
    </div>
  )
}

/** A deep-linking Top-N tile — click-through to its pre-filtered screen. */
function Tile({ to, icon, label, value, sub, tone = 'var(--accent)', dataTour }: {
  to: string; icon: ReactNode; label: string; value: ReactNode; sub?: string; tone?: string; dataTour?: string
}) {
  return (
    <Link to={to} data-tour={dataTour} className={`${'group'} rounded-2xl border border-line bg-panel shadow-sm p-4 flex flex-col gap-2 hover:border-accent/40 transition-colors`}>
      <div className="flex items-center justify-between">
        <span className="h-8 w-8 rounded-lg grid place-items-center" style={{ background: 'var(--panel2)', color: tone }}>{icon}</span>
        <ArrowRight size={15} className="text-ink3 opacity-0 group-hover:opacity-100 transition-opacity" />
      </div>
      <div className="text-3xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{value}</div>
      <div>
        <div className="text-sm font-semibold text-ink">{label}</div>
        {sub && <div className="text-xs text-ink3 mt-0.5">{sub}</div>}
      </div>
    </Link>
  )
}

function PathRow({ p, dataTour }: { p: AttackPath; dataTour?: string }) {
  return (
    <Link to="/attack-paths" data-tour={dataTour} className="block rounded-xl border border-line2 hover:border-accent/40 bg-panel2/40 px-3.5 py-3 transition-colors">
      <div className="flex items-center gap-2 mb-1.5">
        <SeverityChip sev={p.severity} />
        <span className="font-mono text-sm font-bold tabular-nums" style={{ color: sevColor(p.severity) }}>{Math.round(p.score)}</span>
        <div className="ml-1"><PathBadges p={p} /></div>
        {p.account && <span className="ml-auto font-mono text-[12px] text-ink3">{p.account}</span>}
      </div>
      <PathChain nodes={p.nodes} terminalKind={p.terminal_kind} />
      <div className="text-xs text-ink3 mt-1.5 line-clamp-1">{p.rationale}</div>
    </Link>
  )
}

function PanelHead({ title, to, cta }: { title: string; to?: string; cta?: string }) {
  return (
    <div className="flex items-center justify-between px-5 pt-4 pb-3">
      <h2 className="text-[16px] font-bold text-ink">{title}</h2>
      {to && <Link to={to} className="text-xs font-semibold text-accent hover:underline flex items-center gap-1">{cta ?? 'View all'} <ArrowRight size={12} /></Link>}
    </div>
  )
}

// ── accounts by posture (inventory-style: distribution + filters + score-coded cards) ──
type AcctRow = { account: string; region: string; posture_score: number | null; critical_paths: number }

function GradeBadge({ text, color }: { text: string; color: string }) {
  return <span className="h-6 min-w-6 px-1 rounded-md grid place-items-center text-xs font-extrabold shrink-0" style={{ color, background: 'var(--panel2)' }}>{text}</span>
}

// A card with no posture score says so, in neutral ink with its reason: never a dash,
// never the green of a perfect score (R-62).
function AccountCard({ a, onOpen }: { a: AcctRow; onOpen: () => void }) {
  const v = accountRowPosture(a.posture_score)
  return (
    <button onClick={onOpen}
      className="group text-left rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors p-3 flex flex-col gap-2.5"
      style={{ borderLeftWidth: 3, borderLeftColor: v.tone }}>
      <div className="flex items-center gap-2.5">
        <GradeBadge text={v.badge} color={v.state === 'scored' ? gradeColor(v.badge) : v.tone} />
        <div className="min-w-0 flex-1">
          <div className="font-mono text-sm font-bold text-ink truncate">{a.account}</div>
          <div className="text-[12px] text-ink3">{a.region}</div>
        </div>
        {v.state === 'scored'
          ? <div className="text-2xl font-extrabold tabular-nums leading-none shrink-0" style={{ color: v.tone }}>{v.label}</div>
          : <div className="text-sm font-bold leading-none shrink-0" style={{ color: v.tone }}>{v.label}</div>}
      </div>
      {v.state === 'scored'
        ? <StackBar parts={v.bar} />
        : <div className="text-[12px] text-ink2 leading-snug">{v.reason}</div>}
      <div className="flex items-center gap-2 text-[12px]">
        <span className="inline-flex items-center gap-1 font-semibold" style={{ color: a.critical_paths ? 'var(--crit)' : 'var(--ink3)' }}>
          <Waypoints size={11} />{a.critical_paths} crit path{a.critical_paths === 1 ? '' : 's'}
        </span>
        <span className="ml-auto inline-flex items-center gap-0.5 text-accent font-semibold opacity-0 group-hover:opacity-100">Open <ArrowRight size={11} /></span>
      </div>
    </button>
  )
}

function AccountsByPosture({ accounts }: { accounts: AcctRow[] }) {
  const { setScope } = useScope()
  const [q, setQ] = useState('')
  const [atRisk, setAtRisk] = useState(false)
  const [sortBy, setSortBy] = useState<'score' | 'paths'>('score')

  const atRiskOf = (a: AcctRow) => (a.posture_score != null && a.posture_score < 70) || a.critical_paths > 0
  // every account is counted, an unscored one in a bucket of its own (R-62)
  const dist = useMemo(() => gradeDistribution(accounts), [accounts])
  const riskCount = accounts.filter(atRiskOf).length
  const pathCount = accounts.filter((a) => a.critical_paths > 0).length

  const ql = q.trim().toLowerCase()
  const shown = accounts
    .filter((a) => (!ql || `${a.account} ${a.region}`.toLowerCase().includes(ql)) && (!atRisk || atRiskOf(a)))
    .sort((a, b) => sortBy === 'paths'
      ? (b.critical_paths - a.critical_paths) || ((a.posture_score ?? 101) - (b.posture_score ?? 101))
      : ((a.posture_score ?? 101) - (b.posture_score ?? 101)) || (b.critical_paths - a.critical_paths))

  const field = 'rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-44'
  return (
    <Card>
      <div className="flex items-center justify-between px-5 pt-4 pb-3 flex-wrap gap-2">
        <h2 className="text-[16px] font-bold text-ink">Accounts by posture</h2>
        <Link to="/accounts" className="text-xs font-semibold text-accent hover:underline flex items-center gap-1">Manage <ArrowRight size={12} /></Link>
      </div>

      {/* grade distribution */}
      <div className="px-5 pb-3">
        <div className="flex items-center gap-4">
          <div className="flex-1"><StackBar height={9} parts={dist.map((b) => ({ value: b.count, color: b.color }))} /></div>
          <div className="flex flex-wrap gap-x-3 gap-y-1 text-[12px] text-ink3">
            {dist.map((b) => (
              <span key={b.key} className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: b.color }} /><b className="text-ink2">{b.count}</b> {b.label}</span>
            ))}
          </div>
        </div>
      </div>

      {/* controls */}
      <div className="px-5 pb-3 flex items-center gap-2 flex-wrap">
        <div className="relative">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search accounts…" className={field} />
        </div>
        <button onClick={() => setAtRisk((v) => !v)} aria-pressed={atRisk}
          className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
          style={atRisk ? { color: 'var(--crit)', background: 'var(--critbg)', borderColor: 'var(--crit)' } : { color: 'var(--ink2)', background: 'var(--panel)', borderColor: 'var(--line)' }}>
          <ShieldAlert size={11} /> At risk {riskCount > 0 && `(${riskCount})`}
        </button>
        <button onClick={() => setSortBy((v) => v === 'score' ? 'paths' : 'score')}
          className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border border-line text-ink2 hover:bg-panel2">
          <ArrowUpDown size={11} /> {sortBy === 'score' ? 'Worst score' : 'Most crit paths'}
        </button>
        <span className="text-xs text-ink3 ml-auto tabular-nums">{pathCount} with crit paths</span>
      </div>

      <div className="px-5 pb-5">
        {shown.length === 0
          ? <Empty icon={<Cloud size={24} />}>No accounts match.</Empty>
          : <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">{shown.map((a) => <AccountCard key={a.account} a={a} onOpen={() => setScope(a.account)} />)}</div>}
      </div>
    </Card>
  )
}

// ── ORG SCOPE ────────────────────────────────────────────────────────────────
function OrgView() {
  const { data, loading, error } = useFetch(
    () => Promise.all([api.orgOverview(), api.orgEdrCoverage().catch(() => null),
                       // posture by cloud (console v1); absent on a hub that cannot answer it
                       api.clouds().catch(() => null),
                       // what each source covers, and the caller's own panel layout
                       api.orgCoverage().then((c) => ({ c, e: null as string | null }))
                         .catch((e) => ({ c: null, e: String((e as Error)?.message ?? e) })),
                       api.overviewLayout().catch(() => null)])
      .then(([o, rt, clouds, cov, layout]) => ({ o, rt, clouds, cov, layout })), [])
  const [editing, setEditing] = useState(false)
  const [override, setOverride] = useState<ArrangedPanel[] | null>(null)
  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  const o: TOrg = data.o
  const rt = data.rt
  const clouds: Clouds | null = data.clouds
  const posture = orgPosture(o)
  // Nothing scanned: every zero below would read as "clean", and none of them is (R-36).
  const none = o.accounts_scanned === 0
  const notScanned = <span className="text-base font-bold text-ink3">not scanned</span>
  const topChoke = o.top_choke_points[0]
  const cutPct = topChoke && topChoke.total_paths ? Math.round((topChoke.paths_severed / topChoke.total_paths) * 100) : 0
  const coverage = data.cov.c
  const panels = override ?? arrange(data.layout?.saved ? data.layout.panels : null, coverage)

  return (
    <Page title="Security Overview" sub={`Organization · ${o.accounts_scanned} account${o.accounts_scanned === 1 ? '' : 's'} scanned`}>
      {/* hero */}
      <div className="grid grid-cols-1 lg:grid-cols-[auto_1fr] gap-4 mb-4">
        <PostureCard dataTour="org-grade" view={posture} label="Org posture" decimals={1}
          tone={posture.state === 'graded' ? scoreColor(posture.score) : 'var(--ink3)'}>
          {!none && (
            <div className="flex gap-3 mt-2 text-xs">
              <span><b className="text-ink">{o.summary.FAIL}</b> <span className="text-ink3">fail</span></span>
              <span><b className="text-ink">{o.summary.WARN}</b> <span className="text-ink3">warn</span></span>
              <span><b className="text-ink">{o.summary.PASS}</b> <span className="text-ink3">pass</span></span>
            </div>
          )}
        </PostureCard>
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-4">
          <Tile to="/attack-paths" dataTour="kpi-critical-paths" icon={<Waypoints size={17} />} tone="var(--crit)" value={none ? notScanned : o.critical_attack_paths} label="Critical attack paths" sub="ranked toxic combinations" />
          <Tile to="/inventory" icon={<Gem size={17} />} tone="var(--gold)" value={none ? notScanned : o.crown_jewels_at_risk} label="Crown jewels at risk" sub="reachable sensitive data" />
          <Tile to="/remediation" icon={<Scissors size={17} />} tone="var(--accent)" value={none ? notScanned : topChoke ? `${cutPct}%` : '—'} label="Top choke leverage" sub={none ? 'no account scanned' : topChoke ? `fix 1 → cut ${cutPct}% of paths` : 'no choke points'} />
          <Tile to="/accounts" icon={<Cloud size={17} />} tone="var(--info)" value={o.accounts_scanned} label="Accounts" sub="onboarded & scanning" />
        </div>
      </div>

      {/* what each source covers: a panel below whose source is not connected says so */}
      <SourcesStrip coverage={coverage} error={data.cov.e} />
      <div className="flex justify-end -mt-2 mb-3">
        <button onClick={() => setEditing((v) => !v)} className="inline-flex items-center gap-1 text-xs font-semibold text-accent">
          <Settings2 size={12} /> Arrange panels
        </button>
      </div>
      {editing && <CustomizePanels panels={panels} onSaved={setOverride} onClose={() => setEditing(false)} />}

      {/* the panels, in the caller's order (lib/dashboard.arrange) */}
      {panels.filter((p) => !p.hidden).map((p) => {
        const sections: Record<string, ReactNode> = {
          'cloud-risk': (<>
      {/* what the figures below were computed over */}
      <CoverageBanner what="these figures" />
      <CloudRiskScore />
          </>),
          insights: (<>
      <OverviewInsights o={o} clouds={clouds} />
          </>),
          'runtime-coverage': (<>
      {rt && rt.overall.total > 0 && (() => {
        const gaps = rt.accounts.reduce((n, a) => n + a.gap_count, 0)
        const tone = rt.overall.pct === null ? 'var(--ink3)' : rt.overall.pct >= 90 ? 'var(--ok)' : rt.overall.pct >= 60 ? 'var(--gold)' : 'var(--crit)'
        return (
          <Link to="/runtime" className="flex items-center gap-3 rounded-2xl border border-line bg-panel px-5 py-3 mb-4 hover:border-accent/50 transition-all">
            <Radar size={18} style={{ color: tone }} />
            <span className="text-sm text-ink"><b style={{ color: tone }}>{rt.overall.pct ?? 0}%</b> runtime coverage · <b className="text-ink">{rt.overall.total - rt.overall.monitored}</b> workload{rt.overall.total - rt.overall.monitored === 1 ? '' : 's'} not monitored{gaps ? ` · ${gaps} runtime coverage gap${gaps === 1 ? '' : 's'}` : ''}</span>
            <span className="flex-1" />
            <span className="text-accent text-xs font-semibold inline-flex items-center gap-0.5">Runtime <ArrowRight size={12} /></span>
          </Link>
        )
      })()}
          </>),
          'paths-chokes': (<>
      <div className="grid grid-cols-1 lg:grid-cols-[1.6fr_1fr] gap-4 mb-4">
        <Card>
          <PanelHead title="Top attack paths" to="/attack-paths" />
          <div className="px-5 pb-5 flex flex-col gap-2.5">
            {o.top_attack_paths.length === 0 ? <Empty icon={<Waypoints size={26} />}>{none ? 'No account has a completed scan yet, so there are no attack paths to rank.' : (o.accounts_without_scan_total ?? 0) > 0
              // some active accounts have no completed scan: no path among the rest is not a clean organization
              ? `No attack paths in the accounts scanned. ${o.accounts_without_scan_total} active account${o.accounts_without_scan_total === 1 ? ' has' : 's have'} no completed scan, so this is not the whole organization.`
              : 'No attack paths in the organization.'}</Empty>
              : o.top_attack_paths.slice(0, 5).map((p, i) => <PathRow key={i} p={p} dataTour={i === 0 ? 'top-path-0' : undefined} />)}
            {/* Two cuts stack: the server capped the list (top_attack_paths_total)
                and this panel shows five of what survived. Report the wider one. */}
            {serverCapNote(Math.min(5, o.top_attack_paths.length), o.top_attack_paths_total ?? o.top_attack_paths.length) && <div className="text-[12px] text-ink3 pt-1">{serverCapNote(Math.min(5, o.top_attack_paths.length), o.top_attack_paths_total ?? o.top_attack_paths.length)}</div>}
          </div>
        </Card>
        <Card>
          <PanelHead title="Choke points" to="/remediation" cta="Remediate" />
          <div className="px-5 pb-5 flex flex-col gap-2.5">
            {topChoke && (
              <div className="rounded-xl px-4 py-3 mb-1" style={{ background: 'var(--accentdim)' }}>
                <div className="text-sm font-bold text-accent">Fix {Math.min(3, o.top_choke_points.length)} to cut the most paths</div>
                <div className="text-xs text-ink2 mt-0.5">The top choke point cuts {topChoke.paths_severed}/{topChoke.total_paths} critical paths</div>
              </div>
            )}
            {o.top_choke_points.length === 0 ? <Empty icon={<Scissors size={24} />}>{none ? 'No account scanned yet.' : 'No choke points.'}</Empty>
              : o.top_choke_points.slice(0, 4).map((c, i) => <ChokeRow key={i} c={c} />)}
            {serverCapNote(Math.min(4, o.top_choke_points.length), o.top_choke_points_total ?? o.top_choke_points.length) && <div className="text-[12px] text-ink3 pt-1">{serverCapNote(Math.min(4, o.top_choke_points.length), o.top_choke_points_total ?? o.top_choke_points.length)}</div>}
          </div>
        </Card>
      </div>
          </>),
          compliance: <CompliancePanel />,
          trends: <TrendsPanel />,
          'posture-by-cloud': (<>
      {clouds && clouds.providers.some((p) => p.provider !== 'aws') && (
        <div className="mb-4"><CloudsPanel clouds={clouds} /></div>
      )}
          </>),
          'runtime-analytics': <RuntimePanel />,
          dast: <DastPanel coverage={coverage} />,
          'code-secrets': <CodeSecretsPanel />,
          'ai-security': <AiOverviewPanel />,
          'running-vulnerable': <RunningVulnerablePanel />,
          accounts: <AccountsByPosture accounts={o.accounts} />,
        }
        return <Fragment key={p.id}>{sections[p.id] ?? null}</Fragment>
      })}
    </Page>
  )
}

// ── posture by cloud (console v1) ────────────────────────────────────────────
function CloudRow({ c }: { c: CloudRollup }) {
  const { setScope } = useScope()
  const label = PROVIDER_LABEL[c.provider as Provider] ?? c.provider
  const score = c.posture_score
  const tone = score == null ? 'var(--ink3)' : scoreColor(score)
  const scopeTone = (s: { scanned: boolean; posture_score: number | null }) =>
    s.scanned && s.posture_score != null ? scoreColor(s.posture_score) : 'var(--ink3)'
  return (
    <div className="rounded-xl border border-line bg-panel p-3.5 flex flex-col gap-3" style={{ borderLeftWidth: 3, borderLeftColor: tone }}>
      <div className="flex items-center gap-3">
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-ink">{label}</div>
          <div className="text-[12px] text-ink3">
            {c.covered} of {c.scopes} scope{c.scopes === 1 ? '' : 's'} covered by a scan
            {c.coverage_incomplete ? ` · ${c.coverage_incomplete} with incomplete coverage` : ''}
            {c.nested_scans_not_summed ? ` · ${c.nested_scans_not_summed} also read by a wider scan, counted once` : ''}
          </div>
        </div>
        <div className="text-right shrink-0">
          {score == null
            ? <div className="text-xs font-semibold text-ink3">not scanned</div>
            : <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{score.toFixed(0)} <span className="text-sm">{scoreToGrade(score)}</span></div>}
        </div>
      </div>
      {c.scanned > 0 && (
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs">
          <span><b className="text-ink">{c.summary.FAIL}</b> <span className="text-ink3">fail</span></span>
          <span><b className="text-ink">{c.summary.WARN}</b> <span className="text-ink3">warn</span></span>
          <span className="inline-flex items-center gap-1 font-semibold" style={{ color: c.critical_attack_paths ? 'var(--crit)' : 'var(--ink3)' }}>
            <Waypoints size={11} />{c.attack_paths_partial_scopes ? 'at least ' : ''}{c.critical_attack_paths} crit path{c.critical_attack_paths === 1 ? '' : 's'}
          </span>
          <span className="inline-flex items-center gap-1 text-ink3"><Gem size={11} />{c.crown_jewels_at_risk} crown at risk</span>
        </div>
      )}
      <div className="flex flex-wrap gap-1.5 items-center">
        {c.scopes_by_posture.map((s) => (
          <button key={s.scope_uid} onClick={() => setScope(s.scope_uid)} title={s.scope_uid}
            className="inline-flex items-center gap-1.5 rounded-md border border-line px-2 py-1 text-xs hover:bg-panel2 text-left">
            <span className="h-1.5 w-1.5 rounded-full shrink-0" style={{ background: scopeTone(s) }} />
            <span className="font-semibold text-ink truncate max-w-[12rem]">{s.display_name || s.scope_uid}</span>
            <span className="text-ink3">{KIND_LABEL[s.kind] ?? s.kind}</span>
            <span className="font-mono tabular-nums" style={{ color: scopeTone(s) }}>
              {s.scanned ? (s.posture_score == null ? 'no score' : s.posture_score.toFixed(0)) : s.covered ? 'covered' : 'unscanned'}
            </span>
          </button>
        ))}
        {serverCapNote(c.scopes_by_posture.length, c.scopes_by_posture_total) && (
          <span className="text-[12px] text-ink3">{serverCapNote(c.scopes_by_posture.length, c.scopes_by_posture_total)}</span>
        )}
      </div>
    </div>
  )
}

function CloudsPanel({ clouds }: { clouds: Clouds }) {
  return (
    <Card>
      <PanelHead title="Posture by cloud" to="/accounts?tab=connections" cta="Connections" />
      <div className="px-5 pb-5 grid grid-cols-1 lg:grid-cols-2 xl:grid-cols-3 gap-3">
        {clouds.providers.map((c) => <CloudRow key={c.provider} c={c} />)}
      </div>
    </Card>
  )
}

// ── ACCOUNT SCOPE ────────────────────────────────────────────────────────────
function AccountView({ id }: { id: string }) {
  const { data, loading, error } = useFetch(() => api.accountSummary(id), [id])
  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  // The coverage strip sits above an AWS account's grade exactly as above any other
  // scope's (R-37): the AWS view had dropped it, so an account with checks it could not
  // evaluate showed its grade with no caveat at all.
  return (
    <SummaryBody s={data} sub={`Account ${data.account} · ${data.region}`} before={<CoverageStrip s={data} />}
      between={<><div className="mb-4"><VulnRollup id={id} /></div><div className="mb-4"><DriftCard account={id} /></div></>} />
  )
}

// ── ANY OTHER SCOPE (console v1) ─────────────────────────────────────────────
function ScopeView({ uid }: { uid: string }) {
  const { data, loading, error } = useFetch(
    () => Promise.all([api.scopeSummary(uid), api.listScopes().catch(() => [] as ScopeRow[])])
      .then(([s, rows]) => ({ s, row: rows.find((r) => r.scope_uid === uid) ?? null })), [uid])
  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  const { s, row } = data
  const caption = <>{scopeKindLabel(uid)} <b className="text-ink">{scopeLabel(row, uid)}</b> · <span className="font-mono text-xs">{uid}</span></>
  if (!s.scanned) {
    return <Page title="Security Overview" sub={caption}><NotScanned uid={uid} row={row} what="posture, findings or attack paths" /></Page>
  }
  return <SummaryBody s={s} sub={caption} before={<CoverageStrip s={s} />} />
}

/** What the scan did not see, above the grade it produced. Rendered only when the
 *  coverage record says the scan was incomplete; the grade counts only what was observed. */
function CoverageStrip({ s }: { s: AccountSummary }) {
  const c = s.coverage
  if (!c || c.complete) return null
  const n = Object.keys(c.not_evaluated ?? {}).length
  const unscanned = c.unscanned_regions?.length ?? 0
  const withheld = accountPosture(s).state === 'withheld'
  return (
    <div className="flex items-center gap-3 rounded-2xl border border-line bg-panel px-5 py-3 mb-4" style={{ borderLeftWidth: 3, borderLeftColor: 'var(--med)' }}>
      <CircleAlert size={16} className="shrink-0" style={{ color: 'var(--med)' }} />
      <span className="text-sm text-ink">
        Coverage incomplete: {n ? `${n} check${n === 1 ? '' : 's'} not evaluated` : 'the scan could not read everything it needed'}
        {unscanned ? ` · ${unscanned} location${unscanned === 1 ? '' : 's'} unscanned` : ''}.
        {withheld ? ' No letter grade is given.' : ' The grade counts only what was observed.'}
      </span>
    </div>
  )
}

/** The summary layout, shared by an AWS account and any other scope: the hub serves
 *  both from one shape. `between` is what only an account has today (external CVEs,
 *  drift); `before` sits above the grade. */
function SummaryBody({ s, sub, before, between }: { s: AccountSummary; sub: ReactNode; before?: ReactNode; between?: ReactNode }) {
  const totalFindings = SEVERITIES.reduce((a, sv) => a + (s.severity_counts[sv] || 0), 0)
  const topChoke = s.choke_points[0]
  const posture = accountPosture(s)
  // The tiles count what the hub RANKED, not the ten it sent with the summary (R-38).
  const pathCount = rankedCount(serverCapped(s.attack_paths, s.attack_paths_total))
  const chokeCount = rankedCount(serverCapped(s.choke_points, s.choke_points_total))
  const countSub = (c: { exact: boolean }) => (c.exact ? '' : ' (top ranked; total not declared)')

  return (
    <Page title="Security Overview" sub={sub}>
      {before}
      <div className="grid grid-cols-1 lg:grid-cols-[auto_1fr_1.1fr] gap-4 mb-4">
        <PostureCard view={posture} label="Posture" decimals={0} tone={gradeColor(s.posture_grade)}>
          <div className="text-xs text-ink3 mt-1">{s.summary.FAIL} fail · {s.summary.WARN} warn · {s.summary.PASS} pass</div>
        </PostureCard>

        <Card className="p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="text-sm font-bold text-ink">Findings by severity</div>
            <Link to="/findings" className="text-xs font-semibold text-accent hover:underline">{totalFindings} open</Link>
          </div>
          <StackBar height={10} parts={SEVERITIES.map((sv) => ({ value: s.severity_counts[sv] || 0, color: sevColor(sv) }))} />
          <div className="grid grid-cols-4 gap-2 mt-4">
            {SEVERITIES.map((sv) => (
              <Link to="/findings" key={sv} className="rounded-lg px-2.5 py-2 hover:bg-panel2 transition-colors" style={{ background: 'var(--panel2)' }}>
                <div className="flex items-center gap-1.5"><SevDot sev={sv} /><span className="text-[12px] font-semibold text-ink2 capitalize">{sv.toLowerCase()}</span></div>
                <div className="text-xl font-extrabold tabular-nums mt-0.5" style={{ color: sevColor(sv) }}>{s.severity_counts[sv] || 0}</div>
              </Link>
            ))}
          </div>
        </Card>

        <Card className="p-5">
          <div className="flex items-center justify-between mb-3">
            <div className="text-sm font-bold text-ink">Attack surface</div>
            <Link to="/attack-paths" className="text-xs font-semibold text-accent hover:underline">Explore</Link>
          </div>
          <div className="grid grid-cols-2 gap-3">
            <Link to="/attack-paths" className="rounded-lg px-3 py-3 hover:bg-panel2 transition-colors" style={{ background: 'var(--critbg)' }}>
              <div className="text-2xl font-extrabold tabular-nums" style={{ color: 'var(--crit)' }}>{pathCount.value}</div>
              <div className="text-xs font-semibold text-ink2">attack paths{s.attack_paths_partial ? ' (at least; the engine listed only its top ranked)' : countSub(pathCount)}</div>
            </Link>
            <Link to="/remediation" className="rounded-lg px-3 py-3 hover:bg-panel2 transition-colors" style={{ background: 'var(--accentdim)' }}>
              <div className="text-2xl font-extrabold tabular-nums text-accent">{chokeCount.value}</div>
              <div className="text-xs font-semibold text-ink2">choke points{countSub(chokeCount)}</div>
            </Link>
            <div className="rounded-lg px-3 py-3" style={{ background: 'var(--panel2)' }}>
              <div className="text-2xl font-extrabold tabular-nums text-ink">{s.graph?.nodes ?? 0}</div>
              <div className="text-xs font-semibold text-ink3">graph nodes</div>
            </div>
            <div className="rounded-lg px-3 py-3" style={{ background: 'var(--panel2)' }}>
              <div className="text-2xl font-extrabold tabular-nums text-ink">{s.graph?.edges ?? 0}</div>
              <div className="text-xs font-semibold text-ink3">relationships</div>
            </div>
          </div>
        </Card>
      </div>

      {between}

      <div className="grid grid-cols-1 lg:grid-cols-[1.6fr_1fr] gap-4">
        <Card>
          <PanelHead title="Top attack paths" to="/attack-paths" />
          <div className="px-5 pb-5 flex flex-col gap-2.5">
            {s.attack_paths.length === 0 ? <Empty icon={<Waypoints size={26} />}>No attack paths for this account.</Empty>
              : s.attack_paths.slice(0, 5).map((p, i) => <PathRow key={i} p={p} />)}
            {serverCapNote(Math.min(5, s.attack_paths.length), s.attack_paths_total ?? s.attack_paths.length) && <div className="text-[12px] text-ink3 pt-1">{serverCapNote(Math.min(5, s.attack_paths.length), s.attack_paths_total ?? s.attack_paths.length)}</div>}
          </div>
        </Card>

        <Card>
          <PanelHead title="Compliance" to="/compliance" />
          <div className="px-5 pb-5 flex flex-col gap-3">
            {/* a framework nothing assessed has no pass rate: "not evaluated", as on the
                Compliance screen, never 0% or 100% (R-17) */}
            {Object.entries(s.compliance_scorecard).map(([fw, c]) => {
              const r = frameworkRate(c)
              return (
                <Link to="/compliance" key={fw} className="block group">
                  <div className="flex items-center justify-between mb-1">
                    <span className="text-sm font-semibold text-ink flex items-center gap-1.5"><ShieldCheck size={13} className="text-ink3" />{fw}</span>
                    {r.assessed
                      ? <span className="font-mono text-xs tabular-nums" style={{ color: scoreColor(r.pct) }}>{r.text}</span>
                      : <span className="text-xs font-semibold text-ink3">{r.text}</span>}
                  </div>
                  {r.assessed && <StackBar parts={[{ value: c.controls_passed, color: scoreColor(r.pct) }, { value: c.controls_failed, color: 'var(--line)' }]} />}
                  <div className="text-[12px] text-ink3 mt-1">{r.detail}</div>
                </Link>
              )
            })}
            {topChoke && (
              <div className="rounded-xl px-4 py-3 mt-1" style={{ background: 'var(--accentdim)' }}>
                <div className="text-xs font-bold text-accent flex items-center gap-1.5"><CircleAlert size={13} />Fastest fix</div>
                <div className="text-xs text-ink2 mt-0.5">Fix <b className="text-ink">{topChoke.label}</b> → cuts {topChoke.paths_severed}/{topChoke.total_paths} paths</div>
              </div>
            )}
          </div>
        </Card>
      </div>
    </Page>
  )
}

export function Overview() {
  const { scope } = useScope()
  return scope === 'org' ? <OrgView /> : isAwsScope(scope) ? <AccountView id={scope} /> : <ScopeView uid={scope} />
}
