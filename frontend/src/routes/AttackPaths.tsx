import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { X, ArrowRight, Waypoints, Scissors, Zap, ShieldCheck, Radar, Expand } from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty } from '../components/ui'
import { SeverityChip, PathBadges, PathChain, ChokeRow } from '../components/paths'
import { PathGraph } from '../components/PathGraph'
import { AttackPathCanvas } from '../components/AttackPathCanvas'
import { BlastRadius } from '../components/BlastRadius'
import { PathProof } from '../components/PathProof'
import { PathWhatIf } from '../components/PathWhatIf'
import { HopConditions } from '../components/HopConditions'
import { sevColor } from '../lib/format'
import { shortLabel } from '../lib/nodes'
import { useDeepLinkPanel, pathId, matchPath } from '../lib/deeplink'
import { capNote } from '../lib/cap'
import type { AttackPath, ChokePoint, GraphFull, FindingCatalogEntry, OrgAttackPaths } from '../api/types'
import { isAwsScope, scopeCaption } from '../lib/scopes'
import { NotScanned } from '../components/NotScanned'
import { loadPathView, rankedOf, type PathView } from '../lib/pathset'
import { estateCoverageNotes } from '../lib/estateCoverage'
import { CloudFacetBar } from '../components/CloudFacetBar'
import { byProvider } from '../lib/cloudFacet'
import type { Provider } from '../lib/scopes'

// ── filter pill ───────────────────────────────────────────────────────────────
function Toggle({ active, onClick, children, tone }: { active: boolean; onClick: () => void; children: ReactNode; tone?: string }) {
  return (
    <button
      onClick={onClick}
      className="rounded-lg px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={{
        borderColor: active ? (tone ?? 'var(--accent)') : 'var(--line)',
        background: active ? (tone ? `color-mix(in srgb, ${tone} 12%, transparent)` : 'var(--accentdim)') : 'var(--panel)',
        color: active ? (tone ?? 'var(--accent)') : 'var(--ink2)',
      }}
    >
      {children}
    </button>
  )
}

// ── worklist row ──────────────────────────────────────────────────────────────
function PathCard({ p, onOpen, dataTour }: { p: AttackPath; onOpen: () => void; dataTour?: string }) {
  return (
    <button onClick={onOpen} data-tour={dataTour} className="w-full text-left rounded-xl border border-line bg-panel p-4 hover:border-accent/50 hover:shadow-sm transition-all">
      <div className="flex items-center gap-2 mb-2">
        <SeverityChip sev={p.severity} />
        <span className="font-mono text-lg font-extrabold tabular-nums leading-none" style={{ color: sevColor(p.severity) }}>{Math.round(p.score)}</span>
        <div className="ml-1"><PathBadges p={p} /></div>
        {p.account && <span className="ml-auto font-mono text-[12px] text-ink3">{p.account}</span>}
      </div>
      <PathChain nodes={p.nodes} terminalKind={p.terminal_kind} />
      <div className="text-xs text-ink3 mt-2 line-clamp-2">{p.rationale}</div>
      <div className="flex items-center justify-between mt-2.5">
        {p.driving_findings?.length > 0 ? (
          <div className="flex items-center gap-1.5 flex-wrap">
            {p.driving_findings.slice(0, 4).map((f, i) => (
              <span key={i} className="font-mono text-[11px] rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>{f}</span>
            ))}
            {capNote(4, p.driving_findings.length) && (
              <span className="text-[11px] text-ink3" title={p.driving_findings.join(', ')}>{capNote(4, p.driving_findings.length)}</span>
            )}
          </div>
        ) : <span />}
        <span className="flex items-center gap-1 text-accent text-xs font-semibold shrink-0">Explore <ArrowRight size={12} /></span>
      </div>
    </button>
  )
}

// ── score breakdown ───────────────────────────────────────────────────────────
const FACTOR_ROWS: { key: string; label: string; hint: string }[] = [
  { key: 'exposure', label: 'Exposure', hint: 'internet reachability' },
  { key: 'exploitability', label: 'Exploitability', hint: 'CVE / KEV on the path' },
  { key: 'privilege', label: 'Privilege', hint: 'escalation to admin' },
  { key: 'impact', label: 'Impact', hint: 'crown-jewel data reached' },
  { key: 'reach', label: 'Reach', hint: 'network + service reachability' },
  { key: 'boost', label: 'Boost', hint: 'active-threat / KEV multiplier' },
]

function FactorBar({ label, hint, value }: { label: string; hint: string; value: number }) {
  const pct = Math.min(100, (value / 2) * 100)
  return (
    <div>
      <div className="flex items-center justify-between text-xs mb-1">
        <span className="font-semibold text-ink">{label} <span className="font-normal text-ink3">· {hint}</span></span>
        <span className="font-mono tabular-nums text-ink2">{value.toFixed(2)}×</span>
      </div>
      <div className="h-1.5 w-full rounded-full overflow-hidden" style={{ background: 'var(--line)' }}>
        <span className="block h-full rounded-full" style={{ width: `${pct}%`, background: value >= 1 ? 'var(--accent)' : 'var(--med)' }} />
      </div>
    </div>
  )
}

// ── detail slide-over ─────────────────────────────────────────────────────────
function PathDetail({ p, chokes, account, scopeUid, onClose, onFocusNode, onExpand }: { p: AttackPath; chokes: ChokePoint[]; account: string | null; scopeUid: string | null; onClose: () => void; onFocusNode?: (nodeId: string) => void; onExpand?: () => void }) {
  const onPath = chokes.filter((c) => p.nodes.includes(c.node_id))
  return (
    <div className="fixed inset-0 z-40">
      <div className="absolute inset-0 bg-black/30 backdrop-blur-sm" onClick={onClose} />
      <aside className="ow-fullpanel absolute inset-0 w-full bg-canvas border-l border-line shadow-2xl overflow-y-auto">
        {/* header */}
        <div className="sticky top-0 z-10 bg-canvas/90 backdrop-blur border-b border-line px-6 py-4 flex items-center gap-3">
          <SeverityChip sev={p.severity} />
          <span className="font-mono text-2xl font-extrabold tabular-nums" style={{ color: sevColor(p.severity) }}>{Math.round(p.score)}</span>
          <div className="leading-tight">
            <div className="text-sm font-bold text-ink">Attack path</div>
            <div className="text-xs text-ink3">to {shortLabel(p.terminal)} · {p.terminal_kind === 'data' ? 'crown-jewel data' : 'admin'}</div>
          </div>
          <div className="ml-auto flex items-center gap-2">
            {onExpand && (
              <button
                onClick={onExpand}
                data-tour="path-expand"
                className="flex items-center gap-1.5 h-8 rounded-lg border border-line px-2.5 text-xs font-semibold text-ink2 hover:text-ink hover:border-accent/40 transition-colors"
              >
                <Expand size={13} /> Full screen
              </button>
            )}
            <button onClick={onClose} className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink3 hover:text-ink">
              <X size={16} />
            </button>
          </div>
        </div>

        <div className="p-6 flex flex-col gap-5">
          <div><PathBadges p={p} /></div>

          <div data-tour="path-graph">
            <div className="flex items-center justify-between mb-2">
              <div className="text-xs font-semibold uppercase tracking-wide text-ink3">Path graph</div>
              {onFocusNode && <div className="flex items-center gap-1 text-[12px] text-ink3"><Radar size={12} /> Click a node to see its blast radius</div>}
            </div>
            <PathGraph path={p} height={280} onNodeFocus={onFocusNode} />
            <div className="mt-2"><PathChain nodes={p.nodes} terminalKind={p.terminal_kind} /></div>
          </div>

          <Card dataTour="path-why-score" className="p-5">
            <div className="flex items-center justify-between mb-3">
              <div className="text-sm font-bold text-ink">Why this score</div>
              <span className="font-mono text-sm font-extrabold tabular-nums" style={{ color: sevColor(p.severity) }}>{Math.round(p.score)}/100</span>
            </div>
            <div className="text-[12px] font-mono text-ink3 mb-4 rounded-lg px-3 py-2" style={{ background: 'var(--panel2)' }}>
              score = exposure × exploitability × max(privilege, impact) × reach × boost, clamped 0–100
            </div>
            <div className="flex flex-col gap-3">
              {FACTOR_ROWS.map((f) => <FactorBar key={f.key} label={f.label} hint={f.hint} value={Number(p.factors?.[f.key] ?? 0)} />)}
            </div>
            <div className="flex gap-2 flex-wrap mt-4">
              {p.hard_floor_applied && <span className="text-[12px] rounded px-2 py-1 font-semibold" style={{ background: 'var(--critbg)', color: 'var(--crit)' }}>KEV + data hard floor applied</span>}
              {p.conditioned && <span className="text-[12px] rounded px-2 py-1 font-semibold" style={{ background: 'var(--medbg)', color: 'var(--med)' }}>conditioned — score capped</span>}
              {p.vuln_pivot && <span className="text-[12px] rounded px-2 py-1 font-semibold" style={{ background: 'var(--accentdim)', color: 'var(--accent)' }}>vulnerability pivot gate</span>}
            </div>
            <p className="text-sm text-ink2 mt-4 leading-relaxed">{p.rationale}</p>
          </Card>

          {/* what was read to believe each hop, and how to re-read it (AWS); why a hop is
              conditional, from the stored graph edges (every other cloud) */}
          {account ? <PathProof path={p} account={account} /> : (
            <>
              <PathProof path={p} account={null} scope={scopeUid} />
              <HopConditions path={p} scope={scopeUid} />
            </>
          )}

          {/* what removing a hop or a choke point would sever, on a copy of the graph */}
          <PathWhatIf path={p} chokes={chokes} account={account} />

          {p.driving_findings?.length > 0 && (
            <div>
              <div className="text-xs font-semibold uppercase tracking-wide text-ink3 mb-2">Driving findings</div>
              <div className="flex gap-1.5 flex-wrap">
                {p.driving_findings.map((f, i) => (
                  <Link key={i} to="/findings" className="font-mono text-xs rounded-lg px-2 py-1 hover:border-accent/40 border border-line" style={{ background: 'var(--panel)', color: 'var(--ink2)' }}>{f}</Link>
                ))}
              </div>
            </div>
          )}

          <div data-tour="path-sever">
            <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-ink3 mb-2">
              <Scissors size={13} /> Cut this path
            </div>
            {onPath.length === 0 ? (
              <div className="text-sm text-ink3 rounded-xl border border-line2 px-4 py-3">No single choke point on this path.</div>
            ) : (
              <div className="flex flex-col gap-2">
                {onPath.map((c, i) => <ChokeRow key={i} c={c} />)}
                <Link to="/remediation" className="flex items-center gap-1.5 text-sm font-semibold text-accent hover:underline mt-1">
                  Open remediation plan <ArrowRight size={14} />
                </Link>
              </div>
            )}
          </div>
        </div>
      </aside>
    </div>
  )
}

// ── full-screen canvas host ───────────────────────────────────────────────────
// The canvas JOINS the path against the stored graph (for node props and the basis
// of each hop) and the finding catalog (for the evidence under each node). Both are
// fetched here rather than inside the canvas so the canvas stays a pure view, and so
// a FAILED fetch arrives as `null` and is reported by the canvas rather than being
// indistinguishable from "this estate has nothing to show".
function CanvasHost({ path, account, onClose, onFocusNode }: {
  path: AttackPath; account: string | null; onClose: () => void; onFocusNode?: (nodeId: string) => void
}) {
  const { data, loading } = useFetch<{ graph: GraphFull | null; catalog: FindingCatalogEntry[] | null }>(
    async () => {
      if (!account) return { graph: null, catalog: null }
      // an account's graph and catalog, or any other scope's (console v1)
      const [graph, catalog] = await Promise.all([
        (isAwsScope(account) ? api.graph(account) : api.scopeGraph(account).then((g) => g.graph)).catch(() => null),
        (isAwsScope(account) ? api.findings(account) : api.scopeCatalog(account).then((c) => c.findings)).catch(() => null),
      ])
      return { graph, catalog }
    }, [account])
  // R-86: while the fetch runs, the canvas would read "graph could not be loaded" and
  // an empty catalog as a loaded one, so it is not drawn until there is an answer.
  if (loading) {
    return (
      <div className="fixed inset-0 z-50 bg-canvas grid place-items-center" role="dialog" aria-modal="true" aria-busy="true">
        <div className="flex flex-col items-center gap-3">
          <Loader label="Loading the graph and evidence for this path…" />
          <button onClick={onClose} className="text-xs font-semibold text-ink3 hover:text-ink">Close</button>
        </div>
      </div>
    )
  }
  return (
    <AttackPathCanvas
      path={path}
      graph={data?.graph ?? null}
      catalog={data?.catalog ?? []}
      // a fetch that failed outright (data null) loaded no catalog either
      catalogLoaded={data != null && data.catalog !== null}
      onClose={onClose}
      onFocusNode={onFocusNode}
    />
  )
}

// ── page ──────────────────────────────────────────────────────────────────────
export function AttackPaths() {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  // Every ranked path the hub serves for this scope, not the summary's top ten (R-38).
  // The org roll-up is the one capped source left, and the caption says so.
  const { data, loading, error } = useFetch<PathView>(
    () => loadPathView(scope, {
      orgOverview: api.orgOverview, accountSummary: api.accountSummary,
      accountPaths: api.paths, scopePaths: api.scopePaths, orgScopePaths: api.orgScopePaths,
    }), [scope])
  // The org list holds every cloud's paths; the provider filter narrows it, and each chip
  // says how much of its cloud a scan covers (lib/cloudFacet).
  const [cloud, setCloud] = useState<Provider | null>(null)
  const rollups = useFetch(() => (isOrg ? api.clouds().then((c) => c.providers) : Promise.resolve(null)), [scope])
  // Cross-account paths are an org-only picture (a path that spans accounts). Fetched
  // separately so the account-scoped view is unaffected. A failure is stated beside the
  // worklist: rendering nothing would read as "no path spans two accounts".
  const xacct = useFetch<OrgAttackPaths | null>(
    () => (isOrg ? api.orgAttackPaths() : Promise.resolve(null)), [scope])

  const [canvas, setCanvas] = useState<AttackPath | null>(null)
  const [sev, setSev] = useState<Set<string>>(new Set())
  const [kevOnly, setKevOnly] = useState(false)
  const [threatOnly, setThreatOnly] = useState(false)
  const [dataOnly, setDataOnly] = useState(false)
  const [uncondOnly, setUncondOnly] = useState(false)
  // The open path lives in the URL (?path=<entry>__<terminal>) — shareable + tour-drivable.
  const [openId, setOpenId] = useDeepLinkPanel('path')
  // the blast-radius drill is a transient interaction (a node click), so it lives in local
  // state rather than the URL — {account, node} identifies the graph node to explode.
  // Blast radius is an account route (/accounts/{id}/graph/blast-radius); a node of any
  // any scope's graph answers it (/scopes/{uid}/graph/blast-radius).
  const [blast, setBlast] = useState<{ account: string; node: string } | null>(null)

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  if (!data.scanned) {
    return (
      <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
        {isOrg
          // nothing ranked because nothing was looked at: never "clean across the org"
          ? <Card><Empty icon={<Waypoints size={28} />}>No account or cloud scope has a completed scan yet, so there are no attack paths to rank. Nothing here is clean; there is no data until a scan completes.</Empty></Card>
          : <NotScanned uid={scope} what="attack paths" />}
      </div>
    )
  }

  const paths: AttackPath[] = data.paths.items
  const chokes: ChokePoint[] = data.chokes.items
  // what the hub ranked in all; the choke list may be capped (an account's, the org's)
  const chokeTotal = data.chokes.total ?? chokes.length
  // resolve the open path from the FULL list (not the filtered view) so a deep link
  // still opens a path that the current filters would hide. The cross-account band's
  // paths are searched too: they come from their own route and are not in `paths`, so a
  // click on one of those cards used to set the URL and open nothing.
  const open = matchPath(paths, openId, xacct.data?.paths ?? [])

  const toggleSev = (s: string) => setSev((cur) => { const n = new Set(cur); if (n.has(s)) n.delete(s); else n.add(s); return n })
  const filtered = byProvider(paths, isOrg ? cloud : null).filter((p) => {
    if (sev.size && !sev.has(p.severity)) return false
    if (kevOnly && !p.kev) return false
    if (threatOnly && !p.active_threat) return false
    if (dataOnly && p.terminal_kind !== 'data') return false
    if (uncondOnly && p.conditioned) return false
    return true
  })
  // CRITICAL among everything the hub ranked, not only among the paths held here
  const nCrit = data.critical
  const topChoke = chokes[0]

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Waypoints size={22} className="text-accent" /> Attack Paths
        </h1>
        <p className="text-ink2 text-sm mt-1">
          {scopeCaption(scope)} · {rankedOf(filtered.length, data.paths)} ranked toxic-combination path{(data.paths.total ?? paths.length) === 1 ? '' : 's'} · {nCrit} critical
        </p>
        {!data.paths.complete && data.caveats.length === 0 && (
          <p className="text-xs text-ink3 mt-1">
            The hub serves only the highest-ranked paths here{isOrg ? '; open an account or scope to see every path ranked in it' : ''}.
          </p>
        )}
        {data.caveats.map((c, i) => (
          <p key={i} className="text-xs mt-1" style={{ color: 'var(--med)' }}>Incomplete: {c}</p>
        ))}
      </div>

      {isOrg && (
        <CloudFacetBar rows={paths} rollups={rollups.data} rollupsFailed={!!rollups.error}
          value={cloud} onChange={setCloud} noun="attack paths" />
      )}

      {/* filters */}
      <div className="flex items-center gap-2 flex-wrap mb-5">
        {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((s) => (
          <Toggle key={s} active={sev.has(s)} onClick={() => toggleSev(s)} tone={sevColor(s)}>{s}</Toggle>
        ))}
        <span className="w-px h-5 mx-1" style={{ background: 'var(--line)' }} />
        <Toggle active={kevOnly} onClick={() => setKevOnly((v) => !v)} tone="var(--crit)">KEV only</Toggle>
        <Toggle active={threatOnly} onClick={() => setThreatOnly((v) => !v)} tone="var(--high)"><Zap size={11} className="inline -mt-0.5" /> active threat</Toggle>
        <Toggle active={dataOnly} onClick={() => setDataOnly((v) => !v)} tone="var(--gold)">to crown data</Toggle>
        <Toggle active={uncondOnly} onClick={() => setUncondOnly((v) => !v)}>unconditioned</Toggle>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-[1.7fr_1fr] gap-4">
        {/* worklist */}
        <div className="flex flex-col gap-3">
          {isOrg && xacct.error && (
            <ErrorNote msg={`Cross-account paths did not load, so no path spanning two accounts is shown here: ${xacct.error}`} />
          )}
          {isOrg && xacct.data && xacct.data.paths.length === 0
            && estateCoverageNotes(xacct.data, Date.now() / 1000).complete !== true && (
            <Card className="p-4">
              <div className="text-sm font-bold text-ink">No cross-account path was found, but the search may not be whole</div>
              {estateCoverageNotes(xacct.data, Date.now() / 1000).lines.map((l) => (
                <p key={l} className="text-xs text-ink2 mt-1">{l}</p>
              ))}
            </Card>
          )}
          {isOrg && xacct.data && xacct.data.paths.length > 0 && (
            <Card className="p-0 border-accent/40">
              <div className="px-5 pt-4 pb-3 border-b border-line flex items-center gap-2">
                <Waypoints size={15} className="text-accent" />
                <span className="text-sm font-bold text-ink">Cross-account paths</span>
                <span className="text-xs text-ink3">
                  {xacct.data.paths.length} span{xacct.data.paths.length === 1 ? 's' : ''} more than one account
                  {' · '}{xacct.data.cross_account_hops.length} trust hop{xacct.data.cross_account_hops.length === 1 ? '' : 's'}
                </span>
              </div>
              <div className="p-3 flex flex-col gap-3">
                <p className="text-xs text-ink2 px-1">
                  An attacker who gets into one account can assume a role in another account and reach crown data there.
                  A scan of a single account cannot see this toxic combination.
                </p>
                {estateCoverageNotes(xacct.data, Date.now() / 1000).lines.map((l) => (
                  <p key={l} className="text-[11px] text-ink3 px-1">{l}</p>
                ))}
                {xacct.data.paths.map((p, i) => (
                  <PathCard key={`xa${i}`} p={p} onOpen={() => setOpenId(pathId(p))} />
                ))}
              </div>
            </Card>
          )}
          {filtered.length === 0 ? (
            <Card><Empty icon={<Waypoints size={28} />}>{paths.length === 0 ? 'No attack paths were found in this scope.' : 'No paths match the current filters.'}</Empty></Card>
          ) : (
            filtered.map((p, i) => <PathCard key={i} p={p} dataTour={i === 0 ? 'path-card-0' : undefined} onOpen={() => setOpenId(pathId(p))} />)
          )}
        </div>

        {/* choke rail */}
        <div className="flex flex-col gap-3">
          <Card className="p-0">
            <div className="px-5 pt-4 pb-3 flex items-center justify-between">
              <h2 className="text-[16px] font-bold text-ink flex items-center gap-1.5"><Scissors size={15} /> Choke points</h2>
              <Link to="/remediation" className="text-xs font-semibold text-accent hover:underline">Remediate</Link>
            </div>
            <div className="px-5 pb-5 flex flex-col gap-2.5">
              {topChoke && (
                <div className="rounded-xl px-4 py-3" style={{ background: 'var(--accentdim)' }}>
                  <div className="text-sm font-bold text-accent">Fix {Math.min(3, chokes.length)} to cut the most paths</div>
                  <div className="text-xs text-ink2 mt-0.5">The top choke point cuts {topChoke.paths_severed}/{topChoke.total_paths} paths</div>
                </div>
              )}
              {chokes.length === 0 ? <Empty icon={<Scissors size={24} />}>No choke points.</Empty>
                : chokes.slice(0, 6).map((c, i) => <ChokeRow key={i} c={c} />)}
              {/* against what the hub ranked, not what it sent: a choke list may be capped */}
              {capNote(Math.min(6, chokes.length), chokeTotal) && <div className="text-[12px] text-ink3 pt-1">{capNote(Math.min(6, chokes.length), chokeTotal)}</div>}
            </div>
          </Card>

          <Card className="p-5">
            <div className="flex items-center gap-2 text-sm font-bold text-ink mb-2"><ShieldCheck size={15} className="text-accent" /> How paths are scored</div>
            <p className="text-xs text-ink2 leading-relaxed">
              Every path is ranked by a <b className="text-ink">gated-multiplicative</b> score: internet exposure × exploitability × privilege/impact × reachability × threat boost. If any factor is missing, the path gets a low score. So a finding with a high CVSS score that cannot be reached is not ranked near the top. Open a path to see its factors.
            </p>
          </Card>
        </div>
      </div>

      {open && (
        <PathDetail
          p={open}
          chokes={chokes}
          // the AWS account whose stored scan holds this path: the path's own in the
          // organization view, the selected scope otherwise; none for another cloud
          account={open.account && isAwsScope(open.account) ? open.account : isAwsScope(scope) ? scope : null}
          // any other cloud's scope: the path's own on the every-cloud list, else the selected one
          scopeUid={open.scope_uid ?? (!isOrg && !isAwsScope(scope) ? scope : null)}
          onClose={() => setOpenId(null)}
          onExpand={() => setCanvas(open)}
          onFocusNode={
            // resolve the account for the per-account blast-radius query: an org path
            // carries its own account; in account scope it's the current scope.
            (() => { const acct = open.account ?? (isOrg ? null : scope); return acct ? (node: string) => setBlast({ account: acct, node }) : undefined })()
          }
        />
      )}
      {canvas && (
        <CanvasHost
          path={canvas}
          account={canvas.account ?? (isOrg ? null : scope)}
          onClose={() => setCanvas(null)}
          onFocusNode={(() => {
            const acct = canvas.account ?? (isOrg ? null : scope)
            return acct ? (node: string) => setBlast({ account: acct, node }) : undefined
          })()}
        />
      )}
      {blast && <BlastRadius account={blast.account} node={blast.node} onClose={() => setBlast(null)} />}
    </div>
  )
}
