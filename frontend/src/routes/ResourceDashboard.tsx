/**
 * A risk dashboard laid out like Cloud Assets — a dashboard's findings turned round into
 * the resources they name: posture tiles, a by-check panel that filters, and one card
 * laid out like Cloud Assets: posture tiles, a by-check panel that filters, and one card
 * per resource. External Exposure and AI Security use it; the other dashboards still use
 * the shared list (routes/CategoryDashboard.tsx).
 *
 * It reads the same finding catalog the other risk dashboards read (lib/dashboards) and
 * adds no request of its own. A resource here is only what a finding names: the catalog
 * does not carry its type, so cards are grouped by severity rather than by a guessed kind.
 * A finding that names no resource is still listed, as a finding, below the cards.
 */
import { useMemo, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import {
  List, Network, Search, X, Waypoints, ChevronRight, ChevronDown, Server, type LucideIcon,
} from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, SevDot, Chip, StackBar } from '../components/ui'
import { FindingDetail } from '../components/FindingDetail'
import { AiPosturePanels } from '../components/AiPanels'
import { FindingRow } from './Findings'
import { sevColor, sevBg } from '../lib/format'
import { scopeCaption } from '../lib/scopes'
import { linkedChecks, linkFor, useDeepLinkPanel, pathLinks, useScopedTo } from '../lib/deeplink'
import { offPathText, pathIndex, resourceOnPath, type PathIndex } from '../lib/onpath'
import type { PathLink } from '../lib/deeplink'
import { findingInDashboard, type DashboardSpec } from '../lib/dashboards'
import { NO_FINDINGS_TEXT } from '../lib/findingsView'
import {
  byCheck, evidenceOn, exposedResources, filterResources, filtersActive, findingKey,
  onAttackPath, worstCounts, NO_FILTERS, SEV_ORDER,
  type ExposedResource, type ExposureFilters,
} from '../lib/exposure'
import type { FindingCatalogEntry, AttackPath } from '../api/types'
import { loadPaths, partialPathsNote, type Ranked } from '../lib/pathset'

/** The words a dashboard uses for its resources. A resource on External Exposure is
 *  exposed; on any other dashboard it is only what a finding names, so it is "affected". */
const WORDS: Record<string, { one: string; tile: string; posture: string; icon?: LucideIcon }> = {
  exposure: { one: 'exposed resource', tile: 'Exposed resources', posture: 'Exposure posture', icon: Server },
}
const wordsFor = (spec: DashboardSpec) => WORDS[spec.slug]
  ?? { one: 'affected resource', tile: 'Affected resources', posture: `${spec.title} posture` }
const SEV_SHORT: Record<string, string> = { CRITICAL: 'Crit', HIGH: 'High', MEDIUM: 'Med', LOW: 'Low' }
const SEV_LABEL: Record<string, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }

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

function Legend() {
  return (
    <div className="flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3">
      {SEV_ORDER.map((s) => (
        <span key={s} className="inline-flex items-center gap-1">
          <i className="inline-block h-2 w-2 rounded-sm" style={{ background: sevColor(s) }} />{SEV_LABEL[s]}
        </span>
      ))}
    </div>
  )
}

function CountBadge({ r }: { r: ExposedResource }) {
  return (
    <span className="shrink-0 inline-flex items-center gap-1 text-xs font-bold px-2 py-0.5 rounded-full"
      style={{ color: sevColor(r.worst), background: sevBg(r.worst) }}
      title={`${r.findings.length} finding${r.findings.length === 1 ? '' : 's'}, worst ${SEV_LABEL[r.worst] ?? r.worst}`}>
      <SevDot sev={r.worst} />{r.findings.length}
    </span>
  )
}

// ── a resource card (severity-coded left border) ────────────────────────────────
function ResCard({ r, onPath, onOpen, Icon }: { r: ExposedResource; onPath: boolean; onOpen: () => void; Icon: LucideIcon }) {
  const said = evidenceOn(r.findings[0], r.name)
  return (
    <button onClick={onOpen}
      className="text-left rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors p-3 flex flex-col gap-2"
      style={{ borderLeftWidth: 3, borderLeftColor: sevColor(r.worst) }}>
      <div className="flex items-start gap-2.5">
        <span className="h-8 w-8 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: sevColor(r.worst) }}><Icon size={15} /></span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-ink truncate flex items-center gap-1.5">
            <span className="truncate">{r.name}</span>
            {onPath && <Waypoints size={13} className="shrink-0" style={{ color: 'var(--crit)' }} aria-label="on an attack path" />}
          </div>
          <div className="text-[12px] text-ink3 line-clamp-2">{said || r.findings[0].risk}</div>
        </div>
        <CountBadge r={r} />
      </div>
      <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
        {r.account && <Chip mono>{r.account}</Chip>}
        {r.findings.map((f) => (
          <Chip key={f.check_id} mono fg={sevColor(f.severity)} bg={sevBg(f.severity)}>{f.check_id}</Chip>
        ))}
      </div>
    </button>
  )
}

// ── detail drawer: the findings on one resource ─────────────────────────────────
function Drawer({ r, paths, index, pathsUnknown, pathsComplete, onFinding, onClose, Icon, what }: {
  r: ExposedResource; paths: Record<string, PathLink>; Icon: LucideIcon; what: string
  index: PathIndex; pathsUnknown: boolean; pathsComplete: boolean
  onFinding: (e: FindingCatalogEntry) => void; onClose: () => void
}) {
  const counts: Record<string, number> = {}
  for (const f of r.findings) counts[f.severity] = (counts[f.severity] ?? 0) + 1
  // The resource's own standing: a node of a path one of its findings drives, in its own
  // account. A finding that drives a path this resource is not part of is said as that.
  const standing = resourceOnPath(index, r)
  const path = standing.state === 'node' ? standing.link : null
  const scoped = useScopedTo()
  return (
    <>
      <div className="fixed inset-0 z-40 bg-black/40" onClick={onClose} />
      <aside className="ow-fullpanel fixed inset-0 z-50 h-full w-full bg-panel border-l border-line shadow-2xl flex flex-col" role="dialog" aria-label={r.name}>
        <div className="flex items-start gap-3 p-4 border-b border-line">
          <span className="h-9 w-9 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: sevColor(r.worst) }}><Icon size={17} /></span>
          <div className="min-w-0 flex-1">
            <div className="text-sm font-bold text-ink break-all">{r.name}</div>
            <div className="text-[12px] text-ink3 first-letter:uppercase">{what}</div>
          </div>
          <button onClick={onClose} aria-label="Close" className="h-7 w-7 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2 shrink-0"><X size={15} /></button>
        </div>
        <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-4">
          <div className="flex flex-col gap-1.5 text-sm">
            {r.account && <div className="flex justify-between gap-3"><span className="text-ink3">Account</span><span className="font-mono text-ink2">{r.account}</span></div>}
            <div className="flex justify-between gap-3"><span className="text-ink3">Open findings</span><span className="font-bold" style={{ color: sevColor(r.worst) }}>{r.findings.length}</span></div>
            <div className="flex justify-between gap-3"><span className="text-ink3">Attack path</span>
              {path
                ? <Link to={scoped(`/attack-paths?path=${encodeURIComponent(path.id)}`)} className="font-semibold inline-flex items-center gap-1" style={{ color: 'var(--crit)' }}><Waypoints size={13} />{path.count > 1 ? `On ${path.count} — open the highest-ranked` : 'On one — open it'}</Link>
                : <span className="text-ink2 text-right">{offPathText(standing.state === 'node' ? 'none' : standing.state, { unknown: pathsUnknown, complete: pathsComplete })}</span>}
            </div>
          </div>

          <div className="flex flex-col gap-2">
            <div className="text-[12px] font-bold uppercase tracking-wide text-ink3">Severity</div>
            <StackBar parts={sevParts(counts)} height={9} />
            <div className="flex flex-wrap gap-2 mt-0.5">
              {SEV_ORDER.filter((s) => counts[s]).map((s) => (
                <span key={s} className="text-xs font-semibold inline-flex items-center gap-1" style={{ color: sevColor(s) }}>
                  <SevDot sev={s} />{SEV_SHORT[s]} {counts[s]}
                </span>
              ))}
            </div>
          </div>

          <div className="flex flex-col gap-2">
            <div className="text-[12px] font-bold uppercase tracking-wide text-ink3">Findings · open one to see the fix</div>
            <div className="flex flex-col gap-2">
              {r.findings.map((f) => {
                const said = evidenceOn(f, r.name)
                return (
                  <button key={findingKey(f)} onClick={() => onFinding(f)}
                    className="text-left rounded-lg border border-line bg-panel hover:bg-panel2 transition-colors p-2.5">
                    <div className="flex items-center gap-2">
                      <SevDot sev={f.severity} />
                      <span className="font-mono text-sm font-bold text-ink">{f.check_id}</span>
                      <Chip>{f.section}</Chip>
                      {linkFor(paths, f) && <Waypoints size={13} style={{ color: 'var(--crit)' }} aria-label="drives an attack path" />}
                      <ChevronRight size={14} className="ml-auto text-ink3" />
                    </div>
                    <div className="text-xs text-ink2 mt-1.5">{said || f.risk}</div>
                    {!said && <div className="text-[12px] text-ink3 mt-1">What the scan found on this resource is not recorded on this entry. This text is the general risk of the check.</div>}
                  </button>
                )
              })}
            </div>
          </div>
        </div>
      </aside>
    </>
  )
}

export function ResourceDashboard({ spec }: { spec: DashboardSpec }) {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  const { data, loading, error } = useFetch<FindingCatalogEntry[]>(
    () => (isOrg ? api.orgFindings(spec.clouds ?? 'aws') : api.findings(scope)), [scope, spec.clouds])
  // The FULL path list wherever the hub serves one, as Findings reads it (R-38). This
  // read the summary's top ten, so a resource whose finding drove only path eleven was
  // drawn as on no path and hidden by the filter (adversarial review 2026-11-22).
  const paths = useFetch<{ links: Record<string, PathLink>; set: Ranked<AttackPath> }>(
    () => loadPaths(scope, {
      orgOverview: api.orgOverview, accountSummary: api.accountSummary,
      accountPaths: api.paths, scopePaths: api.scopePaths,
    }).then((set) => ({ links: pathLinks(set.items), set })), [scope])
  const [openId, setOpenId] = useDeepLinkPanel('detail')
  const [viewParam, setViewRaw] = useDeepLinkPanel('view')
  const view: 'list' | 'tree' = viewParam === 'tree' ? 'tree' : 'list'
  const setView = (v: 'list' | 'tree') => setViewRaw(v === 'list' ? null : 'tree')
  const [f, setF] = useState<ExposureFilters>(NO_FILTERS)
  const [openKeys, setOpenKeys] = useState<Set<string>>(new Set())
  const [drawerKey, setDrawerKey] = useState<string | null>(null)

  const rows = useMemo(() => (data ?? []).filter((e) => findingInDashboard(e, spec)), [data, spec])
  const ex = useMemo(() => exposedResources(rows), [rows])
  const pathBy = useMemo(() => paths.data?.links ?? {}, [paths.data])
  // unknown, not zero, while the paths load or when they failed
  const pathsUnknown = Boolean(paths.error) || paths.loading
  const partial = paths.data ? partialPathsNote(paths.data.set, 'On-path markers') : null
  const pathChecks = useMemo(() => linkedChecks(pathBy), [pathBy])
  // per resource: by account, and against the path's own nodes (lib/onpath, C-15)
  const index = useMemo(() => pathIndex(paths.data?.set.items), [paths.data])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  const all = ex.resources
  const shown = filterResources(all, f, index)
  const counts = worstCounts(all)
  const checks = byCheck(all)
  const onPathCount = all.filter((r) => onAttackPath(r, index)).length
  const accounts = new Set(all.map((r) => r.account).filter(Boolean)).size
  const open = openId ? (data.find((e) => findingKey(e) === openId) ?? null) : null
  const drawer = drawerKey ? (all.find((r) => r.key === drawerKey) ?? null) : null
  const dirty = filtersActive(f)
  const words = wordsFor(spec)
  const TitleIcon = spec.icon
  const CardIcon = words.icon ?? spec.icon

  // list: grouped by worst severity. hierarchy: account → check → resource.
  const bySev = SEV_ORDER.map((s) => [s, shown.filter((r) => r.worst === s)] as const).filter(([, l]) => l.length)
  const otherSev = shown.filter((r) => !(SEV_ORDER as readonly string[]).includes(r.worst))
  const tree = new Map<string, Map<string, ExposedResource[]>>()
  for (const r of shown) {
    const a = r.account || scope
    if (!tree.has(a)) tree.set(a, new Map())
    for (const id of new Set(r.findings.map((x) => x.check_id))) {
      if (f.check && id !== f.check) continue
      const byC = tree.get(a)!
      byC.set(id, [...(byC.get(id) ?? []), r])
    }
  }
  const toggle = (k: string) => setOpenKeys((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })

  const sevChip = (s: string) => (
    <button key={s} onClick={() => setF({ ...f, sev: f.sev === s ? null : s })} aria-pressed={f.sev === s}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={f.sev === s
        ? { color: sevColor(s), background: sevBg(s), borderColor: sevColor(s) }
        : { color: 'var(--ink2)', background: 'var(--panel)', borderColor: 'var(--line)' }}>
      <SevDot sev={s} />{SEV_SHORT[s]}
    </button>
  )
  const toggleChip = (on: boolean, set: (v: boolean) => void, icon: ReactNode, label: string) => (
    <button onClick={() => set(!on)} aria-pressed={on}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={on ? { color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }
        : { color: 'var(--ink2)', background: 'var(--panel)', borderColor: 'var(--line)' }}>
      {icon}{label}
    </button>
  )
  const group = (label: string, list: ExposedResource[], tone?: string) => (
    <div key={label}>
      <div className="flex items-center gap-2 mb-2">
        {tone && <i className="inline-block h-2 w-2 rounded-full" style={{ background: tone }} />}
        <span className="text-sm font-bold text-ink">{label}</span>
        <span className="text-xs text-ink3 tabular-nums">{list.length}</span>
      </div>
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
        {list.map((r) => <ResCard key={r.key} r={r} Icon={CardIcon} onPath={onAttackPath(r, index)} onOpen={() => setDrawerKey(r.key)} />)}
      </div>
    </div>
  )

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="flex items-start justify-between gap-4 mb-1 flex-wrap">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><TitleIcon size={22} className="text-accent" /> {spec.title}</h1>
        <div className="flex items-center gap-2">
          <div className="relative">
            <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
            <input value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} placeholder="Search resources…" className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-52" />
          </div>
          <div className="flex rounded-lg border border-line overflow-hidden">
            <button onClick={() => setView('list')} className="px-3 py-1.5 text-xs font-semibold flex items-center gap-1.5" style={{ background: view === 'list' ? 'var(--accent)' : 'var(--panel)', color: view === 'list' ? '#fff' : 'var(--ink2)' }}><List size={13} /> List</button>
            <button onClick={() => setView('tree')} className="px-3 py-1.5 text-xs font-semibold flex items-center gap-1.5" style={{ background: view === 'tree' ? 'var(--accent)' : 'var(--panel)', color: view === 'tree' ? '#fff' : 'var(--ink2)' }}><Network size={13} /> Hierarchy</button>
          </div>
        </div>
      </div>
      <p className="text-ink2 text-sm">{spec.blurb}</p>
      <p className="text-ink3 text-xs mt-1 mb-4">
        {scopeCaption(scope)} · {all.length} {words.one}{all.length === 1 ? '' : 's'} · {rows.length} finding{rows.length === 1 ? '' : 's'} · {checks.length} check{checks.length === 1 ? '' : 's'}
        {ex.unlisted > 0 && ` · ${ex.unlisted} more affected resource${ex.unlisted === 1 ? ' is' : 's are'} counted by the scan but not listed`}
      </p>
      {/* without the paths no card carries an on-path marker, which reads as "none is on a path" */}
      {partial && <p className="text-ink3 text-xs -mt-3 mb-4">{partial}</p>}
      {paths.error && (
        <p className="text-ink3 text-xs -mt-3 mb-4">On-path markers are unavailable: the attack paths did not load ({paths.error}).</p>
      )}
      {/* AI assets across every cloud, and the AI findings roll-up (GET /org/ai/posture) */}
      {spec.slug === 'ai-security' && isOrg && <AiPosturePanels />}

      {rows.length === 0 ? (
        <Card><Empty icon={<TitleIcon size={26} />}>{data.length === 0 ? NO_FINDINGS_TEXT : `No ${spec.title.toLowerCase()} findings in this scope.`}</Empty></Card>
      ) : (
        <>
          {/* ── summary ── */}
          <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-3 mb-4">
            <Card className="p-4">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">{words.posture}</div>
              <div className="flex flex-wrap gap-2 mb-3">
                <Tile n={all.length} label={words.tile} />
                <Tile n={pathsUnknown ? '?' : onPathCount} label="On an attack path" tone={pathsUnknown ? 'var(--ink3)' : onPathCount ? 'var(--crit)' : 'var(--ink)'} />
                <Tile n={rows.length} label="Findings" tone="var(--high)" />
                {isOrg && <Tile n={accounts} label="Accounts" />}
              </div>
              <StackBar parts={sevParts(counts).length ? sevParts(counts) : [{ value: 1, color: 'var(--line)' }]} height={10} />
              <div className="mt-2 flex flex-wrap items-center gap-x-3.5 gap-y-1">
                <Legend />
                <span className="text-[12px] text-ink3">Each resource is counted once, by its worst finding.</span>
              </div>
            </Card>

            <Card className="p-2">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 px-2 pt-2 pb-1">Resources by check</div>
              <div className="max-h-[200px] overflow-y-auto">
                {checks.map((c) => {
                  const active = f.check === c.check_id
                  return (
                    <button key={c.check_id} onClick={() => setF({ ...f, check: active ? null : c.check_id })} aria-pressed={active}
                      className="w-full grid grid-cols-[1fr_auto] items-center gap-x-3 px-2 py-1.5 rounded-lg hover:bg-panel2 transition-colors"
                      style={active ? { background: 'var(--panel2)', boxShadow: 'inset 2px 0 0 var(--accent)' } : undefined}>
                      <div className="min-w-0 flex items-center gap-2">
                        <SevDot sev={c.severity} />
                        <span className="font-mono text-sm font-semibold text-ink truncate">{c.check_id}</span>
                        {pathChecks.has(c.check_id) && <Waypoints size={12} style={{ color: 'var(--crit)' }} aria-label="this check drives an attack path" />}
                      </div>
                      <div className="flex items-center gap-2 w-[150px] justify-end">
                        <div className="w-[88px]"><StackBar parts={[{ value: c.resources, color: sevColor(c.severity) }, { value: Math.max(0, all.length - c.resources), color: 'var(--line)' }]} height={6} /></div>
                        <span className="text-xs font-bold tabular-nums w-7 text-right" style={{ color: sevColor(c.severity) }}>{c.resources}</span>
                      </div>
                    </button>
                  )
                })}
                {checks.length === 0 && <div className="px-2 py-3 text-sm text-ink3">No finding here names a resource.</div>}
              </div>
            </Card>
          </div>

          {/* ── filters ── */}
          <div className="flex flex-wrap items-center gap-2 mb-4">
            <span className="text-[12px] font-bold uppercase tracking-wide text-ink3 mr-0.5">Filter</span>
            {SEV_ORDER.map(sevChip)}
            {!paths.error && toggleChip(f.onPath, (v) => setF({ ...f, onPath: v }), <Waypoints size={11} />, 'On an attack path')}
            {f.check && (
              <button onClick={() => setF({ ...f, check: null })} className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border font-mono" style={{ color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }}>
                {f.check}<X size={11} />
              </button>
            )}
            {dirty && <button onClick={() => setF(NO_FILTERS)} className="text-xs text-ink3 hover:text-ink2 ml-1">Reset</button>}
            <span className="text-xs text-ink3 ml-auto tabular-nums">{shown.length} of {all.length}</span>
          </div>

          {/* ── body ── */}
          {shown.length === 0 ? (
            <Card><Empty icon={<TitleIcon size={26} />}>{all.length === 0 ? 'No finding here names a resource. The findings are listed below.' : 'No resources match these filters.'}</Empty></Card>
          ) : view === 'list' ? (
            <div className="flex flex-col gap-5">
              {bySev.map(([s, list]) => group(SEV_LABEL[s], list, sevColor(s)))}
              {otherSev.length > 0 && group('Other severity', otherSev)}
            </div>
          ) : (
            <Card className="p-2">
              {[...tree.entries()].map(([acct, byC]) => (
                <div key={acct}>
                  <button onClick={() => toggle(acct)} className="flex items-center gap-2 px-3 py-2 w-full text-left font-mono text-sm font-bold text-ink">
                    {openKeys.has(acct) ? <ChevronDown size={15} /> : <ChevronRight size={15} />} {acct}
                    <span className="text-xs text-ink3 font-sans">{new Set([...byC.values()].flat().map((r) => r.key)).size}</span>
                  </button>
                  {openKeys.has(acct) && [...byC.entries()].map(([id, list]) => (
                    <div key={id} className="ml-4">
                      <button onClick={() => toggle(`${acct}/${id}`)} className="flex items-center gap-2 px-3 py-1.5 w-full text-left text-sm font-semibold text-ink2">
                        {openKeys.has(`${acct}/${id}`) ? <ChevronDown size={14} /> : <ChevronRight size={14} />}
                        <span className="font-mono">{id}</span><span className="text-xs text-ink3">{list.length}</span>
                      </button>
                      {openKeys.has(`${acct}/${id}`) && list.map((r) => (
                        <button key={r.key} onClick={() => setDrawerKey(r.key)} className="ml-5 flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-panel2 transition-colors w-[calc(100%-1.25rem)] text-left">
                          <span className="min-w-0 flex-1 text-sm font-semibold text-ink truncate">{r.name}</span>
                          <CountBadge r={r} />
                        </button>
                      ))}
                    </div>
                  ))}
                </div>
              ))}
            </Card>
          )}

          {/* a finding that names no resource has no card above; it is still a finding */}
          {ex.unnamed.length > 0 && (
            <div className="mt-6">
              <div className="flex items-center gap-2 mb-2">
                <span className="text-sm font-bold text-ink">Findings that name no resource</span>
                <span className="text-xs text-ink3 tabular-nums">{ex.unnamed.length}</span>
              </div>
              <div className="flex flex-col gap-2">
                {ex.unnamed.map((e) => (
                  <FindingRow key={findingKey(e)} e={e} onPath={linkFor(pathBy, e)} onOpen={() => setOpenId(findingKey(e))} />
                ))}
              </div>
            </div>
          )}
        </>
      )}

      {drawer && !open && (
        <Drawer r={drawer} paths={pathBy} index={index} pathsUnknown={pathsUnknown}
          pathsComplete={paths.data?.set.complete ?? false}
          Icon={CardIcon} what={words.one} onClose={() => setDrawerKey(null)}
          onFinding={(e) => setOpenId(findingKey(e))} />
      )}
      {open && <FindingDetail e={open} onPath={Boolean(linkFor(pathBy, open))} onClose={() => setOpenId(null)} />}
    </div>
  )
}
