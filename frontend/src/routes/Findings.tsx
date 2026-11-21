import { useState, type ReactNode } from 'react'
import { ChevronRight, ChevronDown, Search, Waypoints, CircleAlert } from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, SevDot, Chip } from '../components/ui'
import { FindingDetail } from '../components/FindingDetail'
import { sevColor } from '../lib/format'
import { useDeepLinkPanel } from '../lib/deeplink'
import { capNote } from '../lib/cap'
import { evidenceText } from '../lib/evidence'
import { Link } from 'react-router'
import { pathLinks } from '../lib/deeplink'
import type { PathLink } from '../lib/deeplink'
import type { FindingCatalogEntry } from '../api/types'
import { isAwsScope, scopeCaption } from '../lib/scopes'
import { NotScanned } from '../components/NotScanned'
import { loadPaths, partialPathsNote, type Ranked } from '../lib/pathset'
import { withWaivers, type DemoWaiver } from '../lib/findingActions'
import type { AttackPath } from '../api/types'
import { useWorkspace } from '../state/workspaceContext'
import { workflowApi } from '../api/workflow'
import { annotationKey, entryAccount, indexAnnotations, snoozeFilter, type Annotation } from '../lib/workflow'
import { WorkflowChips, WorkflowPanel } from '../components/WorkflowPanel'

type Source = 'all' | 'misconfig' | 'vuln' | 'data' | 'code'

function sourceOf(e: FindingCatalogEntry): Exclude<Source, 'all'> {
  const s = (e.section || '').toUpperCase()
  const c = (e.check_id || '').toUpperCase()
  if (s === 'CODE' || /^SAST/.test(c)) return 'code'
  if (['VULN', 'WINVULN', 'CWPP', 'THREAT'].includes(s) || /^(VULN|CWPP|WINVULN|CNT-02)/.test(c)) return 'vuln'
  if (s === 'DATA' || /^(DSPM|EXTACCESS)/.test(c)) return 'data'
  return 'misconfig'
}

const TABS: { key: Source; label: string }[] = [
  { key: 'all', label: 'All' },
  { key: 'misconfig', label: 'Misconfigurations' },
  { key: 'vuln', label: 'Vulnerabilities' },
  { key: 'data', label: 'Data' },
  { key: 'code', label: 'Code' },
]

const firstSentence = (s: string) => { const m = (s || '').match(/^.*?[.](?:\s|$)/); return m ? m[0].trim() : s }

function Pill({ active, onClick, children, tone }: { active: boolean; onClick: () => void; children: ReactNode; tone?: string }) {
  return (
    <button onClick={onClick} className="rounded-lg px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={{
        borderColor: active ? (tone ?? 'var(--accent)') : 'var(--line)',
        background: active ? (tone ? `color-mix(in srgb, ${tone} 12%, transparent)` : 'var(--accentdim)') : 'var(--panel)',
        color: active ? (tone ?? 'var(--accent)') : 'var(--ink2)',
      }}>
      {children}
    </button>
  )
}

export function FindingRow({ e, onPath, onOpen, dataTour, waiver = null, annotation = null, now = 0 }: { e: FindingCatalogEntry; onPath: PathLink | null; onOpen: () => void; dataTour?: string; waiver?: DemoWaiver | null; annotation?: Annotation | null; now?: number }) {
  const [exp, setExp] = useState(false)
  return (
    <div data-tour={dataTour} className="rounded-xl border border-line bg-panel hover:border-accent/40 transition-colors">
      <div className="flex items-center gap-3 px-4 py-3 cursor-pointer" onClick={onOpen}>
        <SevDot sev={e.severity} />
        <span className="font-mono text-sm font-bold text-ink w-24 shrink-0">{e.check_id}</span>
        <span className="hidden sm:inline"><Chip>{e.section}</Chip></span>
        {/* a waived finding stays in the queue, marked; it is never hidden (R-39) */}
        {waiver && <span title={`Demo waiver (sample mode): ${waiver.reason}`}><Chip fg="var(--med)" bg="var(--medbg)">waived · demo</Chip></span>}
        {/* workflow annotations sit BESIDE the scan-verified facts, never in their place (P0.5) */}
        <WorkflowChips a={annotation} now={now} />
        <span className="text-sm text-ink2 flex-1 min-w-0 truncate">{firstSentence(e.risk)}</span>
        {onPath && (
          // The marker used to be inert: it sat inside the row's onClick, so
          // clicking it opened the finding detail and never the graph. Reaching
          // the path cost a context switch at exactly the moment of triage.
          <Link
            to={`/attack-paths?path=${encodeURIComponent(onPath.id)}`}
            onClick={(ev: React.MouseEvent) => ev.stopPropagation()}
            title={onPath.count > 1
              ? `On ${onPath.count} attack paths — open the highest-ranked`
              : 'On an attack path — open it'}
            aria-label={onPath.count > 1
              ? `On ${onPath.count} attack paths, open the highest-ranked`
              : 'On an attack path, open it'}
            className="shrink-0 rounded p-0.5 hover:bg-panel2 focus:outline-none focus:ring-1 focus:ring-accent"
          >
            <Waypoints size={14} style={{ color: 'var(--crit)' }} />
          </Link>
        )}
        <div className="hidden md:flex gap-1 items-center">
          {Object.keys(e.compliance).slice(0, 3).map((fw) => (
            <span key={fw} className="text-[10px] font-semibold text-ink3 rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)' }}>{fw}</span>
          ))}
          {capNote(3, Object.keys(e.compliance).length) && (
            <span className="text-[10px] text-ink3" title={Object.keys(e.compliance).join(', ')}>
              {capNote(3, Object.keys(e.compliance).length)}
            </span>
          )}
        </div>
        {e.account && <span className="font-mono text-[11px] text-ink3 w-28 hidden lg:block truncate">{e.account}</span>}
        <span className="text-xs text-ink3 w-16 text-right shrink-0 tabular-nums">{e.distinct} res</span>
        <button onClick={(ev) => { ev.stopPropagation(); setExp((v) => !v) }} className="h-6 w-6 grid place-items-center text-ink3 hover:text-ink shrink-0">
          {exp ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
        </button>
      </div>
      {exp && (
        <div className="px-4 pb-3 flex gap-1.5 flex-wrap border-t border-line2 pt-2.5">
          <span className="text-xs text-ink3 mr-1 self-center">Affected:</span>
          {e.affected.map((r, i) => (
            <span key={i} className="font-mono text-xs rounded-md px-2 py-1" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>{r}</span>
          ))}
          {e.distinct > e.affected.length && <span className="text-xs text-ink3 self-center">+{e.distinct - e.affected.length} more</span>}
        </div>
      )}
    </div>
  )
}

export function Findings() {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  const aws = isOrg || isAwsScope(scope)
  // A non-AWS scope's catalog arrives with `scanned` (console v1): a scope no scan has
  // reached is shown as one, never as a scope with no findings.
  const catalog = useFetch<{ rows: FindingCatalogEntry[]; scanned: boolean }>(
    () => (isOrg ? api.orgFindings().then((rows) => ({ rows, scanned: true }))
      : aws ? api.findings(scope).then((rows) => ({ rows, scanned: true }))
      : api.scopeCatalog(scope).then((c) => ({ rows: c.findings, scanned: c.scanned }))), [scope])
  const { loading, error } = catalog
  // check_id -> the highest-ranked path it drives, plus how many it drives in all.
  // Paths arrive ranked, so the FIRST path to claim a check is the one worth
  // opening; later ones only increment the count. Keeping the count is what lets
  // the marker avoid implying the linked path is the only one.
  //
  // The markers read the FULL path list wherever the hub serves one (R-38): they used
  // to read the summary's top ten, so a finding that drove only path eleven was shown
  // as on no path and hidden by the filter. The org roll-up is still capped, and says so.
  const paths = useFetch<{ links: Record<string, PathLink>; set: Ranked<AttackPath> }>(
    () => loadPaths(scope, {
      orgOverview: api.orgOverview, accountSummary: api.accountSummary,
      accountPaths: api.paths, scopePaths: api.scopePaths,
    }).then((set) => ({ links: pathLinks(set.items), set })), [scope])

  const [tab, setTab] = useState<Source>('all')
  // Seed the search from ?q= so the global command palette can jump straight here with a
  // query (a check id, section, or resource) already applied.
  const [q, setQ] = useState(() => {
    try { return new URLSearchParams(window.location.search).get('q') ?? '' } catch { return '' }
  })
  const [sev, setSev] = useState<Set<string>>(new Set())
  const [onPathOnly, setOnPathOnly] = useState(false)
  const [group, setGroup] = useState<'none' | 'section' | 'severity'>('none')
  // open finding lives in the URL (?detail=<check_id>) — shareable + tour-drivable.
  const [openId, setOpenId] = useDeepLinkPanel('detail')
  // Sample-mode demo waivers only (live mode cannot waive from the console, R-39). A
  // waived finding is MARKED in the queue and stays in every count and filter.
  const [waivers, setWaivers] = useState<Map<string, DemoWaiver>>(new Map())
  // Workflow annotations (P0.5). A live snooze hides a finding from this default list only;
  // the header, the tab counts and every other screen still count it.
  const { active: ws } = useWorkspace()
  const [annTick, setAnnTick] = useState(0)
  const [showSnoozed, setShowSnoozed] = useState(false)
  const anns = useFetch(() => workflowApi.annotations(ws, scope, isOrg), [scope, ws, annTick])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!catalog.data) return null
  if (!catalog.data.scanned) {
    return <div className="p-6 md:p-8 max-w-[1440px] mx-auto"><NotScanned uid={scope} what="findings" /></div>
  }
  const data = withWaivers(catalog.data.rows, waivers)

  // resolve from the FULL catalog, not the filtered rows, so a deep link opens a
  // finding even when the active tab/severity/on-path filters would hide it.
  const open = openId ? (data.find((e) => e.check_id === openId) ?? null) : null

  const pathBy = paths.data?.links ?? {}
  // the markers' own completeness: null when every ranked path is held
  // and a failed path fetch is said: with no markers, every finding reads as on no path
  const markerNote = paths.error ? `On-path markers are unavailable: the attack paths did not load (${paths.error}).`
    : paths.data ? partialPathsNote(paths.data.set, 'On-path markers') : null
  const linkFor = (e: FindingCatalogEntry): PathLink | null => pathBy[e.check_id] ?? null
  const isOnPath = (e: FindingCatalogEntry) => linkFor(e) !== null
  const counts: Record<Source, number> = { all: data.length, misconfig: 0, vuln: 0, data: 0, code: 0 }
  data.forEach((e) => { counts[sourceOf(e)]++ })

  const ql = q.trim().toLowerCase()
  const filtered = data.filter((e) => {
    if (tab !== 'all' && sourceOf(e) !== tab) return false
    if (sev.size && !sev.has(e.severity)) return false
    if (onPathOnly && !isOnPath(e)) return false
    if (ql && !(`${e.check_id} ${e.section} ${e.risk} ${e.affected.join(' ')} ${evidenceText(e)}`.toLowerCase().includes(ql))) return false
    return true
  })

  const now = Math.floor(Date.now() / 1000)
  const annMap = indexAnnotations(anns.data?.annotations ?? [])
  const annOf = (e: FindingCatalogEntry) => annMap.get(annotationKey(entryAccount(e, scope), e.check_id)) ?? null
  const sz = snoozeFilter(filtered, annMap, scope, now, showSnoozed)

  const toggleSev = (s: string) => setSev((c) => { const n = new Set(c); n.has(s) ? n.delete(s) : n.add(s); return n })

  // grouping
  const groups: { key: string; items: typeof filtered }[] = (() => {
    if (group === 'none') return [{ key: '', items: sz.visible }]
    const m = new Map<string, typeof filtered>()
    for (const e of sz.visible) {
      const k = group === 'section' ? e.section : e.severity
      if (!m.has(k)) m.set(k, [])
      m.get(k)!.push(e)
    }
    const order = group === 'severity' ? ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] : [...m.keys()].sort()
    return order.filter((k) => m.has(k)).map((k) => ({ key: k, items: m.get(k)! }))
  })()

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-4">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <CircleAlert size={22} className="text-accent" /> Findings
        </h1>
        <p className="text-ink2 text-sm mt-1">{scopeCaption(scope)} · {sz.visible.length} of {data.length} findings
          {sz.snoozedTotal > 0 && <> · {sz.snoozedTotal} snoozed{showSnoozed ? ' (shown)' : ' (hidden here, still counted)'}</>}</p>
      </div>

      {/* source sub-tabs */}
      <div data-tour="findings-tabs" className="flex items-center gap-1 border-b border-line mb-4">
        {TABS.map((t) => (
          <button key={t.key} onClick={() => setTab(t.key)}
            className="relative px-3.5 py-2 text-sm font-semibold transition-colors"
            style={{ color: tab === t.key ? 'var(--accent)' : 'var(--ink2)' }}>
            {t.label} <span className="text-xs text-ink3 font-normal">{counts[t.key]}</span>
            {tab === t.key && <span className="absolute left-2 right-2 -bottom-px h-[2px] rounded ow-grad" />}
          </button>
        ))}
      </div>

      {/* toolbar */}
      <div className="flex items-center gap-2 flex-wrap mb-4">
        <div data-tour="findings-search" className="relative">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search check, section, resource…"
            className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-64" />
        </div>
        {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((s) => (
          <Pill key={s} active={sev.has(s)} onClick={() => toggleSev(s)} tone={sevColor(s)}>{s}</Pill>
        ))}
        <Pill active={onPathOnly} onClick={() => setOnPathOnly((v) => !v)} tone="var(--crit)"><Waypoints size={11} className="inline -mt-0.5" /> on attack path</Pill>
        {markerNote && <span className="text-[11px] text-ink3">{markerNote}</span>}
        {sz.snoozedTotal > 0 && (
          <Pill active={showSnoozed} onClick={() => setShowSnoozed((v) => !v)}>show snoozed · {sz.snoozedTotal}</Pill>
        )}
        {anns.error && <span className="text-[11px] text-ink3" title={anns.error}>Workflow annotations did not load, so nothing is hidden as snoozed.</span>}
        <span className="w-px h-5 mx-1" style={{ background: 'var(--line)' }} />
        <span className="text-xs text-ink3">Group</span>
        {(['none', 'section', 'severity'] as const).map((g) => (
          <Pill key={g} active={group === g} onClick={() => setGroup(g)}>{g === 'none' ? 'flat' : g}</Pill>
        ))}
      </div>

      {/* list */}
      {sz.visible.length === 0 ? (
        <Card><Empty icon={<CircleAlert size={26} />}>{data.length === 0 ? 'No findings — clean across this scope.'
          : filtered.length > 0 ? `Every matching finding is snoozed (${sz.snoozedHidden}); they are still counted. Use "show snoozed" to list them.`
          : 'No findings match the current filters.'}</Empty></Card>
      ) : (
        <div className="flex flex-col gap-4">
          {groups.map((grp, gi) => (
            <div key={grp.key} className="flex flex-col gap-2">
              {grp.key && (
                <div className="flex items-center gap-2 px-1">
                  {group === 'severity' && <SevDot sev={grp.key} />}
                  <span className="text-sm font-bold text-ink">{grp.key}</span>
                  <span className="text-xs text-ink3">{grp.items.length}</span>
                </div>
              )}
              {grp.items.map((e, i) => (
                <FindingRow key={`${e.account ?? ''}${e.check_id}${i}`} e={e} onPath={linkFor(e)} waiver={e.waiver} annotation={annOf(e)} now={now}
                  dataTour={gi === 0 && i === 0 ? 'finding-row-0' : undefined} onOpen={() => setOpenId(e.check_id)} />
              ))}
            </div>
          ))}
        </div>
      )}

      {open && <FindingDetail e={open} onPath={isOnPath(open)} onClose={() => setOpenId(null)} waiver={open.waiver}
        triage={<WorkflowPanel ws={ws} account={entryAccount(open, scope)} checkId={open.check_id} scanStatus={open.status}
          onChanged={() => setAnnTick((t) => t + 1)} />}
        onWaive={(cid, w) => setWaivers((m) => new Map(m).set(cid, w))} />}
    </div>
  )
}
