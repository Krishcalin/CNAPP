import { useState, type ReactNode } from 'react'
import { ChevronRight, ChevronDown, Search, Waypoints, CircleAlert, X, BellOff, ArrowRight } from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, SevDot, Chip, StackBar } from '../components/ui'
import { FindingDetail } from '../components/FindingDetail'
import { sevColor, sevBg } from '../lib/format'
import { useDeepLinkPanel } from '../lib/deeplink'
import { cap, capNote } from '../lib/cap'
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
import {
  byCategory, categoryOf, findOpen, findingKey, sevCounts, sourceOf, NO_FINDINGS_TEXT, SEV_ORDER, type Source,
} from '../lib/findingsView'
import { attackPathLine, headline, references, referenceText, sectionIcon, type PathsState } from '../lib/findingCard'

const TABS: { key: Source; label: string }[] = [
  { key: 'all', label: 'All' },
  { key: 'misconfig', label: 'Misconfigurations' },
  { key: 'vuln', label: 'Vulnerabilities' },
  { key: 'data', label: 'Data' },
  { key: 'code', label: 'Code' },
]
const SEV_SHORT: Record<string, string> = { CRITICAL: 'Crit', HIGH: 'High', MEDIUM: 'Med', LOW: 'Low' }
const SEV_LABEL: Record<string, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }

const firstSentence = (s: string) => { const m = (s || '').match(/^.*?[.](?:\s|$)/); return m ? m[0].trim() : s }

const sevParts = (c: Record<string, number>) =>
  SEV_ORDER.filter((s) => c[s]).map((s) => ({ value: c[s], color: sevColor(s) }))

/** The link from a finding to the highest-ranked attack path it drives. It sits inside a
 *  clickable row or card, so it stops the click from also opening the finding. */
function PathMarker({ onPath }: { onPath: PathLink }) {
  return (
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
  )
}

/** The frameworks a finding maps to: three, and how many more. */
function Frameworks({ e }: { e: FindingCatalogEntry }) {
  const all = Object.keys(e.compliance)
  return (
    <>
      {all.slice(0, 3).map((fw) => (
        <span key={fw} className="text-[11px] font-semibold text-ink3 rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)' }}>{fw}</span>
      ))}
      {capNote(3, all.length) && (
        <span className="text-[11px] text-ink3" title={all.join(', ')}>{capNote(3, all.length)}</span>
      )}
    </>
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
        {/* The marker used to be inert: it sat inside the row's onClick, so clicking it
            opened the finding detail and never the graph. Reaching the path cost a
            context switch at exactly the moment of triage. */}
        {onPath && <PathMarker onPath={onPath} />}
        <div className="hidden md:flex gap-1 items-center"><Frameworks e={e} /></div>
        {e.account && <span className="font-mono text-[12px] text-ink3 w-28 hidden lg:block truncate">{e.account}</span>}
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

// ── summary pieces (the Cloud Assets pattern) ───────────────────────────────────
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

// ── a finding card: what it is, where it comes from, what to do, where it is ────
/** How many remediation steps and affected resources a card lists before it says "+n more". */
const CARD_STEPS = 3
const CARD_RESOURCES = 3
/** How many cards a category shows before "Show all". */
const SECTION_CARDS = 4

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <div className="text-xs font-bold text-ink">{label}</div>
      <div className="text-xs text-ink2 mt-1 break-words">{children}</div>
    </div>
  )
}

function FindingCard({ e, onPath, pathsState, onOpen, dataTour, waiver, annotation, now }: {
  e: FindingCatalogEntry; onPath: PathLink | null; pathsState: PathsState; onOpen: () => void; dataTour?: string
  waiver?: DemoWaiver | null; annotation: Annotation | null; now: number
}) {
  const Icon = sectionIcon(e.section)
  const h = headline(e)
  const refs = references(e.compliance)
  const path = attackPathLine(onPath, pathsState)
  const steps = cap(e.steps, CARD_STEPS)
  const res = cap(e.affected, CARD_RESOURCES)
  // the catalog lists at most 25 resources of the `distinct` it counted
  const unlisted = Math.max(0, e.distinct - res.shown.length)
  const sev = SEV_LABEL[e.severity] ?? e.severity
  return (
    // a div, not a button: the attack-path link inside it is a link of its own
    <div data-tour={dataTour} role="button" tabIndex={0} onClick={onOpen}
      onKeyDown={(ev) => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); onOpen() } }}
      className="cursor-pointer text-left rounded-2xl border border-line bg-panel hover:border-accent/40 transition-colors p-5 outline-none focus-visible:border-accent">
      {/* what it is */}
      <div className="flex items-start gap-4">
        <div className="shrink-0 w-[88px] rounded-xl border border-line px-2 py-3 flex flex-col items-center text-center" style={{ background: 'var(--panel2)' }}>
          <Icon size={26} className="text-ink2" />
          <div className="text-[11px] font-bold text-ink2 mt-1.5 break-all leading-tight">{categoryOf(e)}</div>
        </div>
        <div className="min-w-0 flex-1">
          <h3 className="text-[17px] font-bold text-ink leading-snug">{h.title}</h3>
          <div className="flex flex-wrap items-center gap-1.5 mt-2 text-[12px]">
            <span className="inline-flex items-center gap-1 text-xs font-bold px-2 py-0.5 rounded-full" style={{ color: sevColor(e.severity), background: sevBg(e.severity) }}>
              <SevDot sev={e.severity} />{sev}
            </span>
            <span className="font-mono text-xs font-bold text-ink2">{e.check_id}</span>
            {e.account && <Chip mono>{e.account}</Chip>}
            {/* a waived finding stays in the queue, marked; it is never hidden (R-39) */}
            {waiver && <span title={`Demo waiver (sample mode): ${waiver.reason}`}><Chip fg="var(--med)" bg="var(--medbg)">waived · demo</Chip></span>}
            {/* workflow annotations sit BESIDE the scan-verified facts, never in their place (P0.5) */}
            <WorkflowChips a={annotation} now={now} />
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-x-8 gap-y-5 mt-5">
        {/* why it matters, and where the check comes from */}
        <div className="min-w-0">
          <div className="text-[15px] font-bold text-ink">OverWatch highlights</div>
          <p className="text-sm text-ink2 leading-relaxed mt-1.5 line-clamp-5">{h.more || 'The check has no further written description.'}</p>
          <div className="grid grid-cols-3 gap-4 mt-4">
            <Field label="Main reference">{refs.main ? referenceText(refs.main) : 'Maps to no framework control'}</Field>
            <Field label="Additional references">
              {refs.others.length === 0 ? 'None'
                : <span title={refs.others.map(referenceText).join(' · ')}>{refs.others.length} control{refs.others.length === 1 ? '' : 's'}: {refs.others.map((r) => r.framework).join(', ')}</span>}
            </Field>
            <Field label="Attack path">
              {path.on && onPath ? (
                <Link to={`/attack-paths?path=${encodeURIComponent(onPath.id)}`} onClick={(ev: React.MouseEvent) => ev.stopPropagation()}
                  className="inline-flex items-center gap-1 font-semibold hover:underline" style={{ color: 'var(--crit)' }}>
                  <Waypoints size={12} />{path.text}
                </Link>
              ) : <span className={path.known ? '' : 'text-ink3'}>{path.text}</span>}
            </Field>
          </div>
        </div>

        {/* what to do, and where it is in this estate */}
        <div className="min-w-0 lg:border-l lg:border-line lg:pl-8">
          <div className="text-[15px] font-bold text-ink">Recommended mitigation</div>
          {steps.total > 0 ? (
            <ol className="flex flex-col gap-1 mt-1.5 list-decimal pl-4 text-sm text-ink2 leading-relaxed">
              {steps.shown.map((st, i) => <li key={i}>{st}</li>)}
            </ol>
          ) : (
            <p className="text-sm text-ink2 leading-relaxed mt-1.5">{e.remediation_cmd || 'No remediation is written for this check.'}</p>
          )}
          {steps.note && <div className="text-[12px] text-ink3 mt-1">{steps.note} steps in the detail.</div>}

          <div className="text-[15px] font-bold text-ink mt-4">In your environment</div>
          <div className="flex flex-wrap items-center gap-1.5 mt-1.5">
            <span className="inline-flex items-center gap-1 text-xs font-bold px-2 py-0.5 rounded-full" style={{ color: sevColor(e.severity), background: sevBg(e.severity) }}
              title={`${sev} · ${e.distinct} affected resource${e.distinct === 1 ? '' : 's'}`}>
              <SevDot sev={e.severity} />{e.distinct} resource{e.distinct === 1 ? '' : 's'}
            </span>
            {res.shown.map((r, i) => (
              <span key={i} className="font-mono text-[11px] rounded-md px-1.5 py-0.5 max-w-[16rem] truncate" title={r} style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>{r}</span>
            ))}
            {unlisted > 0 && <span className="text-[12px] text-ink3">+{unlisted} more</span>}
            <span className="ml-auto inline-flex items-center gap-1 text-xs font-semibold text-accent">Details <ArrowRight size={12} /></span>
          </div>
        </div>
      </div>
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
  const [category, setCategory] = useState<string | null>(null)
  const [closed, setClosed] = useState<Set<string>>(new Set())
  // a category lists its first few cards; the rest are one click away and counted
  const [full, setFull] = useState<Set<string>>(new Set())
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
  const open = findOpen(data, openId)

  const pathBy = paths.data?.links ?? {}
  // the markers' own completeness: null when every ranked path is held
  // and a failed path fetch is said: with no markers, every finding reads as on no path
  const markerNote = paths.error ? `On-path markers are unavailable: the attack paths did not load (${paths.error}).`
    : paths.data ? partialPathsNote(paths.data.set, 'On-path markers') : null
  const linkFor = (e: FindingCatalogEntry): PathLink | null => pathBy[e.check_id] ?? null
  const isOnPath = (e: FindingCatalogEntry) => linkFor(e) !== null
  const counts: Record<Source, number> = { all: data.length, misconfig: 0, vuln: 0, data: 0, code: 0 }
  data.forEach((e) => { counts[sourceOf(e)]++ })

  // The summary describes the active source tab, before the other filters: it is the
  // estate the filters then narrow, as on Cloud Assets.
  const inTab = data.filter((e) => tab === 'all' || sourceOf(e) === tab)
  const tabSev = sevCounts(inTab)
  const tabOnPath = inTab.filter(isOnPath).length
  const tabCategories = byCategory(inTab)

  const ql = q.trim().toLowerCase()
  const filtered = data.filter((e) => {
    if (tab !== 'all' && sourceOf(e) !== tab) return false
    if (sev.size && !sev.has(e.severity)) return false
    if (onPathOnly && !isOnPath(e)) return false
    if (category && categoryOf(e) !== category) return false
    if (ql && !(`${e.check_id} ${e.section} ${e.risk} ${e.affected.join(' ')} ${evidenceText(e)}`.toLowerCase().includes(ql))) return false
    return true
  })

  const now = Math.floor(Date.now() / 1000)
  const annMap = indexAnnotations(anns.data?.annotations ?? [])
  const annOf = (e: FindingCatalogEntry) => annMap.get(annotationKey(entryAccount(e, scope), e.check_id)) ?? null
  const sz = snoozeFilter(filtered, annMap, scope, now, showSnoozed)
  const sections = byCategory(sz.visible)

  const toggleSev = (s: string) => setSev((c) => { const n = new Set(c); if (n.has(s)) n.delete(s); else n.add(s); return n })
  const toggleClosed = (k: string) => setClosed((c) => { const n = new Set(c); if (n.has(k)) n.delete(k); else n.add(k); return n })
  const toggleFull = (k: string) => setFull((c) => { const n = new Set(c); if (n.has(k)) n.delete(k); else n.add(k); return n })
  const pathsState: PathsState = paths.loading ? 'loading' : paths.error ? 'error' : 'ok'
  const pickTab = (t: Source) => { setTab(t); setCategory(null) }
  const dirty = !!ql || sev.size > 0 || onPathOnly || !!category
  const reset = () => { setQ(''); setSev(new Set()); setOnPathOnly(false); setCategory(null) }

  const sevChip = (s: string) => (
    <button key={s} onClick={() => toggleSev(s)} aria-pressed={sev.has(s)}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={sev.has(s)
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

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="flex items-start justify-between gap-4 mb-1 flex-wrap">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <CircleAlert size={22} className="text-accent" /> Findings
        </h1>
        <div data-tour="findings-search" className="relative">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search check, section, resource…"
            className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-64" />
        </div>
      </div>
      <p className="text-ink2 text-sm mb-4">{scopeCaption(scope)} · {sz.visible.length} of {data.length} findings · {byCategory(data).length} categories
        {sz.snoozedTotal > 0 && <> · {sz.snoozedTotal} snoozed{showSnoozed ? ' (shown)' : ' (hidden here, still counted)'}</>}</p>

      {/* source sub-tabs */}
      <div data-tour="findings-tabs" className="flex items-center gap-1 border-b border-line mb-4 overflow-x-auto">
        {TABS.map((t) => (
          <button key={t.key} onClick={() => pickTab(t.key)}
            className="relative px-3.5 py-2 text-sm font-semibold transition-colors whitespace-nowrap"
            style={{ color: tab === t.key ? 'var(--accent)' : 'var(--ink2)' }}>
            {t.label} <span className="text-xs text-ink3 font-normal">{counts[t.key]}</span>
            {tab === t.key && <span className="absolute left-2 right-2 -bottom-px h-[2px] rounded ow-grad" />}
          </button>
        ))}
      </div>

      {data.length === 0 ? (
        <Card><Empty icon={<CircleAlert size={26} />}>{NO_FINDINGS_TEXT}</Empty></Card>
      ) : (
        <>
          {/* ── summary ── */}
          <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-3 mb-4">
            <Card className="p-4">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Findings posture{tab !== 'all' && ` · ${TABS.find((t) => t.key === tab)!.label}`}</div>
              <div className="flex flex-wrap gap-2 mb-3">
                <Tile n={inTab.length} label="Findings" />
                <Tile n={tabSev.CRITICAL ?? 0} label="Critical" tone={tabSev.CRITICAL ? sevColor('CRITICAL') : 'var(--ink3)'} />
                <Tile n={tabSev.HIGH ?? 0} label="High" tone={tabSev.HIGH ? sevColor('HIGH') : 'var(--ink3)'} />
                {/* with no paths loaded the count is not zero, it is unknown */}
                <Tile n={paths.error || paths.loading ? '?' : tabOnPath} label="On an attack path"
                  tone={paths.error || paths.loading ? 'var(--ink3)' : tabOnPath ? 'var(--crit)' : 'var(--low)'} />
              </div>
              <StackBar parts={sevParts(tabSev).length ? sevParts(tabSev) : [{ value: 1, color: 'var(--line)' }]} height={10} />
              <div className="mt-2"><Legend /></div>
            </Card>

            <Card className="p-2">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 px-2 pt-2 pb-1">Findings by category</div>
              <div className="max-h-[200px] overflow-y-auto">
                {tabCategories.map((c) => {
                  const active = category === c.key
                  return (
                    <button key={c.key} onClick={() => setCategory(active ? null : c.key)} aria-pressed={active}
                      className="w-full grid grid-cols-[1fr_auto] items-center gap-x-3 px-2 py-1.5 rounded-lg hover:bg-panel2 transition-colors"
                      style={active ? { background: 'var(--panel2)', boxShadow: 'inset 2px 0 0 var(--accent)' } : undefined}>
                      <div className="min-w-0 flex items-center gap-2">
                        <span className="text-sm font-semibold text-ink truncate">{c.key}</span>
                      </div>
                      <div className="flex items-center gap-2 w-[150px] justify-end">
                        <div className="w-[88px]"><StackBar parts={sevParts(c.counts)} height={6} /></div>
                        <span className="text-xs font-bold tabular-nums w-7 text-right" style={{ color: sevColor(c.worst) }}>{c.items.length}</span>
                      </div>
                    </button>
                  )
                })}
                {tabCategories.length === 0 && <div className="px-2 py-3 text-sm text-ink3">No findings under this tab.</div>}
              </div>
            </Card>
          </div>

          {/* ── filters ── */}
          <div className="flex flex-wrap items-center gap-2 mb-4">
            <span className="text-[12px] font-bold uppercase tracking-wide text-ink3 mr-0.5">Filter</span>
            {SEV_ORDER.map(sevChip)}
            {toggleChip(onPathOnly, setOnPathOnly, <Waypoints size={11} />, 'On an attack path')}
            {sz.snoozedTotal > 0 && toggleChip(showSnoozed, setShowSnoozed, <BellOff size={11} />, `Show snoozed · ${sz.snoozedTotal}`)}
            {category && (
              <button onClick={() => setCategory(null)} className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border" style={{ color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }}>
                {category}<X size={11} />
              </button>
            )}
            {dirty && <button onClick={reset} className="text-xs text-ink3 hover:text-ink2 ml-1">Reset</button>}
            <span className="text-xs text-ink3 ml-auto tabular-nums">{sz.visible.length} of {inTab.length}</span>
          </div>
          {(markerNote || anns.error) && (
            <div className="flex flex-col gap-0.5 -mt-2 mb-4 text-[12px] text-ink3">
              {markerNote && <span>{markerNote}</span>}
              {anns.error && <span title={anns.error}>Workflow annotations did not load, so nothing is hidden as snoozed.</span>}
            </div>
          )}

          {/* ── body: one section per category ── */}
          {sz.visible.length === 0 ? (
            <Card><Empty icon={<CircleAlert size={26} />}>{filtered.length > 0
              ? `Every matching finding is snoozed (${sz.snoozedHidden}); they are still counted. Use "Show snoozed" to list them.`
              : 'No findings match the current filters.'}</Empty></Card>
          ) : (
            <div className="flex flex-col gap-5">
              {sections.map((sec, si) => {
                const isClosed = closed.has(sec.key)
                // a filter or a search has already narrowed the list: show what matched
                const cards = full.has(sec.key) || dirty ? { shown: sec.items, note: null } : cap(sec.items, SECTION_CARDS)
                return (
                  <section key={sec.key} aria-label={sec.key}>
                    <button onClick={() => toggleClosed(sec.key)} aria-expanded={!isClosed}
                      className="w-full flex items-center gap-2 mb-2 text-left rounded-lg px-1 py-1 hover:bg-panel2 transition-colors">
                      {isClosed ? <ChevronRight size={15} className="text-ink3" /> : <ChevronDown size={15} className="text-ink3" />}
                      <span className="text-sm font-bold text-ink">{sec.key}</span>
                      <span className="text-xs text-ink3 tabular-nums">{sec.items.length}</span>
                      <span className="flex items-center gap-2 ml-2">
                        {SEV_ORDER.filter((s) => sec.counts[s]).map((s) => (
                          <span key={s} className="text-[12px] font-semibold inline-flex items-center gap-1" style={{ color: sevColor(s) }}>
                            <SevDot sev={s} size={6} />{SEV_SHORT[s]} {sec.counts[s]}
                          </span>
                        ))}
                      </span>
                      <span className="ml-auto w-[120px] hidden sm:block"><StackBar parts={sevParts(sec.counts)} height={6} /></span>
                    </button>
                    {!isClosed && (
                      <div className="flex flex-col gap-3">
                        {cards.shown.map((e, i) => (
                          <FindingCard key={`${e.account ?? ''}${e.check_id}${i}`} e={e} onPath={linkFor(e)} pathsState={pathsState} waiver={e.waiver}
                            annotation={annOf(e)} now={now} dataTour={si === 0 && i === 0 ? 'finding-row-0' : undefined}
                            onOpen={() => setOpenId(findingKey(e, isOrg))} />
                        ))}
                        {(cards.note || (full.has(sec.key) && !dirty && sec.items.length > SECTION_CARDS)) && (
                          <button onClick={() => toggleFull(sec.key)}
                            className="self-start text-xs font-semibold text-accent hover:underline px-1">
                            {cards.note ? `Show all ${sec.items.length} in ${sec.key} (${cards.note})` : `Show the first ${SECTION_CARDS} only`}
                          </button>
                        )}
                      </div>
                    )}
                  </section>
                )
              })}
            </div>
          )}
        </>
      )}

      {open && <FindingDetail e={open} onPath={isOnPath(open)} onClose={() => setOpenId(null)} waiver={open.waiver}
        triage={<WorkflowPanel ws={ws} account={entryAccount(open, scope)} checkId={open.check_id} scanStatus={open.status}
          onChanged={() => setAnnTick((t) => t + 1)} />}
        onWaive={(cid, w) => setWaivers((m) => new Map(m).set(cid, w))} />}
    </div>
  )
}
