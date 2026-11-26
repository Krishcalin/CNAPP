import { useMemo, useState, type ReactNode } from 'react'
import {
  Boxes, List, Network, Gem, ChevronRight, ChevronDown, Search, X, ShieldAlert,
  Globe, CircleAlert,
} from 'lucide-react'
import { Link } from 'react-router'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { loadGraph, unreadNote } from '../lib/orgdata'
import { isAwsScope, scopeCaption, type Provider } from '../lib/scopes'
import { CloudFacetBar } from '../components/CloudFacetBar'
import { byProvider } from '../lib/cloudFacet'
import { NotScanned } from '../components/NotScanned'
import { Card, Loader, ErrorNote, Empty, SevDot, Chip, StackBar } from '../components/ui'
import { nodeMeta, shortLabel } from '../lib/nodes'
import { sevColor, sevBg } from '../lib/format'
import { useDeepLinkPanel } from '../lib/deeplink'
import type { GNode, FindingCatalogEntry } from '../api/types'

const EXCLUDE = new Set(['InternetSource', 'AdminCapability', 'Vulnerability', 'ThreatFinding', 'InstanceProfile'])
const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const
const RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }
const SEV_SHORT: Record<string, string> = { CRITICAL: 'Crit', HIGH: 'High', MEDIUM: 'Med', LOW: 'Low' }
const CLEAN_COLOR = 'var(--ink3)'

interface Res {
  id: string; kind: string; name: string; region: string; account: string
  crown: boolean; count: number; worst: string; findings: FindingCatalogEntry[]
}

function parseRegion(id: string): string {
  const s = id.startsWith('lb/') ? id.slice(3) : id
  const p = s.split(':')
  return p[0] === 'arn' && p.length >= 4 && p[3] ? p[3] : 'global'
}
const worstOf = (sevs: string[]) => [...sevs].sort((a, b) => (RANK[a] ?? 9) - (RANK[b] ?? 9))[0] ?? ''

// a severity histogram -> StackBar parts (crit→low, in order)
function sevParts(counts: Record<string, number>) {
  return SEV_ORDER.filter((s) => counts[s]).map((s) => ({ value: counts[s], color: sevColor(s) }))
}

// ── summary: posture tiles + severity bar ───────────────────────────────────────
function Tile({ n, label, tone }: { n: number | string; label: string; tone?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[92px]">
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{n}</div>
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
    </div>
  )
}

function Legend() {
  const items: [string, string][] = [
    ['Critical', sevColor('CRITICAL')], ['High', sevColor('HIGH')],
    ['Medium', sevColor('MEDIUM')], ['Low', sevColor('LOW')], ['No finding', CLEAN_COLOR],
  ]
  return (
    <div className="flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3">
      {items.map(([l, c]) => (
        <span key={l} className="inline-flex items-center gap-1">
          <i className="inline-block h-2 w-2 rounded-sm" style={{ background: c }} />{l}
        </span>
      ))}
    </div>
  )
}

// ── a resource card (severity-coded left border) ────────────────────────────────
function ResCard({ r, onOpen }: { r: Res; onOpen: () => void }) {
  const M = nodeMeta(r.kind)
  const Icon = M.icon
  const border = r.count > 0 ? sevColor(r.worst) : 'var(--line)'
  return (
    <button onClick={onOpen}
      className="text-left rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors p-3 flex flex-col gap-2"
      style={{ borderLeftWidth: 3, borderLeftColor: border }}>
      <div className="flex items-start gap-2.5">
        <span className="h-8 w-8 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: M.tone }}><Icon size={15} /></span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-ink truncate flex items-center gap-1.5">
            {r.name}{r.crown && <Gem size={12} style={{ color: 'var(--gold)' }} aria-label="crown jewel" />}
          </div>
          <div className="font-mono text-[12px] text-ink3 truncate">{r.id}</div>
        </div>
        {r.count > 0
          ? <span className="shrink-0 inline-flex items-center gap-1 text-xs font-bold px-2 py-0.5 rounded-full" style={{ color: sevColor(r.worst), background: sevBg(r.worst) }}><SevDot sev={r.worst} />{r.count}</span>
          : <span className="shrink-0 inline-flex items-center gap-1 text-[12px] text-ink3" title="No finding in the catalog names this resource. Findings are joined to resources by name, so this is not a verdict on the resource.">no finding</span>}
      </div>
      <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
        <Chip mono><Globe size={10} className="mr-1" />{r.region}</Chip>
        {r.account && <Chip mono>{r.account}</Chip>}
        {r.count > 0 && <div className="flex-1 min-w-[60px]"><StackBar parts={sevParts(sevCounts(r.findings))} height={6} /></div>}
      </div>
    </button>
  )
}

function sevCounts(findings: FindingCatalogEntry[]): Record<string, number> {
  const c: Record<string, number> = {}
  for (const f of findings) c[f.severity] = (c[f.severity] ?? 0) + 1
  return c
}

// ── detail drawer ────────────────────────────────────────────────────────────────
function Drawer({ r, onClose }: { r: Res; onClose: () => void }) {
  const M = nodeMeta(r.kind)
  const Icon = M.icon
  const counts = sevCounts(r.findings)
  return (
    <>
      <div className="fixed inset-0 z-40 bg-black/40" onClick={onClose} />
      <aside className="ow-fullpanel fixed inset-0 z-50 h-full w-full bg-panel border-l border-line shadow-2xl flex flex-col" role="dialog" aria-label={r.name}>
        <div className="flex items-start gap-3 p-4 border-b border-line">
          <span className="h-9 w-9 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: M.tone }}><Icon size={17} /></span>
          <div className="min-w-0 flex-1">
            <div className="text-sm font-bold text-ink truncate flex items-center gap-1.5">{r.name}{r.crown && <Gem size={13} style={{ color: 'var(--gold)' }} />}</div>
            <div className="text-[12px] text-ink3">{M.label}</div>
          </div>
          <button onClick={onClose} className="h-7 w-7 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2 shrink-0"><X size={15} /></button>
        </div>
        <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-4">
          <div className="flex flex-col gap-1.5 text-sm">
            <div className="flex justify-between gap-3"><span className="text-ink3">ARN</span><span className="font-mono text-[12px] text-ink2 truncate max-w-[260px]" title={r.id}>{r.id}</span></div>
            <div className="flex justify-between gap-3"><span className="text-ink3">Region</span><span className="text-ink2">{r.region}</span></div>
            {r.account && <div className="flex justify-between gap-3"><span className="text-ink3">Account</span><span className="font-mono text-ink2">{r.account}</span></div>}
            <div className="flex justify-between gap-3"><span className="text-ink3">Crown jewel</span><span className="text-ink2">{r.crown ? 'Yes' : 'No'}</span></div>
            <div className="flex justify-between gap-3"><span className="text-ink3">Open findings</span><span className="font-bold" style={{ color: r.count ? sevColor(r.worst) : 'var(--low)' }}>{r.count || 'None'}</span></div>
          </div>

          {r.count > 0 && (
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
          )}

          {r.findings.length > 0 ? (
            <div className="flex flex-col gap-2">
              <div className="text-[12px] font-bold uppercase tracking-wide text-ink3">Findings</div>
              <div className="flex flex-col divide-y divide-line/60">
                {[...r.findings].sort((a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9)).map((f) => (
                  <div key={f.check_id} className="py-2">
                    <div className="flex items-center gap-2">
                      <SevDot sev={f.severity} />
                      <span className="text-sm font-semibold text-ink">{f.check_id}</span>
                      <Chip>{f.section}</Chip>
                    </div>
                    {f.risk && <div className="text-xs text-ink3 mt-1 line-clamp-2">{f.risk}</div>}
                  </div>
                ))}
              </div>
            </div>
          ) : (
            <div className="text-sm text-ink2">No finding in the catalog names this resource. Findings are joined to resources by name, so a finding that names it differently is not shown here. This does not mean the resource is clean.</div>
          )}

          <Link to="/explorer" onClick={onClose}
            className="mt-1 inline-flex items-center justify-center gap-1.5 rounded-lg border border-line px-3 py-2 text-sm font-semibold text-ink2 hover:bg-panel2">
            <Network size={14} /> Open in Graph Explorer
          </Link>
        </div>
      </aside>
    </>
  )
}

export function Inventory() {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  const aws = isOrg || isAwsScope(scope)
  const { data, loading, error } = useFetch(
    () => (aws
      ? Promise.all([loadGraph(scope, isOrg ? 'all' : 'aws'), isOrg ? api.orgFindings('all') : api.findings(scope)])
        .then(([g, f]) => ({ g, f: f as FindingCatalogEntry[], scanned: true, unread: g.unread }))
      // any other scope (console v1): its own graph and catalog, and whether a scan has
      // reached it at all -- an unscanned scope is not an empty inventory
      : Promise.all([api.scopeGraph(scope), api.scopeCatalog(scope)])
        .then(([g, c]) => ({ g: { nodes: g.graph?.nodes ?? [], edges: g.graph?.edges ?? [] }, f: c.findings, scanned: g.scanned, unread: [] as { account: string; error: string }[] }))), [scope])
  const [viewParam, setViewRaw] = useDeepLinkPanel('view')
  const view: 'list' | 'tree' = viewParam === 'tree' ? 'tree' : 'list'
  const setView = (v: 'list' | 'tree') => setViewRaw(v === 'list' ? null : 'tree')
  const [q, setQ] = useState('')
  const [sevFilter, setSevFilter] = useState<string | null>(null)
  const [crownOnly, setCrownOnly] = useState(false)
  const [withFindings, setWithFindings] = useState(false)
  const [kindFilter, setKindFilter] = useState<string | null>(null)
  const [openKeys, setOpenKeys] = useState<Set<string>>(new Set())
  const [drawer, setDrawer] = useState<Res | null>(null)
  // every cloud's resources at org scope; the provider filter narrows the whole screen
  const [cloud, setCloud] = useState<Provider | null>(null)
  const rollups = useFetch(() => (isOrg ? api.clouds().then((c) => c.providers) : Promise.resolve(null)), [scope])

  // build all resources (+ per-resource findings), independent of filters
  const allRes = useMemo<Res[]>(() => {
    if (!data) return []
    const byName = new Map<string, FindingCatalogEntry[]>()
    for (const e of data.f) for (const r of e.affected) {
      if (!byName.has(r)) byName.set(r, [])
      byName.get(r)!.push(e)
    }
    return (data.g.nodes as (GNode & { account?: unknown })[]).filter((n) => !EXCLUDE.has(n.kind)).map((n) => {
      const name = typeof n.name === 'string' ? n.name : shortLabel(n.id)
      // A finding names a resource by its name, its id, or the id's last segment. Only the
      // display name was tried, and that is shortened past 26 characters, so an image
      // named in a HIGH finding was drawn "clean" (adversarial review 2026-11-22).
      // Every match, not the first: a name hit hid a CRITICAL finding keyed by the ARN.
      // And only this resource's own account's: by name alone, an organization view gave
      // one account's role another account's finding (review 2026-11-22 follow-up, SC-3).
      const acct = String(n.account ?? '')
      const seen = new Set<FindingCatalogEntry>()
      const findings = [name, n.id, n.id.split('/').pop() ?? '', n.id.split(':').pop() ?? '']
        .filter((k, i, a) => k && a.indexOf(k) === i)
        .flatMap((k) => byName.get(k) ?? [])
        .filter((e) => (!acct || !e.account || e.account === acct) && !seen.has(e) && (seen.add(e), true))
      return {
        // an ARN names its region; a resource of another cloud carries its location as a property
        id: n.id, kind: n.kind, name, region: typeof n.location === 'string' && n.location ? n.location : parseRegion(n.id),
        account: String(n.account ?? ''),
        crown: !!n.crown_jewel, count: findings.length,
        worst: findings.length ? worstOf(findings.map((f) => f.severity)) : '', findings,
      }
    })
  }, [data])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  if (!data.scanned) return <div className="p-6 md:p-8 max-w-[1440px] mx-auto"><NotScanned uid={scope} what="resources" /></div>
  // the provider filter first: every count below describes the chosen cloud
  const all = isOrg ? byProvider(allRes, cloud) : allRes

  // filtered set (search + severity + crown + with-findings + active kind)
  const ql = q.trim().toLowerCase()
  const resources = all.filter((r) => {
    if (ql && !`${r.name} ${r.id} ${r.kind} ${r.region}`.toLowerCase().includes(ql)) return false
    if (sevFilter && r.worst !== sevFilter) return false
    if (crownOnly && !r.crown) return false
    if (withFindings && r.count === 0) return false
    if (kindFilter && r.kind !== kindFilter) return false
    return true
  }).sort((a, b) => (RANK[a.worst] ?? 9) - (RANK[b.worst] ?? 9) || a.name.localeCompare(b.name))

  // summary (over the UNFILTERED estate)
  const kinds = new Map<string, Res[]>()
  for (const r of all) { if (!kinds.has(r.kind)) kinds.set(r.kind, []); kinds.get(r.kind)!.push(r) }
  const byKindSorted = [...kinds.entries()].sort((a, b) => b[1].length - a[1].length)
  const crownCount = all.filter((r) => r.crown).length
  const flagged = all.filter((r) => r.count > 0).length
  const postureParts = (() => {
    const byWorst: Record<string, number> = {}
    for (const r of all) if (r.count > 0) byWorst[r.worst] = (byWorst[r.worst] ?? 0) + 1
    const parts = sevParts(byWorst)
    const clean = all.length - flagged
    return clean > 0 ? [...parts, { value: clean, color: CLEAN_COLOR }] : parts
  })()

  // grouped by kind for the grid (respecting the active kind filter)
  const gridKinds = new Map<string, Res[]>()
  for (const r of resources) { if (!gridKinds.has(r.kind)) gridKinds.set(r.kind, []); gridKinds.get(r.kind)!.push(r) }

  // tree (account → region → kind) over filtered resources
  const tree = new Map<string, Map<string, Map<string, Res[]>>>()
  for (const r of resources) {
    const a = r.account || 'account'
    if (!tree.has(a)) tree.set(a, new Map())
    const byReg = tree.get(a)!; if (!byReg.has(r.region)) byReg.set(r.region, new Map())
    const byK = byReg.get(r.region)!; if (!byK.has(r.kind)) byK.set(r.kind, []); byK.get(r.kind)!.push(r)
  }
  const toggle = (k: string) => setOpenKeys((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })

  const sevChip = (s: string) => (
    <button key={s} onClick={() => setSevFilter((v) => v === s ? null : s)} aria-pressed={sevFilter === s}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={sevFilter === s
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
  const dirty = !!ql || !!sevFilter || crownOnly || withFindings || !!kindFilter

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="flex items-start justify-between gap-4 mb-1 flex-wrap">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><Boxes size={22} className="text-accent" /> Cloud Assets</h1>
        <div className="flex items-center gap-2">
          <div className="relative">
            <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search resources…" className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-52" />
          </div>
          <div className="flex rounded-lg border border-line overflow-hidden">
            <button onClick={() => setView('list')} className="px-3 py-1.5 text-xs font-semibold flex items-center gap-1.5" style={{ background: view === 'list' ? 'var(--accent)' : 'var(--panel)', color: view === 'list' ? '#fff' : 'var(--ink2)' }}><List size={13} /> List</button>
            <button onClick={() => setView('tree')} className="px-3 py-1.5 text-xs font-semibold flex items-center gap-1.5" style={{ background: view === 'tree' ? 'var(--accent)' : 'var(--panel)', color: view === 'tree' ? '#fff' : 'var(--ink2)' }}><Network size={13} /> Hierarchy</button>
          </div>
        </div>
      </div>
      <p className="text-ink2 text-sm mb-4">{scopeCaption(scope)} · {all.length} resources · {kinds.size} types · {crownCount} crown jewels · {flagged} with findings</p>

      {isOrg && (
        <CloudFacetBar rows={allRes} rollups={rollups.data} rollupsFailed={!!rollups.error}
          value={cloud} onChange={setCloud} noun="resources" />
      )}
      {unreadNote(data.unread) && (
        <Card className="p-3 mb-4 text-sm text-ink2"><b style={{ color: 'var(--high)' }}>This is not the whole estate.</b> {unreadNote(data.unread)}</Card>
      )}

      {/* ── summary ── */}
      <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-3 mb-4">
        <Card className="p-4">
          <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Estate posture</div>
          <div className="flex flex-wrap gap-2 mb-3">
            <Tile n={all.length} label="Resources" />
            <Tile n={crownCount} label="Crown jewels" tone="var(--gold)" />
            <Tile n={flagged} label="With findings" tone={flagged ? 'var(--high)' : 'var(--low)'} />
            <Tile n={all.length - flagged} label="No finding" />
          </div>
          <StackBar parts={postureParts.length ? postureParts : [{ value: 1, color: 'var(--line)' }]} height={10} />
          <div className="mt-2"><Legend /></div>
        </Card>

        <Card className="p-2">
          <div className="text-xs font-bold uppercase tracking-wide text-ink3 px-2 pt-2 pb-1">Resources by type</div>
          <div className="max-h-[200px] overflow-y-auto">
            {byKindSorted.map(([kind, list]) => {
              const counts: Record<string, number> = {}
              let flaggedK = 0
              for (const r of list) if (r.count > 0) { counts[r.worst] = (counts[r.worst] ?? 0) + 1; flaggedK++ }
              const worst = worstOf(list.filter((r) => r.count).map((r) => r.worst))
              const active = kindFilter === kind
              return (
                <button key={kind} onClick={() => setKindFilter(active ? null : kind)} aria-pressed={active}
                  className="w-full grid grid-cols-[1fr_auto] items-center gap-x-3 px-2 py-1.5 rounded-lg hover:bg-panel2 transition-colors"
                  style={active ? { background: 'var(--panel2)', boxShadow: 'inset 2px 0 0 var(--accent)' } : undefined}>
                  <div className="min-w-0 flex items-center gap-2">
                    <span className="text-sm font-semibold text-ink truncate">{nodeMeta(kind).label}</span>
                    <span className="text-xs text-ink3 tabular-nums">{list.length}</span>
                  </div>
                  <div className="flex items-center gap-2 w-[150px] justify-end">
                    {flaggedK > 0
                      ? <><div className="w-[88px]"><StackBar parts={sevParts(counts)} height={6} /></div>
                          <span className="text-xs font-bold tabular-nums w-7 text-right" style={{ color: sevColor(worst) }}>{flaggedK}</span></>
                      : <span className="text-[12px] text-ink3">no finding</span>}
                  </div>
                </button>
              )
            })}
          </div>
        </Card>
      </div>

      {/* ── filters ── */}
      <div className="flex flex-wrap items-center gap-2 mb-4">
        <span className="text-[12px] font-bold uppercase tracking-wide text-ink3 mr-0.5">Filter</span>
        {SEV_ORDER.map(sevChip)}
        {toggleChip(crownOnly, setCrownOnly, <Gem size={11} />, 'Crown jewels')}
        {toggleChip(withFindings, setWithFindings, <ShieldAlert size={11} />, 'With findings')}
        {kindFilter && (
          <button onClick={() => setKindFilter(null)} className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border" style={{ color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }}>
            {nodeMeta(kindFilter).label}<X size={11} />
          </button>
        )}
        {dirty && (
          <button onClick={() => { setQ(''); setSevFilter(null); setCrownOnly(false); setWithFindings(false); setKindFilter(null) }}
            className="text-xs text-ink3 hover:text-ink2 ml-1">Reset</button>
        )}
        <span className="text-xs text-ink3 ml-auto tabular-nums">{resources.length} of {all.length}</span>
      </div>

      {/* ── body ── */}
      {resources.length === 0 ? (
        <Card><Empty icon={<Boxes size={26} />}>No resources match these filters.</Empty></Card>
      ) : view === 'list' ? (
        <div className="flex flex-col gap-5">
          {[...gridKinds.entries()].map(([kind, list], i) => (
            <div key={kind} data-tour={i === 0 ? 'inventory-first-kind' : undefined}>
              <div className="flex items-center gap-2 mb-2">
                <span className="text-sm font-bold text-ink">{nodeMeta(kind).label}</span>
                <span className="text-xs text-ink3 tabular-nums">{list.length}</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                {list.map((r) => <ResCard key={r.id} r={r} onOpen={() => setDrawer(r)} />)}
              </div>
            </div>
          ))}
        </div>
      ) : (
        <Card className="p-2">
          {[...tree.entries()].map(([acct, byReg]) => (
            <div key={acct}>
              <button onClick={() => toggle(acct)} className="flex items-center gap-2 px-3 py-2 w-full text-left font-mono text-sm font-bold text-ink">
                {openKeys.has(acct) ? <ChevronDown size={15} /> : <ChevronRight size={15} />} {acct}
                <span className="text-xs text-ink3 font-sans">{[...byReg.values()].reduce((a, m) => a + [...m.values()].reduce((x, l) => x + l.length, 0), 0)}</span>
              </button>
              {openKeys.has(acct) && [...byReg.entries()].map(([rg, byK]) => (
                <div key={rg} className="ml-4">
                  <button onClick={() => toggle(`${acct}/${rg}`)} className="flex items-center gap-2 px-3 py-1.5 w-full text-left text-sm font-semibold text-ink2">
                    {openKeys.has(`${acct}/${rg}`) ? <ChevronDown size={14} /> : <ChevronRight size={14} />} {rg}
                  </button>
                  {openKeys.has(`${acct}/${rg}`) && [...byK.entries()].map(([kind, list]) => (
                    <div key={kind} className="ml-5">
                      <div className="text-xs font-semibold text-ink3 px-3 py-1">{nodeMeta(kind).label} · {list.length}</div>
                      {list.map((r) => (
                        <button key={r.id} onClick={() => setDrawer(r)} className="flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-panel2 transition-colors w-full text-left">
                          <span className="min-w-0 flex-1">
                            <span className="text-sm font-semibold text-ink truncate flex items-center gap-1.5">{r.name}{r.crown && <Gem size={11} style={{ color: 'var(--gold)' }} />}</span>
                            <span className="font-mono text-[12px] text-ink3 truncate block">{r.id}</span>
                          </span>
                          {r.count > 0
                            ? <span className="text-xs font-semibold px-2 py-0.5 rounded-full inline-flex items-center gap-1.5" style={{ color: sevColor(r.worst), background: sevBg(r.worst) }}><SevDot sev={r.worst} />{r.count}</span>
                            : <CircleAlert size={13} className="text-ink3/40" />}
                        </button>
                      ))}
                    </div>
                  ))}
                </div>
              ))}
            </div>
          ))}
        </Card>
      )}

      {drawer && <Drawer r={drawer} onClose={() => setDrawer(null)} />}
    </div>
  )
}
