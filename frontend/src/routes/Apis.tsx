import { useMemo, useState, type ReactNode } from 'react'
import {
  Plug, Search, X, FileCode2, CircleHelp, Link2, Link2Off, Split, Globe, Lock,
  ShieldAlert, ShieldCheck, EyeOff, Waypoints,
} from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { scopeCaption, PROVIDER_LABEL, type Provider } from '../lib/scopes'
import { NotScanned } from '../components/NotScanned'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import { useDeepLinkPanel } from '../lib/deeplink'
import { cap, serverCapNote } from '../lib/cap'
import { sevColor, sevBg } from '../lib/format'
import {
  cellOf, withheldOf, filterEntries, sortEntries, kindLabel, issueLabel, hostText,
  bindingLabel, specsFor, sortFindings, findingIsWithheld, fromOrg, ISSUES, AUTH_LABEL,
  entryHeadline, postureTiles, establishedCount,
  type ApiEntry, type ApiInventoryView, type ApiSpec, type Cell, type CappedList,
  type OrgCoverage, type SpecFinding,
} from '../lib/apis'

// `org` and `not_read_note` are set on the organization view only (lib/apis.fromOrg)
type View = ApiInventoryView & { entries_total?: number; entries_truncated?: boolean; org?: OrgCoverage; not_read_note?: string | null }

const TONE: Record<Cell['tone'], string> = {
  ok: 'var(--low)', bad: 'var(--crit)', warn: 'var(--high)', unknown: 'var(--ink3)', neutral: 'var(--ink2)',
}
const BIND_TONE = { ok: 'var(--low)', warn: 'var(--high)', bad: 'var(--crit)' } as const
const providerName = (p: string) => PROVIDER_LABEL[p as Provider] ?? p

/** One property cell. A withheld figure shows its reason (italic, muted), never a dash. */
function CellText({ c, compact }: { c: Cell; compact?: boolean }) {
  if (c.tone === 'unknown') {
    return (
      <span className={`italic text-ink3 ${compact ? 'line-clamp-2 text-[12px]' : 'text-xs'}`} title={c.reason}>
        <CircleHelp size={11} className="inline mr-1 -mt-0.5" />{c.text}
      </span>
    )
  }
  return <span className="font-semibold" style={{ color: TONE[c.tone] }}>{c.text}</span>
}

function Tile({ n, label, tone, active, onClick }: {
  n: number; label: string; tone?: string; active?: boolean; onClick?: () => void
}) {
  const Tag = onClick ? 'button' : 'div'
  return (
    <Tag onClick={onClick}
      className={`text-left rounded-xl border bg-panel px-3.5 py-2.5 min-w-[104px] ${active ? 'border-transparent' : 'border-line'} ${onClick ? 'hover:bg-panel2' : ''}`}
      style={active ? { boxShadow: `0 0 0 2px ${tone ?? 'var(--accent)'}` } : undefined}>
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{n}</div>
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
    </Tag>
  )
}

/** A server-capped route list: the items, and what the cap dropped, next to them. */
function RouteList({ list, empty }: { list: CappedList; empty: string }) {
  if (list.total === 0) return <div className="text-xs text-ink3">{empty}</div>
  const note = serverCapNote(list.items.length, list.total)
  return (
    <div className="flex flex-col gap-1">
      {list.items.map((r) => <code key={r} className="font-mono text-[12px] text-ink2">{r}</code>)}
      {note && <div className="text-[12px] text-ink3">{note} (the hub carries {list.items.length} of {list.total})</div>}
    </div>
  )
}

function FindingRow({ f }: { f: SpecFinding }) {
  const withheldRow = findingIsWithheld(f)
  const shown = cap(f.items, 8)
  const more = f.truncated ? serverCapNote(f.items.length, f.count) : shown.note
  return (
    <div className="rounded-lg border border-line px-3 py-2 flex flex-col gap-1">
      <div className="flex items-center gap-2 flex-wrap">
        <span className="font-mono text-xs font-bold text-ink">{f.rule}</span>
        <Chip fg={withheldRow ? 'var(--ink3)' : sevColor(f.severity)} bg={withheldRow ? 'var(--panel2)' : sevBg(f.severity)}>
          {withheldRow ? 'not established' : f.severity}
        </Chip>
        <span className="text-sm font-semibold text-ink">{f.title}</span>
        <span className="text-xs text-ink3">· {f.count}</span>
      </div>
      <div className="text-xs text-ink2">{f.detail}</div>
      <div className="flex flex-wrap gap-1">
        {shown.shown.map((i) => <Chip key={i} mono>{i}</Chip>)}
        {more && <span className="text-[12px] text-ink3 self-center">{more}</span>}
      </div>
    </div>
  )
}

function SpecCard({ s, entries }: { s: ApiSpec; entries: ApiEntry[] }) {
  const b = bindingLabel(s.binding, entries)
  const Icon = s.binding.status === 'unmatched' ? Link2Off : s.binding.status === 'ambiguous' ? Split : Link2
  const findings = sortFindings(s.findings)
  return (
    <Card className="p-4 flex flex-col gap-3" >
      <div className="flex items-start gap-3">
        <span className="h-8 w-8 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: 'var(--accent)' }}><FileCode2 size={15} /></span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-ink">{s.title || 'Untitled spec'} <span className="font-normal text-ink3">{s.version}</span></div>
          <div className="text-[12px] text-ink3">{s.source_format} · {s.operations} operation(s){s.operations_truncated ? ' (more than the limit of operations that are checked)' : ''}</div>
        </div>
        <span className="inline-flex items-center gap-1 text-xs font-semibold px-2 py-1 rounded-lg border"
          style={{ color: BIND_TONE[b.tone], borderColor: BIND_TONE[b.tone] }} title={b.detail}>
          <Icon size={13} />{b.text}
        </span>
      </div>
      <div className="text-xs text-ink2">{b.detail}</div>
      {s.binding.status === 'ambiguous' && (
        <div className="flex flex-wrap gap-1 items-center text-xs text-ink3">Candidates:
          {s.binding.candidates.map((c) => <Chip key={c} mono>{entries.find((e) => e.entry_id === c)?.name ?? c}</Chip>)}
        </div>
      )}
      {s.binding.notes.length > 0 && (
        <ul className="text-[12px] text-ink3 list-disc pl-4">{s.binding.notes.map((n) => <li key={n}>{n}</li>)}</ul>
      )}
      {s.servers.length > 0 && (
        <div className="flex flex-wrap gap-1">{s.servers.map((u) => <Chip key={u} mono>{u}</Chip>)}</div>
      )}
      {findings.length > 0
        ? <div className="flex flex-col gap-2">{findings.map((f) => <FindingRow key={f.rule} f={f} />)}</div>
        : <div className="text-xs" style={{ color: 'var(--low)' }}>No spec posture findings.</div>}
      {s.gaps.length > 0 && (
        <div className="text-[12px] text-ink3 flex flex-col gap-0.5">
          <div className="font-semibold uppercase tracking-wide">Not established in the spec</div>
          {s.gaps.map((g) => <div key={g} className="italic">{g}</div>)}
        </div>
      )}
    </Card>
  )
}

// ── the detail page ────────────────────────────────────────────────────────────
// Laid out as a reader asks about an API: what is it and is it a problem (the banner),
// what its posture is (six tiles), how a caller reaches it (hosts and routes), what it
// reaches (backends), and what the scan could not say (each reason once, in one place).
const HEAD_TONE = {
  bad: { fg: 'var(--crit)', bg: 'var(--critbg)', icon: ShieldAlert },
  warn: { fg: 'var(--high)', bg: 'var(--highbg)', icon: ShieldAlert },
  ok: { fg: 'var(--low)', bg: 'var(--lowbg)', icon: ShieldCheck },
  unknown: { fg: 'var(--ink2)', bg: 'var(--panel2)', icon: CircleHelp },
} as const

function Block({ title, sub, icon, children, className = '' }: {
  title: string; sub?: string; icon?: ReactNode; children: ReactNode; className?: string
}) {
  return (
    <section className={`rounded-xl border border-line bg-panel p-4 flex flex-col gap-3 ${className}`}>
      <div>
        <h3 className="text-sm font-bold text-ink flex items-center gap-1.5">{icon}{title}</h3>
        {sub && <div className="text-[12px] text-ink3 mt-0.5">{sub}</div>}
      </div>
      {children}
    </section>
  )
}

/** A labelled group of routes with its count, or the reason the routes were not read. */
function RouteGroup({ label, list, empty, tone, why }: {
  label: string; list: CappedList | null; empty: string; tone?: string; why: Cell
}) {
  return (
    <div>
      <div className="flex items-center gap-2 mb-1">
        <span className="text-[12px] font-bold uppercase tracking-wide text-ink3">{label}</span>
        {list && <span className="text-[12px] font-bold tabular-nums rounded-full px-1.5" style={{ color: list.total && tone ? tone : 'var(--ink2)', background: 'var(--panel2)' }}>{list.total}</span>}
      </div>
      {list ? <RouteList list={list} empty={empty} /> : <CellText c={why} />}
    </div>
  )
}

function Panel({ e, specs, onClose }: { e: ApiEntry; specs: ApiSpec[]; onClose: () => void }) {
  const bound = specsFor(e, specs)
  const head = entryHeadline(e)
  const H = HEAD_TONE[head.tone]
  const tiles = postureTiles(e)
  const est = establishedCount(e)
  const gaps = withheldOf(e)
  return (
    <>
      <div className="fixed inset-0 z-40 bg-black/40" onClick={onClose} />
      <aside className="ow-fullpanel fixed inset-0 z-50 h-full w-full bg-canvas border-l border-line shadow-2xl flex flex-col" role="dialog" aria-label={e.name}>
        <div className="flex items-start gap-3 py-4 border-b border-line bg-panel">
          <span className="h-10 w-10 rounded-xl grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: 'var(--accent)' }}><Plug size={19} /></span>
          <div className="min-w-0 flex-1">
            <div className="text-lg font-extrabold tracking-tight text-ink truncate">{e.name}</div>
            <div className="flex flex-wrap items-center gap-1.5 mt-1">
              <Chip>{providerName(e.provider)}</Chip>
              <Chip>{kindLabel(e.kind)}</Chip>
              {e.region && <Chip mono>{e.region}</Chip>}
            </div>
            <div className="font-mono text-[12px] text-ink3 truncate mt-1.5" title={e.entry_id}>{e.entry_id}</div>
          </div>
          <button onClick={onClose} aria-label="Close" className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2 shrink-0"><X size={16} /></button>
        </div>

        <div className="flex-1 overflow-y-auto py-5 flex flex-col gap-4">
          {/* the entry in one sentence, from what was established */}
          <div className="rounded-xl px-4 py-3.5 flex items-start gap-3" style={{ background: H.bg }}>
            <H.icon size={20} className="shrink-0 mt-0.5" style={{ color: H.fg }} />
            <div className="min-w-0">
              <div className="text-[15px] font-bold leading-snug" style={{ color: H.fg }}>{head.text}</div>
              <div className="text-[12px] text-ink2 mt-1">
                {est.established} of {est.total} posture properties were established by this scan.
                {est.established < est.total && ' The rest are listed below with their reasons. None of them is counted as fine.'}
              </div>
              {e.issues.length > 0 && (
                <div className="flex flex-wrap gap-1 mt-2">{e.issues.map((i) => <Chip key={i} fg="var(--crit)" bg="var(--panel)">{issueLabel(i)}</Chip>)}</div>
              )}
            </div>
          </div>

          {/* posture: six tiles, a value or "Not established" */}
          <div>
            <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-2">Posture</div>
            <div className="grid grid-cols-2 lg:grid-cols-3 gap-2.5">
              {tiles.map((t) => (
                <div key={t.prop} className="rounded-xl border bg-panel px-3.5 py-3"
                  style={t.established ? { borderColor: 'var(--line)', borderLeftWidth: 3, borderLeftColor: TONE[t.tone] } : { borderColor: 'var(--line2)', borderStyle: 'dashed' }}>
                  <div className="text-[12px] font-semibold uppercase tracking-wide text-ink3">{t.label}</div>
                  <div className={`mt-1 font-extrabold leading-tight ${t.established ? 'text-lg' : 'text-sm'}`} style={{ color: t.established ? TONE[t.tone] : 'var(--ink3)' }}>
                    {!t.established && <CircleHelp size={13} className="inline mr-1 -mt-0.5" />}{t.value}
                  </div>
                  {t.meaning && <div className="text-[12px] text-ink3 mt-1 leading-snug">{t.meaning}</div>}
                </div>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
            <Block title="How it is reached" sub="Its hosts and the routes it serves" icon={<Globe size={15} className="text-ink3" />}>
              <div>
                <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1">Hosts</div>
                {e.hosts.length
                  ? <div className="flex flex-col gap-1">{e.hosts.map((h) => (
                    <div key={hostText(h)} className="text-sm"><code className="font-mono text-ink2 break-all">{hostText(h)}</code> <span className="text-[12px] text-ink3">from {h.source}</span></div>))}
                  </div>
                  : <div className="text-sm text-ink3">The scan read no host. The reason is below.</div>}
              </div>
              <RouteGroup label="Routes with no credential" list={e.unauthenticated_routes} tone="var(--crit)"
                empty="None: every route asks for a credential." why={cellOf(e, 'unauthenticated')} />
              <RouteGroup label="Routes asking only for an API key" list={e.api_key_only_routes} tone="var(--high)"
                empty="None." why={cellOf(e, 'unauthenticated')} />
              <RouteGroup label="All routes" list={e.routes} empty="No routes." why={cellOf(e, 'routes')} />
            </Block>

            <Block title="What it reaches" sub="The backends its routes invoke, and the identity each runs as" icon={<Waypoints size={15} className="text-ink3" />}>
              {e.backends
                ? (e.backends.length
                  ? e.backends.map((b, i) => (
                    <div key={`${b.node ?? b.target}-${i}`} className="rounded-lg border border-line px-3 py-2.5 flex flex-col gap-1.5">
                      <div className="flex items-center gap-2 flex-wrap">
                        <Chip>{b.kind}</Chip>
                        {!b.node && <Chip fg="var(--ink3)">not on the attack-path graph</Chip>}
                      </div>
                      <code className="font-mono text-[12px] text-ink2 break-all">{b.node ?? b.target ?? 'unresolved'}</code>
                      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 text-[12px]">
                        <dt className="text-ink3">Weakest credential on a route to it</dt>
                        <dd className="font-semibold" style={{ color: b.auth === 'none' ? 'var(--crit)' : 'var(--ink)' }}>{AUTH_LABEL[b.auth] ?? b.auth}</dd>
                        {b.identity && <><dt className="text-ink3">Runs as</dt><dd className="font-mono text-ink2 break-all">{b.identity}</dd></>}
                      </dl>
                    </div>))
                  : <div className="text-sm text-ink3">No backend was resolved for its routes.</div>)
                : <CellText c={cellOf(e, 'backends')} />}
            </Block>
          </div>

          {gaps.length > 0 && (
            <Block title="What this scan could not establish" icon={<EyeOff size={15} className="text-ink3" />}
              sub="Each of these is unknown. It is not counted as fine. The reason comes from the hub.">
              <dl className="grid grid-cols-1 sm:grid-cols-[minmax(8rem,12rem)_1fr] gap-x-4 gap-y-2">
                {gaps.map((w) => (
                  <div key={w.prop} className="contents">
                    <dt className="text-sm font-semibold text-ink">{w.label}</dt>
                    <dd className="text-sm text-ink2 sm:mb-0 mb-1">{w.reason.charAt(0).toUpperCase() + w.reason.slice(1)}{/[.!?]$/.test(w.reason) ? '' : '.'}</dd>
                  </div>
                ))}
              </dl>
            </Block>
          )}

          <Block title="OpenAPI specs bound to this API" icon={<FileCode2 size={15} className="text-ink3" />}
            sub="Each operation in a spec is checked against what the scan read">
            {bound.length
              ? bound.map((s) => (
                <div key={s.doc_id} className="flex flex-col gap-1.5">
                  <div className="text-sm font-semibold text-ink">{s.title} <span className="font-normal text-ink3">{s.version}</span></div>
                  {sortFindings(s.findings).map((f) => <FindingRow key={f.rule} f={f} />)}
                </div>))
              : <div className="text-sm text-ink3">No spec is bound. Post this API’s OpenAPI document to the ingest route to have its operations checked.</div>}
          </Block>
        </div>
      </aside>
    </>
  )
}

export function Apis() {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  // Every scope, AWS included, reads /scopes/{uid}/apis (an account id is a scope uid);
  // the organization reads /org/apis. `scanned` false is a scope no scan has reached.
  const { data, loading, error } = useFetch<View>(
    () => (isOrg ? api.orgApis().then(fromOrg) : api.scopeApis(scope)), [scope])
  const [openId, setOpenId] = useDeepLinkPanel('api')
  const [q, setQ] = useState('')
  const [publicOnly, setPublicOnly] = useState(false)
  const [withIssues, setWithIssues] = useState(false)
  const [provider, setProvider] = useState<string | null>(null)
  const [issue, setIssue] = useState<string | null>(null)

  const rows = useMemo(() => (data ? sortEntries(filterEntries(data.entries, { q, publicOnly, withIssues, provider, issue })) : []),
    [data, q, publicOnly, withIssues, provider, issue])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  if (!data.scanned && isOrg) {
    // no scope has a stored scan: nothing was read, which is not "0 APIs" (CB-4)
    return (
      <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
        <Card className="p-6 text-sm text-ink2 flex items-start gap-2.5">
          <EyeOff size={16} className="text-ink3 mt-0.5 shrink-0" />
          <div>
            <div className="font-semibold text-ink">No scope in this organization has a stored scan</div>
            <p className="mt-1">No API has been read, so there is no API list and no count. Nothing here is clean and nothing is a finding.</p>
            {(data.org?.notes ?? []).map((n) => <p key={n} className="mt-1 text-ink3">{n}</p>)}
          </div>
        </Card>
      </div>
    )
  }
  if (!data.scanned) {
    return <div className="p-6 md:p-8 max-w-[1440px] mx-auto"><NotScanned uid={scope} what="APIs" /></div>
  }

  const s = data.summary
  const providers = Object.keys(s.by_provider ?? {})
  const open = openId ? data.entries.find((e) => e.entry_id === openId) ?? null : null
  const unread = (data.sources ?? []).filter((x) => !x.read)
  const orgNote = isOrg ? serverCapNote(data.entries.length, data.entries_total) : null
  const totalWithheld = Object.values(s.not_established ?? {}).reduce((a, b) => a + b, 0)

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto flex flex-col gap-5">
      <div>
        <h1 className="text-2xl font-extrabold text-ink flex items-center gap-2"><Plug size={22} className="text-accent" /> APIs</h1>
        <p className="text-ink2 text-sm mt-1">
          {scopeCaption(scope)} · {s.total} API{s.total === 1 ? '' : 's'} read from configuration
          {!isOrg && ` · ${data.spec_summary.total} OpenAPI spec${data.spec_summary.total === 1 ? '' : 's'}`}
          {orgNote && ` · showing ${data.entries.length} of ${data.entries_total}`}
          {isOrg && data.org && ` · ${data.org.scopes_scanned}${data.org.scopes_total !== null ? ` of ${data.org.scopes_total}` : ''} scope${(data.org.scopes_total ?? data.org.scopes_scanned) === 1 ? '' : 's'} scanned`}
        </p>
      </div>

      {/* the organization list covers the scanned, read scopes only: say which are left out */}
      {isOrg && (data.org?.notes ?? []).length > 0 && (
        <Card className="p-4 text-sm text-ink2 flex items-start gap-2.5" >
          <EyeOff size={16} className="text-ink3 mt-0.5 shrink-0" />
          <div className="flex flex-col gap-1">
            <div className="font-semibold text-ink">This list does not cover the whole organization</div>
            {data.org!.notes.map((n) => <div key={n}>{n}</div>)}
            <div className="text-ink3">The counts below are over the scopes that were read. They are lower bounds for the organization.</div>
          </div>
        </Card>
      )}

      {!data.read && !isOrg && (
        <Card className="p-4 text-sm text-ink2 flex items-start gap-2.5">
          <EyeOff size={16} className="text-ink3 mt-0.5 shrink-0" />
          <div>This scope's latest scan has no API inventory. Nothing below is a clean result: the APIs were not read.</div>
        </Card>
      )}

      <div className="flex flex-wrap gap-2.5">
        <Tile n={s.total} label="APIs" />
        <Tile n={s.exposure.public} label="Public" tone="var(--high)" active={publicOnly} onClick={() => setPublicOnly(!publicOnly)} />
        {ISSUES.map((code) => (
          <Tile key={code} n={s.issues[code] ?? 0} label={issueLabel(code)}
            tone={(s.issues[code] ?? 0) > 0 ? 'var(--crit)' : 'var(--ink3)'}
            active={issue === code} onClick={() => setIssue(issue === code ? null : code)} />
        ))}
        <Tile n={totalWithheld} label="Properties not established" tone="var(--ink3)" />
      </div>

      <Card className="p-4 flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <label className="flex items-center gap-2 rounded-lg border border-line px-2.5 py-1.5 flex-1 min-w-[200px]">
            <Search size={14} className="text-ink3" />
            <input value={q} onChange={(ev) => setQ(ev.target.value)} placeholder="Search name, host, kind…"
              className="bg-transparent outline-none text-sm text-ink flex-1" />
          </label>
          <button onClick={() => setWithIssues(!withIssues)}
            className={`text-xs font-semibold px-2.5 py-1.5 rounded-lg border ${withIssues ? 'border-accent text-accent' : 'border-line text-ink2'}`}>
            <ShieldAlert size={12} className="inline mr-1 -mt-0.5" />With issues
          </button>
          <button onClick={() => setPublicOnly(!publicOnly)}
            className={`text-xs font-semibold px-2.5 py-1.5 rounded-lg border ${publicOnly ? 'border-accent text-accent' : 'border-line text-ink2'}`}>
            <Globe size={12} className="inline mr-1 -mt-0.5" />Public only
          </button>
          {providers.length > 1 && (
            <select value={provider ?? ''} onChange={(ev) => setProvider(ev.target.value || null)}
              className="text-xs rounded-lg border border-line bg-panel px-2 py-1.5 text-ink2">
              <option value="">All clouds</option>
              {providers.map((p) => <option key={p} value={p}>{providerName(p)}</option>)}
            </select>
          )}
        </div>

        {rows.length === 0
          ? <Empty icon={<Plug size={26} />}>{data.entries.length ? 'No API matches the filters.'
            : isOrg ? `The scans read no API in the ${data.org?.scopes_scanned ?? 0} scanned scope${(data.org?.scopes_scanned ?? 0) === 1 ? '' : 's'}${(data.org?.notes ?? []).length ? '. The scopes named above were not read' : ''}.`
            : 'The scan read no API in this scope.'}</Empty>
          : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-[12px] uppercase tracking-wide text-ink3 border-b border-line">
                    <th className="py-2 pr-3">API</th>
                    {isOrg && <th className="py-2 pr-3">Scope</th>}
                    <th className="py-2 pr-3">Hosts</th>
                    <th className="py-2 pr-3">Exposure</th>
                    <th className="py-2 pr-3">Auth</th>
                    <th className="py-2 pr-3">Open routes</th>
                    <th className="py-2 pr-3">Throttling</th>
                    <th className="py-2 pr-3">WAF</th>
                    <th className="py-2 pr-3">TLS</th>
                    <th className="py-2 pr-3">Logging</th>
                    <th className="py-2 pr-3">Issues</th>
                    {!isOrg && <th className="py-2">Specs</th>}
                  </tr>
                </thead>
                <tbody>
                  {rows.map((e) => {
                    const hosts = cap(e.hosts, 2)
                    return (
                      <tr key={`${e.scope_uid ?? ''}${e.entry_id}`} onClick={() => setOpenId(e.entry_id)}
                        className="border-b border-line/60 hover:bg-panel2 cursor-pointer align-top">
                        <td className="py-2 pr-3 min-w-[160px]">
                          <div className="font-semibold text-ink">{e.name}</div>
                          <div className="text-[12px] text-ink3">{providerName(e.provider)} · {kindLabel(e.kind)}</div>
                        </td>
                        {isOrg && <td className="py-2 pr-3 font-mono text-[12px] text-ink3">{e.scope_uid}</td>}
                        <td className="py-2 pr-3 max-w-[220px]">
                          {hosts.shown.map((h) => <div key={hostText(h)} className="font-mono text-[12px] text-ink2 truncate" title={hostText(h)}>{hostText(h)}</div>)}
                          {hosts.note && <div className="text-[12px] text-ink3">{hosts.note}</div>}
                          {e.hosts.length === 0 && <div className="text-[12px] italic text-ink3">{e.not_established.hosts ?? 'no host in the read'}</div>}
                        </td>
                        <td className="py-2 pr-3 max-w-[160px]"><CellText c={cellOf(e, 'exposure')} compact /></td>
                        <td className="py-2 pr-3 max-w-[160px]"><CellText c={cellOf(e, 'auth')} compact /></td>
                        <td className="py-2 pr-3 max-w-[140px]"><CellText c={cellOf(e, 'unauthenticated')} compact /></td>
                        <td className="py-2 pr-3 max-w-[160px]"><CellText c={cellOf(e, 'throttling')} compact /></td>
                        <td className="py-2 pr-3 max-w-[160px]"><CellText c={cellOf(e, 'waf')} compact /></td>
                        <td className="py-2 pr-3 max-w-[160px]"><CellText c={cellOf(e, 'tls')} compact /></td>
                        <td className="py-2 pr-3 max-w-[160px]"><CellText c={cellOf(e, 'access_logging')} compact /></td>
                        <td className="py-2 pr-3">
                          <div className="flex flex-wrap gap-1">
                            {e.issues.length ? e.issues.map((i) => <Chip key={i} fg="var(--crit)" bg="var(--critbg)">{issueLabel(i)}</Chip>)
                              : <span className="text-[12px] text-ink3">none established</span>}
                          </div>
                        </td>
                        {!isOrg && <td className="py-2 text-xs text-ink2">{(e.specs ?? []).length || ''}</td>}
                      </tr>
                    )
                  })}
                </tbody>
              </table>
              {orgNote && <div className="text-[12px] text-ink3 mt-2">{orgNote}: the organization view carries {data.entries.length} of {data.entries_total} entries; open a scope for all of its APIs.</div>}
            </div>
          )}
        <div className="text-[12px] text-ink3">
          A property in <i>italics</i> was not established by the scan: the text is the reason. It is not "off" and it is not "none".
          {' '}Auth modes: {Object.values(AUTH_LABEL).join(', ')}.
        </div>
      </Card>

      {!isOrg && (
        <div className="flex flex-col gap-3">
          <div className="flex items-baseline gap-3 flex-wrap">
            <h2 className="text-lg font-bold text-ink flex items-center gap-2"><FileCode2 size={18} className="text-accent" />OpenAPI specs</h2>
            <span className="text-xs text-ink3">
              {data.spec_summary.bound} bound · {data.spec_summary.ambiguous} ambiguous · {data.spec_summary.unmatched} unmatched
            </span>
          </div>
          {data.specs.length === 0
            ? <Card className="p-4 text-sm text-ink3">No spec has been ingested for this scope. Post an OpenAPI 3.x or Swagger 2.0 document to the ingest route. It is bound to the API whose host and base path its servers name. It is never bound by guessing.</Card>
            : <div className="grid gap-3 lg:grid-cols-2">{data.specs.map((sp) => <SpecCard key={sp.doc_id} s={sp} entries={data.entries} />)}</div>}
        </div>
      )}

      {(unread.length > 0 || data.not_read.length > 0) && (
        <Card className="p-4 flex flex-col gap-2">
          <div className="text-sm font-bold text-ink flex items-center gap-2"><Lock size={14} className="text-ink3" />{isOrg ? 'Not read, by scope' : 'Not read by this scan'}</div>
          {unread.map((x) => (
            <div key={x.source} className="text-xs"><code className="font-mono text-ink2">{x.source}</code> <span className="text-ink3">— the read failed{x.detail ? `: ${x.detail}` : ''}</span></div>
          ))}
          {data.not_read.map((n) => (
            <div key={n.surface} className="text-xs"><b className="text-ink2">{n.surface}</b> <span className="text-ink3">— {n.why}</span></div>
          ))}
          {data.not_read_note && <div className="text-xs text-ink3">{data.not_read_note}: open a scope for all of its unread surfaces.</div>}
          <div className="text-[12px] text-ink3">APIs behind these surfaces are not in the list above. This does not mean that none exist.</div>
        </Card>
      )}

      {open && <Panel e={open} specs={data.specs} onClose={() => setOpenId(null)} />}
      {openId && !open && (
        <Card className="p-4 text-sm text-ink3">The API {openId} is not in this view (it may belong to another scope).
          <button className="ml-2 text-accent font-semibold" onClick={() => setOpenId(null)}>Close</button></Card>
      )}
    </div>
  )
}
