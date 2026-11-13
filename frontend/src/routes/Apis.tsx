import { useMemo, useState, type ReactNode } from 'react'
import {
  Plug, Search, X, FileCode2, CircleHelp, Link2, Link2Off, Split, Globe, Lock,
  ShieldAlert, EyeOff,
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
  type ApiEntry, type ApiInventoryView, type ApiSpec, type Cell, type CappedList,
  type SpecFinding,
} from '../lib/apis'

type View = ApiInventoryView & { entries_total?: number; entries_truncated?: boolean }

const TONE: Record<Cell['tone'], string> = {
  ok: 'var(--low)', bad: 'var(--crit)', warn: 'var(--high)', unknown: 'var(--ink3)', neutral: 'var(--ink2)',
}
const BIND_TONE = { ok: 'var(--low)', warn: 'var(--high)', bad: 'var(--crit)' } as const
const providerName = (p: string) => PROVIDER_LABEL[p as Provider] ?? p

/** One property cell. A withheld figure shows its reason (italic, muted), never a dash. */
function CellText({ c, compact }: { c: Cell; compact?: boolean }) {
  if (c.tone === 'unknown') {
    return (
      <span className={`italic text-ink3 ${compact ? 'line-clamp-2 text-[11px]' : 'text-xs'}`} title={c.reason}>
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
      <div className="text-[11px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
    </Tag>
  )
}

/** A server-capped route list: the items, and what the cap dropped, next to them. */
function RouteList({ list, empty }: { list: CappedList; empty: string }) {
  if (list.total === 0) return <div className="text-xs text-ink3">{empty}</div>
  const note = serverCapNote(list.items.length, list.total)
  return (
    <div className="flex flex-col gap-1">
      {list.items.map((r) => <code key={r} className="font-mono text-[11px] text-ink2">{r}</code>)}
      {note && <div className="text-[11px] text-ink3">{note} (the hub carries {list.items.length} of {list.total})</div>}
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
        {more && <span className="text-[11px] text-ink3 self-center">{more}</span>}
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
          <div className="text-[11px] text-ink3">{s.source_format} · {s.operations} operation(s){s.operations_truncated ? ' (more than the judged limit)' : ''}</div>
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
        <ul className="text-[11px] text-ink3 list-disc pl-4">{s.binding.notes.map((n) => <li key={n}>{n}</li>)}</ul>
      )}
      {s.servers.length > 0 && (
        <div className="flex flex-wrap gap-1">{s.servers.map((u) => <Chip key={u} mono>{u}</Chip>)}</div>
      )}
      {findings.length > 0
        ? <div className="flex flex-col gap-2">{findings.map((f) => <FindingRow key={f.rule} f={f} />)}</div>
        : <div className="text-xs" style={{ color: 'var(--low)' }}>No spec posture findings.</div>}
      {s.gaps.length > 0 && (
        <div className="text-[11px] text-ink3 flex flex-col gap-0.5">
          <div className="font-semibold uppercase tracking-wide">Not established in the spec</div>
          {s.gaps.map((g) => <div key={g} className="italic">{g}</div>)}
        </div>
      )}
    </Card>
  )
}

function Section({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div className="flex flex-col gap-1.5">
      <div className="text-[11px] font-bold uppercase tracking-wide text-ink3">{title}</div>
      {children}
    </div>
  )
}

function Panel({ e, specs, onClose }: { e: ApiEntry; specs: ApiSpec[]; onClose: () => void }) {
  const bound = specsFor(e, specs)
  const props: [string, Cell][] = [
    ['Exposure', cellOf(e, 'exposure')], ['Authentication', cellOf(e, 'auth')],
    ['Throttling', cellOf(e, 'throttling')], ['WAF', cellOf(e, 'waf')],
    ['TLS', cellOf(e, 'tls')], ['Access logging', cellOf(e, 'access_logging')],
  ]
  return (
    <>
      <div className="fixed inset-0 z-40 bg-black/40" onClick={onClose} />
      <aside className="fixed right-0 top-0 z-50 h-full w-full max-w-lg bg-panel border-l border-line shadow-2xl flex flex-col" role="dialog" aria-label={e.name}>
        <div className="flex items-start gap-3 p-4 border-b border-line">
          <span className="h-9 w-9 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: 'var(--accent)' }}><Plug size={17} /></span>
          <div className="min-w-0 flex-1">
            <div className="text-sm font-bold text-ink truncate">{e.name}</div>
            <div className="text-[11px] text-ink3">{providerName(e.provider)} · {kindLabel(e.kind)}{e.region ? ` · ${e.region}` : ''}</div>
            <div className="font-mono text-[10px] text-ink3 truncate" title={e.entry_id}>{e.entry_id}</div>
          </div>
          <button onClick={onClose} aria-label="Close" className="h-7 w-7 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2 shrink-0"><X size={15} /></button>
        </div>
        <div className="flex-1 overflow-y-auto p-4 flex flex-col gap-4">
          {e.issues.length > 0 && (
            <div className="flex flex-wrap gap-1">{e.issues.map((i) => <Chip key={i} fg="var(--crit)" bg="var(--critbg)">{issueLabel(i)}</Chip>)}</div>
          )}
          <div className="flex flex-col gap-2 text-sm">
            {props.map(([label, c]) => (
              <div key={label} className="flex justify-between gap-3">
                <span className="text-ink3 shrink-0">{label}</span>
                <span className="text-right"><CellText c={c} /></span>
              </div>
            ))}
          </div>
          <Section title="Hosts">
            {e.hosts.length
              ? e.hosts.map((h) => <div key={hostText(h)} className="text-xs"><code className="font-mono text-ink2">{hostText(h)}</code> <span className="text-ink3">({h.source})</span></div>)
              : <div className="text-xs italic text-ink3">{e.not_established.hosts ?? 'no endpoint host was in the read'}</div>}
          </Section>
          <Section title="Unauthenticated routes">
            {e.unauthenticated_routes ? <RouteList list={e.unauthenticated_routes} empty="None: every route needs a credential." />
              : <CellText c={cellOf(e, 'unauthenticated')} />}
          </Section>
          <Section title="API-key-only routes">
            {e.api_key_only_routes ? <RouteList list={e.api_key_only_routes} empty="None." />
              : <CellText c={cellOf(e, 'unauthenticated')} />}
          </Section>
          <Section title="Routes">
            {e.routes ? <RouteList list={e.routes} empty="No routes." /> : <CellText c={cellOf(e, 'routes')} />}
          </Section>
          <Section title="Backends">
            {e.backends
              ? (e.backends.length
                ? e.backends.map((b, i) => (
                  <div key={`${b.node ?? b.target}-${i}`} className="text-xs flex flex-col">
                    <span><Chip>{b.kind}</Chip> <code className="font-mono text-ink2 break-all">{b.node ?? b.target ?? 'unresolved'}</code></span>
                    <span className="text-ink3">reached by a route whose weakest credential is <b>{b.auth}</b>{b.identity ? ` · runs as ${b.identity}` : ''}{b.node ? '' : ' · not on the attack-path graph'}</span>
                  </div>))
                : <div className="text-xs text-ink3">No backend resolved.</div>)
              : <CellText c={cellOf(e, 'backends')} />}
          </Section>
          {withheldOf(e).length > 0 && (
            <Section title="Not established by this scan">
              {withheldOf(e).map((w) => (
                <div key={w.prop} className="text-xs"><b className="text-ink2">{w.label}:</b> <span className="italic text-ink3">{w.reason}</span></div>
              ))}
            </Section>
          )}
          <Section title="OpenAPI specs bound to this API">
            {bound.length
              ? bound.map((s) => (
                <div key={s.doc_id} className="flex flex-col gap-1.5">
                  <div className="text-xs font-semibold text-ink">{s.title} {s.version}</div>
                  {sortFindings(s.findings).map((f) => <FindingRow key={f.rule} f={f} />)}
                </div>))
              : <div className="text-xs text-ink3">None. Post the API's OpenAPI document to the ingest route to judge its operations.</div>}
          </Section>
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
        </p>
      </div>

      {!data.read && (
        <Card className="p-4 text-sm text-ink2 flex items-start gap-2.5">
          <EyeOff size={16} className="text-ink3 mt-0.5 shrink-0" />
          <div>This scope's latest scan carries no API inventory, so nothing below is a clean result: it is a surface that was not read.</div>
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
          ? <Empty icon={<Plug size={26} />}>{data.entries.length ? 'No API matches the filters.' : 'The scan read no API front door in this scope.'}</Empty>
          : (
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-[11px] uppercase tracking-wide text-ink3 border-b border-line">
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
                          <div className="text-[11px] text-ink3">{providerName(e.provider)} · {kindLabel(e.kind)}</div>
                        </td>
                        {isOrg && <td className="py-2 pr-3 font-mono text-[11px] text-ink3">{e.scope_uid}</td>}
                        <td className="py-2 pr-3 max-w-[220px]">
                          {hosts.shown.map((h) => <div key={hostText(h)} className="font-mono text-[11px] text-ink2 truncate" title={hostText(h)}>{hostText(h)}</div>)}
                          {hosts.note && <div className="text-[11px] text-ink3">{hosts.note}</div>}
                          {e.hosts.length === 0 && <div className="text-[11px] italic text-ink3">{e.not_established.hosts ?? 'no host in the read'}</div>}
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
                              : <span className="text-[11px] text-ink3">none established</span>}
                          </div>
                        </td>
                        {!isOrg && <td className="py-2 text-xs text-ink2">{(e.specs ?? []).length || ''}</td>}
                      </tr>
                    )
                  })}
                </tbody>
              </table>
              {orgNote && <div className="text-[11px] text-ink3 mt-2">{orgNote}: the organization view carries {data.entries.length} of {data.entries_total} entries; open a scope for all of its APIs.</div>}
            </div>
          )}
        <div className="text-[11px] text-ink3">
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
            ? <Card className="p-4 text-sm text-ink3">No spec has been ingested for this scope. Post an OpenAPI 3.x or Swagger 2.0 document to the ingest route; it is bound to the API whose host and base path its servers name, never to a guess.</Card>
            : <div className="grid gap-3 lg:grid-cols-2">{data.specs.map((sp) => <SpecCard key={sp.doc_id} s={sp} entries={data.entries} />)}</div>}
        </div>
      )}

      {(unread.length > 0 || data.not_read.length > 0) && (
        <Card className="p-4 flex flex-col gap-2">
          <div className="text-sm font-bold text-ink flex items-center gap-2"><Lock size={14} className="text-ink3" />Not read by this scan</div>
          {unread.map((x) => (
            <div key={x.source} className="text-xs"><code className="font-mono text-ink2">{x.source}</code> <span className="text-ink3">— the read failed{x.detail ? `: ${x.detail}` : ''}</span></div>
          ))}
          {data.not_read.map((n) => (
            <div key={n.surface} className="text-xs"><b className="text-ink2">{n.surface}</b> <span className="text-ink3">— {n.why}</span></div>
          ))}
          <div className="text-[11px] text-ink3">APIs behind these surfaces are not in the list above, and their absence is not evidence that none exist.</div>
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
