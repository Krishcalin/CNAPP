import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import {
  Database, List, Network, Search, X, Lock, LockOpen, Globe, Users, ShieldCheck, ShieldAlert,
  FileSearch, ChevronRight, ChevronDown, HelpCircle,
} from 'lucide-react'
import { Card, Empty, Chip, StackBar } from './ui'
import { nodeMeta } from '../lib/nodes'
import { useDeepLinkPanel } from '../lib/deeplink'
import {
  basisText, byDataType, encryptionNotEstablished, encryptionOf, encryptionReason, filterStores,
  filtersActive, isExposed, isGap, publicOf, stateCounts, stateOf, storeHeadline, storeIssues, storeTiles, NO_FILTERS,
  STATE_LABEL, STATE_MEANING, STATE_ORDER, STATE_TONE, type Store, type StoreFilters, type StoreState,
} from '../lib/dataStores'

// data-type -> tone (regulated data reads hottest)
const TYPE_TONE: Record<string, string> = {
  PCI: 'var(--crit)', PHI: 'var(--crit)', PII: 'var(--high)',
  FINANCIAL: 'var(--gold)', SECRET: 'var(--crit)', AI: 'var(--info)',
}
const typeTone = (t: string) => TYPE_TONE[t] ?? 'var(--ink2)'

export function TypeChip({ t }: { t: string }) {
  return <span className="rounded px-1.5 py-0.5 text-[12px] font-bold" style={{ color: typeTone(t), background: 'var(--panel2)' }}>{t}</span>
}

const stateParts = (c: Record<StoreState, number>) =>
  STATE_ORDER.filter((s) => c[s]).map((s) => ({ value: c[s], color: STATE_TONE[s] }))

function Tile({ n, label, tone }: { n: number | string; label: string; tone?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[92px]">
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{n}</div>
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
    </div>
  )
}

function Verified({ s }: { s: Store }) {
  if (!s.content_confirmed) return null
  const c = s.content
  return (
    <span className="rounded px-1.5 py-0.5 text-[12px] font-bold inline-flex items-center gap-1" style={{ color: 'var(--ok)', background: 'var(--panel2)' }}
          title={c ? `content-verified: ${c.sampled} object(s) sampled, ${c.confidence} confidence` : 'content-verified'}>
      <FileSearch size={11} /> verified
    </span>
  )
}

/**
 * The lock on a card. Three states, never two: a store whose encryption the hub could not
 * state gets its own mark and its reason, not the open lock and not the closed one.
 */
function EncryptionMark({ s }: { s: Store }) {
  const e = encryptionOf(s)
  if (e === 'encrypted') return <Lock size={12} aria-label="encrypted at rest" />
  if (e === 'unencrypted') return <LockOpen size={12} style={{ color: 'var(--high)' }} aria-label="not encrypted" />
  const why = encryptionReason(s) ?? ''
  return (
    <span className="inline-flex items-center" title={`Encryption not established: ${why}`}>
      <HelpCircle size={12} style={{ color: STATE_TONE.unverified }} aria-label={`encryption not established: ${why}`} />
    </span>
  )
}

// ── a store card (state-coded left border) ──────────────────────────────────────
function StoreCard({ s, org, onOpen }: { s: Store; org: boolean; onOpen: () => void }) {
  const M = nodeMeta(s.kind)
  const Icon = M.icon
  const st = stateOf(s)
  return (
    <button onClick={onOpen}
      className="text-left rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors p-3 flex flex-col gap-2"
      style={{ borderLeftWidth: 3, borderLeftColor: st === 'protected' ? 'var(--line)' : STATE_TONE[st] }}>
      <div className="flex items-start gap-2.5">
        <span className="h-8 w-8 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: M.tone }}><Icon size={15} /></span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-ink truncate">{s.label}</div>
          <div className="font-mono text-[12px] text-ink3 truncate">{s.node_id}</div>
        </div>
        {st === 'protected'
          ? <span className="shrink-0 inline-flex items-center gap-1 text-[12px] text-ink3"><ShieldCheck size={12} style={{ color: 'var(--low)' }} />no issue</span>
          : <span className="shrink-0 text-[12px] font-bold px-2 py-0.5 rounded-full" style={{ color: STATE_TONE[st], background: 'var(--panel2)' }}>{STATE_LABEL[st]}</span>}
      </div>
      <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
        {s.data_types.map((t) => <TypeChip key={t} t={t} />)}
        {isGap(s) && <span className="text-ink3 italic">data type unknown</span>}
        <Verified s={s} />
        {s.sensitivity_tier && <Chip>{s.sensitivity_tier}</Chip>}
        {org && <Chip mono>{s.account}</Chip>}
        <span className="ml-auto inline-flex items-center gap-2 text-ink3">
          {isExposed(s) && <Globe size={12} style={{ color: 'var(--crit)' }} aria-label="internet-exposed" />}
          <EncryptionMark s={s} />
          <span className="inline-flex items-center gap-1" title={`${s.reader_count} role(s) can read it`}><Users size={12} />{s.reader_count}</span>
        </span>
      </div>
    </button>
  )
}

// ── detail page ──────────────────────────────────────────────────────────────────
// Laid out as a reader asks about a store: is it a problem (one sentence), its posture
// (four tiles), what it holds and why the scan thinks so, who and what can reach it, and
// where to go next. A value the scan did not record is shown as not recorded, never as
// "no" or "yes".
const HEAD = {
  bad: { fg: 'var(--crit)', bg: 'var(--critbg)', icon: ShieldAlert },
  warn: { fg: 'var(--high)', bg: 'var(--highbg)', icon: ShieldAlert },
  ok: { fg: 'var(--low)', bg: 'var(--lowbg)', icon: ShieldCheck },
  unknown: { fg: 'var(--ink2)', bg: 'var(--panel2)', icon: HelpCircle },
} as const
const TILE_TONE = { bad: 'var(--crit)', warn: 'var(--high)', ok: 'var(--low)', unknown: 'var(--ink3)', neutral: 'var(--ink)' } as const

function Block({ title, sub, icon, children }: { title: string; sub?: string; icon?: ReactNode; children: ReactNode }) {
  return (
    <section className="rounded-xl border border-line bg-panel p-4 flex flex-col gap-3">
      <div>
        <h3 className="text-sm font-bold text-ink flex items-center gap-1.5">{icon}{title}</h3>
        {sub && <div className="text-[12px] text-ink3 mt-0.5">{sub}</div>}
      </div>
      {children}
    </section>
  )
}

function Fact({ k, children }: { k: string; children: ReactNode }) {
  return (
    <div className="grid grid-cols-[minmax(7rem,11rem)_1fr] gap-x-4 items-baseline">
      <dt className="text-[12px] font-semibold uppercase tracking-wide text-ink3">{k}</dt>
      <dd className="text-sm text-ink2 min-w-0 break-words">{children}</dd>
    </div>
  )
}

const NotRecorded = ({ what }: { what: string }) => (
  <span className="text-ink3"><HelpCircle size={12} className="inline mr-1 -mt-0.5" />Not recorded. {what}</span>
)

function Drawer({ s, onClose }: { s: Store; onClose: () => void }) {
  const M = nodeMeta(s.kind)
  const Icon = M.icon
  const head = storeHeadline(s)
  const H = HEAD[head.tone]
  const issues = storeIssues(s)
  const pub = publicOf(s)
  const enc = encryptionOf(s)
  const encReason = encryptionReason(s)
  const tiles = storeTiles(s)
  const hits = s.content?.hits ?? []
  return (
    <>
      <div className="fixed inset-0 z-40 bg-black/40" onClick={onClose} />
      <aside className="ow-fullpanel fixed inset-0 z-50 h-full w-full bg-canvas border-l border-line shadow-2xl flex flex-col" role="dialog" aria-label={s.label}>
        <div className="flex items-start gap-3 py-4 border-b border-line bg-panel">
          <span className="h-10 w-10 rounded-xl grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: M.tone }}><Icon size={19} /></span>
          <div className="min-w-0 flex-1">
            <div className="text-lg font-extrabold tracking-tight text-ink truncate">{s.label}</div>
            <div className="flex flex-wrap items-center gap-1.5 mt-1">
              <Chip>{M.label}</Chip>
              <Chip mono>{s.account}</Chip>
              {s.sensitivity_tier && <Chip>{s.sensitivity_tier}</Chip>}
            </div>
            <div className="font-mono text-[12px] text-ink3 truncate mt-1.5" title={s.node_id}>{s.node_id}</div>
          </div>
          <button onClick={onClose} aria-label="Close" className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2 shrink-0"><X size={16} /></button>
        </div>

        <div className="flex-1 overflow-y-auto py-5 flex flex-col gap-4">
          {/* the store in one sentence, from what the scan recorded */}
          <div className="rounded-xl px-4 py-3.5 flex items-start gap-3" style={{ background: H.bg }}>
            <H.icon size={20} className="shrink-0 mt-0.5" style={{ color: H.fg }} />
            <div className="min-w-0">
              <div className="text-[15px] font-bold leading-snug" style={{ color: H.fg }}>{head.text}</div>
              {issues.length > 0 ? (
                <div className="flex flex-wrap gap-1.5 mt-2">
                  {issues.map((i) => (
                    <span key={i} title={STATE_MEANING[i]} className="text-[12px] font-bold px-2 py-0.5 rounded-full" style={{ color: STATE_TONE[i], background: 'var(--panel)' }}>{STATE_LABEL[i]}</span>
                  ))}
                </div>
              ) : <div className="text-[12px] text-ink2 mt-1">{STATE_MEANING.protected}</div>}
            </div>
          </div>

          {/* posture: four tiles, a value or "not recorded" */}
          <div>
            <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-2">Posture</div>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
              {tiles.map((t) => (
                <div key={t.key} className="rounded-xl border bg-panel px-3.5 py-3"
                  style={t.tone === 'unknown' ? { borderColor: 'var(--line2)', borderStyle: 'dashed' } : { borderColor: 'var(--line)', borderLeftWidth: 3, borderLeftColor: TILE_TONE[t.tone] }}>
                  <div className="text-[12px] font-semibold uppercase tracking-wide text-ink3">{t.label}</div>
                  <div className={`mt-1 font-extrabold leading-tight ${t.tone === 'unknown' ? 'text-sm' : 'text-lg'}`} style={{ color: TILE_TONE[t.tone] }}>
                    {t.tone === 'unknown' && <HelpCircle size={13} className="inline mr-1 -mt-0.5" />}{t.value}
                  </div>
                  <div className="text-[12px] text-ink3 mt-1 leading-snug">{t.meaning}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
            <Block title="What it holds" sub="The kinds of data, and what that classification rests on" icon={<Database size={15} className="text-ink3" />}>
              <dl className="flex flex-col gap-2.5">
                <Fact k="Data types">
                  {s.data_types.length
                    ? <span className="inline-flex flex-wrap items-center gap-1.5">{s.data_types.map((t) => <TypeChip key={t} t={t} />)}<Verified s={s} /></span>
                    : <span className="text-ink3">Not known. Nothing the scan read says which kind of data is here.</span>}
                </Fact>
                <Fact k="Sensitivity">{s.sensitivity_tier ? <span className="capitalize">{s.sensitivity_tier}</span> : <span className="text-ink3">No tier is recorded.</span>}</Fact>
                <Fact k="Why it is listed">{basisText(s)}</Fact>
              </dl>
              {s.data_types.length === 0 && (
                <div className="rounded-lg px-3 py-2.5 text-[12px] text-ink2" style={{ background: 'var(--panel2)' }}>
                  <b className="text-ink">To learn what it holds:</b> enable Amazon Macie discovery for the bucket, tag the store with its data classification, or run the opt-in content sampler. Any one of them fills this in on the next scan.
                </div>
              )}
              {s.content && (
                <div>
                  <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1">Content sample</div>
                  <div className="text-[12px] text-ink3 mb-1.5">
                    The sampler read {s.content.sampled} object{s.content.sampled === 1 ? '' : 's'} inside your account ({s.content.confidence} confidence). Only the classes and counts below left it; examples are redacted.
                  </div>
                  {hits.length > 0 && (
                    <div className="rounded-lg border border-line divide-y divide-line/60">
                      {hits.map((h) => (
                        <div key={h.data_class} className="px-3 py-1.5 flex items-center gap-2 text-sm">
                          <span className="font-mono text-xs text-ink">{h.data_class}</span>
                          {h.data_type && <TypeChip t={h.data_type} />}
                          {h.example && <span className="font-mono text-[12px] text-ink3 truncate">e.g. {h.example}</span>}
                          <span className="ml-auto tabular-nums font-semibold text-ink2">{h.count}</span>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </Block>

            <Block title="Who and what can reach it" sub="Its own access settings, and the paths that end at it" icon={<Users size={15} className="text-ink3" />}>
              <dl className="flex flex-col gap-2.5">
                <Fact k="Public access">
                  {pub === 'public' ? <b style={{ color: 'var(--crit)' }}>Public. Its own settings allow access from outside the account.</b>
                    : pub === 'unknown' ? <NotRecorded what="The scan did not read this store’s public-access setting." />
                      : 'Not public.'}
                </Fact>
                <Fact k="From the internet">
                  {s.reachable_from_internet
                    ? <b style={{ color: 'var(--crit)' }}>Reachable. A ranked attack path from the internet ends here.</b>
                    : 'No ranked attack path from the internet ends here.'}
                </Fact>
                <Fact k="Encryption at rest">
                  {enc === 'unencrypted' ? <b style={{ color: 'var(--high)' }}>Not encrypted.</b>
                    : enc === 'not_established' ? <NotRecorded what={encReason ?? 'It is not established whether this store is encrypted at rest.'} />
                      : 'Encrypted.'}
                </Fact>
                <Fact k="Roles that can read it">
                  <b className="text-ink tabular-nums">{s.reader_count}</b>{' '}
                  <span className="text-ink3">{s.reader_count === 0 ? 'No role’s own policies allow the read.' : 'by their own policies. Each is a grant to verify: a bucket policy or a key policy can still refuse it.'}</span>
                </Fact>
              </dl>
            </Block>
          </div>

          <Block title="Where to go next" icon={<Network size={15} className="text-ink3" />}>
            <div className="flex flex-wrap gap-2">
              <Link to={`/explorer?scope=${encodeURIComponent(s.account)}&node=${encodeURIComponent(s.node_id)}`} onClick={onClose}
                className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-2 text-sm font-semibold text-ink2 hover:bg-panel2">
                <Network size={14} /> See it in the graph, with the roles that read it
              </Link>
              <Link to={`/findings?q=${encodeURIComponent(s.label)}`} onClick={onClose}
                className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-2 text-sm font-semibold text-ink2 hover:bg-panel2">
                <FileSearch size={14} /> Findings that name it, with their fixes
              </Link>
              {s.reachable_from_internet && (
                <Link to="/attack-paths" onClick={onClose}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-2 text-sm font-semibold text-ink2 hover:bg-panel2">
                  <Globe size={14} /> The attack paths that end here
                </Link>
              )}
            </div>
          </Block>
        </div>
      </aside>
    </>
  )
}

/**
 * The sensitive-data inventory, laid out like Cloud Assets: posture tiles and a bar, the
 * data types as a clickable list, filter chips, then a card per store grouped by kind (or a
 * tree by account), each opening a drawer.
 */
export function DataInventoryView({ stores, org, caption, unencrypted, unread }: {
  stores: Store[]; org: boolean; caption: string
  /** the hub's own count: it leaves out stores that do not report encryption */
  unencrypted: number
  /** accounts whose inventory could not be read */
  unread: { account: string; error: string }[]
}) {
  const [viewParam, setViewRaw] = useDeepLinkPanel('view')
  const view: 'list' | 'tree' = viewParam === 'tree' ? 'tree' : 'list'
  const [f, setF] = useState<StoreFilters>(NO_FILTERS)
  const [openKeys, setOpenKeys] = useState<Set<string>>(new Set())
  const [drawer, setDrawer] = useState<Store | null>(null)

  const shown = filterStores(stores, f)
  const counts = stateCounts(stores)
  const types = byDataType(stores)
  const exposed = stores.filter(isExposed).length
  const gaps = stores.filter(isGap).length
  // Stores whose encryption the hub could not state. They are in neither the hub's
  // "unencrypted" count nor an "encrypted" one, so they get a tile and a reason of their own.
  const unknownEnc = encryptionNotEstablished(stores)
  const verified = stores.filter((s) => s.content_confirmed).length
  const kinds = new Set(stores.map((s) => s.kind))
  const dirty = filtersActive(f)

  const byKind = new Map<string, Store[]>()
  for (const s of shown) byKind.set(s.kind, [...(byKind.get(s.kind) ?? []), s])
  const tree = new Map<string, Map<string, Store[]>>()
  for (const s of shown) {
    const a = tree.get(s.account) ?? new Map<string, Store[]>()
    a.set(s.kind, [...(a.get(s.kind) ?? []), s])
    tree.set(s.account, a)
  }
  const toggleKey = (k: string) => setOpenKeys((cur) => { const n = new Set(cur); if (n.has(k)) n.delete(k); else n.add(k); return n })

  const chip = (on: boolean, flip: () => void, icon: ReactNode, label: string, tone = 'var(--accent)') => (
    <button onClick={flip} aria-pressed={on}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={on ? { color: tone, background: 'var(--panel2)', borderColor: tone }
        : { color: 'var(--ink2)', background: 'var(--panel)', borderColor: 'var(--line)' }}>
      {icon}{label}
    </button>
  )

  return (
    <>
      <div className="flex items-center justify-between gap-3 mb-4 flex-wrap">
        <p className="text-ink2 text-sm">
          {caption} · {stores.length} sensitive store{stores.length === 1 ? '' : 's'} · {kinds.size} type{kinds.size === 1 ? '' : 's'} of store · {exposed} exposed · {unencrypted} unencrypted
          {unknownEnc.count > 0 && <> · {unknownEnc.count} with encryption not established</>}
        </p>
        <div className="flex items-center gap-2">
          <div className="relative">
            <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
            <input value={f.q} onChange={(e) => setF((p) => ({ ...p, q: e.target.value }))} placeholder="Search stores…"
              className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-56" />
          </div>
          <div className="flex rounded-lg border border-line overflow-hidden">
            <button onClick={() => setViewRaw(null)} className="px-3 py-1.5 text-xs font-semibold flex items-center gap-1.5" style={{ background: view === 'list' ? 'var(--accent)' : 'var(--panel)', color: view === 'list' ? '#fff' : 'var(--ink2)' }}><List size={13} /> List</button>
            <button onClick={() => setViewRaw('tree')} className="px-3 py-1.5 text-xs font-semibold flex items-center gap-1.5" style={{ background: view === 'tree' ? 'var(--accent)' : 'var(--panel)', color: view === 'tree' ? '#fff' : 'var(--ink2)' }}><Network size={13} /> Tree</button>
          </div>
        </div>
      </div>

      {unread.map((u) => (
        <div key={u.account} className="mb-3 rounded-lg px-3 py-2 text-xs" style={{ background: 'var(--medbg)', color: 'var(--med)' }}>
          The data inventory of account {u.account} could not be read, so its stores are not listed or counted here: {u.error}
        </div>
      ))}

      {/* ── summary ── */}
      <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-3 mb-4">
        <Card className="p-4">
          <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Data posture</div>
          <div className="flex flex-wrap gap-2 mb-3">
            <Tile n={stores.length} label="Sensitive stores" tone="var(--gold)" />
            <Tile n={exposed} label="Exposed" tone={exposed ? 'var(--crit)' : 'var(--low)'} />
            {/* a zero is green only when every store's encryption is established */}
            <Tile n={unencrypted} label="Unencrypted" tone={unencrypted ? 'var(--high)' : unknownEnc.count ? 'var(--ink)' : 'var(--low)'} />
            {unknownEnc.count > 0 && <Tile n={unknownEnc.count} label="Encryption not established" tone={STATE_TONE.unverified} />}
            <Tile n={gaps} label="Type unknown" tone={gaps ? 'var(--gold)' : 'var(--low)'} />
            {verified > 0 && <Tile n={verified} label="Content-verified" tone="var(--low)" />}
          </div>
          <StackBar parts={stores.length ? stateParts(counts) : [{ value: 1, color: 'var(--line)' }]} height={10} />
          <div className="flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3 mt-2">
            {STATE_ORDER.map((s) => (
              <span key={s} className="inline-flex items-center gap-1" title={STATE_MEANING[s]}>
                <i className="inline-block h-2 w-2 rounded-sm" style={{ background: STATE_TONE[s] }} /><b className="text-ink2 tabular-nums">{counts[s]}</b> {STATE_LABEL[s].toLowerCase()}
              </span>
            ))}
          </div>
          <p className="text-[12px] text-ink3 mt-2">Each store is counted once in the bar, by its worst state. A store that is both exposed and unencrypted is counted as exposed there and in both tiles.</p>
          {unknownEnc.count > 0 && (
            <p className="text-[12px] mt-2 rounded-lg px-2.5 py-1.5" style={{ background: 'var(--medbg)', color: 'var(--med)' }}>
              For {unknownEnc.count} store{unknownEnc.count === 1 ? '' : 's'} it is not established whether the data is encrypted at rest. {unknownEnc.count === 1 ? 'It is' : 'They are'} not counted as unencrypted and not counted as encrypted. {unknownEnc.reasons.join(' ')}
            </p>
          )}
        </Card>

        <Card className="p-2">
          <div className="text-xs font-bold uppercase tracking-wide text-ink3 px-2 pt-2 pb-1">Stores by regulated data type</div>
          <div className="max-h-[220px] overflow-y-auto">
            {types.length === 0 && <div className="px-2 py-3 text-sm text-ink2">No sensitive store is classified in this scope.</div>}
            {types.map((t) => {
              const active = f.type === t.type
              const flagged = t.total - t.counts.protected
              return (
                <button key={t.type} onClick={() => setF((p) => ({ ...p, type: active ? null : t.type }))} aria-pressed={active}
                  className="w-full grid grid-cols-[1fr_auto] items-center gap-x-3 px-2 py-1.5 rounded-lg hover:bg-panel2 transition-colors"
                  style={active ? { background: 'var(--panel2)', boxShadow: 'inset 2px 0 0 var(--accent)' } : undefined}>
                  <div className="min-w-0 flex items-center gap-2">
                    {t.type === 'Unknown'
                      ? <span className="text-sm font-semibold text-ink2 inline-flex items-center gap-1"><HelpCircle size={13} /> Type unknown</span>
                      : <span className="text-sm font-bold" style={{ color: typeTone(t.type) }}>{t.type}</span>}
                    <span className="text-xs text-ink3 tabular-nums">{t.total}</span>
                  </div>
                  <div className="flex items-center gap-2 w-[150px] justify-end">
                    {flagged > 0
                      ? <><div className="w-[88px]"><StackBar parts={stateParts(t.counts)} height={6} /></div>
                          <span className="text-xs font-bold tabular-nums w-7 text-right" style={{ color: t.counts.exposed ? 'var(--crit)' : t.counts.unencrypted ? 'var(--high)' : t.counts.unverified ? STATE_TONE.unverified : 'var(--gold)' }}>{flagged}</span></>
                      : <span className="text-[12px] inline-flex items-center gap-1" style={{ color: 'var(--low)' }}><ShieldCheck size={11} />no issue</span>}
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
        {chip(f.exposed, () => setF((p) => ({ ...p, exposed: !p.exposed })), <Globe size={11} />, 'Exposed', 'var(--crit)')}
        {chip(f.unencrypted, () => setF((p) => ({ ...p, unencrypted: !p.unencrypted })), <LockOpen size={11} />, 'Unencrypted', 'var(--high)')}
        {unknownEnc.count > 0 && chip(f.unverified, () => setF((p) => ({ ...p, unverified: !p.unverified })), <HelpCircle size={11} />, 'Encryption not established', STATE_TONE.unverified)}
        {chip(f.gaps, () => setF((p) => ({ ...p, gaps: !p.gaps })), <ShieldAlert size={11} />, 'Type unknown', 'var(--gold)')}
        {verified > 0 && chip(f.verified, () => setF((p) => ({ ...p, verified: !p.verified })), <FileSearch size={11} />, 'Content-verified')}
        {f.type && (
          <button onClick={() => setF((p) => ({ ...p, type: null }))} className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border" style={{ color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }}>
            {f.type === 'Unknown' ? 'Type unknown' : f.type}<X size={11} />
          </button>
        )}
        {dirty && <button onClick={() => setF(NO_FILTERS)} className="text-xs text-ink3 hover:text-ink2 ml-1">Reset</button>}
        <span className="text-xs text-ink3 ml-auto tabular-nums">{shown.length} of {stores.length}</span>
      </div>

      {/* ── body ── */}
      {stores.length === 0 ? (
        <Card><Empty icon={<Database size={26} />}>No sensitive data store is classified in this scope. A store is listed once Amazon Macie, a data-classification tag or the content sampler marks it. An unclassified store is not listed. That does not mean it holds no sensitive data.</Empty></Card>
      ) : shown.length === 0 ? (
        <Card><Empty icon={<Database size={26} />}>No stores match these filters.</Empty></Card>
      ) : view === 'list' ? (
        <div className="flex flex-col gap-5">
          {[...byKind.entries()].map(([kind, list]) => (
            <div key={kind}>
              <div className="flex items-center gap-2 mb-2">
                <span className="text-sm font-bold text-ink">{nodeMeta(kind).label}</span>
                <span className="text-xs text-ink3 tabular-nums">{list.length}</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                {list.map((s) => <StoreCard key={`${s.account}|${s.node_id}`} s={s} org={org} onOpen={() => setDrawer(s)} />)}
              </div>
            </div>
          ))}
        </div>
      ) : (
        <Card className="p-2">
          {[...tree.entries()].map(([acct, kindsOf]) => (
            <div key={acct}>
              <button onClick={() => toggleKey(acct)} className="flex items-center gap-2 px-3 py-2 w-full text-left font-mono text-sm font-bold text-ink">
                {openKeys.has(acct) ? <ChevronDown size={15} /> : <ChevronRight size={15} />} {acct}
                <span className="text-xs text-ink3 font-sans">{[...kindsOf.values()].reduce((n, l) => n + l.length, 0)}</span>
              </button>
              {openKeys.has(acct) && [...kindsOf.entries()].map(([kind, list]) => (
                <div key={kind} className="ml-5">
                  <div className="text-xs font-semibold text-ink3 px-3 py-1">{nodeMeta(kind).label} · {list.length}</div>
                  {list.map((s) => {
                    const st = stateOf(s)
                    return (
                      <button key={s.node_id} onClick={() => setDrawer(s)} className="flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-panel2 transition-colors w-full text-left">
                        <span className="min-w-0 flex-1">
                          <span className="text-sm font-semibold text-ink truncate flex items-center gap-1.5">{s.label}{s.data_types.map((t) => <TypeChip key={t} t={t} />)}</span>
                          <span className="font-mono text-[12px] text-ink3 truncate block">{s.node_id}</span>
                        </span>
                        <span className="text-[12px] font-semibold" style={{ color: st === 'protected' ? 'var(--ink3)' : STATE_TONE[st] }}>{STATE_LABEL[st]}</span>
                      </button>
                    )
                  })}
                </div>
              ))}
            </div>
          ))}
        </Card>
      )}

      {drawer && <Drawer s={drawer} onClose={() => setDrawer(null)} />}
    </>
  )
}
