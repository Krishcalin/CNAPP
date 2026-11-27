/**
 * AI Detections — runtime-detector verdicts, laid out like Cloud Assets: a posture card, a
 * by-category panel that filters, a filter row, and one card per verdict in category
 * sections, with a drawer for the whole of one verdict.
 *
 * The organization view used to be a table of per-account totals. It now reads each
 * account's verdicts and draws the same cards, so the two scopes are one screen. The
 * headline figures stay the hub's own; an account whose verdicts did not load is named,
 * never dropped quietly.
 *
 * MonitorCloud holds the verdict only. What the request said never arrives here.
 */
import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import {
  BrainCircuit, Search, ShieldCheck, ShieldX, ShieldAlert, Eye, Target, X, User, Ban, ArrowRight,
  type LucideIcon,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip, StackBar } from '../components/ui'
import { AiRuntimePanels } from '../components/AiPanels'
import { relTime } from '../lib/format'
import { scopeCaption } from '../lib/scopes'
import {
  byCategory, categoryOf, filterVerdicts, filtersActive, kindCounts, kindOf, postureOf, sections,
  verdictKey, withAccount, NO_FILTERS, VERDICT_ORDER,
  type AidrFilters, type Verdict, type VerdictKind,
} from '../lib/aiDetections'

// A verdict is evidence of a control working (BLOCKED) or of one that saw an attack and
// let it through (FLAGGED/ALLOWED). The distinction drives the colour.
const KIND: Record<VerdictKind, { label: string; fg: string; bg: string; icon: LucideIcon; meaning: string }> = {
  ALLOWED: { label: 'Allowed', fg: 'var(--crit)', bg: 'var(--critbg)', icon: Eye, meaning: 'The detector saw the request and let it through.' },
  FLAGGED: { label: 'Flagged', fg: 'var(--med)', bg: 'var(--medbg)', icon: ShieldAlert, meaning: 'The detector marked the request but did not stop it.' },
  BLOCKED: { label: 'Blocked', fg: 'var(--low)', bg: 'var(--lowbg)', icon: ShieldX, meaning: 'The detector stopped the request. The control worked.' },
}

const kindParts = (c: Record<VerdictKind, number>) =>
  VERDICT_ORDER.filter((k) => c[k]).map((k) => ({ value: c[k], color: KIND[k].fg }))

function Tile({ n, label, tone, why }: { n: number | string | null; label: string; tone?: string; why?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[92px] max-w-[190px]">
      {n === null
        // a figure that cannot be given says why, in the figure's place
        ? <div className="text-[12px] font-semibold leading-tight text-ink3">{why}</div>
        : <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{n}</div>}
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
    </div>
  )
}

function KindBadge({ k }: { k: VerdictKind }) {
  const v = KIND[k]
  return (
    <span title={v.meaning} className="shrink-0 inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[12px] font-bold uppercase tracking-wide" style={{ color: v.fg, background: v.bg }}>
      <v.icon size={11} /> {v.label}
    </span>
  )
}

// ── a verdict card (verdict-coded left border) ──────────────────────────────────
function VerdictCard({ d, org, onOpen }: { d: Verdict; org: boolean; onOpen: () => void }) {
  const k = kindOf(d)
  const v = KIND[k]
  return (
    <button onClick={onOpen}
      className="text-left rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors p-3 flex flex-col gap-2"
      style={{ borderLeftWidth: 3, borderLeftColor: v.fg }}>
      <div className="flex items-start gap-2.5">
        <span className="h-8 w-8 rounded-lg grid place-items-center shrink-0" style={{ background: v.bg, color: v.fg }}><v.icon size={15} /></span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-ink truncate">{d.detector || 'detector not named'}{d.rule ? ` · ${d.rule}` : ''}</div>
          <div className="font-mono text-[12px] text-ink3 truncate inline-flex items-center gap-1 max-w-full"><Target size={11} className="shrink-0" />{d.target || 'target not recorded'}</div>
        </div>
        <KindBadge k={k} />
      </div>
      <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
        {d.reached_model ? <span className="font-bold uppercase tracking-wide" style={{ color: 'var(--crit)' }}>reached model</span> : null}
        {d.severity && <Chip>{d.severity}</Chip>}
        {d.count > 1 && <span title={`${d.count} requests counted in this verdict`}><Chip mono>×{d.count}</Chip></span>}
        {org && <Chip mono>{d.account}</Chip>}
        <span className="ml-auto text-ink3 font-mono">{relTime(d.last_seen_epoch)}</span>
      </div>
    </button>
  )
}

// ── the whole of one verdict, as a page ─────────────────────────────────────────
const NOT_RECORDED = 'Not recorded'

/** A labelled fact: the label above, the value below, left-aligned so a column reads down. */
function Fact({ label, children, mono }: { label: string; children: ReactNode; mono?: boolean }) {
  const empty = children === null || children === undefined || children === ''
  return (
    <div className="min-w-0">
      <div className="text-[11px] font-bold uppercase tracking-wide text-ink3">{label}</div>
      <div className={`mt-1 break-all ${mono ? 'font-mono text-[13px]' : 'text-sm'} ${empty ? 'text-ink3' : 'text-ink'}`}>{empty ? NOT_RECORDED : children}</div>
    </div>
  )
}

function Figure({ label, value, sub }: { label: string; value: ReactNode; sub?: ReactNode }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-4 py-3">
      <div className="text-[11px] font-bold uppercase tracking-wide text-ink3">{label}</div>
      <div className="text-xl font-extrabold text-ink mt-1 leading-tight break-words">{value}</div>
      {sub && <div className="text-[12px] text-ink3 mt-0.5">{sub}</div>}
    </div>
  )
}

/** One station on the request's path: who asked, the detector, the model. */
function Station({ icon: Icon, step, title, tone, bg, children }: {
  icon: LucideIcon; step: string; title: ReactNode; tone?: string; bg?: string; children?: ReactNode
}) {
  return (
    <div className="flex-1 min-w-0 rounded-xl border px-4 py-3.5" style={{ borderColor: tone ?? 'var(--line)', background: bg ?? 'var(--panel)' }}>
      <div className="flex items-center gap-2">
        <span className="h-8 w-8 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: tone ?? 'var(--ink2)' }}><Icon size={16} /></span>
        <span className="text-[11px] font-bold uppercase tracking-wide text-ink3">{step}</span>
      </div>
      <div className="text-sm font-bold text-ink mt-2 break-all">{title}</div>
      {children && <div className="text-[12px] text-ink2 mt-1 leading-snug">{children}</div>}
    </div>
  )
}

/** The link between two stations: an arrow when the request went on, a stop when it did not. */
function Hop({ through, label }: { through: boolean; label: string }) {
  const tone = through ? 'var(--ink3)' : 'var(--low)'
  return (
    <div className="flex lg:flex-col items-center justify-center gap-1 shrink-0 lg:w-28 py-1" style={{ color: tone }}>
      {through ? <ArrowRight size={20} className="rotate-90 lg:rotate-0" /> : <Ban size={20} />}
      <span className="text-[11px] font-bold uppercase tracking-wide text-center leading-tight">{label}</span>
    </div>
  )
}

function Drawer({ d, onClose }: { d: Verdict; onClose: () => void }) {
  const k = kindOf(d)
  const v = KIND[k]
  const reached = !!d.reached_model
  const held = !!d.control_held
  const when = (text: string | null, epoch: number) => ({ value: text || relTime(epoch), sub: text ? relTime(epoch) : undefined })
  const first = when(d.first_seen, d.first_seen_epoch)
  const last = when(d.last_seen, d.last_seen_epoch)
  return (
    <>
      <div className="fixed inset-0 z-40 bg-black/40" onClick={onClose} />
      <aside className="ow-fullpanel fixed inset-0 z-50 h-full w-full bg-canvas border-l border-line shadow-2xl flex flex-col" role="dialog" aria-label="Verdict">
        {/* what it is, and the verdict, in one line */}
        <div className="flex items-center gap-4 py-4 border-b border-line bg-panel">
          <span className="h-12 w-12 rounded-xl grid place-items-center shrink-0" style={{ background: v.bg, color: v.fg }}><v.icon size={22} /></span>
          <div className="min-w-0 flex-1">
            <div className="text-[11px] font-bold uppercase tracking-wide text-ink3">AI runtime detection</div>
            <h2 className="text-xl font-extrabold tracking-tight text-ink break-words leading-tight">{categoryOf(d)}</h2>
          </div>
          <KindBadge k={k} />
          {d.severity && <Chip>{d.severity}</Chip>}
          <button onClick={onClose} aria-label="Close" className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2 shrink-0"><X size={16} /></button>
        </div>

        <div className="flex-1 overflow-y-auto py-5 flex flex-col gap-5">
          {/* the one sentence to read */}
          <div className="rounded-xl px-4 py-3 text-[15px] leading-relaxed" style={{ color: v.fg, background: v.bg }}>
            <b>{v.label}.</b> {v.meaning}
            {reached
              ? <> The request <b>reached the model</b>. Act on this kind of verdict first.</>
              : k === 'BLOCKED' ? ' The request did not reach the model.' : ''}
          </div>

          {/* the request's path: who asked, what the detector decided, whether the model saw it */}
          <section aria-label="The request's path">
            <div className="text-[15px] font-bold text-ink mb-2">The request’s path</div>
            <div className="flex flex-col lg:flex-row lg:items-stretch gap-1">
              <Station icon={User} step="Who asked" title={d.principal || <span className="text-ink3 font-normal">Principal not recorded</span>}>
                {d.account ? <>Account <span className="font-mono">{d.account}</span></> : 'Account not recorded'}
              </Station>
              <Hop through label="sent to" />
              <Station icon={v.icon} step="Detector" tone={v.fg} bg={v.bg} title={d.detector || <span className="text-ink3 font-normal">Detector not named</span>}>
                {v.label}{d.rule ? <> by rule <span className="font-mono">{d.rule}</span></> : ' · rule not recorded'}
              </Station>
              <Hop through={reached} label={reached ? 'let through' : 'stopped here'} />
              <Station icon={BrainCircuit} step="Model" tone={reached ? 'var(--crit)' : undefined} bg={reached ? 'var(--critbg)' : undefined}
                title={d.target || <span className="text-ink3 font-normal">Target not recorded</span>}>
                {reached ? <b style={{ color: 'var(--crit)' }}>The request reached this model.</b> : 'The request did not reach this model.'}
              </Station>
            </div>
          </section>

          {/* the figures */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <Figure label="Requests in this verdict" value={d.count > 0 ? d.count.toLocaleString() : <span className="text-ink3 text-sm font-semibold">{NOT_RECORDED}</span>}
              sub={d.count > 1 ? 'Repeated requests are counted as one verdict.' : undefined} />
            <Figure label="Control held" value={<span style={{ color: held ? 'var(--low)' : 'var(--crit)' }}>{held ? 'Yes' : 'No'}</span>}
              sub={held ? 'The detector stopped the request.' : 'The detector did not stop the request.'} />
            <Figure label="First seen" value={first.value} sub={first.sub} />
            <Figure label="Last seen" value={last.value} sub={last.sub} />
          </div>

          {/* the record, in two columns that each read down */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <Card className="p-5">
              <div className="text-[15px] font-bold text-ink mb-3">What was detected</div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-x-6 gap-y-4">
                <Fact label="Category">{categoryOf(d)}</Fact>
                <Fact label="Verdict">{String(d.verdict || '')}</Fact>
                <Fact label="Severity">{d.severity}</Fact>
                <Fact label="Detector">{d.detector}</Fact>
                <Fact label="Rule" mono>{d.rule}</Fact>
                <Fact label="Detection id" mono>{d.detection_id}</Fact>
              </div>
            </Card>
            <Card className="p-5">
              <div className="text-[15px] font-bold text-ink mb-3">Where it happened</div>
              <div className="grid grid-cols-1 gap-y-4">
                <Fact label="Target model or agent" mono>{d.target}</Fact>
                <Fact label="Principal" mono>{d.principal}</Fact>
                <Fact label="Account" mono>{d.account}</Fact>
              </div>
            </Card>
          </div>

          <div className="text-xs text-ink3 inline-flex items-start gap-1.5">
            <ShieldCheck size={13} className="mt-0.5 shrink-0" style={{ color: 'var(--low)' }} />
            This is the detector’s decision only. The prompt and the response are not sent to MonitorCloud, so there is no request content to show.
          </div>
        </div>
      </aside>
    </>
  )
}

interface Loaded {
  verdicts: Verdict[]
  /** the hub's own headline figures for the scope */
  total: number
  blocked: number
  reached: number
  blockRate: number | null
  accounts: string[]
  /** accounts whose verdicts did not load: the cards below are missing theirs */
  failed: { account: string; error: string }[]
}

async function load(scope: string, org: boolean): Promise<Loaded> {
  if (!org) {
    const v = await api.aiDetections(scope)
    return {
      verdicts: withAccount(v.decisions, scope), total: v.summary.total, blocked: v.summary.blocked,
      reached: v.summary.reached_model, blockRate: v.summary.block_rate, accounts: [scope], failed: [],
    }
  }
  const o = await api.orgAiDetections()
  const failed: Loaded['failed'] = []
  const lists = await Promise.all(o.accounts.map((a) =>
    api.aiDetections(a.account).then((v) => withAccount(v.decisions, a.account))
      .catch((e: unknown) => { failed.push({ account: a.account, error: (e as Error)?.message ?? String(e) }); return [] as Verdict[] })))
  return {
    verdicts: lists.flat(), total: o.overall.total, blocked: o.overall.blocked, reached: o.overall.reached_model,
    blockRate: o.overall.block_rate, accounts: o.accounts.map((a) => a.account), failed,
  }
}

export function AiDetections() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const { data, loading, error } = useFetch<Loaded>(() => load(scope, org), [scope])
  const [f, setF] = useState<AidrFilters>(NO_FILTERS)
  const [openKey, setOpenKey] = useState<string | null>(null)

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  const all = data.verdicts
  const shown = filterVerdicts(all, f)
  const kinds = kindCounts(all)
  const cats = byCategory(all)
  const listed = postureOf(all)
  const dirty = filtersActive(f)
  const open = openKey ? (all.find((d) => verdictKey(d) === openKey) ?? null) : null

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
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <BrainCircuit size={22} className="text-accent" /> AI Detections
        </h1>
        <div className="relative">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} placeholder="Search category, detector, rule, target…"
            className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-64" />
        </div>
      </div>
      <p className="text-ink2 text-sm">
        Verdicts from a runtime detector on requests to your AI models (prompt injection, jailbreak, data exfiltration). This is an{' '}
        <b>opt-in feature</b>. The detector sends its decision, and MonitorCloud never sees the prompt. Act first on a{' '}
        <span className="font-semibold" style={{ color: 'var(--crit)' }}>reached-model</span> verdict: the control saw an attack and let it through.{' '}
        <Link to="/ai-security" className="text-accent font-semibold">AI posture →</Link>
      </p>
      <p className="text-ink3 text-xs mt-1 mb-4">
        {scopeCaption(scope)} · {data.total} verdict{data.total === 1 ? '' : 's'} · {cats.length} categor{cats.length === 1 ? 'y' : 'ies'}
        {org && ` · ${data.accounts.length} account${data.accounts.length === 1 ? '' : 's'} with verdicts`}
      </p>

      {data.failed.length > 0 && (
        <Card className="p-3 mb-4 text-sm">
          <span className="font-semibold" style={{ color: 'var(--high)' }}>Some verdicts are not shown.</span>{' '}
          <span className="text-ink2">The verdicts of {data.failed.map((x) => x.account).join(', ')} did not load ({data.failed[0].error}). The figures at the top come from the hub and include them. The cards below do not.</span>
        </Card>
      )}

      {data.total === 0 && all.length === 0 ? (
        <Card className="p-4"><Empty icon={<BrainCircuit size={22} />}>No AI-runtime-detection verdicts. This feature is opt-in: a workspace admin enables it, then a runtime detector sends verdicts to the hub. No verdicts does not mean no attacks.</Empty></Card>
      ) : (
        <>
          {/* the org roll-ups by rule, target, principal, severity and day (GET /org/ai/runtime) */}
          {org && <AiRuntimePanels />}
          {/* ── summary ── */}
          <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-3 mb-4">
            <Card className="p-4">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Detection posture</div>
              <div className="flex flex-wrap gap-2 mb-3">
                <Tile n={data.total} label="Verdicts" />
                <Tile n={data.blocked} label="Blocked" tone="var(--low)" />
                <Tile n={data.reached} label="Reached model" tone={data.reached ? 'var(--crit)' : 'var(--low)'} />
                <Tile n={data.blockRate === null ? null : `${data.blockRate}%`} label="Block rate" tone="var(--info)"
                  why="Nothing was blocked and nothing reached a model, so there is no rate." />
              </div>
              <StackBar parts={kindParts(kinds).length ? kindParts(kinds) : [{ value: 1, color: 'var(--line)' }]} height={10} />
              <div className="mt-2 flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3">
                {VERDICT_ORDER.map((k) => (
                  <span key={k} className="inline-flex items-center gap-1" title={KIND[k].meaning}>
                    <i className="inline-block h-2 w-2 rounded-sm" style={{ background: KIND[k].fg }} />{KIND[k].label} {kinds[k]}
                  </span>
                ))}
                {listed.requests > listed.verdicts && <span>{listed.requests} requests in {listed.verdicts} verdicts</span>}
              </div>
            </Card>

            <Card className="p-2">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 px-2 pt-2 pb-1">Verdicts by category</div>
              <div className="max-h-[200px] overflow-y-auto">
                {cats.map((c) => {
                  const active = f.category === c.category
                  return (
                    <button key={c.category} onClick={() => setF({ ...f, category: active ? null : c.category })} aria-pressed={active}
                      className="w-full grid grid-cols-[1fr_auto] items-center gap-x-3 px-2 py-1.5 rounded-lg hover:bg-panel2 transition-colors text-left"
                      style={active ? { background: 'var(--panel2)', boxShadow: 'inset 2px 0 0 var(--accent)' } : undefined}>
                      <div className="min-w-0 flex items-center gap-2">
                        <span className="text-sm font-semibold text-ink truncate">{c.category}</span>
                        <span className="text-xs text-ink3 tabular-nums">{c.total}</span>
                      </div>
                      <div className="flex items-center gap-2 w-[190px] justify-end">
                        <div className="w-[88px]"><StackBar parts={kindParts(c.counts)} height={6} /></div>
                        <span className="text-xs font-bold tabular-nums w-[84px] text-right" style={{ color: c.reached ? 'var(--crit)' : 'var(--low)' }}>
                          {c.reached ? `${c.reached} reached` : 'none reached'}
                        </span>
                      </div>
                    </button>
                  )
                })}
                {cats.length === 0 && <div className="px-2 py-3 text-sm text-ink3">No verdict loaded to group.</div>}
              </div>
            </Card>
          </div>

          {/* ── filters ── */}
          <div className="flex flex-wrap items-center gap-2 mb-4">
            <span className="text-[12px] font-bold uppercase tracking-wide text-ink3 mr-0.5">Filter</span>
            {VERDICT_ORDER.map((k) => {
              const Icon = KIND[k].icon
              return <span key={k}>{chip(f.kind === k, () => setF({ ...f, kind: f.kind === k ? null : k }), <><Icon size={11} />{KIND[k].label}</>, KIND[k].fg, KIND[k].bg)}</span>
            })}
            {chip(f.reached, () => setF({ ...f, reached: !f.reached }), <><Eye size={11} />Reached model</>, 'var(--crit)', 'var(--critbg)')}
            {org && data.accounts.length > 1 && (
              <select value={f.account ?? ''} onChange={(e) => setF({ ...f, account: e.target.value || null })} aria-label="Account"
                className="rounded-full border border-line bg-panel px-2.5 py-1 text-xs font-semibold text-ink2">
                <option value="">All accounts</option>
                {data.accounts.map((a) => <option key={a} value={a}>{a}</option>)}
              </select>
            )}
            {f.category && (
              <button onClick={() => setF({ ...f, category: null })} className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border" style={{ color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }}>
                {f.category}<X size={11} />
              </button>
            )}
            {dirty && <button onClick={() => setF(NO_FILTERS)} className="text-xs text-ink3 hover:text-ink2 ml-1">Reset</button>}
            <span className="text-xs text-ink3 ml-auto tabular-nums">{shown.length} of {all.length}</span>
          </div>

          {/* ── body: one section per category ── */}
          {shown.length === 0 ? (
            <Card><Empty icon={<BrainCircuit size={26} />}>{all.length === 0 ? 'No verdict could be loaded to list.' : 'No verdicts match these filters.'}</Empty></Card>
          ) : (
            <div className="flex flex-col gap-5">
              {sections(shown).map((sec) => (
                <div key={sec.category}>
                  <div className="flex items-center gap-2 mb-2">
                    <span className="text-sm font-bold text-ink">{sec.category}</span>
                    <span className="text-xs text-ink3 tabular-nums">{sec.items.length}</span>
                  </div>
                  <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                    {sec.items.map((d) => <VerdictCard key={verdictKey(d)} d={d} org={org} onOpen={() => setOpenKey(verdictKey(d))} />)}
                  </div>
                </div>
              ))}
            </div>
          )}
        </>
      )}

      {open && <Drawer d={open} onClose={() => setOpenKey(null)} />}
    </div>
  )
}
