/**
 * Effective Access (CIEM) — each role and user by the standing privilege it really holds,
 * laid out like Cloud Assets: a posture summary with a bar, a breakdown panel that filters
 * (accounts in the organization view, roles and users in an account), filter chips, a card
 * per principal grouped by its worst state, and a full-screen detail page.
 *
 * The hub works out the access (engine/aws_ciem); lib/ciem.ts sorts and words it. One thing
 * is kept visible throughout: on the `graph` basis only the attack-path graph was available,
 * so wildcard and unused access were not analysed and are never shown as zero.
 */
import { useMemo, useState, type ReactNode } from 'react'
import {
  UserRoundCog, ShieldAlert, ShieldCheck, KeyRound, Copy, Check, Crown, Waypoints, Wand2,
  UserRound, Search, X, HelpCircle, TriangleAlert, Network,
} from 'lucide-react'
import { Link } from 'react-router'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, StackBar, Chip } from '../components/ui'
import { cap } from '../lib/cap'
import { unscannedAccountsNote } from '../lib/orgdata'
import { useDeepLinkPanel } from '../lib/deeplink'
import {
  analysed, filterPrincipals, filtersActive, overPrivileged, principalHeadline, principalTiles, stateCounts,
  stateOf, NO_FILTERS, STATE_LABEL, STATE_MEANING, STATE_ORDER, STATE_SHORT, STATE_TONE,
  type AccessState, type CiemFilters,
} from '../lib/ciem'
import type { CiemView, OrgCiemView, CiemPrincipal } from '../api/types'

const SEV_TONE: Record<string, string> = {
  CRITICAL: 'var(--crit)', HIGH: 'var(--high)', MEDIUM: 'var(--gold)', LOW: 'var(--info)',
}
function scoreTone(s: number): string {
  if (s >= 60) return 'var(--crit)'
  if (s >= 40) return 'var(--high)'
  if (s >= 20) return 'var(--gold)'
  return 'var(--ink3)'
}
const keyOf = (p: CiemPrincipal) => `${p.account ?? ''}|${p.arn}`
const stateParts = (c: Record<AccessState, number>) =>
  STATE_ORDER.filter((s) => c[s]).map((s) => ({ value: c[s], color: STATE_TONE[s] }))

function Tile({ n, label, tone }: { n: number | string; label: string; tone?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[104px]">
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{n}</div>
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
    </div>
  )
}

function CopyBtn({ text }: { text: string }) {
  const [ok, setOk] = useState(false)
  return (
    <button
      onClick={async () => { try { await navigator.clipboard.writeText(text); setOk(true); setTimeout(() => setOk(false), 1500) } catch { /* clipboard blocked */ } }}
      className="shrink-0 inline-flex items-center gap-1 rounded-md px-2 py-1 text-[12px] font-semibold hover:bg-panel text-ink3 hover:text-ink border border-line">
      {ok ? <><Check size={12} style={{ color: 'var(--ok)' }} /> copied</> : <><Copy size={12} /> copy policy</>}
    </button>
  )
}

// ── a principal card (state-coded left border) ──────────────────────────────────
function PrincipalCard({ p, org, onOpen }: { p: CiemPrincipal; org: boolean; onOpen: () => void }) {
  const Icon = p.kind === 'IAMUser' ? UserRound : KeyRound
  const st = stateOf(p)
  const unused = p.unused_services ?? []
  return (
    <button onClick={onOpen}
      className="text-left rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors p-3 flex flex-col gap-2"
      style={{ borderLeftWidth: 3, borderLeftColor: st === 'none' ? 'var(--line)' : STATE_TONE[st] }}>
      <div className="flex items-start gap-2.5">
        <span className="h-8 w-8 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: 'var(--accent)' }}><Icon size={15} /></span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-ink truncate">{p.name}</div>
          <div className="font-mono text-[12px] text-ink3 truncate">{p.arn}</div>
        </div>
        <span title="Risk score out of 100" className="shrink-0 rounded-full px-2 py-0.5 text-xs font-extrabold tabular-nums" style={{ color: scoreTone(p.risk_score), background: 'var(--panel2)' }}>{p.risk_score}</span>
      </div>
      <div className="flex flex-wrap items-center gap-1.5 text-[12px]">
        {st === 'none'
          ? <span className="text-ink3">{analysed(p) ? 'nothing flagged' : 'no escalation found · permissions not analysed'}</span>
          : <span className="font-bold px-2 py-0.5 rounded-full" style={{ color: STATE_TONE[st], background: 'var(--panel2)' }} title={STATE_MEANING[st]}>{STATE_SHORT[st]}</span>}
        <Chip>{p.kind === 'IAMUser' ? 'user' : 'role'}</Chip>
        {org && p.account && <Chip mono>{p.account}</Chip>}
        <span className="ml-auto inline-flex items-center gap-2 text-ink3">
          {analysed(p) && p.wildcard_services.length > 0 && <span title="services granted by a wildcard">{p.wildcard_services.length} wildcard</span>}
          {unused.length > 0 && <span title="granted services it did not use">{unused.length} unused</span>}
          {!analysed(p) && p.signals && p.signals.crown_reads > 0 && <span className="inline-flex items-center gap-1" title="crown-jewel stores it can read"><Crown size={12} />{p.signals.crown_reads}</span>}
        </span>
      </div>
    </button>
  )
}

// ── the detail page ───────────────────────────────────────────────────────────────
const HEAD = {
  bad: { fg: 'var(--crit)', bg: 'var(--critbg)', icon: ShieldAlert },
  warn: { fg: 'var(--high)', bg: 'var(--highbg)', icon: TriangleAlert },
  ok: { fg: 'var(--low)', bg: 'var(--lowbg)', icon: ShieldCheck },
  unknown: { fg: 'var(--ink2)', bg: 'var(--panel2)', icon: HelpCircle },
} as const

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

function Panel({ p, onClose }: { p: CiemPrincipal; onClose: () => void }) {
  const Icon = p.kind === 'IAMUser' ? UserRound : KeyRound
  const head = principalHeadline(p)
  const H = HEAD[head.tone]
  const tiles = principalTiles(p)
  const stmt = analysed(p)
  const unused = p.unused_services ?? []
  const eff = cap(p.effective_services, 40)
  const policyText = p.rightsize.policy ? JSON.stringify(p.rightsize.policy, null, 2) : ''
  return (
    <>
      <div className="fixed inset-0 z-40 bg-black/40" onClick={onClose} />
      <aside className="ow-fullpanel fixed inset-0 z-50 h-full w-full bg-canvas border-l border-line shadow-2xl flex flex-col" role="dialog" aria-label={p.name}>
        <div className="flex items-start gap-3 py-4 border-b border-line bg-panel">
          <span className="h-10 w-10 rounded-xl grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: 'var(--accent)' }}><Icon size={19} /></span>
          <div className="min-w-0 flex-1">
            <div className="text-lg font-extrabold tracking-tight text-ink truncate">{p.name}</div>
            <div className="flex flex-wrap items-center gap-1.5 mt-1">
              <Chip>{p.kind === 'IAMUser' ? 'IAM user' : 'IAM role'}</Chip>
              {p.account && <Chip mono>{p.account}</Chip>}
            </div>
            <div className="font-mono text-[12px] text-ink3 truncate mt-1.5" title={p.arn}>{p.arn}</div>
          </div>
          <button onClick={onClose} aria-label="Close" className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2 shrink-0"><X size={16} /></button>
        </div>

        <div className="flex-1 overflow-y-auto py-5 flex flex-col gap-4">
          <div className="rounded-xl px-4 py-3.5 flex items-start gap-3" style={{ background: H.bg }}>
            <H.icon size={20} className="shrink-0 mt-0.5" style={{ color: H.fg }} />
            <div className="min-w-0">
              <div className="text-[15px] font-bold leading-snug" style={{ color: H.fg }}>{head.text}</div>
              <div className="text-[12px] text-ink2 mt-1">
                {stmt ? 'Worked out from its policy statements, permission boundary and the organization’s SCPs together.'
                  : 'Worked out from the stored attack-path graph only: escalation, crown-data reads and assumable roles.'}
              </div>
            </div>
          </div>

          <div>
            <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-2">Standing access</div>
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5">
              {tiles.map((t) => (
                <div key={t.key} className="rounded-xl border bg-panel px-3.5 py-3"
                  style={t.known ? { borderColor: 'var(--line)', borderLeftWidth: 3, borderLeftColor: t.key === 'score' ? scoreTone(p.risk_score) : 'var(--line2)' } : { borderColor: 'var(--line2)', borderStyle: 'dashed' }}>
                  <div className="text-[12px] font-semibold uppercase tracking-wide text-ink3">{t.label}</div>
                  <div className={`mt-1 font-extrabold leading-tight tabular-nums ${t.known ? 'text-2xl' : 'text-sm'}`} style={{ color: !t.known ? 'var(--ink3)' : t.key === 'score' ? scoreTone(p.risk_score) : 'var(--ink)' }}>
                    {!t.known && <HelpCircle size={13} className="inline mr-1 -mt-0.5" />}{t.value}
                  </div>
                  <div className="text-[12px] text-ink3 mt-1 leading-snug">{t.meaning}</div>
                </div>
              ))}
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
            <Block title="What was flagged" sub="Each item is a finding on this principal, worst first" icon={<ShieldAlert size={15} className="text-ink3" />}>
              {p.over_privilege.length > 0 ? (
                <div className="flex flex-col gap-2">
                  {p.over_privilege.map((f) => (
                    <div key={f.id} className="rounded-lg border border-line px-3 py-2.5" style={{ borderLeftWidth: 3, borderLeftColor: SEV_TONE[f.severity] ?? 'var(--line)' }}>
                      <div className="text-sm font-semibold text-ink">{f.title}</div>
                      <div className="text-[12px] text-ink2 mt-0.5">{f.detail}</div>
                    </div>
                  ))}
                </div>
              ) : <div className="text-sm text-ink3">{stmt ? 'Nothing was flagged on this principal.' : 'No escalation, crown-data read or assumable role was flagged. Its individual permissions were not analysed.'}</div>}
              {!stmt && p.signals && (
                <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
                  <dt className="text-ink3 inline-flex items-center gap-1"><Crown size={12} /> Crown-jewel stores it can read</dt><dd className="font-semibold text-ink tabular-nums">{p.signals.crown_reads}</dd>
                  <dt className="text-ink3 inline-flex items-center gap-1"><Waypoints size={12} /> Roles it can assume</dt><dd className="font-semibold text-ink tabular-nums">{p.signals.assumable}</dd>
                  {p.signals.privesc_rules.length > 0 && <><dt className="text-ink3">Escalation rules</dt><dd className="font-mono text-[12px] text-ink2">{p.signals.privesc_rules.join(', ')}</dd></>}
                </dl>
              )}
            </Block>

            <Block title="What it can use" sub={stmt ? 'Services left after boundaries and SCPs, and the sensitive actions among them' : 'Needs the action-level analysis, which this scan did not have'} icon={<KeyRound size={15} className="text-ink3" />}>
              {stmt ? (
                <>
                  <div>
                    <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1.5">Effective services · {p.effective_services.length}</div>
                    {p.effective_services.length === 0 ? <div className="text-sm text-ink3">None.</div> : (
                      <div className="flex flex-wrap gap-1.5">
                        {eff.shown.map((s) => {
                          const wild = p.wildcard_services.includes(s)
                          const isUnused = unused.includes(s)
                          return (
                            <span key={s} className="rounded px-1.5 py-0.5 text-[12px] font-semibold font-mono"
                              style={{ color: wild ? 'var(--gold)' : isUnused ? 'var(--ink3)' : 'var(--ink2)', background: 'var(--panel2)', textDecoration: isUnused ? 'line-through' : 'none' }}
                              title={wild ? 'granted through a wildcard action' : isUnused ? 'granted, and not used in the access window' : undefined}>
                              {s}{wild ? ':*' : ''}
                            </span>
                          )
                        })}
                        {eff.note && <span className="text-[12px] text-ink3 self-center">{eff.note}</span>}
                      </div>
                    )}
                    <div className="text-[12px] text-ink3 mt-1.5">Gold with <span className="font-mono">:*</span> is a wildcard grant. Struck through is granted and unused.</div>
                  </div>
                  {p.reach.length > 0 && (
                    <div>
                      <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1.5">Sensitive actions it reaches · {p.reach.length}</div>
                      <div className="flex flex-wrap gap-1.5">
                        {p.reach.map((a) => <span key={a} className="font-mono text-[12px] text-ink2 rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)' }}>{a}</span>)}
                      </div>
                    </div>
                  )}
                </>
              ) : (
                <div className="text-sm text-ink3">The effective action set, wildcard grants and unused services come from analysing the principal’s policy statements. This hub had only the stored graph for this account, so they are not shown rather than shown as empty.</div>
              )}
            </Block>
          </div>

          <Block title="Recommended least-privilege change" icon={<Wand2 size={15} className="text-accent" />}
            sub={`Basis: ${p.rightsize.basis}`}>
            {p.rightsize.reduction_pct > 0 && (
              <div className="text-sm text-ink2">Removes <b className="text-ink">{p.rightsize.reduction_pct}%</b> of the services it is granted.</div>
            )}
            {p.rightsize.removable_services.length > 0 && (
              <div>
                <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1.5">Services to remove</div>
                <div className="flex flex-wrap gap-1.5">
                  {p.rightsize.removable_services.map((s) => <span key={s} className="font-mono text-[12px] rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>{s}</span>)}
                </div>
              </div>
            )}
            {policyText ? (
              <div>
                <div className="flex items-center justify-between gap-2 mb-1.5">
                  <span className="text-[12px] font-bold uppercase tracking-wide text-ink3">Policy to replace it with</span>
                  <CopyBtn text={policyText} />
                </div>
                <pre className="text-[12px] font-mono text-ink2 overflow-x-auto rounded-lg p-3 leading-relaxed" style={{ background: 'var(--panel2)' }}>{policyText}</pre>
                <div className="text-[12px] text-ink3 mt-1.5">MonitorCloud generates this policy and applies nothing. Review it before you use it.</div>
              </div>
            ) : <div className="text-sm text-ink2">{p.rightsize.advice || 'No policy was generated for this principal.'}</div>}
          </Block>

          <div className="flex flex-wrap gap-2">
            {p.account && (
              <Link to={`/explorer?scope=${encodeURIComponent(p.account)}&node=${encodeURIComponent(p.arn)}`} onClick={onClose}
                className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-panel px-3 py-2 text-sm font-semibold text-ink2 hover:bg-panel2">
                <Network size={14} /> See it in the graph
              </Link>
            )}
            <Link to="/attack-paths" onClick={onClose}
              className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-panel px-3 py-2 text-sm font-semibold text-ink2 hover:bg-panel2">
              <Waypoints size={14} /> Attack paths
            </Link>
          </div>
        </div>
      </aside>
    </>
  )
}

interface CiemData { org: OrgCiemView | null; acct: CiemView | null }

export function Ciem() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const { data, loading, error } = useFetch<CiemData>(
    (): Promise<CiemData> => org
      ? api.orgCiem().then((d) => ({ org: d, acct: null }))
      : api.ciem(scope).then((d) => ({ org: null, acct: d })),
    [scope])
  const [f, setF] = useState<CiemFilters>(NO_FILTERS)
  const [openKey, setOpenKey] = useDeepLinkPanel('principal', { replace: false })

  const all = useMemo<CiemPrincipal[]>(() => {
    if (!data) return []
    return data.org ? data.org.principals : (data.acct?.principals ?? []).map((p) => ({ ...p, account: p.account || scope }))
  }, [data, scope])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  const basis = data.org?.basis ?? data.acct?.basis ?? 'graph'
  const counts = stateCounts(all)
  const shown = filterPrincipals(all, f)
  const dirty = filtersActive(f)
  const risky = all.filter(overPrivileged).length
  const withUnused = all.filter((p) => (p.unused_services ?? []).length > 0).length
  const open = openKey ? all.find((p) => keyOf(p) === openKey) ?? null : null
  const roles = all.filter((p) => p.kind === 'IAMRole')
  const users = all.filter((p) => p.kind === 'IAMUser')

  const groups = new Map<AccessState, CiemPrincipal[]>()
  for (const p of shown) groups.set(stateOf(p), [...(groups.get(stateOf(p)) ?? []), p])

  const chip = (on: boolean, flip: () => void, label: ReactNode, tone = 'var(--accent)') => (
    <button onClick={flip} aria-pressed={on}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={on ? { color: tone, background: 'var(--panel2)', borderColor: tone } : { color: 'var(--ink2)', background: 'var(--panel)', borderColor: 'var(--line)' }}>
      {label}
    </button>
  )
  const breakdownRow = (key: string, label: ReactNode, list: CiemPrincipal[], active: boolean, onClick: () => void, total?: number) => {
    const c = stateCounts(list)
    const flagged = list.length - c.none
    return (
      <button key={key} onClick={onClick} aria-pressed={active}
        className="w-full grid grid-cols-[1fr_auto] items-center gap-x-3 px-2 py-1.5 rounded-lg hover:bg-panel2 transition-colors"
        style={active ? { background: 'var(--panel2)', boxShadow: 'inset 2px 0 0 var(--accent)' } : undefined}>
        <div className="min-w-0 flex items-center gap-2">
          <span className="text-sm font-semibold text-ink truncate">{label}</span>
          <span className="text-xs text-ink3 tabular-nums">{(total ?? list.length).toLocaleString()}</span>
        </div>
        <div className="flex items-center gap-2 w-[170px] justify-end">
          {flagged > 0
            ? <><div className="w-[96px]"><StackBar parts={stateParts({ ...c, none: 0 })} height={6} /></div>
              <span className="text-xs font-bold tabular-nums w-7 text-right" style={{ color: STATE_TONE[STATE_ORDER.find((s) => c[s] > 0) ?? 'none'] }}>{flagged}</span></>
            : <span className="text-[12px] text-ink3">{(total ?? list.length) === 0 ? 'no principal in the scan' : 'nothing flagged'}</span>}
        </div>
      </button>
    )
  }

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="flex items-start justify-between gap-4 mb-1 flex-wrap">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><UserRoundCog size={22} className="text-accent" /> Effective Access</h1>
        <div className="relative">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={f.q} onChange={(e) => setF((p) => ({ ...p, q: e.target.value }))} placeholder="Search roles and users…"
            className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-60" />
        </div>
      </div>
      <p className={`text-ink2 text-sm ${data.org ? 'mb-1' : 'mb-4'}`}>
        {org ? 'Scanned AWS accounts in view' : `Account ${scope}`} · {all.length.toLocaleString()} role{all.length === 1 ? '' : 's'} and user{all.length === 1 ? '' : 's'} · {counts.admin} effective admin · {counts.escalate + counts.gated} can escalate · {risky} over-privileged
      </p>
      {data.org && (
        <p className="text-ink3 text-xs mb-4">
          {unscannedAccountsNote(data.org, 'these principals')}
          {(data.org.accounts_without_graph_total ?? 0) > 0 && ` ${data.org.accounts_without_graph_total} more ${data.org.accounts_without_graph_total === 1 ? 'account has a scan that' : 'accounts have scans that'} stored no resource graph, so ${data.org.accounts_without_graph_total === 1 ? 'its' : 'their'} principals are not here either: ${(data.org.accounts_without_graph ?? []).join(', ')}.`}
        </p>
      )}

      {basis === 'graph' && all.length > 0 && (
        <Card className="p-3 mb-4 text-sm text-ink2 flex items-start gap-2.5">
          <HelpCircle size={16} className="shrink-0 mt-0.5 text-ink3" />
          <span><b className="text-ink">Worked out from the attack-path graph.</b> Escalation, crown-data reads and assumable roles are shown. Wildcard grants, unused services and a generated least-privilege policy need each principal’s policy statements, which this view did not have, so they are marked not analysed rather than shown as none.</span>
        </Card>
      )}

      {/* ── summary ── */}
      <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-3 mb-4">
        <Card className="p-4">
          <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Standing privilege</div>
          <div className="flex flex-wrap gap-2 mb-3">
            <Tile n={all.length} label="Principals" />
            <Tile n={counts.admin} label="Effective admin" tone={counts.admin ? 'var(--crit)' : undefined} />
            <Tile n={counts.escalate + counts.gated} label="Can escalate" tone={counts.escalate + counts.gated ? 'var(--high)' : undefined} />
            <Tile n={risky} label="Over-privileged" tone={risky ? 'var(--high)' : undefined} />
            {basis === 'statements' && <Tile n={withUnused} label="With unused access" tone={withUnused ? 'var(--info)' : undefined} />}
          </div>
          <StackBar parts={stateParts(counts).length ? stateParts(counts) : [{ value: 1, color: 'var(--line)' }]} height={10} />
          <div className="flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3 mt-2">
            {STATE_ORDER.filter((s) => counts[s] > 0).map((s) => (
              <span key={s} className="inline-flex items-center gap-1" title={STATE_MEANING[s]}>
                <i className="inline-block h-2 w-2 rounded-sm" style={{ background: STATE_TONE[s] }} /><b className="text-ink2 tabular-nums">{counts[s]}</b> {STATE_SHORT[s].toLowerCase()}
              </span>
            ))}
          </div>
          <p className="text-[12px] text-ink3 mt-2">Each principal is counted once in the bar, by its worst state. Over-privileged is a risk score of 40 or more.</p>
        </Card>

        <Card className="p-2">
          <div className="text-xs font-bold uppercase tracking-wide text-ink3 px-2 pt-2 pb-1">{data.org ? 'By account' : 'By kind'}</div>
          <div className="max-h-[230px] overflow-y-auto">
            {data.org
              ? data.org.accounts.map((a) => breakdownRow(a.account, <span className="font-mono">{a.account}</span>,
                all.filter((p) => p.account === a.account), f.account === a.account,
                () => setF((p) => ({ ...p, account: p.account === a.account ? null : a.account })), a.principals))
              : <>
                {breakdownRow('IAMRole', 'Roles', roles, f.kind === 'IAMRole', () => setF((p) => ({ ...p, kind: p.kind === 'IAMRole' ? null : 'IAMRole' })))}
                {breakdownRow('IAMUser', 'Users', users, f.kind === 'IAMUser', () => setF((p) => ({ ...p, kind: p.kind === 'IAMUser' ? null : 'IAMUser' })))}
              </>}
          </div>
        </Card>
      </div>

      {/* ── filters ── */}
      <div className="flex flex-wrap items-center gap-2 mb-4">
        <span className="text-[12px] font-bold uppercase tracking-wide text-ink3 mr-0.5">Filter</span>
        {STATE_ORDER.filter((s) => s !== 'none' && counts[s] > 0).map((s) =>
          <span key={s}>{chip(f.state === s, () => setF((p) => ({ ...p, state: p.state === s ? null : s })), STATE_SHORT[s], STATE_TONE[s])}</span>)}
        {chip(f.risky, () => setF((p) => ({ ...p, risky: !p.risky })), 'Over-privileged', 'var(--high)')}
        {data.org && <>
          {chip(f.kind === 'IAMRole', () => setF((p) => ({ ...p, kind: p.kind === 'IAMRole' ? null : 'IAMRole' })), 'Roles')}
          {chip(f.kind === 'IAMUser', () => setF((p) => ({ ...p, kind: p.kind === 'IAMUser' ? null : 'IAMUser' })), 'Users')}
        </>}
        {f.account && (
          <button onClick={() => setF((p) => ({ ...p, account: null }))} className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border font-mono" style={{ color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }}>
            {f.account}<X size={11} />
          </button>
        )}
        {dirty && <button onClick={() => setF(NO_FILTERS)} className="text-xs text-ink3 hover:text-ink2 ml-1">Reset</button>}
        <span className="text-xs text-ink3 ml-auto tabular-nums">{shown.length.toLocaleString()} of {all.length.toLocaleString()}</span>
      </div>

      {/* ── body: grouped by state ── */}
      {all.length === 0 ? (
        <Card><Empty icon={<KeyRound size={26} />}>No role or user is in {org ? 'any scanned account’s' : 'this account’s'} scan. That is what an account no scan has reached looks like, not an account with no identities.</Empty></Card>
      ) : shown.length === 0 ? (
        <Card><Empty icon={<KeyRound size={26} />}>No role or user matches these filters.</Empty></Card>
      ) : (
        <div className="flex flex-col gap-5">
          {STATE_ORDER.filter((s) => groups.has(s)).map((s, i) => (
            <div key={s} data-tour={i === 0 ? 'ciem-first-group' : undefined}>
              <div className="flex items-baseline gap-2 mb-2">
                <i className="inline-block h-2 w-2 rounded-sm self-center" style={{ background: STATE_TONE[s] }} />
                <span className="text-sm font-bold text-ink">{STATE_LABEL[s]}</span>
                <span className="text-xs text-ink3 tabular-nums">{groups.get(s)!.length}</span>
                <span className="text-[12px] text-ink3 hidden md:inline">· {STATE_MEANING[s]}</span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                {groups.get(s)!.map((p) => <PrincipalCard key={keyOf(p)} p={p} org={org} onOpen={() => setOpenKey(keyOf(p))} />)}
              </div>
            </div>
          ))}
        </div>
      )}

      {open && <Panel p={open} onClose={() => setOpenKey(null)} />}
    </div>
  )
}
