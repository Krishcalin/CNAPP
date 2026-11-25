import { useState } from 'react'
import { Link } from 'react-router'
import {
  UserRoundCog, ShieldAlert, KeyRound, ChevronRight, Copy, Check, Crown,
  Waypoints, Wand2, UserRound,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty } from '../components/ui'
import { cap } from '../lib/cap'
import type { CiemView, OrgCiemView, CiemPrincipal } from '../api/types'

// ── score band → tone ─────────────────────────────────────────────────────────
function scoreTone(s: number): string {
  if (s >= 60) return 'var(--crit)'
  if (s >= 40) return 'var(--high)'
  if (s >= 20) return 'var(--gold)'
  return 'var(--ok)'
}
const SEV_TONE: Record<string, string> = {
  CRITICAL: 'var(--crit)', HIGH: 'var(--high)', MEDIUM: 'var(--gold)', LOW: 'var(--info)',
}

function Stat({ label, value, tone }: { label: string; value: string | number; tone?: string }) {
  return (
    <Card className="p-4">
      <div className="text-3xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{value}</div>
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{label}</div>
    </Card>
  )
}

function Chip({ children, tone }: { children: React.ReactNode; tone?: string }) {
  return (
    <span className="rounded px-1.5 py-0.5 text-[12px] font-bold" style={{ color: tone ?? 'var(--ink2)', background: 'var(--panel2)' }}>{children}</span>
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

// ── one principal, expandable ───────────────────────────────────────────────────
function PrincipalRow({ p }: { p: CiemPrincipal }) {
  const [open, setOpen] = useState(false)
  const Icon = p.kind === 'IAMUser' ? UserRound : KeyRound
  const stmt = p.basis === 'statements'
  const unused = p.unused_services ?? []
  const eff = cap(p.effective_services, 12)
  const policyText = p.rightsize.policy ? JSON.stringify(p.rightsize.policy, null, 2) : ''
  return (
    <div className="rounded-lg border border-line" style={{ background: 'var(--panel)' }}>
      <button onClick={() => setOpen((v) => !v)} className="w-full flex items-center gap-3 px-3 py-2.5 text-left hover:bg-panel2 transition-colors rounded-lg">
        <ChevronRight size={14} className="text-ink3 shrink-0 transition-transform" style={{ transform: open ? 'rotate(90deg)' : 'none' }} />
        <span className="h-7 w-7 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: 'var(--accent)' }}><Icon size={14} /></span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-semibold text-ink truncate flex items-center gap-1.5">
            {p.name}
            <span className="text-[11px] font-bold uppercase text-ink3">{p.kind === 'IAMUser' ? 'user' : 'role'}</span>
          </div>
          <div className="font-mono text-[12px] text-ink3 truncate">{p.arn}</div>
        </div>
        <div className="hidden sm:flex items-center gap-1.5 shrink-0">
          {p.admin && <Chip tone="var(--crit)">ADMIN</Chip>}
          {p.privesc && <Chip tone="var(--high)">PRIVESC{p.privesc_conditioned ? ' (gated)' : ''}</Chip>}
          {stmt && p.wildcard_services.length > 0 && <Chip tone="var(--gold)">{p.wildcard_services.length} wildcard</Chip>}
          {unused.length > 0 && <Chip>{unused.length} unused</Chip>}
          {!stmt && p.signals && p.signals.crown_reads > 0 && <Chip tone="var(--high)">{p.signals.crown_reads} crown</Chip>}
        </div>
        <div className="shrink-0 w-12 text-right">
          <span className="inline-block rounded-md px-2 py-0.5 text-sm font-extrabold tabular-nums" style={{ color: scoreTone(p.risk_score), background: 'var(--panel2)' }}>{p.risk_score}</span>
        </div>
      </button>

      {open && (
        <div className="px-4 pb-4 pt-1 flex flex-col gap-3 text-[14px]">
          {/* findings */}
          {p.over_privilege.length > 0 && (
            <div className="flex flex-col gap-1.5">
              {p.over_privilege.map((f) => (
                <div key={f.id} className="flex items-start gap-2">
                  <span className="mt-1.5 h-1.5 w-1.5 rounded-full shrink-0" style={{ background: SEV_TONE[f.severity] ?? 'var(--ink3)' }} />
                  <div><span className="font-semibold text-ink">{f.title}</span> <span className="text-ink3">— {f.detail}</span></div>
                </div>
              ))}
            </div>
          )}

          {stmt ? (
            <>
              {/* effective services */}
              <div>
                <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1">Effective services ({p.effective_services.length})</div>
                <div className="flex flex-wrap gap-1.5">
                  {eff.shown.map((s) => {
                    const wild = p.wildcard_services.includes(s)
                    const isUnused = unused.includes(s)
                    return (
                      <span key={s} className="rounded px-1.5 py-0.5 text-[12px] font-semibold font-mono"
                        style={{
                          color: wild ? 'var(--gold)' : isUnused ? 'var(--ink3)' : 'var(--ink2)',
                          background: 'var(--panel2)',
                          textDecoration: isUnused ? 'line-through' : 'none',
                        }}
                        title={wild ? 'granted via a wildcard action' : isUnused ? 'granted but not used in the access period' : undefined}>
                        {s}{wild ? ':*' : ''}
                      </span>
                    )
                  })}
                  {eff.note && <span className="text-[12px] text-ink3">{eff.note}</span>}
                </div>
              </div>

              {/* reach */}
              {p.reach.length > 0 && (
                <div>
                  <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1">Reaches sensitive actions</div>
                  <div className="flex flex-wrap gap-1.5">
                    {p.reach.map((a) => <span key={a} className="font-mono text-[12px] text-ink2 rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)' }}>{a}</span>)}
                  </div>
                </div>
              )}

              {/* right-sizing */}
              <div className="rounded-lg border border-line p-3" style={{ background: 'var(--panel2)' }}>
                <div className="flex items-center gap-2 mb-2 flex-wrap">
                  <Wand2 size={13} className="text-accent" />
                  <span className="text-[12px] font-bold uppercase tracking-wide text-ink2">Right-sized least-privilege policy</span>
                  {p.rightsize.reduction_pct > 0 && (
                    <span className="rounded px-1.5 py-0.5 text-[12px] font-bold" style={{ color: 'var(--ok)', background: 'var(--panel)' }}>
                      −{p.rightsize.reduction_pct}% services
                    </span>
                  )}
                  <span className="text-[12px] text-ink3">basis: {p.rightsize.basis}</span>
                  {policyText && <span className="ml-auto"><CopyBtn text={policyText} /></span>}
                </div>
                {p.rightsize.removable_services.length > 0 && (
                  <div className="text-[13px] text-ink3 mb-2">
                    Remove: {p.rightsize.removable_services.map((s) => <span key={s} className="font-mono text-ink2">{s} </span>)}
                  </div>
                )}
                {policyText
                  ? <pre className="text-[12px] font-mono text-ink2 overflow-x-auto rounded-md p-2.5 leading-relaxed" style={{ background: 'var(--panel)' }}>{policyText}</pre>
                  : <div className="text-[13px] text-ink3 italic">{p.rightsize.advice}</div>}
              </div>
            </>
          ) : (
            // graph basis — signals + advice
            <div className="flex flex-col gap-2">
              {p.signals && (
                <div className="flex flex-wrap gap-3 text-[13px] text-ink3">
                  <span className="inline-flex items-center gap-1"><Crown size={12} /> {p.signals.crown_reads} crown datastore(s)</span>
                  <span className="inline-flex items-center gap-1"><Waypoints size={12} /> {p.signals.assumable} role(s) assumable</span>
                  {p.signals.privesc_rules.length > 0 && <span className="font-mono">{p.signals.privesc_rules.join(', ')}</span>}
                </div>
              )}
              <div className="rounded-lg border border-line p-3 text-[13px] text-ink2" style={{ background: 'var(--panel2)' }}>
                <span className="font-semibold text-ink2 inline-flex items-center gap-1"><Wand2 size={12} className="text-accent" /> Recommended: </span>
                {p.rightsize.advice}
              </div>
            </div>
          )}
        </div>
      )}
    </div>
  )
}

// ── per-account ───────────────────────────────────────────────────────────────
function AccountCiem({ view }: { view: CiemView }) {
  const [q, setQ] = useState('')
  const [onlyRisky, setOnlyRisky] = useState(false)
  const c = view.counts
  const ql = q.trim().toLowerCase()
  const shown = view.principals.filter((p) => {
    if (onlyRisky && p.risk_score < 40) return false
    if (ql && !`${p.name} ${p.arn}`.toLowerCase().includes(ql)) return false
    return true
  })
  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <Stat label="Principals" value={c.principals} />
        <Stat label="Effective admin" value={c.admin} tone={c.admin ? 'var(--crit)' : 'var(--ok)'} />
        <Stat label="Can escalate" value={c.privesc} tone={c.privesc ? 'var(--high)' : 'var(--ok)'} />
        <Stat label="With unused access" value={c.with_unused} tone={c.with_unused ? 'var(--gold)' : 'var(--ok)'} />
      </div>

      {view.basis === 'graph' && (
        <Card className="p-3 text-[13px] text-ink3">
          This account's CIEM is derived from the stored attack-path graph (escalation, crown-data-read and assume signals).
          The action-level view has the effective action set, wildcard detection and a generated least-privilege policy.
          It needs the deep IAM-policy analysis that sample mode shows.
        </Card>
      )}

      <Card className="p-4">
        <div className="flex items-center gap-2 mb-3 flex-wrap">
          <div className="text-xs font-bold uppercase tracking-wide text-ink3">Principals ranked by over-privilege</div>
          <label className="ml-auto flex items-center gap-1.5 text-[12px] text-ink3 cursor-pointer">
            <input type="checkbox" checked={onlyRisky} onChange={(e) => setOnlyRisky(e.target.checked)} /> over-privileged only
          </label>
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search principals…"
            className="rounded-lg border border-line bg-panel2 px-3 py-1 text-xs text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-44" />
          {(ql || onlyRisky) && <span className="text-[12px] text-ink3 tabular-nums">{shown.length} of {view.principals.length}</span>}
        </div>
        {view.principals.length === 0
          ? <Empty icon={<KeyRound size={22} />}>No IAM principals in this account's scan.</Empty>
          : shown.length === 0
            ? <Empty icon={<KeyRound size={22} />}>No principals match.</Empty>
            : <div className="flex flex-col gap-2">{shown.map((p) => <PrincipalRow key={p.arn} p={p} />)}</div>}
      </Card>
    </div>
  )
}

// ── org roll-up ───────────────────────────────────────────────────────────────
function OrgCiem({ view }: { view: OrgCiemView }) {
  const top = cap(view.principals, 15)
  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
        <Stat label="Principals" value={view.counts.principals} />
        <Stat label="Can escalate" value={view.counts.privesc} tone={view.counts.privesc ? 'var(--high)' : 'var(--ok)'} />
        <Stat label="Over-privileged" value={view.counts.over_privileged} tone={view.counts.over_privileged ? 'var(--crit)' : 'var(--ok)'} />
      </div>

      <Card className="p-2">
        <div className="grid grid-cols-[1fr_auto_auto_auto] gap-x-4 px-3 py-2 text-[12px] font-bold uppercase tracking-wide text-ink3">
          <span>Account</span><span className="text-right">Principals</span><span className="text-right">Admin</span><span className="text-right">Privesc</span>
        </div>
        {view.accounts.map((a) => (
          <Link key={a.account} to={`/effective-access?scope=${a.account}`}
            className="grid grid-cols-[1fr_auto_auto_auto] gap-x-4 items-center px-3 py-2 rounded-lg hover:bg-panel2 transition-colors">
            <span className="font-mono text-sm text-ink truncate">{a.account}</span>
            <span className="text-sm tabular-nums text-ink2 text-right">{a.principals}</span>
            <span className="text-sm tabular-nums text-right" style={{ color: a.admin ? 'var(--crit)' : 'var(--ink3)' }}>{a.admin}</span>
            <span className="text-sm tabular-nums text-right" style={{ color: a.privesc ? 'var(--high)' : 'var(--ink3)' }}>{a.privesc}</span>
          </Link>
        ))}
      </Card>

      <Card className="p-4">
        <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3 flex items-center gap-1.5">
          <ShieldAlert size={13} /> Most over-privileged principals across the estate
        </div>
        <div className="flex flex-col gap-2">{top.shown.map((p) => <PrincipalRow key={`${p.account}:${p.arn}`} p={p} />)}</div>
        {top.note && <div className="text-[12px] text-ink3 mt-2">{top.note}</div>}
      </Card>
    </div>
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

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <UserRoundCog size={22} className="text-accent" /> Effective Access
        </h1>
        <p className="text-ink2 text-sm mt-1">
          CIEM shows each principal's <span className="font-semibold text-ink">effective permissions</span> after identity policies,
          permission boundaries and SCPs are applied together. It flags access that is too broad or unused, and recommends a
          least-privilege policy. Identity is the leading cloud attack vector, so this page ranks every role and user
          by how much standing privilege it has.
        </p>
      </div>
      {data.org ? <OrgCiem view={data.org} /> : data.acct && <AccountCiem view={data.acct} />}
    </div>
  )
}
