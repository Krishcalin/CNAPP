import { useState } from 'react'
import { Wrench, Scissors, Star, ShieldCheck, Play, Undo2, PlusCircle, Lock,
  FileCode2, Clock, UserRound, Copy, Check, Ticket, ChevronDown } from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip, CopyField } from '../components/ui'
import { SeverityChip } from '../components/paths'
import { FindingDetail } from '../components/FindingDetail'
import { useDeepLinkPanel } from '../lib/deeplink'
import { ownerFor, slaFor, iacFor, ticketFor, type Sla } from '../lib/remediationloop'
import { remediationCoverage } from '../lib/remediationCoverage'
import { loadPathView, type PathView } from '../lib/pathset'
import { findOpen, findingKey } from '../lib/findingsView'
import type { ChokePoint, FindingCatalogEntry, Remediation as Remed } from '../api/types'

// ── the remediation-loop furniture: owner, SLA, IaC fix, filable ticket ───────
const SLA_TONE: Record<Sla['state'], { fg: string; bg: string }> = {
  policy: { fg: 'var(--ink2)', bg: 'var(--panel2)' },
  within: { fg: 'var(--low)', bg: 'var(--lowbg)' },
  due_soon: { fg: 'var(--high)', bg: 'var(--highbg)' },
  overdue: { fg: 'var(--crit)', bg: 'var(--critbg)' },
}
function SlaChip({ sla }: { sla: Sla }) {
  const t = SLA_TONE[sla.state]
  const label = sla.state === 'policy'
    ? `SLA ${sla.windowLabel}`
    : sla.state === 'overdue'
      ? `overdue ${Math.round(-sla.remainingHours! / 24)}d`
      : sla.state === 'due_soon'
        ? `due in ${Math.max(0, Math.round(sla.remainingHours! / 24))}d`
        : `${Math.round(sla.remainingHours! / 24)}d left`
  return (
    <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-bold" style={{ color: t.fg, background: t.bg }}
      title={`Remediation SLA for this severity: ${sla.windowLabel}`}>
      <Clock size={10} /> {label}
    </span>
  )
}
function OwnerChip({ e }: { e: Pick<FindingCatalogEntry, 'account' | 'section'> }) {
  const o = ownerFor(e)
  return (
    <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-semibold border border-line" style={{ color: 'var(--ink2)' }}
      title={`Owner derived from the ${o.basis}: ${o.owner}`}>
      <UserRound size={10} /> {o.team}
    </span>
  )
}
function CopyBtn({ text, label }: { text: string; label: string }) {
  const [ok, setOk] = useState(false)
  return (
    <button
      onClick={async () => { try { await navigator.clipboard.writeText(text); setOk(true); setTimeout(() => setOk(false), 1500) } catch { /* clipboard blocked */ } }}
      className="inline-flex items-center gap-1 rounded-lg border border-line px-2 py-1 text-[12px] font-semibold text-ink2 hover:bg-panel2">
      {ok ? <Check size={11} style={{ color: 'var(--low)' }} /> : <Copy size={11} />} {ok ? 'Copied' : label}
    </button>
  )
}
// Per-finding: the IaC fix + the filable ticket, expandable.
function FixPlan({ e }: { e: FindingCatalogEntry }) {
  const [open, setOpen] = useState(false)
  const iac = iacFor(e)
  const ticket = ticketFor(e)
  return (
    <div className="mt-2">
      <button onClick={() => setOpen((v) => !v)}
        className="inline-flex items-center gap-1 text-[12px] font-semibold text-accent">
        <ChevronDown size={12} className={open ? 'rotate-180 transition-transform' : 'transition-transform'} />
        {open ? 'Hide' : 'Terraform fix & ticket'}
      </button>
      {open && (
        <div className="mt-2 flex flex-col gap-2">
          <div className="flex items-center gap-2">
            <FileCode2 size={12} className="text-ink3" />
            <span className="text-[12px] font-semibold text-ink2">{iac.title}</span>
            {!iac.derived && <Chip mono>manual</Chip>}
            <span className="ml-auto"><CopyBtn text={iac.code} label="Copy HCL" /></span>
          </div>
          <pre className="rounded-lg border border-line bg-panel2 p-3 text-[12px] leading-relaxed overflow-x-auto"
            style={{ color: 'var(--ink2)' }}><code>{iac.code}</code></pre>
          <div className="flex items-center gap-2">
            <Ticket size={12} className="text-ink3" />
            <span className="text-[12px] text-ink3">File as a {ticket.system === 'jira' ? 'Jira' : 'ServiceNow'} work item — owner {ownerFor(e).team}, SLA {slaFor(e.severity).windowLabel}</span>
            <span className="ml-auto"><CopyBtn text={`${ticket.title}\n\n${ticket.body}`} label="Copy ticket" /></span>
          </div>
        </div>
      )}
    </div>
  )
}

const firstSentence = (s: string) => { const m = (s || '').match(/^.*?[.](?:\s|$)/); return m ? m[0].trim() : s }

const REM_STATUS: Record<string, { fg: string; bg: string }> = {
  proposed: { fg: 'var(--ink2)', bg: 'var(--panel2)' },
  approved: { fg: 'var(--info)', bg: 'var(--panel2)' },
  applied: { fg: 'var(--low)', bg: 'var(--lowbg)' },
  failed: { fg: 'var(--crit)', bg: 'var(--critbg)' },
  reverted: { fg: 'var(--med)', bg: 'var(--medbg)' },
  skipped: { fg: 'var(--ink3)', bg: 'var(--panel2)' },
}

// Opt-in, dry-run → approve → apply → revert, over the reversible-action allow-list.
function WriteModeLedger({ scope }: { scope: string }) {
  const [tick, setTick] = useState(0)
  const { data, loading, error } = useFetch(() => api.remediations(scope), [scope, tick])
  const [busy, setBusy] = useState<string | null>(null)
  const [msg, setMsg] = useState<string | null>(null)
  const [form, setForm] = useState<{ rid: string; actor: string; justification: string; ticket: string } | null>(null)
  const refresh = () => setTick((t) => t + 1)

  async function run(label: string, p: Promise<unknown>) {
    setBusy(label); setMsg(null)
    try { await p; refresh() } catch (e) { setMsg(e instanceof Error ? e.message : String(e)) }
    finally { setBusy(null) }
  }

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  const rows = data?.remediations ?? []
  const wired = data?.write_executor_wired

  return (
    <div className="mt-8">
      <h2 className="text-sm font-bold text-ink mb-1 flex items-center gap-1.5">
        <ShieldCheck size={15} /> Write-mode remediation ledger
        <span className="ml-1 inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide"
              style={{ color: 'var(--med)', background: 'var(--medbg)' }}>opt-in</span>
      </h2>
      <p className="text-ink2 text-xs mb-3">
        Apply a limited set of <b>reversible</b> fixes directly. This is off by default, because it goes
        beyond the read-only rule of the product. Every action is first run as a dry run. It needs an approval
        that names the approver, gives a justification and has a time limit. It runs through a separate
        scoped role, never through the read-only scanner role.
        {wired === false && <span className="text-ink3"> No write executor is configured on this hub, so approved actions are held and not applied.</span>}
      </p>

      <div className="flex items-center gap-2 mb-3">
        <button onClick={() => run('plan', api.remediationPlan(scope))}
          disabled={busy === 'plan'}
          className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-sm font-semibold text-ink2 hover:bg-panel2 disabled:opacity-50">
          <PlusCircle size={14} /> Plan remediations
        </button>
        {msg && <span className="text-xs" style={{ color: 'var(--crit)' }}>{msg}</span>}
      </div>

      {rows.length === 0 ? (
        <Card><Empty icon={<Wrench size={22} />}>No proposed remediations yet. Click Plan remediations to fill the ledger from the current findings.</Empty></Card>
      ) : (
        <div className="flex flex-col gap-2">
          {rows.map((r: Remed) => {
            const s = REM_STATUS[r.status] ?? REM_STATUS.proposed
            return (
              <Card key={r.remediation_id} className="p-4 flex flex-col gap-2">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="inline-flex items-center rounded-full px-2 py-0.5 text-[12px] font-bold uppercase tracking-wide" style={{ color: s.fg, background: s.bg }}>{r.status}</span>
                  {r.severity && <SeverityChip sev={r.severity} />}
                  <span className="font-mono text-sm font-bold text-ink">{r.check_id}</span>
                  <Chip mono>{r.fix_key}</Chip>
                  <OwnerChip e={{ account: r.account, section: r.check_id ?? '' }} />
                  {r.status !== 'applied' && r.status !== 'reverted' && (
                    <SlaChip sla={slaFor(r.severity ?? 'MEDIUM', r.proposed_epoch)} />
                  )}
                  <span className="font-mono text-[12px] text-ink3 truncate flex-1 min-w-0">{r.resource}</span>
                </div>
                {r.approver && (
                  <div className="text-[12px] text-ink3">approved by <b className="text-ink2">{r.approver}</b>{r.justification ? ` — ${r.justification}` : ''}</div>
                )}
                <div className="flex items-center gap-2">
                  {r.status === 'proposed' && (
                    <button onClick={() => setForm({ rid: r.remediation_id, actor: '', justification: '', ticket: '' })}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-line px-2.5 py-1 text-xs font-semibold text-ink2 hover:bg-panel2">
                      <Lock size={12} /> Approve…
                    </button>
                  )}
                  {r.status === 'approved' && (
                    <button onClick={() => run(r.remediation_id, api.applyRemediation(scope, r.remediation_id))}
                      disabled={busy === r.remediation_id}
                      className="inline-flex items-center gap-1.5 rounded-lg px-2.5 py-1 text-xs font-semibold disabled:opacity-50"
                      style={{ color: 'var(--crit)', background: 'var(--critbg)' }}>
                      <Play size={12} /> Apply
                    </button>
                  )}
                  {r.status === 'applied' && (
                    <button onClick={() => run(r.remediation_id, api.revertRemediation(scope, r.remediation_id))}
                      disabled={busy === r.remediation_id}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-line px-2.5 py-1 text-xs font-semibold text-ink2 hover:bg-panel2 disabled:opacity-50">
                      <Undo2 size={12} /> Revert
                    </button>
                  )}
                </div>
                {form && form.rid === r.remediation_id && (
                  <div className="rounded-lg bg-panel2 p-3 flex flex-col gap-2">
                    <div className="text-[12px] text-ink3">An approval names the approver, gives a justification (≥20 chars) and has a time limit. It is recorded in the ledger.</div>
                    <input value={form.actor} onChange={(e) => setForm({ ...form, actor: e.target.value })} placeholder="your identity (e.g. alice@corp)"
                      className="rounded-lg border border-line bg-panel px-2.5 py-1 text-xs text-ink focus:outline-none focus:border-accent" />
                    <input value={form.justification} onChange={(e) => setForm({ ...form, justification: e.target.value })} placeholder="justification (≥20 chars)"
                      className="rounded-lg border border-line bg-panel px-2.5 py-1 text-xs text-ink focus:outline-none focus:border-accent" />
                    <input value={form.ticket} onChange={(e) => setForm({ ...form, ticket: e.target.value })} placeholder="change ticket (optional)"
                      className="rounded-lg border border-line bg-panel px-2.5 py-1 text-xs text-ink focus:outline-none focus:border-accent" />
                    <div className="flex items-center gap-2">
                      <button
                        onClick={() => { const f = form; setForm(null); run(f.rid, api.approveRemediation(scope, f.rid, { actor: f.actor, justification: f.justification, expires_epoch: Math.floor(Date.now() / 1000) + 3600, ticket: f.ticket })) }}
                        className="rounded-lg px-2.5 py-1 text-xs font-semibold" style={{ color: 'var(--accent)', background: 'var(--accentdim)' }}>Approve</button>
                      <button onClick={() => setForm(null)} className="rounded-lg border border-line px-2.5 py-1 text-xs text-ink2 hover:bg-panel">Cancel</button>
                    </div>
                  </div>
                )}
              </Card>
            )
          })}
        </div>
      )}
    </div>
  )
}

function ChokeCard({ c, dataTour }: { c: ChokePoint; dataTour?: string }) {
  return (
    <Card dataTour={dataTour} className="p-4">
      <div className="flex items-center gap-2.5">
        {c.is_true_choke
          ? <Star size={16} className="shrink-0" style={{ color: 'var(--gold)' }} fill="var(--gold)" />
          : <Scissors size={16} className="text-ink3 shrink-0" />}
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-ink truncate">{c.label}</div>
          <div className="text-xs text-ink3">{c.node_kind}{c.account ? ` · ${c.account}` : ''}</div>
        </div>
        <div className="text-right shrink-0">
          <div className="font-mono text-sm font-bold text-ink tabular-nums">{c.paths_severed}/{c.total_paths}</div>
          <div className="text-[11px] text-ink3">paths cut</div>
        </div>
      </div>
      {c.remediation_hint && <p className="text-xs text-ink2 mt-2.5 leading-relaxed">{c.remediation_hint}</p>}
      {c.targets_fully_blocked?.length > 0 && (
        <div className="text-[12px] mt-1.5" style={{ color: 'var(--gold)' }}>Fully protects {c.targets_fully_blocked.length} crown-jewel target{c.targets_fully_blocked.length === 1 ? '' : 's'}</div>
      )}
    </Card>
  )
}

interface RemData { view: PathView; findings: FindingCatalogEntry[] }

export function Remediation() {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  // The choke points with the hub's own total and whether anything was scanned
  // (lib/pathset): the summary's ten were shown as the count, and an unscanned
  // organization read "nothing to remediate" (adversarial review 2026-11-22, C-12).
  const { data, loading, error } = useFetch<RemData>(
    () => Promise.all([
      loadPathView(scope, {
        orgOverview: api.orgOverview, accountSummary: api.accountSummary,
        accountPaths: api.paths, scopePaths: api.scopePaths,
      }),
      isOrg ? api.orgFindings() : api.findings(scope),
    ]).then(([view, findings]) => ({ view, findings })),
    [scope])
  // shares the ?detail codec with Findings — a finding stays open across both screens.
  const [openId, setOpenId] = useDeepLinkPanel('detail')

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  const { view, findings } = data
  const chokes = view.chokes.items
  // by account in the organization view: the same check exists once per account, and the
  // first match opened another account's finding
  const open = findOpen(findings, openId)
  const fixable = findings.filter((f) => f.remediation_cmd)
  const cover = remediationCoverage({
    scanned: view.scanned, chokes: view.chokes, paths: view.paths, findings: findings.length,
    unscanned: view.unscanned, caveats: view.caveats,
  })
  const totalCut = chokes[0] ? chokes[0].paths_severed : 0
  const totalPaths = chokes[0] ? chokes[0].total_paths : 0

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><Wrench size={22} className="text-accent" /> Remediation</h1>
        <p className="text-ink2 text-sm mt-1">{isOrg ? 'Organization' : `Account ${scope}`} · {cover.chokeCount} · {fixable.length} fixable finding{fixable.length === 1 ? '' : 's'}</p>
      </div>

      {cover.notes.length > 0 && (
        <Card className="p-3 mb-4 text-sm flex flex-col gap-1">
          {cover.notes.map((n) => <div key={n} className="text-ink2">{n}</div>)}
        </Card>
      )}

      {chokes.length > 0 && (
        <div data-tour="remediation-hero" className="rounded-2xl px-5 py-4 mb-5" style={{ background: 'var(--accentdim)' }}>
          <div className="text-lg font-bold text-accent">Fix the top {Math.min(3, chokes.length)} choke point{Math.min(3, chokes.length) === 1 ? '' : 's'} first</div>
          <div className="text-sm text-ink2 mt-0.5">Fixing the top choke point cuts {totalCut}/{totalPaths} of the critical attack paths. Start there, not with the long findings list.</div>
        </div>
      )}

      <h2 className="text-sm font-bold text-ink mb-3 flex items-center gap-1.5"><Scissors size={15} /> Fixes that cut the most paths (choke points)</h2>
      {chokes.length === 0 ? (
        <Card><Empty icon={<Scissors size={24} />}>{cover.chokesEmpty}</Empty></Card>
      ) : (
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3 mb-8">
          {chokes.map((c, i) => <ChokeCard key={i} c={c} dataTour={i === 0 ? 'choke-card-0' : undefined} />)}
        </div>
      )}

      <h2 className="text-sm font-bold text-ink mb-3 flex items-center gap-1.5"><Wrench size={15} /> Fixes by finding{fixable.length > 0 && <span className="font-normal text-ink3">· {fixable.length.toLocaleString()}</span>}</h2>
      {fixable.length === 0 ? (
        <Card><Empty>{cover.fixesEmpty}</Empty></Card>
      ) : (
        <div className="flex flex-col gap-2">
          {fixable.map((e, i) => (
            <Card key={`${e.account ?? ''}${e.check_id}${i}`} className="p-4">
              <div className="flex items-center gap-2 mb-2 flex-wrap">
                {/* the row's place in this list, so a fix can be named ("number 12") and found again */}
                <span title={`Fix ${i + 1} of ${fixable.length}`}
                  className="shrink-0 min-w-7 h-7 px-1.5 rounded-full bg-accentdim text-accent text-xs font-bold tabular-nums inline-flex items-center justify-center">
                  {i + 1}
                </span>
                <SeverityChip sev={e.severity} />
                <span className="font-mono text-sm font-bold text-ink">{e.check_id}</span>
                <span className="hidden sm:inline"><Chip>{e.section}</Chip></span>
                <OwnerChip e={e} />
                <SlaChip sla={slaFor(e.severity)} />
                {e.account && <span className="font-mono text-[12px] text-ink3 hidden lg:block">{e.account}</span>}
                <button onClick={() => setOpenId(findingKey(e, isOrg))} className="text-xs font-semibold text-accent shrink-0 ml-auto">Full remediation →</button>
              </div>
              <span className="text-xs text-ink3 block mb-2 truncate">{firstSentence(e.risk)}</span>
              <CopyField text={e.remediation_cmd} dataTour={i === 0 ? 'copy-fix' : undefined} />
              <FixPlan e={e} />
            </Card>
          ))}
        </div>
      )}

      <WriteModeLedger scope={scope} />

      {open && <FindingDetail e={open} onPath={false} onClose={() => setOpenId(null)} />}
    </div>
  )
}
