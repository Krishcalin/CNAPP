/**
 * NIST CSF — every CSF 2.0 subcategory MonitorCloud's checks reach, mapped to the findings behind
 * it, for each AWS account, Azure tenant, GCP project and Kubernetes cluster in the workspace.
 *
 * The fold is in lib/csf.ts. This gathers each cloud's data (the AWS derived scorecard, which is
 * authoritative pass/fail/not-established, plus every scope's findings), builds the view, and
 * lays it out by the six CSF Functions with a full-screen detail panel per subcategory. It keeps
 * the product's two honesty rules visible: the share of CSF it can reach at all, and that a
 * non-AWS scope has no passed-control baseline, so an unflagged subcategory there is "not
 * established", not a pass.
 */
import { useState } from 'react'
import {
  Landmark, Search, X, ShieldAlert, XCircle, CheckCircle2, CircleDashed, ExternalLink, Cloud,
} from 'lucide-react'
import { Link } from 'react-router'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { PROVIDER_LABEL, scopeLabel, type Provider } from '../lib/scopes'
import { Card, Loader, ErrorNote, Empty, StackBar, Chip } from '../components/ui'
import { cap } from '../lib/cap'
import { useDeepLinkPanel } from '../lib/deeplink'
import { CoverageBanner } from '../components/CoverageGate'
import { sevColor } from '../lib/format'
import {
  buildCsf, CSF_FUNCTIONS, rollupStatus, type CsfStatus, type CsfSubcategory, type CsfView,
  type AwsCsfInput, type ScopeCsfInput,
} from '../lib/csf'
import type { ScopeRow } from '../api/types'

const ST: Record<CsfStatus, { label: string; color: string; bg: string; icon: typeof XCircle }> = {
  FAIL: { label: 'Failing', color: 'var(--crit)', bg: 'var(--critbg)', icon: XCircle },
  PASS: { label: 'Passing', color: 'var(--low)', bg: 'var(--lowbg)', icon: CheckCircle2 },
  NOT_ESTABLISHED: { label: 'Not established', color: 'var(--ink3)', bg: 'var(--panel2)', icon: CircleDashed },
}
const STATUS_ORDER: CsfStatus[] = ['FAIL', 'PASS', 'NOT_ESTABLISHED']
const FINDINGS_CAP = 50

function StatusPill({ status, small }: { status: CsfStatus; small?: boolean }) {
  const s = ST[status]; const Icon = s.icon
  return (
    <span className={`inline-flex items-center gap-1 rounded-full font-bold ${small ? 'px-1.5 py-0.5 text-[11px]' : 'px-2 py-0.5 text-xs'}`} style={{ color: s.color, background: s.bg }}>
      <Icon size={small ? 10 : 12} />{s.label}
    </span>
  )
}

function statusParts(c: { fail: number; pass: number; notEstablished: number }) {
  return [
    { value: c.fail, color: ST.FAIL.color },
    { value: c.pass, color: ST.PASS.color },
    { value: c.notEstablished, color: ST.NOT_ESTABLISHED.color },
  ].filter((p) => p.value > 0)
}

// ── a subcategory card ────────────────────────────────────────────────────────────
function SubCard({ s, onOpen }: { s: CsfSubcategory; onOpen: () => void }) {
  const st = ST[s.status]
  const vias = cap(s.viaNist, 4)
  return (
    <button onClick={onOpen}
      className="text-left rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors p-3 flex flex-col gap-2"
      style={{ borderLeftWidth: 3, borderLeftColor: st.color }}>
      <div className="flex items-start gap-2.5">
        <div className="min-w-0 flex-1">
          <div className="font-mono text-sm font-bold text-ink">{s.id}</div>
          <div className="text-[12px] text-ink3">{s.category}</div>
        </div>
        <StatusPill status={s.status} small />
      </div>
      <div className="flex flex-wrap items-center gap-1 text-[11px]">
        <span className="text-ink3">via</span>
        {vias.shown.map((n) => <span key={n} className="font-mono rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>{n}</span>)}
        {vias.note && <span className="text-ink3">{vias.note}</span>}
      </div>
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-1.5">
          {s.byProvider.map((p) => (
            <span key={p.provider} title={`${PROVIDER_LABEL[p.provider as Provider] ?? p.provider}: ${ST[p.status].label}`}
              className="h-2.5 w-2.5 rounded-full" style={{ background: ST[p.status].color }} />
          ))}
          <span className="text-[11px] text-ink3 ml-0.5">{s.byProvider.length} cloud{s.byProvider.length === 1 ? '' : 's'}</span>
        </div>
        {s.findings.length > 0 && <span className="text-[12px] font-semibold" style={{ color: 'var(--crit)' }}>{s.findings.length} finding{s.findings.length === 1 ? '' : 's'}</span>}
      </div>
    </button>
  )
}

// ── full-screen detail panel ──────────────────────────────────────────────────────
function SubPanel({ s, onClose }: { s: CsfSubcategory; onClose: () => void }) {
  const fn = CSF_FUNCTIONS.find((f) => f.id === s.func)
  const findings = cap(s.findings, FINDINGS_CAP)
  return (
    <>
      <div className="fixed inset-0 z-40 bg-black/40" onClick={onClose} />
      <aside className="ow-fullpanel fixed inset-0 z-50 h-full w-full bg-panel border-l border-line shadow-2xl flex flex-col" role="dialog" aria-label={s.id}>
        <div className="flex items-start gap-3 p-4 border-b border-line">
          <div className="min-w-0 flex-1">
            <div className="font-mono text-base font-bold text-ink">{s.id}</div>
            <div className="text-[12px] text-ink3">{fn ? `${fn.name} · ` : ''}{s.category}</div>
          </div>
          <StatusPill status={s.status} />
          <button onClick={onClose} className="h-7 w-7 grid place-items-center rounded-lg border border-line text-ink2 hover:bg-panel2 shrink-0"><X size={15} /></button>
        </div>

        <div className="flex-1 overflow-y-auto p-4">
          <div className="max-w-3xl mx-auto flex flex-col gap-5">
            <section>
              <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1.5">How MonitorCloud assesses this subcategory</div>
              <p className="text-sm text-ink2 leading-relaxed">{s.note}</p>
              <div className="flex flex-wrap items-center gap-1.5 mt-2.5">
                <span className="text-[12px] text-ink3 mr-0.5">NIST&nbsp;800-53 controls:</span>
                {s.viaNist.map((n) => <span key={n} className="font-mono text-[12px] rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>{n}</span>)}
                <Chip>{s.confidence} confidence</Chip>
              </div>
            </section>

            <section>
              <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-2">Status by cloud</div>
              <div className="flex flex-col gap-1.5">
                {s.byProvider.map((p) => (
                  <div key={p.provider} className="flex items-center justify-between gap-3 rounded-lg border border-line px-3 py-2">
                    <span className="text-sm font-semibold text-ink flex items-center gap-1.5"><Cloud size={13} className="text-ink3" />{PROVIDER_LABEL[p.provider as Provider] ?? p.provider}</span>
                    <span className="flex items-center gap-3">
                      {p.failingFindings > 0 && <span className="text-[12px] text-ink3">{p.failingFindings} finding{p.failingFindings === 1 ? '' : 's'}{p.scopesFailing > 0 ? ` · ${p.scopesFailing} scope${p.scopesFailing === 1 ? '' : 's'}` : ''}</span>}
                      <StatusPill status={p.status} small />
                    </span>
                  </div>
                ))}
              </div>
              {s.status === 'NOT_ESTABLISHED' && (
                <p className="text-[12px] text-ink3 mt-2">No contributing control was recorded as passed or failed in a completed scan. A non-AWS scope has no passed-control baseline, so having no finding there is not a pass.</p>
              )}
            </section>

            {s.findings.length > 0 && (
              <section>
                <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-2">Findings for this subcategory ({s.findings.length})</div>
                <div className="rounded-xl border border-line divide-y divide-line/60">
                  {findings.shown.map((f, i) => {
                    const row = (
                      <>
                        <span className="h-2 w-2 rounded-full shrink-0" style={{ background: sevColor(f.severity) }} />
                        <span className="font-mono text-sm font-semibold text-ink">{f.check_id}</span>
                        <Chip>{f.section}</Chip>
                        <span className="text-[12px] text-ink3">via {f.via}</span>
                        <span className="ml-auto text-[12px] text-ink3 truncate max-w-[220px]" title={f.label}>{PROVIDER_LABEL[f.provider as Provider] ?? f.provider} · {f.label}</span>
                      </>
                    )
                    return f.provider === 'aws'
                      ? <Link key={`${f.scope}${f.check_id}${i}`} to={`/findings?detail=${encodeURIComponent(`${f.scope}::${f.check_id}`)}`} className="flex items-center gap-2 px-3 py-2 hover:bg-panel2 transition-colors">{row}</Link>
                      : <div key={`${f.scope}${f.check_id}${i}`} className="flex items-center gap-2 px-3 py-2">{row}</div>
                  })}
                </div>
                {findings.note && <div className="text-[12px] text-ink3 mt-1.5">{findings.note}.</div>}
              </section>
            )}

            {s.sources.length > 0 && (
              <section>
                <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-2">Mapping sources</div>
                <div className="flex flex-col gap-1">
                  {s.sources.map((src) => (
                    <a key={src} href={src} target="_blank" rel="noreferrer noopener" className="text-[12px] font-mono text-accent hover:underline inline-flex items-center gap-1 break-all">{src}<ExternalLink size={11} className="shrink-0" /></a>
                  ))}
                </div>
              </section>
            )}
          </div>
        </div>
      </aside>
    </>
  )
}

// ── data gathering ────────────────────────────────────────────────────────────────
async function loadCsf(): Promise<CsfView> {
  const [scopes, edges, fw] = await Promise.all([
    api.listScopes(), api.crosswalkEdges('NIST-CSF-2'), api.complianceFrameworks(),
  ])
  const catalogSize = fw.frameworks.find((f) => f.id === 'NIST-CSF-2')?.catalog_size ?? 106
  const label = (r: ScopeRow) => scopeLabel(r, r.scope_uid)
  const unread: CsfView['unread'] = []
  const unscanned: CsfView['unscanned'] = []

  const awsRows = scopes.filter((r) => r.provider === 'aws')
  const nonAwsRows = scopes.filter((r) => r.provider !== 'aws')

  const aws = (await Promise.all(awsRows.map(async (r): Promise<AwsCsfInput | null> => {
    try {
      const [comp, findings] = await Promise.all([
        api.accountCompliance(r.scope_uid, { frameworks: ['NIST-CSF-2'] }),
        api.findings(r.scope_uid),
      ])
      return { scope: r.scope_uid, label: label(r), card: comp.derived['NIST-CSF-2'], findings }
    } catch (e) {
      const msg = (e as Error)?.message ?? String(e)
      if (/no scan results/i.test(msg)) {               // never scanned: excluded, and named
        unscanned.push({ scope: r.scope_uid, label: label(r), provider: 'aws' })
        return null
      }
      unread.push({ scope: r.scope_uid, label: label(r), provider: 'aws', error: msg })
      return null
    }
  }))).filter((x): x is AwsCsfInput => x !== null)

  const nonAws = (await Promise.all(nonAwsRows.map(async (r): Promise<ScopeCsfInput | null> => {
    try {
      const cat = await api.scopeCatalog(r.scope_uid)
      if (!cat.scanned) {
        unscanned.push({ scope: r.scope_uid, label: label(r), provider: r.provider })
        return null
      }
      return { scope: r.scope_uid, provider: r.provider, label: label(r), findings: cat.findings }
    } catch (e) {
      unread.push({ scope: r.scope_uid, label: label(r), provider: r.provider, error: (e as Error)?.message ?? String(e) })
      return null
    }
  }))).filter((x): x is ScopeCsfInput => x !== null)

  return buildCsf({ edges, catalogSize, aws, nonAws, unread, unscanned })
}

export function NistCsf() {
  const { data: v, loading, error } = useFetch<CsfView>(loadCsf, [])
  const [openId, setOpenId] = useDeepLinkPanel('csf', { replace: false })
  const [q, setQ] = useState('')
  const [funcFilter, setFuncFilter] = useState<string | null>(null)
  const [statusFilter, setStatusFilter] = useState<CsfStatus | null>(null)
  const [cloudFilter, setCloudFilter] = useState<string | null>(null)

  const head = (
    <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
      <Landmark size={22} className="text-accent" /> NIST Cybersecurity Framework 2.0
    </h1>
  )

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!v) return null

  if (v.assessedSubcats === 0 && v.unread.length === 0) {
    return (
      <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
        <div className="mb-4">{head}</div>
        <Card><Empty icon={<Landmark size={26} />}>No account or scope has a completed scan, so no control has been assessed. This does not mean the estate is clean.</Empty></Card>
      </div>
    )
  }

  const open = openId ? v.subcats.find((s) => s.id === openId) ?? null : null
  const ql = q.trim().toLowerCase()
  const subs = v.subcats.filter((s) => {
    if (funcFilter && s.func !== funcFilter) return false
    if (statusFilter && s.status !== statusFilter) return false
    if (cloudFilter && !s.byProvider.some((p) => p.provider === cloudFilter)) return false
    if (ql && !`${s.id} ${s.category} ${s.viaNist.join(' ')} ${s.note}`.toLowerCase().includes(ql)) return false
    return true
  })
  const shownFns = v.functions.filter((f) => funcFilter === null || f.id === funcFilter)
  const dirty = !!ql || !!funcFilter || !!statusFilter || !!cloudFilter

  const statusChip = (st: CsfStatus) => (
    <button key={st} onClick={() => setStatusFilter((x) => x === st ? null : st)} aria-pressed={statusFilter === st}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={statusFilter === st ? { color: ST[st].color, background: ST[st].bg, borderColor: ST[st].color } : { color: 'var(--ink2)', background: 'var(--panel)', borderColor: 'var(--line)' }}>
      <span className="h-2 w-2 rounded-full" style={{ background: ST[st].color }} />{ST[st].label}
    </button>
  )

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="flex items-start justify-between gap-4 mb-1 flex-wrap">
        {head}
        <div className="relative">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search subcategories, controls…" className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-60" />
        </div>
      </div>
      <p className="text-ink2 text-sm mb-3">
        {v.assessedSubcats} of the {v.mappedSubcats} CSF&nbsp;2.0 subcategories MonitorCloud maps have a result or a finding · {v.clouds.map((c) => `${c.scopes} ${PROVIDER_LABEL[c.provider as Provider] ?? c.provider}`).join(' · ')}
      </p>

      {/* coverage honesty: a configuration scanner reaches only part of CSF */}
      <Card className="p-3 mb-4 text-sm text-ink2 flex items-start gap-2.5">
        <ShieldAlert size={16} className="shrink-0 mt-0.5" style={{ color: 'var(--high)' }} />
        <span>
          MonitorCloud’s checks map to <b className="text-ink">{v.mappedSubcats} of the {v.catalogSize}</b> CSF&nbsp;2.0 subcategories. These are the ones linked to the NIST&nbsp;800-53 controls that its checks test. No control that those checks test is linked to the remaining {v.catalogSize - v.mappedSubcats}, so they are neither passed nor failed here. A subcategory is <b className="text-ink">Passing</b> only where a scan assessed its controls and none failed. A non-AWS scope has no passed-control baseline, so a subcategory with no finding there shows <b className="text-ink">Not established</b>, never a pass.
      </span>
      </Card>

      <CoverageBanner what="the AWS statuses" />

      {/* ── summary ── */}
      <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)] gap-3 mb-4">
        <Card className="p-4">
          <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Posture by CSF function</div>
          <div className="flex flex-col gap-2.5">
            {v.functions.map((f) => {
              const active = funcFilter === f.id
              return (
                <button key={f.id} onClick={() => setFuncFilter(active ? null : f.id)} aria-pressed={active}
                  className="text-left rounded-lg px-2 py-1.5 hover:bg-panel2 transition-colors"
                  style={active ? { background: 'var(--panel2)', boxShadow: 'inset 2px 0 0 var(--accent)' } : undefined}>
                  <div className="flex items-center justify-between gap-2 mb-1">
                    <span className="text-sm font-bold text-ink">{f.name} <span className="font-mono text-[12px] text-ink3">{f.id}</span></span>
                    <span className="text-[12px] text-ink3 tabular-nums">
                      {f.counts.fail > 0 && <span style={{ color: ST.FAIL.color }}>{f.counts.fail} failing</span>}
                      {f.counts.fail > 0 && (f.counts.pass > 0 || f.counts.notEstablished > 0) && ' · '}
                      {f.counts.pass > 0 && <span style={{ color: ST.PASS.color }}>{f.counts.pass} passing</span>}
                      {f.counts.pass > 0 && f.counts.notEstablished > 0 && ' · '}
                      {f.counts.notEstablished > 0 && <span>{f.counts.notEstablished} not established</span>}
                    </span>
                  </div>
                  <StackBar parts={statusParts(f.counts).length ? statusParts(f.counts) : [{ value: 1, color: 'var(--line)' }]} height={7} />
                  <div className="text-[12px] text-ink3 mt-1">{f.blurb}</div>
                </button>
              )
            })}
          </div>
        </Card>

        <Card className="p-4">
          <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Coverage by cloud</div>
          <div className="flex flex-col gap-2">
            {v.clouds.map((c) => {
              const subsForCloud = v.subcats.filter((s) => s.byProvider.some((p) => p.provider === c.provider))
              const fails = subsForCloud.filter((s) => s.byProvider.find((p) => p.provider === c.provider)?.status === 'FAIL').length
              const active = cloudFilter === c.provider
              const worst = rollupStatus(subsForCloud.map((s) => ({ status: s.byProvider.find((p) => p.provider === c.provider)!.status } as CsfSubcategory)))
              return (
                <button key={c.provider} onClick={() => setCloudFilter(active ? null : c.provider)} aria-pressed={active}
                  className="w-full flex items-center justify-between gap-3 rounded-lg px-2.5 py-2 hover:bg-panel2 transition-colors"
                  style={active ? { background: 'var(--panel2)', boxShadow: 'inset 2px 0 0 var(--accent)' } : undefined}>
                  <span className="text-sm font-semibold text-ink flex items-center gap-1.5"><Cloud size={13} className="text-ink3" />{PROVIDER_LABEL[c.provider as Provider] ?? c.provider}<span className="text-[12px] text-ink3">· {c.scopes} scope{c.scopes === 1 ? '' : 's'}</span></span>
                  <span className="flex items-center gap-2">
                    {fails > 0 && <span className="text-[12px] font-semibold tabular-nums" style={{ color: ST.FAIL.color }}>{fails} failing</span>}
                    <span className="h-2.5 w-2.5 rounded-full" style={{ background: ST[worst].color }} />
                  </span>
                </button>
              )
            })}
          </div>
          <div className="mt-3 pt-3 border-t border-line flex items-center gap-3 text-[12px] text-ink3">
            {STATUS_ORDER.map((st) => <span key={st} className="inline-flex items-center gap-1"><span className="h-2 w-2 rounded-sm" style={{ background: ST[st].color }} />{ST[st].label}</span>)}
          </div>
        </Card>
      </div>

      {/* ── filters ── */}
      <div className="flex flex-wrap items-center gap-2 mb-4">
        <span className="text-[12px] font-bold uppercase tracking-wide text-ink3 mr-0.5">Filter</span>
        {STATUS_ORDER.map(statusChip)}
        {cloudFilter && (
          <button onClick={() => setCloudFilter(null)} className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border" style={{ color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }}>
            {PROVIDER_LABEL[cloudFilter as Provider] ?? cloudFilter}<X size={11} />
          </button>
        )}
        {funcFilter && (
          <button onClick={() => setFuncFilter(null)} className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border" style={{ color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }}>
            {CSF_FUNCTIONS.find((f) => f.id === funcFilter)?.name ?? funcFilter}<X size={11} />
          </button>
        )}
        {dirty && <button onClick={() => { setQ(''); setFuncFilter(null); setStatusFilter(null); setCloudFilter(null) }} className="text-xs text-ink3 hover:text-ink2 ml-1">Reset</button>}
        <span className="text-xs text-ink3 ml-auto tabular-nums">{subs.length} of {v.subcats.length} subcategories</span>
      </div>

      {/* ── body: grouped by function ── */}
      {subs.length === 0 ? (
        <Card><Empty icon={<Landmark size={26} />}>No subcategory matches these filters.</Empty></Card>
      ) : (
        <div className="flex flex-col gap-6">
          {shownFns.map((f) => {
            const list = subs.filter((s) => s.func === f.id)
            if (list.length === 0) return null
            return (
              <div key={f.id} data-tour={f.id === shownFns[0].id ? 'csf-first-function' : undefined}>
                <div className="flex items-baseline gap-2 mb-2">
                  <span className="text-sm font-bold text-ink">{f.name}</span>
                  <span className="font-mono text-[12px] text-ink3">{f.id}</span>
                  <span className="text-xs text-ink3 tabular-nums">· {list.length}</span>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-3 gap-3">
                  {list.map((s) => <SubCard key={s.id} s={s} onOpen={() => setOpenId(s.id)} />)}
                </div>
              </div>
            )
          })}
        </div>
      )}

      {v.unscanned.length > 0 && (
        <Card className="p-3 mt-5 text-sm text-ink2">
          <b style={{ color: 'var(--high)' }}>Not scanned:</b> {v.unscanned.length} account{v.unscanned.length === 1 ? '' : 's'}/scope{v.unscanned.length === 1 ? '' : 's'} with no completed scan ({v.unscanned.map((u) => u.label).join(', ')}). They are not in any figure above. This does not mean they pass.
        </Card>
      )}

      {v.unread.length > 0 && (
        <Card className="p-3 mt-5 text-sm text-ink2">
          <b style={{ color: 'var(--high)' }}>Not counted:</b> {v.unread.length} account{v.unread.length === 1 ? '' : 's'}/scope{v.unread.length === 1 ? '' : 's'} whose data could not be read ({v.unread.map((u) => u.label).join(', ')}). The figures above do not include them. They are not assumed to be clean.
        </Card>
      )}

      {open && <SubPanel s={open} onClose={() => setOpenId(null)} />}
    </div>
  )
}
