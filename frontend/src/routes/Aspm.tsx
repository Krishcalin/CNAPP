/**
 * ASPM — code findings traced from commit to image to running workload (P1.8 / P1.10).
 *
 * Every SAST, IaC and secrets finding a pipeline posted is placed on the chain
 *   commit the pipeline scanned -> build attestation naming that commit -> image digest
 *   -> workload the latest scan saw running it -> on an attack path or not
 * and ranked by where the chain ends. The hub decides all of it (engine/cnapp_aspm); this
 * screen keeps the hub's order and its honesty:
 *
 *  * every tier shows its BASIS (verified attestation, UNVERIFIED attestation, none);
 *  * "provenance unknown" is never presented as "not running", and ranks above it;
 *  * a withheld figure shows its reason in place of the number, never a dash;
 *  * the KRA table gives NOT ESTABLISHED a column of its own;
 *  * every list the hub capped says so.
 *
 * AWS accounts and the organisation only: code findings are posted per AWS account, so
 * under another cloud's scope the shell's ScopeGate explains instead of a request that
 * would read as "nothing here".
 */
import { useMemo, useState } from 'react'
import {
  GitBranch, ShieldQuestion, ShieldCheck, ShieldAlert, Clock, Boxes, KeyRound, RotateCcw,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Chip, Empty, ErrorNote, Loader, SevDot } from '../components/ui'
import { cap, capNote, serverCapNote } from '../lib/cap'
import { scopeCaption } from '../lib/scopes'
import type { AspmFinding, AspmTier, AspmView } from '../api/types'
import {
  TIER_ORDER, TIER_LABEL, TIER_TONE, TIER_MEANING, BASIS_LABEL, basis, filterFindings,
  kraCells, kraValue, days, short, NO_REPO,
} from '../lib/aspm'

const when = (e: number | null | undefined, none: string) =>
  e ? new Date(e * 1000).toISOString().replace('T', ' ').replace(/:\d\d\.\d+Z$/, ' UTC') : none

function TierTile({ t, active, onClick }: { t: AspmView['tiers'][number]; active: boolean; onClick: () => void }) {
  const tone = TIER_TONE[t.tier]
  return (
    <button onClick={onClick}
      className={`text-left rounded-2xl border bg-panel shadow-sm px-4 py-3 transition-all hover:bg-panel2 ${active ? 'border-transparent' : 'border-line'}`}
      style={active ? { boxShadow: `0 0 0 2px ${tone.fg}` } : undefined}>
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone.fg }}>{t.open}</div>
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{TIER_LABEL[t.tier]}</div>
      <div className="text-[11px] text-ink3 mt-1">
        {t.verified} verified · {t.unverified} unverified · {t.no_attestation} no attestation
      </div>
    </button>
  )
}

function KraTable({ v }: { v: AspmView }) {
  return (
    <Card className="p-4 mb-5">
      <div className="text-sm font-bold text-ink mb-1">Key risk indicators</div>
      <div className="text-xs text-ink3 mb-3">{v.kra.summary}</div>
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-[11px] uppercase tracking-wide text-ink3">
              <th className="py-1.5 pr-3">Metric</th><th className="pr-3">Value</th>
              <th className="pr-3">Met</th><th className="pr-3">Not met</th>
              <th className="pr-3">Not established</th><th>Population</th>
            </tr>
          </thead>
          <tbody>
            {v.kra.metrics.map((m) => {
              const c = kraCells(m)
              return (
                <tr key={m.id} className="border-t border-line align-top">
                  <td className="py-2 pr-3"><div className="font-semibold text-ink">{m.label}</div>
                    <div className="text-[11px] text-ink3 font-mono">{m.id}</div></td>
                  <td className="py-2 pr-3 text-ink2">{kraValue(m)}</td>
                  <td className="py-2 pr-3">{c.met ? <Chip fg="var(--low)" bg="var(--lowbg)">met</Chip> : <span className="text-ink3">no</span>}</td>
                  <td className="py-2 pr-3">{c.notMet ? <Chip fg="var(--crit)" bg="var(--critbg)">not met</Chip> : <span className="text-ink3">no</span>}</td>
                  <td className="py-2 pr-3 text-xs text-ink2 max-w-[280px]">{c.notEstablished ?? <span className="text-ink3">no</span>}</td>
                  <td className="py-2 text-xs text-ink3 max-w-[280px]">{m.population.described}</td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

function SlaCard({ v }: { v: AspmView }) {
  const s = v.sla
  return (
    <Card className="p-4">
      <div className="text-sm font-bold text-ink mb-1 flex items-center gap-1.5"><Clock size={15} className="text-accent" /> Remediation SLA</div>
      <div className="text-xs text-ink3 mb-3">{s.rule}</div>
      <div className="flex flex-wrap gap-1.5 mb-3">
        {Object.entries(s.by_state).map(([k, n]) => <Chip key={k}>{k}: {n}</Chip>)}
        {s.not_verified > 0 && (
          <Chip fg="var(--med)" bg="var(--panel2)">{s.not_verified} not verifiable either way</Chip>
        )}
      </div>
      <table className="w-full text-xs mb-2">
        <thead><tr className="text-left text-ink3 uppercase tracking-wide"><th className="py-1">Severity</th><th>SLA</th><th>Mean</th><th>Median</th><th>Closed</th><th>Open</th></tr></thead>
        <tbody>
          {s.mttr.bands.map((b) => (
            <tr key={b.severity} className="border-t border-line">
              <td className="py-1"><SevDot sev={b.severity} /> <span className="ml-1">{b.severity}</span></td>
              <td>{s.policy_days[b.severity] ?? 'no policy'} d</td>
              <td>{days(b.mean_days, 'nothing closed')}</td>
              <td>{days(b.median_days, 'nothing closed')}</td>
              <td>{b.closed}</td><td>{b.open}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <div className="text-[11px] text-ink3">{s.mttr.definition}</div>
      <div className="text-[11px] text-ink2 mt-1">{s.mttr.caveat}</div>
      <div className="text-xs text-ink mt-2 font-semibold">{s.closure.headline}</div>
    </Card>
  )
}

function ReposCard({ v, repo, setRepo }: { v: AspmView; repo: string | null; setRepo: (r: string | null) => void }) {
  return (
    <Card className="p-4">
      <div className="text-sm font-bold text-ink mb-3 flex items-center gap-1.5"><GitBranch size={15} className="text-accent" /> Repositories</div>
      {v.repos.length === 0
        ? <div className="text-xs text-ink3">No ingested scan named a repository.</div>
        : (
          <div className="flex flex-col gap-2">
            {v.repos.map((r) => (
              <button key={r.repo} onClick={() => setRepo(repo === r.repo ? null : r.repo)}
                className={`text-left rounded-lg border px-3 py-2 hover:bg-panel2 ${repo === r.repo ? 'border-accent' : 'border-line'}`}>
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono text-xs text-ink truncate">{r.repo}</span>
                  <span className="text-xs text-ink2 shrink-0">{r.open} open</span>
                </div>
                <div className="text-[11px] mt-1" style={{ color: r.fresh ? 'var(--ink3)' : 'var(--med)' }}>
                  {r.fresh ? `last complete scan ${when(r.last_complete_scan_epoch, 'never')}` : r.stale_reason}
                </div>
              </button>
            ))}
          </div>
        )}
    </Card>
  )
}

function FindingRow({ f, org }: { f: AspmFinding; org: boolean }) {
  const [open, setOpen] = useState(false)
  const tone = TIER_TONE[f.tier]
  const b = basis(f)
  const wl = cap(f.workloads, 5)
  const wlNote = capNote(wl.shown.length, f.workloads_total ?? f.workloads.length)
  return (
    <div className="border-t border-line py-2.5">
      <button className="w-full text-left flex flex-wrap items-center gap-2" onClick={() => setOpen((x) => !x)}>
        <span className="font-mono text-[11px] text-ink3 w-7">#{f.rank}</span>
        <SevDot sev={f.severity ?? ''} />
        <span className="text-sm font-semibold text-ink">{f.rule_name || f.rule_id || 'rule not stated'}</span>
        <Chip fg={tone.fg} bg={tone.bg}>{TIER_LABEL[f.tier]}</Chip>
        <Chip fg={b === 'verified' ? 'var(--low)' : b === 'unverified' ? 'var(--crit)' : 'var(--ink3)'}>{BASIS_LABEL[b]}</Chip>
        {f.status === 'resolved' && <Chip fg="var(--low)" bg="var(--lowbg)">resolved</Chip>}
        {org && <Chip mono>{f.account}</Chip>}
        <span className="ml-auto text-xs text-ink3">
          {f.status === 'open' ? `${f.age_days} d open · ${f.sla.state}` : f.sla.state}
        </span>
      </button>
      {open && (
        <div className="mt-2 ml-9 flex flex-col gap-1.5 text-xs text-ink2">
          <div>{f.tier_reason}</div>
          <div className="flex flex-wrap gap-1.5">
            {(f.repos.length ? f.repos : [NO_REPO]).map((r) => <Chip key={r} mono>{r}</Chip>)}
            {f.commits.map((c) => <span key={c.commit} title={c.commit}><Chip mono>@{short(c.commit)}</Chip></span>)}
            {f.builds.map((d) => (
              <span key={d.digest} title={d.digest}>
                <Chip mono fg={d.verified ? 'var(--low)' : 'var(--crit)'}>{short(d.digest)} {d.verified ? 'verified' : 'unverified'}</Chip>
              </span>
            ))}
          </div>
          {f.location && <div className="font-mono text-ink3">{f.location}{f.start_line ? `:${f.start_line}` : ''} · {f.tools.join(', ')}</div>}
          {wl.shown.map((w) => (
            <div key={`${w.account}:${w.node_id}`} className="font-mono text-[11px] text-ink3">
              {w.label} {w.node_id} ({w.account}){w.on_path ? ' · on an attack path' : ''}{w.fresh ? '' : ' · scan not current'}
            </div>
          ))}
          {wlNote && <div className="text-[11px] text-ink3">{wlNote} workloads</div>}
          {!f.remediation_verified && <div style={{ color: 'var(--med)' }}>Remediation cannot be verified: {f.coverage}</div>}
          {f.resolved_by.map((r) => (
            <div key={`${r.tool}:${r.doc_id}`} className="text-ink3">
              Fix verified by a complete {r.tool} scan of {r.ref || 'the repository (no branch recorded)'} at {when(r.epoch, 'an unrecorded time')}
            </div>
          ))}
          {f.disregarded_branches.length > 0 && (
            <div className="text-ink3">Branches no longer scanned, disregarded: {f.disregarded_branches.join(', ')}</div>
          )}
          {f.sla.reason && <div className="text-ink3">{f.sla.reason}</div>}
        </div>
      )}
    </div>
  )
}

export function Aspm() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const { data, loading, error } = useFetch(() => (org ? api.orgAspm() : api.aspm(scope)), [scope])
  const [tier, setTier] = useState<AspmTier | null>(null)
  const [repo, setRepo] = useState<string | null>(null)
  const [openOnly, setOpenOnly] = useState(true)
  const rows = useMemo(() => filterFindings(data?.findings ?? [], { tier, repo, openOnly }),
    [data, tier, repo, openOnly])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  const listNote = serverCapNote(data.findings.length, data.findings_total)
  const dirty = tier !== null || repo !== null || !openOnly

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <GitBranch size={22} className="text-accent" /> ASPM: code to runtime
        </h1>
        <p className="text-ink2 text-sm mt-1 max-w-3xl">
          {scopeCaption(scope)}. Code findings from your pipelines, ranked by whether the image built
          from their commit is running, and running on an attack path. {TIER_MEANING}
        </p>
      </div>

      {!data.trust.configured && (
        <Card className="p-4 mb-5">
          <div className="flex items-start gap-2 text-sm" style={{ color: 'var(--med)' }}>
            <ShieldQuestion size={16} className="mt-0.5 shrink-0" />
            <div><b>No attestation trust root is configured on this hub.</b> No build attestation can be
              verified, so every join below rests on unverified claims. Configure trusted keys with
              CNAPP_ATTESTATION_TRUST; nothing is ever fetched.</div>
          </div>
        </Card>
      )}

      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mb-2">
        {TIER_ORDER.map((t) => {
          const row = data.tiers.find((x) => x.tier === t)
          return row ? <TierTile key={t} t={row} active={tier === t} onClick={() => setTier(tier === t ? null : t)} /> : null
        })}
      </div>
      <div className="text-xs text-ink3 mb-5">
        Open findings. {data.joins.statement} Freshness: a workload counts as running only from a scan
        within {data.bounds.runtime_max_age_days} days; a fix is verified only by a complete scan within
        {' '}{data.bounds.stream_max_age_days} days.
        {data.fixed_but_running_total > 0 && (
          <span style={{ color: 'var(--crit)' }}> {data.fixed_but_running_total} finding(s) fixed in source still trace to a build a workload is running.</span>
        )}
      </div>

      <KraTable v={data} />

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 mb-5">
        <ReposCard v={data} repo={repo} setRepo={setRepo} />
        <SlaCard v={data} />
      </div>

      <Card className="p-4 mb-5">
        <div className="flex flex-wrap items-center gap-2 mb-1">
          <div className="text-sm font-bold text-ink">Code findings</div>
          <span className="text-xs text-ink3">{data.ordering}</span>
          <button onClick={() => setOpenOnly((x) => !x)}
            className={`ml-auto rounded-lg px-3 py-1 text-xs font-semibold border ${openOnly ? 'bg-accentdim text-accent border-transparent' : 'text-ink2 border-line'}`}>
            Open only
          </button>
          {dirty && (
            <button onClick={() => { setTier(null); setRepo(null); setOpenOnly(true) }}
              className="inline-flex items-center gap-1 rounded-lg border border-line px-3 py-1 text-xs text-ink2 hover:bg-panel2">
              <RotateCcw size={12} /> Reset
            </button>
          )}
        </div>
        {listNote && <div className="text-xs text-ink3 mb-1">The hub listed the first {data.findings.length} of {data.findings_total} ({listNote}).</div>}
        {data.findings_total === 0
          ? <Empty icon={<ShieldAlert size={22} />}>No SAST, IaC or secrets result has been posted for this scope. That is not a clean result: no pipeline has posted one.</Empty>
          : rows.length === 0
            ? <Empty icon={<Boxes size={22} />}>No finding matches these filters.</Empty>
            : rows.map((f) => <FindingRow key={f.key} f={f} org={org} />)}
      </Card>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <Card className="p-4">
          <div className="text-sm font-bold text-ink mb-2 flex items-center gap-1.5"><KeyRound size={15} className="text-accent" /> Attestations</div>
          <div className="text-xs text-ink2 mb-2">
            {data.attestations.truncated
              ? `${data.attestations.total} read of ${data.attestations.stored} recorded`
              : `${data.attestations.total} recorded`} · {data.attestations.verified} verified · {data.attestations.unverified} unverified
          </div>
          {data.attestations.truncated && data.attestations.statement && (
            <div className="text-xs text-high mb-2">{data.attestations.statement}</div>
          )}
          {data.attestations.unverified_reasons.map((r) => (
            <div key={r.reason} className="text-xs text-ink3">{r.count} × {r.reason}</div>
          ))}
          <div className="text-[11px] text-ink3 mt-2">
            Trusted keys: {data.trust.configured ? data.trust.keys.map((k) => k.name).join(', ') : 'none configured'}. Keyless Sigstore bundles: {data.trust.keyless}.
          </div>
        </Card>
        <Card className="p-4">
          <div className="text-sm font-bold text-ink mb-2 flex items-center gap-1.5"><ShieldCheck size={15} className="text-accent" /> Runtime observations</div>
          {data.runtime.map((r) => (
            <div key={r.account} className="text-xs text-ink2 border-t border-line py-1.5">
              <span className="font-mono">{r.account}</span> · scan {when(r.observed_epoch, 'not recorded')} · {r.fresh ? 'current' : r.reason}
              {' '}· {r.running_workloads} running workload(s) seen
            </div>
          ))}
        </Card>
      </div>
    </div>
  )
}
