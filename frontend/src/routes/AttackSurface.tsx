import { useCallback, useEffect, useMemo, useState, type ChangeEvent } from 'react'
import { Link } from 'react-router'
import {
  Target, Search, RotateCcw, ShieldAlert, Database, KeyRound, Zap,
  Lock, Unlock, CircleAlert, Radio, ArrowRight,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import { nodeMeta } from '../lib/nodes'
import { assetHref } from '../lib/surfaceDetail'
import type {
  SurfaceAsset, SurfaceCoverage, OutsideRecord, ExternalSurface, SurfaceChange, OutsideInRow, OutsideInUpload,
} from '../api/types'
import { relTime } from '../lib/format'
import { coverageGaps, surfaceEmptyText } from '../lib/easm'
import { NotScanned } from '../components/NotScanned'
import { DAST_FORMATS, dastBody, dastImportedLine, type DastFormat } from '../lib/dastImport'
import { PROVIDER_LABEL, providerOf, scopeCaption, type Provider } from '../lib/scopes'

const SEV: Record<string, { fg: string; bg: string }> = {
  CRITICAL: { fg: 'var(--crit)', bg: 'var(--critbg)' },
  HIGH: { fg: 'var(--high)', bg: 'var(--highbg)' },
  MEDIUM: { fg: 'var(--med)', bg: 'var(--medbg)' },
  LOW: { fg: 'var(--low)', bg: 'var(--lowbg)' },
  INFO: { fg: 'var(--ink3)', bg: 'var(--panel2)' },
}
const SEV_RANK = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
const sev = (s: string) => SEV[s] ?? SEV.INFO

// ── KPI tile (clickable where it maps to a filter) ─────────────────────────────
function Kpi({ label, value, tone, active, dim, onClick }: {
  label: string; value: number; tone: string; active?: boolean; dim?: boolean; onClick?: () => void
}) {
  const Tag = onClick ? 'button' : 'div'
  return (
    <Tag
      onClick={onClick}
      className={`text-left rounded-2xl border bg-panel shadow-sm px-4 py-3 transition-all ${
        active ? 'border-transparent' : 'border-line'} ${onClick ? 'hover:bg-panel2' : ''} ${dim ? 'opacity-45' : ''}`}
      style={active ? { boxShadow: `0 0 0 2px ${tone}` } : undefined}
    >
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{value.toLocaleString()}</div>
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{label}</div>
    </Tag>
  )
}

// ── what the customer's own outside-in scans saw (feature 5) ────────────────────
const OI_TONE: Record<string, { fg: string; bg: string; label: string }> = {
  corroborated: { fg: 'var(--crit)', bg: 'var(--critbg)', label: 'Seen open from outside' },
  conflict: { fg: 'var(--high)', bg: 'var(--highbg)', label: 'Outside scan disagrees with configuration' },
  not_observed: { fg: 'var(--ink2)', bg: 'var(--panel2)', label: 'Not seen from outside (the configuration verdict is kept)' },
  agrees_closed: { fg: 'var(--ink3)', bg: 'var(--panel2)', label: 'Seen closed from outside' },
}

function OutsideInChip({ v }: { v: NonNullable<SurfaceAsset['outside_in']> }) {
  const t = OI_TONE[v.verdict] ?? OI_TONE.agrees_closed
  return (
    <div className="text-xs">
      <span className="rounded-md px-2 py-0.5 font-semibold" style={{ color: t.fg, background: t.bg }}>{t.label}</span>
      {v.tools.length > 0 && <span className="text-ink3"> · {v.tools.join(', ')}</span>}
      {v.last_observed ? <span className="text-ink3"> · {relTime(v.last_observed)}</span> : null}
    </div>
  )
}

const OI_FORMATS: { value: OutsideInUpload['format']; label: string }[] = [
  { value: 'nmap_xml', label: 'nmap XML (-oX)' },
  { value: 'nuclei_jsonl', label: 'Nuclei JSON lines (-jsonl)' },
  { value: 'httpx_jsonl', label: 'httpx JSON lines (-json)' },
  { value: 'csv', label: 'CSV (host or address, port, protocol, state)' },
]
const OI_ROW_LABEL: Record<OutsideInRow['label'], string> = {
  conflict: 'Disagrees with configuration',
  unmatched: 'Not held by anything scanned',
  not_observed: 'Not seen from outside, configuration says open',
  corroborated: 'Confirmed by the outside scan',
  agrees_closed: 'Closed, as configured',
}
const OI_ROWS = 10

/** Import a DAST report for this scope (D38: a report the customer's own scanner wrote;
 *  MonitorCloud never probes an application). The latest report per scope is kept. */
function DastImportPanel({ scope }: { scope: string }) {
  const [fmt, setFmt] = useState<DastFormat>('zap')
  const [msg, setMsg] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function onFile(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0]
    e.target.value = ''
    if (!f) return
    setBusy(true)
    setMsg(null)
    try {
      const r = await api.importDast(scope, dastBody(fmt, await f.text()))
      setMsg(dastImportedLine(r))
    } catch (err) {
      setMsg(String((err as Error)?.message ?? err))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Card className="p-4 mb-4">
      <div className="font-bold text-ink text-sm">DAST report</div>
      <p className="text-ink2 text-sm mt-0.5">
        Import a report your own scanner wrote (ZAP, Nuclei or Burp). MonitorCloud never probes an application
        itself. Requests, responses, query strings and the data a scan found are dropped as the report is read; the
        latest report per scope is kept and shown on the Overview.
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <select id="dast-format" aria-label="DAST format" value={fmt} onChange={(e) => setFmt(e.target.value as DastFormat)}
                className="rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm text-ink2 focus:outline-none focus:border-accent">
          {DAST_FORMATS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        <label className={`inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-sm font-semibold text-ink2 ${busy ? 'opacity-50' : 'cursor-pointer hover:bg-panel2'}`}>
          {busy ? 'Importing' : 'Choose file'}
          <input id="dast-file" type="file" accept={fmt === 'burp' ? '.xml' : '.json'} className="sr-only" disabled={busy} onChange={onFile} />
        </label>
      </div>
      {msg && <div className="mt-2 text-xs text-ink2">{msg}</div>}
    </Card>
  )
}

// A side panel tells the screen when its read failed, so the asset list below does not
// end on a clean sentence the screen as a whole did not establish.
function useReportRead(error: string | null | undefined, onRead: (error: string | null) => void) {
  useEffect(() => {
    onRead(error ?? null)
    return () => onRead(null)
  }, [error, onRead])
}

function OutsideInPanel({ scope, onRead }: { scope: string; onRead: (error: string | null) => void }) {
  const [tick, setTick] = useState(0)
  const { data, error } = useFetch(() => api.outsideIn(scope), [scope, tick])
  useReportRead(error, onRead)
  const [fmt, setFmt] = useState<OutsideInUpload['format']>('nmap_xml')
  const [tool, setTool] = useState('')
  const [msg, setMsg] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [all, setAll] = useState(false)

  async function onFile(e: ChangeEvent<HTMLInputElement>) {
    const f = e.target.files?.[0]
    e.target.value = ''
    if (!f) return
    setBusy(true)
    setMsg(null)
    try {
      const r = await api.uploadOutsideIn(scope, { format: fmt, content: await f.text(), tool: tool.trim() || undefined })
      setMsg(`Imported ${r.observations} observation(s).`)
      setTick((n) => n + 1)
    } catch (err) {
      setMsg(String((err as Error)?.message ?? err))
    } finally {
      setBusy(false)
    }
  }

  const notable = (data?.rows ?? []).filter((r) => r.label === 'conflict' || r.label === 'unmatched' || r.label === 'not_observed')
  const shown = all ? notable : notable.slice(0, OI_ROWS)
  return (
    <Card className="p-4 mb-4">
      <div className="font-bold text-ink text-sm">Outside-in scan results</div>
      <p className="text-ink2 text-sm mt-0.5">
        Import a scan you ran from outside (nmap, Nuclei, httpx or a CSV export). MonitorCloud sends no
        traffic itself. A result can support the configuration verdict but never replaces it. If a scan sees a port
        closed and the configuration says it is open, the port stays open here.
      </p>
      <div className="mt-3 flex flex-wrap items-center gap-2">
        <select id="oi-format" aria-label="Format" value={fmt} onChange={(e) => setFmt(e.target.value as OutsideInUpload['format'])}
                className="rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm text-ink2 focus:outline-none focus:border-accent">
          {OI_FORMATS.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
        </select>
        <input id="oi-tool" aria-label="Tool name" value={tool} onChange={(e) => setTool(e.target.value)}
               placeholder={fmt === 'csv' ? 'Tool name (required)' : 'Tool name (optional)'}
               className="rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm text-ink placeholder:text-ink3 focus:outline-none focus:border-accent" />
        <label className={`inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-sm font-semibold text-ink2 ${busy ? 'opacity-50' : 'cursor-pointer hover:bg-panel2'}`}>
          {busy ? 'Importing' : 'Choose file'}
          <input id="oi-file" type="file" className="sr-only" disabled={busy || (fmt === 'csv' && !tool.trim())} onChange={onFile} />
        </label>
      </div>
      {msg && <div className="mt-2 text-xs text-ink2">{msg}</div>}
      {error && <div className="mt-3"><ErrorNote title="The stored outside-in results could not be read." msg={`None are shown here, which does not mean none are stored: ${error}`} /></div>}
      {data && data.observations > 0 && (
        <div className="mt-3 text-xs text-ink2">
          {data.observations} endpoint(s) observed:{' '}
          {Object.entries(data.counts).map(([k, n]) => `${n} ${(OI_ROW_LABEL[k as OutsideInRow['label']] ?? k).toLowerCase()}`).join(', ')}.
        </div>
      )}
      {notable.length > 0 && (
        <ul className="mt-2 space-y-1.5">
          {shown.map((r, i) => (
            <li key={`${r.host}:${r.address}:${r.port}:${r.proto}:${i}`} className="text-xs text-ink2 min-w-0">
              <span className="font-semibold text-ink">{OI_ROW_LABEL[r.label]}</span>
              <span className="font-mono text-ink3 break-all"> · {r.host || r.address}{r.port ? `:${r.port}` : ''}{r.proto ? `/${r.proto}` : ''} ({r.state}, {r.tool})</span>
              <span className="block text-ink3">{r.why}</span>
            </li>
          ))}
        </ul>
      )}
      {!all && notable.length > OI_ROWS && (
        <button onClick={() => setAll(true)} className="mt-1.5 text-xs font-semibold text-accent hover:underline">
          Show {notable.length - OI_ROWS} more
        </button>
      )}
      {data?.rows_truncated && (
        <div className="mt-1 text-xs text-ink3">The list is cut at {data.rows.length} of {data.rows_total}.</div>
      )}
    </Card>
  )
}

// ── why it is exposed, who owns it, and what it is ordered by (features 7, 11, 12) ──
function AssetFacts({ a }: { a: SurfaceAsset }) {
  const k = a.kubernetes
  const why = a.why
  const own = a.ownership
  const names = a.dns_names ?? []
  return (
    <>
      {a.factors && a.factors.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5" aria-label="Ranking factors">
          {a.factors.map((f) => (
            <span key={f.factor} title={`${f.label}: ${f.evidence}`}
                  className="rounded-full px-2 py-0.5 text-[12px] font-semibold"
                  style={{ color: 'var(--ink2)', background: 'var(--panel2)' }}>
              {f.label}
            </span>
          ))}
        </div>
      )}
      {k && (k.read ? (
        <div className="text-xs text-ink2 break-words">
          In front of {k.service ? <>service <span className="font-mono">{k.service}</span></>
            : k.ingress ? <>ingress <span className="font-mono">{k.ingress}</span></>
            : 'a Kubernetes object'}
          {k.cluster ? <> in cluster <span className="font-mono">{k.cluster}</span></> : ' (the tags name no cluster)'}
        </div>
      ) : (
        <div className="text-xs text-ink3">Its tags could not be read, so whether it is in front of a Kubernetes service is not known.</div>
      ))}
      {names.length > 0 ? (
        <div className="text-xs text-ink2 break-words">
          DNS: <span className="font-mono">{names.join(', ')}</span>
          {(a.dns_names_total ?? names.length) > names.length ? ` (${names.length} of ${a.dns_names_total})` : ''}
        </div>
      ) : a.dns_names_read === false ? (
        <div className="text-xs text-ink3">DNS names not established: a DNS inventory was not read completely.</div>
      ) : null}
      {a.certificate && (a.certificate.not_after
        ? (
          <div className="text-xs text-ink2">
            Certificate record expiry: {new Date(a.certificate.not_after * 1000).toISOString().split('T')[0]}
            {a.certificate.read ? '' : ' (another certificate it serves was not read)'}
          </div>
        ) : (
          <div className="text-xs text-ink3">Its certificate's expiry was not read by this scan.</div>
        ))}
      {why && why.hops.length > 0 && (
        <div className="text-xs text-ink2 break-words">
          Leads to: {why.hops.map((h) => `${h.label} (${nodeMeta(h.kind).label})`).join(', ')}
          {why.hops_truncated ? ` (${why.hops.length} of ${why.hops_total})` : ''}
        </div>
      )}
      {own && (
        <div className="text-xs text-ink3 break-words">
          {own.application
            ? <>Application <span className="text-ink2 font-semibold">{own.application.name}</span>{own.application.owner ? `, owner ${own.application.owner}` : ', no owner set'} · </>
            : own.application_rule === 'ambiguous'
              ? <>Claimed by more than one application · </>
              : null}
          {own.ou_read && own.ou_path
            ? <>{own.account_name ? `${own.account_name} · ` : ''}{own.ou_path.join(' / ')}</>
            : <span title={own.ou_why}>Organisation path not read</span>}
        </div>
      )}
    </>
  )
}

// ── one internet-facing asset ─────────────────────────────────────────────────
const NEW_SECONDS = 7 * 86400
/** Became internet-facing in the last 7 days, after tracking began (feature 4). */
function isNew(a: SurfaceAsset): boolean {
  return Boolean(a.first_seen && !a.baseline && Date.now() / 1000 - a.first_seen < NEW_SECONDS)
}
function AssetRow({ a, org, scope }: { a: SurfaceAsset; org: boolean; scope: string }) {
  const meta = nodeMeta(a.kind)
  const Icon = meta.icon
  const s = sev(a.severity)
  const ex = a.exposure
  const p = a.paths
  // The whole card opens the asset's own page: its attacks, vulnerabilities,
  // misconfigurations and fixes. That page reads AWS account routes, so another cloud's
  // asset does not open it yet; an org asset with no account cannot be opened. Each says so.
  const provider = a.provider ?? (org ? 'aws' : providerOf(scope) ?? 'aws')
  const aws = provider === 'aws'
  const openable = aws && (Boolean(a.account) || !org)
  const body = (
    <Card className={`p-4 flex flex-col gap-3 h-full `}>
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 flex items-start gap-2.5">
          <span className="grid place-items-center h-8 w-8 rounded-lg shrink-0" style={{ background: 'var(--panel2)', color: meta.tone }}>
            <Icon size={16} />
          </span>
          <div className="min-w-0">
            <div className="text-sm font-bold text-ink truncate">{a.label}</div>
            <div className="font-mono text-[12px] text-ink3 truncate">
              {meta.label}{a.region ? ` · ${a.region}` : ''}{org && !aws ? ` · ${PROVIDER_LABEL[provider as Provider] ?? provider}` : ''}{org && a.account ? ` · ${a.account}` : ''}
            </div>
          </div>
        </div>
        <span className="shrink-0 inline-flex items-center gap-1.5">
          {isNew(a) && (
            <span className="rounded-full px-2 py-0.5 text-[12px] font-bold uppercase tracking-wide"
                  style={{ color: 'var(--crit)', background: 'var(--critbg)' }}
                  title="Became internet-facing in the last 7 days">New</span>
          )}
          <span className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[12px] font-bold uppercase tracking-wide"
                style={{ color: s.fg, background: s.bg }}>
            {a.severity}
          </span>
        </span>
      </div>

      {/* exposure line */}
      <div className="flex flex-wrap items-center gap-1.5">
        <Chip mono>{ex.basis}</Chip>
        {ex.ports && <Chip mono>{ex.ports}</Chip>}
        {ex.scheme && <Chip mono>{ex.scheme}</Chip>}
        {ex.auth_posture && <Chip mono>{ex.auth_posture}</Chip>}
        {ex.ip_kind && <Chip mono>{ex.ip_kind}{ex.stable ? ' (stable)' : ''}</Chip>}
        {ex.sensitive_services.map((svc) => (
          <Chip key={svc} fg="var(--high)" bg="var(--highbg)">{svc}</Chip>
        ))}
      </div>
      {ex.via && <div className="text-xs text-ink3 break-words">{ex.via}</div>}
      <AssetFacts a={a} />
      {a.outside_in && <OutsideInChip v={a.outside_in} />}
      {a.first_seen ? (
        <div className="text-xs text-ink3">
          {a.baseline ? 'Internet-facing since tracking began' : 'First seen internet-facing'} {relTime(a.first_seen)}
        </div>
      ) : null}

      {/* reachability + validated-path verdict */}
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className="inline-flex items-center gap-1 font-semibold"
              style={{ color: a.reachability === 'unconditional' ? 'var(--crit)' : 'var(--med)' }}>
          {a.reachability === 'unconditional' ? <Unlock size={12} /> : <Lock size={12} />}
          {a.reachability === 'unconditional' ? 'Reachable now' : 'Condition-guarded'}
        </span>

        {a.validated_exploit_path ? (
          <span className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 font-bold"
                style={{ color: 'var(--crit)', background: 'var(--critbg)' }}>
            <ShieldAlert size={12} /> VALIDATED EXPLOIT PATH
          </span>
        ) : p.count > 0 ? (
          <span className="inline-flex items-center gap-1 text-ink3">
            <CircleAlert size={12} /> {p.count} condition-guarded path(s)
          </span>
        ) : (
          <span className="text-ink3">exposed · no path to a crown jewel/admin found</span>
        )}

        {p.reaches_admin && <span className="inline-flex items-center gap-1" style={{ color: 'var(--crit)' }}><KeyRound size={12} /> admin</span>}
        {p.reaches_crown && <span className="inline-flex items-center gap-1" style={{ color: 'var(--gold)' }}><Database size={12} /> crown data</span>}
        {p.kev && <Chip fg="var(--crit)" bg="var(--critbg)">KEV</Chip>}
        {p.active_threat && <Chip fg="var(--crit)" bg="var(--critbg)"><Zap size={10} className="inline -mt-0.5" /> active threat</Chip>}
        {p.max_score > 0 && (
          <span className="ml-auto font-mono tabular-nums text-ink2" title="top attack-path score (aws_correlate)">
            score {p.max_score}
          </span>
        )}
      </div>
      <div className="text-xs font-semibold text-accent inline-flex items-center gap-1">
        {openable
          ? <>Attacks, vulnerabilities, misconfigurations and fixes <ArrowRight size={12} /></>
          : <span className="text-ink3 font-normal">{aws
              ? 'This asset has no account recorded, so its detail page cannot be opened.'
              : 'The asset detail page covers AWS accounts only for now.'}</span>}
      </div>
    </Card>
  )
  return openable
    ? <Link to={assetHref(a, scope)} className="group block rounded-2xl focus:outline-none focus-visible:ring-2 focus-visible:ring-accent" aria-label={`Open `}>{body}</Link>
    : body
}

// ── what the surface could not see (rule 2: never a false clean) ─────────────────
const SHOWN = 5

function LimitsNote({ limits }: { limits?: string[] }) {
  if (!limits?.length) return null
  return (
    <Card className="p-4 mb-4">
      <div className="text-xs font-semibold uppercase tracking-wide text-ink3 mb-1">What is not modelled</div>
      <ul className="space-y-1 text-sm text-ink2 list-disc pl-5">
        {limits.map((l) => <li key={l}>{l}</li>)}
      </ul>
    </Card>
  )
}

function CoverageNote({ cov }: { cov?: SurfaceCoverage }) {
  const [all, setAll] = useState(false)
  if (!cov) return null
  if (cov.complete) return <LimitsNote limits={cov.limits} />
  const rows = cov.not_read ?? []
  const shown = all ? rows : rows.slice(0, SHOWN)
  return (
    <>
    <LimitsNote limits={cov.limits} />
    <Card className="p-4 mb-4">
      <div className="flex items-start gap-2.5">
        <CircleAlert size={16} className="shrink-0 mt-0.5" style={{ color: 'var(--med)' }} />
        <div className="min-w-0 flex-1 text-sm">
          <div className="font-bold text-ink">This surface is incomplete</div>
          <p className="text-ink2 mt-0.5">
            Some exposure could not be read or decided, so there may be internet-facing assets that are not listed here.
          </p>
          <ul className="mt-2 space-y-1 text-ink2 list-disc pl-5">
            {coverageGaps(cov).map((g) => <li key={g}>{g}</li>)}
          </ul>
          {rows.length > 0 && (
            <div className="mt-3">
              <div className="text-xs font-semibold uppercase tracking-wide text-ink3 mb-1">
                Not read ({cov.not_read_total ?? rows.length})
              </div>
              <ul className="space-y-1">
                {shown.map((r, i) => (
                  <li key={`${r.check_id}:${r.resource}:${i}`} className="text-xs text-ink2 min-w-0">
                    <span className="font-mono font-semibold text-ink">{r.check_id}</span>
                    {r.resource ? <span className="font-mono text-ink3"> · {r.resource}</span> : null}
                    <span className="block break-words">{r.reason}</span>
                  </li>
                ))}
              </ul>
              {!all && rows.length > SHOWN && (
                <button onClick={() => setAll(true)} className="mt-1.5 text-xs font-semibold text-accent hover:underline">
                  Show {rows.length - SHOWN} more
                </button>
              )}
              {cov.not_read_truncated && (
                <div className="mt-1 text-xs text-ink3">
                  The list is cut at {rows.length} of {cov.not_read_total}.
                </div>
              )}
            </div>
          )}
        </div>
      </div>
    </Card>
    </>
  )
}

// ── a public range short of the whole internet (feature 8) ─────────────────────
function LimitedExposureNote({ le }: { le?: ExternalSurface['limited_exposure'] }) {
  if (!le || le.items.length === 0) return null
  return (
    <Card className="p-4 mb-4">
      <div className="font-bold text-ink text-sm">Limited exposure</div>
      <p className="text-xs text-ink2 mt-0.5">
        These interfaces have a public address, an internet route and a security group that allows a
        public range that is not the whole internet. They are not counted as internet-facing above.
        The network ACL is {le.nacl}.
      </p>
      <details className="mt-2">
        <summary className="text-xs font-semibold text-accent cursor-pointer">
          {le.items_total} interface(s), {le.wide} with a wide range
          {le.trusted ? `, ${le.trusted} range(s) inside a trusted range` : ''}
        </summary>
        {le.trusted_ranges !== undefined && (
          <p className="mt-1 text-xs text-ink3">
            {le.trusted_ranges === 0
              ? 'This workspace has no trusted ranges. An admin can add them in Settings → Trusted ranges.'
              : 'A range inside one of the workspace’s trusted ranges is labelled, not removed. Its finding is unchanged.'}
          </p>
        )}
        <ul className="mt-2 space-y-1.5">
          {le.items.map((it) => (
            <li key={`${it.region}:${it.id}`} className="text-xs text-ink2 min-w-0">
              <span className="font-mono font-semibold text-ink">{it.resource}</span>
              <span className="text-ink3"> · {it.region}{it.sg_ids.length ? ` · ${it.sg_ids.join(', ')}` : ''}</span>
              <span className="block break-words">
                {it.ranges.map((r) => (
                  <span key={`${r.cidr}:${r.ports}`} className="mr-2 font-mono"
                        style={r.width === 'wide' ? { color: 'var(--high)' } : undefined}>
                    {r.cidr} [{r.ports}] {r.width}
                    {r.trusted && (
                      <span className="font-sans" style={{ color: 'var(--low)' }}
                            title={`Inside the trusted range ${r.trusted.cidr}`}> · trusted: {r.trusted.label}</span>
                    )}
                  </span>
                ))}
              </span>
            </li>
          ))}
        </ul>
        {le.items_truncated && (
          <div className="mt-1 text-xs text-ink3">
            The list is cut at {le.items.length} of {le.items_total}.
            {le.trusted !== undefined && ' Trusted ranges are matched against the listed interfaces only.'}
          </div>
        )}
      </details>
    </Card>
  )
}

// ── what changed recently (feature 4) ──────────────────────────────────────────
function HistoryNote({ h }: { h?: ExternalSurface['history'] }) {
  const kev = h?.recently_kev_exposed ?? []
  if (!h || (!kev.length && (!h.tracked || (!h.recently_closed.length && !h.recently_not_seen.length)))) return null
  const row = (c: SurfaceChange) => (
    <li key={c.asset_id} className="text-xs text-ink2">
      <span className="font-semibold text-ink">{c.label}</span>
      <span className="text-ink3"> · {nodeMeta(c.kind).label} · {relTime(c.changed_at)}</span>
    </li>
  )
  return (
    <Card className="p-4 mb-4">
      <div className="font-bold text-ink text-sm">Changed in the last 30 days</div>
      {kev.length > 0 && (
        <div className="mt-2">
          <div className="text-xs font-semibold uppercase tracking-wide mb-1" style={{ color: 'var(--crit)' }}>
            Newly known-exploited on an internet-reachable resource ({kev.length})
          </div>
          <p className="text-xs text-ink3 mb-1">
            A CVE on these resources was added to the known-exploited list during a signature refresh, between scans.
          </p>
          <ul className="space-y-1">
            {kev.map((e) => (
              <li key={`${e.asset_id}:${e.at}`} className="text-xs text-ink2">
                <span className="font-semibold text-ink">{e.label}</span>
                <span className="text-ink3"> · {nodeMeta(e.kind).label} · {relTime(e.at)} · </span>
                <span className="font-mono">{e.cves}</span>
              </li>
            ))}
          </ul>
        </div>
      )}
      {h.recently_closed.length > 0 && (
        <div className="mt-2">
          <div className="text-xs font-semibold uppercase tracking-wide text-ink3 mb-1">
            No longer exposed, verified ({h.recently_closed.length})
          </div>
          <ul className="space-y-1">{h.recently_closed.map(row)}</ul>
        </div>
      )}
      {h.recently_not_seen.length > 0 && (
        <div className="mt-2">
          <div className="text-xs font-semibold uppercase tracking-wide text-ink3 mb-1">
            Not seen, not verified closed ({h.recently_not_seen.length})
          </div>
          <p className="text-xs text-ink3 mb-1">
            A later scan did not list these, but its surface was incomplete, so whether they closed is not established.
          </p>
          <ul className="space-y-1">{h.recently_not_seen.map(row)}</ul>
        </div>
      )}
    </Card>
  )
}

// ── where the estate points outside what MonitorCloud scans (feature 3) ──────────
const day = (epoch: number) => new Date(epoch * 1000).toISOString().split('T')[0]
const OUTSIDE_LABEL: Record<OutsideRecord['class'], string> = {
  address_released: 'Addresses a scanned account held and released',
  cloud_not_held: 'Cloud names no scanned account holds',
  cloud_unmatched: 'Cloud service names MonitorCloud does not record (not established)',
  address_not_held: 'Addresses no scanned account holds',
  address_not_established: 'Addresses not established (an address list was not read completely)',
  other_host: 'Other hosts',
}
const OUTSIDE_ROWS = 10

function OutsideGroup({ cls, rows, org }: { cls: OutsideRecord['class']; rows: OutsideRecord[]; org: boolean }) {
  const [all, setAll] = useState(false)
  const shown = all ? rows : rows.slice(0, OUTSIDE_ROWS)
  return (
    <div className="mt-3">
      <div className="text-xs font-semibold uppercase tracking-wide text-ink3 mb-1">
        {OUTSIDE_LABEL[cls]} ({rows.length})
      </div>
      <ul className="space-y-1.5">
        {shown.map((r) => (
          <li key={`${r.account}:${r.name}:${r.type}:${r.target}`} className="text-xs text-ink2 min-w-0">
            <span className="font-mono font-semibold text-ink break-all">{r.name}</span>
            <span className="text-ink3"> {r.type} → </span>
            <span className="font-mono break-all">{r.target}</span>
            {org && <span className="text-ink3"> · account {r.account}</span>}
            <span className="block text-ink3">{r.why}</span>
            {r.class === 'address_released' && (
              <span className="block text-ink3">
                {r.last_held_at != null ? `Last seen held by a scan on ${day(r.last_held_at)}` : 'When it was last held is not recorded'}
                {r.released_at != null ? `; found released by the scan on ${day(r.released_at)}.` : '.'}
                {' '}Remove the record, or point it at an address you hold.
              </span>
            )}
          </li>
        ))}
      </ul>
      {!all && rows.length > OUTSIDE_ROWS && (
        <button onClick={() => setAll(true)} className="mt-1.5 text-xs font-semibold text-accent hover:underline">
          Show {rows.length - OUTSIDE_ROWS} more
        </button>
      )}
    </div>
  )
}

function OutsideEstateSection({ scope, org, onRead }: { scope: string; org: boolean; onRead: (error: string | null) => void }) {
  const { data, loading, error } = useFetch(() => api.outsideEstate(), [])
  useReportRead(error, onRead)
  if (error) {
    return (
      <Card className="p-4 mb-4">
        <div className="font-bold text-ink text-sm mb-2">Points outside what MonitorCloud scans</div>
        <ErrorNote title="The records that point outside what is scanned could not be read."
                   msg={`None are shown here, which does not mean there are none: ${error}`} />
      </Card>
    )
  }
  if (loading || !data) return null
  // Under an account, only what that account's own records and organisation listing say.
  const records = org ? data.records : data.records.filter((r) => r.account === scope)
  const orgAccounts = org ? data.org_accounts_not_onboarded
    : data.org_accounts_not_onboarded.filter((a) => a.listed_by === scope)
  const groups = (Object.keys(OUTSIDE_LABEL) as OutsideRecord['class'][])
    .map((c) => [c, records.filter((r) => r.class === c)] as const).filter(([, rs]) => rs.length > 0)
  const gaps = org ? data.coverage.gaps
    : data.coverage.gaps.filter((g) => !/^(Account|Scope) /.test(g)
      || g.startsWith(`Account ${scope}:`) || g.startsWith(`Scope ${scope}:`))
  return (
    <Card className="p-4 mb-4">
      <div className="font-bold text-ink text-sm">Points outside what MonitorCloud scans</div>
      <p className="text-ink2 text-sm mt-0.5">
        Public DNS records in your Route 53, Azure DNS and Cloud DNS zones whose target no scanned resource holds, and
        organisation accounts that are not onboarded in this workspace. Outside means outside what
        MonitorCloud scans: it may be on-premises, with another provider, or a vendor you chose.
      </p>
      {groups.length === 0 && orgAccounts.length === 0 && (
        <p className="text-sm text-ink3 mt-2">
          {gaps.length
            ? 'Nothing listed among what was read, but the read was incomplete (see below).'
            : 'Every DNS record target read is held by a scanned resource or is in one of your own zones.'}
        </p>
      )}
      {groups.map(([c, rs]) => <OutsideGroup key={c} cls={c} rows={rs} org={org} />)}
      {data.records_truncated && (
        <div className="mt-2 text-xs text-ink3">
          The list is cut at {data.records.length} of {data.records_total}.
        </div>
      )}
      {orgAccounts.length > 0 && (
        <div className="mt-3">
          <div className="text-xs font-semibold uppercase tracking-wide text-ink3 mb-1">
            Organisation accounts not onboarded ({orgAccounts.length})
          </div>
          <ul className="space-y-1 text-xs text-ink2">
            {orgAccounts.map((a) => (
              <li key={a.id}><span className="font-mono text-ink">{a.id}</span>{a.name ? ` · ${a.name}` : ''} · not scanned</li>
            ))}
          </ul>
        </div>
      )}
      {(gaps.length > 0 || data.coverage.limits.length > 0) && (
        <ul className="mt-3 space-y-1 text-xs text-ink3 list-disc pl-5">
          {[...gaps, ...data.coverage.limits].map((g) => <li key={g}>{g}</li>)}
        </ul>
      )}
    </Card>
  )
}

interface Filters { q: string; sev: string | null; validatedOnly: boolean; provider: string | null }
const BLANK: Filters = { q: '', sev: null, validatedOnly: false, provider: null }

function matches(a: SurfaceAsset, f: Filters): boolean {
  if (f.provider && (a.provider ?? 'aws') !== f.provider) return false
  if (f.validatedOnly && !a.validated_exploit_path) return false
  if (f.sev && a.severity !== f.sev) return false
  if (f.q) {
    const q = f.q.toLowerCase()
    if (!a.label.toLowerCase().includes(q) && !a.id.toLowerCase().includes(q)
      && !a.kind.toLowerCase().includes(q)) return false
  }
  return true
}

export function AttackSurface() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const { data, loading, error } = useFetch(
    () => (org ? api.orgExternalSurface() : api.externalSurface(scope)), [scope])
  const [f, setF] = useState<Filters>(BLANK)
  const [oiError, setOiError] = useState<string | null>(null)
  const [estateError, setEstateError] = useState<string | null>(null)
  const onOutsideIn = useCallback((e: string | null) => setOiError(e), [])
  const onEstate = useCallback((e: string | null) => setEstateError(e), [])

  const assets = useMemo(() => data?.assets ?? [], [data])
  const visible = useMemo(() => assets.filter((a) => matches(a, f)), [assets, f])
  const dirty = f.q !== '' || f.sev !== null || f.validatedOnly || f.provider !== null
  const providers = useMemo(() => [...new Set(assets.map((a) => a.provider ?? 'aws'))].sort(), [assets])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  // A scope no scan has reached has no surface to count: five zero tiles would read as
  // "nothing is exposed", and nothing was looked at.
  if (!org && data.scanned === false) {
    return (
      <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2 mb-5">
          <Target size={22} className="text-accent" /> Attack Surface
        </h1>
        <NotScanned uid={scope} what="internet-facing assets" />
      </div>
    )
  }
  const c = data.counts
  const failedReads = [
    ...(oiError ? ['The outside-in scan results'] : []),
    ...(estateError ? [`${oiError ? 't' : 'T'}he records that point outside what is scanned`] : []),
  ]

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Target size={22} className="text-accent" /> Attack Surface
        </h1>
        <p className="text-ink2 text-sm mt-1">
          The view from outside of {org ? 'your entire estate, in every cloud' : scopeCaption(scope)}. It lists every
          internet-facing asset that MonitorCloud proved reachable. It also shows which of them start a <b>validated
          exploit path</b> to a crown-jewel datastore or an admin capability. Validated means the effective
          configuration proves the whole path (every network gate is open, and the exploitability gate too). It does
          not mean the path is being exploited.
        </p>
      </div>

      {/* KPI row (Validated / Sensitive clickable as filters) */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-5 gap-3 mb-5">
        <Kpi label="Internet-facing" value={c.total} tone="var(--ink)" />
        <Kpi label="Validated exploit paths" value={c.validated_paths} tone="var(--crit)"
             active={f.validatedOnly} dim={!f.validatedOnly && f.sev !== null}
             onClick={() => setF((p) => ({ ...p, validatedOnly: !p.validatedOnly }))} />
        <Kpi label="Reach admin" value={c.reaches_admin} tone="var(--crit)" />
        <Kpi label="Reach crown data" value={c.reaches_crown} tone="var(--gold)" />
        <Kpi label="Sensitive ports" value={c.sensitive_ports} tone="var(--high)" />
      </div>

      {/* reachability split banner */}
      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 mb-4 text-xs text-ink3">
        <span className="inline-flex items-center gap-1" style={{ color: 'var(--crit)' }}>
          <Unlock size={12} /> {c.unconditional} reachable now
        </span>
        <span className="inline-flex items-center gap-1" style={{ color: 'var(--med)' }}>
          <Lock size={12} /> {c.conditioned} condition-guarded
        </span>
        {Object.entries(c.by_kind).sort((a, b) => b[1] - a[1]).map(([k, n]) => (
          <span key={k}><b className="text-ink2 tabular-nums">{n}</b> {nodeMeta(k).label}</span>
        ))}
      </div>

      {/* filter bar */}
      <Card className="p-3 mb-4 flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[180px]">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input
            value={f.q} onChange={(e) => setF((p) => ({ ...p, q: e.target.value }))}
            placeholder="Search asset, id, or kind…"
            className="w-full rounded-lg border border-line bg-panel2 pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 focus:outline-none focus:border-accent"
          />
        </div>
        <select
          value={f.sev ?? 'ALL'} onChange={(e) => setF((p) => ({ ...p, sev: e.target.value === 'ALL' ? null : e.target.value }))}
          className="rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm text-ink2 focus:outline-none focus:border-accent"
        >
          <option value="ALL">All severities</option>
          {SEV_RANK.map((s) => <option key={s} value={s}>{s}</option>)}
        </select>
        {providers.length > 1 && (
          <select
            aria-label="Cloud"
            value={f.provider ?? 'ALL'} onChange={(e) => setF((p) => ({ ...p, provider: e.target.value === 'ALL' ? null : e.target.value }))}
            className="rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm text-ink2 focus:outline-none focus:border-accent"
          >
            <option value="ALL">All clouds</option>
            {providers.map((p) => <option key={p} value={p}>{PROVIDER_LABEL[p as Provider] ?? p}</option>)}
          </select>
        )}
        <button
          onClick={() => setF((p) => ({ ...p, validatedOnly: !p.validatedOnly }))}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-semibold transition-colors ${
            f.validatedOnly ? 'bg-accentdim text-accent' : 'text-ink2 hover:bg-panel2 border border-line'}`}
        >
          <ShieldAlert size={13} /> Validated only
        </button>
        {dirty && (
          <button onClick={() => setF(BLANK)} className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2">
            <RotateCcw size={13} /> Reset
          </button>
        )}
      </Card>

      <CoverageNote cov={data.coverage} />
      <HistoryNote h={data.history} />
      <LimitedExposureNote le={data.limited_exposure} />
      {!org && <OutsideInPanel scope={scope} onRead={onOutsideIn} />}
      {!org && <DastImportPanel scope={scope} />}
      {(org || providerOf(scope) === 'aws') && <OutsideEstateSection scope={scope} org={org} onRead={onEstate} />}

      {/* assets */}
      {assets.length === 0
        ? <Card className="p-4"><Empty icon={<Radio size={22} />}>{surfaceEmptyText(data.coverage, failedReads)}</Empty></Card>
        : visible.length === 0
          ? <Card className="p-4"><Empty icon={<Target size={22} />}>No assets match these filters.</Empty></Card>
          : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {visible.map((a) => <AssetRow key={`${a.account ?? ''}:${a.id}`} a={a} org={org} scope={scope} />)}
            </div>
          )}
    </div>
  )
}
