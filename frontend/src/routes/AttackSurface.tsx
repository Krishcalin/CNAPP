import { useMemo, useState } from 'react'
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
import type { SurfaceAsset, SurfaceCoverage } from '../api/types'
import { coverageGaps, emptySurfaceText } from '../lib/easm'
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

// ── one internet-facing asset ─────────────────────────────────────────────────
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
        <span className="shrink-0 inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[12px] font-bold uppercase tracking-wide"
              style={{ color: s.fg, background: s.bg }}>
          {a.severity}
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
              ? 'This asset carries no account, so its detail page cannot be opened.'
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

  const assets = useMemo(() => data?.assets ?? [], [data])
  const visible = useMemo(() => assets.filter((a) => matches(a, f)), [assets, f])
  const dirty = f.q !== '' || f.sev !== null || f.validatedOnly || f.provider !== null
  const providers = useMemo(() => [...new Set(assets.map((a) => a.provider ?? 'aws'))].sort(), [assets])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  const c = data.counts

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Target size={22} className="text-accent" /> Attack Surface
        </h1>
        <p className="text-ink2 text-sm mt-1">
          The outside-in view of {org ? 'your entire estate, every cloud' : scopeCaption(scope)}: every
          internet-facing asset MonitorCloud proved reachable, and which of them anchor a <b>validated
          exploit path</b> to a crown-jewel datastore or an admin capability. Validated means proven end to
          end by effective configuration (every network gate open, plus the exploitability gate), not
          actively exploited.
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

      {/* assets */}
      {assets.length === 0
        ? <Card className="p-4"><Empty icon={<Radio size={22} />}>{emptySurfaceText(data.coverage)}</Empty></Card>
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
