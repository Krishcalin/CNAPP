import { useState } from 'react'
import { Link, useParams } from 'react-router'
import { ShieldCheck, ChevronRight, Waypoints, Info, ExternalLink, ArrowLeft, ArrowRight } from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { activeAccountIds } from '../lib/orgdata'
import { Card, Loader, ErrorNote, Empty, StackBar, SevDot } from '../components/ui'
import { scoreColor } from '../lib/format'
import { assessedControls, mergeScorecard } from '../lib/crosswalk'
import type { AccountCompliance, ComplianceScorecard, ComplianceFramework, ComplianceFrameworkMeta, FindingCatalogEntry } from '../api/types'

type Conf = 'any' | 'high' | 'medium' | 'low'
const CONF_COLOR: Record<string, string> = { high: 'var(--low)', medium: 'var(--med)', low: 'var(--crit)' }

// "12/30 assessed · 4 failing · 18 not evaluated": the denominator is what was assessed,
// and the controls nobody could evaluate are named rather than folded into either side.
function controlsLine(card: ComplianceFramework): string {
  const ne = card.controls_not_evaluated ?? 0
  return `${card.controls_passed}/${assessedControls(card)} assessed controls · ${card.controls_failed} failing`
    + (ne ? ` · ${ne} not evaluated` : '')
}

function mergeAll(list: AccountCompliance[]): AccountCompliance {
  const native: ComplianceScorecard = {}, derived: ComplianceScorecard = {}
  for (const c of list) { mergeScorecard(native, c.native); mergeScorecard(derived, c.derived) }
  return { native, derived, crosswalk_version: list[0]?.crosswalk_version ?? '', min_confidence: list[0]?.min_confidence ?? null }
}

interface Bundle { comp: AccountCompliance; meta: Map<string, ComplianceFrameworkMeta>; version: string }

function ConfPill({ mix }: { mix?: { high: number; medium: number; low: number } }) {
  if (!mix) return null
  return (
    <div className="flex items-center gap-1 text-[10px] font-bold">
      {(['high', 'medium', 'low'] as const).map((k) => mix[k] > 0 && (
        <span key={k} className="rounded px-1.5 py-0.5" style={{ color: CONF_COLOR[k], background: `color-mix(in srgb, ${CONF_COLOR[k]} 13%, transparent)` }}>
          {k[0].toUpperCase()}{mix[k]}
        </span>
      ))}
    </div>
  )
}

function FrameworkCard({ id, card, meta, minConf }:
  { id: string; card: ComplianceFramework; meta?: ComplianceFrameworkMeta; minConf: number }) {
  const [srcOpen, setSrcOpen] = useState(false)
  const unassessed = assessedControls(card) === 0
  const pass = !unassessed && card.pass_rate >= minConf
  const failed = [...new Set(card.failed_controls)].length
  return (
    <Card dataTour={`framework-${id}`} className="overflow-hidden">
      <div className="p-5">
        <div className="flex items-start justify-between gap-2 mb-1">
          <div className="min-w-0">
            <div className="font-bold text-ink truncate">{meta?.name ?? id}</div>
            <div className="text-[11px] text-ink3 flex items-center gap-1.5 mt-0.5 flex-wrap">
              {meta?.version && <span>v{meta.version}</span>}
              {meta?.authority && <span>· {meta.authority}</span>}
              {card.derived && <span className="inline-flex items-center gap-1" style={{ color: 'var(--accent)' }}><Waypoints size={10} /> via NIST 800-53</span>}
            </div>
          </div>
          {unassessed
            ? <span className="shrink-0 text-xs font-bold px-2 py-0.5 rounded-full text-ink3 bg-line/40">Not evaluated</span>
            : <span className="shrink-0 text-xs font-bold px-2 py-0.5 rounded-full" style={{ color: pass ? 'var(--low)' : 'var(--crit)', background: pass ? 'var(--lowbg)' : 'var(--critbg)' }}>{pass ? 'Pass' : 'Fail'}</span>}
        </div>
        <div className="flex items-end gap-2 mb-2 mt-2">
          {unassessed
            ? <span className="text-sm font-semibold text-ink3 leading-none">No control in this framework could be evaluated in this scope</span>
            : <span className="text-3xl font-extrabold tabular-nums leading-none" style={{ color: scoreColor(card.pass_rate) }}>{card.pass_rate.toFixed(0)}%</span>}
          <span className="text-xs text-ink3 mb-0.5">{controlsLine(card)}</span>
          {card.derived && <span className="ml-auto"><ConfPill mix={card.confidence_mix} /></span>}
        </div>
        <StackBar parts={[{ value: card.controls_passed, color: scoreColor(card.pass_rate) }, { value: card.controls_failed, color: 'var(--line)' }]} />
        <div className="flex items-center gap-3 mt-3">
          {failed > 0 && (
            <Link to={`/compliance/framework/${encodeURIComponent(id)}`}
              className="flex items-center gap-1 text-xs font-semibold text-accent hover:underline">
              <ChevronRight size={13} /> {failed} failing control{failed === 1 ? '' : 's'}
            </Link>
          )}
          {meta && meta.sources.length > 0 && (
            <button onClick={() => setSrcOpen((v) => !v)} className="flex items-center gap-1 text-xs text-ink3 hover:text-ink ml-auto"><Info size={12} /> sources</button>
          )}
        </div>
      </div>
      {srcOpen && meta && (
        <div className="px-5 pb-4 border-t border-line2 pt-3 flex flex-col gap-1">
          {meta.description && <p className="text-[11px] text-ink3 leading-relaxed mb-1">{meta.description}</p>}
          {meta.sources.map((s, i) => (
            <a key={i} href={s} target="_blank" rel="noreferrer" className="text-[11px] text-accent flex items-center gap-1 truncate"><ExternalLink size={10} className="shrink-0" /> {s}</a>
          ))}
        </div>
      )}
    </Card>
  )
}

// ── framework detail: the failing controls for one framework, each with the findings
//    that drive it (opened from a card's "N failing controls" link). ─────────────────
const RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }

function drivingFindings(findings: FindingCatalogEntry[], id: string, card: ComplianceFramework, ctrl: string): FindingCatalogEntry[] {
  const failing = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN')
  if (card.derived) {
    const via = new Set(card.control_provenance?.[ctrl]?.via_nist ?? [])
    return failing.filter((f) => via.has(f.compliance?.['NIST']))
  }
  return failing.filter((f) => f.compliance?.[id] === ctrl)
}

function FindingRow({ f }: { f: FindingCatalogEntry }) {
  return (
    <Link to="/findings" className="flex items-start gap-2 py-2 hover:bg-panel2 rounded-lg px-2 -mx-2 transition-colors">
      <SevDot sev={f.severity} size={9} />
      <div className="min-w-0 flex-1">
        <div className="text-sm font-semibold text-ink flex items-center gap-2">{f.check_id}<span className="text-[11px] font-normal text-ink3">{f.section}</span></div>
        {f.risk && <div className="text-xs text-ink3 mt-0.5 line-clamp-2">{f.risk}</div>}
      </div>
      {f.count > 1 && <span className="text-[11px] text-ink3 font-mono shrink-0 mt-0.5">×{f.count}</span>}
    </Link>
  )
}

export function FrameworkDetail() {
  // react-router already URL-decodes path params, so the raw value IS the framework id.
  // A second decodeURIComponent here double-decoded ids containing '%' and threw a URIError
  // on a crafted link like /compliance/framework/%, blanking the whole console (no boundary).
  const { id = '' } = useParams()
  const { scope } = useScope()
  const isOrg = scope === 'org'
  const { data, loading, error } = useFetch(
    () => Promise.all([
      isOrg
        ? activeAccountIds().then((ids) => Promise.all(ids.map((i) => api.accountCompliance(i)))).then(mergeAll)
        : api.accountCompliance(scope),
      api.complianceFrameworks(),
      isOrg ? api.orgFindings() : api.findings(scope),
    ]).then(([comp, fw, findings]) => ({
      comp, meta: new Map(fw.frameworks.map((m) => [m.id, m])), findings: findings as FindingCatalogEntry[],
    })), [scope, id])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  const card = data.comp.native[id] ?? data.comp.derived[id]
  const meta = data.meta.get(id)
  const back = <Link to="/compliance" className="inline-flex items-center gap-1 text-sm text-accent hover:underline mb-3"><ArrowLeft size={15} /> Compliance</Link>

  if (!card) {
    return <div className="p-6 md:p-8 max-w-[1440px] mx-auto">{back}<Card><Empty icon={<ShieldCheck size={26} />}>No scorecard for <b>{id}</b> in this scope.</Empty></Card></div>
  }

  const failed = [...new Set(card.failed_controls)].sort()
  const prov = card.control_provenance ?? {}

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      {back}
      <div className="flex items-start justify-between gap-4 mb-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><ShieldCheck size={22} className="text-accent" /> {meta?.name ?? id}</h1>
          <p className="text-ink2 text-sm mt-1 flex items-center gap-1.5 flex-wrap">
            {meta?.version && <span>v{meta.version}</span>}{meta?.authority && <span>· {meta.authority}</span>}
            <span>· {isOrg ? 'Organization' : `Account ${scope}`}</span>
            {card.derived && <span className="inline-flex items-center gap-1" style={{ color: 'var(--accent)' }}>· <Waypoints size={11} /> derived via NIST 800-53</span>}
          </p>
        </div>
        <div className="text-right">
          {assessedControls(card) === 0
            ? <div className="text-sm font-semibold text-ink3 leading-none">Not evaluated in this scope</div>
            : <div className="text-3xl font-extrabold tabular-nums leading-none" style={{ color: scoreColor(card.pass_rate) }}>{card.pass_rate.toFixed(0)}%</div>}
          <div className="text-xs text-ink3 mt-1">{controlsLine(card)}</div>
        </div>
      </div>
      <div className="mb-6"><StackBar height={10} parts={[{ value: card.controls_passed, color: scoreColor(card.pass_rate) }, { value: card.controls_failed, color: 'var(--line)' }]} /></div>

      {failed.length === 0 ? (
        <Card><Empty icon={<ShieldCheck size={26} />}>No failing controls — this framework passes in the current scope.</Empty></Card>
      ) : (
        <div className="flex flex-col gap-3">
          {failed.map((ctrl) => {
            const p = prov[ctrl]
            const drivers = drivingFindings(data.findings, id, card, ctrl)
            return (
              <Card key={ctrl} dataTour={`ctrl-${ctrl}`} className="p-4">
                <div className="flex items-center gap-2 flex-wrap mb-2">
                  <span className="font-mono text-sm font-bold text-ink">{ctrl}</span>
                  {p && (
                    <span className="text-[11px] inline-flex items-center gap-1 text-ink3">
                      {p.failed_via?.length
                        ? `failed via NIST ${p.failed_via.join(', ')}`
                        : `mapped from NIST ${p.via_nist.join(', ')}`}
                      <span className="font-bold" style={{ color: CONF_COLOR[p.confidence] }}>· {p.confidence} confidence</span>
                    </span>
                  )}
                  <span className="ml-auto text-xs font-semibold" style={{ color: 'var(--crit)' }}>{drivers.length} finding{drivers.length === 1 ? '' : 's'}</span>
                </div>
                {drivers.length > 0 ? (
                  <div className="flex flex-col divide-y divide-line/60">{drivers.sort((a, b) => (RANK[a.severity] ?? 9) - (RANK[b.severity] ?? 9)).map((f) => <FindingRow key={f.check_id} f={f} />)}</div>
                ) : (
                  <div className="text-xs text-ink3">{card.derived
                    ? 'Failed transitively through its NIST 800-53 mapping; open the directly-tested frameworks for the underlying findings.'
                    : 'No finding detail is mapped to this control in the current scope.'}</div>
                )}
              </Card>
            )
          })}
          <Link to="/findings" className="inline-flex items-center gap-1.5 text-sm font-semibold text-accent hover:underline self-start mt-1">
            View all findings <ArrowRight size={13} />
          </Link>
        </div>
      )}
    </div>
  )
}

export function Compliance() {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  const [minConf, setMinConf] = useState(80)     // conformance-% threshold (pass/fail label)
  const [conf, setConf] = useState<Conf>('any')  // mapping-confidence tier (re-derives)
  const [fam, setFam] = useState('all')

  const { data, loading, error } = useFetch<Bundle>(
    () => Promise.all([
      isOrg
        ? activeAccountIds().then((ids) => Promise.all(ids.map((id) => api.accountCompliance(id, { minConfidence: conf === 'any' ? undefined : conf })))).then(mergeAll)
        : api.accountCompliance(scope, { minConfidence: conf === 'any' ? undefined : conf }),
      api.complianceFrameworks(),
    ]).then(([comp, fw]) => ({ comp, meta: new Map(fw.frameworks.map((m) => [m.id, m])), version: fw.crosswalk_version })),
    [scope, conf])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  const { comp, meta } = data
  const native = Object.entries(comp.native)
  const families = ['all', ...[...new Set([...meta.values()].filter((m) => !m.native).map((m) => m.family))].sort()]
  const derived = Object.entries(comp.derived)
    .filter(([id]) => fam === 'all' || meta.get(id)?.family === fam)
    .sort((a, b) => a[1].pass_rate - b[1].pass_rate)
  const passingD = derived.filter(([, c]) => assessedControls(c) > 0 && c.pass_rate >= minConf).length

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="flex items-start justify-between gap-4 mb-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><ShieldCheck size={22} className="text-accent" /> Compliance</h1>
          <p className="text-ink2 text-sm mt-1">{isOrg ? 'Organization' : `Account ${scope}`} · {native.length} directly tested + {derived.length} crosswalk-derived · {passingD}/{derived.length} derived at ≥ {minConf}%</p>
        </div>
        <label className="flex items-center gap-2 text-sm text-ink2">
          Min conformance
          <input type="number" min={0} max={100} value={minConf}
            onChange={(e) => setMinConf(Math.max(0, Math.min(100, Number(e.target.value) || 0)))}
            className="w-16 rounded-lg border border-line bg-panel px-2 py-1 text-sm text-ink text-right tabular-nums" /> %
        </label>
      </div>

      {/* directly tested (native) */}
      <div className="flex items-center gap-2 mb-3">
        <span className="h-[3px] w-6 rounded ow-grad" />
        <span className="text-sm font-bold text-ink">Directly tested</span>
        <span className="text-xs text-ink3">— {native.length} frameworks with per-check control tags</span>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4 mb-8">
        {native.map(([fw, c]) => <FrameworkCard key={fw} id={fw} card={c} meta={meta.get(fw)} minConf={minConf} />)}
      </div>

      {/* crosswalk-derived */}
      <div className="flex items-center gap-2 mb-3 flex-wrap">
        <span className="h-[3px] w-6 rounded ow-grad" />
        <span className="text-sm font-bold text-ink">Crosswalk-derived via NIST 800-53</span>
        <span className="text-xs text-ink3">— coverage inferred from the NIST spine</span>
        <div className="ml-auto flex items-center gap-2 flex-wrap">
          <select value={fam} onChange={(e) => setFam(e.target.value)} className="rounded-lg border border-line bg-panel px-2 py-1 text-xs text-ink capitalize">
            {families.map((f) => <option key={f} value={f}>{f === 'all' ? 'all families' : f}</option>)}
          </select>
          <span className="text-xs text-ink3">confidence</span>
          {(['any', 'high', 'medium', 'low'] as Conf[]).map((k) => (
            <button key={k} onClick={() => setConf(k)}
              className="rounded-lg px-2 py-1 text-xs font-semibold border transition-colors capitalize"
              style={{ borderColor: conf === k ? (k === 'any' ? 'var(--accent)' : CONF_COLOR[k]) : 'var(--line)',
                color: conf === k ? (k === 'any' ? 'var(--accent)' : CONF_COLOR[k]) : 'var(--ink3)',
                background: conf === k ? 'var(--panel2)' : 'var(--panel)' }}>{k}</button>
          ))}
        </div>
      </div>
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
        {derived.map(([fw, c]) => <FrameworkCard key={fw} id={fw} card={c} meta={meta.get(fw)} minConf={minConf} />)}
      </div>

      <div className="flex items-start gap-2 mt-6 rounded-xl border border-line px-4 py-3 text-xs text-ink2" style={{ background: 'var(--panel2)' }}>
        <Info size={14} className="mt-0.5 shrink-0 text-ink3" />
        <span>Crosswalk-derived frameworks are inferred from the NIST 800-53 control each check is tagged with, using published authoritative crosswalks (confidence shown per mapping). They are <b>informational</b> — confirm exact scope and applicability with your assessor. The 5 directly-tested frameworks carry per-check control tags. Crosswalk {data.version}.</span>
      </div>
    </div>
  )
}
