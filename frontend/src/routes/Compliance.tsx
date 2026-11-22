import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { ShieldCheck, ChevronRight, Waypoints, Info, ExternalLink } from 'lucide-react'
import { useScope } from '../state/scope'
import { CoverageBanner } from '../components/CoverageGate'
import { useFetch } from '../lib/useFetch'
import { useScopedTo } from '../lib/deeplink'
import { api } from '../api/client'
import { activeAccountIds } from '../lib/orgdata'
import { Card, Loader, ErrorNote, StackBar } from '../components/ui'
import { scoreColor } from '../lib/format'
import { assessedControls } from '../lib/crosswalk'
import { controlsLine, mergeAll } from '../lib/complianceDetail'
import { buildHeatmap } from '../lib/complianceHeatmap'
import { ComplianceHeatmap } from '../components/ComplianceHeatmap'
import type { AccountCompliance, ComplianceFramework, ComplianceFrameworkMeta } from '../api/types'

type Conf = 'any' | 'high' | 'medium' | 'low'
const CONF_COLOR: Record<string, string> = { high: 'var(--low)', medium: 'var(--med)', low: 'var(--crit)' }

interface Bundle {
  comp: AccountCompliance
  /** each account's own scorecard: the heatmap's rows (one, outside the organization view) */
  accounts: { id: string; comp: AccountCompliance }[]
  meta: Map<string, ComplianceFrameworkMeta>
  version: string
}

function ConfPill({ mix }: { mix?: { high: number; medium: number; low: number } }) {
  if (!mix) return null
  return (
    <div className="flex items-center gap-1 text-[11px] font-bold">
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
  const scoped = useScopedTo()
  const unassessed = assessedControls(card) === 0
  const pass = !unassessed && card.pass_rate >= minConf
  const failed = [...new Set(card.failed_controls)].length
  return (
    <Card dataTour={`framework-${id}`} className="overflow-hidden">
      <div className="p-5">
        <div className="flex items-start justify-between gap-2 mb-1">
          <div className="min-w-0">
            <div className="font-bold text-ink truncate">{meta?.name ?? id}</div>
            <div className="text-[12px] text-ink3 flex items-center gap-1.5 mt-0.5 flex-wrap">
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
            <Link to={scoped(`/compliance/framework/${encodeURIComponent(id)}`)}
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
          {meta.description && <p className="text-[12px] text-ink3 leading-relaxed mb-1">{meta.description}</p>}
          {meta.sources.map((s, i) => (
            <a key={i} href={s} target="_blank" rel="noreferrer" className="text-[12px] text-accent flex items-center gap-1 truncate"><ExternalLink size={10} className="shrink-0" /> {s}</a>
          ))}
        </div>
      )}
    </Card>
  )
}

// One framework's failing controls and their findings: routes/ComplianceFramework.tsx.

export function Compliance() {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  const [minConf, setMinConf] = useState(80)     // conformance-% threshold (pass/fail label)
  const [conf, setConf] = useState<Conf>('any')  // mapping-confidence tier (re-derives)
  const [fam, setFam] = useState('all')

  const { data, loading, error } = useFetch<Bundle>(
    () => Promise.all([
      (isOrg ? activeAccountIds() : Promise.resolve([scope])).then((ids) => Promise.all(ids.map((id) =>
        api.accountCompliance(id, { minConfidence: conf === 'any' ? undefined : conf }).then((comp) => ({ id, comp }))))),
      api.complianceFrameworks(),
    ]).then(([accounts, fw]) => ({
      accounts, comp: isOrg ? mergeAll(accounts.map((a) => a.comp)) : accounts[0].comp,
      meta: new Map(fw.frameworks.map((m) => [m.id, m])), version: fw.crosswalk_version,
    })),
    [scope, conf])
  const heat = useMemo(() => (data ? buildHeatmap(data.accounts, data.comp, data.meta) : null), [data])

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

      {isOrg && <CoverageBanner what="these pass rates" />}

      {/* the heatmap first: every framework for every account at a glance, then the cards */}
      {heat && <ComplianceHeatmap map={heat} singleScope={isOrg ? null : scope} />}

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
        <span className="text-xs text-ink3">— coverage inferred from the NIST 800-53 controls</span>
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
        <span>Crosswalk-derived frameworks are inferred from the NIST 800-53 control that each check is tagged with. The mapping uses published authoritative crosswalks, and each mapping shows its confidence. These frameworks are <b>informational</b>. Confirm the exact scope and applicability with your assessor. The 5 directly-tested frameworks carry per-check control tags. Crosswalk {data.version}.</span>
      </div>
    </div>
  )
}
