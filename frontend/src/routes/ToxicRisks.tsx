/**
 * ToxicRisks — the crown-jewel worklist.
 *
 * Not 20,000 findings: the short, ranked list of resources where several
 * independent risk properties STACK — publicly exposed, exploitable, reaches
 * sensitive data, reaches admin, and confirmed-reachable. Fused from the attack
 * paths OverWatch already computes (lib/toxic.ts), grouped per entry resource,
 * so a resource that reaches BOTH data and admin on separate paths shows all five.
 * Each row names exactly which properties it stacks — the explanation is the row.
 */
import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import { Biohazard, Globe, Bug, Database, KeyRound, Waypoints, ArrowRight, Zap, Info } from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty } from '../components/ui'
import { sevColor, sevBg } from '../lib/format'
import { shortLabel } from '../lib/nodes'
import { capNote } from '../lib/cap'
import { toxicRisks, toxicTier, TOXIC_FACTORS, type ToxicRisk, type ToxicFactorKey }
  from '../lib/toxic'
import type { OrgOverview, AccountSummary, AttackPath, OrgAttackPaths } from '../api/types'

const FACTOR_ICON: Record<ToxicFactorKey, typeof Globe> = {
  exposed: Globe, exploitable: Bug, sensitiveData: Database, privilege: KeyRound, reachable: Waypoints,
}
const FACTOR_TONE: Record<ToxicFactorKey, string> = {
  exposed: 'var(--high)', exploitable: 'var(--crit)', sensitiveData: 'var(--gold)',
  privilege: 'var(--accent)', reachable: 'var(--med)',
}

// ── the N/5 badge, coloured by tier ───────────────────────────────────────────
function ToxicBadge({ count }: { count: number }) {
  const tier = toxicTier(count)
  const c = sevColor(tier.sev)
  return (
    <div className="w-[54px] shrink-0 rounded-lg px-1.5 py-1 text-center leading-none" style={{ background: sevBg(tier.sev) }}
      title={`${count} of 5 toxic properties stack on this resource`}>
      <div className="font-mono text-[15px] font-extrabold tabular-nums" style={{ color: c }}>{count}<span className="text-[10px] opacity-70">/5</span></div>
      <div className="text-[8px] font-bold uppercase tracking-wide mt-0.5" style={{ color: c, opacity: 0.85 }}>factors</div>
    </div>
  )
}

// ── one factor chip: lit when present, ghosted when absent ─────────────────────
function FactorChip({ k, on }: { k: ToxicFactorKey; on: boolean }) {
  const def = TOXIC_FACTORS.find((f) => f.key === k)!
  const Icon = FACTOR_ICON[k]
  const tone = FACTOR_TONE[k]
  return (
    <span className="inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[10px] font-semibold border"
      title={`${def.label} — ${def.hint}`}
      style={on
        ? { color: tone, background: `color-mix(in srgb, ${tone} 13%, transparent)`, borderColor: `color-mix(in srgb, ${tone} 35%, transparent)` }
        : { color: 'var(--ink3)', background: 'transparent', borderColor: 'var(--line)', opacity: 0.5 }}>
      <Icon size={11} /> {def.label}
    </span>
  )
}

function Row({ r }: { r: ToxicRisk }) {
  const tier = toxicTier(r.factorCount)
  return (
    <div className="flex items-start gap-3 px-4 py-3 border-l-2 hover:bg-panel2/50 transition-colors"
      style={{ borderColor: sevColor(tier.sev) }}>
      <ToxicBadge count={r.factorCount} />
      <div className="min-w-0 flex-1">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-[13px] font-bold text-ink truncate" title={r.resource}>{shortLabel(r.resource)}</span>
          <span className="text-[10px] font-bold uppercase tracking-wide px-1.5 py-0.5 rounded"
            style={{ color: sevColor(tier.sev), background: sevBg(tier.sev) }}>{tier.label}</span>
          {r.kev && <span className="text-[10px] font-bold rounded px-1.5 py-0.5" style={{ color: 'var(--crit)', background: 'var(--critbg)' }}>KEV</span>}
          {r.activeThreat && <span className="inline-flex items-center gap-0.5 text-[10px] font-bold rounded px-1.5 py-0.5" style={{ color: 'var(--high)', background: 'var(--highbg)' }}><Zap size={10} /> active</span>}
          {r.account && <span className="font-mono text-[10px] text-ink3 ml-auto">{r.account}</span>}
        </div>
        <div className="flex items-center gap-1.5 flex-wrap mt-1.5">
          {TOXIC_FACTORS.map((f) => <FactorChip key={f.key} k={f.key} on={r.factors[f.key]} />)}
        </div>
        <p className="text-[11px] text-ink3 mt-1.5 line-clamp-2">{r.rationale}</p>
        <div className="flex items-center gap-2 mt-1.5 flex-wrap">
          <span className="text-[10px] text-ink3">
            {r.pathCount} path{r.pathCount === 1 ? '' : 's'}
            {r.dataPaths > 0 && ` · ${r.dataPaths} to data`}
            {r.adminPaths > 0 && ` · ${r.adminPaths} to admin`}
          </span>
          {r.drivingFindings.slice(0, 3).map((f, i) => (
            <span key={i} className="font-mono text-[9px] rounded px-1 py-0.5" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>{f}</span>
          ))}
          {capNote(3, r.drivingFindings.length) && <span className="text-[9px] text-ink3">{capNote(3, r.drivingFindings.length)}</span>}
        </div>
      </div>
      <div className="shrink-0 flex flex-col items-end gap-1">
        <span className="font-mono text-lg font-extrabold tabular-nums leading-none" style={{ color: sevColor(r.severity) }}>{Math.round(r.score)}</span>
        <Link to={`/attack-paths?path=${encodeURIComponent(r.topPathId)}`}
          className="inline-flex items-center gap-1 text-[11px] font-semibold text-accent hover:underline">
          Open path <ArrowRight size={11} />
        </Link>
      </div>
    </div>
  )
}

export function ToxicRisks() {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  const [combosOnly, setCombosOnly] = useState(true)   // 3+ factors = the real toxic combinations
  const [picked, setPicked] = useState<Set<ToxicFactorKey>>(new Set())

  const { data, loading, error } = useFetch<{ paths: AttackPath[] }>(async () => {
    const base = isOrg ? api.orgOverview() : api.accountSummary(scope)
    const [d, xa] = await Promise.all([
      base,
      isOrg ? api.orgAttackPaths().catch(() => null) : Promise.resolve(null),
    ])
    const paths = isOrg ? (d as OrgOverview).top_attack_paths : (d as AccountSummary).attack_paths
    const xpaths = (xa as OrgAttackPaths | null)?.paths ?? []
    return { paths: [...(paths ?? []), ...xpaths] }
  }, [scope])

  const result = useMemo(() => toxicRisks(data?.paths ?? [], { minFactors: 2 }), [data])

  const shown = useMemo(() => result.risks.filter((r) => {
    if (r.factorCount < (combosOnly ? 3 : 2)) return false
    for (const k of picked) if (!r.factors[k]) return false
    return true
  }), [result, combosOnly, picked])

  const toggleFactor = (k: ToxicFactorKey) =>
    setPicked((cur) => { const n = new Set(cur); n.has(k) ? n.delete(k) : n.add(k); return n })

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />

  const c = result.counts
  const tile = (n: number, label: string, tone?: string) => (
    <div className="rounded-xl border border-line bg-panel px-4 py-3">
      <div className="font-mono text-2xl font-extrabold tabular-nums" style={{ color: tone ?? 'var(--ink)' }}>{n}</div>
      <div className="text-[11px] text-ink3 mt-0.5 leading-tight">{label}</div>
    </div>
  )

  return (
    <div className="p-6 md:p-8 max-w-[1400px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Biohazard size={22} className="text-crit" /> Toxic Risks
        </h1>
        <p className="text-ink2 text-sm mt-1 max-w-3xl">
          The resources where risk properties stack — publicly exposed, exploitable, reaching sensitive
          data, reaching admin, on a confirmed-reachable path. One ranked worklist, not 20,000 findings.
        </p>
        <p className="text-ink3 text-xs mt-1">
          {isOrg ? 'Organization' : `Account ${scope}`} · {c.total} resources stack two or more
          {c.five > 0 && ` · ${c.five} crown jewel${c.five === 1 ? '' : 's'} (all five)`}
        </p>
      </div>

      <div className="grid grid-cols-2 md:grid-cols-5 gap-3 mb-5">
        {tile(c.five, 'All five — crown jewels', c.five ? 'var(--crit)' : undefined)}
        {tile(c.fourPlus, 'Four or more factors', c.fourPlus ? 'var(--crit)' : undefined)}
        {tile(c.threePlus, 'Three or more (toxic)', c.threePlus ? 'var(--high)' : undefined)}
        {tile(c.exposedToData, 'Exposed → sensitive data', c.exposedToData ? 'var(--high)' : undefined)}
        {tile(c.kev, 'With an exploited CVE', c.kev ? 'var(--crit)' : undefined)}
      </div>

      <div className="flex items-center gap-2 flex-wrap mb-4">
        <button onClick={() => setCombosOnly((v) => !v)}
          className="rounded-lg px-2.5 py-1 text-xs font-semibold border transition-colors"
          style={combosOnly
            ? { borderColor: 'var(--crit)', background: 'var(--critbg)', color: 'var(--crit)' }
            : { borderColor: 'var(--line)', background: 'var(--panel)', color: 'var(--ink2)' }}>
          Toxic combinations only (3+)
        </button>
        <span className="w-px h-5 mx-1" style={{ background: 'var(--line)' }} />
        {TOXIC_FACTORS.map((f) => {
          const Icon = FACTOR_ICON[f.key]; const on = picked.has(f.key)
          return (
            <button key={f.key} onClick={() => toggleFactor(f.key)} title={f.hint}
              className="inline-flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-semibold border transition-colors"
              style={on
                ? { borderColor: FACTOR_TONE[f.key], background: `color-mix(in srgb, ${FACTOR_TONE[f.key]} 12%, transparent)`, color: FACTOR_TONE[f.key] }
                : { borderColor: 'var(--line)', background: 'var(--panel)', color: 'var(--ink2)' }}>
              <Icon size={12} /> {f.label}
            </button>
          )
        })}
        <span className="text-xs text-ink3 ml-auto">{shown.length} shown</span>
      </div>

      {shown.length === 0 ? (
        <Card><Empty icon={<Biohazard size={28} />}>
          {result.counts.total === 0
            ? 'No resource stacks two or more risk properties in this scope — nothing toxic to triage.'
            : 'No resource matches the current filters. Lower to 2+ factors or clear a factor filter.'}
        </Empty></Card>
      ) : (
        <Card className="p-0 overflow-hidden">
          <div className="divide-y" style={{ borderColor: 'var(--line2)' }}>
            {shown.map((r) => <Row key={`${r.account ?? ''}:${r.resource}`} r={r} />)}
          </div>
        </Card>
      )}

      <div className="flex items-start gap-2 mt-4 text-[11px] text-ink3 leading-relaxed">
        <Info size={13} className="shrink-0 mt-0.5" />
        <p>
          Ranked by how many of the five properties stack on one resource, then by its worst attack-path
          score. The properties come straight from the attack-path correlator — this view fuses them per
          resource; it invents no new score. “Open path” drills into the worst path behind the resource.
        </p>
      </div>
    </div>
  )
}
