/**
 * One compliance framework: its failing controls, and for each the findings that fail it,
 * explained. Opened from a framework card's "N failing controls" link on Compliance.
 *
 * A finding here is a check, once, with every account and resource it failed on listed
 * under it (lib/complianceDetail). Each says what kind of finding it is (misconfiguration,
 * vulnerability, data risk, code weakness), which cloud it is in, what the risk and the
 * impact are, what the scan saw on each resource, and how to fix it.
 */
import { useMemo, useState, type ReactNode } from 'react'
import { Link, useParams, useSearchParams } from 'react-router'
import {
  ShieldCheck, Waypoints, ArrowLeft, ArrowRight, ChevronDown, ChevronRight, Search, X,
  Cloud, Bug, Settings2, Database, Code2, type LucideIcon,
} from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { activeAccountIds } from '../lib/orgdata'
import { Card, Loader, ErrorNote, Empty, StackBar, SevDot, Chip, CopyField } from '../components/ui'
import { scoreColor, sevColor, sevBg } from '../lib/format'
import { assessedControls } from '../lib/crosswalk'
import { scopeCaption } from '../lib/scopes'
import {
  controlDetails, controlsLine, filterControls, filtersActive, mergeAll, providerLabel, summarize,
  NO_FILTERS, SEV_ORDER, TYPE_LABEL, TYPE_MEANING, TYPE_ORDER,
  type ControlDetail, type DetailFilters, type Driver, type FindingType,
} from '../lib/complianceDetail'
import type { FindingCatalogEntry } from '../api/types'

const CONF_COLOR: Record<string, string> = { high: 'var(--low)', medium: 'var(--med)', low: 'var(--crit)' }
const SEV_SHORT: Record<string, string> = { CRITICAL: 'Crit', HIGH: 'High', MEDIUM: 'Med', LOW: 'Low' }
const SEV_LABEL: Record<string, string> = { CRITICAL: 'Critical', HIGH: 'High', MEDIUM: 'Medium', LOW: 'Low' }
const TYPE_ICON: Record<FindingType, LucideIcon> = { misconfig: Settings2, vuln: Bug, data: Database, code: Code2 }
const TYPE_TONE: Record<FindingType, string> = {
  misconfig: 'var(--accent)', vuln: 'var(--crit)', data: 'var(--gold)', code: 'var(--info)',
}

const sevParts = (c: Record<string, number>) =>
  SEV_ORDER.filter((s) => c[s]).map((s) => ({ value: c[s], color: sevColor(s) }))
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

function Tile({ n, label, tone }: { n: number | string; label: string; tone?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[92px]">
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{n}</div>
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
    </div>
  )
}

function TypeChip({ t }: { t: FindingType }) {
  const Icon = TYPE_ICON[t]
  return (
    <span title={TYPE_MEANING[t]} className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-semibold whitespace-nowrap"
      style={{ color: TYPE_TONE[t], background: 'var(--panel2)' }}>
      <Icon size={11} />{TYPE_LABEL[t]}
    </span>
  )
}

function CloudChip({ p }: { p: string }) {
  return <Chip><Cloud size={11} className="mr-1" />{providerLabel(p)}</Chip>
}

function Block({ title, children }: { title: string; children: ReactNode }) {
  return (
    <div>
      <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1.5">{title}</div>
      {children}
    </div>
  )
}

// ── one finding of a control, collapsed to a line and opened to the full write-up ──
function Finding({ d, open, onToggle, findingsHref }: {
  d: Driver; open: boolean; onToggle: () => void; findingsHref: (d: Driver) => string
}) {
  const named = d.resources.filter((r) => r.resource)
  const others = Object.entries(d.compliance)
  return (
    <div className="rounded-xl border border-line bg-panel" style={{ borderLeftWidth: 3, borderLeftColor: sevColor(d.severity) }}>
      <button onClick={onToggle} aria-expanded={open} className="w-full text-left p-3 flex items-start gap-2.5 hover:bg-panel2 rounded-xl transition-colors">
        <span className="mt-0.5 text-ink3 shrink-0">{open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}</span>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2 flex-wrap">
            <span className="font-mono text-sm font-bold text-ink">{d.check_id}</span>
            <span className="inline-flex items-center gap-1 text-xs font-bold px-2 py-0.5 rounded-full" style={{ color: sevColor(d.severity), background: sevBg(d.severity) }}>
              <SevDot sev={d.severity} />{SEV_LABEL[d.severity] ?? d.severity}
            </span>
            <TypeChip t={d.type} />
            <CloudChip p={d.provider} />
            <Chip>{d.section}</Chip>
            {d.status === 'WARN' && <span title="The scan could not confirm this as true or as false. The record does not state the fact."><Chip fg="var(--med)" bg="var(--medbg)">warning</Chip></span>}
          </div>
          <div className={`text-sm text-ink2 mt-1.5 ${open ? '' : 'line-clamp-2'}`}>{d.risk || 'This check has no written risk description.'}</div>
        </div>
        <div className="shrink-0 text-right text-xs text-ink3 tabular-nums">
          <div className="font-semibold text-ink2">{plural(named.length + d.unlisted, 'resource')}</div>
          <div>{plural(d.accounts.length, 'account')}</div>
        </div>
      </button>

      {open && (
        <div className="px-4 pb-4 pt-1 flex flex-col gap-4 border-t border-line2">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-3">
            <Block title="What kind of finding">
              <div className="text-sm text-ink2"><b className="text-ink">{TYPE_LABEL[d.type]}</b> in {providerLabel(d.provider)} ({d.section}). {TYPE_MEANING[d.type]}</div>
            </Block>
            <Block title="Business impact">
              <div className="text-sm text-ink2">{d.impact || 'No impact description is recorded for this check.'}</div>
            </Block>
          </div>

          <Block title={`Affected ${providerLabel(d.provider)} resources · ${named.length + d.unlisted}`}>
            {d.resources.length === 0 ? (
              <div className="text-sm text-ink3">This finding names no resource.</div>
            ) : (
              <div className="rounded-lg border border-line overflow-hidden">
                <div className="max-h-[280px] overflow-y-auto">
                  <table className="w-full text-sm">
                    <thead className="sticky top-0" style={{ background: 'var(--panel2)' }}>
                      <tr className="text-left text-[12px] uppercase tracking-wide text-ink3">
                        <th className="px-3 py-2 font-semibold">Account</th>
                        <th className="px-3 py-2 font-semibold">Resource</th>
                        <th className="px-3 py-2 font-semibold">What the scan found</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-line/60">
                      {d.resources.map((r, i) => (
                        <tr key={`${r.account}|${r.resource}|${i}`} className="align-top">
                          <td className="px-3 py-2 font-mono text-[12px] text-ink2 whitespace-nowrap">{r.account || 'not recorded'}</td>
                          <td className="px-3 py-2 font-mono text-[12px] text-ink break-all">{r.resource || <span className="font-sans text-ink3">the account itself</span>}</td>
                          <td className="px-3 py-2 text-xs text-ink2">
                            {r.status === 'WARN' && <span className="font-semibold mr-1" style={{ color: 'var(--med)' }}>Warning.</span>}
                            {r.message || <span className="text-ink3">Not recorded on this entry.</span>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </div>
            )}
            {d.unlisted > 0 && <div className="text-xs text-ink3 mt-1.5">{plural(d.unlisted, 'more affected resource')} {d.unlisted === 1 ? 'is' : 'are'} counted by the scan but not listed (an entry lists at most 25).</div>}
            {d.noEvidenceReason && <div className="text-xs text-ink3 mt-1.5">{d.noEvidenceReason}</div>}
          </Block>

          <Block title="How to fix it">
            {d.steps.length > 0
              ? <ol className="list-decimal pl-5 text-sm text-ink2 flex flex-col gap-1 mb-2">{d.steps.map((s, i) => <li key={i}>{s}</li>)}</ol>
              : !d.remediation_cmd && <div className="text-sm text-ink3">No remediation is recorded for this check.</div>}
            {d.remediation_cmd && <CopyField text={d.remediation_cmd} />}
          </Block>

          <div className="flex items-center gap-2 flex-wrap">
            {others.length > 0 && <span className="text-[12px] text-ink3">Also mapped to</span>}
            {others.map(([fw, c]) => (
              <span key={fw} className="text-[11px] font-semibold text-ink3 rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)' }}>{fw} {c}</span>
            ))}
            <Link to={findingsHref(d)} className="ml-auto inline-flex items-center gap-1 text-xs font-semibold text-accent hover:underline">
              Open in Findings <ArrowRight size={12} />
            </Link>
          </div>
        </div>
      )}
    </div>
  )
}

export function FrameworkDetail() {
  // react-router already URL-decodes path params, so the raw value IS the framework id.
  // A second decodeURIComponent here double-decoded ids containing '%' and threw a URIError
  // on a crafted link like /compliance/framework/%, blanking the whole console (no boundary).
  const { id = '' } = useParams()
  const { scope } = useScope()
  const [params] = useSearchParams()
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
  const [f, setF] = useState<DetailFilters>(NO_FILTERS)
  const [openKeys, setOpenKeys] = useState<Set<string>>(new Set())

  const card = data ? (data.comp.native[id] ?? data.comp.derived[id]) : undefined
  const controls = useMemo<ControlDetail[]>(
    () => (data && card ? controlDetails(id, card, data.findings, isOrg ? '' : scope) : []),
    [data, card, id, isOrg, scope])
  const sum = useMemo(() => summarize(controls), [controls])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  const meta = data.meta.get(id)
  const keep = params.get('scope') ? `?scope=${encodeURIComponent(params.get('scope')!)}` : ''
  const back = <Link to={`/compliance${keep}`} className="inline-flex items-center gap-1 text-sm text-accent hover:underline mb-3"><ArrowLeft size={15} /> Compliance</Link>

  if (!card) {
    return <div className="p-6 md:p-8 max-w-[1440px] mx-auto">{back}<Card><Empty icon={<ShieldCheck size={26} />}>No scorecard for <b>{id}</b> in this scope.</Empty></Card></div>
  }

  const shown = filterControls(controls, f)
  const dirty = filtersActive(f)
  const allKeys = shown.flatMap((c) => c.drivers.map((d) => `${c.control}|${d.key}`))
  const allOpen = allKeys.length > 0 && allKeys.every((k) => openKeys.has(k))
  const toggle = (k: string) => setOpenKeys((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })
  // the Findings screen opens a finding by account and check; in one account, by check
  const findingsHref = (d: Driver) => {
    const p = new URLSearchParams()
    if (params.get('scope')) p.set('scope', params.get('scope')!)
    p.set('detail', isOrg && d.accounts[0] ? `${d.accounts[0]}::${d.check_id}` : d.check_id)
    return `/findings?${p.toString()}`
  }
  const providers = Object.keys(sum.byProvider).sort()

  const chip = (on: boolean, onClick: () => void, children: ReactNode, tone = 'var(--accent)', bg = 'var(--panel2)') => (
    <button onClick={onClick} aria-pressed={on}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={on ? { color: tone, background: bg, borderColor: tone }
        : { color: 'var(--ink2)', background: 'var(--panel)', borderColor: 'var(--line)' }}>
      {children}
    </button>
  )

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      {back}
      <div className="flex items-start justify-between gap-4 mb-4 flex-wrap">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><ShieldCheck size={22} className="text-accent" /> {meta?.name ?? id}</h1>
          <p className="text-ink2 text-sm mt-1 flex items-center gap-1.5 flex-wrap">
            {meta?.version && <span>v{meta.version}</span>}{meta?.authority && <span>· {meta.authority}</span>}
            <span>· {scopeCaption(scope)}</span>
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
      <div className="mb-5"><StackBar height={10} parts={[{ value: card.controls_passed, color: scoreColor(card.pass_rate) }, { value: card.controls_failed, color: 'var(--line)' }]} /></div>

      {controls.length === 0 ? (
        <Card><Empty icon={<ShieldCheck size={26} />}>{assessedControls(card) === 0
          // nothing was assessed: that is not a pass (adversarial review 2026-11-22)
          ? 'No control in this framework could be evaluated in this scope, so there is nothing that passes or fails.'
          : (card.controls_not_evaluated ?? 0) > 0
            ? `No failing control among the ${assessedControls(card)} that were assessed. ${card.controls_not_evaluated} more could not be evaluated, so this is not a pass of the whole framework.`
            : 'No failing controls — this framework passes in the current scope.'}</Empty></Card>
      ) : (
        <>
          {/* ── summary ── */}
          <div className="grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_minmax(0,1fr)] gap-3 mb-4">
            <Card className="p-4">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">What is failing</div>
              <div className="flex flex-wrap gap-2 mb-3">
                <Tile n={sum.controls} label="Failing controls" tone="var(--crit)" />
                <Tile n={sum.findings} label="Findings" tone="var(--high)" />
                <Tile n={sum.unlisted > 0 ? `${sum.resources}+` : sum.resources} label="Affected resources" />
                {isOrg && <Tile n={sum.accounts} label="Accounts" />}
              </div>
              <StackBar parts={sevParts(sum.bySeverity).length ? sevParts(sum.bySeverity) : [{ value: 1, color: 'var(--line)' }]} height={10} />
              <div className="mt-2 flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3">
                {SEV_ORDER.map((s) => (
                  <span key={s} className="inline-flex items-center gap-1">
                    <i className="inline-block h-2 w-2 rounded-sm" style={{ background: sevColor(s) }} />{SEV_LABEL[s]} {sum.bySeverity[s] ?? 0}
                  </span>
                ))}
                <span>A finding is counted once, even when it fails several controls.</span>
              </div>
              {sum.unlisted > 0 && (
                <div className="mt-2 text-[12px] text-ink3">
                  {sum.resources} affected resources are listed; {sum.unlisted} more are counted by the scan but not listed (an entry lists at most 25).
                </div>
              )}
              {sum.controlsWithoutFindings > 0 && (
                <div className="mt-2 text-[12px] text-ink3">
                  {plural(sum.controlsWithoutFindings, 'failing control')} {sum.controlsWithoutFindings === 1 ? 'has' : 'have'} no finding listed in this scope. Each one gives the reason below.
                </div>
              )}
            </Card>

            <Card className="p-2">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 px-2 pt-2 pb-1">Findings by kind and cloud</div>
              {TYPE_ORDER.map((t) => {
                const n = sum.byType[t]
                const active = f.type === t
                const Icon = TYPE_ICON[t]
                return (
                  <button key={t} disabled={!n} onClick={() => setF({ ...f, type: active ? null : t })} aria-pressed={active}
                    className="w-full grid grid-cols-[1fr_auto] items-center gap-x-3 px-2 py-1.5 rounded-lg hover:bg-panel2 transition-colors disabled:opacity-50 disabled:hover:bg-transparent text-left"
                    style={active ? { background: 'var(--panel2)', boxShadow: 'inset 2px 0 0 var(--accent)' } : undefined}>
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-ink flex items-center gap-1.5"><Icon size={13} style={{ color: TYPE_TONE[t] }} />{TYPE_LABEL[t]}</div>
                      <div className="text-[12px] text-ink3 truncate">{TYPE_MEANING[t]}</div>
                    </div>
                    <span className="text-sm font-bold tabular-nums" style={{ color: n ? 'var(--ink)' : 'var(--ink3)' }}>{n}</span>
                  </button>
                )
              })}
              <div className="flex flex-wrap items-center gap-2 px-2 pt-2 pb-1 border-t border-line2 mt-1">
                <span className="text-[12px] text-ink3">Cloud</span>
                {providers.map((p) => chip(f.provider === p, () => setF({ ...f, provider: f.provider === p ? null : p }),
                  <><Cloud size={11} />{providerLabel(p)} {sum.byProvider[p]}</>))}
                {providers.length === 0 && <span className="text-[12px] text-ink3">no finding listed</span>}
              </div>
            </Card>
          </div>

          {/* ── filters ── */}
          <div className="flex flex-wrap items-center gap-2 mb-4">
            <div className="relative">
              <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
              <input value={f.q} onChange={(e) => setF({ ...f, q: e.target.value })} placeholder="Search control, check, resource…"
                className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-64" />
            </div>
            {SEV_ORDER.map((s) => chip(f.sev === s, () => setF({ ...f, sev: f.sev === s ? null : s }),
              <><SevDot sev={s} />{SEV_SHORT[s]}</>, sevColor(s), sevBg(s)))}
            {f.type && (
              <button onClick={() => setF({ ...f, type: null })} className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border" style={{ color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }}>
                {TYPE_LABEL[f.type]}<X size={11} />
              </button>
            )}
            {dirty && <button onClick={() => setF(NO_FILTERS)} className="text-xs text-ink3 hover:text-ink2 ml-1">Reset</button>}
            <button onClick={() => setOpenKeys(allOpen ? new Set() : new Set(allKeys))} disabled={allKeys.length === 0}
              className="ml-auto text-xs font-semibold text-accent hover:underline disabled:opacity-50 disabled:no-underline">
              {allOpen ? 'Collapse all' : 'Expand all'}
            </button>
            <span className="text-xs text-ink3 tabular-nums">{shown.length} of {controls.length} controls</span>
          </div>

          {/* ── the failing controls ── */}
          {shown.length === 0 ? (
            <Card><Empty icon={<ShieldCheck size={26} />}>No failing control has a finding that matches these filters.</Empty></Card>
          ) : (
            <div className="flex flex-col gap-3">
              {shown.map((c) => {
                const p = c.provenance
                const resources = new Set(c.drivers.flatMap((d) => d.resources.filter((r) => r.resource).map((r) => `${r.account}|${r.resource}`))).size
                const more = c.drivers.reduce((n, d) => n + d.unlisted, 0)
                return (
                  <Card key={c.control} dataTour={`ctrl-${c.control}`} className="p-4">
                    <div className="flex items-center gap-2 flex-wrap mb-3">
                      <span className="text-[12px] font-bold uppercase tracking-wide text-ink3">Control</span>
                      <span className="font-mono text-base font-bold text-ink">{c.control}</span>
                      <span className="text-xs font-bold px-2 py-0.5 rounded-full" style={{ color: 'var(--crit)', background: 'var(--critbg)' }}>Failing</span>
                      {p && (
                        <span className="text-[12px] inline-flex items-center gap-1 text-ink3">
                          {p.failed_via?.length
                            ? `failed via NIST ${p.failed_via.join(', ')}`
                            : `mapped from NIST ${p.via_nist.join(', ')}`}
                          <span className="font-bold" style={{ color: CONF_COLOR[p.confidence] }}>· {p.confidence} confidence</span>
                        </span>
                      )}
                      <span className="ml-auto text-xs text-ink3">
                        <b style={{ color: c.drivers.length ? 'var(--crit)' : 'var(--ink3)' }}>{plural(c.drivers.length, 'finding')}</b>
                        {c.drivers.length > 0 && <> · {plural(resources, 'resource')}{more > 0 && ` listed, ${more} more not listed`}</>}
                      </span>
                    </div>
                    {c.drivers.length > 0 ? (
                      <div className="flex flex-col gap-2">
                        {c.drivers.map((d) => {
                          const k = `${c.control}|${d.key}`
                          return <Finding key={k} d={d} open={openKeys.has(k)} onToggle={() => toggle(k)} findingsHref={findingsHref} />
                        })}
                      </div>
                    ) : (
                      <div className="text-xs text-ink3">{card.derived
                        ? 'This control failed through its NIST 800-53 mapping. Open the directly-tested frameworks to see the findings behind it.'
                        : 'No finding detail is mapped to this control in the current scope.'}</div>
                    )}
                  </Card>
                )
              })}
              <Link to={`/findings${keep}`} className="inline-flex items-center gap-1.5 text-sm font-semibold text-accent hover:underline self-start mt-1">
                View all findings <ArrowRight size={13} />
              </Link>
            </div>
          )}
        </>
      )}
    </div>
  )
}
