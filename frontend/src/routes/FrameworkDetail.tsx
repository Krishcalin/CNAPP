import { useMemo, useState, type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import {
  ArrowLeft, ListChecks, Download, ChevronDown, ChevronRight, Zap, Server, Building2,
  BookOpen, Gauge, CircleAlert,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { useScopedTo } from '../lib/deeplink'
import { api } from '../api/client'
import { activeAccountIds } from '../lib/orgdata'
import { Card, Loader, ErrorNote, Chip, CopyField, StackBar, SectionLabel } from '../components/ui'
import { SeverityChip } from '../components/paths'
import { sevColor } from '../lib/format'
import { capNote } from '../lib/cap'
import { toCsv } from '../lib/csv'
import {
  controlRows, controlsCsvRows, posture, quickWins, relatedStandards, severityMix, topResources,
  STATUS_LABEL, STATUS_MEANING, type ControlRow, type ControlStatus,
} from '../lib/frameworkDetail'
import type { CustomFrameworkScorecard } from '../api/types'

const TONE: Record<ControlStatus, { fg: string; bg: string }> = {
  failed: { fg: 'var(--crit)', bg: 'var(--critbg)' },
  passed: { fg: 'var(--low)', bg: 'var(--lowbg)' },
  not_evaluated: { fg: 'var(--med)', bg: 'var(--medbg)' },
  unmapped: { fg: 'var(--ink3)', bg: 'var(--panel2)' },
}
const TOP_WINS = 8
const TOP_RESOURCES = 10
const EVIDENCE_ROWS = 8

function rateTone(r: number | null): string {
  if (r == null) return 'var(--ink3)'
  return r >= 90 ? 'var(--low)' : r >= 70 ? 'var(--med)' : 'var(--crit)'
}

function StatusChip({ s }: { s: ControlStatus }) {
  return <span className="inline-flex rounded-full px-2 py-0.5 text-[12px] font-semibold whitespace-nowrap" style={{ color: TONE[s].fg, background: TONE[s].bg }}>{STATUS_LABEL[s]}</span>
}

function Tile({ value, label, tone, note }: { value: ReactNode; label: string; tone: string; note?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-4 py-3">
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{value}</div>
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
      {note && <div className="text-[12px] text-ink3 mt-1 leading-snug">{note}</div>}
    </div>
  )
}

function Panel({ icon, title, children }: { icon: ReactNode; title: string; children: ReactNode }) {
  return (
    <Card className="p-4">
      <div className="flex items-center gap-1.5 text-sm font-bold text-ink mb-2.5">{icon}{title}</div>
      {children}
    </Card>
  )
}

function Control({ r, open, onToggle, org }: { r: ControlRow; open: boolean; onToggle: () => void; org: boolean }) {
  const scoped = useScopedTo()
  return (
    <div className="border-b border-line2 last:border-0">
      <button onClick={onToggle} className="w-full text-left flex items-center gap-3 px-4 py-2.5 hover:bg-panel2/50">
        {open ? <ChevronDown size={15} className="text-ink3 shrink-0" /> : <ChevronRight size={15} className="text-ink3 shrink-0" />}
        <span className="font-mono text-xs text-ink3 w-24 shrink-0 truncate">{r.id}</span>
        <span className="text-sm text-ink flex-1 min-w-0 truncate">{r.title}</span>
        {r.severity && <SeverityChip sev={r.severity} />}
        <span className="text-xs text-ink3 tabular-nums w-28 text-right shrink-0 hidden md:block">
          {r.status === 'failed' ? `${r.failing.length} of ${r.checks.length} checks failing` : `${r.checks.length} check${r.checks.length === 1 ? '' : 's'}`}
        </span>
        <span className="text-xs text-ink3 tabular-nums w-24 text-right shrink-0 hidden lg:block">
          {r.status === 'failed' ? `${r.resources} resource${r.resources === 1 ? '' : 's'}` : ''}
        </span>
        <StatusChip s={r.status} />
      </button>
      {open && (
        <div className="px-4 pb-4 pl-12 flex flex-col gap-3">
          <p className="text-xs text-ink3">{STATUS_MEANING[r.status]}</p>
          {r.requirement && <p className="text-sm text-ink2 leading-relaxed"><b className="text-ink">Requirement. </b>{r.requirement}</p>}
          {r.checks.length > 0 && (
            <div className="flex items-center gap-1.5 flex-wrap text-xs text-ink3">
              Tested by
              {r.checks.map((k) => (
                <Chip key={k.id} mono fg={k.failing ? 'var(--crit)' : undefined} bg={k.failing ? 'var(--critbg)' : undefined}>{k.id}</Chip>
              ))}
            </div>
          )}
          {r.failing.map((k) => (
            <div key={k.id} className="rounded-xl border border-line p-3 flex flex-col gap-2" style={{ background: 'var(--panel2)' }}>
              <div className="flex items-center gap-2 flex-wrap">
                <span className="font-mono text-sm font-bold text-ink">{k.id}</span>
                {k.severity && <SeverityChip sev={k.severity} />}
                <span className="text-xs text-ink3">{k.resources} failing resource{k.resources === 1 ? '' : 's'}</span>
              </div>
              {k.entries.length === 0 && (
                <p className="text-xs text-ink3">The hub reports this check as failing, and the finding catalog loaded here holds no entry for it, so its resources are not listed.</p>
              )}
              {k.entries.map((e, n) => {
                const rows = (e.evidence ?? []).length
                  ? e.evidence!.map((x) => ({ resource: x.resource, message: x.message }))
                  : (e.affected ?? []).map((x) => ({ resource: x, message: '' }))
                const shown = rows.slice(0, EVIDENCE_ROWS)
                return (
                  <div key={n} className="flex flex-col gap-1.5">
                    {org && e.account && <div className="text-[12px] font-mono text-ink3">account {e.account}</div>}
                    {e.risk && n === 0 && <p className="text-sm text-ink2 leading-relaxed"><b className="text-ink">Risk. </b>{e.risk}</p>}
                    <ul className="flex flex-col gap-1">
                      {shown.map((x, m) => (
                        <li key={m} className="text-sm text-ink2 break-words">
                          <span className="font-mono text-xs font-semibold text-ink">{x.resource || 'Account-level'}</span>
                          {x.message ? <>: {x.message}</> : <span className="text-ink3 text-xs"> (what was found is not recorded for this resource)</span>}
                        </li>
                      ))}
                    </ul>
                    {capNote(shown.length, Math.max(rows.length, e.distinct ?? 0)) && (
                      <div className="text-xs text-ink3">{capNote(shown.length, Math.max(rows.length, e.distinct ?? 0))} resources</div>
                    )}
                    {n === 0 && e.steps.length > 0 && (
                      <ol className="flex flex-col gap-1 mt-1 list-decimal pl-5 text-sm text-ink2">
                        {e.steps.map((s, m) => <li key={m} className="leading-relaxed break-words">{s}</li>)}
                      </ol>
                    )}
                    {n === 0 && e.remediation_cmd && <CopyField text={e.remediation_cmd} />}
                  </div>
                )
              })}
              <Link to={scoped(`/findings?detail=${encodeURIComponent(k.id)}`)} className="text-xs font-semibold text-accent hover:underline self-start">Open the finding</Link>
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

export function FrameworkDetail() {
  const scoped = useScopedTo()
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const [qs] = useSearchParams()
  const id = qs.get('id') ?? ''
  const [open, setOpen] = useState<string | null>(null)
  const [only, setOnly] = useState<ControlStatus | 'all'>('all')

  const main = useFetch(async () => {
    const [defs, comp] = await Promise.all([
      api.listCustomFrameworks(),
      org ? api.orgCustomCompliance() : api.accountCustomCompliance(scope)])
    return { def: defs.find((d) => d.id === id) ?? null, card: comp.frameworks.find((c) => c.framework_id === id) }
  }, [scope, id])
  const catalog = useFetch(() => (org ? api.orgFindings() : api.findings(scope)), [scope])
  // Organization scope: the same framework scored account by account.
  const perAccount = useFetch(async () => {
    if (!org) return []
    const ids = await activeAccountIds()
    return Promise.all(ids.map(async (a) => {
      try {
        const c = (await api.accountCustomCompliance(a)).frameworks.find((f) => f.framework_id === id)
        return { account: a, card: c ?? null, error: null as string | null }
      } catch (e) { return { account: a, card: null as CustomFrameworkScorecard | null, error: String((e as Error)?.message ?? e) } }
    }))
  }, [scope, id])

  const rows = useMemo(
    () => (main.data?.def ? controlRows(main.data.def, main.data.card, catalog.data ?? []) : []),
    [main.data, catalog.data])

  const back = (
    <Link to="/frameworks" className="inline-flex items-center gap-1.5 text-xs font-semibold text-accent hover:underline mb-4">
      <ArrowLeft size={13} /> Frameworks
    </Link>
  )
  const frame = (body: ReactNode) => <div className="p-6 md:p-8 max-w-[1440px] mx-auto">{back}{body}</div>

  if (main.loading) return <Loader />
  if (main.error) return frame(<ErrorNote msg={main.error} />)
  const def = main.data?.def
  if (!def) return frame(<Card className="p-5 text-sm text-ink2">No framework with this id exists in the workspace. It may have been deleted.</Card>)
  const card = main.data?.card
  const p = posture(rows)
  const mix = severityMix(rows)
  const wins = quickWins(rows)
  const resources = topResources(rows)
  const standards = relatedStandards(rows)
  const scopeLabel = org ? 'Organization' : `Account ${scope}`
  const visible = rows.filter((r) => only === 'all' || r.status === only)
  const bar = [
    { value: p.passed, color: 'var(--low)' }, { value: p.failed, color: 'var(--crit)' },
    { value: p.notEvaluated, color: 'var(--med)' }, { value: p.unmapped, color: 'var(--line)' },
  ].filter((x) => x.value > 0)

  const download = () => {
    const blob = new Blob([toCsv(controlsCsvRows(def, rows, scopeLabel))], { type: 'text/csv;charset=utf-8' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `${def.name.replace(/[^A-Za-z0-9._-]+/g, '-')}-controls.csv`
    a.click()
    URL.revokeObjectURL(url)
  }

  return frame(
    <>
      <div className="mb-5 flex items-start justify-between gap-3 flex-wrap">
        <div className="min-w-0">
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2 flex-wrap">
            <ListChecks size={22} className="text-accent" /> {def.name}
            {def.version && <span className="text-ink3 text-base font-normal">v{def.version}</span>}
          </h1>
          <p className="text-ink2 text-sm mt-1">
            {def.description || 'A custom framework.'} Scored against {org ? 'every active account' : `account ${scope}`} from the latest scan.
          </p>
        </div>
        <button onClick={download} className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-2 text-sm font-semibold text-ink2 hover:bg-panel2 shrink-0">
          <Download size={14} /> Export controls (CSV)
        </button>
      </div>

      {!card && <div className="mb-4"><ErrorNote msg="The hub returned no scorecard for this framework in this scope, so no control below is passed or failed." /></div>}

      {/* posture */}
      <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 gap-3 mb-3">
        <Tile value={p.passRate == null ? 'n/a' : `${p.passRate}%`} label="Pass rate" tone={rateTone(p.passRate)}
              note={p.passRate == null ? 'No control was assessed, so there is no rate.' : `${p.passed} of ${p.passed + p.failed} assessed controls`} />
        <Tile value={p.passed} label="Passing" tone="var(--low)" />
        <Tile value={p.failed} label="Failing" tone={p.failed ? 'var(--crit)' : 'var(--ink3)'} />
        <Tile value={p.notEvaluated} label="Not evaluated" tone={p.notEvaluated ? 'var(--med)' : 'var(--ink3)'} note="Not counted in the pass rate." />
        <Tile value={p.unmapped} label="Not mapped" tone="var(--ink3)" note="No check tests these." />
        <Tile value={p.automatedPct == null ? 'n/a' : `${p.automatedPct}%`} label="Automated coverage" tone="var(--accent)" note="Controls mapped to at least one check." />
      </div>
      <Card className="p-4 mb-5">
        <StackBar height={10} parts={bar.length ? bar : [{ value: 1, color: 'var(--line)' }]} />
        <div className="flex flex-wrap gap-x-4 gap-y-1 text-xs text-ink3 mt-2.5">
          <span>Failing checks by severity:</span>
          {(['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const).map((s) => (
            <span key={s}><b className="tabular-nums" style={{ color: mix[s] ? sevColor(s) : 'var(--ink3)' }}>{mix[s]}</b> {s.toLowerCase()}</span>
          ))}
          {mix.UNRATED > 0 && <span><b className="tabular-nums text-ink2">{mix.UNRATED}</b> with no severity on record</span>}
        </div>
      </Card>

      {catalog.error && <div className="mb-4"><ErrorNote msg={`The findings could not be read, so failing controls list their checks without resources or fixes: ${catalog.error}`} /></div>}

      {/* what to do, where it hurts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 mb-5">
        <Panel icon={<Zap size={14} className="text-accent" />} title="Fixes that improve the score">
          {wins.length === 0 ? <p className="text-sm text-ink2">No check is failing a control.</p> : (
            <div className="flex flex-col gap-2">
              {wins.slice(0, TOP_WINS).map((w) => (
                <div key={w.check.id} className="flex items-center gap-2 text-sm flex-wrap">
                  <Link to={scoped(`/findings?detail=${encodeURIComponent(w.check.id)}`)} className="font-mono text-xs font-bold text-accent hover:underline">{w.check.id}</Link>
                  {w.check.severity && <SeverityChip sev={w.check.severity} />}
                  <span className="text-ink2">
                    {w.clears.length > 0
                      ? <>fixing it alone makes <b className="text-ink">{w.clears.join(', ')}</b> pass</>
                      : <>one of several checks failing <b className="text-ink">{w.controls.join(', ')}</b></>}
                  </span>
                  <span className="ml-auto text-xs text-ink3 tabular-nums">{w.check.resources} resource{w.check.resources === 1 ? '' : 's'}</span>
                </div>
              ))}
              {capNote(Math.min(TOP_WINS, wins.length), wins.length) && <div className="text-xs text-ink3">{capNote(Math.min(TOP_WINS, wins.length), wins.length)} failing checks, listed under their controls below</div>}
            </div>
          )}
        </Panel>

        <Panel icon={<Server size={14} className="text-accent" />} title="Resources failing the most checks">
          {resources.length === 0 ? <p className="text-sm text-ink2">{wins.length ? 'The failing checks name no resource in the catalog loaded here.' : 'No resource is failing a check of this framework.'}</p> : (
            <div className="flex flex-col gap-1.5">
              {resources.slice(0, TOP_RESOURCES).map((r) => (
                <div key={`${r.account}|${r.resource}`} className="flex items-center gap-2 text-sm">
                  <span className="font-mono text-xs text-ink truncate">{r.resource}</span>
                  {org && r.account && <span className="font-mono text-[12px] text-ink3">{r.account}</span>}
                  <span className="ml-auto flex gap-1 flex-wrap justify-end">{r.checks.map((c) => <Chip key={c} mono>{c}</Chip>)}</span>
                </div>
              ))}
              {capNote(Math.min(TOP_RESOURCES, resources.length), resources.length) && <div className="text-xs text-ink3">{capNote(Math.min(TOP_RESOURCES, resources.length), resources.length)} resources. A finding lists at most 25 resources, so this ranks the ones it names.</div>}
            </div>
          )}
        </Panel>

        {org && (
          <Panel icon={<Building2 size={14} className="text-accent" />} title="By account">
            {perAccount.loading ? <Loader />
              : perAccount.error ? <ErrorNote msg={`The per-account scores could not be read: ${perAccount.error}`} />
              : (perAccount.data ?? []).length === 0 ? <p className="text-sm text-ink2">No active account in this workspace.</p> : (
                <div className="flex flex-col gap-2">
                  {(perAccount.data ?? []).map((a) => {
                    const c = a.card
                    const rate = c?.pass_rate ?? null
                    return (
                      <div key={a.account} className="flex items-center gap-3 text-sm">
                        <span className="font-mono text-xs text-ink w-28 shrink-0">{a.account}</span>
                        <div className="flex-1 h-2 rounded-full overflow-hidden" style={{ background: 'var(--panel2)' }}>
                          <div className="h-full rounded-full" style={{ width: `${rate ?? 0}%`, background: rateTone(rate) }} />
                        </div>
                        <span className="text-xs tabular-nums w-56 text-right shrink-0" style={{ color: a.error ? 'var(--med)' : 'var(--ink2)' }}>
                          {a.error ? 'could not be read'
                            : !c ? 'no scorecard'
                            : rate == null ? 'nothing assessed'
                            : `${rate}% · ${c.controls_failed} failing${c.controls_not_evaluated ? ` · ${c.controls_not_evaluated} not evaluated` : ''}`}
                        </span>
                      </div>
                    )
                  })}
                </div>
              )}
          </Panel>
        )}

        <Panel icon={<BookOpen size={14} className="text-accent" />} title="The same failures in published standards">
          {standards.length === 0 ? <p className="text-sm text-ink2">{wins.length ? 'The failing checks carry no published-standard mapping in the catalog loaded here.' : 'Nothing is failing.'}</p> : (
            <div className="flex flex-col gap-2">
              <p className="text-xs text-ink3">Fixing this framework's failing checks also fixes them for these controls. The mappings are made by MonitorCloud. Confirm them with your assessor.</p>
              {standards.map((s) => (
                <div key={s.framework} className="flex items-start gap-2 text-sm">
                  <b className="text-ink w-24 shrink-0">{s.framework}</b>
                  <span className="flex gap-1 flex-wrap">{s.controls.map((c) => <Chip key={c} mono>{c}</Chip>)}</span>
                </div>
              ))}
            </div>
          )}
        </Panel>
      </div>

      {(def.warnings?.length ?? 0) > 0 && (
        <Card className="p-4 mb-5">
          <div className="flex items-center gap-1.5 text-sm font-bold mb-1.5" style={{ color: 'var(--med)' }}><CircleAlert size={14} /> Authoring problems</div>
          <ul className="text-sm text-ink2 list-disc pl-5">{def.warnings!.map((w, i) => <li key={i}>{w}</li>)}</ul>
        </Card>
      )}

      {/* controls */}
      <SectionLabel><span className="inline-flex items-center gap-1.5"><Gauge size={14} /> Controls <span className="text-ink3">· {visible.length} of {rows.length}</span></span></SectionLabel>
      <div className="flex gap-2 flex-wrap mb-3">
        {(['all', 'failed', 'not_evaluated', 'unmapped', 'passed'] as const).map((k) => {
          const n = k === 'all' ? rows.length : rows.filter((r) => r.status === k).length
          return (
            <button key={k} onClick={() => setOnly(k)} className="rounded-lg px-3 py-1.5 text-xs font-semibold border transition-colors"
              style={{ borderColor: only === k ? 'var(--accent)' : 'var(--line)', background: only === k ? 'var(--accentdim)' : 'var(--panel)', color: only === k ? 'var(--accent)' : 'var(--ink2)' }}>
              {k === 'all' ? 'All' : STATUS_LABEL[k]} <span className="text-ink3">{n}</span>
            </button>
          )
        })}
      </div>
      <Card className="p-0 overflow-hidden">
        {visible.length === 0
          ? <div className="p-4 text-sm text-ink2">No control is in this state.</div>
          : visible.map((r) => <Control key={r.id} r={r} org={org} open={open === r.id} onToggle={() => setOpen(open === r.id ? null : r.id)} />)}
      </Card>
    </>,
  )
}
