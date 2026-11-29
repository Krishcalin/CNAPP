import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { ArrowDown, ArrowRight, ArrowUp, CircleAlert, CircleDashed, CircleOff, Loader2, Plug, ShieldCheck, Settings2 } from 'lucide-react'
import { api } from '../api/client'
import { Card, Chip, Loader } from './ui'
import { useFetch } from '../lib/useFetch'
import { sevColor } from '../lib/format'
import { ofTotal } from '../lib/cap'
import { WINDOWS } from '../lib/clusters'
import {
  arrange, fixLine, move, orderedSources, panelState, sourceHint, sourceLabel, sourceLine, trendsByCloud,
  type ArrangedPanel, type OrgCoverage, type PanelInput,
} from '../lib/dashboard'

/**
 * The organization Overview's panels beyond the posture head: the coverage strip, and the
 * arrangeable panels (compliance by framework, trends, runtime detections, imported DAST,
 * secrets in connected code), each of which says why it is empty (lib/dashboard).
 */

const KIND_TONE: Record<string, string> = {
  not_connected: 'var(--ink3)', never_scanned: 'var(--med)', empty: 'var(--low)', error: 'var(--crit)',
  withheld: 'var(--med)', ok: 'var(--ink2)',
}

export function PanelState({ input, children }: { input: PanelInput; children: ReactNode }) {
  const s = panelState(input)
  if (s.kind === 'ok') return <>{children}</>
  const Icon = s.kind === 'not_connected' ? Plug : s.kind === 'never_scanned' ? CircleDashed
    : s.kind === 'empty' ? ShieldCheck : s.kind === 'error' ? CircleAlert : CircleOff
  return (
    <div className="flex items-start gap-2 rounded-lg border border-dashed border-line px-3 py-3 text-sm" style={{ color: KIND_TONE[s.kind] }}>
      <Icon size={15} className="mt-0.5 shrink-0" /> <span>{s.text}</span>
    </div>
  )
}

export function Panel({ title, to, cta, children, right }: { title: string; to?: string; cta?: string; children: ReactNode; right?: ReactNode }) {
  return (
    <Card className="mb-4">
      <div className="flex items-center justify-between gap-3 px-5 pt-4 pb-3">
        <h2 className="text-[16px] font-bold text-ink">{title}</h2>
        <div className="flex items-center gap-3">
          {right}
          {to && <Link to={to} className="text-xs font-semibold text-accent hover:underline flex items-center gap-1">{cta ?? 'View all'} <ArrowRight size={12} /></Link>}
        </div>
      </div>
      <div className="px-5 pb-5">{children}</div>
    </Card>
  )
}

export function CoverageStrip({ coverage, error }: { coverage: OrgCoverage | null; error: string | null }) {
  if (error) return <div className="mb-4"><PanelState input={{ error }}>{null}</PanelState></div>
  if (!coverage) return null
  const rows = orderedSources(coverage)
  return (
    <div className="mb-4 rounded-2xl border border-line bg-panel px-4 py-3">
      <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-2">What this dashboard covers</div>
      <div className="flex flex-wrap gap-2">
        {rows.map((s) => (
          <span key={s.source} title={s.connected ? undefined : sourceHint(s.source)}
            className="inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs"
            style={{ borderColor: 'var(--line)', color: s.connected ? 'var(--ink)' : 'var(--ink3)' }}>
            <span className="h-2 w-2 rounded-full" style={{ background: s.why ? 'var(--med)' : s.connected ? 'var(--low)' : 'var(--line)' }} />
            <b>{sourceLabel(s.source)}</b> <span className="text-ink3">{sourceLine(s)}</span>
          </span>
        ))}
      </div>
    </div>
  )
}

export function CompliancePanel() {
  const { data, loading, error } = useFetch(() => api.orgComplianceFrameworks(), [])
  return (
    <Panel title="Compliance by framework" to="/compliance" cta="Compliance">
      {loading ? <Loader /> : (
        <PanelState input={{ error, reached: (data?.scopes_scanned ?? 0) > 0, count: data?.frameworks.length,
          emptyText: 'The scans hold no framework mapping.' }}>
          <p className="text-xs text-ink3 mb-2">Across {data?.scopes_scanned} scanned scope{data?.scopes_scanned === 1 ? '' : 's'}, every cloud. The rate is failed ÷ (failed + passed) controls; not evaluated is shown beside it, never counted as passed.</p>
          <div className="flex flex-col divide-y divide-line">
            {(data?.frameworks ?? []).slice(0, 8).map((f) => (
              <div key={f.framework} className="py-2 flex items-center gap-3 text-sm">
                <div className="min-w-0 flex-1">
                  <div className="font-semibold text-ink truncate">{f.name} <span className="text-ink3 font-normal">{f.version}</span></div>
                  <div className="text-[11px] text-ink3">
                    {f.failed} failed · {f.passed} passed · {f.not_evaluated} not evaluated · {f.providers.join(', ')}
                    {f.worst[0] && <> · worst {f.worst[0].scope_uid} ({f.worst[0].rate}%)</>}
                  </div>
                </div>
                <span className="font-mono text-sm font-bold tabular-nums" style={{ color: f.rate == null ? 'var(--ink3)' : f.rate >= 30 ? 'var(--crit)' : f.rate >= 10 ? 'var(--med)' : 'var(--low)' }}>
                  {f.rate == null ? 'nothing evaluated' : `${f.rate}% failing`}
                </span>
              </div>
            ))}
          </div>
          {(data?.frameworks.length ?? 0) > 8 && <p className="text-[12px] text-ink3 mt-1">{ofTotal(8, data!.frameworks.length)} frameworks shown, highest failure rate first.</p>}
        </PanelState>
      )}
    </Panel>
  )
}

export function TrendsPanel() {
  const [days, setDays] = useState(7)
  const { data, loading, error } = useFetch(() => api.orgTrends(days), [days])
  const right = (
    <select value={days} onChange={(e) => setDays(Number(e.target.value))} className="rounded-md border border-line bg-panel px-2 py-1 text-xs">
      <option value={7}>Last 7 days</option><option value={30}>Last 30 days</option>
    </select>
  )
  const reached = (data?.accounts ?? []).some((a) => a.window)
  return (
    <Panel title="Trends" right={right}>
      {loading ? <Loader /> : (
        <>
          <PanelState input={{ error, connected: (data?.accounts.length ?? 0) > 0, reached,
            hint: 'Connect a cloud: the scans of every cloud feed the trend.' }}>
            <div className="flex flex-wrap gap-3 mb-2">
              {(['new', 'resolved', 'open'] as const).map((k) => (
                <div key={k} className="rounded-xl border border-line px-3.5 py-2">
                  <div className="text-xl font-extrabold tabular-nums">{data?.totals[k]}</div>
                  <div className="text-[11px] font-semibold uppercase text-ink3">{k === 'open' ? 'open now' : k} findings</div>
                </div>
              ))}
            </div>
            {data && (
              <table className="w-full text-xs mb-2">
                <thead><tr className="text-left text-[11px] uppercase text-ink3"><th className="py-1">Cloud</th><th className="text-right">Scanned in window</th><th className="text-right">New</th><th className="text-right">Resolved</th><th className="text-right">Open</th></tr></thead>
                <tbody>
                  {trendsByCloud(data).map((c) => (
                    <tr key={c.provider} className="border-t border-line">
                      <td className="py-1">{c.provider}</td>
                      <td className="text-right tabular-nums">{c.scanned} of {c.scopes}</td>
                      <td className="text-right tabular-nums">{c.new}</td>
                      <td className="text-right tabular-nums">{c.resolved}</td>
                      <td className="text-right tabular-nums">{c.open}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {(data?.accounts ?? []).filter((a) => !a.window).map((a) => (
              <p key={a.scope_uid} className="text-[11px] text-ink3">{a.scope_uid}: {a.why}</p>
            ))}
            {(data?.accounts ?? []).some((a) => a.nested) && (
              <p className="text-[11px] text-ink3">A scope inside another scanned scope is listed but not added to the totals: its parent's scan read it too.</p>
            )}
          </PanelState>
          {(data?.not_recorded ?? []).length > 0 && (
            <p className="text-[11px] text-ink3 mt-2">Not recorded: {data!.not_recorded.map((x) => x.provider).join(', ')} ({data!.not_recorded[0].why}).</p>
          )}
        </>
      )}
    </Panel>
  )
}

export function RuntimePanel() {
  const [hours, setHours] = useState(24)
  const { data, loading, error } = useFetch(() => api.orgRuntime(hours), [hours])
  const right = (
    <select value={hours} onChange={(e) => setHours(Number(e.target.value))} className="rounded-md border border-line bg-panel px-2 py-1 text-xs">
      {WINDOWS.map((w) => <option key={w.hours} value={w.hours}>{w.label}</option>)}
    </select>
  )
  return (
    <Panel title="Runtime detections" to="/runtime" cta="Runtime" right={right}>
      {loading ? <Loader /> : (
        <PanelState input={{ error, why: data?.why, count: data?.detections, emptyText: 'No detection was last seen in this window.' }}>
          <p className="text-sm text-ink2 mb-2"><b>{data?.detections}</b> detections{data?.incidents ? `, ${data.incidents} incidents` : ''}. Policies here are proposed in audit mode: MonitorCloud applies none.</p>
          <div className="flex flex-wrap gap-1.5 mb-2">{Object.entries(data?.by_source ?? {}).map(([k, n]) => <Chip key={k}>{k} · {n}</Chip>)}</div>
          <div className="flex flex-col gap-1">
            {(data?.workloads ?? []).map((w) => (
              <div key={`${w.scope_uid}${w.node_id}`} className="flex items-center gap-2 text-xs">
                <span className="font-mono truncate flex-1">{w.node_id ?? 'not mapped to a resource'}</span>
                {w.proposed_policy && <Chip fg="var(--accent)">proposed policy (audit)</Chip>}
                <span className="tabular-nums font-semibold">{w.count}</span>
              </div>
            ))}
          </div>
          {(data?.workloads_total ?? 0) > (data?.workloads?.length ?? 0) && <p className="text-[12px] text-ink3 mt-1">{ofTotal(data!.workloads!.length, data!.workloads_total!)} workloads shown.</p>}
        </PanelState>
      )}
    </Panel>
  )
}

/** Registry images a scanned cluster runs with a known vulnerability (GET
 *  /org/running-vulnerable-images): known exploited first, then on an attack path. */
export function RunningVulnerablePanel({ limit = 8 }: { limit?: number }) {
  const { data, loading, error } = useFetch(() => api.orgRunningVulnerableImages(), [])
  const shown = (data?.images ?? []).filter((_, i) => i < limit)
  return (
    <Panel title="Running images with known vulnerabilities" to="/registries" cta="Registries">
      {loading ? <Loader /> : (
        <PanelState input={{ error, why: data?.why, connected: (data?.registries_scanned ?? 0) > 0, reached: true, count: data?.images_total,
          hint: 'Add a registry on the Registries screen and scan it; a cluster scan says which images its pods run.',
          emptyText: 'No image a scanned cluster runs carries a known vulnerability.' }}>
          <div className="flex flex-col gap-1">
            {shown.map((r) => (
              <div key={`${r.connector_id}:${r.digest}`} className="flex items-center gap-2 text-xs flex-wrap">
                <span className="font-semibold truncate flex-1 min-w-[160px]">{r.repository}{r.tag ? `:${r.tag}` : ''} <span className="text-ink3 font-normal">· {r.registry}</span></span>
                {r.kev > 0 && <Chip fg="var(--crit)" bg="var(--critbg)">{r.kev} known exploited</Chip>}
                {r.on_attack_path.length > 0 && <span title={r.on_attack_path.join(', ')}><Chip fg="var(--high)" bg="var(--highbg)">on an attack path</Chip></span>}
                {r.critical > 0 && <span className="font-semibold" style={{ color: 'var(--crit)' }}>{r.critical} critical</span>}
                {r.high > 0 && <span className="font-semibold" style={{ color: 'var(--high)' }}>{r.high} high</span>}
                <span className="text-ink3">{r.pods} pod{r.pods === 1 ? '' : 's'} in {r.clusters} cluster{r.clusters === 1 ? '' : 's'}</span>
                <div className="basis-full pl-2 text-[11px] text-ink2">
                  {r.fixes == null
                    ? <span className="text-ink3">Fix guidance was not kept for this scan: scan the registry again.</span>
                    : r.fixes.filter((_, i) => i < 2).map((f, i) => <div key={i}>Fix: {fixLine(f)}</div>)}
                  {r.fixes && (r.fixes_total ?? 0) > 2 && <span className="text-ink3">{ofTotal(2, r.fixes_total!)} packages shown.</span>}
                </div>
              </div>
            ))}
          </div>
          {(data?.images_total ?? 0) > shown.length && <p className="text-[12px] text-ink3 mt-1">{ofTotal(shown.length, data!.images_total)} images shown.</p>}
        </PanelState>
      )}
      {(data?.running_unknown ?? 0) > 0 && (
        <p className="text-[11px] text-ink3 mt-2">{data!.running_unknown} registry image{data!.running_unknown === 1 ? ' is' : 's are'} not counted: {data!.why_unknown}.</p>
      )}
      <p className="text-[11px] text-ink3 mt-1">A view over stored scans: it adds no finding and does not change a score.</p>
    </Panel>
  )
}

export function DastPanel({ coverage }: { coverage: OrgCoverage | null }) {
  const { data, loading, error } = useFetch(() => api.orgDast(), [])
  const conn = coverage?.sources.find((s) => s.source === 'dast')?.connected
  return (
    <Panel title="DAST (imported)">
      {loading ? <Loader /> : (
        <PanelState input={{ error, connected: conn ?? (data?.reports.length ?? 0) > 0, count: data?.findings,
          hint: 'Import a ZAP Traditional JSON report, a Nuclei JSON export or a Burp XML export on a scope\'s Attack Surface page, or POST /scopes/{uid}/dast. MonitorCloud never probes an application itself.',
          emptyText: 'The imported reports hold no alert.' }}>
          <p className="text-xs text-ink3 mb-2">{data?.reports.length} imported report{data?.reports.length === 1 ? '' : 's'}; the latest per scope. Severity is each tool's own word, mapped to MonitorCloud's.</p>
          <div className="flex flex-wrap gap-1.5 mb-2">
            {Object.entries(data?.by_severity ?? {}).filter(([, n]) => n).map(([s, n]) => <Chip key={s} fg={sevColor(s)}>{s.toLowerCase()} · {n}</Chip>)}
            {Object.entries(data?.by_method ?? {}).map(([m, n]) => <Chip key={m}>{m} · {n}</Chip>)}
          </div>
          {(data?.top_endpoints ?? []).slice(0, 5).map((e) => (
            <div key={e.endpoint} className="flex items-center gap-2 text-xs"><span className="font-mono truncate flex-1">{e.endpoint}</span><span className="font-semibold" style={{ color: e.worst ? sevColor(e.worst) : 'var(--ink3)' }}>{e.count}</span></div>
          ))}
          {(data?.top_endpoints_total ?? 0) > 5 && <p className="text-[12px] text-ink3 mt-1">{ofTotal(5, data!.top_endpoints_total)} endpoints shown.</p>}
        </PanelState>
      )}
    </Panel>
  )
}

export function CodeSecretsPanel() {
  const { data, loading, error } = useFetch(() => api.orgCodeSecrets(), [])
  return (
    <Panel title="Secrets in connected code" to="/code-fixes" cta="Code Fixes">
      {loading ? <Loader /> : (
        <PanelState input={{ error, connected: (data?.repositories ?? 0) > 0, count: data?.findings_total,
          hint: 'Connect a repository on Code Fixes; its files are read for secrets too.',
          emptyText: `Read ${data?.files} file${data?.files === 1 ? '' : 's'} in ${data?.repositories} repositor${data?.repositories === 1 ? 'y' : 'ies'}: no secret found.` }}>
          <p className="text-xs text-ink3 mb-2">Only a preview is kept, never the secret, and none is ever tried against its service.{data?.skipped_large ? ` ${data.skipped_large} file(s) over 1 MB were not read.` : ''}</p>
          <div className="flex flex-wrap gap-1.5 mb-2">{Object.entries(data?.by_kind ?? {}).map(([k, n]) => <Chip key={k}>{k} · {n}</Chip>)}</div>
          {(data?.findings ?? []).slice(0, 6).map((f, i) => (
            <div key={i} className="text-xs font-mono truncate">{f.repo}/{f.path}:{f.line} · {f.kind} · {f.preview}</div>
          ))}
          {(data?.findings_total ?? 0) > 6 && <p className="text-[12px] text-ink3 mt-1">{ofTotal(6, data!.findings_total)} shown.</p>}
        </PanelState>
      )}
    </Panel>
  )
}

/** Show, hide and order the Overview's panels; saved on the hub for this user and workspace. */
export function CustomizePanels({ panels, onSaved, onClose }: { panels: ArrangedPanel[]; onSaved: (p: ArrangedPanel[]) => void; onClose: () => void }) {
  const [list, setList] = useState(panels)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const save = async () => {
    setBusy(true); setErr(null)
    try {
      await api.saveOverviewLayout(list.map((p) => ({ id: p.id, hidden: p.hidden })))
      onSaved(list); onClose()
    } catch (e) { setErr(String((e as Error)?.message ?? e)) } finally { setBusy(false) }
  }
  const reset = async () => {
    setBusy(true); setErr(null)
    try { await api.resetOverviewLayout(); onSaved(arrange(null, null)); onClose() } catch (e) { setErr(String((e as Error)?.message ?? e)) } finally { setBusy(false) }
  }
  return (
    <Card className="mb-4 p-4">
      <div className="flex items-center gap-2 mb-3 text-sm font-bold text-ink"><Settings2 size={15} /> Arrange the Overview</div>
      <div className="flex flex-col gap-1">
        {list.map((p, i) => (
          <div key={p.id} className="flex items-center gap-2 text-sm">
            <input type="checkbox" checked={!p.hidden} onChange={() => setList((l) => l.map((x) => x.id === p.id ? { ...x, hidden: !x.hidden } : x))} aria-label={`Show ${p.label}`} />
            <span className="flex-1">{p.label}{!p.available && <span className="text-xs text-ink3"> · available once {sourceLabel(p.needs ?? '').toLowerCase()} is connected</span>}</span>
            <button onClick={() => setList((l) => move(l, i, -1))} aria-label="Up" className="h-6 w-6 grid place-items-center rounded border border-line"><ArrowUp size={12} /></button>
            <button onClick={() => setList((l) => move(l, i, 1))} aria-label="Down" className="h-6 w-6 grid place-items-center rounded border border-line"><ArrowDown size={12} /></button>
          </div>
        ))}
      </div>
      {err && <p className="text-xs mt-2" style={{ color: 'var(--crit)' }}>{err}</p>}
      <div className="flex items-center gap-2 mt-3">
        <button onClick={save} disabled={busy} className="rounded-lg px-3 py-1.5 text-sm font-semibold text-white ow-grad disabled:opacity-50">{busy ? <Loader2 size={13} className="animate-spin" /> : 'Save'}</button>
        <button onClick={reset} disabled={busy} className="rounded-lg px-3 py-1.5 text-sm font-semibold text-ink2 border border-line">Reset to default</button>
        <button onClick={onClose} className="rounded-lg px-3 py-1.5 text-sm font-semibold text-ink2">Cancel</button>
      </div>
    </Card>
  )
}
