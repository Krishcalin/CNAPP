// The AI security dashboard's panels (hub/cnapp_ai_dashboard.py): AI assets and AI
// findings on every cloud (the AI Security screen and the Overview), and the roll-ups of
// the AI-runtime verdict ledger (the AI Detections screen). A figure the hub does not hold
// shows its reason, never a 0; a cut list says how much was cut.
import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { Card, Chip, Loader, ErrorNote, StackBar } from './ui'
import { Panel, PanelState } from './DashboardPanels'
import { api } from '../api/client'
import { useFetch } from '../lib/useFetch'
import { sevColor } from '../lib/format'
import {
  SEVERITIES, RUNTIME_WINDOWS, cloudRows, cutNote, kindLabel, providerLabel, runtimeEmptyWhy, trendScale,
  type AiPosture, type AiRuntime, type RuntimeRow,
} from '../lib/aiDashboard'

function Box({ title, children, note }: { title: string; children: ReactNode; note?: string | null }) {
  return (
    <Card className="p-4">
      <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-2">{title}</div>
      {children}
      {note && <p className="text-[11px] text-ink3 mt-2">{note}</p>}
    </Card>
  )
}

function SeverityBar({ counts }: { counts: Record<string, number> }) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] ?? 0), 0)
  return (
    <>
      <StackBar height={10} parts={total ? SEVERITIES.map((s) => ({ value: counts[s] ?? 0, color: sevColor(s) })) : [{ value: 1, color: 'var(--line)' }]} />
      <div className="flex flex-wrap gap-x-3 gap-y-1 text-[12px] text-ink3 mt-2">
        {SEVERITIES.map((s) => (
          <span key={s} className="inline-flex items-center gap-1">
            <i className="h-2 w-2 rounded-sm inline-block" style={{ background: sevColor(s) }} />
            {s.toLowerCase()} <b className="text-ink2 tabular-nums">{counts[s] ?? 0}</b>
          </span>
        ))}
      </div>
    </>
  )
}

function Worst({ sev }: { sev: string | null }) {
  return sev ? <span className="text-[12px] font-semibold" style={{ color: sevColor(sev) }}>{sev.toLowerCase()}</span>
    : <span className="text-[12px] text-ink3">not rated</span>
}

// ── AI assets and AI findings (the AI Security screen) ──────────────────────
export function AiPosturePanels() {
  const { data, loading, error } = useFetch(() => api.orgAiPosture(), [])
  if (loading) return <Loader label="Loading AI assets…" />
  if (error) return <ErrorNote msg={error} title="The AI asset roll-up could not load." />
  if (!data) return null
  return <AiPostureBody p={data} />
}

function AiPostureBody({ p }: { p: AiPosture }) {
  const a = p.assets
  const f = p.findings
  const clouds = cloudRows(a)
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 mb-4">
      <Box title={`AI assets by cloud · ${a.total}`}
        note={p.scopes_scanned === 0 ? 'No scope has a stored scan, so no AI asset can be counted yet.' : 'A cloud with no scanned scope is not listed.'}>
        <div className="flex flex-col gap-2">
          {clouds.map((c) => (
            <div key={c.provider} className="border-b border-line pb-2 last:border-0">
              <div className="flex items-center gap-2">
                <span className="font-semibold text-ink text-sm">{providerLabel(c.provider)}</span>
                <span className="ml-auto text-lg font-extrabold tabular-nums">{c.total}</span>
              </div>
              <div className="flex flex-wrap gap-1 mt-1">
                {c.kinds.map(([k, n]) => <Chip key={k}>{kindLabel(k)} · {n}</Chip>)}
                {c.kinds.length === 0 && <span className="text-[12px] text-ink3">Scanned: no AI asset stored.</span>}
              </div>
              {c.note && <p className="text-[11px] text-ink3 mt-1">Not recorded: {c.note}</p>}
            </div>
          ))}
          {clouds.length === 0 && <p className="text-sm text-ink3">No cloud has a scanned scope.</p>}
        </div>
      </Box>

      <Box title="AI assets by role">
        <div className="flex flex-wrap gap-1.5 mb-3">
          {Object.entries(a.by_role).map(([r, n]) => <Chip key={r}>{r} · {n}</Chip>)}
          {Object.keys(a.by_role).length === 0 && <span className="text-[12px] text-ink3">none stored</span>}
        </div>
        <p className="text-sm text-ink2"><b className="tabular-nums">{a.exposed}</b> AI asset{a.exposed === 1 ? '' : 's'} reachable from the network, by the scan's graph.</p>
        <p className="text-sm text-ink2 mt-1">
          Kubernetes: {a.kubernetes.clusters_read} cluster{a.kubernetes.clusters_read === 1 ? '' : 's'} reported by a runner
          ({a.kubernetes.servers} inference server{a.kubernetes.servers === 1 ? '' : 's'}, <b>{a.kubernetes.unauthenticated}</b> answering without a credential)
          {a.kubernetes.clusters_unread > 0 && <>; {a.kubernetes.clusters_unread} with no runner report, so their inference servers are unknown</>}.
        </p>
      </Box>

      <Box title={`AI findings by severity · ${f.checks_failing} check${f.checks_failing === 1 ? '' : 's'} failing`}>
        <SeverityBar counts={f.by_severity} />
        <div className="flex flex-wrap gap-1.5 mt-3">
          {Object.entries(f.by_provider).map(([prov, n]) => <Chip key={prov}>{providerLabel(prov)} · {n}</Chip>)}
        </div>
      </Box>

      <Box title="Top checks by failing resources" note={cutNote(f.top_checks.length, f.top_checks_total, f.top_checks_truncated, 'checks')}>
        <table className="w-full text-sm">
          <thead><tr className="text-left text-[11px] uppercase text-ink3"><th className="py-1">Check</th><th>Cloud</th><th>Severity</th><th className="text-right">Resources</th></tr></thead>
          <tbody>
            {f.top_checks.map((c) => (
              <tr key={`${c.provider}:${c.check_id}`} className="border-t border-line">
                <td className="py-1 font-mono text-[12px]">{c.check_id}</td>
                <td className="text-[12px]">{providerLabel(c.provider)}</td>
                <td><Worst sev={c.severity} /></td>
                <td className="text-right tabular-nums font-semibold">{c.resources}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {f.top_checks.length === 0 && <p className="text-sm text-ink3">No AI check is failing in the stored scans.</p>}
      </Box>

      <Box title="Top AI resources by findings"
        note={[cutNote(f.top_assets.length, f.top_assets_total, f.top_assets_truncated, 'resources'), `Counted over ${f.assets_basis}.`].filter(Boolean).join(' ')}>
        <div className="flex flex-col gap-1">
          {f.top_assets.map((r) => (
            <div key={`${r.scope_uid}:${r.resource}`} className="flex items-center gap-2 text-xs">
              <span className="font-mono truncate flex-1" title={r.resource}>{r.resource}</span>
              <span className="text-ink3">{providerLabel(r.provider)}</span>
              <Worst sev={r.worst} />
              <span className="tabular-nums font-semibold w-6 text-right">{r.findings}</span>
            </div>
          ))}
          {f.top_assets.length === 0 && <p className="text-sm text-ink3">No AI finding names a resource.</p>}
        </div>
      </Box>

      <Box title="AI assets" note={cutNote(a.assets.length, a.assets_total, a.assets_truncated, 'assets')}>
        <div className="flex flex-col gap-1 max-h-[260px] overflow-y-auto">
          {a.assets.map((x) => (
            <div key={`${x.scope_uid}:${x.id}`} className="flex items-center gap-2 text-xs">
              <span className="font-semibold truncate flex-1" title={x.id}>{x.name}</span>
              <span className="text-ink3">{kindLabel(x.kind)}</span>
              {x.network_exposed === true && <Chip fg="var(--high)" bg="var(--highbg)">network reachable</Chip>}
              {x.unauthenticated === true && <Chip fg="var(--crit)" bg="var(--critbg)">no credential needed</Chip>}
            </div>
          ))}
          {a.assets.length === 0 && <p className="text-sm text-ink3">No AI asset is stored in the scanned scopes.</p>}
        </div>
      </Box>
    </div>
  )
}

// ── runtime roll-ups (the AI Detections screen) ─────────────────────────────
function Tile({ n, label, why, tone }: { n: number | string | null; label: string; why?: string | null; tone?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[120px]" title={why ?? undefined}>
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: n === null ? 'var(--ink3)' : tone ?? 'var(--ink)' }}>{n === null ? 'not recorded' : n}</div>
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
      {n === null && why && <div className="text-[11px] text-ink3 mt-1 max-w-[220px]">{why}</div>}
    </div>
  )
}

function RankTable<T extends RuntimeRow>({ rows, name, extra }: { rows: T[]; name: (r: T) => ReactNode; extra?: { label: string; cell: (r: T) => ReactNode } }) {
  return (
    <table className="w-full text-sm">
      <thead><tr className="text-left text-[11px] uppercase text-ink3"><th className="py-1">Name</th>{extra && <th className="text-right">{extra.label}</th>}<th className="text-right">Detections</th><th className="text-right">Blocked</th><th className="text-right">Reached model</th><th className="text-right">Worst</th></tr></thead>
      <tbody>
        {rows.map((r, i) => (
          <tr key={i} className="border-t border-line">
            <td className="py-1 text-[12px] max-w-[240px] truncate">{name(r)}</td>
            {extra && <td className="text-right tabular-nums">{extra.cell(r)}</td>}
            <td className="text-right tabular-nums font-semibold">{r.detections}</td>
            <td className="text-right tabular-nums" style={{ color: 'var(--low)' }}>{r.blocked}</td>
            <td className="text-right tabular-nums" style={{ color: r.reached_model ? 'var(--crit)' : undefined }}>{r.reached_model}</td>
            <td className="text-right"><Worst sev={r.worst} /></td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

const notNamed = (v: string | null, what: string) => v || <span className="text-ink3">{what} not recorded</span>

export function AiRuntimePanels() {
  const [days, setDays] = useState(30)
  const { data, loading, error } = useFetch(() => api.orgAiRuntime(days), [days])
  return (
    <div className="mb-5">
      <div className="flex items-center gap-2 mb-2">
        <div className="text-xs font-bold uppercase tracking-wide text-ink3">Roll-up of the verdicts</div>
        <select value={days} onChange={(e) => setDays(Number(e.target.value))} aria-label="Window" className="ml-auto rounded-md border border-line bg-panel px-2 py-1 text-xs">
          {RUNTIME_WINDOWS.map((d) => <option key={d} value={d}>Last {d} days</option>)}
        </select>
      </div>
      {loading && <Loader label="Loading the roll-up…" />}
      {error && <ErrorNote msg={error} title="The roll-up could not load." />}
      {data && <AiRuntimeBody r={data} />}
    </div>
  )
}

function AiRuntimeBody({ r }: { r: AiRuntime }) {
  const empty = runtimeEmptyWhy(r)
  const scale = trendScale(r.trend)
  return (
    <>
      <div className="flex flex-wrap gap-2 mb-3">
        <Tile n={r.detections} label="Detections" />
        <Tile n={r.blocked} label="Blocked" tone="var(--low)" />
        <Tile n={r.reached_model} label="Reached model" tone={r.reached_model ? 'var(--crit)' : 'var(--low)'} />
        <Tile n={r.block_rate === null ? null : `${r.block_rate}%`} label="Block rate" why="No detection in the window to compute it from." />
        <Tile n={r.targets_seen} label="Targets seen" />
        <Tile n={r.principals_seen} label="Principals seen" />
        <Tile n={r.requests} label="Requests checked" why={r.requests_why} />
      </div>
      {empty ? (
        <Card className="p-4 text-sm text-ink3">{empty}</Card>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
          <Box title="Detections by severity"><SeverityBar counts={r.by_severity} /></Box>
          <Box title="Detections per day (first seen)"
            note={`${r.dated_by.detector} dated by the detector's own time, ${r.dated_by.hub} by when the hub recorded them${r.undated ? `; ${r.undated} with no date are left out` : ''}.`}>
            <div className="flex items-end gap-[3px] h-[90px]" role="img" aria-label="Detections per day">
              {r.trend.map((t, i) => (
                <div key={t.day} className="flex-1 min-w-[3px] rounded-t" title={`${t.day}: ${t.detections} detections, ${t.blocked} blocked, ${t.reached_model} reached the model`}
                  style={{ height: `${Math.max(4, scale[i] * 100)}%`, background: t.reached_model ? 'var(--crit)' : 'var(--accent)' }} />
              ))}
            </div>
            <div className="flex justify-between text-[11px] text-ink3 mt-1">
              <span>{r.trend[0]?.day}</span><span>{r.trend[r.trend.length - 1]?.day}</span>
            </div>
            <p className="text-[11px] text-ink3 mt-1">Days with no detection have no bar. Red: on that day a request reached the model.</p>
          </Box>
          <Box title="Top rules by detections" note={cutNote(r.top_rules.length, r.top_rules_total, r.top_rules_truncated, 'rules')}>
            <RankTable rows={r.top_rules} name={(x) => <span className="font-mono">{notNamed(x.rule, 'rule')}</span>}
              extra={{ label: 'Targets', cell: (x) => x.targets }} />
          </Box>
          <Box title="Top targets by detections" note={cutNote(r.top_targets.length, r.top_targets_total, r.top_targets_truncated, 'targets')}>
            <RankTable rows={r.top_targets} name={(x) => <>{notNamed(x.target, 'target')} <span className="text-ink3 font-mono text-[11px]">· {x.account}</span></>} />
          </Box>
          <Box title="Top principals by detections" note={cutNote(r.top_principals.length, r.top_principals_total, r.top_principals_truncated, 'principals')}>
            <RankTable rows={r.top_principals} name={(x) => <>{notNamed(x.principal, 'principal')} <span className="text-ink3 font-mono text-[11px]">· {x.account}</span></>} />
          </Box>
          <Box title="Verdicts">
            <div className="flex flex-wrap gap-1.5">
              {Object.entries(r.by_verdict).map(([v, n]) => <Chip key={v}>{v.toLowerCase()} · {n}</Chip>)}
            </div>
            <p className="text-[11px] text-ink3 mt-2">{r.requests_why}</p>
          </Box>
        </div>
      )}
    </>
  )
}

// ── the Overview panel ──────────────────────────────────────────────────────
export function AiOverviewPanel() {
  const posture = useFetch(() => api.orgAiPosture(), [])
  const runtime = useFetch(() => api.orgAiRuntime(30), [])
  const p = posture.data
  return (
    <Panel title="AI security" to="/ai-security" cta="AI Security">
      {posture.loading ? <Loader /> : (
        <PanelState input={{ error: posture.error, connected: true, reached: (p?.scopes_scanned ?? 0) > 0, count: p ? p.assets.total + p.findings.checks_failing : 0,
          emptyText: 'Scanned: no AI asset is stored and no AI check is failing.' }}>
          {p && (
            <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
              <div>
                <div className="text-[12px] text-ink3 mb-1">AI assets by cloud</div>
                {cloudRows(p.assets).map((c) => (
                  <div key={c.provider} className="flex items-center text-sm"><span className="flex-1">{providerLabel(c.provider)}</span><b className="tabular-nums">{c.total}</b></div>
                ))}
              </div>
              <div>
                <div className="text-[12px] text-ink3 mb-1">AI findings ({p.findings.checks_failing} checks failing)</div>
                <SeverityBar counts={p.findings.by_severity} />
              </div>
              <div>
                <div className="text-[12px] text-ink3 mb-1">Runtime AI control, last 30 days</div>
                {runtime.loading ? <Loader /> : runtime.error ? <p className="text-xs text-ink3">Could not load: {runtime.error}</p> : runtime.data && (
                  runtimeEmptyWhy(runtime.data)
                    ? <p className="text-xs text-ink3">{runtimeEmptyWhy(runtime.data)}</p>
                    : <p className="text-sm text-ink2"><b>{runtime.data.detections}</b> detections, <b style={{ color: 'var(--low)' }}>{runtime.data.blocked}</b> blocked, <b style={{ color: runtime.data.reached_model ? 'var(--crit)' : undefined }}>{runtime.data.reached_model}</b> reached the model. <Link to="/ai-detections" className="text-accent font-semibold">AI Detections</Link></p>
                )}
              </div>
            </div>
          )}
        </PanelState>
      )}
    </Panel>
  )
}
