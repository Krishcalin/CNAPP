import { useState, type ReactNode } from 'react'
import { Link, useParams } from 'react-router'
import { ArrowLeft, Container, TriangleAlert, Waypoints } from 'lucide-react'
import { api } from '../api/client'
import { LIVE } from '../api/connections'
import { Card, Chip, Loader, ErrorNote, Empty } from '../components/ui'
import { useFetch } from '../lib/useFetch'
import { relTime, sevColor } from '../lib/format'
import { ofTotal } from '../lib/cap'
import { SEVS, WINDOWS, figure, nodesLine } from '../lib/clusters'
import { asOfBanner, eventText, eventTone, frameworkLine, imageCoverageLine, tileText, type ClusterDetail as Detail } from '../lib/clusterDetail'

/**
 * One cluster: its Overview (freshness, counts, nodes, labels and the workload hygiene
 * tiles), Findings, Attack Paths, Workloads, Namespaces, Compliance, Runtime and History.
 * Everything but Findings and Attack Paths comes from the one stored scan the hub names
 * (`as_of`); those two read the same scan through the scope views.
 */

type Tab = 'overview' | 'findings' | 'paths' | 'workloads' | 'namespaces' | 'compliance' | 'runtime' | 'history'
const TABS: { key: Tab; label: string }[] = [
  { key: 'overview', label: 'Overview' }, { key: 'findings', label: 'Findings' },
  { key: 'paths', label: 'Attack Paths' }, { key: 'workloads', label: 'Workloads' },
  { key: 'namespaces', label: 'Namespaces' }, { key: 'compliance', label: 'Compliance' },
  { key: 'runtime', label: 'Runtime' }, { key: 'history', label: 'History' },
]

function Th({ children }: { children: ReactNode }) {
  return <th className="px-3 py-2 text-left text-[11px] font-bold uppercase tracking-wide text-ink3 whitespace-nowrap">{children}</th>
}

function Stat({ label, value, why, sub }: { label: string; value: number | null | undefined; why?: string | null; sub?: string | null }) {
  const f = figure(value, why)
  return (
    <div className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[120px]">
      {f.held ? <div className="text-2xl font-extrabold tabular-nums leading-none text-ink">{f.text}</div>
        : <div className="text-xs italic text-ink3">{f.why}</div>}
      <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
      {sub && <div className="text-[11px] text-ink3 mt-0.5">{sub}</div>}
    </div>
  )
}

function Overview({ d }: { d: Detail }) {
  const c = d.cluster!
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap gap-2">
        <Stat label="Nodes" value={c.counts.nodes} why={c.counts_why.nodes} sub={nodesLine(c.nodes)} />
        <Stat label="Workloads" value={c.counts.workloads} why={c.counts_why.workloads}
          sub={typeof c.counts.pods === 'number' ? `${c.counts.pods} pods` : null} />
        <Stat label="Namespaces" value={c.counts.namespaces} why={c.counts_why.namespaces} />
        <Stat label="Attack paths" value={c.attack_paths} why="not scanned" sub={c.critical_paths ? `${c.critical_paths} critical` : null} />
        <Stat label="CIS failing" value={c.cis_failing} why="not scanned" />
        <Stat label="Policies proposed (audit)" value={c.policies.proposed} why="not scanned" />
      </div>
      <Card className="p-4">
        <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Workload hygiene{d.as_of ? ` · scan of ${relTime(d.as_of)}` : ''}</div>
        {d.hygiene ? (
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2">
            {d.hygiene.map((t) => {
              const x = tileText(t)
              return (
                <div key={t.check_id} className="rounded-lg border border-line px-3 py-2">
                  {x.held ? <div className="text-xl font-extrabold tabular-nums" style={{ color: t.failing ? sevColor(t.severity ?? 'LOW') : 'var(--low)' }}>{t.failing}</div>
                    : <div className="text-xs italic text-ink3">{x.text}</div>}
                  <div className="text-[12px] text-ink2 mt-0.5">{t.title}</div>
                  <div className="text-[11px] font-mono text-ink3">{t.check_id}</div>
                  {t.affected && t.affected.length > 0 && (
                    <div className="text-[11px] text-ink3 mt-1 break-all">{t.affected.slice(0, 3).map((a) => a.split(':').slice(-2).join('/')).join(', ')}
                      {(t.affected_total ?? 0) > 3 ? ` (${ofTotal(3, t.affected_total ?? 0)} shown)` : ''}</div>
                  )}
                </div>
              )
            })}
          </div>
        ) : <Empty>No scan has reached this cluster, so its workloads were not judged.</Empty>}
      </Card>
      <Card className="p-4 text-sm text-ink2">
        <div className="flex flex-wrap gap-x-6 gap-y-1">
          <span>Onboarded {relTime(c.onboarded_at)}</span>
          <span>Last scanned {c.last_scan_at ? relTime(c.last_scan_at) : 'never'}</span>
          <span>Runner {c.runner_last_report_at ? `reported ${relTime(c.runner_last_report_at)}` : 'has never reported'}</span>
          <span>Cadence {!c.scan_schedule || c.scan_schedule === 'off' ? 'manual' : c.scan_schedule}{c.held ? ` (held: ${c.held})` : ''}</span>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-1">Labels: {c.tags.length ? c.tags.map((t) => <Chip key={t}>{t}</Chip>) : <span className="text-ink3">none (set them on the Clusters screen)</span>}</div>
      </Card>
    </div>
  )
}

function Findings({ uid }: { uid: string }) {
  const { data, loading, error } = useFetch(() => api.scopeCatalog(uid), [uid])
  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data?.scanned) return <Empty>No scan has reached this cluster yet.</Empty>
  return (
    <Card className="overflow-x-auto">
      <table className="w-full text-sm">
        <thead className="border-b border-line"><tr><Th>Check</Th><Th>Severity</Th><Th>Status</Th><Th>Affected</Th><Th>Section</Th></tr></thead>
        <tbody>
          {data.findings.map((e) => (
            <tr key={e.check_id} className="border-b border-line">
              <td className="px-3 py-2 font-mono text-xs">{e.check_id}</td>
              <td className="px-3 py-2 text-xs font-semibold" style={{ color: sevColor(e.severity) }}>{e.severity}</td>
              <td className="px-3 py-2 text-xs">{e.status}</td>
              <td className="px-3 py-2 text-xs tabular-nums">{e.distinct}</td>
              <td className="px-3 py-2 text-xs text-ink3">{e.section}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  )
}

function Paths({ uid }: { uid: string }) {
  const { data, loading, error } = useFetch(() => api.scopePaths(uid), [uid])
  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data?.scanned) return <Empty>No scan has reached this cluster yet.</Empty>
  return (
    <div className="flex flex-col gap-2">
      {(data.caveats ?? []).map((c, i) => <p key={i} className="text-xs" style={{ color: 'var(--med)' }}>Incomplete: {c}</p>)}
      {data.attack_paths.length === 0 ? <Card><Empty icon={<Waypoints size={24} />}>The scan ranked no attack path in this cluster.</Empty></Card> : data.attack_paths.map((p, i) => (
        <Card key={i} className="p-3 text-sm">
          <span className="font-semibold" style={{ color: sevColor(p.severity) }}>{p.severity}</span>
          <span className="text-ink3"> · score {Math.round(p.score)} · {p.nodes.length - 1} hops to {p.terminal_kind}</span>
          <div className="font-mono text-[11px] text-ink3 break-all mt-1">{p.nodes.join(' → ')}</div>
        </Card>
      ))}
      <Link to={`/attack-paths?scope=${encodeURIComponent(uid)}`} className="text-xs font-semibold text-accent">Open in Attack Paths</Link>
    </div>
  )
}

function Failing({ f }: { f: Record<string, number> }) {
  return (
    <td className="px-3 py-2 text-xs font-semibold tabular-nums">
      {SEVS.map((s) => <span key={s} className="mr-1.5" style={{ color: f[s] ? sevColor(s) : 'var(--ink3)' }}>{f[s] ?? 0}</span>)}
    </td>
  )
}

function Workloads({ d }: { d: Detail }) {
  const inv = d.inventory
  if (!inv) return <Empty>{d.inventory_why ?? 'No scan has reached this cluster yet.'}</Empty>
  const cov = d.image_coverage
  return (
    <div className="flex flex-col gap-2">
      <Card className="p-3 text-xs">
        <div className="font-semibold text-ink2 mb-1">Running images</div>
        <p className="text-ink2">{imageCoverageLine(cov)}</p>
        {cov && cov.read && cov.unknown > 0 && (
          <p className="text-ink3 mt-1">An unknown image adds nothing to an attack path, so a path is never shown as clean because of it. Unknown: {cov.unknown_images.join(', ')}{cov.unknown_images_truncated ? ` (${ofTotal(cov.unknown_images.length, cov.unknown_images_total)} shown)` : ''}.</p>
        )}
      </Card>
      {inv.gaps.pods && <p className="text-xs" style={{ color: 'var(--med)' }}>The pods were not read: {inv.gaps.pods}</p>}
      {inv.workloads_truncated && <p className="text-xs text-ink3">The scan kept {ofTotal(inv.workloads.length, inv.workloads_total)}.</p>}
      <Card className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="border-b border-line"><tr><Th>Workload</Th><Th>Namespace</Th><Th>Pods</Th><Th>Failing C/H/M/L</Th></tr></thead>
          <tbody>
            {inv.workloads.map((w) => (
              <tr key={`${w.namespace}/${w.kind}/${w.name}`} className="border-b border-line">
                <td className="px-3 py-2 text-xs"><span className="text-ink3">{w.kind}</span> <span className="font-mono">{w.name}</span>
                  {w.inferred_from && <div className="text-[11px] text-ink3">from its {w.inferred_from}</div>}</td>
                <td className="px-3 py-2 font-mono text-xs">{w.namespace}</td>
                <td className="px-3 py-2 text-xs tabular-nums">{w.pods}</td>
                <Failing f={w.findings} />
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  )
}

function Namespaces({ d }: { d: Detail }) {
  const inv = d.inventory
  if (!inv) return <Empty>{d.inventory_why ?? 'No scan has reached this cluster yet.'}</Empty>
  return (
    <div className="flex flex-col gap-2">
      {inv.gaps.namespaces && <p className="text-xs" style={{ color: 'var(--med)' }}>The namespaces were not read: {inv.gaps.namespaces}</p>}
      {inv.namespaces_truncated && <p className="text-xs text-ink3">The scan kept {ofTotal(inv.namespaces.length, inv.namespaces_total)}.</p>}
      <Card className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="border-b border-line"><tr><Th>Namespace</Th><Th>Pods</Th><Th>Workloads</Th><Th>Failing C/H/M/L</Th></tr></thead>
          <tbody>
            {inv.namespaces.map((n) => (
              <tr key={n.name} className="border-b border-line">
                <td className="px-3 py-2 font-mono text-xs">{n.name}{n.system && <span className="text-ink3"> (system)</span>}</td>
                <td className="px-3 py-2 text-xs tabular-nums">{n.pods ?? 'not read'}</td>
                <td className="px-3 py-2 text-xs tabular-nums">{n.workloads ?? 'not read'}</td>
                <Failing f={n.findings} />
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  )
}

function Compliance({ d }: { d: Detail }) {
  if (!d.frameworks) return <Empty>No scan has reached this cluster yet.</Empty>
  return (
    <div className="flex flex-col gap-2">
      <p className="text-xs text-ink3">Only the frameworks MonitorCloud's own mapping holds are shown, each against how many of its checks the mapping covers.</p>
      {d.frameworks.map((f) => (
        <Card key={f.framework} className="p-4">
          <div className="font-semibold text-ink">{f.framework}</div>
          <div className="text-sm text-ink2 mt-1">{frameworkLine(f)}</div>
          {f.failing_checks.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1.5">{f.failing_checks.map((x) => <Chip key={x.check_id} fg="var(--crit)">{x.check_id} · {x.control}</Chip>)}</div>
          )}
        </Card>
      ))}
    </div>
  )
}

function Runtime({ d }: { d: Detail }) {
  const r = d.runtime
  if (!r) return <Empty>No scan has reached this cluster yet.</Empty>
  return (
    <div className="flex flex-col gap-3">
      <Card className="p-4">
        <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-2">Detections in the {WINDOWS.find((w) => w.hours === r.window_hours)?.label.toLowerCase() ?? `${r.window_hours} hours`}</div>
        {r.detections.items === null ? <p className="text-sm italic text-ink3">{r.detections.why}</p>
          : r.detections.items.length === 0 ? <p className="text-sm text-ink2">No detection was last seen in this window.</p>
            : <ul className="text-sm text-ink2 flex flex-col gap-1">{r.detections.items.map((x) => (
              <li key={x.detection_id}><span className="font-semibold">{x.title || x.type || x.detection_id}</span> <span className="text-ink3">· {x.band ?? ''} · {relTime(x.last_seen_epoch)}{x.incident ? ' · incident' : ''}</span></li>))}
              {r.detections.items_truncated && <li className="text-xs text-ink3">{ofTotal(r.detections.items.length, r.detections.items_total ?? 0)} shown</li>}</ul>}
      </Card>
      <Card className="p-4 text-sm text-ink2">
        <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-2">In-cluster runner</div>
        {String(r.runner.state ?? 'unread')}{r.runner.reason ? `: ${String(r.runner.reason)}` : ''}
      </Card>
      <Card className="p-4 text-sm text-ink2">
        <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-2">Policies proposed (audit mode; MonitorCloud applies none)</div>
        {r.policies.proposed.length === 0 ? 'The scan proposed none: no pod enters a proven path to cluster-admin.'
          : <ul className="font-mono text-xs flex flex-col gap-0.5">{r.policies.proposed.map((p, i) => <li key={i}>{p.namespace}/{p.name}</li>)}</ul>}
      </Card>
    </div>
  )
}

function History({ d }: { d: Detail }) {
  const h = d.history
  if (!h || h.events.length === 0) return <Empty>No change has been recorded for this connection.</Empty>
  return (
    <Card className="p-4">
      {h.events_truncated && <p className="text-xs text-ink3 mb-2">{ofTotal(h.events.length, h.events_total)} changes shown, newest first.</p>}
      <ol className="flex flex-col gap-3">
        {h.events.map((e, i) => (
          <li key={i} className="flex items-start gap-2.5">
            <span className="h-2.5 w-2.5 rounded-full mt-1.5 shrink-0" style={{ background: eventTone(e) }} />
            <div>
              <div className="text-sm font-semibold text-ink">{eventText(e)}</div>
              <div className="text-[11px] text-ink3">{new Date(e.at * 1000).toISOString().replace('T', ' ').slice(0, 19)} UTC{e.detail && e.status_from !== null ? ` · ${e.detail}` : ''}</div>
            </div>
          </li>
        ))}
      </ol>
    </Card>
  )
}

export function ClusterDetail() {
  const { uid = '' } = useParams()
  const [tab, setTab] = useState<Tab>('overview')
  const [windowHours, setWindowHours] = useState(24)
  const { data: d, loading, error } = useFetch(() => api.scopeCluster(uid, windowHours), [uid, windowHours])
  const banner = d ? asOfBanner(d) : null
  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <Link to="/clusters" className="inline-flex items-center gap-1 text-xs font-semibold text-accent mb-2"><ArrowLeft size={12} /> Clusters</Link>
      {loading ? <Loader /> : error ? <ErrorNote msg={error} /> : !d ? null : !d.applies ? (
        <Card><Empty icon={<Container size={26} />}>{d.reason}</Empty></Card>
      ) : (
        <>
          <div className="flex items-start justify-between gap-4 mb-1 flex-wrap">
            <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
              <Container size={22} className="text-accent" /> {d.cluster?.name ?? uid}
              {d.cluster && <span className="text-xs font-semibold px-2 py-0.5 rounded-full border border-line text-ink2">{d.cluster.status ?? 'no connection'} · {d.cluster.health ?? 'unknown'}</span>}
            </h1>
            <select value={windowHours} onChange={(e) => setWindowHours(Number(e.target.value))} disabled={!LIVE}
              title="The window runtime detections are counted over"
              className="rounded-lg border border-line bg-panel px-3 py-1.5 text-sm text-ink disabled:opacity-50">
              {WINDOWS.map((w) => <option key={w.hours} value={w.hours}>{w.label}</option>)}
            </select>
          </div>
          <p className="font-mono text-[12px] text-ink3 mb-3">{uid}{d.cluster?.distro ? ` · ${d.cluster.distro}` : ''}</p>
          {banner && (
            <div className="mb-4 flex items-start gap-2 rounded-lg border px-3 py-2 text-sm" style={{ borderColor: 'var(--crit)', color: 'var(--crit)' }}>
              <TriangleAlert size={15} className="mt-0.5 shrink-0" /> {banner}
            </div>
          )}
          {d.cluster?.health_detail && <p className="text-xs mb-3" style={{ color: 'var(--med)' }}>{d.cluster.health_detail}</p>}
          <div className="flex items-center gap-1 border-b border-line mb-4 overflow-x-auto">
            {TABS.map((t) => (
              <button key={t.key} onClick={() => setTab(t.key)} className="relative px-3.5 py-2 text-sm font-semibold whitespace-nowrap"
                style={{ color: tab === t.key ? 'var(--accent)' : 'var(--ink2)' }}>
                {t.label}{tab === t.key && <span className="absolute left-2 right-2 -bottom-px h-[2px] rounded ow-grad" />}
              </button>
            ))}
          </div>
          {tab === 'overview' ? <Overview d={d} /> : tab === 'findings' ? <Findings uid={uid} /> : tab === 'paths' ? <Paths uid={uid} />
            : tab === 'workloads' ? <Workloads d={d} /> : tab === 'namespaces' ? <Namespaces d={d} />
              : tab === 'compliance' ? <Compliance d={d} /> : tab === 'runtime' ? <Runtime d={d} /> : <History d={d} />}
        </>
      )}
    </div>
  )
}
