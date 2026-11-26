import { useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { Container, Loader2, Play, Tag, TriangleAlert, Search, Clock } from 'lucide-react'
import { api } from '../api/client'
import { LIVE, errorText, scanScope, setScopeSchedule, setScopeTags } from '../api/connections'
import { Card, Chip, Loader, ErrorNote, Empty } from '../components/ui'
import { useFetch } from '../lib/useFetch'
import { relTime, sevColor } from '../lib/format'
import { ofTotal } from '../lib/cap'
import { useWorkspace } from '../state/workspaceContext'
import {
  SEVS, WINDOWS, allTags, bulkSummary, figure, nodesLine, parseTags, totalFindings, withTags,
  type BulkOutcome, type ClusterRow, type OrgNamespaces, type OrgWorkloads,
} from '../lib/clusters'
import { CADENCES } from '../lib/scopeSchedule'

/**
 * Clusters: every Kubernetes cluster in the workspace at once, whatever scope is selected.
 *
 * Each row says how fresh its data is (onboarded, last scanned, last runner report, its
 * cadence) and turns STALE when its last scan is older than twice its cadence, or seven
 * days when it is scanned by hand. A figure the hub does not hold shows its reason, never
 * 0: an unscanned cluster is not an empty one. Runtime alerts are the cluster's detections
 * in the chosen window; policies are the ones the scan PROPOSED, in audit mode: MonitorCloud
 * applies none. Labels filter the list; selected clusters can be scanned or given a cadence
 * together, and each one's outcome is listed.
 */

type Tab = 'clusters' | 'namespaces' | 'workloads'

function Held({ value, why }: { value: number | null | undefined; why?: string | null }) {
  const f = figure(value, why)
  return f.held ? <span className="tabular-nums">{f.text}</span>
    : <span className="text-[11px] italic text-ink3" title={f.why ?? undefined}>{f.why}</span>
}

function Sevs({ f }: { f: Record<string, number> | null }) {
  if (!f) return <span className="text-[11px] italic text-ink3">not scanned</span>
  return (
    <span className="inline-flex gap-1.5 text-xs font-semibold tabular-nums">
      {SEVS.map((s) => <span key={s} style={{ color: f[s] ? sevColor(s) : 'var(--ink3)' }} title={s}>{f[s] ?? 0}</span>)}
    </span>
  )
}

function Th({ children }: { children: ReactNode }) {
  return <th className="px-3 py-2 text-left text-[11px] font-bold uppercase tracking-wide text-ink3 whitespace-nowrap">{children}</th>
}

function TagEditor({ row, ws, onSaved }: { row: ClusterRow; ws: string; onSaved: (tags: string[]) => void }) {
  const [text, setText] = useState(row.tags.join(', '))
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const save = async () => {
    const { tags, bad } = parseTags(text)
    if (bad.length) { setErr(`Not a label: ${bad.join(', ')} (letters, digits and . _ : / = - only)`); return }
    setBusy(true); setErr(null)
    try { onSaved((await setScopeTags(ws, row.scope_uid, tags)).tags) } catch (e) { setErr(errorText(e)) } finally { setBusy(false) }
  }
  return (
    <div className="flex flex-col gap-1">
      <div className="flex items-center gap-1.5">
        <input value={text} onChange={(e) => setText(e.target.value)} placeholder="env=prod, team/payments"
          className="rounded-md border border-line bg-panel px-2 py-1 text-xs font-mono w-56" />
        <button onClick={save} disabled={busy} className="rounded-md border border-line px-2 py-1 text-xs font-semibold text-ink2 hover:bg-panel2 disabled:opacity-40">
          {busy ? <Loader2 size={12} className="animate-spin" /> : 'Save'}
        </button>
      </div>
      {err && <span className="text-[11px]" style={{ color: 'var(--crit)' }}>{err}</span>}
    </div>
  )
}

function ClustersTab({ windowHours }: { windowHours: number }) {
  const { active: ws } = useWorkspace()
  const [tick, setTick] = useState(0)
  const { data, loading, error } = useFetch(() => api.orgClusters(windowHours), [windowHours, tick])
  const [chosen, setChosen] = useState<string[]>([])
  const [q, setQ] = useState('')
  const [sel, setSel] = useState<Set<string>>(new Set())
  const [editing, setEditing] = useState<string | null>(null)
  const [tagOverride, setTagOverride] = useState<Record<string, string[]>>({})
  const [busy, setBusy] = useState(false)
  const [outcome, setOutcome] = useState<BulkOutcome[] | null>(null)
  const [cadence, setCadence] = useState('daily')

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  const rows = data.clusters.map((r) => ({ ...r, tags: tagOverride[r.scope_uid] ?? r.tags }))
  const ql = q.trim().toLowerCase()
  const shown = withTags(rows, chosen).filter((r) => !ql || `${r.name} ${r.scope_uid} ${r.distro ?? ''}`.toLowerCase().includes(ql))
  const writable = LIVE && !!ws
  const toggle = (uid: string) => setSel((s) => { const n = new Set(s); if (n.has(uid)) n.delete(uid); else n.add(uid); return n })

  const bulk = async (what: 'scan' | 'cadence') => {
    if (!ws) return
    setBusy(true); setOutcome(null)
    const out: BulkOutcome[] = []
    for (const uid of sel) {
      try {
        if (what === 'scan') {
          const job = await scanScope(ws, uid)
          out.push({ scope_uid: uid, ok: true, text: `scan ${job.status}` })
        } else {
          const s = await setScopeSchedule(ws, uid, cadence)
          out.push({ scope_uid: uid, ok: true, text: s.held ? `cadence ${s.scan_schedule}; held: ${s.held}` : `cadence ${s.scan_schedule}` })
        }
      } catch (e) {
        out.push({ scope_uid: uid, ok: false, text: errorText(e) })
      }
    }
    setOutcome(out); setBusy(false); setTick((t) => t + 1)
  }

  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center gap-2 flex-wrap">
        <div className="relative">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search clusters…"
            className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink w-56" />
        </div>
        {allTags(rows).map((t) => {
          const on = chosen.includes(t)
          return (
            <button key={t} onClick={() => setChosen((c) => (on ? c.filter((x) => x !== t) : [...c, t]))} aria-pressed={on}
              className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border"
              style={on ? { color: 'var(--accent)', borderColor: 'var(--accent)', background: 'var(--panel2)' } : { color: 'var(--ink2)', borderColor: 'var(--line)' }}>
              <Tag size={11} /> {t}
            </button>
          )
        })}
        <span className="flex-1" />
        {writable && sel.size > 0 && (
          <div className="flex items-center gap-2">
            <span className="text-xs text-ink3">{sel.size} selected</span>
            <button onClick={() => bulk('scan')} disabled={busy}
              className="inline-flex items-center gap-1 rounded-md border border-line px-2.5 py-1 text-xs font-semibold text-ink2 hover:bg-panel2 disabled:opacity-40">
              {busy ? <Loader2 size={12} className="animate-spin" /> : <Play size={12} />} Scan selected
            </button>
            <select value={cadence} onChange={(e) => setCadence(e.target.value)} className="h-7 rounded-md border border-line bg-panel px-1.5 text-[12px] font-semibold text-ink2">
              {CADENCES.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
            </select>
            <button onClick={() => bulk('cadence')} disabled={busy}
              className="inline-flex items-center gap-1 rounded-md border border-line px-2.5 py-1 text-xs font-semibold text-ink2 hover:bg-panel2 disabled:opacity-40">
              <Clock size={12} /> Set cadence
            </button>
          </div>
        )}
      </div>
      {!LIVE && <p className="text-xs text-ink3">Sample data: scanning, cadences and labels need a live hub, and the alert window is the sample's 24 hours.</p>}
      {outcome && (
        <Card className="p-3 text-xs">
          <div className="font-semibold text-ink mb-1">{bulkSummary(outcome)}</div>
          {outcome.map((o) => (
            <div key={o.scope_uid} style={{ color: o.ok ? 'var(--ink2)' : 'var(--crit)' }}><span className="font-mono">{o.scope_uid}</span>: {o.text}</div>
          ))}
        </Card>
      )}
      {data.clusters_truncated && <p className="text-xs text-ink3">The hub cut this list: {ofTotal(data.clusters.length, data.clusters_total)} shown.</p>}
      {shown.length === 0 ? (
        <Card><Empty icon={<Container size={26} />}>{rows.length === 0
          ? 'No Kubernetes cluster is connected in this workspace. Connect one on Cloud Accounts > Connections.'
          : 'No cluster matches these labels and this search.'}</Empty></Card>
      ) : (
        <Card className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="border-b border-line">
              <tr>
                {writable && <Th><span className="sr-only">Select</span></Th>}
                <Th>Cluster</Th><Th>Freshness</Th><Th>Alerts</Th><Th>Findings C/H/M/L</Th><Th>CIS failing</Th>
                <Th>Attack paths</Th><Th>Nodes</Th><Th>Workloads</Th><Th>Namespaces</Th><Th>Policies</Th><Th>Labels</Th>
              </tr>
            </thead>
            <tbody>
              {shown.map((r) => (
                <tr key={r.scope_uid} className="border-b border-line align-top">
                  {writable && (
                    <td className="px-3 py-2"><input type="checkbox" checked={sel.has(r.scope_uid)} onChange={() => toggle(r.scope_uid)} aria-label={`Select ${r.name}`} /></td>
                  )}
                  <td className="px-3 py-2">
                    <div className="flex items-center gap-2">
                      <span className="h-2.5 w-2.5 rounded-full shrink-0" style={{ background: r.stale ? 'var(--crit)' : r.health === 'healthy' ? 'var(--low)' : 'var(--med)' }} />
                      <Link to={`/clusters/${encodeURIComponent(r.scope_uid)}`} className="font-semibold text-ink hover:text-accent">{r.name}</Link>
                    </div>
                    <div className="font-mono text-[11px] text-ink3">{r.distro ?? 'generic'} · {r.status ?? 'no connection'}{r.health ? ` · ${r.health}` : ''}</div>
                    {r.health_detail && <div className="text-[11px] mt-0.5 max-w-[260px]" style={{ color: 'var(--med)' }}>{r.health_detail}</div>}
                  </td>
                  <td className="px-3 py-2 text-xs text-ink2 whitespace-nowrap">
                    <div>scanned {r.last_scan_at ? relTime(r.last_scan_at) : 'never'}{r.last_scan_status && r.last_scan_status !== 'done' ? ` (last job ${r.last_scan_status})` : ''}</div>
                    <div className="text-ink3">onboarded {relTime(r.onboarded_at)} · runner {r.runner_last_report_at ? relTime(r.runner_last_report_at) : 'never reported'}</div>
                    <div className="text-ink3">cadence {r.scan_schedule === 'off' || !r.scan_schedule ? 'manual' : r.scan_schedule}</div>
                    {r.stale && <div className="inline-flex items-center gap-1 mt-0.5" style={{ color: 'var(--crit)' }}><TriangleAlert size={11} /> stale: {r.stale_reason}</div>}
                  </td>
                  <td className="px-3 py-2 text-xs">
                    {r.alerts.detections === null
                      ? <span className="italic text-ink3">{r.alerts.why}</span>
                      : <span style={{ color: r.alerts.detections ? 'var(--crit)' : 'var(--ink2)' }}>{r.alerts.detections}{r.alerts.incidents ? ` (${r.alerts.incidents} incident${r.alerts.incidents === 1 ? '' : 's'})` : ''}</span>}
                  </td>
                  <td className="px-3 py-2"><Sevs f={r.findings} /><div className="text-[11px] text-ink3">{totalFindings(r.findings) ?? ''}</div></td>
                  <td className="px-3 py-2 text-xs"><Held value={r.cis_failing} why="not scanned" /></td>
                  <td className="px-3 py-2 text-xs"><Held value={r.attack_paths} why="not scanned" />{r.critical_paths ? <span style={{ color: 'var(--crit)' }}> ({r.critical_paths} critical)</span> : null}</td>
                  <td className="px-3 py-2 text-xs"><Held value={r.counts.nodes} why={r.counts_why.nodes} />{r.nodes && <div className="text-[11px] text-ink3 max-w-[200px]">{nodesLine(r.nodes)}</div>}</td>
                  <td className="px-3 py-2 text-xs"><Held value={r.counts.workloads} why={r.counts_why.workloads} />{typeof r.counts.pods === 'number' && <div className="text-[11px] text-ink3">{r.counts.pods} pods</div>}</td>
                  <td className="px-3 py-2 text-xs"><Held value={r.counts.namespaces} why={r.counts_why.namespaces} /></td>
                  <td className="px-3 py-2 text-xs">{r.policies.proposed === null ? <span className="italic text-ink3">not scanned</span> : <span title="MonitorCloud proposes these KubeArmor policies in audit mode and applies none">{r.policies.proposed} proposed (audit)</span>}</td>
                  <td className="px-3 py-2 text-xs">
                    {editing === r.scope_uid && ws ? (
                      <TagEditor row={r} ws={ws} onSaved={(tags) => { setTagOverride((m) => ({ ...m, [r.scope_uid]: tags })); setEditing(null) }} />
                    ) : (
                      <div className="flex flex-wrap items-center gap-1">
                        {r.tags.length ? r.tags.map((t) => <Chip key={t}>{t}</Chip>) : <span className="text-ink3">none</span>}
                        {writable && <button onClick={() => setEditing(r.scope_uid)} className="text-[11px] font-semibold text-accent">edit</button>}
                      </div>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      )}
      <p className="text-[11px] text-ink3">Admission: {data.admission}.</p>
    </div>
  )
}

function NotInventoried({ list }: { list: { scope_uid: string; why?: string }[] }) {
  if (!list.length) return null
  return (
    <Card className="p-3 text-xs text-ink2">
      <b style={{ color: 'var(--high)' }}>Not the whole fleet.</b> {list.length} cluster{list.length === 1 ? ' is' : 's are'} not in this list:{' '}
      {list.map((l) => `${l.scope_uid} (${l.why})`).join('; ')}.
    </Card>
  )
}

function NamespacesTab() {
  const { data, loading, error } = useFetch<OrgNamespaces>(() => api.orgClusterNamespaces(), [])
  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  return (
    <div className="flex flex-col gap-3">
      <NotInventoried list={data.not_inventoried} />
      {data.namespaces_truncated && <p className="text-xs text-ink3">The hub cut this list: {ofTotal(data.namespaces.length, data.namespaces_total)} shown.</p>}
      {data.cut_by_scan.length > 0 && <p className="text-xs text-ink3">The scan itself cut the namespace list of {data.cut_by_scan.map((c) => `${c.scope_uid} (${c.total} in all)`).join(', ')}.</p>}
      <Card className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="border-b border-line"><tr><Th>Namespace</Th><Th>Cluster</Th><Th>Pods</Th><Th>Workloads</Th><Th>Failing C/H/M/L</Th></tr></thead>
          <tbody>
            {data.namespaces.map((n) => (
              <tr key={`${n.scope_uid}/${n.name}`} className="border-b border-line">
                <td className="px-3 py-2 font-mono text-xs">{n.name}{n.system && <span className="ml-1.5 text-ink3">(system)</span>}</td>
                <td className="px-3 py-2 text-xs text-ink2">{n.cluster}</td>
                <td className="px-3 py-2 text-xs"><Held value={n.pods} why="the pods were not read" /></td>
                <td className="px-3 py-2 text-xs"><Held value={n.workloads} why="the pods were not read" /></td>
                <td className="px-3 py-2"><Sevs f={n.findings} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  )
}

function WorkloadsTab() {
  const { data, loading, error } = useFetch<OrgWorkloads>(() => api.orgClusterWorkloads(), [])
  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  return (
    <div className="flex flex-col gap-3">
      <NotInventoried list={data.not_inventoried} />
      {data.workloads_truncated && <p className="text-xs text-ink3">The hub cut this list: {ofTotal(data.workloads.length, data.workloads_total)} shown.</p>}
      {data.cut_by_scan.length > 0 && <p className="text-xs text-ink3">The scan itself cut the workload list of {data.cut_by_scan.map((c) => `${c.scope_uid} (${c.total} in all)`).join(', ')}.</p>}
      <Card className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead className="border-b border-line"><tr><Th>Workload</Th><Th>Namespace</Th><Th>Cluster</Th><Th>Pods</Th><Th>Failing C/H/M/L</Th></tr></thead>
          <tbody>
            {data.workloads.map((w) => (
              <tr key={`${w.scope_uid}/${w.namespace}/${w.kind}/${w.name}`} className="border-b border-line">
                <td className="px-3 py-2 text-xs">
                  <span className="text-ink3">{w.kind}</span> <span className="font-mono">{w.name}</span>
                  {w.inferred_from && <div className="text-[11px] text-ink3">from its {w.inferred_from}</div>}
                </td>
                <td className="px-3 py-2 font-mono text-xs">{w.namespace}</td>
                <td className="px-3 py-2 text-xs text-ink2">{w.cluster}</td>
                <td className="px-3 py-2 text-xs tabular-nums">{w.pods}</td>
                <td className="px-3 py-2"><Sevs f={w.findings} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </div>
  )
}

export function Clusters() {
  const [tab, setTab] = useState<Tab>('clusters')
  const [windowHours, setWindowHours] = useState(24)
  return (
    <div className="p-6 md:p-8 max-w-[1680px] mx-auto">
      <div className="flex items-start justify-between gap-4 mb-1 flex-wrap">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><Container size={22} className="text-accent" /> Clusters</h1>
        {tab === 'clusters' && (
          <select value={windowHours} onChange={(e) => setWindowHours(Number(e.target.value))} disabled={!LIVE} title="The window runtime alerts are counted over"
            className="rounded-lg border border-line bg-panel px-3 py-1.5 text-sm text-ink disabled:opacity-50">
            {WINDOWS.map((w) => <option key={w.hours} value={w.hours}>{w.label}</option>)}
          </select>
        )}
      </div>
      <p className="text-ink2 text-sm mb-4">Every Kubernetes cluster in this workspace, whatever scope is selected. A figure the hub does not hold says why.</p>
      <div className="flex items-center gap-1 border-b border-line mb-4">
        {(['clusters', 'namespaces', 'workloads'] as Tab[]).map((t) => (
          <button key={t} onClick={() => setTab(t)} className="relative px-3.5 py-2 text-sm font-semibold capitalize"
            style={{ color: tab === t ? 'var(--accent)' : 'var(--ink2)' }}>
            {t}{tab === t && <span className="absolute left-2 right-2 -bottom-px h-[2px] rounded ow-grad" />}
          </button>
        ))}
      </div>
      {tab === 'clusters' ? <ClustersTab windowHours={windowHours} /> : tab === 'namespaces' ? <NamespacesTab /> : <WorkloadsTab />}
    </div>
  )
}
