import { useEffect, useState } from 'react'
import {
  Server, PlayCircle, Loader2, PackageCheck, AlertTriangle, Plus, Pencil, Trash2, X, FlaskConical, Eye, EyeOff,
} from 'lucide-react'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { relTime } from '../lib/format'
import { serverCapNote } from '../lib/cap'
import { myVisibility, VISIBILITY_LIVE } from '../api/visibility'
import { useWorkspace } from '../state/workspaceContext'
import { Card, Loader, ErrorNote, Empty, Chip, StackBar } from '../components/ui'
import { RunningVulnerablePanel } from '../components/DashboardPanels'
import {
  allLabels, chipsOf, cveCell, intervalLabel, INTERVALS, jfrogCloudHost, lastScanLabel, lines, patternsOf,
  registriesAccess, registrySummary,
  type Level, type PatternChip, type Side, type Tone,
} from '../lib/registries'
import type {
  RegistryConnectorRow, OciImageRow, RegistryScanResult, RegistryRequest, PatternTestResult,
} from '../api/types'

function RegistriesSummary({ rows }: { rows: RegistryConnectorRow[] }) {
  // The figures and their tones are decided in lib/registries.registrySummary: a registry
  // with no stored scan gives no count, and a zero is green only when it is established.
  const s = registrySummary(rows)
  const { images, okImages: okImgs, unreadImages: notOk } = s
  const SEV_TONE = { crit: 'var(--crit)', high: 'var(--high)', ok: 'var(--ok)', plain: 'var(--ink)', muted: 'var(--ink3)' } as const
  const tiles: { value: number | null; label: string; tone: string; why: string }[] = [
    { value: s.registries, label: 'Registries', tone: 'var(--ink)', why: s.scanned < s.registries ? `${s.scanned} scanned` : '' },
    { value: s.scanned ? images : null, label: 'Images', tone: s.scanned ? 'var(--ink)' : 'var(--ink3)', why: s.scanned ? '' : 'not scanned' },
    { value: s.critical.value, label: 'Critical', tone: SEV_TONE[s.critical.tone], why: s.critical.why },
    { value: s.high.value, label: 'High', tone: SEV_TONE[s.high.tone], why: s.high.why },
  ]
  return (
    <Card className="p-4 mb-4">
      <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Image posture (latest scan of each registry)</div>
      <div className="flex flex-wrap gap-2 mb-3">
        {tiles.map((t) => (
          <div key={t.label} className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[96px]">
            {/* "at least" reads before its number; any other qualifier reads after the label */}
            {t.value !== null && t.why === 'at least' && <div className="text-[11px] font-semibold text-ink3 leading-none mb-1">at least</div>}
            {t.value === null
              ? <div className="text-sm font-bold leading-6" style={{ color: t.tone }}>{t.why}</div>
              : <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: t.tone }}>{t.value}</div>}
            <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{t.label}</div>
            {t.value !== null && t.why && t.why !== 'at least' && <div className="text-[11px] text-ink3 mt-0.5">{t.why}</div>}
          </div>
        ))}
      </div>
      {s.note && <p className="text-[12px] mb-3" style={{ color: s.scanned ? 'var(--ink2)' : 'var(--med)' }}>{s.note}</p>}
      <StackBar height={10} parts={images > 0
        ? [{ value: notOk, color: 'var(--high)' }, { value: okImgs, color: 'var(--ok)' }]
        : [{ value: 1, color: 'var(--line)' }]} />
      <div className="flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3 mt-2">
        <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--ok)' }} /><b className="text-ink2">{okImgs}</b> scanned</span>
        <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--high)' }} /><b className="text-ink2">{notOk}</b> could not be scanned</span>
        {s.scanned > 0 && images === 0 && <span>The latest scans listed no image.</span>}
      </div>
    </Card>
  )
}

// registry-type → tone (a provenance accent, distinct from the severity palette)
const TYPE_TONE: Record<string, { fg: string; bg: string; label: string }> = {
  ghcr: { fg: 'var(--ink)', bg: 'var(--panel2)', label: 'GitHub GHCR' },
  dockerhub: { fg: 'var(--accent)', bg: 'var(--accentdim)', label: 'Docker Hub' },
  harbor: { fg: 'var(--low)', bg: 'var(--lowbg)', label: 'Harbor' },
  acr: { fg: 'var(--accent)', bg: 'var(--accentdim)', label: 'Azure ACR' },
  // P0.7 named kinds (hub/aws_registry_kinds.py); jfrog and msr are the hub's aliases.
  gar: { fg: 'var(--accent)', bg: 'var(--accentdim)', label: 'Google Artifact Registry' },
  quay: { fg: 'var(--low)', bg: 'var(--lowbg)', label: 'Quay' },
  artifactory: { fg: 'var(--low)', bg: 'var(--lowbg)', label: 'JFrog Artifactory' },
  jfrog: { fg: 'var(--low)', bg: 'var(--lowbg)', label: 'JFrog Artifactory' },
  nexus: { fg: 'var(--ink)', bg: 'var(--panel2)', label: 'Sonatype Nexus' },
  dtr: { fg: 'var(--accent)', bg: 'var(--accentdim)', label: 'Mirantis MSR / DTR' },
  msr: { fg: 'var(--accent)', bg: 'var(--accentdim)', label: 'Mirantis MSR / DTR' },
  generic: { fg: 'var(--ink2)', bg: 'var(--panel2)', label: 'OCI Registry' },
}
const typeTone = (t: string) => TYPE_TONE[t] ?? TYPE_TONE.generic
// The kinds the editor offers (the aliases jfrog and msr are the same kinds).
const KINDS = ['dockerhub', 'artifactory', 'nexus', 'harbor', 'ghcr', 'acr', 'gar', 'quay', 'dtr', 'generic']
// Where /v2/ lives for the two kinds that have more than one access method (aws_registry_kinds).
const LAYOUTS: Record<string, [string, string][]> = {
  artifactory: [['repository_path', 'Repository path'], ['host', 'Subdomain or port'], ['api', 'REST API path (reverse proxy)']],
  nexus: [['port', 'Connector port'], ['repository', 'Repository path'], ['path', 'Path-based routing']],
}
const TONE: Record<Tone, { fg: string; bg: string }> = {
  ok: { fg: 'var(--low)', bg: 'var(--lowbg)' },
  med: { fg: 'var(--med)', bg: 'var(--medbg)' },
  crit: { fg: 'var(--crit)', bg: 'var(--critbg)' },
  muted: { fg: 'var(--ink3)', bg: 'var(--panel2)' },
}

export function SevChips({ im }: { im: OciImageRow }) {
  // green only when the hub states that CVE matching ran (lib/registries.cveCell)
  const c = cveCell(im)
  const t = TONE[c.tone]
  return (
    <div className="flex items-center gap-1.5">
      {im.critical > 0 && <Chip fg="var(--crit)" bg="var(--critbg)">{im.critical} crit</Chip>}
      {im.high > 0 && <Chip fg="var(--high)" bg="var(--highbg)">{im.high} high</Chip>}
      {c.kind === 'count' && c.tone === 'muted'
        ? <span className="text-xs text-ink3 font-mono tabular-nums">{c.text}</span>
        : <Chip fg={t.fg} bg={t.bg}>{c.text}</Chip>}
      {/* the reason is on the row, not in a tooltip */}
      {c.detail && <span className="text-[11px] text-ink3 max-w-[300px] whitespace-normal">{c.detail}</span>}
    </div>
  )
}

function RunningChip({ im }: { im: OciImageRow }) {
  const r = im.running
  if (!r) return null
  if (r.state === 'running') {
    const toxic = im.ok && im.critical > 0
    const where = r.where.map((w) => `${w.scope_uid}: ${w.pods.join(', ')}${w.pods_total > w.pods.length ? ` (+${w.pods_total - w.pods.length})` : ''}`).join('; ')
    return (
      <span title={where + (r.where_truncated ? `; ${r.where.length} of ${r.where_total} shown` : '')}>
        <Chip fg={toxic ? 'var(--crit)' : 'var(--accent)'} bg={toxic ? 'var(--critbg)' : 'var(--accentdim)'}>
          {toxic ? `running with ${im.critical} critical CVE${im.critical === 1 ? '' : 's'}` : 'running'} · {r.pods} pod{r.pods === 1 ? '' : 's'} in {r.clusters} cluster{r.clusters === 1 ? '' : 's'}
        </Chip>
      </span>
    )
  }
  return <span title={r.why}><Chip fg="var(--ink3)" bg="var(--panel2)">{r.state === 'not_seen' ? 'not seen running' : 'running: unknown'}</Chip></span>
}

function ImageRow({ im, registry }: { im: OciImageRow; registry?: string }) {
  return (
    <div className="flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-panel2 transition-colors text-sm flex-wrap">
      <PackageCheck size={14} className="text-ink3 shrink-0" />
      {registry && <span className="text-xs text-ink3 w-[140px] truncate">{registry}</span>}
      <span className="font-semibold text-ink truncate max-w-[260px]">{im.repository}</span>
      <span className="font-mono text-[12px] text-ink3">{im.tags[0] || im.digest}</span>
      {!im.ok && <Chip fg="var(--med)" bg="var(--medbg)">not scanned{im.note ? `: ${im.note}` : ''}</Chip>}
      {im.ok && <span className="text-xs text-ink3">{im.components} pkgs</span>}
      <RunningChip im={im} />
      <span className="ml-auto flex items-center gap-2">
        {im.scan_sources.map((s) => (
          <Chip key={s} fg="var(--ink2)" bg="var(--panel2)" mono>{s}</Chip>
        ))}
        {/* not scanned means no vulnerability count at all, not a count of zero */}
        {im.ok && <SevChips im={im} />}
      </span>
    </div>
  )
}

function StatusPill({ r }: { r: RegistryConnectorRow }) {
  const s = lastScanLabel(r)
  const t = TONE[s.tone]
  return (
    <span title={s.detail} className="inline-flex flex-col gap-0.5">
      <Chip fg={t.fg} bg={t.bg}>{s.text}</Chip>
      {s.detail && s.tone !== 'ok' && <span className="text-[11px] text-ink3 max-w-[220px]">{s.detail}</span>}
    </span>
  )
}

function ScanNote({ res, onClose }: { res: RegistryScanResult; onClose: () => void }) {
  const gaps = res.gaps ?? []
  return (
    <div className="mt-2 text-xs rounded-lg px-3 py-2 bg-panel2">
      <div className="flex items-start gap-2">
        <div className="flex-1">
          {gaps.length > 0 ? (
            <div className="font-semibold flex items-center gap-1.5 text-med"><AlertTriangle size={13} /> Incomplete: {gaps.length} part{gaps.length === 1 ? '' : 's'} of this registry could not be read, so the result does not show that the registry is clean.</div>
          ) : (
            <div className="font-semibold text-ink2">Scan finished: {res.images.length} image{res.images.length === 1 ? '' : 's'}.</div>
          )}
          {gaps.length > 0 && (
            <ul className="mt-1 list-disc pl-5 text-ink2">
              {gaps.map((g, i) => <li key={i}><span className="font-mono">{g.stage}</span> {g.target}: {g.reason}</li>)}
            </ul>
          )}
          {res.notes.length > 0 && (
            <ul className="mt-1 list-disc pl-5 text-ink3">{res.notes.map((n, i) => <li key={i}>{n}</li>)}</ul>
          )}
        </div>
        <button onClick={onClose} aria-label="Close" className="text-ink3 hover:text-ink"><X size={14} /></button>
      </div>
      {res.images.length > 0 && (
        <div className="mt-2 border-t border-line pt-2 flex flex-col gap-0.5">
          {res.images.map((im) => <ImageRow key={im.node_id} im={im} />)}
        </div>
      )}
    </div>
  )
}

function RegistryTable({ rows, onEdit, onChanged }: {
  rows: RegistryConnectorRow[]; onEdit: (r: RegistryConnectorRow) => void; onChanged: () => void
}) {
  const [busy, setBusy] = useState<string | null>(null)
  const [results, setResults] = useState<Record<string, RegistryScanResult>>({})
  const [err, setErr] = useState<string | null>(null)

  async function run(id: string, fn: () => Promise<unknown>) {
    setBusy(id); setErr(null)
    try { await fn(); onChanged() } catch (e) { setErr(String((e as Error)?.message ?? e)) } finally { setBusy(null) }
  }
  const scan = (r: RegistryConnectorRow) => run(r.connector_id, async () => {
    const res = await api.scanRegistry(r.connector_id)
    setResults((m) => ({ ...m, [r.connector_id]: res }))
  })
  const toggle = (r: RegistryConnectorRow) => run(r.connector_id, () => api.updateRegistry(r.connector_id, { enabled: !r.enabled }))
  const remove = (r: RegistryConnectorRow) => {
    if (!window.confirm(`Remove the registry "${r.name}"? Its stored scan is removed too. The credential stays in your secret store until you delete it there.`)) return
    run(r.connector_id, () => api.deleteRegistry(r.connector_id))
  }

  return (
    <Card className="overflow-x-auto">
      {err && <div className="p-3"><ErrorNote msg={err} title="That did not work." /></div>}
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left text-[12px] uppercase tracking-wide text-ink3 border-b border-line">
            <th className="px-4 py-3 font-semibold">Name</th>
            <th className="px-4 py-3 font-semibold">Type</th>
            <th className="px-4 py-3 font-semibold">Host</th>
            <th className="px-4 py-3 font-semibold">Status</th>
            <th className="px-4 py-3 font-semibold">Last scan</th>
            <th className="px-4 py-3 font-semibold">Last scan on</th>
            <th className="px-4 py-3 font-semibold">Labels</th>
            <th className="px-4 py-3 font-semibold text-right">Actions</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r) => {
            const tone = typeTone(r.type)
            const console_ = r.source === 'console'
            const ls = r.last_scan
            const res = results[r.connector_id]
            return (
              <tr key={r.connector_id} className="border-b border-line align-top">
                <td className="px-4 py-3">
                  <div className="font-semibold text-ink">{r.name}</div>
                  {r.description && <div className="text-[12px] text-ink3 max-w-[260px]">{r.description}</div>}
                  {!console_ && <div className="text-[11px] text-ink3 mt-0.5" title="Declared in the hub's CNAPP_REGISTRIES setting: change it there.">hub config (read-only here)</div>}
                  {res && <ScanNote res={res} onClose={() => setResults((m) => { const n = { ...m }; delete n[r.connector_id]; return n })} />}
                </td>
                <td className="px-4 py-3"><Chip fg={tone.fg} bg={tone.bg}>{tone.label}</Chip></td>
                <td className="px-4 py-3 font-mono text-[12px] text-ink2">{r.host || <span className="text-ink3">not set</span>}
                  {r.jfrog_cloud && <div className="text-[11px] text-ink3 font-sans">JFrog Cloud</div>}
                </td>
                <td className="px-4 py-3">
                  {console_ ? (
                    <button disabled={busy === r.connector_id} onClick={() => toggle(r)}
                      title={r.enabled ? 'Click to disable: it will not be scanned' : 'Click to enable'}
                      className="rounded-full px-2.5 py-0.5 text-xs font-semibold border disabled:opacity-50"
                      style={r.enabled ? { color: 'var(--low)', background: 'var(--lowbg)', borderColor: 'var(--low)' } : { color: 'var(--ink3)', background: 'var(--panel2)', borderColor: 'var(--line)' }}>
                      {r.enabled ? 'Active' : 'Disabled'}
                    </button>
                  ) : (
                    <Chip fg={r.enabled ? 'var(--low)' : 'var(--ink3)'} bg={r.enabled ? 'var(--lowbg)' : 'var(--panel2)'}>{r.enabled ? 'Active' : 'Disabled'}</Chip>
                  )}
                  <div className="text-[11px] text-ink3 mt-1">{intervalLabel(r.scan_interval_hours)}</div>
                </td>
                <td className="px-4 py-3"><StatusPill r={r} /></td>
                <td className="px-4 py-3 text-[12px] text-ink2 whitespace-nowrap">
                  {ls ? (<>
                    <div>{new Date(ls.scanned_epoch * 1000).toLocaleString()}</div>
                    <div className="text-ink3">{relTime(ls.scanned_epoch)} · {ls.trigger === 'scheduled' ? 'on schedule' : 'by hand'}</div>
                    {(ls.running ?? 0) > 0 && <div className="text-accent">{ls.running} running in a scanned cluster</div>}
                    {/* what the stored scan said it could not do: kept after the result box is closed */}
                    {(ls.notes ?? []).length > 0 && (
                      <ul className="mt-1 list-disc pl-4 text-ink3 whitespace-normal max-w-[320px]">
                        {ls.notes.map((n, i) => <li key={i}>{n}</li>)}
                        {serverCapNote(ls.notes.length, ls.notes_total) && <li>{serverCapNote(ls.notes.length, ls.notes_total)} notes</li>}
                      </ul>
                    )}
                  </>) : <span className="text-ink3">never</span>}
                </td>
                <td className="px-4 py-3">
                  <div className="flex flex-wrap gap-1">
                    {(r.labels ?? []).map((l) => <Chip key={l} fg="var(--ink2)" bg="var(--panel2)">{l}</Chip>)}
                    {(r.labels ?? []).length === 0 && <span className="text-[12px] text-ink3">none</span>}
                  </div>
                </td>
                <td className="px-4 py-3">
                  <div className="flex items-center justify-end gap-1">
                    <button onClick={() => scan(r)} disabled={!r.enabled || !!r.config_error || busy === r.connector_id}
                      title={r.enabled ? 'Scan now' : 'Enable it to scan'}
                      className="flex items-center gap-1 rounded-lg px-2 py-1 text-xs font-semibold disabled:opacity-40"
                      style={{ background: 'var(--accentdim)', color: 'var(--accent)' }}>
                      {busy === r.connector_id ? <Loader2 size={13} className="animate-spin" /> : <PlayCircle size={13} />} Scan
                    </button>
                    {console_ && <>
                      <button onClick={() => onEdit(r)} title="Edit" className="rounded-lg p-1.5 text-ink2 hover:bg-panel2"><Pencil size={14} /></button>
                      <button onClick={() => remove(r)} disabled={busy === r.connector_id} title="Remove" className="rounded-lg p-1.5 text-ink2 hover:bg-panel2 disabled:opacity-40"><Trash2 size={14} /></button>
                    </>}
                  </div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </Card>
  )
}

function ImagesView({ rows }: { rows: RegistryConnectorRow[] }) {
  const [only, setOnly] = useState('')
  const { data, loading, error } = useFetch(() => api.registryConnectorImages(only || undefined), [only])
  const names = Object.fromEntries(rows.map((r) => [r.connector_id, r.name]))
  const unscanned = rows.filter((r) => !r.last_scan)
  return (
    <Card className="p-4">
      <div className="flex items-center gap-3 flex-wrap mb-3">
        <div className="text-xs font-bold uppercase tracking-wide text-ink3">Images from each registry's latest scan</div>
        <select value={only} onChange={(e) => setOnly(e.target.value)} className="ml-auto rounded-lg border border-line bg-panel px-2 py-1 text-sm">
          <option value="">All registries</option>
          {rows.map((r) => <option key={r.connector_id} value={r.connector_id}>{r.name}</option>)}
        </select>
      </div>
      {unscanned.length > 0 && !only && (
        <p className="text-[12px] text-ink3 mb-2">Not in this list because they have never been scanned: {unscanned.map((r) => r.name).join(', ')}.</p>
      )}
      {loading && <Loader label="Loading images…" />}
      {error && <ErrorNote msg={error} />}
      {data && data.length === 0 && <p className="text-sm text-ink3">No stored scan holds an image{only ? ' for this registry' : ''}. Scan a registry to fill this list.</p>}
      {data && data.length > 0 && (
        <div className="flex flex-col gap-0.5">
          {data.map((im) => <ImageRow key={`${im.connector_id}:${im.node_id}`} im={im} registry={names[im.connector_id] ?? im.connector_id} />)}
        </div>
      )}
    </Card>
  )
}

// ── add / edit ───────────────────────────────────────────────────────────────
const inputCls = 'w-full rounded-lg border border-line bg-panel px-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50'

function Field({ label, hint, children }: { label: string; hint?: string; children: React.ReactNode }) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-[12px] font-semibold text-ink2">{label}</span>
      {children}
      {hint && <span className="text-[11px] text-ink3">{hint}</span>}
    </label>
  )
}

function PatternEditor({ chips, setChips }: { chips: PatternChip[]; setChips: (c: PatternChip[]) => void }) {
  const [draft, setDraft] = useState<PatternChip>({ side: 'include', level: 'tags', kind: 'wildcard', pattern: '' })
  const [name, setName] = useState('')
  const [test, setTest] = useState<PatternTestResult | null>(null)
  const [testErr, setTestErr] = useState<string | null>(null)
  const add = () => {
    if (!draft.pattern.trim()) return
    setChips([...chips, { ...draft, pattern: draft.pattern.trim() }])
    setDraft({ ...draft, pattern: '' })
  }
  const runTest = async () => {
    setTest(null); setTestErr(null)
    try { setTest(await api.testRegistryPatterns({ name, ...patternsOf(chips) })) } catch (e) { setTestErr(String((e as Error)?.message ?? e)) }
  }
  const row = (side: Side) => (
    <div>
      <div className="text-[11px] font-bold uppercase tracking-wide mb-1" style={{ color: side === 'include' ? 'var(--accent)' : 'var(--crit)' }}>{side}</div>
      <div className="flex flex-wrap gap-1.5 min-h-[34px] rounded-lg border border-line bg-panel p-1.5">
        {chips.map((c, i) => c.side === side && (
          <span key={i} className="inline-flex items-center gap-1 rounded-md bg-panel2 px-2 py-0.5 text-xs">
            <b className="text-[10px] rounded px-1" style={{ background: 'var(--accentdim)', color: 'var(--accent)' }} title={c.kind}>{c.kind === 'wildcard' ? 'W' : 'R'}</b>
            <span className="text-[10px] text-ink3">{c.level === 'tags' ? 'tag' : 'repo'}</span>
            <span className="font-mono">{c.pattern}</span>
            <button onClick={() => setChips(chips.filter((_, j) => j !== i))} aria-label="Remove pattern" className="text-ink3 hover:text-ink"><X size={12} /></button>
          </span>
        ))}
        {!chips.some((c) => c.side === side) && <span className="text-xs text-ink3 px-1 py-0.5">{side === 'include' ? 'none: every name is included' : 'none'}</span>}
      </div>
    </div>
  )
  return (
    <div className="flex flex-col gap-2">
      {row('include')}
      {row('exclude')}
      <div className="flex flex-wrap items-center gap-1.5">
        <select className="rounded-lg border border-line bg-panel px-2 py-1 text-xs" value={draft.side} onChange={(e) => setDraft({ ...draft, side: e.target.value as Side })}>
          <option value="include">Include</option><option value="exclude">Exclude</option>
        </select>
        <select className="rounded-lg border border-line bg-panel px-2 py-1 text-xs" value={draft.level} onChange={(e) => setDraft({ ...draft, level: e.target.value as Level })}>
          <option value="tags">repository:tag</option><option value="repositories">repository</option>
        </select>
        <select className="rounded-lg border border-line bg-panel px-2 py-1 text-xs" value={draft.kind} onChange={(e) => setDraft({ ...draft, kind: e.target.value as PatternChip['kind'] })}>
          <option value="wildcard">Wildcard</option><option value="regex">Regex</option>
        </select>
        <input className="flex-1 min-w-[140px] rounded-lg border border-line bg-panel px-2 py-1 text-xs font-mono" value={draft.pattern}
          placeholder={draft.kind === 'wildcard' ? (draft.level === 'tags' ? '*:latest' : 'team/*') : (draft.level === 'tags' ? '.*:v[0-9.]+' : 'team/.*')}
          onChange={(e) => setDraft({ ...draft, pattern: e.target.value })} onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); add() } }} />
        <button onClick={add} className="rounded-lg border border-line px-2 py-1 text-xs font-semibold text-ink2">Add</button>
      </div>
      <p className="text-[11px] text-ink3">
        A pattern must match the whole name. In a wildcard, <span className="font-mono">*</span> is any run of characters except
        <span className="font-mono"> :</span> and <span className="font-mono">?</span> is one. Exclude wins over include. Repository
        patterns filter only repositories found by discovery; images listed by name are never filtered.
      </p>
      <div className="flex items-center gap-1.5">
        <input className="flex-1 rounded-lg border border-line bg-panel px-2 py-1 text-xs font-mono" value={name} placeholder="Test against a name: myrepo/app:v2.0-beta"
          onChange={(e) => setName(e.target.value)} />
        <button onClick={runTest} disabled={!name.trim()} className="flex items-center gap-1 rounded-lg border border-line px-2 py-1 text-xs font-semibold text-ink2 disabled:opacity-40"><FlaskConical size={12} /> Test</button>
      </div>
      {testErr && <p className="text-xs" style={{ color: 'var(--crit)' }}>{testErr}</p>}
      {test && (
        <div className="text-xs rounded-lg bg-panel2 px-3 py-2">
          <div className="font-semibold" style={{ color: test.kept ? 'var(--low)' : 'var(--crit)' }}>
            {test.repository}{test.tag ? `:${test.tag}` : ''} would be {test.kept ? 'kept' : 'dropped'}.
          </div>
          {[['Repository', test.repository_level] as const, ['Tag', test.tag_level] as const].map(([label, lv]) => lv && (
            <div key={label} className="mt-1 text-ink2">
              <b>{label}</b> <span className="font-mono">{lv.subject}</span>: {lv.why}
              {lv.include_matched.length > 0 && <> · included by {lv.include_matched.map((m) => `${m.pattern} (${m.kind})`).join(', ')}</>}
              {lv.exclude_matched.length > 0 && <> · excluded by {lv.exclude_matched.map((m) => `${m.pattern} (${m.kind})`).join(', ')}</>}
            </div>
          ))}
        </div>
      )}
    </div>
  )
}

function RegistryEditor({ existing, onClose, onSaved }: {
  existing: RegistryConnectorRow | null; onClose: () => void; onSaved: () => void
}) {
  const editing = !!existing
  const [name, setName] = useState(existing?.name ?? '')
  const [description, setDescription] = useState(existing?.description ?? '')
  const [labels, setLabels] = useState((existing?.labels ?? []).join(', '))
  const [type, setType] = useState(existing?.type ?? 'dockerhub')
  const [cloud, setCloud] = useState(!!existing?.jfrog_cloud)
  const [instance, setInstance] = useState(existing?.jfrog_cloud?.instance ?? '')
  const [host, setHost] = useState(existing?.jfrog_cloud ? '' : (existing?.host ?? ''))
  const [layout, setLayout] = useState(existing?.config?.layout ?? '')
  const [repoKey, setRepoKey] = useState(existing?.config?.repo_key ?? existing?.config?.repo_name ?? '')
  const [auth, setAuth] = useState<'anonymous' | 'basic' | 'token'>((existing?.auth as 'anonymous' | 'basic' | 'token') || 'basic')
  const [username, setUsername] = useState(existing?.username ?? '')
  const [secret, setSecret] = useState('')
  const [show, setShow] = useState(false)
  const [repos, setRepos] = useState((existing?.repositories ?? []).join('\n'))
  const [images, setImages] = useState((existing?.images ?? []).join('\n'))
  const [discover, setDiscover] = useState(!!existing?.discover)
  const [newestN, setNewestN] = useState(String(existing?.newest_n ?? 5))
  const [every, setEvery] = useState(existing?.scan_interval_hours ?? 24)
  const [enabled, setEnabled] = useState(existing?.enabled ?? true)
  const [chips, setChips] = useState<PatternChip[]>(chipsOf(existing?.patterns))
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const layouts = LAYOUTS[type] ?? []
  const effLayout = layout || (layouts[0]?.[0] ?? '')
  const isJfrog = type === 'artifactory'
  const cloudHost = isJfrog && cloud ? jfrogCloudHost(instance, effLayout, repoKey) : null
  const keyField = type === 'artifactory' ? 'repo_key' : type === 'nexus' ? 'repo_name' : null
  const needsKey = keyField !== null && !(type === 'artifactory' && effLayout === 'host' && !cloud) && !(type === 'nexus' && effLayout === 'port')

  const save = async () => {
    setBusy(true); setErr(null)
    try {
      const body: RegistryRequest = {
        name: name.trim(), description, type, enabled, auth,
        labels: labels.split(',').map((s) => s.trim()).filter(Boolean),
        username: auth === 'basic' ? username.trim() : null,
        repositories: lines(repos), images: lines(images), discover,
        newest_n: Number(newestN) || 5, scan_interval_hours: every,
        include: {}, exclude: {}, ...patternsOf(chips),
      }
      if (layouts.length) {
        body.config = { layout: effLayout }
        if (keyField && repoKey.trim()) body.config[keyField] = repoKey.trim()
      } else body.config = {}
      if (isJfrog && cloud) body.jfrog_cloud = { instance: instance.trim() }
      else body.host = host.trim()
      if (secret) body.secret = secret
      if (editing) await api.updateRegistry(existing!.connector_id, body)
      else await api.createRegistry(body)
      onSaved()
    } catch (e) { setErr(String((e as Error)?.message ?? e)) } finally { setBusy(false) }
  }

  return (
    <div className="fixed inset-0 z-40">
      <div className="absolute inset-0 bg-black/30 backdrop-blur-sm" onClick={onClose} />
      <aside className="absolute right-0 top-0 h-full w-full max-w-[760px] bg-canvas border-l border-line shadow-2xl overflow-y-auto">
        <div className="sticky top-0 z-10 bg-canvas/90 backdrop-blur border-b border-line px-6 py-4 flex items-center gap-3">
          <h2 className="font-bold text-ink text-lg">{editing ? `Edit ${existing!.name}` : 'Add a registry'}</h2>
          <button onClick={onClose} aria-label="Close" className="ml-auto text-ink3 hover:text-ink"><X size={18} /></button>
        </div>
        <div className="p-6 flex flex-col gap-4">
          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label="Name"><input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} placeholder="JFrog Registry" /></Field>
            <Field label="Registry type">
              <select className={inputCls} value={type} disabled={editing} onChange={(e) => { setType(e.target.value); setLayout(''); setCloud(false) }}>
                {KINDS.map((k) => <option key={k} value={k}>{typeTone(k).label}</option>)}
              </select>
            </Field>
            <Field label="Description" hint="What this registry is for (optional, 500 characters at most).">
              <input className={inputCls} value={description} onChange={(e) => setDescription(e.target.value)} placeholder="To check JFrog registry scan results" />
            </Field>
            <Field label="Labels" hint="Comma-separated, for example containerscan, prod.">
              <input className={inputCls} value={labels} onChange={(e) => setLabels(e.target.value)} placeholder="containerscan" />
            </Field>
          </div>

          {isJfrog && (
            <div className="flex items-center gap-4 text-sm">
              <span className="text-[12px] font-semibold text-ink2">Deployment</span>
              <label className="flex items-center gap-1.5"><input type="radio" checked={cloud} onChange={() => setCloud(true)} /> JFrog Cloud</label>
              <label className="flex items-center gap-1.5"><input type="radio" checked={!cloud} onChange={() => setCloud(false)} /> Self-hosted</label>
            </div>
          )}

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {isJfrog && cloud ? (
              <Field label="JFrog Cloud instance" hint={cloudHost?.host ? `Docker host: ${cloudHost.host}` : cloudHost?.why}>
                <input className={inputCls} value={instance} onChange={(e) => setInstance(e.target.value)} placeholder="acme (for acme.jfrog.io)" />
              </Field>
            ) : (
              <Field label="Registry host" hint={['dockerhub', 'ghcr', 'quay'].includes(type) ?'Leave empty for the public service.' : 'A bare host[:port], no https:// and no path.'}>
                <input className={inputCls} value={host} onChange={(e) => setHost(e.target.value)} placeholder={type === 'dockerhub' ? 'registry-1.docker.io' : 'registry.example.com'} />
              </Field>
            )}
            {layouts.length > 0 && (
              <Field label="Access method">
                <select className={inputCls} value={effLayout} onChange={(e) => setLayout(e.target.value)}>
                  {layouts.filter(([v]) => !(cloud && v === 'api')).map(([v, l]) => <option key={v} value={v}>{l}</option>)}
                </select>
              </Field>
            )}
            {needsKey && (
              <Field label={type === 'artifactory' ? 'Repository key' : 'Repository name'}>
                <input className={inputCls} value={repoKey} onChange={(e) => setRepoKey(e.target.value)} placeholder="docker-local" />
              </Field>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <Field label="Authentication">
              <select className={inputCls} value={auth} onChange={(e) => setAuth(e.target.value as typeof auth)}>
                <option value="basic">Username and password</option>
                <option value="token">Token</option>
                <option value="anonymous">Anonymous (public)</option>
              </select>
            </Field>
            {auth === 'basic' && (
              <Field label="Username"><input className={inputCls} value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" /></Field>
            )}
            {auth !== 'anonymous' && (
              <Field label={auth === 'token' ? 'Token' : 'Password'}
                hint={editing && existing!.secret_configured ? 'Set. Enter a new value to replace it, or leave it empty to keep it.' : 'Stored in your secret store; only its reference is kept, and it is never shown again.'}>
                <div className="relative">
                  <input className={inputCls + ' pr-8'} type={show ? 'text' : 'password'} autoComplete="new-password" value={secret}
                    onChange={(e) => setSecret(e.target.value)} placeholder={editing && existing!.secret_configured ? '(unchanged)' : ''} />
                  <button type="button" onClick={() => setShow(!show)} aria-label={show ? 'Hide' : 'Show'} className="absolute right-2 top-1/2 -translate-y-1/2 text-ink3">{show ? <EyeOff size={14} /> : <Eye size={14} />}</button>
                </div>
              </Field>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <Field label="Repositories to list tags from" hint="One per line, the path you would docker pull (without the host).">
              <textarea className={inputCls + ' font-mono min-h-[70px]'} value={repos} onChange={(e) => setRepos(e.target.value)} placeholder={isJfrog && effLayout === 'repository_path' ? 'docker-local/app' : 'team/app'} />
            </Field>
            <Field label="Images to scan as listed" hint="One per line: repository:tag or repository@sha256:… Never filtered by patterns.">
              <textarea className={inputCls + ' font-mono min-h-[70px]'} value={images} onChange={(e) => setImages(e.target.value)} placeholder="team/app:1.4.2" />
            </Field>
          </div>

          <div className="flex flex-wrap items-end gap-4">
            <label className="flex items-center gap-1.5 text-sm"><input type="checkbox" checked={discover} onChange={(e) => setDiscover(e.target.checked)} /> Discover repositories through the registry's catalog</label>
            <Field label="Newest tags per repository"><input className={inputCls + ' w-24'} type="number" min={1} value={newestN} onChange={(e) => setNewestN(e.target.value)} /></Field>
            <Field label="Scan">
              <select className={inputCls} value={every} onChange={(e) => setEvery(Number(e.target.value))}>
                {INTERVALS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
              </select>
            </Field>
            <label className="flex items-center gap-1.5 text-sm"><input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Active</label>
          </div>

          <div>
            <div className="text-[12px] font-semibold text-ink2 mb-1">Patterns</div>
            <PatternEditor chips={chips} setChips={setChips} />
          </div>

          {err && <ErrorNote msg={err} title="Not saved." />}
          <div className="flex gap-2 pt-1">
            <button disabled={busy || !name.trim()} onClick={save} className="rounded-lg px-4 py-2 text-sm font-semibold text-white ow-grad disabled:opacity-50">
              {busy ? 'Saving…' : editing ? 'Save changes' : 'Add registry'}
            </button>
            <button onClick={onClose} className="rounded-lg border border-line px-4 py-2 text-sm font-semibold text-ink2">Cancel</button>
          </div>
          <p className="text-[12px] text-ink3">Read-only: images are pulled and inspected, never changed. The hub checks every setting again before it saves anything.</p>
        </div>
      </aside>
    </div>
  )
}

export function Registries() {
  const [tick, setTick] = useState(0)
  const [tab, setTab] = useState<'registries' | 'images'>('registries')
  const [label, setLabel] = useState('')
  const [editor, setEditor] = useState<{ row: RegistryConnectorRow | null } | null>(null)
  const { data, loading, error } = useFetch(() => api.registryConnectors(), [tick])
  const reload = () => setTick((t) => t + 1)
  // A member restricted to visibility groups is answered with no registry at all, and an
  // add is refused: say that, instead of "No registry yet. Add one here" (CB-7).
  const { active } = useWorkspace()
  const [restricted, setRestricted] = useState(false)
  useEffect(() => {
    if (!VISIBILITY_LIVE) return
    let alive = true
    myVisibility(active).then((v) => { if (alive) setRestricted(!!v.restricted) }).catch(() => { /* the list's own error shows */ })
    return () => { alive = false }
  }, [active])
  const access = registriesAccess({ restricted })
  const labels = data ? allLabels(data) : []
  const shown = data ? data.filter((r) => !label || (r.labels ?? []).includes(label)) : []
  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5 flex items-start gap-3 flex-wrap">
        <div className="flex-1 min-w-[280px]">
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
            <Server size={22} className="text-accent" /> Registries
          </h1>
          <p className="text-ink2 text-sm mt-1">
            Vulnerability scan, without agents, of your non-AWS container registries: Docker Hub, JFrog Artifactory,
            Sonatype Nexus, Harbor, GitHub GHCR, Azure ACR, Google Artifact Registry, Quay and Mirantis MSR/DTR, with
            the same SBOM and OSV engine as ECR. Read-only: images are pulled and inspected, never changed.
          </p>
        </div>
        {access.canAdd && (
          <button onClick={() => setEditor({ row: null })} className="flex items-center gap-1.5 rounded-lg px-4 py-2 text-sm font-semibold text-white ow-grad">
            <Plus size={15} /> Add registry
          </button>
        )}
      </div>
      {loading && <Loader label="Loading registries…" />}
      {error && <ErrorNote msg={error} />}
      {access.withheld && (
        <Empty icon={<Server size={22} />}>{access.withheld}</Empty>
      )}
      {!access.withheld && data && data.length === 0 && (
        <Empty icon={<Server size={22} />}>
          No registry yet. Add one here, or declare it in the hub's <span className="font-mono text-ink2">CNAPP_REGISTRIES</span> setting.
        </Empty>
      )}
      {data && data.length > 0 && (
        <>
          <RegistriesSummary rows={data} />
          <RunningVulnerablePanel limit={5} />
          <div className="flex items-center gap-1 border-b border-line mb-3">
            {(['registries', 'images'] as const).map((t) => (
              <button key={t} onClick={() => setTab(t)}
                className={`px-3 py-2 text-sm font-semibold border-b-2 -mb-px ${tab === t ? 'border-accent text-accent' : 'border-transparent text-ink3'}`}>
                {t === 'registries' ? 'Registries' : 'Images (latest scans)'}
              </button>
            ))}
            {tab === 'registries' && labels.length > 0 && (
              <div className="ml-auto flex items-center gap-1.5 text-xs flex-wrap">
                <span className="text-ink3">Label</span>
                {['', ...labels].map((l) => (
                  <button key={l || 'all'} onClick={() => setLabel(l)}
                    className={`rounded-full px-2 py-0.5 border ${label === l ? 'border-accent text-accent' : 'border-line text-ink2'}`}>{l || 'all'}</button>
                ))}
              </div>
            )}
          </div>
          {tab === 'registries' && <RegistryTable rows={shown} onEdit={(row) => setEditor({ row })} onChanged={reload} />}
          {tab === 'images' && <ImagesView rows={data} />}
        </>
      )}
      {editor && (
        <RegistryEditor key={editor.row?.connector_id ?? 'new'} existing={editor.row}
          onClose={() => setEditor(null)} onSaved={() => { setEditor(null); reload() }} />
      )}
    </div>
  )
}
