import { useState } from 'react'
import {
  Server, ShieldCheck, ShieldQuestion, PlayCircle, Loader2, PackageCheck, GitBranch, AlertTriangle,
} from 'lucide-react'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip, StackBar } from '../components/ui'
import type { RegistryConnectorRow, OciImageRow, RegistryScanGap } from '../api/types'

function RegistriesSummary({ rows }: { rows: RegistryConnectorRow[] }) {
  const connectors = rows.length
  const images = rows.reduce((n, c) => n + (c.last_scan?.images ?? c.images.length), 0)
  const okImgs = rows.reduce((n, c) => n + (c.last_scan?.ok ?? 0), 0)
  const crit = rows.reduce((n, c) => n + (c.last_scan?.critical ?? 0), 0)
  const high = rows.reduce((n, c) => n + (c.last_scan?.high ?? 0), 0)
  const notOk = Math.max(0, images - okImgs)
  const tiles: [number, string, string][] = [
    [connectors, 'Connectors', 'var(--ink)'],
    [images, 'Images', 'var(--ink)'],
    [crit, 'Critical', crit ? 'var(--crit)' : 'var(--ok)'],
    [high, 'High', high ? 'var(--high)' : 'var(--ok)'],
  ]
  return (
    <Card className="p-4 mb-4">
      <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Image posture</div>
      <div className="flex flex-wrap gap-2 mb-3">
        {tiles.map(([n, l, tone]) => (
          <div key={l} className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[96px]">
            <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{n}</div>
            <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{l}</div>
          </div>
        ))}
      </div>
      <StackBar height={10} parts={images > 0
        ? [{ value: notOk, color: 'var(--high)' }, { value: okImgs, color: 'var(--ok)' }]
        : [{ value: 1, color: 'var(--line)' }]} />
      <div className="flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3 mt-2">
        <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--ok)' }} /><b className="text-ink2">{okImgs}</b> scanned clean</span>
        <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--high)' }} /><b className="text-ink2">{notOk}</b> with findings / unscanned</span>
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

function sevChips(im: { critical: number; high: number; vuln_count: number }) {
  return (
    <div className="flex items-center gap-1.5">
      {im.critical > 0 && <Chip fg="var(--crit)" bg="var(--critbg)">{im.critical} crit</Chip>}
      {im.high > 0 && <Chip fg="var(--high)" bg="var(--highbg)">{im.high} high</Chip>}
      {im.vuln_count === 0 ? (
        <Chip fg="var(--low)" bg="var(--lowbg)">clean</Chip>
      ) : (
        <span className="text-xs text-ink3 font-mono tabular-nums">{im.vuln_count} CVE</span>
      )}
    </div>
  )
}

function ImageRow({ im }: { im: OciImageRow }) {
  return (
    <div className="flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-panel2 transition-colors text-sm flex-wrap">
      <PackageCheck size={14} className="text-ink3 shrink-0" />
      <span className="font-semibold text-ink truncate max-w-[220px]">{im.repository}</span>
      <span className="font-mono text-[12px] text-ink3">{(im.tags[0] || im.digest.slice(0, 19))}</span>
      {!im.ok && <Chip fg="var(--med)" bg="var(--medbg)">not scanned</Chip>}
      {im.ok && <span className="text-xs text-ink3">{im.components} pkgs</span>}
      <span className="ml-auto flex items-center gap-2">
        {im.scan_sources.map((s) => (
          <Chip key={s} fg="var(--ink2)" bg="var(--panel2)" mono>{s}</Chip>
        ))}
        {/* not scanned means no vulnerability count at all, not a count of zero */}
        {im.ok && sevChips(im)}
      </span>
    </div>
  )
}

function ConnectorCard({ c }: { c: RegistryConnectorRow }) {
  const [imgs, setImgs] = useState<OciImageRow[] | null>(null)
  const [scanning, setScanning] = useState(false)
  const [note, setNote] = useState<string | null>(null)
  const [gaps, setGaps] = useState<RegistryScanGap[]>([])
  const tone = typeTone(c.type)

  async function scan() {
    setScanning(true)
    setNote(null)
    setGaps([])
    try {
      const r = await api.scanRegistry(c.connector_id)
      setImgs(r.images)
      setGaps(r.gaps ?? [])
      // An empty result WITH a gap means the scan could not look, not that nothing is there.
      if (r.images.length === 0 && !(r.gaps && r.gaps.length)) setNote(r.notes[0] || 'No images returned. Check the connector configuration.')
    } catch (e) {
      setNote(String((e as Error)?.message ?? e))
    } finally {
      setScanning(false)
    }
  }

  const ls = c.last_scan
  return (
    <Card className="p-5">
      <div className="flex items-start gap-3">
        <div className="mt-0.5 rounded-xl p-2" style={{ background: tone.bg }}>
          <Server size={18} style={{ color: tone.fg }} />
        </div>
        <div className="min-w-0 flex-1">
          <div className="flex items-center gap-2 flex-wrap">
            <h3 className="font-bold text-ink truncate">{c.name}</h3>
            <Chip fg={tone.fg} bg={tone.bg}>{tone.label}</Chip>
            {!c.enabled && <Chip fg="var(--ink3)" bg="var(--panel2)">disabled</Chip>}
          </div>
          <p className="font-mono text-[12px] text-ink3 mt-0.5 truncate">{c.host}</p>
        </div>
        <button
          onClick={scan}
          disabled={!c.enabled || scanning}
          className="shrink-0 flex items-center gap-1.5 rounded-xl px-3 py-1.5 text-sm font-semibold transition-colors disabled:opacity-40"
          style={{ background: 'var(--accentdim)', color: 'var(--accent)' }}
        >
          {scanning ? <Loader2 size={14} className="animate-spin" /> : <PlayCircle size={14} />}
          {scanning ? 'Scanning…' : 'Scan now'}
        </button>
      </div>

      <div className="flex items-center gap-2 flex-wrap mt-3 text-xs">
        {c.secret_configured ? (
          <span className="flex items-center gap-1 text-ink2"><ShieldCheck size={13} className="text-low" /> {c.auth} · credential set</span>
        ) : (
          <span className="flex items-center gap-1 text-ink2"><ShieldQuestion size={13} className="text-ink3" /> anonymous</span>
        )}
        {c.images.length > 0 && (
          <span className="flex items-center gap-1 text-ink3"><PackageCheck size={12} /> {c.images.length} image{c.images.length > 1 ? 's' : ''}</span>
        )}
        {c.repositories.length > 0 && (
          <span className="flex items-center gap-1 text-ink3"><GitBranch size={12} /> {c.repositories.length} repo{c.repositories.length > 1 ? 's' : ''} · newest {c.newest_n}</span>
        )}
        {ls && (
          <span className="ml-auto text-ink3 tabular-nums">
            last scan · {ls.ok}/{ls.images} ok
            {ls.critical > 0 && <span className="text-crit"> · {ls.critical} crit</span>}
            {ls.high > 0 && <span className="text-high"> · {ls.high} high</span>}
            {(ls.gaps ?? 0) > 0 && <span className="text-med"> · incomplete ({ls.gaps} gap{ls.gaps === 1 ? '' : 's'})</span>}
          </span>
        )}
      </div>

      {c.config_error && (
        <p className="mt-3 text-xs rounded-lg px-3 py-2 flex items-start gap-1.5" style={{ background: 'var(--critbg)', color: 'var(--crit)' }}>
          <AlertTriangle size={13} className="mt-0.5 shrink-0" />
          <span>Not scanning. The configuration was rejected: {c.config_error}</span>
        </p>
      )}

      {gaps.length > 0 && (
        <div className="mt-3 text-xs rounded-lg px-3 py-2" style={{ background: 'var(--medbg)', color: 'var(--med)' }}>
          <div className="font-semibold flex items-center gap-1.5"><AlertTriangle size={13} /> Incomplete: {gaps.length} part{gaps.length === 1 ? '' : 's'} of this registry could not be read, so the result does not show that the registry is clean.</div>
          <ul className="mt-1 list-disc pl-5 text-ink2">
            {gaps.map((g, i) => <li key={i}><span className="font-mono">{g.stage}</span> {g.target}: {g.reason}</li>)}
          </ul>
        </div>
      )}

      {note && <p className="mt-3 text-xs text-ink3 bg-panel2 rounded-lg px-3 py-2">{note}</p>}

      {imgs && imgs.length > 0 && (
        <div className="mt-3 border-t border-line pt-2 flex flex-col gap-0.5">
          {imgs.map((im) => <ImageRow key={im.node_id} im={im} />)}
        </div>
      )}
    </Card>
  )
}

export function Registries() {
  const { data, loading, error } = useFetch(() => api.registryConnectors(), [])
  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Server size={22} className="text-accent" /> Registries
        </h1>
        <p className="text-ink2 text-sm mt-1">
          Vulnerability scan, without agents, of your non-AWS container registries: GitHub GHCR,
          Docker Hub, Harbor, Azure ACR, Google Artifact Registry, Quay, JFrog Artifactory,
          Sonatype Nexus and Mirantis MSR/DTR. It uses the same SBOM + OSV engine as ECR.
          Read-only: images are pulled and inspected, never modified.
        </p>
      </div>
      {loading && <Loader label="Loading registry connectors…" />}
      {error && <ErrorNote msg={error} />}
      {data && data.length === 0 && (
        <Empty icon={<Server size={22} />}>
          No registry connectors configured. Set <span className="font-mono text-ink2">CNAPP_REGISTRIES</span> on
          the hub to declare a registry to scan (GHCR, Docker Hub, Harbor, ACR, GAR, Quay, Artifactory, Nexus or MSR/DTR).
        </Empty>
      )}
      {data && data.length > 0 && (
        <>
          <RegistriesSummary rows={data} />
          <div className="grid grid-cols-1 gap-4">
            {data.map((c) => <ConnectorCard key={c.connector_id} c={c} />)}
          </div>
        </>
      )}
    </div>
  )
}
