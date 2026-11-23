import { useState } from 'react'
import { Link } from 'react-router'
import {
  ShieldAlert, Upload, ChevronRight, ChevronDown, Flame, Gem, Waypoints,
  Globe, CircleOff, X, Loader2, Database,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty } from '../components/ui'
import { sevColor } from '../lib/format'
import { useDeepLinkPanel, matchVuln, vulnKey } from '../lib/deeplink'
import { capNote } from '../lib/cap'
import type { IngestedVuln } from '../api/types'

const RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }

// The REACHABILITY chip is the visual anchor â€” not CVSS. A high-CVSS unreachable
// CVE renders muted; a KEV reaching a crown datastore renders critical-red.
function reachChip(v: IngestedVuln): { label: string; fg: string; bg: string; Icon: typeof Gem } {
  if (v.suppressed) return { label: 'VEX suppressed', fg: 'var(--ink3)', bg: 'var(--panel2)', Icon: CircleOff }
  if (v.reaches_crown) return { label: 'Internet â†’ crown', fg: 'var(--crit)', bg: 'var(--critbg)', Icon: Gem }
  if (v.on_attack_path) return { label: 'on attack path', fg: 'var(--high)', bg: 'var(--highbg)', Icon: Waypoints }
  if (v.reachable_from_internet) return { label: 'internet-reachable', fg: 'var(--med)', bg: 'var(--medbg)', Icon: Globe }
  return { label: 'not reachable', fg: 'var(--ink3)', bg: 'var(--panel2)', Icon: CircleOff }
}

function srcLabel(s: string): string {
  return s.startsWith('ingest:') ? s.slice(7) : s
}

function Row({ v, open, onToggle, dataTour }: { v: IngestedVuln; open: boolean; onToggle: () => void; dataTour?: string }) {
  const rc = reachChip(v)
  const muted = v.suppressed || !v.on_attack_path
  return (
    <div data-tour={dataTour} className="border-b border-line last:border-0">
      <button onClick={onToggle}
        className={`flex w-full items-center gap-3 px-3 py-2.5 text-left hover:bg-panel2 transition-colors ${muted ? 'opacity-70' : ''}`}>
        <span className="shrink-0 text-ink3">{open ? <ChevronDown size={15} /> : <ChevronRight size={15} />}</span>
        {/* score stripe + value */}
        <span className="w-10 text-right shrink-0">
          <span className="font-mono text-sm font-bold tabular-nums" style={{ color: sevColor(v.priority_band) }}>{v.priority_score}</span>
        </span>
        <span className="h-6 w-1.5 rounded-full shrink-0" style={{ background: sevColor(v.priority_band) }} />
        <div className="min-w-0 w-44">
          <div className="font-mono text-[14px] font-semibold text-ink truncate flex items-center gap-1.5">
            {v.cve}
            {v.kev && <Flame size={12} style={{ color: 'var(--crit)' }} aria-label="KEV â€” known exploited" />}
          </div>
          <div className="text-[12px] text-ink3 truncate">{v.package}@{v.installed_version}</div>
        </div>
        {/* reachability chip â€” the anchor */}
        <span className="text-[12px] font-semibold px-2 py-0.5 rounded-full flex items-center gap-1 whitespace-nowrap"
          style={{ color: rc.fg, background: rc.bg }}><rc.Icon size={11} /> {rc.label}</span>
        <span className="font-mono text-[12px] text-ink3 truncate hidden lg:block flex-1">{String(v.node_id).split('/').pop()}</span>
        <span className="text-[12px] text-ink3 w-16 text-right hidden md:block tabular-nums">
          {v.epss != null ? `EPSS ${(v.epss * 100).toFixed(0)}%` : 'â€”'}
        </span>
        <div className="hidden xl:flex items-center gap-1 w-32 justify-end">
          {v.sources.slice(0, 2).map((s) => (
            <span key={s} className="text-[11px] font-semibold px-1.5 py-0.5 rounded bg-panel2 text-ink2">{srcLabel(s)}</span>
          ))}
          {capNote(2, v.sources.length) && (
            <span className="text-[11px] text-ink3" title={v.sources.join(', ')}>{capNote(2, v.sources.length)}</span>
          )}
        </div>
      </button>
      {open && (
        <div className="px-11 pb-3 pt-1 text-xs text-ink2 flex flex-col gap-2">
          {v.driving_path ? (
            <div>
              <div className="text-[11px] uppercase tracking-wide text-ink3 mb-1">Driving path</div>
              <div className="flex flex-wrap items-center gap-1 font-mono text-[12px]">
                {v.driving_path.split(' -> ').map((n, i, arr) => (
                  <span key={i} className="flex items-center gap-1">
                    <span className="px-1.5 py-0.5 rounded bg-panel2 text-ink">{n}</span>
                    {i < arr.length - 1 && <ChevronRight size={11} className="text-ink3" />}
                  </span>
                ))}
              </div>
            </div>
          ) : (
            <div className="text-ink3">No end-to-end attack path â€” ranked by intrinsic exploitability only.</div>
          )}
          <div className="grid grid-cols-2 md:grid-cols-4 gap-x-6 gap-y-1">
            <Field k="Severity (CVSS)" v={`${v.severity}${v.cvss_base != null ? ` Â· ${v.cvss_base}` : ''}`} />
            <Field k="Fix version" v={v.fixed_version ?? 'none available'} />
            <Field k="Owner" v={`${v.node_kind} Â· ${v.mapping_status}`} />
            <Field k="Reporters" v={v.sources.map(srcLabel).join(', ')} />
            <Field k="KEV" v={v.kev ? 'yes â€” known exploited' : 'no'} />
            <Field k="Exploit" v={v.exploit_available === 'YES' ? 'available' : 'â€”'} />
            <Field k="Reaches crown" v={v.reaches_crown ? `yes (${v.terminal_kinds.join(', ')})` : 'no'} />
            {v.code_to_cloud && <Field k="Code â†’ cloud" v={`${v.code_to_cloud.label}${v.code_to_cloud.chain.length ? ` [${v.code_to_cloud.chain.join(' â†’ ')}]` : ''}`} />}
            {v.suppressed && <Field k="VEX" v="suppressed (not_affected / false_positive)" />}
          </div>
        </div>
      )}
    </div>
  )
}

function Field({ k, v }: { k: string; v: string }) {
  return (
    <div className="min-w-0">
      <div className="text-[11px] uppercase tracking-wide text-ink3">{k}</div>
      <div className="text-[13px] text-ink truncate">{v}</div>
    </div>
  )
}

function Stat({ n, label, tone, dataTour }: { n: number; label: string; tone: string; dataTour?: string }) {
  return (
    <div data-tour={dataTour} className="rounded-xl border border-line bg-panel px-4 py-3 shadow-sm">
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{n}</div>
      <div className="text-xs text-ink3 mt-1">{label}</div>
    </div>
  )
}

type Facet = 'reachable' | 'kev' | 'onpath' | 'c2c' | 'all'

export function Vulnerabilities() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const { data, loading, error } = useFetch<IngestedVuln[]>(
    () => (org ? api.orgVulns() : api.listVulns(scope)), [scope])
  const [facet, setFacet] = useState<Facet>('reachable')
  const [showSuppressed, setShowSuppressed] = useState(false)
  // open row (?vuln=<lossless vulnKey>) + upload modal (?upload=1) + signatures
  // panel (?signatures=1) all live in the URL.
  const [vulnParam, setVulnParam] = useDeepLinkPanel('vuln')
  const [upload, setUpload] = useDeepLinkPanel('upload')

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  const all = data ?? []

  // resolve the open row from the FULL set so a deep link opens it regardless of the facet.
  const openV = matchVuln(all, vulnParam)
  const openKey = openV ? vulnKey(openV) : null
  const setOpenVuln = (v: IngestedVuln | null) => setVulnParam(v ? vulnKey(v) : null)

  const kevReach = all.filter((v) => v.kev && v.on_attack_path && !v.suppressed).length
  const reachable = all.filter((v) => v.on_attack_path && !v.suppressed).length

  // the deep-linked row is always kept through the filters, so it never silently fails to render.
  const keep = (v: IngestedVuln) => openKey !== null && vulnKey(v) === openKey
  let rows = all
  if (!showSuppressed) rows = rows.filter((v) => !v.suppressed || keep(v))
  if (facet === 'reachable') rows = rows.filter((v) => v.on_attack_path || (v.kev && !v.suppressed) || keep(v))
  else if (facet === 'kev') rows = rows.filter((v) => v.kev || keep(v))
  else if (facet === 'onpath') rows = rows.filter((v) => v.on_attack_path || keep(v))
  else if (facet === 'c2c') rows = rows.filter((v) => (v.code_to_cloud?.rank ?? 0) >= 4 || keep(v))
  rows = [...rows].sort((a, b) => b.priority_score - a.priority_score
    || (RANK[a.priority_band] ?? 9) - (RANK[b.priority_band] ?? 9))

  const facetBtn = (id: Facet, label: string) => (
    <button onClick={() => setFacet(id)} className="px-3 py-1.5 text-xs font-semibold rounded-lg border border-line"
      style={{ background: facet === id ? 'var(--accent)' : 'var(--panel)', color: facet === id ? '#fff' : 'var(--ink2)' }}>{label}</button>
  )

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="flex items-start justify-between gap-4 mb-5 flex-wrap">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
            <ShieldAlert size={22} className="text-accent" /> Vulnerabilities
          </h1>
          <p className="text-ink2 text-sm mt-1">
            {org ? 'Organization' : `Account ${scope}`} Â· external scanner CVEs, ranked by <b className="text-ink">actual reachability</b> â€” not CVSS
          </p>
        </div>
        <div className="flex items-center gap-2">
          {/* Signature DB governs matching for the whole estate, so it is offered in every scope. */}
          <Link to="/signatures" data-tour="vuln-signatures"
            className="inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold text-ink2 border border-line bg-panel shadow-sm hover:bg-panel2">
            <Database size={16} className="text-accent" /> Update signatures
          </Link>
          {!org && (
            <button onClick={() => setUpload('1')} data-tour="vuln-upload"
              className="inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold text-white ow-grad shadow-sm hover:opacity-90">
              <Upload size={16} /> Upload scan
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-5">
        <Stat n={all.length} label="External CVEs owned" tone="var(--ink)" />
        <Stat n={reachable} label="Reachable (on attack path)" tone="var(--high)" dataTour="vuln-stat-reachable" />
        <Stat n={kevReach} label="Reachable KEV" tone="var(--crit)" />
        <Stat n={all.filter((v) => v.suppressed).length} label="VEX-suppressed" tone="var(--ink3)" />
      </div>

      <div data-tour="vuln-facets" className="flex items-center gap-2 mb-4 flex-wrap">
        {facetBtn('reachable', 'Reachable + KEV')}
        {facetBtn('kev', 'KEV only')}
        {facetBtn('onpath', 'On attack path')}
        {facetBtn('c2c', 'Code â†’ cloud')}
        {facetBtn('all', 'All')}
        <label className="ml-auto text-xs text-ink2 flex items-center gap-1.5 cursor-pointer">
          <input type="checkbox" checked={showSuppressed} onChange={(e) => setShowSuppressed(e.target.checked)} />
          Show VEX-suppressed
        </label>
        {(facet !== 'reachable' || showSuppressed) && (
          <button onClick={() => { setFacet('reachable'); setShowSuppressed(false) }} className="text-xs text-ink3 hover:text-ink2">Reset</button>
        )}
        <span className="text-xs text-ink3 tabular-nums">{rows.length} of {all.length}</span>
      </div>

      {rows.length === 0 ? (
        <Card><Empty icon={<ShieldAlert size={26} />}>
          No externally-reported CVEs in this view. Upload a SARIF / CycloneDX / SPDX scan to own and rank them.
        </Empty></Card>
      ) : (
        <Card className="overflow-hidden">
          {rows.map((v, i) => {
            const key = vulnKey(v)
            return <Row key={key} v={v} open={openKey === key} dataTour={i === 0 ? 'vuln-row-0' : undefined} onToggle={() => setOpenVuln(openKey === key ? null : v)} />
          })}
        </Card>
      )}

      {!org && upload === '1' && <UploadModal account={scope} onClose={() => setUpload(null)} />}
    </div>
  )
}

function UploadModal({ account, onClose }: { account: string; onClose: () => void }) {
  const [text, setText] = useState('')
  const [target, setTarget] = useState('')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const submit = async () => {
    setBusy(true); setMsg(null)
    try {
      const doc = JSON.parse(text)
      const r = await api.ingest(account, doc, target || undefined)
      setMsg({ ok: true, text: `Ingested ${r.finding_count} finding(s) â†’ ${r.resolved_node} (${r.mapping_status}).` })
    } catch (e) {
      setMsg({ ok: false, text: e instanceof SyntaxError ? 'Not valid JSON.' : `Ingest failed: ${(e as Error).message}` })
    } finally { setBusy(false) }
  }

  return (
    <div className="fixed inset-0 z-50 grid place-items-center bg-black/50 p-4" onClick={onClose}>
      <div className="w-full max-w-2xl rounded-2xl border border-line bg-panel shadow-xl" onClick={(e) => e.stopPropagation()}>
        <div className="flex items-center justify-between px-5 py-3 border-b border-line">
          <div className="text-sm font-bold text-ink flex items-center gap-2"><Upload size={16} className="text-accent" /> Upload scanner output</div>
          <button onClick={onClose} className="text-ink3 hover:text-ink"><X size={18} /></button>
        </div>
        <div className="p-5 flex flex-col gap-3">
          <p className="text-xs text-ink2">Paste a <b>SARIF</b> (Trivy/Grype/Snyk), <b>CycloneDX</b>, or <b>SPDX</b> document. MonitorCloud owns its CVEs against this account's graph and ranks them by attack-path reachability.</p>
          <input value={target} onChange={(e) => setTarget(e.target.value)}
            placeholder="Target resource (optional) â€” EC2/Lambda ARN or image ref"
            className="rounded-lg border border-line bg-panel px-3 py-2 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 font-mono" />
          <textarea value={text} onChange={(e) => setText(e.target.value)} rows={10}
            placeholder='{"version":"2.1.0","runs":[â€¦]}'
            className="rounded-lg border border-line bg-panel px-3 py-2 text-xs text-ink placeholder:text-ink3 outline-none focus:border-accent/50 font-mono resize-none" />
          {msg && (
            <div className="text-xs px-3 py-2 rounded-lg" style={{ color: msg.ok ? 'var(--low)' : 'var(--crit)', background: msg.ok ? 'var(--lowbg)' : 'var(--critbg)' }}>{msg.text}</div>
          )}
          <div className="flex justify-end gap-2">
            <button onClick={onClose} className="px-4 py-2 text-sm font-semibold text-ink2 rounded-lg border border-line hover:bg-panel2">Close</button>
            <button onClick={submit} disabled={busy || !text.trim()}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-semibold text-white ow-grad rounded-lg disabled:opacity-50">
              {busy ? <Loader2 size={15} className="animate-spin" /> : <Upload size={15} />} Ingest
            </button>
          </div>
        </div>
      </div>
    </div>
  )
}
