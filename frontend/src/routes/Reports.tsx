import { useState } from 'react'
import { ShieldCheck, FileText, Download, FileJson, FileSpreadsheet, Info, FileCode2 } from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api, DATA_MODE } from '../api/client'
import { Card, Loader, ErrorNote } from '../components/ui'
import { crossAccountFindings, exposureReport, buildExecHtml } from '../lib/reports'
import { REPORT_TEMPLATES, REPORT_FORMATS, reportAvailability, templateScopeReason, type ReportFormat, type ReportTemplate } from '../lib/reportFiles'
import { toCsv } from '../lib/csv'
import { ReportSchedules } from '../components/ReportSchedules'
import type { OrgOverview, AccountSummary, FindingCatalogEntry, AccountCompliance, GraphFull } from '../api/types'

const SECTIONS = [
  { k: 'summary', label: 'Executive summary' },
  { k: 'paths', label: 'Attack paths' },
  { k: 'findings', label: 'Findings detail' },
  { k: 'compliance', label: 'Compliance scorecard' },
  { k: 'remediation', label: 'Remediation plan' },
  { k: 'network', label: 'Network exposure', acctOnly: true },
  { k: 'crossaccount', label: 'Cross-account network', acctOnly: true },
] as const

function download(name: string, text: string, type: string) {
  saveBlob(name, new Blob([text], { type }))
}
function saveBlob(name: string, blob: Blob) {
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url; a.download = name; a.click()
  URL.revokeObjectURL(url)
}
// Every cell goes through lib/csv, which neutralises a value a spreadsheet would run as a
// formula: `affected` is the scanned account's own resource names (an EC2 Name tag) (R-63).
function findingsCsv(findings: FindingCatalogEntry[]): string {
  const head = ['check_id', 'section', 'severity', 'distinct', 'frameworks', 'affected']
  const rows = findings.map((f) => [f.check_id, f.section, f.severity, f.distinct, Object.keys(f.compliance).join('|'), f.affected.join('|')])
  return toCsv([head, ...rows])
}

interface RepData { o: OrgOverview | null; s: AccountSummary | null; f: FindingCatalogEntry[]; c: AccountCompliance | null; g: GraphFull | null }

export function Reports() {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  const { data, loading, error } = useFetch<RepData>(
    () => isOrg
      ? Promise.all([api.orgOverview(), api.orgFindings()]).then(([o, f]) => ({ o, s: null, f, c: null, g: null }))
      // graph is account-scoped only (no /org/graph) — powers the Network exposure section
      : Promise.all([api.accountSummary(scope), api.findings(scope), api.accountCompliance(scope), api.graph(scope)])
          .then(([s, f, c, g]) => ({ o: null, s, f, c, g })),
    [scope])
  const [sections, setSections] = useState<Set<string>>(new Set(SECTIONS.map((s) => s.k)))
  const [schedule, setSchedule] = useState('none')
  // Declared with the other hooks, not beside the handler that uses it: everything below
  // sits after `if (loading) return`, and a hook called conditionally changes call order
  // between renders. The linter caught this one.
  const [bundleState, setBundleState] = useState<'idle' | 'working' | string>('idle')
  // One state per template x format ("posture.pdf"): idle when absent, else working,
  // done, or the error text. Declared here for the same reason as bundleState.
  const [fileState, setFileState] = useState<Record<string, string>>({})

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  const toggle = (k: string) => setSections((s) => { const n = new Set(s); if (n.has(k)) n.delete(k); else n.add(k); return n })
  const stamp = isOrg ? 'org' : scope

  const buildJson = () => {
    const rep: Record<string, unknown> = { scanner: 'MonitorCloud CNAPP', scope: stamp, generated_by: 'console (client-side export)' }
    if (sections.has('summary')) rep.summary = isOrg
      ? { org_posture_score: data.o?.org_posture_score, accounts_scanned: data.o?.accounts_scanned, critical_attack_paths: data.o?.critical_attack_paths, crown_jewels_at_risk: data.o?.crown_jewels_at_risk }
      : { posture_score: data.s?.posture_score, posture_grade: data.s?.posture_grade, summary: data.s?.summary, severity_counts: data.s?.severity_counts }
    if (sections.has('paths')) rep.attack_paths = isOrg ? data.o?.top_attack_paths : data.s?.attack_paths
    if (sections.has('compliance') && !isOrg) {
      rep.compliance_scorecard = data.s?.compliance_scorecard
      if (data.c) { rep.compliance_crosswalk = data.c.derived; rep.crosswalk_version = data.c.crosswalk_version }
    }
    if (sections.has('remediation')) rep.choke_points = isOrg ? data.o?.top_choke_points : data.s?.choke_points
    if (sections.has('findings')) rep.finding_catalog = data.f
    // account-scope-only sections (no /org/graph); the checkboxes are disabled under org anyway
    if (sections.has('network') && !isOrg) rep.network_exposure = exposureReport(data.g)
    if (sections.has('crossaccount') && !isOrg) rep.cross_account_network = crossAccountFindings(data.f)
    return JSON.stringify(rep, null, 2)
  }

  // Signed evidence bundle. Fetched rather than assembled: every other export on this
  // screen is built client-side from data the page already holds, which is right for a
  // JSON dump and wrong for a signature — the key lives on the hub and must stay there.
  const downloadBundle = async () => {
    setBundleState('working')
    try {
      const b = await api.evidenceBundle(scope) as Record<string, unknown>
      download(`overwatch-${stamp}-evidence.bundle.json`, JSON.stringify(b, null, 2),
               'application/json')
      // Say plainly whether it is signed. A bundle with integrity digests but no
      // signature is still useful, and letting a user assume otherwise is the failure
      // this whole feature exists to avoid.
      setBundleState(b.signature ? 'signed' : 'unsigned')
    } catch (e) {
      setBundleState(e instanceof Error ? e.message : 'Could not build the bundle.')
    }
  }

  // Executive HTML — a branded, self-contained artifact opened for print-to-PDF (no PDF dep,
  // no backend route; assembled from data the page already holds).
  const openExecHtml = () => {
    const html = buildExecHtml({ scope: stamp, isOrg, summary: data.s, orgScore: data.o?.org_posture_score, findings: data.f })
    const w = window.open('', '_blank')
    if (w) { w.document.write(html); w.document.close(); w.focus() }
    else download(`overwatch-${stamp}-executive.html`, html, 'text/html')  // popup blocked → download
  }

  // DOCX / PDF reports, rendered by the hub (P0.6). Disabled with the reason in sample
  // mode: there is no hub to render them, and a second, client-side renderer could
  // disagree with the one a scheduler delivers.
  const files = reportAvailability(DATA_MODE)
  const fetchReport = async (t: ReportTemplate, f: ReportFormat) => {
    const key = `${t}.${f}`
    setFileState((s) => ({ ...s, [key]: 'working' }))
    try {
      const { blob, filename } = await api.reportFile(scope, t, f)
      saveBlob(filename, blob)
      setFileState((s) => ({ ...s, [key]: 'done' }))
    } catch (e) {
      setFileState((s) => ({ ...s, [key]: e instanceof Error ? e.message : 'The hub could not render this report.' }))
    }
  }

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><FileText size={22} className="text-accent" /> Reports</h1>
        <p className="text-ink2 text-sm mt-1">Scope: <b className="text-ink">{isOrg ? 'Organization' : `Account ${scope}`}</b> · build an export for this scope</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-[1fr_1.2fr] gap-4">
        <Card className="p-5">
          <div className="text-sm font-bold text-ink mb-3">Sections</div>
          <div className="flex flex-col gap-2 mb-5">
            {SECTIONS.map((s) => {
              const disabled = isOrg && 'acctOnly' in s && s.acctOnly
              return (
                <label key={s.k} className={`flex items-center gap-2.5 text-sm ${disabled ? 'text-ink3 cursor-not-allowed' : 'text-ink2 cursor-pointer'}`}>
                  <input type="checkbox" disabled={!!disabled} checked={!disabled && sections.has(s.k)} onChange={() => toggle(s.k)} className="accent-[var(--accent)]" />
                  {s.label}{disabled && <span className="text-[11px] text-ink3">(account scope only)</span>}
                </label>
              )
            })}
          </div>
          <div className="text-sm font-bold text-ink mb-2">Schedule</div>
          <select value={schedule} onChange={(e) => setSchedule(e.target.value)} className="w-full rounded-lg border border-line bg-panel px-3 py-2 text-sm text-ink">
            <option value="none">On demand</option>
            <option value="daily">Daily</option>
            <option value="weekly">Weekly (Mon)</option>
            <option value="monthly">Monthly (1st)</option>
          </select>
          {schedule !== 'none' && <div className="text-[12px] text-ink3 mt-2">Recurring delivery is configured on the hub. The console shows a preview of the export here.</div>}
        </Card>

        <Card className="p-5">
          <div className="text-sm font-bold text-ink mb-1">Download</div>
          <div className="text-xs text-ink3 mb-4">{data.f.length} findings · {sections.size} section{sections.size === 1 ? '' : 's'} selected</div>
          <div className="flex flex-col gap-2">
            <button onClick={() => download(`overwatch-${stamp}.json`, buildJson(), 'application/json')} className="flex items-center gap-2 rounded-lg border border-line bg-panel px-4 py-2.5 text-sm font-semibold text-ink hover:border-accent/40">
              <FileJson size={16} className="text-accent" /> JSON report <Download size={14} className="ml-auto text-ink3" />
            </button>
            <button onClick={() => download(`overwatch-${stamp}-findings.csv`, findingsCsv(data.f), 'text/csv')} className="flex items-center gap-2 rounded-lg border border-line bg-panel px-4 py-2.5 text-sm font-semibold text-ink hover:border-accent/40">
              <FileSpreadsheet size={16} className="text-accent" /> Findings CSV <Download size={14} className="ml-auto text-ink3" />
            </button>
            <button onClick={openExecHtml} className="flex items-center gap-2 rounded-lg px-4 py-2.5 text-sm font-semibold text-white ow-grad hover:opacity-90">
              <FileCode2 size={16} /> Executive HTML <span className="ml-auto text-[12px] opacity-80">open / print → PDF</span>
            </button>
            {!isOrg && (
              <button
                onClick={downloadBundle}
                disabled={bundleState === 'working'}
                data-tour="evidence-bundle"
                className="flex items-center gap-2 rounded-lg border px-4 py-2.5 text-sm font-semibold text-ink hover:border-accent/40 disabled:opacity-60"
                style={{ borderColor: 'var(--gold)', background: 'var(--goldbg)' }}
              >
                <ShieldCheck size={16} style={{ color: 'var(--gold)' }} />
                {bundleState === 'working' ? 'Building…' : 'Signed evidence bundle'}
                <Download size={14} className="ml-auto text-ink3" />
              </button>
            )}
          </div>

          {/* The result is stated, never assumed. A bundle with digests but no signature
              is still worth having, and letting a reader believe it is signed when it is
              not is precisely the failure this feature exists to prevent. */}
          {bundleState === 'signed' && (
            <p className="mt-2 text-xs" style={{ color: 'var(--low)' }}>
              Downloaded and <b>signed</b>. Verify with{' '}
              <code className="font-mono">overwatch-evidence verify --in &lt;file&gt; --pub &lt;key&gt;</code>
            </p>
          )}
          {bundleState === 'unsigned' && (
            <p className="mt-2 text-xs" style={{ color: 'var(--med)' }}>
              Downloaded, but <b>unsigned</b>. No signing key is configured on the hub, so the
              bundle has integrity digests but no proof of origin.
            </p>
          )}
          {bundleState !== 'idle' && bundleState !== 'working' &&
           bundleState !== 'signed' && bundleState !== 'unsigned' && (
            <p className="mt-2 text-xs" style={{ color: 'var(--crit)' }}>{bundleState}</p>
          )}
          <div className="flex items-start gap-2 mt-4 rounded-lg px-3 py-2.5 text-xs text-ink2" style={{ background: 'var(--panel2)' }}>
            <Info size={14} className="mt-0.5 shrink-0 text-ink3" />
            <span><b>Executive HTML</b> is built in the console (open it to print → PDF). No data is sent outside your environment. The <b>signed evidence bundle</b> is built and signed on the hub. The key is never sent to this page. The bundle records which controls the scan could <i>not</i> reach, so removing that section breaks its signature. <b>SARIF 2.1.0 · ASFF</b> are also produced by the engine (`save_sarif` / `save_asff`) from the hub in live mode.</span>
          </div>
        </Card>
      </div>

      <Card className="p-5 mt-4" dataTour="report-files">
        <div className="text-sm font-bold text-ink mb-1 flex items-center gap-2">
          <FileText size={16} className="text-accent" /> Formatted reports (PDF · DOCX)
        </div>
        <div className="text-xs text-ink3 mb-4">
          Rendered on the hub from its stored scans of {isOrg ? 'every account in this workspace' : `account ${scope}`}.
          A figure the hub could not establish is printed with its reason, never as zero or a dash.
        </div>
        {!files.enabled && (
          <div className="flex items-start gap-2 mb-4 rounded-lg px-3 py-2.5 text-xs text-ink2" style={{ background: 'var(--panel2)' }}>
            <Info size={14} className="mt-0.5 shrink-0 text-ink3" />
            <span>{files.reason}</span>
          </div>
        )}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {REPORT_TEMPLATES.map((t) => (
            <div key={t.id} className="rounded-lg border border-line px-4 py-3">
              <div className="text-sm font-semibold text-ink">{t.label}</div>
              <div className="text-xs text-ink3 mt-0.5 mb-2.5">{t.blurb}</div>
              <div className="flex gap-2">
                {REPORT_FORMATS.map((f) => {
                  const st = fileState[`${t.id}.${f}`]
                  return (
                    <button
                      key={f}
                      onClick={() => fetchReport(t.id, f)}
                      disabled={!files.enabled || st === 'working' || !!templateScopeReason(t.id, scope)}
                      title={files.reason ?? templateScopeReason(t.id, scope) ?? `Download the ${t.label.toLowerCase()} report as ${f.toUpperCase()}`}
                      className="flex items-center gap-1.5 rounded-lg border border-line bg-panel px-3 py-1.5 text-xs font-semibold text-ink hover:border-accent/40 disabled:opacity-50 disabled:cursor-not-allowed"
                    >
                      <Download size={13} className="text-accent" />
                      {st === 'working' ? 'Rendering…' : f.toUpperCase()}
                    </button>
                  )
                })}
              </div>
              {REPORT_FORMATS.map((f) => {
                const st = fileState[`${t.id}.${f}`]
                return st && st !== 'working' && st !== 'done'
                  ? <p key={f} className="mt-2 text-xs" style={{ color: 'var(--crit)' }}>{f.toUpperCase()}: {st}</p>
                  : null
              })}
            </div>
          ))}
        </div>
      </Card>

      <ReportSchedules scope={scope} isOrg={isOrg} enabled={files.enabled} reason={files.reason} />
    </div>
  )
}
