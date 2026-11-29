import { useState, type ReactNode } from 'react'
import {
  Boxes, GitCompareArrows, Scale, ShieldQuestion, Plus, Minus, ArrowRight,
  ShieldAlert, ShieldCheck, FileClock, PackageCheck, PackageSearch,
  CheckCircle2, AlertTriangle, CircleOff, Server, FileJson, Info,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import { SbomDocuments, SbomGlossary } from '../components/SbomDocuments'
import { componentsCapNote, coverageTile, estateNotes, estateUnscannedNote, NOT_RUN_HERE } from '../lib/sbomDocument'
import type {
  SbomSubject, SbomDiffData, SbomComponentsView, LicenseFinding, VexStatementRow,
  RegistryRepo, RegistryImage, SbomEstate, SbomServiceCoverage, ScopeItems,
} from '../api/types'

// An account no scan has reached: its ECR registry has not been read (CB-10).
const REGISTRY_NOT_SCANNED = 'This account has no stored scan, so its ECR repositories have not been read. ' +
  'That is not an empty registry: nothing here is known until a scan completes.'

type Tab = 'estate' | 'documents' | 'registry' | 'diff' | 'components' | 'vex'

// license category → tone (semantic, separate from the accent): deny-worthy = red,
// review = amber, allow = green/neutral.
const LIC: Record<string, { fg: string; bg: string; label: string }> = {
  network_copyleft: { fg: 'var(--crit)', bg: 'var(--critbg)', label: 'network copyleft' },
  proprietary: { fg: 'var(--crit)', bg: 'var(--critbg)', label: 'proprietary' },
  strong_copyleft: { fg: 'var(--high)', bg: 'var(--highbg)', label: 'strong copyleft' },
  unknown: { fg: 'var(--med)', bg: 'var(--medbg)', label: 'unknown' },
  weak_copyleft: { fg: 'var(--ink2)', bg: 'var(--panel2)', label: 'weak copyleft' },
  permissive: { fg: 'var(--low)', bg: 'var(--lowbg)', label: 'permissive' },
}
const licTone = (c?: string | null) => LIC[c || 'unknown'] ?? LIC.unknown

const VEX_TONE: Record<string, { fg: string; bg: string }> = {
  not_affected: { fg: 'var(--low)', bg: 'var(--lowbg)' },
  fixed: { fg: 'var(--low)', bg: 'var(--lowbg)' },
  affected: { fg: 'var(--crit)', bg: 'var(--critbg)' },
  under_investigation: { fg: 'var(--med)', bg: 'var(--medbg)' },
}

function Page({ title, sub, children }: { title: string; sub: string; children: ReactNode }) {
  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <PackageCheck size={22} className="text-accent" /> {title}
        </h1>
        <p className="text-ink2 text-sm mt-1">{sub}</p>
      </div>
      {children}
    </div>
  )
}

const short = (p: string) => p.replace(/^pkg:/, '').split('?')[0]

// ── SBOM diff ─────────────────────────────────────────────────────────────────
function DeltaRow({ d }: { d: SbomDiffData['added'][number] }) {
  // a changed component can differ in BOTH version and license — render each independently
  // rather than trusting a single mutually-exclusive `change` label.
  const changed = d.change === 'version_changed' || d.change === 'license_changed'
  const verChanged = changed && d.from_version !== d.to_version
  const licChanged = changed && (d.from_license || '') !== (d.to_license || '')
  return (
    <div className="flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-panel2 transition-colors text-sm">
      <span className="font-semibold text-ink truncate max-w-[240px]">{d.name || short(d.purl_identity)}</span>
      {verChanged && (
        <span className="text-xs text-ink2 flex items-center gap-1.5 font-mono">
          {d.from_version} <ArrowRight size={11} className="text-ink3" /> <b className="text-ink">{d.to_version}</b>
        </span>
      )}
      {licChanged && (
        <span className="text-xs flex items-center gap-1.5">
          <Chip fg={licTone(d.from_license).fg} bg={licTone(d.from_license).bg} mono>{d.from_license || '—'}</Chip>
          <ArrowRight size={11} className="text-ink3" />
          <Chip fg={licTone(d.to_license).fg} bg={licTone(d.to_license).bg} mono>{d.to_license || '—'}</Chip>
        </span>
      )}
      <span className="font-mono text-[12px] text-ink3 truncate ml-auto">{short(d.purl_identity)}</span>
    </div>
  )
}

function DiffSection({ title, icon, tone, rows }: { title: string; icon: ReactNode; tone: string; rows: SbomDiffData['added'] }) {
  if (rows.length === 0) return null
  return (
    <Card className="p-4">
      <div className="flex items-center gap-2 mb-2 text-sm font-bold" style={{ color: tone }}>
        {icon} {title} <span className="text-ink3 font-normal">{rows.length}</span>
      </div>
      <div className="flex flex-col">{rows.map((d, i) => <DeltaRow key={i} d={d} />)}</div>
    </Card>
  )
}

function DiffTab({ id }: { id: string }) {
  const subjects = useFetch<SbomSubject[]>(() => api.sbomSubjects(id), [id])
  const [subject, setSubject] = useState<string | null>(null)
  const subs = subjects.data ?? []
  const chosen = subject ?? subs[0]?.subject_key ?? null
  const diff = useFetch<SbomDiffData | null>(
    () => (chosen ? api.sbomDiff(id, { subject: chosen }) : Promise.resolve(null)), [id, chosen])

  if (subjects.loading) return <Loader />
  if (subjects.error) return <ErrorNote msg={subjects.error} />
  if (subs.length === 0) {
    return <Card><Empty icon={<GitCompareArrows size={26} />}>
      No SBOM snapshots yet. Post one from CI with the <b>MonitorCloud Image Scan</b> Action. After two builds, you can compare them here.
    </Empty></Card>
  }
  const d = diff.data

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center gap-2 flex-wrap">
        <span className="text-xs text-ink3">Subject</span>
        <select value={chosen ?? ''} onChange={(e) => setSubject(e.target.value)}
          className="rounded-lg border border-line bg-panel px-2 py-1.5 text-sm text-ink font-mono max-w-md">
          {subs.map((s) => <option key={s.subject_key} value={s.subject_key}>{short(s.subject_key)} · {s.snapshots} snapshots</option>)}
        </select>
      </div>

      {diff.loading ? <Loader /> : diff.error ? <ErrorNote msg={`The diff for this subject did not load: ${diff.error}`} /> : !d ? (
        <Card><Empty icon={<GitCompareArrows size={26} />}>This subject has only one snapshot. A second build is needed to compare.</Empty></Card>
      ) : (
        <>
          {(d.cve_delta.new.length > 0 || d.cve_delta.fixed.length > 0) && (
            <Card className="p-4">
              <div className="text-sm font-bold text-ink mb-2 flex items-center gap-1.5"><ShieldAlert size={15} className="text-accent" /> CVE delta between builds</div>
              <div className="flex gap-6 flex-wrap">
                <div>
                  <div className="text-xs font-semibold mb-1" style={{ color: 'var(--crit)' }}>+{d.cve_delta.new.length} new</div>
                  <div className="flex gap-1.5 flex-wrap">{d.cve_delta.new.map((c) => <Chip key={c} fg="var(--crit)" bg="var(--critbg)" mono>{c}</Chip>)}</div>
                </div>
                <div>
                  <div className="text-xs font-semibold mb-1" style={{ color: 'var(--low)' }}>−{d.cve_delta.fixed.length} fixed</div>
                  <div className="flex gap-1.5 flex-wrap">{d.cve_delta.fixed.map((c) => <Chip key={c} fg="var(--low)" bg="var(--lowbg)" mono>{c}</Chip>)}</div>
                </div>
              </div>
            </Card>
          )}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <DiffSection title="Added" icon={<Plus size={15} />} tone="var(--crit)" rows={d.added} />
            <DiffSection title="Removed" icon={<Minus size={15} />} tone="var(--low)" rows={d.removed} />
            <DiffSection title="Changed" icon={<GitCompareArrows size={15} />} tone="var(--accent)" rows={d.changed} />
          </div>
          {d.added.length + d.removed.length + d.changed.length === 0 && (
            <Card><Empty icon={<ShieldCheck size={26} />}>No component changes between the latest two snapshots.</Empty></Card>
          )}
        </>
      )}
    </div>
  )
}

// ── components + license ────────────────────────────────────────────────────────
function ComponentsTab({ id }: { id: string }) {
  const [licFilter, setLicFilter] = useState<string | null>(null)
  // the view declares the hub's cut (components_total is a count over every component)
  const comps = useFetch<SbomComponentsView>(() => api.componentsView(id, licFilter ? { license: licFilter } : {}), [id, licFilter])
  const findings = useFetch<LicenseFinding[]>(() => api.licenseFindings(id), [id])
  const rows = comps.data?.components ?? []
  const lf = findings.data ?? []
  const cut = comps.data ? componentsCapNote(comps.data) : null

  if (comps.loading) return <Loader />
  if (comps.error) return <ErrorNote msg={comps.error} />
  if (rows.length === 0 && !licFilter) {
    return <Card><Empty icon={<Scale size={26} />}>No SBOM components yet. Post an SBOM from CI to list its licenses.</Empty></Card>
  }

  const cats = ['network_copyleft', 'proprietary', 'strong_copyleft', 'unknown', 'weak_copyleft', 'permissive']
  return (
    <div className="flex flex-col gap-4">
      {/* without this, a failed read shows no policy card — which reads as "nothing denied" */}
      {findings.error && <ErrorNote msg={`License policy findings did not load: ${findings.error}`} />}
      {lf.length > 0 && (
        <Card className="p-4">
          <div className="text-sm font-bold text-ink mb-1 flex items-center gap-1.5"><ShieldAlert size={15} style={{ color: 'var(--crit)' }} /> License policy</div>
          <div className="text-xs text-ink2">
            <b style={{ color: 'var(--crit)' }}>{lf.filter((f) => f.verdict === 'deny').length} denied</b> ·{' '}
            <b style={{ color: 'var(--med)' }}>{lf.filter((f) => f.verdict === 'review').length} to review</b>. Calculated from the current policy when you open this page.
          </div>
        </Card>
      )}
      <div className="flex items-center gap-2 flex-wrap">
        <button onClick={() => setLicFilter(null)} className="rounded-lg px-2.5 py-1 text-xs font-semibold border"
          style={{ borderColor: !licFilter ? 'var(--accent)' : 'var(--line)', color: !licFilter ? 'var(--accent)' : 'var(--ink2)', background: !licFilter ? 'var(--accentdim)' : 'var(--panel)' }}>All</button>
        {cats.map((c) => (
          <button key={c} onClick={() => setLicFilter(c)} className="rounded-lg px-2.5 py-1 text-xs font-semibold border"
            style={{ borderColor: licFilter === c ? licTone(c).fg : 'var(--line)', color: licFilter === c ? licTone(c).fg : 'var(--ink2)', background: licFilter === c ? licTone(c).bg : 'var(--panel)' }}>
            {licTone(c).label}
          </button>
        ))}
      </div>
      {cut && (
        <div role="status" className="rounded-xl border px-4 py-2.5 text-sm text-ink2" style={{ borderColor: 'var(--med)', background: 'var(--medbg)' }}>{cut}</div>
      )}
      {rows.length === 0 ? <Card><Empty icon={<Scale size={24} />}>No components in this filter.</Empty></Card> : (
        <Card className="overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="text-left text-xs text-ink3 border-b border-line">
                <th className="px-4 py-2.5 font-semibold">Component</th>
                <th className="px-4 py-2.5 font-semibold">Version</th>
                <th className="px-4 py-2.5 font-semibold">License</th>
                <th className="px-4 py-2.5 font-semibold hidden md:table-cell">Category</th>
              </tr></thead>
              <tbody>
                {rows.map((c, i) => (
                  <tr key={i} className="border-b border-line2 last:border-0 hover:bg-panel2">
                    <td className="px-4 py-2.5"><span className="font-semibold text-ink">{c.name || short(c.purl_identity)}</span></td>
                    <td className="px-4 py-2.5 font-mono text-xs text-ink2">{c.version || '—'}</td>
                    <td className="px-4 py-2.5 font-mono text-xs text-ink">{c.license_spdx || '—'}</td>
                    <td className="px-4 py-2.5 hidden md:table-cell"><Chip fg={licTone(c.license_category).fg} bg={licTone(c.license_category).bg}>{licTone(c.license_category).label}</Chip></td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}
    </div>
  )
}

// ── VEX ─────────────────────────────────────────────────────────────────────────
function VexTab({ id }: { id: string }) {
  const vex = useFetch<VexStatementRow[]>(() => api.vexStatements(id), [id])
  if (vex.loading) return <Loader />
  if (vex.error) return <ErrorNote msg={vex.error} />
  const rows = vex.data ?? []
  if (rows.length === 0) {
    return <Card><Empty icon={<ShieldQuestion size={26} />}>
      No VEX statements. Upload an <b>OpenVEX</b> or <b>CSAF-VEX</b> document to suppress false positives with an auditable justification.
    </Empty></Card>
  }
  return (
    <Card className="overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead><tr className="text-left text-xs text-ink3 border-b border-line">
            <th className="px-4 py-2.5 font-semibold">CVE</th>
            <th className="px-4 py-2.5 font-semibold">Status</th>
            <th className="px-4 py-2.5 font-semibold">Scope</th>
            <th className="px-4 py-2.5 font-semibold hidden lg:table-cell">Justification</th>
            <th className="px-4 py-2.5 font-semibold hidden md:table-cell">Format</th>
          </tr></thead>
          <tbody>
            {rows.map((v, i) => {
              const t = VEX_TONE[v.status] ?? VEX_TONE.under_investigation
              return (
                <tr key={i} className="border-b border-line2 last:border-0 hover:bg-panel2">
                  <td className="px-4 py-2.5 font-mono text-xs font-bold text-ink">{v.cve}</td>
                  <td className="px-4 py-2.5"><Chip fg={t.fg} bg={t.bg}>{v.status.replace(/_/g, ' ')}</Chip></td>
                  <td className="px-4 py-2.5 font-mono text-[12px] text-ink3">{v.purl_identity === '*' ? 'product-wide' : short(v.purl_identity)}</td>
                  <td className="px-4 py-2.5 text-xs text-ink2 hidden lg:table-cell">{v.justification || '—'}</td>
                  <td className="px-4 py-2.5 hidden md:table-cell"><Chip>{v.vex_format}</Chip></td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

// ── registry (Slice-5): repos → images, deployed vs registry-only + scan source ──
function ScanSourceChip({ src }: { src: string }) {
  const label = src === 'ecr-native-scan' ? 'ECR scan'
    : src === 'ecr-sidescan' ? 'own SBOM' : src.replace('ingest:', '')
  const tone = src === 'ecr-sidescan' ? { fg: 'var(--accent)', bg: 'var(--accentdim)' }
    : src === 'ecr-native-scan' ? { fg: 'var(--ink2)', bg: 'var(--panel2)' }
    : { fg: 'var(--info)', bg: 'var(--infobg)' }
  return <Chip fg={tone.fg} bg={tone.bg} mono>{label}</Chip>
}

function RegistryTab({ id }: { id: string }) {
  // the scope views: the same rows under a head that says whether a scan reached the account
  const repos = useFetch<ScopeItems<RegistryRepo>>(() => api.registryReposView(id), [id])
  const images = useFetch<ScopeItems<RegistryImage>>(() => api.registryImagesView(id), [id])
  const [open, setOpen] = useState<string | null>(null)
  if (repos.loading || images.loading) return <Loader />
  if (repos.error) return <ErrorNote msg={repos.error} />
  // each repo would otherwise say "No CVE-enriched images in this repo"
  if (images.error) return <ErrorNote msg={`Registry images did not load: ${images.error}`} />
  // never scanned is not "no repository" (CB-10)
  if (repos.data && !repos.data.scanned) {
    return <Card><Empty icon={<PackageCheck size={26} />}>{REGISTRY_NOT_SCANNED}</Empty></Card>
  }
  const rs = repos.data?.items ?? []
  const imgs = images.data?.items ?? []
  if (rs.length === 0) {
    return <Card><Empty icon={<PackageCheck size={26} />}>
      No ECR repositories in the latest scan. Tier-A native scan findings run automatically.
      The optional <b>--side-scan-images</b> layer pull adds a CVE and license view from MonitorCloud's own SBOM.
    </Empty></Card>
  }
  return (
    <div className="flex flex-col gap-3">
      {rs.map((r) => {
        const ri = imgs.filter((im) => im.repository === r.repository)
        const isOpen = open === r.repository
        return (
          <Card key={r.repository} className="overflow-hidden">
            <button onClick={() => setOpen(isOpen ? null : r.repository)}
              className="w-full flex items-center gap-3 px-4 py-3 hover:bg-panel2 transition-colors text-left">
              <PackageCheck size={16} className="text-accent shrink-0" />
              <span className="font-semibold text-ink truncate">{r.repository}</span>
              <span className="text-xs text-ink3 whitespace-nowrap">{r.images} image{r.images === 1 ? '' : 's'} · {r.deployed} deployed</span>
              <div className="ml-auto flex items-center gap-2">
                {r.critical > 0 && <Chip fg="var(--crit)" bg="var(--critbg)" mono>{r.critical} crit</Chip>}
                {r.high > 0 && <Chip fg="var(--high)" bg="var(--highbg)" mono>{r.high} high</Chip>}
                {r.findings.length > 0 && <Chip fg="var(--med)" bg="var(--medbg)">{r.findings.length} posture</Chip>}
                <ArrowRight size={14} className="text-ink3 transition-transform" style={{ transform: isOpen ? 'rotate(90deg)' : 'none' }} />
              </div>
            </button>
            {isOpen && (
              <div className="border-t border-line2">
                {ri.length === 0 ? <div className="px-4 py-3 text-xs text-ink3">No CVE-enriched images in this repo.</div> :
                  ri.map((im) => (
                    <div key={im.node_id} className="flex items-center gap-3 px-4 py-2.5 border-b border-line2 last:border-0 text-sm">
                      <span className="font-mono text-xs text-ink2 truncate" title={im.digest}>{im.digest.replace('sha256:', '').slice(0, 16)}</span>
                      {im.deployed
                        ? <Chip fg="var(--info)" bg="var(--infobg)">deployed</Chip>
                        : <span title={`Registry-only here: ${NOT_RUN_HERE}. Another account or a cluster may run it.`}><Chip fg="var(--ink3)" bg="var(--panel2)">registry-only in this scan</Chip></span>}
                      <div className="flex items-center gap-1 flex-wrap">{im.scan_sources.map((s) => <ScanSourceChip key={s} src={s} />)}</div>
                      <div className="ml-auto flex items-center gap-2 whitespace-nowrap">
                        {im.critical > 0 && <Chip fg="var(--crit)" bg="var(--critbg)" mono>{im.critical}C</Chip>}
                        {im.high > 0 && <Chip fg="var(--high)" bg="var(--highbg)" mono>{im.high}H</Chip>}
                        {!im.deployed && (im.critical + im.high) > 0 && (
                          <span className="text-[12px] text-ink3">{NOT_RUN_HERE}</span>
                        )}
                      </div>
                    </div>
                  ))}
              </div>
            )}
          </Card>
        )
      })}
    </div>
  )
}

// ── Detected / Estate tab: which running AWS workloads have a detected SBOM ──────
const STATUS_STYLE: Record<SbomServiceCoverage['status'], { fg: string; bg: string; label: string; Icon: typeof CheckCircle2 }> = {
  covered: { fg: 'var(--low)', bg: 'var(--lowbg)', label: 'covered', Icon: CheckCircle2 },
  partial: { fg: 'var(--med)', bg: 'var(--medbg)', label: 'partial', Icon: AlertTriangle },
  none: { fg: 'var(--high)', bg: 'var(--highbg)', label: 'no SBOM yet', Icon: AlertTriangle },
  managed: { fg: 'var(--ink3)', bg: 'var(--panel2)', label: 'fully managed — no SBOM', Icon: CircleOff },
  ingested: { fg: 'var(--accent)', bg: 'var(--panel2)', label: 'uploaded', Icon: PackageCheck },
}

function EstateStat({ label, value, tone, why }: { label: string; value: string | null; tone?: string; why?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-4 py-3 shadow-sm">
      {/* a withheld figure shows its reason where the number would be, never a dash */}
      {value === null
        ? <div className="text-xs font-semibold text-ink3 leading-snug">{why}</div>
        : <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{value}</div>}
      <div className="text-xs text-ink3 mt-1">{label}</div>
      {value !== null && why && <div className="text-[11px] text-ink3 mt-0.5">{why}</div>}
    </div>
  )
}

function EstateTab({ id, org }: { id: string; org: boolean }) {
  const { data, loading, error } = useFetch<SbomEstate>(
    () => (org ? api.orgSbomEstate() : api.sbomEstate(id)), [id, org])
  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  const est: SbomEstate = data ?? { services: [], managed_gaps: [], totals: { sbom_subjects: 0, components: 0, workloads_total: 0, workloads_with_sbom: 0, managed_resources: 0, coverage_pct: null } }
  const t = est.totals
  if (est.services.length === 0) {
    return <Card><Empty icon={<PackageSearch size={26} />}>
      {estateUnscannedNote(est) && <span className="block mb-1">{estateUnscannedNote(est)}</span>}
      No resources detected yet. Run a scan (with <b>--side-scan</b> / <b>--side-scan-lambda</b> / <b>--side-scan-images</b> enabled) so MonitorCloud can build SBOMs for your running workloads.
    </Empty></Card>
  }
  return (
    <div className="flex flex-col gap-5">
      <p className="text-sm text-ink2">
        SBOMs that MonitorCloud <b className="text-ink">detects</b> from its agentless side-scan of running workloads: EC2, Lambda and containers.
        Fully-managed services run no software that can be inspected. They are shown as gaps, and no SBOM is invented for them.
      </p>
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <EstateStat label="Workload SBOM coverage" value={coverageTile(est).value} why={coverageTile(est).why} tone="var(--accent)" />
        <EstateStat label="Workloads with an SBOM" value={`${t.workloads_with_sbom} / ${t.workloads_total}`} />
        <EstateStat label="Components detected" value={t.components.toLocaleString()} />
        <EstateStat label="Managed (no SBOM)" value={t.managed_resources.toLocaleString()} tone="var(--ink3)" />
      </div>
      <Card className="overflow-hidden">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-ink3 border-b border-line text-xs uppercase tracking-wide">
              <th className="px-4 py-2.5 font-semibold">AWS service</th>
              <th className="px-4 py-2.5 font-semibold text-right">Resources</th>
              <th className="px-4 py-2.5 font-semibold text-right">With SBOM</th>
              <th className="px-4 py-2.5 font-semibold text-right hidden md:table-cell">Components</th>
              <th className="px-4 py-2.5 font-semibold">Status</th>
            </tr>
          </thead>
          <tbody>
            {est.services.map((s) => {
              const st = STATUS_STYLE[s.status]
              const managed = s.category === 'managed'
              return (
                <tr key={s.service} className="border-b border-line last:border-0">
                  <td className="px-4 py-2.5">
                    <span className="flex items-center gap-2 font-semibold text-ink">
                      {managed ? <Server size={14} className="text-ink3" /> : <Boxes size={14} className="text-accent" />}
                      {s.service}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 text-right tabular-nums text-ink2">{s.resources === '' ? '—' : s.resources}</td>
                  <td className="px-4 py-2.5 text-right tabular-nums font-semibold" style={{ color: managed ? 'var(--ink3)' : 'var(--ink)' }}>
                    {managed ? '—' : s.with_sbom}
                  </td>
                  <td className="px-4 py-2.5 text-right tabular-nums text-ink2 hidden md:table-cell">{s.components ? s.components.toLocaleString() : '—'}</td>
                  <td className="px-4 py-2.5">
                    <Chip fg={st.fg} bg={st.bg}><st.Icon size={11} /> {st.label}</Chip>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </Card>
      {/* why the figures above are what they are */}
      <Card className="p-5">
        <div className="text-[15px] font-bold text-ink flex items-center gap-1.5 mb-2"><Info size={15} className="text-ink3" /> How to read this</div>
        <ul className="flex flex-col gap-1.5 list-disc pl-5 text-sm text-ink2 leading-relaxed">
          {estateNotes(est).map((n) => <li key={n}>{n}</li>)}
          <li>
            {org
              ? 'Select an account to open its SBOMs as documents, compare two builds, check licenses and review VEX statements.'
              : 'Open the SBOM documents tab to read any stored SBOM component by component and download it as CycloneDX.'}
          </li>
        </ul>
      </Card>
      <SbomGlossary />
    </div>
  )
}

export function SupplyChain() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const [tab, setTab] = useState<Tab>('estate')

  // The Estate tab is the one estate-wide view ("all AWS services across the accounts"),
  // so it works at org scope too; the per-account tabs (diff/components/vex/registry) need
  // a specific account and are hidden org-wide.
  if (org) {
    return (
      <Page title="Supply Chain" sub="SBOM detection across all accounts. Select an account for diff · license · VEX">
        <EstateTab id={scope} org />
      </Page>
    )
  }

  const TABS: { k: Tab; label: string; icon: ReactNode }[] = [
    { k: 'estate', label: 'Detected SBOMs', icon: <PackageSearch size={15} /> },
    { k: 'documents', label: 'SBOM documents', icon: <FileJson size={15} /> },
    { k: 'registry', label: 'Registry', icon: <PackageCheck size={15} /> },
    { k: 'diff', label: 'SBOM Diff', icon: <GitCompareArrows size={15} /> },
    { k: 'components', label: 'Components & License', icon: <Scale size={15} /> },
    { k: 'vex', label: 'VEX', icon: <FileClock size={15} /> },
  ]

  return (
    <Page title="Supply Chain" sub={`Account ${scope} · detected SBOMs, component timeline, license policy, and VEX`}>
      <div className="flex items-center gap-1 border-b border-line mb-4">
        {TABS.map((t) => (
          <button key={t.k} onClick={() => setTab(t.k)}
            className="relative px-3.5 py-2 text-sm font-semibold transition-colors flex items-center gap-1.5"
            style={{ color: tab === t.k ? 'var(--accent)' : 'var(--ink2)' }}>
            {t.icon} {t.label}
            {tab === t.k && <span className="absolute left-2 right-2 -bottom-px h-[2px] rounded ow-grad" />}
          </button>
        ))}
      </div>
      {tab === 'estate' && <EstateTab id={scope} org={false} />}
      {tab === 'documents' && <SbomDocuments id={scope} />}
      {tab === 'registry' && <RegistryTab id={scope} />}
      {tab === 'diff' && <DiffTab id={scope} />}
      {tab === 'components' && <ComponentsTab id={scope} />}
      {tab === 'vex' && <VexTab id={scope} />}
    </Page>
  )
}
