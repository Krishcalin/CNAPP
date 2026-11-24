/**
 * The Supply Chain screen's "SBOM documents" tab: every stored SBOM of an account, and one
 * of them opened as a document. The open document shows what its source says about itself,
 * how many components carry each field (with what the field is and why it matters), the
 * components with everything kept for them, and the CVEs matched to each. It can be
 * downloaded as a CycloneDX 1.6 file.
 *
 * Everything shown is what the hub holds for the snapshot. A field the source did not state
 * reads "Not stated"; it is never drawn as an empty value.
 */
import { useState, type ReactNode } from 'react'
import { ChevronDown, ChevronRight, Download, FileJson, PackageSearch, Search, ShieldAlert } from 'lucide-react'
import { api } from '../api/client'
import { useFetch } from '../lib/useFetch'
import { Card, Chip, Empty, ErrorNote, Loader, StackBar } from './ui'
import { cap } from '../lib/cap'
import {
  coverageRows, cvesByComponent, dependencyText, exportFileName, GLOSSARY, licenseText,
  matchesComponent, metaRows, noMetaReason, NOT_STATED, subjectText, typeText,
} from '../lib/sbomDocument'
import type { SbomComponentRow, SbomDocument, SbomSnapshot } from '../api/types'

const COMPONENT_ROWS = 100
const when = (epoch: number) => new Date(epoch * 1000).toISOString().substring(0, 16).replace('T', ' ')
const shortSubject = (s: string) => s.replace(/^pkg:/, '').split('?')[0]

function Head({ children, sub }: { children: ReactNode; sub?: ReactNode }) {
  return (
    <div className="mb-3">
      <h3 className="text-[15px] font-bold text-ink">{children}</h3>
      {sub && <p className="text-xs text-ink3 mt-0.5 leading-relaxed">{sub}</p>}
    </div>
  )
}

// ── the glossary: what the words on this screen mean ─────────────────────────
export function SbomGlossary() {
  return (
    <Card className="p-5">
      <details>
        <summary className="cursor-pointer text-[15px] font-bold text-ink">Reading an SBOM: what the terms mean</summary>
        <dl className="grid grid-cols-1 md:grid-cols-2 gap-x-8 gap-y-3 mt-4">
          {GLOSSARY.map((g) => (
            <div key={g.term}>
              <dt className="text-sm font-bold text-ink">{g.term}</dt>
              <dd className="text-xs text-ink2 leading-relaxed mt-0.5">{g.text}</dd>
            </div>
          ))}
        </dl>
      </details>
    </Card>
  )
}

// ── one component, with everything kept for it ───────────────────────────────
function Kept({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <div className="text-[11px] font-bold uppercase tracking-wide text-ink3">{label}</div>
      <div className="text-xs text-ink2 mt-0.5 break-all">{children}</div>
    </div>
  )
}

function ComponentRow({ c, cves }: { c: SbomComponentRow; cves: SbomDocument['vulnerabilities'] }) {
  const [open, setOpen] = useState(false)
  const d = c.detail
  const lic = licenseText(c)
  const stated = (v: string | null | undefined) => v || <span className="text-ink3">{NOT_STATED}</span>
  return (
    <>
      <tr className="border-b border-line2 hover:bg-panel2 cursor-pointer" onClick={() => setOpen((v) => !v)}>
        <td className="pl-3 pr-1 py-2.5 w-6 text-ink3">{open ? <ChevronDown size={14} /> : <ChevronRight size={14} />}</td>
        <td className="px-3 py-2.5">
          <span className="font-semibold text-ink">{c.name || c.purl_identity}</span>
          {d?.group && <span className="text-[12px] text-ink3 ml-1.5">{d.group}</span>}
        </td>
        <td className="px-3 py-2.5 font-mono text-xs text-ink2">{c.version || <span className="text-ink3">{NOT_STATED}</span>}</td>
        <td className="px-3 py-2.5 text-xs">{d?.type ? <Chip>{d.type}</Chip> : <span className="text-ink3">{typeText(c)}</span>}</td>
        <td className="px-3 py-2.5 font-mono text-xs text-ink hidden md:table-cell">{lic || <span className="text-ink3 font-sans">{NOT_STATED}</span>}</td>
        <td className="px-3 py-2.5 text-xs text-ink2 hidden lg:table-cell">{stated(d?.supplier)}</td>
        <td className="px-3 py-2.5 text-right">
          {cves.length > 0 && <Chip fg="var(--crit)" bg="var(--critbg)" mono>{cves.length} CVE{cves.length === 1 ? '' : 's'}</Chip>}
        </td>
      </tr>
      {open && (
        <tr className="border-b border-line2" style={{ background: 'var(--panel2)' }}>
          <td />
          <td colSpan={6} className="px-3 py-3">
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-3">
              <Kept label="Package URL">{stated(c.purl)}</Kept>
              <Kept label="CPE">{stated(d?.cpe)}</Kept>
              <Kept label="Scope">{stated(d?.scope)}</Kept>
              <Kept label="bom-ref">{stated(d?.bom_ref)}</Kept>
              <Kept label="Publisher">{stated(d?.publisher)}</Kept>
              <Kept label="License category">{c.license_category ?? 'unknown'}</Kept>
              <Kept label="Hashes">
                {d?.hashes?.length ? d.hashes.map((h) => <div key={h.alg + h.content}><b className="text-ink font-sans">{h.alg}</b> <span className="font-mono">{h.content}</span></div>) : <span className="text-ink3">{NOT_STATED}</span>}
              </Kept>
              <Kept label="Description">
                {d?.description ? <span className="break-words">{d.description}{d.description_truncated ? ' … (cut at 1,000 characters)' : ''}</span> : <span className="text-ink3">{NOT_STATED}</span>}
              </Kept>
              <Kept label="Copyright">{stated(d?.copyright)}</Kept>
            </div>
            {cves.length > 0 && (
              <div className="mt-3">
                <div className="text-[11px] font-bold uppercase tracking-wide text-ink3 mb-1">Vulnerabilities matched to this component</div>
                <div className="flex flex-wrap gap-1.5">
                  {cves.map((v) => (
                    <span key={v.cve} className="inline-flex items-center gap-1.5 rounded-md border border-line bg-panel px-2 py-1 text-xs">
                      <b className="font-mono text-ink">{v.cve}</b>
                      {v.fixed_version ? <span className="text-ink2">fixed in {v.fixed_version}</span> : <span className="text-ink3">no fixed version recorded</span>}
                      {v.vex_status && <Chip>{v.vex_status.replace(/_/g, ' ')}</Chip>}
                    </span>
                  ))}
                </div>
              </div>
            )}
            {d?.dropped && (
              <div className="text-[12px] text-ink3 mt-3">
                Not kept, because the document’s value was malformed: {Object.entries(d.dropped).map(([k, n]) => `${n} ${k}`).join(', ')}.
              </div>
            )}
            {!d && <div className="text-[12px] text-ink3 mt-3">Nothing beyond name, version, package URL and license is held for this component.</div>}
          </td>
        </tr>
      )}
    </>
  )
}

// ── one document ─────────────────────────────────────────────────────────────
function DocumentView({ id, snapshot }: { id: string; snapshot: string }) {
  const { data, loading, error } = useFetch<SbomDocument>(() => api.sbomDocument(id, snapshot), [id, snapshot])
  const [q, setQ] = useState('')
  const [all, setAll] = useState(false)
  const [dl, setDl] = useState<{ busy: boolean; error: string | null }>({ busy: false, error: null })
  if (loading) return <Loader />
  if (error) return <ErrorNote msg={`This SBOM did not load: ${error}`} />
  if (!data) return null
  const d = data
  const noMeta = noMetaReason(d)
  const cves = cvesByComponent(d)
  const matched = d.components.filter((c) => matchesComponent(c, q))
  const rows = all || q.trim() ? { shown: matched, note: null } : cap(matched, COMPONENT_ROWS)
  const productWide = cves.get('*') ?? []
  const typeParts = Object.entries(d.coverage.types)

  const download = async () => {
    setDl({ busy: true, error: null })
    try {
      const doc = await api.sbomCyclonedx(id, snapshot)
      const url = URL.createObjectURL(new Blob([JSON.stringify(doc, null, 2)], { type: 'application/vnd.cyclonedx+json' }))
      const a = document.createElement('a')
      a.href = url
      a.download = exportFileName(d)
      a.click()
      URL.revokeObjectURL(url)
      setDl({ busy: false, error: null })
    } catch (e) {
      setDl({ busy: false, error: (e as Error)?.message ?? String(e) })
    }
  }

  return (
    <div className="flex flex-col gap-4">
      {/* the document about itself */}
      <Card className="p-5">
        <div className="flex items-start justify-between gap-3 flex-wrap mb-3">
          <div className="min-w-0">
            <h2 className="text-lg font-extrabold text-ink break-all">{subjectText(d)}</h2>
            <p className="text-xs text-ink3 mt-0.5">{d.components_total.toLocaleString()} component{d.components_total === 1 ? '' : 's'} · {d.cve_count.toLocaleString()} CVE{d.cve_count === 1 ? '' : 's'} matched</p>
          </div>
          <div className="flex flex-col items-end gap-1">
            <button onClick={download} disabled={dl.busy}
              className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold text-white ow-grad disabled:opacity-50">
              <Download size={13} /> {dl.busy ? 'Preparing…' : 'Download CycloneDX 1.6 JSON'}
            </button>
            {dl.error && <span className="text-[12px]" style={{ color: 'var(--crit)' }}>The export failed: {dl.error}</span>}
          </div>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-3">
          {metaRows(d).map((r) => (
            <div key={r.label} className="min-w-0" title={r.help}>
              <div className="text-[11px] font-bold uppercase tracking-wide text-ink3">{r.label}</div>
              <div className={`text-sm mt-0.5 break-all ${r.stated ? 'text-ink' : 'text-ink3'}`}>{r.value}</div>
              <div className="text-[12px] text-ink3 mt-0.5 leading-snug">{r.help}</div>
            </div>
          ))}
        </div>
        {noMeta && <p className="text-xs text-ink2 mt-3 rounded-lg px-3 py-2" style={{ background: 'var(--panel2)' }}>{noMeta}</p>}
        <p className="text-[12px] text-ink3 mt-3 leading-relaxed">
          The download is this snapshot written as a CycloneDX 1.6 document. It states only what is held here: a component whose type the source did not state is written as <span className="font-mono">library</span>, which the CycloneDX schema recommends for an unknown type, and carries the property <span className="font-mono">overwatch:type-not-stated</span>.
        </p>
      </Card>

      {/* field coverage, with what each field is */}
      <Card className="p-5">
        <Head sub="How many of this document’s components carry each field. This is a count, not a score. It shows what this SBOM can and cannot be used for.">What each component carries</Head>
        <div className="flex flex-col divide-y divide-line/60">
          {coverageRows(d).map((r) => (
            <div key={r.field} className="py-3 grid grid-cols-1 lg:grid-cols-[12rem_14rem_1fr] gap-x-5 gap-y-1.5 items-start">
              <div className="text-sm font-bold text-ink">{r.label}</div>
              <div>
                {r.pct === null ? <span className="text-xs text-ink3">No components to count.</span> : (
                  <>
                    <div className="text-xs text-ink2 tabular-nums mb-1"><b className="text-ink">{r.with.toLocaleString()}</b> of {(r.with + r.without).toLocaleString()} · {r.pct}%</div>
                    <StackBar height={7} parts={[{ value: r.with, color: 'var(--accent)' }, { value: r.without, color: 'var(--line)' }]} />
                  </>
                )}
              </div>
              <div className="text-xs text-ink2 leading-relaxed">{r.what} <span className="text-ink3">{r.why}</span></div>
            </div>
          ))}
        </div>
      </Card>

      {/* what it is made of */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <Card className="p-5">
          <Head>Component types</Head>
          {typeParts.length === 0 ? <p className="text-xs text-ink3">No component states its type.</p> : (
            <div className="flex flex-wrap gap-1.5">{typeParts.map(([t, n]) => <Chip key={t}>{t} · {n}</Chip>)}</div>
          )}
          {d.coverage.type_not_stated > 0 && <p className="text-[12px] text-ink3 mt-2">{d.coverage.type_not_stated.toLocaleString()} state no type.</p>}
        </Card>
        <Card className="p-5">
          <Head>Ecosystems and licenses</Head>
          <div className="flex flex-wrap gap-1.5">{Object.entries(d.ecosystems).map(([e, n]) => <Chip key={e || 'none'} mono>{e || 'no ecosystem'} · {n}</Chip>)}</div>
          <div className="flex flex-wrap gap-1.5 mt-2">{Object.entries(d.license_categories).map(([c, n]) => <Chip key={c}>{c.replace(/_/g, ' ')} · {n}</Chip>)}</div>
        </Card>
        <Card className="p-5">
          <Head>Dependencies</Head>
          <p className="text-xs text-ink2 leading-relaxed">{dependencyText(d)}</p>
        </Card>
      </div>

      {/* the components */}
      <Card className="overflow-hidden">
        <div className="flex items-center justify-between gap-3 px-5 pt-4 pb-3 flex-wrap">
          <Head sub="Click a component to see its identifiers, hashes and matched vulnerabilities.">Components</Head>
          <div className="relative">
            <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search name, purl, license, supplier…"
              className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-72" />
          </div>
        </div>
        {d.components_truncated && (
          <div className="px-5 pb-2 text-[12px]" style={{ color: 'var(--high)' }}>The hub listed {d.components.length.toLocaleString()} of {d.components_total.toLocaleString()} components. The download holds all of them.</div>
        )}
        {matched.length === 0 ? <Empty icon={<PackageSearch size={24} />}>{d.components.length === 0 ? 'This SBOM lists no components.' : 'No component matches the search.'}</Empty> : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead><tr className="text-left text-xs text-ink3 border-b border-line">
                <th />
                <th className="px-3 py-2.5 font-semibold">Component</th>
                <th className="px-3 py-2.5 font-semibold">Version</th>
                <th className="px-3 py-2.5 font-semibold">Type</th>
                <th className="px-3 py-2.5 font-semibold hidden md:table-cell">License</th>
                <th className="px-3 py-2.5 font-semibold hidden lg:table-cell">Supplier</th>
                <th />
              </tr></thead>
              <tbody>
                {rows.shown.map((c) => <ComponentRow key={c.purl_identity} c={c} cves={cves.get(c.purl_identity) ?? []} />)}
              </tbody>
            </table>
          </div>
        )}
        {rows.note && (
          <button onClick={() => setAll(true)} className="text-xs font-semibold text-accent hover:underline px-5 py-3">Show all {matched.length.toLocaleString()} components ({rows.note})</button>
        )}
      </Card>

      {(productWide.length > 0 || d.vulnerabilities_truncated) && (
        <Card className="p-5">
          <Head sub="Matched to this SBOM’s subject as a whole, not to one listed component.">
            <span className="inline-flex items-center gap-1.5"><ShieldAlert size={15} style={{ color: 'var(--crit)' }} /> Vulnerabilities not tied to one component</span>
          </Head>
          <div className="flex flex-wrap gap-1.5">{productWide.map((v) => <Chip key={v.cve} fg="var(--crit)" bg="var(--critbg)" mono>{v.cve}</Chip>)}</div>
          {d.vulnerabilities_truncated && <p className="text-[12px] mt-2" style={{ color: 'var(--high)' }}>The hub listed {d.vulnerabilities.length.toLocaleString()} of {d.vulnerabilities_total.toLocaleString()} vulnerability rows, so some components show fewer than they have.</p>}
        </Card>
      )}
    </div>
  )
}

// ── the tab ──────────────────────────────────────────────────────────────────
export function SbomDocuments({ id }: { id: string }) {
  const snaps = useFetch<SbomSnapshot[]>(() => api.sbomSnapshots(id), [id])
  const [picked, setPicked] = useState<string | null>(null)
  if (snaps.loading) return <Loader />
  if (snaps.error) return <ErrorNote msg={snaps.error} />
  const rows = snaps.data ?? []
  if (rows.length === 0) {
    return (
      <div className="flex flex-col gap-4">
        <Card><Empty icon={<FileJson size={26} />}>
          No SBOM is stored for this account. Upload a CycloneDX or SPDX document, or run a scan with side-scan enabled, and it appears here as a document you can open.
        </Empty></Card>
        <SbomGlossary />
      </div>
    )
  }
  const chosen = picked ?? rows[0].snapshot_id
  return (
    <div className="flex flex-col gap-4">
      <Card className="p-2">
        <div className="text-xs font-bold uppercase tracking-wide text-ink3 px-2 pt-2 pb-1">Stored SBOMs · {rows.length} · newest first</div>
        <div className="max-h-[220px] overflow-y-auto">
          {rows.map((s) => {
            const active = s.snapshot_id === chosen
            return (
              <button key={s.snapshot_id} onClick={() => setPicked(s.snapshot_id)} aria-pressed={active}
                className="w-full grid items-center gap-x-3 px-2 py-1.5 rounded-lg hover:bg-panel2 transition-colors text-left"
                style={{ gridTemplateColumns: 'minmax(0, 1fr) auto auto auto', ...(active ? { background: 'var(--panel2)', boxShadow: 'inset 2px 0 0 var(--accent)' } : {}) }}>
                <span className="font-mono text-xs font-semibold text-ink truncate" title={s.subject_key}>{shortSubject(s.subject_key)}</span>
                <Chip mono>{s.source_format}{s.source_tool ? ` · ${s.source_tool}` : ''}</Chip>
                <span className="text-xs text-ink2 tabular-nums">{s.component_count.toLocaleString()} components</span>
                <span className="text-[12px] text-ink3 tabular-nums">{when(s.ingested_epoch)}</span>
              </button>
            )
          })}
        </div>
      </Card>
      <DocumentView key={chosen} id={id} snapshot={chosen} />
      <SbomGlossary />
    </div>
  )
}
