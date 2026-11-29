/**
 * sbomDocument — reading one stored SBOM (GET /accounts/{id}/sbom/document) for the Supply
 * Chain screen, and the plain-language explanations that sit beside it.
 *
 * The hub serves what the source document stated and nothing else: a field it did not state
 * is absent, and a snapshot whose source said nothing about itself has `meta: null`. This
 * keeps that distinction on screen. "Not stated" is a fact about the document; it is never
 * drawn as an empty value, a dash or a zero.
 *
 * The explanations describe CycloneDX fields as the CycloneDX 1.6 schema defines them and
 * what MonitorCloud does with each. They make no claim about any other standard.
 */
import { serverCapNote } from './cap'
import type { SbomComponentRow, SbomComponentsView, SbomDocument, SbomEstate } from '../api/types'

export const NOT_STATED = 'Not stated'

// ── the document about itself ─────────────────────────────────────────────────
export interface MetaRow { label: string; value: string; stated: boolean; help: string }

const date = (epoch: number | null | undefined): string =>
  epoch ? new Date(epoch * 1000).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : NOT_STATED

/** What the SBOM describes, in words: its subject as the document names it, else the
 *  resource MonitorCloud filed it under. */
export function subjectText(d: Pick<SbomDocument, 'meta' | 'snapshot'>): string {
  const s = d.meta?.subject
  if (s?.name) return `${s.name}${s.version ? ` ${s.version}` : ''}${s.type ? ` (${s.type})` : ''}`
  return d.snapshot.subject_key
}

export function metaRows(d: SbomDocument): MetaRow[] {
  const m = d.meta
  const row = (label: string, v: string | number | null | undefined, help: string): MetaRow =>
    ({ label, value: v === null || v === undefined || v === '' ? NOT_STATED : String(v), stated: !(v === null || v === undefined || v === ''), help })
  const tools = (m?.tools ?? []).map((t) => `${t.vendor ? `${t.vendor} ` : ''}${t.name}${t.version ? ` ${t.version}` : ''}`).join(', ')
  return [
    row('Describes', m?.subject?.name ? subjectText(d) : null, 'The thing this bill of materials is for (metadata.component): an application, a container image, a host.'),
    row('Filed under', d.snapshot.subject_key, 'The resource in your estate MonitorCloud attached this SBOM to.'),
    row('Format', `${d.snapshot.source_format}${m?.spec_version ? ` ${m.spec_version}` : ''}`, 'The format the document arrived in, and the specification version it says it follows.'),
    row('Serial number', m?.serial_number, 'A unique identifier for the document (serialNumber). The same number with a higher version is a revision of the same BOM.'),
    row('Document version', m?.bom_version, 'The revision of this BOM (version). It starts at 1 and goes up each time the same BOM is re-issued.'),
    row('Created', m?.timestamp, 'When the tool wrote the document (metadata.timestamp), written as the document states it.'),
    row('Made by', tools || d.snapshot.source_tool, 'The tool that produced the inventory (metadata.tools).'),
    row('Lifecycle phase', [(m?.lifecycles ?? []).join(', '),
      m?.lifecycles_dropped ? `${m.lifecycles_dropped} more stated in a form the CycloneDX schema does not allow, left out` : '']
      .filter(Boolean).join('; '), 'The stage the inventory was taken at (metadata.lifecycles): a pre-defined phase such as build, or a phase the document names itself.'),
    row('Received by MonitorCloud', date(d.snapshot.ingested_epoch), 'When the hub stored this snapshot.'),
  ]
}

/** Why a document has no metadata at all; null when it has some. */
export function noMetaReason(d: Pick<SbomDocument, 'meta' | 'snapshot'>): string | null {
  if (d.meta) return null
  return d.snapshot.source_format === 'cyclonedx'
    ? 'Nothing the document says about itself is held for this snapshot. It was either stored before MonitorCloud kept that, or the document stated none of it. Send the SBOM again to keep its metadata.'
    : `This snapshot came from a ${d.snapshot.source_format || 'non-CycloneDX'} source, which carries none of the CycloneDX document fields.`
}

// ── field coverage ────────────────────────────────────────────────────────────
export interface FieldHelp { label: string; what: string; why: string }

/** One entry per field the hub counts, in its order. */
export const FIELD_HELP: Record<string, FieldHelp> = {
  version: {
    label: 'Version',
    what: 'The exact version of the component.',
    why: 'A vulnerability applies to a range of versions. Without one, a component cannot be matched to a CVE at all.',
  },
  purl: {
    label: 'Package URL (purl)',
    what: 'A standard identifier that names the package, its ecosystem and its version in one string, such as pkg:npm/lodash@4.17.21.',
    why: 'MonitorCloud matches it against vulnerability records. A component without one is listed but never matched.',
  },
  license: {
    label: 'License',
    what: 'The license the component is distributed under, as an SPDX identifier, a name or an expression.',
    why: 'The license policy is evaluated on it. A component with no license is filed as unknown, which the default policy sends to review.',
  },
  type: {
    label: 'Type',
    what: 'What kind of thing the component is: library, application, framework, container, operating-system, file and so on.',
    why: 'It separates an operating-system package from an application dependency. When it is not stated, an export says library, as the CycloneDX schema recommends, and marks it.',
  },
  supplier: {
    label: 'Supplier',
    what: 'The organization that supplied the component.',
    why: 'It shows who to ask for a fix or a statement about a vulnerability.',
  },
  hashes: {
    label: 'Hash',
    what: 'A cryptographic digest of the component’s file, such as SHA-256.',
    why: 'It ties the entry to one exact file, so a changed or replaced package with the same name and version can be detected.',
  },
  cpe: {
    label: 'CPE',
    what: 'A Common Platform Enumeration name, the older identifier scheme vulnerability databases use.',
    why: 'Some advisories are published against a CPE only, so a CPE lets a component match more advisories.',
  },
}

export interface CoverageRow extends FieldHelp { field: string; with: number; without: number; pct: number | null }

/** The hub's counts with their explanations. `pct` is null for a document with no components. */
export function coverageRows(d: Pick<SbomDocument, 'coverage'>): CoverageRow[] {
  const n = d.coverage.components
  return d.coverage.fields.map((f) => ({
    field: f.field, with: f.with, without: f.without,
    pct: n > 0 ? Math.round((100 * f.with) / n) : null,
    ...(FIELD_HELP[f.field] ?? { label: f.field, what: '', why: '' }),
  }))
}

// ── components ────────────────────────────────────────────────────────────────
export const typeText = (c: Pick<SbomComponentRow, 'detail'>): string => c.detail?.type ?? 'not stated'

/** The license as the document wrote it where that is held, else the one string kept. */
export function licenseText(c: Pick<SbomComponentRow, 'detail' | 'license_raw'>): string | null {
  const stated = (c.detail?.licenses ?? []).map((l) => l.expression ?? l.id ?? l.name).filter(Boolean)
  return stated.length ? stated.join(', ') : (c.license_raw || null)
}

export function matchesComponent(c: SbomComponentRow, q: string): boolean {
  const s = q.trim().toLowerCase()
  if (!s) return true
  return [c.name, c.version, c.purl, c.purl_identity, c.license_raw, c.license_spdx, c.detail?.supplier,
    c.detail?.group, c.detail?.cpe, c.detail?.type].some((v) => (v ?? '').toLowerCase().includes(s))
}

/** The CVEs matched to each component, by its identity. A product-wide match ('*') belongs
 *  to no single component and is returned under '*'. */
export function cvesByComponent(d: Pick<SbomDocument, 'vulnerabilities'>): Map<string, SbomDocument['vulnerabilities']> {
  const m = new Map<string, SbomDocument['vulnerabilities']>()
  for (const v of d.vulnerabilities) {
    const k = v.purl_identity || '*'
    m.set(k, [...(m.get(k) ?? []), v])
  }
  return m
}

/** What the document says about dependencies, in one sentence. */
export function dependencyText(d: Pick<SbomDocument, 'dependencies'>): string {
  if (!d.dependencies) return 'The document declares no dependency graph, so it does not show which component depends on which.'
  const { entries, edges } = d.dependencies
  return `${entries.toLocaleString()} ${entries === 1 ? 'entry' : 'entries'} and ${edges.toLocaleString()} ${edges === 1 ? 'link' : 'links'} in the document’s dependency graph.`
}

/** A file name for the exported document. Only letters, digits, dot, dash and underscore. */
export function exportFileName(d: Pick<SbomDocument, 'meta' | 'snapshot'>): string {
  const base = (d.meta?.subject?.name ?? d.snapshot.subject_key).replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '')
  return `${base || 'sbom'}.cdx.json`
}

// ── the estate tab, explained ─────────────────────────────────────────────────
/**
 * Why the coverage figure is what it is. Coverage counts only SBOMs MonitorCloud built itself
 * by scanning a workload (engine/aws_sbom_coverage.py); an uploaded SBOM is listed in its
 * own row and does not raise it. A reader who uploaded SBOMs and sees 0% needs that said.
 */
export function estateNotes(est: SbomEstate): string[] {
  const t = est.totals
  const out: string[] = []
  const unscanned = estateUnscannedNote(est)
  if (unscanned) out.push(unscanned)
  const uploaded = est.services.find((s) => s.category === 'ingested')
  if (t.workloads_total === 0) {
    out.push('No EC2 instance, Lambda function or container is in the stored scan, so there is no workload to measure coverage over.')
  } else {
    out.push(`Coverage is the share of scannable workloads (${t.workloads_total.toLocaleString()} EC2 instances, Lambda functions and containers in the stored scan) for which MonitorCloud built an SBOM itself by reading the workload’s disk, package or image.`)
  }
  if (uploaded) {
    out.push(`${uploaded.with_sbom.toLocaleString()} uploaded SBOM${uploaded.with_sbom === 1 ? '' : 's'} (${uploaded.components.toLocaleString()} components) ${uploaded.with_sbom === 1 ? 'is' : 'are'} listed in a row of ${uploaded.with_sbom === 1 ? 'its' : 'their'} own. Uploaded SBOMs do not raise the coverage figure, even when they describe one of those workloads.`)
  }
  if (t.workloads_total > 0 && t.workloads_with_sbom < t.workloads_total) {
    out.push('A workload with "no SBOM yet" has not been side-scanned. Run a scan with the side-scan options enabled to build one.')
  }
  if (t.managed_resources > 0) {
    out.push(`${t.managed_resources.toLocaleString()} fully managed resource${t.managed_resources === 1 ? '' : 's'} (such as S3 or RDS) run no software MonitorCloud can read, so ${t.managed_resources === 1 ? 'it has' : 'they have'} no SBOM. This is expected.`)
  }
  return out
}

/**
 * The organization figure is summed over the accounts that have a stored scan. An account
 * with none adds no workload to it, so the percentage read as the whole organization's
 * (review 2026-11-29, CB-16). null when every account is scanned, or the hub does not say.
 */
export function estateUnscannedNote(est: Pick<SbomEstate, 'accounts_total' | 'accounts_without_scan' | 'accounts_without_scan_total'>): string | null {
  const ids = est.accounts_without_scan ?? []
  const n = est.accounts_without_scan_total ?? ids.length
  if (!n) return null
  const more = serverCapNote(ids.length, n)
  const of = typeof est.accounts_total === 'number' ? ` of ${est.accounts_total.toLocaleString()}` : ''
  const noun = (typeof est.accounts_total === 'number' ? est.accounts_total : n) === 1 ? 'account' : 'accounts'
  return `${n.toLocaleString()}${of} ${noun} ${n === 1 ? 'has' : 'have'} no stored scan (${ids.join(', ')}${more ? `, ${more}` : ''}). ` +
    `${n === 1 ? 'Its' : 'Their'} workloads are not in any figure here: the coverage is over the scanned accounts only.`
}

/**
 * The coverage tile. With no workload in the scan there is no percentage, and the tile
 * says why in the place the number would be: it used to draw a bare dash, with the reason
 * a screen below it (CB-16).
 */
export function coverageTile(est: Pick<SbomEstate, 'totals' | 'accounts_without_scan' | 'accounts_without_scan_total'>): { value: string | null; why: string } {
  const pct = est.totals.coverage_pct
  const unscanned = est.accounts_without_scan_total ?? (est.accounts_without_scan ?? []).length
  if (pct == null) return { value: null, why: 'no figure: no EC2 instance, Lambda function or container is in the stored scan' }
  return { value: `${pct}%`, why: unscanned ? 'over the scanned accounts only' : '' }
}

/**
 * What the Components tab says when the hub cut the list. The rows sort by license
 * category, so the cut removes whole categories from the end: without this line a list of
 * 5,000 permissive rows read as an SBOM with nothing else in it (CB-2). null when the list
 * is whole, or when the hub does not declare a total.
 */
export function componentsCapNote(v: Pick<SbomComponentsView, 'components' | 'components_total'>): string | null {
  const more = serverCapNote(v.components.length, v.components_total)
  if (!more) return null
  return `Showing ${v.components.length.toLocaleString()} of ${(v.components_total as number).toLocaleString()} components (${more}). ` +
    'The list is sorted by license category, so the components not shown are in the categories that sort last. ' +
    'Pick a category above to list its components. The license policy figures are calculated over every component, not over this list.'
}

/** A registry image no workload in this account's scan runs. Not "not reachable": the
 *  scan of one account cannot say what another account or a cluster runs (CB-10). */
export const NOT_RUN_HERE = 'no workload in this account’s scan runs it'

// ── the glossary ──────────────────────────────────────────────────────────────
export const GLOSSARY: { term: string; text: string }[] = [
  { term: 'SBOM', text: 'A software bill of materials: the list of every software component inside an application, image or host, with enough detail to identify each one.' },
  { term: 'CycloneDX', text: 'An open SBOM format. MonitorCloud reads CycloneDX and SPDX documents and can write any stored SBOM back out as CycloneDX 1.6 JSON.' },
  { term: 'Component', text: 'One entry in the list: a library, a package, an operating system, a file. It has a name and, usually, a version.' },
  { term: 'bom-ref', text: 'A label a component is given inside one document so other parts of the document, such as the dependency graph or a vulnerability, can refer to it.' },
  { term: 'Dependency graph', text: 'Which component depends on which. It shows whether a vulnerable package is something you chose directly or something another package depends on.' },
  { term: 'Scope', text: 'Whether a component is needed at run time: required, optional or excluded. A document that says nothing is to be read as required.' },
  { term: 'VEX', text: 'A statement about whether a known vulnerability actually affects a product: not affected, affected, fixed or under investigation. A VEX statement excludes a finding that cannot be exploited, with a recorded reason.' },
  { term: 'Snapshot', text: 'One SBOM as MonitorCloud stored it at one moment. Two snapshots of the same subject can be compared on the SBOM Diff tab.' },
]
