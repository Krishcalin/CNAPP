/**
 * csf — mapping MonitorCloud findings to the NIST Cybersecurity Framework 2.0, across clouds.
 *
 * Every finding, on any cloud, carries the NIST SP 800-53 control it tests (`compliance.NIST`).
 * The bundled crosswalk (compliance/crosswalk.json; its NIST-CSF-2 edges carry no source of
 * their own, and fall back to the framework's catalogue references) folds those 42
 * spine controls into the CSF 2.0 subcategories they inform. This builds, per CSF subcategory,
 * the status and the contributing findings for each AWS account, Azure tenant, GCP project and
 * Kubernetes cluster in the workspace.
 *
 * Two honesty rules the rest of the product also follows:
 *   - MonitorCloud's checks reach only the subcategories the 42-control universe maps to (22 of
 *     the 106 in CSF 2.0). The screen states the gap; it does not imply the other 84 pass.
 *   - A subcategory is PASS only where a scan actually assessed its controls and none failed.
 *     AWS carries that (a native scorecard with passed controls); a non-AWS scope has findings
 *     but no passed-control baseline, so "no finding" there is NOT_ESTABLISHED, never PASS.
 */
import type { ComplianceFramework, CrosswalkEdge, FindingCatalogEntry } from '../api/types'
import { isFinding } from './findingsView'

export type CsfStatus = 'FAIL' | 'PASS' | 'NOT_ESTABLISHED'

/** The six CSF 2.0 Functions, in canonical order. Each blurb is NIST's own definition,
 *  verbatim: NIST CSWP 29, "The NIST Cybersecurity Framework (CSF) 2.0" (26 February 2024),
 *  section 2, pp. 8-9, https://doi.org/10.6028/NIST.CSWP.29. Four were paraphrased before
 *  (review 2026-11-22 follow-up, CSF-6). */
export const CSF_FUNCTIONS = [
  { id: 'GV', name: 'Govern', blurb: 'The organization’s cybersecurity risk management strategy, expectations, and policy are established, communicated, and monitored.' },
  { id: 'ID', name: 'Identify', blurb: 'The organization’s current cybersecurity risks are understood.' },
  { id: 'PR', name: 'Protect', blurb: 'Safeguards to manage the organization’s cybersecurity risks are used.' },
  { id: 'DE', name: 'Detect', blurb: 'Possible cybersecurity attacks and compromises are found and analyzed.' },
  { id: 'RS', name: 'Respond', blurb: 'Actions regarding a detected cybersecurity incident are taken.' },
  { id: 'RC', name: 'Recover', blurb: 'Assets and operations affected by a cybersecurity incident are restored.' },
] as const
export type CsfFuncId = (typeof CSF_FUNCTIONS)[number]['id']
const FUNC_ORDER: Record<string, number> = Object.fromEntries(CSF_FUNCTIONS.map((f, i) => [f.id, i]))

/** 'PR.AA-05' → 'PR'. */
export const funcOf = (sub: string): string => sub.split('.')[0] ?? ''
/** 'PR.AA-05' → 'PR.AA'. */
export const catOf = (sub: string): string => sub.split('-')[0] ?? sub

const CONF_RANK: Record<string, number> = { high: 3, medium: 2, low: 1 }
const maxConf = (a: string, b: string) => (CONF_RANK[a] ?? 0) >= (CONF_RANK[b] ?? 0) ? a : b

// ── inputs ──────────────────────────────────────────────────────────────────────
/** One AWS account: its authoritative NIST-CSF-2 derived scorecard and its open findings. */
export interface AwsCsfInput {
  scope: string
  label: string
  card?: ComplianceFramework   // derived['NIST-CSF-2']; absent when the account has no scan
  findings: FindingCatalogEntry[]
}
/** One non-AWS scope: its provider and open findings (no passed-control baseline exists). */
export interface ScopeCsfInput {
  scope: string
  provider: string
  label: string
  findings: FindingCatalogEntry[]
}
export interface CsfInputs {
  edges: CrosswalkEdge[]        // framework === 'NIST-CSF-2'
  catalogSize: number           // CSF 2.0 total subcategory count (106)
  aws: AwsCsfInput[]
  nonAws: ScopeCsfInput[]
  /** accounts/scopes whose data could not be read: excluded, never counted clean */
  unread: { scope: string; label: string; provider: string; error: string }[]
  /** accounts/scopes no scan has reached: excluded, and named (review 2026-11-22
   *  follow-up, CSF-7) */
  unscanned?: { scope: string; label: string; provider: string }[]
}

// ── outputs ─────────────────────────────────────────────────────────────────────
export interface CsfFinding {
  check_id: string
  section: string
  severity: string
  provider: string
  scope: string
  label: string
  via: string        // the NIST control that connected this finding to the subcategory
}
export interface CsfProviderRoll {
  provider: string
  status: CsfStatus
  failingFindings: number
  scopesAssessed: number
  scopesFailing: number
}
export interface CsfSubcategory {
  id: string
  func: string
  category: string
  viaNist: string[]        // the 800-53 controls that inform this subcategory
  confidence: string
  note: string             // the crosswalk's rationale, read from a primary source
  sources: string[]
  status: CsfStatus
  findings: CsfFinding[]
  byProvider: CsfProviderRoll[]
  /** scope labels with at least one failing finding for this subcategory */
  failingScopes: string[]
}
export interface CsfFunctionRoll {
  id: string
  name: string
  blurb: string
  subcats: CsfSubcategory[]
  counts: { fail: number; pass: number; notEstablished: number; total: number }
}
export interface CsfView {
  functions: CsfFunctionRoll[]
  subcats: CsfSubcategory[]
  /** CSF subcategories MonitorCloud's checks can reach, and the framework's full size */
  mappedSubcats: number
  /** of those, the ones a scan reached: a verdict or a finding stands behind it */
  assessedSubcats: number
  catalogSize: number
  clouds: { provider: string; scopes: number }[]
  totals: { fail: number; pass: number; notEstablished: number; findings: number }
  unread: CsfInputs['unread']
  unscanned: NonNullable<CsfInputs['unscanned']>
}

const PROVIDER_SEEN = ['aws', 'azure', 'gcp', 'kubernetes', 'oracle', 'alibaba']
/** Fail wins; then "not established"; a roll-up passes only when every part passed. A
 *  pass used to win over "not established", so one account's pass hid others nobody
 *  evaluated (review 2026-11-22 follow-up, CSF-3). */
const worse = (a: CsfStatus, b: CsfStatus): CsfStatus =>
  a === 'FAIL' || b === 'FAIL' ? 'FAIL' : a === 'NOT_ESTABLISHED' || b === 'NOT_ESTABLISHED' ? 'NOT_ESTABLISHED' : 'PASS'
const rollup = (xs: CsfStatus[]): CsfStatus =>
  xs.length === 0 ? 'NOT_ESTABLISHED' : xs.reduce<CsfStatus>((acc, x) => worse(acc, x), 'PASS')

interface SubMeta { viaNist: Set<string>; confidence: string; note: string; sources: Set<string>; byNist: Map<string, { note: string; confidence: string }> }

/** Invert the NIST-CSF-2 edges into the subcategory universe: each CSF subcategory with the
 *  spine controls that inform it, and the best-provenance note. Deterministic in NIST order. */
function subcategoryUniverse(edges: CrosswalkEdge[]): Map<string, SubMeta> {
  const subs = new Map<string, SubMeta>()
  for (const e of [...edges].sort((a, b) => a.nist.localeCompare(b.nist))) {
    for (const t of e.targets) {
      let m = subs.get(t)
      if (!m) { m = { viaNist: new Set(), confidence: 'low', note: e.note, sources: new Set(), byNist: new Map() }; subs.set(t, m) }
      m.viaNist.add(e.nist)
      m.byNist.set(e.nist, { note: e.note, confidence: e.confidence })
      // the note of the highest-confidence contributing control wins; ties keep the first
      if ((CONF_RANK[e.confidence] ?? 0) > (CONF_RANK[m.confidence] ?? 0)) m.note = e.note
      m.confidence = maxConf(m.confidence, e.confidence)
      for (const s of e.sources ?? []) m.sources.add(s)
    }
  }
  return subs
}

/** Findings in one scope whose NIST control informs `viaNist`, tagged with the connecting control. */
function findingsFor(viaNist: Set<string>, input: { findings: FindingCatalogEntry[]; provider: string; scope: string; label: string }): CsfFinding[] {
  const out: CsfFinding[] = []
  for (const f of input.findings) {
    const nist = f.compliance?.NIST
    if (!nist || !viaNist.has(nist)) continue
    // a passing check, or one the scan could not run, is not a finding against the control
    if (!isFinding(f)) continue
    out.push({ check_id: f.check_id, section: f.section, severity: f.severity, provider: input.provider, scope: input.scope, label: input.label, via: nist })
  }
  return out
}

export function buildCsf(inputs: CsfInputs): CsfView {
  const universe = subcategoryUniverse(inputs.edges)
  const subcats: CsfSubcategory[] = []
  let totFail = 0, totPass = 0, totNE = 0, totFindings = 0

  for (const [id, meta] of universe) {
    // a per-scope cell: its status and the findings it contributes
    const cells: { provider: string; scope: string; label: string; status: CsfStatus; findings: CsfFinding[] }[] = []

    for (const a of inputs.aws) {
      // The engine names its provenance only for FAILED controls, so a passed control was
      // found only through passed_controls (review 2026-11-22 follow-up, CSF-2). A hub that
      // does not send that list cannot show a pass: such a cell is not established.
      const passed = a.card?.passed_controls?.includes(id)
      const inUniverse = a.card?.control_provenance?.[id] || passed
        || a.card?.failed_controls?.includes(id) || a.card?.not_evaluated_controls?.includes(id)
      if (!a.card || !inUniverse) continue    // this account's scan did not assess the subcategory
      const status: CsfStatus = a.card.failed_controls?.includes(id) ? 'FAIL'
        : passed ? 'PASS' : 'NOT_ESTABLISHED'
      const findings = status === 'FAIL'
        ? findingsFor(meta.viaNist, { findings: a.findings, provider: 'aws', scope: a.scope, label: a.label })
        : []
      cells.push({ provider: 'aws', scope: a.scope, label: a.label, status, findings })
    }

    for (const s of inputs.nonAws) {
      const findings = findingsFor(meta.viaNist, s)
      // no passed-control baseline on a non-AWS scope: a finding makes it FAIL, its absence is
      // NOT_ESTABLISHED (never PASS), because the scan never recorded the control as met.
      cells.push({ provider: s.provider, scope: s.scope, label: s.label, status: findings.length ? 'FAIL' : 'NOT_ESTABLISHED', findings })
    }

    const findings = cells.flatMap((c) => c.findings)
    const status = rollup(cells.map((c) => c.status))
    const byProvider: CsfProviderRoll[] = []
    for (const provider of PROVIDER_SEEN) {
      const pc = cells.filter((c) => c.provider === provider)
      if (pc.length === 0) continue
      byProvider.push({
        provider,
        status: rollup(pc.map((c) => c.status)),
        failingFindings: pc.reduce((n, c) => n + c.findings.length, 0),
        scopesAssessed: pc.filter((c) => c.status !== 'NOT_ESTABLISHED' || c.findings.length > 0).length,
        scopesFailing: pc.filter((c) => c.status === 'FAIL').length,
      })
    }
    const failingScopes = [...new Set(cells.filter((c) => c.status === 'FAIL').map((c) => c.label))].sort()

    if (status === 'FAIL') totFail++; else if (status === 'PASS') totPass++; else totNE++
    totFindings += findings.length
    subcats.push({
      id, func: funcOf(id), category: catOf(id),
      viaNist: [...meta.viaNist].sort(), confidence: meta.confidence, note: meta.note, sources: [...meta.sources],
      status, findings, byProvider, failingScopes,
    })
  }

  subcats.sort((a, b) => (FUNC_ORDER[a.func] ?? 9) - (FUNC_ORDER[b.func] ?? 9) || a.id.localeCompare(b.id))

  const functions: CsfFunctionRoll[] = CSF_FUNCTIONS.map((f) => {
    const subs = subcats.filter((s) => s.func === f.id)
    return {
      ...f, subcats: subs,
      counts: {
        fail: subs.filter((s) => s.status === 'FAIL').length,
        pass: subs.filter((s) => s.status === 'PASS').length,
        notEstablished: subs.filter((s) => s.status === 'NOT_ESTABLISHED').length,
        total: subs.length,
      },
    }
  }).filter((f) => f.subcats.length > 0)

  const clouds = PROVIDER_SEEN
    .map((provider) => ({ provider, scopes: (provider === 'aws' ? inputs.aws.length : inputs.nonAws.filter((s) => s.provider === provider).length) }))
    .filter((c) => c.scopes > 0)

  return {
    functions, subcats,
    mappedSubcats: subcats.length, catalogSize: inputs.catalogSize,
    // what a scan actually reached: a subcategory with a verdict or a finding behind it
    // (the mapped count read as "assessed" with no scan at all, CSF-4)
    assessedSubcats: subcats.filter((s) => s.status !== 'NOT_ESTABLISHED' || s.findings.length > 0).length,
    clouds, totals: { fail: totFail, pass: totPass, notEstablished: totNE, findings: totFindings },
    unread: inputs.unread,
    unscanned: inputs.unscanned ?? [],
  }
}

/** The worst status among a set, for a function/category rollup colour. */
export function rollupStatus(subs: CsfSubcategory[]): CsfStatus {
  return rollup(subs.map((s) => s.status))
}
