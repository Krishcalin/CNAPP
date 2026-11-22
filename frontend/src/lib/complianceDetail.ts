/**
 * complianceDetail — a framework's failing controls, each with the findings that fail it,
 * said in full: what the finding is, what kind of finding it is, which cloud it is in, and
 * which resources it was found on.
 *
 * The page used to list one line per catalog entry. In the organization view the catalog
 * holds one entry per account, so a control failed by one check in four accounts showed the
 * same sentence four times, with no account and no resource on any of them. Here the entries
 * of one check are one finding, and the accounts and resources are listed under it.
 *
 * Nothing is classified here that the catalog does not already say: the kind of finding is
 * the Findings screen's own source tab (lib/findingsView), and the cloud is the entry's.
 */
import type {
  AccountCompliance, ComplianceFramework, ComplianceScorecard, ControlProvenance, FindingCatalogEntry,
} from '../api/types'
import { assessedControls, mergeScorecard } from './crosswalk'
import { found } from './evidence'
import { sourceOf, sevRank, SEV_ORDER, type Source } from './findingsView'
import { PROVIDER_LABEL, type Provider } from './scopes'

export type FindingType = Exclude<Source, 'all'>
export const TYPE_ORDER: FindingType[] = ['misconfig', 'vuln', 'data', 'code']
export const TYPE_LABEL: Record<FindingType, string> = {
  misconfig: 'Misconfiguration', vuln: 'Vulnerability', data: 'Data risk', code: 'Code weakness',
}
export const TYPE_MEANING: Record<FindingType, string> = {
  misconfig: 'A setting on a cloud resource or account that is not what the control requires.',
  vuln: 'A known software vulnerability or threat on a workload, found by matching what it runs.',
  data: 'Sensitive data that is exposed, unprotected or shared beyond its account.',
  code: 'A weakness found in source code or infrastructure-as-code by a code scanner.',
}

/** "12/30 assessed · 4 failing · 18 not evaluated": the denominator is what was assessed,
 *  and the controls nobody could evaluate are named rather than folded into either side. */
export function controlsLine(card: ComplianceFramework): string {
  const ne = card.controls_not_evaluated ?? 0
  return `${card.controls_passed}/${assessedControls(card)} assessed controls · ${card.controls_failed} failing`
    + (ne ? ` · ${ne} not evaluated` : '')
}

export function mergeAll(list: AccountCompliance[]): AccountCompliance {
  const native: ComplianceScorecard = {}, derived: ComplianceScorecard = {}
  for (const c of list) { mergeScorecard(native, c.native); mergeScorecard(derived, c.derived) }
  return { native, derived, crosswalk_version: list[0]?.crosswalk_version ?? '', min_confidence: list[0]?.min_confidence ?? null }
}

/** The catalog entries that fail one control: tagged with it directly, or, for a
 *  crosswalk-derived framework, tagged with a NIST control the crosswalk maps to it. */
export function drivingFindings(findings: FindingCatalogEntry[], id: string, card: ComplianceFramework, ctrl: string): FindingCatalogEntry[] {
  const failing = findings.filter((f) => f.status === 'FAIL' || f.status === 'WARN')
  if (card.derived) {
    const via = new Set(card.control_provenance?.[ctrl]?.via_nist ?? [])
    return failing.filter((f) => via.has(f.compliance?.['NIST']))
  }
  return failing.filter((f) => f.compliance?.[id] === ctrl)
}

/** The cloud an entry is in. Only the multi-cloud scope routes say; an entry without one
 *  came from an AWS account route, which serves nothing else. */
export function providerOf(e: Pick<FindingCatalogEntry, 'provider'>): string {
  return (e.provider || 'aws').toLowerCase()
}
export const providerLabel = (p: string): string => PROVIDER_LABEL[p as Provider] ?? p

export interface AffectedResource {
  /** the account or scope the resource is in; '' when the entry does not say */
  account: string
  /** '' for an account-level result, which names no resource */
  resource: string
  /** FAIL or WARN; '' when the entry carries no evidence for this resource */
  status: string
  /** what the scan saw on it; '' when that was not recorded */
  message: string
}

/** One finding of a control: a check, with every account and resource it failed on. */
export interface Driver {
  key: string
  check_id: string
  section: string
  /** the worst severity any account's entry carries */
  severity: string
  /** FAIL if any entry failed, else WARN */
  status: string
  type: FindingType
  provider: string
  risk: string
  impact: string
  steps: string[]
  remediation_cmd: string
  /** every framework control this check is tagged with */
  compliance: Record<string, string>
  accounts: string[]
  resources: AffectedResource[]
  /** affected resources the entries count but do not list */
  unlisted: number
  /** why the resources carry no message, when none does; '' otherwise */
  noEvidenceReason: string
  /** total FAIL/WARN results behind this finding */
  count: number
}

/** Entries of one check in one cloud, merged into one finding. `scopeAccount` names the
 *  account for entries that carry none (a single-account read). */
export function groupDrivers(entries: FindingCatalogEntry[], scopeAccount = ''): Driver[] {
  const by = new Map<string, FindingCatalogEntry[]>()
  for (const e of entries) {
    const k = `${providerOf(e)}|${e.check_id}`
    by.set(k, [...(by.get(k) ?? []), e])
  }
  const out: Driver[] = []
  for (const [key, list] of by) {
    const worst = [...list].sort((a, b) => sevRank(a.severity) - sevRank(b.severity))[0]
    // the write-up is the check's, the same text in every account: take the fullest
    const text = [...list].sort((a, b) => (b.risk || '').length - (a.risk || '').length)[0]
    const resources: AffectedResource[] = []
    let unlisted = 0
    let reason = ''
    for (const e of list) {
      const f = found(e)
      const account = e.account || e.scope_uid || scopeAccount
      for (const r of f.rows) resources.push({ account, resource: r.resource, status: r.status, message: r.message })
      unlisted += f.unlisted || 0
      reason ||= f.reason
    }
    resources.sort((a, b) => a.account.localeCompare(b.account) || a.resource.localeCompare(b.resource))
    out.push({
      key, check_id: worst.check_id, section: worst.section, severity: (worst.severity || '').toUpperCase(),
      status: list.some((e) => e.status === 'FAIL') ? 'FAIL' : 'WARN',
      type: sourceOf(worst), provider: providerOf(worst),
      risk: text.risk || '', impact: text.impact || '', steps: text.steps ?? [],
      remediation_cmd: text.remediation_cmd || '', compliance: text.compliance ?? {},
      accounts: [...new Set(list.map((e) => e.account || e.scope_uid || scopeAccount).filter(Boolean))].sort(),
      resources, unlisted,
      noEvidenceReason: resources.some((r) => r.message) ? '' : reason,
      count: list.reduce((n, e) => n + (e.count || 0), 0),
    })
  }
  return out.sort((a, b) => sevRank(a.severity) - sevRank(b.severity) || a.check_id.localeCompare(b.check_id))
}

export interface ControlDetail {
  control: string
  provenance: ControlProvenance | null
  drivers: Driver[]
  /** the worst severity among its findings; '' when it has none listed */
  worst: string
}

/** Every failing control of a framework with its findings, worst control first. */
export function controlDetails(
  id: string, card: ComplianceFramework, findings: FindingCatalogEntry[], scopeAccount = '',
): ControlDetail[] {
  const prov = card.control_provenance ?? {}
  return [...new Set(card.failed_controls)].map((control) => {
    const drivers = groupDrivers(drivingFindings(findings, id, card, control), scopeAccount)
    return { control, provenance: prov[control] ?? null, drivers, worst: drivers[0]?.severity ?? '' }
  }).sort((a, b) => sevRank(a.worst) - sevRank(b.worst)
    || a.control.localeCompare(b.control, undefined, { numeric: true }))
}

export interface DetailSummary {
  controls: number
  /** failing controls no finding in this scope is mapped to */
  controlsWithoutFindings: number
  /** distinct findings (a check in a cloud), however many controls each fails */
  findings: number
  /** distinct named resources, per account */
  resources: number
  /** affected resources the entries count but do not list: not in `resources` */
  unlisted: number
  accounts: number
  bySeverity: Record<string, number>
  byType: Record<FindingType, number>
  byProvider: Record<string, number>
}

export function summarize(controls: ControlDetail[]): DetailSummary {
  const drivers = new Map<string, Driver>()
  for (const c of controls) for (const d of c.drivers) drivers.set(d.key, d)
  const resources = new Set<string>()
  const accounts = new Set<string>()
  const bySeverity: Record<string, number> = {}
  const byType: Record<FindingType, number> = { misconfig: 0, vuln: 0, data: 0, code: 0 }
  const byProvider: Record<string, number> = {}
  let unlisted = 0
  for (const d of drivers.values()) {
    unlisted += d.unlisted
    bySeverity[d.severity] = (bySeverity[d.severity] ?? 0) + 1
    byType[d.type] += 1
    byProvider[d.provider] = (byProvider[d.provider] ?? 0) + 1
    for (const a of d.accounts) accounts.add(a)
    for (const r of d.resources) if (r.resource) resources.add(`${r.account}|${r.resource}`)
  }
  return {
    controls: controls.length,
    controlsWithoutFindings: controls.filter((c) => c.drivers.length === 0).length,
    findings: drivers.size, resources: resources.size, unlisted, accounts: accounts.size,
    bySeverity, byType, byProvider,
  }
}

export interface DetailFilters { q: string; sev: string | null; type: FindingType | null; provider: string | null }
export const NO_FILTERS: DetailFilters = { q: '', sev: null, type: null, provider: null }
export const filtersActive = (f: DetailFilters): boolean =>
  Boolean(f.q.trim() || f.sev || f.type || f.provider)

/** The controls a filter leaves, each with only the findings that match. A control with no
 *  finding listed has nothing to match on, so it is shown only when no filter is set. */
export function filterControls(controls: ControlDetail[], f: DetailFilters): ControlDetail[] {
  if (!filtersActive(f)) return controls
  const q = f.q.trim().toLowerCase()
  const out: ControlDetail[] = []
  for (const c of controls) {
    const ctrlHit = q !== '' && c.control.toLowerCase().includes(q)
    const drivers = c.drivers.filter((d) => {
      if (f.sev && d.severity !== f.sev) return false
      if (f.type && d.type !== f.type) return false
      if (f.provider && d.provider !== f.provider) return false
      if (q && !ctrlHit && !`${d.check_id} ${d.section} ${d.risk} ${d.accounts.join(' ')} ${d.resources.map((r) => `${r.resource} ${r.message}`).join(' ')}`.toLowerCase().includes(q)) return false
      return true
    })
    if (drivers.length) out.push({ ...c, drivers })
  }
  return out
}

export { SEV_ORDER }
