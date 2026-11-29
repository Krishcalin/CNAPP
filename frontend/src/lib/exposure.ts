/**
 * exposure — a risk dashboard as a list of the resources its findings name, laid out like
 * Cloud Assets. Written for External Exposure; AI Security uses it too.
 *
 * The finding catalog has one entry per check (per account in the organization view), each
 * naming the resources it fired on. This turns those entries round: one row per resource,
 * carrying the findings that name it. It classifies nothing. A resource is only what a
 * finding names, so its type is not known here and is not guessed.
 */
import type { FindingCatalogEntry } from '../api/types'
import { found } from './evidence'
import { resourceOnPath, type PathIndex } from './onpath'

export const SEV_ORDER = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const
const RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }
export const sevRank = (s: string): number => RANK[(s || '').toUpperCase()] ?? 9

/** The key the finding-detail panel opens on (the same check exists once per account). */
export const findingKey = (e: FindingCatalogEntry): string =>
  e.account ? `${e.account}::${e.check_id}` : e.check_id

export interface ExposedResource {
  /** account + name: the same name in two accounts is two resources */
  key: string
  name: string
  /** '' when the entry does not say (a single-account read) */
  account: string
  /** the findings that name this resource, worst first */
  findings: FindingCatalogEntry[]
  worst: string
}

export interface Exposure {
  resources: ExposedResource[]
  /** findings that name no resource: shown as findings, never dropped */
  unnamed: FindingCatalogEntry[]
  /** affected resources the entries count but do not list */
  unlisted: number
}

export function exposedResources(rows: FindingCatalogEntry[]): Exposure {
  const by = new Map<string, ExposedResource>()
  const unnamed: FindingCatalogEntry[] = []
  let unlisted = 0
  for (const e of rows) {
    const names = [...new Set((e.affected ?? []).filter(Boolean))]
    unlisted += found(e).unlisted || 0
    if (!names.length) { unnamed.push(e); continue }
    for (const name of names) {
      const account = e.account ?? ''
      const key = `${account}::${name}`
      const r = by.get(key) ?? { key, name, account, findings: [], worst: '' }
      r.findings.push(e)
      by.set(key, r)
    }
  }
  const resources = [...by.values()].map((r) => {
    const findings = [...r.findings].sort((a, b) =>
      sevRank(a.severity) - sevRank(b.severity) || a.check_id.localeCompare(b.check_id))
    return { ...r, findings, worst: findings[0].severity }
  })
  return { resources: sortResources(resources), unnamed, unlisted }
}

function sortResources(rs: ExposedResource[]): ExposedResource[] {
  return [...rs].sort((a, b) => sevRank(a.worst) - sevRank(b.worst)
    || b.findings.length - a.findings.length
    || a.name.localeCompare(b.name) || a.account.localeCompare(b.account))
}

/** What the scan recorded on this resource for one finding; '' when it recorded nothing. */
export function evidenceOn(e: FindingCatalogEntry, name: string): string {
  return found(e).rows.find((r) => r.resource === name)?.message ?? ''
}

/** How many resources have each severity as their worst (each resource counted once). */
export function worstCounts(rs: ExposedResource[]): Record<string, number> {
  const c: Record<string, number> = {}
  for (const r of rs) c[r.worst] = (c[r.worst] ?? 0) + 1
  return c
}

export interface CheckRow { check_id: string; severity: string; resources: number }

/** Resources per check, worst first; a resource named by two checks counts under both. */
export function byCheck(rs: ExposedResource[]): CheckRow[] {
  const rows = new Map<string, CheckRow>()
  for (const r of rs) {
    for (const id of new Set(r.findings.map((f) => f.check_id))) {
      const sev = r.findings.filter((f) => f.check_id === id)[0].severity
      const row = rows.get(id) ?? { check_id: id, severity: sev, resources: 0 }
      row.resources += 1
      if (sevRank(sev) < sevRank(row.severity)) row.severity = sev
      rows.set(id, row)
    }
  }
  return [...rows.values()].sort((a, b) => sevRank(a.severity) - sevRank(b.severity)
    || b.resources - a.resources || a.check_id.localeCompare(b.check_id))
}

export interface ExposureFilters {
  q: string
  /** a resource's WORST severity */
  sev: string | null
  check: string | null
  /** only resources that are a node of an attack path one of their findings drives */
  onPath: boolean
}
export const NO_FILTERS: ExposureFilters = { q: '', sev: null, check: null, onPath: false }

/** A resource is on an attack path when a finding on it drives a path of ITS account and
 *  it is one of that path's nodes (lib/onpath). It was "any finding whose check id drives
 *  any path held", which in the organization view let another account's path mark it
 *  (adversarial review 2026-11-22, C-15). */
export const onAttackPath = (r: ExposedResource, paths: PathIndex): boolean =>
  resourceOnPath(paths, r).state === 'node'

export function filterResources(
  rs: ExposedResource[], f: ExposureFilters, pathChecks: PathIndex,
): ExposedResource[] {
  const q = f.q.trim().toLowerCase()
  return rs.filter((r) => {
    if (q && !`${r.name} ${r.account} ${r.findings.map((x) => x.check_id).join(' ')}`.toLowerCase().includes(q)) return false
    if (f.sev && r.worst !== f.sev) return false
    if (f.check && !r.findings.some((x) => x.check_id === f.check)) return false
    if (f.onPath && !onAttackPath(r, pathChecks)) return false
    return true
  })
}

export const filtersActive = (f: ExposureFilters): boolean =>
  Boolean(f.q.trim() || f.sev || f.check || f.onPath)
