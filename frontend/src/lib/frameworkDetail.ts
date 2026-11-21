/**
 * frameworkDetail — what a custom framework's scorecard means, control by control.
 *
 * The hub scores a framework (engine/aws_customframework.evaluate) and returns counts and
 * the failing controls. This joins that verdict to the framework's definition and to the
 * finding catalog, so the page can show for each control its status, the checks behind it,
 * the resources that fail it and how to fix them, and across the framework: the severity of
 * what fails, the fixes that clear the most controls, the resources that fail the most
 * checks, and the published standards the same failures count against.
 *
 * Nothing here re-scores a control. A control's status is the hub's:
 *
 *   failed         a check it maps to is failing
 *   passed         it maps to checks, none failing, at least one assessed
 *   not_evaluated  it maps to checks and none of them was assessed: not a pass
 *   unmapped       it maps to nothing, so nothing tests it: not a pass
 */
import type {
  CustomFramework, CustomFrameworkScorecard, FindingCatalogEntry,
} from '../api/types'

export type ControlStatus = 'failed' | 'passed' | 'not_evaluated' | 'unmapped'

const SEV = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const
const sevRank = (s: string): number => { const i = SEV.indexOf(s as typeof SEV[number]); return i < 0 ? SEV.length : i }
const STATUS_RANK: Record<ControlStatus, number> = { failed: 0, not_evaluated: 1, unmapped: 2, passed: 3 }

export interface CheckRef {
  /** a check id, or CONTROL-<id> for a saved custom control */
  id: string
  failing: boolean
  /** the catalog entry (or entries, across accounts) behind a failing check */
  entries: FindingCatalogEntry[]
  severity: string
  /** distinct resources failing it, summed over accounts */
  resources: number
}

export interface ControlRow {
  id: string
  title: string
  requirement: string
  status: ControlStatus
  checks: CheckRef[]
  failing: CheckRef[]
  /** the worst severity among its failing checks; '' when none fails */
  severity: string
  resources: number
}

/** The check ids a control is judged by, as the engine reads them. */
export function effectiveCheckIds(c: { check_ids: string[]; control_ids: string[] }): string[] {
  return [...new Set([...(c.check_ids ?? []), ...(c.control_ids ?? []).map((x) => `CONTROL-${x}`)])]
}

export function controlRows(def: CustomFramework, card: CustomFrameworkScorecard | undefined,
                            catalog: FindingCatalogEntry[]): ControlRow[] {
  const failed = new Map((card?.failed_detail ?? []).map((f) => [f.id, new Set(f.failing)]))
  const notEvaluated = new Set(card?.not_evaluated_controls ?? [])
  const byCheck = new Map<string, FindingCatalogEntry[]>()
  for (const e of catalog) {
    if (e.status !== 'FAIL' && e.status !== 'WARN') continue
    byCheck.set(e.check_id, [...(byCheck.get(e.check_id) ?? []), e])
  }
  const rows = def.controls.map((c): ControlRow => {
    const ids = effectiveCheckIds(c)
    const hits = failed.get(c.id) ?? new Set<string>()
    const checks = ids.map((id): CheckRef => {
      const entries = hits.has(id) ? (byCheck.get(id) ?? []) : []
      return {
        id, failing: hits.has(id), entries,
        severity: entries.map((e) => e.severity).sort((a, b) => sevRank(a) - sevRank(b))[0] ?? '',
        resources: entries.reduce((n, e) => n + (e.distinct ?? 0), 0),
      }
    })
    const failing = checks.filter((k) => k.failing)
    const status: ControlStatus = !card ? (ids.length ? 'not_evaluated' : 'unmapped')
      : failing.length ? 'failed'
      : ids.length === 0 ? 'unmapped'
      : notEvaluated.has(c.id) ? 'not_evaluated' : 'passed'
    return {
      id: c.id, title: c.title || c.id, requirement: c.requirement ?? '', status, checks, failing,
      severity: failing.map((k) => k.severity).filter(Boolean).sort((a, b) => sevRank(a) - sevRank(b))[0] ?? '',
      resources: failing.reduce((n, k) => n + k.resources, 0),
    }
  })
  return rows.sort((a, b) => STATUS_RANK[a.status] - STATUS_RANK[b.status]
    || sevRank(a.severity) - sevRank(b.severity) || a.id.localeCompare(b.id, undefined, { numeric: true }))
}

export interface Posture {
  total: number
  passed: number
  failed: number
  notEvaluated: number
  unmapped: number
  /** passed / (passed + failed); null when nothing was assessed */
  passRate: number | null
  /** the share of controls that map to at least one check; null for an empty framework */
  automatedPct: number | null
}

export function posture(rows: ControlRow[]): Posture {
  const n = (s: ControlStatus) => rows.filter((r) => r.status === s).length
  const passed = n('passed'), failed = n('failed')
  const assessed = passed + failed
  return {
    total: rows.length, passed, failed, notEvaluated: n('not_evaluated'), unmapped: n('unmapped'),
    passRate: assessed ? Math.round((1000 * passed) / assessed) / 10 : null,
    automatedPct: rows.length ? Math.round((100 * (rows.length - n('unmapped'))) / rows.length) : null,
  }
}

/** How many distinct failing checks sit at each severity. */
export function severityMix(rows: ControlRow[]): Record<string, number> {
  const seen = new Map<string, string>()
  for (const r of rows) for (const k of r.failing) seen.set(k.id, k.severity || 'UNRATED')
  const out: Record<string, number> = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNRATED: 0 }
  for (const s of seen.values()) out[s in out ? s : 'UNRATED'] += 1
  return out
}

export interface QuickWin {
  check: CheckRef
  /** failing controls this check is one of the reasons for */
  controls: string[]
  /** of those, the controls that pass once this check alone is fixed */
  clears: string[]
}

/**
 * The failing checks ranked by what fixing each one buys: controls it clears outright
 * first, then controls it contributes to, then severity. "Fix these to move the number."
 */
export function quickWins(rows: ControlRow[]): QuickWin[] {
  const wins = new Map<string, QuickWin>()
  for (const r of rows) {
    for (const k of r.failing) {
      const w = wins.get(k.id) ?? { check: k, controls: [], clears: [] }
      w.controls.push(r.id)
      if (r.failing.length === 1) w.clears.push(r.id)
      wins.set(k.id, w)
    }
  }
  return [...wins.values()].sort((a, b) => b.clears.length - a.clears.length
    || b.controls.length - a.controls.length
    || sevRank(a.check.severity) - sevRank(b.check.severity) || a.check.id.localeCompare(b.check.id))
}

export interface ResourceRow { resource: string; account: string; checks: string[] }

/** The resources that fail the most of the framework's checks, worst first. */
export function topResources(rows: ControlRow[]): ResourceRow[] {
  const by = new Map<string, ResourceRow>()
  const done = new Set<string>()
  for (const r of rows) {
    for (const k of r.failing) {
      if (done.has(k.id)) continue
      done.add(k.id)
      for (const e of k.entries) {
        const names = new Set([...(e.evidence ?? []).map((x) => x.resource), ...(e.affected ?? [])])
        for (const resource of names) {
          if (!resource) continue
          const key = `${e.account ?? ''}|${resource}`
          const row = by.get(key) ?? { resource, account: e.account ?? '', checks: [] }
          if (!row.checks.includes(k.id)) row.checks.push(k.id)
          by.set(key, row)
        }
      }
    }
  }
  return [...by.values()].sort((a, b) => b.checks.length - a.checks.length
    || a.resource.localeCompare(b.resource) || a.account.localeCompare(b.account))
}

/** Published standards the framework's failing checks also count against. */
export function relatedStandards(rows: ControlRow[]): { framework: string; controls: string[] }[] {
  const by = new Map<string, Set<string>>()
  for (const r of rows) {
    for (const k of r.failing) {
      for (const e of k.entries) {
        for (const [fw, ctrl] of Object.entries(e.compliance ?? {})) {
          if (!ctrl) continue
          by.set(fw, (by.get(fw) ?? new Set()).add(String(ctrl)))
        }
      }
    }
  }
  return [...by.entries()]
    .map(([framework, s]) => ({ framework, controls: [...s].sort((a, b) => a.localeCompare(b, undefined, { numeric: true })) }))
    .sort((a, b) => a.framework.localeCompare(b.framework))
}

export const STATUS_LABEL: Record<ControlStatus, string> = {
  failed: 'Failing', passed: 'Passing', not_evaluated: 'Not evaluated', unmapped: 'Not mapped',
}

export const STATUS_MEANING: Record<ControlStatus, string> = {
  failed: 'A check this control maps to is failing.',
  passed: 'Its checks were assessed and none is failing.',
  not_evaluated: 'None of its checks was assessed in this scope (not run, denied, or not applicable), so it is neither passed nor failed.',
  unmapped: 'It maps to no check, so nothing tests it. It needs a check or manual evidence.',
}

/** The auditor's export: one row per control, with its evidence in words. */
export function controlsCsvRows(def: CustomFramework, rows: ControlRow[], scopeLabel: string): unknown[][] {
  const head = ['framework', 'version', 'scope', 'control', 'title', 'requirement', 'status',
                'mapped_checks', 'failing_checks', 'worst_severity', 'failing_resources']
  return [head, ...rows.map((r) => [
    def.name, def.version ?? '', scopeLabel, r.id, r.title, r.requirement, STATUS_LABEL[r.status],
    r.checks.map((k) => k.id).join(' '), r.failing.map((k) => k.id).join(' '), r.severity, r.resources,
  ])]
}
