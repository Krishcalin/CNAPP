import type { FindingCatalogEntry } from '../api/types'

/** One affected resource and what the scan found on it. */
export interface FoundRow {
  /** '' for an account-level finding, which names no resource */
  resource: string
  /** FAIL or WARN; '' when the entry carries no evidence for this resource */
  status: string
  /** what the scan saw on this resource; '' when it was not recorded */
  message: string
  /** further results on the same resource whose message is not shown */
  more: number
}

export interface Found {
  rows: FoundRow[]
  /** affected resources the entry does not list at all (its lists stop at 25) */
  unlisted: number
  /** why the rows carry no message, when they do not; '' otherwise */
  reason: string
}

export const NO_EVIDENCE_REASON =
  'This entry lists only the affected resources. What was found on each resource is recorded only by scans that ran after the per-resource detail was added. It is not recorded for policy, control and coverage entries.'

/**
 * What the scan found on each resource of a finding, for the remediation team.
 *
 * The risk and the steps of a finding are the same text for every estate. The message is
 * the part about this one: the open port, the policy statement, the missing setting. An
 * entry with no evidence (an older scan, or a synthetic overlay entry) still lists its
 * resources, and says why there is nothing beside them rather than showing a blank.
 */
export function found(e: Pick<FindingCatalogEntry, 'affected' | 'distinct' | 'evidence'>): Found {
  const evidence = e.evidence ?? []
  const said = new Map(evidence.map((x) => [x.resource, x]))
  const rows: FoundRow[] = evidence.map((x) => ({
    resource: x.resource, status: x.status, message: x.message, more: x.more ?? 0,
  }))
  for (const r of e.affected) {
    if (!said.has(r)) rows.push({ resource: r, status: '', message: '', more: 0 })
  }
  const named = rows.filter((r) => r.resource !== '').length
  return {
    rows,
    unlisted: Math.max(0, e.distinct - named),
    reason: rows.length > 0 && rows.every((r) => !r.message) ? NO_EVIDENCE_REASON : '',
  }
}

/** The text a search box matches a finding's evidence on. */
export function evidenceText(e: Pick<FindingCatalogEntry, 'evidence'>): string {
  return (e.evidence ?? []).map((x) => x.message).join(' ')
}
