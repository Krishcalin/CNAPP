/**
 * aspm.ts — how the ASPM screen reads the hub's code -> image -> workload view (P1.8 / P1.10).
 *
 * The hub decides every fact (engine/cnapp_aspm); this module decides only how a fact
 * reads, and it keeps the product's rules while doing so:
 *
 *  * A tier carries its BASIS. "Running on an attack path" from a verified attestation and
 *    the same tier from an unsigned claim are different statements, and the basis travels
 *    with every tier the screen shows.
 *  * Unknown is never "not running". It ranks above "built, not seen running", and the
 *    screen says so where the tiers are counted.
 *  * A withheld figure shows its REASON in place of the number, never an em-dash and never
 *    a blank: a dash reads as zero. `kraValue` and `days` return the reason text.
 *  * NOT_ESTABLISHED is its own column. `kraCells` answers three questions, one per
 *    verdict, so no caller can fold an unknown into "met" or "not met".
 */
import type { AspmFinding, AspmTier, KraMetricView } from '../api/types'

export const TIER_ORDER: AspmTier[] = ['running_on_path', 'running', 'unknown', 'built_not_seen_running']

export const TIER_LABEL: Record<AspmTier, string> = {
  running_on_path: 'Running on an attack path',
  running: 'Running',
  unknown: 'Provenance unknown',
  built_not_seen_running: 'Built, not seen running',
}

export const TIER_TONE: Record<AspmTier, { fg: string; bg: string }> = {
  running_on_path: { fg: 'var(--crit)', bg: 'var(--critbg)' },
  running: { fg: 'var(--high)', bg: 'var(--highbg)' },
  unknown: { fg: 'var(--med)', bg: 'var(--panel2)' },
  built_not_seen_running: { fg: 'var(--low)', bg: 'var(--lowbg)' },
}

/** What a tier means, said once beside the counts. */
export const TIER_MEANING =
  'A finding is traced in steps: from the commit that a pipeline scanned, to a build attestation that '
  + 'names that commit, to an image digest, to the workloads that the latest scan saw running it. '
  + 'Unknown ranks above "built, not seen running", because a finding that could not be traced may be running.'

export type Basis = 'verified' | 'unverified' | 'none'

/** The evidence a finding's tier rests on. */
export function basis(f: Pick<AspmFinding, 'verified'>): Basis {
  return f.verified === true ? 'verified' : f.verified === false ? 'unverified' : 'none'
}

export const BASIS_LABEL: Record<Basis, string> = {
  verified: 'verified attestation',
  unverified: 'UNVERIFIED attestation',
  none: 'no attestation joined',
}

/** Rank order, as the hub ranks: open first, then tier, then severity, then score. */
const SEV_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }
export function rankKey(f: AspmFinding): (number | string)[] {
  return [f.status === 'open' ? 0 : 1, TIER_ORDER.indexOf(f.tier),
    SEV_RANK[f.severity ?? ''] ?? 9, -(f.priority_score ?? 0), f.key]
}

export interface AspmFilter { tier?: AspmTier | null; repo?: string | null; severity?: string | null; openOnly?: boolean }

/** Filter WITHOUT reordering: the hub's rank is the order. */
export function filterFindings(rows: AspmFinding[], q: AspmFilter): AspmFinding[] {
  return rows.filter((f) => {
    if (q.openOnly && f.status !== 'open') return false
    if (q.tier && f.tier !== q.tier) return false
    if (q.severity && f.severity !== q.severity) return false
    if (q.repo) {
      const repos = f.repos.length ? f.repos : [NO_REPO]
      if (!repos.includes(q.repo)) return false
    }
    return true
  })
}

export const NO_REPO = '(no repository recorded)'

/** A number of days, or the reason there is none. */
export function days(v: number | null | undefined, reason: string): string {
  return typeof v === 'number' && Number.isFinite(v) ? `${v.toFixed(1)} d` : reason
}

/** A KRA's value as text: the number in its unit, or "not established: <reason>". */
export function kraValue(m: KraMetricView): string {
  if (m.value === null || m.value === undefined) {
    return `not established: ${m.reason || 'no value could be computed'}`
  }
  return m.unit === 'percent' ? `${m.value.toFixed(1)}%` : String(m.value)
}

/** One answer per verdict column. Exactly one of the three is set. */
export function kraCells(m: KraMetricView): { met: boolean; notMet: boolean; notEstablished: string | null } {
  return {
    met: m.verdict === 'MET',
    notMet: m.verdict === 'NOT_MET',
    notEstablished: m.verdict === 'NOT_ESTABLISHED' ? (m.reason || m.population?.described || 'not established') : null,
  }
}

/** The short form of a digest or commit, for a chip (the full value goes in the title). */
export function short(v: string, n = 12): string {
  const s = v.startsWith('sha256:') ? v.slice(7) : v
  return s.length > n ? `${s.slice(0, n)}…` : s
}
