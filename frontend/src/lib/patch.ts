// Patch Management domain — missing OS/software patches across SSM-managed EC2
// instances (AWS Systems Manager Patch Manager compliance).
//
// The base records (managed instances + each one's missing patches) are the single
// source of truth. Every KPI, the severity×age heatmap, the by-environment bars, the
// per-OS tabs and the per-instance cards are DERIVED here by `summarize`, so the
// bundled sample fixture and a live hub response aggregate to byte-identical screens
// — the same sample==live discipline as lib/blast.ts and lib/dspm.ts.

export const PATCH_SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const
export type PatchSeverity = (typeof PATCH_SEVERITIES)[number]

// SSM Patch Manager compliance state for one managed instance.
//   COMPLIANT      — baseline satisfied, nothing missing
//   NON_COMPLIANT  — one or more approved patches missing
//   SCAN_FAILED    — SSM could not assess it (agent unreachable, scan errored)
//   UNMANAGED      — no SSM agent / not a managed node, state unknown
export type PatchState = 'COMPLIANT' | 'NON_COMPLIANT' | 'SCAN_FAILED' | 'UNMANAGED'

export interface MissingPatch {
  id: string               // KB / advisory id (e.g. "KB5034441", "ALAS2-2026-2187")
  title: string
  severity: PatchSeverity
  classification: string   // SSM PatchClassification: Security | Critical | Bugfix | …
  released_epoch: number   // when the vendor released the patch
  cve?: string | null
}

export interface PatchInstance {
  id: string               // instance id (i-…)
  name: string             // Name tag
  account: string          // 12-digit account id
  environment: string      // environment tag (Production, Staging, Development, …)
  os_family: string        // Amazon Linux 2 | Ubuntu 22.04 | Windows Server 2022 | …
  patch_group: string      // SSM Patch Group tag
  state: PatchState
  last_scan_epoch: number | null
  reboot_pending: boolean
  note?: string | null     // why a scan failed / why unmanaged, when relevant
  missing: MissingPatch[]
  // The org view stamps each instance with ITS account's scan time, so a patch's age is
  // measured against the scan that reported it and not against the newest account's.
  as_of_epoch?: number
}

/** The Patch Manager reads a scan could not make (the hub's `gap`). */
export interface PatchGap { reason: string; missing_actions: string[]; regions: string[] }

export interface PatchDataset {
  as_of_epoch: number      // the scan's reference "now" — age is measured against this,
                           // NOT Date.now(), so the demo and the tests are deterministic
  instances: PatchInstance[]
  // false: the scan read no patch state, and `reason` says why. Zero instances is then
  // NOT a patched fleet. true with zero instances is a stated zero.
  collected?: boolean
  reason?: string | null
  // beside collected data: some regions were not read. Alone: nothing was read.
  gap?: PatchGap | null
  // organization view only: the active AWS accounts the merged list does not cover
  accounts_collected?: number
  accounts_without_scan?: string[]
  accounts_without_scan_total?: number
  accounts_not_collected?: { account: string; reason: string; gap?: PatchGap }[]
  accounts_not_collected_total?: number
  accounts_partial?: { account: string; gap: PatchGap }[]
  accounts_partial_total?: number
}

// ── was patch state collected at all? ─────────────────────────────────────────
export interface PatchCollection {
  /** 'collected': the data is whole. 'partial': data, with regions not read.
   *  'not_collected': no data; the dashboard must not be drawn. */
  state: 'collected' | 'partial' | 'not_collected'
  reason: string | null
  missingActions: string[]
  regions: string[]
}

/**
 * Whether the hub's answer is patch DATA or a statement that there is none.
 *
 * A hub that says nothing either way (an older one, which answered an empty fleet for a
 * scan that never read Patch Manager) is read as data only when it lists an instance:
 * an empty list with no `collected: true` beside it establishes nothing.
 */
export function patchCollection(ds: PatchDataset): PatchCollection {
  const gap = ds.gap ?? null
  const collected = ds.collected ?? ds.instances.length > 0
  if (!collected) {
    return {
      state: 'not_collected',
      reason: ds.reason ?? gap?.reason
        ?? 'The hub did not say whether this scan collected patch compliance, and it lists no instance. Nothing here is patched and nothing is missing.',
      missingActions: gap?.missing_actions ?? [], regions: gap?.regions ?? [],
    }
  }
  if (gap) return { state: 'partial', reason: gap.reason, missingActions: gap.missing_actions ?? [], regions: gap.regions ?? [] }
  return { state: 'collected', reason: null, missingActions: [], regions: [] }
}

const nAccounts = (n: number) => `${n} active AWS account${n === 1 ? '' : 's'}`

/**
 * What the organization view does not cover, one sentence per kind of gap. Empty when the
 * hub declared none. Each count is the wire's `_total`, so a cut list still counts right.
 */
export function orgPatchCoverage(ds: PatchDataset): string[] {
  const out: string[] = []
  const unscanned = ds.accounts_without_scan_total ?? ds.accounts_without_scan?.length ?? 0
  const notCollected = ds.accounts_not_collected_total ?? ds.accounts_not_collected?.length ?? 0
  const partial = ds.accounts_partial_total ?? ds.accounts_partial?.length ?? 0
  if (unscanned > 0) out.push(`${nAccounts(unscanned)} ${unscanned === 1 ? 'has' : 'have'} no completed scan and ${unscanned === 1 ? 'is' : 'are'} not in these figures.`)
  if (notCollected > 0) out.push(`${nAccounts(notCollected)} ${notCollected === 1 ? 'was' : 'were'} scanned without patch compliance being collected and ${notCollected === 1 ? 'is' : 'are'} not in these figures.`)
  if (partial > 0) {
    const regions = [...new Set((ds.accounts_partial ?? []).flatMap((a) => a.gap?.regions ?? []))].sort()
    out.push(`${nAccounts(partial)} ${partial === 1 ? 'was' : 'were'} read in part${regions.length ? `: ${regions.join(', ')} not read` : ''}. Instances there are missing from these figures.`)
  }
  return out
}

// ── age buckets (columns of the heatmap), mirroring days-since-release ─────────
export interface AgeBucket { key: string; label: string; max: number }
export const AGE_BUCKETS: AgeBucket[] = [
  { key: 'le30', label: '≤30', max: 30 },
  { key: 'd31_60', label: '31–60', max: 60 },
  { key: 'd61_90', label: '61–90', max: 90 },
  { key: 'd91_180', label: '91–180', max: 180 },
  { key: 'd181_365', label: '181–365', max: 365 },
  { key: 'gt365', label: '>365', max: Infinity },
]

export function ageDays(releasedEpoch: number, asOf: number): number {
  return Math.max(0, Math.floor((asOf - releasedEpoch) / 86400))
}
export function ageBucketKey(days: number): string {
  for (const b of AGE_BUCKETS) if (days <= b.max) return b.key
  return AGE_BUCKETS[AGE_BUCKETS.length - 1].key
}

// SAP-style backlog heat for a cell count: empty, a warning band, or hot. The cell
// always shows its number too, so colour is never the sole carrier of the value.
export type HeatLevel = 'none' | 'warn' | 'hot'
export function heatLevel(count: number): HeatLevel {
  if (count <= 0) return 'none'
  if (count <= 10) return 'warn'
  return 'hot'
}

// ── severity tallies ──────────────────────────────────────────────────────────
export type SevCount = Record<PatchSeverity, number>
export const zeroSev = (): SevCount => ({ CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0 })
export const sevTotal = (c: SevCount): number => c.CRITICAL + c.HIGH + c.MEDIUM + c.LOW

export interface InstanceCard {
  instance: PatchInstance
  counts: SevCount
  total: number
  oldestAgeDays: number | null
  // The oldest missing patch OF EACH SEVERITY, null when the instance misses none of it
  // (or when ages are withheld). A row for Critical must not print the age of a Low.
  oldestBySeverity: Record<PatchSeverity, number | null>
  avgAgeDays: number | null
  // true when the instance has missing patches but no scan time to measure them against
  agesWithheld: boolean
}

/** The oldest age among several severities of one card (the "Other (med / low)" row). */
export function oldestAmong(c: InstanceCard, sevs: readonly PatchSeverity[]): number | null {
  const xs = sevs.map((s) => c.oldestBySeverity[s]).filter((x): x is number => x != null)
  return xs.length ? Math.max(...xs) : null
}

/** Why an age is not shown, for the places that would otherwise print one. */
export const AGE_WITHHELD = 'age not shown: the hub sent no scan time to measure it against'

export interface PatchSummary {
  asOf: number
  totals: SevCount
  totalMissing: number
  // matrix[severity][ageBucketKey] = number of missing patches in that cell
  matrix: Record<PatchSeverity, Record<string, number>>
  byEnvironment: { environment: string; count: number }[]
  osFamilies: { os_family: string; instances: number; missing: number }[]
  cards: InstanceCard[]
  // missing patches left out of the age matrix because their scan time is unknown
  unaged: number
  instanceCount: number
  // instances Patch Manager manages: every state but UNMANAGED
  managedCount: number
  compliant: number
  nonCompliant: number
  scanFailed: number
  unmanaged: number
}

// Environments are ordered prod→dev so the bar chart reads most-to-least critical;
// anything unrecognised sorts after the known set, alphabetically.
const ENV_ORDER = ['Production', 'Pre-Production', 'Staging', 'QA', 'Acceptance', 'Development', 'Sandbox', 'Test']
function envRank(env: string): number {
  const i = ENV_ORDER.indexOf(env)
  return i < 0 ? ENV_ORDER.length : i
}

/** Derive the whole dashboard from the base instance+patch records. Pure. */
export function summarize(ds: PatchDataset): PatchSummary {
  const totals = zeroSev()
  const matrix: Record<PatchSeverity, Record<string, number>> = {
    CRITICAL: {}, HIGH: {}, MEDIUM: {}, LOW: {},
  }
  for (const s of PATCH_SEVERITIES) for (const b of AGE_BUCKETS) matrix[s][b.key] = 0

  const envMap = new Map<string, number>()
  const osMap = new Map<string, { instances: number; missing: number }>()
  const cards: InstanceCard[] = []
  let compliant = 0, nonCompliant = 0, scanFailed = 0, unmanaged = 0, unaged = 0

  for (const inst of ds.instances) {
    const counts = zeroSev()
    const oldestBySeverity: Record<PatchSeverity, number | null> = { CRITICAL: null, HIGH: null, MEDIUM: null, LOW: null }
    // An instance's own scan time wins (the org view); 0 means none was sent, and an age
    // measured against 0 is always 0 days: every patch would land in "<=30".
    const asOf = inst.as_of_epoch || ds.as_of_epoch || 0
    let oldest = 0, ageSum = 0, n = 0
    for (const p of inst.missing) {
      counts[p.severity]++
      totals[p.severity]++
      envMap.set(inst.environment, (envMap.get(inst.environment) ?? 0) + 1)
      if (!asOf) { unaged++; continue }
      const days = ageDays(p.released_epoch, asOf)
      matrix[p.severity][ageBucketKey(days)]++
      oldestBySeverity[p.severity] = Math.max(oldestBySeverity[p.severity] ?? 0, days)
      oldest = Math.max(oldest, days); ageSum += days; n++
    }
    const os = osMap.get(inst.os_family) ?? { instances: 0, missing: 0 }
    os.instances++; os.missing += inst.missing.length
    osMap.set(inst.os_family, os)

    switch (inst.state) {
      case 'COMPLIANT': compliant++; break
      case 'NON_COMPLIANT': nonCompliant++; break
      case 'SCAN_FAILED': scanFailed++; break
      case 'UNMANAGED': unmanaged++; break
    }
    cards.push({
      instance: inst, counts, total: sevTotal(counts),
      oldestAgeDays: n ? oldest : null, oldestBySeverity,
      avgAgeDays: n ? Math.round(ageSum / n) : null,
      agesWithheld: inst.missing.length > 0 && !asOf,
    })
  }

  const byEnvironment = [...envMap]
    .map(([environment, count]) => ({ environment, count }))
    .sort((a, b) => envRank(a.environment) - envRank(b.environment) || a.environment.localeCompare(b.environment))

  const osFamilies = [...osMap]
    .map(([os_family, v]) => ({ os_family, instances: v.instances, missing: v.missing }))
    .sort((a, b) => b.missing - a.missing || a.os_family.localeCompare(b.os_family))

  // worst instance first: most criticals, then highs, then total backlog, then name
  cards.sort((a, b) =>
    b.counts.CRITICAL - a.counts.CRITICAL ||
    b.counts.HIGH - a.counts.HIGH ||
    b.total - a.total ||
    a.instance.name.localeCompare(b.instance.name))

  return {
    asOf: ds.as_of_epoch, totals, totalMissing: sevTotal(totals),
    matrix, byEnvironment, osFamilies, cards, unaged,
    instanceCount: ds.instances.length,
    managedCount: ds.instances.length - unmanaged,
    compliant, nonCompliant, scanFailed, unmanaged,
  }
}
