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
}

export interface PatchDataset {
  as_of_epoch: number      // the scan's reference "now" — age is measured against this,
                           // NOT Date.now(), so the demo and the tests are deterministic
  instances: PatchInstance[]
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
  avgAgeDays: number | null
}

export interface PatchSummary {
  asOf: number
  totals: SevCount
  totalMissing: number
  // matrix[severity][ageBucketKey] = number of missing patches in that cell
  matrix: Record<PatchSeverity, Record<string, number>>
  byEnvironment: { environment: string; count: number }[]
  osFamilies: { os_family: string; instances: number; missing: number }[]
  cards: InstanceCard[]
  instanceCount: number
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
  let compliant = 0, nonCompliant = 0, scanFailed = 0, unmanaged = 0

  for (const inst of ds.instances) {
    const counts = zeroSev()
    let oldest = 0, ageSum = 0, n = 0
    for (const p of inst.missing) {
      counts[p.severity]++
      totals[p.severity]++
      const days = ageDays(p.released_epoch, ds.as_of_epoch)
      matrix[p.severity][ageBucketKey(days)]++
      oldest = Math.max(oldest, days); ageSum += days; n++
      envMap.set(inst.environment, (envMap.get(inst.environment) ?? 0) + 1)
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
      oldestAgeDays: n ? oldest : null, avgAgeDays: n ? Math.round(ageSum / n) : null,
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
    matrix, byEnvironment, osFamilies, cards,
    instanceCount: ds.instances.length,
    compliant, nonCompliant, scanFailed, unmanaged,
  }
}
