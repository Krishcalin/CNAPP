/**
 * imageassurance — TypeScript mirror of engine/aws_image_assurance.py (the screen path)
 * and of the hub's image_assurance() row states.
 *
 * The CI gate itself (enforcement mode, break-glass, exit code) lives in Python and runs
 * in the pipeline; the SCREEN needs each image's state and why. There are three states,
 * not two: the gate reads only CVEs INGESTED from an SBOM or scanner document, so an image
 * with no ingested document was never evaluated. That is not a pass. The CVE counts beside
 * an image come from the scan graph (the registry's own scan), which the gate does not
 * read, so an image can carry three criticals there and still have no gate verdict.
 *
 * In sample mode this re-derives the hub's shape from the same base fixtures
 * (registry_images.json + vulns.json + the SBOM fixtures), so what the screen renders
 * matches live. The denied-license rule runs over the image's OWN latest SBOM in both
 * languages; with no SBOM of the image it is not evaluated (`license_evaluated: false`).
 */
import type {
  RegistryImage, IngestedVuln, ImageGatePolicy, ImageAssuranceRow, ImageAssurance,
} from '../api/types'

const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 }

export const DEFAULT_POLICY: ImageGatePolicy = {
  fail_on: 'HIGH', block_kev: true, block_reachable: true, require_fix: false,
  block_license_deny: true, ignore_suppressed: true, enforcement: 'block',
}

const sev = (v: string | null | undefined): number =>
  (typeof v === 'string' ? SEV_RANK[v.toUpperCase()] ?? 0 : 0)

/** A denied-license component of an image's SBOM (a list_license_findings row). */
export interface LicenseDeny { license_spdx?: string | null; name?: string | null }

/** Which of an image's findings violate the policy, as human-readable reasons (mirrors
 *  aws_image_assurance.evaluate). */
export function evaluateImage(policy: ImageGatePolicy, vulns: IngestedVuln[],
                              licenseDenies: LicenseDeny[] = []): string[] {
  const floor = sev(policy.fail_on)
  const out: string[] = []
  for (const v of vulns ?? []) {
    if (policy.ignore_suppressed && v.suppressed) continue
    const hasFix = Boolean(v.fixed_version)
    const fixableOk = hasFix || !policy.require_fix
    const reasons: string[] = []
    if (policy.block_kev && v.kev) reasons.push('KEV')
    if (fixableOk && sev(v.severity) >= floor) reasons.push(`${v.severity || '?'} >= ${policy.fail_on}`)
    if (policy.block_reachable && fixableOk && (v.on_attack_path || v.reachable_from_internet)) reasons.push('reachable')
    if (!reasons.length) continue
    const fx = hasFix ? `fix ${v.fixed_version}` : 'no fix available'
    out.push(`${v.cve || '?'} in ${v.package || '?'} (${reasons.join(', ')}; ${fx})`)
  }
  if (policy.block_license_deny) {
    for (const lf of licenseDenies ?? []) out.push(`denied license ${lf.license_spdx || '?'} in ${lf.name || '?'}`)
  }
  return out
}

export function summarizeImage(policy: ImageGatePolicy, imageRef: string, vulns: IngestedVuln[],
                               licenseDenies: LicenseDeny[] = []): Pick<ImageAssuranceRow,
                                 'image' | 'passed' | 'violation_count' | 'violations'> {
  const violations = evaluateImage(policy, vulns, licenseDenies)
  return { image: imageRef, passed: violations.length === 0,
           violation_count: violations.length, violations }
}

// ── the three states of a row ─────────────────────────────────────────────────
export type ImageState = 'pass' | 'blocked' | 'not_evaluated'

/**
 * A row's state. `evaluated: false` (or a verdict the hub withheld) is NOT a pass. A row
 * from an older hub carries no `evaluated` field and a boolean `passed`; it is read as
 * that hub meant it.
 */
export function imageState(r: Pick<ImageAssuranceRow, 'passed' | 'evaluated'>): ImageState {
  if (r.evaluated === false || r.passed == null) return 'not_evaluated'
  return r.passed ? 'pass' : 'blocked'
}

export function imageCounts(rows: Pick<ImageAssuranceRow, 'passed' | 'evaluated'>[]): Required<ImageAssurance['counts']> {
  const passed = rows.filter((r) => imageState(r) === 'pass').length
  const failed = rows.filter((r) => imageState(r) === 'blocked').length
  return { total: rows.length, passed, failed, not_evaluated: rows.length - passed - failed }
}

/** The hub's counts, with `not_evaluated` derived when an older hub did not send it. */
export function countsOf(v: ImageAssurance): Required<ImageAssurance['counts']> {
  return typeof v.counts.not_evaluated === 'number'
    ? { ...v.counts, not_evaluated: v.counts.not_evaluated } : imageCounts(v.images)
}

/** Why the gate has no verdict on an image (mirrors the hub's _image_not_evaluated_reason). */
export function notEvaluatedReason(img: Pick<RegistryImage, 'vuln_count' | 'critical' | 'high' | 'scan_sources'>): string {
  const base = 'No SBOM or scanner document has been ingested for this image, so the gate has nothing to evaluate. This is not a pass.'
  const n = img.vuln_count ?? 0
  if (!n) return base
  const src = (img.scan_sources ?? []).join(', ') || 'the scan'
  return `${base} The scan graph holds ${n} CVE${n === 1 ? '' : 's'} on it (${img.critical ?? 0} critical, ${img.high ?? 0} high) from ${src}; the gate does not read those.`
}

/**
 * The line a PASSING row shows about the license rule: null when the rule ran (or the
 * policy does not use it), and a statement when it could not run. A pass with a rule
 * that never ran is a pass on the other rules only.
 */
export function licenseNote(r: Pick<ImageAssuranceRow, 'license_evaluated'>, policy: ImageGatePolicy): string | null {
  if (!policy.block_license_deny || r.license_evaluated !== false) return null
  return 'The denied-license rule was not evaluated: no SBOM of this image has been ingested.'
}

/** The SBOM fixtures the sample mirror reads (the hub reads its state store). */
export interface SbomContext {
  /** nodes an ingested document resolved to (the hub's ingest ledger) */
  documented?: string[]
  snapshots?: { snapshot_id: string; node_id: string; ingested_epoch: number }[]
  components?: { snapshot_id: string; purl_identity: string; name?: string | null; license_spdx?: string | null }[]
  /** list_license_findings rows; `verdict: 'deny'` ones are the denied components */
  licenseFindings?: { purl_identity: string; verdict: string }[]
}

/** The denied components of an image's own latest SBOM; null when it has none stored. */
function licenseDeniesOf(node: string, ctx: SbomContext): LicenseDeny[] | null {
  const snaps = (ctx.snapshots ?? []).filter((s) => s.node_id === node)
    .sort((a, b) => b.ingested_epoch - a.ingested_epoch)
  if (!snaps.length) return null
  const denied = new Set((ctx.licenseFindings ?? []).filter((l) => l.verdict === 'deny').map((l) => l.purl_identity))
  return (ctx.components ?? []).filter((c) => c.snapshot_id === snaps[0].snapshot_id && denied.has(c.purl_identity))
}

/** Build the full image_assurance() response from the registry-image + vuln fixtures. */
export function computeImageAssurance(images: RegistryImage[], vulns: IngestedVuln[],
                                      policy: ImageGatePolicy = DEFAULT_POLICY,
                                      ctx: SbomContext = {}): ImageAssurance {
  const byNode = new Map<string, IngestedVuln[]>()
  for (const v of vulns ?? []) {
    const arr = byNode.get(v.node_id) ?? []
    arr.push(v); byNode.set(v.node_id, arr)
  }
  const documented = new Set(ctx.documented ?? [])
  const rows: ImageAssuranceRow[] = (images ?? []).map((img) => {
    const common = {
      node_id: img.node_id, repository: img.repository, digest: img.digest,
      deployed: img.deployed, scan_sources: img.scan_sources, vuln_count: img.vuln_count,
      critical: img.critical, high: img.high,
    }
    const own = byNode.get(img.node_id) ?? []
    const denies = licenseDeniesOf(img.node_id, ctx)
    const image = img.image_uri || img.node_id
    if (own.length === 0 && !documented.has(img.node_id) && denies === null) {
      return { image, evaluated: false, passed: null, violation_count: 0, violations: [],
               license_evaluated: false, reason: notEvaluatedReason(img), ...common }
    }
    return { ...summarizeImage(policy, image, own, denies ?? []), evaluated: true,
             license_evaluated: denies !== null, ...common }
  })
  // The sample holds one organization whose accounts are all scanned.
  return { policy, images: rows, counts: imageCounts(rows),
           accounts_without_scan: [], accounts_without_scan_total: 0, accounts_without_scan_truncated: false }
}
