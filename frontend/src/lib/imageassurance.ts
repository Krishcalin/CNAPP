/**
 * imageassurance — TypeScript mirror of engine/aws_image_assurance.py (the screen path).
 *
 * The CI gate itself (enforcement mode, break-glass, exit code) lives in Python and runs
 * in the pipeline; the SCREEN only needs each image's pass/fail + why, which is the
 * policy evaluation over that image's CURRENT ingested CVEs. This re-derives exactly the
 * hub's image_assurance() shape from the same base fixtures (registry_images.json +
 * vulns.json) in sample mode, so what the screen renders matches live. Licenses are a
 * gate-time signal (the just-ingested image's SBOM), so the per-image screen is
 * vulns-only in BOTH languages — kept deliberately in parity.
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

/** Which of an image's CVEs violate the policy, as human-readable reasons (mirrors
 *  aws_image_assurance.evaluate, vulns only). */
export function evaluateImage(policy: ImageGatePolicy, vulns: IngestedVuln[]): string[] {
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
  return out
}

export function summarizeImage(policy: ImageGatePolicy, imageRef: string,
                               vulns: IngestedVuln[]): Omit<ImageAssuranceRow,
                                 'node_id' | 'repository' | 'digest' | 'deployed'> {
  const violations = evaluateImage(policy, vulns)
  return { image: imageRef, passed: violations.length === 0,
           violation_count: violations.length, violations }
}

/** Build the full image_assurance() response from the registry-image + vuln fixtures. */
export function computeImageAssurance(images: RegistryImage[], vulns: IngestedVuln[],
                                      policy: ImageGatePolicy = DEFAULT_POLICY): ImageAssurance {
  const byNode = new Map<string, IngestedVuln[]>()
  for (const v of vulns ?? []) {
    const arr = byNode.get(v.node_id) ?? []
    arr.push(v); byNode.set(v.node_id, arr)
  }
  const rows: ImageAssuranceRow[] = (images ?? []).map((img) => {
    const s = summarizeImage(policy, img.image_uri || img.node_id, byNode.get(img.node_id) ?? [])
    return {
      ...s, node_id: img.node_id, repository: img.repository, digest: img.digest,
      deployed: img.deployed, scan_sources: img.scan_sources, vuln_count: img.vuln_count,
      critical: img.critical, high: img.high,
    }
  })
  const passed = rows.filter((r) => r.passed).length
  return { policy, images: rows, counts: { total: rows.length, passed, failed: rows.length - passed } }
}
