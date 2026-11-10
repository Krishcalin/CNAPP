/**
 * Toxic-combination risk fusion.
 *
 * A CNAPP's real job is not 20,000 findings — it is the short list of resources
 * where several independent risk properties STACK on one asset: it is publicly
 * exposed, it is exploitable, it reaches sensitive data, it reaches admin, and
 * the path to it is confirmed-reachable. Any one of those alone is noise; all of
 * them on one resource is a breach waiting to happen.
 *
 * This leans entirely on signals OverWatch already computes. The attack-path
 * correlator (engine/aws_correlate.py) emits, per path, exactly these properties:
 * `direct_public_crown` (public exposure), `kev`/`vuln_pivot`/`active_threat`
 * (exploitability), `terminal_kind` ('data' | 'admin'), and `conditioned` (whether
 * the path is gated by an unproven precondition — an UNconditioned path is a
 * confirmed-reachable one). We do not invent a score: we union these booleans
 * across every path anchored on one entry resource, count how many of the five
 * co-occur, and rank by that count, then by the resource's worst real path score.
 *
 * A resource can only be BOTH 'reaches data' and 'reaches admin' when it anchors
 * more than one path — which is why the fusion is per-resource, not per-path, and
 * why the five-factor "crown jewels" are genuinely rare.
 */
import type { AttackPath } from '../api/types'
import { pathId } from './deeplink'

export type ToxicFactorKey = 'exposed' | 'exploitable' | 'sensitiveData' | 'privilege' | 'reachable'

export const TOXIC_FACTORS: { key: ToxicFactorKey; label: string; hint: string }[] = [
  { key: 'exposed', label: 'Publicly exposed', hint: 'reachable from the internet to a crown resource' },
  { key: 'exploitable', label: 'Exploitable', hint: 'a KEV / actively-exploited CVE on the path' },
  { key: 'sensitiveData', label: 'Sensitive data', hint: 'the path reaches crown-jewel data' },
  { key: 'privilege', label: 'Admin privilege', hint: 'the path reaches administrative control' },
  { key: 'reachable', label: 'Confirmed path', hint: 'an unconditioned path — no unproven precondition' },
]

export interface ToxicRisk {
  resource: string                      // the entry resource id every path here anchors on
  account?: string
  factors: Record<ToxicFactorKey, boolean>
  factorCount: number                   // 0..5
  score: number                         // worst real attack-path score on this resource
  severity: string
  kev: boolean
  activeThreat: boolean
  pathCount: number
  dataPaths: number
  adminPaths: number
  terminals: string[]                   // distinct terminals this resource can reach
  drivingFindings: string[]             // union across its paths
  rationale: string                     // from the worst path
  topPath: AttackPath                   // the worst path, for the drill-down link
  topPathId: string                     // deeplink id -> /attack-paths?path=<id>
}

export interface ToxicResult {
  risks: ToxicRisk[]
  counts: {
    total: number
    five: number          // all five properties — the crown jewels
    fourPlus: number
    threePlus: number
    kev: number
    exposedToData: number // publicly exposed AND reaches sensitive data
  }
}

const SEV_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }
const worstSeverity = (a: string, b: string) => ((SEV_RANK[a] ?? 9) <= (SEV_RANK[b] ?? 9) ? a : b)

/** The five toxic properties a single path evidences. */
export function pathFactors(p: AttackPath): Record<ToxicFactorKey, boolean> {
  return {
    // Exposed when the path originates at the internet (every enumerated path does,
    // and the exposure engine already proved reachability) OR is a direct public-crown
    // hit. Keying only on direct_public_crown left the common internet->compute->data
    // chain un-flagged, so it never reached 5/5 and the "exposed -> data" tile read 0.
    exposed: p.nodes?.[0] === 'internet' || !!p.direct_public_crown,
    exploitable: !!p.kev || !!p.vuln_pivot || !!p.active_threat,
    sensitiveData: p.terminal_kind === 'data',
    privilege: p.terminal_kind === 'admin',
    reachable: !p.conditioned,
  }
}

/**
 * Fuse attack paths into per-resource toxic-combination risks.
 * `minFactors` (default 2) drops resources that stack fewer than N of the five —
 * a single property is not a toxic combination. `limit` caps the ranked output.
 */
export function toxicRisks(paths: AttackPath[],
                           opts: { minFactors?: number; limit?: number } = {}): ToxicResult {
  const minFactors = opts.minFactors ?? 2
  const byResource = new Map<string, AttackPath[]>()
  for (const p of paths || []) {
    if (!p || !p.entry) continue
    // Group per RESOURCE, not per entry. Every PRODUCTION path enters at the literal
    // "internet" node, so keying on p.entry collapsed the whole account onto one blob;
    // there, the first hop after internet is the exposed resource this risk is about.
    // (A non-"internet" entry — synthetic/single-account — stays its own resource id.)
    const anchor = p.entry === 'internet' ? (p.nodes?.[1] ?? p.entry) : p.entry
    const key = `${p.account ?? ''}::${anchor}`
    const arr = byResource.get(key)
    if (arr) arr.push(p)
    else byResource.set(key, [p])
  }

  const risks: ToxicRisk[] = []
  for (const ps of byResource.values()) {
    const union: Record<ToxicFactorKey, boolean> = {
      exposed: false, exploitable: false, sensitiveData: false, privilege: false, reachable: false,
    }
    for (const p of ps) {
      const f = pathFactors(p)
      for (const k of Object.keys(union) as ToxicFactorKey[]) union[k] = union[k] || f[k]
    }
    const factorCount = Object.values(union).filter(Boolean).length
    if (factorCount < minFactors) continue

    const top = ps.reduce((a, b) => (b.score > a.score ? b : a))
    risks.push({
      resource: top.entry === 'internet' ? (top.nodes?.[1] ?? top.entry) : top.entry,
      account: top.account,
      factors: union,
      factorCount,
      score: Math.max(...ps.map((p) => p.score)),
      severity: ps.map((p) => p.severity).reduce(worstSeverity),
      kev: ps.some((p) => p.kev),
      activeThreat: ps.some((p) => p.active_threat),
      pathCount: ps.length,
      dataPaths: ps.filter((p) => p.terminal_kind === 'data').length,
      adminPaths: ps.filter((p) => p.terminal_kind === 'admin').length,
      terminals: Array.from(new Set(ps.map((p) => p.terminal))),
      drivingFindings: Array.from(new Set(ps.flatMap((p) => p.driving_findings ?? []))),
      rationale: top.rationale,
      topPath: top,
      topPathId: pathId(top),
    })
  }

  risks.sort((a, b) =>
    b.factorCount - a.factorCount ||
    b.score - a.score ||
    (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9))

  const counts = {
    total: risks.length,
    five: risks.filter((r) => r.factorCount === 5).length,
    fourPlus: risks.filter((r) => r.factorCount >= 4).length,
    threePlus: risks.filter((r) => r.factorCount >= 3).length,
    kev: risks.filter((r) => r.kev).length,
    exposedToData: risks.filter((r) => r.factors.exposed && r.factors.sensitiveData).length,
  }

  return { risks: opts.limit ? risks.slice(0, opts.limit) : risks, counts }
}

/** Tier label from the factor count — the headline a row leads with. */
export function toxicTier(factorCount: number): { label: string; sev: string } {
  if (factorCount >= 5) return { label: 'Crown jewel', sev: 'CRITICAL' }
  if (factorCount === 4) return { label: 'Critical combination', sev: 'CRITICAL' }
  if (factorCount === 3) return { label: 'Toxic combination', sev: 'HIGH' }
  return { label: 'Elevated', sev: 'MEDIUM' }
}
