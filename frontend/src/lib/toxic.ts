/**
 * Toxic-combination risk fusion.
 *
 * A CNAPP's real job is not 20,000 findings — it is the short list of resources
 * where several independent risk properties STACK on one asset: it is publicly
 * exposed, it is exploitable, it reaches sensitive data, it reaches admin, and
 * the path to it is confirmed-reachable. Any one of those alone is noise; all of
 * them on one resource is a breach waiting to happen.
 *
 * This leans entirely on signals MonitorCloud already computes. The attack-path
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

// ── the Toxic Risks screen's arrangement: tiers, per-property counts, filters ───
/** The four tiers, the most severe first: how many of the five properties stack. */
export const TIER_ORDER = [5, 4, 3, 2] as const
export type TierCount = (typeof TIER_ORDER)[number]

/** The tier a factor count falls in (two is the least a combination can be). */
export const tierOf = (factorCount: number): TierCount =>
  (factorCount >= 5 ? 5 : factorCount === 4 ? 4 : factorCount === 3 ? 3 : 2)

export const riskKey = (r: Pick<ToxicRisk, 'account' | 'resource'>): string => `${r.account ?? ''}::${r.resource}`

/** Resources per tier. Every risk is in exactly one tier, so these sum to the list. */
export function tierCounts(risks: ToxicRisk[]): Record<TierCount, number> {
  const out: Record<TierCount, number> = { 5: 0, 4: 0, 3: 0, 2: 0 }
  for (const r of risks) out[tierOf(r.factorCount)] += 1
  return out
}

/** How many resources carry each property. A resource carries several, so these overlap. */
export function factorCounts(risks: ToxicRisk[]): Record<ToxicFactorKey, number> {
  const out: Record<ToxicFactorKey, number> = { exposed: 0, exploitable: 0, sensitiveData: 0, privilege: 0, reachable: 0 }
  for (const r of risks) for (const f of TOXIC_FACTORS) if (r.factors[f.key]) out[f.key] += 1
  return out
}

export interface ToxicFilters {
  q: string
  /** the tiers to show; empty means all */
  tiers: Set<TierCount>
  /** properties a resource must ALL carry */
  factors: Set<ToxicFactorKey>
  kev: boolean
  active: boolean
  account: string | null
}
export const NO_TOXIC_FILTERS: ToxicFilters = {
  q: '', tiers: new Set(), factors: new Set(), kev: false, active: false, account: null,
}
export const toxicFiltersActive = (f: ToxicFilters): boolean =>
  !!f.q.trim() || f.tiers.size > 0 || f.factors.size > 0 || f.kev || f.active || !!f.account

export function filterRisks(risks: ToxicRisk[], f: ToxicFilters): ToxicRisk[] {
  const q = f.q.trim().toLowerCase()
  return risks.filter((r) => {
    if (f.tiers.size && !f.tiers.has(tierOf(r.factorCount))) return false
    for (const k of f.factors) if (!r.factors[k]) return false
    if (f.kev && !r.kev) return false
    if (f.active && !r.activeThreat) return false
    if (f.account && r.account !== f.account) return false
    if (q && !`${r.resource} ${r.account ?? ''} ${r.rationale} ${r.drivingFindings.join(' ')} ${r.terminals.join(' ')}`
      .toLowerCase().includes(q)) return false
    return true
  })
}

/** The risks in tier sections, the most severe tier first; a tier with none is left out.
 *  The order inside a tier is the ranking `toxicRisks` already gave. */
export function byTier(risks: ToxicRisk[]): { tier: TierCount; items: ToxicRisk[] }[] {
  return TIER_ORDER.map((tier) => ({ tier, items: risks.filter((r) => tierOf(r.factorCount) === tier) }))
    .filter((s) => s.items.length > 0)
}

// ── how much of the scope the list covers ───────────────────────────────────────
export interface ToxicCoverage {
  /** true when a resource or a property may be missing, so every count is a lower bound */
  lowerBound: boolean
  /** what an EMPTY list means here: never "nothing toxic" over paths the screen did not hold */
  emptyText: string
}

/**
 * Whether the screen's counts are the scope's, and what an empty list may say.
 *
 * The counts are fused from the paths the console holds. They are the scope's own only when
 * it holds every ranked path, the cross-account read succeeded and was not cut, every
 * active account has a scan, and no scan said its ranking was cut. Otherwise they are lower
 * bounds and are labelled so on each tile; the note above the tiles alone left "7" reading
 * as the count (adversarial review 2026-11-22, C-7). An empty list after a FAILED
 * cross-account read used to read "no resource in this scope…".
 */
export function toxicCoverage(c: {
  pathsComplete: boolean
  crossCut: boolean
  crossError: string | null
  unscannedAccounts: number
  caveats: number
}): ToxicCoverage {
  const lowerBound = !c.pathsComplete || c.crossCut || !!c.crossError || c.unscannedAccounts > 0 || c.caveats > 0
  const emptyText = c.crossError
    ? 'No resource on the attack paths that loaded has two or more risk properties. The cross-account paths did not load, so this is not the whole organization.'
    : !c.pathsComplete || c.crossCut
      ? 'No resource on the listed attack paths has two or more risk properties. The hub listed only its top-ranked paths, so this is not the whole scope.'
      : c.unscannedAccounts > 0
        ? 'No resource on the scanned accounts’ attack paths has two or more risk properties. Accounts with no scan are not covered.'
        : c.caveats > 0
          ? 'No resource on the ranked attack paths has two or more risk properties. The scan did not rank every path, so this is not the whole scope.'
          : 'No resource in this scope has two or more risk properties on its attack paths.'
  return { lowerBound, emptyText }
}
