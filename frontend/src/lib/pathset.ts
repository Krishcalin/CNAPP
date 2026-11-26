/**
 * pathset.ts — the ranked attack paths a screen holds, and how much of the hub's list that is.
 *
 * The summary routes (`/accounts/{id}/summary`, `/scopes/{uid}/summary`, `/org/overview`)
 * cap their attack paths and choke points at ten and DECLARE it (`*_total`,
 * `*_truncated`). The Attack Paths screen, the Findings on-path markers and the Overview
 * tiles read those capped lists and never their totals, so an account with 47 ranked paths
 * read "10 of 10 ranked toxic-combination paths", paths 11-47 could not be reached, and a
 * finding that drove only path 11 was marked as on no path at all (R-38).
 *
 * The rule here: read the FULL list wherever the hub serves one (`/accounts/{id}/paths`,
 * `/scopes/{uid}/paths`), and where only a capped list exists (the org roll-up, an AWS
 * account's choke points) say "top N of M" with the hub's own total. A capped list is
 * never presented as complete, and an undeclared total is never guessed.
 */
import type { AccountSummary, AttackPath, ChokePoint, OrgOverview, OrgScopePaths, ScopePaths } from '../api/types'
import { isAwsScope } from './scopes'

/** A ranked list as the console holds it. */
export interface Ranked<T> {
  items: T[]
  /** How many the hub ranked. null when it did not declare a total (an older hub). */
  total: number | null
  /** True only when the console provably holds every item. */
  complete: boolean
}

/** A list the hub served whole. */
export function fullList<T>(items: readonly T[] | null | undefined): Ranked<T> {
  const all = [...(items ?? [])]
  return { items: all, total: all.length, complete: true }
}

/** A list the hub cut, with the total it declared (or did not). */
export function serverCapped<T>(items: readonly T[] | null | undefined, total: number | null | undefined): Ranked<T> {
  const all = [...(items ?? [])]
  if (typeof total !== 'number') return { items: all, total: null, complete: false }
  return { items: all, total, complete: total <= all.length }
}

/**
 * "7 of 47" when the console holds the whole list; "7 of the top 10 of 47" when the hub
 * cut it; "7 of the top 10 (the hub did not say how many it ranked)" when the hub cut it
 * without declaring by how much. `shown` is what survives the screen's own filters.
 */
export function rankedOf(shown: number, r: Ranked<unknown>): string {
  const held = r.items.length
  if (r.complete) return `${shown} of ${held}`
  if (r.total == null) return `${shown} of the top ${held} (the hub did not say how many it ranked)`
  return `${shown} of the top ${held} of ${r.total}`
}

/**
 * The count a tile shows: the hub's declared total, else what is held. `exact` is false
 * only when the list was capped and the total was not declared, so a tile can say so
 * rather than print the cap as the count.
 */
export function rankedCount(r: Ranked<unknown>): { value: number; exact: boolean } {
  if (r.total != null) return { value: r.total, exact: true }
  return { value: r.items.length, exact: r.complete }
}

/** A note for a screen that computes something per path (on-path markers) over a list it
 *  does not hold in full; null when it does. */
export function partialPathsNote(r: Ranked<unknown>, what: string): string | null {
  if (r.complete) return null
  return r.total == null
    ? `${what} cover the top ${r.items.length} ranked paths only; the hub did not say how many it ranked.`
    : `${what} cover the top ${r.items.length} of ${r.total} ranked paths only.`
}

export interface PathView {
  /** false for a non-AWS scope no scan has reached, and for an org with no scanned account */
  scanned: boolean
  paths: Ranked<AttackPath>
  chokes: Ranked<ChokePoint>
  /** CRITICAL paths among ALL the hub ranked, not only those held */
  critical: number
  /** What the scan's ranked lists could not cover, in the hub's words (non-AWS scopes). */
  caveats: string[]
  /** org only: active accounts no scan has reached, which none of the lists cover */
  unscanned?: { accounts: string[]; total: number }
}

/** Where the path lists come from. The route passes the API client; tests pass fakes. */
export interface PathSources {
  orgOverview: () => Promise<OrgOverview>
  accountSummary: (id: string) => Promise<AccountSummary>
  accountPaths: (id: string) => Promise<AttackPath[]>
  scopePaths: (uid: string) => Promise<ScopePaths>
  /** org only: every other cloud's ranked paths (GET /org/scope-paths). Without it the
   *  org view is the AWS estate's alone, as it was. */
  orgScopePaths?: () => Promise<OrgScopePaths>
}

/**
 * The org's AWS top list and every other cloud's ranked paths as one list, highest score
 * first. It is complete only when both halves are and no scope's own scan cut its list;
 * the total is the sum of the two declared totals.
 */
export function mergeOrgPaths(aws: Ranked<AttackPath>, other: OrgScopePaths): Ranked<AttackPath> {
  const items = [...aws.items.map((p) => ({ ...p, provider: p.provider ?? 'aws' })), ...other.attack_paths]
    .sort((a, b) => (b.score ?? 0) - (a.score ?? 0))
  const rest = serverCapped(other.attack_paths, other.attack_paths_total)
  const complete = aws.complete && rest.complete && other.scopes_partial === 0
  return { items, total: aws.total == null ? null : aws.total + other.attack_paths_total, complete }
}

/** What the merged list's other-cloud half could not cover, in plain words. */
export function scopePathCaveats(other: OrgScopePaths): string[] {
  return other.scopes_partial > 0
    ? [`${other.scopes_partial} scope${other.scopes_partial === 1 ? "'s" : "s'"} own scan cut its ranked path list, so the paths of the other clouds are not the whole picture.`]
    : []
}

const nCritical = (ps: AttackPath[]) => ps.filter((p) => p.severity === 'CRITICAL').length

/**
 * The paths and choke points of a scope, as complete as the hub serves them.
 *
 *   org          /org/overview's top ten, capped; the critical count is the hub's own
 *   AWS account  every path from /accounts/{id}/paths; choke points from the summary,
 *                capped, because no route serves an account's full choke list
 *   other scope  /scopes/{uid}/paths, which serves both lists whole
 */
export async function loadPathView(scope: string, src: PathSources): Promise<PathView> {
  if (scope === 'org') {
    const [o, other] = await Promise.all([src.orgOverview(), src.orgScopePaths?.() ?? Promise.resolve(null)])
    const aws = serverCapped(o.top_attack_paths, o.top_attack_paths_total)
    return {
      // an organisation with no scanned account or scope has nothing ranked, not nothing to rank
      scanned: o.accounts_scanned > 0 || (other?.scopes_scanned ?? 0) > 0,
      paths: other ? mergeOrgPaths(aws, other) : aws,
      chokes: serverCapped(o.top_choke_points, o.top_choke_points_total),
      critical: o.critical_attack_paths + (other?.critical_attack_paths ?? 0),
      caveats: other ? scopePathCaveats(other) : [],
      // An organization with some accounts unscanned is not the whole organization: the
      // screens said "nothing toxic" over it (review 2026-11-22 follow-up, SC-1).
      unscanned: { accounts: o.accounts_without_scan ?? [],
                   total: o.accounts_without_scan_total ?? (o.accounts_without_scan ?? []).length },
    }
  }
  if (isAwsScope(scope)) {
    const [s, all] = await Promise.all([src.accountSummary(scope), src.accountPaths(scope)])
    return {
      scanned: true,
      paths: fullList(all),
      chokes: serverCapped(s.choke_points, s.choke_points_total),
      critical: nCritical(all ?? []),
      caveats: [],
    }
  }
  const p = await src.scopePaths(scope)
  const caveats = p.caveats ?? []
  return {
    scanned: p.scanned,
    paths: scopeList(p.attack_paths, caveats),
    chokes: scopeList(p.choke_points, caveats),
    critical: nCritical(p.attack_paths ?? []),
    caveats,
  }
}

/** A scope's list is whole unless the scan said otherwise. With a caveat the hub served
 *  everything it RANKED, but the ranking itself did not cover the scope, so the list is
 *  not complete and its true size is unknown. */
function scopeList<T>(items: readonly T[] | null | undefined, caveats: readonly string[]): Ranked<T> {
  const r = fullList(items)
  return caveats.length ? { items: r.items, total: null, complete: false } : r
}

/** Only the paths: what the Findings on-path markers need. Same sources, same completeness. */
export async function loadPaths(scope: string, src: PathSources): Promise<Ranked<AttackPath>> {
  if (scope === 'org') {
    const [o, other] = await Promise.all([src.orgOverview(), src.orgScopePaths?.() ?? Promise.resolve(null)])
    const aws = serverCapped(o.top_attack_paths, o.top_attack_paths_total)
    return other ? mergeOrgPaths(aws, other) : aws
  }
  if (isAwsScope(scope)) return fullList(await src.accountPaths(scope))
  const p = await src.scopePaths(scope)
  return scopeList(p.attack_paths, p.caveats ?? [])
}
