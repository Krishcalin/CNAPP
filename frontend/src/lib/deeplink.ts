// Deep-linkable panel + scope state — the URL is the single source of truth for
// "what am I looking at (scope) and what's open (a panel)". Every panel across the
// console reads its open-state from a `?param` via `useDeepLinkPanel`, so panels are
// shareable, bookmarkable and refresh-safe — and the product tour drives them simply
// by navigating to a URL. Sibling params are always preserved (a panel link never
// drops the user's `?scope=` or a filter). Panels default to `replace` history so the
// browser Back button isn't polluted by every open/close.
import { useCallback } from 'react'
import { useSearchParams } from 'react-router'
import type { AttackPath, IngestedVuln } from '../api/types'

/** The whitelist of URL params the panels + tour own. The tour cleans exactly these
 *  on exit so a user is never stranded in a spotlight-less open panel. `scope` is the
 *  view context and is deliberately NOT cleaned by the tour (it's the user's scope). */
export const PANEL_PARAMS = [
  'detail',            // Findings / Remediation  → FindingDetail (check_id)
  'path',              // Attack Paths            → PathDetail (pathId)
  'vuln',              // Vulnerabilities         → row accordion (lossless vulnKey)
  'upload',            // Vulnerabilities         → UploadModal (account scope only)
  'onboard',           // Cloud Accounts          → OnboardWizard (internal step stays local)
  'connector', 'tab',  // Settings                → ConnectorModal / active tab
  'framework', 'controls', // Compliance          → framework drill + failing-controls reveal
  'principal',         // Identity                → PrincipalCard expander
  'view',              // Inventory, dashboards   → list | tree
  'api',               // APIs                    → entry detail panel (entry_id)
  'play',              // Pen Test Planner        → validation-play detail panel (play id)
  'csf',               // NIST CSF                 → subcategory detail panel (subcategory id)
  'copilot',           // (global)                → Ask MonitorCloud slide-over chat
] as const

export type PanelParam = (typeof PANEL_PARAMS)[number]

/**
 * The panel params that name a PLACE on a screen (which tab, list or tree) rather than a
 * thing inside an account. A scope switch drops every other panel param, because its id
 * belongs to the old account; these it keeps. Dropping `tab` sent a user on Cloud Accounts'
 * "Azure & Google Cloud" tab back to the AWS tab every time the scope changed (adversarial
 * review 2026-11-22, C-22).
 */
export const PLACE_PARAMS: readonly PanelParam[] = ['tab', 'view']

/** The URL params after a scope switch: the new scope, the place kept, open panels closed. */
export function paramsForScope(prev: URLSearchParams, scope: string): URLSearchParams {
  const p = new URLSearchParams(prev)
  if (!scope || scope === 'org') p.delete('scope')
  else p.set('scope', scope)
  for (const k of PANEL_PARAMS) if (!PLACE_PARAMS.includes(k)) p.delete(k)
  return p
}

/**
 * Bind a single URL search param to panel open-state.
 * Returns `[value, set]` where `set(null)` deletes the param (closes the panel).
 * The functional updater preserves every OTHER param, so opening a panel never
 * clobbers scope or a sibling filter.
 */
export function useDeepLinkPanel(
  key: PanelParam,
  opts: { replace?: boolean } = {},
): readonly [string | null, (next: string | null) => void] {
  const [params, setParams] = useSearchParams()
  const value = params.get(key)
  const replace = opts.replace ?? true

  const set = useCallback(
    (next: string | null) => {
      setParams(
        (prev) => {
          const p = new URLSearchParams(prev)
          if (next == null || next === '') p.delete(key)
          else p.set(key, next)
          return p
        },
        { replace },
      )
    },
    [key, setParams, replace],
  )

  return [value, set] as const
}

// ── id codecs ────────────────────────────────────────────────────────────────
// AttackPath carries NO id (api/types.ts) — it is identified by its full node chain.
// entry→terminal alone is NOT unique (the engine emits multiple parallel routes to
// the same crown from the same entry), so the id keeps a readable entry__terminal
// prefix + a short deterministic hash of the whole node path to make it collision-free.

/** Last meaningful segment of a node id/ARN (`…:db:customers-db` → `customers-db`). */
/**
 * A link target with the current `?scope=` carried onto it. The scope lives only in the
 * URL, so a link written without it lands in the organization view: a framework card
 * clicked in one account opened the whole organization's failing controls (adversarial
 * review 2026-11-22). A target that already names a scope keeps its own.
 */
export function useScopedTo(): (to: string) => string {
  const [params] = useSearchParams()
  const scope = params.get('scope')
  return useCallback((to: string) => {
    if (!scope) return to
    const [path, query = ''] = to.split('?')
    const p = new URLSearchParams(query)
    if (!p.has('scope')) p.set('scope', scope)
    return `${path}?${p.toString()}`
  }, [scope])
}

export function lastSeg(node: string): string {
  if (node === 'internet') return 'internet'
  const afterColon = node.split(':').pop() ?? node
  return afterColon.split('/').pop() || afterColon
}

/** Short, stable, non-crypto hash (djb2 → base36) — deterministic across runs. */
export function shortHash(s: string): string {
  let h = 5381
  for (let i = 0; i < s.length; i++) h = ((h << 5) + h + s.charCodeAt(i)) >>> 0
  return h.toString(36)
}

/** Collision-free, URL-safe id for an attack path: readable prefix + node-chain hash. */
export function pathId(p: Pick<AttackPath, 'entry' | 'terminal' | 'nodes'>): string {
  return `${lastSeg(p.entry)}__${lastSeg(p.terminal)}__${shortHash(p.nodes.join('>'))}`
}

/** Where a finding's attack-path marker leads, and how many paths it drives. */
export type PathLink = { id: string; count: number }

/**
 * Map each driving check_id to the HIGHEST-RANKED path it drives, plus how many
 * paths it drives in all.
 *
 * Paths arrive ranked, so the first path to claim a check is the one worth
 * opening. The count is kept because a marker that links to one path while the
 * finding drives five would imply the other four do not exist -- the same
 * silent-narrowing this codebase refuses everywhere else.
 */
export function pathLinks(ps: AttackPath[]): Record<string, PathLink> {
  const map: Record<string, PathLink> = {}
  ps.forEach((p) => {
    const id = pathId(p)
    p.driving_findings.forEach((df) => {
      const key = linkKey(p.account, df.split(':')[0])
      const hit = map[key]
      if (hit) hit.count += 1
      else map[key] = { id, count: 1 }
    })
  })
  return map
}

/** The key a path link is stored under: the check, with the path's account when it names
 *  one. Keyed by check alone, an organization view linked one account's finding to another
 *  account's path (review 2026-11-22 follow-up, FD-1). */
export const linkKey = (account: string | undefined | null, check: string): string =>
  account ? `${account}::${check}` : check

/** The path link of one finding: its own account's, or, for paths that name no account
 *  (a single account's own list), the check's. Never another account's. */
export function linkFor(map: Record<string, PathLink>, e: { account?: string | null; check_id: string }): PathLink | null {
  return (e.account ? map[linkKey(e.account, e.check_id)] : undefined) ?? map[e.check_id] ?? null
}

/** The check ids a link map covers, whatever account they are keyed under. */
export const linkedChecks = (map: Record<string, PathLink>): Set<string> =>
  new Set(Object.keys(map).map((k) => k.split('::').pop() as string))

/** Match an attack path against a `?path=` value (resolve from the UNFILTERED list). */
export function matchPath(paths: AttackPath[], id: string | null, ...more: AttackPath[][]): AttackPath | null {
  if (!id) return null
  // `more`: further lists a screen renders cards from (the cross-account band). A card
  // whose path is in no list searched here sets the URL and opens nothing.
  for (const list of [paths, ...more]) {
    const hit = list.find((p) => pathId(p) === id)
    if (hit) return hit
  }
  return null
}

/** Lossless composite identity of an ingested vuln row: `${account}|${node_id}|${cve}`. */
export function vulnKey(v: Pick<IngestedVuln, 'account' | 'node_id' | 'cve'>): string {
  return `${v.account ?? ''}|${v.node_id}|${v.cve}`
}

/** Resolve a vuln row from a `?vuln=<vulnKey>` value — exact, unambiguous, org-scope-safe. */
export function matchVuln(rows: IngestedVuln[], key: string | null): IngestedVuln | null {
  if (!key) return null
  return rows.find((v) => vulnKey(v) === key) ?? null
}
