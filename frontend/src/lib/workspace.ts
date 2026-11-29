/**
 * workspace.ts — which workspace the console reads, and whether it says so (R-60).
 *
 * The hub resolves a request's workspace fail-closed (hub/cnapp_api.workspace_ctx):
 * the X-Workspace-Id header if the caller may act there; else, for a platform
 * administrator, every workspace at once; else a sole membership; else the default
 * workspace. The console's main data layer never sent the header, so an analyst in two
 * workspaces got 403 on every screen, or (as a member of ws-default too) silently read
 * ws-default under the caption "Organization".
 *
 * The choice made here:
 *   - one workspace (or no identity): nothing changes. No header, no picker; the hub's
 *     own resolution is the right answer and was always used.
 *   - several: one is chosen and sent on every hub call. The default workspace when the
 *     user is in it (the data they saw before, now named), else the first by id. `?ws=`
 *     selects another; a value the user may not read is refused and named, never sent.
 *   - a platform administrator: the all-workspaces view (no header, as before) unless a
 *     workspace is picked, from GET /workspaces when it answers.
 *
 * The URL carries the choice (`?ws=`, `*` for all workspaces) so a link is shareable and
 * so a pick has one source of truth; `current` is the choice already in force, kept when
 * a link without `?ws=` (a sidebar click) is followed.
 */

import { DEFAULT_WORKSPACE } from './azureOnboarding'

/** The all-workspaces view: a platform administrator's, sent as no header at all. */
export const ALL_WORKSPACES = '*'

/** An id this console will send without having seen it in the user's own list: what
 *  the hub accepts (1-64 characters) narrowed to characters safe in a header and a path. */
export function isWorkspaceId(s: string): boolean {
  return /^[A-Za-z0-9._-]{1,64}$/.test(s) && s !== '.' && s !== '..'
}

export interface WorkspaceOption { id: string; label: string; role: string | null }

export interface WorkspaceChoice {
  /** what the picker offers; at most one entry means there is nothing to pick */
  options: WorkspaceOption[]
  /** the workspace the console reads: null (the hub decides) or ALL_WORKSPACES send no header */
  active: string | null
  /** what `?ws=` should hold (null: no parameter) */
  urlValue: string | null
  /** a `?ws=` value that was refused, to be named to the user */
  rejected: string | null
}

export interface WorkspaceInput {
  me: { memberships?: Record<string, string>; is_superadmin?: boolean } | null
  /** every workspace (GET /workspaces, a platform administrator's read), or null if unread */
  all: string[] | null
  requested: string | null
  current: string | null
}

export function chooseWorkspace({ me, all, requested, current }: WorkspaceInput): WorkspaceChoice {
  const ask = requested || null
  if (!me) return { options: [], active: null, urlValue: null, rejected: ask }

  const ms = me.memberships ?? {}
  const superadmin = !!me.is_superadmin
  const ids = [...new Set([...Object.keys(ms), ...(superadmin ? all ?? [] : [])])].sort()
  const option = (id: string): WorkspaceOption => ({
    id, label: id, role: ms[id] ?? (superadmin ? 'platform admin' : null),
  })

  if (!superadmin && ids.length <= 1) {
    // one workspace: the hub resolves it exactly as it always has
    return {
      options: ids.map(option), active: null, urlValue: null,
      rejected: ask && ask !== ids[0] ? ask : null,
    }
  }

  const options = superadmin
    ? [{ id: ALL_WORKSPACES, label: 'All workspaces', role: 'platform admin' }, ...ids.map(option)]
    : ids.map(option)
  const valid = (w: string | null): w is string => {
    if (!w) return false
    if (w === ALL_WORKSPACES) return superadmin
    if (ids.includes(w)) return true
    // the hub admits a platform administrator to any workspace; with no list to check
    // against, a well-formed id is sent and the hub answers for it
    return superadmin && all == null && isWorkspaceId(w)
  }
  const fallback = superadmin
    ? ALL_WORKSPACES
    : ids.includes(DEFAULT_WORKSPACE) ? DEFAULT_WORKSPACE : ids[0]
  const kept = valid(current) ? current : fallback
  const active = ask == null ? kept : valid(ask) ? ask : kept
  return { options, active, urlValue: active, rejected: ask != null && !valid(ask) ? ask : null }
}

/** The header that names the workspace on a hub call; none for "the hub decides" or "all". */
export function workspaceHeaders(active: string | null): Record<string, string> {
  return active && active !== ALL_WORKSPACES ? { 'X-Workspace-Id': active } : {}
}

/**
 * The ONE workspace an administration screen (Roles & Access, Visibility Groups) acts on.
 *
 * The workspace on screen when one is picked; when the hub decides (a sole membership),
 * the caller's own; on a single-tenant install the default one. Roles & Access used to
 * take the first key of `me.memberships`, else ws-default, and never read the picker: a
 * platform administrator has no memberships, so with ws-acme selected the screen listed,
 * granted in and removed from ws-default (review 2026-11-29, CB-9).
 */
export function adminWorkspace(active: string | null, options: readonly WorkspaceOption[]): string {
  if (active && active !== ALL_WORKSPACES) return active
  return options.find((o) => o.id !== ALL_WORKSPACES)?.id ?? DEFAULT_WORKSPACE
}

/**
 * Whether the Local accounts card is left out for this failure. Only the plain refusal a
 * member who is not an administrator gets: they may read the rest of the screen, and the
 * card is not theirs. Any other failure (a 5xx, a restricted administrator, a session
 * that must change its password) is shown, because a hidden card reads as "no accounts"
 * (CB-12).
 */
export function accountsRefusedQuietly(message: string): boolean {
  return /^403\b/.test(message.trim()) || /^requires workspace admin$/i.test(message.trim())
}
