/**
 * What one row of "Local accounts" says, and which of its actions are offered.
 *
 * Two answers from `GET /auth/users` are not the plain case:
 *
 *  - A WITHHELD row. A workspace admin is sent only the name and the role for an
 *    account that is not this workspace's alone (it holds a role in a workspace
 *    they do not administer, or a platform role). The server sends its reason in
 *    `withheld`, and the row shows that reason. Drawing the missing fields as
 *    blanks would print "never signed in" for somebody who signed in this morning.
 *
 *  - A DISABLED account seen by a workspace admin. Only a platform superadmin can
 *    re-enable an account: the hub does not record who disabled it, so it cannot
 *    tell a workspace admin's own decision from a superadmin's. The Enable button
 *    is not offered, and the row says why.
 */
import type { AppUser } from '../api/roles'

export const ENABLE_NEEDS_SUPERADMIN =
  'only a platform superadmin can re-enable an account'

export interface AccountRow {
  /** The line under the username. */
  detail: string
  /** Why the server sent no account details, or null when it sent them. */
  withheld: string | null
  canReset: boolean
  canToggle: boolean
  /** The label of the status button. */
  toggleLabel: 'Disable' | 'Enable'
  /** Why the status button is not offered, or '' when it is. */
  toggleBlocked: string
}

export interface Viewer {
  username: string | null
  /** False when the session could not be read: the API still enforces. */
  known: boolean
  isSuperadmin: boolean
  isAdmin: boolean
}

export function accountRow(
  u: AppUser, viewer: Viewer,
  formatDate: (epochSeconds: number) => string = s => new Date(s * 1000).toLocaleDateString(),
): AccountRow {
  if (u.withheld) {
    return {
      detail: u.withheld, withheld: u.withheld, canReset: false, canToggle: false,
      toggleLabel: 'Disable', toggleBlocked: u.withheld,
    }
  }
  const isMe = viewer.username !== null && u.username === viewer.username
  const active = u.status === 'active'
  // Unknown session: stay optimistic, as the rest of the screen does.
  const enableBlocked = !active && viewer.known && !viewer.isSuperadmin
  const parts = [
    u.status ?? 'status not reported',
    ...(u.must_change_password ? ['must change password'] : []),
    u.last_login_at ? `last signed in ${formatDate(u.last_login_at)}` : 'never signed in',
    ...(enableBlocked ? [ENABLE_NEEDS_SUPERADMIN] : []),
  ]
  const toggleBlocked = enableBlocked
    ? ENABLE_NEEDS_SUPERADMIN
    : isMe && active ? 'You cannot disable your own account' : ''
  return {
    detail: parts.join(' · '),
    withheld: null,
    canReset: viewer.isAdmin,
    canToggle: viewer.isAdmin && !toggleBlocked,
    toggleLabel: active ? 'Disable' : 'Enable',
    toggleBlocked,
  }
}
