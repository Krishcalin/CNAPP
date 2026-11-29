/**
 * signIn — where an account goes once its password is proven.
 *
 * An account an administrator created, or whose password an administrator reset, holds a
 * password somebody else knows. Until its owner changes it, the hub answers that account
 * as nobody (hub/cnapp_authn_api.session_principal_dependency): every data route refuses
 * it. The console used to open anyway, so a new member saw every screen empty and no
 * reason. It now sends them to change the password first.
 */
import type { Me } from '../api/auth'

export type NextStep = 'console' | 'change-password'

/** The step after a proven password: the console, or the change-password form. */
export function afterSignIn(u: Pick<Me, 'must_change_password'> | null): NextStep {
  return u && Boolean(u.must_change_password) ? 'change-password' : 'console'
}

/** Why the change-password form opened by itself. */
export const CHANGE_FIRST =
  'An administrator set the password you just used. Choose your own to continue. ' +
  'Until you do, MonitorCloud cannot show you any data.'

/** The sign-in page, opened on the change-password form. */
export const CHANGE_PASSWORD_PATH = '/login?change=1'

/** The sign-in page was asked to open on the change-password form. */
export const opensOnChange = (search: string): boolean =>
  new URLSearchParams(search).get('change') === '1'
