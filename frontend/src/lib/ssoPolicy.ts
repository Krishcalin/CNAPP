// The Single Sign-On screen's password-policy card (review 2026-11-29, CB-13 and CB-14).

/** What the policy card draws. A policy that could not be read is 'unread', never the
 *  "not required" branch: that branch offers "Require single sign-on" over an empty
 *  break-glass box, which states two things nobody read. */
export function policyCardState(policy: unknown | null, error: string): 'loading' | 'unread' | 'known' {
  if (policy != null) return 'known'
  return error ? 'unread' : 'loading'
}

/**
 * The question asked before a policy change that ends sessions or reopens password
 * sign-in, or null when the change needs none (updating the break-glass list while
 * single sign-on stays required).
 */
export function policyConfirmText(policy: { sso_required: boolean } | null, required: boolean): string | null {
  const now = !!policy?.sso_required
  if (required && !now) {
    return 'Require single sign-on? Every password session except the break-glass accounts is ended now, and only those accounts can sign in with a password.'
  }
  if (!required && now) {
    return 'Allow passwords for everyone? Every local account can sign in with its password again.'
  }
  return null
}
