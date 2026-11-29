/**
 * runAction — an administrative action whose failure is shown.
 *
 * Several screens awaited a write with no catch (Settings: enable, test and delete a
 * connector, add and delete a rule, preview). A refused request (a 403 for a member who
 * may not manage connectors, a 5xx) then surfaced nowhere: the promise rejected unhandled
 * and the screen looked exactly as it did before the click, which reads as "nothing to
 * change" (review 2026-11-29, CB-11). This is the Registries screen's run()/setErr pattern
 * as one function, so a caller cannot forget the catch.
 *
 * It clears the previous error, runs `fn`, and returns whether it succeeded. On failure
 * the reason goes to `setErr`, prefixed with `what` so the reader knows which click it was.
 * It never throws.
 */
export async function runAction(
  fn: () => Promise<unknown>,
  setErr: (msg: string | null) => void,
  what?: string,
): Promise<boolean> {
  setErr(null)
  try {
    await fn()
    return true
  } catch (e) {
    setErr(actionError(e, what))
    return false
  }
}

/** The message for a failed action: the hub's own reason, never an empty string. */
export function actionError(e: unknown, what?: string): string {
  const raw = String((e as Error)?.message ?? e ?? '').trim()
  const reason = raw || 'the request failed and gave no reason'
  return what ? `${what}: ${reason}` : reason
}

/**
 * Ask before an action that cannot be undone from the screen (remove a member, reset a
 * password, delete a provider). True when the reader confirmed. With no `window` (a test,
 * a server render) nothing can be asked, so the answer is no: a destructive action never
 * proceeds unconfirmed (CB-13).
 */
export function confirmed(question: string): boolean {
  if (typeof window === 'undefined' || typeof window.confirm !== 'function') return false
  return window.confirm(question)
}
