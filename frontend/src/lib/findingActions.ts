/**
 * findingActions.ts — what "Raise ticket" and "Waive" may do, by data mode (R-39).
 *
 * Both actions used to be fabricated everywhere. "Create ticket" printed
 * `Created SEC-<random> in Jira · SecOps`, "Waive" printed "It stays scored and tracked",
 * and neither called the hub — on a live hub too, where an operator reasonably believed a
 * ticket and an approver-tagged waiver now existed. The Findings queue then REMOVED the
 * waived row, which is the opposite of the product's own doctrine: a waiver takes a finding
 * out of --fail-on gating and nothing else; it stays open, scored and visible.
 *
 * What the hub actually offers (hub/cnapp_api.py):
 *   - no per-finding ticket route. Tickets are filed by connector ROUTING RULES: after each
 *     scan, and on POST /accounts/{id}/notify (Settings → Send now), every finding a rule
 *     matches is delivered, deduplicated per finding. Wiring one finding's button to that
 *     route would deliver every matching finding in the account, so it is not wired.
 *   - no waiver route at all. Waivers are written to the scan state store by the scanner
 *     (`--suppress KEY --approver NAME --reason T --expires WHEN --state DB`).
 *
 * So on a live hub both actions are unavailable and SAY WHY. Sample mode keeps a mock,
 * labelled as a demo, and its waiver marks the finding rather than hiding it.
 */

export type Availability =
  | { available: true; demo: true; note: string }
  | { available: false; reason: string }

export const TICKET_LIVE_REASON =
  'Not available from the console: the hub has no per-finding ticket endpoint. Tickets are '
  + 'filed by connector routing rules (Settings → Integrations): after each scan, every finding '
  + 'a rule matches is sent to Jira, ServiceDesk Plus, Slack or PagerDuty, once per finding.'

export const WAIVER_LIVE_REASON =
  'Not available from the console: the hub has no waiver endpoint. A waiver needs a named '
  + 'approver, a reason and an expiry recorded in the scan state store, so it is recorded with '
  + 'the scanner: --suppress <finding key> --approver <name> --reason <text> --expires 30d '
  + '--state <db>. A waived finding stays open, scored and visible. The only change is that --fail-on gating ignores it.'

/** Whether this console may offer a ticket for one finding. `mode` is api/client DATA_MODE. */
export function ticketAction(mode: string): Availability {
  if (mode === 'live') return { available: false, reason: TICKET_LIVE_REASON }
  return {
    available: true, demo: true,
    note: 'Demo (sample mode): no ticket is filed and nothing leaves this browser.',
  }
}

/** Whether this console may record a waiver for one finding. */
export function waiverAction(mode: string): Availability {
  if (mode === 'live') return { available: false, reason: WAIVER_LIVE_REASON }
  return {
    available: true, demo: true,
    note: 'Demo (sample mode): nothing is recorded. The waiver disappears when the page reloads.',
  }
}

/** A sample-mode waiver, held in the page's memory only. */
export interface DemoWaiver { reason: string; expiry: string }

/**
 * The finding queue with each row's demo waiver attached. Never shorter than its input: a
 * waived finding is MARKED, never removed.
 */
export function withWaivers<T extends { check_id: string }>(
  rows: readonly T[], waivers: ReadonlyMap<string, DemoWaiver>,
): (T & { waiver: DemoWaiver | null })[] {
  return rows.map((r) => ({ ...r, waiver: waivers.get(r.check_id) ?? null }))
}

/** A stable demo ticket key for a finding: the same finding always shows the same key, and
 *  nothing about it looks like a ticket that exists. */
export function demoTicketKey(checkId: string): string {
  let h = 0
  for (const ch of checkId) h = (h * 31 + ch.charCodeAt(0)) >>> 0
  return `DEMO-${1000 + (h % 9000)}`
}
