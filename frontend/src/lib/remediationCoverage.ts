/**
 * remediationCoverage — what the Remediation screen may say about its two lists.
 *
 * The screen read the summary's ten choke points and printed "10 choke points"; with no
 * scan behind it, it printed "No choke points. There are no critical attack paths to cut."
 * and "Nothing to remediate in this scope." (adversarial review 2026-11-22, C-12).
 *
 * The wording is decided here from what was scanned and how much of the hub's lists the
 * console holds (lib/pathset): an unscanned scope has nothing ranked, which is not nothing
 * to fix, and a cut list is "top N of M", never N.
 */
import { capNote } from './cap'
import type { Ranked } from './pathset'

export interface RemediationCoverage {
  /** the header's choke-point figure: the count, or "top 10 of 47" when the list is cut */
  chokeCount: string
  /** in place of the choke-point cards when none is held */
  chokesEmpty: string
  /** in place of the fix list when no finding carries a fix */
  fixesEmpty: string
  /** what the lists leave out, shown above them */
  notes: string[]
}

const s = (n: number) => (n === 1 ? '' : 's')

export function remediationCoverage(c: {
  /** false for an organization with no scanned account (pathset.PathView.scanned) */
  scanned: boolean
  chokes: Ranked<unknown>
  paths: Ranked<unknown>
  /** catalog entries in the scope, fixable or not */
  findings: number
  /** org only: active accounts no scan has reached */
  unscanned?: { accounts: string[]; total: number } | null
  caveats?: readonly string[]
}): RemediationCoverage {
  const held = c.chokes.items.length
  const unscanned = c.unscanned && c.unscanned.total > 0 ? c.unscanned : null
  const caveats = c.caveats ?? []
  const notScanned = 'No scan has completed in this scope'

  const chokeCount = !c.scanned ? 'choke points not worked out (no scan)'
    : c.chokes.complete ? `${held} choke point${s(held)}`
      : c.chokes.total == null ? `top ${held} choke point${s(held)} (the hub did not say how many it ranked)`
        : `top ${held} of ${c.chokes.total} choke points`

  const nPaths = c.paths.total ?? c.paths.items.length
  const chokesEmpty = !c.scanned
    ? `${notScanned}, so no attack path has been ranked and no choke point worked out. This does not mean there is nothing to cut.`
    : !c.chokes.complete
      ? 'No choke point is listed. The hub served a cut list, so this does not mean there is none.'
      : nPaths > 0
        ? `The scan ranked ${nPaths} attack path${s(nPaths)} and worked out no choke point on ${nPaths === 1 ? 'it' : 'them'}.`
        : unscanned
          ? 'No choke points on the scanned accounts: their scans ranked no attack path to cut. Accounts with no scan are not covered.'
          : caveats.length
            ? 'No choke points in what the scan ranked. The scan did not rank every path, so this is not the whole scope.'
            : 'No choke points. The scan ranked no attack path to cut.'

  const fixesEmpty = !c.scanned
    ? `${notScanned}, so there are no findings to remediate yet. This does not mean there is nothing to fix.`
    : c.findings > 0
      ? `None of the ${c.findings} finding${s(c.findings)} in this scope carries a remediation command. Open a finding on the Findings screen for its remediation steps.`
      : unscanned
        ? 'The scanned accounts have no findings to remediate. Accounts with no scan are not covered.'
        : 'The scan recorded no findings in this scope, so there is nothing to remediate. Checks that were denied or skipped are listed under Coverage.'

  const notes: string[] = []
  if (c.scanned && unscanned) {
    const more = unscanned.total - unscanned.accounts.length
    notes.push(`Not the whole organization: ${unscanned.total} active account${unscanned.total === 1 ? ' has' : 's have'} no completed scan and ${unscanned.total === 1 ? 'is' : 'are'} not in these lists: ${unscanned.accounts.join(', ')}${more > 0 ? ` and ${more} more` : ''}.`)
  }
  if (c.scanned && !c.chokes.complete && held > 0) {
    notes.push(c.chokes.total == null
      ? `The choke points are the top ${held} the hub listed. The hub did not say how many it ranked.`
      : `The choke points are the top ${held} of the ${c.chokes.total} the hub ranked (${capNote(held, c.chokes.total)}, not shown here).`)
  }
  if (c.scanned) notes.push(...caveats)
  return { chokeCount, chokesEmpty, fixesEmpty, notes }
}
