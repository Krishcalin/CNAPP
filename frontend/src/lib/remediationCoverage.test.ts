/**
 * The Remediation screen's wording (adversarial review 2026-11-22, C-12): a cut list of
 * choke points is never the count, and an unscanned scope is never "nothing to remediate".
 */
import { describe, expect, it } from 'vitest'
import { remediationCoverage } from './remediationCoverage'
import { fullList, serverCapped } from './pathset'

const ten = Array.from({ length: 10 }, (_, i) => i)
const base = { scanned: true, chokes: fullList<number>([]), paths: fullList<number>([]), findings: 0 }

describe('the choke-point figure', () => {
  it('is the count only when the console holds every choke point', () => {
    expect(remediationCoverage({ ...base, chokes: fullList([1, 2, 3]) }).chokeCount).toBe('3 choke points')
    expect(remediationCoverage({ ...base, chokes: fullList([1]) }).chokeCount).toBe('1 choke point')
  })

  it('is "top 10 of 47" for a list the hub cut, and says so above the cards', () => {
    const c = remediationCoverage({ ...base, chokes: serverCapped(ten, 47) })
    expect(c.chokeCount).toBe('top 10 of 47 choke points')
    expect(c.notes).toEqual(['The choke points are the top 10 of the 47 the hub ranked (+37 more, not shown here).'])
  })

  it('does not guess a total the hub did not declare', () => {
    const c = remediationCoverage({ ...base, chokes: serverCapped(ten, undefined) })
    expect(c.chokeCount).toBe('top 10 choke points (the hub did not say how many it ranked)')
    expect(c.notes[0]).toMatch(/did not say how many/)
  })

  it('a capped list the hub declares whole needs no note', () => {
    const c = remediationCoverage({ ...base, chokes: serverCapped([1, 2], 2) })
    expect(c.chokeCount).toBe('2 choke points')
    expect(c.notes).toEqual([])
  })
})

describe('nothing scanned', () => {
  const c = remediationCoverage({ ...base, scanned: false, unscanned: { accounts: ['111'], total: 1 } })

  it('says nothing was scanned, in the header and in place of both lists', () => {
    expect(c.chokeCount).toBe('choke points not worked out (no scan)')
    expect(c.chokesEmpty).toMatch(/^No scan has completed in this scope/)
    expect(c.fixesEmpty).toMatch(/^No scan has completed in this scope/)
  })

  it('never reads as clean', () => {
    for (const t of [c.chokesEmpty, c.fixesEmpty]) {
      expect(t).toMatch(/does not mean there is nothing/)
      expect(t).not.toMatch(/Nothing to remediate|There are no critical attack paths/)
    }
  })
})

describe('an empty list over a scanned scope', () => {
  it('names the accounts no scan has reached, in a note and in the empty text', () => {
    const c = remediationCoverage({ ...base, unscanned: { accounts: ['111', '222'], total: 5 } })
    expect(c.notes[0]).toBe('Not the whole organization: 5 active accounts have no completed scan and are not in these lists: 111, 222 and 3 more.')
    expect(c.chokesEmpty).toMatch(/Accounts with no scan are not covered/)
    expect(c.fixesEmpty).toMatch(/Accounts with no scan are not covered/)
  })

  it('does not call a cut, empty choke list "none"', () => {
    expect(remediationCoverage({ ...base, chokes: serverCapped([], undefined) }).chokesEmpty)
      .toMatch(/does not mean there is none/)
  })

  it('says paths were ranked when they were, instead of "no attack path to cut"', () => {
    expect(remediationCoverage({ ...base, paths: serverCapped(ten, 47) }).chokesEmpty)
      .toBe('The scan ranked 47 attack paths and worked out no choke point on them.')
  })

  it('findings without a command are not "nothing to remediate"', () => {
    expect(remediationCoverage({ ...base, findings: 12 }).fixesEmpty).toMatch(/^None of the 12 findings/)
  })

  it('only a whole, scanned, finding-free scope gets the plain statements', () => {
    const c = remediationCoverage(base)
    expect(c.chokesEmpty).toBe('No choke points. The scan ranked no attack path to cut.')
    expect(c.fixesEmpty).toMatch(/^The scan recorded no findings in this scope/)
    expect(c.notes).toEqual([])
  })

  it('carries the scan’s own caveats', () => {
    const c = remediationCoverage({ ...base, caveats: ['The scan listed only its top-ranked paths.'] })
    expect(c.notes).toEqual(['The scan listed only its top-ranked paths.'])
    expect(c.chokesEmpty).toMatch(/not the whole scope/)
  })
})
