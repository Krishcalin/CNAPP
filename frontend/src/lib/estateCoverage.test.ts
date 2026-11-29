import { describe, expect, it } from 'vitest'
import { estateCoverageNotes } from './estateCoverage'

const NOW = 1_800_000_000
const cov = (over: Partial<Parameters<typeof estateCoverageNotes>[0]['coverage'] & object> = {}) => ({
  complete: true, components: 4, searched: 4, truncated_components: 0, largest_truncated: 0, capped_pairs: 0, ...over,
})

describe('estateCoverageNotes', () => {
  it('says the search finished, and when it was computed', () => {
    const n = estateCoverageNotes({ coverage: cov(), computed_at: NOW - 120 }, NOW)
    expect(n.complete).toBe(true)
    expect(n.lines).toEqual(['Every connected part of the estate was searched (4 of 4).',
      'Computed 2 min ago from the stored scans; it changes when a scan does.'])
  })
  it('never reads an unfinished search as the whole picture', () => {
    const n = estateCoverageNotes({ coverage: cov({ complete: false, truncated_components: 1, largest_truncated: 9000, capped_pairs: 2 }), computed_at: NOW }, NOW)
    expect(n.complete).toBe(false)
    expect(n.lines[0]).toBe('The search did not finish 1 of 4 connected part(s) of the estate (the largest has 9000 nodes), so more cross-account paths may exist than are shown.')
    expect(n.lines[1]).toMatch(/2 pair\(s\) of entry and target/)
  })
  it('says so when the hub sent neither coverage nor a time', () => {
    const n = estateCoverageNotes({}, NOW)
    expect(n.complete).toBeNull()
    expect(n.lines).toEqual(['The hub did not say whether the search of the estate finished, so more cross-account paths may exist.',
      'The hub did not say when this view was computed.'])
  })
})
