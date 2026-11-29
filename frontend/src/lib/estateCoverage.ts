/**
 * Whether the estate search behind the cross-account paths finished, in words
 * (engine/cnapp_estate.EstatePaths.coverage, served by /org/attack-paths). The search runs
 * one connected part of the estate at a time, each with its own budget; a part that ran
 * out is reported, so an empty or short list is never read as the whole picture.
 */
import { computedLine } from './crosscloud'

export interface EstateCoverage {
  complete: boolean
  components: number
  searched: number
  truncated_components: number
  largest_truncated: number
  capped_pairs: number
}

/** The lines the screen shows under the cross-account paths, and whether the search is
 *  known to have finished (null: the hub did not say). */
export function estateCoverageNotes(v: { coverage?: EstateCoverage | null; computed_at?: number }, now: number): { complete: boolean | null; lines: string[] } {
  const lines: string[] = []
  const c = v.coverage
  let complete: boolean | null = null
  if (!c) {
    lines.push('The hub did not say whether the search of the estate finished, so more cross-account paths may exist.')
  } else if (c.complete) {
    complete = true
    lines.push(`Every connected part of the estate was searched (${c.searched} of ${c.components}).`)
  } else {
    complete = false
    lines.push(`The search did not finish ${c.truncated_components} of ${c.components} connected part(s) of the estate`
      + `${c.largest_truncated ? ` (the largest has ${c.largest_truncated} nodes)` : ''}, so more cross-account paths may exist than are shown.`)
  }
  if (c && c.capped_pairs > 0) {
    lines.push(`${c.capped_pairs} pair(s) of entry and target had more routes than are kept; the strongest are shown.`)
  }
  lines.push(computedLine(v, now))
  return { complete, lines }
}
