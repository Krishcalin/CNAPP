/**
 * A rendered list must say when it is not the whole list.
 *
 * The backend half of this shipped first: `cnapp_service.capped()` declares every
 * truncation and an AST ratchet fails the build on a new undeclared cap. The
 * console had the same defect and that ratchet could not see it — a row showed
 * three compliance frameworks of seven, the Overview showed five attack paths of
 * however many, and the exported HTML report showed "top 25" with no hint that a
 * twenty-sixth existed.
 *
 * The report is the worst case and the reason this file exists: it leaves the
 * building and is read as complete by someone who cannot go and check.
 *
 * `no_new_silent_cap_in_the_console` is the durable half. It reads the source and
 * asserts every `.slice(0, <limit>)` — a literal, a constant, a variable or an
 * expression — is either registered as display-only or sits next to a declaration.
 * Each CALL SITE is judged on its own: a file with one declared cap gets no pass
 * for a second one. A new one fails until its author picks a side.
 */
import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { capNote, ofTotal, cap, serverCapNote } from './cap'
import { agenticAnswer } from './copilotAgent'
import { effectiveLimit, limitReached } from './wql'
import { ticketFor } from './remediationloop'
import type { FindingCatalogEntry } from '../api/types'

describe('capNote', () => {
  it('says how many were dropped', () => {
    expect(capNote(3, 7)).toBe('+4 more')
  })

  it('is null when nothing was dropped, so a caller renders nothing', () => {
    expect(capNote(7, 7)).toBeNull()
    expect(capNote(9, 7)).toBeNull()
  })

  it('never prints "+0 more"', () => {
    for (let n = 0; n < 20; n++) expect(capNote(n, n)).toBeNull()
  })

  it('treats an empty list as complete, not as truncated', () => {
    expect(capNote(0, 0)).toBeNull()
  })
})

describe('ofTotal', () => {
  it('states both numbers when the list was cut', () => {
    expect(ofTotal(25, 214)).toBe('25 of 214')
  })

  it('states one number when it was not', () => {
    expect(ofTotal(9, 9)).toBe('9')
  })
})

describe('cap', () => {
  it('returns the items, the pre-cut total, and the note together', () => {
    expect(cap([1, 2, 3, 4, 5], 3)).toEqual({
      shown: [1, 2, 3], total: 5, truncated: true, note: '+2 more',
    })
  })

  it('reports an uncut list as complete', () => {
    expect(cap([1, 2], 5)).toEqual({
      shown: [1, 2], total: 2, truncated: false, note: null,
    })
  })

  it('survives null and undefined', () => {
    for (const empty of [null, undefined]) {
      expect(cap(empty, 5)).toEqual({ shown: [], total: 0, truncated: false, note: null })
    }
  })

  it('does not alias the caller list', () => {
    const src = [1, 2, 3]
    cap(src, 10).shown.push(4)
    expect(src).toEqual([1, 2, 3])
  })

  it('keeps the total from BEFORE the cut', () => {
    const r = cap(Array.from({ length: 900 }, (_, i) => i), 500)
    expect(r.shown).toHaveLength(500)
    expect(r.total).toBe(900)
    expect(r.note).toBe('+400 more')
  })
})

describe('serverCapNote', () => {
  it('uses the wire total when the server declared one', () => {
    expect(serverCapNote(5, 47)).toBe('+42 more')
  })

  it('returns null when the server declared nothing, rather than guessing', () => {
    // An older hub sends no `_total`. Absence of a declaration is not evidence
    // that nothing was dropped, so we say nothing rather than assert completeness.
    expect(serverCapNote(5, undefined)).toBeNull()
    expect(serverCapNote(5, null)).toBeNull()
  })

  it('says nothing when the server total matches what we render', () => {
    expect(serverCapNote(5, 5)).toBeNull()
  })
})

// ── the ratchet ─────────────────────────────────────────────────────────────

const SRC = path.resolve(__dirname, '..')

/** One `.slice(0, <limit>)` call: where it is, the line it is on, the call as written. */
interface SliceSite { file: string; line: number; text: string; call: string; limit: string }

/**
 * Every `.slice(0, <limit>)` in `src`, one per call site, whatever the limit is.
 *
 * R-85: this used to be `/\.slice\(0, ?\d+\)/` — numeric literals only — so a cap
 * written `.slice(0, MAX)` was invisible (GlobalSearch cut the palette to 24 that way
 * and said nothing). The limit is now read as written, up to its balancing paren.
 */
function sliceSites(file: string, src: string): SliceSite[] {
  const lines = src.split('\n')
  const out: SliceSite[] = []
  const re = /\.slice\(\s*0\s*,/g
  for (let m = re.exec(src); m !== null; m = re.exec(src)) {
    let depth = 0
    let end = m.index + m[0].length
    for (; end < src.length; end++) {
      const ch = src[end]
      if ('([{'.includes(ch)) depth++
      else if (')]}'.includes(ch)) {
        if (depth === 0) break
        depth--
      }
    }
    const line = src.substring(0, m.index).split('\n').length
    out.push({
      file, line,
      text: lines[line - 1].trim(),
      call: src.substring(m.index, end + 1),
      limit: src.substring(m.index + m[0].length, end).trim(),
    })
  }
  return out
}

/**
 * A registry key is `file: fragment`. The fragment is text from the call site's
 * line and must contain the call itself, so one key names one cut — never a file.
 */
function entryOf(key: string): { file: string; fragment: string } {
  const at = key.indexOf(': ')
  return { file: key.substring(0, at), fragment: key.substring(at + 2) }
}

const siteLabel = (s: SliceSite) => `${s.file}:${s.line} ${s.text}`

/**
 * Judge each site separately: covered by exactly one key, and each key covering
 * exactly one site. A key that covers two sites is ambiguous rather than a blanket
 * exemption; a key that covers none is stale.
 */
function judge(sites: SliceSite[], keys: string[]) {
  const covers = (key: string, s: SliceSite) => {
    const e = entryOf(key)
    return e.file === s.file && e.fragment.includes(s.call) && s.text.includes(e.fragment)
  }
  return {
    undeclared: sites.filter((s) => !keys.some((k) => covers(k, s))).map(siteLabel),
    doubled: sites.filter((s) => keys.filter((k) => covers(k, s)).length > 1).map(siteLabel),
    ambiguous: keys.filter((k) => sites.filter((s) => covers(k, s)).length > 1),
    stale: keys.filter((k) => !sites.some((s) => covers(k, s))),
  }
}

/** `file: fragment` -> why this cut hides nothing from the reader. */
const DISPLAY_ONLY: Record<string, string> = {
  "routes/ClusterDetail.tsx: replace('T', ' ').slice(0, 19)": 'formats a timestamp as "YYYY-MM-DD HH:MM:SS" for the connection history. A string, not a list.',
  "lib/clusterDetail.ts: replace('T', ' ').slice(0, 16)": 'formats a timestamp as "YYYY-MM-DD HH:MM" for the as-of banner. A string, not a list.',
  'lib/identityNarration.ts: u.slice(0, -1)': 'joins every name of a list into a sentence ("a, b and c"): all but the last, then the last. Nothing is dropped.',
  'lib/identityNarration.ts: parts.slice(0, -1)': 'drops the trailing " | resource" suffix of a scanner console line, which repeats the resource shown beside it. The message itself is kept whole.',
  'components/AttackPathCanvas.tsx: item.severity.slice(0, 1)': 'renders the first letter of a severity band in an evidence chip. A character, not a list.',
  'components/OnboardWizard.tsx: .slice(0, 12)': 'bounds an account-id INPUT to 12 characters as the user types. Nothing is hidden.',
  'components/TopBar.tsx: label.slice(0, 1)': 'takes the first character of a name for an avatar initial. A character, not a list.',
  'lib/nodes.ts: tail.slice(0, 25)': 'truncates a long ARN tail and appends an ellipsis, which IS the declaration.',
  'lib/azureOnboarding.ts: .slice(0, 500)': 'bounds the error_description Microsoft puts on the consent redirect to 500 characters before it is shown. A string from a URL, not a list.',
  'lib/scopes.ts: scope.slice(0, i)': 'splits a scope uid at its separator to read the prefix. Parsing a string, not cutting a list.',
  'lib/tour/storage.ts: raw.slice(0, i)': 'splits a stored "scenario:index" tour position at its colon. Parsing a string, not cutting a list.',
  'lib/remediationloop.ts: .slice(0, 180)': 'bounds a ticket TITLE (severity, check id, section) to 180 characters for the tracker summary field; the body carries every detail.',
  'lib/aspm.ts: s.slice(0, n)': 'short() shortens ONE digest or commit id for a chip and appends an ellipsis; every caller puts the full value in title=. A string, not a list.',
  'routes/Runtime.tsx: .slice(0, 19)': 'fmtTime cuts an ISO datetime to its "YYYY-MM-DD HH:MM:SS" prefix for a timeline row. A timestamp format, not a list.',
  'routes/SupplyChain.tsx: .slice(0, 16)': 'shortens a sha256 digest and carries the full value in title=. A string, not a list.',
  'routes/TopRisks.tsx: row.severity.slice(0, 4)': 'abbreviates a severity label to four letters. A word, not a list.',
  'api/client.ts: findings.slice(0, 5)': 'synthesises 5 sample findings for the scheduling PREVIEW shape. It invents rows rather than hiding them.',
}

/** `file: fragment` -> where the cut is stated to the reader, next to the list. */
const DECLARED: Record<string, string> = {
  'components/DataFindingStores.tsx: rows.slice(0, MAX_CARDS)': 'a Data finding draws ten store cards and says "+N more not shown here; Data Security lists every store" with capNote under the list.',
  'components/DashboardPanels.tsx: (data?.frameworks ?? []).slice(0, 8)': 'compliance by framework shows the eight highest failure rates and says "8 of N frameworks shown" with ofTotal under the list.',
  'components/DashboardPanels.tsx: (data?.top_endpoints ?? []).slice(0, 5)': 'the DAST panel shows five endpoints and says "5 of N endpoints shown" with ofTotal; the hub also declares top_endpoints_total.',
  'components/DashboardPanels.tsx: (data?.findings ?? []).slice(0, 6)': 'the code secrets panel shows six findings and says "6 of N shown" with ofTotal; the hub declares findings_total.',
  'routes/ClusterDetail.tsx: t.affected.slice(0, 3)': 'a hygiene tile names three affected pods and says "(3 of N shown)" beside them with ofTotal; the hub also declares affected_total.',
  'api/client.ts: rows.slice(0, 50)': 'the sample mirror of GET /org/scope-paths: attack_paths_total and attack_paths_truncated travel with the cut list, as the hub sends them, and the org Attack Paths caption says "top N of M" (lib/pathset.mergeOrgPaths).',
  'routes/AttackSurface.tsx: notable.slice(0, OI_ROWS)': 'a "Show N more" button under the outside-in results opens every row the hub sent; when the hub cut the list, "The list is cut at N of M" says so.',
  'routes/AttackSurface.tsx: rows.slice(0, OUTSIDE_ROWS)': 'a "Show N more" button under each group of records opens every row the hub sent; when the hub cut the list, "The list is cut at N of M" says so.',
  'routes/AttackSurface.tsx: rows.slice(0, SHOWN)': 'a "Show N more" button under the not-read list opens every row the hub sent; when the hub itself cut the list, "The list is cut at N of M" says so.',
  'lib/easm.ts: notRead.slice(0, NOT_READ_CAP)': 'not_read_total and not_read_truncated travel with the cut list (the mirror of aws_easm.surface_coverage), and the Attack Surface screen says "The list is cut at N of M".',
  'routes/FrameworkDetail.tsx: wins.slice(0, TOP_WINS)': 'capNote(shown, total) renders under the list; every failing check is also listed under its control.',
  'routes/FrameworkDetail.tsx: resources.slice(0, TOP_RESOURCES)': 'capNote(shown, total) renders under the list, with the 25-resource limit of a finding stated.',
  'routes/FrameworkDetail.tsx: rows.slice(0, EVIDENCE_ROWS)': 'capNote(shown, max(rows, distinct)) renders under the resources of each check.',
  'components/assetSections.tsx: rows.slice(0, VULN_ROWS)': 'capNote(shown, total) renders under the vulnerability table, with where the full list is.',
  'routes/AttackSurfaceAsset.tsx: fixable.slice(0, VULN_ROWS)': 'capNote(shown, total) renders under the patch list.',
  'routes/PatchInstance.tsx: fixable.slice(0, VULN_ROWS)': 'capNote(shown, total) renders under the patch list.',
  'lib/cap.ts: all.slice(0, limit)': 'the cap() helper itself: it returns the pre-cut total and the "+N more" note with the cut, for the caller to render.',
  'lib/copilotAgent.ts: (a ?? []).slice(0, n)': 'top() feeds the composers, each of which leads with the whole count (assets, blocked images, enriched CVEs, ranked paths, "Top N of M open findings").',
  'lib/iacscan.ts: result.findings.slice(0, 20)': 'the PR comment appends "…and N more finding(s)" below the twenty it lists.',
  'lib/policy.ts: affected.slice(0, 500)': 'carries affected_total and affected_truncated beside the cut, mirroring cnapp_service.capped().',
  'lib/remediationloop.ts: (e.affected || []).slice(0, 10)': 'the ticket heading states the full count and the list ends with "(+N more)" when it was trimmed.',
  'lib/reports.ts: severe.slice(0, TOP_N)': 'the report table caption is ofTotal(shown, severe), e.g. "25 of 214".',
  'lib/reports.ts: aff.slice(0, 3)': 'the affected cell appends capNote(3, …) as "(+N more)".',
  'lib/toprisks.ts: ranked.slice(0, limit)': 'returns `total` beside `rows`; routes/TopRisks.tsx renders shown/total in each card header.',
  'lib/toxic.ts: risks.slice(0, opts.limit)': 'counts.total is the pre-cut total and is returned beside the cut (no caller passes a limit today).',
  'lib/wql.ts: matched.slice(0, q.limit)': 'count is min(matches, limit) as in aws_wql; routes/Query.tsx says "limit of N reached. More nodes may match." when count reaches the query\'s own limit.',
  'components/AttackPathCanvas.tsx: items.slice(0, MAX_EVIDENCE)': 'a "more" node carrying items.length - MAX_EVIDENCE is drawn under the evidence it cut.',
  'components/AzureOnboarding.tsx: subs.slice(0, 8)': 'the line above states "N subscriptions visible" and capNote(8, …) renders under the list.',
  'components/BlastRadius.tsx: data.reached_by.slice(0, VIZ_CAP)': 'the caption under the graph says "draws N of M sources"; the list below shows every row.',
  'components/BlastRadius.tsx: data.reaches.slice(0, VIZ_CAP)': 'the caption under the graph says "draws N of M targets"; the list below shows every row.',
  'routes/AttackPaths.tsx: p.driving_findings.slice(0, 4)': 'capNote(4, …) renders beside the chips, with the full list in title=.',
  'routes/AttackPaths.tsx: chokes.slice(0, 6)': 'capNote against chokeTotal (the hub\'s ranked total) renders under the rail.',
  'routes/Data.tsx: data.flows.slice(0, 12)': 'capNote(12, …) renders under the flow list.',
  'routes/Data.tsx: data.flows.slice(0, 20)': 'capNote(20, …) renders under the movement table.',
  'routes/Explorer.tsx: nbrs.slice(0, 40)': 'capNote(40, …) renders under the neighbour list.',
  'routes/Findings.tsx: all.slice(0, 3)': 'capNote(3, …) renders beside the framework chips, with every framework in title=.',
  'routes/Overview.tsx: o.top_attack_paths.slice(0, 5)': 'serverCapNote against top_attack_paths_total renders under the panel (the wider of the two cuts).',
  'routes/Overview.tsx: o.top_choke_points.slice(0, 4)': 'serverCapNote against top_choke_points_total renders under the panel.',
  'routes/Overview.tsx: s.attack_paths.slice(0, 5)': 'serverCapNote against attack_paths_total renders under the panel.',
  'routes/Query.tsx: all.slice(0, 5)': 'capNote(5, …) renders beside the prop chips, with every key in title=.',
  'routes/Runtime.tsx: attack.slice(0, max)': '"+N" renders after the technique chips whenever attack.length > max.',
  'routes/Settings.tsx: .slice(0, 12).map((p, i)': 'the line above states "it would send N time(s)" and capNote(12, …) renders after the chips.',
  'routes/ToxicRisks.tsx: r.drivingFindings.slice(0, 3)': 'capNote(3, …) renders beside the driving-finding chips.',
  'routes/Vulnerabilities.tsx: v.sources.slice(0, 2)': 'capNote(2, …) renders beside the source chips, with every source in title=.',
}

function walk(dir: string, out: string[] = []): string[] {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name)
    if (e.isDirectory()) walk(p, out)
    else if (/\.tsx?$/.test(e.name) && !/\.test\.tsx?$/.test(e.name)) out.push(p)
  }
  return out
}

function consoleSites(): SliceSite[] {
  return walk(SRC).flatMap((f) =>
    sliceSites(path.relative(SRC, f).replace(/\\/g, '/'), fs.readFileSync(f, 'utf8').replace(/\r\n/g, '\n')))
}

describe('R-85 the ratchet judges every call site, whatever its limit', () => {
  it('sees a limit written as a literal, a constant, a member or an expression', () => {
    const src = 'a = out.slice(0, MAX)\nb = rows.slice(0, opts.limit)\nc = xs.slice(0, n - 1)\nd = ys.slice(0,3)\ne = zs.slice( 0 , Math.min(5, n))'
    expect(sliceSites('x.ts', src).map((s) => s.limit)).toEqual(['MAX', 'opts.limit', 'n - 1', '3', 'Math.min(5, n)'])
    expect(sliceSites('x.ts', src).map((s) => s.line)).toEqual([1, 2, 3, 4, 5])
  })

  it('does not count a copy or a slice from another start as a cap', () => {
    expect(sliceSites('x.ts', 'a.slice(0)\nb.slice(1, 4)\nc.slice(-3)')).toEqual([])
  })

  it('a declared cap does not exempt an undeclared one in the same file', () => {
    const src = 'rows.slice(0, 25).map(render)\nother.slice(0, 3).map(render)'
    const r = judge(sliceSites('routes/Findings.tsx', src), ['routes/Findings.tsx: rows.slice(0, 25)'])
    expect(r.undeclared).toEqual(['routes/Findings.tsx:2 other.slice(0, 3).map(render)'])
  })

  it('an identifier limit is undeclared until someone registers it', () => {
    const r = judge(sliceSites('components/GlobalSearch.tsx', 'return out.slice(0, MAX)'), [])
    expect(r.undeclared).toEqual(['components/GlobalSearch.tsx:1 return out.slice(0, MAX)'])
  })

  it('a key that covers two call sites is ambiguous, not a blanket exemption', () => {
    const src = 'a.slice(0, 3)\nb.slice(0, 3)'
    const r = judge(sliceSites('x.ts', src), ['x.ts: .slice(0, 3)'])
    expect(r.ambiguous).toEqual(['x.ts: .slice(0, 3)'])
  })

  it('a key whose fragment does not contain the call names no cut', () => {
    const r = judge(sliceSites('x.ts', 'const shown = rows.slice(0, 3)'), ['x.ts: const shown'])
    expect(r.undeclared).toHaveLength(1)
    expect(r.stale).toEqual(['x.ts: const shown'])
  })
})

describe('R-85 the sites the stronger ratchet flagged now say what they cut', () => {
  const finding = (i: number): FindingCatalogEntry => ({
    check_id: `CHK-${i}`, section: 'S', severity: 'HIGH', status: 'FAIL', risk: 'r', impact: '',
    steps: [], compliance: {}, remediation_cmd: '', affected: [`res-${i}`], count: 1, distinct: 1,
  } as unknown as FindingCatalogEntry)

  it('the copilot\'s findings answer states the whole count, not only the top eight', async () => {
    const rows = Array.from({ length: 12 }, (_, i) => finding(i))
    const a = await agenticAnswer('what are the top findings?', { findings: async () => rows })
    expect(a?.answer.split('\n')[0]).toBe('Top 8 of 12 open finding(s):')
    const few = await agenticAnswer('what are the top findings?', { findings: async () => rows.slice(0, 5) })
    expect(few?.answer.split('\n')[0]).toBe('Top 5 open finding(s):')
  })

  it('the query screen judges "limit reached" against the query\'s own limit', () => {
    expect(effectiveLimit({ kind: 'S3Bucket', limit: 10 })).toBe(10)
    expect(effectiveLimit({ kind: 'S3Bucket' })).toBe(500)
    expect(effectiveLimit({ limit: 999999 })).toBe(5000)
    expect(effectiveLimit({ limit: -1 })).toBeNull()
    // a user limit of 10 that returned 10 may have been cut; the old check (>= 500) said nothing
    expect(limitReached(10, 10)).toBe(true)
    expect(limitReached(9, 10)).toBe(false)
    // and 600 rows under a limit of 1000 is complete; the old check called it capped
    expect(limitReached(600, 1000)).toBe(false)
    expect(limitReached(3, null)).toBe(false)
  })

  it('a ticket that trims its affected list says how many it left out', () => {
    const e = { ...finding(0), affected: Array.from({ length: 12 }, (_, i) => `arn:aws:s3:::b${i}`) }
    const body = ticketFor(e as FindingCatalogEntry, 'jira').body
    expect(body).toContain('*Affected resources* (12)')
    expect(body).toContain('- (+2 more)')
    expect(ticketFor(finding(1), 'jira').body).not.toContain('more)')
  })
})

describe('no_new_silent_cap_in_the_console', () => {
  const keys = [...Object.keys(DISPLAY_ONLY), ...Object.keys(DECLARED)]

  it('every .slice(0, <limit>) call site is either display-only or declared', () => {
    expect(judge(consoleSites(), keys).undeclared,
      'These call sites cut a list without saying so. Render capNote()/serverCapNote()/ofTotal() '
      + 'next to the list and add a DECLARED entry ("file: fragment of the call\'s line"), or add a '
      + 'DISPLAY_ONLY entry explaining why nothing is hidden.').toEqual([])
  })

  it('the ratchet is looking at something', () => {
    // a scanner that silently matched nothing would pass every other assertion here
    expect(consoleSites().length).toBeGreaterThan(30)
    expect(consoleSites().some((s) => !/^\d+$/.test(s.limit))).toBe(true)
  })

  it('no call site is registered twice, and no key covers two', () => {
    const r = judge(consoleSites(), keys)
    expect(r.doubled, 'call sites matched by more than one key').toEqual([])
    expect(r.ambiguous, 'keys that match more than one call site: lengthen the fragment').toEqual([])
  })

  it('the registries have not gone stale', () => {
    expect(judge(consoleSites(), keys).stale, 'registered cuts that no longer exist').toEqual([])
  })

  it('every exemption and every declaration states a reason', () => {
    for (const [key, why] of Object.entries({ ...DISPLAY_ONLY, ...DECLARED })) {
      expect(why.length, `${key} is registered without a real reason`).toBeGreaterThan(40)
    }
  })
})
