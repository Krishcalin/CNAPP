// Client-side port of aws_live_scanner.crosswalk_scorecard — used ONLY in sample
// mode so the offline console derives the same 30+ framework scorecards the backend
// would, from a native scorecard + the bundled crosswalk.json. Live mode uses the
// API's derived block instead. Keep in lockstep with the Python fold.
import type { ComplianceScorecard, CrosswalkData, ComplianceFramework } from '../api/types'

const RANK: Record<string, number> = { low: 0, medium: 1, high: 2 }

function minPresent(mix: { high: number; medium: number; low: number }): 'high' | 'medium' | 'low' {
  if (mix.low > 0) return 'low'
  if (mix.medium > 0) return 'medium'
  return 'high'
}

// Match Python's round(x, 1) (round-half-to-even) so the offline sample fold produces
// byte-identical pass_rate to the live backend at exact .05 boundaries.
export function round1(x: number): number {
  const y = x * 10
  const f = Math.floor(y)
  const d = y - f
  const r = d > 0.5 ? f + 1 : d < 0.5 ? f : (f % 2 === 0 ? f : f + 1)
  return r / 10
}

// An edge's own citation when it carries one, else its framework's: Python's
// `edge.get("sources") or meta.get("sources", [])`, so an empty list also falls back. The
// RBI and EU CRA edges cite the paragraph's own page; this used the framework's list for
// every edge and so diverged from the live fold on exactly those.
export function edgeSources(edge: { sources?: string[] }, meta: { sources?: string[] }): string[] {
  return edge.sources && edge.sources.length ? edge.sources : (meta.sources ?? [])
}

export function deriveCrosswalk(native: ComplianceScorecard, cw: CrosswalkData,
  minConfidence?: string | null): ComplianceScorecard {
  const floor = minConfidence ? (RANK[minConfidence] ?? 0) : 0
  const failedNist = new Set(native['NIST']?.failed_controls ?? [])
  const notEvalNist = new Set(native['NIST']?.not_evaluated_controls ?? [])
  const out: ComplianceScorecard = {}
  for (const meta of cw.frameworks) {
    if (meta.native) continue
    const universe = new Set<string>()
    const failed = new Set<string>()
    const prov: Record<string, { control: string; via_nist: string[]; confidence: string; note: string; sources: string[] }> = {}
    // sort by NIST id (code-point) to match the Python fold's `for n in sorted(nist_all)`
    const nistSorted = Object.keys(cw.crosswalk).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
    for (const nist of nistSorted) {
      const fwmap = cw.crosswalk[nist]
      const edge = fwmap[meta.id]
      if (!edge) continue
      if ((RANK[edge.confidence] ?? 0) < floor) continue
      for (const t of edge.targets) {
        universe.add(t)
        const p = (prov[t] ??= { control: t, via_nist: [], confidence: 'low', note: edge.note, sources: edgeSources(edge, meta) })
        p.via_nist.push(nist)
        if ((RANK[edge.confidence] ?? 0) > (RANK[p.confidence] ?? 0)) p.confidence = edge.confidence
        if (failedNist.has(nist)) failed.add(t)
      }
    }
    if (universe.size === 0) continue
    const failedIn = [...failed].filter((t) => universe.has(t)).sort()
    const failedSet = new Set(failedIn)
    // A derived control is NOT_EVALUATED when every contributing NIST control was
    // itself not evaluated (and none failed) — excluded from pass_rate, matching the
    // Python crosswalk_scorecard fold. Keep in lockstep.
    const notEval = [...universe].filter((t) =>
      !failedSet.has(t) && prov[t].via_nist.length > 0 &&
      prov[t].via_nist.every((n) => notEvalNist.has(n))).sort()
    const total = universe.size
    const mix = { high: 0, medium: 0, low: 0 }
    for (const t of universe) mix[prov[t].confidence as 'high' | 'medium' | 'low']++
    const passed = total - failedIn.length - notEval.length
    const assessed = passed + failedIn.length
    const card: ComplianceFramework = {
      controls_total: total, controls_passed: passed, controls_failed: failedIn.length,
      controls_not_evaluated: notEval.length,
      pass_rate: assessed ? round1((100 * passed) / assessed) : 0,
      failed_controls: failedIn, not_evaluated_controls: notEval,
      derived: true, via: 'NIST-800-53',
      confidence_mix: mix, min_confidence: minPresent(mix),
      control_provenance: Object.fromEntries(failedIn.map((t) => [t,
        { ...prov[t], via_nist: [...new Set(prov[t].via_nist)].sort(),
          failed_via: [...new Set(prov[t].via_nist)].filter((n) => failedNist.has(n)).sort() }])),
    }
    out[meta.id] = card
  }
  return out
}

// Controls actually ASSESSED (a PASS/FAIL/WARN was seen). Zero means nothing in this
// framework was evaluated: pass_rate is then not a measurement and must render as
// "not evaluated", never as 0% or 100% (review R-17).
export function assessedControls(c: Pick<ComplianceFramework, 'controls_passed' | 'controls_failed'>): number {
  return c.controls_passed + c.controls_failed
}

export type FrameworkRate =
  | { assessed: false; text: 'not evaluated'; detail: string }
  | { assessed: true; pct: number; text: string; detail: string }

// What a framework card shows as its figure: the pass rate over the ASSESSED controls,
// or "not evaluated" when none was, with the line that says what each side counts.
// The Overview's compliance mini-card printed pass_rate as a percentage even when
// nothing was assessed (the R-17 residual). Same rule as routes/Compliance.tsx.
export function frameworkRate(c: Pick<ComplianceFramework,
  'controls_passed' | 'controls_failed' | 'pass_rate' | 'controls_not_evaluated'>): FrameworkRate {
  const assessed = assessedControls(c)
  const ne = c.controls_not_evaluated ?? 0
  const tail = ne ? ` · ${ne} not evaluated` : ''
  if (!assessed) return { assessed: false, text: 'not evaluated', detail: `0 assessed controls${tail}` }
  return {
    assessed: true, pct: c.pass_rate, text: `${c.pass_rate.toFixed(0)}%`,
    detail: `${c.controls_passed}/${assessed} assessed controls · ${c.controls_failed} failing${tail}`,
  }
}

// Org roll-up of per-account scorecards. pass_rate is passed / ASSESSED, the same
// rule as the backend's _merge_scorecard: a control nobody could evaluate is neither
// a pass nor a failure, so it is carried in controls_not_evaluated instead.
export function mergeScorecard(acc: ComplianceScorecard, card: ComplianceScorecard): void {
  for (const [fw, c] of Object.entries(card)) {
    const cur = (acc[fw] ??= {
      controls_total: 0, controls_passed: 0, controls_failed: 0, controls_not_evaluated: 0,
      pass_rate: 0, failed_controls: [], not_evaluated_controls: [], derived: c.derived, via: c.via,
    })
    cur.controls_total += c.controls_total
    cur.controls_passed += c.controls_passed
    cur.controls_failed += c.controls_failed
    cur.controls_not_evaluated = (cur.controls_not_evaluated ?? 0) + (c.controls_not_evaluated ?? 0)
    cur.failed_controls = [...new Set([...cur.failed_controls, ...c.failed_controls])].sort()
    cur.not_evaluated_controls = [...new Set([...(cur.not_evaluated_controls ?? []), ...(c.not_evaluated_controls ?? [])])].sort()
    if (c.confidence_mix) {
      cur.confidence_mix ??= { high: 0, medium: 0, low: 0 }
      cur.confidence_mix.high += c.confidence_mix.high
      cur.confidence_mix.medium += c.confidence_mix.medium
      cur.confidence_mix.low += c.confidence_mix.low
    }
    cur.control_provenance = { ...(cur.control_provenance ?? {}), ...(c.control_provenance ?? {}) }
    const assessed = assessedControls(cur)
    cur.pass_rate = assessed ? round1((100 * cur.controls_passed) / assessed) : 0
  }
}
