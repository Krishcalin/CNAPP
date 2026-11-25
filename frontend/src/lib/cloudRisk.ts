/**
 * cloudRisk — reading the hub's CloudRisk Score (GET /org/cloudrisk) for the Overview.
 *
 * The score is the hub's: engine/aws_riskscore.py, the composite model published in
 * docs/RISK_MODEL.md and already used to grade applications, given the whole estate's
 * inputs. Nothing here weighs, bands or rounds. This only orders what the hub sent, words
 * it, and works out where a number sits on a half-circle gauge.
 *
 * The rule kept throughout: a score the hub refused is "not scored" with the hub's reason,
 * a factor it could not measure is "not measured" with its reason, and what the score does
 * not cover (accounts with no scan, other clouds' scopes) is said beside it.
 */
import type { CloudRisk, CloudRiskBand, CloudRiskFactor } from '../api/types'

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`

// ── bands ─────────────────────────────────────────────────────────────────────
/** The band a risk falls in, from the bands the hub sent; null when there is no risk. */
export function bandOf(risk: number | null | undefined, bands: CloudRiskBand[]): CloudRiskBand | null {
  if (risk == null) return null
  return bands.find((b) => risk >= b.risk_from && risk <= b.risk_to) ?? null
}

/** "Band E · risk 41 to 100", and which end of the scale it is when it is one. */
export function bandText(band: CloudRiskBand, bands: CloudRiskBand[]): string {
  const i = bands.findIndex((b) => b.grade === band.grade)
  const end = i === 0 ? ', the lowest-risk band' : i === bands.length - 1 ? ', the highest-risk band' : ''
  return `Band ${band.grade} · risk ${band.risk_from} to ${band.risk_to}${end}`
}

/**
 * The bands as continuous spans of the 0 to 100 scale, for drawing: the hub's bands are
 * whole numbers (0-10, 11-20), so each shared edge is put halfway between them.
 */
export function bandSpans(bands: CloudRiskBand[]): { grade: string; from: number; to: number }[] {
  return bands.map((b, i) => ({
    grade: b.grade,
    from: i === 0 ? 0 : (bands[i - 1].risk_to + b.risk_from) / 2,
    to: i === bands.length - 1 ? 100 : (b.risk_to + bands[i + 1].risk_from) / 2,
  }))
}

// ── the gauge: a half circle, 0 at the left end and 100 at the right ──────────
export interface Point { x: number; y: number }

/** Where `pct` (0 to 100) sits on a half circle of radius `r` centred on (cx, cy). */
export function gaugePoint(pct: number, cx: number, cy: number, r: number): Point {
  const p = Math.max(0, Math.min(100, pct))
  const a = Math.PI * (1 - p / 100)
  return { x: cx + r * Math.cos(a), y: cy - r * Math.sin(a) }
}

/** The SVG path of the arc from `from` to `to` (0 to 100) on that half circle. */
export function gaugeArc(from: number, to: number, cx: number, cy: number, r: number): string {
  const a = gaugePoint(from, cx, cy, r)
  const b = gaugePoint(to, cx, cy, r)
  const f = (n: number) => n.toFixed(2)
  // a half circle never needs the large-arc flag; sweep 1 runs left to right over the top
  return `M ${f(a.x)} ${f(a.y)} A ${r} ${r} 0 0 1 ${f(b.x)} ${f(b.y)}`
}

// ── factors ───────────────────────────────────────────────────────────────────
/** Measured factors first, the one carrying the most points at the top; then the rest. */
export function rankFactors(factors: CloudRiskFactor[]): CloudRiskFactor[] {
  return [...factors].sort((a, b) => Number(b.available) - Number(a.available)
    || (b.points ?? 0) - (a.points ?? 0) || a.label.localeCompare(b.label))
}

/** How full a measured factor is, 0 to 100: its points over the points it could carry. */
export function factorFill(f: CloudRiskFactor): number {
  if (!f.available || f.points == null || !f.weight_used_pct) return 0
  return Math.max(0, Math.min(100, (100 * f.points) / f.weight_used_pct))
}

// ── the counts beside the score ───────────────────────────────────────────────
export interface Signal { key: string; label: string; value: number | null; why: string; atLeast: boolean; to: string }

/**
 * The counts the factors were worked out from. A count the hub has no data for is null
 * with the reason, never 0: no vulnerability data is not "0 exploitable".
 */
export function signals(c: CloudRisk): Signal[] {
  const v = c.signals.vulnerabilities
  const f = c.signals.open_findings
  const p = c.signals.attack_paths
  const noVulns = 'No vulnerability data has been ingested.'
  const noFindings = 'The open findings are not available to the score.'
  const noGraph = 'No security graph is stored, so no path was computed.'
  return [
    { key: 'kev', label: 'KEV-listed vulnerabilities', value: v ? v.kev_listed : null, why: noVulns, atLeast: !!v?.lower_bound, to: '/vulnerabilities' },
    { key: 'exploitable', label: v ? `Exploitable (KEV-listed or EPSS at least ${v.epss_exploitable_at})` : 'Exploitable vulnerabilities',
      value: v ? v.exploitable : null, why: noVulns, atLeast: !!v?.lower_bound, to: '/vulnerabilities' },
    { key: 'critical', label: 'Open critical findings', value: f ? (f.CRITICAL ?? 0) : null, why: noFindings, atLeast: false, to: '/findings' },
    { key: 'paths', label: 'Attack paths with no unproven condition', value: p ? p.unconditioned : null, why: noGraph, atLeast: !!p?.lower_bound, to: '/attack-paths' },
  ]
}

// ── what the score does not cover ─────────────────────────────────────────────
/** Everything the number leaves out, in words. Empty when it leaves nothing out. */
export function coverageNotes(c: CloudRisk): string[] {
  const k = c.coverage
  const out: string[] = []
  if (k.accounts_without_scan > 0) {
    out.push(`${plural(k.accounts_without_scan, 'active account')} of ${k.accounts_active} `
      + `${k.accounts_without_scan === 1 ? 'has' : 'have'} no completed scan and ${k.accounts_without_scan === 1 ? 'is' : 'are'} not in this score.`)
  }
  const held = k.accounts_grade_withheld ?? 0
  if (held > 0) {
    out.push(`${plural(held, 'scanned account')} read too little for a posture grade, so ${held === 1 ? 'it is' : 'they are'} not scored and not in this score.`)
  }
  const noFindings = k.accounts_scanned - held - k.accounts_with_findings
  if (noFindings > 0) {
    out.push(`${plural(noFindings, 'scanned account')} ${noFindings === 1 ? 'has' : 'have'} no findings in the lifecycle store, so ${noFindings === 1 ? 'its' : 'their'} finding load is not counted.`)
  }
  const noVulns = k.accounts_scanned - k.accounts_with_vulnerability_data
  if (noVulns > 0 && k.accounts_with_vulnerability_data > 0) {
    out.push(`${plural(noVulns, 'scanned account')} ${noVulns === 1 ? 'has' : 'have'} no ingested vulnerability data. Exploitability uses only the ${k.accounts_with_vulnerability_data} that ${k.accounts_with_vulnerability_data === 1 ? 'does' : 'do'}.`)
  }
  if (k.non_aws_scopes_not_scored > 0) {
    out.push(`${plural(k.non_aws_scopes_not_scored, 'Azure, Google Cloud or Kubernetes scope')} ${k.non_aws_scopes_not_scored === 1 ? 'is' : 'are'} not in this score. The score covers AWS accounts only.`)
  }
  if (c.signals.attack_paths?.lower_bound) {
    out.push('At least one scan kept only its top-ranked attack paths, so the exposure factor is a lower bound.')
  }
  if (c.signals.vulnerabilities?.lower_bound) {
    out.push('At least one account has more vulnerabilities than the score reads, so the vulnerability counts are lower bounds.')
  }
  return out
}

/** One sentence on the accounts in the highest-risk band; null when no account is scored. */
export function worstBandLine(c: CloudRisk): string | null {
  const k = c.coverage
  if (k.accounts_scored === 0) return null
  return `${k.accounts_in_worst_band} of ${plural(k.accounts_scored, 'scored account')} `
    + `${k.accounts_in_worst_band === 1 ? 'is' : 'are'} in band ${c.worst_band}, the highest-risk band.`
}
