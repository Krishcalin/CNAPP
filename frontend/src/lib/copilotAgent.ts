/**
 * copilotAgent — TypeScript mirror of engine/aws_copilot_agent.py (sample mode).
 *
 * The agentic copilot plans a question to a read-only platform tool, calls it, and
 * composes a grounded answer. Live mode runs the Python agent in the hub; this mirrors
 * the planner + composers so sample mode calls the SAME fixture-backed api.* methods
 * (externalSurface/imageAssurance/threatIntel/paths/findings) and returns the identical
 * CopilotAnswer shape (+ tool_calls). When no tool fits, the caller falls back to the
 * canned sample answer — just as the hub falls back to the RAG answerer.
 */
import { imageState } from './imageassurance'
import type {
  ExternalSurface, ImageAssurance, ThreatIntelView, AttackPath, FindingCatalogEntry,
  CopilotAnswer, CopilotToolCall,
} from '../api/types'
import { coverageGaps, emptySurfaceText } from './easm'
import { ofTotal } from './cap'

const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 }

export interface Plan { tool: string; args: Record<string, unknown>; reason: string }

const RE = {
  surface: /\b(internet[- ]facing|externally exposed|external (attack )?surface|exposure|exposed to the internet|public(ly)?[- ]facing|easm|front door|attack surface)\b/,
  image: /\b(image assurance|image gate|which images|would the gate|container image|image.*(block|gate|fail|pass)|registry image)\b/,
  threat: /(threat actor|threat intel|who('?s| is)? exploit|actively exploit|ransomware|campaign|\bapt\d*|adversary|nation.?state|\bioc\b|indicator of compromise)/,
  paths: /\b(attack[- ]?path|toxic (combo|combination)|path to (admin|crown)|kill chain)/,
  findings: /\b(top (risk|finding)|biggest (risk|finding)|worst (finding|risk)|what('?s| is) wrong|open finding|what should i fix)/,
}
const LABEL: Record<string, string> = {
  external_surface: 'external attack surface', image_assurance: 'image assurance',
  threat_intel: 'threat intel', attack_paths: 'attack paths', findings: 'findings',
}

/** Route a question to a supported sample tool (subset of the Python planner — the
 *  capabilities with client-side mirrors). Returns null → caller uses the canned answer. */
export function planQuestion(q: string): Plan | null {
  const s = (q || '').toLowerCase()
  if (RE.surface.test(s)) return { tool: 'external_surface', args: {}, reason: 'an internet-exposure question' }
  if (RE.image.test(s)) return { tool: 'image_assurance', args: {}, reason: 'a container-image / gate question' }
  if (RE.threat.test(s)) return { tool: 'threat_intel', args: {}, reason: 'a threat-actor / exploitation question' }
  if (RE.paths.test(s)) return { tool: 'attack_paths', args: {}, reason: 'an attack-path question' }
  if (RE.findings.test(s)) return { tool: 'findings', args: {}, reason: 'a top-findings question' }
  return null
}

const top = <T>(a: T[] | undefined, n: number): T[] => (a ?? []).slice(0, n)

function composeSurface(r: ExternalSurface): [string, string[]] {
  const c = r.counts
  const assets = r.assets ?? []
  // an empty surface says what it covered (mirror of aws_copilot_agent._empty_surface_text)
  if (!assets.length) return [emptySurfaceText(r.coverage), []]
  const validated = assets.filter((a) => a.validated_exploit_path)
  const lines = [`**${c.total} internet-facing asset(s)**; ${c.validated_paths} anchor a validated exploit path to a crown jewel or admin.`]
  for (const a of top(validated.length ? validated : assets, 5)) {
    const reach = a.paths?.reaches_admin ? ' → reaches admin' : a.paths?.reaches_crown ? ' → reaches crown data' : ''
    lines.push(`- **${a.label || a.id}** (${a.kind}, ${a.exposure?.basis})${a.validated_exploit_path ? ' [validated path]' : ''}${reach}`)
  }
  if (r.coverage && !r.coverage.complete) {
    const gaps = coverageGaps(r.coverage)
    lines.push(`_This surface is incomplete, so there may be more: ${gaps.length ? gaps.join(' ') : 'what was not read is not stated.'}_`)
  }
  return [lines.join('\n'), top(validated.length ? validated : assets, 5).map((a) => a.id)]
}

function composeImage(r: ImageAssurance): [string, string[]] {
  const c = r.counts
  // `evaluated: false` is an image the gate was never given: neither blocked nor passing.
  const blocked = (r.images ?? []).filter((i) => imageState(i) === 'blocked')
  const lines = [`**${c.total} image(s)**; ${c.failed} blocked by the assurance gate, ${c.passed} passing.`]
  if (c.not_evaluated) lines.push(`_${c.not_evaluated} image(s) were not evaluated: no SBOM or scanner document has been ingested for them, so the gate has no verdict._`)
  for (const i of top(blocked, 5)) lines.push(`- **${i.repository || i.image}** — ${(i.violations || ['policy violation'])[0]}`)
  return [lines.join('\n'), top(blocked, 5).map((i) => i.node_id || i.image)]
}

function composeThreat(r: ThreatIntelView): [string, string[]] {
  const c = r.counts; const s = r.summary
  const lines = [`**${c.enriched} CVE(s)** carry threat intel; ${c.actively_exploited} actively exploited; ${c.ioc_matches == null ? 'IOC matching was not evaluated (no resource graph)' : `${c.ioc_matches} IOC match(es)`}.`]
  const actors = top(s.top_actors, 4).map((a) => a.name).join(', ')
  const rw = top(s.top_ransomware, 4).map((x) => x.name).join(', ')
  if (actors) lines.push(`Top actors: ${actors}.`)
  if (rw) lines.push(`Ransomware: ${rw}.`)
  for (const v of top(r.cves, 4)) lines.push(`- **${v.cve}** (${v.threat_intel?.name || '?'})${v.ti_actively_exploited ? ' [actively exploited]' : ''}`)
  return [lines.join('\n'), top(r.cves, 5).map((v) => v.cve)]
}

function composePaths(paths: AttackPath[]): [string, string[]] {
  if (!paths?.length) return ['No end-to-end attack paths were found.', []]
  const ps = [...paths].sort((a, b) => (b.score || 0) - (a.score || 0))
  const lines = [`**${paths.length} attack path(s)** ranked by score:`]
  const cites: string[] = []
  top(ps, 5).forEach((p, i) => {
    const flags = `${p.kev ? ' [KEV]' : ''}${p.active_threat ? ' [active threat]' : ''}${p.conditioned ? ' [conditioned]' : ''}`
    lines.push(`- score ${p.score} → ${p.terminal_kind || 'target'}${flags}: ${p.rationale || ''}`.trimEnd())
    cites.push(`path:${i + 1}`)
  })
  return [lines.join('\n'), cites]
}

function composeFindings(rows: FindingCatalogEntry[]): [string, string[]] {
  const fail = (rows ?? []).filter((d) => d.status === 'FAIL' || d.status === 'WARN')
    .sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0))
  if (!fail.length) return ['', []]        // defer to canned/RAG, like the Python composer
  // "Top 8 of 37", not "Top 8": the answer lists a cut and says how big the whole was
  const lines = [`Top ${ofTotal(Math.min(fail.length, 8), fail.length)} open finding(s):`]
  for (const d of top(fail, 8)) lines.push(`- **${d.check_id}** (${d.severity}): ${(d.risk || '').split('. ')[0] || d.section}`)
  return [lines.join('\n'), top(fail, 8).map((d) => d.check_id)]
}

/** Orchestrate: call the single planned tool via the injected async callables, compose.
 *  Returns a CopilotAnswer, or null when no tool fit (caller falls back to canned). */
export async function agenticAnswer(
  question: string,
  tools: Record<string, () => Promise<unknown>>,
): Promise<CopilotAnswer | null> {
  const plan = planQuestion(question)
  if (!plan || !tools[plan.tool]) return null
  let res: unknown
  try { res = await tools[plan.tool]() } catch { return null }
  if (res == null) return null
  let text = '', cites: string[] = []
  if (plan.tool === 'external_surface') [text, cites] = composeSurface(res as ExternalSurface)
  else if (plan.tool === 'image_assurance') [text, cites] = composeImage(res as ImageAssurance)
  else if (plan.tool === 'threat_intel') [text, cites] = composeThreat(res as ThreatIntelView)
  else if (plan.tool === 'attack_paths') [text, cites] = composePaths(res as AttackPath[])
  else if (plan.tool === 'findings') [text, cites] = composeFindings(res as FindingCatalogEntry[])
  if (!text) return null
  const trace: CopilotToolCall[] = [{
    tool: plan.tool, label: LABEL[plan.tool] || plan.tool, args: plan.args,
    reason: plan.reason, summary: text.split('\n', 1)[0],
  }]
  return { answer: text, citations: Array.from(new Set(cites.filter(Boolean))), retrieved: [],
           abstained: false, mode: 'agentic', intent: plan.tool, tool_calls: trace }
}
