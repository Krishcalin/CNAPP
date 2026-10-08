// mitre.ts — client-side mirror of engine/aws_mitre.py's rollup, so SAMPLE mode draws the
// SAME ATT&CK / D3FEND alignment the live hub computes (SAMPLE == LIVE by the shared logic).
// A finding's NIST spine control yields its exposed technique(s) / countermeasure gap(s);
// both lenses read the same open (FAIL/WARN) findings.
import type {
  FindingCatalogEntry, MitreCoverage, MitreTechnique, MitreTactic,
  MitreGraphNode, MitreGraphEdge,
} from '../api/types'

export interface AttackMap {
  tactics: MitreTactic[]
  techniques: Record<string, { name: string; tactics?: string[]; tactic?: string }>
  nist_to_technique?: Record<string, { techniques: string[]; confidence: string }>
  nist_to_d3fend?: Record<string, { techniques: string[]; confidence: string }>
}

const SEV: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, '': 0 }
const CONF: Record<string, number> = { high: 3, medium: 2, low: 1 }

/** AC-6(1) -> AC-6 (mirror of aws_mitre.base_control). */
export function baseControl(c: string): string {
  return (c || '').trim().replace(/\s*\(\d+\)\s*$/, '')
}

const worst = (a: string, b: string) => ((SEV[a] ?? 0) >= (SEV[b] ?? 0) ? a : b)
const maxConf = (a: string, b: string) => ((CONF[a] ?? 0) >= (CONF[b] ?? 0) ? a : b)
const isOpen = (f: FindingCatalogEntry) => ['FAIL', 'WARN'].includes((f.status || '').toUpperCase())

function tacticsOf(m: AttackMap, tid: string): string[] {
  const t = m.techniques[tid]
  if (!t) return []
  if (t.tactics) return t.tactics
  return t.tactic ? [t.tactic] : []
}

export function rollup(findings: FindingCatalogEntry[], m: AttackMap): MitreCoverage {
  const link = m.nist_to_technique || m.nist_to_d3fend || {}
  const agg = new Map<string, MitreTechnique>()

  for (const f of findings) {
    if (!isOpen(f)) continue
    const ctrl = baseControl((f.compliance || {}).NIST || '')
    if (!ctrl || !link[ctrl]) continue
    const sev = (f.severity || '').toUpperCase()
    const cid = f.check_id || ''
    const conf = link[ctrl].confidence || 'medium'
    for (const tid of link[ctrl].techniques) {
      let a = agg.get(tid)
      if (!a) {
        a = { id: tid, name: m.techniques[tid]?.name || tid, severity: '', count: 0,
              confidence: conf, controls: [], findings: [] }
        agg.set(tid, a)
      }
      if (cid && !a.findings.some((x) => x.check_id === cid))
        a.findings.push({ check_id: cid, severity: sev, section: f.section || '', control: ctrl })
      a.severity = worst(a.severity, sev)
      if (!a.controls.includes(ctrl)) a.controls.push(ctrl)
      a.confidence = maxConf(a.confidence, conf)
    }
  }

  for (const a of agg.values()) {
    a.controls.sort()
    a.count = a.findings.length
    a.findings.sort((x, y) => (SEV[y.severity] ?? 0) - (SEV[x.severity] ?? 0) || x.check_id.localeCompare(y.check_id))
  }

  const byTactic = new Map<string, MitreTechnique[]>()
  for (const t of m.tactics) byTactic.set(t.id, [])
  for (const a of agg.values())
    for (const ta of tacticsOf(m, a.id)) byTactic.get(ta)?.push(a)
  for (const arr of byTactic.values())
    arr.sort((x, y) => (SEV[y.severity] ?? 0) - (SEV[x.severity] ?? 0) || x.id.localeCompare(y.id))

  const matrix = m.tactics.map((t) => ({ tactic: t, techniques: byTactic.get(t.id) || [] }))
  const graph = buildGraph(m, agg)
  return {
    techniques: [...agg.values()].sort((x, y) => (SEV[y.severity] ?? 0) - (SEV[x.severity] ?? 0) || x.id.localeCompare(y.id)),
    matrix,
    graph,
    stats: {
      techniques_hit: agg.size,
      tactics_hit: [...byTactic.values()].filter((a) => a.length).length,
      findings_aligned: [...agg.values()].reduce((s, a) => s + a.count, 0),
    },
  }
}

function buildGraph(m: AttackMap, agg: Map<string, MitreTechnique>): { nodes: MitreGraphNode[]; edges: MitreGraphEdge[] } {
  const nodes: MitreGraphNode[] = []
  const edges: MitreGraphEdge[] = []
  const seenTactic = new Set<string>()
  const nodeIds = new Set<string>()
  const add = (n: MitreGraphNode) => { if (!nodeIds.has(n.id)) { nodeIds.add(n.id); nodes.push(n) } }
  for (const a of [...agg.values()].sort((x, y) => x.id.localeCompare(y.id))) {
    add({ id: `tech:${a.id}`, kind: 'technique', label: a.name, tech_id: a.id, severity: a.severity, count: a.count })
    for (const ta of tacticsOf(m, a.id)) {
      const name = m.tactics.find((t) => t.id === ta)?.name || ta
      if (!seenTactic.has(ta)) { seenTactic.add(ta); add({ id: `tactic:${ta}`, kind: 'tactic', label: name, tactic_id: ta }) }
      edges.push({ source: `tactic:${ta}`, target: `tech:${a.id}`, kind: 'CONTAINS' })
    }
    for (const fnd of a.findings) {
      add({ id: `finding:${fnd.check_id}`, kind: 'finding', label: fnd.check_id, severity: fnd.severity, section: fnd.section })
      edges.push({ source: `tech:${a.id}`, target: `finding:${fnd.check_id}`, kind: 'EVIDENCED_BY' })
    }
  }
  return { nodes, edges }
}
