import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { cloudRows, cutNote, kindLabel, linkCount, runtimeEmptyWhy, trendScale, type AiPosture, type AiRuntime } from './aiDashboard'
import { AI_CHECK_PREFIXES, dashboardBySlug, findingInDashboard } from './dashboards'

const sample = <T,>(name: string): T =>
  JSON.parse(fs.readFileSync(path.resolve(__dirname, '../../public/sample', name), 'utf8')) as T

describe('AI assets', () => {
  it('lists every scanned cloud, its 0 included, and says what is not recorded', () => {
    const p = sample<AiPosture>('org_ai_posture.json')
    const rows = cloudRows(p.assets)
    expect(rows.map((r) => r.provider)).toEqual(Object.keys({ ...p.assets.scanned_providers, ...p.assets.by_provider }).sort())
    const aws = rows.find((r) => r.provider === 'aws')!
    expect(aws.total).toBe(p.assets.by_provider.aws.total)
    expect(aws.note).toMatch(/not stored/)
    expect(rows.find((r) => r.provider === 'azure')!.total).toBe(0)
  })
  it('names kinds and inference servers in words', () => {
    expect(kindLabel('BedrockAgent')).toBe('Bedrock agent')
    expect(kindLabel('inference:ollama')).toBe('Inference server (ollama)')
    expect(kindLabel('SomethingNew')).toBe('SomethingNew')
  })
})

describe('runtime roll-up', () => {
  it('says why it is empty, and never draws a missing request count as 0', () => {
    const r = sample<AiRuntime>('org_ai_runtime.json')
    expect(r.requests).toBeNull()
    expect(r.requests_why).toMatch(/not recorded/)
    expect(runtimeEmptyWhy(r)).toMatch(/not enabled|No runtime AI control|No detection/)
    expect(runtimeEmptyWhy({ ...r, detections: 3 })).toBeNull()
  })
  it('scales the trend to the busiest day and says when a list was cut', () => {
    const t = [{ day: 'a', detections: 2, blocked: 0, reached_model: 0 }, { day: 'b', detections: 4, blocked: 0, reached_model: 1 }]
    expect(trendScale(t)).toEqual([0.5, 1])
    expect(trendScale([])).toEqual([])
    expect(cutNote(5, 9, true, 'rules')).toBe('Showing 5 of 9 rules.')
    expect(cutNote(5, 5, false, 'rules')).toBeNull()
  })
})

describe('the AI Security dashboard', () => {
  it('takes every AI check on every cloud, and the org view reads every cloud', () => {
    const ai = dashboardBySlug('ai-security')!
    expect(ai.clouds).toBe('all')
    for (const id of ['AZ-AI-06', 'GCP-AI-17', 'K8S-SHAI-02', 'MCP-01', 'AGC-02', 'VEC-01', 'TFLOW-01', 'AIGRD-03']) {
      expect(findingInDashboard({ check_id: id, section: 'DATA' }, ai), id).toBe(true)
    }
    expect(findingInDashboard({ check_id: 'TFLOW-01', section: 'DATA' }, dashboardBySlug('data-security')!)).toBe(false)
    expect(Object.values(AI_CHECK_PREFIXES).flat()).toContain('K8S-SHAI-')
  })
})

describe('the AI inventory', () => {
  it('says not read, never 0, for a link the scan could not read', () => {
    expect(linkCount(null, 'the knowledge-base links could not be read')).toEqual({ text: 'not read', why: 'the knowledge-base links could not be read' })
    expect(linkCount(0, null)).toEqual({ text: '0' })
    const p = sample<AiPosture>('org_ai_posture.json')
    expect(p.inventory.scopes_with_inventory + p.inventory.scopes_without_inventory).toBeGreaterThanOrEqual(0)
    if (p.inventory.scopes_without_inventory) expect(p.inventory.scopes_without_why).toMatch(/before the AI inventory/)
  })
})
