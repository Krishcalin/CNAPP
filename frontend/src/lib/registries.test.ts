import { describe, it, expect } from 'vitest'
import { allLabels, chipsOf, intervalLabel, jfrogCloudHost, lastScanLabel, lines, patternsOf, registrySummary } from './registries'
import type { RegistryConnectorRow } from '../api/types'

describe('patterns', () => {
  it('round-trip between the stored form and chips, wildcards kept apart from regexes', () => {
    const stored = { include: { tags: ['.*-rc', { wildcard: '*:latest' }] }, exclude: { repositories: [{ wildcard: 'tmp/*' }] } }
    const chips = chipsOf(stored)
    expect(chips).toEqual([
      { side: 'include', level: 'tags', kind: 'regex', pattern: '.*-rc' },
      { side: 'include', level: 'tags', kind: 'wildcard', pattern: '*:latest' },
      { side: 'exclude', level: 'repositories', kind: 'wildcard', pattern: 'tmp/*' },
    ])
    expect(patternsOf(chips)).toEqual(stored)
    expect(patternsOf([])).toEqual({})
    expect(chipsOf(undefined)).toEqual([])
  })
})

describe('JFrog Cloud host', () => {
  it('follows the documented formats and refuses a hostname typed as the instance', () => {
    expect(jfrogCloudHost('acme', 'repository_path', '')).toEqual({ host: 'acme.jfrog.io' })
    expect(jfrogCloudHost('Acme', 'host', 'docker-local')).toEqual({ host: 'acme-docker-local.jfrog.io' })
    expect(jfrogCloudHost('jfrog.accuknox.com', 'repository_path', '').host).toBeNull()
    expect(jfrogCloudHost('acme', 'host', '').host).toBeNull()
    expect(jfrogCloudHost('acme', 'api', '').host).toBeNull()
    expect(jfrogCloudHost('', 'repository_path', '').why).toMatch(/instance name/)
  })
})

const row = (over: Partial<RegistryConnectorRow>): RegistryConnectorRow => ({
  connector_id: 'r', type: 'harbor', host: 'h', name: 'R', enabled: true, auth: 'anonymous',
  secret_configured: false, images: [], repositories: [], newest_n: 5, last_scan: null, ...over,
})
const scan = (status: 'completed' | 'incomplete' | 'failed', ok: number, images: number, gaps = 0) =>
  ({ scanned_epoch: 1, status, images, ok, critical: 0, high: 0, notes: [], gaps })

describe('last scan', () => {
  it('never says completed when a part could not be read, and says why it never ran', () => {
    expect(lastScanLabel(row({ last_scan: scan('completed', 3, 3) })).text).toBe('Completed')
    const inc = lastScanLabel(row({ last_scan: scan('incomplete', 2, 3, 1) }))
    expect([inc.text, inc.tone]).toEqual(['Incomplete', 'med'])
    expect(inc.detail).toBe('2 of 3 images scanned (1 part could not be read).')
    expect(lastScanLabel(row({ last_scan: scan('failed', 0, 0, 2) })).text).toBe('Failed')
    expect(lastScanLabel(row({})).detail).toBe('No scan has run yet.')
    expect(lastScanLabel(row({ enabled: false })).detail).toMatch(/Disabled/)
    expect(lastScanLabel(row({ config_error: 'bad regex' })).text).toBe('Not scanning')
  })
})

describe('small helpers', () => {
  it('labels, lines and intervals', () => {
    expect(allLabels([row({ labels: ['b', 'a'] }), row({ labels: ['a'] })])).toEqual(['a', 'b'])
    expect(lines(' a \r\n\n b\n')).toEqual(['a', 'b'])
    expect(intervalLabel(0)).toBe('Only when I ask')
    expect(intervalLabel(24)).toBe('Daily')
    expect(intervalLabel(3)).toBe('Every 3 hours')
  })
})

// ── adversarial review 2026-11-22, C-9 ────────────────────────────────────────
describe('registrySummary', () => {
  const sc = (over: Partial<NonNullable<RegistryConnectorRow['last_scan']>>) =>
    ({ scanned_epoch: 1, status: 'completed' as const, images: 3, ok: 3, critical: 0, high: 0, notes: [], gaps: 0, ...over })

  it('C-9: a connector with no scan gives no severity count, and nothing green', () => {
    const s = registrySummary([row({ name: 'harbor-prod' })])
    expect(s.critical).toEqual({ value: null, tone: 'muted', why: 'not scanned' })
    expect(s.high).toEqual({ value: null, tone: 'muted', why: 'not scanned' })
    expect(s.note).toMatch(/No registry has a stored scan yet/)
    expect(s.note).toMatch(/not a count of zero/)
    expect([s.scanned, s.unscanned]).toEqual([0, ['harbor-prod']])
  })

  it('a zero is green only when every registry was scanned and every image read', () => {
    const s = registrySummary([row({ last_scan: sc({}) }), row({ connector_id: 'b', last_scan: sc({}) })])
    expect(s.critical).toEqual({ value: 0, tone: 'ok', why: '' })
    expect(s.note).toBeNull()
  })

  it('with one registry unscanned a zero is a plain number, and the unscanned one is named', () => {
    const s = registrySummary([row({ last_scan: sc({}) }), row({ connector_id: 'b', name: 'quay-dev' })])
    expect(s.critical).toEqual({ value: 0, tone: 'plain', why: 'in what was scanned' })
    expect(s.note).toBe('The counts are lower bounds: 1 of 2 registries have no stored scan (quay-dev).')
  })

  it('an unread image or a failed scan also withholds the green zero', () => {
    expect(registrySummary([row({ last_scan: sc({ ok: 2, status: 'incomplete' }) })]).high.tone).toBe('plain')
    const failed = registrySummary([row({ last_scan: sc({ status: 'failed', images: 0, ok: 0, gaps: 2 }) })])
    expect(failed.critical.tone).toBe('plain')
    expect(failed.note).toMatch(/latest scan failed or was incomplete/)
  })

  it('a real count keeps its severity colour and is "at least" over a partial estate', () => {
    const whole = registrySummary([row({ last_scan: sc({ critical: 4, high: 1 }) })])
    expect(whole.critical).toEqual({ value: 4, tone: 'crit', why: '' })
    expect(whole.high).toEqual({ value: 1, tone: 'high', why: '' })
    const part = registrySummary([row({ last_scan: sc({ critical: 4 }) }), row({ connector_id: 'b' })])
    expect(part.critical).toEqual({ value: 4, tone: 'crit', why: 'at least' })
  })

  it('sums images over the scanned registries only', () => {
    const s = registrySummary([row({ last_scan: sc({ images: 5, ok: 4 }) }), row({ connector_id: 'b' })])
    expect([s.registries, s.scanned, s.images, s.okImages, s.unreadImages]).toEqual([2, 1, 5, 4, 1])
  })
})
