import { describe, it, expect } from 'vitest'
import { allLabels, chipsOf, intervalLabel, jfrogCloudHost, lastScanLabel, lines, patternsOf } from './registries'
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
