import { describe, it, expect } from 'vitest'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import {
  allLabels, chipsOf, cveCell, intervalLabel, jfrogCloudHost, lastScanLabel, lines, patternsOf, registriesAccess,
  registrySummary, RESTRICTED_REGISTRIES,
} from './registries'
import { SevChips } from '../routes/Registries'
import type { OciImageRow, RegistryConnectorRow } from '../api/types'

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

// ── review 2026-11-29, CB-1: green needs a match that ran ─────────────────────
describe('cveCell (CB-1)', () => {
  it('is green only when the hub states that matching happened', () => {
    expect(cveCell({ vuln_count: 0, matched: true })).toMatchObject({ kind: 'clean', text: 'no known CVE', tone: 'ok' })
  })

  it('an image the hub could not match says so with the reason, never "no known CVE"', () => {
    const c = cveCell({ vuln_count: 0, matched: false, match_note: "unknown distro 'wolfi' — OS package inventory skipped" })
    expect(c.kind).toBe('unmatched')
    expect(c.text).toBe('not matched')
    expect(c.detail).toContain('wolfi')
    expect(c.tone).not.toBe('ok')
    expect(cveCell({ vuln_count: 0, matched: false }).detail).toBe('the hub did not say why')
  })

  it('a row stored before the hub recorded matching claims nothing', () => {
    const c = cveCell({ vuln_count: 0 })
    expect([c.kind, c.text, c.tone]).toEqual(['unmatched', 'CVE match not recorded', 'muted'])
    expect(c.detail).toMatch(/Scan the registry again/)
  })

  it('a count from a partial match is a lower bound', () => {
    expect(cveCell({ vuln_count: 3, matched: true }).text).toBe('3 CVE')
    const part = cveCell({ vuln_count: 3, matched: false, match_note: 'no vulnerability signatures are loaded' })
    expect(part.text).toBe('at least 3 CVE')
    expect(part.detail).toBe('not fully matched: no vulnerability signatures are loaded')
  })

  it('the rendered row carries the reason and no green chip', () => {
    const im = { connector_id: 'r', registry_type: 'ghcr', host: 'ghcr.io', node_id: 'n', repository: 'org/app',
      image_uri: 'ghcr.io/org/app', digest: 'sha256:1', tags: ['v1'], ok: true, note: '', deployed: false,
      scan_sources: [], components: 0, subject_key: 'n', vuln_count: 0, critical: 0, high: 0,
      matched: false, match_note: 'no vulnerability signatures are loaded on this hub' } as OciImageRow
    const html = renderToStaticMarkup(createElement(SevChips, { im }))
    expect(html).toContain('not matched')
    expect(html).toContain('no vulnerability signatures are loaded on this hub')
    expect(html).not.toContain('no known CVE')
    expect(renderToStaticMarkup(createElement(SevChips, { im: { ...im, matched: true, match_note: '' } }))).toContain('no known CVE')
  })
})

describe('unmatched images in the summary and the last-scan cell (CB-1)', () => {
  const sc = (over: Partial<NonNullable<RegistryConnectorRow['last_scan']>>) =>
    ({ scanned_epoch: 1, status: 'completed' as const, images: 2, ok: 2, critical: 0, high: 0, notes: [], gaps: 0, ...over })

  it('a zero over images that were not matched is not green, and the note says why', () => {
    const s = registrySummary([row({ last_scan: sc({ status: 'incomplete', unmatched: 2 }) })])
    expect([s.critical.value, s.critical.tone, s.critical.why]).toEqual([0, 'plain', 'in what was scanned'])
    expect(s.note).toMatch(/2 scanned images were not fully matched against CVEs/)
  })

  it('the last-scan detail counts them', () => {
    const l = lastScanLabel(row({ last_scan: sc({ status: 'incomplete', unmatched: 1, gaps: 1 }) }))
    expect(l.detail).toBe('2 of 2 images scanned (1 part could not be read); 1 scanned image was not fully matched against CVEs.')
  })
})

// ── CB-7: a restricted member is not told "No registry yet. Add one here" ─────
describe('registriesAccess (CB-7)', () => {
  it('withholds the list with the reason and hides the add button for a restricted member', () => {
    const a = registriesAccess({ restricted: true })
    expect(a.canAdd).toBe(false)
    expect(a.withheld).toBe(RESTRICTED_REGISTRIES)
    expect(a.withheld).toMatch(/workspace-wide/)
    expect(a.withheld).toMatch(/does not mean the workspace has no registry/)
  })

  it('changes nothing for an unrestricted member, or before the hub has answered', () => {
    expect(registriesAccess({ restricted: false })).toEqual({ canAdd: true, withheld: null })
    expect(registriesAccess(null)).toEqual({ canAdd: true, withheld: null })
  })
})
