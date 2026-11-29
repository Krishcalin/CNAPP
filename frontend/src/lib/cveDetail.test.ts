import { describe, expect, it } from 'vitest'
import {
  cveHref, cvssBand, cvssFigure, descriptionText, epssFigure, exposureTags, impactLines, intelNames,
  kevFigure, noAffectedText, versionText, httpHref,
} from './cveDetail'
import type { CveDetail } from '../api/types'

const HELD = { nvd: true, epss: true, kev: true, advisories: true }
const NONE = { nvd: false, epss: false, kev: false, advisories: false }
const summary = (over: Partial<CveDetail['summary']> = {}): CveDetail['summary'] => ({
  resources: 3, suppressed: 0, accounts: 2, reachable_from_internet: 1, on_attack_path: 1, reaches_crown: 1, with_fix: 2, ...over,
})

describe('the link', () => {
  it('encodes the id into the page path', () => {
    expect(cveHref('CVE-2021-44228')).toBe('/threat-intel/cve/CVE-2021-44228')
    expect(cveHref('ALPINE-CVE-1/2')).toBe('/threat-intel/cve/ALPINE-CVE-1%2F2')
  })
})

describe('the figures', () => {
  it('bands a CVSS base score', () => {
    expect([10, 9, 8.9, 7, 6.9, 4, 3.9, 0.1, 0].map((s) => cvssBand(s).label))
      .toEqual(['Critical', 'Critical', 'High', 'High', 'Medium', 'Medium', 'Low', 'Low', 'None'])
  })

  it('gives the score with where it came from', () => {
    expect(cvssFigure({ cvss: { value: 10, source: 'NVD' }, held: HELD })).toEqual({ value: '10.0', why: 'Critical · from NVD' })
  })

  it('tells a missing score from missing data', () => {
    expect(cvssFigure({ cvss: null, held: HELD })).toEqual({ value: null, why: 'The NVD data this hub holds has no score for this CVE.' })
    expect(cvssFigure({ cvss: null, held: NONE }).why).toBe('This hub holds no NVD data, so there is no base score.')
    expect(epssFigure({ epss: null, held: HELD }).why).toMatch(/has no score for this CVE/)
    expect(epssFigure({ epss: null, held: NONE }).why).toBe('This hub holds no EPSS data.')
  })

  it('gives EPSS as a chance, with a decimal only when it is small', () => {
    expect(epssFigure({ epss: 0.97, held: HELD }).value).toBe('97%')
    expect(epssFigure({ epss: 0.0234, held: HELD }).value).toBe('2.3%')
    expect(epssFigure({ epss: 0, held: HELD }).value).toBe('0.0%')
  })

  it('never says "not listed" without a catalog to look in', () => {
    expect(kevFigure({ kev: true, held: HELD }).value).toBe('Listed')
    expect(kevFigure({ kev: false, held: HELD }).value).toBe('Not listed')
    expect(kevFigure({ kev: false, held: NONE })).toEqual({ value: null, why: 'This hub holds no Known Exploited Vulnerabilities catalog.' })
  })
})

describe('the description', () => {
  it('is the NVD text, or the reason there is none', () => {
    expect(descriptionText({ description: 'A flaw.', held: HELD, advisories: [] })).toEqual({ text: 'A flaw.', why: '' })
    expect(descriptionText({ description: null, held: NONE, advisories: [] }).why).toBe('This hub holds no NVD data, so there is no NVD description.')
    const adv = [{ id: 'GHSA-x', summary: 's', details: null, details_truncated: false, published: null, modified: null, aliases: [], severity: [] }]
    expect(descriptionText({ description: null, held: HELD, advisories: adv }).why)
      .toBe('The NVD data this hub holds has no description for this CVE. The advisories below describe it.')
  })
})

describe('who exploits it', () => {
  it('says whether the feed names anyone', () => {
    const ti = { name: 'x', actors: [], campaigns: [], ransomware: [], actively_exploited: true }
    expect(intelNames({ threat_intel: null })).toBe(false)
    expect(intelNames({ threat_intel: ti })).toBe(false)
    expect(intelNames({ threat_intel: { ...ti, malware: ['Mirai'] } })).toBe(true)
    expect(intelNames({ threat_intel: { ...ti, actors: ['Hafnium'] } })).toBe(true)
  })
})

describe('the estate', () => {
  it('words what the figures add up to', () => {
    expect(impactLines({ summary: summary() })).toEqual([
      '3 resources in 2 accounts carry this vulnerability.',
      '1 of them is reachable from the internet.',
      '1 is on an attack path, and 1 can reach crown-jewel data or admin.',
      'A fixed version is recorded for 2 of them; the rest have none recorded.',
    ])
  })

  it('says none where there is none, and nothing when nothing carries it', () => {
    const quiet = impactLines({ summary: summary({ resources: 1, accounts: 1, reachable_from_internet: 0, on_attack_path: 0, reaches_crown: 0, with_fix: 0 }) })
    expect(quiet).toEqual([
      '1 resource in 1 account carries this vulnerability.',
      'None of them is reachable from the internet on a path MonitorCloud found.',
      'None is on a ranked attack path.',
      'No fixed version is recorded for any of them.',
    ])
    expect(impactLines({ summary: summary({ resources: 0 }) })).toEqual([])
  })

  it('tells nothing matched from everything matched being set aside', () => {
    expect(noAffectedText({ summary: summary({ resources: 0 }) })).toMatch(/It does not cover software MonitorCloud has not inventoried/)
    expect(noAffectedText({ summary: summary({ resources: 0, suppressed: 2 }) })).toMatch(/^No resource is counted as affected: the 2 matches found are set aside/)
  })

  it('tags a resource by its reachability, and says when no path was found', () => {
    expect(exposureTags({ reachable_from_internet: true, on_attack_path: true, reaches_crown: false }).map((t) => t.key)).toEqual(['internet', 'path'])
    expect(exposureTags({ reachable_from_internet: false, on_attack_path: false, reaches_crown: false })).toEqual([{ key: 'none', label: 'No path found', sev: '' }])
  })

  it('words the installed and fixed versions', () => {
    expect(versionText({ installed_version: '2.14.1', fixed_version: '2.15.0' })).toBe('2.14.1 → 2.15.0')
    expect(versionText({ installed_version: '2.14.1', fixed_version: null })).toBe('2.14.1 · no fixed version recorded')
    expect(versionText({ installed_version: null, fixed_version: null })).toBe('version not recorded · no fixed version recorded')
  })

  // An advisory's reference list is outside data: only http and https become links.
  it('makes a link only of an http or https reference', () => {
    expect(httpHref('https://nvd.nist.gov/vuln/detail/CVE-2021-44228')).toBe('https://nvd.nist.gov/vuln/detail/CVE-2021-44228')
    expect(httpHref(' http://example.com/a ')).toBe('http://example.com/a')
    expect(httpHref('data:text/html,<script>alert(1)</script>')).toBeNull()
    expect(httpHref('javascript:alert(1)')).toBeNull()
    expect(httpHref('JaVaScRiPt:alert(1)')).toBeNull()
    expect(httpHref('ftp://example.com/x')).toBeNull()
    expect(httpHref('//example.com/x')).toBeNull()
    expect(httpHref('not a url')).toBeNull()
    expect(httpHref(null)).toBeNull()
  })
})
