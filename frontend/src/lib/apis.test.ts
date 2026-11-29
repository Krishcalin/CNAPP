/**
 * The APIs screen's logic, and its sample fixture held to the hub's own arithmetic.
 *
 * The rule the screen exists to keep: a property the scan did not establish renders the
 * REASON the hub gave, never a dash and never "off". `cellOf` is the one place a property
 * becomes text, so the rule is pinned here over every property of every sample entry.
 */
import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import {
  cellOf, withheldOf, issuesOf, summarize, filterEntries, sortEntries, bindingLabel,
  specsFor, sortFindings, fromOrg, orgCoverage, orgFromViews, emptyView, reasonOf, kindLabel, issueLabel, hostText,
  PROPERTIES, ISSUES, entryHeadline, postureTiles, establishedCount,
  type ApiEntry, type ApiInventoryView, type SpecBinding, type SpecFinding,
} from './apis'

const SAMPLE = path.resolve(__dirname, '../../public/sample')
const fixture = JSON.parse(fs.readFileSync(path.join(SAMPLE, 'apis.json'), 'utf8')) as {
  scopes: Record<string, ApiInventoryView>
}
const views = Object.values(fixture.scopes)
const allEntries = views.flatMap((v) => v.entries)
const AWS = fixture.scopes['123456789012']
const byId = (id: string) => allEntries.find((e) => e.entry_id === id)!

const entry = (over: Partial<ApiEntry>): ApiEntry => ({
  provider: 'aws', entry_id: 'apigw/x', kind: 'aws.apigateway.rest', name: 'x', region: 'us-east-1',
  hosts: [], exposure: 'public', auth: ['iam'],
  unauthenticated_routes: { items: [], total: 0, truncated: false },
  api_key_only_routes: { items: [], total: 0, truncated: false },
  routes: { items: ['GET /a'], total: 1, truncated: false },
  throttling: true, waf: true, tls: { policy: 'TLS_1_2', weak: false }, access_logging: true,
  backends: [], graph_node: 'apigw/x', detail: {}, not_established: {}, issues: [], ...over,
})

describe('a withheld figure shows its reason, never a dash', () => {
  it('every null property of every sample entry renders the hub\'s reason', () => {
    let seen = 0
    for (const e of allEntries) {
      for (const p of PROPERTIES) {
        const c = cellOf(e, p)
        expect(c.text, `${e.entry_id} ${p}`).not.toMatch(/^[—–-]?$/)
        if (c.tone === 'unknown') {
          seen += 1
          expect(c.text).toBe(reasonOf(e, p))
          if (e.not_established[p]) expect(c.text).toBe(e.not_established[p])
        }
      }
    }
    expect(seen).toBeGreaterThan(10)        // the fixture exercises the rule, not one cell
  })

  it('null is never rendered as off', () => {
    const e = entry({ throttling: null, waf: null, access_logging: null,
      not_established: { throttling: 'usage plans were not read' } })
    expect(cellOf(e, 'throttling')).toEqual({ text: 'usage plans were not read', tone: 'unknown',
      reason: 'usage plans were not read' })
    expect(cellOf(e, 'waf').text).not.toBe('Off')
    // a property with no reason still says what it is, rather than going blank
    expect(cellOf(e, 'access_logging').text).toBe('Access logging was not established by this scan')
  })

  it('false is "Off" and is bad on a public API, while WAF off on a private API is neutral', () => {
    expect(cellOf(entry({ throttling: false }), 'throttling')).toEqual({ text: 'Off', tone: 'bad' })
    expect(cellOf(entry({ exposure: 'private', waf: false }), 'waf').tone).toBe('neutral')
  })

  it('TLS reads the policy and says when it is weak', () => {
    expect(cellOf(entry({ tls: { policy: 'TLS_1_0', weak: true } }), 'tls'))
      .toEqual({ text: 'TLS_1_0 (weak)', tone: 'bad' })
    expect(cellOf(entry({ tls: { policy: null, weak: null }, not_established: { tls: 'managed by AWS' } }), 'tls').text)
      .toBe('managed by AWS')
  })

  it('auth lists the modes, and an open mode is bad', () => {
    expect(cellOf(entry({ auth: ['api_key', 'none'] }), 'auth')).toEqual({ text: 'API key, none', tone: 'bad' })
    expect(cellOf(entry({ auth: ['api_key'] }), 'auth').tone).toBe('warn')
    expect(cellOf(entry({ auth: null, not_established: { auth: 'methods not read' } }), 'auth').text).toBe('methods not read')
  })

  it('the open-route count is withheld with the auth reason when routes were not read', () => {
    const e = entry({ unauthenticated_routes: null, not_established: { auth: 'private API methods are not read' } })
    expect(cellOf(e, 'unauthenticated').text).toBe('private API methods are not read')
    expect(cellOf(entry({ unauthenticated_routes: { items: ['GET /'], total: 3, truncated: true } }), 'unauthenticated'))
      .toEqual({ text: '3', tone: 'bad' })
  })

  it('withheldOf lists every not-established property in order, hosts included', () => {
    const azure = allEntries.find((e) => e.kind === 'azure.apim')!
    expect(withheldOf(azure).map((w) => w.prop)).toEqual(['auth', 'throttling', 'waf', 'access_logging', 'backends', 'routes'])
    expect(withheldOf(entry({ not_established: { hosts: 'no host' } }))).toEqual([{ prop: 'hosts', label: 'Hosts', reason: 'no host' }])
  })
})

describe('the sample fixture is the hub\'s arithmetic', () => {
  it('every entry\'s issues are what cnapp_api_inventory.issues derives', () => {
    for (const e of allEntries) expect(e.issues, e.entry_id).toEqual(issuesOf(e))
  })

  it('every scope\'s summary is what cnapp_api_inventory.summary derives', () => {
    for (const v of views) expect(v.summary, v.scope_uid).toEqual(summarize(v.entries))
  })

  it('every scope view is shaped like the hub\'s answer', () => {
    for (const [uid, v] of Object.entries(fixture.scopes)) {
      expect(v.scope_uid).toBe(uid)
      expect(v.scanned).toBe(true)
      for (const e of v.entries) for (const p of PROPERTIES) {
        const value = p === 'tls' ? e.tls.weak : (e as unknown as Record<string, unknown>)[p]
        // a property is either stated or explained, never both and never neither
        expect(value === null, `${e.entry_id} ${p}`).toBe(p in e.not_established)
      }
    }
  })

  it('the spec summary counts the specs and their findings', () => {
    for (const v of views) {
      const st = v.specs.map((s) => s.binding.status)
      expect(v.spec_summary.total).toBe(v.specs.length)
      expect(v.spec_summary.bound).toBe(st.filter((x) => x === 'bound' || x === 'operator').length)
      expect(v.spec_summary.ambiguous).toBe(st.filter((x) => x === 'ambiguous').length)
      expect(v.spec_summary.unmatched).toBe(st.filter((x) => x === 'unmatched').length)
      const rules: Record<string, number> = {}
      for (const s of v.specs) for (const f of s.findings) rules[f.rule] = (rules[f.rule] ?? 0) + 1
      expect(v.spec_summary.findings).toEqual(rules)
    }
  })

  it('an entry lists exactly the specs bound to it', () => {
    for (const v of views) for (const e of v.entries) {
      expect(e.specs ?? [], e.entry_id).toEqual(specsFor(e, v.specs).map((s) => s.doc_id))
    }
  })

  it('demonstrates a bound, an ambiguous and an unmatched spec, and OAS-01/04/07', () => {
    expect(new Set(AWS.specs.map((s) => s.binding.status))).toEqual(new Set(['bound', 'ambiguous', 'unmatched']))
    const bound = AWS.specs.find((s) => s.binding.status === 'bound')!
    expect(bound.findings.map((f) => f.rule)).toEqual(expect.arrayContaining(['OAS-01', 'OAS-04', 'OAS-07']))
    const amb = AWS.specs.find((s) => s.binding.status === 'ambiguous')!
    expect(amb.binding.candidates).toHaveLength(2)
    for (const c of amb.binding.candidates) expect(AWS.entries.some((e) => e.entry_id === c)).toBe(true)
  })
})

describe('filters and ordering', () => {
  it('public only, with issues, provider, issue code and search compose', () => {
    expect(filterEntries(allEntries, { publicOnly: true }).every((e) => e.exposure === 'public')).toBe(true)
    expect(filterEntries(allEntries, { withIssues: true }).every((e) => e.issues.length > 0)).toBe(true)
    expect(filterEntries(allEntries, { provider: 'gcp' }).map((e) => e.provider)).toEqual(['gcp', 'gcp'])
    expect(filterEntries(allEntries, { issue: 'weak_tls' }).map((e) => e.name).sort()).toEqual(['apim-contoso', 'orders-api'])
    expect(filterEntries(allEntries, { q: 'acme-shop' }).map((e) => e.name).sort()).toEqual(['orders-api', 'storefront'])
    expect(filterEntries(allEntries, { q: 'cloud run' }).map((e) => e.name)).toEqual(['checkout'])
    expect(filterEntries(allEntries, { publicOnly: true, provider: 'aws', withIssues: true }).map((e) => e.name).sort())
      .toEqual(['orders-api', 'storefront'])
  })

  it('most issues first, then provider and name', () => {
    const sorted = sortEntries(allEntries)
    expect(sorted[0].name).toBe('orders-api')
    for (let i = 1; i < sorted.length; i++) expect(sorted[i - 1].issues.length).toBeGreaterThanOrEqual(sorted[i].issues.length)
  })
})

describe('labels', () => {
  const entries = AWS.entries
  const b = (over: Partial<SpecBinding>): SpecBinding => ({ status: 'bound', entry_id: null, candidates: [], notes: [], ...over })

  it('a bound spec names its API; one bound by target_resource says so', () => {
    expect(bindingLabel(b({ entry_id: 'apigw/a1b2c3d4e5' }), entries)).toMatchObject({ text: 'Bound to orders-api', tone: 'ok' })
    expect(bindingLabel(b({ status: 'operator', entry_id: 'apigw/a1b2c3d4e5' }), entries).detail).toMatch(/target_resource/)
  })

  it('an ambiguous spec names every candidate and claims none of them', () => {
    const l = bindingLabel(b({ status: 'ambiguous', candidates: ['apigw/a1b2c3d4e5', 'apigwv2/h7k2m9q4'] }), entries)
    expect(l.tone).toBe('warn')
    expect(l.text).toBe('Ambiguous: 2 candidate APIs')
    expect(l.detail).toContain('orders-api')
    expect(l.detail).toContain('storefront')
    expect(l.detail).toMatch(/not bound/)
  })

  it('an unmatched spec is visibly distinct and says its exposure is unknown', () => {
    const l = bindingLabel(b({ status: 'unmatched' }), entries)
    expect(l).toMatchObject({ text: 'Unmatched', tone: 'bad' })
    expect(l.detail).toMatch(/not established/)
  })

  it('issue, kind and host labels', () => {
    expect(ISSUES.map(issueLabel)).toEqual(['Unauthenticated route', 'API key only', 'No throttling', 'No WAF',
      'Weak TLS', 'Access logging off'])
    expect(kindLabel('azure.apim')).toBe('API Management')
    expect(kindLabel('something.new')).toBe('something.new')
    expect(hostText({ host: 'api.example.com', base_path: '/v2', source: 'custom-domain' })).toBe('api.example.com/v2')
  })

  it('findings: real findings before not-established ones, then by severity', () => {
    const f = (rule: string, status: 'FAIL' | 'WARN', severity: string): SpecFinding =>
      ({ rule, status, severity, title: '', count: 1, items: [], truncated: false, detail: '' })
    expect(sortFindings([f('OAS-05', 'WARN', 'LOW'), f('OAS-04', 'FAIL', 'MEDIUM'), f('OAS-07', 'FAIL', 'HIGH')])
      .map((x) => x.rule)).toEqual(['OAS-07', 'OAS-04', 'OAS-05'])
  })
})

describe('views', () => {
  it('the org view reads as a scanned scope view with no specs, declaring its cap', () => {
    const v = fromOrg({ scopes_scanned: 2, scopes_total: 2, summary: summarize(allEntries), entries: allEntries,
      entries_total: allEntries.length + 5, entries_truncated: true })
    expect(v.scanned).toBe(true)
    expect(v.org.notes).toEqual([])
    expect(v.specs).toEqual([])
    expect(v.entries_total).toBe(allEntries.length + 5)
    expect(v.entries_truncated).toBe(true)
  })

  it('an empty view is a scope no scan has reached, never an estate with no APIs', () => {
    const v = emptyView('azure.sub.x', 'azure')
    expect(v.scanned).toBe(false)
    expect(v.read).toBe(false)
    expect(v.summary.total).toBe(0)
  })

  it('the open-route column of a fixture entry with routes is its total, not the inline count', () => {
    expect(cellOf(byId('apigw/a1b2c3d4e5'), 'unauthenticated').text).toBe('1')
  })
})

describe('the detail page', () => {
  const base: ApiEntry = {
    provider: 'gcp', entry_id: 'x', kind: 'gcp.cloud_run', name: 'public-web', region: 'us-central1',
    hosts: [], exposure: 'public', auth: ['none'],
    unauthenticated_routes: { items: ['ANY /{proxy+}'], total: 1, truncated: false },
    api_key_only_routes: { items: [], total: 0, truncated: false },
    routes: { items: ['$default'], total: 1, truncated: false },
    throttling: null, waf: null, tls: { policy: null, weak: null }, access_logging: null,
    backends: [], graph_node: null, detail: {},
    not_established: { throttling: 'no request-rate setting', waf: 'not in the read', tls: 'managed', access_logging: 'judged elsewhere' },
    issues: ['unauthenticated'],
  }

  it('says the entry in one sentence from what was established', () => {
    expect(entryHeadline(base)).toEqual({ text: 'This API is reachable from the internet, and 1 route accepts a request with no credential.', tone: 'bad' })
    expect(entryHeadline({ ...base, exposure: 'private' }).tone).toBe('warn')
    const closed = { ...base, auth: ['iam'], unauthenticated_routes: { items: [], total: 0, truncated: false } }
    expect(entryHeadline(closed)).toEqual({ text: 'This API is reachable from the internet. Every route this scan read asks for a credential.', tone: 'ok' })
    expect(entryHeadline({ ...closed, api_key_only_routes: { items: ['GET /a', 'GET /b'], total: 2, truncated: false } }).text)
      .toBe('This API is reachable from the internet. 2 routes ask only for an API key.')
  })

  it('says which half was not established, and never calls that half fine', () => {
    const h = entryHeadline({ ...base, unauthenticated_routes: null })
    expect(h.text).toBe('This API is reachable from the internet. Whether its routes ask for a credential was not established.')
    expect(h.tone).toBe('warn')
    const unknown = entryHeadline({ ...base, exposure: null, auth: ['iam'], unauthenticated_routes: { items: [], total: 0, truncated: false } })
    expect(unknown.text).toMatch(/^Whether this API is reachable from the internet was not established\./)
    expect(unknown.tone).toBe('unknown')
  })

  it('gives a tile per posture property, and a withheld one carries no value', () => {
    const tiles = postureTiles(base)
    expect(tiles.map((t) => t.prop)).toEqual(['exposure', 'auth', 'throttling', 'waf', 'tls', 'access_logging'])
    expect(tiles[0]).toMatchObject({ established: true, value: 'Public', meaning: 'Reachable from the internet.' })
    expect(tiles[1]).toMatchObject({ established: true, value: 'none', tone: 'bad' })
    expect(tiles[2]).toMatchObject({ established: false, value: 'Not established', tone: 'unknown' })
    expect(establishedCount(base)).toEqual({ established: 2, total: 6 })
  })

  it('does not call a missing firewall bad on an API that is not public', () => {
    const t = postureTiles({ ...base, exposure: 'private', waf: false }).find((x) => x.prop === 'waf')!
    expect(t.tone).toBe('neutral')
    expect(t.meaning).toBe('No web application firewall is attached. The API is not public.')
  })
})

// ── review 2026-11-29, CB-4: an organization is not "scanned" and "read" by decree ──
describe('the organization view (CB-4)', () => {
  const base = { summary: summarize([]), entries: [], entries_total: 0, entries_truncated: false }

  it('an organization with no scanned scope is not scanned', () => {
    const v = fromOrg({ ...base, scopes_scanned: 0, scopes_total: 2, scopes_without_scan: ['a', 'b'], scopes_without_scan_total: 2 })
    expect(v.scanned).toBe(false)
    expect(v.org.notes).toEqual(['2 of 2 scopes have no stored scan (a, b). Their APIs are not in this list.'])
  })

  it('a partly scanned, partly read organization carries each gap into the view', () => {
    const v = fromOrg({
      ...base, scopes_scanned: 2, scopes_total: 3,
      scopes_without_scan: ['azure.sub.x'], scopes_without_scan_total: 1,
      scopes_not_read: ['111122223333'], scopes_not_read_total: 1,
      not_read: [{ scope_uid: '111122223333', surface: 'API inventory', why: 'the latest scan carries no API inventory' }], not_read_total: 3,
      sources: [{ scope_uid: '444455556666', source: 'apigateway:GetRestApis', read: false, detail: 'AccessDenied' }], sources_total: 1,
    })
    expect(v.scanned).toBe(true)
    expect(v.read).toBe(false)
    expect(v.org.scopes_scanned).toBe(2)
    expect(v.org.scopes_total).toBe(3)
    expect(v.org.notes).toEqual([
      '1 of 3 scopes has no stored scan (azure.sub.x). Their APIs are not in this list.',
      '1 scanned scope has no API inventory in its latest scan (111122223333). Their APIs were not read.',
    ])
    expect(v.not_read).toEqual([{ surface: '111122223333: API inventory', why: 'the latest scan carries no API inventory' }])
    expect(v.sources).toEqual([{ source: '444455556666: apigateway:GetRestApis', read: false, detail: 'AccessDenied' }])
    expect(v.not_read_note).toBe('+2 more unread surfaces')
  })

  it('a whole organization has no note', () => {
    const v = fromOrg({ ...base, scopes_scanned: 2, scopes_total: 2, scopes_without_scan: [], scopes_without_scan_total: 0,
      scopes_not_read: [], scopes_not_read_total: 0, not_read: [], not_read_total: 0, sources: [], sources_total: 0 })
    expect([v.scanned, v.read, v.org.notes, v.not_read_note]).toEqual([true, true, [], null])
  })

  it('an older hub that says nothing about coverage is not read as whole', () => {
    const v = fromOrg({ ...base, scopes_scanned: 1 })
    expect(v.org.scopes_total).toBeNull()
    expect(v.org.notes[0]).toMatch(/does not say how many scopes/)
  })

  it('a cut list of unscanned scopes says so', () => {
    const c = orgCoverage({ ...base, scopes_scanned: 1, scopes_total: 61, scopes_without_scan: ['a', 'b'], scopes_without_scan_total: 60 })
    expect(c.notes[0]).toBe('60 of 61 scopes have no stored scan (a, b, +58 more). Their APIs are not in this list.')
  })

  it('sample mode joins the fixture the way the hub does, unscanned scopes named', () => {
    const o = orgFromViews([...views, emptyView('azure.sub.never', 'azure')])
    expect(o.scopes_total).toBe(views.length + 1)
    expect(o.scopes_scanned).toBe(views.filter((v) => v.scanned).length)
    expect(o.scopes_without_scan).toContain('azure.sub.never')
    expect(o.entries.length).toBe(views.filter((v) => v.scanned).flatMap((v) => v.entries).length)
    expect(o.entries.every((e) => typeof e.scope_uid === 'string')).toBe(true)
  })
})
