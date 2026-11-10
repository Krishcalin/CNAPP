/**
 * R-61: `?scope=` was spliced unencoded into API paths. A deep link such as
 * `/?scope=111111111111%2Fnotify%3F&copilot=1` turned the copilot's POST into
 * `POST /accounts/111111111111/notify` under the victim's cookie, and `../org/...`
 * reached org-level routes. Two layers fix it: the scope is validated when it is read
 * from the URL (lib/scopes.resolveScopeParam, tested in scopes.test.ts), and every
 * path segment the API layer builds from a value goes through lib/urlpath.safePath.
 */
import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import { safePath, pathSegment } from './urlpath'

// What a browser does with the path: resolve it against the hub's origin.
const resolved = (p: string) => new URL(`/api${p}`, 'https://hub.example').pathname

describe('R-61 safePath keeps every value inside one path segment', () => {
  it('the review\'s attack strings stay inside the account segment', () => {
    expect(safePath`/accounts/${'111111111111/notify?'}/copilot`)
      .toBe('/accounts/111111111111%2Fnotify%3F/copilot')
    expect(resolved(safePath`/accounts/${'111111111111/notify?'}/copilot`))
      .toBe('/api/accounts/111111111111%2Fnotify%3F/copilot')
    expect(resolved(safePath`/accounts/${'123456789012/validate?org_mode=true&x='}/copilot`))
      .toBe('/api/accounts/123456789012%2Fvalidate%3Forg_mode%3Dtrue%26x%3D/copilot')
    expect(resolved(safePath`/accounts/${'../org/vulndb/refresh?'}/copilot`))
      .toBe('/api/accounts/..%2Forg%2Fvulndb%2Frefresh%3F/copilot')
    expect(resolved(safePath`/accounts/${'../scans/schedule-tick?'}/copilot`))
      .toBe('/api/accounts/..%2Fscans%2Fschedule-tick%3F/copilot')
    expect(safePath`/accounts/${'a#frag'}/summary`).toBe('/accounts/a%23frag/summary')
  })

  it('refuses a value the URL parser would read as a dot segment, or an empty one', () => {
    // '..' and '%2e%2e' survive encodeURIComponent and are resolved by the browser
    for (const v of ['..', '.', '', '%2e%2e', '.%2E', '%2e']) {
      expect(() => pathSegment(v)).toThrow()
    }
    expect(() => safePath`/accounts/${'..'}/copilot`).toThrow()
  })

  it('a valid id is unchanged, and numbers are accepted', () => {
    expect(safePath`/accounts/${'123456789012'}/summary`).toBe('/accounts/123456789012/summary')
    expect(safePath`/scopes/${'azure.tenant.0c5e8f3a-7d21'}/summary`).toBe('/scopes/azure.tenant.0c5e8f3a-7d21/summary')
    expect(safePath`/connectors/${'c1'}/rules/${7}`).toBe('/connectors/c1/rules/7')
    expect(safePath`/sample/account_${'123456789012'}_summary.json`).toBe('/sample/account_123456789012_summary.json')
  })
})

describe('R-61 the API layer builds no path from an unencoded value', () => {
  // Every template literal that starts a path (`/…${x}…` or `${API_BASE}/…${x}…`) must be
  // a safePath tag, and no path may be concatenated from a value with `+`. A query string
  // is built apart (URLSearchParams / encodeURIComponent) and appended after the path.
  const API = path.resolve(__dirname, '../api')
  const files = fs.readdirSync(API).filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'))

  it('finds the API files', () => {
    expect(files).toContain('client.ts')
  })

  it.each(files)('%s', (f) => {
    const src = fs.readFileSync(path.join(API, f), 'utf8')
    const bad: string[] = []
    // a template literal starting with '/' or '${API_BASE}/' that interpolates into the
    // PATH (before any '?'), not tagged safePath
    const tpl = /(safePath)?`(\$\{API_BASE\})?\/[^`?]*?\$\{(?!API_BASE\})/g
    for (const m of src.matchAll(tpl)) if (!m[1]) bad.push(m[0])
    // a sample fixture name built from a value, outside safePath
    const sampleTpl = /(safePath)?`(account|scope)_\$\{/g
    for (const m of src.matchAll(sampleTpl)) if (!m[1]) bad.push(m[0])
    // a path segment concatenated with '+' ('/accounts/' + id); a query string appended
    // after a finished path ('/org/vulns' + qs) is not one
    for (const m of src.matchAll(/'\/[a-z][^']*\/'\s*\+/g)) bad.push(m[0])
    expect(bad).toEqual([])
  })
})
