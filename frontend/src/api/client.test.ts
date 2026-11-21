/**
 * The main data layer against a live hub, with fetch captured.
 *
 * R-60: every hub call carries the selected workspace (X-Workspace-Id), and none does
 *       when no workspace is selected (one workspace: the hub decides, as before).
 * R-61: a value from the URL lands in ONE path segment. The review's deep link
 *       `?scope=111111111111%2Fnotify%3F&copilot=1` turned the copilot's POST into
 *       `POST /accounts/111111111111/notify`; it now cannot leave the account segment.
 */
import { describe, it, expect, vi, beforeAll, afterAll, beforeEach } from 'vitest'

type Call = { url: string; method: string; headers: Record<string, string> }
const calls: Call[] = []
let client: typeof import('./client')

beforeAll(async () => {
  vi.stubEnv('VITE_DATA_SOURCE', 'live')
  vi.stubEnv('VITE_API_BASE', '/api')
  vi.resetModules()
  vi.stubGlobal('fetch', async (url: string, init: RequestInit = {}) => {
    calls.push({ url, method: init.method ?? 'GET', headers: { ...(init.headers as Record<string, string> ?? {}) } })
    return new Response('{}', { status: 200, headers: { 'Content-Type': 'application/json' } })
  })
  client = await import('./client')
})

afterAll(() => {
  vi.unstubAllEnvs()
  vi.unstubAllGlobals()
})

beforeEach(() => { calls.length = 0 })

const resolved = (u: string) => new URL(u, 'https://hub.example').pathname

describe('R-60 the main client names the workspace on every hub call', () => {
  it('runs against the live hub in this test', () => {
    expect(client.DATA_MODE).toBe('live')
  })

  it('sends X-Workspace-Id on GET, POST and PUT once a workspace is selected', async () => {
    client.setRequestWorkspace('ws-globex')
    await client.api.orgOverview()
    await client.api.accountSummary('123456789012')
    await client.api.copilot('org', 'what is exposed?')
    await client.api.setSchedule('123456789012', 'daily')
    expect(calls.length).toBe(4)
    for (const c of calls) expect(c.headers['X-Workspace-Id'], `${c.method} ${c.url}`).toBe('ws-globex')
  })

  it('sends none when no workspace is selected', async () => {
    client.setRequestWorkspace(null)
    await client.api.orgOverview()
    await client.api.copilot('org', 'q')
    for (const c of calls) expect(c.headers['X-Workspace-Id']).toBeUndefined()
  })
})

describe('R-61 a crafted scope cannot re-target a hub call', () => {
  it("the review's copilot deep link stays inside the account segment", async () => {
    client.setRequestWorkspace(null)
    await client.api.copilot('111111111111/notify?', 'q')
    await client.api.copilot('../org/vulndb/refresh?', 'q')
    await client.api.copilot('123456789012/validate?org_mode=true&x=', 'q')
    expect(calls.map((c) => `${c.method} ${resolved(c.url)}`)).toEqual([
      'POST /api/accounts/111111111111%2Fnotify%3F/copilot',
      'POST /api/accounts/..%2Forg%2Fvulndb%2Frefresh%3F/copilot',
      'POST /api/accounts/123456789012%2Fvalidate%3Forg_mode%3Dtrue%26x%3D/copilot',
    ])
  })

  it('the other routes the review named are encoded too', async () => {
    await client.api.remediationPlan('111111111111/notify?')
    await client.api.notifyAccount('../scans/schedule-tick?')
    await client.api.listVulns('../org/vulns?')
    expect(calls.map((c) => resolved(c.url))).toEqual([
      '/api/accounts/111111111111%2Fnotify%3F/remediation/plan',
      '/api/accounts/..%2Fscans%2Fschedule-tick%3F/notify',
      '/api/accounts/..%2Forg%2Fvulns%3F/vulns',
    ])
  })

  it('a dot segment is refused before any request is made', async () => {
    // refused synchronously or as a rejection; either way nothing is sent
    const refused = async (f: () => Promise<unknown>) => {
      try { await f() } catch { return true }
      return false
    }
    expect(await refused(() => client.api.copilot('..', 'q'))).toBe(true)
    expect(await refused(() => client.api.accountSummary('..'))).toBe(true)
    expect(calls).toEqual([])
  })
})

describe('a refused hub call says why', () => {
  // The Applications form showed "400 Bad Request" for a hub answer that read
  // "select a workspace before defining an application": the reason was dropped.
  const refuse = async (status: number, body: string, f: () => Promise<unknown>) => {
    const real = globalThis.fetch
    vi.stubGlobal('fetch', async () => new Response(body, { status, statusText: 'Bad Request' }))
    try { await f() } catch (e) { return (e as Error).message } finally { vi.stubGlobal('fetch', real) }
    return null
  }
  const app = { name: 'x', owner: '', portfolio: '', criticality: 'high', accounts: [], tag_selectors: [], resource_arns: [] }

  it('a write throws the hub\'s detail, not the status line', async () => {
    const msg = await refuse(400, '{"detail":"select a workspace before defining an application"}',
      () => client.api.createApplication(app))
    expect(msg).toBe('select a workspace before defining an application')
  })

  it('a read does too', async () => {
    expect(await refuse(400, '{"detail":"no such thing"}', () => client.api.listApplications())).toBe('no such thing')
  })

  it('a structured detail keeps the status beside it', async () => {
    const msg = await refuse(400, '{"detail":[{"loc":["body","name"],"msg":"required"}]}',
      () => client.api.createApplication(app))
    expect(msg).toContain('400 Bad Request')
    expect(msg).toContain('"msg":"required"')
  })

  it('a body that is not JSON falls back to the status line', async () => {
    expect(await refuse(400, '<html>', () => client.api.createApplication(app))).toBe('400 Bad Request')
  })
})
