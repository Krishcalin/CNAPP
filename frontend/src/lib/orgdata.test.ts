/**
 * The organization graph, and the accounts that are missing from it.
 *
 * `loadGraph('org')` used to turn a failed account read into an empty graph, so Cloud
 * Assets and Identity drew a smaller estate with no notice (adversarial review
 * 2026-11-22). A failed or absent graph is now recorded in `unread`.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest'

const graph = vi.fn()
const listAccounts = vi.fn()
const listScopes = vi.fn()
const scopeGraph = vi.fn()
vi.mock('../api/client', () => ({ api: {
  graph: (id: string) => graph(id), listAccounts: () => listAccounts(),
  listScopes: () => listScopes(), scopeGraph: (uid: string) => scopeGraph(uid),
} }))

import { loadGraph, unreadNote, unscannedAccountsNote } from './orgdata'

const acct = (id: string, status = 'active') => ({ account_id: id, onboarding_status: status })
const G = (id: string) => ({ nodes: [{ id: `n-${id}`, kind: 'S3Bucket' }], edges: [] })

beforeEach(() => { graph.mockReset(); listAccounts.mockReset(); listScopes.mockReset(); scopeGraph.mockReset() })

describe('loadGraph in the organization', () => {
  it('names an account whose graph failed, and keeps the rest', async () => {
    listAccounts.mockResolvedValue([acct('111'), acct('222'), acct('333', 'pending')])
    graph.mockImplementation((id: string) => (id === '222' ? Promise.reject(new Error('500 boom')) : Promise.resolve(G(id))))
    const g = await loadGraph('org')
    expect(g.nodes.map((n) => n.id)).toEqual(['n-111'])
    expect(g.unread).toEqual([{ account: '222', error: '500 boom' }])
    expect(unreadNote(g.unread)).toContain('222: 500 boom')
  })

  it('names an active account that has no stored graph', async () => {
    listAccounts.mockResolvedValue([acct('111')])
    graph.mockResolvedValue(null)
    const g = await loadGraph('org')
    expect(g.nodes).toEqual([])
    expect(g.unread.map((u) => u.account)).toEqual(['111'])
  })

  it('has nothing unread when every account answered', async () => {
    listAccounts.mockResolvedValue([acct('111'), acct('222')])
    graph.mockImplementation((id: string) => Promise.resolve(G(id)))
    const g = await loadGraph('org')
    expect(g.unread).toEqual([])
    expect(unreadNote(g.unread)).toBeNull()
    expect(g.nodes.map((n) => (n as { account?: string }).account)).toEqual(['111', '222'])
  })
})

describe('loadGraph for one account', () => {
  it('still rejects when the read fails: one account has nothing to fall back on', async () => {
    graph.mockRejectedValue(new Error('403 no'))
    await expect(loadGraph('111')).rejects.toThrow('403 no')
  })
})

describe('loadGraph across every cloud', () => {
  const MG = 'azure.mg.prod'
  const SUB = 'azure.sub.0b1f6471-1bf0-4dda-aec3-111122223333'
  const K8S = 'k8s.cluster.abc'
  const scope = (uid: string, parent: string | null = null) => ({ scope_uid: uid, provider: uid.startsWith('k8s') ? 'kubernetes' : 'azure', parent_uid: parent })

  it('adds each scanned scope, skips one its scanned ancestor covers, and names the unscanned', async () => {
    listAccounts.mockResolvedValue([acct('111')])
    graph.mockImplementation((id: string) => Promise.resolve(G(id)))
    listScopes.mockResolvedValue([scope('111'), scope(MG), scope(SUB, MG), scope(K8S)].map((s, i) => (i === 0 ? { ...s, provider: 'aws' } : s)))
    scopeGraph.mockImplementation((uid: string) => Promise.resolve(
      uid === K8S ? { scope_uid: uid, scanned: false, graph: null } : { scope_uid: uid, scanned: true, graph: G(uid) }))
    const g = await loadGraph('org', 'all')
    expect(g.nodes.map((n) => (n as { account?: string }).account)).toEqual(['111', MG])
    expect(g.unread).toEqual([{ account: K8S, error: 'no scan has reached it' }])
    expect(unreadNote(g.unread)).toContain('or scope')
  })

  it('the default stays the AWS accounts: Identity and the Overview read AWS shapes', async () => {
    listAccounts.mockResolvedValue([acct('111')])
    graph.mockImplementation((id: string) => Promise.resolve(G(id)))
    await loadGraph('org')
    expect(listScopes).not.toHaveBeenCalled()
  })
})

// CA-6: an organization view is built from the scanned AWS accounts, and says so.
describe('unscannedAccountsNote', () => {
  it('never calls the view the whole estate', () => {
    for (const v of [null, {}, { accounts_without_scan: [] }, { accounts_without_scan: ['1'] }]) {
      const t = unscannedAccountsNote(v, 'these principals')
      expect(t).toMatch(/^Built from the scanned AWS accounts in view\. Other clouds are not in this view\./)
      expect(t).not.toMatch(/entire estate/)
    }
  })
  it('names the accounts with no completed scan, by the declared total', () => {
    expect(unscannedAccountsNote({ accounts_without_scan: ['111', '222'], accounts_without_scan_total: 2 }, 'these principals'))
      .toContain('2 active AWS accounts have no completed scan and are not in these principals: 111, 222.')
    expect(unscannedAccountsNote({ accounts_without_scan: ['111'], accounts_without_scan_total: 60, accounts_without_scan_truncated: true }, 'these images'))
      .toContain('60 active AWS accounts have no completed scan and are not in these images: 111 (+59 more).')
    expect(unscannedAccountsNote({ accounts_without_scan: ['111'] }, 'these figures'))
      .toContain('1 active AWS account has no completed scan and is not in these figures: 111.')
  })
  it('says so when every account is scanned', () => {
    expect(unscannedAccountsNote({ accounts_without_scan: [], accounts_without_scan_total: 0 }, 'x'))
      .toContain('Every active AWS account in view has a completed scan.')
  })
  it('does not imply full coverage when the hub did not declare it', () => {
    expect(unscannedAccountsNote({}, 'these principals'))
      .toContain('The hub did not say which active accounts have no completed scan, so these principals may not cover every account.')
  })
})
