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
vi.mock('../api/client', () => ({ api: { graph: (id: string) => graph(id), listAccounts: () => listAccounts() } }))

import { loadGraph, unreadNote } from './orgdata'

const acct = (id: string, status = 'active') => ({ account_id: id, onboarding_status: status })
const G = (id: string) => ({ nodes: [{ id: `n-${id}`, kind: 'S3Bucket' }], edges: [] })

beforeEach(() => { graph.mockReset(); listAccounts.mockReset() })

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
