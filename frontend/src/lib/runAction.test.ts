import { afterEach, describe, expect, it, vi } from 'vitest'
import { actionError, confirmed, runAction } from './runAction'

describe('runAction (CB-11)', () => {
  it('reports a refused request instead of letting it vanish', async () => {
    const seen: (string | null)[] = []
    const ok = await runAction(() => Promise.reject(new Error('requires workspace admin')), (m) => seen.push(m), 'The connector was not enabled')
    expect(ok).toBe(false)
    // the previous error is cleared first, then the reason is set
    expect(seen).toEqual([null, 'The connector was not enabled: requires workspace admin'])
  })

  it('returns true and leaves no error on success', async () => {
    const seen: (string | null)[] = []
    expect(await runAction(async () => 1, (m) => seen.push(m))).toBe(true)
    expect(seen).toEqual([null])
  })

  it('never throws, whatever was thrown', async () => {
    const seen: (string | null)[] = []
    await expect(runAction(() => { throw 'boom' }, (m) => seen.push(m))).resolves.toBe(false)
    expect(seen[1]).toBe('boom')
  })

  it('a failure with no message still says something', () => {
    expect(actionError(new Error(''))).toBe('the request failed and gave no reason')
    expect(actionError(undefined, 'The rule was not deleted')).toBe('The rule was not deleted: the request failed and gave no reason')
  })
})

describe('confirmed (CB-13)', () => {
  afterEach(() => { vi.unstubAllGlobals() })

  it('asks the reader and returns the answer', () => {
    const asked: string[] = []
    vi.stubGlobal('window', { confirm: (q: string) => { asked.push(q); return true } })
    expect(confirmed('Remove ana@corp.example from this workspace?')).toBe(true)
    expect(asked).toEqual(['Remove ana@corp.example from this workspace?'])
    vi.stubGlobal('window', { confirm: () => false })
    expect(confirmed('x')).toBe(false)
  })

  it('is no where nothing can be asked: a destructive action never proceeds unconfirmed', () => {
    vi.stubGlobal('window', undefined)
    expect(confirmed('Delete?')).toBe(false)
  })
})
