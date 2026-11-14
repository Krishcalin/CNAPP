/**
 * R-86 (2026-11-09 review): `useFetch` kept `data` when its dependencies changed, so a
 * consumer that read `data` alone rendered the previous scope's rows under the new
 * scope — and went on rendering them when the new scope's fetch failed. DriftCard did
 * exactly that: account A's posture trend shown on account B's Overview.
 *
 * There is no DOM test renderer in this project, so the hook is a thin shell over the
 * pure pieces tested here: `settle` (run + tag the outcome with its deps) and
 * `project` (what a consumer sees for the deps it is rendering with).
 */
import { describe, it, expect } from 'vitest'
import { project, sameDeps, settle, errorText, type Settled } from './useFetch'

const ok = <T>(deps: unknown[], data: T): Settled<T> => ({ deps, data, error: null })

describe('R-86 useFetch never shows one scope\'s result under another', () => {
  it('a result settled for scope A is not returned while scope B is loading', () => {
    const a = ok(['A'], { trend: 'A-trend' })
    expect(project(a, ['A'])).toEqual({ data: { trend: 'A-trend' }, loading: false, error: null })
    // the very first render with the new deps, before the effect has even started
    expect(project(a, ['B'])).toEqual({ data: null, loading: true, error: null })
  })

  it('a failed fetch for B reports B\'s error with no data — never A\'s data', async () => {
    const a = await settle(() => Promise.resolve('A-trend'), ['A'])
    expect(project(a, ['A']).data).toBe('A-trend')
    const b = await settle<string>(() => Promise.reject(new Error('503 from /accounts/B/trend')), ['B'])
    expect(project(b, ['B'])).toEqual({ data: null, loading: false, error: '503 from /accounts/B/trend' })
  })

  it('an error settled for A is not carried onto B either', async () => {
    const a = await settle<string>(() => Promise.reject(new Error('A failed')), ['A'])
    expect(project(a, ['B'])).toEqual({ data: null, loading: true, error: null })
  })

  it('is loading before anything has settled', () => {
    expect(project(null, [])).toEqual({ data: null, loading: true, error: null })
  })

  it('a reload counter in the deps is a new request, not a view of the old one', () => {
    const first = ok(['acct', 0], ['row'])
    expect(project(first, ['acct', 1])).toEqual({ data: null, loading: true, error: null })
  })
})

describe('settle', () => {
  it('turns a synchronous throw (a refused request) into an error, not a crash', async () => {
    const s = await settle<string>(() => { throw new Error('refused: unsafe path segment') }, ['x'])
    expect(s).toEqual({ deps: ['x'], data: null, error: 'refused: unsafe path segment' })
  })

  it('stringifies a rejection that is not an Error', async () => {
    expect((await settle<string>(() => Promise.reject('plain'), [])).error).toBe('plain')
    expect(errorText(null)).toBe('null')
  })
})

describe('sameDeps', () => {
  it('compares element-wise with Object.is, as React does', () => {
    expect(sameDeps(['a', 1], ['a', 1])).toBe(true)
    expect(sameDeps([NaN], [NaN])).toBe(true)
    expect(sameDeps(['a'], ['b'])).toBe(false)
    expect(sameDeps(['a'], ['a', 'b'])).toBe(false)
    expect(sameDeps([{}], [{}])).toBe(false)
  })
})
