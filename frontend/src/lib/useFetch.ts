import { useEffect, useState } from 'react'

export interface Async<T> {
  data: T | null
  loading: boolean
  error: string | null
}

/**
 * What one finished run of `fn` produced, tagged with the dependencies it ran for.
 *
 * The tag is the point. The hook used to keep `data` across a dependency change and
 * only reset `loading`/`error`, so a consumer that read `data` alone went on showing
 * the previous scope's rows under the new one — and kept showing them when the new
 * scope's fetch failed. A result is now shown only for the dependencies it answers.
 */
export interface Settled<T> {
  deps: readonly unknown[]
  data: T | null
  error: string | null
}

/** The comparison React itself applies to a dependency list (`Object.is`, per element). */
export function sameDeps(a: readonly unknown[], b: readonly unknown[]): boolean {
  return a.length === b.length && a.every((v, i) => Object.is(v, b[i]))
}

/**
 * The view a consumer gets for `deps`. A result settled for OTHER dependencies is
 * never returned — not as `data`, not as `error`: until this run finishes, the
 * answer is "loading", with nothing from the previous run attached to it.
 */
export function project<T>(settled: Settled<T> | null, deps: readonly unknown[]): Async<T> {
  if (settled === null || !sameDeps(settled.deps, deps)) return { data: null, loading: true, error: null }
  return { data: settled.data, loading: false, error: settled.error }
}

/** The message a failed run reports. */
export function errorText(e: unknown): string {
  return String((e as { message?: unknown } | null)?.message ?? e)
}

/** Run `fn` and settle its outcome against `deps`; a throw, sync or async, is an error. */
export function settle<T>(fn: () => Promise<T>, deps: readonly unknown[]): Promise<Settled<T>> {
  // a request the API layer refuses while building it (lib/urlpath.safePath) throws
  // synchronously; run fn inside the promise so it lands as an error, not a crash
  return new Promise<T>((resolve) => resolve(fn()))
    .then((data): Settled<T> => ({ deps, data, error: null }))
    .catch((e): Settled<T> => ({ deps, data: null, error: errorText(e) }))
}

/** Minimal async-data hook: re-runs `fn` when `deps` change, drops stale results. */
export function useFetch<T>(fn: () => Promise<T>, deps: unknown[]): Async<T> {
  const [settled, setSettled] = useState<Settled<T> | null>(null)
  useEffect(() => {
    let alive = true
    void settle(fn, deps).then((s) => { if (alive) setSettled(s) })
    return () => {
      alive = false
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
  return project(settled, deps)
}
