import { useCallback, type ReactNode } from 'react'
import { useSearchParams } from 'react-router'
import { PANEL_PARAMS } from '../lib/deeplink'
import { resolveScopeParam } from '../lib/scopes'
import { ScopeCtx } from './scope'

// The provider of the console's scope (state/scope.ts holds the context and its hooks,
// apart from this component so React fast refresh can reload it).
export function ScopeProvider({ children }: { children: ReactNode }) {
  const [params, setParams] = useSearchParams()
  const { scope, rejected } = resolveScopeParam(params.get('scope'))

  const setScope = useCallback(
    (s: string) => {
      setParams(
        (prev) => {
          const p = new URLSearchParams(prev)
          if (!s || s === 'org') p.delete('scope')
          else p.set('scope', s)
          // switching scope invalidates any open panel — its id belongs to the old
          // account, so drop every panel param rather than resolve it to nothing.
          for (const k of PANEL_PARAMS) p.delete(k)
          return p
        },
        { replace: false },
      )
    },
    [setParams],
  )

  return <ScopeCtx.Provider value={{ scope, setScope, rejected }}>{children}</ScopeCtx.Provider>
}
