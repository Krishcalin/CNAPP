import { useCallback, type ReactNode } from 'react'
import { useSearchParams } from 'react-router'
import { paramsForScope } from '../lib/deeplink'
import { resolveScopeParam } from '../lib/scopes'
import { ScopeCtx } from './scope'

// The provider of the console's scope (state/scope.ts holds the context and its hooks,
// apart from this component so React fast refresh can reload it).
export function ScopeProvider({ children }: { children: ReactNode }) {
  const [params, setParams] = useSearchParams()
  const { scope, rejected } = resolveScopeParam(params.get('scope'))

  const setScope = useCallback(
    (s: string) => {
      // switching scope invalidates any open panel — its id belongs to the old account —
      // but not the tab or the list/tree view the user is on (deeplink.paramsForScope).
      setParams((prev) => paramsForScope(prev, s), { replace: false })
    },
    [setParams],
  )

  return <ScopeCtx.Provider value={{ scope, setScope, rejected }}>{children}</ScopeCtx.Provider>
}
