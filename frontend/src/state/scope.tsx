import { createContext, useContext, useCallback, type ReactNode } from 'react'
import { useSearchParams } from 'react-router'
import { PANEL_PARAMS } from '../lib/deeplink'
import { resolveScopeParam } from '../lib/scopes'

// The account/region scope the whole console is viewed through: the org aggregate
// or a single onboarded account. Scope lives in the URL (`?scope=<account>`; absent
// ⇒ 'org') so a view is fully shareable — a pasted link carries both the scope AND
// any open panel, and the product tour drives everything by navigating to one URL.
//
// The scope is spliced into API paths, so a value that is not a scope (an account id,
// 'org', or a cnapp_ref scope uid) is refused HERE, where it enters (R-61): the console
// shows the organization and names the refused value (`rejected`) rather than sending
// `111111111111/notify?` to the hub as an account.
type ScopeValue = { scope: string; setScope: (s: string) => void; rejected: string | null }

const ScopeCtx = createContext<ScopeValue>({ scope: 'org', setScope: () => {}, rejected: null })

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

export const useScope = () => useContext(ScopeCtx)
export const isOrgScope = (s: string) => s === 'org'
