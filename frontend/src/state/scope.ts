import { createContext, useContext } from 'react'

// The account/region scope the whole console is viewed through: the org aggregate
// or a single onboarded account. Scope lives in the URL (`?scope=<account>`; absent
// ⇒ 'org') so a view is fully shareable — a pasted link carries both the scope AND
// any open panel, and the product tour drives everything by navigating to one URL.
//
// The scope is spliced into API paths, so a value that is not a scope (an account id,
// 'org', or a cnapp_ref scope uid) is refused HERE, where it enters (R-61): the console
// shows the organization and names the refused value (`rejected`) rather than sending
// `111111111111/notify?` to the hub as an account.
export type ScopeValue = { scope: string; setScope: (s: string) => void; rejected: string | null }

export const ScopeCtx = createContext<ScopeValue>({ scope: 'org', setScope: () => {}, rejected: null })

export const useScope = () => useContext(ScopeCtx)
export const isOrgScope = (s: string) => s === 'org'
