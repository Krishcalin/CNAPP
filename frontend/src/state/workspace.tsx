import { useCallback, useEffect, useLayoutEffect, useState, Fragment, type ReactNode } from 'react'
import { useSearchParams } from 'react-router'
import { me, type Me } from '../api/auth'
import { DATA_MODE, setRequestWorkspace } from '../api/client'
import { PANEL_PARAMS } from '../lib/deeplink'
import { chooseWorkspace } from '../lib/workspace'
import { WorkspaceCtx } from './workspaceContext'

/**
 * The workspace the console reads (R-60). lib/workspace.chooseWorkspace makes the
 * decision; this provider feeds it the user's memberships (/auth/me), every workspace
 * for a platform administrator (GET /workspaces), `?ws=` and the choice already in
 * force, and hands the result to the API client, which names it on every hub call.
 *
 * `?ws=` carries a specific choice so a link is shareable, the way `?scope=` carries
 * the scope (state/scope.tsx). A link without it (a sidebar click) keeps the choice in
 * force, and the parameter is put back. Switching workspace drops the scope and every
 * open panel, which belong to the old workspace, and remounts the screens so each one
 * reads again under the new header.
 *
 * Sample mode has no hub and no workspaces: the provider is a pass-through.
 */
const LIVE = DATA_MODE === 'live'
const API_BASE = (import.meta.env.VITE_API_BASE as string) ?? '/api'

/** GET /workspaces (a platform administrator's read), or null when it does not answer. */
async function listAllWorkspaces(): Promise<string[] | null> {
  try {
    const r = await fetch(`${API_BASE}/workspaces`, { headers: { Accept: 'application/json' } })
    if (!r.ok) return null
    const rows = (await r.json()) as { workspace_id?: string }[]
    return Array.isArray(rows) ? rows.map((w) => w.workspace_id).filter((w): w is string => !!w) : null
  } catch {
    return null
  }
}

export function WorkspaceProvider({ children }: { children: ReactNode }) {
  const [params, setParams] = useSearchParams()
  const [who, setWho] = useState<{ me: Me | null; all: string[] | null } | null>(LIVE ? null : { me: null, all: null })
  const [current, setCurrent] = useState<string | null>(null)
  const [rejected, setRejected] = useState<string | null>(null)

  useEffect(() => {
    if (!LIVE) return
    let alive = true
    ;(async () => {
      const m = await me().catch(() => null)
      const all = m?.is_superadmin ? await listAllWorkspaces() : null
      if (alive) setWho({ me: m, all })
    })()
    return () => { alive = false }
  }, [])

  const requested = params.get('ws')
  const choice = who ? chooseWorkspace({ me: who.me, all: who.all, requested, current }) : null
  const active = choice?.active ?? null

  // The client must name the workspace before any screen's first request. Layout effects
  // run before every passive effect, and every screen reads in a passive one (useFetch).
  useLayoutEffect(() => { setRequestWorkspace(active) }, [active])

  // Keep the URL and the remembered choice in step with the decision; name a refused value.
  useEffect(() => {
    if (!choice) return
    if (choice.rejected) setRejected(choice.rejected)
    if (current !== choice.active) setCurrent(choice.active)
    if ((requested || null) !== choice.urlValue) {
      setParams((prev) => {
        const p = new URLSearchParams(prev)
        if (choice.urlValue) p.set('ws', choice.urlValue)
        else p.delete('ws')
        return p
      }, { replace: true })
    }
  }, [choice?.active, choice?.urlValue, choice?.rejected, requested]) // eslint-disable-line react-hooks/exhaustive-deps

  // A pick changes the URL only: the URL is what the decision reads, so there is one
  // source of truth and no render in which the old URL could overrule the new pick.
  const setWorkspace = useCallback((ws: string) => {
    setRejected(null)
    setParams((prev) => {
      const p = new URLSearchParams(prev)
      p.set('ws', ws)
      // the scope and any open panel name things in the old workspace
      p.delete('scope')
      for (const k of PANEL_PARAMS) p.delete(k)
      return p
    }, { replace: false })
  }, [setParams])

  const dismissRejected = useCallback(() => setRejected(null), [])

  // Nothing renders until the workspace is known, so no request goes out without it.
  if (!choice) return <div className="auth-checking" aria-busy="true" />
  return (
    <WorkspaceCtx.Provider value={{ options: choice.options, active, setWorkspace, rejected, dismissRejected }}>
      <Fragment key={active ?? ''}>{children}</Fragment>
    </WorkspaceCtx.Provider>
  )
}
