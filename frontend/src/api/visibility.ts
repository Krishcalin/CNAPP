/**
 * Visibility groups (P0.4): the workspace-admin API and the caller's own view.
 *
 * NO SAMPLE FALLBACK, for the reason api/roles.ts gives: these are authorisation writes,
 * and a group editor that "worked" against a fixture would leave an operator believing
 * they had hidden something. In sample mode the screen says a hub is needed.
 *
 * Every call names the workspace it is about, in the path and in X-Workspace-Id, so a
 * member of several workspaces is answered for the one on screen.
 */
import { DATA_MODE } from './client'
import { safePath } from '../lib/urlpath'
import { workspaceHeaders } from '../lib/workspace'
import type { MyVisibility, Restriction, VisibilityGroup } from '../lib/visibility'

const API_BASE = (import.meta.env.VITE_API_BASE as string) ?? '/api'
export const VISIBILITY_LIVE = DATA_MODE === 'live'

async function call<T>(workspace: string | null, path: string, init?: RequestInit): Promise<T> {
  if (!VISIBILITY_LIVE) {
    throw new Error('Visibility groups are managed on a live hub; this console is showing sample data.')
  }
  const r = await fetch(`${API_BASE}${path}`, {
    credentials: 'same-origin',
    ...init,
    headers: { Accept: 'application/json', 'Content-Type': 'application/json',
               ...workspaceHeaders(workspace) },
  })
  if (!r.ok) {
    let detail = `${r.status} ${r.statusText}`
    try {
      const d = (await r.json()).detail
      if (typeof d === 'string') detail = d
    } catch { /* keep the status */ }
    throw new Error(detail)
  }
  return r.status === 204 ? (undefined as T) : ((await r.json()) as T)
}

export const myVisibility = (workspace: string | null) =>
  call<MyVisibility>(workspace, '/me/visibility')

export const listGroups = (ws: string) =>
  call<VisibilityGroup[]>(ws, safePath`/workspaces/${ws}/visibility-groups`)

export const createGroup = (ws: string, body: Record<string, unknown>) =>
  call<VisibilityGroup>(ws, safePath`/workspaces/${ws}/visibility-groups`,
                        { method: 'POST', body: JSON.stringify(body) })

export const updateGroup = (ws: string, groupId: string, body: Record<string, unknown>) =>
  call<VisibilityGroup>(ws, safePath`/workspaces/${ws}/visibility-groups/${groupId}`,
                        { method: 'PUT', body: JSON.stringify(body) })

export const deleteGroup = (ws: string, groupId: string) =>
  call<void>(ws, safePath`/workspaces/${ws}/visibility-groups/${groupId}`, { method: 'DELETE' })

export const listRestrictions = (ws: string) =>
  call<Restriction[]>(ws, safePath`/workspaces/${ws}/visibility-restrictions`)

export const setRestriction = (ws: string, principal: string, groupIds: string[]) =>
  call<Restriction>(ws, safePath`/workspaces/${ws}/visibility-restrictions/${principal}`,
                    { method: 'PUT', body: JSON.stringify({ group_ids: groupIds }) })

export const clearRestriction = (ws: string, principal: string) =>
  call<void>(ws, safePath`/workspaces/${ws}/visibility-restrictions/${principal}`,
             { method: 'DELETE' })
