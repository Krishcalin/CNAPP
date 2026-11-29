/**
 * The status of the workspace on screen, read from the hub's answer to a cheap read the
 * console already makes (GET /me/visibility). No sample fallback: sample data has no
 * workspace to suspend.
 */
import { DATA_MODE } from './client'
import { workspaceHeaders } from '../lib/workspace'
import { readWorkspaceState, WORKSPACE_STATUS_HEADER, type WorkspaceState } from '../lib/workspaceStatus'

const API_BASE = (import.meta.env.VITE_API_BASE as string) ?? '/api'
export const WORKSPACE_STATUS_LIVE = DATA_MODE === 'live'

export async function workspaceState(workspace: string | null): Promise<WorkspaceState | null> {
  if (!WORKSPACE_STATUS_LIVE) return null
  const r = await fetch(`${API_BASE}/me/visibility`, {
    credentials: 'same-origin',
    headers: { Accept: 'application/json', ...workspaceHeaders(workspace) },
  })
  let detail: unknown
  if (!r.ok) {
    try { detail = (await r.json()).detail } catch { /* not JSON: the status is all there is */ }
  }
  return readWorkspaceState(r.status, r.headers.get(WORKSPACE_STATUS_HEADER), detail)
}
