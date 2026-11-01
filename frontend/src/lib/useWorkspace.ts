import { useEffect, useState } from 'react'
import { me } from '../api/auth'
import { DEFAULT_WORKSPACE, workspaceChoices } from './azureOnboarding'

/** The workspaces this user may connect a cloud into, and the one in use. Reads
 *  /auth/me once; a hub without it (the local dev server mounts no /auth routes)
 *  leaves the default workspace, and the hub refuses whatever the caller may not do. */
export function useWorkspaceChoice(enabled: boolean) {
  const [options, setOptions] = useState<string[]>([DEFAULT_WORKSPACE])
  const [workspace, setWorkspace] = useState(DEFAULT_WORKSPACE)
  const [ready, setReady] = useState(!enabled)
  useEffect(() => {
    if (!enabled) return
    let alive = true
    me().catch(() => null).then((m) => {
      if (!alive) return
      const c = workspaceChoices(m)
      setOptions(c.options)
      setWorkspace(c.initial)
      setReady(true)
    })
    return () => { alive = false }
  }, [enabled])
  return { options, workspace, setWorkspace, ready }
}
