import { useEffect, useState } from 'react'
import { useLocation } from 'react-router'
import { Lock } from 'lucide-react'
import { workspaceState, WORKSPACE_STATUS_LIVE } from '../api/workspaceStatus'
import { workspaceStatusText, type WorkspaceState } from '../lib/workspaceStatus'
import { useWorkspace } from '../state/workspaceContext'

/**
 * Shown on every screen of a suspended or archived workspace (review 2026-11-22, A-3).
 * A suspended workspace reads as usual and refuses every change; an archived one refuses
 * every request. Either way the reason is stated here, once, instead of being left to a
 * failed button or a page of empty panels. Nothing renders for an active workspace, in
 * sample mode, or when the hub cannot be asked.
 */
export function WorkspaceStatusBanner() {
  const { active } = useWorkspace()
  // Asked again on every navigation, like the visibility banner: a workspace restored
  // while the console is open should stop saying it is suspended without a reload.
  const { pathname } = useLocation()
  const [state, setState] = useState<WorkspaceState | null>(null)
  useEffect(() => {
    if (!WORKSPACE_STATUS_LIVE) return
    let alive = true
    workspaceState(active)
      .then(s => { if (alive) setState(s) })
      .catch(() => { if (alive) setState(null) })
    return () => { alive = false }
  }, [active, pathname])
  const text = workspaceStatusText(state)
  if (!text) return null
  return (
    <div className="px-6 md:px-8 pt-4 max-w-[1440px] mx-auto" role="status">
      <div className="rounded-xl border px-4 py-2.5 text-sm flex items-start gap-2.5"
           style={{ borderColor: 'var(--high)', background: 'var(--highbg)' }}>
        <Lock size={16} className="mt-0.5 shrink-0" style={{ color: 'var(--high)' }} />
        <div className="flex-1 min-w-0 text-ink2">{text}</div>
      </div>
    </div>
  )
}
