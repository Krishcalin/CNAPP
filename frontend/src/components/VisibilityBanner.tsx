import { useEffect, useState } from 'react'
import { useLocation } from 'react-router'
import { EyeOff } from 'lucide-react'
import { myVisibility, VISIBILITY_LIVE } from '../api/visibility'
import { bannerText, type MyVisibility } from '../lib/visibility'
import { useWorkspace } from '../state/workspaceContext'

/**
 * Shown on every screen to a member restricted to visibility groups (P0.4). The hub
 * computes everything such a member sees over their groups and says so in each answer;
 * this is where the console says it, once, above every number on the page, so a subset
 * is never read as the workspace. Nothing renders for an unrestricted member, in sample
 * mode, or when the hub cannot be asked.
 */
export function VisibilityBanner() {
  const { active } = useWorkspace()
  // Asked again on every navigation: a restriction set or lifted while the console is
  // open is in force on the hub at once, and the banner should not lag it by a reload.
  const { pathname } = useLocation()
  const [view, setView] = useState<MyVisibility | null>(null)
  useEffect(() => {
    if (!VISIBILITY_LIVE) return
    let alive = true
    myVisibility(active)
      .then(v => { if (alive) setView(v) })
      .catch(() => { if (alive) setView(null) })
    return () => { alive = false }
  }, [active, pathname])
  const text = bannerText(view)
  if (!text) return null
  return (
    <div className="px-6 md:px-8 pt-4 max-w-[1440px] mx-auto" role="status">
      <div className="rounded-xl border px-4 py-2.5 text-sm flex items-start gap-2.5"
           style={{ borderColor: 'var(--med)', background: 'var(--medbg)' }}>
        <EyeOff size={16} className="mt-0.5 shrink-0" style={{ color: 'var(--med)' }} />
        <div className="flex-1 min-w-0 text-ink2">{text}</div>
      </div>
    </div>
  )
}
