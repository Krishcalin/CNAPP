import { useState, type ReactNode } from 'react'
import { Link, Outlet, useLocation } from 'react-router'
import { ArrowRight, Building2, ScanSearch, TriangleAlert } from 'lucide-react'
import { Sidebar } from './Sidebar'
import { TopBar } from './TopBar'
import { Card } from './ui'
import { VisibilityBanner } from './VisibilityBanner'
import { WorkspaceStatusBanner } from './WorkspaceStatusBanner'
import { useScope } from '../state/scope'
import { useWorkspace } from '../state/workspaceContext'
import { ALL_WORKSPACES } from '../lib/workspace'
import { isScopeAware, providerOf, scopeKindLabel } from '../lib/scopes'

/**
 * Under a non-AWS scope, a screen that still reads the AWS account routes shows this
 * instead of a request that would 404 and render as "no data". One place, with an
 * explicit list of what IS scope-aware (lib/scopes.SCOPE_AWARE_ROUTES), so a new
 * screen is honest about a cloud it has not been built for until it has.
 */
function ScopeGate({ children }: { children: ReactNode }) {
  const { scope, setScope } = useScope()
  const { pathname } = useLocation()
  const provider = providerOf(scope)
  if (!provider || provider === 'aws' || isScopeAware(pathname)) return <>{children}</>
  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <Card className="p-6">
        <div className="flex items-start gap-3">
          <ScanSearch size={20} className="text-accent mt-0.5 shrink-0" />
          <div className="text-sm text-ink2 flex flex-col gap-2">
            <div className="font-semibold text-ink">This screen reads AWS account data</div>
            <p>
              The scope is {/^[aeiou]/i.test(scopeKindLabel(scope)) ? 'an' : 'a'} {scopeKindLabel(scope)}. For this scope, Overview, Findings,
              Attack Paths, Inventory and Code Fixes read the scope's own scan. This screen does not do that yet. An empty
              screen would look like a clean result, so it is not shown.
            </p>
            <div className="flex items-center gap-4 flex-wrap">
              <Link to="/" className="inline-flex items-center gap-1 text-xs font-semibold text-accent">Overview <ArrowRight size={12} /></Link>
              <button onClick={() => setScope('org')} className="inline-flex items-center gap-1 text-xs font-semibold text-accent">
                <Building2 size={12} /> Switch to the organization
              </button>
            </div>
          </div>
        </div>
      </Card>
    </div>
  )
}

/**
 * A link whose `?scope=` or `?ws=` was refused says so (R-60, R-61). The console shows
 * the organization (or the workspace already in force) instead, and names the refused
 * value as text, so a crafted link is seen for what it is rather than silently obeyed
 * or silently dropped.
 */
function LinkNotices() {
  const { rejected: badScope, setScope } = useScope()
  const { rejected: badWs, dismissRejected, active } = useWorkspace()
  if (!badScope && !badWs) return null
  return (
    <div className="px-6 md:px-8 pt-4 max-w-[1440px] mx-auto flex flex-col gap-2" role="status">
      {badScope && (
        <div className="rounded-xl border px-4 py-2.5 text-sm flex items-start gap-2.5" style={{ borderColor: 'var(--high)', background: 'var(--highbg)' }}>
          <TriangleAlert size={16} className="mt-0.5 shrink-0" style={{ color: 'var(--high)' }} />
          <div className="flex-1 min-w-0 text-ink2">
            This link's scope <code className="font-mono text-ink break-all">{badScope}</code> is not an account id or a
            scope, so it was not used. Showing the organization.
          </div>
          <button onClick={() => setScope('org')} className="text-xs font-semibold text-accent shrink-0">Dismiss</button>
        </div>
      )}
      {badWs && (
        <div className="rounded-xl border px-4 py-2.5 text-sm flex items-start gap-2.5" style={{ borderColor: 'var(--high)', background: 'var(--highbg)' }}>
          <TriangleAlert size={16} className="mt-0.5 shrink-0" style={{ color: 'var(--high)' }} />
          <div className="flex-1 min-w-0 text-ink2">
            This link names the workspace <code className="font-mono text-ink break-all">{badWs}</code>, which you cannot
            read, so it was not used. {active ? <>Showing <b className="text-ink">{active === ALL_WORKSPACES ? 'all workspaces' : active}</b>.</> : 'Showing your workspace.'}
          </div>
          <button onClick={dismissRejected} className="text-xs font-semibold text-accent shrink-0">Dismiss</button>
        </div>
      )}
    </div>
  )
}

export function AppShell() {
  const [navOpen, setNavOpen] = useState(false)
  return (
    <div className="flex h-screen overflow-hidden">
      <Sidebar open={navOpen} onClose={() => setNavOpen(false)} />
      <div className="flex-1 flex flex-col min-w-0">
        <TopBar onMenu={() => setNavOpen(true)} />
        <main className="flex-1 overflow-y-auto">
          <LinkNotices />
          <WorkspaceStatusBanner />
          <VisibilityBanner />
          <ScopeGate><Outlet /></ScopeGate>
        </main>
      </div>
    </div>
  )
}
