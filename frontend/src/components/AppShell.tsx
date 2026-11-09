import { useState, type ReactNode } from 'react'
import { Link, Outlet, useLocation } from 'react-router'
import { ArrowRight, Building2, ScanSearch } from 'lucide-react'
import { Sidebar } from './Sidebar'
import { TopBar } from './TopBar'
import { Card } from './ui'
import { useScope } from '../state/scope'
import { providerOf, scopeKindLabel, SCOPE_AWARE_ROUTES } from '../lib/scopes'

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
  if (!provider || provider === 'aws' || SCOPE_AWARE_ROUTES.has(pathname)) return <>{children}</>
  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <Card className="p-6">
        <div className="flex items-start gap-3">
          <ScanSearch size={20} className="text-accent mt-0.5 shrink-0" />
          <div className="text-sm text-ink2 flex flex-col gap-2">
            <div className="font-semibold text-ink">This screen reads AWS account data</div>
            <p>
              The scope is {/^[aeiou]/i.test(scopeKindLabel(scope)) ? 'an' : 'a'} {scopeKindLabel(scope)}. For it, Overview, Findings,
              Attack Paths and Inventory read the scope's own scan; this screen does not yet, and showing it empty
              would read as a clean result.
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

export function AppShell() {
  const [navOpen, setNavOpen] = useState(false)
  return (
    <div className="flex h-screen overflow-hidden">
      <Sidebar open={navOpen} onClose={() => setNavOpen(false)} />
      <div className="flex-1 flex flex-col min-w-0">
        <TopBar onMenu={() => setNavOpen(true)} />
        <main className="flex-1 overflow-y-auto">
          <ScopeGate><Outlet /></ScopeGate>
        </main>
      </div>
    </div>
  )
}
