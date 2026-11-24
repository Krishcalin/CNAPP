import { useEffect, useState } from 'react'
import { Sparkles, Sun, Moon, ChevronDown, Building2, Check, Compass,
         LogOut, ShieldUser, Menu, Cloud, Layers } from 'lucide-react'
import { Link } from 'react-router'
import { GlobalSearch } from './GlobalSearch'
import { useScope } from '../state/scope'
import { useWorkspace } from '../state/workspaceContext'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { applyTheme, isDark } from '../lib/theme'
import { healthTone, acctLabel } from '../lib/format'
import { useTour } from '../lib/tour/TourProvider'
import { useDeepLinkPanel } from '../lib/deeplink'
import { me, logout, type Me } from '../api/auth'
import { DATA_MODE } from '../api/client'
import type { Account, ScopeRow } from '../api/types'
import { groupScopes, isAwsScope, scopeLabel, statusTone, PROVIDER_LABEL, KIND_LABEL } from '../lib/scopes'

function GroupHead({ label, count }: { label: string; count: number }) {
  return (
    <div className="px-2.5 pt-1.5 pb-1 text-[11px] font-bold uppercase tracking-wide text-ink3 flex items-center justify-between">
      <span>{label}</span><span className="font-normal normal-case tabular-nums">{count}</span>
    </div>
  )
}

function ScopeSwitcher() {
  const { scope, setScope } = useScope()
  const { data: accounts, error: accountsError } = useFetch(() => api.listAccounts(), [])
  // Every cloud's scopes (console v1). AWS accounts keep the list they always had; the
  // other clouds' scopes come from /scopes, grouped by cloud, each root followed by its
  // descendants. A hub that cannot answer leaves the switcher exactly as it was.
  const { data: scopes } = useFetch(() => api.listScopes().catch(() => [] as ScopeRow[]), [])
  const [open, setOpen] = useState(false)
  const list: Account[] = accounts ?? []
  const groups = groupScopes((scopes ?? []).filter((s) => s.provider !== 'aws'))
  const nOther = groups.reduce((n, g) => n + g.rows.length, 0)
  const current = scope === 'org' ? null : list.find((a) => a.account_id === scope)
  const currentRow = (scopes ?? []).find((s) => s.scope_uid === scope) ?? null
  const foreign = scope !== 'org' && !isAwsScope(scope)
  const label = scope === 'org' ? 'Organization' : foreign ? scopeLabel(currentRow, scope) : acctLabel(current?.alias, scope)
  const Icon = foreign ? Cloud : Building2

  const pick = (s: string) => { setScope(s); setOpen(false) }

  return (
    <div className="relative">
      <button
        onClick={() => setOpen((o) => !o)}
        data-tour="scope-switcher"
        className="flex items-center gap-2 rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm font-semibold text-ink hover:border-accent/40 transition-colors"
      >
        <Icon size={15} className="text-ink3" />
        <span>{label}</span>
        {scope !== 'org' && <span className="font-mono text-xs text-ink3 max-w-[16rem] truncate">{scope}</span>}
        <ChevronDown size={14} className="text-ink3" />
      </button>

      {open && (
        <>
          <div className="fixed inset-0 z-20" onClick={() => setOpen(false)} />
          <div className="absolute left-0 top-full mt-1.5 z-30 w-80 max-h-[70vh] overflow-y-auto rounded-xl border border-line bg-panel shadow-lg p-1.5">
            <button
              onClick={() => pick('org')}
              className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm hover:bg-panel2 text-left"
            >
              <Building2 size={15} className="text-ink3" />
              <span className="font-semibold text-ink flex-1">Organization</span>
              <span className="text-xs text-ink3">{accountsError ? 'accounts unavailable' : `${list.length} accounts`}{nOther ? ` · ${nOther} scope${nOther === 1 ? '' : 's'}` : ''}</span>
              {scope === 'org' && <Check size={15} className="text-accent" />}
            </button>
            <div className="my-1 border-t border-line2" />
            {/* an empty list here would read as "no account is onboarded" */}
            {accountsError && (
              <div className="px-2.5 py-2 text-xs" style={{ color: 'var(--crit)' }}>The account list did not load: {accountsError}</div>
            )}
            {nOther > 0 && <GroupHead label="AWS" count={list.length} />}
            {list.map((a) => {
              const tone = healthTone(a.health)
              return (
                <button
                  key={a.account_id}
                  onClick={() => pick(a.account_id)}
                  className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm hover:bg-panel2 text-left"
                >
                  <span className="h-2 w-2 rounded-full shrink-0" style={{ background: tone.fg }} />
                  <span className="flex-1 min-w-0">
                    <span className="font-semibold text-ink block truncate">{acctLabel(a.alias, a.account_id)}</span>
                    <span className="font-mono text-[12px] text-ink3">{a.account_id}</span>
                  </span>
                  {scope === a.account_id && <Check size={15} className="text-accent" />}
                </button>
              )
            })}
            {groups.map((g) => (
              <div key={g.provider}>
                <div className="my-1 border-t border-line2" />
                <GroupHead label={PROVIDER_LABEL[g.provider]} count={g.rows.length} />
                {g.rows.map((r) => {
                  const tone = statusTone(r.status)
                  return (
                    <button
                      key={r.scope_uid}
                      onClick={() => pick(r.scope_uid)}
                      title={`${r.scope_uid} · ${tone.label}`}
                      className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm hover:bg-panel2 text-left"
                      style={{ paddingLeft: 10 + r.depth * 14 }}
                    >
                      <span className="h-2 w-2 rounded-full shrink-0" style={{ background: tone.fg }} />
                      <span className="flex-1 min-w-0">
                        <span className="font-semibold text-ink block truncate">{scopeLabel(r, r.scope_uid)}</span>
                        <span className="text-[12px] text-ink3 block truncate">{KIND_LABEL[r.kind] ?? r.kind} · <span className="font-mono">{r.native_id}</span></span>
                      </span>
                      {scope === r.scope_uid && <Check size={15} className="text-accent" />}
                    </button>
                  )
                })}
              </div>
            ))}
          </div>
        </>
      )}
    </div>
  )
}

/**
 * The workspace every screen reads (R-60). Shown only when there is a choice: a user
 * in one workspace sees what they always saw, with no control that does nothing. The
 * active workspace is always named, so a multi-workspace view is never read as "the
 * organization" without saying whose.
 */
function WorkspaceSwitcher() {
  const { options, active, setWorkspace } = useWorkspace()
  const [open, setOpen] = useState(false)
  if (options.length < 2) return null
  const current = options.find((o) => o.id === active)
  const label = current?.label ?? active ?? 'Workspace'
  return (
    <div className="relative">
      <button
        onClick={() => setOpen((o) => !o)}
        aria-label={`Workspace: ${label}`}
        title="Every screen shows data from this workspace"
        className="flex items-center gap-2 rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm font-semibold text-ink hover:border-accent/40 transition-colors"
      >
        <Layers size={15} className="text-ink3" />
        <span className="max-w-[12rem] truncate">{label}</span>
        <ChevronDown size={14} className="text-ink3" />
      </button>
      {open && (
        <>
          <div className="fixed inset-0 z-20" onClick={() => setOpen(false)} />
          <div className="absolute left-0 top-full mt-1.5 z-30 w-72 max-h-[70vh] overflow-y-auto rounded-xl border border-line bg-panel shadow-lg p-1.5">
            <GroupHead label="Workspace" count={options.length} />
            {options.map((o) => (
              <button
                key={o.id}
                onClick={() => { setOpen(false); if (o.id !== active) setWorkspace(o.id) }}
                className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm hover:bg-panel2 text-left"
              >
                <span className="flex-1 min-w-0">
                  <span className="font-semibold text-ink block truncate">{o.label}</span>
                  {o.role && <span className="text-[12px] text-ink3">{o.role}</span>}
                </span>
                {o.id === active && <Check size={15} className="text-accent" />}
              </button>
            ))}
          </div>
        </>
      )}
    </div>
  )
}


/**
 * Who is signed in, and the way out.
 *
 * Renders NOTHING in sample mode. The offline demo reads static fixtures and has no
 * session at all, so a user chip there would name a person who does not exist and a
 * Log out button would do nothing — both of which teach the wrong thing about how
 * the product works.
 */
function UserMenu() {
  const [user, setUser] = useState<Me | null>(null)
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  // `tick` re-runs the identity fetch. TopBar mounts ONCE inside AppShell and never
  // remounts on client-side navigation, so with `[]` deps a single transient failure
  // — one 502 from a proxy restarting — left `user` null forever and removed the only
  // Log out control for the life of the tab, on a console that was otherwise working
  // perfectly. Opening the menu retries, which also refreshes a stale privilege
  // label rather than asserting one taken at page load.
  const [tick, setTick] = useState(0)

  useEffect(() => {
    if (DATA_MODE !== 'live') return
    let cancelled = false
    let timer: ReturnType<typeof setTimeout> | undefined
    let attempt = 0

    // THE RETRY CANNOT LIVE ON THE MENU. Opening it refreshes a stale label, but
    // it is unreachable in the one case that matters: this component renders
    // NOTHING while `user` is null, so the toggle that would trigger the retry
    // does not exist precisely when a retry is needed. A failure not retried
    // here is therefore permanent for the life of the tab, and the only Log out
    // control never comes back.
    const load = () => {
      me().then((u) => { if (!cancelled && u) setUser(u) })
          .catch(() => {
            if (cancelled || attempt >= 5) return   // AuthGate owns a real 401
            timer = setTimeout(load, Math.min(30_000, 1000 * 2 ** attempt++))
          })
    }
    load()

    // Returning to a tab that failed while it was hidden should not require a
    // reload to get the control back.
    const onFocus = () => { attempt = 0; load() }
    window.addEventListener('focus', onFocus)
    return () => {
      cancelled = true
      if (timer) clearTimeout(timer)
      window.removeEventListener('focus', onFocus)
    }
  }, [tick])

  if (DATA_MODE !== 'live' || !user) return null

  async function signOut() {
    setBusy(true)
    setError('')
    try {
      await logout()
    } catch {
      // DO NOT REDIRECT. logout() throws only when the sign-out genuinely did not
      // happen — a non-2xx or the 5s timeout — which means the session and its
      // cookie are still live on the server. Showing a login form at that point
      // tells the user they signed out when they did not, and one Back press puts
      // them straight back into an authenticated console. Saying so is the only
      // honest option; the alternative is a lie the UI cannot detect afterwards.
      setBusy(false)
      setError('Sign-out failed — you are still signed in. Try again.')
      return
    }
    // replace(), not assign(): a signed-out console should not be one Back press
    // away. A full document load also guarantees no authenticated state survives in
    // memory.
    window.location.replace('/login')
  }

  const label = user.display_name || user.username

  return (
    <div className="relative">
      <button
        onClick={() => { setOpen((o) => !o); setTick((t) => t + 1) }}
        // Named explicitly because the visible name is hidden below `lg`, which
        // leaves the avatar's single initial as the button's ENTIRE accessible name
        // — "K, button". `title` does not rescue that: it is only a fallback for a
        // control with no text content at all, and the initial counts as content.
        // ScopeSwitcher gets its name for free from a label that is always visible.
        aria-label={`Account menu — signed in as ${user.username}`}
        title={`Signed in as ${user.username}`}
        className="flex items-center gap-2 rounded-lg border border-line bg-panel2 px-2.5 py-1.5 text-sm font-semibold text-ink hover:border-accent/40 transition-colors"
      >
        <span className="grid h-6 w-6 place-items-center rounded-full ow-grad text-[12px] font-bold text-white">
          {label.slice(0, 1).toUpperCase()}
        </span>
        <span className="hidden lg:inline max-w-[10rem] truncate">{label}</span>
        <ChevronDown size={14} className="text-ink3" />
      </button>

      {open && (
        <>
          <div className="fixed inset-0 z-20" onClick={() => setOpen(false)} />
          <div className="absolute right-0 top-full mt-1.5 z-30 w-60 rounded-xl border border-line bg-panel shadow-lg p-1.5">
            <div className="px-2.5 py-2">
              <p className="text-sm font-semibold text-ink truncate">{label}</p>
              <p className="text-xs text-ink3 truncate">{user.username}</p>
              {user.is_superadmin && (
                <p className="mt-1 text-[12px] font-semibold text-accent">Platform administrator</p>
              )}
            </div>
            <div className="my-1 border-t border-line2" />
            <Link
              to="/security"
              onClick={() => setOpen(false)}
              className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm text-ink hover:bg-panel2"
            >
              <ShieldUser size={15} className="text-ink3" />
              <span>My security</span>
            </Link>
            {error && (
              <p className="px-2.5 py-1.5 text-xs text-crit" role="alert">{error}</p>
            )}
            <button
              onClick={signOut}
              disabled={busy}
              className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm text-ink hover:bg-panel2 disabled:opacity-60"
            >
              <LogOut size={15} className="text-ink3" />
              <span>{busy ? 'Signing out…' : 'Log out'}</span>
            </button>
          </div>
        </>
      )}
    </div>
  )
}

export function TopBar({ onMenu }: { onMenu?: () => void }) {
  const [dark, setDark] = useState(isDark())
  const toggleTheme = () => { const d = !dark; applyTheme(d); setDark(d) }
  const { openGallery } = useTour()
  const [, setCopilot] = useDeepLinkPanel('copilot')

  return (
    <header className="h-14 shrink-0 border-b border-line bg-panel/85 backdrop-blur flex items-center gap-3 px-5 sticky top-0 z-10">
      <button onClick={onMenu} aria-label="Open navigation" className="lg:hidden h-9 w-9 -ml-1 grid place-items-center rounded-lg border border-line bg-panel2 text-ink2 hover:text-ink shrink-0">
        <Menu size={16} />
      </button>
      <WorkspaceSwitcher />
      <ScopeSwitcher />

      <GlobalSearch />

      <div className="flex-1 md:hidden" />

      <button
        onClick={toggleTheme}
        title="Toggle theme"
        className="h-9 w-9 grid place-items-center rounded-lg border border-line bg-panel2 text-ink2 hover:text-ink transition-colors"
      >
        {dark ? <Sun size={16} /> : <Moon size={16} />}
      </button>

      <button
        onClick={openGallery}
        title="Take a guided tour"
        className="flex items-center gap-2 rounded-lg border border-line bg-panel2 px-3 py-1.5 text-sm font-semibold text-ink2 hover:text-ink hover:border-accent/40 transition-colors"
      >
        <Compass size={15} />
        <span className="hidden lg:inline">Take a tour</span>
      </button>

      <button
        onClick={() => setCopilot('1')}
        title="Ask MonitorCloud. Answers are based on your scan data."
        className="flex items-center gap-2 rounded-lg px-3 py-1.5 text-sm font-semibold text-white ow-grad shadow-sm hover:opacity-90 transition-opacity">
        <Sparkles size={15} />
        <span className="hidden sm:inline">Ask MonitorCloud</span>
      </button>

      <UserMenu />
    </header>
  )
}
