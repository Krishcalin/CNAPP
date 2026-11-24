import { useEffect, useMemo, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from 'react'
import { useNavigate } from 'react-router'
import { Search, Building2, CornerDownLeft, ArrowUp, ArrowDown, type LucideIcon } from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { NAV_MAIN, NAV_DASHBOARDS, NAV_ADMIN } from '../lib/nav'
import { acctLabel } from '../lib/format'
import { cap, ofTotal } from '../lib/cap'
import type { Account } from '../api/types'

type Kind = 'account' | 'page' | 'action'
interface Result { kind: Kind; key: string; label: string; sub?: string; icon: LucideIcon; run: () => void }

const KIND_LABEL: Record<Kind, string> = { account: 'Accounts', page: 'Pages', action: 'Actions' }
const MAX = 24

/**
 * The top-bar search was a placeholder input wired to nothing. This makes it a real
 * quick-switcher / command palette: type to jump to an account (switch scope), a page,
 * or a findings search. ⌘/Ctrl-K focuses it from anywhere; ↑/↓ + ↵ drive it.
 */
export function GlobalSearch() {
  const nav = useNavigate()
  const { setScope } = useScope()
  // a failed account list is said in the palette: listing none would read as "no match"
  const { data: accounts, error: accountsError } = useFetch<Account[]>(() => api.listAccounts(), [])
  const [q, setQ] = useState('')
  const [open, setOpen] = useState(false)
  const [sel, setSel] = useState(0)
  const inputRef = useRef<HTMLInputElement>(null)
  const boxRef = useRef<HTMLDivElement>(null)

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault(); inputRef.current?.focus(); setOpen(true)
      }
    }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [])

  // close on outside click
  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => { if (boxRef.current && !boxRef.current.contains(e.target as Node)) setOpen(false) }
    window.addEventListener('mousedown', onDown)
    return () => window.removeEventListener('mousedown', onDown)
  }, [open])

  const pages = useMemo(() => {
    const seen = new Set<string>()
    return [...NAV_MAIN, ...NAV_DASHBOARDS, ...NAV_ADMIN].filter((p) => !seen.has(p.to) && seen.add(p.to))
  }, [])

  // R-85: the palette cut its matches to MAX and said nothing, so a 25th account was
  // simply absent. The cut is now counted and the footer says "N of M"; the findings
  // search is appended after the cut so a long match list can no longer push it out.
  const { results, shown, total } = useMemo(() => {
    const ql = q.trim().toLowerCase()
    const matches: Result[] = []
    const match = (s: string) => !ql || s.toLowerCase().includes(ql)
    if (match('organization'))
      matches.push({ kind: 'account', key: 'org', label: 'Organization', sub: 'all accounts', icon: Building2, run: () => setScope('org') })
    for (const a of accounts ?? []) {
      const label = acctLabel(a.alias, a.account_id)
      if (match(label) || a.account_id.includes(ql))
        matches.push({ kind: 'account', key: a.account_id, label, sub: a.account_id, icon: Building2, run: () => setScope(a.account_id) })
    }
    for (const p of pages) if (match(p.label)) matches.push({ kind: 'page', key: p.to, label: p.label, icon: p.icon, run: () => nav(p.to) })
    const c = cap(matches, MAX)
    const out: Result[] = [...c.shown]
    if (ql) out.push({ kind: 'action', key: 'find', label: `Search findings for “${q.trim()}”`, icon: Search, run: () => nav(`/findings?q=${encodeURIComponent(q.trim())}`) })
    return { results: out, shown: c.shown.length, total: c.total }
  }, [q, accounts, pages, nav, setScope])

  useEffect(() => { setSel(0) }, [q])

  const choose = (r?: Result) => { if (!r) return; r.run(); setOpen(false); setQ(''); inputRef.current?.blur() }

  const onKeyDown = (e: ReactKeyboardEvent) => {
    if (e.key === 'ArrowDown') { e.preventDefault(); setSel((i) => Math.min(results.length - 1, i + 1)) }
    else if (e.key === 'ArrowUp') { e.preventDefault(); setSel((i) => Math.max(0, i - 1)) }
    else if (e.key === 'Enter') { e.preventDefault(); choose(results[sel]) }
    else if (e.key === 'Escape') { setOpen(false); inputRef.current?.blur() }
  }

  // group consecutive results by kind for section headers
  let lastKind: Kind | null = null

  return (
    <div ref={boxRef} className="flex-1 max-w-md relative hidden md:block">
      <Search size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-ink3" />
      <input
        ref={inputRef}
        value={q}
        onChange={(e) => { setQ(e.target.value); setOpen(true) }}
        onFocus={() => setOpen(true)}
        onKeyDown={onKeyDown}
        placeholder="Search accounts, pages, findings…"
        aria-label="Search accounts, pages and findings"
        className="w-full rounded-lg border border-line bg-panel2 pl-9 pr-12 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50"
      />
      <kbd className="absolute right-2.5 top-1/2 -translate-y-1/2 text-[11px] font-mono text-ink3 border border-line rounded px-1 py-0.5 pointer-events-none hidden lg:block">⌘K</kbd>

      {open && (results.length > 0 || accountsError) && (
        <div className="absolute left-0 top-full mt-1.5 z-30 w-full rounded-xl border border-line bg-panel shadow-lg p-1.5 max-h-[70vh] overflow-y-auto">
          {results.map((r, i) => {
            const header = r.kind !== lastKind ? (lastKind = r.kind, KIND_LABEL[r.kind]) : null
            const Icon = r.icon
            const active = i === sel
            return (
              <div key={`${r.kind}:${r.key}`}>
                {header && <div className="px-2.5 pt-2 pb-1 text-[11px] font-bold uppercase tracking-wider text-ink3">{header}</div>}
                <button
                  onMouseEnter={() => setSel(i)}
                  onClick={() => choose(r)}
                  className="flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm text-left"
                  style={active ? { background: 'var(--accentdim)' } : undefined}
                >
                  <Icon size={15} className={active ? 'text-accent' : 'text-ink3'} />
                  <span className={`flex-1 min-w-0 truncate ${active ? 'text-accent font-semibold' : 'text-ink'}`}>{r.label}</span>
                  {r.sub && <span className="font-mono text-[12px] text-ink3 shrink-0">{r.sub}</span>}
                  {active && <CornerDownLeft size={13} className="text-accent shrink-0" />}
                </button>
              </div>
            )
          })}
          {total > shown && (
            <div className="px-2.5 pt-2 text-[12px] text-ink3">Showing {ofTotal(shown, total)} matches. Type more to shorten the list.</div>
          )}
          {accountsError && (
            <div className="px-2.5 pt-2 text-[12px]" style={{ color: 'var(--crit)' }}>Accounts did not load, so none are listed: {accountsError}</div>
          )}
          <div className="flex items-center gap-3 px-2.5 pt-2 mt-1 border-t border-line2 text-[11px] text-ink3">
            <span className="inline-flex items-center gap-1"><ArrowUp size={10} /><ArrowDown size={10} /> navigate</span>
            <span className="inline-flex items-center gap-1"><CornerDownLeft size={10} /> select</span>
            <span>esc to close</span>
          </div>
        </div>
      )}
    </div>
  )
}
