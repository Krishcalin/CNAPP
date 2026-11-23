import { Fragment, useEffect, type ReactNode } from 'react'
import { NavLink } from 'react-router'
import { X } from 'lucide-react'
import { NAV_OVERVIEW, NAV_GROUPS, NAV_ADMIN, NAV_DASHBOARDS, type NavItem } from '../lib/nav'
import { DATA_MODE } from '../api/client'

function SectionHeader({ children, color }: { children: ReactNode; color?: string }) {
  // A colour makes a header vivid (the CSF functions, each its own hue) and a touch
  // bolder; without one the header keeps the muted ink3 treatment (Risk Dashboards,
  // Manage). The colour is a --csf-* theme token, so it follows light/dark mode.
  return (
    <div
      className={`mt-4 mb-1 px-3 text-[11px] uppercase tracking-wider ${
        color ? 'font-bold' : 'font-semibold text-ink3'
      }`}
      style={color ? { color } : undefined}
    >
      {children}
    </div>
  )
}

function Row({ item, onNavigate }: { item: NavItem; onNavigate?: () => void }) {
  const Icon = item.icon
  return (
    <NavLink
      to={item.to}
      end={item.to === '/'}
      onClick={onNavigate}
      className={({ isActive }) =>
        `relative flex items-center gap-3 rounded-lg px-3 py-2 text-sm font-medium transition-colors ${
          isActive ? 'bg-accentdim text-accent' : 'text-ink2 hover:bg-panel2 hover:text-ink'
        }`
      }
    >
      {({ isActive }) => (
        <>
          {isActive && <span className="absolute left-0 top-1.5 bottom-1.5 w-[3px] rounded-full ow-grad" />}
          <Icon size={17} strokeWidth={2} />
          <span>{item.label}</span>
          {item.hero && (
            <span className="ml-auto text-[10px] font-mono font-bold tracking-wide text-accent/70">HERO</span>
          )}
        </>
      )}
    </NavLink>
  )
}

export function Sidebar({ open = false, onClose }: { open?: boolean; onClose?: () => void }) {
  // Static 240px column on lg+; a slide-in drawer (with a scrim) below it so the console
  // is usable on a phone instead of giving most of the viewport to a sidebar that can't close.
  // Escape closes the mobile drawer.
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') onClose?.() }
    window.addEventListener('keydown', onKey)
    return () => window.removeEventListener('keydown', onKey)
  }, [open, onClose])
  return (
    <>
      {open && <div className="fixed inset-0 z-30 bg-black/40 lg:hidden" onClick={onClose} aria-hidden />}
      <aside
        className={`w-60 shrink-0 border-r border-line bg-panel flex flex-col
          fixed inset-y-0 left-0 z-40 transition-transform duration-200
          lg:static lg:z-auto lg:translate-x-0 ${open ? 'translate-x-0' : '-translate-x-full'}`}
      >
        <div className="h-14 flex items-center gap-2.5 px-5 border-b border-line">
          <img src="/monitorcloud-mark.png" alt="MonitorCloud" className="h-8 w-8 rounded-lg object-cover shadow" />
          <div className="leading-tight">
            <div className="font-extrabold tracking-tight text-ink">MonitorCloud</div>
            <div className="text-[11px] text-ink3 font-mono -mt-0.5">AWS CNAPP</div>
          </div>
          <button onClick={onClose} aria-label="Close navigation" className="ml-auto lg:hidden h-7 w-7 grid place-items-center rounded-lg text-ink3 hover:bg-panel2">
            <X size={16} />
          </button>
        </div>

        <nav className="flex-1 overflow-y-auto py-3 px-3 flex flex-col gap-0.5">
          {/* Overview is the cross-function landing and sits above the CSF groups. */}
          <Row item={NAV_OVERVIEW} onNavigate={onClose} />
          {/* The main posture screens, grouped under the six NIST CSF 2.0 functions
              (GOVERN -> IDENTIFY -> PROTECT -> DETECT -> RESPOND; RECOVER has no
              surface yet). The function name is the section header. */}
          {NAV_GROUPS.map((g) => (
            <Fragment key={g.fn}>
              <SectionHeader color={g.color}>{g.fn}</SectionHeader>
              {g.items.map((i) => <Row key={i.to} item={i} onNavigate={onClose} />)}
            </Fragment>
          ))}
          <SectionHeader>Risk Dashboards</SectionHeader>
          {NAV_DASHBOARDS.map((i) => <Row key={i.to} item={i} onNavigate={onClose} />)}
          <SectionHeader>Manage</SectionHeader>
          {/* "My Security" is a SESSION screen: in sample mode there is no session, so
              it would offer 2FA enrolment for a user who does not exist — and it does
              call /api/auth/*, which an offline demo must never do. Filtered here
              rather than inside the route so the dead entry is not even shown. */}
          {NAV_ADMIN.filter((i) => DATA_MODE === 'live' || i.to !== '/security')
                    .map((i) => <Row key={i.to} item={i} onNavigate={onClose} />)}
        </nav>

        <div className="p-3 border-t border-line flex items-center justify-between text-[12px] text-ink3 font-mono">
          <span>v2.35.0</span>
          <span className="rounded px-1.5 py-0.5" style={{ background: 'var(--panel2)' }}>
            {DATA_MODE === 'live' ? 'live' : 'sample'}
          </span>
        </div>
      </aside>
    </>
  )
}
