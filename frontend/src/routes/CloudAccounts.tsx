import { useState } from 'react'
import { Plus, Cloud, Network, RefreshCw, Play, Trash2, Building2, TriangleAlert, Loader2 } from 'lucide-react'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty } from '../components/ui'
import { OnboardWizard } from '../components/OnboardWizard'
import { healthTone, relTime, acctLabel, scoreColor } from '../lib/format'
import { useDeepLinkPanel } from '../lib/deeplink'
import type { Account } from '../api/types'
import { CloudConnections } from './CloudConnections'

// The schema's org method is 'org'; 'stackset' is what the wizard used to send (the hub
// stores it as 'org' now) and may still sit in older records.
const isOrgOnboarded = (a: Account) => a.onboarding_method === 'org' || a.onboarding_method === 'stackset'

function Stat({ n, label, tone }: { n: number; label: string; tone: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-4 py-3 shadow-sm">
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{n}</div>
      <div className="text-xs text-ink3 mt-1">{label}</div>
    </div>
  )
}

/** What the last action on a row came to. Shown under the row: an action that failed, or
 *  that the hub cannot do, used to end with the row looking as if it had worked. */
type RowNote = { ok: boolean; text: string }

function Row({ a, busy, note, onRevalidate, onRescan, onOffboard, onSchedule }: {
  a: Account; busy: boolean; note?: RowNote
  onRevalidate: () => void; onRescan: () => void; onOffboard: () => void; onSchedule: (s: string) => void
}) {
  const tone = healthTone(a.health)
  const active = a.onboarding_status === 'active'
  const sched = a.scan_schedule && a.scan_schedule !== 'off' ? a.scan_schedule : 'off'
  return (
    <div className="rounded-xl border border-line bg-panel">
      <div className={`flex items-center gap-3 px-4 py-3 ${active ? '' : 'opacity-70'}`}>
        <span className="h-2.5 w-2.5 rounded-full shrink-0" style={{ background: tone.fg }} />
        <div className="min-w-0 w-52">
          <div className="text-sm font-semibold text-ink truncate flex items-center gap-1.5">
            {acctLabel(a.alias, a.account_id)}
            {isOrgOnboarded(a) && <Building2 size={12} className="text-ink3" aria-label="StackSet" />}
          </div>
          <div className="font-mono text-[12px] text-ink3">{a.account_id}</div>
        </div>
        <span className="text-xs text-ink3 w-24 hidden md:block">{a.enabled_regions.join(', ')}</span>
        <div className="w-20 text-right hidden sm:block">
          {a.posture_score != null
            ? <span className="font-mono text-sm font-bold tabular-nums" style={{ color: scoreColor(a.posture_score) }}>{a.posture_score.toFixed(0)}</span>
            : <span className="text-ink3 text-[12px]">not scored</span>}
          <div className="text-[11px] text-ink3">posture</div>
        </div>
        <span className="text-xs text-ink3 w-24 text-right hidden lg:block">{relTime(a.last_scan_at)}</span>
        <span className="ml-auto text-xs font-semibold px-2 py-0.5 rounded-full whitespace-nowrap" style={{ color: tone.fg, background: tone.bg }}>{tone.label}</span>
        <select value={sched} disabled={busy || !active} title="Scan cadence"
          onChange={(e) => onSchedule(e.target.value)}
          className="h-7 rounded-md border border-line bg-panel px-1.5 text-[12px] font-semibold text-ink2 hidden md:block disabled:opacity-40">
          <option value="off">manual</option>
          <option value="hourly">hourly</option>
          <option value="daily">daily</option>
          <option value="weekly">weekly</option>
        </select>
        <div className="flex items-center gap-0.5 shrink-0">
          <button onClick={onRevalidate} disabled={busy} title="Re-validate" className="h-7 w-7 grid place-items-center rounded-md text-ink3 hover:text-ink hover:bg-panel2 disabled:opacity-50">
            {busy ? <Loader2 size={14} className="animate-spin" /> : <RefreshCw size={14} />}
          </button>
          <button onClick={onRescan} disabled={busy || !active} title="Re-scan" className="h-7 w-7 grid place-items-center rounded-md text-ink3 hover:text-ink hover:bg-panel2 disabled:opacity-40"><Play size={14} /></button>
          <button onClick={onOffboard} disabled={busy} title="Offboard (not available from the console)" className="h-7 w-7 grid place-items-center rounded-md text-ink3 hover:text-[var(--crit)] hover:bg-panel2 disabled:opacity-50"><Trash2 size={14} /></button>
        </div>
      </div>
      {a.health_detail && (
        <div className="flex items-start gap-2 px-4 pb-3 text-xs" style={{ color: tone.fg }}>
          <TriangleAlert size={13} className="mt-0.5 shrink-0" /> {a.health_detail}
        </div>
      )}
      {note && (
        <div role="status" className="flex items-start gap-2 px-4 pb-3 text-xs" style={{ color: note.ok ? 'var(--ink2)' : 'var(--crit)' }}>
          {!note.ok && <TriangleAlert size={13} className="mt-0.5 shrink-0" />} {note.text}
        </div>
      )}
    </div>
  )
}

/** The AWS tab: accounts onboarded by a read-only role, and the wizard that adds one. */
function AwsAccounts() {
  const { data, loading, error } = useFetch<Account[]>(() => api.listAccounts(), [])
  const [added, setAdded] = useState<Account[]>([])
  const [overrides, setOverrides] = useState<Record<string, Partial<Account>>>({})
  const [notes, setNotes] = useState<Record<string, RowNote>>({})
  const [busyIds, setBusyIds] = useState<Set<string>>(new Set())
  // the onboarding wizard is deep-linkable (?onboard=1); its internal step stays local.
  const [wizard, setWizard] = useDeepLinkPanel('onboard')

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />

  const merged: Account[] = [...added, ...(data ?? [])]
    .map((a) => ({ ...a, ...overrides[a.account_id] }))
  const say = (id: string, ok: boolean, text: string) => setNotes((n) => ({ ...n, [id]: { ok, text } }))
  const why = (e: unknown) => (e as Error)?.message ?? String(e)

  const setBusy = (id: string, on: boolean) => setBusyIds((s) => { const n = new Set(s); if (on) n.add(id); else n.delete(id); return n })
  const revalidate = async (a: Account) => {
    setBusy(a.account_id, true)
    try {
      const v = await api.validate(a.account_id, isOrgOnboarded(a))
      setOverrides((o) => ({ ...o, [a.account_id]: { health: v.health, onboarding_status: v.health === 'healthy' ? 'active' : v.health === 'unauthorized' ? 'denied' : a.onboarding_status, health_detail: v.health === 'healthy' ? null : a.health_detail } }))
      say(a.account_id, true, `Re-validated: the hub reports this account ${v.health}.`)
    } catch (e) {
      // a failed re-validation left the old "Healthy" pill up, as if it had passed
      say(a.account_id, false, `Re-validation failed, so the health shown is the last one recorded: ${why(e)}`)
    } finally { setBusy(a.account_id, false) }
  }
  const rescan = async (a: Account) => {
    setBusy(a.account_id, true)
    try {
      await api.triggerScan([a.account_id])
      // QUEUED is all that is known. The last-scan time used to be stamped "just now"
      // here, before any scan had run, and stayed so if the job then failed.
      say(a.account_id, true, 'Scan queued. The last-scan time changes when the scan completes.')
    } catch (e) {
      say(a.account_id, false, `The scan was not queued: ${why(e)}`)
    } finally { setBusy(a.account_id, false) }
  }
  const offboard = (a: Account) => {
    // The hub has no route that offboards an account. This button used to ask "This stops
    // scanning it", then only hide the row in this browser: the hub kept the account and
    // kept scanning it, and it came back on reload (adversarial review 2026-11-22).
    say(a.account_id, false, 'Offboarding is not available from the console: the hub has no route for it, so nothing was changed. '
      + 'To stop scheduled scans set the cadence to manual; to revoke access delete the CloudFormation stack in the account.')
  }
  const schedule = async (a: Account, s: string) => {
    const before = a.scan_schedule
    setOverrides((o) => ({ ...o, [a.account_id]: { ...o[a.account_id], scan_schedule: s } }))  // optimistic
    try {
      await api.setSchedule(a.account_id, s)
      say(a.account_id, true, `Scan cadence set to ${s === 'off' ? 'manual' : s}.`)
    } catch (e) {
      // put the old cadence back: the dropdown stayed on "daily" for an account the hub
      // still held as manual, which read as continuous scanning switched on
      setOverrides((o) => ({ ...o, [a.account_id]: { ...o[a.account_id], scan_schedule: before } }))
      say(a.account_id, false, `The cadence was not changed: ${why(e)}`)
    }
  }

  const count = (fn: (a: Account) => boolean) => merged.filter(fn).length

  return (
    <div>
      <div className="flex items-center justify-between gap-4 mb-5 flex-wrap">
        <p className="text-ink2 text-sm">
          {merged.length} AWS account{merged.length === 1 ? '' : 's'} · keyless, role-based onboarding
        </p>
        <button onClick={() => setWizard('1')} data-tour="add-account" className="inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold text-white ow-grad shadow-sm hover:opacity-90">
          <Plus size={16} /> Add account
        </button>
      </div>

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-5">
        <Stat n={count((a) => a.onboarding_status === 'active')} label="Active" tone="var(--low)" />
        <Stat n={count((a) => a.health === 'degraded')} label="Degraded" tone="var(--med)" />
        <Stat n={count((a) => a.onboarding_status === 'pending')} label="Pending" tone="var(--info)" />
        <Stat n={count((a) => a.health === 'unauthorized')} label="Unauthorized" tone="var(--crit)" />
      </div>

      {merged.length === 0 ? (
        <Card><Empty icon={<Cloud size={28} />}>No accounts onboarded yet. Click <b>Add account</b> to connect your first AWS account.</Empty></Card>
      ) : (
        <div className="flex flex-col gap-2">
          {merged.map((a) => (
            <Row key={a.account_id} a={a} busy={busyIds.has(a.account_id)} note={notes[a.account_id]}
              onRevalidate={() => revalidate(a)} onRescan={() => rescan(a)} onOffboard={() => offboard(a)}
              onSchedule={(s) => schedule(a, s)} />
          ))}
        </div>
      )}

      {wizard === '1' && (
        <OnboardWizard
          onClose={() => setWizard(null)}
          onComplete={(a) => setAdded((cur) => [a, ...cur.filter((x) => x.account_id !== a.account_id)])}
        />
      )}
    </div>
  )
}

/**
 * Cloud Accounts: every cloud the hub scans, on one screen.
 *
 * AWS accounts and the other clouds' connections were two screens that each linked to the
 * other. They are onboarded differently (a role per AWS account; consent or a service
 * account per Azure tenant or Google Cloud organisation, held per workspace), so each
 * keeps its own tab, list and actions here rather than being forced into one table.
 * The tab is in the URL (`?tab=connections`); `/connections` redirects to it.
 */
const TABS = [
  { key: 'aws', label: 'AWS accounts', icon: Cloud },
  { key: 'connections', label: 'Azure & Google Cloud', icon: Network },
] as const

export function CloudAccounts() {
  const [tabParam, setTab] = useDeepLinkPanel('tab')
  const tab = tabParam === 'connections' ? 'connections' : 'aws'
  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-4">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><Cloud size={22} className="text-accent" /> Cloud Accounts</h1>
        <p className="text-ink2 text-sm mt-1">Every cloud MonitorCloud scans · keyless, read-only onboarding</p>
      </div>
      <div role="tablist" className="flex items-center gap-1 border-b border-line mb-5 overflow-x-auto">
        {TABS.map((t) => (
          <button key={t.key} role="tab" aria-selected={tab === t.key} onClick={() => setTab(t.key === 'aws' ? null : t.key)}
            className="relative px-3.5 py-2 text-sm font-semibold transition-colors whitespace-nowrap inline-flex items-center gap-1.5"
            style={{ color: tab === t.key ? 'var(--accent)' : 'var(--ink2)' }}>
            <t.icon size={15} /> {t.label}
            {tab === t.key && <span className="absolute left-2 right-2 -bottom-px h-[2px] rounded ow-grad" />}
          </button>
        ))}
      </div>
      {tab === 'aws' ? <AwsAccounts /> : <CloudConnections />}
    </div>
  )
}
