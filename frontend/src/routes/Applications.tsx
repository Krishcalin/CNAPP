/**
 * Applications — the AD-02 registry, editable.
 *
 * WHY THE WARNINGS ARE THE FEATURE
 * --------------------------------
 * A mis-scoped application does not fail. It saves, renders a scorecard, reports
 * zero findings, and is indistinguishable from an application that is genuinely
 * clean — until somebody acts on it. The API returns `warnings` WITH the object
 * for exactly this reason, and this screen shows them next to the row rather than
 * behind a hover, because the author is the only person who can fix them and this
 * is the only moment they are looking.
 *
 * Fatal still rejects: a key-only tag selector or an eleven-digit account id is a
 * 400 with the reason, shown inline. A missing owner saves with a warning, because
 * somebody mid-onboarding may legitimately not know the owner yet and refusing
 * would push the registry into a spreadsheet where nothing validates it at all.
 */
import { useState } from 'react'
import { AlertTriangle, Info, Plus, Trash2, Users, AppWindow, Crown, Search } from 'lucide-react'
import { api } from '../api/client'
import type { Application, ApplicationInput } from '../api/types'
import { useFetch } from '../lib/useFetch'
import { ALL_WORKSPACES } from '../lib/workspace'
import { useWorkspace } from '../state/workspaceContext'
import { Card, Chip, Empty, ErrorNote, Loader, SectionLabel, StackBar } from '../components/ui'

const TIERS = ['crown-jewel', 'high', 'standard', 'unclassified'] as const
const TIER_TONE: Record<string, string> = {
  'crown-jewel': 'var(--gold)', high: 'var(--high)', standard: 'var(--info)', unclassified: 'var(--line)',
}
const tierTone = (t: string) => TIER_TONE[t] ?? 'var(--line)'

const BLANK: ApplicationInput = {
  name: '', owner: '', portfolio: '', criticality: 'unclassified',
  accounts: [], tag_selectors: [], resource_arns: [],
}

function Warnings({ items }: { items: string[] }) {
  if (!items.length) return null
  return (
    <div className="flex flex-col gap-1 mt-2 pt-2 border-t" style={{ borderColor: 'var(--line2)' }}>
      {items.map((w, i) => (
        <div key={i} className="flex items-start gap-1.5 text-[12px] leading-snug"
          style={{ color: 'var(--high)' }}>
          <AlertTriangle size={12} className="mt-px shrink-0" />
          <span>{w}</span>
        </div>
      ))}
    </div>
  )
}

function Row({ a, onDelete }: { a: Application; onDelete: () => void }) {
  const tone = tierTone(a.criticality)
  return (
    <div className="rounded-2xl border border-line bg-panel p-4" style={{ borderLeftWidth: 3, borderLeftColor: tone }}>
      <div className="flex items-center gap-3 flex-wrap">
        <span className="font-bold text-ink flex items-center gap-1.5">
          {a.criticality === 'crown-jewel' && <Crown size={13} style={{ color: 'var(--gold)' }} />}{a.name}
        </span>
        <span className="text-xs text-ink3 flex items-center gap-1"><Users size={11} />{a.owner || <em>no owner</em>}</span>
        <Chip fg={tone} bg="var(--panel2)">{a.criticality}</Chip>
        {a.portfolio && <Chip>{a.portfolio}</Chip>}
        <span className="text-[12px] text-ink3 ml-auto tabular-nums">
          {a.accounts.length} account(s) · {a.tag_selectors.length} tag · {a.resource_arns.length} pinned
        </span>
        <button onClick={onDelete} title="Delete application" className="text-ink3 hover:text-crit p-1 rounded"><Trash2 size={14} /></button>
      </div>
      <Warnings items={a.warnings} />
    </div>
  )
}

function NewForm({ onCreated }: { onCreated: () => void }) {
  const [body, setBody] = useState<ApplicationInput>(BLANK)
  const [accounts, setAccounts] = useState('')
  const [err, setErr] = useState('')
  const [busy, setBusy] = useState(false)
  // An application belongs to ONE workspace. A platform administrator's default view is
  // every workspace at once, which names none, and the hub refuses the write. Saying so
  // before the click beats a refusal after it.
  const { active } = useWorkspace()
  const noWorkspace = active === ALL_WORKSPACES

  const submit = async () => {
    setBusy(true); setErr('')
    try {
      await api.createApplication({
        ...body,
        accounts: accounts.split(',').map((s) => s.trim()).filter(Boolean),
      })
      setBody(BLANK); setAccounts(''); onCreated()
    } catch (e) {
      // The 400 carries the reason the registry refused; showing anything shorter
      // makes the author guess.
      setErr(e instanceof Error ? e.message : 'The application was not created.')
    } finally { setBusy(false) }
  }

  return (
    <Card className="p-4 flex flex-col gap-3">
      <SectionLabel>Define an application</SectionLabel>
      <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
        <input className="rounded-lg border border-line bg-panel2 px-3 py-2 text-sm"
          placeholder="Name (e.g. Payments)" value={body.name}
          onChange={(e) => setBody({ ...body, name: e.target.value })} />
        <input className="rounded-lg border border-line bg-panel2 px-3 py-2 text-sm"
          placeholder="Owner (team or person)" value={body.owner}
          onChange={(e) => setBody({ ...body, owner: e.target.value })} />
        <input className="rounded-lg border border-line bg-panel2 px-3 py-2 text-sm"
          placeholder="Portfolio (e.g. digital)" value={body.portfolio}
          onChange={(e) => setBody({ ...body, portfolio: e.target.value })} />
        <select className="rounded-lg border border-line bg-panel2 px-3 py-2 text-sm"
          value={body.criticality}
          onChange={(e) => setBody({ ...body, criticality: e.target.value })}>
          {TIERS.map((t) => <option key={t} value={t}>{t}</option>)}
        </select>
        <input className="rounded-lg border border-line bg-panel2 px-3 py-2 text-sm md:col-span-2 font-mono"
          placeholder="Account ids, comma separated (12 digits each)"
          value={accounts} onChange={(e) => setAccounts(e.target.value)} />
      </div>
      {err && <ErrorNote title="The application was not created." msg={err} />}
      {noWorkspace && (
        <div className="flex items-start gap-1.5 text-sm leading-snug" style={{ color: 'var(--high)' }}>
          <AlertTriangle size={14} className="mt-0.5 shrink-0" />
          <span>You are viewing all workspaces. An application belongs to one workspace.
            Pick a workspace in the top bar, then create the application.</span>
        </div>
      )}
      <div className="flex items-center gap-3">
        <button onClick={submit} disabled={busy || noWorkspace || !body.name.trim()}
          className="rounded-lg px-3 py-1.5 text-sm font-semibold text-white disabled:opacity-40 flex items-center gap-1.5"
          style={{ background: 'var(--accent)' }}>
          <Plus size={14} />{busy ? 'Saving…' : 'Create'}
        </button>
        <span className="text-[12px] text-ink3">
          An application with no owner or no selectors is saved with a warning. The
          warning says why it cannot work.
        </span>
      </div>
    </Card>
  )
}

export function Applications() {
  const [nonce, setNonce] = useState(0)
  const [q, setQ] = useState('')
  const [tierFilter, setTierFilter] = useState<string | null>(null)
  const { data, loading, error } = useFetch<Application[]>(
    () => api.listApplications(), [nonce])
  const note = api.sampleFr2Note()

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />

  const rows = data ?? []
  const remove = async (id: string) => {
    if (!window.confirm('Delete this application? Its findings become unowned again.')) return
    await api.deleteApplication(id)
    setNonce((n) => n + 1)
  }

  const owners = new Set(rows.map((a) => a.owner).filter(Boolean)).size
  const crown = rows.filter((a) => a.criticality === 'crown-jewel').length
  const tierCounts = TIERS.map((t) => ({ t, n: rows.filter((a) => a.criticality === t).length }))

  const ql = q.trim().toLowerCase()
  const shown = rows.filter((a) => {
    if (ql && !`${a.name} ${a.owner} ${a.portfolio}`.toLowerCase().includes(ql)) return false
    if (tierFilter && a.criticality !== tierFilter) return false
    return true
  })
  const dirty = !!ql || !!tierFilter

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-4">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><AppWindow size={22} className="text-accent" /> Applications</h1>
        <p className="text-ink2 text-sm mt-1">
          This registry records who owns each application. Findings are assigned to these
          applications, and each application gets a scorecard{rows.length ? ` · ${rows.length} application${rows.length === 1 ? '' : 's'} · ${owners} owner${owners === 1 ? '' : 's'} · ${crown} crown-jewel` : '. The registry is empty, so there is no owner to send anything to.'}
        </p>
      </div>

      {note ? (
        <Card className="p-4 text-sm text-ink2 flex items-start gap-3"><Info size={16} className="mt-0.5 shrink-0 text-ink3" /><span>{note}</span></Card>
      ) : (
        <div className="flex flex-col gap-4">
          {rows.length > 0 && (
            <Card className="p-4">
              <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Registry by criticality</div>
              <div className="flex flex-wrap gap-2 mb-3">
                {tierCounts.map(({ t, n }) => (
                  <button key={t} onClick={() => setTierFilter((v) => v === t ? null : t)} aria-pressed={tierFilter === t}
                    className="rounded-xl border bg-panel px-3.5 py-2.5 min-w-[96px] text-left transition-colors hover:bg-panel2"
                    style={tierFilter === t ? { borderColor: tierTone(t) } : { borderColor: 'var(--line)' }}>
                    <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tierTone(t) }}>{n}</div>
                    <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{t}</div>
                  </button>
                ))}
              </div>
              <StackBar height={10} parts={tierCounts.filter((x) => x.n).map((x) => ({ value: x.n, color: tierTone(x.t) }))} />
            </Card>
          )}

          <NewForm onCreated={() => setNonce((n) => n + 1)} />

          {rows.length === 0 ? (
            <Card className="p-5"><Empty icon={<Users size={22} />}>No applications yet. Until you define one, every finding is unowned, and the scorecard pack has a single unowned row.</Empty></Card>
          ) : (
            <>
              <div className="flex flex-wrap items-center gap-2">
                <div className="relative">
                  <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
                  <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search applications…" className="rounded-lg border border-line bg-panel pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-52" />
                </div>
                {tierFilter && (
                  <button onClick={() => setTierFilter(null)} className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-semibold border" style={{ color: tierTone(tierFilter), background: 'var(--panel2)', borderColor: tierTone(tierFilter) }}>{tierFilter}</button>
                )}
                {dirty && <button onClick={() => { setQ(''); setTierFilter(null) }} className="text-xs text-ink3 hover:text-ink2 ml-1">Reset</button>}
                <span className="text-xs text-ink3 ml-auto tabular-nums">{shown.length} of {rows.length}</span>
              </div>
              {shown.length === 0
                ? <Card className="p-5"><Empty icon={<AppWindow size={22} />}>No applications match these filters.</Empty></Card>
                : <div className="grid grid-cols-1 xl:grid-cols-2 gap-3">{shown.map((a) => <Row key={a.id} a={a} onDelete={() => remove(a.id)} />)}</div>}
            </>
          )}
        </div>
      )}
    </div>
  )
}
