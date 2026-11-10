import { useState } from 'react'
import { Link } from 'react-router'
import { Database, Lock, LockOpen, Globe, Users, ShieldAlert, ArrowRight, FileSearch, Search, Share2, Route } from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty } from '../components/ui'
import { nodeMeta } from '../lib/nodes'
import { capNote } from '../lib/cap'
import type { DataInventory, OrgDataInventory, DataStore, DataSharing, DataMovement } from '../api/types'

const VIA_LABEL: Record<string, string> = {
  's3-replication': 'S3 replication', 'firehose': 'Firehose', 'rds-export': 'RDS export',
  'dynamodb-stream': 'DynamoDB stream',
}

// data-type -> tone (regulated data reads hottest)
const TYPE_TONE: Record<string, string> = {
  PCI: 'var(--crit)', PHI: 'var(--crit)', PII: 'var(--high)',
  FINANCIAL: 'var(--gold)', SECRET: 'var(--crit)', AI: 'var(--info)',
}
const typeTone = (t: string) => TYPE_TONE[t] ?? 'var(--ink2)'

function TypeChip({ t }: { t: string }) {
  return (
    <span className="rounded px-1.5 py-0.5 text-[11px] font-bold" style={{ color: typeTone(t), background: 'var(--panel2)' }}>{t}</span>
  )
}

function Stat({ label, value, tone }: { label: string; value: string | number; tone?: string }) {
  return (
    <Card className="p-4">
      <div className="text-3xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{value}</div>
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{label}</div>
    </Card>
  )
}

// content-verified badge: the opt-in deep-content sampler read object bytes and CONFIRMED
// these data classes (vs. merely tag/Macie-inferred). Carries the sample size + confidence.
function ContentBadge({ s }: { s: DataStore }) {
  if (!s.content_confirmed) return null
  const c = s.content
  const title = c ? `content-verified — ${c.sampled} object(s) sampled, ${c.confidence} confidence` : 'content-verified'
  return (
    <span className="rounded px-1.5 py-0.5 text-[11px] font-bold inline-flex items-center gap-1"
      style={{ color: 'var(--ok)', background: 'var(--panel2)' }} title={title}>
      <FileSearch size={11} /> verified
    </span>
  )
}

function StoreRow({ s }: { s: DataStore }) {
  const M = nodeMeta(s.kind)
  const Icon = M.icon
  const hits = s.content?.hits ?? []
  return (
    <div className="flex items-center gap-3 px-3 py-2 rounded-lg hover:bg-panel2 transition-colors">
      <span className="h-7 w-7 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: M.tone }}><Icon size={14} /></span>
      <div className="min-w-0 flex-1">
        <div className="text-sm font-semibold text-ink truncate flex items-center gap-1.5">
          {s.label}
          {s.data_types.map((t) => <TypeChip key={t} t={t} />)}
          {!s.data_types.length && <span className="text-[11px] text-ink3 italic">unclassified type</span>}
          <ContentBadge s={s} />
        </div>
        <div className="font-mono text-[11px] text-ink3 truncate">{s.node_id}</div>
        {hits.length > 0 && (
          <div className="flex flex-wrap gap-1 mt-1">
            {hits.map((h) => (
              <span key={h.data_class} className="rounded px-1.5 py-0.5 text-[10px] font-semibold text-ink3"
                style={{ background: 'var(--panel2)' }}
                title={h.example ? `e.g. ${h.example} (redacted)` : undefined}>
                {h.data_class} · {h.count}
              </span>
            ))}
          </div>
        )}
      </div>
      <span className="text-ink3" title={s.encrypted ? 'encrypted at rest' : 'NOT encrypted'}>
        {s.encrypted ? <Lock size={13} /> : <LockOpen size={13} style={{ color: 'var(--crit)' }} />}
      </span>
      {(s.public || s.reachable_from_internet) && <Globe size={13} style={{ color: 'var(--crit)' }} aria-label="internet-exposed" />}
      <span className="inline-flex items-center gap-1 text-xs text-ink3 w-12 justify-end" title={`${s.reader_count} reader role(s)`}>
        <Users size={12} />{s.reader_count}
      </span>
    </div>
  )
}

// ── org roll-up ───────────────────────────────────────────────────────────────
function OrgData({ data }: { data: OrgDataInventory }) {
  const o = data.overall
  const types = Object.entries(data.by_type).sort((a, b) => b[1] - a[1])
  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
        <Stat label="Sensitive stores" value={o.total} tone="var(--gold)" />
        <Stat label="Exposed" value={o.exposed} tone={o.exposed ? 'var(--crit)' : 'var(--ok)'} />
        <Stat label="Unencrypted" value={o.unencrypted} tone={o.unencrypted ? 'var(--high)' : 'var(--ok)'} />
      </div>
      <Card className="p-4">
        <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Regulated data across the org</div>
        {types.length === 0 ? <Empty icon={<Database size={22} />}>No classified sensitive data.</Empty> : (
          <div className="flex flex-wrap gap-2">
            {types.map(([t, c]) => (
              <span key={t} className="rounded-lg px-3 py-1.5 text-sm font-bold" style={{ color: typeTone(t), background: 'var(--panel2)' }}>{t} · {c}</span>
            ))}
          </div>
        )}
      </Card>
      <Card className="p-2">
        <div className="grid grid-cols-[1fr_auto_auto_auto] gap-x-4 px-3 py-2 text-[11px] font-bold uppercase tracking-wide text-ink3">
          <span>Account</span><span className="text-right">Stores</span><span className="text-right">Exposed</span><span className="text-right">Gaps</span>
        </div>
        {data.accounts.map((a) => (
          <Link key={a.account} to={`/data?scope=${a.account}`}
            className="grid grid-cols-[1fr_auto_auto_auto] gap-x-4 items-center px-3 py-2 rounded-lg hover:bg-panel2 transition-colors">
            <span className="font-mono text-sm text-ink truncate">{a.account}</span>
            <span className="text-sm tabular-nums text-ink2 text-right">{a.total}</span>
            <span className="text-sm tabular-nums text-right" style={{ color: a.exposed ? 'var(--crit)' : 'var(--ink3)' }}>{a.exposed}</span>
            <span className="text-sm tabular-nums text-right" style={{ color: a.gap_count ? 'var(--gold)' : 'var(--ink3)' }}>{a.gap_count}</span>
          </Link>
        ))}
      </Card>
    </div>
  )
}

// ── per-account ───────────────────────────────────────────────────────────────
function AccountData({ inv }: { inv: DataInventory }) {
  const [q, setQ] = useState('')
  const [typeFilter, setTypeFilter] = useState<string | null>(null)
  const ql = q.trim().toLowerCase()
  const shownStores = inv.stores.filter((s) => {
    if (ql && !`${s.label} ${s.node_id} ${s.kind}`.toLowerCase().includes(ql)) return false
    if (typeFilter && !s.data_types.includes(typeFilter)) return false
    return true
  })
  return (
    <div className="flex flex-col gap-4">
      <div className={`grid grid-cols-2 gap-3 ${inv.content_sampled ? 'sm:grid-cols-5' : 'sm:grid-cols-4'}`}>
        <Stat label="Sensitive stores" value={inv.total} tone="var(--gold)" />
        <Stat label="Exposed" value={inv.exposed} tone={inv.exposed ? 'var(--crit)' : 'var(--ok)'} />
        <Stat label="Unencrypted" value={inv.unencrypted} tone={inv.unencrypted ? 'var(--high)' : 'var(--ok)'} />
        <Stat label="Classification gaps" value={inv.classification_gaps.length} tone={inv.classification_gaps.length ? 'var(--gold)' : 'var(--ok)'} />
        {inv.content_sampled ? <Stat label="Content-verified" value={inv.content_sampled} tone="var(--ok)" /> : null}
      </div>

      {Object.keys(inv.by_type).length > 0 && (
        <Card className="p-4">
          <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Regulated data types <span className="font-normal normal-case text-ink3">— click to filter</span></div>
          <div className="flex flex-wrap gap-2">
            {Object.entries(inv.by_type).sort((a, b) => b[1] - a[1]).map(([t, c]) => (
              <button key={t} onClick={() => setTypeFilter((v) => v === t ? null : t)} aria-pressed={typeFilter === t}
                className="rounded-lg px-3 py-1.5 text-sm font-bold border transition-colors"
                style={{ color: typeTone(t), background: 'var(--panel2)', borderColor: typeFilter === t ? typeTone(t) : 'transparent' }}>{t} · {c}</button>
            ))}
          </div>
        </Card>
      )}

      <Card className="p-4">
        <div className="flex items-center gap-2 mb-2 flex-wrap">
          <div className="text-xs font-bold uppercase tracking-wide text-ink3">Sensitive data stores (ranked by exposure)</div>
          <div className="relative ml-auto">
            <Search size={13} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
            <input value={q} onChange={(e) => setQ(e.target.value)} placeholder="Search stores…" className="rounded-lg border border-line bg-panel2 pl-7.5 pr-3 py-1 text-xs text-ink placeholder:text-ink3 outline-none focus:border-accent/50 w-44" style={{ paddingLeft: 28 }} />
          </div>
          {(ql || typeFilter) && <span className="text-[11px] text-ink3 tabular-nums">{shownStores.length} of {inv.stores.length}</span>}
        </div>
        {inv.stores.length === 0
          ? <Empty icon={<Database size={22} />}>No crown-jewel data stores classified in this account.</Empty>
          : shownStores.length === 0
            ? <Empty icon={<Database size={22} />}>No stores match{typeFilter ? ` ${typeFilter}` : ''}{ql ? ` “${q.trim()}”` : ''}.</Empty>
            : <div className="flex flex-col divide-y divide-line/60">{shownStores.map((s) => <StoreRow key={s.node_id} s={s} />)}</div>}
      </Card>

      {inv.classification_gaps.length > 0 && (
        <Card className="p-4">
          <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-2 flex items-center gap-1.5"><ShieldAlert size={13} /> Classification gaps — sensitive stores with unknown data type</div>
          <p className="text-xs text-ink3 mb-2">Enable Amazon Macie sensitive-data discovery (or tag the store) so its regulated-data type is known — or run the opt-in deep-content DSPM sampler to confirm the data classes from object content.</p>
          <div className="flex flex-col divide-y divide-line/60">{inv.classification_gaps.map((s) => <StoreRow key={s.node_id} s={s} />)}</div>
        </Card>
      )}
    </div>
  )
}

// ── sharing exposure: cross-account + public sensitive-data access ──────────────
function SharingCard({ org, scope }: { org: boolean; scope: string }) {
  const { data, error } = useFetch<DataSharing>(() => (org ? api.orgDataSharing() : api.dataSharing(scope)), [scope, org])
  // absent, this card reads as "nothing is shared" — so a failed fetch says so instead
  if (error) return <ErrorNote msg={`Sharing exposure did not load: ${error}`} />
  if (!data || data.totals.sensitive_stores === 0) return null
  const t = data.totals
  const flagged = data.stores.filter((s) => s.shared_public || s.shared_cross_account)
  if (flagged.length === 0 && t.cross_account_flows === 0) return null
  return (
    <Card className="p-4">
      <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3 flex items-center gap-1.5">
        <Share2 size={13} /> Sharing exposure — who can read this data beyond the account
      </div>
      <div className="grid grid-cols-3 gap-3 mb-4">
        <Stat label="Public sensitive stores" value={t.shared_public} tone={t.shared_public ? 'var(--crit)' : 'var(--ok)'} />
        <Stat label="Shared cross-account" value={t.shared_cross_account} tone={t.shared_cross_account ? 'var(--high)' : 'var(--ok)'} />
        <Stat label="Foreign accounts" value={t.foreign_accounts} tone={t.foreign_accounts ? 'var(--high)' : 'var(--ink)'} />
      </div>
      {flagged.length > 0 && (
        <div className="flex flex-col divide-y divide-line/60">
          {flagged.map((s) => (
            <div key={s.node_id} className="flex items-center gap-2 py-2 text-sm flex-wrap">
              <span className="font-mono text-ink truncate max-w-[38%]" title={s.node_id}>{s.label}</span>
              <div className="flex gap-1">{s.data_types.map((dt) => <TypeChip key={dt} t={dt} />)}</div>
              {s.shared_public && (
                <span className="rounded px-1.5 py-0.5 text-[11px] font-bold inline-flex items-center gap-1" style={{ color: 'var(--crit)', background: 'var(--panel2)' }}><Globe size={11} /> public</span>
              )}
              {s.shared_cross_account && (
                <span className="rounded px-1.5 py-0.5 text-[11px] font-bold inline-flex items-center gap-1" style={{ color: 'var(--high)', background: 'var(--panel2)' }}><Users size={11} /> {s.foreign_accounts.length} foreign acct(s)</span>
              )}
              {s.account && <span className="ml-auto text-[11px] text-ink3 font-mono">{s.account}</span>}
            </div>
          ))}
        </div>
      )}
      {data.flows.length > 0 && (
        <div className="mt-3">
          <div className="text-[11px] uppercase tracking-wide text-ink3 mb-1">Cross-account data-access flows</div>
          <div className="flex flex-col gap-0.5">
            {data.flows.slice(0, 12).map((f, i) => (
              <div key={i} className="text-[12px] text-ink2 font-mono flex items-center gap-1.5">
                <span style={{ color: 'var(--high)' }}>{f.from_account}</span>
                <ArrowRight size={11} className="text-ink3" /> {f.label}
                <span className="text-ink3">({f.data_types.join(', ') || 'sensitive'})</span>
              </div>
            ))}
          </div>
          {capNote(12, data.flows.length) && (
            <div className="text-[11px] text-ink3 mt-1">{capNote(12, data.flows.length)}</div>
          )}
        </div>
      )}
    </Card>
  )
}

// ── data-movement lineage: sensitive data moving between stores/accounts ────────
function MovementCard({ org, scope }: { org: boolean; scope: string }) {
  const { data, error } = useFetch<DataMovement>(() => (org ? api.orgDataMovement() : api.dataMovement(scope)), [scope, org])
  // absent, this card reads as "no sensitive data moves" — so a failed fetch says so instead
  if (error) return <ErrorNote msg={`Data movement did not load: ${error}`} />
  if (!data || data.totals.flows === 0) return null
  const t = data.totals
  const shown = data.flows.slice(0, 20)
  return (
    <Card className="p-4">
      <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3 flex items-center gap-1.5">
        <Route size={13} /> Data movement &amp; lineage — sensitive data moving between stores
      </div>
      <div className="grid grid-cols-3 gap-3 mb-4">
        <Stat label="Movement flows" value={t.flows} />
        <Stat label="From sensitive stores" value={t.sensitive_flows} tone={t.sensitive_flows ? 'var(--high)' : 'var(--ink)'} />
        <Stat label="Sensitive + cross-account" value={t.sensitive_cross_account} tone={t.sensitive_cross_account ? 'var(--crit)' : 'var(--ok)'} />
      </div>
      <div className="flex flex-col divide-y divide-line/60">
        {shown.map((f, i) => (
          <div key={i} className="flex items-center gap-2 py-2 text-[13px] flex-wrap">
            <span className="font-mono text-ink truncate max-w-[30%]" title={f.src}>{f.src_label}</span>
            <ArrowRight size={12} className="text-ink3 shrink-0" />
            <span className="font-mono text-ink2 truncate max-w-[30%]" title={f.dst}>{f.dst_label}</span>
            <span className="rounded px-1.5 py-0.5 text-[11px] font-semibold bg-panel2 text-ink2">{VIA_LABEL[f.via] ?? f.via}</span>
            {f.sensitive && <span className="rounded px-1.5 py-0.5 text-[11px] font-bold" style={{ color: 'var(--high)', background: 'var(--panel2)' }}>sensitive</span>}
            {f.cross_account && (
              <span className="rounded px-1.5 py-0.5 text-[11px] font-bold inline-flex items-center gap-1" style={{ color: 'var(--crit)', background: 'var(--panel2)' }}>
                <Globe size={11} /> cross-account{f.dst_account ? ` → ${f.dst_account}` : ''}
              </span>
            )}
            {f.account && <span className="ml-auto text-[11px] text-ink3 font-mono">{f.account}</span>}
          </div>
        ))}
      </div>
      {capNote(20, data.flows.length) && <div className="text-[11px] text-ink3 mt-1">{capNote(20, data.flows.length)}</div>}
    </Card>
  )
}

interface DataViewData { org: OrgDataInventory | null; inv: DataInventory | null }

export function Data() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const { data, loading, error } = useFetch<DataViewData>(
    (): Promise<DataViewData> => org
      ? api.orgDataInventory().then((d) => ({ org: d, inv: null }))
      : api.dataInventory(scope).then((d) => ({ org: null, inv: d })),
    [scope])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Database size={22} className="text-accent" /> Data Security
        </h1>
        <p className="text-ink2 text-sm mt-1 max-w-3xl">Your sensitive-data inventory (DSPM) — which stores hold regulated data (PII / PCI / PHI), which are exposed or unencrypted, and who can read them — classified agentlessly from Amazon Macie + data-classification tags, with stores the opt-in deep-content sampler has confirmed from object bytes marked <span className="font-semibold text-ok">verified</span>. <Link to="/query" className="text-accent font-semibold inline-flex items-center gap-0.5">Query it <ArrowRight size={12} /></Link></p>
      </div>
      {data.org ? <OrgData data={data.org} /> : data.inv && <AccountData inv={data.inv} />}
      <div className="mt-4"><SharingCard org={org} scope={scope} /></div>
      <div className="mt-4"><MovementCard org={org} scope={scope} /></div>
    </div>
  )
}
