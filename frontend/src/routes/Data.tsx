import { Link } from 'react-router'
import { Database, Globe, Users, ArrowRight, Share2, Route } from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote } from '../components/ui'
import { DataInventoryView, TypeChip } from '../components/DataInventory'
import { capNote } from '../lib/cap'
import type { Store } from '../lib/dataStores'
import type { DataSharing, DataMovement } from '../api/types'

const VIA_LABEL: Record<string, string> = {
  's3-replication': 'S3 replication', 'firehose': 'Firehose', 'rds-export': 'RDS export',
  'dynamodb-stream': 'DynamoDB stream',
}

function Stat({ label, value, tone }: { label: string; value: string | number; tone?: string }) {
  return (
    <Card className="p-4">
      <div className="text-3xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{value}</div>
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{label}</div>
    </Card>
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
        <Share2 size={13} /> Sharing exposure — who outside the account can read this data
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
                <span className="rounded px-1.5 py-0.5 text-[12px] font-bold inline-flex items-center gap-1" style={{ color: 'var(--crit)', background: 'var(--panel2)' }}><Globe size={11} /> public</span>
              )}
              {s.shared_cross_account && (
                <span className="rounded px-1.5 py-0.5 text-[12px] font-bold inline-flex items-center gap-1" style={{ color: 'var(--high)', background: 'var(--panel2)' }}><Users size={11} /> {s.foreign_accounts.length} foreign acct(s)</span>
              )}
              {s.account && <span className="ml-auto text-[12px] text-ink3 font-mono">{s.account}</span>}
            </div>
          ))}
        </div>
      )}
      {data.flows.length > 0 && (
        <div className="mt-3">
          <div className="text-[12px] uppercase tracking-wide text-ink3 mb-1">Cross-account data-access flows</div>
          <div className="flex flex-col gap-0.5">
            {data.flows.slice(0, 12).map((f, i) => (
              <div key={i} className="text-[13px] text-ink2 font-mono flex items-center gap-1.5">
                <span style={{ color: 'var(--high)' }}>{f.from_account}</span>
                <ArrowRight size={11} className="text-ink3" /> {f.label}
                <span className="text-ink3">({f.data_types.join(', ') || 'sensitive'})</span>
              </div>
            ))}
          </div>
          {capNote(12, data.flows.length) && (
            <div className="text-[12px] text-ink3 mt-1">{capNote(12, data.flows.length)}</div>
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
          <div key={i} className="flex items-center gap-2 py-2 text-[14px] flex-wrap">
            <span className="font-mono text-ink truncate max-w-[30%]" title={f.src}>{f.src_label}</span>
            <ArrowRight size={12} className="text-ink3 shrink-0" />
            <span className="font-mono text-ink2 truncate max-w-[30%]" title={f.dst}>{f.dst_label}</span>
            <span className="rounded px-1.5 py-0.5 text-[12px] font-semibold bg-panel2 text-ink2">{VIA_LABEL[f.via] ?? f.via}</span>
            {f.sensitive && <span className="rounded px-1.5 py-0.5 text-[12px] font-bold" style={{ color: 'var(--high)', background: 'var(--panel2)' }}>sensitive</span>}
            {f.cross_account && (
              <span className="rounded px-1.5 py-0.5 text-[12px] font-bold inline-flex items-center gap-1" style={{ color: 'var(--crit)', background: 'var(--panel2)' }}>
                <Globe size={11} /> cross-account{f.dst_account ? ` → ${f.dst_account}` : ''}
              </span>
            )}
            {f.account && <span className="ml-auto text-[12px] text-ink3 font-mono">{f.account}</span>}
          </div>
        ))}
      </div>
      {capNote(20, data.flows.length) && <div className="text-[12px] text-ink3 mt-1">{capNote(20, data.flows.length)}</div>}
    </Card>
  )
}

interface DataViewData {
  stores: Store[]
  /** the hub's own count of unencrypted stores, summed over the accounts read */
  unencrypted: number
  unread: { account: string; error: string }[]
}

export function Data() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  // The organization route returns counts per account, not stores. To list the stores as
  // Cloud Assets lists resources, each account's own inventory is read; one that fails is
  // named on the page rather than dropped from the totals without a word.
  const { data, loading, error } = useFetch<DataViewData>(async (): Promise<DataViewData> => {
    const accounts = org ? (await api.orgDataInventory()).accounts.map((a) => a.account) : [scope]
    const parts = await Promise.all(accounts.map(async (account) => {
      try { return { account, inv: await api.dataInventory(account), error: null as string | null } }
      catch (e) {
        if (!org) throw e
        return { account, inv: null, error: String((e as Error)?.message ?? e) }
      }
    }))
    return {
      stores: parts.flatMap((p) => (p.inv?.stores ?? []).map((s) => ({ ...s, account: p.account }))),
      unencrypted: parts.reduce((n, p) => n + (p.inv?.unencrypted ?? 0), 0),
      unread: parts.filter((p) => p.error).map((p) => ({ account: p.account, error: p.error! })),
    }
  }, [scope])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-3">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Database size={22} className="text-accent" /> Data Security
        </h1>
        <p className="text-ink2 text-sm mt-1">Your sensitive-data inventory (DSPM). It shows which stores hold regulated data (PII / PCI / PHI), which stores are exposed or unencrypted, and who can read them. Stores are classified without an agent, from Amazon Macie and data-classification tags. A store is marked <span className="font-semibold text-ok">verified</span> when the opt-in deep-content sampler has confirmed the data from object bytes. <Link to="/query" className="text-accent font-semibold inline-flex items-center gap-0.5">Query it <ArrowRight size={12} /></Link></p>
      </div>
      <DataInventoryView stores={data.stores} org={org} unencrypted={data.unencrypted} unread={data.unread}
                         caption={org ? 'Organization' : `Account ${scope}`} />
      <div className="mt-4"><SharingCard org={org} scope={scope} /></div>
      <div className="mt-4"><MovementCard org={org} scope={scope} /></div>
    </div>
  )
}
