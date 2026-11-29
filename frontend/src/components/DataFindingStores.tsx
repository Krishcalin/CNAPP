/**
 * What a Data finding found, store by store: the inventory's record of each store the
 * finding names (lib/dataFinding.storeRows), in the Data Security screen's own words
 * (lib/dataStores: the headline, the posture tiles, why it is a crown jewel). A store the
 * inventory does not hold, or an inventory that did not load, says so; nothing is blank.
 */
import { Link } from 'react-router'
import { HelpCircle, Database, ArrowRight } from 'lucide-react'
import { api } from '../api/client'
import { useFetch } from '../lib/useFetch'
import { storeRows, type StoreRow } from '../lib/dataFinding'
import { basisText, storeHeadline, storeTiles } from '../lib/dataStores'
import { capNote } from '../lib/cap'
import { nodeMeta } from '../lib/nodes'
import { Chip } from './ui'
import { HEAD, TILE_TONE } from '../lib/storeTone'
import type { DataInventory, FindingCatalogEntry } from '../api/types'

/** The most store cards one finding draws; the rest are counted, never dropped silently. */
const MAX_CARDS = 10

function StoreCard({ row }: { row: StoreRow }) {
  const s = row.store
  const M = nodeMeta(s?.kind ?? '')
  const Icon = M.icon
  const head = s ? storeHeadline(s) : null
  const H = head ? HEAD[head.tone] : null
  return (
    <li className="rounded-xl border border-line bg-panel p-4 flex flex-col gap-3">
      <div className="flex items-start gap-3">
        <span className="h-9 w-9 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: M.tone }}><Icon size={17} /></span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-[15px] font-bold text-ink break-all">{s?.label || row.resource || 'Account-level'}</span>
            {s && <Chip>{M.label}</Chip>}
            {s?.sensitivity_tier && <Chip>{s.sensitivity_tier}</Chip>}
            {row.status && (
              <span className="ml-auto text-[11px] font-bold rounded px-1.5 py-0.5"
                style={row.status === 'FAIL' ? { background: 'var(--critbg)', color: 'var(--crit)' } : { background: 'var(--medbg)', color: 'var(--med)' }}>{row.status}</span>
            )}
          </div>
          {row.resource && <div className="font-mono text-[12px] text-ink3 break-all mt-0.5">{row.resource}</div>}
        </div>
      </div>

      {row.message && <p className="text-sm text-ink2 leading-relaxed">{row.message}</p>}

      {!s ? (
        <p className="text-[13px] text-ink3 flex items-start gap-1.5">
          <HelpCircle size={13} className="shrink-0 mt-0.5" />
          The account's data inventory does not hold this resource, so its classification, exposure and encryption are not shown here.
        </p>
      ) : (
        <>
          {head && H && (
            <div className="rounded-lg px-3 py-2.5 flex items-start gap-2" style={{ background: H.bg }}>
              <H.icon size={16} className="shrink-0 mt-0.5" style={{ color: H.fg }} />
              <div className="text-sm font-semibold leading-snug" style={{ color: H.fg }}>{head.text}</div>
            </div>
          )}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-2">
            {storeTiles(s).map((t) => (
              <div key={t.key} className="rounded-lg border bg-panel px-3 py-2.5"
                style={t.tone === 'unknown' ? { borderColor: 'var(--line2)', borderStyle: 'dashed' } : { borderColor: 'var(--line)', borderLeftWidth: 3, borderLeftColor: TILE_TONE[t.tone] }}>
                <div className="text-[11px] font-semibold uppercase tracking-wide text-ink3">{t.label}</div>
                <div className="mt-0.5 text-sm font-extrabold leading-tight" style={{ color: TILE_TONE[t.tone] }}>
                  {t.tone === 'unknown' && <HelpCircle size={12} className="inline mr-1 -mt-0.5" />}{t.value}
                </div>
                <div className="text-[12px] text-ink3 mt-1 leading-snug">{t.meaning}</div>
              </div>
            ))}
          </div>
          <div className="text-[13px] text-ink2"><span className="font-semibold text-ink">Why it is a crown jewel: </span>{basisText(s)}</div>
        </>
      )}
    </li>
  )
}

export function DataFindingStores({ e }: { e: FindingCatalogEntry }) {
  const account = e.account ?? ''
  const { data, loading, error } = useFetch<DataInventory | null>(
    () => (account ? api.dataInventory(account) : Promise.resolve(null)), [account])
  const { rows, unlisted } = storeRows(e, data)
  const shown = rows.slice(0, MAX_CARDS)
  const more = capNote(shown.length, rows.length + unlisted)
  return (
    <div data-tour="finding-evidence">
      <div className="flex items-center gap-2">
        <div className="text-xs font-semibold uppercase tracking-wide text-ink3">
          What was found · {e.distinct} store{e.distinct === 1 ? '' : 's'}
        </div>
        {account && (
          <Link to={`/data?scope=${encodeURIComponent(account)}`} className="ml-auto inline-flex items-center gap-1 text-xs font-semibold text-accent hover:underline">
            <Database size={13} /> Open Data Security <ArrowRight size={12} />
          </Link>
        )}
      </div>
      {loading ? (
        <p className="text-[13px] text-ink3 mt-2">Loading each store's record from the data inventory…</p>
      ) : error ? (
        <p className="text-[13px] mt-2" style={{ color: 'var(--med)' }}>
          Each store's record could not be loaded ({error}), so the stores are listed without it.
        </p>
      ) : !account ? (
        <p className="text-[13px] text-ink3 mt-2">This finding names no account, so there is no data inventory to read each store from.</p>
      ) : null}
      <ul className="flex flex-col gap-2.5 mt-2.5">
        {shown.map((r, i) => <StoreCard key={`${r.resource}|${i}`} row={r} />)}
      </ul>
      {more && <p className="text-xs text-ink3 mt-2">{more} not shown here; Data Security lists every store.</p>}
    </div>
  )
}
