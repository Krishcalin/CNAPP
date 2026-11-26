import type { CloudRollup } from '../api/types'
import { cloudFacets } from '../lib/cloudFacet'
import type { Provider } from '../lib/scopes'

/**
 * The provider filter on the organization's lists. Shown only when more than one cloud is
 * present. Each chip carries its count and, when part of its cloud is unscanned, says so
 * (lib/cloudFacet), so an empty cloud is never read as a clean one.
 */
export function CloudFacetBar<T extends { provider?: string; scope_uid?: string; account?: string }>({
  rows, rollups, rollupsFailed, value, onChange, noun,
}: {
  rows: T[]; rollups: CloudRollup[] | null; rollupsFailed: boolean
  value: Provider | null; onChange: (p: Provider | null) => void; noun: string
}) {
  // rollups still loading: no note yet rather than "could not be read"
  const facets = cloudFacets(rows, rollupsFailed ? null : rollups ?? [])
  if (facets.length < 2) return null
  const chip = (key: string, on: boolean, label: string, n: number, note: string | null, pick: () => void) => (
    <button key={key} onClick={pick} aria-pressed={on} title={note ?? undefined}
      className="inline-flex items-center gap-1.5 rounded-full px-2.5 py-1 text-xs font-semibold border transition-colors"
      style={on ? { color: 'var(--accent)', background: 'var(--panel2)', borderColor: 'var(--accent)' }
        : { color: 'var(--ink2)', background: 'var(--panel)', borderColor: 'var(--line)' }}>
      {label} <span className="tabular-nums text-ink3 font-normal">{n}</span>
      {note && <span className="font-normal" style={{ color: 'var(--med)' }}>· {note}</span>}
    </button>
  )
  return (
    <div className="flex flex-wrap items-center gap-1.5 mb-4" aria-label={`Filter ${noun} by cloud`}>
      <span className="text-xs font-semibold text-ink3 mr-1">Cloud</span>
      {chip('all', value === null, 'All clouds', rows.length, null, () => onChange(null))}
      {facets.map((f) => chip(f.provider, value === f.provider, f.label, f.items, f.note,
        () => onChange(value === f.provider ? null : f.provider)))}
    </div>
  )
}
