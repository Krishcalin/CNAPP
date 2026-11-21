/**
 * dataStores — the Data Security inventory as a list of stores, laid out like Cloud Assets.
 *
 * The hub classifies each sensitive store (engine/aws_dspm). This only sorts those stores
 * into the one state a card is coloured by, counts the states, and filters the list. It
 * classifies nothing itself.
 */
import type { DataStore } from '../api/types'

/** A store with the account it was read from (the organization view reads several). */
export type Store = DataStore & { account: string }

/** The one state a store's card is coloured by: its worst, in this order. */
export type StoreState = 'exposed' | 'unencrypted' | 'gap' | 'protected'
export const STATE_ORDER: StoreState[] = ['exposed', 'unencrypted', 'gap', 'protected']

export const STATE_LABEL: Record<StoreState, string> = {
  exposed: 'Exposed', unencrypted: 'Unencrypted', gap: 'Type unknown', protected: 'No issue found',
}
export const STATE_MEANING: Record<StoreState, string> = {
  exposed: 'Public, or reachable from the internet.',
  unencrypted: 'The store reports that it is not encrypted at rest.',
  gap: 'Classified as sensitive, but which kind of regulated data it holds is not known.',
  protected: 'Not exposed, encrypted, and its data type is known. Read access is listed on the store.',
}
export const STATE_TONE: Record<StoreState, string> = {
  exposed: 'var(--crit)', unencrypted: 'var(--high)', gap: 'var(--gold)', protected: 'var(--ink3)',
}

export const isExposed = (s: DataStore): boolean => Boolean(s.public || s.reachable_from_internet)
export const isGap = (s: DataStore): boolean => (s.data_types ?? []).length === 0

export function stateOf(s: DataStore): StoreState {
  if (isExposed(s)) return 'exposed'
  if (s.encrypted === false) return 'unencrypted'
  if (isGap(s)) return 'gap'
  return 'protected'
}

/** How many stores are in each state (each store counted once, by its worst). */
export function stateCounts(stores: DataStore[]): Record<StoreState, number> {
  const c: Record<StoreState, number> = { exposed: 0, unencrypted: 0, gap: 0, protected: 0 }
  for (const s of stores) c[stateOf(s)] += 1
  return c
}

export interface TypeRow { type: string; total: number; counts: Record<StoreState, number> }

/** Stores per regulated data type, most first; a store with two types counts under both. */
export function byDataType(stores: DataStore[]): TypeRow[] {
  const rows = new Map<string, DataStore[]>()
  for (const s of stores) {
    for (const t of (s.data_types ?? []).length ? s.data_types : ['Unknown']) {
      rows.set(t, [...(rows.get(t) ?? []), s])
    }
  }
  return [...rows.entries()]
    .map(([type, list]) => ({ type, total: list.length, counts: stateCounts(list) }))
    .sort((a, b) => b.total - a.total || a.type.localeCompare(b.type))
}

export interface StoreFilters {
  q: string
  /** a data type, or 'Unknown' for stores whose type is not known */
  type: string | null
  exposed: boolean
  unencrypted: boolean
  gaps: boolean
  verified: boolean
  kind: string | null
}
export const NO_FILTERS: StoreFilters = {
  q: '', type: null, exposed: false, unencrypted: false, gaps: false, verified: false, kind: null }

export function filterStores<T extends Store>(stores: T[], f: StoreFilters): T[] {
  const q = f.q.trim().toLowerCase()
  return stores.filter((s) => {
    if (q && !`${s.label} ${s.node_id} ${s.kind} ${s.account} ${(s.data_types ?? []).join(' ')}`.toLowerCase().includes(q)) return false
    if (f.type === 'Unknown' ? !isGap(s) : f.type && !(s.data_types ?? []).includes(f.type)) return false
    if (f.exposed && !isExposed(s)) return false
    if (f.unencrypted && s.encrypted !== false) return false
    if (f.gaps && !isGap(s)) return false
    if (f.verified && !s.content_confirmed) return false
    if (f.kind && s.kind !== f.kind) return false
    return true
  }).sort((a, b) => STATE_ORDER.indexOf(stateOf(a)) - STATE_ORDER.indexOf(stateOf(b))
    || (b.exposure_rank ?? 0) - (a.exposure_rank ?? 0)
    || a.label.localeCompare(b.label) || a.node_id.localeCompare(b.node_id))
}

export const filtersActive = (f: StoreFilters): boolean =>
  Boolean(f.q.trim() || f.type || f.exposed || f.unencrypted || f.gaps || f.verified || f.kind)
