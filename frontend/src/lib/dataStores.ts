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
export type StoreState = 'exposed' | 'unencrypted' | 'unverified' | 'gap' | 'protected'
export const STATE_ORDER: StoreState[] = ['exposed', 'unencrypted', 'unverified', 'gap', 'protected']

export const STATE_LABEL: Record<StoreState, string> = {
  exposed: 'Exposed', unencrypted: 'Unencrypted', unverified: 'Encryption not established',
  gap: 'Type unknown', protected: 'No issue found',
}
export const STATE_MEANING: Record<StoreState, string> = {
  exposed: 'Public, or reachable from the internet.',
  unencrypted: 'The store reports that it is not encrypted at rest.',
  unverified: 'It is not established whether the store is encrypted at rest. It is not counted as encrypted and not counted as unencrypted.',
  gap: 'Classified as sensitive, but which kind of regulated data it holds is not known.',
  protected: 'Not exposed, encrypted, and its data type is known. Read access is listed on the store.',
}
export const STATE_TONE: Record<StoreState, string> = {
  exposed: 'var(--crit)', unencrypted: 'var(--high)', unverified: 'var(--med)',
  gap: 'var(--gold)', protected: 'var(--ink3)',
}

export const isExposed = (s: DataStore): boolean => Boolean(s.public || s.reachable_from_internet)
export const isGap = (s: DataStore): boolean => (s.data_types ?? []).length === 0

/**
 * What is known about a store's encryption at rest. The hub sends `true`, `false`, or
 * `null` with `encrypted_reason` when the scan's record does not state it. Anything that
 * is not exactly `true` or `false` (a `null`, or a field an older answer left out) is
 * "not established": never encrypted, and never unencrypted.
 */
export type Encryption = 'encrypted' | 'unencrypted' | 'not_established'

export function encryptionOf(s: Pick<DataStore, 'encrypted'>): Encryption {
  if (s.encrypted === true) return 'encrypted'
  if (s.encrypted === false) return 'unencrypted'
  return 'not_established'
}

/** Said when the hub gave no reason of its own (an answer from before it sent one). */
export const NO_ENCRYPTION_REASON = 'The hub did not say whether this store is encrypted at rest.'

/** Why a store's encryption is not established; null when it is established. */
export function encryptionReason(s: Pick<DataStore, 'encrypted' | 'encrypted_reason'>): string | null {
  if (encryptionOf(s) !== 'not_established') return null
  return (s.encrypted_reason ?? '').trim() || NO_ENCRYPTION_REASON
}

/** The words for a store's encryption, and the reason when it is not established. */
export function encryptionText(s: Pick<DataStore, 'encrypted' | 'encrypted_reason'>): { label: string; reason: string | null } {
  const e = encryptionOf(s)
  if (e === 'encrypted') return { label: 'Yes', reason: null }
  if (e === 'unencrypted') return { label: 'No', reason: null }
  return { label: 'Not established', reason: encryptionReason(s) }
}

/** The stores whose encryption is not established, and each distinct reason given. */
export function encryptionNotEstablished(stores: DataStore[]): { count: number; reasons: string[] } {
  const reasons = new Set<string>()
  let count = 0
  for (const s of stores) {
    const r = encryptionReason(s)
    if (r === null) continue
    count += 1
    reasons.add(r)
  }
  return { count, reasons: [...reasons].sort() }
}

export function stateOf(s: DataStore): StoreState {
  if (isExposed(s)) return 'exposed'
  const e = encryptionOf(s)
  if (e === 'unencrypted') return 'unencrypted'
  if (e === 'not_established') return 'unverified'
  if (isGap(s)) return 'gap'
  return 'protected'
}

/** How many stores are in each state (each store counted once, by its worst). */
export function stateCounts(stores: DataStore[]): Record<StoreState, number> {
  const c: Record<StoreState, number> = { exposed: 0, unencrypted: 0, unverified: 0, gap: 0, protected: 0 }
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
  /** stores whose encryption at rest is not established */
  unverified: boolean
  gaps: boolean
  verified: boolean
  kind: string | null
}
export const NO_FILTERS: StoreFilters = {
  q: '', type: null, exposed: false, unencrypted: false, unverified: false, gaps: false, verified: false, kind: null }

export function filterStores<T extends Store>(stores: T[], f: StoreFilters): T[] {
  const q = f.q.trim().toLowerCase()
  return stores.filter((s) => {
    if (q && !`${s.label} ${s.node_id} ${s.kind} ${s.account} ${(s.data_types ?? []).join(' ')}`.toLowerCase().includes(q)) return false
    if (f.type === 'Unknown' ? !isGap(s) : f.type && !(s.data_types ?? []).includes(f.type)) return false
    if (f.exposed && !isExposed(s)) return false
    if (f.unencrypted && encryptionOf(s) !== 'unencrypted') return false
    if (f.unverified && encryptionOf(s) !== 'not_established') return false
    if (f.gaps && !isGap(s)) return false
    if (f.verified && !s.content_confirmed) return false
    if (f.kind && s.kind !== f.kind) return false
    return true
  }).sort((a, b) => STATE_ORDER.indexOf(stateOf(a)) - STATE_ORDER.indexOf(stateOf(b))
    || (b.exposure_rank ?? 0) - (a.exposure_rank ?? 0)
    || a.label.localeCompare(b.label) || a.node_id.localeCompare(b.node_id))
}

export const filtersActive = (f: StoreFilters): boolean =>
  Boolean(f.q.trim() || f.type || f.exposed || f.unencrypted || f.unverified || f.gaps || f.verified || f.kind)
