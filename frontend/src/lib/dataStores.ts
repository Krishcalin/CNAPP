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
export type StoreState = 'exposed' | 'unencrypted' | 'unverified' | 'gap' | 'unread' | 'protected'
export const STATE_ORDER: StoreState[] = ['exposed', 'unencrypted', 'unverified', 'gap', 'unread', 'protected']

export const STATE_LABEL: Record<StoreState, string> = {
  exposed: 'Exposed', unencrypted: 'Unencrypted', unverified: 'Encryption not established',
  gap: 'Type unknown', unread: 'Public access not recorded', protected: 'No issue found',
}
export const STATE_MEANING: Record<StoreState, string> = {
  exposed: 'Public, or reachable from the internet.',
  unencrypted: 'The store reports that it is not encrypted at rest.',
  unverified: 'It is not established whether the store is encrypted at rest. It is not counted as encrypted and not counted as unencrypted.',
  gap: 'Classified as sensitive, but which kind of regulated data it holds is not known.',
  unread: 'The scan did not record whether the store is public. It is not counted as public and not counted as private.',
  protected: 'Not exposed, encrypted, and its data type is known. Read access is listed on the store.',
}
export const STATE_TONE: Record<StoreState, string> = {
  exposed: 'var(--crit)', unencrypted: 'var(--high)', unverified: 'var(--med)',
  gap: 'var(--gold)', unread: 'var(--med)', protected: 'var(--ink3)',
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

export function encryptionOf(s: Pick<DataStore, 'encrypted' | 'encryption_known'>): Encryption {
  // an answer that says outright the scan recorded nothing is believed over its boolean
  if (s.encryption_known === false) return 'not_established'
  if (s.encrypted === true) return 'encrypted'
  if (s.encrypted === false) return 'unencrypted'
  return 'not_established'
}

/** Said when the hub gave no reason of its own (an answer from before it sent one). */
export const NO_ENCRYPTION_REASON = 'The hub did not say whether this store is encrypted at rest.'

/** Why a store's encryption is not established; null when it is established. */
export function encryptionReason(s: Pick<DataStore, 'encrypted' | 'encrypted_reason' | 'encryption_known'>): string | null {
  if (encryptionOf(s) !== 'not_established') return null
  return (s.encrypted_reason ?? '').trim() || NO_ENCRYPTION_REASON
}

/** The words for a store's encryption, and the reason when it is not established. */
export function encryptionText(s: Pick<DataStore, 'encrypted' | 'encrypted_reason' | 'encryption_known'>): { label: string; reason: string | null } {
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

/** Public access as the scan left it; `unknown` when nothing was recorded. */
export function publicOf(s: Pick<DataStore, 'public' | 'public_known'>): 'public' | 'not_public' | 'unknown' {
  if (s.public) return 'public'
  return s.public_known === false ? 'unknown' : 'not_public'
}

/** True when the scan left the store's public-access setting unrecorded. Encryption has its
 *  own state (`unverified`), so a store is never counted under both for one missing fact. */
export const isUnread = (s: Pick<DataStore, 'public' | 'public_known'>): boolean => publicOf(s) === 'unknown'

export function stateOf(s: DataStore): StoreState {
  if (isExposed(s)) return 'exposed'
  const e = encryptionOf(s)
  if (e === 'unencrypted') return 'unencrypted'
  if (e === 'not_established') return 'unverified'
  if (isGap(s)) return 'gap'
  // not "no issue found": what was not read cannot be called fine
  if (isUnread(s)) return 'unread'
  return 'protected'
}

/** How many stores are in each state (each store counted once, by its worst). */
export function stateCounts(stores: DataStore[]): Record<StoreState, number> {
  const c: Record<StoreState, number> = { exposed: 0, unencrypted: 0, unverified: 0, gap: 0, unread: 0, protected: 0 }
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

// ── the detail page ───────────────────────────────────────────────────────────
const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`

/** Every state that applies to a store, worst first; `stateOf` is only the first of them. */
export function storeIssues(s: DataStore): StoreState[] {
  const out: StoreState[] = []
  if (isExposed(s)) out.push('exposed')
  const e = encryptionOf(s)
  if (e === 'unencrypted') out.push('unencrypted')
  if (e === 'not_established') out.push('unverified')
  if (isGap(s)) out.push('gap')
  if (isUnread(s)) out.push('unread')
  return out
}

export interface StoreTile { key: string; label: string; value: string; tone: 'bad' | 'warn' | 'ok' | 'unknown' | 'neutral'; meaning: string }

/** The four things a reader asks of a store. A value the scan did not record says so. */
export function storeTiles(s: DataStore): StoreTile[] {
  const pub = publicOf(s)
  const enc = encryptionOf(s)
  const exposure: StoreTile = s.reachable_from_internet
    ? { key: 'exposure', label: 'Exposure', value: s.public ? 'Public and reachable' : 'Reachable from the internet', tone: 'bad', meaning: 'An attack path from the internet ends at this store.' }
    : pub === 'public' ? { key: 'exposure', label: 'Exposure', value: 'Public', tone: 'bad', meaning: 'Its own settings allow public access.' }
      : pub === 'unknown' ? { key: 'exposure', label: 'Exposure', value: 'Not recorded', tone: 'unknown', meaning: 'No attack path from the internet reaches it, and the scan did not record its public-access setting.' }
        : { key: 'exposure', label: 'Exposure', value: 'Not exposed', tone: 'ok', meaning: 'Not public, and no attack path from the internet reaches it.' }
  const encryption: StoreTile = enc === 'unencrypted'
    ? { key: 'encryption', label: 'Encryption at rest', value: 'Not encrypted', tone: 'warn', meaning: 'The scan read that encryption at rest is off.' }
    : enc === 'not_established' ? { key: 'encryption', label: 'Encryption at rest', value: 'Not established', tone: 'unknown', meaning: encryptionReason(s) ?? NO_ENCRYPTION_REASON }
      : { key: 'encryption', label: 'Encryption at rest', value: 'Encrypted', tone: 'ok', meaning: 'The scan read that it is encrypted at rest.' }
  const readers: StoreTile = {
    key: 'readers', label: 'Read access', value: plural(s.reader_count, 'role'), tone: 'neutral',
    meaning: s.reader_count === 0 ? 'The scan found no role whose own policies allow reading it.'
      : `${s.reader_count === 1 ? 'One role’s' : 'These roles’'} own policies allow reading it. Each is a grant to verify, not a confirmed read.`,
  }
  const types = s.data_types ?? []
  const data: StoreTile = types.length
    ? { key: 'data', label: 'Data it holds', value: types.join(', '), tone: 'neutral', meaning: s.content_confirmed ? 'Confirmed by sampling its contents.' : 'From its classification; the contents were not sampled.' }
    : { key: 'data', label: 'Data it holds', value: 'Not known', tone: 'unknown', meaning: 'It is marked sensitive, and nothing says which kind of data it holds.' }
  return [exposure, encryption, readers, data]
}

/** The store in one sentence, from what was recorded; anything unrecorded is said to be so. */
export function storeHeadline(s: DataStore): { text: string; tone: 'bad' | 'warn' | 'ok' | 'unknown' } {
  const issues = storeIssues(s)
  const bits: string[] = []
  if (issues.includes('exposed')) bits.push(s.reachable_from_internet ? 'This store can be reached from the internet' : 'This store is public')
  else bits.push(publicOf(s) === 'unknown' ? 'No attack path from the internet reaches this store' : 'This store is not exposed to the internet')
  const enc = encryptionOf(s)
  bits.push(enc === 'unencrypted' ? 'it is not encrypted at rest' : enc === 'not_established' ? 'whether it is encrypted at rest is not established' : 'it is encrypted at rest')
  bits.push(`${plural(s.reader_count, 'role')} can read it`)
  const text = `${bits[0]}, ${bits[1]}, and ${bits[2]}.${isGap(s) ? ' Which kind of data it holds is not known.' : ''}`
  const tone = issues.includes('exposed') ? 'bad' : issues.includes('unencrypted') ? 'warn'
    : issues.length ? 'unknown' : 'ok'
  return { text, tone }
}

/** Why the scan treats the store as sensitive, in a sentence, from the basis it recorded. */
export function basisText(s: DataStore): string {
  const basis = s.crown_basis ?? ({ 'macie-auto': 'macie', tag: 'tag', secret: 'secret' } as Record<string, string>)[s.classifier] ?? null
  if (basis === 'macie') {
    const score = typeof s.sensitivity_score === 'number' ? ` (sensitivity score ${s.sensitivity_score})` : ''
    const cats = s.data_categories ?? []
    if (cats.length) return `Amazon Macie classifies it as sensitive${score}, and its findings report ${cats.map((c) => c.replace(/_/g, ' ').toLowerCase()).join(', ')}.`
    if (s.macie_findings === 'not_read') return `Amazon Macie classifies it as sensitive${score}. Macie’s findings could not be read, so which kinds of data it holds is not established.`
    return `Amazon Macie classifies it as sensitive${score}. A score says how sensitive, not which kind of data.`
  }
  if (basis === 'tag') return `A tag on the resource marks it sensitive${s.crown_tag ? ` (${s.crown_tag})` : ''}. A tag is its owner’s statement; nothing read the contents.`
  if (basis === 'secret') return 'It is a stored secret, which is sensitive because of what a secret is. Its value was not read.'
  if (basis === 'ai-data') return 'It is an AI resource that stores data of its own. Nothing classified that data.'
  if (s.classifier === 'content-sample') return 'The opt-in content sampler read objects from it and classified them inside your account.'
  return 'The scan marked it as a crown jewel, and did not record what that rests on. Rescan to record the basis.'
}
