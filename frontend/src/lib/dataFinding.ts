/**
 * dataFinding — a Data finding read against the account's data inventory.
 *
 * A Data finding (DSPM-GAP, the DATA checks) names its stores by id. The inventory
 * (GET /accounts/{id}/data/inventory) holds what the scan recorded about each: why it is a
 * crown jewel, its exposure, its encryption, who can read it. This joins the two, so the
 * finding shows each store's own facts instead of a bare id. It adds no fact: a store the
 * inventory does not hold says so.
 *
 * It also decides whether a remediation text is a command. Some checks carry advice in the
 * field the panel showed as "One-line CLI", so a sentence was drawn as code and cut off.
 */
import type { DataInventory, DataStore, FindingCatalogEntry } from '../api/types'
import { found } from './evidence'
import { sourceOf } from './findingsView'

/** The Findings screen's own rule for a Data finding. */
export const isDataFinding = (e: Pick<FindingCatalogEntry, 'section' | 'check_id'>): boolean =>
  sourceOf(e) === 'data'

const CLI = /^(aws|az|gcloud|gsutil|bq|kubectl|oci|terraform|helm)\s+\S/

/** A text a shell runs, as opposed to advice written in words. */
export const isCommand = (text: string | null | undefined): boolean => CLI.test((text ?? '').trim())

export interface StoreRow {
  resource: string
  status: string
  message: string
  /** the inventory's record of the store; null when the inventory does not hold it */
  store: DataStore | null
}

/** Each resource the finding names, with the inventory's record of it when there is one. */
export function storeRows(
  e: Pick<FindingCatalogEntry, 'affected' | 'distinct' | 'evidence'>,
  inv: Pick<DataInventory, 'stores'> | null,
): { rows: StoreRow[]; unlisted: number } {
  const f = found(e)
  const byId = new Map((inv?.stores ?? []).map((s) => [s.node_id, s]))
  return {
    rows: f.rows.map((r) => ({ resource: r.resource, status: r.status, message: r.message,
      store: byId.get(r.resource) ?? null })),
    unlisted: f.unlisted,
  }
}
