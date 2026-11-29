// Registries managed in the console (hub/cnapp_registries.py, schema v57): the pure parts of
// the Registries screen. The hub validates everything again; these only shape what is shown
// and what is sent, so the screen never says more than the hub stored.

import type { RegistryConnectorRow, RegistryPattern, RegistryPatterns } from '../api/types'

export type Level = 'repositories' | 'tags'
export type Side = 'include' | 'exclude'
export interface PatternChip { side: Side; level: Level; kind: 'wildcard' | 'regex'; pattern: string }

/** The patterns as the hub stores them -> one chip per pattern. */
export function chipsOf(p: RegistryPatterns | undefined | null): PatternChip[] {
  const out: PatternChip[] = []
  for (const side of ['include', 'exclude'] as Side[]) {
    for (const level of ['repositories', 'tags'] as Level[]) {
      for (const r of p?.[side]?.[level] ?? []) {
        out.push(typeof r === 'string'
          ? { side, level, kind: 'regex', pattern: r }
          : { side, level, kind: 'wildcard', pattern: r.wildcard })
      }
    }
  }
  return out
}

/** Chips -> the request's include / exclude blocks (a side with no chip is left out). */
export function patternsOf(chips: PatternChip[]): { include?: RegistryPatterns['include']; exclude?: RegistryPatterns['exclude'] } {
  const out: { include?: RegistryPatterns['include']; exclude?: RegistryPatterns['exclude'] } = {}
  for (const c of chips) {
    const block = (out[c.side] ??= {})
    const rule: RegistryPattern = c.kind === 'wildcard' ? { wildcard: c.pattern } : c.pattern
    ;(block[c.level] ??= []).push(rule)
  }
  return out
}

/** JFrog Cloud's Docker host, as the hub builds it (docs.jfrog.com: repository path
 *  <INSTANCE>.jfrog.io, subdomain <INSTANCE>-<REPO_KEY>.jfrog.io). null + why when it cannot. */
export function jfrogCloudHost(instance: string, layout: string, repoKey: string): { host: string | null; why?: string } {
  const name = instance.trim().toLowerCase()
  const ok = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/
  if (!name) return { host: null, why: 'Enter the instance name (acme for acme.jfrog.io).' }
  if (name.includes('.')) return { host: null, why: 'The instance is the name before .jfrog.io, not a hostname.' }
  if (!ok.test(name)) return { host: null, why: 'An instance name is letters, digits and dashes.' }
  if (layout === 'api') return { host: null, why: 'JFrog Cloud uses the repository path or the subdomain method.' }
  if (layout === 'host') {
    const key = repoKey.trim().toLowerCase()
    if (!ok.test(key)) return { host: null, why: 'The subdomain method needs the repository key.' }
    return { host: `${name}-${key}.jfrog.io` }
  }
  return { host: `${name}.jfrog.io` }
}

export type Tone = 'ok' | 'med' | 'crit' | 'muted'
/** The last-scan cell: never "Completed" when a part could not be read. */
export function lastScanLabel(r: Pick<RegistryConnectorRow, 'last_scan' | 'config_error' | 'enabled'>): { text: string; tone: Tone; detail?: string } {
  if (r.config_error) return { text: 'Not scanning', tone: 'crit', detail: `The configuration was rejected: ${r.config_error}` }
  const ls = r.last_scan
  if (!ls) return { text: 'Never scanned', tone: 'muted', detail: r.enabled ? 'No scan has run yet.' : 'Disabled: it is scanned only when enabled.' }
  const gaps = ls.gaps ?? 0
  const gapText = gaps ? ` (${gaps} part${gaps === 1 ? '' : 's'} could not be read)` : ''
  if (ls.status === 'failed') return { text: 'Failed', tone: 'crit', detail: `Nothing could be scanned${gapText}.` }
  if (ls.status === 'incomplete') return { text: 'Incomplete', tone: 'med', detail: `${ls.ok} of ${ls.images} images scanned${gapText}.` }
  return { text: 'Completed', tone: 'ok', detail: `${ls.ok} of ${ls.images} images scanned.` }
}

/** Every label the rows carry, sorted, for the filter. */
export function allLabels(rows: RegistryConnectorRow[]): string[] {
  return [...new Set(rows.flatMap((r) => r.labels ?? []))].sort()
}

/** One entry per non-empty line. */
export function lines(text: string): string[] {
  return text.split(/\r?\n/).map((s) => s.trim()).filter(Boolean)
}

export const INTERVALS: [number, string][] = [
  [0, 'Only when I ask'], [6, 'Every 6 hours'], [12, 'Every 12 hours'], [24, 'Daily'], [168, 'Weekly'],
]

export function intervalLabel(h: number | undefined): string {
  const hit = INTERVALS.find(([v]) => v === (h ?? 0))
  return hit ? hit[1] : `Every ${h} hours`
}

// ── the summary tiles ─────────────────────────────────────────────────────────
/** A severity figure for the summary, or the reason there is none. */
export interface SeverityTile {
  /** null: no registry has a stored scan, so there is no count, not a count of zero */
  value: number | null
  /** 'ok' only when the zero is established: every registry scanned, every image read */
  tone: 'crit' | 'high' | 'ok' | 'plain' | 'muted'
  /** why there is no figure, or why the figure is a lower bound; '' when it is whole */
  why: string
}

export interface RegistrySummary {
  registries: number
  /** registries with a stored scan */
  scanned: number
  /** the names of the registries with none */
  unscanned: string[]
  images: number
  okImages: number
  /** images the latest scans listed and could not read */
  unreadImages: number
  critical: SeverityTile
  high: SeverityTile
  /** what the figures leave out, in words; null when they cover every registry and image */
  note: string | null
}

/**
 * The Registries summary. The tiles summed `last_scan?.critical ?? 0`, so a connector no
 * scan had reached contributed a zero and the tile turned green: "0 critical" for a
 * registry nobody had looked at (adversarial review 2026-11-22, C-9). A zero is green only
 * when it is established; with a registry unscanned or an image unread it is a plain
 * number beside the reason, and with nothing scanned there is no number at all.
 */
export function registrySummary(rows: readonly RegistryConnectorRow[]): RegistrySummary {
  const scannedRows = rows.filter((r) => r.last_scan)
  const unscanned = rows.filter((r) => !r.last_scan).map((r) => r.name)
  const sum = (f: (ls: NonNullable<RegistryConnectorRow['last_scan']>) => number) =>
    scannedRows.reduce((n, r) => n + (f(r.last_scan!) || 0), 0)
  const images = sum((ls) => ls.images)
  const okImages = sum((ls) => ls.ok)
  const unreadImages = Math.max(0, images - okImages)
  // a scan that failed, or that could not enumerate part of the registry, read less than
  // the registry holds whatever its image counts say
  const failed = scannedRows.filter((r) => {
    const ls = r.last_scan!
    return ls.status === 'failed' || ls.status === 'incomplete' || (ls.gaps ?? 0) > 0
  }).length

  const gaps: string[] = []
  if (unscanned.length) {
    gaps.push(`${unscanned.length} of ${rows.length} registr${rows.length === 1 ? 'y has' : 'ies have'} no stored scan (${unscanned.join(', ')})`)
  }
  if (failed) gaps.push(`${failed} registr${failed === 1 ? 'y’s' : 'ies’'} latest scan failed or was incomplete`)
  if (unreadImages) gaps.push(`${unreadImages} image${unreadImages === 1 ? '' : 's'} could not be scanned`)
  const whole = gaps.length === 0
  const note = scannedRows.length === 0
    ? (rows.length ? 'No registry has a stored scan yet, so there are no vulnerability counts. This is not a count of zero.' : null)
    : whole ? null : `The counts are lower bounds: ${gaps.join('; ')}.`

  const tile = (n: number, hot: 'crit' | 'high'): SeverityTile => {
    if (scannedRows.length === 0) return { value: null, tone: 'muted', why: 'not scanned' }
    if (n > 0) return { value: n, tone: hot, why: whole ? '' : 'at least' }
    return whole ? { value: 0, tone: 'ok', why: '' } : { value: 0, tone: 'plain', why: 'in what was scanned' }
  }
  return {
    registries: rows.length, scanned: scannedRows.length, unscanned, images, okImages, unreadImages,
    critical: tile(sum((ls) => ls.critical), 'crit'), high: tile(sum((ls) => ls.high), 'high'), note,
  }
}
