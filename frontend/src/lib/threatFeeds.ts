/**
 * threatFeeds — where the Threat Intel screen's intelligence comes from, in words.
 *
 * The hub reports its sources (GET /org/threatintel/status): the pack shipped with the
 * release, and, when the operator has opted in, MISP feeds and an OpenCTI platform. This
 * only names and orders what that status says. A source the hub could not reach is never
 * worded as fresh, and a hub with no live source says how to add one.
 */
import type { ThreatIntelSource, ThreatIntelStatus } from '../api/types'

export const KIND_LABEL: Record<string, string> = {
  'misp-feed': 'MISP feed',
  opencti: 'OpenCTI',
}
export const kindLabel = (kind: string): string => KIND_LABEL[kind] ?? kind

export interface Provenance { label: string; tone: string; meaning: string }
const PROVENANCE: Record<string, Provenance> = {
  live: { label: 'live', tone: 'var(--low)', meaning: 'Fetched from the source in this hub’s last refresh.' },
  persisted: { label: 'saved', tone: 'var(--info)', meaning: 'The last pull, kept across a hub restart. Not fetched again since the hub started.' },
  stale: { label: 'stale', tone: 'var(--high)', meaning: 'The latest attempt failed. What is shown is the last pull that succeeded.' },
  unavailable: { label: 'unavailable', tone: 'var(--crit)', meaning: 'The source has never answered, so it contributes nothing.' },
  'never fetched': { label: 'not fetched yet', tone: 'var(--ink3)', meaning: 'Configured, but not fetched yet. Update to fetch it.' },
}
export const provenanceOf = (s: Pick<ThreatIntelSource, 'provenance'>): Provenance =>
  PROVENANCE[s.provenance] ?? { label: s.provenance, tone: 'var(--ink3)', meaning: '' }

/** "3h ago" for an epoch; "never" for none. `now` is seconds, passed so it can be tested. */
export function ago(epoch: number | null | undefined, now: number): string {
  if (!epoch) return 'never'
  const d = Math.max(0, now - epoch)
  if (d < 90) return 'just now'
  if (d < 3600) return `${Math.round(d / 60)} min ago`
  if (d < 86400) return `${Math.round(d / 3600)} h ago`
  return `${Math.round(d / 86400)} d ago`
}

/** One sentence on how current the intelligence is, and how it is kept so. */
export function statusLine(st: ThreatIntelStatus, now: number): string {
  if (!st.enabled) {
    return 'Live sources are not enabled on this hub, so this is the pack shipped with the release.'
  }
  const when = st.fetched_at_epoch
    ? `Last refreshed ${ago(st.fetched_at_epoch, now)}${st.triggered_by ? ` (${st.triggered_by === 'schedule' ? 'on schedule' : `by ${st.triggered_by}`})` : ''}`
    : 'Not refreshed yet'
  const how = st.auto_refresh_minutes
    ? `refreshes every ${st.auto_refresh_minutes} minutes`
    : 'refreshes only when a platform administrator asks'
  return `${when} · ${how}`
}

/** How to turn live sources on, for a hub that has none. */
export const HOW_TO_ENABLE = 'To follow MISP feeds or an OpenCTI platform, the hub’s operator sets '
  + 'CNAPP_THREATINTEL_LIVE_FETCH=1 and a source: CNAPP_THREATINTEL_MISP_FEEDS (one or more MISP feed URLs) '
  + 'or CNAPP_THREATINTEL_OPENCTI_URL with CNAPP_THREATINTEL_OPENCTI_TOKEN.'

/** What a source left out, as short phrases ("12 not marked actionable (to_ids is false)"). */
export function skippedNotes(s: ThreatIntelSource): string[] {
  const out = Object.entries(s.skipped ?? {}).filter(([, n]) => n > 0)
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .map(([reason, n]) => `${n} ${reason}`)
  if ((s.unparsed_patterns ?? 0) > 0) {
    out.push(`${s.unparsed_patterns} indicator pattern${s.unparsed_patterns === 1 ? '' : 's'} that name no domain, address or file hash`)
  }
  return out
}

/** The MISP threat level of a report, in words (1 High, 2 Medium, 3 Low, 4 Undefined). */
export function threatLevel(id: string | null | undefined): { label: string; tone: string } | null {
  switch (String(id ?? '')) {
    case '1': return { label: 'High', tone: 'var(--crit)' }
    case '2': return { label: 'Medium', tone: 'var(--high)' }
    case '3': return { label: 'Low', tone: 'var(--med)' }
    default: return null
  }
}
