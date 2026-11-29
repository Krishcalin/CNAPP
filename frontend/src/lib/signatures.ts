// The Vulnerability Signatures screen's statements (review 2026-11-29, CB-18).
//
// The screen listed every feed with zero records and "never", and advised a setting, and
// nowhere said what that state means: the hub matches no CVE at all, so every image, host
// and SBOM scan lists software with no vulnerability beside it. These functions say it.

import type { VulnDbStatus } from '../api/types'

/** The sentence shown when the hub holds no vulnerability record, or null when it holds some. */
export function noSignaturesNote(s: Pick<VulnDbStatus, 'has_signatures' | 'record_count'>): string | null {
  if (s.has_signatures && s.record_count > 0) return null
  return 'No signatures are loaded: no CVE is being matched. Every image, host and SBOM scan on this hub ' +
    'lists software without vulnerabilities until a feed is fetched or an offline bundle is loaded. ' +
    'A scan result with no CVE is not a clean result.'
}

/** The sources the last update could not fetch, each with the hub's reason. */
export function failedSources(s: Pick<VulnDbStatus, 'sources'>): string[] {
  return (s.sources ?? []).filter((x) => !x.ok).map((x) => (x.detail ? `${x.name} (${x.detail})` : x.name))
}

/** What the hub did with CNAPP_VULN_DB, in words. */
export function offlineBundleNote(s: Pick<VulnDbStatus, 'offline_bundle' | 'enabled'>): { text: string; tone: 'plain' | 'crit' } {
  const b = s.offline_bundle
  if (!b) {
    return { tone: 'plain', text: 'Not set. To stay offline, set CNAPP_VULN_DB on the hub to the path of a bundle built by ' +
      'scripts/overwatch_vulndb.py. With CNAPP_VULNDB_PUBKEY set, the bundle loads only if its .sig file verifies. ' +
      (s.enabled ? 'It is not read while live fetching is on.' : 'The hub reads it at start.') }
  }
  if (b.ignored) return { tone: 'plain', text: `${b.path} is not in use: ${b.ignored}.` }
  if (b.error) return { tone: 'crit', text: `${b.path} was not loaded: ${b.error}. The hub holds no signature from it.` }
  if (b.loaded) {
    return { tone: 'plain', text: `Loaded from ${b.path} at start` +
      (b.signed ? ', and its signature verified against CNAPP_VULNDB_PUBKEY.' : '. It is not signature-checked: set CNAPP_VULNDB_PUBKEY to require a valid .sig.') }
  }
  return { tone: 'crit', text: `${b.path} was not loaded, and the hub did not say why.` }
}
