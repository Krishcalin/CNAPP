/**
 * cveDetail — reading the hub's answer for one CVE (GET /org/cves/{cve}) for its page.
 *
 * The hub sends three things it holds: what the signature database says the vulnerability
 * is, who the threat feed says exploits it, and the resources in the caller's accounts that
 * carry it. This words them. It adds no fact: where the hub holds nothing, the page says
 * which of two different things that is ("this hub holds no NVD data" is not "NVD has no
 * entry for this CVE"), and no intelligence on a CVE is never worded as nobody exploiting it.
 */
import type { CveAffected, CveDetail } from '../api/types'

export const cveHref = (cve: string): string => `/threat-intel/cve/${encodeURIComponent(cve)}`

const plural = (n: number, one: string, many = `${one}s`) => `${n.toLocaleString()} ${n === 1 ? one : many}`

// ── the score ─────────────────────────────────────────────────────────────────
/** The CVSS v3 qualitative band of a base score: 0.1 low, 4.0 medium, 7.0 high, 9.0 critical. */
export function cvssBand(score: number): { label: string; sev: string } {
  if (score >= 9) return { label: 'Critical', sev: 'CRITICAL' }
  if (score >= 7) return { label: 'High', sev: 'HIGH' }
  if (score >= 4) return { label: 'Medium', sev: 'MEDIUM' }
  if (score > 0) return { label: 'Low', sev: 'LOW' }
  return { label: 'None', sev: 'INFO' }
}

export interface Held { value: string | null; why: string }

/** A figure the hub holds, or why it holds none: the two never look alike. */
export function cvssFigure(d: Pick<CveDetail, 'cvss' | 'held'>): Held {
  if (d.cvss) return { value: d.cvss.value.toFixed(1), why: `${cvssBand(d.cvss.value).label} · from ${d.cvss.source}` }
  return { value: null, why: d.held.nvd ? 'The NVD data this hub holds has no score for this CVE.' : 'This hub holds no NVD data, so there is no base score.' }
}

/** EPSS is the estimated probability of exploitation activity in the next 30 days. */
export function epssFigure(d: Pick<CveDetail, 'epss' | 'held'>): Held {
  if (typeof d.epss === 'number') {
    const pct = d.epss * 100
    return { value: `${pct >= 10 ? pct.toFixed(0) : pct.toFixed(1)}%`, why: 'Estimated chance of exploitation in the next 30 days (EPSS).' }
  }
  return { value: null, why: d.held.epss ? 'The EPSS data this hub holds has no score for this CVE.' : 'This hub holds no EPSS data.' }
}

export function kevFigure(d: Pick<CveDetail, 'kev' | 'held'>): Held {
  if (d.kev) return { value: 'Listed', why: 'In the CISA Known Exploited Vulnerabilities catalog: exploitation has been observed.' }
  return d.held.kev
    ? { value: 'Not listed', why: 'Not in the CISA Known Exploited Vulnerabilities catalog this hub holds.' }
    : { value: null, why: 'This hub holds no Known Exploited Vulnerabilities catalog.' }
}

// ── what it is ────────────────────────────────────────────────────────────────
/** The description, or the reason there is none. */
export function descriptionText(d: Pick<CveDetail, 'description' | 'held' | 'advisories'>): { text: string | null; why: string } {
  if (d.description) return { text: d.description, why: '' }
  const viaAdvisory = d.advisories.length > 0 ? ' The advisories below describe it.' : ''
  return {
    text: null,
    why: (d.held.nvd ? 'The NVD data this hub holds has no description for this CVE.' : 'This hub holds no NVD data, so there is no NVD description.') + viaAdvisory,
  }
}

// ── who exploits it ───────────────────────────────────────────────────────────
export const NO_INTEL = 'No source this hub holds names an actor, a ransomware family or a campaign for this CVE. '
  + 'This does not mean that nobody exploits it.'

/** Whether the feed names anyone at all for the CVE. */
export function intelNames(d: Pick<CveDetail, 'threat_intel'>): boolean {
  const t = d.threat_intel
  return !!t && (t.actors.length + t.ransomware.length + (t.malware ?? []).length + t.campaigns.length > 0)
}

// ── where it is ───────────────────────────────────────────────────────────────
/** What the estate figures add up to, as sentences. Empty when nothing carries the CVE. */
export function impactLines(d: Pick<CveDetail, 'summary'>): string[] {
  const s = d.summary
  if (s.resources === 0) return []
  const out = [`${plural(s.resources, 'resource')} in ${plural(s.accounts, 'account')} ${s.resources === 1 ? 'carries' : 'carry'} this vulnerability.`]
  out.push(s.reachable_from_internet > 0
    ? `${s.reachable_from_internet} of them ${s.reachable_from_internet === 1 ? 'is' : 'are'} reachable from the internet.`
    : 'None of them is reachable from the internet on a path MonitorCloud found.')
  out.push(s.on_attack_path > 0
    ? `${s.on_attack_path} ${s.on_attack_path === 1 ? 'is' : 'are'} on an attack path${s.reaches_crown > 0 ? `, and ${s.reaches_crown} can reach crown-jewel data or admin` : ''}.`
    : 'None is on a ranked attack path.')
  out.push(s.with_fix === s.resources ? 'A fixed version is recorded for every one of them.'
    : s.with_fix > 0 ? `A fixed version is recorded for ${s.with_fix} of them; the rest have none recorded.`
      : 'No fixed version is recorded for any of them.')
  return out
}

/** Why nothing is listed as affected: nothing matched, or everything matched is set aside. */
export function noAffectedText(d: Pick<CveDetail, 'summary'>): string {
  return d.summary.suppressed > 0
    ? `No resource is counted as affected: the ${plural(d.summary.suppressed, 'match', 'matches')} found ${d.summary.suppressed === 1 ? 'is' : 'are'} set aside by a VEX statement or a suppression, and listed below.`
    : 'No resource in the accounts you can see is recorded with this vulnerability. This covers only what has been scanned or uploaded. It does not cover software MonitorCloud has not inventoried.'
}

export interface ExposureTag { key: string; label: string; sev: string }

/** A resource's reachability, as tags; one neutral tag when no path was found. */
export function exposureTags(r: Pick<CveAffected, 'reachable_from_internet' | 'on_attack_path' | 'reaches_crown'>): ExposureTag[] {
  const out: ExposureTag[] = []
  if (r.reachable_from_internet) out.push({ key: 'internet', label: 'Internet reachable', sev: 'HIGH' })
  if (r.on_attack_path) out.push({ key: 'path', label: 'On an attack path', sev: 'CRITICAL' })
  if (r.reaches_crown) out.push({ key: 'crown', label: 'Reaches crown jewels', sev: 'CRITICAL' })
  return out.length ? out : [{ key: 'none', label: 'No path found', sev: '' }]
}

/** "2.14.1 → 2.15.0", or the installed version and that no fix is recorded. */
export function versionText(r: Pick<CveAffected, 'installed_version' | 'fixed_version'>): string {
  const have = r.installed_version || 'version not recorded'
  return r.fixed_version ? `${have} → ${r.fixed_version}` : `${have} · no fixed version recorded`
}

/**
 * A reference link as a safe href: only http and https URLs become links. An advisory is
 * outside data, and a `data:` or `javascript:` reference must never be something to click.
 * Returns null for anything else; the caller then prints the text without a link.
 */
export function httpHref(url: string | null | undefined): string | null {
  if (typeof url !== 'string') return null
  try {
    const u = new URL(url.trim())
    return u.protocol === 'http:' || u.protocol === 'https:' ? u.href : null
  } catch {
    return null
  }
}
