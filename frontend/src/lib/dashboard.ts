/**
 * The organization dashboard: what each panel's state is, what is covered, and how the
 * Overview's panels are arranged.
 *
 * A panel never shows a bare "no data". It says which of five things is true: its source
 * is not connected, it is connected but nothing has reached it yet, it was scanned and
 * found nothing, it could not load (with the hub's words), or it has data (CLAUDE.md
 * rules 2 and 16). An unconnected DAST feed and a clean DAST result never look alike.
 */
import { PROVIDER_LABEL, PROVIDER_ORDER, type Provider } from './scopes'

export type PanelKind = 'not_connected' | 'never_scanned' | 'empty' | 'error' | 'withheld' | 'ok'

export interface PanelInput {
  error?: string | null
  connected?: boolean
  reached?: boolean
  count?: number | null
  why?: string | null
  hint?: string
  emptyText?: string
}

export function panelState(p: PanelInput): { kind: PanelKind; text: string } {
  if (p.error) return { kind: 'error', text: `Could not load: ${p.error}` }
  if (p.why) return { kind: 'withheld', text: p.why }
  if (p.connected === false) return { kind: 'not_connected', text: `Not connected. ${p.hint ?? ''}`.trim() }
  if (p.reached === false) return { kind: 'never_scanned', text: 'Connected, but no scan or import has reached it yet.' }
  if (p.count === 0) return { kind: 'empty', text: p.emptyText ?? 'Looked at, and nothing was found.' }
  return { kind: 'ok', text: '' }
}

// ── coverage (GET /org/coverage) ─────────────────────────────────────────────
export interface CoverageSource {
  source: string
  connected: boolean
  count: number | null
  scanned?: number
  covered?: number
  enabled?: number
  why?: string | null
}
export interface OrgCoverage { sources: CoverageSource[]; computed_at: number }

const SOURCE_LABEL: Record<string, string> = {
  'code-scanners': 'Code scanners', imports: 'SARIF / SBOM imports', repositories: 'Connected repositories',
  dast: 'DAST imports', runtime: 'Runtime detections', runners: 'In-cluster runners',
  registries: 'Container registries', 'ai-runtime': 'Runtime AI control',
}
const SOURCE_HINT: Record<string, string> = {
  'code-scanners': 'Add a SonarQube, Snyk or Semgrep connector in Settings.',
  imports: 'Upload SARIF or an SBOM to an account.', repositories: 'Connect a repository on Code Fixes.',
  dast: 'Import a ZAP Traditional JSON report for a scope.', runtime: 'Send detections to the hub.',
  runners: 'Install the in-cluster runner chart.',
  registries: 'Add a registry on the Registries screen.',
  'ai-runtime': 'Enable the AI-runtime verdict lane and send verdicts from your AI firewall.',
}

export function sourceLabel(s: string): string {
  if (s.startsWith('cloud:')) return PROVIDER_LABEL[s.slice(6) as Provider] ?? s.slice(6)
  return SOURCE_LABEL[s] ?? s
}

export function sourceHint(s: string): string {
  return s.startsWith('cloud:') ? 'Connect it on Cloud Accounts.' : SOURCE_HINT[s] ?? ''
}

/** "3 of 4 scanned", "2 connected", "not connected", or the hub's reason. */
export function sourceLine(s: CoverageSource): string {
  if (s.why) return s.why
  if (!s.connected) return 'not connected'
  if (s.source.startsWith('cloud:')) {
    const n = s.count ?? 0
    return `${s.covered ?? s.scanned ?? 0} of ${n} scope${n === 1 ? '' : 's'} scanned`
  }
  if (s.source === 'code-scanners') return `${s.count} connector${s.count === 1 ? '' : 's'}, ${s.enabled ?? 0} enabled`
  if (s.source === 'registries') return `${s.scanned ?? 0} of ${s.count} scanned`
  if (s.source === 'ai-runtime') return `${s.count} account${s.count === 1 ? '' : 's'} reporting`
  return `${s.count} connected`
}

/** Sources in a stable order: clouds in the hub's order, then the rest. */
export function orderedSources(c: OrgCoverage): CoverageSource[] {
  const cloud = (s: CoverageSource) => PROVIDER_ORDER.indexOf(s.source.slice(6) as Provider)
  const clouds = c.sources.filter((s) => s.source.startsWith('cloud:')).sort((a, b) => cloud(a) - cloud(b))
  return [...clouds, ...c.sources.filter((s) => !s.source.startsWith('cloud:'))]
}

export function connected(c: OrgCoverage | null, source: string): boolean | null {
  if (!c) return null
  return c.sources.find((s) => s.source === source)?.connected ?? false
}

// ── the arrangeable Overview ─────────────────────────────────────────────────
export interface PanelDef {
  id: string
  label: string
  /** the coverage source the panel needs; null when it needs none */
  needs: string | null
}

/** Every Overview panel, in the default order. */
export const PANELS: PanelDef[] = [
  { id: 'cloud-risk', label: 'CloudRisk score', needs: null },
  { id: 'insights', label: 'Estate insights', needs: null },
  { id: 'runtime-coverage', label: 'Runtime coverage', needs: null },
  { id: 'paths-chokes', label: 'Top attack paths and choke points', needs: null },
  { id: 'compliance', label: 'Compliance by framework', needs: null },
  { id: 'trends', label: 'Trends', needs: null },
  { id: 'posture-by-cloud', label: 'Posture by cloud', needs: null },
  { id: 'runtime-analytics', label: 'Runtime detections', needs: 'runtime' },
  { id: 'dast', label: 'DAST (imported)', needs: 'dast' },
  { id: 'code-secrets', label: 'Secrets in connected code', needs: 'repositories' },
  { id: 'ai-security', label: 'AI security', needs: null },
  { id: 'running-vulnerable', label: 'Running images with known vulnerabilities', needs: 'registries' },
  { id: 'accounts', label: 'Accounts by posture', needs: null },
]

export interface SavedPanel { id: string; hidden: boolean }
export interface ArrangedPanel extends PanelDef { hidden: boolean; available: boolean }

/**
 * The panels in the order to show them. A saved layout wins (panels it does not know are
 * appended, shown); without one, a panel whose source is not connected is hidden and
 * marked unavailable, so the default never fills the page with empty panels.
 */
export function arrange(saved: SavedPanel[] | null, coverage: OrgCoverage | null): ArrangedPanel[] {
  const avail = (p: PanelDef) => p.needs === null || connected(coverage, p.needs) !== false
  if (saved && saved.length) {
    const byId = new Map(PANELS.map((p) => [p.id, p]))
    const out: ArrangedPanel[] = []
    for (const s of saved) {
      const p = byId.get(s.id)
      if (p) { out.push({ ...p, hidden: s.hidden, available: avail(p) }); byId.delete(s.id) }
    }
    for (const p of byId.values()) out.push({ ...p, hidden: false, available: avail(p) })
    return out
  }
  return PANELS.map((p) => ({ ...p, hidden: !avail(p), available: avail(p) }))
}

/** Move panel `i` one place up (-1) or down (+1). */
export function move<T>(list: T[], i: number, by: -1 | 1): T[] {
  const j = i + by
  if (j < 0 || j >= list.length) return list
  const out = [...list]
  ;[out[i], out[j]] = [out[j], out[i]]
  return out
}

// ── the panels' hub views ────────────────────────────────────────────────────
export interface FrameworkRow {
  framework: string
  name: string
  version: string
  passed: number
  failed: number
  not_evaluated: number
  rate: number | null
  providers: string[]
  scopes: number
  worst: { scope_uid: string; provider: string; passed: number; failed: number; not_evaluated: number; rate: number }[]
  worst_total: number
  unevaluated_scopes: number
}
export interface OrgComplianceFrameworks { frameworks: FrameworkRow[]; scopes_scanned: number; crosswalk_version: string; computed_at: number }

export interface TrendWindow { scans: number; new: number; resolved: number; open: number; posture_from: number | null; posture_to: number | null; first_scan_in_window: boolean }
export interface OrgTrends {
  days: number
  // nested: a scope under a scanned scope, listed but not added to the totals
  accounts: { scope_uid: string; provider: string; window: TrendWindow | null; why: string | null; nested?: boolean }[]
  totals: { new: number; resolved: number; open: number; scans: number }
  not_recorded: { provider: string; why: string }[]
  computed_at: number
}

/** Per cloud: how many scopes, how many had a scan in the window, and their summed new,
 *  resolved and open findings (a nested scope is not summed, as the hub's totals). */
export function trendsByCloud(t: OrgTrends): { provider: string; scopes: number; scanned: number; new: number; resolved: number; open: number }[] {
  const by = new Map<string, { provider: string; scopes: number; scanned: number; new: number; resolved: number; open: number }>()
  for (const a of t.accounts) {
    const r = by.get(a.provider) ?? { provider: a.provider, scopes: 0, scanned: 0, new: 0, resolved: 0, open: 0 }
    r.scopes += 1
    if (a.window) {
      r.scanned += 1
      if (!a.nested) { r.new += a.window.new; r.resolved += a.window.resolved; r.open += a.window.open }
    }
    by.set(a.provider, r)
  }
  return [...by.values()].sort((x, y) => x.provider.localeCompare(y.provider))
}

/** One line of fix guidance: upgrade, with the fixed versions the advisories name, or
 *  say that no advisory names a fix. Versions are listed, never compared. */
export function fixLine(f: { package: string | null; installed: string | null; fixed_versions: string[]; cves: number; unfixed: number }): string {
  const pkg = `${f.package ?? 'a package'} ${f.installed ?? ''}`.trim()
  if (!f.fixed_versions.length) return `${pkg}: no advisory names a fixed version (${f.cves} CVE${f.cves === 1 ? '' : 's'})`
  const tail = f.unfixed ? `; ${f.unfixed} of its CVEs have no fix named` : ''
  return `${pkg} → ${f.fixed_versions.join(' or ')} (the versions the advisories name for its ${f.cves} CVE${f.cves === 1 ? '' : 's'}${tail})`
}

export interface OrgRuntime {
  window_hours: number
  detections: number | null
  incidents?: number
  by_source?: Record<string, number>
  by_band?: Record<string, number>
  workloads?: { scope_uid: string; node_id: string | null; node_kind: string | null; count: number; incidents: number; proposed_policy: boolean }[]
  workloads_total?: number
  namespaces?: { scope_uid: string; namespace: string; count: number }[]
  namespaces_total?: number
  covered_by_proposed_policy?: number
  mode?: string
  why: string | null
}

export interface OrgDast {
  reports: { scope_uid: string; tool: string; generated: string; imported_at: number; findings_total: number; findings_truncated: boolean }[]
  findings: number
  by_severity: Record<string, number>
  by_method: Record<string, number>
  top_endpoints: { endpoint: string; scope_uid: string; count: number; worst: string | null }[]
  top_endpoints_total: number
  top_alerts: { alert: string; severity: string | null; cwe: string | null; count: number }[]
  top_alerts_total: number
  mode: string
}

export interface OrgCodeSecrets {
  repositories: number
  files: number
  skipped_large: number
  by_kind: Record<string, number>
  findings: { scope_uid: string; repo: string; ref: string; path: string; line: number; kind: string; preview: string }[]
  findings_total: number
  findings_truncated: boolean
  verified: boolean
}

export interface OverviewLayout { saved: boolean; panels: SavedPanel[]; updated_at: number | null }
