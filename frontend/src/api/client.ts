// Data layer with a build-time toggle between the bundled SAMPLE fixtures and the
// LIVE FastAPI hub. Same fetch shape either way, so screens are source-agnostic.
//   VITE_DATA_SOURCE = 'sample' (default) | 'live'
//   VITE_API_BASE    = '/api' (default; the Vite dev-proxy forwards to :8000)
import type {
  OrgOverview, Account, AccountSummary, Finding, AttackPath, FindingCatalogEntry,
  OnboardRequest, OnboardResult, ValidationResult, GraphFull,
  Connector, ConnectorRule, TestResult, Delivery, PreviewHit, PullSummary,
  CrosswalkData, CrosswalkEdge, AccountCompliance, ComplianceFrameworkMeta,
  TrendRow, DriftDigest, DigestDelivery, MttrStat,
  IngestedVuln, IngestDoc, IngestResult, SastFinding, VulnDbStatus,
  SbomSubject, SbomSnapshot, SbomComponent, SbomDiffData, LicenseFinding, VexStatementRow, SbomEstate,
  SbomComponentsView, ScopeItems,
  RegistryRepo, RegistryImage, RegistryConnectorRow, OciImageRow, RegistryScanResult,
  RegistryRequest, PatternTestResult, RunningVulnerableImages,
  CopilotAnswer, BlastRadius, Project, ProjectDetail, ControlRow, OrgAttackPaths, MitreCoverage,
  EdrCoverage, OrgEdrCoverage, RuntimeIncident, IncidentDetail, DataInventory, OrgDataInventory, DataSharing, DataMovement, PolicyRow,
  CiemView, OrgCiemView, CodeRemediationView,
  Application, ApplicationInput, ScorecardPack, AppFindings, CloudRisk, SbomDocument, CveDetail, PathProofs, OrgCoverageGate, WhatIfChange, WhatIfResult, WorkQueue, ThreatIntelStatus, ExternalSurface, ImageAssurance, ThreatIntelView, OutsideEstate, OutsideInView, OutsideInUpload,
  SensorFleet, RemediationLedger, Remediation, BreakGlass, AdmissionLedger,
  AidrView, OrgAidr, CustomFramework, CustomFrameworkCompliance,
  CorrelationRule, CorrelatedCases,
  ScopeRow, ScopeSummary, ScopeCatalog, ScopePaths, ScopeGraph, Clouds, OrgScopePaths,
  AspmView,
} from './types'
import { isAwsScope, providerOf } from '../lib/scopes'
import { deriveCrosswalk, edgeSources } from '../lib/crosswalk'
import type { CrossCloudView } from '../lib/crosscloud'
import { partitionOfRegion } from '../lib/awsPartition'
import { computeBlastRadius, cmpId } from '../lib/blast'
import type { OrgClusters, OrgNamespaces, OrgWorkloads } from '../lib/clusters'
import type { ClusterDetail as ClusterDetailView } from '../lib/clusterDetail'
import type { OrgCodeSecrets, OrgComplianceFrameworks, OrgCoverage, OrgDast, OrgRuntime, OrgTrends, OverviewLayout, SavedPanel } from '../lib/dashboard'
import type { AiPosture, AiRuntime } from '../lib/aiDashboard'
import { computeExternalSurface, surfaceCounts, surfaceCoverage, rankAssets, MODEL_LIMITS } from '../lib/easm'
import { computeImageAssurance, DEFAULT_POLICY as IMAGE_GATE_DEFAULT, type SbomContext } from '../lib/imageassurance'
import { asVulnListView, type VulnListView } from '../lib/vulns'
import { computeThreatIntel } from '../lib/threatintel'
import { agenticAnswer } from '../lib/copilotAgent'
import { evaluate as evalWql, type WqlResult } from '../lib/wql'
import { rollup as mitreRollup, type AttackMap as MitreAttackMap } from '../lib/mitre'
import { applyDspm } from '../lib/dspm'
import { controlsForAccount, rollupControls, type ControlDef } from '../lib/controls'
import { policiesForAccount, rollupPolicies, type PolicyDef } from '../lib/policy'
import { pickCopilotAnswer } from '../lib/copilot'
import {
  emptyView as emptyApiView, orgFromViews as orgApisFromViews,
  type ApiInventoryView, type OrgApiView,
} from '../lib/apis'
import { findingInProject, severityCounts, type ProjectMatch } from '../lib/projects'
import type { PatchDataset } from '../lib/patch'
import { safePath, pathSegment } from '../lib/urlpath'
import { workspaceHeaders } from '../lib/workspace'
import { annotateTickets, type StoredTicket } from '../lib/tickets'
import type { AccountTickets, ReportSchedule, TrustedRange } from './types'
import {
  REPORT_MEDIA, SAMPLE_MODE_REASON, reportFilename, reportPath,
  type ReportFormat, type ReportTemplate,
} from '../lib/reportFiles'

const MODE = (import.meta.env.VITE_DATA_SOURCE as string) ?? 'sample'
const API_BASE = (import.meta.env.VITE_API_BASE as string) ?? '/api'
export const DATA_MODE = MODE
const SAMPLE = MODE !== 'live'

// Both arguments are already-built paths (safePath / a literal), so they are joined as-is.
function endpoint(livePath: string, sampleFile: string): string {
  return MODE === 'live' ? API_BASE + livePath : SAMPLE_DIR + sampleFile
}
const SAMPLE_DIR = '/sample/'

// The workspace every hub call names (R-60). Set by state/workspace.tsx from the user's
// memberships and `?ws=`; null means "the hub decides", which is right for a user with
// one workspace and is what the console always did.
let ACTIVE_WORKSPACE: string | null = null
export function setRequestWorkspace(ws: string | null): void { ACTIVE_WORKSPACE = ws }

/** Headers for a request: the workspace rides on every hub call, never on a fixture read. */
function withWorkspace(u: string, h: Record<string, string>): Record<string, string> {
  return SAMPLE || u.startsWith(SAMPLE_DIR) ? h : { ...h, ...workspaceHeaders(ACTIVE_WORKSPACE) }
}

/** The error for a refused hub call. The hub answers a refusal with `{detail}` saying
 *  why ("select a workspace before defining an application"); the status line alone
 *  ("400 Bad Request") leaves the user to guess, so the reason is what is thrown. */
async function failure(r: Response): Promise<Error> {
  const status = `${r.status} ${r.statusText}`.trim()
  try {
    const d = (await r.json())?.detail
    if (typeof d === 'string' && d) return new Error(d)
    if (d) return new Error(`${status}: ${JSON.stringify(d)}`)
  } catch { /* not JSON: the status line is all there is */ }
  return new Error(status)
}

async function get<T>(u: string): Promise<T> {
  const r = await fetch(u, { headers: withWorkspace(u, { Accept: 'application/json' }) })
  if (!r.ok) throw await failure(r)
  return (await r.json()) as T
}

async function send<T>(method: string, livePath: string, body?: unknown): Promise<T> {
  const u = API_BASE + livePath
  const r = await fetch(u, {
    method, headers: withWorkspace(u, { 'Content-Type': 'application/json' }),
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!r.ok) throw await failure(r)
  const txt = await r.text()
  return (txt ? JSON.parse(txt) : {}) as T
}
const post = <T>(p: string, b: unknown) => send<T>('POST', p, b)
const put = <T>(p: string, b: unknown) => send<T>('PUT', p, b)
const del = (p: string) => send<Record<string, never>>('DELETE', p)

// ── sample-mode write mocks (the write routes are admin/private; no fixture) ──
function randHex(n: number): string {
  const a = new Uint8Array(n)
  crypto.getRandomValues(a)
  return Array.from(a, (b) => b.toString(16).padStart(2, '0')).join('')
}
const SAMPLE_REGISTRY_NOTE = 'Adding or changing a registry needs a live hub. This console is showing sample data.'
const HUB_ROLE = 'arn:aws:iam::999900001111:role/CnappHubRole'
const CFN_TEMPLATE = 'https://kizen-cnapp-cfn.s3.amazonaws.com/cnapp-scanner-role.yaml'

function mockOnboard(req: OnboardRequest): OnboardResult {
  const eid = randHex(20)
  const region = req.region ?? 'us-east-1'
  // the hub answers from the region's partition (P0.9): its console, its hub role
  const part = partitionOfRegion(region)
  const hub = HUB_ROLE.replace('arn:aws:', `arn:${part.id}:`)
  const url = `https://${part.consoleHost}/cloudformation/home?region=${region}#/stacks/quickcreate`
    + `?templateURL=${encodeURIComponent(CFN_TEMPLATE)}&stackName=CnappScannerRole`
    + `&param_HubRoleArn=${encodeURIComponent(hub)}&param_ExternalId=${eid}`
  const cli = `aws cloudformation create-stack --stack-name CnappScannerRole --template-url ${CFN_TEMPLATE} `
    + `--capabilities CAPABILITY_NAMED_IAM --parameters ParameterKey=HubRoleArn,ParameterValue=${hub} `
    + `ParameterKey=ExternalId,ParameterValue=${eid} --region ${region}`
  return {
    account_id: req.account_id, role_name: 'CnappScannerRole',
    external_id_ref: `secretsmanager://kizen/cnapp/externalid/${req.account_id}`,
    reused: false, cfn_launch_url: url, cli, external_id: eid, partition: part.id,
  }
}

function mockValidate(id: string, orgMode: boolean): ValidationResult {
  return {
    expected_account_id: id, observed_account_id: id,
    role_arn: `arn:aws:iam::${id}:role/CnappScannerRole`, region: 'us-east-1', org_mode: orgMode,
    health: 'healthy', ok: true,
    summary: 'Assumed the read-only role, the account id matches, and the SecurityAudit canary read succeeded.',
    next_revalidation_epoch: null, org_account_count: orgMode ? 5 : null,
    checks: [
      { name: 'Assume role', ok: true, detail: 'sts:AssumeRole with ExternalId succeeded' },
      { name: 'Account match', ok: true, detail: `GetCallerIdentity resolved to ${id}` },
      { name: 'SecurityAudit read', ok: true, detail: 'iam:GetAccountSummary canary succeeded' },
      ...(orgMode ? [{ name: 'Organizations list', ok: true, detail: '5 member accounts visible' }] : []),
    ],
  }
}

// ── sample-mode connector store (default mode has no backend, so CRUD is an ────
// in-memory mock seeded from a fixture — the screen is fully interactive offline).
interface SampleDB { conns: Connector[]; rules: ConnectorRule[]; deliveries: Delivery[]; tickets: StoredTicket[]; seeded: boolean }
const S: SampleDB = { conns: [], rules: [], deliveries: [], tickets: [], seeded: false }
const nowEpoch = () => Math.floor(Date.now() / 1000)
const newId = (p: string) => p + randHex(6)

async function seed(): Promise<void> {
  if (S.seeded) return
  S.seeded = true
  try {
    const f = await get<{ connectors: Connector[]; rules: ConnectorRule[]; deliveries: Delivery[]; tickets?: StoredTicket[] }>(
      '/sample/connectors.json')
    S.conns = f.connectors ?? []
    S.rules = f.rules ?? []
    S.deliveries = f.deliveries ?? []
    S.tickets = f.tickets ?? []
  } catch { /* no fixture → start empty */ }
}

const RANK: Record<string, number> = { CRITICAL: 5, HIGH: 4, MEDIUM: 3, LOW: 2, INFO: 1 }
// mirror aws_state._glob (fnmatchcase): case-sensitive * and ? — so the offline
// Preview matches the backend rules engine rather than over-reporting.
function glob(pattern: string, value: string): boolean {
  const re = '^' + pattern.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.') + '$'
  return new RegExp(re).test(value)
}
const blankRule = (connector_id: string, id: number, spec: Partial<ConnectorRule>): ConnectorRule => ({
  id, connector_id, name: spec.name ?? '', enabled: spec.enabled ?? true, priority: spec.priority ?? 100,
  min_severity: spec.min_severity ?? 'HIGH', severities: [], sections: spec.sections ?? [],
  check_globs: spec.check_globs ?? [], not_check_globs: [], account_globs: spec.account_globs ?? [],
  on_attack_path: spec.on_attack_path ?? null, statuses: spec.statuses ?? ['FAIL'],
  frameworks: spec.frameworks ?? [], controls: [], min_count: 0, min_distinct: spec.min_distinct ?? 0,
  dedup_mode: spec.dedup_mode ?? 'notify_once', throttle_seconds: spec.throttle_seconds ?? 0,
  renotify_on_escalation: true, notify_on_resolve: spec.notify_on_resolve ?? false, stop_on_match: false,
  connector_ids: [connector_id], tags: [], message_template: null, severity_override: null,
})

const connectorApi = {
  listConnectors: async (): Promise<Connector[]> => {
    if (!SAMPLE) return get<Connector[]>(`${API_BASE}/connectors`)
    await seed(); return S.conns.map((c) => ({ ...c }))
  },
  createConnector: async (b: { type: Connector['type']; name: string; config: Record<string, unknown>; secret?: string }): Promise<Connector> => {
    if (!SAMPLE) return post<Connector>('/connectors', b)
    await seed()
    const c: Connector = {
      connector_id: newId('conn-'), type: b.type, name: b.name, enabled: false,
      config: b.config ?? {}, secret_configured: !!b.secret, created_by: 'you',
      last_test_at: null, last_test_status: null, last_test_detail: null,
      created_at: nowEpoch(), updated_at: nowEpoch(),
    }
    S.conns.push(c); return { ...c }
  },
  updateConnector: async (id: string, b: { name?: string; config?: Record<string, unknown> }): Promise<Connector> => {
    if (!SAMPLE) return put<Connector>(safePath`/connectors/${id}`, b)
    await seed(); const c = S.conns.find((x) => x.connector_id === id)!
    if (b.name !== undefined) c.name = b.name
    if (b.config !== undefined) c.config = b.config
    c.updated_at = nowEpoch(); return { ...c }
  },
  enableConnector: async (id: string, enabled: boolean): Promise<Connector> => {
    if (!SAMPLE) return post<Connector>(safePath`/connectors/${id}/enable`, { enabled })
    await seed(); const c = S.conns.find((x) => x.connector_id === id)!
    c.enabled = enabled; c.updated_at = nowEpoch(); return { ...c }
  },
  rotateSecret: async (id: string, secret: string): Promise<Connector> => {
    if (!SAMPLE) return post<Connector>(safePath`/connectors/${id}/rotate-secret`, { secret })
    await seed(); const c = S.conns.find((x) => x.connector_id === id)!
    c.secret_configured = true; c.updated_at = nowEpoch(); return { ...c }
  },
  testConnector: async (id: string): Promise<TestResult> => {
    if (!SAMPLE) return post<TestResult>(safePath`/connectors/${id}/test`, {})
    await seed(); const c = S.conns.find((x) => x.connector_id === id)!
    const ok = c.enabled && c.secret_configured
    c.last_test_at = nowEpoch(); c.last_test_status = ok ? 'ok' : 'failed'
    c.last_test_detail = ok ? 'reachable · credentials valid' : 'enable + set a secret first'
    return { ok, http_status: ok ? 200 : 0, detail: c.last_test_detail, error: ok ? null : c.last_test_detail, external_ref: null }
  },
  // P1.9: pull an inbound code-scanner connector now. Sample mode contacts no scanner, so it
  // reports nothing pulled rather than inventing findings.
  pullConnector: async (id: string, full = false): Promise<PullSummary> => {
    if (!SAMPLE) return post<PullSummary>(safePath`/connectors/${id}/pull`, { full })
    return { connectors: 0, bindings: 0, complete: 0, partial: 0, failed: 0, not_due: 0,
      imported: 0, resolved: 0, results: [] }
  },
  deleteConnector: async (id: string): Promise<void> => {
    if (!SAMPLE) { await del(safePath`/connectors/${id}`); return }
    await seed(); S.conns = S.conns.filter((c) => c.connector_id !== id)
    S.rules = S.rules.filter((r) => r.connector_id !== id)
  },
  listRules: async (id: string): Promise<ConnectorRule[]> => {
    if (!SAMPLE) return get<ConnectorRule[]>(API_BASE + safePath`/connectors/${id}/rules`)
    await seed(); return S.rules.filter((r) => r.connector_id === id).map((r) => ({ ...r }))
  },
  createRule: async (id: string, spec: Partial<ConnectorRule>): Promise<ConnectorRule> => {
    if (!SAMPLE) return post<ConnectorRule>(safePath`/connectors/${id}/rules`, { spec })
    await seed(); const r = blankRule(id, (S.rules.reduce((m, x) => Math.max(m, x.id), 0) + 1), spec)
    S.rules.push(r); return { ...r }
  },
  updateRule: async (id: string, ruleId: number, spec: Partial<ConnectorRule>): Promise<ConnectorRule> => {
    if (!SAMPLE) return put<ConnectorRule>(safePath`/connectors/${id}/rules/${ruleId}`, { spec })
    await seed(); const r = S.rules.find((x) => x.id === ruleId)!
    Object.assign(r, spec); return { ...r }
  },
  deleteRule: async (id: string, ruleId: number): Promise<void> => {
    if (!SAMPLE) { await del(safePath`/connectors/${id}/rules/${ruleId}`); return }
    await seed(); S.rules = S.rules.filter((r) => r.id !== ruleId)
  },
  previewRules: async (accountId: string): Promise<PreviewHit[]> => {
    if (!SAMPLE) return post<PreviewHit[]>('/connectors/rules/preview', { account_id: accountId })
    await seed()
    const findings = await get<FindingCatalogEntry[]>(
      endpoint(safePath`/accounts/${accountId}/findings`, safePath`account_${accountId}_findings.json`)).catch(() => [])
    // Ported from backend rule_matches (cnapp_connectors.py) so Preview doesn't
    // over-report. on_attack_path is not in the findings fixture, so a rule that
    // gates on it is treated as "any" here (the live backend applies it exactly).
    const hits: PreviewHit[] = []
    for (const f of findings) {
      for (const r of S.rules.filter((x) => x.enabled)) {
        const c = S.conns.find((x) => x.connector_id === r.connector_id)
        if (!c || !c.enabled) continue
        if (r.statuses.length && !r.statuses.includes(f.status)) continue
        if (r.severities.length) { if (!r.severities.includes(f.severity)) continue }
        else if ((RANK[f.severity] ?? 0) < (RANK[r.min_severity] ?? 0)) continue
        if (r.sections.length && !r.sections.includes(f.section)) continue
        if (r.check_globs.length && !r.check_globs.some((g) => glob(g, f.check_id))) continue
        if (r.not_check_globs.some((g) => glob(g, f.check_id))) continue
        if (r.account_globs.length && !r.account_globs.some((g) => glob(g, accountId))) continue
        if (r.frameworks.length && !r.frameworks.some((fw) => fw in (f.compliance ?? {}))) continue
        if (r.min_distinct && f.distinct < r.min_distinct) continue
        hits.push({ connector_id: r.connector_id, connector_name: c.name, rule_id: r.id,
          check_id: f.check_id, account: accountId, severity: f.severity })
      }
    }
    return hits
  },
  notifyAccount: async (accountId: string): Promise<{ sent: number; suppressed: number; resolved: number; failed: number; digested: number }> => {
    if (!SAMPLE) return post(safePath`/accounts/${accountId}/notify`, {})
    const hits = await connectorApi.previewRules(accountId)
    const fresh = hits.filter((h) => !S.deliveries.some(
      (d) => d.connector_id === h.connector_id && d.account === h.account && d.check_id === h.check_id))
    for (const h of fresh) {
      S.deliveries.unshift({ id: S.deliveries.length + 1, connector_id: h.connector_id, dedup_key: randHex(8),
        rule_id: h.rule_id, account: h.account, check_id: h.check_id, state: 'open', kind: 'new',
        status: 'sent', http_status: 201, error: null, external_ref: 'SEC-' + (100 + S.deliveries.length),
        created_at: nowEpoch(), sent_at: nowEpoch() })
    }
    return { sent: fresh.length, suppressed: hits.length - fresh.length, resolved: 0, failed: 0, digested: 0 }
  },
  listDeliveries: async (id?: string): Promise<Delivery[]> => {
    if (!SAMPLE) return get<Delivery[]>(`${API_BASE}${id ? safePath`/connectors/${id}/deliveries` : '/notifications'}`)
    await seed(); return S.deliveries.filter((d) => !id || d.connector_id === id).map((d) => ({ ...d }))
  },
  // Ticket status read-back: what the operator's tracker says about each ticket, beside the
  // finding. In sample mode the fixture's rows are joined to the sample catalog the same
  // way the hub joins them (lib/tickets.annotateTickets).
  accountTickets: async (accountId: string): Promise<AccountTickets> => {
    if (!SAMPLE) return get<AccountTickets>(API_BASE + safePath`/accounts/${accountId}/tickets`)
    await seed()
    const present = new Set<string>()
    try {
      const cat = await get<{ finding_catalog?: { check_id: string }[] }>(
        `${SAMPLE_DIR}account_${accountId}_findings.json`)
      for (const e of cat.finding_catalog ?? []) present.add(e.check_id)
    } catch { /* no catalog for this account → nothing is present */ }
    return annotateTickets(accountId, S.tickets.filter((t) => t.account === accountId), S.conns, present)
  },
  syncTickets: async (): Promise<{ connectors: number; synced: number; errors: number }> => {
    if (!SAMPLE) return post('/tickets/sync', {})
    await seed()
    return { connectors: S.conns.filter((c) => c.enabled && c.config?.status_sync).length, synced: 0, errors: 0 }
  },
}

// ── compliance breadth (crosswalk from the NIST spine) ─────────────────────────
let _cwCache: CrosswalkData | null = null
async function crosswalkData(): Promise<CrosswalkData> {
  if (!SAMPLE) return get<CrosswalkData>(`${API_BASE}/compliance/crosswalk?_full=1`)
  if (!_cwCache) _cwCache = await get<CrosswalkData>('/sample/crosswalk.json')
  return _cwCache
}

const complianceApi = {
  complianceFrameworks: async (): Promise<{ crosswalk_version: string; spine: string; frameworks: ComplianceFrameworkMeta[] }> => {
    if (!SAMPLE) return get(`${API_BASE}/compliance/frameworks`)
    const cw = await crosswalkData()
    return { crosswalk_version: cw.schema, spine: cw.spine, frameworks: cw.frameworks }
  },
  crosswalkEdges: async (framework?: string): Promise<CrosswalkEdge[]> => {
    if (!SAMPLE) return get(API_BASE + '/compliance/crosswalk' + (framework ? `?framework=${encodeURIComponent(framework)}` : ''))
    const cw = await crosswalkData()
    const meta = new Map(cw.frameworks.map((f) => [f.id, f]))
    const rows: CrosswalkEdge[] = []
    for (const [nist, fwmap] of Object.entries(cw.crosswalk))
      for (const [fid, e] of Object.entries(fwmap))
        if (!framework || fid === framework)
          rows.push({ nist, framework: fid, targets: e.targets, confidence: e.confidence, note: e.note, sources: edgeSources(e, meta.get(fid) ?? {}) })
    return rows.sort((a, b) => a.framework.localeCompare(b.framework) || a.nist.localeCompare(b.nist))
  },
  accountCompliance: async (id: string, opts?: { minConfidence?: string; frameworks?: string[] }): Promise<AccountCompliance> => {
    if (!SAMPLE) {
      const q = new URLSearchParams()
      if (opts?.minConfidence) q.set('min_confidence', opts.minConfidence)
      if (opts?.frameworks?.length) q.set('frameworks', opts.frameworks.join(','))
      return get(API_BASE + safePath`/accounts/${id}/compliance` + (q.toString() ? `?${q}` : ''))
    }
    const [summary, cw] = await Promise.all([
      get<AccountSummary>(safePath`/sample/account_${id}_summary.json`), crosswalkData()])
    let derived = deriveCrosswalk(summary.compliance_scorecard, cw, opts?.minConfidence)
    if (opts?.frameworks?.length) {
      const keep = new Set(opts.frameworks)
      derived = Object.fromEntries(Object.entries(derived).filter(([k]) => keep.has(k)))
    }
    return { account: id, native: summary.compliance_scorecard, derived, crosswalk_version: cw.schema, min_confidence: opts?.minConfidence ?? null }
  },
}

// ── continuous scheduling + drift (CTEM) ───────────────────────────────────────
const _sched: Record<string, string> = {}       // sample-mode schedule overrides

function synthTrend(id: string, score: number): TrendRow[] {
  // a deterministic 6-point posture history converging to the account's current score
  const rows: TrendRow[] = []
  const base = 1_700_000_000
  for (let i = 5; i >= 0; i--) {
    const s = Math.max(0, Math.min(100, Math.round(score - i * 2 + (i % 2 ? 1 : 0))))
    const prev = rows.length ? rows[rows.length - 1].posture_score : null
    rows.push({
      scan_id: `${id}-s${5 - i}`, ts_epoch: base - i * 86400, ts_iso: new Date((base - i * 86400) * 1000).toISOString(),
      posture_score: s, grade: s >= 90 ? 'A' : s >= 80 ? 'B' : s >= 70 ? 'C' : s >= 60 ? 'D' : 'F',
      crit: 0, high: 0, med: 0, low: 0, total_open: Math.max(0, 40 - Math.round(s / 3)),
      new_count: i === 0 ? 3 : 1, resolved_count: i === 0 ? 1 : 0, reopened_count: 0, suppressed_count: 0,
      delta: prev === null ? null : Math.round((s - prev) * 10) / 10,
    })
  }
  return rows
}

const schedulingApi = {
  setSchedule: async (id: string, schedule: string): Promise<{ account_id: string; scan_schedule: string }> => {
    if (!SAMPLE) return put(safePath`/accounts/${id}/schedule`, { schedule })   // backend route is PUT
    _sched[id] = schedule
    return { account_id: id, scan_schedule: schedule }
  },
  scheduleTick: async (): Promise<{ job_ids: string[] }> => {
    if (!SAMPLE) return post('/scans/schedule-tick', {})
    return { job_ids: [] }
  },
  getSchedule: (id: string): string => _sched[id] ?? 'off',
  trend: async (id: string): Promise<TrendRow[]> => {
    if (!SAMPLE) return get<TrendRow[]>(API_BASE + safePath`/accounts/${id}/trend`)
    const s = await get<AccountSummary>(safePath`/sample/account_${id}_summary.json`).catch(() => null)
    return s ? synthTrend(id, s.posture_score) : []
  },
  mttr: async (id: string): Promise<MttrStat> => {
    if (!SAMPLE) return get<MttrStat>(API_BASE + safePath`/accounts/${id}/mttr`)
    // sample: a deterministic, plausible remediation cadence (median ~3d, 2 findings over SLA)
    return {
      resolved_count: 14, mean_seconds: 4.2 * 86400, median_seconds: 3 * 86400,
      by_severity: {
        CRITICAL: { count: 3, mean_seconds: 1.5 * 86400, median_seconds: 1 * 86400 },
        HIGH: { count: 6, mean_seconds: 3.1 * 86400, median_seconds: 2.5 * 86400 },
      },
      open_over_sla: 2, sla_days: 30,
    }
  },
  drift: async (id: string): Promise<TrendRow | Record<string, never>> => {
    if (!SAMPLE) return get(API_BASE + safePath`/accounts/${id}/drift`)
    const t = await schedulingApi.trend(id)
    return t.length ? t[t.length - 1] : {}
  },
  digestPreview: async (id: string): Promise<DriftDigest | null> => {
    if (!SAMPLE) return post(safePath`/accounts/${id}/digest/preview`, {})
    const [s, findings] = await Promise.all([
      get<AccountSummary>(safePath`/sample/account_${id}_summary.json`).catch(() => null),
      get<FindingCatalogEntry[]>(safePath`/sample/account_${id}_findings.json`).catch(() => [] as FindingCatalogEntry[])])
    if (!s) return null
    const t = await schedulingApi.trend(id)
    const cur = t[t.length - 1]
    const newly = findings.slice(0, 5).map((f) => ({ check_id: f.check_id, severity: f.severity, resource: f.affected[0] ?? '', on_attack_path: false }))
    return {
      account: id, scan_id: 'preview', ts_epoch: cur.ts_epoch, ts_iso: cur.ts_iso, window_id: 'preview',
      posture_score: cur.posture_score, posture_grade: cur.grade, posture_delta: cur.delta,
      counts: { new: 3, resolved: 1, reopened: 0, mutated: 0, still_open: findings.length, suppressed: 0 },
      sev_delta: {}, material_change: true, newly_exposed: newly, newly_on_path: newly.filter((_, i) => i === 0),
      resolved_wins: [], reopened: [], sla: { open_over_sla: 2, sla_days: 30 }, mttr_days_mean: 4.2,
      compliance_delta: null, headline: `Drift · acct ${id} · +3 new · -1 resolved`, link: safePath`/accounts/${id}`,
    }
  },
  listDigests: async (connectorId?: string): Promise<DigestDelivery[]> => {
    if (!SAMPLE) return get<DigestDelivery[]>(`${API_BASE}${connectorId ? safePath`/connectors/${connectorId}/digests` : '/digests'}`)
    return []       // sample: digests are produced by scans; none pre-seeded
  },
}

// ── external-vuln ingest plane (SARIF/CycloneDX/SPDX → reachability-ranked) ──
interface VulnQuery { min_band?: string; kev?: boolean; on_path?: boolean; source?: string; node?: string; include_suppressed?: boolean; sort?: string }
function vulnQS(q: VulnQuery = {}): string {
  const p = new URLSearchParams()
  if (q.min_band) p.set('min_band', q.min_band)
  if (q.kev !== undefined) p.set('kev', String(q.kev))
  if (q.on_path !== undefined) p.set('on_path', String(q.on_path))
  if (q.source) p.set('source', q.source)
  if (q.node) p.set('node', q.node)
  if (q.include_suppressed !== undefined) p.set('include_suppressed', String(q.include_suppressed))
  if (q.sort) p.set('sort', q.sort)
  const s = p.toString()
  return s ? `?${s}` : ''
}

const vulnApi = {
  // The whole sample vuln set is one account-tagged fixture; filter it per scope.
  _allVulns: () => get<IngestedVuln[]>('/sample/vulns.json').catch(() => [] as IngestedVuln[]),
  listVulns: async (id: string, q: VulnQuery = {}): Promise<IngestedVuln[]> => {
    if (!SAMPLE) return get<IngestedVuln[]>(API_BASE + safePath`/accounts/${id}/vulns` + vulnQS(q))
    let rows = (await vulnApi._allVulns()).filter((r) => r.account === id)
    if (q.include_suppressed === false) rows = rows.filter((r) => !r.suppressed)
    if (q.kev !== undefined) rows = rows.filter((r) => r.kev === q.kev)
    if (q.on_path !== undefined) rows = rows.filter((r) => r.on_attack_path === q.on_path)
    return rows.sort((a, b) => b.priority_score - a.priority_score)
  },
  orgVulns: async (q: VulnQuery = {}): Promise<IngestedVuln[]> => {
    if (!SAMPLE) return get<IngestedVuln[]>(API_BASE + '/org/vulns' + vulnQS(q))
    return (await vulnApi._allVulns()).sort((a, b) => b.priority_score - a.priority_score)
  },
  // The same lists with the hub's cut DECLARED (`declare=1`): the bare list stops at the
  // hub's limit and cannot say so. The sample fixture is whole, and says so.
  listVulnsView: async (id: string, q: VulnQuery = {}): Promise<VulnListView> => {
    if (!SAMPLE) {
      const qs = vulnQS(q)
      return asVulnListView(await get<VulnListView | IngestedVuln[]>(
        API_BASE + safePath`/accounts/${id}/vulns` + (qs ? `${qs}&declare=1` : '?declare=1')))
    }
    const vulns = await vulnApi.listVulns(id, q)
    return { vulns, vulns_total: vulns.length, vulns_truncated: false }
  },
  orgVulnsView: async (q: VulnQuery = {}): Promise<VulnListView> => {
    if (!SAMPLE) {
      const qs = vulnQS(q)
      return asVulnListView(await get<VulnListView | IngestedVuln[]>(
        API_BASE + '/org/vulns' + (qs ? `${qs}&declare=1` : '?declare=1')))
    }
    const vulns = await vulnApi.orgVulns(q)
    return { vulns, vulns_total: vulns.length, vulns_truncated: false }
  },
  getVuln: async (id: string, cve: string): Promise<IngestedVuln[]> => {
    if (!SAMPLE) return get<IngestedVuln[]>(API_BASE + safePath`/accounts/${id}/vulns/${cve}`)
    return (await vulnApi._allVulns()).filter((r) => r.account === id && r.cve === cve)
  },
  listIngestDocs: async (id: string): Promise<IngestDoc[]> => {
    if (!SAMPLE) return get<IngestDoc[]>(API_BASE + safePath`/accounts/${id}/ingest/docs`)
    return []
  },
  // SAST findings (CodeQL/Semgrep). Live reads the hub; sample derives them from the
  // CodeWeakness nodes the graph fixture carries (HAS_WEAKNESS edge gives the owner),
  // so the console shows the same shape offline without a separate fixture file.
  listSast: async (id: string, q: { min_band?: string; on_path?: boolean; cwe?: string; tool?: string } = {}): Promise<SastFinding[]> => {
    if (!SAMPLE) {
      const p = new URLSearchParams()
      if (q.min_band) p.set('min_band', q.min_band)
      if (q.on_path !== undefined) p.set('on_path', String(q.on_path))
      if (q.cwe) p.set('cwe', q.cwe)
      if (q.tool) p.set('tool', q.tool)
      const qs = p.toString()
      return get<SastFinding[]>(API_BASE + safePath`/accounts/${id}/sast` + (qs ? `?${qs}` : ''))
    }
    const g = await get<GraphFull>(safePath`/sample/account_${id}_graph.json`).catch(() => null)
    if (!g) return []
    const owner = new Map<string, string>()  // weakness node id -> owning resource id
    for (const e of g.edges) if (e.kind === 'HAS_WEAKNESS') owner.set(e.target, e.source)
    const rows: SastFinding[] = []
    for (const n of g.nodes) {
      if (n.kind !== 'CodeWeakness') continue
      rows.push({
        account: id, node_id: owner.get(n.id) ?? '', node_kind: '',
        weakness_id: n.id, rule_id: String(n.rule_id ?? ''), rule_name: String(n.rule_name ?? ''),
        message: String(n.message ?? ''), severity: String(n.severity ?? 'MEDIUM'),
        cvss_base: typeof n.cvss_base === 'number' ? n.cvss_base : null,
        cwe: n.cwe ? String(n.cwe) : null, location: String(n.location ?? ''),
        start_line: typeof n.start_line === 'number' ? n.start_line : null,
        source_tool: String(n.source_tool ?? 'sast'), sources: [], suppressed: false,
        reachable_from_internet: !!n.reachable_from_internet, on_attack_path: !!n.on_attack_path,
        reaches_crown: !!n.reaches_crown,
        code_reachable: typeof n.code_reachable === 'boolean' ? n.code_reachable : null,
        priority_score: typeof n.priority_score === 'number' ? n.priority_score : 0,
        priority_band: String(n.priority_band ?? n.severity ?? 'MEDIUM'),
        mapping_status: 'resolved', first_ingested_epoch: 0, last_seen_epoch: 0, doc_id: '',
      })
    }
    let out = rows
    if (q.on_path !== undefined) out = out.filter((r) => r.on_attack_path === q.on_path)
    if (q.cwe) out = out.filter((r) => r.cwe === q.cwe)
    if (q.tool) out = out.filter((r) => r.source_tool === q.tool)
    return out.sort((a, b) => b.priority_score - a.priority_score)
  },
  ingest: async (id: string, doc: unknown, target_resource?: string): Promise<IngestResult> => {
    if (!SAMPLE) return post<IngestResult>(safePath`/accounts/${id}/ingest`, { doc, target_resource })
    // sample mode: accept + echo a plausible result (no persistence)
    return { doc_id: 'sha256:' + randHex(8), resolved_node: target_resource ?? 'ingest:image:demo',
             node_kind: 'ECRImage', mapping_status: target_resource ? 'resolved' : 'unmapped',
             lane: 'findings', finding_count: 0, notes: ['sample mode — not persisted'],
             newly_reachable_kev: [], top: [] }
  },
  refreshVulns: async (id: string): Promise<{ became_reachable: unknown[]; became_unreachable: unknown[] }> => {
    if (!SAMPLE) return post(safePath`/accounts/${id}/vulns/refresh`, {})
    return { became_reachable: [], became_unreachable: [] }
  },

  // ── vuln signature DB freshness + the opt-in "update signatures" refresh ──
  // Status reads for every authenticated user; the refresh is a superadmin action on the
  // hub (public-feed ingress). Sample mode has no hub, so it reports the capability dormant.
  vulnDbStatus: async (): Promise<VulnDbStatus> => {
    if (!SAMPLE) return get<VulnDbStatus>(`${API_BASE}/org/vulndb/status`)
    return {
      enabled: false, refreshing: false, has_signatures: false, last_error: null,
      fetched_at_epoch: null, record_count: 0, epss_count: 0, kev_count: 0,
      feed_sha256: null, any_source_failed: false, sources: [], triggered_by: '', feeds: [],
    }
  },
  // `feed` (a key from the status's feeds) updates just that feed; omitted, all are refreshed.
  refreshVulnDb: async (feed?: string): Promise<VulnDbStatus> => {
    if (SAMPLE) return Promise.reject(new Error(
      'Signature update runs on the hub (opt-in live fetch); sample mode is read-only.'))
    const q = feed ? `?feed=${encodeURIComponent(feed)}` : ''
    return post<VulnDbStatus>('/org/vulndb/refresh' + q, {})
  },
}

// ── supply chain (SBOM diff · license · VEX · estate detection) ───────────────
const EMPTY_MOVEMENT: DataMovement = {
  flows: [],
  totals: { flows: 0, sensitive_flows: 0, cross_account_flows: 0, sensitive_cross_account: 0, by_via: {} },
}
const EMPTY_SHARING: DataSharing = {
  stores: [], flows: [], accounts: [],
  totals: { sensitive_stores: 0, shared_public: 0, shared_cross_account: 0,
            foreign_accounts: 0, foreign_account_ids: [], cross_account_flows: 0 },
}
const EMPTY_ESTATE: SbomEstate = {
  services: [], managed_gaps: [],
  totals: { sbom_subjects: 0, components: 0, workloads_total: 0, workloads_with_sbom: 0,
            managed_resources: 0, coverage_pct: null },
}
const SAMPLE_SBOM_NOTE = 'An SBOM document is read from a live hub’s store. Sample mode holds only the '
  + 'snapshot list, so no document is shown rather than an invented one.'
const sbomApi = {
  sbomSubjects: async (id: string): Promise<SbomSubject[]> => {
    if (!SAMPLE) return get<SbomSubject[]>(API_BASE + safePath`/accounts/${id}/sbom/subjects`)
    return get<SbomSubject[]>('/sample/sbom_subjects.json').catch(() => [])
  },
  sbomSnapshots: async (id: string, subject?: string): Promise<SbomSnapshot[]> => {
    if (!SAMPLE) return get<SbomSnapshot[]>(API_BASE + safePath`/accounts/${id}/sbom/snapshots` + (subject ? `?subject=${encodeURIComponent(subject)}` : ''))
    const all = await get<SbomSnapshot[]>('/sample/sbom_snapshots.json').catch(() => [])
    return subject ? all.filter((s) => s.subject_key === subject) : all
  },
  // One stored SBOM as a document, and the same as a CycloneDX 1.6 file. Both are read
  // from the hub's store; sample mode has no stored document, so it shows none rather
  // than one assembled from fixtures.
  sbomDocument: (id: string, snapshot: string): Promise<SbomDocument> =>
    SAMPLE ? Promise.reject(new Error(SAMPLE_SBOM_NOTE))
      : get<SbomDocument>(API_BASE + safePath`/accounts/${id}/sbom/document` + `?snapshot=${encodeURIComponent(snapshot)}`),
  sbomCyclonedx: (id: string, snapshot: string): Promise<unknown> =>
    SAMPLE ? Promise.reject(new Error(SAMPLE_SBOM_NOTE))
      : get<unknown>(API_BASE + safePath`/accounts/${id}/sbom/cyclonedx` + `?snapshot=${encodeURIComponent(snapshot)}`),
  sbomDiff: async (id: string, opts: { from?: string; to?: string; subject?: string } = {}): Promise<SbomDiffData | null> => {
    if (!SAMPLE) {
      const q = new URLSearchParams()
      if (opts.from) q.set('from', opts.from)
      if (opts.to) q.set('to', opts.to)
      if (opts.subject) q.set('subject', opts.subject)
      const u = API_BASE + safePath`/accounts/${id}/sbom/diff` + (q.toString() ? `?${q}` : '')
      const r = await fetch(u, { headers: withWorkspace(u, { Accept: 'application/json' }) })
      // 404 is "nothing to diff". Any other failure used to be null too, and the screen
      // read null as "only one snapshot" (adversarial review 2026-11-22).
      if (r.status === 404) return null
      if (!r.ok) throw await failure(r)
      return (await r.json()) as SbomDiffData
    }
    return get<SbomDiffData>('/sample/sbom_diff.json').catch(() => null)
  },
  components: async (id: string, opts: { snapshot?: string; license?: string } = {}): Promise<SbomComponent[]> => {
    if (!SAMPLE) {
      const q = new URLSearchParams()
      if (opts.snapshot) q.set('snapshot', opts.snapshot)
      if (opts.license) q.set('license', opts.license)
      return get<SbomComponent[]>(API_BASE + safePath`/accounts/${id}/components` + (q.toString() ? `?${q}` : ''))
    }
    let rows = await get<SbomComponent[]>('/sample/components.json').catch(() => [])
    if (opts.license) rows = rows.filter((c) => c.license_category === opts.license)
    return rows
  },
  // The same rows with the hub's cut declared: `components_total` is a count over every
  // component, so the Components tab can say when it lists 5,000 of more (CB-2). The
  // sample fixture is whole, and says so in the same three fields.
  componentsView: async (id: string, opts: { snapshot?: string; license?: string } = {}): Promise<SbomComponentsView> => {
    if (!SAMPLE) {
      const q = new URLSearchParams()
      if (opts.snapshot) q.set('snapshot', opts.snapshot)
      if (opts.license) q.set('license', opts.license)
      return get<SbomComponentsView>(API_BASE + safePath`/accounts/${id}/sbom/components` + (q.toString() ? `?${q}` : ''))
    }
    let rows = await get<SbomComponent[]>('/sample/components.json').catch(() => [])
    if (opts.license) rows = rows.filter((c) => c.license_category === opts.license)
    return { components: rows, components_total: rows.length, components_truncated: false }
  },
  licenseFindings: async (id: string): Promise<LicenseFinding[]> => {
    if (!SAMPLE) return get<LicenseFinding[]>(API_BASE + safePath`/accounts/${id}/license-findings`)
    return get<LicenseFinding[]>('/sample/license_findings.json').catch(() => [])
  },
  vexStatements: async (id: string): Promise<VexStatementRow[]> => {
    if (!SAMPLE) return get<VexStatementRow[]>(API_BASE + safePath`/accounts/${id}/vex`)
    return get<VexStatementRow[]>('/sample/vex.json').catch(() => [])
  },
  // ── estate-wide SBOM detection coverage (which running workloads have a detected SBOM) ──
  sbomEstate: async (id: string): Promise<SbomEstate> => {
    if (!SAMPLE) return get<SbomEstate>(API_BASE + safePath`/accounts/${id}/sbom/estate`)
    return get<SbomEstate>('/sample/sbom_estate.json').catch(() => EMPTY_ESTATE)
  },
  orgSbomEstate: async (): Promise<SbomEstate> => {
    if (!SAMPLE) return get<SbomEstate>(`${API_BASE}/org/sbom/estate`)
    return get<SbomEstate>('/sample/sbom_estate_org.json').catch(() => EMPTY_ESTATE)
  },
  registryRepos: async (id: string): Promise<RegistryRepo[]> => {
    if (!SAMPLE) return get<RegistryRepo[]>(API_BASE + safePath`/accounts/${id}/registry/repos`)
    return get<RegistryRepo[]>('/sample/registry_repos.json').catch(() => [])
  },
  registryImages: async (id: string, repo?: string): Promise<RegistryImage[]> => {
    if (!SAMPLE) return get<RegistryImage[]>(API_BASE + safePath`/accounts/${id}/registry/images` + (repo ? `?repo=${encodeURIComponent(repo)}` : ''))
    const all = await get<RegistryImage[]>('/sample/registry_images.json').catch(() => [])
    return repo ? all.filter((im) => im.repository === repo || im.image_uri === repo) : all
  },
  // The Registry tab reads the scope twins of the two routes above: the same rows under
  // a head that says whether a scan has reached the account, so an account never scanned
  // is not drawn as one with no repository (CB-10). The sample account is a scanned one.
  registryReposView: async (id: string): Promise<ScopeItems<RegistryRepo>> => {
    if (!SAMPLE) return get<ScopeItems<RegistryRepo>>(API_BASE + safePath`/scopes/${id}/registry/repos`)
    return { scanned: true, items: await get<RegistryRepo[]>('/sample/registry_repos.json').catch(() => []) }
  },
  registryImagesView: async (id: string): Promise<ScopeItems<RegistryImage>> => {
    if (!SAMPLE) return get<ScopeItems<RegistryImage>>(API_BASE + safePath`/scopes/${id}/registry/images`)
    return { scanned: true, items: await get<RegistryImage[]>('/sample/registry_images.json').catch(() => []) }
  },
  // ── Batch 6: non-AWS registry connectors (GHCR/Docker Hub/Harbor/ACR) ──
  registryConnectors: async (): Promise<RegistryConnectorRow[]> => {
    if (!SAMPLE) return get<RegistryConnectorRow[]>(`${API_BASE}/registries`)
    return get<RegistryConnectorRow[]>('/sample/registries.json').catch(() => [])
  },
  // v57: registries managed in the console. Writes need a live hub; the secret is sent once
  // and the hub keeps only its reference.
  createRegistry: (b: RegistryRequest): Promise<RegistryConnectorRow> => (SAMPLE
    ? Promise.reject(new Error(SAMPLE_REGISTRY_NOTE))
    : post<RegistryConnectorRow>('/registries', b)),
  updateRegistry: (id: string, b: RegistryRequest): Promise<RegistryConnectorRow> => (SAMPLE
    ? Promise.reject(new Error(SAMPLE_REGISTRY_NOTE))
    : put<RegistryConnectorRow>(safePath`/registries/${id}`, b)),
  deleteRegistry: async (id: string): Promise<void> => {
    if (SAMPLE) throw new Error(SAMPLE_REGISTRY_NOTE)
    await del(safePath`/registries/${id}`)
  },
  // pure on the hub (it reads nothing), but Python's regular expressions decide, so the
  // console never guesses the answer itself
  testRegistryPatterns: (b: { name: string; include?: RegistryRequest['include']; exclude?: RegistryRequest['exclude'] }): Promise<PatternTestResult> => (SAMPLE
    ? Promise.reject(new Error('The pattern test runs on the hub. This console is showing sample data.'))
    : post<PatternTestResult>('/registries/patterns/test', b)),
  registryConnectorImages: async (connectorId?: string): Promise<OciImageRow[]> => {
    if (!SAMPLE) return get<OciImageRow[]>(API_BASE + '/registries/images' + (connectorId ? `?connector_id=${encodeURIComponent(connectorId)}` : ''))
    const all = await get<OciImageRow[]>('/sample/registry_connector_images.json').catch(() => [])
    return connectorId ? all.filter((i) => i.connector_id === connectorId) : all
  },
  // scan is an admin, live-only action (a real agentless pull). In sample mode it resolves the
  // canned image rows so the screen is demoable without a hub.
  scanRegistry: async (connectorId: string): Promise<RegistryScanResult> => {
    if (!SAMPLE) return post<RegistryScanResult>(safePath`/registries/${connectorId}/scan`, {})
    const all = await get<OciImageRow[]>('/sample/registry_connector_images.json').catch(() => [])
    return { images: all.filter((i) => i.connector_id === connectorId), notes: [], gaps: [], complete: true }
  },
}

// ── grounded copilot (RAG over the account's OWN scan; no data leaves the boundary) ──
// Sample mode resolves a canned answer from a fixture (matching the real answer() dict
// shape); live mode POSTs to the scope-appropriate hub route. The LLM is a backend-only
// injected seam — the browser NEVER calls a model host, so air-gap holds.
interface CopilotFixture { answers: { match: string[]; answer: CopilotAnswer }[]; abstain: CopilotAnswer }
let _copilotFx: CopilotFixture | null = null
// Sample-mode EASM: the account's surface from its graph + paths fixtures, and what it
// could not see from the summary fixture's coverage (no result rows ship with samples,
// so the graph's `internet` node stands in for "the exposure checks ran").
async function sampleSurface(id: string): Promise<ExternalSurface> {
  const [g, p, s] = await Promise.all([
    get<GraphFull>(safePath`/sample/account_${id}_graph.json`).catch(() => null),
    get<AttackPath[]>(safePath`/sample/account_${id}_paths.json`).catch(() => [] as AttackPath[]),
    get<{ coverage?: { not_evaluated?: Record<string, string>; unscanned_regions?: string[] } }>(
      safePath`/sample/account_${id}_summary.json`).catch(() => null)])
  const hasInternet = Boolean(g?.nodes.some((n) => n.id === 'internet'))
  return { ...computeExternalSurface(g, p, 'aws', Math.floor(Date.now() / 1000)), coverage: surfaceCoverage('aws', null, s?.coverage, hasInternet) }
}

async function sampleCopilot(question: string): Promise<CopilotAnswer> {
  if (!_copilotFx) _copilotFx = await get<CopilotFixture>('/sample/copilot.json')
  // most-specific match wins (longest matched keyword), so a broad 'summary' never shadows a
  // specific 'attack path' — mirrors the backend's intent-priority in detect_intent.
  const hit = pickCopilotAnswer(_copilotFx.answers, question)
  return hit ? hit.answer : _copilotFx.abstain
}

// Agentic sample copilot: plan the question to a read-only tool, call the SAME
// fixture-backed api.* method the live hub would call, and compose (via copilotAgent.ts,
// the mirror of aws_copilot_agent). No tool fits → the canned RAG-style answer. Mirrors
// the hub, which runs the Python agent then falls back to aws_copilot.answer.
async function sampleAgenticCopilot(scope: string, question: string): Promise<CopilotAnswer> {
  const org = scope === 'org'
  const tools: Record<string, () => Promise<unknown>> = {
    external_surface: () => (org ? api.orgExternalSurface() : api.externalSurface(scope)),
    image_assurance: () => (org ? api.orgImageAssurance() : api.imageAssurance(scope)),
    threat_intel: () => (org ? api.orgThreatIntel() : api.threatIntel(scope)),
    attack_paths: () => (org ? api.orgAttackPaths().then((r) => r.paths) : api.paths(scope)),
    findings: () => (org ? api.orgFindings() : api.findings(scope)),
  }
  const agentic = await agenticAnswer(question, tools)
  return agentic ?? sampleCopilot(question)
}

// ── Projects (LBI/MBI/HBI business-impact grouping; read-only roll-up) ─────────
const SAMPLE_ACCOUNTS = ['123456789012', '234567890123', '345678901234']
async function sampleProjectFindings(match: ProjectMatch): Promise<FindingCatalogEntry[]> {
  // a globs-only project (no accounts) matches across ALL accounts — mirror the live
  // org_findings all-accounts sweep, else such a project is silently empty in sample mode.
  const accts = (match.accounts && match.accounts.length) ? match.accounts : SAMPLE_ACCOUNTS
  const lists = await Promise.all(accts.map((a) =>
    get<FindingCatalogEntry[]>(safePath`/sample/account_${a}_findings.json`).catch(() => [])
      .then((fs) => fs.map((f) => ({ ...f, account: a })))))
  return lists.flat().filter((f) => findingInProject(f, match))
}
type ProjectDef = { id: string; name: string; tier: string; match: ProjectMatch }
const projectsApi = {
  listProjects: async (): Promise<Project[]> => {
    if (!SAMPLE) return get<Project[]>(`${API_BASE}/projects`)
    const defs = await get<ProjectDef[]>('/sample/projects.json').catch(() => [] as ProjectDef[])
    return Promise.all(defs.map(async (d) => {
      const findings = await sampleProjectFindings(d.match)
      return { ...d, severity_counts: severityCounts(findings), finding_count: findings.length }
    }))
  },
  projectSummary: async (id: string): Promise<ProjectDetail> => {
    if (!SAMPLE) return get<ProjectDetail>(API_BASE + safePath`/projects/${id}`)
    const defs = await get<ProjectDef[]>('/sample/projects.json').catch(() => [] as ProjectDef[])
    const d = defs.find((p) => p.id === id)
    if (!d) throw new Error('404 project not found')
    const findings = await sampleProjectFindings(d.match)
    return { ...d, severity_counts: severityCounts(findings), finding_count: findings.length, findings }
  },
}

// ── Controls (saved-WQL-query-as-Control; read-only). Sample mode reads the config-driven
// control defs + each account's graph fixture and rolls them up with the SAME controls.ts
// engine the backend mirrors, so the /controls list and the WARN overlay match live. ────────
let _ctrlCache: ControlDef[] | null = null
async function sampleControls(): Promise<ControlDef[]> {
  if (_ctrlCache === null)
    _ctrlCache = await get<ControlDef[]>('/sample/controls.json').catch(() => [] as ControlDef[])
  return _ctrlCache
}
async function sampleControlFindings(accountId: string): Promise<FindingCatalogEntry[]> {
  const defs = await sampleControls()
  if (!defs.length) return []
  const g = await get<GraphFull>(safePath`/sample/account_${accountId}_graph.json`).catch(() => null)
  return g ? controlsForAccount(defs, accountId, g) : []
}
const controlsApi = {
  listControls: async (): Promise<ControlRow[]> => {
    if (!SAMPLE) return get<ControlRow[]>(`${API_BASE}/controls`)
    const defs = await sampleControls()
    if (!defs.length) return []
    const accts = await Promise.all(SAMPLE_ACCOUNTS.map(async (account) => ({
      account, graph: await get<GraphFull>(safePath`/sample/account_${account}_graph.json`).catch(() => null),
    })))
    return rollupControls(defs, accts.filter((a): a is { account: string; graph: GraphFull } => a.graph !== null))
  },
}

// Custom compliance-framework builder (P2 #4c). Reads are live-or-empty (the builder is a
// live-hub feature, like Controls/Applications — sample mode invents nothing); writes are a
// live-only admin action and reject in sample mode.
const customFrameworksApi = {
  listCustomFrameworks: async (): Promise<CustomFramework[]> =>
    SAMPLE ? [] : get<CustomFramework[]>(`${API_BASE}/compliance/custom-frameworks`),
  accountCustomCompliance: async (id: string): Promise<CustomFrameworkCompliance> =>
    SAMPLE ? { account: id, frameworks: [] }
      : get<CustomFrameworkCompliance>(API_BASE + safePath`/accounts/${id}/compliance/custom`),
  orgCustomCompliance: async (): Promise<CustomFrameworkCompliance> =>
    SAMPLE ? { frameworks: [] } : get<CustomFrameworkCompliance>(`${API_BASE}/org/compliance/custom`),
  createCustomFramework: (body: Partial<CustomFramework>): Promise<CustomFramework> =>
    SAMPLE ? WRITE_ONLY('Framework authoring') : post(`/compliance/custom-frameworks`, body),
  updateCustomFramework: (id: string, body: Partial<CustomFramework>): Promise<CustomFramework> =>
    SAMPLE ? WRITE_ONLY('Framework edit') : put(safePath`/compliance/custom-frameworks/${id}`, body),
  deleteCustomFramework: (id: string): Promise<void> =>
    SAMPLE ? WRITE_ONLY('Framework delete') : send<void>('DELETE', safePath`/compliance/custom-frameworks/${id}`),
}

// SIEM correlation lane (P2 #4d). Rules + correlated cases read live-or-empty (the lane is a
// live-hub feature over the detection store); authoring is a live-only admin action.
const EMPTY_CASES: CorrelatedCases = { cases: [], rules_evaluated: 0, case_count: 0 }
const correlationApi = {
  listCorrelationRules: async (): Promise<CorrelationRule[]> =>
    SAMPLE ? [] : get<CorrelationRule[]>(`${API_BASE}/correlation-rules`),
  accountCorrelated: async (id: string): Promise<CorrelatedCases> =>
    SAMPLE ? { ...EMPTY_CASES, account: id } : get<CorrelatedCases>(API_BASE + safePath`/accounts/${id}/correlated`),
  orgCorrelated: async (): Promise<CorrelatedCases> =>
    SAMPLE ? EMPTY_CASES : get<CorrelatedCases>(`${API_BASE}/org/correlated`),
  createCorrelationRule: (body: Partial<CorrelationRule>): Promise<CorrelationRule> =>
    SAMPLE ? WRITE_ONLY('Correlation-rule authoring') : post(`/correlation-rules`, body),
  updateCorrelationRule: (id: string, body: Partial<CorrelationRule>): Promise<CorrelationRule> =>
    SAMPLE ? WRITE_ONLY('Correlation-rule edit') : put(safePath`/correlation-rules/${id}`, body),
  deleteCorrelationRule: (id: string): Promise<void> =>
    SAMPLE ? WRITE_ONLY('Correlation-rule delete') : send<void>('DELETE', safePath`/correlation-rules/${id}`),
}

// ── Policies (policy-as-code; read-only). Same SAMPLE discipline as Controls, but a policy
// evaluates over each account's graph AND its REAL finding catalog, via the parity-mirrored
// policy.ts engine. ───────────────────────────────────────────────────────────────────────────
let _polCache: PolicyDef[] | null = null
async function samplePolicies(): Promise<PolicyDef[]> {
  if (_polCache === null)
    _polCache = await get<PolicyDef[]>('/sample/policies.json').catch(() => [] as PolicyDef[])
  return _polCache
}
async function _sampleAccountPolicyInputs(account: string): Promise<{ account: string; graph: GraphFull | null; catalog: FindingCatalogEntry[] }> {
  const [graph, catalog] = await Promise.all([
    get<GraphFull>(safePath`/sample/account_${account}_graph.json`).catch(() => null),
    get<FindingCatalogEntry[]>(safePath`/sample/account_${account}_findings.json`).catch(() => [] as FindingCatalogEntry[])])
  return { account, graph, catalog }
}
async function samplePolicyFindings(account: string): Promise<FindingCatalogEntry[]> {
  const defs = await samplePolicies()
  if (!defs.length) return []
  const { graph, catalog } = await _sampleAccountPolicyInputs(account)
  return policiesForAccount(defs, account, graph, catalog)
}
const policiesApi = {
  listPolicies: async (): Promise<PolicyRow[]> => {
    if (!SAMPLE) return get<PolicyRow[]>(`${API_BASE}/policies`)
    const defs = await samplePolicies()
    if (!defs.length) return []
    const inputs = await Promise.all(SAMPLE_ACCOUNTS.map((a) => _sampleAccountPolicyInputs(a)))
    return rollupPolicies(defs, inputs)
  },
}

// ── Runtime / EDR sensor coverage (read-only). Sample mode reads the Python-generated
// coverage / incident / EDR-01 fixtures (parity by construction — they ARE the service output),
// and stamps runtime_monitored onto the graph fixture (from the coverage's monitored list) so
// the WQL endpoint-security query is correct offline too. ────────────────────────────────────
const RUNTIME_SOURCES = new Set(['crowdstrike', 'falco', 'guardduty-runtime', 'ocsf', 'ueba'])  // mirror aws_edr.RUNTIME_SOURCES
const MALWARE_SOURCES = new Set(['guardduty-malware', 'clamav', 'yara'])                // mirror aws_malware.MALWARE_SOURCES
const _covCache: Record<string, EdrCoverage | null> = {}
async function sampleCoverage(id: string): Promise<EdrCoverage | null> {
  if (!(id in _covCache))
    _covCache[id] = await get<EdrCoverage>(safePath`/sample/account_${id}_edr_coverage.json`).catch(() => null)
  return _covCache[id]
}
async function sampleEdrFindings(id: string): Promise<FindingCatalogEntry[]> {
  return get<FindingCatalogEntry[]>(safePath`/sample/account_${id}_edr_findings.json`).catch(() => [])
}
// stamp runtime_monitored=true on the covered nodes (the sensor->node join was done in Python
// and baked into coverage.monitored, so the client only sets a bool — SAMPLE==LIVE holds).
async function stampRuntimeMonitored(id: string, g: GraphFull): Promise<void> {
  const cov = await sampleCoverage(id)
  const mon = new Set(cov?.monitored ?? [])
  if (mon.size) for (const n of g.nodes) if (mon.has(n.id)) n.runtime_monitored = true
}
const edrApi = {
  edrCoverage: async (id: string): Promise<EdrCoverage> => {
    if (!SAMPLE) return get<EdrCoverage>(API_BASE + safePath`/accounts/${id}/edr/coverage`)
    return (await sampleCoverage(id)) ?? { overall: { monitored: 0, total: 0, pct: null }, per_kind: {}, gaps: [] }
  },
  orgEdrCoverage: async (): Promise<OrgEdrCoverage> => {
    if (!SAMPLE) return get<OrgEdrCoverage>(`${API_BASE}/org/edr/coverage`)
    return get<OrgEdrCoverage>('/sample/edr_coverage_org.json')
      .catch(() => ({ overall: { monitored: 0, total: 0, pct: null }, accounts: [] }))
  },
  // only RUNTIME-sourced incidents belong on the Runtime screen — the shared /incidents endpoint
  // also carries cloud (GuardDuty/ASFF/CloudTrail) + malware incidents, which are labeled elsewhere.
  runtimeIncidents: async (id: string): Promise<RuntimeIncident[]> => {
    const rows = !SAMPLE
      ? await get<RuntimeIncident[]>(API_BASE + safePath`/accounts/${id}/incidents`)
      : await get<RuntimeIncident[]>(safePath`/sample/account_${id}_incidents.json`).catch(() => [])
    return rows.filter((r) => RUNTIME_SOURCES.has(r.source))
  },
  // malware incidents (guardduty-malware / clamav / yara) for the Runtime malware lane.
  malwareIncidents: async (id: string): Promise<RuntimeIncident[]> => {
    if (!SAMPLE) {
      const rows = await get<RuntimeIncident[]>(API_BASE + safePath`/accounts/${id}/incidents`)
      return rows.filter((r) => MALWARE_SOURCES.has(r.source))
    }
    return get<RuntimeIncident[]>(safePath`/sample/account_${id}_malware_incidents.json`).catch(() => [])
  },
  // One incident enriched to CDR parity (ATT&CK + timeline + containment runbook). Live
  // hits the read-only hub route; sample resolves the already-enriched fixture row (the
  // SAME engine produced both — aws_cdr_incident.enrich_incident — so sample == live).
  incidentDetail: async (id: string, incidentId: string): Promise<IncidentDetail> => {
    if (!SAMPLE) {
      // keep the ARN's slashes for the hub's :path route, each part one encoded segment
      // (pathSegment refuses an empty or dot segment, which would leave the route)
      const seg = incidentId.split('/').map(pathSegment).join('/')
      return get<IncidentDetail>(API_BASE + safePath`/accounts/${id}/incidents/` + seg)
    }
    const all = [
      ...await get<RuntimeIncident[]>(safePath`/sample/account_${id}_incidents.json`).catch(() => []),
      ...await get<RuntimeIncident[]>(safePath`/sample/account_${id}_malware_incidents.json`).catch(() => []),
    ]
    const row = all.find((r) => r.detection_id === incidentId)
    if (!row || !row.timeline) throw new Error('404 no such incident')
    return row as IncidentDetail
  },
}

// Owned eBPF runtime sensor SKU (P2 #1). Enrolled sensors + heartbeat health. Live hits
// the read-only hub route; sample reads a static fixture (enrollment is pushed, so there
// is no scan-derived base to compute from — the fixture is what the hub would emit).
const EMPTY_FLEET: SensorFleet = {
  sensors: [], summary: { total: 0, by_health: { healthy: 0, stale: 0, unhealthy: 0 }, by_platform: {}, fresh_seconds: 86400 },
}
const sensorsApi = {
  sensors: async (id: string): Promise<SensorFleet> => {
    if (!SAMPLE) return get<SensorFleet>(API_BASE + safePath`/accounts/${id}/sensors`)
    return get<SensorFleet>(safePath`/sample/account_${id}_sensors.json`).catch(() => EMPTY_FLEET)
  },
  orgSensors: async (): Promise<SensorFleet> => {
    if (!SAMPLE) return get<SensorFleet>(`${API_BASE}/org/sensors`)
    return get<SensorFleet>('/sample/sensors_org.json').catch(() => EMPTY_FLEET)
  },
}

// Remediation write-mode (P2 #2). The LEDGER reads sample-or-live; the write transitions
// (plan/approve/apply/revert, entitlement) run on the hub and are rejected in sample mode
// with a clear message — write-mode is a live-only, opt-in capability, not a static demo.
const WRITE_ONLY = (what: string) => Promise.reject(new Error(
  `${what} runs on the hub (opt-in write-mode); sample mode is read-only.`))
const remediationApi = {
  remediations: async (id: string): Promise<RemediationLedger> => {
    if (!SAMPLE) return get<RemediationLedger>(API_BASE + safePath`/accounts/${id}/remediations`)
    return get<RemediationLedger>(safePath`/sample/account_${id}_remediations.json`)
      .catch(() => ({ remediations: [], write_executor_wired: false }))
  },
  remediationPlan: (id: string): Promise<unknown> =>
    SAMPLE ? WRITE_ONLY('Remediation planning') : post(safePath`/accounts/${id}/remediation/plan`, {}),
  approveRemediation: (id: string, rid: string, bg: BreakGlass): Promise<Remediation> =>
    SAMPLE ? WRITE_ONLY('Approval') : post(safePath`/accounts/${id}/remediation/${rid}/approve`, { break_glass: bg }),
  applyRemediation: (id: string, rid: string): Promise<Remediation> =>
    SAMPLE ? WRITE_ONLY('Apply') : post(safePath`/accounts/${id}/remediation/${rid}/apply`, {}),
  revertRemediation: (id: string, rid: string): Promise<Remediation> =>
    SAMPLE ? WRITE_ONLY('Revert') : post(safePath`/accounts/${id}/remediation/${rid}/revert`, {}),
  setRemediationWrite: (ws: string, enabled: boolean): Promise<unknown> =>
    SAMPLE ? WRITE_ONLY('Entitlement change') : put(safePath`/workspaces/${ws}/entitlements/remediation-write`, { enabled }),
}

// K8s admission webhook (P2 #3). The decisions ledger reads sample-or-live; the
// entitlement toggle is a live-only admin action.
const admissionApi = {
  admissionDecisions: async (): Promise<AdmissionLedger> => {
    if (!SAMPLE) return get<AdmissionLedger>(`${API_BASE}/admission/decisions`)
    return get<AdmissionLedger>('/sample/admission_decisions.json').catch(() => ({
      decisions: [], summary: { total: 0, deny: 0, warn: 0 },
      policy: { mode: 'enforce', allowed_registries: [], require_resource_limits: true, warn_latest_tag: true, warn_automount_sa: true },
      clusters: [],
    }))
  },
  setAdmissionWebhook: (ws: string, enabled: boolean): Promise<unknown> =>
    SAMPLE ? WRITE_ONLY('Entitlement change') : put(safePath`/workspaces/${ws}/entitlements/admission-webhook`, { enabled }),
}

// AI-runtime-detection verdict lane (P2 #4b). The verdict stream + roll-up read
// sample-or-live; the entitlement toggle is a live-only admin action. Content-blind by
// construction — the hub only ever receives a sibling detector's VERDICT, never a prompt.
const EMPTY_AIDR: AidrView = {
  decisions: [],
  summary: { total: 0, by_verdict: { BLOCKED: 0, FLAGGED: 0, ALLOWED: 0 }, by_category: {},
    reached_model: 0, blocked: 0, block_rate: null, worst_reached_severity: null },
}
const aidrApi = {
  aiDetections: async (id: string): Promise<AidrView> => {
    if (!SAMPLE) return get<AidrView>(API_BASE + safePath`/accounts/${id}/ai-detections`)
    return get<AidrView>(safePath`/sample/account_${id}_ai_detections.json`).catch(() => EMPTY_AIDR)
  },
  orgAiDetections: async (): Promise<OrgAidr> => {
    if (!SAMPLE) return get<OrgAidr>(`${API_BASE}/org/ai-detections`)
    return get<OrgAidr>('/sample/ai_detections_org.json')
      .catch(() => ({ overall: { total: 0, reached_model: 0, blocked: 0, block_rate: null }, accounts: [] }))
  },
  setAidrEntitlement: (ws: string, enabled: boolean): Promise<unknown> =>
    SAMPLE ? WRITE_ONLY('Entitlement change') : put(safePath`/workspaces/${ws}/entitlements/ai-detections`, { enabled }),
}

// ── DSPM: sensitive-data inventory (read-only over the stored graph) ───────────
const dataApi = {
  dataInventory: async (id: string): Promise<DataInventory> => {
    if (!SAMPLE) return get<DataInventory>(API_BASE + safePath`/accounts/${id}/data/inventory`)
    return get<DataInventory>(safePath`/sample/account_${id}_data_inventory.json`)
      .catch(() => ({ total: 0, exposed: 0, unencrypted: 0, by_type: {}, by_tier: {}, stores: [], classification_gaps: [] }))
  },
  dataSharing: async (id: string): Promise<DataSharing> => {
    if (!SAMPLE) return get<DataSharing>(API_BASE + safePath`/accounts/${id}/data/sharing`)
    return get<DataSharing>(safePath`/sample/account_${id}_data_sharing.json`).catch(() => EMPTY_SHARING)
  },
  orgDataSharing: async (): Promise<DataSharing> => {
    if (!SAMPLE) return get<DataSharing>(`${API_BASE}/org/data/sharing`)
    return get<DataSharing>('/sample/data_sharing_org.json').catch(() => EMPTY_SHARING)
  },
  dataMovement: async (id: string): Promise<DataMovement> => {
    if (!SAMPLE) return get<DataMovement>(API_BASE + safePath`/accounts/${id}/data/movement`)
    return get<DataMovement>(safePath`/sample/account_${id}_data_movement.json`).catch(() => EMPTY_MOVEMENT)
  },
  orgDataMovement: async (): Promise<DataMovement> => {
    if (!SAMPLE) return get<DataMovement>(`${API_BASE}/org/data/movement`)
    return get<DataMovement>('/sample/data_movement_org.json').catch(() => EMPTY_MOVEMENT)
  },
  orgDataInventory: async (): Promise<OrgDataInventory> => {
    if (!SAMPLE) return get<OrgDataInventory>(`${API_BASE}/org/data/inventory`)
    return get<OrgDataInventory>('/sample/data_inventory_org.json')
      .catch(() => ({ overall: { total: 0, exposed: 0, unencrypted: 0 }, by_type: {}, accounts: [] }))
  },
}

// ── CIEM: effective permissions + right-sizing ────────────────────────────────
const EMPTY_CIEM: CiemView = {
  principals: [], basis: 'graph',
  counts: { principals: 0, admin: 0, privesc: 0, wildcard: 0, with_unused: 0 },
}
// The sample organization: every account in it has a stored scan. The hub declares this on
// each organization view; the sample mirrors say the same so the screens read alike.
const SAMPLE_ORG_COVERAGE = { accounts_without_scan: [] as string[], accounts_without_scan_total: 0, accounts_without_scan_truncated: false }
const ciemApi = {
  ciem: async (id: string): Promise<CiemView> => {
    if (!SAMPLE) return get<CiemView>(API_BASE + safePath`/accounts/${id}/ciem`)
    return get<CiemView>(safePath`/sample/account_${id}_ciem.json`).catch(() => EMPTY_CIEM)
  },
  orgCiem: async (): Promise<OrgCiemView> => {
    if (!SAMPLE) return get<OrgCiemView>(`${API_BASE}/org/ciem`)
    return get<OrgCiemView>('/sample/ciem_org.json')
      .then((v): OrgCiemView => ({ ...SAMPLE_ORG_COVERAGE, accounts_without_graph: [], accounts_without_graph_total: 0, ...v }))
      .catch(() => ({ principals: [], accounts: [], basis: 'graph' as const, counts: { principals: 0, privesc: 0, over_privileged: 0 } }))
  },
}

// ── closed-loop code-to-cloud remediation ─────────────────────────────────────
const EMPTY_CODE: CodeRemediationView = {
  proposals: [], counts: { findings: 0, deliverable: 0, unmatched: 0, advisory: 0 },
  repo: '', ref: 'main', iac_connected: false, vcs_opener_wired: false,
}
const codeApi = {
  codeRemediations: async (id: string): Promise<CodeRemediationView> => {
    // Another cloud's scope (P1.3) reads the scope view: an Azure or GCP finding traced to
    // its azurerm_* / google_* block, under a head that says whether a scan ever ran.
    const provider = providerOf(id)
    if (provider && provider !== 'aws')
      return scopeView<CodeRemediationView>(id, 'code-remediations', EMPTY_CODE)
    if (!SAMPLE) return get<CodeRemediationView>(API_BASE + safePath`/accounts/${id}/code-remediations`)
    return get<CodeRemediationView>(safePath`/sample/account_${id}_code_remediations.json`).catch(() => EMPTY_CODE)
  },
  // Opening the PR is a live, opt-in write (off by default). Sample mode has no hub
  // to open against, so it reports the would-open intent rather than faking a URL.
  openCodeRemediationPr: async (id: string, proposalId: string): Promise<unknown> => {
    if (SAMPLE) return Promise.resolve({ status: 'sample', detail: 'Opening a PR is a live-mode, opt-in action.' })
    return post<unknown>(safePath`/accounts/${id}/code-remediations/${proposalId}/pr`, {})
  },
}

// ── FR-2 registry + scorecards ───────────────────────────────────────────────
// SAMPLE mode returns an EMPTY pack rather than fabricated applications. A demo
// that invents owners and grades teaches the reader that the numbers are decor;
// an empty registry with a note teaches them what the feature is for.
const SAMPLE_FR2_NOTE = 'The application registry is a live-hub feature. '
  + 'Sample mode has no registry, so nothing is shown rather than invented.'

const fr2Api = {
  sampleFr2Note: (): string | null => (SAMPLE ? SAMPLE_FR2_NOTE : null),

  listApplications: (): Promise<Application[]> =>
    SAMPLE ? Promise.resolve([]) : get<Application[]>(`${API_BASE}/applications`),

  createApplication: (body: ApplicationInput): Promise<Application> =>
    post<Application>('/applications', body),

  updateApplication: (id: string, body: Partial<ApplicationInput>): Promise<Application> =>
    put<Application>(safePath`/applications/${id}`, body),

  deleteApplication: (id: string): Promise<void> =>
    send<void>('DELETE', safePath`/applications/${id}`),

  scorecards: (): Promise<ScorecardPack> =>
    SAMPLE
      ? Promise.resolve({
        period: '', headline: SAMPLE_FR2_NOTE,
        coverage: {
          total: 0, attributed: 0, unattributed: 0, ambiguous: 0,
          pct: 0, complete: false, headline: SAMPLE_FR2_NOTE,
        },
        scorecards: [],
      })
      : get<ScorecardPack>(`${API_BASE}/scorecards`),

  /** The findings behind one application's scorecard (or the unattributed bucket). */
  applicationFindings: (appId: string): Promise<AppFindings> =>
    SAMPLE ? Promise.reject(new Error(SAMPLE_FR2_NOTE))
      : get<AppFindings>(API_BASE + safePath`/scorecards/${appId}/findings`),
}

// MITRE coverage: live hits the hub; sample runs mitre.ts over the findings fixture(s) + the
// bundled map, so the offline console shows the SAME alignment the hub computes.
async function fetchMitreCoverage(scope: string, lens: 'attack' | 'd3fend'): Promise<MitreCoverage> {
  if (!SAMPLE) {
    const path = scope === 'org' ? safePath`/org/${lens}` : safePath`/accounts/${scope}/${lens}`
    return get<MitreCoverage>(`${API_BASE}${path}`)
  }
  const map = await get<MitreAttackMap>(lens === 'attack' ? '/sample/attack_map.json' : '/sample/d3fend_map.json')
  const findings = scope === 'org'
    ? (await Promise.all(SAMPLE_ACCOUNTS.map((a) =>
        get<FindingCatalogEntry[]>(safePath`/sample/account_${a}_findings.json`).catch(() => [] as FindingCatalogEntry[])))).flat()
    : await get<FindingCatalogEntry[]>(safePath`/sample/account_${scope}_findings.json`).catch(() => [] as FindingCatalogEntry[])
  return mitreRollup(findings, map)
}

// ── Patch Management (SSM Patch Manager compliance; read-only) ────────────────
// One org-wide fixture of managed instances + their missing patches. The screen
// derives every KPI / heatmap / bar from it (lib/patch.summarize), so sample == live.
// Account scope filters the same base set — the hub serves the account-scoped slice.
// ── API inventory + OpenAPI spec posture (parity plan P6.1 / P6.2) ─────────────
// One fixture holds every sample scope's answer in the hub's shape; the org view is
// composed from it the way the hub composes /org/apis (every scope's entries, tagged).
// A scope with no fixture answers as the hub answers one no scan has reached.
interface ApisFixture { scopes: Record<string, ApiInventoryView> }
let _apisFx: ApisFixture | null = null
async function apisFixture(): Promise<ApisFixture> {
  if (!_apisFx) {
    _apisFx = await get<ApisFixture>('/sample/apis.json').catch(() => ({ scopes: {} }))
  }
  return _apisFx
}
const apisApi = {
  scopeApis: async (uid: string): Promise<ApiInventoryView> => {
    if (!SAMPLE) return get<ApiInventoryView>(API_BASE + safePath`/scopes/${uid}/apis`)
    const fx = await apisFixture()
    return Object.prototype.hasOwnProperty.call(fx.scopes, uid)
      ? fx.scopes[uid] : emptyApiView(uid, providerOf(uid))
  },
  orgApis: async (): Promise<OrgApiView> => {
    if (!SAMPLE) return get<OrgApiView>(`${API_BASE}/org/apis`)
    const fx = await apisFixture()
    // joined the way the hub joins them, with what the scopes do not cover (lib/apis)
    return orgApisFromViews(Object.values(fx.scopes))
  },
}

// The SBOM fixtures the image-assurance mirror reads: which images have an ingested SBOM
// and which of its components the license policy denies. A fixture that cannot be read
// leaves the image without an SBOM, which the mirror states as "not evaluated".
async function sampleSbomContext(): Promise<SbomContext> {
  const [snapshots, components, licenseFindings] = await Promise.all([
    get<SbomContext['snapshots']>('/sample/sbom_snapshots.json').catch(() => []),
    get<SbomContext['components']>('/sample/components.json').catch(() => []),
    get<SbomContext['licenseFindings']>('/sample/license_findings.json').catch(() => [])])
  return { snapshots, components, licenseFindings }
}

const patchApi = {
  patchOverview: async (scope: string): Promise<PatchDataset> => {
    if (!SAMPLE)
      return get<PatchDataset>(scope === 'org' ? `${API_BASE}/org/patch` : API_BASE + safePath`/accounts/${scope}/patch`)
    // A fixture that cannot be read is not an empty fleet: it is "not collected".
    const ds = await get<PatchDataset>('/sample/patch_org.json').catch((): PatchDataset => ({
      as_of_epoch: 0, instances: [], collected: false, reason: 'The sample patch data could not be read.' }))
    if (ds.collected === false) return ds
    // The fixture IS collected patch data (the hub says so itself on a live answer).
    return scope === 'org' ? { ...ds, collected: true }
      : { ...ds, collected: true, instances: ds.instances.filter((i) => i.account === scope) }
  },
}

// A scope view (console v1). The hub answers `scanned: false` for a scope no scan has
// reached. In sample mode such a scope simply has no fixture file, so a missing or
// non-JSON fixture is read as "not scanned" -- in sample mode ONLY, and only for those
// two failures: on a live hub every failure still surfaces.
async function scopeView<T>(uid: string, view: string, empty: object): Promise<T> {
  const u = endpoint(safePath`/scopes/${uid}/${view}`, safePath`scope_${uid}_${view}.json`)
  try {
    return await get<T>(u)
  } catch (e) {
    const msg = String((e as Error)?.message ?? e)
    if (SAMPLE && (/^404\b/.test(msg) || /JSON/i.test(msg)))
      return { scope_uid: uid, provider: providerOf(uid), scanned: false, ...empty } as T
    throw e
  }
}

export const api = {
  ...connectorApi,
  ...complianceApi,
  ...schedulingApi,
  ...vulnApi,
  ...sbomApi,
  ...projectsApi,
  ...controlsApi,
  ...customFrameworksApi,
  ...correlationApi,
  ...policiesApi,
  ...edrApi,
  ...sensorsApi,
  ...remediationApi,
  ...admissionApi,
  ...aidrApi,
  ...dataApi,
  ...ciemApi,
  ...codeApi,
  ...fr2Api,
  ...patchApi,
  ...apisApi,
  copilot: (scope: string, question: string): Promise<CopilotAnswer> =>
    SAMPLE ? sampleAgenticCopilot(scope, question)
      : post<CopilotAnswer>(scope === 'org' ? '/org/copilot' : safePath`/accounts/${scope}/copilot`, { question }),
  orgOverview: () => get<OrgOverview>(endpoint('/org/overview', 'org_overview.json')),
  listAccounts: () => get<Account[]>(endpoint('/accounts', 'accounts.json')),
  // every cloud's scopes (console v1): the scope switcher, posture by cloud, and the
  // per-scope Overview / Findings / Attack Paths / Inventory of a non-AWS scope.
  listScopes: () => get<ScopeRow[]>(endpoint('/scopes', 'scopes.json')),
  clouds: () => get<Clouds>(endpoint('/org/clouds', 'org_clouds.json')),
  // The CloudRisk Score is the hub's composite model over stored scans, vulnerabilities
  // and scan history. Sample mode has none of the three, so it shows no score rather
  // than one worked out from fixtures by a second implementation.
  cloudRisk: (): Promise<CloudRisk> =>
    SAMPLE ? Promise.reject(new Error('It is computed by a live hub from stored scans, ingested '
      + 'vulnerabilities and scan history. Sample mode has no hub, so no score is shown rather than an invented one.'))
      : get<CloudRisk>(`${API_BASE}/org/cloudrisk`),
  // the join across the workspace's scopes on the trusts each accepting cloud states
  crossCloud: () => get<CrossCloudView>(endpoint('/org/cross-cloud/attack-paths', 'org_cross-cloud.json')),
  scopeSummary: (uid: string) => scopeView<ScopeSummary>(uid, 'summary', {}),
  scopeCatalog: (uid: string) => scopeView<ScopeCatalog>(uid, 'catalog', { findings: [] }),
  scopePaths: (uid: string) => scopeView<ScopePaths>(uid, 'paths', { attack_paths: [], choke_points: [] }),
  /** Every non-AWS scope's ranked paths for the org list (GET /org/scope-paths). Sample
   *  mode mirrors cnapp_service.org_scope_paths over the scope fixtures. */
  /** The Clusters screen (GET /org/clusters). Sample mode serves the fixture the hub
   *  produced (scripts/gen_scope_samples.py), for its 24-hour window only. */
  orgClusters: (windowHours = 24) => get<OrgClusters>(MODE === 'live'
    ? `${API_BASE}/org/clusters?window_hours=${encodeURIComponent(String(windowHours))}`
    : `${SAMPLE_DIR}org_clusters.json`),
  /** One cluster's detail page (GET /scopes/{uid}/cluster); sample mode serves the hub's
   *  fixture for its 24-hour window. */
  scopeCluster: (uid: string, windowHours = 24) => (MODE === 'live'
    ? get<ClusterDetailView>(API_BASE + safePath`/scopes/${uid}/cluster` + `?window_hours=${encodeURIComponent(String(windowHours))}`)
    : scopeView<ClusterDetailView>(uid, 'cluster', { applies: true })),
  // ── the organization dashboard (hub/cnapp_dashboard) ──
  orgCoverage: () => get<OrgCoverage>(endpoint('/org/coverage', 'org_coverage.json')),
  orgComplianceFrameworks: () => get<OrgComplianceFrameworks>(endpoint('/org/compliance/frameworks', 'org_compliance_frameworks.json')),
  orgTrends: (days = 7) => get<OrgTrends>(MODE === 'live'
    ? `${API_BASE}/org/trends?days=${encodeURIComponent(String(days))}` : `${SAMPLE_DIR}org_trends.json`),
  orgRuntime: (hours = 24) => get<OrgRuntime>(MODE === 'live'
    ? `${API_BASE}/org/runtime?window_hours=${encodeURIComponent(String(hours))}` : `${SAMPLE_DIR}org_runtime.json`),
  orgDast: () => get<OrgDast>(endpoint('/org/dast', 'org_dast.json')),
  orgCodeSecrets: () => get<OrgCodeSecrets>(endpoint('/org/code-secrets', 'org_code-secrets.json')),
  // the AI security dashboard (hub/cnapp_ai_dashboard.py)
  orgAiPosture: () => get<AiPosture>(endpoint('/org/ai/posture', 'org_ai_posture.json')),
  orgRunningVulnerableImages: () => get<RunningVulnerableImages>(endpoint('/org/running-vulnerable-images', 'org_running-vulnerable-images.json')),
  /** Sample data holds the 30-day window only; another window is refused, never relabelled. */
  orgAiRuntime: (days: number): Promise<AiRuntime> => (SAMPLE && days !== 30
    ? Promise.reject(new Error('Sample data holds the 30-day window only. A live hub serves 7, 30 and 60 days.'))
    : get<AiRuntime>(endpoint(`/org/ai/runtime?days=${encodeURIComponent(String(days))}`, 'org_ai_runtime.json'))),
  /** The caller's own Overview layout. Sample mode has no hub to keep it: the default. */
  overviewLayout: (): Promise<OverviewLayout> => (SAMPLE
    ? Promise.resolve({ saved: false, panels: [], updated_at: null })
    : get<OverviewLayout>(`${API_BASE}/me/overview-layout`)),
  saveOverviewLayout: (panels: SavedPanel[]): Promise<OverviewLayout> => (SAMPLE
    ? Promise.reject(new Error('Saving a layout needs a live hub. This console is showing sample data.'))
    : put<OverviewLayout>('/me/overview-layout', { panels })),
  resetOverviewLayout: async (): Promise<void> => {
    if (SAMPLE) throw new Error('Saving a layout needs a live hub. This console is showing sample data.')
    await del('/me/overview-layout')
  },
  orgClusterNamespaces: () => get<OrgNamespaces>(endpoint('/org/clusters/namespaces', 'org_clusters_namespaces.json')),
  orgClusterWorkloads: () => get<OrgWorkloads>(endpoint('/org/clusters/workloads', 'org_clusters_workloads.json')),
  orgScopePaths: async (): Promise<OrgScopePaths> => {
    if (!SAMPLE) return get<OrgScopePaths>(`${API_BASE}/org/scope-paths`)
    const scopes = (await api.listScopes().catch(() => [] as ScopeRow[])).filter((s) => s.provider !== 'aws')
    const views = await Promise.all(scopes.map((s) => api.scopePaths(s.scope_uid)))
    const scanned = new Set(views.filter((v) => v.scanned).map((v) => v.scope_uid))
    const parent = new Map(scopes.map((s) => [s.scope_uid, s.parent_uid]))
    const nested = (uid: string) => {
      for (let p = parent.get(uid); p; p = parent.get(p)) if (scanned.has(p)) return true
      return false
    }
    const kept = views.filter((v) => v.scanned && !nested(v.scope_uid))
    const rows = kept.flatMap((v) => v.attack_paths.map((p) => ({ ...p, account: v.scope_uid, provider: v.provider, scope_uid: v.scope_uid })))
      .sort((a, b) => (b.score ?? 0) - (a.score ?? 0))
    const partial = kept.filter((v) => (v.caveats ?? []).some((c) => /ranked attack paths/.test(c) && /partial/.test(c))).length
    return { attack_paths: rows.slice(0, 50), attack_paths_total: rows.length, attack_paths_truncated: rows.length > 50,
      scopes_scanned: kept.length, scopes_partial: partial,
      critical_attack_paths: rows.filter((p) => p.severity === 'CRITICAL').length }
  },
  /** Blast radius of a node in ANY scope's graph (GET /scopes/{uid}/graph/blast-radius).
   *  An AWS account's is the account route's; sample mode walks the scope's graph fixture. */
  scopeBlastRadius: async (uid: string, node: string, maxHops = 8): Promise<BlastRadius & { scanned?: boolean }> => {
    if (isAwsScope(uid)) return api.blastRadius(uid, node, maxHops)
    if (!SAMPLE)
      return get<BlastRadius & { scanned?: boolean }>(API_BASE + safePath`/scopes/${uid}/graph/blast-radius` + `?node=${encodeURIComponent(node)}&max_hops=${maxHops}`)
    const g = (await api.scopeGraph(uid)).graph
    if (!g) return { scanned: false } as BlastRadius & { scanned?: boolean }
    return { ...computeBlastRadius(g, node, maxHops), scanned: true }
  },
  scopeGraph: (uid: string) => scopeView<ScopeGraph>(uid, 'graph', { graph: null }),
  accountSummary: (id: string) =>
    get<AccountSummary>(endpoint(safePath`/accounts/${id}/summary`, safePath`account_${id}_summary.json`)),
  issues: (id: string) =>
    get<Finding[]>(endpoint(safePath`/accounts/${id}/issues`, safePath`account_${id}_issues.json`)),
  paths: (id: string) =>
    get<AttackPath[]>(endpoint(safePath`/accounts/${id}/paths`, safePath`account_${id}_paths.json`)),
  graph: (id: string) =>
    get<GraphFull>(endpoint(safePath`/accounts/${id}/graph`, safePath`account_${id}_graph.json`)),
  // Every open finding in one order. The order needs the hub's lifecycle store (when each
  // finding was first seen), which the sample fixtures do not carry.
  workQueue: (): Promise<WorkQueue> =>
    SAMPLE ? Promise.reject(new Error('The work queue is ordered by a live hub from its record of when each finding was first seen. Sample mode has no such record, so no queue is shown.'))
      : get<WorkQueue>(`${API_BASE}/org/workqueue`),
  // What a proposed fix would sever, worked out by the hub on a copy of the stored graph.
  pathWhatIf: (id: string, changes: WhatIfChange[]): Promise<WhatIfResult> =>
    SAMPLE ? Promise.reject(new Error('A fix is tested by a live hub on its stored scan. Sample mode has no hub.'))
      : post<WhatIfResult>(safePath`/accounts/${id}/paths/whatif`, { changes }),
  // Any other cloud's scope: the hub reruns that cloud's own path search.
  scopePathWhatIf: (uid: string, changes: WhatIfChange[]): Promise<WhatIfResult> =>
    SAMPLE ? Promise.reject(new Error('A fix is tested by a live hub on its stored scan. Sample mode has no hub.'))
      : post<WhatIfResult>(safePath`/scopes/${uid}/paths/whatif`, { changes }),
  // What the organization's headline figures rest on: a coverage verdict per account.
  // Sample mode has no hub to judge the scans, so it says so and shows none.
  orgCoverageGate: (): Promise<OrgCoverageGate> =>
    SAMPLE ? Promise.reject(new Error('sample mode has no hub to judge its scans'))
      : get<OrgCoverageGate>(`${API_BASE}/org/coverage-gate`),
  // What was read to establish each hop of each ranked path. The hub works it out from
  // the stored scan. The sample fixture is that same answer, computed by the real hub over
  // the sample estate (scripts/gen_scope_samples.py), never a made-up one.
  pathProofs: (id: string): Promise<PathProofs> =>
    get<PathProofs>(endpoint(safePath`/accounts/${id}/paths/proof`, safePath`account_${id}_paths-proof.json`)),
  // Any other cloud's proof, by its own rule table.
  scopePathProofs: (uid: string): Promise<PathProofs> =>
    get<PathProofs>(endpoint(safePath`/scopes/${uid}/paths/proof`, safePath`scope_${uid}_paths-proof.json`)),
  // Signed compliance evidence bundle. LIVE-ONLY BY DESIGN: signing happens on the hub,
  // where the key lives. There is no sample fixture because a fake signature that
  // verified would teach exactly the wrong lesson about what the artifact means.
  evidenceBundle: (id: string): Promise<unknown> => {
    if (SAMPLE) return Promise.reject(new Error(
      'Signed evidence bundles are a live-mode feature: the signature is produced by the ' +
      'hub, which holds the key. Sample mode has no hub to sign with.'))
    return get<unknown>(API_BASE + safePath`/accounts/${id}/evidence-bundle`)
  },
  // DOCX / PDF report (P0.6). LIVE-ONLY: the hub renders it from its stored scans
  // (engine/cnapp_report). Fetched rather than linked, because the workspace rides in a
  // header (R-60) that a plain <a href> would not send.
  reportFile: async (scope: string, template: ReportTemplate, fmt: ReportFormat):
    Promise<{ blob: Blob; filename: string }> => {
    if (SAMPLE) throw new Error(SAMPLE_MODE_REASON)
    const u = API_BASE + reportPath(scope, template, fmt)
    const r = await fetch(u, { headers: withWorkspace(u, { Accept: REPORT_MEDIA[fmt] }) })
    if (!r.ok) throw new Error(`${r.status} ${r.statusText}`)
    return { blob: await r.blob(),
             filename: reportFilename(r.headers.get('Content-Disposition'), scope, template, fmt) }
  },
  // Scheduled report delivery (P0.6). LIVE-ONLY like the files themselves: in sample mode
  // there is nothing to render or send, so the list is empty and a change says why.
  listReportSchedules: async (): Promise<ReportSchedule[]> => {
    if (SAMPLE) return []
    return get<ReportSchedule[]>(`${API_BASE}/report-schedules`)
  },
  createReportSchedule: async (b: { name: string; template: ReportTemplate; fmt: ReportFormat;
    cadence: string; connector_id: string; account_id: string | null }): Promise<ReportSchedule> => {
    if (SAMPLE) throw new Error(SAMPLE_MODE_REASON)
    return post<ReportSchedule>('/report-schedules', b)
  },
  deleteReportSchedule: async (id: string): Promise<void> => {
    if (SAMPLE) throw new Error(SAMPLE_MODE_REASON)
    await del(safePath`/report-schedules/${id}`)
  },
  sendReportNow: async (id: string): Promise<{ status: string; detail: string }> => {
    if (SAMPLE) throw new Error(SAMPLE_MODE_REASON)
    return post(safePath`/report-schedules/${id}/send-now`, {})
  },
  // Trusted ranges (attack surface feature 8, part 2). LIVE-ONLY: sample mode has no
  // workspace to keep them in, so the list is empty and a change says why.
  listTrustedRanges: async (): Promise<TrustedRange[]> => {
    if (SAMPLE) return []
    return get<TrustedRange[]>(`${API_BASE}/trusted-ranges`)
  },
  addTrustedRange: async (b: { cidr: string; label: string }): Promise<TrustedRange> => {
    if (SAMPLE) throw new Error(SAMPLE_MODE_REASON)
    return post<TrustedRange>('/trusted-ranges', b)
  },
  deleteTrustedRange: async (id: string): Promise<void> => {
    if (SAMPLE) throw new Error(SAMPLE_MODE_REASON)
    await del(safePath`/trusted-ranges/${id}`)
  },
  // blast radius of a graph node — live hits the read-only hub route; sample BFSes the
  // account's graph fixture client-side (same shape via computeBlastRadius).
  blastRadius: async (id: string, node: string, maxHops = 8): Promise<BlastRadius> => {
    if (!SAMPLE)
      return get<BlastRadius>(API_BASE + safePath`/accounts/${id}/graph/blast-radius` + `?node=${encodeURIComponent(node)}&max_hops=${maxHops}`)
    const g = await get<GraphFull>(safePath`/sample/account_${id}_graph.json`)
    return computeBlastRadius(g, node, maxHops)
  },
  // WQL query over the account's graph — live POSTs the typed query to the read-only hub route;
  // sample runs the byte-identical wql.ts engine over the graph fixture (SAMPLE==LIVE by the
  // shared parity fixture). A malformed query throws the same way either mode (WQLError → 400).
  graphQuery: async (id: string, query: unknown): Promise<WqlResult> => {
    if (!SAMPLE) return post<WqlResult>(safePath`/accounts/${id}/graph/query`, { query })
    const g = await get<GraphFull>(safePath`/sample/account_${id}_graph.json`)
    await stampRuntimeMonitored(id, g)   // runtime_monitored overlay (mirrors the live hub)
    applyDspm(g)                          // data_types / sensitivity_tier overlay (mirrors the hub)
    return evalWql(query, g)
  },
  // findings — live already overlays Controls server-side; sample folds the control WARN
  // entries in client-side (same controls.ts engine) so the Findings screen matches.
  findings: async (id: string): Promise<FindingCatalogEntry[]> => {
    if (!SAMPLE) return get<FindingCatalogEntry[]>(API_BASE + safePath`/accounts/${id}/findings`)
    const [base, ctrl, edr, pol] = await Promise.all([
      get<FindingCatalogEntry[]>(safePath`/sample/account_${id}_findings.json`),
      sampleControlFindings(id), sampleEdrFindings(id), samplePolicyFindings(id)])
    return [...base, ...ctrl, ...edr, ...pol]
  },
  /** The org-wide queue. `clouds: 'all'` adds every other cloud's scopes, each row naming
   *  its provider and scope (GET /org/findings?clouds=all); the default is the AWS estate. */
  orgFindings: async (clouds: 'aws' | 'all' = 'aws'): Promise<FindingCatalogEntry[]> => {
    if (!SAMPLE) return get<FindingCatalogEntry[]>(clouds === 'all' ? `${API_BASE}/org/findings?clouds=all` : `${API_BASE}/org/findings`)
    const base = await get<FindingCatalogEntry[]>('/sample/org_findings.json')
    const overlays = (await Promise.all(SAMPLE_ACCOUNTS.flatMap((a) =>
      [sampleControlFindings(a), sampleEdrFindings(a), samplePolicyFindings(a)]))).flat()
    let rows = [...base, ...overlays]
    if (clouds === 'all') {
      // mirror cnapp_service._scope_catalog_rows: a scope whose ancestor's scan is also
      // held was read by that scan, so its own catalog is not added again
      const scopes = (await api.listScopes().catch(() => [] as ScopeRow[])).filter((s) => s.provider !== 'aws')
      const cats = await Promise.all(scopes.map((s) => api.scopeCatalog(s.scope_uid)))
      const scanned = new Set(cats.filter((c) => c.scanned).map((c) => c.scope_uid))
      const parent = new Map(scopes.map((s) => [s.scope_uid, s.parent_uid]))
      const nested = (uid: string) => {
        for (let p = parent.get(uid); p; p = parent.get(p)) if (scanned.has(p)) return true
        return false
      }
      rows = [
        ...rows.map((e) => ({ ...e, provider: e.provider ?? 'aws', scope_uid: e.scope_uid ?? e.account })),
        ...cats.filter((c) => c.scanned && !nested(c.scope_uid)).flatMap((c) =>
          c.findings.map((e) => ({ ...e, account: c.scope_uid, provider: c.provider ?? undefined, scope_uid: c.scope_uid }))),
      ]
    }
    // mirror cnapp_service.org_findings: sort the merged (findings + control + EDR overlays) list
    // by (severity, check_id) so a HIGH overlay ranks with the HIGH findings, not at the bottom.
    const ORD: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, '': 4 }
    return rows.sort((a, b) =>
      ((ORD[a.severity] ?? 4) - (ORD[b.severity] ?? 4)) || cmpId(a.check_id, b.check_id))
  },

  // cross-account attack paths over the unioned estate graph. Live hits the read-only hub
  // route; sample mode has no cross-account trust in its single-account fixtures, so it
  // returns an honest empty result with the same note the hub gives for <2 accounts.
  orgAttackPaths: async (): Promise<OrgAttackPaths> => {
    if (!SAMPLE) return get<OrgAttackPaths>(`${API_BASE}/org/attack-paths`)
    return { accounts: [...SAMPLE_ACCOUNTS], cross_account_hops: [], paths: [],
             note: 'sample mode: the demo fixtures are single-account, so there is no cross-account trust to traverse' }
  },

  // EASM — external attack surface + validated exploit paths. Live hits the read-only
  // hub route; sample re-derives it from the account's graph + paths fixtures via the
  // parity-mirrored easm.ts (same shape as cnapp_service.get_external_surface).
  externalSurface: async (id: string): Promise<ExternalSurface> => {
    // Any other cloud's scope reads the scope route, under the scope head (feature 2).
    const provider = providerOf(id)
    if (provider && provider !== 'aws') {
      return scopeView<ExternalSurface>(id, 'external-surface', {
        assets: [], counts: surfaceCounts([]),
        coverage: {
          complete: false, exposure_read: false, not_read: [], not_read_total: 0,
          unscanned_regions: [], notes: ['No scan of this scope has completed.'],
          limits: [...(MODEL_LIMITS[provider] ?? [])],
        },
      })
    }
    if (!SAMPLE) return get<ExternalSurface>(API_BASE + safePath`/accounts/${id}/external-surface`)
    return sampleSurface(id)
  },
  // Attack surface feature 5: an outside-in scan the customer ran, uploaded as a file.
  // Sample mode stores nothing and says so.
  outsideIn: (id: string): Promise<OutsideInView> =>
    SAMPLE ? Promise.resolve({
      scope_uid: id, scanned: true, observations: 0, rows: [], rows_total: 0,
      rows_truncated: false, counts: {},
      rule: 'An outside scan corroborates configuration and never overrides it.',
    })
      : get<OutsideInView>(API_BASE + safePath`/accounts/${id}/outside-in`),
  /** Import a DAST report for a scope (D38): the body is lib/dastImport.dastBody's. */
  importDast: (scope: string, body: unknown): Promise<{ scope_uid: string; tool: string; generated: string; findings: number; findings_total: number; findings_truncated: boolean; unrated: number }> =>
    SAMPLE ? Promise.reject(new Error('Sample mode stores no uploads: connect a hub to import a DAST report.'))
      : post(API_BASE + safePath`/scopes/${scope}/dast`, body),
  uploadOutsideIn: (id: string, body: OutsideInUpload): Promise<{ doc_id: string; observations: number; counts: Record<string, number> }> =>
    SAMPLE ? Promise.reject(new Error('Sample mode stores no uploads: connect a hub to import an outside-in scan.'))
      : post(API_BASE + safePath`/accounts/${id}/outside-in`, body),
  // Attack surface feature 3. Sample data carries no DNS inventory, and says so rather
  // than showing an empty list as "nothing points outside".
  outsideEstate: async (): Promise<OutsideEstate> => {
    if (!SAMPLE) return get<OutsideEstate>(`${API_BASE}/org/outside-estate`)
    return {
      records: [], records_total: 0, records_truncated: false, counts: {},
      org_accounts_not_onboarded: [], org_listed: false,
      coverage: {
        complete: false,
        gaps: ['The sample data carries no DNS inventory, so where the estate points outside is not shown.'],
        limits: [],
      },
    }
  },
  orgExternalSurface: async (): Promise<ExternalSurface> => {
    if (!SAMPLE) return get<ExternalSurface>(`${API_BASE}/org/external-surface`)
    // every sample AWS account, then every sample scope of another cloud (feature 2)
    const scopes = (await api.listScopes().catch(() => [] as ScopeRow[]))
      .filter((s) => s.provider !== 'aws').map((s) => s.scope_uid)
    const per = await Promise.all([
      ...SAMPLE_ACCOUNTS.map(async (a) => [a, 'aws', await sampleSurface(a)] as const),
      ...scopes.map(async (u) => [u, providerOf(u) ?? '', await api.externalSurface(u)] as const),
    ])
    const scanned = per.filter(([, , s]) => s.scanned !== false)
    // the hub's order (aws_easm.rank): severity, ranking factors, path score, id
    const assets = rankAssets(
      scanned.flatMap(([a, p, s]) => s.assets.map((x) => ({ ...x, account: a, provider: p }))))
    const incomplete = scanned.filter(([, , s]) => !s.coverage?.complete).map(([a, p, s]) => ({
      account: a, provider: p, exposure_read: Boolean(s.coverage?.exposure_read),
      not_read_total: s.coverage?.not_read_total ?? 0,
      unscanned_regions: s.coverage?.unscanned_regions ?? [], notes: s.coverage?.notes ?? [],
    }))
    const limits = [...new Set(scanned.flatMap(([, , s]) => s.coverage?.limits ?? []))]
    return {
      assets, counts: surfaceCounts(assets),
      coverage: {
        complete: incomplete.length === 0, incomplete_accounts: incomplete,
        unscanned_accounts: per.filter(([, , s]) => s.scanned === false).map(([a]) => a), limits,
      },
    }
  },

  // Image-assurance CI gate (P1 #5). Live hits the read-only hub route; sample re-derives
  // each registry image's pass/fail from the registry-image + vulns fixtures via the
  // parity-mirrored imageassurance.ts (same shape as cnapp_service.image_assurance).
  imageAssurance: async (id: string): Promise<ImageAssurance> => {
    if (!SAMPLE) return get<ImageAssurance>(API_BASE + safePath`/accounts/${id}/image-assurance`)
    const [imgs, vulns, ctx] = await Promise.all([
      get<RegistryImage[]>(`/sample/registry_images.json`).catch(() => [] as RegistryImage[]),
      get<IngestedVuln[]>(`/sample/vulns.json`).catch(() => [] as IngestedVuln[]),
      sampleSbomContext()])
    return computeImageAssurance(imgs, vulns, IMAGE_GATE_DEFAULT, ctx)
  },
  orgImageAssurance: async (): Promise<ImageAssurance> => {
    if (!SAMPLE) return get<ImageAssurance>(`${API_BASE}/org/image-assurance`)
    const [imgs, vulns, ctx] = await Promise.all([
      get<RegistryImage[]>(`/sample/registry_images.json`).catch(() => [] as RegistryImage[]),
      get<IngestedVuln[]>(`/sample/vulns.json`).catch(() => [] as IngestedVuln[]),
      sampleSbomContext()])
    return computeImageAssurance(imgs, vulns, IMAGE_GATE_DEFAULT, ctx)
  },

  // ASPM (P1.8 / P1.10): code findings traced commit -> attestation -> image digest ->
  // running workload. Sample mode reads the hub's OWN answers over the sample estate
  // (scripts/gen_aspm_samples.py), never a client-side recomputation that could disagree.
  // A missing fixture is an error, not an empty view: an empty view would read as clean.
  aspm: async (id: string): Promise<AspmView> => {
    if (!SAMPLE) return get<AspmView>(API_BASE + safePath`/accounts/${id}/aspm`)
    return get<AspmView>(safePath`/sample/aspm_${id}.json`)
  },
  orgAspm: async (): Promise<AspmView> => {
    if (!SAMPLE) return get<AspmView>(`${API_BASE}/org/aspm`)
    return get<AspmView>('/sample/aspm_org.json')
  },

  // Threat-intel enrichment (P1 #6). Live hits the read-only hub route; sample
  // re-derives the view from the curated pack + vulns + graph fixtures via the
  // parity-mirrored threatintel.ts (same shape as cnapp_service.threat_intel).
  // Where the threat intelligence comes from and how fresh it is. Sample mode has no hub,
  // so it has no live source: the fixture pack is all there is, and it says so.
  threatIntelStatus: async (): Promise<ThreatIntelStatus> => {
    if (!SAMPLE) return get<ThreatIntelStatus>(`${API_BASE}/org/threatintel/status`)
    return {
      enabled: false, refreshing: false, last_error: null, fetched_at_epoch: null,
      triggered_by: '', auto_refresh_minutes: null, feed_sha256: null,
      counts: { cves: 0, actors: 0, domains: 0, cidrs: 0, hashes: 0 },
      sources: [], reports: [], reports_total: 0, reports_truncated: false, any_source_failed: false,
      pack: { name: 'Sample pack', curated_through: null, cves: 0, indicators: 0 },
      total: { cves: 0, indicators: 0 },
    }
  },
  refreshThreatIntel: async (): Promise<ThreatIntelStatus> => {
    if (SAMPLE) return Promise.reject(new Error(
      'Threat intelligence is refreshed by the hub; sample mode is read-only.'))
    return post<ThreatIntelStatus>('/org/threatintel/refresh', {})
  },
  threatIntel: async (id: string): Promise<ThreatIntelView> => {
    if (!SAMPLE) return get<ThreatIntelView>(API_BASE + safePath`/accounts/${id}/threat-intel`)
    const [feed, allVulns, graph] = await Promise.all([
      get<unknown>('/sample/threat_intel.json').catch(() => ({})),
      get<IngestedVuln[]>('/sample/vulns.json').catch(() => [] as IngestedVuln[]),
      get<GraphFull>(safePath`/sample/account_${id}_graph.json`).catch(() => null)])
    const vulns = allVulns.filter((v) => !v.account || v.account === id)
    return computeThreatIntel(feed, vulns, graph)
  },
  // One CVE: what the hub's signature database and threat feed hold on it, and the
  // resources that carry it. Sample mode has neither store, so it shows no page rather
  // than one assembled from fixtures.
  cveDetail: (cve: string): Promise<CveDetail> =>
    SAMPLE ? Promise.reject(new Error('The CVE page reads a live hub’s signature database and vulnerability records. '
      + 'Sample mode has neither, so nothing is shown rather than invented.'))
      : get<CveDetail>(API_BASE + safePath`/org/cves/${cve}`),
  orgThreatIntel: async (): Promise<ThreatIntelView> => {
    if (!SAMPLE) return get<ThreatIntelView>(`${API_BASE}/org/threat-intel`)
    const [feed, allVulns, graphs] = await Promise.all([
      get<unknown>('/sample/threat_intel.json').catch(() => ({})),
      get<IngestedVuln[]>('/sample/vulns.json').catch(() => [] as IngestedVuln[]),
      Promise.all(SAMPLE_ACCOUNTS.map((a) =>
        get<GraphFull>(safePath`/sample/account_${a}_graph.json`).catch(() => null)))])
    const merged: GraphFull | null = graphs.some(Boolean)
      ? { directed: true, multigraph: false,
          nodes: graphs.flatMap((g) => g?.nodes ?? []), edges: [] }
      : null
    return { ...computeThreatIntel(feed, allVulns, merged), ...SAMPLE_ORG_COVERAGE,
      ioc_unread_accounts: SAMPLE_ACCOUNTS.filter((_a, i) => !graphs[i]), ioc_unread_accounts_total: graphs.filter((g) => !g).length }
  },

  // MITRE ATT&CK / D3FEND alignment. Live hits the read-only hub route; sample runs the
  // byte-identical mitre.ts mirror over the findings fixture + the bundled maps.
  attackCoverage: (scope: string): Promise<MitreCoverage> => fetchMitreCoverage(scope, 'attack'),
  d3fendCoverage: (scope: string): Promise<MitreCoverage> => fetchMitreCoverage(scope, 'd3fend'),

  // write flow (admin) — mocked in sample mode, real POSTs in live mode
  onboard: (req: OnboardRequest) =>
    SAMPLE ? Promise.resolve(mockOnboard(req)) : post<OnboardResult>('/accounts', req),
  validate: (id: string, orgMode = false) =>
    SAMPLE
      ? new Promise<ValidationResult>((res) => setTimeout(() => res(mockValidate(id, orgMode)), 1300))
      : post<ValidationResult>(safePath`/accounts/${id}/validate` + `?org_mode=${orgMode}`, {}),
  triggerScan: (ids: string[]) =>
    SAMPLE
      ? Promise.resolve({ job_ids: ids.map(() => 'job-' + randHex(8)) })
      : post<{ job_ids: string[] }>('/scans', { account_ids: ids }),
}
