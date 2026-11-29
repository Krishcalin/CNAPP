// TS mirror of the cnapp_api response shapes (see cnapp_service.serialize_scanner /
// aggregate_overview / get_account_summary). Keep in lockstep with the backend.

export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
export type StatusCount = { PASS: number; FAIL: number; WARN: number; INFO: number }

export interface AttackPath {
  entry: string
  terminal: string
  terminal_kind: string // 'data' | 'admin' | ...
  nodes: string[]
  edges: [string, string, string?][]
  score: number
  severity: string
  conditioned: boolean
  vuln_pivot: boolean
  kev: boolean
  active_threat: boolean
  direct_public_crown: boolean
  hard_floor_applied: boolean
  factors: Record<string, number>
  driving_findings: string[]
  rationale: string
  account?: string
  /** On the org's every-cloud list (GET /org/scope-paths): the path's cloud and scope. */
  provider?: string
  scope_uid?: string
}

/** GET /org/scope-paths: every non-AWS scope's ranked paths, under a declared cap. */
export interface OrgScopePaths {
  attack_paths: AttackPath[]
  attack_paths_total: number
  attack_paths_truncated: boolean
  scopes_scanned: number
  /** scopes whose own scan says its ranked path list is cut */
  scopes_partial: number
  critical_attack_paths: number
}

// ── the work queue (GET /org/workqueue) ──────────────────────────────────────
// Every open finding in one order, decided by the hub (engine/cnapp_workqueue). `path`
// null with a `path_why` is "not established", never "not on a path".
export interface WorkItem {
  rank: number
  /** path | exploited | sla | severity: the step of the order that placed the row */
  tier: string
  why: string[]
  account: string
  finding_key: string
  check_id: string
  section: string | null
  resource: string | null
  severity: string
  first_seen_epoch: number
  path: { score: number; severity: string | null; terminal: string | null; terminal_kind: string | null; kev: boolean; paths: number } | null
  path_why: string | null
  exploited: number
  sla: { state: string; due_epoch: number | null; remaining_seconds: number | null; pct_elapsed: number | null; reason: string }
  owner: { app_id: string | null; name: string | null; owner: string | null; basis: string }
}
export interface WorkQueue {
  summary: {
    total: number; on_path: number; path_not_established: number; exploited: number
    breached: number; approaching: number; paused: number; unowned: number
    by_severity: Record<string, number>; not_established: number; accounts_without_paths: string[]
  }
  order: string[]
  sla_days: Record<string, number>
  ownership_established: boolean
  items: WorkItem[]
  items_total: number
  items_truncated: boolean
}

// ── testing a fix (POST /accounts/{id}/paths/whatif) ─────────────────────────
// A change applied to a copy of the stored graph, and what the scan's own path search
// then finds (engine/cnapp_whatif). `surfaced` are routes the bounded search had hidden.
export type WhatIfChange =
  | { op: 'remove_edge'; source: string; target: string; kind: string }
  | { op: 'remove_node'; node: string }
export interface WhatIfPath {
  entry: string
  terminal: string
  terminal_kind: string | null
  nodes: string[]
  score: number | null
  severity: string | null
}
export interface WhatIfResult {
  account: string
  changes: (WhatIfChange & { description: string })[]
  baseline: { stored_paths: number; recomputed_paths: number; matches_stored: boolean; note: string | null }
  after: { paths: number }
  severed: WhatIfPath[]
  surviving: WhatIfPath[]
  surfaced: WhatIfPath[]
  terminals: {
    terminal: string; terminal_kind: string | null; paths_before: number; paths_after: number
    reachable_before: boolean; reachable_after: boolean
  }[]
  verdict: string
  caveats: string[]
}

// ── what the figures rest on (GET /org/coverage-gate) ─────────────────────────────
// One verdict per account from the scan's own coverage record and the risk model's own
// qualification of the grade (engine/cnapp_coverage_gate). `qualified` is true only for
// a scan that withheld nothing.
export interface CoverageVerdict {
  /** not_scanned | no_record | withheld | provisional | partial | complete */
  state: string
  qualified: boolean
  headline: string
  checks: { evaluated: number | null; not_evaluated: number; coverage_pct: number | null; worst_case_score: number | null } | null
  regions: { examined: string[]; unexamined: string[]; scope: string | null; established: boolean; statement: string } | null
  grade: { letter: string | null; provisional: boolean; withheld: boolean } | null
  caveat: string | null
  reasons: { shown: { reason: string; checks: number }[]; total: number; truncated: boolean } | null
  missing_actions: number
}
export interface CoverageRollup {
  total: number
  scanned: number
  qualified: number
  caveated: number
  counts: Record<string, number>
  headline: string
}
export interface OrgCoverageGate {
  summary: CoverageRollup
  states: { id: string; meaning: string }[]
  accounts: (CoverageVerdict & { account: string; alias: string })[]
  accounts_total: number
  accounts_truncated: boolean
}

// ── the proof of a path (GET /accounts/{id}/paths/proof) ─────────────────────
// Per hop: what the scan read to believe it, how firmly, and how to re-read it
// (engine/cnapp_pathproof). `known: false` is a hop the stored graph does not hold.
export interface HopProof {
  from: string
  to: string
  kind: string
  known: boolean
  /** established | observed | conditioned | unverified | assumed | unknown */
  strength: string
  strength_reason: string
  basis: string | null
  facts: { name: string; value: unknown }[]
  claim: string
  reads: string[]
  verify: { operation: string; members: string[]; command: string }[]
  /** commands left out because the graph lacks an id they need */
  verify_withheld: number
  limits: string[]
  rule_written: boolean
  escalation_rules: { id: string; name: string | null; description: string | null; requires: string[][] }[]
  /** the layers the verdict was reached under, as the edge records them; `gap` is a
   *  layer that could have removed the hop and was not read. Empty on an older scan. */
  depends_on?: { layer: string; status: string; gap: boolean; statement: string | null }[]
}
export interface PathProof {
  entry: string
  terminal: string
  nodes: string[]
  hops: HopProof[]
  counts: Record<string, number>
  hops_total: number
  hops_firm: number
  hops_with_rule: number
  hops_with_gap?: number
  weakest_hop: number | null
  weakest_strength: string | null
  /** `contents_established` is true only when something read what the resource holds
   *  (Macie classification findings); a tag or a score alone leaves it false. */
  terminal_basis: {
    node: string; kind: string | null; basis: string | null; statement: string
    data_categories?: string[]; contents_established?: boolean
  }
  graph_held: boolean
}
export interface PathProofs {
  account: string
  /** Another cloud's proof (its own rule table): the provider it was proved for. */
  provider?: string
  /** GET /scopes/{uid}/paths/proof: false when no scan has reached the scope. */
  scanned?: boolean
  graph_held: boolean
  strengths: { id: string; meaning: string }[]
  paths: PathProof[]
}

export interface ChokePoint {
  node_id: string
  node_kind: string
  label: string
  paths_severed: number
  total_paths: number
  weighted_score: number
  targets_fully_blocked: string[]
  is_true_choke: boolean
  remediation_hint: string
  account?: string
}

// EASM — external attack surface + validated exploit paths. Mirror of
// aws_easm.build_surface (cnapp_service.get_external_surface / org_external_surface),
// re-derived client-side by lib/easm.ts in sample mode.
export interface SurfaceExposure {
  edge_kind: string
  basis: string
  family: string | null
  ports: string | null
  ip_kind: string | null
  stable: boolean
  authoritative: boolean
  scheme: string | null
  auth_posture: string | null
  sensitive_services: string[]
  /** the provider's own words for how it is exposed (Google Cloud); absent or null otherwise */
  via?: string | null
}
export interface SurfaceAssetPaths {
  count: number
  max_score: number
  worst_severity: string
  reaches_admin: boolean
  reaches_crown: boolean
  kev: boolean
  active_threat: boolean
}
export interface SurfaceAsset {
  id: string
  kind: string
  label: string
  region: string | null
  exposure: SurfaceExposure
  reachability: 'unconditional' | 'conditioned'
  validated_exploit_path: boolean
  paths: SurfaceAssetPaths
  max_path_score: number
  severity: string
  /** the account or scope the asset belongs to, in the fleet view */
  account?: string
  /** the cloud it belongs to, in the fleet view (feature 2: every cloud is folded in) */
  provider?: string
  /** when it was first seen internet-facing (feature 4); absent before history began */
  first_seen?: number
  /** first seen in the scope's first tracked scan, so "new" says nothing about it */
  baseline?: boolean
  /** what the customer's own outside-in scans saw of it (feature 5) */
  outside_in?: {
    verdict: 'corroborated' | 'conflict' | 'not_observed' | 'agrees_closed'
    labels: Record<string, number>
    tools: string[]
    last_observed: number | null
  }
  /** what a Kubernetes controller's tags say this load balancer fronts (feature 12);
   *  null when the tags name no Kubernetes object, read: false when they were not read */
  kubernetes?: {
    read: boolean
    cluster: string | null
    service: string | null
    ingress: string | null
    controller: string | null
  } | null
  /** what sits behind it, hop by hop, from the graph's own edges (feature 7) */
  why?: {
    hops: { from: string; id: string; kind: string; label: string }[]
    hops_total: number
    hops_truncated: boolean
  }
  /** the earliest expiry (epoch seconds) among the certificates a front serves (feature
   *  10); null when it names none; read: false when a named one was not read by the scan */
  certificate?: { not_after: number | null; read: boolean } | null
  /** the facts it is ordered by within its severity (feature 11) */
  factors?: { factor: string; group: string; label: string; evidence: string }[]
  /** public DNS names that point at it (feature 7); absent when the hub did not join them */
  dns_names?: string[]
  dns_names_total?: number
  /** false: a DNS inventory was not read whole, so "no name" is not established */
  dns_names_read?: boolean
  /** who owns it (feature 7): every field read from a scan or the application registry */
  ownership?: {
    account: string
    account_name: string | null
    ou_path: string[] | null
    ou_read: boolean
    ou_why: string
    application: { id: string; name: string; owner: string } | null
    application_rule: string | null
    application_basis: string
    application_candidates: string[]
  }
}
/** One interface with a public address, an internet route and a security group that
 *  admits a public range short of the whole internet (engine/aws_exposure). */
export interface LimitedExposureItem {
  id: string
  resource: string
  region: string
  sg_ids: string[]
  ranges: { cidr: string; width: 'wide' | 'narrow'; ports: string; family: string
    /** the workspace's trusted range that holds this one wholly (feature 8, part 2) */
    trusted?: { cidr: string; label: string } }[]
}
export interface LimitedExposure {
  read: boolean
  items: LimitedExposureItem[]
  items_total: number
  items_truncated: boolean
  interfaces_judged: number
  wide: number
  /** why the network ACL gate is not part of this list */
  nacl: string
  /** listed ranges inside a trusted range, and how many trusted ranges the workspace
   *  holds; absent from a hub older than feature 8's second part */
  trusted?: number
  trusted_ranges?: number
}
/** A public range a workspace says is its own (feature 8, part 2). It labels the
 *  "Limited exposure" list; it never removes a row or changes a finding. */
export interface TrustedRange {
  range_id: string
  cidr: string
  label: string
  created_by: string
  created_at: number
}
/** A resource whose CVE joined the known-exploited list between scans (feature 9). */
export interface KevExposure {
  asset_id: string
  label: string
  kind: string
  cves: string
  at: number
}
/** One outside-in observation judged against the surface (engine/cnapp_outside_in). */
export interface OutsideInRow {
  host: string
  address: string
  port: number
  proto: string
  state: string
  service: string
  detail: string
  observed_at: number | null
  tool: string
  asset: string | null
  label: 'corroborated' | 'conflict' | 'not_observed' | 'agrees_closed' | 'unmatched'
  why: string
}
export interface OutsideInView {
  scope_uid: string
  scanned: boolean
  observations: number
  rows: OutsideInRow[]
  rows_total: number
  rows_truncated: boolean
  counts: Record<string, number>
  rule: string
}
export interface OutsideInUpload {
  format: 'nmap_xml' | 'nuclei_jsonl' | 'httpx_jsonl' | 'csv'
  content: string
  tool?: string
}
/** An asset whose exposure changed recently (feature 4). */
export interface SurfaceChange {
  asset_id: string
  label: string
  kind: string
  state: 'closed' | 'not_seen'
  changed_at: number
  first_seen: number
}
export interface ExternalSurfaceCounts {
  total: number
  unconditional: number
  conditioned: number
  validated_paths: number
  sensitive_ports: number
  reaches_crown: number
  reaches_admin: number
  by_kind: Record<string, number>
  by_severity: Record<string, number>
}
/** One public DNS record target outside what MonitorCloud scans (engine/cnapp_outward). */
export interface OutsideRecord {
  account: string
  zone: string
  name: string
  type: string
  target: string
  class: 'address_released' | 'cloud_not_held' | 'cloud_unmatched' | 'address_not_held' | 'address_not_established' | 'other_host'
  provider: string
  why: string
  /** address_released only (feature 6): the account that held the address, the last
   *  scan that saw it held, and the scan that found it gone (epoch seconds). */
  last_held_by?: string
  last_held_at?: number | null
  released_at?: number | null
}
/** Where the estate points outside what MonitorCloud scans (/org/outside-estate). */
export interface OutsideEstate {
  records: OutsideRecord[]
  records_total: number
  records_truncated: boolean
  counts: Record<string, number>
  org_accounts_not_onboarded: { id: string; name: string; scanned: false; listed_by: string }[]
  org_listed: boolean
  coverage: { complete: boolean; gaps: string[]; limits: string[] }
}
/** One exposure read the scan could not make or decide (aws_easm.surface_coverage). */
export interface SurfaceNotRead {
  check_id: string
  resource: string
  reason: string
}
/** One account whose surface is incomplete, in the fleet view. */
export interface SurfaceIncompleteAccount {
  account: string
  provider?: string
  exposure_read: boolean
  not_read_total: number
  unscanned_regions: string[]
  notes: string[]
}
/**
 * What the surface could not see. An account surface carries complete, exposure_read,
 * not_read, unscanned_regions and notes; the fleet surface carries complete,
 * incomplete_accounts and unscanned_accounts. Absent from an older hub: then the screen
 * claims nothing about completeness.
 */
export interface SurfaceCoverage {
  complete: boolean
  exposure_read?: boolean
  not_read?: SurfaceNotRead[]
  not_read_total?: number
  not_read_truncated?: boolean
  unscanned_regions?: string[]
  notes?: string[]
  /** what the provider's exposure model does not draw; stated even when complete */
  limits?: string[]
  incomplete_accounts?: SurfaceIncompleteAccount[]
  unscanned_accounts?: string[]
}
export interface ExternalSurface {
  assets: SurfaceAsset[]
  counts: ExternalSurfaceCounts
  coverage?: SurfaceCoverage
  /** the surface's history (feature 4): absent from an older hub */
  history?: {
    tracked: boolean
    tracked_since: number | null
    recently_closed: SurfaceChange[]
    recently_not_seen: SurfaceChange[]
    /** absent from a hub older than feature 9 */
    recently_kev_exposed?: KevExposure[]
  }
  /** interfaces a public range short of the whole internet can reach as far as the
   *  security group (feature 8); absent from a scan older than the feature */
  limited_exposure?: LimitedExposure
  /** what the ownership blocks could and could not read (feature 7) */
  ownership?: {
    tags_read: boolean
    tags_note: string
    dns_read: boolean
    dns_partial: boolean
    org_read: boolean
  }
  /** the scope head, when read through /scopes/{uid}/external-surface */
  provider?: string
  scope_uid?: string
  scanned?: boolean
}

// K8s admission webhook (P2 #3). Mirror of the hub's admission_decisions ledger + summary.
export interface AdmissionDecision {
  id?: number
  cluster: string
  namespace: string | null
  kind: string | null
  name: string | null
  decision: 'deny' | 'warn'
  policy_mode: string | null
  reasons: string[]
  decided_epoch: number
}
export interface AdmissionLedger {
  decisions: AdmissionDecision[]
  // the hub lists the most recent decisions (500) and declares the cut: the total is a
  // count over the ledger, and so is `summary`. Absent on an older hub.
  decisions_total?: number
  decisions_truncated?: boolean
  // set for a member restricted to visibility groups: why no decision is shown. The
  // empty list beside it is then "not shown", never "none recorded".
  withheld?: string
  summary: { total: number; deny: number; warn: number }
  policy: { mode: string; allowed_registries: string[]; require_resource_limits: boolean; warn_latest_tag: boolean; warn_automount_sa: boolean }
  clusters: string[]
}

// Remediation write-mode (P2 #2). Mirror of the hub's remediations ledger row.
export interface Remediation {
  remediation_id: string
  account?: string
  check_id: string | null
  resource: string | null
  action_type: string | null
  fix_key: string | null
  severity: string | null
  status: 'proposed' | 'approved' | 'applied' | 'failed' | 'reverted' | 'skipped'
  plan_json: string | null
  dry_run_json: string | null
  result_json: string | null
  revert_json: string | null
  approver: string | null
  justification: string | null
  proposed_epoch: number
  approved_epoch: number | null
  applied_epoch: number | null
  reverted_epoch: number | null
}
export interface RemediationLedger {
  remediations: Remediation[]
  write_executor_wired: boolean
}
export interface BreakGlass {
  actor: string
  justification: string
  expires_epoch: number
  ticket?: string
}

// Owned eBPF runtime sensor SKU (P2 #1). Mirror of the hub's list_sensors / org_sensors.
export interface OwnedSensor {
  sensor_id: string
  account?: string
  hostname: string | null
  platform: string | null
  version: string | null
  status: string | null
  node_key: string | null
  token_fingerprint: string | null
  enrolled_epoch: number
  first_seen_epoch: number
  last_seen_epoch: number
  health: 'healthy' | 'stale' | 'unhealthy'
  last_seen_ago_seconds: number
}
export interface SensorFleet {
  sensors: OwnedSensor[]
  summary: {
    total: number
    by_health: { healthy: number; stale: number; unhealthy: number }
    by_platform: Record<string, number>
    fresh_seconds: number
  }
}

// AI-runtime-detection verdict lane (P2 #4b). MonitorCloud does not inspect prompts; it
// CONSUMES a sibling runtime detector's content-blind verdicts. Each row is a verdict
// (BLOCKED/FLAGGED/ALLOWED) + category — never a prompt or matched string.
export interface AidrDecision {
  account?: string
  detection_id: string
  detector: string | null
  rule: string | null
  verdict: 'BLOCKED' | 'FLAGGED' | 'ALLOWED' | string
  severity: string | null
  category: string | null
  target: string | null
  principal: string | null
  reached_model: number        // 1 = the request reached the model (the control let it through)
  control_held: number         // 1 = BLOCKED (assurance the control worked)
  count: number
  first_seen: string | null
  last_seen: string | null
  first_seen_epoch: number
  last_seen_epoch: number
}
export interface AidrSummary {
  total: number
  by_verdict: { BLOCKED: number; FLAGGED: number; ALLOWED: number }
  by_category: Record<string, number>
  reached_model: number
  blocked: number
  block_rate: number | null    // blocked / (blocked + reached); null when nothing yet
  worst_reached_severity: string | null
}
export interface AidrView {
  decisions: AidrDecision[]
  summary: AidrSummary
}
export interface OrgAidr {
  overall: { total: number; reached_model: number; blocked: number; block_rate: number | null }
  accounts: { account: string; total: number; reached_model: number; blocked: number; block_rate: number | null }[]
}

// Threat-intel enrichment (P1 #6). Mirror of aws_threatintel + the hub's threat_intel /
// org_threat_intel; re-derived client-side by lib/threatintel.ts in sample mode.
export interface CveThreatIntel {
  name: string
  actors: string[]
  campaigns: string[]
  ransomware: string[]
  actively_exploited: boolean
  // Carried since the live sources (MISP feeds, OpenCTI) were added; an older hub and
  // the sample fixtures have none of these.
  /** malware that exploits or targets the CVE and is not typed as ransomware */
  malware?: string[]
  /** titles of reports that mention the CVE: a few, with the true count in reports_total */
  reports?: string[]
  reports_total?: number
  /** who says any of this: the curated pack, an operator feed, a MISP feed, OpenCTI */
  sources?: string[]
}
// ── one CVE (GET /org/cves/{cve}) ─────────────────────────────────────────────
// What the signature database, the threat feed and the estate hold on one CVE
// (cnapp_service.cve_detail). A null is "not held", never a zero; `held` says which
// signature feeds the hub has at all.
export interface CveAffected {
  account: string
  node_id: string
  node_kind: string | null
  package: string | null
  installed_version: string | null
  fixed_version: string | null
  severity: string | null
  cvss_base: number | null
  reachable_from_internet: boolean
  on_attack_path: boolean
  reaches_crown: boolean
  priority_score: number | null
  priority_band: string | null
  /** set aside by a VEX statement or a suppression: listed, never counted as affected */
  suppressed: boolean
  sources: string[]
  last_seen_epoch: number | null
}

export interface CveAdvisory {
  id: string
  summary: string | null
  details: string | null
  details_truncated: boolean
  published: string | null
  modified: string | null
  aliases: string[]
  severity: { type: string | null; score: string | null }[]
}

export interface CveDetail {
  cve: string
  name: string | null
  description: string | null
  cvss: { value: number; source: string } | null
  cwe: { id: string; name: string | null }[]
  epss: number | null
  kev: boolean
  exploit_available: boolean
  held: { nvd: boolean; epss: boolean; kev: boolean; advisories: boolean }
  threat_intel: CveThreatIntel | null
  summary: {
    resources: number
    suppressed: number
    accounts: number
    reachable_from_internet: number
    on_attack_path: number
    reaches_crown: number
    with_fix: number
  }
  advisories: CveAdvisory[]
  advisories_total: number
  advisories_truncated: boolean
  packages: { ecosystem: string | null; name: string; introduced: string[]; fixed: string[] }[]
  packages_total: number
  packages_truncated: boolean
  references: { type: string | null; url: string }[]
  references_total: number
  references_truncated: boolean
  affected: CveAffected[]
  affected_total: number
  affected_truncated: boolean
}

export interface IocHit {
  kind: string            // 'domain' | 'hash'
  indicator: string
  node: string
  node_kind: string
  account?: string
  /** which source put the indicator on the blocklist */
  sources?: string[]
}

/** One live source of threat intelligence, as GET /org/threatintel/status reports it. */
export interface ThreatIntelSource {
  name: string
  /** 'misp-feed' | 'opencti' */
  kind: string
  host: string
  /** 'live' | 'persisted' | 'stale' | 'unavailable' | 'never fetched' */
  provenance: string
  ok: boolean
  detail: string
  last_good_detail?: string
  fetched_at_epoch: number | null
  cves: number
  indicators: number
  skipped?: Record<string, number>
  unparsed_patterns?: number
}

/** A report a source carries (a MISP event): its title and what it names, no indicators. */
export interface ThreatReport {
  source: string
  kind: string
  title: string
  date: string
  timestamp: number
  org: string
  threat_level_id: string
  actors: string[]
  ransomware: string[]
  cves: string[]
  indicator_count: number
}

export interface ThreatIntelStatus {
  /** false: the hub has no live source, and shows only the pack */
  enabled: boolean
  refreshing: boolean
  last_error: string | null
  fetched_at_epoch: number | null
  triggered_by: string
  auto_refresh_minutes: number | null
  /** changes when the live feed changes: the page re-reads its CVEs on a change */
  feed_sha256: string | null
  counts: { cves: number; actors: number; domains: number; cidrs: number; hashes: number }
  sources: ThreatIntelSource[]
  reports: ThreatReport[]
  reports_total: number
  reports_truncated: boolean
  any_source_failed: boolean
  pack: { name: string; curated_through: string | null; cves: number; indicators: number }
  total: { cves: number; indicators: number }
}
export interface ThreatIntelSummary {
  enriched: number
  actively_exploited: number
  top_actors: { name: string; count: number }[]
  top_ransomware: { name: string; count: number }[]
  top_campaigns: { name: string; count: number }[]
  curated_through: string | null
  // null: no scan in view stored a resource graph, so no indicator was matched
  ioc_matches: number | null
}
export interface ThreatIntelView extends OrgAccountCoverage {
  summary: ThreatIntelSummary
  cves: IngestedVuln[]    // rows carrying threat_intel (+ ti_actively_exploited)
  cves_total?: number     // the hub caps `cves` and declares it
  cves_truncated?: boolean
  ioc_hits: IocHit[]
  // false: indicators were not matched (`ioc_reason` says why). Not zero matches.
  ioc_evaluated?: boolean
  ioc_reason?: string
  // organization view: accounts whose scan stored no graph, so they were not matched
  ioc_unread_accounts?: string[]
  ioc_unread_accounts_total?: number
  counts: { enriched: number; actively_exploited: number; ioc_matches: number | null }
}

// Image-assurance CI gate (P1 #5). Mirror of aws_image_assurance + the hub's
// image_assurance / org_image_assurance; re-derived client-side by lib/imageassurance.ts.
export interface ImageGatePolicy {
  fail_on: string
  block_kev: boolean
  block_reachable: boolean
  require_fix: boolean
  block_license_deny: boolean
  ignore_suppressed: boolean
  enforcement: string | Record<string, string>
}
export interface ImageAssuranceRow {
  image: string
  // null when the gate did not evaluate the image (`evaluated: false`): not a pass
  passed: boolean | null
  // false: no SBOM or scanner document was ingested for the image; `reason` says so
  evaluated?: boolean
  // false: no SBOM of the image is stored, so the denied-license rule did not run
  license_evaluated?: boolean
  reason?: string
  violation_count: number
  violations: string[]
  node_id: string | null
  repository: string | null
  digest: string | null
  deployed: boolean
  scan_sources?: string[]
  vuln_count?: number
  critical?: number
  high?: number
  account?: string
}
/** The active AWS accounts an organization view does not cover (the hub's `capped`). */
export interface OrgAccountCoverage {
  accounts_without_scan?: string[]
  accounts_without_scan_total?: number
  accounts_without_scan_truncated?: boolean
}
export interface ImageAssurance extends OrgAccountCoverage {
  policy: ImageGatePolicy
  images: ImageAssuranceRow[]
  counts: { total: number; passed: number; failed: number; not_evaluated?: number }
}

// Mirror of aws_copilot.answer()'s return dict (cnapp_service.copilot_answer /
// org_copilot_answer). `mode` is 'extractive' offline (grounded, no hallucination);
// `abstained` is true when nothing relevant was retrieved.
export interface CopilotToolCall {
  tool: string
  label: string
  args: Record<string, unknown>
  reason: string
  summary: string
}
export interface CopilotAnswer {
  answer: string
  citations: string[]
  retrieved: { id: string; score: number }[]
  abstained: boolean
  mode: 'extractive' | 'llm' | 'agentic'
  intent: string
  tool_calls?: CopilotToolCall[]   // agentic: the read-only tools the copilot called (P1 #7)
}

export interface ControlProvenance {
  control: string
  via_nist: string[]
  failed_via?: string[] // the part of via_nist that failed in this scan
  confidence: string // high | medium | low
  note: string
  sources: string[]
}
export interface ComplianceFramework {
  controls_total: number
  controls_passed: number
  controls_failed: number
  pass_rate: number
  failed_controls: string[]
  // coverage-aware: controls seen only via INFO / AccessDenied / not-run. Excluded
  // from pass_rate (passed / assessed) rather than silently counted as passed.
  controls_not_evaluated?: number
  not_evaluated_controls?: string[]
  /** derived cards from the account compliance API: the controls that passed, by name */
  passed_controls?: string[]
  // additive, crosswalk-derived only (native frameworks never carry these):
  derived?: boolean
  via?: string
  confidence_mix?: { high: number; medium: number; low: number }
  min_confidence?: 'high' | 'medium' | 'low'
  control_provenance?: Record<string, ControlProvenance>
}
export type ComplianceScorecard = Record<string, ComplianceFramework>

// The framework catalog + crosswalk reference data (GET /compliance/frameworks + crosswalk.json).
export interface ComplianceFrameworkMeta {
  id: string
  name: string
  version: string
  authority: string
  family: string // ISO | cloud | federal | payments | healthcare | privacy | general | …
  native: boolean
  near_identity: boolean
  description: string
  catalog_size: number
  sources: string[]
}
export interface CrosswalkEdge {
  nist: string
  framework: string
  targets: string[]
  confidence: string
  note: string
  sources: string[]
}
export interface CrosswalkData {
  schema: string
  spine: string
  frameworks: ComplianceFrameworkMeta[]
  crosswalk: Record<string, Record<string, { targets: string[]; confidence: string; note: string; sources?: string[] }>>
}
export interface AccountCompliance {
  account?: string
  native: ComplianceScorecard
  derived: ComplianceScorecard
  crosswalk_version: string
  min_confidence?: string | null
}

// Custom compliance-framework builder (P2 #4c). A user-authored framework = a named set of
// controls, each pointing at existing checks (check_ids) and/or saved custom controls
// (control_ids). Evaluated at read-time; never touches the frozen native/derived frameworks.
export interface CustomFrameworkControl {
  id: string
  title: string
  requirement?: string
  check_ids: string[]
  control_ids: string[]
}
export interface CustomFramework {
  id: string
  workspace_id?: string
  name: string
  description: string
  version: string
  controls: CustomFrameworkControl[]
  warnings?: string[]       // non-fatal authoring problems surfaced with the saved object
  created_by?: string
  created_at?: number
  updated_at?: number
  source?: string
}
// The scorecard reuses the ComplianceFramework shape so the existing FrameworkCard renders it.
export interface CustomFrameworkScorecard extends ComplianceFramework {
  framework_id: string
  name: string
  version: string
  failed_detail: { id: string; title: string; failing: string[] }[]
  unmapped_controls: number
  custom: boolean
}
export interface CustomFrameworkCompliance { account?: string; frameworks: CustomFrameworkScorecard[] }

// SIEM correlation lane (P2 #4d). A rule stitches several detections sharing an entity within
// a time window into one correlated case. Read-time over the detection store; display-only.
export interface CorrelationMatchClause { field: string; op: string; value?: string | string[] }
export interface CorrelationRule {
  id: string
  workspace_id?: string
  name: string
  description: string
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'
  window_seconds: number
  group_by: 'node_key' | 'node_id' | 'account' | 'source'
  min_count: number
  min_distinct_sources: number
  match: { op: 'and' | 'or'; clauses: CorrelationMatchClause[] }
  enabled: boolean
  created_by?: string
  created_at?: number
  updated_at?: number
  source?: string
}
export interface CorrelatedCaseDetection {
  id: string; source: string; type: string; title: string; band: string; last_seen_epoch: number
}
export interface CorrelatedCase {
  rule_id: string
  rule_name: string
  severity: string
  group_by: string
  entity: string
  node_kind: string | null
  detection_count: number
  distinct_sources: string[]
  sources_count: number
  first_epoch: number
  last_epoch: number
  span_seconds: number
  detections: CorrelatedCaseDetection[]
  account?: string          // present in the org roll-up
}
export interface CorrelatedCases {
  account?: string
  cases: CorrelatedCase[]
  rules_evaluated: number
  case_count: number
}

export interface GraphStats {
  nodes: number
  edges: number
  node_kinds: Record<string, number>
  edge_kinds: Record<string, number>
}

// networkx node-link graph (SecurityGraph.to_dict) — the /graph endpoint
export interface CrossAccountHop {
  src_account: string
  dst_account: string
  grantor: string
  target_role: string
  conditioned: boolean
}
export interface OrgAttackPaths {
  accounts: string[]
  cross_account_hops: CrossAccountHop[]
  paths: AttackPath[]
  /** the hub caps the list and says by how much (cnapp_service.capped) */
  paths_total?: number
  paths_truncated?: boolean
  note: string
  /** whether the estate search finished (engine/cnapp_estate coverage), and when the
   *  materialised estate was computed; absent on an older hub */
  coverage?: import('../lib/estateCoverage').EstateCoverage
  computed_at?: number
}

// ── MITRE ATT&CK / D3FEND alignment ──────────────────────────────────────────
export interface MitreFindingRef { check_id: string; severity: string; section: string; control: string }
export interface MitreTechnique {
  id: string
  name: string
  severity: string
  count: number
  confidence: string
  controls: string[]
  findings: MitreFindingRef[]
}
export interface MitreTactic { id: string; name: string; short: string }
export interface MitreMatrixColumn { tactic: MitreTactic; techniques: MitreTechnique[] }
export interface MitreGraphNode { id: string; kind: string; label: string; severity?: string; count?: number; section?: string; tech_id?: string; tactic_id?: string }
export interface MitreGraphEdge { source: string; target: string; kind: string }
export interface MitreCoverage {
  techniques: MitreTechnique[]
  matrix: MitreMatrixColumn[]
  graph: { nodes: MitreGraphNode[]; edges: MitreGraphEdge[] }
  stats: { techniques_hit: number; tactics_hit: number; findings_aligned: number }
}

export interface GNode { id: string; kind: string; [k: string]: unknown }
export interface GEdge { source: string; target: string; kind: string; [k: string]: unknown }
export interface GraphFull { directed: boolean; multigraph: boolean; nodes: GNode[]; edges: GEdge[] }

// Blast radius of a graph node (cnapp_service.get_blast_radius) — what X can reach
// (crowns/admins, forward) and what can reach X (sources, reverse), over E_PATH.
export interface BlastRow { id: string; kind: string; label: string; path: string[]; terminal: 'data' | 'admin' | null }
export interface BlastRadius {
  node: string
  exists: boolean
  kind: string | null
  label: string
  reaches: BlastRow[]
  reached_by: BlastRow[]
  internet_reachable: boolean
  max_hops: number
  counts: { crowns: number; admins: number; sources: number }
}

export interface OrgOverview {
  accounts_scanned: number
  summary: StatusCount
  /** null when no scanned account carries a score: no posture, not a perfect one (R-36) */
  org_posture_score: number | null
  /** The organisation's letter, or null with org_posture_grade_reason when withheld: the
   *  same rule as the org posture report (cnapp_service.org_grade_qualification). Absent
   *  from an older hub, which leaves the console's own letter in place. */
  org_posture_grade?: string | null
  org_posture_grade_reason?: string | null
  /** Active accounts with no completed scan (capped; the hub declares the total). */
  accounts_without_scan?: string[]
  accounts_without_scan_total?: number
  critical_attack_paths: number
  crown_jewels_at_risk: number
  accounts: { account: string; region: string; posture_score: number | null; posture_grade?: string | null; critical_paths: number }[]
  top_attack_paths: AttackPath[]
  // Declared truncation (cnapp_service.capped): the server cut these lists and says
  // by how much. Absent on an older hub -- treat undefined as "not declared",
  // never as "nothing dropped". See lib/cap.serverCapNote.
  top_attack_paths_total?: number
  top_attack_paths_truncated?: boolean
  top_choke_points: ChokePoint[]
  top_choke_points_total?: number
  top_choke_points_truncated?: boolean
  /** why org_posture_score is null; null when there is a score. Absent on an older hub. */
  org_posture_reason?: string | null
}

/** What a scan did NOT establish. `complete` is false if anything was refused,
 *  withheld or skipped — a posture grade beside an incomplete coverage record is a
 *  grade whose denominator the reader does not know. */
export interface Coverage {
  complete: boolean
  scanned_regions: string[]
  unscanned_regions: string[]
  /** check_id -> why it was NOT EVALUATED. Deliberately distinct from a PASS. */
  not_evaluated: Record<string, string>
  missing_actions: string[]
  enumerated: string[]
  not_enumerable: Record<string, string>
}

/** One IAM action the scanner would like, what it buys, and what declining costs. */
export interface LedgerRow {
  action: string
  why: string
  enables: string[]
  forfeited_if_declined: string[]
}

export interface PermissionLedger {
  evaluable: string[]
  blocked: Record<string, string[]>
  free: string[]
  missing_actions: string[]
  annotated_policy: LedgerRow[]
}

export interface AccountSummary {
  account: string
  region: string
  posture_score: number
  /** null when the hub WITHHELD the letter (coverage under the floor): see posture_coverage */
  posture_grade: string | null
  summary: StatusCount
  severity_counts: Record<Severity, number>
  compliance_scorecard: ComplianceScorecard
  graph: GraphStats | null
  attack_paths: AttackPath[]
  attack_paths_total?: number
  attack_paths_truncated?: boolean
  /** the scan's own list was cut by the engine: attack_paths_total is a lower bound */
  attack_paths_partial?: boolean
  caveats?: string[]
  choke_points: ChokePoint[]
  choke_points_total?: number
  choke_points_truncated?: boolean
  coverage?: Coverage | null
  permission_ledger?: PermissionLedger | null
  /** The engine's qualification of the posture (aws_riskscore.QualifiedPosture.to_dict).
   *  Absent on an older hub and on the hand-written AWS sample fixtures. */
  posture_coverage?: PostureCoverage | null
}

/** Why a posture grade is provisional or withheld (R-37). */
export interface PostureCoverage {
  posture_score: number
  posture_grade: string | null
  posture_grade_provisional: boolean
  posture_grade_withheld: boolean
  checks_evaluated: number
  checks_not_evaluated: number
  coverage_pct: number
  unassessed_penalty: number
  unassessed_penalty_is_lower_bound: boolean
  unassessed_unknown_severity: number
  worst_case_score: number
  caveat: string
}

export interface Account {
  account_id: string
  alias: string
  org_id: string | null
  onboarding_method: string
  onboarding_status: string // pending | active | denied | disabled
  health: string // healthy | degraded | unauthorized | validating | unknown
  health_detail: string | null
  last_scan_at: number | null
  first_seen_at: number | null
  updated_at: number | null
  role_arn: string | null
  enabled_regions: string[]
  external_id_configured: boolean
  scan_schedule?: string | null   // off | hourly | daily | weekly | interval:<seconds>
  posture_score?: number | null
  posture_grade?: string | null
}

export interface Finding {
  status: string
  check_id: string
  section: string
  resource: string
  message: string
  severity: string
  compliance: Record<string, string>
  remediation_cmd: string
}

// ── onboarding / validation (write flow) ─────────────────────────────────────
export interface OnboardRequest { account_id: string; region?: string; method?: string; alias?: string }
export interface OnboardResult {
  account_id: string
  role_name: string
  external_id_ref: string
  reused: boolean
  cfn_launch_url: string
  cli: string
  external_id?: string // plaintext, shown once (sample synthesizes; live embeds it in the URL)
  partition?: string   // the AWS partition the account was onboarded into (aws | aws-us-gov | aws-cn)
}
export interface ValidationCheck { name: string; ok: boolean; detail?: string }
export interface ValidationResult {
  expected_account_id: string
  observed_account_id: string | null
  role_arn: string
  region: string
  org_mode: boolean
  health: string // validating | healthy | degraded | unauthorized
  ok: boolean
  summary: string
  next_revalidation_epoch: number | null
  org_account_count: number | null
  checks: ValidationCheck[]
}

// ── connector framework (Settings) — masked shapes; a secret is NEVER returned ──
// Mirrors store/aws_state.CONNECTOR_TYPES (tests/test_console_connector_types.py holds them equal).
export type ConnectorType =
  | 'jira' | 'slack' | 'pagerduty' | 'splunk' | 'webhook' | 'sdp'
  | 'servicenow' | 'freshservice' | 'connectwise' | 'github' | 'teams' | 'email'
  | 'syslog' | 'qradar' | 'sentinel' | 'sumologic' | 'elastic'
  | 'sonarqube' | 'snyk' | 'semgrep'

// ── inbound code-scanner pull (POST /connectors/{id}/pull, P1.9) ──
export interface PullBindingResult {
  connector_id: string
  account: string
  project: string
  mode: 'full' | 'delta'
  status: 'complete' | 'partial' | 'failed'
  gap: string | null
  pages: number
  items: number
  imported: number
  resolved: number
  counts: Record<string, number>
}
export interface PullSummary {
  connectors: number
  bindings: number
  complete: number
  partial: number
  failed: number
  not_due: number
  imported: number
  resolved: number
  results: PullBindingResult[]
}

// ── ticket status read-back (GET /accounts/{id}/tickets) — annotates, never resolves ──
export type TicketState = 'open' | 'in_progress' | 'resolved' | 'closed' | 'unknown'
export interface TicketRow {
  connector_id: string
  connector_name: string
  connector_type: ConnectorType
  check_id: string | null
  external_ref: string
  state: TicketState
  raw_status: string | null
  synced_at: number
  error: string | null
  // true: in the latest scan's catalog. false: the scan evaluated the check and it
  // passed. null: no scan established it (finding_reason says why), which is neither.
  finding_present: boolean | null
  finding_reason?: string
  discrepancy: 'ticket_closed_finding_open' | 'finding_resolved_ticket_open' | null
}
// Scheduled report delivery (hub/cnapp_report_schedule.ReportSchedule.view()).
export interface ReportSchedule {
  schedule_id: string
  workspace_id: string
  name: string
  template: string
  fmt: 'pdf' | 'docx'
  account_id: string | null      // null: the organisation report
  connector_id: string
  cadence: 'daily' | 'weekly' | 'monthly'
  enabled: boolean
  last_window: string | null
  last_status: 'sending' | 'sent' | 'failed' | 'skipped' | null
  last_detail: string | null
  last_sent_at: number | null
  created_by: string | null
  created_at: number
  updated_at: number
}

export interface AccountTickets {
  account: string
  scanned: boolean
  tickets: TicketRow[]
  discrepancies: number
}

// The masked connector (cnapp_connectors.ConnectorStore._mask_connector): the API
// exposes `secret_configured` (bool), never the secret ref or value.
export interface Connector {
  connector_id: string
  type: ConnectorType
  name: string
  enabled: boolean
  config: Record<string, unknown>
  secret_configured: boolean
  created_by: string | null
  last_test_at: number | null
  last_test_status: string | null // ok | failed
  last_test_detail: string | null
  created_at: number
  updated_at: number
}

export interface ConnectorRule {
  id: number
  connector_id: string
  name: string
  enabled: boolean
  priority: number
  min_severity: string
  severities: string[]
  sections: string[]
  check_globs: string[]
  not_check_globs: string[]
  account_globs: string[]
  on_attack_path: boolean | null
  statuses: string[]
  frameworks: string[]
  controls: string[]
  min_count: number
  min_distinct: number
  dedup_mode: string // notify_once | renotify
  throttle_seconds: number
  renotify_on_escalation: boolean
  notify_on_resolve: boolean
  stop_on_match: boolean
  connector_ids: string[]
  tags: string[]
  message_template: string | null
  severity_override: string | null
  created_by?: string
}

export interface TestResult {
  ok: boolean
  http_status: number
  detail: string
  error: string | null
  external_ref: string | null
}

export interface Delivery {
  id: number
  connector_id: string
  dedup_key: string
  rule_id: number | null
  account: string
  check_id: string | null
  state: string // open | resolved
  kind: string | null
  status: string // pending | sent | failed | skipped
  http_status: number | null
  error: string | null
  external_ref: string | null
  created_at: number
  sent_at: number | null
}

export interface PreviewHit {
  connector_id: string
  connector_name: string
  rule_id: number
  check_id: string
  account: string
  severity: string
}

// ── continuous scheduling + drift (CTEM) ─────────────────────────────────────
export interface TrendRow {
  scan_id: string
  ts_epoch: number
  ts_iso: string
  posture_score: number
  grade: string
  crit: number
  high: number
  med: number
  low: number
  total_open: number
  new_count: number
  resolved_count: number
  reopened_count: number
  suppressed_count: number
  delta: number | null
  /** the region partition the scan was filed under: "all" for a sweep of every region */
  region?: string
}
// Projects — LBI/MBI/HBI business-impact groupings (GET /projects, /projects/{id})
export interface Project {
  id: string
  name: string
  tier: string // HBI | MBI | LBI | ''
  match: { accounts?: string[]; resource_globs?: string[] }
  severity_counts: Record<string, number>
  finding_count: number
}
export interface ProjectDetail extends Project { findings: FindingCatalogEntry[] }

// Runtime (EDR/CWPP) sensor coverage — GET /accounts/{id}/edr/coverage. Which workloads have a
// runtime sensor, and the UNMONITORED ones ranked by attack-path exposure (the coverage gap).
export interface CoverageCount { monitored: number; total: number; pct: number | null }
export interface CoverageGap {
  node_id: string
  kind: string
  label: string
  reachable_from_internet: boolean
  reaches_crown: boolean
  exposure_rank: number   // 3 exposed & crown-bound · 2 crown-bound · 1 exposed · 0 isolated
}
export interface EdrCoverage {
  overall: CoverageCount
  per_kind: Record<string, CoverageCount>
  gaps: CoverageGap[]
  monitored?: string[]    // node ids a sensor covers (sample-mode: stamps runtime_monitored)
}
export interface OrgEdrCoverage {
  overall: CoverageCount
  accounts: (CoverageCount & { account: string; gap_count: number })[]
}
// A runtime detection/incident row (cnapp_service.list_incidents / list_detections).
export interface RuntimeIncident {
  account?: string
  detection_id: string
  source: string          // crowdstrike | falco | guardduty-runtime | ocsf | guardduty | ...
  type: string
  title: string
  node_id: string | null
  node_kind: string | null
  mapping_status: string
  severity: number | null
  band: string | null
  on_attack_path: boolean
  reaches_crown: boolean
  hits_crown: boolean
  reachable_from_internet: boolean
  incident: boolean
  priority_score: number
  priority_band: string | null
  driving_path: string | null
  first_seen_epoch: number | null
  // CDR parity enrichment (aws_cdr_incident). The list carries category + attack;
  // the full timeline + containment arrive on the incident-detail read (baked into
  // the sample fixture, fetched from the hub in live mode).
  category?: string
  category_label?: string
  attack?: IncidentAttack[]
  timeline?: IncidentTimeline
  containment?: ContainmentRunbook
}

export interface IncidentAttack {
  technique_id: string
  technique_name: string
  tactic_id: string | null
  tactic_name: string | null
}
export interface TimelineHop { node: string; label: string }
export interface TimelineActivity {
  event_id?: string | null
  time?: string | null
  event_name?: string | null
  event_source?: string | null
  actor?: string | null
  source_ip?: string | null
  error_code?: string | null
  anomaly_signals?: string[]
}
export interface IncidentTimeline {
  path: TimelineHop[]
  detection: { time: string | number | null; title: string; source: string; band: string; node: string | null; node_label: string }
  activity: TimelineActivity[]
  findings: string[]
  reaches_crown: boolean
  from_internet: boolean
}
export interface RunbookStep { action: string; detail: string; cli: string | null }
export interface RunbookPhase { phase: string; goal: string; steps: RunbookStep[] }
export interface ContainmentRunbook {
  category: string
  node: string | null
  node_kind: string
  phases: RunbookPhase[]
  note: string
}
export interface IncidentDetail extends RuntimeIncident {
  category: string
  category_label: string
  attack: IncidentAttack[]
  timeline: IncidentTimeline
  containment: ContainmentRunbook
}

// DSPM — sensitive-data inventory (GET /accounts/{id}/data/inventory). Each crown-jewel data
// store with its normalized classification, exposure, and who can read it.
export interface DataStore {
  node_id: string
  kind: string
  label: string
  data_types: string[]      // PII | PCI | PHI | FINANCIAL | SECRET | AI
  sensitivity_tier: string  // restricted | confidential | internal | ''
  classifier: string        // macie-auto | tag | secret | unclassified | content-sample
  public: boolean
  // true | false | null. null: the scan's record does not state it, and encrypted_reason says so.
  // Never read null as "unencrypted" (review 2026-11-22, C-18).
  encrypted: boolean | null
  encrypted_reason?: string | null
  reachable_from_internet: boolean
  reader_count: number
  exposure_rank: number
  /** false when the scan recorded nothing about encryption: `encrypted` is then not a
   *  finding. Absent on a hub from before the field existed. */
  encryption_known?: boolean
  /** false when the scan recorded nothing about public access */
  public_known?: boolean
  /** why the scan calls it sensitive: macie | tag | secret | ai-data; null on an older scan */
  crown_basis?: string | null
  crown_tag?: string | null
  sensitivity_score?: number | null
  /** what Macie's classification findings report it holds */
  data_categories?: string[]
  /** read | partial | not_read: whether those findings could be read */
  macie_findings?: string | null
  // deep-content DSPM overlay (opt-in sampler): present only on content-sampled stores
  content_confirmed?: boolean
  content?: DataContentClassification
}
// one datastore's deep-content classification (the sampler read bytes, classified LOCALLY,
// pushed only this result — data classes + counts + a REDACTED example, never raw content).
export interface DataContentHit {
  data_class: string        // us-ssn | credit-card | email | aws-access-key | ...
  data_type: string | null  // PII | PCI | PHI | FINANCIAL | SECRET
  count: number
  example: string | null    // redacted token (last 4 / masked local-part), never the raw value
}
export interface DataContentClassification {
  sampled: number
  confidence: string        // none | medium | high
  data_types: string[]
  hits: DataContentHit[]
}
export interface DataInventory {
  total: number
  exposed: number
  unencrypted: number
  encryption_unknown?: number  // stores whose encryption is not established (encrypted: null)
  by_type: Record<string, number>
  by_tier: Record<string, number>
  stores: DataStore[]
  classification_gaps: DataStore[]
  content_sampled?: number  // how many stores carry a deep-content overlay (opt-in)
}
export interface OrgDataInventory {
  overall: { total: number; exposed: number; unencrypted: number; encryption_unknown?: number }
  by_type: Record<string, number>
  accounts: { account: string; total: number; exposed: number; unencrypted: number; encryption_unknown?: number; gap_count: number }[]
}

// CIEM — effective-permissions + right-sizing. One schema, two bases: 'statements'
// (sample / deep IAM-policy analysis — carries the effective action set, wildcard
// detection, unused services and a generated least-privilege policy) and 'graph'
// (live read over the stored graph — escalation / crown-read / assume signals, no
// raw policy, so the action-level fields are empty and rightsize.policy is null).
export interface CiemFinding { id: string; severity: string; title: string; detail: string }
export interface CiemRightsize {
  removable_services: string[]
  keep_services: string[]
  reduction_pct: number
  basis: 'usage' | 'de-wildcard' | 'graph'
  policy: unknown | null          // IAM policy JSON (statements basis) or null (graph basis)
  advice?: string                 // graph basis: the recommended action in words
}
export interface CiemPrincipal {
  arn: string
  name: string
  kind: 'IAMRole' | 'IAMUser'
  account: string
  admin: boolean
  privesc: boolean
  privesc_conditioned: boolean
  granted_services: string[]
  effective_services: string[]
  wildcard_services: string[]
  reach: string[]
  used_services: string[] | null
  unused_services: string[] | null
  over_privilege: CiemFinding[]
  risk_score: number
  rightsize: CiemRightsize
  basis: 'statements' | 'graph'
  signals?: { crown_reads: number; assumable: number; privesc_rules: string[] }
}
export interface CiemView {
  principals: CiemPrincipal[]
  counts: { principals: number; admin: number; privesc: number; wildcard: number; with_unused: number }
  basis: 'statements' | 'graph'
}
export interface OrgCiemView extends OrgAccountCoverage {
  // accounts whose stored scan carries no resource graph: no principal could be read
  accounts_without_graph?: string[]
  accounts_without_graph_total?: number
  principals: CiemPrincipal[]
  accounts: { account: string; principals: number; admin: number; privesc: number; wildcard: number; with_unused: number }[]
  counts: { principals: number; privesc: number; over_privileged: number }
  basis: 'statements' | 'graph'
}

// Closed-loop code-to-cloud remediation — a cloud finding mapped back to the IaC
// that provisioned the resource, with a synthesized source diff and a ready-to-open
// pull request. deliverable=true means a real diff was produced; otherwise `reason`
// says why (no repo connected, resource unmatched, or an advisory-only control).
export interface CodeProvenance {
  repo: string
  ref: string
  resource: string
  file: string
  line: number
  iac_kind: string
  resource_type: string
  logical_id: string
  confidence: 'high' | 'medium' | 'low'
  evidence: string
}
export interface CodePatch {
  path: string
  language: string
  diff: string
  applied: boolean
  reason: string
}
export interface CodePr {
  branch: string
  base: string
  title: string
  body: string
  labels: string[]
}
export interface CodeRemediationProposal {
  proposal_id: string
  check_id: string
  section: string
  severity: string
  resource: string
  fix_key: string
  title: string
  deliverable: boolean
  reason: string
  provenance: CodeProvenance | null
  patch: CodePatch | null
  pr: CodePr | null
}
export interface CodeRemediationView {
  proposals: CodeRemediationProposal[]
  counts: { findings: number; deliverable: number; unmatched: number; advisory: number }
  repo: string
  ref: string
  iac_connected: boolean
  vcs_opener_wired: boolean
  /** The scope view's head (GET /scopes/{uid}/code-remediations): absent on the AWS
   *  account route. `scanned: false` is a scope no scan has reached, never a clean one. */
  scope_uid?: string
  provider?: string
  scanned?: boolean
  /** IaC files the connected source holds that could not be parsed, so were not searched. */
  unparsed_files?: string[]
}

// Controls — saved-WQL-query-as-Control (GET /controls). A config-driven saved query that
// overlays a display-only WARN finding when it matches; the roll-up says how many nodes it
// matches across active accounts (status WARN when >0, else PASS — the control is satisfied).
export interface ControlRow {
  id: string
  name: string
  severity: string
  section: string
  description: string
  query: unknown
  match_count: number
  accounts_matched: string[]
  status: 'WARN' | 'PASS'
}

// Policies — policy-as-code custom rules (GET /policies). A rule combines a graph (WQL) and/or a
// finding-catalog (compliance-as-code) condition; a firing rule overlays a display-only WARN
// POLICY-xx finding. The roll-up says how many items it matches (status WARN when >0, else PASS).
export interface PolicyRow {
  id: string
  name: string
  severity: string
  section: string
  pack: string
  description: string
  match: unknown
  match_count: number
  accounts_matched: string[]
  status: 'WARN' | 'PASS'
}

// Mean-time-to-remediate (aws_state.mttr / GET /accounts/{id}/mttr)
export interface MttrStat {
  resolved_count: number
  mean_seconds: number | null
  median_seconds: number | null
  by_severity?: Record<string, { count: number; mean_seconds: number; median_seconds: number | null }>
  open_over_sla?: number
  sla_days?: number
}

export interface DigestFinding { check_id: string; severity: string; resource: string; on_attack_path: boolean }
export interface DriftDigest {
  account: string
  scan_id: string
  ts_epoch: number
  ts_iso: string
  window_id: string
  posture_score: number | null
  posture_grade: string | null
  posture_delta: number | null
  counts: { new: number; resolved: number; reopened: number; mutated: number; still_open: number; suppressed: number }
  sev_delta: Record<string, number>
  material_change: boolean
  newly_exposed: DigestFinding[]
  newly_on_path: DigestFinding[]
  resolved_wins: DigestFinding[]
  reopened: DigestFinding[]
  sla: { open_over_sla: number | null; sla_days: number | null }
  mttr_days_mean: number | null
  compliance_delta: { framework: string; pass_rate_delta: number; newly_failed_controls: string[] }[] | null
  headline: string
  link: string
}
export interface DigestDelivery {
  id: number
  connector_id: string
  account: string
  scan_id: string
  window_id: string
  new_count: number
  resolved_count: number
  reopened_count: number
  posture_delta: number | null
  material: number
  status: string
  http_status: number | null
  error: string | null
  external_ref: string | null
  created_at: number
  sent_at: number | null
}

/** One affected resource of a finding and what the scan saw on it. */
export interface FindingEvidence {
  /** '' for an account-level result, which names no resource */
  resource: string
  status: string
  message: string
  /** further results on this resource whose message is not carried */
  more?: number
}

// A deduped, enriched entry from _build_finding_catalog (one per distinct FAIL/WARN check).
export interface FindingCatalogEntry {
  check_id: string
  section: string
  severity: string
  status: string
  compliance: Record<string, string>
  remediation_cmd: string
  risk: string
  impact: string
  steps: string[]
  affected: string[]
  // What the scan found on each affected resource (cnapp_finding.evidence_by_check):
  // one row per resource, for the same 25 `affected` lists. Optional: an entry stored
  // before the catalog carried it, and the synthetic overlay entries, have none.
  evidence?: FindingEvidence[]
  count: number
  distinct: number
  account?: string
  // Declared truncation on `affected` (mirrors cnapp_service.capped and
  // aws_policy.policy_finding). Optional: not every producer declares yet.
  affected_total?: number
  affected_truncated?: boolean
  // On the v2 scope routes only (/scopes/{uid}/catalog): which cloud and which scope
  // the entry belongs to. An AWS v1 payload never carries them (decision #7).
  provider?: string
  scope_uid?: string
}

// ── every cloud's scopes: the hub's /scopes views (console v1) ───────────────
/** One row of GET /scopes: a stored scope, or an AWS account projected as one. */
export interface ScopeRow {
  scope_uid: string
  provider: string
  kind: string
  native_id: string
  parent_uid: string | null
  connection_id: string | null
  display_name: string
  lifecycle: string
  billable: boolean
  status: string | null       // the connection's status; an account's onboarding status
  first_seen_at?: number
  updated_at?: number
}
/** Every scope view begins with this. `scanned: false` is a state the screen shows:
 *  a scope no scan has reached is neither a 404 nor an empty estate. */
export interface ScopeHead { scope_uid: string; provider: string; scanned: boolean }
export type ScopeSummary = (ScopeHead & { scanned: true } & AccountSummary) | (ScopeHead & { scanned: false })
export type ScopeCatalog = ScopeHead & { findings: FindingCatalogEntry[] }
// caveats: what the scan's ranked lists could not cover (a search cut short by its budget,
// pairs kept to their highest-ranked routes, a list capped). Present only when there is
// one; a list WITH a caveat is not the whole picture (engine/cnapp_estate.ranked_caveat).
export type ScopePaths = ScopeHead & { attack_paths: AttackPath[]; choke_points: ChokePoint[]; caveats?: string[] }
export type ScopeGraph = ScopeHead & { graph: GraphFull | null }
/** GET /org/clouds: posture by cloud. A cloud nobody scanned has `posture_score: null`. */
export interface CloudScopeRow {
  scope_uid: string
  kind: string
  display_name: string
  parent_uid: string | null
  status: string | null
  scanned: boolean
  covered: boolean            // scanned itself, or under a scanned root
  posture_score: number | null
  posture_grade: string | null
  critical_paths: number
}
export interface CloudRollup {
  provider: string
  scopes: number
  scanned: number
  covered: number
  summary: StatusCount
  severity_counts: Record<Severity, number>
  attack_paths: number
  critical_attack_paths: number
  /** scopes whose stored path list the engine cut: the counts are lower bounds */
  attack_paths_partial_scopes?: number
  coverage_incomplete: number
  /** scopes scanned on their own whose ancestor's scan is also stored: listed, but
   *  their findings, paths and score are not added to the totals again */
  nested_scans_not_summed?: number
  posture_score: number | null
  crown_jewels_at_risk: number
  scopes_by_posture: CloudScopeRow[]
  scopes_by_posture_total: number
  scopes_by_posture_truncated: boolean
}
export interface Clouds { providers: CloudRollup[]; computed_at: number }

// ── external-vuln ingest plane (SARIF/CycloneDX/SPDX) ────────────────────────
export interface SastFinding {
  account?: string
  node_id: string
  node_kind: string
  weakness_id: string
  rule_id: string
  rule_name: string
  message: string
  severity: string
  cvss_base: number | null
  cwe: string | null
  location: string
  start_line: number | null
  source_tool: string
  sources: string[]
  suppressed: boolean
  reachable_from_internet: boolean
  on_attack_path: boolean
  reaches_crown: boolean
  // code reachability: true = the tool proved the vulnerable code is invoked (SARIF
  // data-flow); false = a call-graph proved it is NOT; null/undefined = unknown.
  code_reachable?: boolean | null
  priority_score: number
  priority_band: string
  mapping_status: string
  first_ingested_epoch: number
  last_seen_epoch: number
  doc_id: string
}

export interface IngestedVuln {
  account?: string
  node_id: string
  node_kind: string
  cve: string
  package: string
  installed_version: string
  fixed_version: string | null
  severity: string
  cvss_base: number | null
  epss: number | null
  kev: boolean
  exploit_available: string | null
  sources: string[]
  suppressed: boolean
  reachable_from_internet: boolean
  on_attack_path: boolean
  reaches_crown: boolean
  terminal_kinds: string[]
  priority_score: number
  priority_band: string
  driving_path: string | null
  mapping_status: string
  first_ingested_epoch: number
  last_seen_epoch: number
  doc_id: string
  threat_intel?: CveThreatIntel | null   // read-time overlay (P1 #6)
  ti_actively_exploited?: boolean
  code_to_cloud?: CodeToCloud | null     // read-time fusion of resource + code reachability
}

// The fused code-to-cloud reachability verdict (engine/aws_reachability.code_to_cloud_verdict).
export interface CodeToCloud {
  rank: number                           // 0..5, higher = more urgent
  tier: string                           // proven-code-to-cloud | internet-to-crown | ...
  label: string
  code: 'invoked' | 'not-invoked' | 'unknown'
  reachable: boolean
  chain: string[]                        // proven hops: internet / resource / code
}

// ── vuln signature-DB (OSV/EPSS/KEV) freshness + the opt-in "update signatures" refresh ──
export interface VulnDbSource {
  name: string            // 'osv' | 'epss' | 'kev' | 'osv:<ecosystem>'
  ok: boolean
  detail: string
  bytes: number
}

// One logical feed in the signature-DB catalogue (CISA KEV, FIRST EPSS, OSV): static
// metadata merged with runtime counts/freshness/provenance from the live or persisted bundle.
export interface VulnDbFeed {
  key: string             // 'kev' | 'epss' | 'osv'
  name: string
  provider: string
  description: string
  licence: string
  group: string           // catalogue section header, e.g. "Cross-cutting (exploitation & scoring)"
  record_count: number
  fetched_at_epoch: number | null
  provenance: string      // 'live' | 'persisted' | 'unavailable'
  ok: boolean
  detail: string
}

export interface VulnDbStatus {
  enabled: boolean        // false unless CNAPP_VULNDB_LIVE_FETCH=1 on the hub
  refreshing: boolean
  has_signatures: boolean
  last_error: string | null
  persist_path?: string | null
  signed?: boolean
  fetched_at_epoch: number | null
  record_count: number
  epss_count: number
  kev_count: number
  feed_sha256: string | null
  any_source_failed: boolean
  sources: VulnDbSource[]
  triggered_by: string
  feeds: VulnDbFeed[]
  // what the hub did with CNAPP_VULN_DB; null or absent when the setting is not set
  offline_bundle?: VulnDbOfflineBundle | null
}

export interface VulnDbOfflineBundle {
  path: string
  loaded: boolean
  signed: boolean
  error: string | null
  // why the file was not read at all (live fetch is on), else null
  ignored: string | null
  sha256?: string | null
}

export interface IngestDoc {
  doc_id: string
  account: string
  source_format: string
  source_tool: string | null
  target_resource: string | null
  resolved_node: string | null
  finding_count: number
  status: string
  error: string | null
  ingested_epoch: number
}

export interface IngestResult {
  doc_id: string
  resolved_node: string
  node_kind: string
  mapping_status: string
  lane: string
  finding_count: number
  notes: string[]
  newly_reachable_kev: { cve: string; node_id: string; kev: boolean }[]
  top: IngestedVuln[]
}

// ── supply chain (SBOM diff · license · VEX) ──────────────────────────────────
export interface SbomSubject {
  subject_key: string
  snapshots: number
  latest_epoch: number
}

// ── DSPM sharing exposure: cross-account + public sensitive-data access ──
export interface SharingStore {
  node_id: string
  kind: string
  label: string
  data_types: string[]
  sensitivity_tier: string
  shared_public: boolean
  shared_cross_account: boolean
  foreign_accounts: string[]
  reader_scopes: { public: number; 'cross-account': number; 'same-account': number }
  reachable_from_internet: boolean
  exposure_rank: number
  account?: string
}

export interface DataFlow {
  from_account: string
  from_principal: string
  store: string
  label: string
  data_types: string[]
  account?: string
}

export interface DataSharing {
  stores: SharingStore[]
  flows: DataFlow[]
  accounts?: { account: string }[]
  totals: {
    sensitive_stores: number
    shared_public: number
    shared_cross_account: number
    foreign_accounts: number
    foreign_account_ids: string[]
    cross_account_flows: number
  }
}

// ── DSPM data-movement lineage: sensitive data moving between stores/accounts ──
export interface DataMovementFlow {
  src: string
  src_label: string
  src_kind: string
  dst: string
  dst_label: string
  dst_kind: string
  via: string                    // s3-replication | firehose | rds-export | dynamodb-stream
  cross_account: boolean
  dst_account: string | null
  sensitive: boolean
  account?: string
}

export interface DataMovement {
  flows: DataMovementFlow[]
  totals: {
    flows: number
    sensitive_flows: number
    cross_account_flows: number
    sensitive_cross_account: number
    by_via: Record<string, number>
  }
}

// ── estate-wide SBOM detection coverage (Supply Chain → Detected / Estate tab) ──
export interface SbomServiceCoverage {
  service: string
  category: 'workload' | 'managed' | 'ingested'
  resources: number | ''        // '' for the ingested bucket (not tied to a scanned kind)
  with_sbom: number
  components: number
  status: 'covered' | 'partial' | 'none' | 'managed' | 'ingested'
}

export interface SbomEstate {
  services: SbomServiceCoverage[]
  managed_gaps: { service: string; resources: number }[]
  totals: {
    sbom_subjects: number
    components: number
    workloads_total: number
    workloads_with_sbom: number
    managed_resources: number
    coverage_pct: number | null
  }
  // GET /org/sbom/estate only: the active accounts the figures are summed over, and the
  // ones with no stored scan, which add no workload to them (the list is cut at 50 by
  // the hub, which declares the cut). Absent on the account view and on an older hub.
  accounts_total?: number
  accounts_without_scan?: string[]
  accounts_without_scan_total?: number
  accounts_without_scan_truncated?: boolean
}

// GET /accounts/{id}/sbom/components: the component list with its cut declared.
// `components_total` is a count over every component, not the length of the list.
export interface SbomComponentsView {
  components: SbomComponent[]
  components_total?: number
  components_truncated?: boolean
}

// A /scopes/{uid}/... list answer: the rows under a head that says whether a scan has
// reached the scope. `scanned: false` with no rows is "not looked at", never "none".
export interface ScopeItems<T> {
  scanned: boolean
  items: T[]
  scope_uid?: string
  provider?: string
}

export interface SbomSnapshot {
  snapshot_id: string
  account: string
  node_id: string
  subject_key: string
  source_format: string
  source_tool: string | null
  component_count: number
  ingested_epoch: number
}

export interface SbomComponent {
  snapshot_id: string
  purl_identity: string
  name: string | null
  version: string | null
  ecosystem: string | null
  origin: string | null
  purl: string | null
  license_raw: string | null
  license_spdx: string | null
  license_category: string | null
}

// ── one stored SBOM as a document (GET /accounts/{id}/sbom/document) ──────────
// What the source document states, kept by engine/cnapp_cyclonedx.py. A key that is absent
// was not stated; `detail: null` means nothing beyond the base columns is held.
export interface SbomComponentDetail {
  type?: string
  bom_ref?: string
  group?: string
  supplier?: string
  publisher?: string
  description?: string
  description_truncated?: boolean
  scope?: string
  cpe?: string
  copyright?: string
  hashes?: { alg: string; content: string }[]
  licenses?: { id?: string; name?: string; expression?: string }[]
  /** values the document carried that were malformed and not kept, by field */
  dropped?: Record<string, number>
}

export interface SbomComponentRow extends SbomComponent { detail: SbomComponentDetail | null }

export interface SbomDocumentMeta {
  spec_version?: string
  serial_number?: string
  bom_version?: number
  timestamp?: string
  tools?: { name: string; version?: string; vendor?: string }[]
  subject?: { type?: string; name?: string; version?: string; purl?: string; bom_ref?: string }
  lifecycles?: string[]
  /** lifecycle items in a form the CycloneDX schema does not allow: left out, and counted */
  lifecycles_dropped?: number
}

export interface SbomDocument {
  snapshot: SbomSnapshot
  /** null: the source stated nothing about itself, or the snapshot predates the record */
  meta: SbomDocumentMeta | null
  coverage: {
    components: number
    fields: { field: string; with: number; without: number }[]
    types: Record<string, number>
    type_not_stated: number
  }
  license_categories: Record<string, number>
  ecosystems: Record<string, number>
  /** null: the source declared no dependency graph (not the same as an empty one) */
  dependencies: { entries: number; edges: number } | null
  cve_count: number
  vulnerabilities: { cve: string; purl_identity: string; fixed_version: string | null; vex_status: string | null }[]
  vulnerabilities_total: number
  vulnerabilities_truncated: boolean
  components: SbomComponentRow[]
  components_total: number
  components_truncated: boolean
}

export interface ComponentDelta {
  purl_identity: string
  name: string
  change: 'added' | 'removed' | 'version_changed' | 'license_changed'
  from_version: string | null
  to_version: string | null
  from_license: string | null
  to_license: string | null
}

export interface SbomDiffData {
  account: string
  subject_key: string
  from_snapshot: string
  to_snapshot: string
  from_epoch: number
  to_epoch: number
  added: ComponentDelta[]
  removed: ComponentDelta[]
  changed: ComponentDelta[]
  cve_delta: { new: string[]; fixed: string[] }
}

export interface LicenseFinding {
  purl_identity: string
  name: string
  version: string | null
  purl: string | null
  license_spdx: string
  license_category: string
  verdict: 'deny' | 'review'
  check_id: 'LIC-DENY' | 'LIC-REVIEW'
  severity: string
  compliance: Record<string, string>
}

export interface VexStatementRow {
  account: string
  node_id: string
  cve: string
  purl_identity: string
  status: 'not_affected' | 'affected' | 'fixed' | 'under_investigation'
  justification: string | null
  vex_format: string
  doc_id: string
  first_seen_epoch: number
  last_seen_epoch: number
}

// ── Slice-5: agentless ECR registry views ──────────────────────────────────
export interface RegistryImage {
  node_id: string
  repository: string
  image_uri: string
  digest: string
  subject_key: string
  deployed: boolean
  scan_sources: string[]
  vuln_count: number
  critical: number
  high: number
}

export interface RegistryRepo {
  repository: string
  image_uri: string
  images: number
  deployed: number
  critical: number
  high: number
  vuln_count: number
  findings: { check_id: string; status: string; severity?: string; message?: string }[]
}

// ── Batch 6: non-AWS registry connectors (GHCR/Docker Hub/Harbor/ACR) ───────
export interface RegistryConnectorRow {
  connector_id: string
  type: string
  host: string
  name: string
  enabled: boolean
  auth: string
  username?: string | null
  secret_configured: boolean
  images: string[]
  repositories: string[]
  newest_n: number
  max_image_bytes?: number | null
  // P0.7: discovery, routing layout and the realm pin are configuration, shown as such.
  discover?: boolean
  layout?: string | null
  // A connector the configuration REJECTED is listed disabled with its reason, rather
  // than vanishing from the screen.
  config_error?: string
  // v57: where it is managed (the hub's CNAPP_REGISTRIES, or the console), what it is for,
  // and how often the worker scans it (0: only when asked).
  source?: 'hub-config' | 'console'
  description?: string
  labels?: string[]
  jfrog_cloud?: { instance: string } | null
  scan_interval_hours?: number
  patterns?: RegistryPatterns
  config?: { layout?: string; repo_key?: string; repo_name?: string; realm_hosts?: string[] }
  max_repositories?: number
  updated_by?: string
  updated_at?: number
  last_scan: {
    scanned_epoch: number
    // completed only when nothing fell short; incomplete: a part could not be read or an
    // image could not be scanned; failed: nothing could be scanned
    status?: 'completed' | 'incomplete' | 'failed'
    trigger?: 'manual' | 'scheduled'
    images: number
    ok: number
    critical: number
    high: number
    notes: string[]
    gaps?: number          // enumeration shortfalls: an empty result with a gap is "could not look"
    // scanned images whose packages were matched short or not at all (no signatures
    // loaded, or the engine skipped part of the inventory); absent on an older hub
    unmatched?: number
    // `notes` is cut at 20 by the hub, which declares the cut
    notes_total?: number
    notes_truncated?: boolean
    running?: number       // images a pod in a scanned cluster runs (digest match)
  } | null
}

// A pattern: a string is a regular expression; {wildcard} is a wildcard (* and ?, never ':').
export type RegistryPattern = string | { wildcard: string }
export interface RegistryPatterns {
  include?: { repositories?: RegistryPattern[]; tags?: RegistryPattern[] }
  exclude?: { repositories?: RegistryPattern[]; tags?: RegistryPattern[] }
}

// What the console sends to POST /registries and PUT /registries/{id}. `secret` is typed
// once; the hub keeps only its reference and never returns it.
export interface RegistryRequest {
  name?: string
  type?: string
  host?: string
  jfrog_cloud?: { instance: string }
  enabled?: boolean
  auth?: 'anonymous' | 'basic' | 'token'
  username?: string | null
  secret?: string
  images?: string[]
  repositories?: string[]
  newest_n?: number
  discover?: boolean
  max_repositories?: number
  config?: { layout?: string; repo_key?: string; repo_name?: string }
  include?: RegistryPatterns['include']
  exclude?: RegistryPatterns['exclude']
  scan_interval_hours?: number
  description?: string
  labels?: string[]
}

// POST /registries/patterns/test: which patterns keep or drop one repository[:tag].
export interface PatternLevelResult {
  subject: string
  applies: boolean
  kept: boolean
  include_matched: { kind: 'wildcard' | 'regex'; pattern: string }[]
  exclude_matched: { kind: 'wildcard' | 'regex'; pattern: string }[]
  why: string
}
export interface PatternTestResult {
  repository: string
  tag: string | null
  repository_level: PatternLevelResult
  tag_level: PatternLevelResult | null
  kept: boolean
  rules: string[]
}

// One enumeration shortfall of a registry scan (a refused or truncated catalog, a failed
// tag listing, an unreadable credential).
export interface RegistryScanGap {
  connector_id: string
  stage: string
  target: string
  reason: string
}

export interface RegistryScanResult {
  connector_id?: string
  images: OciImageRow[]
  notes: string[]
  gaps?: RegistryScanGap[]
  complete?: boolean
  status?: 'completed' | 'incomplete' | 'failed'
}

// One pulled non-AWS registry image (source-agnostic; mirrors RegistryImage + provenance).
export interface OciImageRow {
  connector_id: string
  registry_type: string
  host: string
  node_id: string
  repository: string
  image_uri: string
  digest: string
  tags: string[]
  ok: boolean
  note: string
  deployed: boolean
  scan_sources: string[]
  components: number
  subject_key: string
  vuln_count: number
  critical: number
  high: number
  // true only when the hub held vulnerability signatures and the engine skipped no part
  // of this image's inventory; false with match_note saying what was not matched; absent
  // on a row stored before the hub recorded it (then nothing is established either way)
  matched?: boolean
  match_note?: string
  // the manifest list this image was resolved from, when it was one (a pod's imageID
  // usually names it); absent on a row scanned before it was kept
  index_digest?: string | null
  // whether a pod in a scanned cluster runs this image: only a digest match says
  // "running"; otherwise the hub says what is known and why
  running?: ImageRunning
}

// GET /org/running-vulnerable-images: registry images a pod in a scanned cluster runs that
// carry a known vulnerability, ranked (known exploited first, then on an attack path). A
// view over stored data: it adds no finding and changes no score.
export interface RunningVulnerableImages {
  computed_at?: number
  registries_scanned: number
  running_unknown: number
  why_unknown?: string | null
  why?: string
  images: {
    connector_id: string; registry: string; repository: string | null; tag: string | null; digest: string | null
    kev: number; exploit_available: number; critical: number; high: number; pods: number; clusters: number
    on_attack_path: string[]; kev_known: boolean
    // per vulnerable package: the fixed versions the advisories name (listed, not
    // compared); undefined on a row scanned before fixes were kept
    fixes?: ImageFix[] | null; fixes_total?: number | null; fixes_truncated?: boolean | null
  }[]
  images_total: number
  images_truncated: boolean
}

export interface ImageFix {
  package: string | null
  installed: string | null
  fixed_versions: string[]
  cves: number
  critical: number
  high: number
  kev: number
  unfixed: number
}

export type ImageRunning =
  | { state: 'running'; clusters: number; pods: number; where: { scope_uid: string; ref: string; pods: string[]; pods_total: number }[]; where_total: number; where_truncated: boolean }
  | { state: 'not_seen'; clusters_read: number; why: string }
  | { state: 'unknown'; why: string }

// ── CloudRisk Score (GET /org/cloudrisk) ─────────────────────────────────────
// engine/aws_riskscore's composite (docs/RISK_MODEL.md) over the workspace's AWS estate,
// assembled by cnapp_service.cloud_risk. Risk is 0 to 100 and HIGHER IS WORSE. Every
// nullable field is null because the hub could not measure it, never because it is zero.
export interface CloudRiskBand { grade: string; risk_from: number; risk_to: number }

export interface CloudRiskFactor {
  key: string
  label: string
  inputs: string
  /** false when the factor had no data: `reason` then says why, and `value` is null */
  available: boolean
  value: number | null
  basis: string
  reason: string
  weight_normalised_pct: number
  /** the factor's weight once the unmeasured factors' weight was redistributed */
  weight_used_pct: number | null
  points: number | null
}

export interface CloudRiskAccount {
  account: string
  scanned: boolean
  risk: number | null
  grade: string | null
  refused: boolean
  weight_coverage_pct: number | null
  /** why there is no score, or what a score rests on; may be empty */
  reason: string
  top_factor?: { factor: string; label: string; points: number } | null
}

export interface CloudRisk {
  name: string
  scope: string
  direction: string
  /** why the estate's band is not given (too few accounts scored); the number still is */
  band_withheld?: string
  score: {
    scope: string
    scope_id: string
    model_version: string
    /** null when the hub refused the score (too little of the model had data) */
    risk: number | null
    posture: number | null
    grade: string | null
    raw_risk: number
    weight_coverage_pct: number
    excluded: { factor: string; reason: string }[]
    contributions: { factor: string; label: string; value: number; weight_used_pct: number; points: number }[]
    refused: boolean
    caveat: string
    credit_gated: boolean
    gate_reason: string
  }
  factors: CloudRiskFactor[]
  exposure_gate: { tripped: boolean; reason: string }
  signals: {
    open_findings: Record<string, number> | null
    vulnerabilities: { known: number; kev_listed: number; exploitable: number; epss_exploitable_at: number; lower_bound: boolean } | null
    attack_paths: { stored: number; unconditioned: number; lower_bound: boolean } | null
  }
  coverage: {
    accounts_active: number
    accounts_scanned: number
    accounts_without_scan: number
    /** scanned, but the posture grade was withheld: not scored, not in the estate */
    accounts_grade_withheld?: number
    accounts_scored: number
    accounts_in_worst_band: number
    accounts_with_findings: number
    accounts_with_graph: number
    accounts_with_vulnerability_data: number
    /** Azure, Google Cloud and Kubernetes scopes: counted because they are NOT scored */
    non_aws_scopes_not_scored: number
  }
  bands: CloudRiskBand[]
  worst_band: string
  methodology: {
    label: string
    model_version: string
    direction: string
    factors: { key: string; label: string; inputs: string; weight_declared: number; weight_normalised_pct: number }[]
    normalisation: string
    unavailable_factors: string
    saturation: Record<string, unknown>
  }
  accounts: CloudRiskAccount[]
  accounts_total: number
  accounts_truncated: boolean
}

// ── FR-2: the application registry and its scorecards ────────────────────────
// `warnings` travels WITH the object rather than in a side channel: a mis-scoped
// application renders a clean scorecard and is indistinguishable from a healthy
// one, so the console has to say so where the author is looking.
export interface Application {
  id: string
  workspace_id: string
  name: string
  owner: string
  portfolio: string
  criticality: 'crown-jewel' | 'high' | 'standard' | 'unclassified'
  accounts: string[]
  tag_selectors: [string, string][]
  resource_arns: string[]
  created_by: string
  created_at: number | null
  updated_at: number | null
  warnings: string[]
}

export interface ApplicationInput {
  name: string
  owner?: string
  portfolio?: string
  criticality?: string
  accounts?: string[]
  tag_selectors?: { key: string; value: string }[]
  resource_arns?: string[]
}

/** A closure rate that cannot be read without the approvals that produced it. */
export interface ScorecardSla {
  severity: string
  pct: number
  unadjusted_pct: number
  exception_derived_points: number
  in_sla: number
  considered: number
  exception_assisted: number
  deferred_breaches: number
  headline: string
}

export interface ScorecardTrend {
  previous: number
  current: number
  delta: number
  direction: 'improved' | 'worsened' | 'unchanged'
  render: string
}

export interface Scorecard {
  app_id: string
  name: string
  owner: string
  portfolio: string
  criticality: string
  posture: number | null
  grade: string | null
  grade_withheld: string | null
  score_caveat?: string | null // what the grade was scored on, when not the whole model
  excluded_factors?: { factor: string; reason: string }[]
  weight_coverage_pct?: number | null
  open_critical: number
  open_high: number
  excepted: number
  findings_total: number
  top_findings: string[]
  top_findings_total: number
  top_findings_truncated: boolean
  assets: number | null
  per_100_assets: number | null
  rank: number | null
  peers: number
  rank_withheld: string | null
  trend: ScorecardTrend | null
  sla: ScorecardSla | null
  sla_line: string
  kras: unknown[]
  caveats: string[]
}

/** One finding attributed to an application (GET /scorecards/{app_id}/findings). */
export interface AppFinding {
  /** `<account>|<finding key>`: unique in the list, and what the finding page opens on */
  key: string
  account: string
  region: string | null
  check_id: string
  section: string | null
  resource: string
  /** what the scan saw on this resource */
  message: string | null
  severity: string
  result_status: string | null
  open: boolean
  /** set aside by an active waiver: listed, never counted as open */
  excepted: boolean
  first_seen_epoch: number | null
  last_seen_epoch: number | null
  resolved_epoch: number | null
  times_seen: number | null
  reopen_count: number | null
  /** why it landed here: explicit-resource | tag | account | ambiguous | none */
  rule: string
  basis: string
  candidates: string[]
}

/** A check's write-up, the same for every finding of that check. */
export interface CheckWriteUp {
  risk: string
  impact: string
  steps: string[]
  compliance: Record<string, string>
  remediation_cmd: string
}

export interface AppFindings {
  app: {
    app_id: string
    /** null for the unattributed bucket, which is not an application */
    name: string | null
    owner: string | null
    portfolio: string | null
    criticality: string | null
    accounts: string[]
  }
  /** `excepted` is the scorecard's figure: every finding under an active exception, a
   *  resolved one included. `excepted_open` is the part of it still open. */
  counts: { total: number; open: number; excepted: number; excepted_open?: number; resolved: number; open_by_severity: Record<string, number> }
  by_rule: Record<string, number>
  checks: Record<string, CheckWriteUp>
  findings: AppFinding[]
  findings_total: number
  findings_truncated: boolean
}

export interface ScorecardPack {
  period: string
  headline: string
  coverage: {
    total: number
    attributed: number
    unattributed: number
    ambiguous: number
    pct: number
    complete: boolean
    headline: string
  }
  scorecards: Scorecard[]
}

// ── ASPM: code -> image -> workload provenance (P1.8 / P1.10) ──────────────────
// The shape of GET /accounts/{id}/aspm and GET /org/aspm (engine/cnapp_aspm.assemble,
// capped and declared by hub/cnapp_aspm_service). Tiers rank in this order; `unknown`
// ranks ABOVE `built_not_seen_running` because a finding nobody could place may be running.
export type AspmTier = 'running_on_path' | 'running' | 'unknown' | 'built_not_seen_running'

export interface AspmTierCount {
  tier: AspmTier
  label: string
  open: number
  verified: number
  unverified: number
  no_attestation: number
}

export interface AspmWorkload {
  account: string
  node_id: string
  kind: string
  label: string
  running: boolean
  on_path: boolean
  digest: string
  verified: boolean
  fresh: boolean
}

export interface AspmBuild { digest: string; verified: boolean; attestations: string[] }

export interface AspmSlaState {
  state: string
  reason: string
  due_epoch: number | null
  remaining_seconds: number | null
  pct_elapsed: number | null
  window_days: number | null
}

export interface AspmFinding {
  key: string
  rank: number
  account: string
  node_ids: string[]
  weakness_id: string
  rule_id: string | null
  rule_name: string | null
  severity: string | null
  cwe: string | null
  location: string | null
  start_line: number | null
  source_tool: string | null
  tools: string[]
  priority_score: number
  priority_band: string | null
  suppressed: boolean
  target_on_path: boolean
  repos: string[]
  refs: string[]
  commits: { repo: string; commit: string }[]
  status: 'open' | 'resolved'
  first_seen_epoch: number
  resolved_epoch: number | null
  age_days: number
  sla: AspmSlaState
  remediation_verified: boolean
  /** the complete scans that verified the fix: engine, branch, document, epoch */
  resolved_by: { tool: string; epoch: number; ref: string; doc_id: string }[]
  /** branches whose scans stopped, disregarded once another branch verified the fix */
  disregarded_branches: string[]
  coverage: string
  tier: AspmTier
  tier_label: string
  /** true: the tier rests on a verified attestation; false: on an unverified one; null: none joined */
  verified: boolean | null
  verified_tier: AspmTier | null
  tier_reason: string
  builds: AspmBuild[]
  workloads: AspmWorkload[]
  workloads_total: number
  workloads_truncated: boolean
}

export interface AspmRepo {
  repo: string
  accounts: string[]
  tools: string[]
  open: number
  by_severity: Record<string, number>
  by_tier: Record<string, number>
  oldest_open_days: number | null
  last_scan_epoch: number | null
  last_complete_scan_epoch: number | null
  fresh: boolean
  stale_reason: string
}

export interface KraMetricView {
  id: string
  label: string
  definition: string
  source: string
  cadence: string
  target: number
  direction: string
  unit: string
  value: number | null
  range_best: number | null
  range_worst: number | null
  verdict: 'MET' | 'NOT_MET' | 'NOT_ESTABLISHED'
  reason: string
  population: {
    counted: number
    not_evaluated: number
    coverage_pct: number
    complete: boolean
    denominator_known: boolean
    described: string
    reasons: { subject: string; reason: string }[]
  }
  headline: string
}

export interface AspmView {
  generated_at_epoch: number
  scope: 'account' | 'org'
  accounts: string[]
  accounts_without_scan: string[]
  bounds: { runtime_max_age_days: number; stream_max_age_days: number }
  counts: { findings: number; open: number; resolved: number; suppressed_included: number }
  tiers: AspmTierCount[]
  severity: Record<string, number>
  age: { bucket: string; open: number }[]
  repos: AspmRepo[]
  findings: AspmFinding[]
  findings_total: number
  findings_truncated: boolean
  fixed_but_running: string[]
  fixed_but_running_total: number
  fixed_but_running_truncated: boolean
  joins: { open_with_build: number; verified: number; unverified: number; unplaced: number; statement: string }
  attestations: {
    total: number; verified: number; unverified: number
    unverified_reasons: { reason: string; count: number }[]
    /** every attestation on record; `total` is how many of them the join read */
    stored: number; truncated: boolean; cap_per_account: number; statement?: string
  }
  runtime: { account: string; observed_epoch: number | null; fresh: boolean; reason: string; has_graph: boolean; images: number; running_workloads: number }[]
  sla: {
    policy_days: Record<string, number>
    by_state: Record<string, number>
    at_risk: number
    breached: number
    not_verified: number
    rule: string
    mttr: {
      definition: string
      caveat: string
      total_closed: number
      total_open: number
      excluded_no_policy: number
      bands: { severity: string; mean_days: number | null; median_days: number | null; closed: number; open: number; breached: number; oldest_open_days: number | null }[]
    }
    closure: { severity: string; pct: number; unadjusted_pct: number; in_sla: number; considered: number; exception_assisted: number; deferred_breaches: number; headline: string }
  }
  kra: { summary: string; established: number; not_established: number; metrics: KraMetricView[] }
  trust: { configured: boolean; keys: { name: string; fingerprint: string; algorithm: string; repos: string[]; builders: string[] }[]; keyless: string; source: string }
  ordering: string
}
