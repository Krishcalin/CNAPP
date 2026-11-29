import {
  ScanSearch,
  LayoutDashboard, Waypoints, CircleAlert, ShieldAlert, Boxes, KeyRound,
  ShieldCheck, Wrench, FileText, Cloud, Settings2, PackageCheck,
  Globe, Database, Container, BrainCircuit, UserRoundMinus, FolderKanban, Terminal, Radar,
  Server, ShieldUser, LayoutGrid, ClipboardCheck, AppWindow, Share2,
  Swords, ShieldHalf, ShieldPlus, Target, BadgeCheck, Crosshair, Cpu, Webhook, ListChecks,
  GitMerge, DatabaseZap, Biohazard, GitPullRequest, UserRoundCog, GitPullRequestArrow,
  Workflow, GitBranch, Plug,
  Layers, Cable, FlaskConical, Landmark, ListOrdered, Stamp,
  type LucideIcon,
} from 'lucide-react'

export interface NavItem {
  to: string
  label: string
  icon: LucideIcon
  hero?: boolean
}

// A labelled run of the main screens, headed by one NIST Cybersecurity Framework
// 2.0 function. The product already speaks CSF 2.0 (compliance/crosswalk.json maps
// findings to GV./ID./PR./DE./RS. subcategories), so the sidebar now reads the same
// way: the posture screens are grouped under the function whose outcome they serve.
export interface NavGroup {
  fn: string          // CSF function header, rendered uppercase (e.g. "Identify")
  color: string       // the function's vivid CSF hue (a --csf-* theme token)
  items: NavItem[]
}

// Overview is the cross-function landing page and sits above the grouped list.
export const NAV_OVERVIEW: NavItem = { to: '/', label: 'Overview', icon: LayoutDashboard }

// The six CSF 2.0 functions in canonical order. RECOVER (backup / disaster-recovery
// orchestration) has no MonitorCloud surface today, so it is omitted rather than shown
// empty; add a group here if one ever ships.
export const NAV_GROUPS: NavGroup[] = [
  {
    // Organisational context, oversight and accountability: who owns what, how it
    // scores, which frameworks it must satisfy, and the software supply chain
    // (CSF 2.0 moved supply-chain risk management into GOVERN, GV.SC).
    fn: 'Govern',
    color: 'var(--csf-govern)',
    items: [
      { to: '/projects', label: 'Projects', icon: FolderKanban },
      // Scorecards sits beside Projects: both answer "whose is this".
      { to: '/scorecards', label: 'Scorecards', icon: ClipboardCheck },
      { to: '/compliance', label: 'Compliance', icon: ShieldCheck },
      // The NIST CSF 2.0 lens over every cloud: each subcategory MonitorCloud's checks reach,
      // mapped to the findings behind it per AWS / Azure / GCP / Kubernetes scope.
      { to: '/nist-csf', label: 'NIST CSF', icon: Landmark },
      // Build your own framework from existing checks/controls (per-workspace) and grade
      // against it — alongside Compliance, which shows the shipped native/derived frameworks.
      { to: '/frameworks', label: 'Frameworks', icon: ListChecks },
      { to: '/supply-chain', label: 'Supply Chain', icon: PackageCheck },
      // ASPM (P1.8 / P1.10): code findings traced commit -> image -> running workload, beside
      // the supply chain they are part of.
      { to: '/aspm', label: 'ASPM', icon: GitBranch },
      { to: '/iac-scan', label: 'IaC Scan', icon: GitPullRequest },
      // The vuln-matching feeds (CISA KEV / EPSS / OSV) that drive CVE enrichment for the
      // whole estate, plus the opt-in live refresh. Platform-global, so it sits in GOVERN
      // beside Supply Chain rather than under any one workspace's Identify screens.
      { to: '/signatures', label: 'Signatures', icon: DatabaseZap },
      { to: '/coverage', label: 'Coverage', icon: ScanSearch },
    ],
  },
  {
    // Know the estate and its risk: the attack-path differentiator leads, then the
    // graph behind it, the inventory, and the catalogues of findings and vulns.
    fn: 'Identify',
    color: 'var(--csf-identify)',
    items: [
      { to: '/attack-paths', label: 'Attack Paths', icon: Waypoints, hero: true },
      { to: '/toxic-risks', label: 'Toxic Risks', icon: Biohazard },
      // What one cloud lets another do: the paths, trusts and shared identities that
      // cross a cloud boundary. The whole workspace, whatever scope is selected.
      { to: '/cross-cloud', label: 'Cross-Cloud', icon: Cable },
      // The outside-in companion to Attack Paths: every internet-facing asset and
      // which of them anchor a config-validated exploit path (EASM).
      { to: '/attack-surface', label: 'Attack Surface', icon: Target },
      // Sits beside Attack Paths: both read the same estate graph, one as the ranked
      // handful of paths, the other as the whole browsable graph behind them.
      { to: '/explorer', label: 'Graph Explorer', icon: Share2 },
      { to: '/inventory', label: 'Inventory', icon: Boxes },
      // Every Kubernetes cluster at once: freshness, namespaces, workloads, nodes, findings,
      // runtime alerts and labels (the cluster fleet; the whole workspace, whatever scope).
      { to: '/clusters', label: 'Clusters', icon: Container },
      // Every cloud's API front doors from configuration (P6.1) and the OpenAPI specs
      // bound to them (P6.2), beside the inventory they are a slice of.
      { to: '/apis', label: 'APIs', icon: Plug },
      { to: '/findings', label: 'Findings', icon: CircleAlert },
      { to: '/vulnerabilities', label: 'Vulnerabilities', icon: ShieldAlert },
      { to: '/registries', label: 'Registries', icon: Server },
      // The shift-left image-assurance gate's live posture: each registry image's
      // pass/fail against the policy the CI pipeline exits on.
      { to: '/image-assurance', label: 'Image Assurance', icon: BadgeCheck },
      { to: '/query', label: 'Query', icon: Terminal },
    ],
  },
  {
    // Preventive safeguards: who may do what (identity), data protection, keeping
    // software patched, and the D3FEND defensive-countermeasure lens.
    fn: 'Protect',
    color: 'var(--csf-protect)',
    items: [
      { to: '/identity', label: 'Identity', icon: KeyRound },
      // CIEM: action-level effective permissions + least-privilege right-sizing, beside
      // Identity (which shows graph-level capability) — the finer "who may do what" lens.
      { to: '/effective-access', label: 'Effective Access', icon: UserRoundCog },
      { to: '/data', label: 'Data Security', icon: Database },
      // SSM Patch Manager compliance — CSF PR.PS-02 (software maintained commensurate with risk).
      { to: '/patch-management', label: 'Patch Management', icon: ShieldPlus },
      // Opt-in K8s admission webhook — KSPM enforced at admission time (stops bad pods).
      { to: '/admission', label: 'Admission Control', icon: Webhook },
      { to: '/d3fend', label: 'MITRE D3FEND', icon: ShieldHalf },
    ],
  },
  {
    // Continuous monitoring and adversary-behaviour analysis: runtime signals and
    // the ATT&CK (offence) lens over the same findings.
    fn: 'Detect',
    color: 'var(--csf-detect)',
    items: [
      { to: '/runtime', label: 'Runtime', icon: Radar },
      // The owned eBPF runtime-sensor fleet (opt-in SKU) — enrolled sensors + heartbeat
      // health; their detections feed the same incidents as Runtime.
      { to: '/sensors', label: 'Sensors', icon: Cpu },
      // AI-runtime-detection verdicts (opt-in lane) — a sibling runtime detector's
      // content-blind BLOCKED/FLAGGED/ALLOWED stream; MonitorCloud consumes, never inspects.
      { to: '/ai-detections', label: 'AI Detections', icon: BrainCircuit },
      // SIEM correlation — author rules that stitch multiple detections on one entity within a
      // window into a single case (cross-source offenses the per-detection incident view misses).
      { to: '/correlation', label: 'Correlation', icon: GitMerge },
      // Adversary context: which actors/campaigns/ransomware exploit the estate's CVEs
      // + IOC matches, from a bundled offline feed.
      { to: '/threat-intel', label: 'Threat Intel', icon: Crosshair },
      { to: '/attack', label: 'MITRE ATT&CK', icon: Swords },
      // The offence lens turned into a plan: the detected findings grouped by the
      // open-source validation plays an authorized tester would run against them.
      { to: '/pentest', label: 'Pen Test Planner', icon: FlaskConical },
    ],
  },
  {
    // Act on what was found: drive fixes and report out.
    fn: 'Respond',
    color: 'var(--csf-respond)',
    items: [
      // First under Respond: every open finding in one order, so a team knows which
      // to open next before it reads how to fix it.
      { to: '/work-queue', label: 'Work Queue', icon: ListOrdered },
      { to: '/remediation', label: 'Remediation', icon: Wrench },
      // Closed-loop code-to-cloud: a finding becomes a PR against the provisioning
      // repo, beside Remediation (which fixes the live resource at runtime).
      { to: '/code-fixes', label: 'Code Fixes', icon: GitPullRequestArrow },
      // Finding workflow rules + custom statuses (P0.5): assign, label, ticket, notify,
      // snooze. Annotations beside a finding; never a resolve, a close or a waiver.
      { to: '/workflow', label: 'Workflow Rules', icon: Workflow },
      { to: '/reports', label: 'Reports', icon: FileText },
    ],
  },
]

// Flat list of the main screens, derived from Overview + the CSF groups. Kept as the
// single lookup used elsewhere (e.g. the Placeholder route resolves its title by
// path), so the groups remain the one source of truth for order and membership.
export const NAV_MAIN: NavItem[] = [NAV_OVERVIEW, ...NAV_GROUPS.flatMap((g) => g.items)]

export const NAV_ADMIN: NavItem[] = [
  { to: '/accounts', label: 'Cloud Accounts', icon: Cloud },
  // What this workspace has claimed at onboarding and whether the hub has proven it
  // (review A-6). Beside Cloud Accounts: a claim on an id another workspace holds has
  // no account or connection row, so this is the only place it appears.
  { to: '/claims', label: 'Onboarding Claims', icon: Stamp },
  // AWS accounts and the other clouds' connections are tabs of this one screen.
  // The registry is administrative: editing it re-attributes other
  // people's findings, so it lives with the other admin surfaces.
  { to: '/applications', label: 'Applications', icon: AppWindow },
  { to: '/settings', label: 'Settings', icon: Settings2 },
  // Beside My Security because both answer "who may do what here" — one about
  // everybody's access, one about your own.
  { to: '/roles', label: 'Roles & Access', icon: ShieldCheck },
  // Who sees which accounts and scopes inside a workspace (P0.4): groups control
  // visibility, the role above still controls actions.
  { to: '/visibility', label: 'Visibility Groups', icon: Layers },
  // Hub-wide sign-in configuration (platform superadmin): identity providers, the
  // group -> workspace-role mappings, and the break-glass password policy.
  { to: '/sso', label: 'Single Sign-On', icon: KeyRound },
  // Your own account's second factor. A route with no nav entry is a route nobody
  // finds: /security shipped reachable only by typing the URL, so two-factor could
  // never be enrolled — which made it look like the whole feature was unwired.
  { to: '/security', label: 'My Security', icon: ShieldUser },
]

// Risk Dashboards — named roll-ups over the finding catalog (see lib/dashboards.ts).
export const NAV_DASHBOARDS: NavItem[] = [
  // First, because it is the way IN to the other five: the worst ten in every
  // domain on one screen, each card linking to the full-page roll-up below it.
  { to: '/top-risks', label: 'Top Risks', icon: LayoutGrid },
  { to: '/exposure', label: 'External Exposure', icon: Globe },
  { to: '/data-security', label: 'Data Findings', icon: Database },
  { to: '/containers', label: 'Containers', icon: Container },
  { to: '/ai-security', label: 'AI Security', icon: BrainCircuit },
  { to: '/secrets', label: 'Secrets', icon: KeyRound },
  { to: '/excessive-access', label: 'Excessive Access', icon: UserRoundMinus },
]
