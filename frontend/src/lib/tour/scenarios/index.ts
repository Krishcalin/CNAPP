import type { TourScenario } from '../types'

// Canned scenarios that replay over the REAL console using the offline sample data.
// Every id below is verified against frontend/public/sample/*.json by
// scenarios.test.ts, so a drifted fixture fails the test rather than the tour.
const VILLAIN = '123456789012'                       // prod-payments, grade F
const FLAGSHIP_PATH = 'internet__customers-db__1yvkq01'   // pathId of the score-100 KEV path
// lossless vulnKey (account|node_id|cve) of the reachable Log4Shell on the payments image
const LOG4SHELL_VULN = '123456789012|123456789012.dkr.ecr.us-east-1.amazonaws.com/payments-api@sha256:a1b2c3|CVE-2021-44228'

// ── S1 · flagship: trace a critical attack path ───────────────────────────────
const attackPath101: TourScenario = {
  id: 'attack-path-101',
  title: 'Trace a critical attack path',
  persona: 'Security lead',
  summary: 'Start at an organization with grade F. Find the one internet-exposed path with a known exploited vulnerability that reaches the customer database. Then see the single fix that breaks it.',
  estMinutes: 2,
  steps: [
    { id: 'intro', route: '/', scope: 'org', title: 'Ranked by attack path, not check count',
      body: 'MonitorCloud scores each toxic combination as one whole path. This tour follows the worst one in this organization.' },
    { id: 'posture', route: '/', scope: 'org', anchor: 'org-grade', placement: 'right',
      title: 'Organization posture: F',
      body: 'Grade F. The cause is 3 critical attack paths across 3 scanned accounts.' },
    { id: 'open-paths', route: '/', scope: 'org', anchor: 'kpi-critical-paths', placement: 'bottom',
      mode: { kind: 'interactive', hint: 'Click the “Critical attack paths” tile.' },
      title: 'Now you try', body: 'Open the ranked list of attack paths.' },
    { id: 'worklist', route: '/attack-paths', scope: VILLAIN, anchor: 'path-card-0', placement: 'right',
      title: 'The list of attack paths for prod-payments',
      body: 'The top path scores 100. It is internet-exposed, it has a known exploited vulnerability (KEV), and it reaches crown-jewel data.' },
    { id: 'graph', route: '/attack-paths', scope: VILLAIN, params: { path: FLAGSHIP_PATH },
      anchor: 'path-graph', waitFor: 'path-graph', placement: 'left',
      title: 'Internet → the customer database',
      body: 'The toxic combination: internet → ALB → EC2 → instance role → the customers-db. Score 100, with KEV and an active threat.' },
    { id: 'why', route: '/attack-paths', scope: VILLAIN, params: { path: FLAGSHIP_PATH },
      anchor: 'path-why-score', waitFor: 'path-why-score', placement: 'left',
      title: 'Why it scores 100',
      body: 'A gated-multiplicative score: exposure × exploitability × impact × reachability × threat boost. Every factor is present, so none of them lowers the score.' },
    { id: 'sever', route: '/attack-paths', scope: VILLAIN, params: { path: FLAGSHIP_PATH },
      anchor: 'path-sever', waitFor: 'path-sever', placement: 'left',
      title: 'Break it with one fix',
      body: 'Fix prod-api-alb. This one choke point breaks 2 of the 3 critical paths.' },
    { id: 'choke', route: '/remediation', scope: VILLAIN, anchor: 'choke-card-0', placement: 'bottom',
      title: 'The fix with the most effect is ranked first',
      body: 'Remediation shows the choke point first, before the long list of findings. Start with the fix that removes the most paths.' },
    { id: 'outro', route: '/remediation', scope: VILLAIN,
      title: 'That is the main workflow',
      body: 'Explore another account, or open the fix for this choke point, which you can copy. You used a real console, not screenshots.' },
  ],
}

// ── S2 · reachability beats CVSS ──────────────────────────────────────────────
const reachability: TourScenario = {
  id: 'reachability',
  title: 'Reachability matters more than CVSS',
  persona: 'Vulnerability manager',
  summary: 'Why a reachable Log4Shell ranks above a CVE with a higher CVSS score that cannot be reached.',
  estMinutes: 2,
  steps: [
    { id: 'facets', route: '/vulnerabilities', scope: VILLAIN, anchor: 'vuln-facets', placement: 'bottom',
      title: 'Prioritize by reachability',
      body: 'CVEs from external scanners (SARIF / CycloneDX / SPDX). They are ranked by whether they are reachable on an attack path, not by CVSS score alone.' },
    { id: 'log4shell', route: '/vulnerabilities', scope: VILLAIN, params: { vuln: LOG4SHELL_VULN },
      anchor: 'vuln-row-0', waitFor: 'vuln-row-0', placement: 'bottom',
      title: 'Log4Shell — priority 94',
      body: 'CVE-2021-44228 is reachable, on the attack path, and reaches the crown datastore, so it is first in the queue.' },
    { id: 'metric', route: '/vulnerabilities', scope: VILLAIN, anchor: 'vuln-stat-reachable', placement: 'bottom',
      title: 'Reachable is the count that matters',
      body: 'This count is the CVEs that are reachable and on an attack path. Work on these first. A CVE with CVSS 9.8 that nothing can reach is not in it.' },
  ],
}

// ── S3 · triage & route a finding ─────────────────────────────────────────────
const triageTicket: TourScenario = {
  id: 'triage-ticket',
  title: 'Triage & route a finding',
  persona: 'SecOps analyst',
  summary: 'Open a critical finding, read the fix, and send it to Slack and Jira.',
  estMinutes: 2,
  steps: [
    { id: 'queue', route: '/findings', scope: VILLAIN, anchor: 'findings-tabs', placement: 'bottom',
      title: 'All findings in one queue',
      body: 'Misconfiguration, vulnerability and data findings are in one ranked list with duplicates removed. A finding on an attack path is marked.' },
    { id: 'detail', route: '/findings', scope: VILLAIN, params: { detail: 'IAM-02' },
      anchor: 'finding-detail-head', waitFor: 'finding-detail-head', placement: 'left',
      title: 'IAM-02 · root-user access keys',
      body: 'A leaked root key lets an attacker take over the account, and MFA does not stop it. This panel shows the risk, the business impact, the remediation steps, and a one-line CLI command you can copy.' },
    { id: 'ticket', route: '/findings', scope: VILLAIN, params: { detail: 'IAM-02' },
      anchor: 'finding-raise-ticket', waitFor: 'finding-raise-ticket', placement: 'top',
      mode: { kind: 'interactive', hint: 'Click “Raise ticket”.' },
      title: 'Now you try', body: 'Open the ticket form. Priority is mapped from the finding’s severity.' },
    { id: 'slack', route: '/settings', scope: 'org', anchor: 'connector-row-0', waitFor: 'connector-row-0', placement: 'bottom',
      title: 'Route it to Slack',
      body: 'Connectors send findings to your tools. The Slack #cloudsec connector is enabled. Findings of High severity and above are posted there automatically after each scan.' },
    { id: 'more', route: '/settings', scope: 'org', anchor: 'add-connector', placement: 'bottom',
      title: 'Jira, PagerDuty, Splunk, webhooks',
      body: 'Each connector has routing rules by severity and attack path. A dry-run preview shows what would be sent before anything is sent.' },
  ],
}

// ── S4 · keyless onboarding ───────────────────────────────────────────────────
const onboarding: TourScenario = {
  id: 'onboarding',
  title: 'Keyless account onboarding',
  persona: 'Platform engineer',
  summary: 'Connect an AWS account with a read-only role. No access key is used.',
  estMinutes: 2,
  steps: [
    { id: 'accounts', route: '/accounts', scope: 'org',
      title: 'Connect an account — keyless',
      body: '3 active, 1 pending, 1 unauthorized. MonitorCloud assumes a read-only role that you deploy. It never uses static access keys.' },
    { id: 'add', route: '/accounts', scope: 'org', anchor: 'add-account', placement: 'bottom',
      mode: { kind: 'interactive', hint: 'Click “Add account”.' },
      title: 'Now you try', body: 'Open the onboarding wizard.' },
    { id: 'rail', route: '/accounts', scope: 'org', params: { onboard: '1' },
      anchor: 'wizard-rail', waitFor: 'wizard-rail', placement: 'right',
      title: 'Five steps',
      body: 'Scope → identify → deploy the read-only role → validate → first scan. Use a single CloudFormation stack, or an Org StackSet that enrolls member accounts automatically.' },
    { id: 'role', route: '/accounts', scope: 'org', params: { onboard: '1' },
      anchor: 'wizard-rail', waitFor: 'wizard-rail', placement: 'right',
      title: 'A read-only role, no keys',
      body: 'The stack creates a role with SecurityAudit and ViewOnlyAccess. The role is bound to an ExternalId that the server generates. It is read-only. It is never given ReadOnlyAccess, and it has no write or data-plane grants.' },
  ],
}

// ── S5 · one scan, every framework ────────────────────────────────────────────
const complianceCrosswalk: TourScenario = {
  id: 'compliance-crosswalk',
  title: 'One scan, every framework',
  persona: 'GRC / auditor',
  summary: 'A failing SOC 2 control, then 34 more frameworks derived from the NIST 800-53 mapping.',
  estMinutes: 2,
  steps: [
    { id: 'soc2', route: '/compliance', scope: VILLAIN, anchor: 'framework-SOC2', waitFor: 'framework-SOC2', placement: 'bottom',
      title: 'SOC 2 on prod-payments',
      body: '33% pass — 3 of 9 controls. Directly tested against the account’s configuration.' },
    { id: 'control', route: '/compliance/framework/SOC2', scope: VILLAIN,
      anchor: 'ctrl-CC6.6', waitFor: 'ctrl-CC6.6', placement: 'top',
      title: 'The failing control',
      body: 'CC6.6: logical access controls. The findings that cause the attack path also count against this control.' },
    { id: 'crosswalk', route: '/compliance', scope: VILLAIN,
      title: '34 more frameworks, one scan',
      body: 'Every framework other than the five directly-tested ones is derived from the NIST 800-53 control that each check already has. Examples include ISO 27001, PCI-DSS and HIPAA.' },
  ],
}

export const SCENARIOS: TourScenario[] = [
  attackPath101, reachability, triageTicket, onboarding, complianceCrosswalk,
]

export function getScenario(id: string): TourScenario | undefined {
  return SCENARIOS.find((s) => s.id === id)
}
