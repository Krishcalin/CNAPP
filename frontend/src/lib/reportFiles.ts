/**
 * reportFiles.ts — the hub-rendered DOCX and PDF reports (P0.6).
 *
 *   GET /accounts/{id}/reports/{template}.{docx|pdf}
 *   GET /org/reports/{template}.{docx|pdf}
 *
 * The hub renders them (engine/cnapp_report) from its stored scans, through the same
 * service methods the JSON routes serve, so a report and the screen it summarises read
 * the same data. They are LIVE-ONLY: sample mode has no hub, and a client-side DOCX/PDF
 * writer would be a second renderer that could disagree with the first. The buttons
 * say so instead of producing a broken download.
 *
 * The template ids are the hub's (cnapp_report.TEMPLATES); tests/test_report_routes.py
 * reads this file and fails when the two lists drift.
 */
import { pathSegment, safePath } from './urlpath'

export const REPORT_TEMPLATES = [
  {
    id: 'posture',
    label: 'Posture',
    blurb: 'Score and grade with the coverage that qualifies them, what was not evaluated, attack paths, top findings.',
  },
  {
    id: 'vulnerability-summary',
    label: 'Vulnerability summary',
    blurb: 'The reachability-ranked CVE inventory and the scan\'s own vulnerability checks.',
  },
  {
    id: 'compliance-mapping',
    label: 'Compliance mapping',
    blurb: 'The five directly tested frameworks, then the crosswalk-derived ones with their NIST 800-53 provenance.',
  },
  {
    id: 'pipeline-security',
    label: 'Pipeline security',
    blurb: 'Gate verdicts, SBOM coverage, licence policy, VEX, and what pipelines have posted to the hub.',
  },
  {
    id: 'aspm',
    label: 'Application security (ASPM)',
    blurb: 'Code findings traced from commit to image to running workload, ranked by provenance tier, with the remediation SLA and the code KRAs.',
  },
  {
    id: 'dashboard-summary',
    label: 'Dashboard summary',
    blurb: 'Every cloud: what each source covers, compliance by framework, the seven-day trend, AI security, and running images with known vulnerabilities and their fixes.',
    orgOnly: true,
  },
] as const

/** Why a template cannot be built at this scope, or null: an organization-wide template has
 *  no account form (the hub answers 400 for it). */
export function templateScopeReason(id: ReportTemplate, scope: string): string | null {
  const t = REPORT_TEMPLATES.find((x) => x.id === id)
  return t && 'orgOnly' in t && t.orgOnly && scope !== 'org'
    ? 'This report covers the whole organization: switch the scope to Organization.' : null
}

export type ReportTemplate = (typeof REPORT_TEMPLATES)[number]['id']
export const REPORT_FORMATS = ['pdf', 'docx'] as const
export type ReportFormat = (typeof REPORT_FORMATS)[number]

export const REPORT_MEDIA: Record<ReportFormat, string> = {
  pdf: 'application/pdf',
  docx: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
}

/** Why the buttons are disabled in sample mode. Stated, never a dead link. */
export const SAMPLE_MODE_REASON =
  'DOCX and PDF reports are rendered by the hub from its stored scans, so they need live mode. '
  + 'Sample mode has no hub to render them. The Executive HTML above is built in the console '
  + 'and can be printed to PDF.'

export function reportAvailability(mode: string): { enabled: boolean; reason: string | null } {
  return mode === 'live' ? { enabled: true, reason: null } : { enabled: false, reason: SAMPLE_MODE_REASON }
}

/** The hub path for one report. The scope becomes exactly one path segment (R-61). */
export function reportPath(scope: string, template: ReportTemplate, fmt: ReportFormat): string {
  const file = `${template}.${fmt}`
  return scope === 'org'
    ? `/org/reports/${pathSegment(file)}`
    : safePath`/accounts/${scope}/reports/${file}`
}

/** The name to save under: the hub's Content-Disposition filename when it sent a sane
 *  one, else a name built here. Only [A-Za-z0-9._-] survives either way. */
export function reportFilename(disposition: string | null, scope: string,
                               template: ReportTemplate, fmt: ReportFormat): string {
  const m = /filename="([^"]+)"/.exec(disposition ?? '')
  const clean = (s: string) => s.replace(/[^A-Za-z0-9._-]+/g, '-').replace(/^[-.]+|[-.]+$/g, '')
  const fromHub = m ? clean(m[1]) : ''
  if (fromHub && fromHub.endsWith(`.${fmt}`)) return fromHub
  return `overwatch-${clean(scope) || 'scope'}-${template}.${fmt}`
}
