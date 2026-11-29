import { describe, it, expect } from 'vitest'
import {
  REPORT_TEMPLATES, REPORT_FORMATS, REPORT_MEDIA, SAMPLE_MODE_REASON,
  reportAvailability, reportPath, reportFilename, templateScopeReason,
} from './reportFiles'

describe('reportPath', () => {
  it('builds the account route with the scope as one segment', () => {
    expect(reportPath('111111111111', 'posture', 'pdf')).toBe('/accounts/111111111111/reports/posture.pdf')
  })

  it('builds the org route for the org scope', () => {
    expect(reportPath('org', 'compliance-mapping', 'docx')).toBe('/org/reports/compliance-mapping.docx')
  })

  it('cannot be steered to another route by the scope (R-61)', () => {
    expect(reportPath('111111111111/notify?', 'posture', 'pdf'))
      .toBe('/accounts/111111111111%2Fnotify%3F/reports/posture.pdf')
    expect(() => reportPath('..', 'posture', 'pdf')).toThrow()
  })

  it('covers every template in both formats', () => {
    const paths = REPORT_TEMPLATES.flatMap((t) => REPORT_FORMATS.map((f) => reportPath('org', t.id, f)))
    expect(new Set(paths).size).toBe(REPORT_TEMPLATES.length * REPORT_FORMATS.length)
  })
})

describe('reportAvailability', () => {
  it('is enabled only in live mode', () => {
    expect(reportAvailability('live')).toEqual({ enabled: true, reason: null })
  })

  it('states why it is disabled in sample mode rather than offering a dead link', () => {
    const a = reportAvailability('sample')
    expect(a.enabled).toBe(false)
    expect(a.reason).toBe(SAMPLE_MODE_REASON)
    expect(a.reason).toMatch(/live mode/)
  })
})

describe('reportFilename', () => {
  it('keeps the hub filename', () => {
    expect(reportFilename('attachment; filename="overwatch-111111111111-posture-20261110.pdf"',
      '111111111111', 'posture', 'pdf')).toBe('overwatch-111111111111-posture-20261110.pdf')
  })

  it('falls back when the header is missing or for another format', () => {
    expect(reportFilename(null, 'org', 'posture', 'docx')).toBe('overwatch-org-posture.docx')
    expect(reportFilename('attachment; filename="x.pdf"', 'org', 'posture', 'docx'))
      .toBe('overwatch-org-posture.docx')
  })

  it('never lets a header choose a path or a hidden name', () => {
    expect(reportFilename('attachment; filename="../../etc/passwd.pdf"', 'org', 'posture', 'pdf'))
      .toBe('etc-passwd.pdf')
  })
})

describe('REPORT_MEDIA', () => {
  it('names the media type the hub sends for each format', () => {
    expect(REPORT_MEDIA.pdf).toBe('application/pdf')
    expect(REPORT_MEDIA.docx).toBe('application/vnd.openxmlformats-officedocument.wordprocessingml.document')
  })
})

describe('organization-only reports', () => {
  it('the dashboard summary is refused at account scope, with the reason', () => {
    expect(templateScopeReason('dashboard-summary', 'org')).toBeNull()
    expect(templateScopeReason('dashboard-summary', '111122223333')).toMatch(/whole organization/)
    expect(templateScopeReason('posture', '111122223333')).toBeNull()
    expect(REPORT_TEMPLATES.map((t) => t.id)).toContain('dashboard-summary')
  })
})
