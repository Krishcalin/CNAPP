import { describe, expect, it } from 'vitest'
import { dastBody, dastImportedLine, DAST_FORMATS } from './dastImport'

describe('dastBody', () => {
  it('sends each format in the shape the hub routes on', () => {
    expect(dastBody('zap', '{"site": []}')).toEqual({ site: [] })
    expect(dastBody('nuclei', '[{"template-id": "x"}]')).toEqual([{ 'template-id': 'x' }])
    expect(dastBody('burp', '<?xml version="1.0"?><issues/>')).toEqual({ burp_xml: '<?xml version="1.0"?><issues/>' })
  })
  it('says why a file is not the format chosen', () => {
    expect(() => dastBody('zap', '[]')).toThrow(/no "site" list/)
    expect(() => dastBody('nuclei', '{"site": []}')).toThrow(/not a list/)
    expect(() => dastBody('zap', 'not json')).toThrow(/traditional-json/)
    expect(() => dastBody('burp', '{"a": 1}')).toThrow(/not an XML file/)
    expect(() => dastBody('nuclei', '  ')).toThrow(/empty/)
  })
  it('offers the three formats the hub reads', () => {
    expect(DAST_FORMATS.map((f) => f.value)).toEqual(['zap', 'nuclei', 'burp'])
  })
})

describe('dastImportedLine', () => {
  it('says when the report was cut and what was unrated', () => {
    expect(dastImportedLine({ tool: 'Burp', findings: 2, findings_total: 2, findings_truncated: false, unrated: 0 }))
      .toBe('Imported 2 finding(s) from Burp.')
    expect(dastImportedLine({ tool: 'ZAP', findings: 5000, findings_total: 6000, findings_truncated: true, unrated: 3 }))
      .toBe('Imported 6000 finding(s) from ZAP (5000 of 6000 kept: the report was cut); 3 without a severity this hub knows.')
  })
})
