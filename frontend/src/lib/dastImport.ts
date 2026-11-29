/**
 * Importing a DAST report the customer's own scanner wrote (D38: import only; MonitorCloud
 * never probes an application, D20). The hub's import route (POST /scopes/{uid}/dast) takes
 * three shapes (engine/cnapp_dast.parse_report): a ZAP Traditional JSON report (an object
 * with `site`), a Nuclei JSON export (a list of results) and a Burp Scanner XML export,
 * sent as `{ burp_xml: "<issues ..." }`.
 */

export type DastFormat = 'zap' | 'nuclei' | 'burp'

export const DAST_FORMATS: { value: DastFormat; label: string }[] = [
  { value: 'zap', label: 'ZAP Traditional JSON report' },
  { value: 'nuclei', label: 'Nuclei JSON export (-json-export)' },
  { value: 'burp', label: 'Burp Scanner XML export' },
]

/** The request body for one file, or an Error that says, in plain words, why not. */
export function dastBody(format: DastFormat, text: string): unknown {
  if (!text.trim()) throw new Error('The file is empty.')
  if (format === 'burp') {
    if (!text.trimStart().startsWith('<')) throw new Error('This is not an XML file: export the Burp issues as XML.')
    return { burp_xml: text }
  }
  let doc: unknown
  try {
    doc = JSON.parse(text)
  } catch {
    throw new Error(`This is not a JSON file: ${format === 'zap' ? 'export the ZAP report with the traditional-json template' : 'export the Nuclei results with -json-export'}.`)
  }
  if (format === 'zap') {
    if (!doc || typeof doc !== 'object' || Array.isArray(doc) || !('site' in doc)) {
      throw new Error('This is not a ZAP Traditional JSON report: it has no "site" list.')
    }
    return doc
  }
  if (!Array.isArray(doc)) throw new Error('This is not a Nuclei JSON export: it is not a list of results.')
  return doc
}

/** What the hub answered, in words. */
export function dastImportedLine(r: { tool: string; findings: number; findings_total: number; findings_truncated: boolean; unrated: number }): string {
  const cut = r.findings_truncated ? ` (${r.findings} of ${r.findings_total} kept: the report was cut)` : ''
  const unrated = r.unrated ? `; ${r.unrated} without a severity this hub knows` : ''
  return `Imported ${r.findings_total} finding(s) from ${r.tool}${cut}${unrated}.`
}
