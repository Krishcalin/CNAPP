/**
 * csv.ts — the console's one CSV writer (R-63).
 *
 * A CSV cell here is often a value the scanned account controls: a finding's affected
 * resource is the engine's resource name, and for an EC2 check that is the instance's
 * Name tag (any printable text, set by anyone with ec2:CreateTags on one instance).
 * Excel and LibreOffice evaluate a field that begins with = + - @ (a leading tab or CR
 * is stripped first), quoted or not, so `=HYPERLINK(...)` in a tag became a live
 * formula in the operator's spreadsheet.
 *
 * Following OWASP's CSV-injection guidance, a string cell that begins with one of those
 * characters is prefixed with an apostrophe, which a spreadsheet reads as "this is
 * text", and every cell is quoted with embedded quotes doubled. A finite number is
 * written as itself: it is not text a formula can hide in.
 */

/** The characters a spreadsheet treats as the start of a formula. */
const FORMULA_START = /^[=+\-@\t\r]/

/** One CSV field: neutralised, then quoted. */
export function csvCell(v: unknown): string {
  let s: string
  if (v == null) s = ''
  else if (typeof v === 'number' && Number.isFinite(v)) s = String(v)
  else {
    s = String(v)
    if (FORMULA_START.test(s)) s = `'${s}`
  }
  return `"${s.replace(/"/g, '""')}"`
}

/** Rows to CSV text, every cell through csvCell (the header row too). */
export function toCsv(rows: readonly (readonly unknown[])[]): string {
  return rows.map((r) => r.map(csvCell).join(',')).join('\n')
}
