/**
 * urlpath.ts — build a hub path from values without letting a value choose the route (R-61).
 *
 * The console used to splice `?scope=` straight into API paths, so a deep link such as
 * `/?scope=111111111111%2Fnotify%3F&copilot=1` turned the copilot's POST into
 * `POST /accounts/111111111111/notify`, sent by the console itself under the victim's
 * session. `safePath` is a template tag: every interpolated value becomes exactly ONE
 * encoded path segment (or part of one), whatever it contains.
 *
 *     safePath`/accounts/${scope}/copilot`
 *
 * encodeURIComponent alone is not enough: '.' and '..' survive it, and the URL parser
 * resolves them (as it does '%2e' and '%2e%2e'), so `/accounts/../copilot` would still
 * leave the segment. Such a value is refused, as is an empty one, before any request.
 * A query string is not a path: build it with URLSearchParams and append it after.
 */

/** A value as one path segment, or an Error when the URL parser would treat it as a dot segment. */
export function pathSegment(v: string | number): string {
  const s = String(v)
  if (s === '' || /^(\.|%2e){1,2}$/i.test(s)) {
    throw new Error(`refusing ${JSON.stringify(s)} as a path segment`)
  }
  return encodeURIComponent(s)
}

/** Template tag: the literal parts verbatim, every value through pathSegment. */
export function safePath(strings: TemplateStringsArray, ...values: (string | number)[]): string {
  let out = strings[0]
  values.forEach((v, i) => { out += pathSegment(v) + strings[i + 1] })
  return out
}
