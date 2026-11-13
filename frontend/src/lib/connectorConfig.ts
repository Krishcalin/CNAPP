// Connector editor <-> connector config. The editor holds every field as a string; the
// hub validates typed values (cnapp_connectors.validate_config), so each field declares
// its KIND and is converted here, in one tested place, both ways.

// 'jsonlist': a JSON ARRAY of objects (an inbound scanner connector's bindings, P1.9).
export type FieldKind = 'text' | 'select' | 'int' | 'list' | 'textarea' | 'json' | 'jsonlist' | 'bool'

export interface FieldSpec {
  key: string
  label: string
  kind?: FieldKind
  placeholder?: string
  opts?: string[]
  hint?: string
}

/** config -> the editor's string values. A list shows comma-separated, an object as JSON,
 *  a boolean as 'true'/'false'; keys with no field (digest, unknown) are left alone. */
export function toFormValues(config: Record<string, unknown>, fields: FieldSpec[]): Record<string, string> {
  const out: Record<string, string> = {}
  for (const f of fields) {
    const v = config[f.key]
    if (v === undefined || v === null) continue
    if (f.kind === 'jsonlist') out[f.key] = JSON.stringify(v, null, 2)
    else if (Array.isArray(v)) out[f.key] = v.map(String).join(', ')
    else if (typeof v === 'object') out[f.key] = JSON.stringify(v, null, 2)
    else out[f.key] = String(v)
  }
  return out
}

export class FieldError extends Error {}

/** The editor's values -> typed config. A blank field is OMITTED (never sent as ''), so an
 *  optional field the operator cleared falls back to the hub's default. Throws FieldError
 *  naming the field when a value cannot be converted; the hub validates the rest. */
export function fromFormValues(values: Record<string, string>, fields: FieldSpec[]): Record<string, unknown> {
  const out: Record<string, unknown> = {}
  for (const f of fields) {
    const raw = values[f.key]
    if (raw === undefined) continue
    const s = f.kind === 'textarea' ? raw : raw.trim()
    if (s.trim() === '') continue
    switch (f.kind) {
      case 'int': {
        if (!/^-?\d+$/.test(s)) throw new FieldError(`${f.label} must be a whole number`)
        out[f.key] = Number(s)
        break
      }
      case 'list':
        out[f.key] = s.split(',').map((x) => x.trim()).filter((x) => x.length > 0)
        break
      case 'json': {
        let parsed: unknown
        try { parsed = JSON.parse(s) } catch { throw new FieldError(`${f.label} is not valid JSON`) }
        if (parsed === null || typeof parsed !== 'object' || Array.isArray(parsed)) {
          throw new FieldError(`${f.label} must be a JSON object`)
        }
        out[f.key] = parsed
        break
      }
      case 'jsonlist': {
        let parsed: unknown
        try { parsed = JSON.parse(s) } catch { throw new FieldError(`${f.label} is not valid JSON`) }
        if (!Array.isArray(parsed) || !parsed.every((x) => x !== null && typeof x === 'object' && !Array.isArray(x))) {
          throw new FieldError(`${f.label} must be a JSON list of objects`)
        }
        out[f.key] = parsed
        break
      }
      case 'bool':
        out[f.key] = s === 'true'
        break
      default:
        out[f.key] = s
    }
  }
  return out
}
