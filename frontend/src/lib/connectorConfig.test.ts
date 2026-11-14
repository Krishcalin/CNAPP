import { describe, expect, it } from 'vitest'
import { FieldError, fromFormValues, toFormValues, type FieldSpec } from './connectorConfig'

const FIELDS: FieldSpec[] = [
  { key: 'host', label: 'Host' },
  { key: 'port', label: 'Port', kind: 'int' },
  { key: 'to', label: 'Recipients', kind: 'list' },
  { key: 'ca_pem', label: 'CA', kind: 'textarea' },
  { key: 'field_map', label: 'Field map', kind: 'json' },
  { key: 'status_sync', label: 'Sync', kind: 'bool' },
  { key: 'format', label: 'Format', kind: 'select', opts: ['cef', 'leef'] },
]

describe('fromFormValues', () => {
  it('converts each kind and omits blanks rather than sending empty strings', () => {
    expect(fromFormValues({
      host: ' siem.acme.example ', port: '6514', to: 'a@x.example, b@x.example,',
      ca_pem: '-----BEGIN CERTIFICATE-----\nMIIB\n', field_map: '{"customfield_1": "${account}"}',
      status_sync: 'true', format: 'leef',
    }, FIELDS)).toEqual({
      host: 'siem.acme.example', port: 6514, to: ['a@x.example', 'b@x.example'],
      ca_pem: '-----BEGIN CERTIFICATE-----\nMIIB\n', field_map: { customfield_1: '${account}' },
      status_sync: true, format: 'leef',
    })
    expect(fromFormValues({ host: '', port: '  ', to: '' }, FIELDS)).toEqual({})
  })
  it('names the field that cannot be converted', () => {
    expect(() => fromFormValues({ port: '65k' }, FIELDS)).toThrow(FieldError)
    expect(() => fromFormValues({ port: '65k' }, FIELDS)).toThrow(/Port/)
    expect(() => fromFormValues({ field_map: '{bad' }, FIELDS)).toThrow(/Field map is not valid JSON/)
    expect(() => fromFormValues({ field_map: '[1]' }, FIELDS)).toThrow(/JSON object/)
  })
  it('a false toggle is sent as false, not omitted', () => {
    expect(fromFormValues({ status_sync: 'false' }, FIELDS)).toEqual({ status_sync: false })
  })
})

describe('toFormValues', () => {
  it('round-trips through the editor', () => {
    const cfg = { host: 'h.example', port: 6514, to: ['a@x.example', 'b@x.example'],
      field_map: { cf: { by_severity: { CRITICAL: 'Sev1' } } }, status_sync: true, digest: { enabled: true } }
    const form = toFormValues(cfg, FIELDS)
    expect(form).toEqual({ host: 'h.example', port: '6514', to: 'a@x.example, b@x.example',
      field_map: JSON.stringify(cfg.field_map, null, 2), status_sync: 'true' })
    const { digest: _digest, ...rest } = cfg
    expect(fromFormValues(form, FIELDS)).toEqual(rest)
  })
})

describe('jsonlist (an inbound scanner connector\'s bindings, P1.9)', () => {
  const B: FieldSpec[] = [{ key: 'bindings', label: 'Bindings', kind: 'jsonlist' }]
  it('round-trips a list of objects', () => {
    const cfg = { bindings: [{ project: 'web', account: '123456789012' }] }
    const form = toFormValues(cfg, B)
    expect(form.bindings).toBe(JSON.stringify(cfg.bindings, null, 2))
    expect(fromFormValues(form, B)).toEqual(cfg)
  })
  it('refuses anything that is not a list of objects, naming the field', () => {
    expect(() => fromFormValues({ bindings: '{"project": "web"}' }, B)).toThrow(/Bindings must be a JSON list/)
    expect(() => fromFormValues({ bindings: '["web"]' }, B)).toThrow(/JSON list of objects/)
    expect(() => fromFormValues({ bindings: '[{' }, B)).toThrow(/Bindings is not valid JSON/)
  })
})
