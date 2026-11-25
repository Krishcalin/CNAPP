/**
 * The console's scope grammar (lib/scopes.ts) and the sample scope fixtures it reads.
 * tests/test_console_scopes.py holds the prefix table to engine/cnapp_ref.py; these
 * hold the functions built on it, and ground them in the fixtures the sample console
 * shows (which scripts/gen_scope_samples.py made from the hub's own answers).
 */
import { describe, it, expect } from 'vitest'
import fs from 'node:fs'
import path from 'node:path'
import {
  providerOf, kindOf, isAwsScope, scopeLabel, scopeKindLabel, scopeCaption, groupScopes,
  statusTone, PROVIDER_LABEL, PROVIDER_ORDER, SCOPE_AWARE_ROUTES,
  isValidScope, resolveScopeParam, SCOPE_KINDS, NATIVE_ID,
} from './scopes'
import type { ScopeRow, Clouds } from '../api/types'

const SAMPLE = path.resolve(__dirname, '../../public/sample')
const read = <T>(f: string): T => JSON.parse(fs.readFileSync(path.join(SAMPLE, f), 'utf8'))

const row = (over: Partial<ScopeRow>): ScopeRow => ({
  scope_uid: 'azure.sub.s', provider: 'azure', kind: 'sub', native_id: 's', parent_uid: null,
  connection_id: 'conn-000000000001', display_name: '', lifecycle: 'in_scope', billable: true,
  status: 'active', ...over,
})

describe('providerOf', () => {
  it('reads an AWS account, every dotted prefix, and nothing else', () => {
    expect(providerOf('org')).toBeNull()
    expect(providerOf('')).toBeNull()
    expect(providerOf('123456789012')).toBe('aws')
    expect(providerOf('12345')).toBeNull()
    expect(providerOf('azure.tenant.0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55')).toBe('azure')
    expect(providerOf('azure.mg.contoso-prod')).toBe('azure')
    expect(providerOf('k8s.cluster.6f1d2c3b')).toBe('kubernetes')
    expect(providerOf('ali.rd.rd-1')).toBe('alibaba')
    expect(providerOf('gcp.project.p-1')).toBe('gcp')
    // an OCID has dots of its own; the native id is everything after the kind
    expect(providerOf('oracle.tenancy.ocid1.tenancy.oc1..aaaa')).toBe('oracle')
    expect(providerOf('azure.tenant')).toBeNull()
    expect(providerOf('azure.tenant.')).toBeNull()
    expect(providerOf('nope.x.y')).toBeNull()
  })
  it('kindOf follows it', () => {
    expect(kindOf('123456789012')).toBe('account')
    expect(kindOf('k8s.cluster.u')).toBe('cluster')
    expect(kindOf('org')).toBeNull()
    expect(isAwsScope('123456789012')).toBe(true)
    expect(isAwsScope('azure.sub.s')).toBe(false)
  })
})

describe('labels', () => {
  it('prefer the display name, then the native id, then the uid', () => {
    expect(scopeLabel(row({ display_name: 'prod', native_id: 's' }), 'azure.sub.s')).toBe('prod')
    expect(scopeLabel(row({ display_name: '', native_id: 's' }), 'azure.sub.s')).toBe('s')
    expect(scopeLabel(null, 'oracle.tenancy.ocid1.a.b')).toBe('ocid1.a.b')
    expect(scopeLabel(null, '123456789012')).toBe('123456789012')
  })
  it('name the cloud and the kind', () => {
    expect(scopeKindLabel('azure.tenant.t')).toBe('Azure tenant')
    expect(scopeKindLabel('azure.mg.m')).toBe('Azure management group')
    expect(scopeKindLabel('k8s.cluster.c')).toBe('Kubernetes cluster')
    expect(scopeKindLabel('123456789012')).toBe('AWS account')
    expect(scopeKindLabel('org')).toBe('Scope')
  })
  it('caption: the organization, an account, or a named scope -- the AWS strings unchanged', () => {
    expect(scopeCaption('org')).toBe('Organization')
    expect(scopeCaption('123456789012')).toBe('Account 123456789012')
    expect(scopeCaption('k8s.cluster.abc')).toBe('Kubernetes cluster abc')
  })
  it('statusTone knows the four statuses and never invents one', () => {
    expect(statusTone('active').fg).toBe('var(--low)')
    expect(statusTone('denied').fg).toBe('var(--crit)')
    expect(statusTone(null).label).toBe('unknown')
    expect(statusTone('odd').label).toBe('odd')
  })
})

describe('groupScopes', () => {
  const rows: ScopeRow[] = [
    row({ scope_uid: 'k8s.cluster.c', provider: 'kubernetes', kind: 'cluster', native_id: 'c', display_name: 'cluster' }),
    row({ scope_uid: 'azure.sub.b', kind: 'sub', native_id: 'b', parent_uid: 'azure.mg.m', display_name: 'b-sub' }),
    row({ scope_uid: 'azure.mg.m', kind: 'mg', native_id: 'm', display_name: 'mg' }),
    row({ scope_uid: 'azure.sub.a', kind: 'sub', native_id: 'a', parent_uid: 'azure.mg.m', display_name: 'a-sub' }),
    row({ scope_uid: 'azure.sub.orphan', kind: 'sub', native_id: 'orphan', parent_uid: 'azure.mg.elsewhere', display_name: 'orphan' }),
    row({ scope_uid: '123456789012', provider: 'aws', kind: 'account', native_id: '123456789012' }),
  ]
  it('orders providers as the hub does, each root followed by its children in depth', () => {
    const g = groupScopes(rows)
    expect(g.map((x) => x.provider)).toEqual(['aws', 'azure', 'kubernetes'])
    const az = g[1].rows.map((r) => [r.scope_uid, r.depth])
    expect(az).toEqual([['azure.mg.m', 0], ['azure.sub.a', 1], ['azure.sub.b', 1], ['azure.sub.orphan', 0]])
  })
  it('a parent nobody can see makes a root, never a dropped row', () => {
    const g = groupScopes(rows)
    expect(g.flatMap((x) => x.rows).length).toBe(rows.length)
  })
  it("orders providers as the hub does, which is not the alphabet's order", () => {
    const g = groupScopes([
      row({ scope_uid: 'k8s.cluster.c', provider: 'kubernetes', kind: 'cluster', native_id: 'c' }),
      row({ scope_uid: 'ali.rd.r', provider: 'alibaba', kind: 'rd', native_id: 'r' }),
      row({ scope_uid: 'azure.sub.s', provider: 'azure', kind: 'sub', native_id: 's' }),
    ])
    expect(g.map((x) => x.provider)).toEqual(['azure', 'alibaba', 'kubernetes'])
  })
  it('a cycle in bad data is still listed', () => {
    const cyc = [row({ scope_uid: 'azure.mg.x', kind: 'mg', native_id: 'x', parent_uid: 'azure.mg.y' }),
                 row({ scope_uid: 'azure.mg.y', kind: 'mg', native_id: 'y', parent_uid: 'azure.mg.x' })]
    expect(groupScopes(cyc)[0].rows.map((r) => r.scope_uid).sort()).toEqual(['azure.mg.x', 'azure.mg.y'])
  })
  it('PROVIDER_ORDER and PROVIDER_LABEL name the same providers', () => {
    expect(new Set(PROVIDER_ORDER)).toEqual(new Set(Object.keys(PROVIDER_LABEL)))
  })
})

describe('the sample scope fixtures', () => {
  const scopes = read<ScopeRow[]>('scopes.json')
  const clouds = read<Clouds>('org_clouds.json')
  it('every row parses to the provider it says it is', () => {
    for (const s of scopes) expect(providerOf(s.scope_uid), s.scope_uid).toBe(s.provider)
    expect(new Set(scopes.map((s) => s.provider))).toEqual(new Set(['aws', 'azure', 'kubernetes']))
  })
  it('groupScopes lists every non-AWS row once', () => {
    const others = scopes.filter((s) => s.provider !== 'aws')
    const listed = groupScopes(others).flatMap((g) => g.rows.map((r) => r.scope_uid)).sort()
    expect(listed).toEqual(others.map((s) => s.scope_uid).sort())
  })
  it('a scanned scope has its four views, each saying scanned, and an unscanned one has none', () => {
    for (const s of scopes.filter((x) => x.provider !== 'aws')) {
      const files = ['summary', 'catalog', 'paths', 'graph'].map((v) => `scope_${s.scope_uid}_${v}.json`)
      const present = files.filter((f) => fs.existsSync(path.join(SAMPLE, f)))
      expect(present.length === 0 || present.length === 4, `${s.scope_uid}: ${present}`).toBe(true)
      for (const f of present) {
        const body = read<{ scope_uid: string; provider: string; scanned: boolean }>(f)
        expect(body.scanned).toBe(true)
        expect(body.provider).toBe(s.provider)
        expect(body.scope_uid).toBe(s.scope_uid)
      }
    }
  })
  it('posture by cloud names only known providers and withholds a posture nobody measured', () => {
    for (const p of clouds.providers) {
      expect(Object.keys(PROVIDER_LABEL)).toContain(p.provider)
      if (p.scanned === 0) expect(p.posture_score).toBeNull()
      expect(p.scopes_by_posture.length).toBeLessThanOrEqual(p.scopes_by_posture_total)
    }
    expect(typeof clouds.computed_at).toBe('number')
  })
})

describe('SCOPE_AWARE_ROUTES', () => {
  it('names routes the app actually has, so a typo cannot silently gate a screen', () => {
    const app = fs.readFileSync(path.resolve(__dirname, '../App.tsx'), 'utf8')
    const declared = new Set([...app.matchAll(/path="([^"]+)"/g)].map((m) => m[1]))
    for (const r of SCOPE_AWARE_ROUTES) expect(declared.has(r), r).toBe(true)
    for (const r of ['/', '/findings', '/attack-paths', '/inventory']) expect(SCOPE_AWARE_ROUTES.has(r)).toBe(true)
  })
})

describe('the scope-aware screens', () => {
  it("each reads the hub's `scanned` and renders NotScanned in place of its data, never an empty estate", () => {
    for (const f of ['routes/Overview.tsx', 'routes/Findings.tsx', 'routes/AttackPaths.tsx', 'routes/Inventory.tsx', 'routes/Apis.tsx']) {
      const src = fs.readFileSync(path.resolve(__dirname, '..', f), 'utf8')
      expect(src, f).toMatch(/import \{ NotScanned \} from '\.\.\/components\/NotScanned'/)
      // the gate itself: an `if` on `scanned` that returns or opens a block, not merely a
      // mention of the field somewhere in the file
      expect(src, f).toMatch(/if \(.*scanned\) (\{|return)/)
      expect(src, f).toMatch(/<NotScanned /)
    }
  })
})

describe('R-61 a scope read from the URL is validated against the grammar', () => {
  it('accepts the organization, an AWS account and a well-formed scope uid', () => {
    expect(isValidScope('org')).toBe(true)
    expect(isValidScope('123456789012')).toBe(true)
    expect(isValidScope('azure.tenant.0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55')).toBe(true)
    expect(isValidScope('oracle.tenancy.ocid1.tenancy.oc1..aaaa')).toBe(true)
    expect(isValidScope('k8s.cluster.6f1d2c3b')).toBe(true)
    expect(isValidScope('gcp.project.p-1')).toBe(true)
    expect(isValidScope('ali.rd.rd-1')).toBe(true)
  })

  it("refuses the review's attack strings and anything else that is not a scope", () => {
    for (const s of [
      '111111111111/notify?', '../org/vulndb/refresh?', '../scans/schedule-tick?',
      '123456789012/validate?org_mode=true&x=', '../org/vulns?', '..', '.', '',
      'azure.tenant.x/../../notify', 'azure.tenant.a b', 'azure.tenant.a?b', 'azure.tenant.a#b',
      'azure.cluster.x',       // a kind the prefix does not carry (cnapp_ref._SCOPE_PREFIX)
      'k8s.tenant.x', 'nope.x.y', '1234567890123', '12345678901a', ' 123456789012',
      '__proto__.x.y', 'constructor.x.y', 'azure..x', 'azure.tenant.',
    ]) expect(isValidScope(s), JSON.stringify(s)).toBe(false)
  })

  it('resolveScopeParam: absent is the organization; an invalid value falls back with the rejected value named', () => {
    expect(resolveScopeParam(null)).toEqual({ scope: 'org', rejected: null })
    expect(resolveScopeParam('')).toEqual({ scope: 'org', rejected: null })
    expect(resolveScopeParam('123456789012')).toEqual({ scope: '123456789012', rejected: null })
    expect(resolveScopeParam('111111111111/notify?'))
      .toEqual({ scope: 'org', rejected: '111111111111/notify?' })
    expect(resolveScopeParam('../org/vulndb/refresh?'))
      .toEqual({ scope: 'org', rejected: '../org/vulndb/refresh?' })
  })

  it("every kind cnapp_ref allows a prefix is in SCOPE_KINDS, and the native-id rule is the hub's", () => {
    // tests/test_console_scopes.py pins both tables to engine/cnapp_ref.py
    expect(SCOPE_KINDS.azure).toEqual(['tenant', 'mg', 'sub'])
    expect(SCOPE_KINDS.k8s).toEqual(['cluster'])
    expect(NATIVE_ID.source).toBe('^[A-Za-z0-9._:-]+$')
  })

  it('the sample scopes are all valid', () => {
    for (const r of read<ScopeRow[]>('scopes.json')) expect(isValidScope(r.scope_uid), r.scope_uid).toBe(true)
  })

  it('ScopeProvider reads ?scope= through resolveScopeParam, never raw', () => {
    const src = fs.readFileSync(path.resolve(__dirname, '../state/ScopeProvider.tsx'), 'utf8')
    expect(src).toMatch(/resolveScopeParam\(params\.get\('scope'\)\)/)
    expect(src).not.toMatch(/params\.get\('scope'\)\s*\|\|/)
  })
})
