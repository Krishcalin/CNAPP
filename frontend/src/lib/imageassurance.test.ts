import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it, expect } from 'vitest'
import {
  computeImageAssurance, imageState, imageCounts, countsOf, licenseNote, notEvaluatedReason,
  evaluateImage, DEFAULT_POLICY,
} from './imageassurance'
import type { RegistryImage, IngestedVuln, ImageAssurance } from '../api/types'

function image(node: string, over: Partial<RegistryImage> = {}): RegistryImage {
  return { node_id: node, repository: node, image_uri: node, digest: 'sha256:' + node, subject_key: node,
    deployed: true, scan_sources: [], vuln_count: 0, critical: 0, high: 0, ...over }
}
function vuln(node: string, over: Partial<IngestedVuln> = {}): IngestedVuln {
  return { node_id: node, cve: 'CVE-2099-1', package: 'openssl', severity: 'LOW', kev: false,
    suppressed: false, on_attack_path: false, reachable_from_internet: false, fixed_version: '1.1',
    ...over } as IngestedVuln
}

// CA-2: the screen showed a green "Pass" on images the gate never evaluated.
describe('imageState', () => {
  it('an image the hub marks evaluated:false is not a pass', () => {
    expect(imageState({ evaluated: false, passed: null })).toBe('not_evaluated')
    // even if a hub sent passed:true beside it, the unevaluated mark wins
    expect(imageState({ evaluated: false, passed: true })).toBe('not_evaluated')
  })
  it('a withheld verdict is not a pass', () => {
    expect(imageState({ passed: null })).toBe('not_evaluated')
  })
  it('evaluated rows keep their verdict; an older hub row is read as it was meant', () => {
    expect(imageState({ evaluated: true, passed: true })).toBe('pass')
    expect(imageState({ evaluated: true, passed: false })).toBe('blocked')
    expect(imageState({ passed: true })).toBe('pass')
    expect(imageState({ passed: false })).toBe('blocked')
  })
})

describe('imageCounts / countsOf', () => {
  const rows = [{ evaluated: true, passed: true }, { evaluated: true, passed: false },
    { evaluated: false, passed: null }, { evaluated: false, passed: null }]
  it('counts the three states separately', () => {
    expect(imageCounts(rows)).toEqual({ total: 4, passed: 1, failed: 1, not_evaluated: 2 })
  })
  it('uses the counts the hub sent, and derives not_evaluated for an older hub', () => {
    const v = { policy: DEFAULT_POLICY, images: rows, counts: { total: 4, passed: 1, failed: 1, not_evaluated: 2 } } as ImageAssurance
    expect(countsOf(v).not_evaluated).toBe(2)
    const old = { policy: DEFAULT_POLICY, images: rows, counts: { total: 4, passed: 1, failed: 3 } } as ImageAssurance
    expect(countsOf(old)).toEqual({ total: 4, passed: 1, failed: 1, not_evaluated: 2 })
  })
})

describe('computeImageAssurance (the sample mirror of the hub)', () => {
  it('an image with nothing ingested is not evaluated, with the reason', () => {
    const r = computeImageAssurance([image('never')], [])
    expect(r.images[0].evaluated).toBe(false)
    expect(r.images[0].passed).toBeNull()
    expect(r.images[0].reason).toMatch(/nothing to evaluate/)
    expect(r.counts).toEqual({ total: 1, passed: 0, failed: 0, not_evaluated: 1 })
  })
  it('registry-scan criticals do not become a gate pass', () => {
    const img = image('native', { vuln_count: 5, critical: 3, high: 2, scan_sources: ['ecr-native-scan'] })
    const r = computeImageAssurance([img], [])
    expect(imageState(r.images[0])).toBe('not_evaluated')
    expect(r.images[0].reason).toContain('5 CVEs on it (3 critical, 2 high) from ecr-native-scan')
    expect(r.counts.passed).toBe(0)
  })
  it('ingested CVEs are evaluated: a KEV blocks, a low CVE passes', () => {
    const r = computeImageAssurance([image('a'), image('b')],
      [vuln('a', { kev: true }), vuln('b')])
    expect(r.images.map(imageState)).toEqual(['blocked', 'pass'])
    expect(r.counts).toEqual({ total: 2, passed: 1, failed: 1, not_evaluated: 0 })
  })
  it('an ingested document with no CVE is an evaluated pass', () => {
    const r = computeImageAssurance([image('doc')], [], DEFAULT_POLICY, { documented: ['doc'] })
    expect(imageState(r.images[0])).toBe('pass')
    expect(r.images[0].license_evaluated).toBe(false)
  })
  it('a denied license in the image own SBOM blocks that image only', () => {
    const ctx = {
      snapshots: [{ snapshot_id: 's-a', node_id: 'a', ingested_epoch: 2 }, { snapshot_id: 's-b', node_id: 'b', ingested_epoch: 2 }],
      components: [
        { snapshot_id: 's-a', purl_identity: 'pkg:npm/some-tool', name: 'some-tool', license_spdx: 'AGPL-3.0-only' },
        { snapshot_id: 's-b', purl_identity: 'pkg:npm/fine', name: 'fine', license_spdx: 'MIT' }],
      licenseFindings: [{ purl_identity: 'pkg:npm/some-tool', verdict: 'deny' }, { purl_identity: 'pkg:npm/fine', verdict: 'review' }],
    }
    const r = computeImageAssurance([image('a'), image('b')], [], DEFAULT_POLICY, ctx)
    expect(r.images[0].violations).toEqual(['denied license AGPL-3.0-only in some-tool'])
    expect(imageState(r.images[0])).toBe('blocked')
    expect(imageState(r.images[1])).toBe('pass')
    expect(r.images[1].license_evaluated).toBe(true)
    const off = computeImageAssurance([image('a')], [], { ...DEFAULT_POLICY, block_license_deny: false }, ctx)
    expect(imageState(off.images[0])).toBe('pass')
  })
  it('declares the accounts it does not cover the way the hub does', () => {
    const r = computeImageAssurance([], [])
    expect(r.accounts_without_scan).toEqual([])
    expect(r.accounts_without_scan_total).toBe(0)
  })
})

describe('licenseNote', () => {
  it('says the license rule did not run when the policy uses it and no SBOM is stored', () => {
    expect(licenseNote({ license_evaluated: false }, DEFAULT_POLICY)).toMatch(/not evaluated/)
  })
  it('is silent when the rule ran, the policy does not use it, or the hub did not say', () => {
    expect(licenseNote({ license_evaluated: true }, DEFAULT_POLICY)).toBeNull()
    expect(licenseNote({ license_evaluated: false }, { ...DEFAULT_POLICY, block_license_deny: false })).toBeNull()
    expect(licenseNote({}, DEFAULT_POLICY)).toBeNull()
  })
})

describe('notEvaluatedReason / evaluateImage', () => {
  it('names nothing from the graph when the graph holds no CVE on the image', () => {
    expect(notEvaluatedReason(image('x'))).not.toMatch(/scan graph/)
  })
  it('license denies are violations only when the policy blocks them', () => {
    const d = [{ license_spdx: 'GPL-3.0-only', name: 'lib' }]
    expect(evaluateImage(DEFAULT_POLICY, [], d)).toEqual(['denied license GPL-3.0-only in lib'])
    expect(evaluateImage({ ...DEFAULT_POLICY, block_license_deny: false }, [], d)).toEqual([])
  })
})

// The bundled sample: its registry images carry registry-scan CVEs and no ingested rows,
// which is exactly the case this screen used to paint green.
describe('sample fixtures', () => {
  const read = <T>(f: string): T => JSON.parse(readFileSync(join(process.cwd(), 'public', 'sample', f), 'utf-8'))
  const r = computeImageAssurance(read<RegistryImage[]>('registry_images.json'), read<IngestedVuln[]>('vulns.json'),
    DEFAULT_POLICY, { snapshots: read('sbom_snapshots.json'), components: read('components.json'), licenseFindings: read('license_findings.json') })
  it('no image with registry-scan CVEs and nothing ingested reads as a pass', () => {
    expect(r.images.length).toBeGreaterThan(0)
    for (const img of r.images) {
      if (img.evaluated === false) expect(imageState(img)).toBe('not_evaluated')
    }
    expect(r.counts.total).toBe(r.counts.passed + r.counts.failed + r.counts.not_evaluated)
  })
})
