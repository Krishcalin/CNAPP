import { describe, expect, it } from 'vitest'
import { factText, findProof, hopReasons, proofHeadline, requiresText, strengthTone, verifyNote } from './pathProof'
import type { PathProof } from '../api/types'

const proof = (nodes: string[], over: Partial<PathProof> = {}): PathProof => ({
  entry: nodes[0], terminal: nodes[nodes.length - 1], nodes, hops: [], counts: {},
  hops_total: 0, hops_firm: 0, hops_with_rule: 0, weakest_hop: null, weakest_strength: null,
  terminal_basis: { node: '', kind: null, basis: null, statement: '' }, graph_held: true, ...over,
})

describe('hopReasons', () => {
  const hop = (strength: string, facts: { name: string; value: unknown }[]) =>
    ({ from: 'a', to: 'b', kind: 'CAN_READ_DATA', strength, facts })
  it("reads the edge's stored reasons back from the hop's facts", () => {
    expect(hopReasons(hop('conditioned', [{ name: 'conditioned', value: true },
      { name: 'why_conditioned', value: ['every binding that grants it carries an IAM condition, which the scan does not evaluate'] }])))
      .toEqual(['Conditional: every binding that grants it carries an IAM condition, which the scan does not evaluate.'])
    expect(hopReasons(hop('unverified', [{ name: 'unreadable', value: ['deny-policies'] }])))
      .toEqual(['Not read: IAM deny policies, so a deny there is not ruled out.'])
  })
  it('says a conditional hop stored no reason, and says nothing for a firm one', () => {
    expect(hopReasons(hop('conditioned', [{ name: 'conditioned', value: true }])))
      .toEqual(['The scan marked this hop conditional but stored no reason on it.'])
    expect(hopReasons(hop('established', [{ name: 'conditioned', value: false }]))).toEqual([])
  })
})

describe('findProof', () => {
  const proofs = [proof(['internet', 'a', 'admin']), proof(['internet', 'b', 'admin'])]
  it('matches a path by its exact node sequence', () => {
    expect(findProof(proofs, { nodes: ['internet', 'b', 'admin'] })).toBe(proofs[1])
  })
  it('finds nothing for a path the hub did not prove, rather than the nearest one', () => {
    expect(findProof(proofs, { nodes: ['internet', 'admin'] })).toBeNull()
    expect(findProof(null, { nodes: ['internet', 'a', 'admin'] })).toBeNull()
  })
})

describe('proofHeadline', () => {
  it('says all hops are read from configuration when they are', () => {
    expect(proofHeadline(proof([], { hops_total: 5, hops_firm: 5 }))).toBe('All 5 hops are read from configuration with no condition recorded.')
    expect(proofHeadline(proof([], { hops_total: 1, hops_firm: 1 }))).toBe('All 1 hop is read from configuration with no condition recorded.')
  })
  it('names the weakest hop otherwise', () => {
    expect(proofHeadline(proof([], { hops_total: 5, hops_firm: 3, weakest_hop: 1, weakest_strength: 'unverified' })))
      .toBe('3 of 5 hops are read from configuration with no condition recorded. The weakest is hop 2: unverified.')
  })
  it('says when there is no graph to prove against', () => {
    expect(proofHeadline(proof([], { hops_total: 5, graph_held: false }))).toMatch(/without its graph/)
  })
})

describe('strengthTone', () => {
  it('says how sure the scan is, in three steps', () => {
    expect(['established', 'observed', 'conditioned', 'unverified', 'assumed', 'unknown', 'new'].map(strengthTone))
      .toEqual(['firm', 'firm', 'soft', 'soft', 'soft', 'none', 'none'])
  })
})

describe('requiresText', () => {
  it('reads alternatives as one-of and lists as all-of', () => {
    expect(requiresText([['iam:PassRole'], ['ec2:RunInstances']])).toBe('iam:PassRole, and ec2:RunInstances')
    expect(requiresText([['iam:PassRole'], ['a', 'b', 'c']])).toBe('iam:PassRole, and one of a, b or c')
    expect(requiresText([['iam:CreatePolicyVersion']])).toBe('iam:CreatePolicyVersion')
    expect(requiresText([])).toBe('')
  })
})

describe('factText', () => {
  it('words a property without changing it', () => {
    expect(factText(['IAMPE-19', 'IAMPE-10'])).toBe('IAMPE-19, IAMPE-10')
    expect(factText(false)).toBe('no')
    expect(factText('tcp/22')).toBe('tcp/22')
    expect(factText(24)).toBe('24')
  })
})

describe('verifyNote', () => {
  const h = { known: true, rule_written: true, verify: [{ operation: 'x', members: [], command: 'aws x' }], verify_withheld: 0 }
  it('says nothing when the commands are all there', () => {
    expect(verifyNote(h)).toBeNull()
  })
  it('says why a command was left out', () => {
    expect(verifyNote({ ...h, verify_withheld: 2 })).toMatch(/^2 commands left out: the graph does not hold an id they need/)
  })
  it('tells no rule from a rule with no command', () => {
    expect(verifyNote({ ...h, rule_written: false, verify: [] })).toBe('No re-check command is written for this kind of hop yet.')
    expect(verifyNote({ ...h, verify: [] })).toBe('No re-check command is given for this hop.')
    expect(verifyNote({ ...h, known: false, verify: [] })).toBeNull()
  })
})
