import { describe, expect, it } from 'vitest'
import { conditionsByHop, edgeReasons, hopConditions } from './hopReasons'
import type { GEdge, GraphFull } from '../api/types'

const graph = (edges: GEdge[]): GraphFull => ({ directed: true, multigraph: true, nodes: [], edges })
const e = (source: string, target: string, kind: string, props: Record<string, unknown> = {}): GEdge =>
  ({ source, target, kind, conditioned: false, ...props })

describe('edgeReasons', () => {
  it('words an eligible Azure role and its activation', () => {
    const r = edgeReasons(e('u', 'admin', 'CAN_PRIVESC_TO', {
      conditioned: true, eligible_roles: ['g1'], activation: 'g1: needs MFA and approval' }))
    expect(r[0]).toMatch(/eligible, not active/)
    expect(r[1]).toBe('Activation: g1: needs MFA and approval.')
  })
  it('words a perimeter with and without an ingress verdict', () => {
    expect(edgeReasons(e('i', 's', 'CAN_READ_DATA', { perimeter: 'accessPolicies/1/servicePerimeters/p',
      ingress: 'no ingress rule admits serviceAccount:a@p.iam.gserviceaccount.com from outside; a perimeter bridge is not read' })))
      .toEqual(['Inside VPC Service Controls perimeter accessPolicies/1/servicePerimeters/p: no ingress rule admits serviceAccount:a@p.iam.gserviceaccount.com from outside; a perimeter bridge is not read.'])
    expect(edgeReasons(e('internet', 's', 'EXPOSED_TO', { perimeter: 'p' }))[0]).toMatch(/needs an ingress rule/)
  })
  it('words an Oracle route condition, a GKE reason, a scopes ceiling and public access prevention', () => {
    expect(edgeReasons(e('internet', 'v', 'EXPOSED_TO', { condition: 'the route table was not read' })))
      .toEqual(['Condition: the route table was not read.'])
    expect(edgeReasons(e('n', 'sa', 'HAS_ROLE', { reason: 'a workload in the cluster must be compromised first' })))
      .toEqual(['Needs: a workload in the cluster must be compromised first.'])
    expect(edgeReasons(e('vm', 'sa', 'HAS_ROLE', { scopes_ceiling: true }))[0]).toMatch(/access scopes/)
    expect(edgeReasons(e('internet', 'b', 'EXPOSED_TO', { public_access_prevention: 'not read' })))
      .toEqual(['Public access prevention: not read.'])
  })
  it('words the stored reasons a hop is conditional', () => {
    expect(edgeReasons(e('a', 'b', 'CAN_PRIVESC_TO', { conditioned: true,
      why_conditioned: ['the role assignment carries a condition (Azure ABAC), which the scan does not evaluate'] })))
      .toEqual(['Conditional: the role assignment carries a condition (Azure ABAC), which the scan does not evaluate.'])
    expect(edgeReasons(e('internet', 'pod', 'EXPOSED_TO', { conditioned: true, why: 'exposed only by a host name' })))
      .toEqual(['Why: exposed only by a host name.'])
  })
  it('names the deny layers that were not read', () => {
    expect(edgeReasons(e('a', 'b', 'CAN_PRIVESC_TO', { unreadable: ['deny-assignments'] })))
      .toEqual(['Not read: Azure deny assignments, so a deny there is not ruled out.'])
    expect(edgeReasons(e('a', 'b', 'CAN_READ_DATA', { unreadable: ['deny-policies', 'other'] }))[0])
      .toBe('Not read: IAM deny policies and other, so a deny there is not ruled out.')
  })
  it('says nothing for an edge that stores no reason', () => {
    expect(edgeReasons(e('a', 'b', 'HAS_ROLE', { unreadable: [], scopes_ceiling: false }))).toEqual([])
  })
})

describe('hopConditions', () => {
  const path = { edges: [['internet', 'vm', 'EXPOSED_TO'], ['vm', 'sa', 'HAS_ROLE'], ['sa', 'admin', 'CAN_PRIVESC_TO'], ['admin', 'data', undefined]] as [string, string, string?][] }
  const g = graph([
    e('internet', 'vm', 'EXPOSED_TO'),
    e('vm', 'sa', 'HAS_ROLE', { conditioned: true, scopes_ceiling: true }),
    e('sa', 'admin', 'CAN_PRIVESC_TO', { unreadable: ['deny-assignments'] }),
  ])
  it('lists only the hops with something to say, in path order', () => {
    const out = hopConditions(path, g)
    expect(out.map((h) => [h.from, h.to, h.known, h.conditioned])).toEqual([
      ['vm', 'sa', true, true], ['sa', 'admin', true, false], ['admin', 'data', false, false]])
    expect(out[2].reasons[0]).toMatch(/not an edge of the stored graph/)
  })
  it('prefers the edge of the kind the path took', () => {
    const two = graph([e('a', 'b', 'HAS_ROLE'), e('a', 'b', 'CAN_READ_DATA', { conditioned: true, condition: 'x' })])
    expect(hopConditions({ edges: [['a', 'b', 'CAN_READ_DATA']] }, two)[0].reasons).toEqual(['Condition: x.'])
    expect(hopConditions({ edges: [['a', 'b', 'HAS_ROLE']] }, two)).toEqual([])
  })
  it('says when a conditioned hop stores no reason, never a blank', () => {
    const out = hopConditions({ edges: [['a', 'b', 'K']] }, graph([e('a', 'b', 'K', { conditioned: true })]))
    expect(out[0].reasons).toEqual(['The scan marked this hop conditional but stored no reason on it.'])
  })
  it('gives one entry per hop, in path order, for the canvas', () => {
    expect(conditionsByHop(path, g).map((h) => h?.from ?? null)).toEqual([null, 'vm', 'sa', 'admin'])
  })
  it('reports every hop unknown when no graph loaded', () => {
    expect(hopConditions({ edges: [['a', 'b', 'K']] }, null)[0].known).toBe(false)
  })
})
