import { describe, expect, it } from 'vitest'
import { candidates, terminalText } from './whatIf'

const path = {
  nodes: ['internet', 'eni-1', 'arn:aws:iam::1:role/app', 'capability:admin:1'],
  edges: [['internet', 'eni-1', 'EXPOSED_TO'], ['eni-1', 'arn:aws:iam::1:role/app'], ['arn:aws:iam::1:role/app', 'capability:admin:1', 'CAN_PRIVESC_TO']] as [string, string, string?][],
}

describe('candidates', () => {
  it('offers each hop that has a kind, numbered as the path numbers them', () => {
    const c = candidates(path)
    expect(c.map((x) => x.key)).toEqual(['e0', 'e2'])          // the hop with no kind is left out
    expect(c[0].change).toEqual({ op: 'remove_edge', source: 'internet', target: 'eni-1', kind: 'EXPOSED_TO' })
    expect(c[1].label).toMatch(/^Hop 3: /)
  })

  it('offers a choke point only when it is on this path', () => {
    const c = candidates(path, [
      { node_id: 'arn:aws:iam::1:role/app', label: 'app' }, { node_id: 'arn:aws:iam::1:role/other', label: 'other' }])
    expect(c.filter((x) => x.change.op === 'remove_node').map((x) => x.change)).toEqual([
      { op: 'remove_node', node: 'arn:aws:iam::1:role/app' }])
  })
})

describe('terminalText', () => {
  const t = { terminal: 'x', terminal_kind: 'admin', paths_before: 2, paths_after: 0, reachable_before: true, reachable_after: false }
  it('says cut off only when no route remains at all', () => {
    expect(terminalText(t)).toEqual({ text: 'Cut off: 2 paths before, none after, and no route from the internet remains.', cut: true })
  })
  it('does not call a target cut off because no path is listed', () => {
    const r = terminalText({ ...t, reachable_after: true })
    expect(r.cut).toBe(false)
    expect(r.text).toMatch(/a route from the internet over path edges still exists/)
  })
  it('counts what is left', () => {
    expect(terminalText({ ...t, paths_after: 1, reachable_after: true }).text).toBe('Still reachable: 2 paths before, 1 path after.')
  })
})
