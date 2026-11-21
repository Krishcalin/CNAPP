import { describe, expect, it } from 'vitest'
import {
  byCategory, categoryOf, filterVerdicts, filtersActive, kindCounts, kindOf, postureOf, sections,
  verdictKey, withAccount, NO_CATEGORY, NO_FILTERS, type Verdict,
} from './aiDetections'
import type { AidrDecision } from '../api/types'

function d(over: Partial<AidrDecision> = {}): AidrDecision {
  return {
    detection_id: 'x', detector: 'guard', rule: 'r1', verdict: 'BLOCKED', severity: 'HIGH',
    category: 'prompt-injection', target: 'arn:model/a', principal: 'role/app', reached_model: 0,
    control_held: 1, count: 1, first_seen: null, last_seen: null, first_seen_epoch: 100, last_seen_epoch: 200,
    ...over,
  }
}
const BLOCKED = d({ detection_id: 'b' })
const ALLOWED = d({ detection_id: 'a', verdict: 'ALLOWED', reached_model: 1, control_held: 0, count: 5, last_seen_epoch: 300 })
const FLAGGED = d({ detection_id: 'f', verdict: 'FLAGGED', reached_model: 1, control_held: 0, category: 'jailbreak' })
const BARE = d({ detection_id: 'n', verdict: 'AUDIT', category: null, last_seen_epoch: 50 })
const ALL: Verdict[] = withAccount([BLOCKED, ALLOWED, FLAGGED, BARE], '111')

describe('kindOf', () => {
  it('treats a verdict the console does not know as flagged, never as blocked', () => {
    expect([BLOCKED, ALLOWED, FLAGGED, BARE].map(kindOf)).toEqual(['BLOCKED', 'ALLOWED', 'FLAGGED', 'FLAGGED'])
    expect(kindCounts(ALL)).toEqual({ ALLOWED: 1, FLAGGED: 2, BLOCKED: 1 })
  })
})

describe('withAccount', () => {
  it('names the account on a row that carries none, and keeps one that does', () => {
    expect(ALL.map((x) => x.account)).toEqual(['111', '111', '111', '111'])
    expect(withAccount([d({ account: '999' })], '111')[0].account).toBe('999')
    expect(verdictKey(ALL[0])).toBe('111|b')
  })
})

describe('postureOf', () => {
  it('counts rows, the requests they stand for, and the block rate', () => {
    expect(postureOf(ALL)).toEqual({ verdicts: 4, requests: 8, blocked: 1, reached: 2, blockRate: 33 })
  })

  it('has no block rate when nothing was blocked and nothing reached the model', () => {
    expect(postureOf([BARE]).blockRate).toBeNull()
    expect(postureOf([]).blockRate).toBeNull()
  })
})

describe('byCategory', () => {
  it('files a verdict with no category under a named heading', () => {
    expect(categoryOf(BARE)).toBe(NO_CATEGORY)
  })

  it('puts the category that reached the model first, then the larger, then by name', () => {
    expect(byCategory(ALL).map((c) => [c.category, c.total, c.reached])).toEqual([
      ['prompt-injection', 2, 1], ['jailbreak', 1, 1], [NO_CATEGORY, 1, 0],
    ])
    expect(byCategory(ALL)[0].counts).toEqual({ ALLOWED: 1, FLAGGED: 0, BLOCKED: 1 })
  })
})

describe('filterVerdicts', () => {
  const ids = (f: Partial<typeof NO_FILTERS>) => filterVerdicts(ALL, { ...NO_FILTERS, ...f }).map((x) => x.detection_id)

  it('orders by reached the model, then worst verdict, then most recent', () => {
    // 'n' is an unknown verdict, so it ranks as flagged: above the blocked one
    expect(ids({})).toEqual(['a', 'f', 'n', 'b'])
    expect(filtersActive(NO_FILTERS)).toBe(false)
  })

  it('filters by verdict, reached, category, account and text', () => {
    expect(ids({ kind: 'FLAGGED' })).toEqual(['f', 'n'])
    expect(ids({ reached: true })).toEqual(['a', 'f'])
    expect(ids({ category: NO_CATEGORY })).toEqual(['n'])
    expect(ids({ account: '222' })).toEqual([])
    expect(ids({ q: 'JAILBREAK' })).toEqual(['f'])
    expect(filtersActive({ ...NO_FILTERS, reached: true })).toBe(true)
  })

  it('draws the filtered verdicts in category sections and loses none', () => {
    const s = sections(filterVerdicts(ALL, NO_FILTERS))
    expect(s.map((x) => [x.category, x.items.map((i) => i.detection_id)])).toEqual([
      ['prompt-injection', ['a', 'b']], ['jailbreak', ['f']], [NO_CATEGORY, ['n']],
    ])
  })
})
