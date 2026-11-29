import { describe, it, expect } from 'vitest'
import {
  bannerText, EMPTY_FORM, formProblems, formToBody, globProblem, groupToForm, memberProblem,
  listState, restrictionGroupNames, selectorPhrases, selectsSummary, setByLabel, splitList,
  type VisibilityGroup,
} from './visibility'

const GROUP: VisibilityGroup = {
  group_id: 'vg-000000000001', workspace_id: 'ws-a', name: 'team-a', description: '',
  members: ['111111111111', 'azure.sub.0b1f6471-1bf0-4dda-aec3-aaaa00000001'],
  account_globs: ['3333*'], providers: [],
  selects: { accounts: ['111111111111', '333333333333'], scopes: [] },
}

describe('globProblem mirrors the store', () => {
  // the same cases as tests/test_visibility_groups.py
  it.each(['*', '????????????', '[0-9]*', '[0-9][0-9]*', '*?*', '[!5]*'])(
    'refuses %s, which matches every account', (g) => {
      expect(globProblem(g)).toMatch(/every AWS account/)
    })

  it.each([['111111111111', 'no wildcard'], ['11*[0-9', 'unbalanced'], ['acct-*', 'only digits']])(
    'refuses %s (%s)', (g, why) => {
      expect(globProblem(g)).toContain(why)
    })

  it.each(['1111*', '*9012', '12345678901?', '[12]*0'])('accepts %s', (g) => {
    expect(globProblem(g)).toBeNull()
  })
})

describe('memberProblem', () => {
  it('accepts an account id and a scope uid', () => {
    expect(memberProblem('111111111111')).toBeNull()
    expect(memberProblem('azure.sub.0b1f6471-1bf0-4dda-aec3-aaaa00000001')).toBeNull()
  })
  it('refuses anything else, including the org scope', () => {
    for (const bad of ['org', '1234', 'azure', 'arn:aws:iam::111111111111:role/x', 'nope.x.y']) {
      expect(memberProblem(bad)).not.toBeNull()
    }
  })
})

describe('the group form', () => {
  it('splits free text the way the store keeps it', () => {
    expect(splitList(' 2, 1\n1  3 ,, ')).toEqual(['1', '2', '3'])
    expect(splitList('')).toEqual([])
  })

  it('says everything wrong at once', () => {
    expect(formProblems(EMPTY_FORM)).toEqual([
      'A group needs a name.',
      'A group must select something: name members, account globs or providers.',
    ])
    const bad = { ...EMPTY_FORM, name: 'g', members: 'org', account_globs: '*' }
    const problems = formProblems(bad)
    expect(problems).toHaveLength(2)
    expect(problems[1]).toMatch(/every AWS account/)
  })

  it('a provider alone is a valid selector', () => {
    expect(formProblems({ ...EMPTY_FORM, name: 'all aws', providers: ['aws'] })).toEqual([])
  })

  it('round-trips a group through the form', () => {
    const body = formToBody(groupToForm(GROUP))
    expect(body).toEqual({
      name: 'team-a', description: '', members: [...GROUP.members].sort(),
      account_globs: ['3333*'], providers: [],
    })
  })
})

describe('what a group selects, in words', () => {
  it('counts what the hub resolved', () => {
    expect(selectsSummary(GROUP)).toBe('2 accounts')
    expect(selectsSummary({ ...GROUP, selects: { accounts: ['1'], scopes: ['a', 'b'] } }))
      .toBe('1 account · 2 scopes')
  })
  it('never renders an empty selection as a number', () => {
    expect(selectsSummary({ ...GROUP, selects: { accounts: [], scopes: [] } }))
      .toBe('selects nothing in this workspace today')
    expect(selectsSummary({ ...GROUP, selects: undefined })).toBe('not resolved')
  })
  it('names its selectors', () => {
    expect(selectorPhrases({ ...GROUP, providers: ['gcp'] })).toEqual([
      `members: ${GROUP.members.join(', ')}`, 'account ids like 3333*', 'every gcp scope'])
  })
})

describe('restrictions', () => {
  it('names a deleted group as deleted, and an empty restriction as seeing nothing', () => {
    const r = { workspace_id: 'ws-a', principal: 'alice', set_by: 'root',
                group_ids: ['vg-000000000001', 'vg-00000000dead'] }
    expect(restrictionGroupNames(r, [GROUP])).toEqual(['team-a', 'vg-00000000dead (deleted)'])
    expect(restrictionGroupNames({ ...r, group_ids: [] }, [GROUP]))
      .toEqual(['no group: sees no account or scope'])
  })
  it('says who set it', () => {
    expect(setByLabel('sso:okta')).toBe('set by single sign-on (okta)')
    expect(setByLabel('root')).toBe('set by root')
    expect(setByLabel('')).toBe('set by an administrator')
  })
})

describe('the banner says a view is a subset', () => {
  it('is absent for an unrestricted member', () => {
    expect(bannerText({ workspace_id: 'ws-a', restricted: false, groups: [] })).toBeNull()
    expect(bannerText(null)).toBeNull()
  })
  it('names the groups and says the numbers are not the workspace', () => {
    const one = bannerText({ workspace_id: 'ws-a', restricted: true,
                             groups: [{ group_id: 'g1', name: 'team-a' }] })
    expect(one).toContain('visibility group team-a.')
    expect(one).toContain('not the whole workspace')
    const three = bannerText({ workspace_id: 'ws-a', restricted: true, groups: [
      { group_id: 'g1', name: 'a' }, { group_id: 'g2', name: 'b' }, { group_id: 'g3', name: 'c' }] })
    expect(three).toContain('visibility groups a, b and c.')
  })
  it('says plainly when the member sees nothing at all', () => {
    expect(bannerText({ workspace_id: 'ws-a', restricted: true, groups: [] }))
      .toMatch(/see no account or scope/)
  })
})

// ── review 2026-11-29, CB-8: a failed read is not an empty list ───────────────
describe('listState (CB-8)', () => {
  it('a failed read is an error, never "nobody is restricted"', () => {
    expect(listState(null, '502 Bad Gateway')).toBe('error')
    // even if a stale list is still held, the failure is what is shown
    expect(listState([], '502 Bad Gateway')).toBe('error')
  })
  it('tells loading, empty and rows apart', () => {
    expect(listState(null, '')).toBe('loading')
    expect(listState(undefined, null)).toBe('loading')
    expect(listState([], '')).toBe('empty')
    expect(listState([1], '')).toBe('rows')
  })
  it('with the group list unread, an unmatched id is not called a deleted group', () => {
    const r = { workspace_id: 'ws-a', principal: 'alice', set_by: 'root', group_ids: ['vg-000000000001'] }
    expect(restrictionGroupNames(r, [], false)).toEqual(['vg-000000000001 (group names not loaded)'])
    expect(restrictionGroupNames(r, [], true)).toEqual(['vg-000000000001 (deleted)'])
  })
})
