import { describe, expect, it } from 'vitest'
import { policyCardState, policyConfirmText } from './ssoPolicy'

describe('policyCardState (CB-14)', () => {
  it('an unread policy is unread, never drawn as "not required"', () => {
    expect(policyCardState(null, '503 Service Unavailable')).toBe('unread')
  })
  it('is loading until the hub answers, and known once it has', () => {
    expect(policyCardState(null, '')).toBe('loading')
    expect(policyCardState({ sso_required: false, break_glass: [] }, '')).toBe('known')
    // a failed SAVE over a policy that was read keeps the policy on screen
    expect(policyCardState({ sso_required: true, break_glass: ['root'] }, 'refused')).toBe('known')
  })
})

describe('policyConfirmText (CB-13)', () => {
  it('asks before requiring single sign-on, which ends password sessions', () => {
    expect(policyConfirmText({ sso_required: false }, true)).toMatch(/Every password session except the break-glass accounts is ended/)
  })
  it('asks before reopening password sign-in', () => {
    expect(policyConfirmText({ sso_required: true }, false)).toMatch(/^Allow passwords for everyone\?/)
  })
  it('does not ask to update the break-glass list', () => {
    expect(policyConfirmText({ sso_required: true }, true)).toBeNull()
    expect(policyConfirmText({ sso_required: false }, false)).toBeNull()
  })
})
