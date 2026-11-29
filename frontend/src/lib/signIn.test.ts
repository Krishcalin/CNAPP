import { describe, expect, it } from 'vitest'
import { afterSignIn, CHANGE_PASSWORD_PATH, opensOnChange } from './signIn'

describe('afterSignIn', () => {
  it('sends an account holding an issued password to change it first', () => {
    expect(afterSignIn({ must_change_password: true })).toBe('change-password')
  })
  it('opens the console for an account with its own password', () => {
    expect(afterSignIn({ must_change_password: false })).toBe('console')
  })
  it('reads the flag the way the hub may store it', () => {
    expect(afterSignIn({ must_change_password: 1 as unknown as boolean })).toBe('change-password')
    expect(afterSignIn(null)).toBe('console')
  })
})

describe('opensOnChange', () => {
  it('opens the change-password form only when asked', () => {
    expect(opensOnChange(new URL(CHANGE_PASSWORD_PATH, 'http://x').search)).toBe(true)
    expect(opensOnChange('?change=0')).toBe(false)
    expect(opensOnChange('')).toBe(false)
  })
})
