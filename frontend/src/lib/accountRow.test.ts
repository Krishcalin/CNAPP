import { describe, it, expect } from 'vitest'
import { accountRow, ENABLE_NEEDS_SUPERADMIN, type Viewer } from './accountRow'
import type { AppUser } from '../api/roles'

const admin: Viewer = { username: 'anna', known: true, isSuperadmin: false, isAdmin: true }
const root: Viewer = { username: 'root', known: true, isSuperadmin: true, isAdmin: true }
const day = () => '1 Dec'

const user = (over: Partial<AppUser> = {}): AppUser => ({
  username: 'pat', display_name: 'Pat', status: 'active', must_change_password: 0,
  last_login_at: 1_800_000_000, role: 'analyst', ...over,
})

describe('accountRow', () => {
  it('describes an ordinary account and offers both actions to its admin', () => {
    const row = accountRow(user(), admin, day)
    expect(row.detail).toBe('active · last signed in 1 Dec')
    expect(row).toMatchObject({
      withheld: null, canReset: true, canToggle: true, toggleLabel: 'Disable', toggleBlocked: '',
    })
  })

  it('says when a password must be changed and when nobody has signed in', () => {
    const row = accountRow(user({ must_change_password: 1, last_login_at: null }), admin, day)
    expect(row.detail).toBe('active · must change password · never signed in')
  })

  it('shows the reason for a withheld row and never "never signed in"', () => {
    const reason = 'this account is not this workspace\'s alone, so its details are shown '
      + 'to a platform superadmin only'
    const row = accountRow({ username: 'victor', role: 'auditor', withheld: reason }, admin, day)
    expect(row.detail).toBe(reason)
    expect(row.detail).not.toContain('never signed in')
    expect(row.detail).not.toContain('undefined')
    expect(row).toMatchObject({ withheld: reason, canReset: false, canToggle: false })
    expect(row.toggleBlocked).toBe(reason)
  })

  it('does not offer Enable to a workspace admin, and says why in the row', () => {
    const row = accountRow(user({ status: 'disabled' }), admin, day)
    expect(row.toggleLabel).toBe('Enable')
    expect(row.canToggle).toBe(false)
    expect(row.toggleBlocked).toBe(ENABLE_NEEDS_SUPERADMIN)
    expect(row.detail).toContain(ENABLE_NEEDS_SUPERADMIN)
    expect(row.canReset).toBe(true)
  })

  it('offers Enable to a platform superadmin', () => {
    const row = accountRow(user({ status: 'disabled' }), root, day)
    expect(row).toMatchObject({ toggleLabel: 'Enable', canToggle: true, toggleBlocked: '' })
    expect(row.detail).not.toContain(ENABLE_NEEDS_SUPERADMIN)
  })

  it('stays optimistic when the session could not be read', () => {
    const unknown: Viewer = { username: null, known: false, isSuperadmin: false, isAdmin: true }
    expect(accountRow(user({ status: 'disabled' }), unknown, day).canToggle).toBe(true)
  })

  it('does not let anyone disable their own account', () => {
    const row = accountRow(user({ username: 'anna' }), admin, day)
    expect(row.canToggle).toBe(false)
    expect(row.toggleBlocked).toBe('You cannot disable your own account')
  })

  it('offers nothing to a member who is not an admin', () => {
    const reader: Viewer = { username: 'r', known: true, isSuperadmin: false, isAdmin: false }
    expect(accountRow(user(), reader, day)).toMatchObject({ canReset: false, canToggle: false })
  })
})
