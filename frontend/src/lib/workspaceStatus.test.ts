import { describe, it, expect } from 'vitest'
import { readWorkspaceState, workspaceStatusText } from './workspaceStatus'

describe('what a hub answer says about the workspace', () => {
  it('says nothing for an active workspace', () => {
    expect(readWorkspaceState(200, null, undefined)).toBeNull()
    expect(readWorkspaceState(200, 'active', undefined)).toBeNull()
    expect(readWorkspaceState(403, null, 'requires admin role')).toBeNull()
  })
  it('reads a suspended workspace from the header of a read that answered', () => {
    expect(readWorkspaceState(200, 'suspended', undefined))
      .toEqual({ status: 'suspended', reason: null })
  })
  it('reads an archived workspace from the refusal, header or not', () => {
    const detail = 'workspace archived: nothing in it can be read or changed until a ' +
      'platform administrator restores it'
    expect(readWorkspaceState(423, 'archived', detail)).toEqual({ status: 'archived', reason: detail })
    expect(readWorkspaceState(423, null, detail)).toEqual({ status: 'archived', reason: detail })
    expect(readWorkspaceState(423, null, { not: 'a sentence' })).toBeNull()
  })
})

describe('the banner states the status and its reason', () => {
  it('is absent for an active workspace', () => {
    expect(workspaceStatusText(null)).toBeNull()
  })
  it('says a suspended workspace is readable and what is refused', () => {
    const t = workspaceStatusText({ status: 'suspended', reason: null })
    expect(t).toContain('suspended')
    expect(t).toContain('still read it')
    expect(t).toContain('platform administrator')
  })
  it('says why an archived workspace shows nothing', () => {
    const t = workspaceStatusText({ status: 'archived', reason: 'workspace archived: x' })
    expect(t).toContain('archived')
    expect(t).toContain('nothing to show')
  })
  it('falls back to the hub sentence for a status it does not know', () => {
    expect(workspaceStatusText({ status: 'frozen', reason: 'workspace frozen: it is not active' }))
      .toBe('workspace frozen: it is not active')
    expect(workspaceStatusText({ status: 'frozen', reason: null })).toContain('frozen')
  })
})
