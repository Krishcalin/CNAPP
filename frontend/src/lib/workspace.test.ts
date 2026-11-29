/**
 * R-60: the console's main data layer never sent X-Workspace-Id. The hub then resolved
 * the workspace itself (hub/cnapp_api.workspace_ctx): a sole membership, else the
 * default workspace. An analyst in two workspaces got 403 on every screen, or, as a
 * member of ws-default as well, silently read ws-default under the caption
 * "Organization".
 *
 * lib/workspace.chooseWorkspace decides which workspace the console reads and whether
 * the header is sent. With one workspace nothing changes: no header, no picker.
 */
import { describe, it, expect } from 'vitest'
import { accountsRefusedQuietly, adminWorkspace, chooseWorkspace, workspaceHeaders, isWorkspaceId, ALL_WORKSPACES } from './workspace'

const me = (memberships: Record<string, string>, is_superadmin = false) => ({ memberships, is_superadmin })
const choose = (over: Partial<Parameters<typeof chooseWorkspace>[0]>) =>
  chooseWorkspace({ me: null, all: null, requested: null, current: null, ...over })

describe('R-60 one workspace behaves as before', () => {
  it('a sole membership sends no header and offers no choice', () => {
    const w = choose({ me: me({ 'ws-acme': 'viewer' }) })
    expect(w.active).toBeNull()
    expect(workspaceHeaders(w.active)).toEqual({})
    expect(w.options.length).toBeLessThanOrEqual(1)
    expect(w.urlValue).toBeNull()
  })

  it('no identity (no /auth routes on this hub) leaves the hub to decide', () => {
    const w = choose({ me: null })
    expect(w.active).toBeNull()
    expect(w.options).toEqual([])
  })

  it('a link naming another workspace is refused, never sent', () => {
    const w = choose({ me: me({ 'ws-acme': 'viewer' }), requested: 'ws-globex' })
    expect(w.active).toBeNull()
    expect(w.rejected).toBe('ws-globex')
  })
})

describe('R-60 several workspaces: one is chosen, named and sent', () => {
  const two = me({ 'ws-globex': 'viewer', 'ws-acme': 'admin' })

  it('defaults to the first, sorted, and sends it', () => {
    const w = choose({ me: two })
    expect(w.active).toBe('ws-acme')
    expect(workspaceHeaders(w.active)).toEqual({ 'X-Workspace-Id': 'ws-acme' })
    expect(w.options.map((o) => o.id)).toEqual(['ws-acme', 'ws-globex'])
    expect(w.options.map((o) => o.role)).toEqual(['admin', 'viewer'])
    expect(w.urlValue).toBe('ws-acme')
  })

  it('prefers the default workspace when the user is in it: the same data as before, now named', () => {
    const w = choose({ me: me({ 'ws-acme': 'admin', 'ws-default': 'viewer' }) })
    expect(w.active).toBe('ws-default')
    expect(workspaceHeaders(w.active)).toEqual({ 'X-Workspace-Id': 'ws-default' })
  })

  it('?ws= picks one of them', () => {
    expect(choose({ me: two, requested: 'ws-globex' }).active).toBe('ws-globex')
  })

  it('a ?ws= the user is not in is refused and named, and the current choice stays', () => {
    const w = choose({ me: two, requested: 'ws-evil', current: 'ws-globex' })
    expect(w.rejected).toBe('ws-evil')
    expect(w.active).toBe('ws-globex')
    expect(workspaceHeaders(w.active)).toEqual({ 'X-Workspace-Id': 'ws-globex' })
  })

  it('a link without ?ws= (a sidebar click) keeps the current choice', () => {
    expect(choose({ me: two, current: 'ws-globex' }).active).toBe('ws-globex')
  })

  it('a stale current choice the user is no longer in falls back to the default', () => {
    expect(choose({ me: two, current: 'ws-gone' }).active).toBe('ws-acme')
  })

  it('the all-workspaces view is a platform administrator\'s only', () => {
    const w = choose({ me: two, requested: ALL_WORKSPACES })
    expect(w.rejected).toBe(ALL_WORKSPACES)
    expect(w.active).toBe('ws-acme')
  })
})

describe('R-60 a platform administrator', () => {
  const admin = me({ 'ws-acme': 'admin' }, true)

  it('starts in the all-workspaces view, which sends no header, as before', () => {
    const w = choose({ me: admin, all: ['ws-acme', 'ws-globex', 'ws-default'] })
    expect(w.active).toBe(ALL_WORKSPACES)
    expect(workspaceHeaders(w.active)).toEqual({})
    expect(w.urlValue).toBe(ALL_WORKSPACES)    // the choice is in the URL, so a pick has one source
    expect(w.options.map((o) => o.id)).toEqual([ALL_WORKSPACES, 'ws-acme', 'ws-default', 'ws-globex'])
    expect(w.options[0].label).toMatch(/all workspaces/i)
  })

  it('may pick any listed workspace, member or not', () => {
    const w = choose({ me: admin, all: ['ws-acme', 'ws-globex'], requested: 'ws-globex' })
    expect(w.active).toBe('ws-globex')
    expect(workspaceHeaders(w.active)).toEqual({ 'X-Workspace-Id': 'ws-globex' })
  })

  it('?ws=* returns to the all-workspaces view from a picked one', () => {
    const w = choose({ me: admin, all: ['ws-acme'], requested: ALL_WORKSPACES, current: 'ws-acme' })
    expect(w.active).toBe(ALL_WORKSPACES)
    expect(w.rejected).toBeNull()
  })

  it('a workspace the list does not hold is refused', () => {
    const w = choose({ me: admin, all: ['ws-acme'], requested: 'ws-nope' })
    expect(w.rejected).toBe('ws-nope')
    expect(w.active).toBe(ALL_WORKSPACES)
  })

  it('with no list, a well-formed id is accepted (the hub admits a superadmin anywhere); a malformed one is not', () => {
    expect(choose({ me: admin, requested: 'ws-globex' }).active).toBe('ws-globex')
    const bad = choose({ me: admin, requested: 'ws/../x' })
    expect(bad.rejected).toBe('ws/../x')
    expect(bad.active).toBe(ALL_WORKSPACES)
  })
})

describe('R-60 workspace ids', () => {
  it('isWorkspaceId takes the ids the hub mints and nothing a header or path could abuse', () => {
    for (const ok of ['ws-default', 'ws-acme', 'ws_1', 'acme.prod']) expect(isWorkspaceId(ok), ok).toBe(true)
    for (const bad of ['', '*', 'a b', 'a/b', 'a\r\nX-Evil: 1', '..', 'x'.repeat(129)]) expect(isWorkspaceId(bad), bad).toBe(false)
  })
})

// ── review 2026-11-29, CB-9: an administration screen acts on the workspace on screen ──
describe('adminWorkspace (CB-9)', () => {
  const opt = (id: string) => ({ id, label: id, role: null })

  it('a platform administrator who picked a workspace manages that one, not ws-default', () => {
    // memberships {} is the superadmin case the Roles screen got wrong
    const w = choose({ me: me({}, true), all: ['ws-acme', 'ws-default'], requested: 'ws-acme' })
    expect(w.active).toBe('ws-acme')
    expect(adminWorkspace(w.active, w.options)).toBe('ws-acme')
  })

  it('with "all workspaces" on screen it is the first real workspace, never the "*" view', () => {
    const w = choose({ me: me({}, true), all: ['ws-acme', 'ws-default'] })
    expect(w.active).toBe(ALL_WORKSPACES)
    expect(adminWorkspace(w.active, w.options)).toBe('ws-acme')
  })

  it('a sole membership (the hub decides) is that membership', () => {
    const w = choose({ me: me({ 'ws-acme': 'admin' }) })
    expect(w.active).toBeNull()
    expect(adminWorkspace(w.active, w.options)).toBe('ws-acme')
  })

  it('a member of several manages the one that is selected', () => {
    const w = choose({ me: me({ 'ws-globex': 'admin', 'ws-acme': 'admin' }), requested: 'ws-globex' })
    expect(adminWorkspace(w.active, w.options)).toBe('ws-globex')
  })

  it('no identity and no option is the single-tenant default', () => {
    expect(adminWorkspace(null, [])).toBe('ws-default')
    expect(adminWorkspace(ALL_WORKSPACES, [opt(ALL_WORKSPACES)])).toBe('ws-default')
  })
})

describe('accountsRefusedQuietly (CB-12)', () => {
  it('hides the accounts card only for the plain not-an-administrator refusal', () => {
    expect(accountsRefusedQuietly('requires workspace admin')).toBe(true)
    expect(accountsRefusedQuietly('403 Forbidden')).toBe(true)
  })
  it('shows every other failure', () => {
    expect(accountsRefusedQuietly('502 Bad Gateway')).toBe(false)
    expect(accountsRefusedQuietly('change your password before managing users')).toBe(false)
    expect(accountsRefusedQuietly('the request failed')).toBe(false)
  })
})
