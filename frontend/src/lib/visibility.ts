/**
 * Visibility groups inside a workspace (P0.4): the console half of
 * hub/cnapp_visibility.py.
 *
 * GROUPS CONTROL VISIBILITY, ROLES CONTROL ACTIONS. A member restricted to groups sees
 * only the accounts and scopes those groups select; the hub enforces it in the gates,
 * and every number it serves such a member is computed over that subset. This module
 * holds the form logic of the admin screen and the words the console uses to SAY a view
 * is a subset, so a restricted member never reads their screens as the whole workspace.
 *
 * The checks here mirror the store's so the form explains a refusal before it is sent.
 * The hub is the authority: it validates every write again.
 */
import { isValidScope } from './scopes'

export const SELECTOR_PROVIDERS = ['aws', 'azure', 'gcp', 'oracle', 'alibaba', 'kubernetes'] as const

export interface GroupRef { group_id: string; name: string }

export interface VisibilityGroup {
  group_id: string
  workspace_id: string
  name: string
  description: string
  members: string[]
  account_globs: string[]
  providers: string[]
  created_by?: string | null
  created_at?: number
  updated_at?: number
  /** What the group selects in the workspace TODAY (the hub resolves it). */
  selects?: { accounts: string[]; scopes: string[] }
  warnings?: string[]
}

export interface Restriction {
  workspace_id: string
  principal: string
  set_by: string
  group_ids: string[]
  created_at?: number
  updated_at?: number
}

export interface MyVisibility {
  workspace_id: string | null
  restricted: boolean
  groups: GroupRef[]
  note?: string
}

export interface GroupForm {
  name: string
  description: string
  /** Free text: account ids and scope uids, separated by commas, spaces or lines. */
  members: string
  account_globs: string
  providers: string[]
}

export const EMPTY_FORM: GroupForm = {
  name: '', description: '', members: '', account_globs: '', providers: [],
}

/** Split free text into a sorted, de-duplicated list, as the store keeps it. */
export function splitList(text: string): string[] {
  const seen = new Set<string>()
  for (const part of (text ?? '').split(/[\s,]+/)) {
    const v = part.trim()
    if (v) seen.add(v)
  }
  return [...seen].sort()
}

const GLOB_CHARS = /^[0-9*?[\]!-]{1,64}$/

/**
 * Why an account-id glob is refused, or null. Mirrors cnapp_visibility.glob_problem:
 * a pattern naming no literal digit outside a bracket (`*`, `????????????`, `[0-9]*`)
 * matches EVERY account, which is never what somebody typing a glob meant.
 */
export function globProblem(glob: string): string | null {
  if (!GLOB_CHARS.test(glob)) {
    return `account glob ${glob} may hold only digits and the glob characters * ? [ ] ! -`
  }
  if (!/[*?[]/.test(glob)) {
    return `account glob ${glob} has no wildcard: an exact account id belongs in members`
  }
  if ((glob.match(/\[/g) ?? []).length !== (glob.match(/]/g) ?? []).length) {
    return `account glob ${glob} has an unbalanced bracket`
  }
  const outside = glob.replace(/\[[^\]]*]/g, '')
  if (!/\d/.test(outside)) {
    return `account glob ${glob} matches every AWS account: name at least one literal digit, ` +
      "or select the provider 'aws' if every account is meant"
  }
  return null
}

/** Why a member is refused, or null: an AWS account id or a scope uid, nothing else. */
export function memberProblem(uid: string): string | null {
  return uid !== 'org' && isValidScope(uid)
    ? null
    : `${uid} is not an AWS account id or a scope uid`
}

/** Everything wrong with a form, in the order the store would say it. Empty is valid. */
export function formProblems(form: GroupForm): string[] {
  const out: string[] = []
  if (!form.name.trim()) out.push('A group needs a name.')
  const members = splitList(form.members)
  const globs = splitList(form.account_globs)
  for (const m of members) {
    const p = memberProblem(m)
    if (p) out.push(p)
  }
  for (const g of globs) {
    const p = globProblem(g)
    if (p) out.push(p)
  }
  if (!members.length && !globs.length && !form.providers.length) {
    out.push('A group must select something: name members, account globs or providers.')
  }
  return out
}

/** The request body for a create or an update. */
export function formToBody(form: GroupForm): Record<string, unknown> {
  return {
    name: form.name.trim(),
    description: form.description.trim(),
    members: splitList(form.members),
    account_globs: splitList(form.account_globs),
    providers: [...new Set(form.providers)].sort(),
  }
}

export function groupToForm(g: VisibilityGroup): GroupForm {
  return {
    name: g.name,
    description: g.description ?? '',
    members: (g.members ?? []).join('\n'),
    account_globs: (g.account_globs ?? []).join('\n'),
    providers: [...(g.providers ?? [])],
  }
}

const plural = (n: number, one: string, many: string) => `${n} ${n === 1 ? one : many}`

/** "2 accounts · 1 scope", or a sentence that says the group selects nothing today. */
export function selectsSummary(g: VisibilityGroup): string {
  const a = g.selects?.accounts.length ?? 0
  const s = g.selects?.scopes.length ?? 0
  if (!g.selects) return 'not resolved'
  if (!a && !s) return 'selects nothing in this workspace today'
  const parts = []
  if (a) parts.push(plural(a, 'account', 'accounts'))
  if (s) parts.push(plural(s, 'scope', 'scopes'))
  return parts.join(' · ')
}

/** The selectors of a group as short readable phrases. */
export function selectorPhrases(g: VisibilityGroup): string[] {
  const out: string[] = []
  if (g.members?.length) out.push(`members: ${g.members.join(', ')}`)
  if (g.account_globs?.length) out.push(`account ids like ${g.account_globs.join(', ')}`)
  if (g.providers?.length) out.push(`every ${g.providers.join(', ')} scope`)
  return out
}

/**
 * The names of a restriction's groups. A group that has been deleted is named as such:
 * the member stays restricted (the hub narrows, never widens), so the screen must not
 * render the gap as nothing.
 */
export function restrictionGroupNames(r: Restriction, groups: VisibilityGroup[], groupsKnown = true): string[] {
  const byId = new Map(groups.map(g => [g.group_id, g.name]))
  if (!r.group_ids.length) return ['no group: sees no account or scope']
  // with the group list unread, an id that matches nothing is not a deleted group
  return r.group_ids.map(id => byId.get(id) ?? (groupsKnown ? `${id} (deleted)` : `${id} (group names not loaded)`))
}

/**
 * What a card that lists hub rows shows. A read that FAILED is 'error', never 'empty':
 * the Restricted members card turned a failed read into [] and printed "Nobody is
 * restricted: every member sees the whole workspace" (review 2026-11-29, CB-8).
 */
export function listState(rows: readonly unknown[] | null | undefined, error: string | null | undefined): 'error' | 'loading' | 'empty' | 'rows' {
  if (error) return 'error'
  if (rows == null) return 'loading'
  return rows.length === 0 ? 'empty' : 'rows'
}

/** Who set a restriction, in words. */
export function setByLabel(setBy: string): string {
  if (!setBy) return 'set by an administrator'
  if (setBy.startsWith('sso:')) return `set by single sign-on (${setBy.slice(4)})`
  return `set by ${setBy}`
}

/**
 * The banner a restricted member sees on every screen, or null for an unrestricted one.
 * It is what keeps a subset from reading as the workspace: every count on the page
 * below it was computed over these groups.
 */
export function bannerText(v: MyVisibility | null | undefined): string | null {
  if (!v || !v.restricted) return null
  const names = v.groups.map(g => g.name)
  if (!names.length) {
    return 'You are restricted to no visibility group, so you see no account or scope in ' +
      'this workspace. Ask a workspace administrator.'
  }
  const last = names.pop() as string
  const list = names.length ? `${names.join(', ')} and ${last}` : last
  const many = names.length > 0
  return `Your view is limited to the visibility ${many ? 'groups' : 'group'} ` +
    `${list}. Every number here covers those accounts and scopes, not the whole workspace.`
}
