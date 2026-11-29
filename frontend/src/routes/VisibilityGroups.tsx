import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { Eye, EyeOff, Layers, Pencil, Plus, Trash2, UserMinus } from 'lucide-react'
import { Card, Chip, Empty, ErrorNote, Loader } from '../components/ui'
import {
  clearRestriction, createGroup, deleteGroup, listGroups, listRestrictions, myVisibility,
  setRestriction, updateGroup, VISIBILITY_LIVE,
} from '../api/visibility'
import {
  bannerText, EMPTY_FORM, formProblems, formToBody, groupToForm, listState, restrictionGroupNames,
  selectorPhrases, selectsSummary, SELECTOR_PROVIDERS, setByLabel,
  type GroupForm, type MyVisibility, type Restriction, type VisibilityGroup,
} from '../lib/visibility'
import { useWorkspace } from '../state/workspaceContext'
import { ALL_WORKSPACES } from '../lib/workspace'
import { confirmed } from '../lib/runAction'

/**
 * Visibility groups inside a workspace (P0.4).
 *
 * GROUPS CONTROL VISIBILITY, ROLES CONTROL ACTIONS. A group is a named set of the
 * workspace's accounts and scopes; a member restricted to groups sees only what they
 * select, on every screen and through every API route, and anything outside them is
 * the same "not found" another tenant's account is. A member with no restriction sees
 * the whole workspace, as everyone did before groups existed.
 *
 * Managed by an UNRESTRICTED workspace administrator only: a restricted admin who could
 * edit groups could lift their own restriction. The hub refuses; this screen explains.
 *
 * Tags and labels are not offered as selectors: the hub stores none on an account or a
 * scope, so such a selector would match nothing. The hub refuses one and says why.
 */

const INPUT =
  'rounded-lg border border-line bg-panel px-3 py-1.5 text-sm text-ink ' +
  'placeholder:text-ink3 focus:outline-none focus:border-accent disabled:opacity-50'
const BTN =
  'rounded-lg border border-line px-3 py-1.5 text-xs font-semibold text-ink2 ' +
  'hover:text-ink disabled:opacity-40 transition-colors whitespace-nowrap'
const BTN_PRIMARY =
  'inline-flex items-center gap-1.5 rounded-lg bg-accent text-white font-semibold ' +
  'text-sm px-4 py-1.5 disabled:opacity-50 hover:brightness-110 transition-all'

function Title({ icon, children }: { icon: ReactNode; children: ReactNode }) {
  return (
    <div className="flex items-center gap-2 text-sm font-semibold text-ink mb-1">
      {icon}{children}
    </div>
  )
}

export function VisibilityGroups() {
  const { active, options } = useWorkspace()
  // The workspace on screen; when the hub decides (one membership), the caller's own,
  // and on a single-tenant install the default one.
  const workspace = active && active !== ALL_WORKSPACES ? active
    : (options.find(o => o.id !== ALL_WORKSPACES)?.id ?? 'ws-default')
  const [mine, setMine] = useState<MyVisibility | null>(null)
  const [groups, setGroups] = useState<VisibilityGroup[] | null>(null)
  const [restrictions, setRestrictions] = useState<Restriction[] | null>(null)
  const [form, setForm] = useState<GroupForm>(EMPTY_FORM)
  const [editing, setEditing] = useState<string | null>(null)
  const [who, setWho] = useState('')
  const [picked, setPicked] = useState<string[]>([])
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [busy, setBusy] = useState(false)
  // A read that failed is not an empty list. Each card keeps its own error and stays
  // "not loaded": a failed read used to become [], and the card then said "Nobody is
  // restricted: every member sees the whole workspace" (review 2026-11-29, CB-8).
  const [groupsErr, setGroupsErr] = useState('')
  const [restrictionsErr, setRestrictionsErr] = useState('')

  const refresh = useCallback(() => {
    if (!VISIBILITY_LIVE) return
    setError(''); setGroupsErr(''); setRestrictionsErr('')
    myVisibility(workspace).then(setMine).catch(() => setMine(null))
    listGroups(workspace)
      .then(setGroups)
      .catch(e => { setGroups(null); setGroupsErr(String(e?.message ?? e) || 'the request failed') })
    listRestrictions(workspace)
      .then(setRestrictions)
      .catch(e => { setRestrictions(null); setRestrictionsErr(String(e?.message ?? e) || 'the request failed') })
  }, [workspace])
  useEffect(() => { refresh() }, [refresh])

  function run(job: () => Promise<void>) {
    setBusy(true); setError(''); setNotice('')
    job()
      .catch(e => setError(e instanceof Error ? e.message : String(e)))
      .finally(() => setBusy(false))
  }

  const problems = formProblems(form)
  const save = (e: FormEvent) => {
    e.preventDefault()
    if (problems.length) { setError(problems.join(' ')); return }
    run(async () => {
      const saved = editing
        ? await updateGroup(workspace, editing, formToBody(form))
        : await createGroup(workspace, formToBody(form))
      setNotice(`${saved.name} ${editing ? 'saved' : 'created'}: ${selectsSummary(saved)}.`)
      setForm(EMPTY_FORM); setEditing(null); refresh()
    })
  }

  const remove = (g: VisibilityGroup) => {
    if (!confirmed(`Delete the visibility group "${g.name}"? Anyone restricted to it stays restricted to their remaining groups, and sees nothing if it was their only one.`)) return
    run(async () => {
    await deleteGroup(workspace, g.group_id)
    setNotice(`${g.name} was deleted. Anyone restricted to it stays restricted to their ` +
      'remaining groups, and sees nothing if it was their only one.')
    refresh()
    })
  }

  const restrict = (e: FormEvent) => {
    e.preventDefault()
    const principal = who.trim()
    if (!principal || !picked.length) {
      setError('Name a member and pick at least one group.'); return
    }
    run(async () => {
      await setRestriction(workspace, principal, picked)
      setNotice(`${principal} now sees only ${picked.length === 1 ? 'one group' :
        `${picked.length} groups`}. It applies to their next request.`)
      setWho(''); setPicked([]); refresh()
    })
  }

  const lift = (r: Restriction) => {
    if (!confirmed(`Remove the restriction on ${r.principal}? They will see every account and scope in the workspace ${workspace} on their next request.`)) return
    run(async () => {
      await clearRestriction(workspace, r.principal)
      setNotice(`${r.principal} sees the whole workspace again.`)
      refresh()
    })
  }

  const banner = bannerText(mine)

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto flex flex-col gap-4">
      <div>
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Layers size={22} className="text-accent" /> Visibility Groups
        </h1>
        <p className="text-ink2 text-sm mt-1">
          Groups control what a member can see. The member's role still controls what they can do.
          When you restrict a member to groups, every screen, list and total they open covers
          only those accounts and scopes. Everything else is shown as if it did not exist.
          A member with no restriction sees the whole workspace.
        </p>
      </div>

      {!VISIBILITY_LIVE && (
        <Card className="p-5 text-sm text-ink2">
          Visibility groups are managed on a live hub. This console is showing sample data.
        </Card>
      )}

      {banner && (
        <Card className="p-5 text-sm text-ink2 flex items-start gap-2.5">
          <EyeOff size={16} className="mt-0.5 shrink-0 text-ink3" />
          <div>{banner} Groups are managed by an administrator who is not restricted.</div>
        </Card>
      )}

      {error && <ErrorNote msg={error} />}
      {notice && (
        <div className="rounded-xl border border-line px-4 py-3 text-sm text-ink2">{notice}</div>
      )}

      {VISIBILITY_LIVE && (
        <Card className="p-5">
          <Title icon={<Plus size={15} className="text-accent" />}>
            {editing ? 'Edit group' : 'New group'}
          </Title>
          <form onSubmit={save} className="mt-3 grid gap-3 md:grid-cols-2">
            <input className={INPUT} value={form.name} placeholder="Group name"
                   aria-label="Group name" autoComplete="off"
                   onChange={e => setForm(f => ({ ...f, name: e.target.value }))} />
            <input className={INPUT} value={form.description} placeholder="Description"
                   aria-label="Description" autoComplete="off"
                   onChange={e => setForm(f => ({ ...f, description: e.target.value }))} />
            <label className="flex flex-col gap-1 text-xs text-ink3">
              Members: AWS account ids and scope uids (a scope includes its descendants)
              <textarea className={`${INPUT} font-mono min-h-[5rem]`} value={form.members}
                        spellCheck={false} aria-label="Members"
                        placeholder={'111111111111\nazure.tenant.<tenant-id>'}
                        onChange={e => setForm(f => ({ ...f, members: e.target.value }))} />
            </label>
            <label className="flex flex-col gap-1 text-xs text-ink3">
              Account id globs (at least one literal digit; * alone matches everything)
              <textarea className={`${INPUT} font-mono min-h-[5rem]`} value={form.account_globs}
                        spellCheck={false} aria-label="Account globs" placeholder="1111*"
                        onChange={e => setForm(f => ({ ...f, account_globs: e.target.value }))} />
            </label>
            <div className="md:col-span-2 flex flex-wrap items-center gap-3 text-xs text-ink2">
              <span className="text-ink3">Every scope of:</span>
              {SELECTOR_PROVIDERS.map(p => (
                <label key={p} className="flex items-center gap-1.5">
                  <input type="checkbox" checked={form.providers.includes(p)}
                         onChange={e => setForm(f => ({
                           ...f, providers: e.target.checked
                             ? [...f.providers, p] : f.providers.filter(x => x !== p),
                         }))} />
                  {p}
                </label>
              ))}
            </div>
            {problems.length > 0 && (form.name || form.members || form.account_globs) && (
              <ul className="md:col-span-2 text-xs text-ink3 list-disc pl-5">
                {problems.map(p => <li key={p}>{p}</li>)}
              </ul>
            )}
            <div className="md:col-span-2 flex items-center gap-2">
              <button className={BTN_PRIMARY} disabled={busy || problems.length > 0}>
                {editing ? 'Save' : 'Create group'}
              </button>
              {editing && (
                <button type="button" className={BTN}
                        onClick={() => { setEditing(null); setForm(EMPTY_FORM) }}>
                  Cancel
                </button>
              )}
            </div>
          </form>
          <p className="mt-3 text-xs text-ink3">
            Tags and labels are not offered: the hub stores none on an account or a scope,
            so a tag selector would match nothing.
          </p>
        </Card>
      )}

      {VISIBILITY_LIVE && (
        <Card className="p-5">
          <Title icon={<Eye size={15} className="text-ink3" />}>Groups</Title>
          {listState(groups, groupsErr) === 'error' && (
            <div className="mt-2 flex flex-col gap-2">
              <ErrorNote msg={groupsErr} title="The groups did not load." />
              <p className="text-xs text-ink3">Nothing is known about this workspace's groups until they load. This is not an empty list.</p>
              <div><button className={BTN} onClick={refresh}>Try again</button></div>
            </div>
          )}
          {listState(groups, groupsErr) === 'loading' && <Loader />}
          {groups !== null && groups.length === 0 && (
            <Empty>No visibility group yet: every member sees the whole workspace.</Empty>
          )}
          {groups !== null && groups.length > 0 && (
            <div className="mt-2 flex flex-col divide-y divide-line">
              {groups.map(g => (
                <div key={g.group_id} className="py-3 flex flex-col gap-1.5">
                  <div className="flex flex-wrap items-center gap-3">
                    <div className="font-semibold text-sm text-ink">{g.name}</div>
                    <Chip>{selectsSummary(g)}</Chip>
                    <div className="flex-1" />
                    <button className={BTN} disabled={busy}
                            onClick={() => { setEditing(g.group_id); setForm(groupToForm(g)) }}>
                      <Pencil size={12} className="inline -mt-0.5 mr-1" />Edit
                    </button>
                    <button className={BTN} disabled={busy} onClick={() => remove(g)}>
                      <Trash2 size={12} className="inline -mt-0.5 mr-1" />Delete
                    </button>
                  </div>
                  {g.description && <div className="text-xs text-ink2">{g.description}</div>}
                  <div className="text-xs text-ink3 font-mono break-all">
                    {selectorPhrases(g).join(' · ')}
                  </div>
                  {(g.warnings ?? []).map(w => (
                    <div key={w} className="text-xs" style={{ color: 'var(--high)' }}>{w}</div>
                  ))}
                </div>
              ))}
            </div>
          )}
        </Card>
      )}

      {VISIBILITY_LIVE && (
        <Card className="p-5">
          <Title icon={<EyeOff size={15} className="text-ink3" />}>Restricted members</Title>
          <form onSubmit={restrict} className="mt-2 flex flex-wrap items-start gap-2">
            <input className={`${INPUT} min-w-[15rem] flex-1`} value={who}
                   placeholder="member (principal)" aria-label="Member" autoComplete="off"
                   spellCheck={false} onChange={e => setWho(e.target.value)} />
            <select multiple className={`${INPUT} min-w-[12rem]`} aria-label="Groups"
                    value={picked}
                    onChange={e => setPicked([...e.target.selectedOptions].map(o => o.value))}>
              {(groups ?? []).map(g => <option key={g.group_id} value={g.group_id}>{g.name}</option>)}
            </select>
            <button className={BTN_PRIMARY} disabled={busy || !(groups ?? []).length}>Restrict</button>
          </form>
          <p className="mt-2 text-xs text-ink3">
            A restriction applies on the member's next request, without signing them out.
            The workspace's last unrestricted administrator cannot be restricted.
          </p>
          {listState(restrictions, restrictionsErr) === 'error' && (
            <div className="mt-2 flex flex-col gap-2">
              <ErrorNote msg={restrictionsErr} title="The restrictions did not load." />
              <p className="text-xs text-ink3">Who is restricted is not known until this loads. It does not mean nobody is.</p>
              <div><button className={BTN} onClick={refresh}>Try again</button></div>
            </div>
          )}
          {listState(restrictions, restrictionsErr) === 'loading' && <Loader />}
          {restrictions !== null && restrictions.length === 0 && (
            <Empty>Nobody is restricted: every member sees the whole workspace.</Empty>
          )}
          {restrictions !== null && restrictions.length > 0 && (
            <div className="mt-2 flex flex-col divide-y divide-line">
              {restrictions.map(r => (
                <div key={r.principal} className="flex flex-wrap items-center gap-3 py-2.5">
                  <div className="flex-1 min-w-[12rem] font-mono text-sm text-ink truncate">
                    {r.principal}
                  </div>
                  <div className="flex flex-wrap gap-1.5">
                    {restrictionGroupNames(r, groups ?? [], groups !== null).map(n => <Chip key={n}>{n}</Chip>)}
                  </div>
                  <div className="w-48 text-xs text-ink3">{setByLabel(r.set_by)}</div>
                  <button className={BTN} disabled={busy} onClick={() => lift(r)}>
                    <UserMinus size={12} className="inline -mt-0.5 mr-1" />Remove restriction
                  </button>
                </div>
              ))}
            </div>
          )}
        </Card>
      )}
    </div>
  )
}
