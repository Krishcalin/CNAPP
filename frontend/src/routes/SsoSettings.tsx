import { useCallback, useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { KeyRound, Plus, Trash2, Info, ShieldCheck, Lock, LockOpen, RefreshCw } from 'lucide-react'
import {
  LIVE, SSO_API_BASE, sso, SsoApiError,
  type Idp, type IdpTest, type Mapping, type SsoPolicy,
} from '../api/sso'
import { ASSIGNABLE_ROLES, redirectUriFor, validateIdpForm, type IdpForm } from '../lib/sso'
import { splitList } from '../lib/visibility'
import { confirmed } from '../lib/runAction'
import { policyCardState, policyConfirmText } from '../lib/ssoPolicy'
import { Card, Chip, Empty, ErrorNote, Loader } from '../components/ui'

/**
 * Single sign-on: identity providers, the group -> workspace-role mappings, and whether
 * password sign-in is limited to break-glass accounts. Platform superadmin only; the
 * hub refuses everyone else, and this screen says so rather than pretending.
 *
 * WHAT THE SCREEN CANNOT DO, ON PURPOSE.
 *   * Show a client secret. It is sent once; the hub keeps a reference and answers
 *     only "configured" or not.
 *   * Grant platform superadmin through a mapping. The role picker offers the four
 *     workspace roles, and the hub refuses anything else.
 *   * Turn on "require SSO" without a safety net. The hub refuses it unless a
 *     provider is enabled and a break-glass account that is a platform superadmin is
 *     named, so an IdP outage cannot lock everybody out.
 */

const INPUT =
  'rounded-lg border border-line bg-panel px-3 py-1.5 text-sm text-ink ' +
  'placeholder:text-ink3 focus:outline-none focus:border-accent disabled:opacity-50'
const BTN =
  'inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-xs font-semibold ' +
  'text-ink2 hover:text-ink disabled:opacity-40 transition-colors whitespace-nowrap'
const BTN_PRIMARY =
  'inline-flex items-center gap-1.5 rounded-lg bg-accent text-white font-semibold ' +
  'text-sm px-4 py-1.5 disabled:opacity-50 hover:brightness-110 transition-all'

function message(e: unknown): string {
  return e instanceof SsoApiError ? e.message : String((e as Error)?.message ?? e)
}

function Field({ label, hint, error, children }: { label: string; hint?: string; error?: string; children: ReactNode }) {
  return (
    <label className="flex flex-col gap-1 text-xs font-semibold text-ink2">
      {label}
      {children}
      {error ? <span className="font-normal text-[color:var(--crit)]">{error}</span>
        : hint ? <span className="font-normal text-ink3">{hint}</span> : null}
    </label>
  )
}

function blankForm(): IdpForm {
  return {
    idp_id: '', display_name: '', issuer: '', client_id: '', client_secret: '',
    redirect_uri: '', scopes: 'profile email', groups_claim: 'groups',
    allowed_algs: ['RS256'], token_auth_method: 'client_secret_basic',
  }
}

function formFrom(idp: Idp): IdpForm {
  return {
    idp_id: idp.idp_id, display_name: idp.display_name, issuer: idp.issuer,
    client_id: idp.client_id, client_secret: '', redirect_uri: idp.redirect_uri,
    scopes: idp.scopes, groups_claim: idp.groups_claim, allowed_algs: idp.allowed_algs,
    token_auth_method: idp.token_auth_method,
  }
}

function IdpEditor({ existing, onDone }: { existing: Idp | null; onDone: () => void }) {
  const [f, setF] = useState<IdpForm>(existing ? formFrom(existing) : blankForm())
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')
  const isNew = existing == null
  const origin = typeof window !== 'undefined' ? window.location.origin : ''
  const errs = validateIdpForm(f, { isNew })
  const set = (k: keyof IdpForm) => (v: string) => setF((p) => {
    const next = { ...p, [k]: v }
    // Keep the suggested redirect URI in step with the id until the admin edits it.
    if (k === 'idp_id' && (p.redirect_uri === '' || p.redirect_uri === redirectUriFor(origin, SSO_API_BASE, p.idp_id))) {
      next.redirect_uri = redirectUriFor(origin, SSO_API_BASE, v)
    }
    return next
  })

  async function save(e: FormEvent) {
    e.preventDefault()
    if (Object.keys(errs).length) return
    setBusy(true); setError('')
    const body: Record<string, unknown> = {
      display_name: f.display_name, issuer: f.issuer, client_id: f.client_id,
      redirect_uri: f.redirect_uri, scopes: f.scopes, groups_claim: f.groups_claim,
      allowed_algs: f.allowed_algs, token_auth_method: f.token_auth_method,
    }
    if (f.client_secret) body.client_secret = f.client_secret
    try {
      await sso.putIdp(f.idp_id, body)
      onDone()
    } catch (err) {
      setError(message(err))
    }
    setBusy(false)
  }

  return (
    <Card className="p-5">
      <form onSubmit={save} className="grid grid-cols-1 md:grid-cols-2 gap-3">
        <Field label="Provider id" hint="Used in the callback URL." error={errs.idp_id}>
          <input className={INPUT} value={f.idp_id} disabled={!isNew} placeholder="okta"
                 onChange={(e) => set('idp_id')(e.target.value)} />
        </Field>
        <Field label="Button label">
          <input className={INPUT} value={f.display_name} placeholder="Corporate Okta"
                 onChange={(e) => set('display_name')(e.target.value)} />
        </Field>
        <Field label="Issuer" error={errs.issuer}
               hint="Okta: https://<org>.okta.com/oauth2/default · Entra ID: https://login.microsoftonline.com/<tenant-id>/v2.0 · Auth0: https://<tenant>.auth0.com/ · Google: https://accounts.google.com">
          <input className={INPUT} value={f.issuer} onChange={(e) => set('issuer')(e.target.value)} />
        </Field>
        <Field label="Client id" error={errs.client_id}>
          <input className={INPUT} value={f.client_id} onChange={(e) => set('client_id')(e.target.value)} />
        </Field>
        <Field label="Client secret" error={errs.client_secret}
               hint={isNew ? 'Stored in the secret store; never shown again.'
                 : existing?.client_secret_configured ? 'A secret is stored. Leave empty to keep it.' : 'No secret stored.'}>
          <input className={INPUT} type="password" autoComplete="new-password" value={f.client_secret}
                 onChange={(e) => set('client_secret')(e.target.value)} />
        </Field>
        <Field label="Redirect URI" error={errs.redirect_uri} hint="Register exactly this at the identity provider.">
          <input className={INPUT} value={f.redirect_uri} onChange={(e) => set('redirect_uri')(e.target.value)} />
        </Field>
        <Field label="Extra scopes" hint="openid is always requested. Okta needs 'groups' to send groups.">
          <input className={INPUT} value={f.scopes} onChange={(e) => set('scopes')(e.target.value)} />
        </Field>
        <Field label="Groups claim" error={errs.groups_claim}
               hint="groups (Okta, Entra), roles (Entra app roles), or your namespaced Auth0 claim.">
          <input className={INPUT} value={f.groups_claim} onChange={(e) => set('groups_claim')(e.target.value)} />
        </Field>
        <Field label="Signature algorithms" error={errs.allowed_algs} hint="'none' and HMAC are never accepted.">
          <div className="flex gap-4 text-sm font-normal text-ink">
            {(['RS256', 'ES256'] as const).map((a) => (
              <label key={a} className="flex items-center gap-1.5">
                <input type="checkbox" checked={f.allowed_algs.includes(a)}
                       onChange={(e) => setF((p) => ({
                         ...p, allowed_algs: e.target.checked ? [...p.allowed_algs, a] : p.allowed_algs.filter((x) => x !== a),
                       }))} /> {a}
              </label>
            ))}
          </div>
        </Field>
        <Field label="Client authentication">
          <select className={INPUT} value={f.token_auth_method}
                  onChange={(e) => setF((p) => ({ ...p, token_auth_method: e.target.value as IdpForm['token_auth_method'] }))}>
            <option value="client_secret_basic">client_secret_basic</option>
            <option value="client_secret_post">client_secret_post</option>
          </select>
        </Field>
        {error && <div className="md:col-span-2"><ErrorNote msg={error} /></div>}
        <div className="md:col-span-2 flex gap-2">
          <button className={BTN_PRIMARY} disabled={busy || Object.keys(errs).length > 0}>
            {busy ? 'Saving…' : isNew ? 'Add provider' : 'Save'}
          </button>
          <button type="button" className={BTN} onClick={onDone}>Cancel</button>
        </div>
      </form>
    </Card>
  )
}

function Mappings({ idp }: { idp: Idp }) {
  const [rows, setRows] = useState<Mapping[] | null>(null)
  const [error, setError] = useState('')
  const [draft, setDraft] = useState({ claim: '', value: '', workspace_id: 'ws-default', role: 'auditor', groups: '' })
  const load = useCallback(() => {
    sso.listMappings(idp.idp_id).then(setRows).catch((e) => setError(message(e)))
  }, [idp.idp_id])
  useEffect(load, [load])

  async function add(e: FormEvent) {
    e.preventDefault(); setError('')
    try {
      const { groups, ...rest } = draft
      await sso.addMapping(idp.idp_id, { ...rest, claim: draft.claim || undefined,
                                         group_ids: splitList(groups) })
      setDraft((d) => ({ ...d, value: '', groups: '' })); load()
    } catch (err) { setError(message(err)) }
  }

  async function remove(m: Mapping) {
    if (!confirmed(`Delete the mapping of ${m.claim} = ${m.value} to ${m.role} in ${m.workspace_id}? People who sign in only through it get no access at their next sign-in.`)) return
    setError('')
    try { await sso.deleteMapping(idp.idp_id, m.mapping_id); load() } catch (err) { setError(message(err)) }
  }

  return (
    <div className="mt-3 border-t border-line pt-3">
      <div className="text-xs font-semibold text-ink2 mb-2">
        Mappings — a person matching none of these gets no access at all.
      </div>
      {rows == null ? <Loader /> : rows.length === 0 ? (
        <div className="text-xs text-ink3 mb-2">No mappings yet: nobody can sign in through this provider.</div>
      ) : (
        <table className="w-full text-sm mb-2">
          <tbody>
            {rows.map((m) => (
              <tr key={m.mapping_id} className="border-b border-line last:border-0">
                <td className="py-1.5 font-mono text-xs text-ink2">{m.claim}</td>
                <td className="py-1.5 font-mono text-xs text-ink">{m.value}</td>
                <td className="py-1.5 text-xs text-ink2">→ {m.workspace_id}</td>
                <td className="py-1.5"><Chip>{m.role}</Chip></td>
                <td className="py-1.5 text-xs text-ink3 font-mono">
                  {m.group_ids?.length ? `sees ${m.group_ids.join(', ')}` : 'whole workspace'}
                </td>
                <td className="py-1.5 text-right">
                  <button className={BTN} onClick={() => remove(m)} aria-label="Delete mapping"
                          title="Delete this mapping. Everyone this provider gave a role in this workspace is signed out."><Trash2 size={13} /></button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      <form onSubmit={add} className="flex flex-wrap items-center gap-2">
        <input className={`${INPUT} w-36`} placeholder={idp.groups_claim} value={draft.claim}
               aria-label="Claim" onChange={(e) => setDraft({ ...draft, claim: e.target.value })} />
        <input className={`${INPUT} min-w-[12rem] flex-1`} placeholder="claim value, e.g. overwatch-admins"
               aria-label="Value" value={draft.value} onChange={(e) => setDraft({ ...draft, value: e.target.value })} />
        <input className={`${INPUT} w-36`} aria-label="Workspace" value={draft.workspace_id}
               onChange={(e) => setDraft({ ...draft, workspace_id: e.target.value })} />
        <select className={`${INPUT} w-32`} aria-label="Role" value={draft.role}
                onChange={(e) => setDraft({ ...draft, role: e.target.value })}>
          {ASSIGNABLE_ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
        </select>
        <input className={`${INPUT} w-56 font-mono`} aria-label="Visibility groups"
               placeholder="visibility group ids (optional)" value={draft.groups}
               onChange={(e) => setDraft({ ...draft, groups: e.target.value })} />
        <button className={BTN} disabled={!draft.value}><Plus size={13} /> Map</button>
      </form>
      <div className="mt-1 text-xs text-ink3">
        Visibility groups limit what people signed in by this mapping can see. They apply inside that
        workspace only. Where several mappings match, the most restrictive one applies.
      </div>
      <div className="mt-1 text-xs text-ink3">
        Deleting a mapping signs out everyone this provider gave a role in that workspace. When they
        sign in again, they get the roles the remaining mappings give them.
      </div>
      {error && <div className="mt-2"><ErrorNote msg={error} /></div>}
    </div>
  )
}

function IdpCard({ idp, onEdit, onChanged }: { idp: Idp; onEdit: () => void; onChanged: () => void }) {
  const [test, setTest] = useState<IdpTest | null>(null)
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)

  async function run(fn: () => Promise<unknown>) {
    setBusy(true); setNote('')
    try { await fn(); onChanged() } catch (e) { setNote(message(e)) }
    setBusy(false)
  }

  async function doTest() {
    setBusy(true); setNote(''); setTest(null)
    try { setTest(await sso.testIdp(idp.idp_id)) } catch (e) { setNote(message(e)) }
    setBusy(false)
  }

  return (
    <Card className="p-4">
      <div className="flex flex-wrap items-center gap-2">
        <div className="font-semibold text-ink">{idp.display_name}</div>
        <span className="font-mono text-xs text-ink3">{idp.idp_id}</span>
        <Chip>{idp.enabled ? 'enabled' : 'disabled'}</Chip>
        <Chip>{idp.client_secret_configured ? 'secret set' : 'no secret'}</Chip>
        <div className="ml-auto flex gap-1.5">
          <button className={BTN} disabled={busy} onClick={doTest}><RefreshCw size={13} /> Test</button>
          <button className={BTN} disabled={busy} onClick={onEdit}>Edit</button>
          <button className={BTN} disabled={busy} onClick={() => {
            if (idp.enabled && !confirmed(`Disable ${idp.display_name}? Everyone who signed in through it is signed out now, and nobody can sign in through it until it is enabled again.`)) return
            run(() => sso.setEnabled(idp.idp_id, !idp.enabled))
          }}>
            {idp.enabled ? <><Lock size={13} /> Disable</> : <><LockOpen size={13} /> Enable</>}
          </button>
          <button className={BTN} disabled={busy || idp.enabled} title={idp.enabled ? 'Disable it first' : ''}
                  onClick={() => {
                    if (!confirmed(`Delete the identity provider ${idp.display_name} and its mappings? This cannot be undone.`)) return
                    run(() => sso.deleteIdp(idp.idp_id))
                  }}><Trash2 size={13} /></button>
        </div>
      </div>
      <div className="mt-1 font-mono text-xs text-ink2 break-all">{idp.issuer}</div>
      {idp.enabled && <div className="mt-1 text-xs text-ink3">Disabling signs out everyone who signed in through it.</div>}
      {test && (
        <div className="mt-2 text-xs text-ink2">
          Discovery and keys OK: {test.signing_keys} usable signing key{test.signing_keys === 1 ? '' : 's'};
          the hub contacts {test.hosts.join(', ')}.
        </div>
      )}
      {note && <div className="mt-2"><ErrorNote msg={note} /></div>}
      <Mappings idp={idp} />
    </Card>
  )
}

function PolicyCard({ idps }: { idps: Idp[] }) {
  const [policy, setPolicy] = useState<SsoPolicy | null>(null)
  const [names, setNames] = useState('')
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const load = useCallback(() => {
    setError('')
    sso.getPolicy().then((p) => { setPolicy(p); setNames(p.break_glass.join(', ')) })
      .catch((e) => setError(message(e)))
  }, [])
  useEffect(load, [load])

  async function save(required: boolean) {
    const ask = policyConfirmText(policy, required)
    if (ask && !confirmed(ask)) return
    setBusy(true); setError('')
    try {
      const p = await sso.putPolicy({
        sso_required: required,
        break_glass: names.split(',').map((s) => s.trim()).filter(Boolean),
      })
      setPolicy(p); setNames(p.break_glass.join(', '))
    } catch (e) { setError(message(e)) }
    setBusy(false)
  }

  const anyEnabled = idps.some((i) => i.enabled)
  return (
    <Card className="p-5">
      <div className="flex items-center gap-2 font-semibold text-ink"><ShieldCheck size={16} className="text-accent" /> Password sign-in</div>
      <p className="text-sm text-ink2 mt-1">
        Require single sign-on for everyone except named break-glass accounts. Break-glass
        accounts keep their password and second factor, and the sign-in throttle still
        applies to them. At least one must be a platform superadmin, so that an identity-provider
        outage cannot block every sign-in. Turning this on ends every other password session.
      </p>
      {/* An unread policy is not "not required": with the read failed, the card drew the
          Require button and an empty break-glass box, as if single sign-on were off and
          nobody were exempt (review 2026-11-29, CB-14). Only the error and a retry. */}
      {policyCardState(policy, error) === 'loading' ? <Loader />
        : policyCardState(policy, error) === 'unread' ? (
          <div className="mt-3 flex flex-col gap-2">
            <ErrorNote msg={error} title="The sign-in policy did not load." />
            <p className="text-xs text-ink3">Whether single sign-on is required, and which accounts are break-glass, is not known until it loads.</p>
            <div><button className={BTN} onClick={load}>Try again</button></div>
          </div>
        ) : (
        <div className="mt-3 flex flex-wrap items-end gap-3">
          <Field label="Break-glass accounts (local usernames, comma-separated)">
            <input className={`${INPUT} min-w-[18rem]`} value={names} onChange={(e) => setNames(e.target.value)} />
          </Field>
          {policy?.sso_required ? (
            <>
              <Chip>SSO required</Chip>
              <button className={BTN} disabled={busy} onClick={() => save(true)}>Update break-glass</button>
              <button className={BTN} disabled={busy} onClick={() => save(false)}>Allow passwords for everyone</button>
            </>
          ) : (
            <button className={BTN_PRIMARY} disabled={busy || !anyEnabled}
                    title={anyEnabled ? '' : 'Enable an identity provider first'} onClick={() => save(true)}>
              Require single sign-on
            </button>
          )}
        </div>
      )}
      {error && policy != null && <div className="mt-2"><ErrorNote msg={error} /></div>}
    </Card>
  )
}

export function SsoSettings() {
  const [idps, setIdps] = useState<Idp[] | null>(null)
  const [error, setError] = useState('')
  const [editing, setEditing] = useState<Idp | 'new' | null>(null)
  const load = useCallback(() => {
    if (!LIVE) return
    sso.listIdps().then(setIdps).catch((e) => setError(message(e)))
  }, [])
  useEffect(load, [load])

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto flex flex-col gap-4">
      <div className="flex items-start gap-3">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
            <KeyRound size={22} className="text-accent" /> Single Sign-On
          </h1>
          <p className="text-ink2 text-sm mt-1">
            OpenID Connect sign-in through your own identity provider (Okta, Entra ID, Auth0,
            Google, or an internal one). Access comes only from the mappings below. Nobody
            gets access by default, and no mapping can make anyone a platform superadmin.
          </p>
        </div>
        {LIVE && !editing && (
          <button className={`${BTN_PRIMARY} ml-auto shrink-0`} onClick={() => setEditing('new')}>
            <Plus size={15} /> Add provider
          </button>
        )}
      </div>

      {!LIVE ? (
        <Card className="p-2"><Empty icon={<Info size={26} />}>
          Single sign-on is configured on a live hub. This console is showing sample data.
        </Empty></Card>
      ) : error ? <ErrorNote msg={error} /> : idps == null ? <Loader /> : (
        <>
          {editing && (
            <IdpEditor existing={editing === 'new' ? null : editing}
                       onDone={() => { setEditing(null); load() }} />
          )}
          {idps.length === 0 && !editing ? (
            <Card className="p-2"><Empty icon={<KeyRound size={26} />}>
              No identity providers yet. Add one, map at least one group to a workspace role,
              test it, then enable it.
            </Empty></Card>
          ) : idps.map((idp) => (
            <IdpCard key={idp.idp_id} idp={idp} onEdit={() => setEditing(idp)} onChanged={load} />
          ))}
          <PolicyCard idps={idps} />
          <div className="text-xs text-ink3 flex items-start gap-1.5">
            <Info size={13} className="mt-0.5 shrink-0" />
            An identity provider on a private network must be named in the hub's
            CNAPP_SSO_PRIVATE_HOSTS setting. Loopback and metadata addresses are always
            refused. SAML 2.0 is not available yet (docs/DECISIONS.md, D24).
          </div>
        </>
      )}
    </div>
  )
}
