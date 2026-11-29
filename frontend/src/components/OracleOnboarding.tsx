import { useState, type ReactNode } from 'react'
import { X, Loader2, ShieldCheck, TriangleAlert, KeyRound } from 'lucide-react'
import { CopyField } from './ui'
import { Problem, WorkspacePicker } from './AzureOnboarding'
import { PendingClaimNote } from './PendingClaimNote'
import { pendingClaimOf } from '../lib/claims'
import { connectOracle, errorText, validateConnection, type Connection, type Validation } from '../api/connections'
import {
  EMPTY_ORACLE_FORM, ORACLE_REALMS, oracleConnectBody, oracleFormProblems, oraclePolicySnippet,
  type OracleForm,
} from '../lib/oracleOnboarding'

/**
 * Connect Oracle Cloud: a tenancy read with an API key that belongs to a user in a group
 * holding read-only grants (deploy/oracle/README.md).
 *
 * The form creates the connection; the hub's Validate proves it. The private key is sent
 * once, in the request that stores it, and is cleared from the form as soon as the hub
 * answers.
 */

const BTN_PRIMARY = 'inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-sm font-semibold text-white ow-grad disabled:opacity-50'
const INPUT = 'w-full rounded-lg border border-line bg-panel px-3 py-2 text-sm text-ink font-mono'

function Field({ label, hint, error, children }: { label: string; hint?: string; error?: string; children: ReactNode }) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-xs font-semibold text-ink2">{label}</span>
      {children}
      {error ? <span className="text-xs" style={{ color: 'var(--crit)' }}>{error}</span>
        : hint ? <span className="text-xs text-ink3">{hint}</span> : null}
    </label>
  )
}

export function OracleConnectWizard({ workspace, options, onWorkspace, onClose, onConnected }: {
  workspace: string; options: string[]; onWorkspace: (w: string) => void; onClose: () => void
  onConnected: (c: Connection) => void
}) {
  const [form, setForm] = useState<OracleForm>(EMPTY_ORACLE_FORM)
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [made, setMade] = useState<Connection | null>(null)
  const [checked, setChecked] = useState<Validation | null>(null)

  const problems = oracleFormProblems(form)
  const show = (k: keyof OracleForm) => (touched ? problems[k] : undefined)
  const set = <K extends keyof OracleForm>(k: K, v: OracleForm[K]) => setForm((f) => ({ ...f, [k]: v }))

  const connect = async () => {
    setTouched(true)
    if (Object.keys(problems).length) return
    setBusy(true); setErr(null)
    try {
      const c = await connectOracle(workspace, oracleConnectBody(form))
      setForm((f) => ({ ...f, privateKey: '' }))           // the key is the hub's now
      setMade(c)
      // A pending claim is not a connection: there is nothing to add to the list.
      if (!pendingClaimOf(c)) onConnected(c)
    } catch (e) { setErr(errorText(e)) } finally { setBusy(false) }
  }
  // The hub made a claim, not a connection, when another workspace already holds this
  // root without having validated it (review A-6). There is then nothing to validate here.
  const claim = pendingClaimOf(made)
  const validate = async () => {
    if (!made || claim) return
    setBusy(true); setErr(null)
    try {
      const v = await validateConnection(workspace, made.connection_id)
      setChecked(v)
      onConnected({ ...made, health: v.health, status: v.status, health_detail: v.detail })
    } catch (e) { setErr(errorText(e)) } finally { setBusy(false) }
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="absolute inset-0 bg-black/40 backdrop-blur-sm" onClick={busy ? undefined : onClose} />
      <div className="relative bg-canvas border border-line rounded-2xl shadow-2xl w-full max-w-[760px] max-h-[90vh] overflow-hidden flex flex-col">
        <div className="flex items-center justify-between px-6 py-4 border-b border-line">
          <h2 className="text-base font-bold text-ink">{claim ? 'Claim recorded' : made ? 'Validate the connection' : 'Connect Oracle Cloud'}</h2>
          <button onClick={onClose} disabled={busy} aria-label="Close" className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink3 hover:text-ink"><X size={16} /></button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 flex flex-col gap-4">
          {err && <Problem>{err}</Problem>}

          {!made && (
            <>
              <p className="text-sm text-ink2">
                MonitorCloud reads an Oracle Cloud tenancy as a user in a group that holds read-only grants. Create
                the user and group, add this policy in the root compartment, and give the user an API key.
              </p>
              <CopyField text={oraclePolicySnippet()} />

              <div className="grid sm:grid-cols-2 gap-3">
                <Field label="Tenancy OCID" error={show('tenancy')}>
                  <input className={INPUT} value={form.tenancy} onChange={(e) => set('tenancy', e.target.value)} />
                </Field>
                <Field label="User OCID" hint="The user the API key belongs to." error={show('user')}>
                  <input className={INPUT} value={form.user} onChange={(e) => set('user', e.target.value)} />
                </Field>
                <Field label="Key fingerprint" hint="Shown when the key is added to the user." error={show('fingerprint')}>
                  <input className={INPUT} value={form.fingerprint} onChange={(e) => set('fingerprint', e.target.value)} />
                </Field>
                <Field label="Home region" hint="For example us-ashburn-1." error={show('region')}>
                  <input className={INPUT} value={form.region} onChange={(e) => set('region', e.target.value)} />
                </Field>
              </div>
              <Field label="Realm" error={show('realm')}>
                <select className={INPUT} value={form.realm} onChange={(e) => set('realm', e.target.value)}>
                  {ORACLE_REALMS.map((r) => <option key={r.id} value={r.id}>{r.label}</option>)}
                </select>
              </Field>
              <div className="flex items-start gap-2 rounded-lg px-3 py-2 text-xs" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>
                <KeyRound size={14} className="mt-0.5 shrink-0" />
                The private key stays in this hub's secret store and is never shown again. Its public half signs nothing on its own.
              </div>
              <Field label="API key private key (PEM)" hint="Sent once to the hub, which stores it behind a secret reference." error={show('privateKey')}>
                <textarea className={`${INPUT} h-28`} value={form.privateKey} spellCheck={false} autoComplete="off"
                  onChange={(e) => set('privateKey', e.target.value)} />
              </Field>
              <Field label="Name (optional)">
                <input className={INPUT.replace(' font-mono', '')} value={form.displayName} onChange={(e) => set('displayName', e.target.value)} />
              </Field>
              <WorkspacePicker options={options} value={workspace} onChange={onWorkspace} disabled={busy} />
            </>
          )}

          {made && claim && <PendingClaimNote claim={claim} workspace={workspace} />}

          {made && !claim && (
            <>
              <div className="flex items-start gap-2 text-sm text-ink2">
                <ShieldCheck size={16} className="mt-0.5 shrink-0" style={{ color: 'var(--low)' }} />
                <div>
                  <span className="font-mono text-xs">{made.root_scope_uid}</span> is recorded in workspace{' '}
                  <span className="font-mono text-xs">{workspace}</span>. It has not been proven yet: Validate signs a
                  request with the key and lists the compartments it can see.
                </div>
              </div>
              {(made.warnings ?? []).map((w) => (
                <div key={w} className="flex items-start gap-2 text-xs" style={{ color: 'var(--med)' }}>
                  <TriangleAlert size={13} className="mt-0.5 shrink-0" /> {w}
                </div>
              ))}
              {checked && (
                <div className="rounded-lg border border-line px-3 py-2 text-sm"
                  style={{ color: checked.health === 'healthy' ? 'var(--low)' : 'var(--med)' }}>
                  <span className="font-semibold">{checked.health}</span>{checked.detail ? `: ${checked.detail}` : ''}
                </div>
              )}
            </>
          )}
        </div>

        <div className="flex items-center justify-end gap-2 px-6 py-4 border-t border-line">
          {!made ? (
            <button onClick={connect} disabled={busy} className={BTN_PRIMARY}>
              {busy && <Loader2 size={14} className="animate-spin" />} Connect
            </button>
          ) : (
            <>
              <button onClick={onClose} disabled={busy} className="rounded-lg px-4 py-2 text-sm font-semibold text-ink2 border border-line">Close</button>
              {!claim && (
                <button onClick={validate} disabled={busy} className={BTN_PRIMARY}>
                  {busy && <Loader2 size={14} className="animate-spin" />} Validate
                </button>
              )}
            </>
          )}
        </div>
      </div>
    </div>
  )
}
