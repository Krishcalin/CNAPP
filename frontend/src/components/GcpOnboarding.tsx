import { useState, type ReactNode } from 'react'
import { X, Check, Loader2, ShieldCheck, TriangleAlert, KeyRound } from 'lucide-react'
import { CopyField } from './ui'
import { Problem, WorkspacePicker } from './AzureOnboarding'
import { PendingClaimNote } from './PendingClaimNote'
import { pendingClaimOf } from '../lib/claims'
import { connectGcp, errorText, validateConnection, type Connection, type Validation } from '../api/connections'
import {
  EMPTY_GCP_FORM, GCP_ROOT_KINDS, gcpConnectBody, gcpFormProblems, gcpTerraformSnippet,
  type GcpAuth, type GcpForm,
} from '../lib/gcpOnboarding'

/**
 * Connect Google Cloud: a read-only scanner service account, reached keyless through a
 * workload identity pool provider, or with a key.
 *
 * The form creates the connection; the hub's Validate proves it. Nothing here decides
 * that a connection works. A key is sent once, in the request that stores it, and is
 * cleared from the form as soon as the hub answers.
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

const METHODS: { id: GcpAuth; label: string; detail: string }[] = [
  { id: 'workload_identity_federation', label: 'Keyless (recommended)', detail: "Your workload identity pool provider trusts this hub's own identity. Nothing is stored." },
  { id: 'service_account_key', label: 'Service account key', detail: 'A long-lived secret. The hub stores it behind a secret reference and never shows it again.' },
]

export function GcpConnectWizard({ workspace, options, onWorkspace, onClose, onConnected }: {
  workspace: string; options: string[]; onWorkspace: (w: string) => void; onClose: () => void
  onConnected: (c: Connection) => void
}) {
  const [form, setForm] = useState<GcpForm>(EMPTY_GCP_FORM)
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [made, setMade] = useState<Connection | null>(null)
  const [checked, setChecked] = useState<Validation | null>(null)

  const problems = gcpFormProblems(form)
  const show = (k: keyof GcpForm) => (touched ? problems[k] : undefined)
  const set = <K extends keyof GcpForm>(k: K, v: GcpForm[K]) => setForm((f) => ({ ...f, [k]: v }))
  const kind = GCP_ROOT_KINDS.find((k) => k.id === form.rootKind)!

  const connect = async () => {
    setTouched(true)
    if (Object.keys(problems).length) return
    setBusy(true); setErr(null)
    try {
      const c = await connectGcp(workspace, gcpConnectBody(form))
      setForm((f) => ({ ...f, keyJson: '' }))            // the key is the hub's now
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
          <h2 className="text-base font-bold text-ink">{claim ? 'Claim recorded' : made ? 'Validate the connection' : 'Connect Google Cloud'}</h2>
          <button onClick={onClose} disabled={busy} aria-label="Close" className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink3 hover:text-ink"><X size={16} /></button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 flex flex-col gap-4">
          {err && <Problem>{err}</Problem>}

          {!made && (
            <>
              <p className="text-sm text-ink2">
                MonitorCloud reads Google Cloud as a service account that holds read-only roles. Create it first
                with the Terraform module in <span className="font-mono">deploy/gcp/terraform</span>, then enter
                what the module outputs.
              </p>
              <CopyField text={gcpTerraformSnippet(form)} />

              <div className="grid sm:grid-cols-3 gap-2">
                {GCP_ROOT_KINDS.map((k) => (
                  <button key={k.id} onClick={() => set('rootKind', k.id)}
                    className="rounded-xl border-2 p-3 text-left text-sm font-semibold text-ink"
                    style={{ borderColor: form.rootKind === k.id ? 'var(--accent)' : 'var(--line)', background: form.rootKind === k.id ? 'var(--accentdim)' : 'var(--panel)' }}>
                    {k.label}
                  </button>
                ))}
              </div>
              <Field label={`${kind.label} to read`} hint={kind.hint} error={show('rootId')}>
                <input className={INPUT} value={form.rootId} onChange={(e) => set('rootId', e.target.value)} />
              </Field>
              <Field label="Scanner service account" hint="The module's service_account_email output." error={show('serviceAccountEmail')}>
                <input className={INPUT} value={form.serviceAccountEmail} onChange={(e) => set('serviceAccountEmail', e.target.value)} />
              </Field>

              <div className="flex flex-col gap-2">
                {METHODS.map((m) => (
                  <button key={m.id} onClick={() => set('auth', m.id)}
                    className="flex items-center gap-3 rounded-xl border-2 p-3 text-left"
                    style={{ borderColor: form.auth === m.id ? 'var(--accent)' : 'var(--line)', background: form.auth === m.id ? 'var(--accentdim)' : 'var(--panel)' }}>
                    <span>
                      <span className="block font-semibold text-ink text-sm">{m.label}</span>
                      <span className="block text-xs text-ink2">{m.detail}</span>
                    </span>
                    {form.auth === m.id && <Check size={18} className="ml-auto text-accent shrink-0" />}
                  </button>
                ))}
              </div>

              {form.auth === 'workload_identity_federation' ? (
                <Field label="Provider audience" hint="The module's audience output: the pool provider's full resource name." error={show('audience')}>
                  <input className={INPUT} value={form.audience} onChange={(e) => set('audience', e.target.value)} />
                </Field>
              ) : (
                <>
                  <div className="flex items-start gap-2 rounded-lg px-3 py-2 text-xs" style={{ background: 'var(--medbg)', color: 'var(--med)' }}>
                    <KeyRound size={14} className="mt-0.5 shrink-0" />
                    A key does not expire and works from anywhere. Use it only where the hub cannot be keyless, and rotate it.
                  </div>
                  <Field label="Service account key (JSON)" hint="Sent once to the hub, which stores it behind a secret reference." error={show('keyJson')}>
                    <textarea className={`${INPUT} h-28`} value={form.keyJson} spellCheck={false} autoComplete="off"
                      onChange={(e) => set('keyJson', e.target.value)} />
                  </Field>
                  <div className="grid sm:grid-cols-2 gap-3">
                    <Field label="Workspace customer id (optional)" hint="Opt in to read the directory: my_customer or a C... id." error={show('workspaceCustomerId')}>
                      <input className={INPUT} value={form.workspaceCustomerId} onChange={(e) => set('workspaceCustomerId', e.target.value)} />
                    </Field>
                    <Field label="Administrator to act as (optional)" hint="Needs domain-wide delegation for the scanner account." error={show('workspaceAdminSubject')}>
                      <input className={INPUT} value={form.workspaceAdminSubject} onChange={(e) => set('workspaceAdminSubject', e.target.value)} />
                    </Field>
                  </div>
                </>
              )}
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
                  <span className="font-mono text-xs">{workspace}</span>. It has not been proven yet: Validate opens a
                  session as the scanner account and lists the projects it can see.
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
