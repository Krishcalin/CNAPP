import { useState, type ReactNode } from 'react'
import { X, Loader2, ShieldCheck, TriangleAlert, KeyRound } from 'lucide-react'
import { CopyField } from './ui'
import { Problem, WorkspacePicker } from './AzureOnboarding'
import { PendingClaimNote } from './PendingClaimNote'
import { pendingClaimOf } from '../lib/claims'
import { connectKubernetes, errorText, validateConnection, type Connection, type Validation } from '../api/connections'
import { EMPTY_K8S_FORM, READER_STEPS, k8sConnectBody, k8sFormProblems, type K8sForm } from '../lib/k8sOnboarding'

/**
 * Connect a Kubernetes cluster: a token for the overwatch-reader service account, the
 * API server's address and the cluster's CA (deploy/kubernetes/README.md).
 *
 * Connecting already proves the token reaches the cluster: the hub reads the kube-system
 * namespace's UID and roots the connection at it, and stores nothing if the cluster did
 * not answer. Validate then lists what the reader role can see. The token is sent once
 * and cleared from the form as soon as the hub answers.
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

export function KubernetesConnectWizard({ workspace, options, onWorkspace, onClose, onConnected }: {
  workspace: string; options: string[]; onWorkspace: (w: string) => void; onClose: () => void
  onConnected: (c: Connection) => void
}) {
  const [form, setForm] = useState<K8sForm>(EMPTY_K8S_FORM)
  const [touched, setTouched] = useState(false)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [made, setMade] = useState<Connection | null>(null)
  const [checked, setChecked] = useState<Validation | null>(null)

  const problems = k8sFormProblems(form)
  const show = (k: keyof K8sForm) => (touched ? problems[k] : undefined)
  const set = <K extends keyof K8sForm>(k: K, v: K8sForm[K]) => setForm((f) => ({ ...f, [k]: v }))

  const connect = async () => {
    setTouched(true)
    if (Object.keys(problems).length) return
    setBusy(true); setErr(null)
    try {
      const c = await connectKubernetes(workspace, k8sConnectBody(form))
      setForm((f) => ({ ...f, token: '' }))                // the token is the hub's now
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
          <h2 className="text-base font-bold text-ink">{claim ? 'Claim recorded' : made ? 'Validate the connection' : 'Connect a Kubernetes cluster'}</h2>
          <button onClick={onClose} disabled={busy} aria-label="Close" className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink3 hover:text-ink"><X size={16} /></button>
        </div>

        <div className="flex-1 overflow-y-auto p-6 flex flex-col gap-4">
          {err && <Problem>{err}</Problem>}

          {!made && (
            <>
              <p className="text-sm text-ink2">
                MonitorCloud reads a cluster through a read-only service account. Apply the reader role, then create a
                token for it:
              </p>
              <CopyField text={READER_STEPS.join('\n')} />

              <Field label="API server address" hint="From your kubeconfig's server field, for example https://10.0.0.1:6443." error={show('apiServer')}>
                <input className={INPUT} value={form.apiServer} onChange={(e) => set('apiServer', e.target.value)} />
              </Field>
              <Field label="Cluster CA" hint="PEM, or the kubeconfig's certificate-authority-data as it is. The hub pins it." error={show('caData')}>
                <textarea className={`${INPUT} h-24`} value={form.caData} spellCheck={false}
                  onChange={(e) => set('caData', e.target.value)} />
              </Field>
              <div className="flex items-start gap-2 rounded-lg px-3 py-2 text-xs" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>
                <KeyRound size={14} className="mt-0.5 shrink-0" />
                The token stays in this hub's secret store and is never shown again. A token is a shared secret, so the
                connection is rated degraded until the cluster can trust the hub without one.
              </div>
              <Field label="Reader token" error={show('token')}>
                <textarea className={`${INPUT} h-20`} value={form.token} spellCheck={false} autoComplete="off"
                  onChange={(e) => set('token', e.target.value)} />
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
                  The cluster answered and is recorded as <span className="font-mono text-xs">{made.root_scope_uid}</span> in
                  workspace <span className="font-mono text-xs">{workspace}</span>. Validate lists what the reader role can see.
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
