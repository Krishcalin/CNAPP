import { useState, type ReactNode } from 'react'
import {
  X, Check, Copy, ArrowRight, ArrowLeft, Loader2, ShieldCheck, TriangleAlert, ExternalLink,
  KeyRound, Clock, Building2,
} from 'lucide-react'
import { CopyField } from './ui'
import { capNote } from '../lib/cap'
import {
  errorText, startAzureConsent, validateConnection, type ConsentStart, type Validation,
} from '../api/connections'
import {
  AZURE_CLOUDS, CONSENT_TTL_SECONDS, TONE_STYLE, connectionTone, isConsentUrl, readerGrantCommands,
  rememberConsent, terraformSnippet, type AzureCloud,
} from '../lib/azureOnboarding'

/** What each Graph permission lets MonitorCloud read, in the words the deploy README uses.
 *  The LIST comes from the hub; this only explains it, and an entry missing here is
 *  shown by name rather than hidden. */
const PERMISSION_MEANING: Record<string, string> = {
  'Policy.Read.All': 'Security defaults, the authorization policy and Conditional Access',
  'RoleManagement.Read.Directory': 'Who holds directory roles',
  'Application.Read.All': 'App registrations, the age of their secrets, and what each app may do in Graph',
  'AuditLog.Read.All': 'The MFA registration report',
}

const BTN_PRIMARY = 'inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-sm font-semibold text-white ow-grad disabled:opacity-50'

export function Problem({ children }: { children: ReactNode }) {
  return (
    <div className="flex items-start gap-2 rounded-lg px-3 py-2 text-sm" style={{ background: 'var(--critbg)', color: 'var(--crit)' }}>
      <TriangleAlert size={15} className="mt-0.5 shrink-0" /> <div>{children}</div>
    </div>
  )
}

export function WorkspacePicker({ options, value, onChange, disabled }: {
  options: string[]; value: string; onChange: (w: string) => void; disabled?: boolean
}) {
  if (options.length < 2) {
    return <span className="inline-flex items-center gap-1.5 text-xs text-ink3"><Building2 size={13} /> <span className="font-mono">{value}</span></span>
  }
  return (
    <label className="inline-flex items-center gap-1.5 text-xs text-ink3">
      <Building2 size={13} /> Workspace
      <select value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}
        className="h-7 rounded-md border border-line bg-panel px-1.5 text-xs font-semibold text-ink2 disabled:opacity-50">
        {options.map((w) => <option key={w} value={w}>{w}</option>)}
      </select>
    </label>
  )
}

function CodeBlock({ text }: { text: string }) {
  const [ok, setOk] = useState(false)
  return (
    <div className="relative rounded-lg border border-line" style={{ background: 'var(--panel2)' }}>
      <pre className="font-mono text-xs text-ink2 p-3 pr-10 overflow-x-auto">{text}</pre>
      <button aria-label="Copy"
        onClick={() => navigator.clipboard?.writeText(text).then(() => { setOk(true); setTimeout(() => setOk(false), 1200) })}
        className="absolute top-2 right-2 h-7 w-7 grid place-items-center rounded-md hover:bg-panel text-ink3 hover:text-ink">
        {ok ? <Check size={14} style={{ color: 'var(--low)' }} /> : <Copy size={14} />}
      </button>
    </div>
  )
}

/** Consent grants Graph permissions only. Reader on the subscriptions is an Azure role,
 *  which the customer grants: here at the Tenant Root Group, so every subscription,
 *  including later ones, is in scope. */
export function GrantReader({ env, tenantId, clientId }: { env: AzureCloud; tenantId: string; clientId: string }) {
  const [how, setHow] = useState<'cli' | 'terraform'>('cli')
  return (
    <div className="flex flex-col gap-3">
      <p className="text-sm text-ink2">
        Consent cannot grant Azure roles. Grant MonitorCloud <b>Reader</b> at the Tenant Root Group, so every
        subscription is in scope, including ones created later. Run this as an Owner or User Access
        Administrator of that group.
      </p>
      <div className="flex gap-1.5">
        {(['cli', 'terraform'] as const).map((k) => (
          <button key={k} onClick={() => setHow(k)}
            className="rounded-md px-2.5 py-1 text-xs font-semibold border"
            style={{ borderColor: how === k ? 'var(--accent)' : 'var(--line)', color: how === k ? 'var(--accent)' : 'var(--ink2)' }}>
            {k === 'cli' ? 'Azure CLI' : 'Terraform'}
          </button>
        ))}
      </div>
      {how === 'cli' ? (
        <div className="flex flex-col gap-1.5">
          {readerGrantCommands(env, tenantId, clientId).map((c) => <CopyField key={c} text={c} />)}
        </div>
      ) : (
        <>
          <CodeBlock text={terraformSnippet(clientId)} />
          <div className="text-[12px] text-ink3">
            The module also grants the same Graph permissions as code, for tenants that manage consent that
            way. A Bicep template that grants Reader only is in <code className="font-mono">deploy/azure/bicep</code>.
          </div>
        </>
      )}
    </div>
  )
}

/** Opens a session (which checks the token is for this tenant) and lists the
 *  subscriptions it can see; the hub records the outcome on the connection. */
export function ValidatePanel({ workspace, connectionId, onResult }: {
  workspace: string; connectionId: string; onResult?: (v: Validation) => void
}) {
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [v, setV] = useState<Validation | null>(null)
  const run = async () => {
    setBusy(true); setErr(null)
    try { const r = await validateConnection(workspace, connectionId); setV(r); onResult?.(r) }
    catch (e) { setErr(errorText(e)) } finally { setBusy(false) }
  }
  const tone = v ? connectionTone(v) : null
  const subs = v?.subscriptions ?? []
  return (
    <div className="flex flex-col gap-3">
      <button onClick={run} disabled={busy} className={`${BTN_PRIMARY} w-fit`}>
        {busy ? <Loader2 size={15} className="animate-spin" /> : <ShieldCheck size={15} />}
        {busy ? 'Validating…' : v ? 'Validate again' : 'Validate connection'}
      </button>
      {err && <Problem>{err}</Problem>}
      {v && tone && (
        <div className="rounded-xl border p-4" style={{ borderColor: TONE_STYLE[tone.tone].fg }}>
          <div className="flex items-center gap-2 flex-wrap">
            <span className="text-sm font-bold px-2 py-0.5 rounded-full" style={{ color: TONE_STYLE[tone.tone].fg, background: TONE_STYLE[tone.tone].bg }}>{tone.label}</span>
            {v.detail && <span className="text-sm text-ink2">{v.detail}</span>}
          </div>
          {subs.length > 0 && (
            <div className="mt-3 flex flex-col gap-1">
              <div className="text-xs text-ink3">{subs.length} subscription{subs.length === 1 ? '' : 's'} visible</div>
              {subs.slice(0, 8).map((s) => <code key={s} className="font-mono text-xs text-ink2">{s}</code>)}
              {capNote(8, subs.length) && <span className="text-xs text-ink3">{capNote(8, subs.length)}</span>}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

const STEPS = ['Cloud', 'Review access', 'Consent']

/** Connect an Azure tenant: choose the cloud, see what will be granted, then leave
 *  for Microsoft. The rest happens on /onboarding/azure when Microsoft sends the
 *  administrator back. */
export function AzureConnectWizard({ workspace, options, onWorkspace, onClose }: {
  workspace: string; options: string[]; onWorkspace: (w: string) => void; onClose: () => void
}) {
  const [step, setStep] = useState(0)
  const [env, setEnv] = useState<AzureCloud>('public')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [consent, setConsent] = useState<ConsentStart | null>(null)

  const begin = async () => {
    setBusy(true); setErr(null)
    try { setConsent(await startAzureConsent(workspace, env)); setStep(1) }
    catch (e) { setErr(errorText(e)) } finally { setBusy(false) }
  }
  const leave = () => {
    if (!consent) return
    if (!isConsentUrl(consent.consent_url, consent.state)) {
      setErr('The hub returned a link that is not a Microsoft admin-consent link for this request. The console did not open it.')
      return
    }
    const now = Math.floor(Date.now() / 1000)
    try {
      rememberConsent(window.sessionStorage, { state: consent.state, workspace, environment: env, startedAt: now }, now)
    } catch { /* storage unavailable: the return page asks for the workspace */ }
    setStep(2)
    window.location.assign(consent.consent_url)
  }

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4">
      <div className="absolute inset-0 bg-black/40 backdrop-blur-sm" onClick={busy ? undefined : onClose} />
      <div className="relative bg-canvas border border-line rounded-2xl shadow-2xl w-full max-w-[860px] max-h-[88vh] overflow-hidden flex">
        <div className="w-48 shrink-0 border-r border-line p-5 hidden sm:flex flex-col gap-1" style={{ background: 'var(--panel)' }}>
          <div className="font-bold text-ink text-sm mb-4">Connect Azure</div>
          {STEPS.map((s, i) => (
            <div key={s} className="flex items-center gap-2.5 py-1.5">
              <span className="h-6 w-6 rounded-full grid place-items-center text-[12px] font-mono font-bold shrink-0"
                style={{ background: i < step ? 'var(--low)' : i === step ? 'var(--accent)' : 'var(--panel2)', color: i <= step ? '#fff' : 'var(--ink3)' }}>
                {i < step ? <Check size={13} /> : i + 1}
              </span>
              <span className="text-sm font-medium" style={{ color: i === step ? 'var(--ink)' : 'var(--ink3)' }}>{s}</span>
            </div>
          ))}
        </div>

        <div className="flex-1 flex flex-col min-w-0">
          <div className="flex items-center justify-between px-6 py-4 border-b border-line">
            <h2 className="text-base font-bold text-ink">{STEPS[step]}</h2>
            <button onClick={onClose} disabled={busy} aria-label="Close" className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink3 hover:text-ink"><X size={16} /></button>
          </div>

          <div className="flex-1 overflow-y-auto p-6 flex flex-col gap-4">
            {err && <Problem>{err}</Problem>}

            {step === 0 && (
              <>
                <p className="text-sm text-ink2">
                  MonitorCloud reads an Azure tenant as a multi-tenant app, with read-only permissions a Global
                  Administrator grants by consent. No secret is created in your tenant.
                </p>
                <div className="flex flex-col gap-2">
                  {AZURE_CLOUDS.map((c) => (
                    <button key={c.id} onClick={() => setEnv(c.id)}
                      className="flex items-center gap-3 rounded-xl border-2 p-3.5 text-left transition-colors"
                      style={{ borderColor: env === c.id ? 'var(--accent)' : 'var(--line)', background: env === c.id ? 'var(--accentdim)' : 'var(--panel)' }}>
                      <span>
                        <span className="block font-semibold text-ink text-sm">{c.label}</span>
                        <span className="block text-xs text-ink2">{c.detail}</span>
                      </span>
                      {env === c.id && <Check size={18} className="ml-auto text-accent shrink-0" />}
                    </button>
                  ))}
                </div>
                <WorkspacePicker options={options} value={workspace} onChange={onWorkspace} disabled={busy} />
              </>
            )}

            {step === 1 && consent && (
              <>
                <p className="text-sm text-ink2">
                  A <b>Global Administrator</b> (or Privileged Role Administrator) of the tenant approves these
                  Microsoft Graph permissions. Every one is read-only.
                </p>
                <div className="rounded-xl border border-line divide-y divide-line" style={{ background: 'var(--panel)' }}>
                  {consent.grants.graph_permissions.map((p) => (
                    <div key={p} className="flex items-start gap-3 px-4 py-2.5">
                      <KeyRound size={14} className="mt-0.5 text-ink3 shrink-0" />
                      <div>
                        <div className="font-mono text-xs font-semibold text-ink">{p}</div>
                        {PERMISSION_MEANING[p] && <div className="text-xs text-ink3">{PERMISSION_MEANING[p]}</div>}
                      </div>
                    </div>
                  ))}
                </div>
                <p className="text-xs text-ink3">
                  After consent you grant {consent.grants.arm_roles.join(' and ')} on your subscriptions; consent
                  cannot grant Azure roles. The next screen shows how.
                </p>
                <div className="flex items-center gap-2 text-xs text-ink3">
                  <Clock size={13} /> This consent link works once, within {CONSENT_TTL_SECONDS / 60} minutes, for
                  workspace <span className="font-mono">{workspace}</span>.
                </div>
              </>
            )}

            {step === 2 && (
              <div className="flex items-center gap-2 text-sm text-ink2"><Loader2 size={15} className="animate-spin" /> Opening Microsoft…</div>
            )}
          </div>

          <div className="flex items-center justify-between px-6 py-4 border-t border-line">
            <button onClick={() => (step === 0 ? onClose() : setStep(0))} disabled={busy || step === 2}
              className="inline-flex items-center gap-1.5 text-sm font-semibold text-ink2 hover:text-ink disabled:opacity-50">
              <ArrowLeft size={15} /> {step === 0 ? 'Cancel' : 'Back'}
            </button>
            {step === 0 && (
              <button onClick={begin} disabled={busy} className={BTN_PRIMARY}>
                {busy ? <Loader2 size={15} className="animate-spin" /> : null} Continue <ArrowRight size={15} />
              </button>
            )}
            {step === 1 && (
              <button onClick={leave} className={BTN_PRIMARY}>
                Open Microsoft consent <ExternalLink size={14} />
              </button>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
