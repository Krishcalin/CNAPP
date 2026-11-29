import { useEffect, useRef, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router'
import { Check, Loader2, Network, ArrowRight } from 'lucide-react'
import { Card } from '../components/ui'
import { GrantReader, Problem, ValidatePanel, WorkspacePicker } from '../components/AzureOnboarding'
import { PendingClaimNote } from '../components/PendingClaimNote'
import { pendingClaimOf } from '../lib/claims'
import { ApiError, LIVE, completeAzureConsent, type Connection } from '../api/connections'
import { useWorkspaceChoice } from '../lib/useWorkspace'
import {
  RETURN_PATH, explainCompletion, forgetConsent, parseConsentReturn, peekConsent, type AzureCloud,
  type ConsentReturn, type PendingConsent,
} from '../lib/azureOnboarding'

/**
 * Where Microsoft sends the administrator back after admin consent
 * (CNAPP_AZURE_CONSENT_REDIRECT_URI must point here).
 *
 * The page does not decide anything: it hands the hub the state, the tenant and
 * Microsoft's verdict, and the hub alone binds the tenant. A consent this tab
 * started completes on its own, in the workspace that started it. One this tab
 * did not start (opened in another tab, or a link someone sent) waits for an
 * explicit click, in a workspace the user chooses, and the hub refuses it unless
 * that is the workspace the state was issued to.
 *
 * The query is read once and then removed from the address bar, so a refresh
 * cannot send it again (the hub would refuse it: a state is used once).
 */

type Outcome =
  | { kind: 'done'; conn: Connection }
  | { kind: 'refused'; status: number; detail: string }

function Step({ n, title, children }: { n: number; title: string; children: React.ReactNode }) {
  return (
    <div className="flex gap-4">
      <span className="h-7 w-7 rounded-full grid place-items-center text-xs font-mono font-bold shrink-0 text-white" style={{ background: 'var(--accent)' }}>{n}</span>
      <div className="flex-1 min-w-0 flex flex-col gap-3">
        <div className="text-sm font-bold text-ink">{title}</div>
        {children}
      </div>
    </div>
  )
}

export function AzureConsentReturn() {
  const location = useLocation()
  const navigate = useNavigate()
  const [ret] = useState<ConsentReturn | null>(() => parseConsentReturn(location.search))
  const [pending] = useState<PendingConsent | null>(() => {
    if (!ret) return null
    try { return peekConsent(window.sessionStorage, ret.state, Math.floor(Date.now() / 1000)) } catch { return null }
  })
  const choice = useWorkspaceChoice(LIVE && !!ret && !pending)
  const workspace = pending?.workspace ?? choice.workspace
  const [busy, setBusy] = useState(false)
  const [outcome, setOutcome] = useState<Outcome | null>(null)
  const sent = useRef(false)

  useEffect(() => {
    if (location.search) navigate(RETURN_PATH, { replace: true })
  }, [location.search, navigate])

  const complete = async (ws: string) => {
    if (!ret || sent.current) return
    sent.current = true
    try { forgetConsent(window.sessionStorage, ret.state) } catch { /* storage unavailable */ }
    setBusy(true)
    try {
      const conn = await completeAzureConsent(ws, {
        state: ret.state, tenant: ret.tenant, admin_consent: ret.adminConsent, error: ret.error,
      })
      setOutcome({ kind: 'done', conn })
    } catch (e) {
      setOutcome({ kind: 'refused', status: e instanceof ApiError ? e.status : 0,
        detail: e instanceof ApiError ? e.detail : String((e as Error)?.message ?? e) })
    } finally { setBusy(false) }
  }

  // A consent this tab started completes without a click, once (the ref also holds
  // under React's development double-invocation of effects).
  useEffect(() => {
    if (LIVE && pending) void complete(pending.workspace)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const shell = (children: React.ReactNode) => (
    <div className="p-6 md:p-8 max-w-[860px] mx-auto flex flex-col gap-5">
      <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><Network size={22} className="text-accent" /> Connect Azure</h1>
      {children}
    </div>
  )

  if (!LIVE) return shell(<Card className="p-6 text-sm text-ink2">Connecting a tenant needs a live hub; this console is showing sample data.</Card>)
  if (!ret) {
    return shell(
      <Card className="p-6 text-sm text-ink2 flex flex-col gap-3">
        <div>There is nothing to complete here. Microsoft sends you to this page after you consent, together with the consent request.</div>
        <Link to="/accounts?tab=connections" className="text-accent font-semibold inline-flex items-center gap-1">Go to Cloud Accounts <ArrowRight size={14} /></Link>
      </Card>,
    )
  }

  if (!outcome) {
    return shell(
      <Card className="p-6 flex flex-col gap-4">
        {ret.error && (
          <Problem>
            Microsoft reports the consent was not given: <span className="font-mono">{ret.error}</span>
            {ret.errorDescription && <div className="text-xs mt-1 opacity-90">{ret.errorDescription}</div>}
          </Problem>
        )}
        {pending || busy ? (
          <div className="flex items-center gap-2 text-sm text-ink2"><Loader2 size={15} className="animate-spin" /> Completing the connection…</div>
        ) : (
          <>
            <p className="text-sm text-ink2">
              This consent was not started in this browser tab. Complete it in the workspace that started it.
              The hub refuses it in any other workspace.
            </p>
            <div className="flex items-center gap-3">
              <WorkspacePicker options={choice.options} value={choice.workspace} onChange={choice.setWorkspace} disabled={!choice.ready} />
              <button onClick={() => complete(choice.workspace)} disabled={!choice.ready}
                className="inline-flex items-center gap-1.5 rounded-lg px-4 py-2 text-sm font-semibold text-white ow-grad disabled:opacity-50">
                Complete <ArrowRight size={15} />
              </button>
            </div>
          </>
        )}
      </Card>,
    )
  }

  if (outcome.kind === 'refused') {
    const why = explainCompletion(outcome.status, outcome.detail)
    return shell(
      <Card className="p-6 flex flex-col gap-3">
        <div className="text-base font-bold text-ink">{why.title}</div>
        <Problem>{outcome.detail}</Problem>
        {ret.errorDescription && <div className="text-xs text-ink3">Microsoft: {ret.errorDescription}</div>}
        <div className="text-sm text-ink2">{why.next}</div>
        {outcome.status === 404 && !pending && (
          // A 404 leaves the state unused, so another workspace can still complete it.
          <button onClick={() => { sent.current = false; setOutcome(null) }}
            className="w-fit text-sm font-semibold text-accent">Try another workspace</button>
        )}
        <Link to="/accounts?tab=connections" className="text-accent font-semibold inline-flex items-center gap-1 text-sm">Go to Cloud Accounts <ArrowRight size={14} /></Link>
      </Card>,
    )
  }

  // The hub made a claim, not a connection: another workspace already holds this tenant
  // without having validated it (review A-6). There is no connection to grant Reader for
  // or to validate here.
  const claim = pendingClaimOf(outcome.conn)
  if (claim) {
    return shell(
      <Card className="p-6"><PendingClaimNote claim={claim} workspace={workspace} /></Card>,
    )
  }

  const c = outcome.conn
  const tenant = c.trust_binding?.tenant_id ?? ret.tenant
  const client = c.trust_binding?.client_id ?? ''
  return shell(
    <>
      <Card className="p-5 flex items-start gap-3">
        <span className="h-8 w-8 rounded-full grid place-items-center shrink-0" style={{ background: 'var(--lowbg)', color: 'var(--low)' }}><Check size={16} /></span>
        <div className="min-w-0">
          <div className="text-sm font-bold text-ink">Tenant connected</div>
          <div className="font-mono text-xs text-ink3 break-all">{c.root_scope_uid}</div>
          <div className="text-xs text-ink3 mt-1">Workspace <span className="font-mono">{workspace}</span> · {c.environment} · {c.auth_method}</div>
          {(c.warnings ?? []).map((w) => <div key={w} className="text-xs mt-1" style={{ color: 'var(--med)' }}>{w}</div>)}
        </div>
      </Card>
      <Card className="p-6 flex flex-col gap-6">
        <Step n={1} title="Grant Reader on your subscriptions">
          <GrantReader env={c.environment as AzureCloud} tenantId={tenant} clientId={client} />
        </Step>
        <Step n={2} title="Validate">
          <p className="text-sm text-ink2">
            MonitorCloud opens a session, checks the token was issued for this tenant, and lists the subscriptions it
            can see. If it lists none, Reader is not granted yet, or it was granted at a level below the subscriptions.
          </p>
          <ValidatePanel workspace={workspace} connectionId={c.connection_id} />
        </Step>
      </Card>
      <Link to="/accounts?tab=connections" className="text-accent font-semibold inline-flex items-center gap-1 text-sm">Go to Cloud Accounts <ArrowRight size={14} /></Link>
    </>,
  )
}
