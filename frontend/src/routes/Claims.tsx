import { useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router'
import { ArrowRight, BadgeCheck, Loader2, Stamp, Undo2 } from 'lucide-react'
import { Card, Chip, Empty, ErrorNote, Loader } from '../components/ui'
import { CLAIMS_LIVE, listClaims, releaseClaim, validateClaim } from '../api/claims'
import {
  claimCounts, claimNoun, claimProviderLabel, expiryText, isLive, nextStepText, releaseQuestion,
  sortClaims, standingText, statusLabel, statusTone, validationNotice, type Claim,
} from '../lib/claims'
import { listState } from '../lib/visibility'
import { relTime } from '../lib/format'
import { actionError, confirmed } from '../lib/runAction'
import { adminWorkspace } from '../lib/workspace'
import { useWorkspace } from '../state/workspaceContext'

/**
 * Onboarding claims (review 2026-11-22, A-6).
 *
 * Onboarding an account or connecting a scope makes a claim, and the claim is pending
 * until the hub reaches the account or scope. Before this screen a workspace could see
 * its claims only through GET /claims, and a workspace that claimed an id another
 * workspace already held had nowhere to validate it: it has no account or connection
 * row, so Cloud Accounts lists nothing for it.
 *
 * The two actions are a workspace administrator's. The hub decides (it refuses anyone
 * else, and a claim outside a restricted member's groups is a 404); a refusal is shown
 * with the hub's own reason.
 */

const BTN =
  'inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-xs font-semibold ' +
  'text-ink2 hover:text-ink disabled:opacity-40 transition-colors whitespace-nowrap'
const BTN_PRIMARY =
  'inline-flex items-center gap-1.5 rounded-lg bg-accent text-white font-semibold ' +
  'text-xs px-3 py-1.5 disabled:opacity-50 hover:brightness-110 transition-all whitespace-nowrap'

export function Claims() {
  const { active, options } = useWorkspace()
  // The workspace on screen, as the other admin screens resolve it (lib/workspace).
  const workspace = adminWorkspace(active, options)
  const [claims, setClaims] = useState<Claim[] | null>(null)
  // A read that failed is not an empty list: the card says so and stays "not loaded".
  const [loadErr, setLoadErr] = useState('')
  const [error, setError] = useState('')
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null)
  // the claim an action is running on, so only its buttons show the spinner
  const [busy, setBusy] = useState<string | null>(null)

  const refresh = useCallback(() => {
    if (!CLAIMS_LIVE) return
    setLoadErr('')
    listClaims(workspace)
      .then((rows) => setClaims(sortClaims(rows)))
      .catch((e) => { setClaims(null); setLoadErr(actionError(e)) })
  }, [workspace])
  useEffect(() => { setClaims(null); setError(''); setNotice(null); refresh() }, [refresh])

  const validate = async (c: Claim) => {
    setBusy(c.claim_id); setError(''); setNotice(null)
    try {
      setNotice(validationNotice(c.subject, await validateClaim(workspace, c.claim_id)))
    } catch (e) {
      setError(actionError(e, `Validate ${c.subject}`))
    } finally {
      setBusy(null); refresh()
    }
  }

  const release = async (c: Claim) => {
    if (!confirmed(releaseQuestion(c))) return
    setBusy(c.claim_id); setError(''); setNotice(null)
    try {
      const ended = await releaseClaim(workspace, c.claim_id)
      setNotice({
        ok: true,
        text: `The claim on ${c.subject} is ${statusLabel(ended.status).toLowerCase()}` +
          `${ended.reason ? `: ${ended.reason}` : ''}.`,
      })
    } catch (e) {
      setError(actionError(e, `Release ${c.subject}`))
    } finally {
      setBusy(null); refresh()
    }
  }

  const state = listState(claims, loadErr)
  const now = Date.now() / 1000

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto flex flex-col gap-4">
      <div>
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Stamp size={22} className="text-accent" /> Onboarding Claims
        </h1>
        <p className="text-ink2 text-sm mt-1">
          Naming an account or a scope at onboarding does not make it this workspace's. It makes a
          claim, and the claim is pending until the hub reaches the account or scope with the access
          deployed for it. Only a validated claim keeps another workspace from claiming the same one.
        </p>
        <p className="text-ink3 text-xs mt-1">
          Workspace <span className="font-mono">{workspace}</span>. Validating and releasing are a
          workspace administrator's actions.
        </p>
      </div>

      {!CLAIMS_LIVE && (
        <Card className="p-5 text-sm text-ink2">
          Onboarding claims are managed on a live hub. This console is showing sample data.
        </Card>
      )}

      {error && <ErrorNote msg={error} title="The action did not complete." />}
      {notice && (
        <div className="rounded-xl border border-line px-4 py-3 text-sm"
             style={{ color: notice.ok ? 'var(--low)' : 'var(--med)' }}>
          {notice.text}
        </div>
      )}

      {CLAIMS_LIVE && (
        <Card className="p-5">
          <div className="flex flex-wrap items-center gap-2 text-sm font-semibold text-ink">
            <BadgeCheck size={15} className="text-ink3" /> Claims
            {state === 'rows' && claimCounts(claims ?? []).map(({ status, count }) => (
              <Chip key={status} {...statusTone(status)}>{count} {statusLabel(status).toLowerCase()}</Chip>
            ))}
          </div>

          {state === 'error' && (
            <div className="mt-2 flex flex-col gap-2">
              <ErrorNote msg={loadErr} title="The claims did not load." />
              <p className="text-xs text-ink3">
                Nothing is known about this workspace's claims until they load. This is not an empty list.
              </p>
              <div><button className={BTN} onClick={refresh}>Try again</button></div>
            </div>
          )}
          {state === 'loading' && <Loader />}
          {state === 'empty' && (
            <Empty>
              This workspace has no onboarding claim. One is made when an account is onboarded or a
              cloud is connected.
            </Empty>
          )}

          {state === 'rows' && (
            <div className="mt-2 flex flex-col divide-y divide-line">
              {(claims ?? []).map((c) => {
                const expiry = expiryText(c, now)
                const next = nextStepText(c)
                const working = busy === c.claim_id
                return (
                  <div key={c.claim_id} className="py-3.5 flex flex-col gap-1.5">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <div className="font-mono text-sm text-ink break-all">{c.subject}</div>
                      <Chip>{claimProviderLabel(c.provider)} {claimNoun(c.provider)}</Chip>
                      <Chip {...statusTone(c.status)}>{statusLabel(c.status)}</Chip>
                      <div className="flex-1" />
                      {c.status === 'pending' && (
                        <button className={BTN_PRIMARY} disabled={busy !== null} onClick={() => validate(c)}>
                          {working ? <Loader2 size={12} className="animate-spin" /> : <BadgeCheck size={12} />}
                          Validate
                        </button>
                      )}
                      {isLive(c) && (
                        <button className={BTN} disabled={busy !== null} onClick={() => release(c)}>
                          <Undo2 size={12} /> Release
                        </button>
                      )}
                    </div>
                    <div className="text-sm text-ink2">{standingText(c)}</div>
                    {expiry && <div className="text-xs" style={{ color: 'var(--med)' }}>{expiry}</div>}
                    {next && <div className="text-xs text-ink2">{next}</div>}
                    <div className="text-xs text-ink3">
                      Claimed {relTime(c.created_at)}{c.created_by ? ` by ${c.created_by}` : ''}
                      {c.validated_at ? ` · validated ${relTime(c.validated_at)}` : ''}
                      {' · '}<span className="font-mono">{c.claim_id}</span>
                    </div>
                  </div>
                )
              })}
            </div>
          )}
        </Card>
      )}

      <Link to="/accounts" className="text-accent font-semibold inline-flex items-center gap-1 text-sm w-fit">
        Onboard an account or connect a cloud in Cloud Accounts <ArrowRight size={14} />
      </Link>
    </div>
  )
}
