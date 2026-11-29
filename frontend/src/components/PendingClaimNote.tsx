import { Link } from 'react-router'
import { ArrowRight, Hourglass } from 'lucide-react'
import { claimNoun, type Claim } from '../lib/claims'

/**
 * What a connect form shows when the hub answered with a pending claim and no connection
 * (lib/claims.pendingClaimOf): another workspace already holds this root scope without
 * having validated it (review 2026-11-22, A-6).
 *
 * The forms used to go on to "Validate the connection" with a connection id of null. There
 * is no connection to validate, and none to list under Cloud Accounts; the claim is
 * validated on the Onboarding Claims screen. The hub does not name the other workspace,
 * and neither does this.
 */
export function PendingClaimNote({ claim, workspace }: { claim: Claim; workspace: string }) {
  const thing = claimNoun(claim.provider)
  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-start gap-2 text-sm text-ink2">
        <Hourglass size={16} className="mt-0.5 shrink-0" style={{ color: 'var(--med)' }} />
        <div>
          <div className="font-semibold text-ink">No connection was made. A claim was recorded.</div>
          <div className="mt-1">
            Another workspace connected <span className="font-mono text-xs break-all">{claim.subject}</span> first
            and has not validated it. Workspace <span className="font-mono text-xs">{workspace}</span> now
            has a pending claim on the same {thing}. Whichever workspace validates first owns it.
          </div>
          <div className="mt-1">
            Nothing is listed under Cloud Accounts until the claim is validated.
          </div>
        </div>
      </div>
      <Link to="/claims" className="text-accent font-semibold inline-flex items-center gap-1 text-sm w-fit">
        Validate it in Onboarding Claims <ArrowRight size={14} />
      </Link>
    </div>
  )
}
