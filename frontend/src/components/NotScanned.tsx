import { Link } from 'react-router'
import { ScanSearch, ArrowRight } from 'lucide-react'
import { Card } from './ui'
import { scopeKindLabel, scopeLabel } from '../lib/scopes'
import type { ScopeRow } from '../api/types'

/**
 * A scope no scan has reached. Rendered IN PLACE OF a screen's data, never beside an
 * empty list: an empty list reads as "nothing found", and nothing has been looked at.
 * The hub says so itself (`scanned: false` on every scope view); this is that answer
 * on the screen.
 */
export function NotScanned({ uid, row, what }: { uid: string; row?: ScopeRow | null; what: string }) {
  return (
    <Card className="p-6">
      <div className="flex items-start gap-3">
        <ScanSearch size={20} className="text-accent mt-0.5 shrink-0" />
        <div className="text-sm text-ink2 flex flex-col gap-2">
          <div className="font-semibold text-ink">This {scopeKindLabel(uid).toLowerCase()} has not been scanned yet</div>
          <p>
            MonitorCloud has not scanned <b className="text-ink">{scopeLabel(row ?? null, uid)}</b>, so there are
            no {what} to show. Nothing here is clean and nothing is a finding: there is no data until a scan completes.
          </p>
          <p className="text-xs text-ink3">
            The hub's worker runs the scans queued for a scope (<code className="font-mono">POST /api/scopes/&lt;uid&gt;/scans</code>).
            This console cannot queue a scan yet. The connection for this scope is under Cloud Accounts, on the Azure & Google Cloud tab.
          </p>
          <Link to="/accounts?tab=connections" className="inline-flex items-center gap-1 text-xs font-semibold text-accent">
            Cloud Accounts <ArrowRight size={12} />
          </Link>
        </div>
      </div>
    </Card>
  )
}
