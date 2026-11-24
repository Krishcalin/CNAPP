/**
 * Coverage — what this scan did NOT establish.
 *
 * Every other screen in the console answers "what did we find". This one answers the
 * question that makes those answers legible: what was refused, what was skipped, and
 * which checks therefore say nothing rather than saying nothing-is-wrong.
 *
 * A check that returned AccessDenied and one that ran and passed are different claims
 * about the world. Rendering them identically is how a report gets read as a clean bill
 * of health when a third of the estate was never examined — so this page leads with the
 * distinction rather than burying it in a footnote.
 */
import { useEffect, useState } from 'react'
import { ShieldCheck, ShieldAlert, KeyRound, Globe, Info, ScanSearch } from 'lucide-react'
import { api } from '../api/client'
import type { AccountSummary } from '../api/types'
import { useScope } from '../state/scope'
import { Card, Chip, CopyField, Empty, ErrorNote, Loader, SectionLabel, StackBar } from '../components/ui'

export function Coverage() {
  const { scope } = useScope()
  const [data, setData] = useState<AccountSummary | null>(null)
  const [error, setError] = useState('')
  const [loading, setLoading] = useState(false)

  useEffect(() => {
    if (scope === 'org') { setData(null); return }
    setLoading(true); setError('')
    api.accountSummary(scope)
      .then(setData)
      .catch((e) => setError(e instanceof Error ? e.message : 'Coverage could not be loaded.'))
      .finally(() => setLoading(false))
  }, [scope])

  if (scope === 'org') {
    return (
      <div className="p-6 md:p-8 max-w-[1440px] mx-auto flex flex-col gap-4">
        <Header />
        <Card className="p-5">
          <Empty icon={<Info size={16} />}>
            Coverage belongs to one scan of one account. It records which regions the scan
            reached and which permissions it held. Pick an account in the scope switcher above.
          </Empty>
        </Card>
      </div>
    )
  }

  if (loading) return <div className="p-6 md:p-8 max-w-[1440px] mx-auto flex flex-col gap-4"><Header /><Loader label="Reading coverage…" /></div>
  if (error) return <div className="p-6 md:p-8 max-w-[1440px] mx-auto flex flex-col gap-4"><Header /><ErrorNote msg={error} /></div>
  if (!data) return <div className="p-6 md:p-8 max-w-[1440px] mx-auto flex flex-col gap-4"><Header /><Loader /></div>

  const cov = data.coverage ?? null
  const ledger = data.permission_ledger ?? null

  // No manifest at all means the scan predates this feature. That is itself unknown
  // coverage, and saying "complete" would be inventing an assurance we do not have.
  if (!cov) {
    return (
      <div className="p-6 md:p-8 max-w-[1440px] mx-auto flex flex-col gap-4">
        <Header />
        <Card className="p-5">
          <Empty icon={<Info size={16} />}>
            This scan has no coverage record. It ran before coverage was tracked.
            This does not mean coverage was complete. Run a new scan to produce a record.
          </Empty>
        </Card>
      </div>
    )
  }

  const notEvaluated = Object.entries(cov.not_evaluated ?? {})
  const unscanned = cov.unscanned_regions ?? []

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto flex flex-col gap-4">
      <Header />

      <CoverageSummary
        notEvaluated={notEvaluated.length}
        scanned={(cov.scanned_regions ?? []).length}
        unscanned={unscanned.length}
        free={(ledger?.free ?? []).length} />

      {/* The verdict, first and unambiguous. */}
      <Card className="p-5">
        <div className="flex items-start gap-4">
          {cov.complete
            ? <ShieldCheck size={28} className="text-info shrink-0 mt-0.5" />
            : <ShieldAlert size={28} className="text-med shrink-0 mt-0.5" />}
          <div>
            <div className="text-lg font-semibold">
              {cov.complete
                ? 'This scan was complete'
                : 'This scan was not complete'}
            </div>
            <p className="text-sm text-ink2 mt-1">
              {cov.complete
                ? `Every check ran, and every enabled region was examined. The posture grade
                   for ${data.account} is measured over the whole account.`
                : `${notEvaluated.length} check${notEvaluated.length === 1 ? '' : 's'} could not
                   be evaluated and ${unscanned.length} region${unscanned.length === 1 ? ' was' : 's were'}
                   not examined. Keep this in mind when you read the posture grade for ${data.account}.
                   Where a check did not run or a region was not examined, a missing finding does not
                   mean there is no problem.`}
            </p>
          </div>
        </div>
      </Card>

      {/* Not evaluated ≠ passed. */}
      {notEvaluated.length > 0 && (
        <Card className="p-5">
          <SectionLabel n={String(notEvaluated.length)}>Checks that were not evaluated</SectionLabel>
          <p className="text-sm text-ink2 mt-1 mb-3">
            These checks did not pass. They did not run. The findings list shows no result
            for them, neither a pass nor a fail.
          </p>
          <div className="flex flex-col divide-y divide-line">
            {notEvaluated.map(([checkId, reason]) => (
              <div key={checkId} className="py-2.5 flex flex-wrap items-baseline gap-x-3 gap-y-1">
                <span className="font-mono text-sm font-semibold">{checkId}</span>
                <Chip fg="var(--med)" bg="var(--medbg)">not evaluated</Chip>
                <span className="text-sm text-ink2">{reason}</span>
              </div>
            ))}
          </div>
        </Card>
      )}

      {/* Regions. */}
      <Card className="p-5">
        <SectionLabel><Globe size={13} className="inline -mt-0.5 mr-1" />Regions</SectionLabel>
        <div className="mt-2 flex flex-col gap-2 text-sm">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-ink3 w-28 shrink-0">Examined</span>
            {(cov.scanned_regions ?? []).map((r) => (
              <Chip key={r} mono fg="var(--info)" bg="var(--infobg)">{r}</Chip>
            ))}
            {(cov.scanned_regions ?? []).length === 0 && <span className="text-ink3">none recorded</span>}
          </div>
          {unscanned.length > 0 && (
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-ink3 w-28 shrink-0">Not examined</span>
              {unscanned.map((r) => (
                <Chip key={r} mono fg="var(--med)" bg="var(--medbg)">{r}</Chip>
              ))}
            </div>
          )}
        </div>
        {unscanned.length > 0 && (
          <p className="text-xs text-ink3 mt-3">
            A clean result in one region is not a clean result for the whole account.
            Run the scan again with <span className="font-mono">--all-regions</span> for full coverage.
          </p>
        )}
      </Card>

      {/* The ledger: what each withheld permission costs. */}
      {ledger && (ledger.annotated_policy ?? []).length > 0 && (
        <Card className="p-5">
          <SectionLabel n={String(ledger.annotated_policy.length)}>
            <KeyRound size={13} className="inline -mt-0.5 mr-1" />
            Permissions that would let the missing checks run
          </SectionLabel>
          <p className="text-sm text-ink2 mt-1 mb-3">
            Every action below is read-only, and each one has its reason listed. If you
            decline an action, the checks that need it stay not evaluated. You can now make
            that choice knowingly.
          </p>
          <div className="flex flex-col divide-y divide-line">
            {ledger.annotated_policy.map((row) => (
              <div key={row.action} className="py-3">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-sm font-semibold">{row.action}</span>
                  {row.enables.map((c) => (
                    <Chip key={c} mono fg="var(--accent)" bg="var(--infobg)">{c}</Chip>
                  ))}
                </div>
                <p className="text-sm text-ink2 mt-1">{row.why}</p>
                {row.forfeited_if_declined.length > 0 && (
                  <p className="text-xs text-ink3 mt-1">
                    If you decline this, these checks stay not evaluated:{' '}
                    <span className="font-mono">{row.forfeited_if_declined.join(', ')}</span>.
                  </p>
                )}
              </div>
            ))}
          </div>

          <div className="mt-4">
            <SectionLabel>The minimal policy</SectionLabel>
            <p className="text-sm text-ink2 mt-1 mb-2">
              It holds only the missing actions, so a reviewer can compare it with what
              they already grant.
            </p>
            <CopyField text={JSON.stringify({
              Version: '2012-10-17',
              Statement: [{
                Sid: 'CnappAIReadOnly',
                Effect: 'Allow',
                Action: ledger.missing_actions,
                Resource: '*',
              }],
            }, null, 2)} />
          </div>
        </Card>
      )}

      {/* Free checks — worth stating, because they cost the reviewer nothing. */}
      {ledger && (ledger.free ?? []).length > 0 && (
        <Card className="p-5">
          <SectionLabel>Checks that need no permission</SectionLabel>
          <p className="text-sm text-ink2 mt-1 mb-2">
            These checks use data the scan already holds: cached IAM principals and graph
            edges that other checks produced. They need no extra permission.
          </p>
          <div className="flex flex-wrap gap-2">
            {ledger.free.map((c) => <Chip key={c} mono>{c}</Chip>)}
          </div>
        </Card>
      )}
    </div>
  )
}

function Header() {
  return (
    <div>
      <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><ScanSearch size={22} className="text-accent" /> Coverage</h1>
      <p className="text-ink2 text-sm mt-1">
        What this scan did not establish. Every other screen shows what was found. This screen
        shows what the scan did and did not examine, so you know what a grade covers.
      </p>
    </div>
  )
}

function CoverageSummary({ notEvaluated, scanned, unscanned, free }: {
  notEvaluated: number; scanned: number; unscanned: number; free: number
}) {
  const tiles: [number, string, string][] = [
    [notEvaluated, 'Not evaluated', notEvaluated ? 'var(--med)' : 'var(--ok)'],
    [scanned, 'Regions examined', 'var(--info)'],
    [unscanned, 'Regions not examined', unscanned ? 'var(--high)' : 'var(--ok)'],
    [free, 'Checks needing no permission', 'var(--ink)'],
  ]
  return (
    <Card className="p-4">
      <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Scan coverage</div>
      <div className="flex flex-wrap gap-2 mb-3">
        {tiles.map(([n, l, tone]) => (
          <div key={l} className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[96px]">
            <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{n}</div>
            <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{l}</div>
          </div>
        ))}
      </div>
      <StackBar height={10} parts={(scanned + unscanned) > 0
        ? [{ value: scanned, color: 'var(--info)' }, { value: unscanned, color: 'var(--high)' }]
        : [{ value: 1, color: 'var(--line)' }]} />
      <div className="flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3 mt-2">
        <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--info)' }} /><b className="text-ink2">{scanned}</b> examined</span>
        <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--high)' }} /><b className="text-ink2">{unscanned}</b> not examined</span>
      </div>
    </Card>
  )
}
