import { useEffect, useRef, useState, type ReactNode } from 'react'
import { Link } from 'react-router'
import { X, Copy, Check, Ticket, ShieldOff, FileCode2, Waypoints, CircleAlert, ArrowLeft } from 'lucide-react'
import { Chip } from './ui'
import { SeverityChip } from './paths'
import { sevColor } from '../lib/format'
import { DATA_MODE } from '../api/client'
import { ticketAction, waiverAction, demoTicketKey, type DemoWaiver } from '../lib/findingActions'
import { found } from '../lib/evidence'
import { attackPathLine, headline, references, referenceText, sectionIcon, type PathsState } from '../lib/findingCard'
import { useScopedTo } from '../lib/deeplink'
import { categoryOf } from '../lib/findingsView'
import type { PathLink } from '../lib/deeplink'
import { isCommand, isDataFinding } from '../lib/dataFinding'
import { DataFindingStores } from './DataFindingStores'
import type { FindingCatalogEntry } from '../api/types'

const SLA: Record<string, string> = { CRITICAL: '7 days', HIGH: '30 days', MEDIUM: '90 days', LOW: '180 days' }

function Label({ children }: { children: ReactNode }) {
  return <div className="text-xs font-semibold uppercase tracking-wide text-ink3">{children}</div>
}
function Prose({ label, children }: { label: string; children: ReactNode }) {
  return <div><Label>{label}</Label><p className="text-sm text-ink2 leading-relaxed mt-1.5">{children}</p></div>
}
function ActionBtn({ icon, children, onClick, active, dataTour }: { icon: ReactNode; children: ReactNode; onClick?: () => void; active?: boolean; dataTour?: string }) {
  return (
    <button onClick={onClick} data-tour={dataTour} className="flex items-center gap-1.5 rounded-lg border px-3 py-2 text-xs font-semibold transition-colors"
      style={{ borderColor: active ? 'var(--accent)' : 'var(--line)', background: active ? 'var(--accentdim)' : 'var(--panel)', color: active ? 'var(--accent)' : 'var(--ink2)' }}>
      {icon}{children}
    </button>
  )
}

function CopyLine({ text }: { text: string }) {
  const [ok, setOk] = useState(false)
  const copy = () => navigator.clipboard?.writeText(text).then(() => { setOk(true); setTimeout(() => setOk(false), 1200) })
  return (
    <div className="flex items-center gap-2 rounded-lg border border-line px-3 py-2" style={{ background: 'var(--panel2)' }}>
      <code className="font-mono text-xs text-ink2 flex-1 overflow-x-auto whitespace-nowrap">{text}</code>
      <button onClick={copy} className="shrink-0 h-7 w-7 grid place-items-center rounded-md hover:bg-panel text-ink3 hover:text-ink">
        {ok ? <Check size={14} style={{ color: 'var(--low)' }} /> : <Copy size={14} />}
      </button>
    </div>
  )
}

/** Why an action is not offered here, in place of the action. */
function Unavailable({ reason, children }: { reason: string; children?: ReactNode }) {
  return (
    <div className="flex items-start gap-2 text-sm text-ink2">
      <CircleAlert size={15} className="mt-0.5 shrink-0 text-ink3" />
      <div><span>{reason}</span>{children}</div>
    </div>
  )
}

/** The demo label a sample-mode mock carries, so it is never read as a real result. */
function DemoNote({ children }: { children: ReactNode }) {
  return <div className="text-[12px] font-semibold rounded-md px-2 py-1 mb-2.5 inline-block" style={{ background: 'var(--medbg)', color: 'var(--med)' }}>{children}</div>
}

/**
 * What the scan found on each affected resource. First in the panel: the risk and the
 * steps below are the same for every estate, and this is the part about the reader's own.
 */
function WhatWasFound({ e }: { e: FindingCatalogEntry }) {
  const f = found(e)
  return (
    <div data-tour="finding-evidence">
      <Label>What was found · {e.distinct} resource{e.distinct === 1 ? '' : 's'}</Label>
      {f.reason && <p className="text-xs text-ink3 leading-relaxed mt-1.5">{f.reason}</p>}
      <ul className="flex flex-col gap-1.5 mt-2">
        {f.rows.map((r, i) => (
          <li key={i} className="rounded-lg border border-line px-3 py-2" style={{ background: 'var(--panel2)' }}>
            <div className="flex items-center gap-2">
              <span className="font-mono text-xs font-semibold text-ink break-all">{r.resource || 'Account-level'}</span>
              {r.status && (
                <span className="ml-auto shrink-0 text-[11px] font-bold rounded px-1.5 py-0.5"
                  style={r.status === 'FAIL' ? { background: 'var(--critbg)', color: 'var(--crit)' } : { background: 'var(--medbg)', color: 'var(--med)' }}>
                  {r.status}
                </span>
              )}
            </div>
            {r.message && <p className="text-sm text-ink2 leading-relaxed mt-1 break-words">{r.message}</p>}
            {r.more > 0 && <p className="text-xs text-ink3 mt-1">and {r.more} further result{r.more === 1 ? '' : 's'} on this resource.</p>}
          </li>
        ))}
      </ul>
      {f.unlisted > 0 && <p className="text-xs text-ink3 mt-2">+{f.unlisted} more resource{f.unlisted === 1 ? '' : 's'} not listed here.</p>}
    </div>
  )
}

/** What was found: a Data finding's stores, each with its inventory record; any other
 *  finding's resources with what the scan said about each. */
function Found({ e }: { e: FindingCatalogEntry }) {
  return isDataFinding(e) && e.account ? <DataFindingStores e={e} /> : <WhatWasFound e={e} />
}

/** The remediation text: a command to copy when it is one, and words when it is advice
 *  (a sentence drawn as code was cut off and read as a command). */
function Remedy({ text }: { text: string }) {
  return isCommand(text)
    ? <div><Label>One-line CLI</Label><div className="mt-2"><CopyLine text={text} /></div></div>
    : <Prose label="How to fix">{text}</Prose>
}

function Field({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="min-w-0">
      <div className="text-xs font-bold text-ink">{label}</div>
      <div className="text-sm text-ink2 mt-1 break-words">{children}</div>
    </div>
  )
}

export function FindingDetail({ e, onPath, onClose, waiver = null, onWaive, triage, page = false, pathLink = null, pathsState = 'ok', pathsComplete = true }: {
  e: FindingCatalogEntry; onPath: boolean; onClose: () => void
  /** draw the finding as a whole page (the Findings screen) instead of a side panel */
  page?: boolean
  /** page only: the highest-ranked attack path the finding is on, and whether paths loaded */
  pathLink?: PathLink | null
  pathsState?: PathsState
  /** false when the path list the link was looked up in is cut */
  pathsComplete?: boolean
  /** a sample-mode demo waiver already on this finding (Findings holds them) */
  waiver?: DemoWaiver | null
  onWaive?: (checkId: string, w: DemoWaiver) => void
  /** the workflow triage panel (assignee, labels, custom status, snooze), shown below the
   *  finding's own facts and never in place of them (parity plan P0.5) */
  triage?: ReactNode
}) {
  const [panel, setPanel] = useState<'ticket' | 'waive' | 'iac' | null>(null)
  // keeps ?scope= on the path link: the scope lives only in the URL (FD-3)
  const scopedTo = useScopedTo()
  // Keyed by check id: the panel is reused when the open finding changes, and a demo
  // state must never carry over to a finding it was not made for.
  const [tickets, setTickets] = useState<Record<string, string>>({})
  const ticket = tickets[e.check_id] ?? null
  // a screen that does not hold waivers (no onWaive) still shows the demo state locally
  const [localWaivers, setLocalWaivers] = useState<Record<string, DemoWaiver>>({})
  const waived = waiver ?? localWaivers[e.check_id] ?? null
  const [reason, setReason] = useState('')
  const [expiry, setExpiry] = useState('30d')
  // Live mode never fabricates a ticket or a waiver: the hub has no route for either (R-39).
  const ticketAvail = ticketAction(DATA_MODE)
  const waiverAvail = waiverAction(DATA_MODE)
  // a finding opened as a page starts at its top, whatever the list was scrolled to
  const top = useRef<HTMLDivElement>(null)
  useEffect(() => { if (page) top.current?.scrollIntoView({ block: 'start' }) }, [page, e.check_id, e.account])

  const actions = (
          <div className="border-t border-line pt-4">
            <div className="flex gap-2 flex-wrap">
              <ActionBtn icon={<Ticket size={14} />} active={panel === 'ticket'} dataTour="finding-raise-ticket" onClick={() => setPanel(panel === 'ticket' ? null : 'ticket')}>Raise ticket</ActionBtn>
              <ActionBtn icon={<ShieldOff size={14} />} active={panel === 'waive'} onClick={() => setPanel(panel === 'waive' ? null : 'waive')}>Waive</ActionBtn>
              <ActionBtn icon={<FileCode2 size={14} />} active={panel === 'iac'} onClick={() => setPanel(panel === 'iac' ? null : 'iac')}>View IaC source</ActionBtn>
            </div>

            {panel === 'ticket' && (
              <div className="mt-3 rounded-xl border border-line p-4">
                {!ticketAvail.available ? (
                  <Unavailable reason={ticketAvail.reason}>
                    {' '}<Link to="/settings" className="font-semibold text-accent hover:underline">Open Settings → Integrations</Link>
                  </Unavailable>
                ) : (
                  <>
                    <DemoNote>{ticketAvail.note}</DemoNote>
                    {ticket ? (
                      <div className="text-sm text-ink2 flex items-center gap-2"><Check size={15} style={{ color: 'var(--ink3)' }} /> Demo ticket <b className="text-ink font-mono">{ticket}</b> shown. Nothing was filed.</div>
                    ) : (
                      <>
                        <div className="text-xs font-semibold text-ink mb-1">Create a tracking ticket</div>
                        <div className="text-xs text-ink2 mb-3">On a live hub, a connector rule files the ticket. The priority comes from <b>{e.severity}</b>.</div>
                        <button onClick={() => setTickets((t) => ({ ...t, [e.check_id]: demoTicketKey(e.check_id) }))} className="rounded-lg px-3 py-1.5 text-xs font-semibold text-white ow-grad">Create demo ticket</button>
                      </>
                    )}
                  </>
                )}
              </div>
            )}

            {panel === 'waive' && (
              <div className="mt-3 rounded-xl border border-line p-4">
                {!waiverAvail.available ? (
                  <Unavailable reason={waiverAvail.reason} />
                ) : (
                  <>
                    <DemoNote>{waiverAvail.note}</DemoNote>
                    {waived ? (
                      <div className="text-sm text-ink2 flex items-center gap-2"><Check size={15} style={{ color: 'var(--ink3)' }} /> Demo waiver {waived.expiry === 'never' ? 'with no expiry' : `for ${waived.expiry}`}. The finding stays in the queue, marked as waived, and stays scored.</div>
                    ) : (
                      <div className="flex flex-col gap-2.5">
                        <div className="text-xs font-semibold text-ink">Waive this finding</div>
                        <input value={reason} onChange={(ev) => setReason(ev.target.value)} placeholder="Reason (required)" className="rounded-lg border border-line bg-panel px-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50" />
                        <div className="flex items-center gap-2">
                          <select value={expiry} onChange={(ev) => setExpiry(ev.target.value)} className="rounded-lg border border-line bg-panel px-2 py-1.5 text-sm text-ink">
                            <option value="30d">30 days</option><option value="90d">90 days</option><option value="never">No expiry</option>
                          </select>
                          <button disabled={!reason.trim()} onClick={() => { const w = { reason: reason.trim(), expiry }; setLocalWaivers((m) => ({ ...m, [e.check_id]: w })); onWaive?.(e.check_id, w) }} className="rounded-lg px-3 py-1.5 text-xs font-semibold text-white ow-grad disabled:opacity-50">Waive (demo)</button>
                        </div>
                      </div>
                    )}
                  </>
                )}
              </div>
            )}

            {panel === 'iac' && (
              <div className="mt-3 rounded-xl border border-line p-4 flex items-start gap-2 text-sm text-ink2">
                <FileCode2 size={15} className="mt-0.5 shrink-0 text-ink3" />
                <span>No IaC repository connected. Connect a Terraform / CloudFormation repo in <b className="text-ink">Settings → Integrations</b> to see the source resource for this finding and a diff. Until then, apply the remediation steps above.</span>
              </div>
            )}
          </div>
  )

  if (page) {
    const Icon = sectionIcon(e.section)
    const h = headline(e)
    const refs = references(e.compliance)
    const path = attackPathLine(pathLink, pathsState, pathsComplete ?? true)
    const impact = e.impact && e.impact !== e.risk && e.impact !== h.more ? e.impact : ''
    return (
      <div ref={top} className="p-6 md:p-8 max-w-[1440px] mx-auto">
        <button onClick={onClose} className="inline-flex items-center gap-1.5 text-sm font-semibold text-accent hover:underline mb-4">
          <ArrowLeft size={15} /> All findings
        </button>

        <div className="rounded-2xl border border-line bg-panel shadow-sm p-6">
          {/* what it is */}
          <div data-tour="finding-detail-head" className="flex items-start gap-4">
            <div className="shrink-0 w-[96px] rounded-xl border border-line px-2 py-3.5 flex flex-col items-center text-center" style={{ background: 'var(--panel2)' }}>
              <Icon size={30} className="text-ink2" />
              <div className="text-xs font-bold text-ink2 mt-1.5 break-all leading-tight">{categoryOf(e)}</div>
            </div>
            <div className="min-w-0 flex-1">
              <h1 className="text-xl font-extrabold tracking-tight text-ink leading-snug">{h.title}</h1>
              <div className="flex flex-wrap items-center gap-2 mt-2.5">
                <SeverityChip sev={e.severity} />
                <span className="font-mono text-sm font-bold text-ink2">{e.check_id}</span>
                {e.account && <Chip mono>{e.account}</Chip>}
                {waived && <Chip fg="var(--med)" bg="var(--medbg)">waived · demo</Chip>}
                <span className="text-xs text-ink3 whitespace-nowrap">SLA {SLA[e.severity] ?? 'none set for this severity'}</span>
              </div>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-x-10 gap-y-6 mt-6">
            {/* why it matters, where the check comes from, and what the scan saw */}
            <div className="min-w-0 flex flex-col gap-5">
              <div>
                <div className="text-base font-bold text-ink">MonitorCloud highlights</div>
                <p className="text-[15px] text-ink2 leading-relaxed mt-1.5">{h.more || 'The check has no further written description.'}</p>
              </div>
              {impact && <Prose label="Business impact">{impact}</Prose>}
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <Field label="Main reference">{refs.main ? referenceText(refs.main) : 'Maps to no framework control'}</Field>
                <Field label="Additional references">
                  {refs.others.length === 0 ? 'None' : refs.others.map(referenceText).join(' · ')}
                </Field>
                <Field label="Attack path">
                  {path.on && pathLink ? (
                    <Link to={scopedTo(`/attack-paths?path=${encodeURIComponent(pathLink.id)}`)} className="inline-flex items-center gap-1 font-semibold hover:underline" style={{ color: 'var(--crit)' }}>
                      <Waypoints size={13} />{path.text}
                    </Link>
                  ) : <span className={path.known ? '' : 'text-ink3'}>{path.text}</span>}
                </Field>
              </div>
              <Found e={e} />
            </div>

            {/* what to do */}
            <div className="min-w-0 flex flex-col gap-5 lg:border-l lg:border-line lg:pl-10">
              <div>
                <div className="text-base font-bold text-ink">Recommended mitigation</div>
                {e.steps.length > 0 ? (
                  <ol className="flex flex-col gap-2 mt-2">
                    {e.steps.map((st, i) => (
                      <li key={i} className="flex gap-3 text-[15px] text-ink2">
                        <span className="shrink-0 h-5 w-5 rounded-full grid place-items-center text-[12px] font-mono font-bold mt-0.5" style={{ background: 'var(--accentdim)', color: 'var(--accent)' }}>{i + 1}</span>
                        <span className="leading-relaxed">{st}</span>
                      </li>
                    ))}
                  </ol>
                ) : <p className="text-[15px] text-ink2 leading-relaxed mt-1.5">No remediation steps are written for this check.</p>}
              </div>
              {e.remediation_cmd && (
                <Remedy text={e.remediation_cmd} />
              )}
            </div>
          </div>
        </div>

        {/* triage and actions: beside the scan's facts, never in their place */}
        <div className="rounded-2xl border border-line bg-panel shadow-sm p-6 mt-4 flex flex-col gap-5">
          {triage}
          {actions}
        </div>
      </div>
    )
  }

  return (
    <div className="fixed inset-0 z-40">
      <div className="absolute inset-0 bg-black/30 backdrop-blur-sm" onClick={onClose} />
      <aside className="ow-fullpanel absolute inset-0 w-full bg-canvas border-l border-line shadow-2xl overflow-y-auto">
        <div data-tour="finding-detail-head" className="sticky top-0 z-10 bg-canvas/90 backdrop-blur border-b border-line px-6 py-4 flex items-center gap-3">
          <span className="h-2.5 w-2.5 rounded-full" style={{ background: sevColor(e.severity) }} />
          <span className="font-mono text-lg font-extrabold text-ink">{e.check_id}</span>
          <SeverityChip sev={e.severity} />
          <Chip>{e.section}</Chip>
          {waived && <Chip fg="var(--med)" bg="var(--medbg)">waived · demo</Chip>}
          <span className="ml-auto flex items-center gap-3">
            <span className="text-xs text-ink3 whitespace-nowrap">SLA {SLA[e.severity] ?? 'none set for this severity'}</span>
            <button onClick={onClose} className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink3 hover:text-ink"><X size={16} /></button>
          </span>
        </div>

        <div className="p-6 flex flex-col gap-5">
          {onPath && (
            <Link to="/attack-paths" className="flex items-center gap-2 rounded-xl px-4 py-2.5 text-sm font-semibold" style={{ background: 'var(--critbg)', color: 'var(--crit)' }}>
              <Waypoints size={15} /> This finding is on a critical attack path. View the path
            </Link>
          )}

          <Found e={e} />

          {e.risk && <Prose label="Risk">{e.risk}</Prose>}
          {e.impact && <Prose label="Business impact">{e.impact}</Prose>}

          {triage}

          {e.steps.length > 0 && (
            <div>
              <Label>Remediation steps</Label>
              <ol className="flex flex-col gap-2 mt-2">
                {e.steps.map((s, i) => (
                  <li key={i} className="flex gap-3 text-sm text-ink2">
                    <span className="shrink-0 h-5 w-5 rounded-full grid place-items-center text-[12px] font-mono font-bold mt-0.5" style={{ background: 'var(--accentdim)', color: 'var(--accent)' }}>{i + 1}</span>
                    <span className="leading-relaxed">{s}</span>
                  </li>
                ))}
              </ol>
            </div>
          )}

          {e.remediation_cmd && (
            <Remedy text={e.remediation_cmd} />
          )}

          {Object.keys(e.compliance).length > 0 && (
            <div>
              <Label>Frameworks: one fix applies to all of these</Label>
              <div className="flex gap-1.5 flex-wrap mt-2">
                {Object.entries(e.compliance).map(([fw, ctrl]) => (
                  <span key={fw} className="rounded-lg border border-line px-2.5 py-1 text-xs" style={{ background: 'var(--panel2)' }}>
                    <b className="text-ink">{fw}</b> <span className="font-mono text-ink3">{ctrl}</span>
                  </span>
                ))}
              </div>
            </div>
          )}

          {actions}
        </div>
      </aside>
    </div>
  )
}
