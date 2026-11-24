import { useState, type ReactNode } from 'react'
import { Workflow, Plus, Trash2, Eye, Play, ClipboardList, X } from 'lucide-react'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { workflowApi, WORKFLOW_LIVE } from '../api/workflow'
import { useWorkspace } from '../state/workspaceContext'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import {
  ANNOTATION_NOTE, MAX_SNOOZE_DAYS, closureProblem, describeAction, describeMatch, draftProblems, parseList,
  type PreviewResult, type WorkflowAction, type WorkflowMatch, type WorkflowRule, type WorkflowStatus,
} from '../lib/workflow'

const INPUT = 'rounded-lg border border-line bg-panel px-2.5 py-1.5 text-sm text-ink outline-none focus:border-accent/50'
const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
const OUTCOME_TONE: Record<string, string> = {
  apply: 'var(--accent)', noop: 'var(--ink3)', superseded: 'var(--med)', skip: 'var(--high)', done: 'var(--low)',
}

interface Loaded { statuses: WorkflowStatus[]; rules: WorkflowRule[]; connectors: Record<string, string>; accounts: string[] }

/**
 * Workflow Rules (parity plan P0.5): "if a finding matches X, then assign / label / set a
 * custom status / snooze / file a ticket / notify". Every action is an annotation beside the
 * finding, or a delivery through a connector of this workspace; none of them resolves,
 * closes, suppresses or waives anything. The dry-run preview is the hub's own evaluation.
 */
export function WorkflowRules() {
  const { active: ws } = useWorkspace()
  const [tick, setTick] = useState(0)
  const reload = () => setTick((t) => t + 1)
  const d = useFetch<Loaded>(async () => {
    const [statuses, rules, conns, accts] = await Promise.all([
      workflowApi.listStatuses(ws), workflowApi.listRules(ws),
      api.listConnectors().catch(() => []), api.listAccounts().catch(() => []),
    ])
    return { statuses, rules, connectors: Object.fromEntries(conns.map((c) => [c.connector_id, c.name])),
      accounts: accts.map((a) => a.account_id) }
  }, [ws, tick])
  const [err, setErr] = useState<string | null>(null)
  const [editing, setEditing] = useState(false)
  const [account, setAccount] = useState('')
  const [preview, setPreview] = useState<PreviewResult | null>(null)
  const [ran, setRan] = useState<string | null>(null)

  if (d.loading) return <Loader />
  if (d.error) return <ErrorNote msg={d.error} />
  if (!d.data) return null
  const { statuses, rules, connectors, accounts } = d.data
  const statusNames = Object.fromEntries(statuses.map((s) => [s.id, s.name]))
  const acct = account || accounts[0] || ''
  const guard = async (fn: () => Promise<unknown>) => {
    setErr(null)
    try { await fn(); reload() } catch (e) { setErr(String((e as Error)?.message ?? e)) }
  }
  const runPreview = async (draft?: Omit<WorkflowRule, 'id'>) => {
    setErr(null); setRan(null)
    try { setPreview(await workflowApi.preview(ws, acct, draft)) } catch (e) { setErr(String((e as Error)?.message ?? e)) }
  }

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto flex flex-col gap-5">
      <div>
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Workflow size={22} className="text-accent" /> Workflow Rules
        </h1>
        <p className="text-ink2 text-sm mt-1">{ANNOTATION_NOTE}</p>
        {!WORKFLOW_LIVE && <p className="text-xs text-ink3 mt-1">Sample mode: rules, statuses and the preview run in this browser; nothing is sent to a connector.</p>}
      </div>
      {err && <ErrorNote msg={err} />}

      <StatusVocabulary statuses={statuses} onCreate={(name, description) => guard(() => workflowApi.createStatus(ws, { name, description }))}
        onDelete={(id) => guard(() => workflowApi.deleteStatus(ws, id))} />

      <Card className="p-4 flex flex-col gap-3">
        <div className="flex items-center justify-between">
          <span className="text-sm font-bold text-ink">Rules · {rules.length}</span>
          <button onClick={() => setEditing((v) => !v)} className="flex items-center gap-1 rounded-lg border border-line px-2.5 py-1 text-xs font-semibold text-ink2">
            {editing ? <><X size={12} /> Close</> : <><Plus size={12} /> New rule</>}
          </button>
        </div>
        {editing && <RuleEditor statuses={statuses} connectors={connectors}
          onPreview={(draft) => runPreview(draft)}
          onSave={(draft) => guard(async () => { await workflowApi.createRule(ws, draft); setEditing(false) })} />}
        {rules.length === 0 ? <Empty icon={<Workflow size={24} />}>No workflow rules in this workspace.</Empty> : (
          <div className="flex flex-col gap-2">
            {rules.map((r) => (
              <div key={r.id} className="rounded-xl border border-line p-3 flex flex-col gap-1.5" style={{ opacity: r.enabled ? 1 : 0.6 }}>
                <div className="flex items-center gap-2">
                  <span className="text-sm font-bold text-ink flex-1 min-w-0 truncate">{r.name}</span>
                  <Chip>priority {r.priority}</Chip>
                  {r.stop_on_match && <Chip>stops on match</Chip>}
                  <label className="flex items-center gap-1 text-xs text-ink3">
                    <input type="checkbox" checked={r.enabled} onChange={() => guard(() => workflowApi.updateRule(ws, r.id, { enabled: !r.enabled }))} /> enabled
                  </label>
                  <button title="Delete rule" onClick={() => guard(() => workflowApi.deleteRule(ws, r.id))} className="text-ink3 hover:text-ink"><Trash2 size={14} /></button>
                </div>
                <div className="text-xs text-ink2">When: {describeMatch(r.match, statusNames)}</div>
                <div className="text-xs text-ink2">Then: {r.actions.map((a) => describeAction(a, statusNames, connectors)).join(' · ')}</div>
              </div>
            ))}
          </div>
        )}
      </Card>

      <Card className="p-4 flex flex-col gap-3">
        <div className="flex items-center gap-2 flex-wrap">
          <span className="text-sm font-bold text-ink">Dry run</span>
          <select className={INPUT} value={acct} onChange={(e) => { setAccount(e.target.value); setPreview(null) }}>
            {accounts.map((a) => <option key={a} value={a}>{a}</option>)}
          </select>
          <button disabled={!acct} onClick={() => runPreview()} className="flex items-center gap-1 rounded-lg border border-line px-2.5 py-1 text-xs font-semibold text-ink2"><Eye size={12} /> Preview enabled rules</button>
          <button disabled={!acct} onClick={() => guard(async () => { const r = await workflowApi.run(ws, acct); setRan(JSON.stringify(r.counts)); setPreview(null) })}
            className="flex items-center gap-1 rounded-lg px-2.5 py-1 text-xs font-semibold text-white" style={{ background: 'var(--accent)' }}><Play size={12} /> Run now</button>
        </div>
        <p className="text-[12px] text-ink3">The preview writes nothing and sends nothing. It uses the same evaluation as a run. Each rule acts on a finding at most once for each action, so running a scan again changes nothing.</p>
        {ran && <div className="text-xs text-ink2">Run complete: <span className="font-mono">{ran}</span></div>}
        {preview && <PreviewTable p={preview} />}
      </Card>
    </div>
  )
}

function StatusVocabulary({ statuses, onCreate, onDelete }: {
  statuses: WorkflowStatus[]; onCreate: (name: string, description: string) => void; onDelete: (id: string) => void
}) {
  const [name, setName] = useState('')
  const [desc, setDesc] = useState('')
  const problem = name.trim() ? closureProblem(name) : null
  return (
    <Card className="p-4 flex flex-col gap-3">
      <div className="text-sm font-bold text-ink flex items-center gap-1.5"><ClipboardList size={14} /> Custom statuses · {statuses.length}</div>
      <p className="text-[12px] text-ink3">A custom status is a triage annotation shown beside the scan-verified state. A name that claims closure (resolved, fixed, closed) or a granted exception (risk accepted, false positive, won't fix) is refused, because a rescan resolves a finding and a waiver with a named approver excepts it. Use a name that states the real situation, for example "awaiting rescan" or "risk accepted pending approval".</p>
      <div className="flex gap-1.5 flex-wrap">
        {statuses.map((s) => (
          <span key={s.id} title={s.description} className="inline-flex items-center gap-1 rounded-lg border border-dashed px-2 py-1 text-xs" style={{ borderColor: 'var(--accent)', color: 'var(--accent)' }}>
            {s.name}
            <button title="Delete status" onClick={() => onDelete(s.id)} className="text-ink3 hover:text-ink"><X size={11} /></button>
          </span>
        ))}
      </div>
      <div className="flex gap-2 flex-wrap items-center">
        <input className={INPUT} value={name} onChange={(e) => setName(e.target.value)} placeholder="New status, e.g. in remediation" />
        <input className={INPUT} value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="What it means (optional)" />
        <button disabled={!name.trim() || !!problem} onClick={() => { onCreate(name.trim(), desc.trim()); setName(''); setDesc('') }}
          className="rounded-lg px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50" style={{ background: 'var(--accent)' }}>Add status</button>
      </div>
      {problem && <div className="text-xs" style={{ color: 'var(--crit)' }}>{problem}</div>}
    </Card>
  )
}

function RuleEditor({ statuses, connectors, onPreview, onSave }: {
  statuses: WorkflowStatus[]; connectors: Record<string, string>
  onPreview: (draft: Omit<WorkflowRule, 'id'>) => void; onSave: (draft: Omit<WorkflowRule, 'id'>) => void
}) {
  const [name, setName] = useState('')
  const [priority, setPriority] = useState('100')
  const [checks, setChecks] = useState('')
  const [notChecks, setNotChecks] = useState('')
  const [sevs, setSevs] = useState<string[]>([])
  const [sections, setSections] = useState('')
  const [accounts, setAccounts] = useState('')
  const [onPath, setOnPath] = useState<'any' | 'yes' | 'no'>('any')
  const [frameworks, setFrameworks] = useState('')
  const [labelsAny, setLabelsAny] = useState('')
  const [unassigned, setUnassigned] = useState(false)
  const [stop, setStop] = useState(false)
  const [assign, setAssign] = useState('')
  const [addLabels, setAddLabels] = useState('')
  const [statusId, setStatusId] = useState('')
  const [snooze, setSnooze] = useState('')
  const [ticket, setTicket] = useState('')
  const [notify, setNotify] = useState('')

  const match: WorkflowMatch = {}
  if (parseList(checks).length) match.check_globs = parseList(checks)
  if (parseList(notChecks).length) match.not_check_globs = parseList(notChecks)
  if (sevs.length) match.severities = sevs
  if (parseList(sections).length) match.sections = parseList(sections)
  if (parseList(accounts).length) match.account_globs = parseList(accounts)
  if (onPath !== 'any') match.on_attack_path = onPath === 'yes'
  if (parseList(frameworks).length) match.frameworks = parseList(frameworks)
  if (parseList(labelsAny.toLowerCase()).length) match.labels_any = parseList(labelsAny.toLowerCase())
  if (unassigned) match.unassigned = true
  const actions: WorkflowAction[] = []
  if (assign.trim()) actions.push({ type: 'assign', assignee: assign.trim() })
  if (parseList(addLabels.toLowerCase()).length) actions.push({ type: 'label', add: parseList(addLabels.toLowerCase()), remove: [] })
  if (statusId) actions.push({ type: 'set_status', status_id: statusId })
  if (snooze) actions.push({ type: 'snooze', days: Number(snooze) })
  if (ticket) actions.push({ type: 'ticket', connector_id: ticket })
  if (notify) actions.push({ type: 'notify', connector_id: notify })
  const draft = { name: name.trim(), priority: Number(priority) || 100, enabled: true, stop_on_match: stop, match, actions }
  const problems = draftProblems(draft)
  const F = ({ label, children }: { label: string; children: ReactNode }) => (
    <label className="flex flex-col gap-1 text-[12px] text-ink3"><span className="font-semibold uppercase tracking-wide">{label}</span>{children}</label>)
  const toggleSev = (s: string) => setSevs((c) => (c.includes(s) ? c.filter((x) => x !== s) : [...c, s]))

  return (
    <div className="rounded-xl border border-line p-3 flex flex-col gap-3" style={{ background: 'var(--panel2)' }}>
      <div className="grid md:grid-cols-3 gap-2">
        {F({ label: 'Name', children: <input className={INPUT} value={name} onChange={(e) => setName(e.target.value)} /> })}
        {F({ label: 'Priority (lower runs first)', children: <input className={INPUT} value={priority} onChange={(e) => setPriority(e.target.value)} /> })}
        <label className="flex items-center gap-1.5 text-xs text-ink2 self-end"><input type="checkbox" checked={stop} onChange={() => setStop((v) => !v)} /> stop evaluating later rules on match</label>
      </div>
      <div className="text-xs font-semibold text-ink">When a finding matches</div>
      <div className="grid md:grid-cols-3 gap-2">
        {F({ label: 'Check patterns', children: <input className={INPUT} value={checks} onChange={(e) => setChecks(e.target.value)} placeholder="S3-*, IAM-0?" /> })}
        {F({ label: 'Except checks', children: <input className={INPUT} value={notChecks} onChange={(e) => setNotChecks(e.target.value)} /> })}
        {F({ label: 'Sections', children: <input className={INPUT} value={sections} onChange={(e) => setSections(e.target.value)} placeholder="S3, IAM" /> })}
        {F({ label: 'Account / scope patterns', children: <input className={INPUT} value={accounts} onChange={(e) => setAccounts(e.target.value)} placeholder="1234*" /> })}
        {F({ label: 'Frameworks', children: <input className={INPUT} value={frameworks} onChange={(e) => setFrameworks(e.target.value)} placeholder="PCI-DSS, CIS" /> })}
        {F({ label: 'Has a label', children: <input className={INPUT} value={labelsAny} onChange={(e) => setLabelsAny(e.target.value)} /> })}
        {F({ label: 'On an attack path', children: (
          <select className={INPUT} value={onPath} onChange={(e) => setOnPath(e.target.value as 'any' | 'yes' | 'no')}>
            <option value="any">any</option><option value="yes">yes</option><option value="no">no</option>
          </select>) })}
        <div className="flex gap-1 items-end flex-wrap">
          {SEVS.map((s) => (
            <button key={s} onClick={() => toggleSev(s)} className="rounded-lg border px-2 py-1 text-[12px] font-semibold"
              style={{ borderColor: sevs.includes(s) ? 'var(--accent)' : 'var(--line)', color: sevs.includes(s) ? 'var(--accent)' : 'var(--ink2)' }}>{s}</button>
          ))}
        </div>
        <label className="flex items-center gap-1.5 text-xs text-ink2 self-end"><input type="checkbox" checked={unassigned} onChange={() => setUnassigned((v) => !v)} /> only unassigned</label>
      </div>
      <div className="text-xs font-semibold text-ink">Then</div>
      <div className="grid md:grid-cols-3 gap-2">
        {F({ label: 'Assign to', children: <input className={INPUT} value={assign} onChange={(e) => setAssign(e.target.value)} placeholder="team:secops" /> })}
        {F({ label: 'Add labels', children: <input className={INPUT} value={addLabels} onChange={(e) => setAddLabels(e.target.value)} /> })}
        {F({ label: 'Set custom status', children: (
          <select className={INPUT} value={statusId} onChange={(e) => setStatusId(e.target.value)}>
            <option value="">(none)</option>{statuses.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
          </select>) })}
        {F({ label: `Snooze (days, max ${MAX_SNOOZE_DAYS})`, children: (
          <select className={INPUT} value={snooze} onChange={(e) => setSnooze(e.target.value)}>
            <option value="">(none)</option>{[1, 3, 7, 14, 30, 60, 90].map((n) => <option key={n} value={String(n)}>{n}</option>)}
          </select>) })}
        {F({ label: 'File a ticket in', children: (
          <select className={INPUT} value={ticket} onChange={(e) => setTicket(e.target.value)}>
            <option value="">(none)</option>{Object.entries(connectors).map(([id, n]) => <option key={id} value={id}>{n}</option>)}
          </select>) })}
        {F({ label: 'Notify', children: (
          <select className={INPUT} value={notify} onChange={(e) => setNotify(e.target.value)}>
            <option value="">(none)</option>{Object.entries(connectors).map(([id, n]) => <option key={id} value={id}>{n}</option>)}
          </select>) })}
      </div>
      {problems.length > 0 && <ul className="text-xs list-disc pl-4" style={{ color: 'var(--crit)' }}>{problems.map((p) => <li key={p}>{p}</li>)}</ul>}
      <div className="flex gap-2">
        <button disabled={problems.length > 0} onClick={() => onPreview(draft)} className="flex items-center gap-1 rounded-lg border border-line px-3 py-1.5 text-xs font-semibold text-ink2 disabled:opacity-50"><Eye size={12} /> Preview draft</button>
        <button disabled={problems.length > 0} onClick={() => onSave(draft)} className="rounded-lg px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-50" style={{ background: 'var(--accent)' }}>Save rule</button>
      </div>
    </div>
  )
}

function PreviewTable({ p }: { p: PreviewResult }) {
  const shown = p.actions.filter((a) => a.outcome !== 'done')
  return (
    <div className="flex flex-col gap-2">
      <div className="flex gap-1.5 flex-wrap text-xs">
        <Chip>{p.findings_evaluated} findings evaluated</Chip>
        {Object.entries(p.counts).map(([k, v]) => <span key={k} className="rounded-md px-1.5 py-0.5" style={{ color: OUTCOME_TONE[k] }}>{k}: {v}</span>)}
        {p.draft && <Chip>draft rule</Chip>}
      </div>
      {shown.length === 0 ? <div className="text-xs text-ink3">Nothing to do: every matching action has already been applied, or nothing matched.</div> : (
        <div className="overflow-x-auto">
          <table className="w-full text-xs">
            <thead><tr className="text-left text-ink3"><th className="py-1 pr-3">Finding</th><th className="pr-3">Rule</th><th className="pr-3">Action</th><th className="pr-3">Outcome</th><th>Why</th></tr></thead>
            <tbody>
              {shown.map((a, i) => (
                <tr key={i} className="border-t border-line2">
                  <td className="py-1 pr-3 font-mono">{a.check_id}</td>
                  <td className="pr-3">{a.rule_name}</td>
                  <td className="pr-3">{a.action_type} <span className="font-mono text-ink3">{JSON.stringify(a.effect)}</span></td>
                  <td className="pr-3 font-semibold" style={{ color: OUTCOME_TONE[a.outcome] }}>{a.outcome}</td>
                  <td className="text-ink3">{a.note}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}
