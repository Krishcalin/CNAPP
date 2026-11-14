/**
 * The finding workflow (parity plan P0.5): workflow rules, custom statuses and the
 * per-finding annotation (assignee, labels, custom status, snooze).
 *
 * SEPARATE FROM api/client.ts so this slice touches nothing another screen reads. Every
 * live call names its workspace (the caller passes `useWorkspace().active`), and errors
 * keep the hub's own words: a refused status name says WHY it was refused.
 *
 * SAMPLE MODE is interactive and offline. An in-memory store seeded from
 * /sample/workflow.json holds rules, statuses and annotations for the session; the dry-run
 * preview is computed in the browser by lib/workflow.plan, the parity-pinned mirror of the
 * hub's evaluation, so it says what the hub would do. A sample "run" annotates in memory
 * only, and a ticket or notification is never sent: it is recorded as a demo.
 */
import { DATA_MODE, api } from './client'
import { safePath } from '../lib/urlpath'
import { workspaceHeaders } from '../lib/workspace'
import {
  ANNOTATION_NOTE, DAY, plan, summarize, isSnoozed, viewOf, indexAnnotations, annotationKey, closureProblem,
  type Annotation, type AnnotationsView, type FindingWorkflow, type PreviewResult, type WorkflowRule,
  type WorkflowStatus, type WorkflowEvent, type Planned,
} from '../lib/workflow'

const API_BASE = (import.meta.env.VITE_API_BASE as string) ?? '/api'
export const WORKFLOW_LIVE = DATA_MODE === 'live'

export class WorkflowApiError extends Error {
  readonly status: number
  constructor(status: number, detail: string) {
    super(detail || `HTTP ${status}`)
    this.name = 'WorkflowApiError'
    this.status = status
  }
}

async function call<T>(ws: string | null, method: string, path: string, body?: unknown): Promise<T> {
  const r = await fetch(`${API_BASE}${path}`, {
    method,
    headers: { Accept: 'application/json', 'Content-Type': 'application/json', ...workspaceHeaders(ws) },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  if (!r.ok) {
    let detail = `${r.status} ${r.statusText}`
    try {
      const d = (await r.json()).detail
      if (d) detail = typeof d === 'string' ? d : JSON.stringify(d)
    } catch { /* keep the status line */ }
    throw new WorkflowApiError(r.status, detail)
  }
  const txt = await r.text()
  return (txt ? JSON.parse(txt) : {}) as T
}

// ── the sample-mode store ─────────────────────────────────────────────────────
interface SampleAnn { account: string; check_id: string; assignee: string | null; labels: string[]
  status_id: string | null; snoozed_until: number | null; updated_by: string | null; updated_at: number | null }
interface SampleStore { statuses: WorkflowStatus[]; rules: WorkflowRule[]; anns: Map<string, SampleAnn>
  events: Map<string, WorkflowEvent[]>; done: Set<string> }
let S: SampleStore | null = null
let seq = 0
const now = () => Math.floor(Date.now() / 1000)
const newId = (p: string) => `${p}${now().toString(36)}${(++seq).toString(36)}`

async function store(): Promise<SampleStore> {
  if (S) return S
  const fx = await fetch('/sample/workflow.json').then((r) => r.json()).catch(() => ({ statuses: [], rules: [], annotations: [] }))
  const t = now()
  const anns = new Map<string, SampleAnn>()
  for (const a of fx.annotations ?? []) {
    anns.set(annotationKey(a.account, a.check_id), {
      account: a.account, check_id: a.check_id, assignee: a.assignee ?? null, labels: a.labels ?? [],
      status_id: a.status_id ?? null, snoozed_until: a.snooze_days ? t + a.snooze_days * DAY : null,
      updated_by: a.updated_by ?? null, updated_at: t,
    })
  }
  S = { statuses: fx.statuses ?? [], rules: fx.rules ?? [], anns, events: new Map(), done: new Set() }
  return S
}

function annView(a: SampleAnn, statuses: WorkflowStatus[], t: number): Annotation {
  const st = a.status_id ? statuses.find((s) => s.id === a.status_id) : undefined
  return {
    account: a.account, check_id: a.check_id, annotation: true, assignee: a.assignee,
    assignee_kind: a.assignee ? (a.assignee.startsWith('team:') ? 'team' : 'principal') : null,
    labels: [...a.labels].sort(), custom_status: a.status_id ? { id: a.status_id, name: st?.name ?? '(deleted status)' } : null,
    snoozed_until: a.snoozed_until, snoozed: isSnoozed(a, t), snooze_expired: !!a.snoozed_until && !isSnoozed(a, t),
    updated_by: a.updated_by, updated_at: a.updated_at,
  }
}

function change(s: SampleStore, account: string, checkId: string, ch: Partial<SampleAnn>, actor: string,
  source: 'user' | 'rule', reason: string, ruleId: string | null = null) {
  const key = annotationKey(account, checkId)
  const cur = s.anns.get(key) ?? { account, check_id: checkId, assignee: null, labels: [], status_id: null,
    snoozed_until: null, updated_by: null, updated_at: null }
  const evs = s.events.get(key) ?? []
  const fieldOf: Record<string, string> = { assignee: 'assignee', labels: 'labels', status_id: 'status', snoozed_until: 'snooze' }
  for (const [k, v] of Object.entries(ch)) {
    const old = (cur as unknown as Record<string, unknown>)[k]
    if (JSON.stringify(old) === JSON.stringify(v)) continue
    evs.unshift({ id: evs.length + 1, field: fieldOf[k], old, new: v, actor, source, rule_id: ruleId,
      scan_id: null, reason, created_at: now() })
  }
  s.anns.set(key, { ...cur, ...ch, updated_by: actor, updated_at: now() })
  s.events.set(key, evs)
}

async function sampleCatalog(account: string) {
  const rows = await api.findings(account).catch(() => [])
  return rows
}

async function sampleConnectors(): Promise<Record<string, [string, boolean]>> {
  const cs = await api.listConnectors().catch(() => [])
  return Object.fromEntries(cs.map((c) => [c.connector_id, [c.type, c.enabled] as [string, boolean]]))
}

async function samplePlan(account: string, draft?: WorkflowRule): Promise<{ planned: Planned[]; n: number }> {
  const s = await store()
  const rows = await sampleCatalog(account)
  const anns = indexAnnotations([...s.anns.values()].map((a) => annView(a, s.statuses, now())))
  const views = rows.map((e) => viewOf(e, account, anns.get(annotationKey(account, e.check_id)), false))
  const statuses = Object.fromEntries(s.statuses.map((x) => [x.id, x.name]))
  const planned = plan(draft ? [draft] : s.rules, views, {
    isDone: (r, k, a, c) => !draft && s.done.has(`${r}|${k}|${a}|${c}`),
    now: now(), statuses, connectors: await sampleConnectors(),
  })
  return { planned, n: rows.length }
}

// ── the API ───────────────────────────────────────────────────────────────────
export const workflowApi = {
  listStatuses: async (ws: string | null): Promise<WorkflowStatus[]> =>
    WORKFLOW_LIVE ? call(ws, 'GET', '/workflow/statuses') : [...(await store()).statuses],

  createStatus: async (ws: string | null, body: { name: string; description?: string }): Promise<WorkflowStatus> => {
    if (WORKFLOW_LIVE) return call(ws, 'POST', '/workflow/statuses', body)
    const why = closureProblem(body.name)
    if (why) throw new WorkflowApiError(400, why)
    const s = await store()
    const st = { id: newId('fs-'), name: body.name.trim(), description: body.description ?? '', kind: 'annotation' }
    s.statuses.push(st)
    return st
  },

  deleteStatus: async (ws: string | null, id: string): Promise<void> => {
    if (WORKFLOW_LIVE) return call(ws, 'DELETE', safePath`/workflow/statuses/${id}`)
    const s = await store()
    const used = s.rules.some((r) => JSON.stringify(r).includes(`"${id}"`)) ||
      [...s.anns.values()].some((a) => a.status_id === id)
    if (used) throw new WorkflowApiError(409, 'the status is in use by a rule or a finding; change those first')
    s.statuses = s.statuses.filter((x) => x.id !== id)
  },

  listRules: async (ws: string | null): Promise<WorkflowRule[]> =>
    WORKFLOW_LIVE ? call(ws, 'GET', '/workflow/rules') : (await store()).rules.map((r) => ({ ...r })),

  createRule: async (ws: string | null, body: Omit<WorkflowRule, 'id'>): Promise<WorkflowRule> => {
    if (WORKFLOW_LIVE) return call(ws, 'POST', '/workflow/rules', body)
    const s = await store()
    const r = { ...body, id: newId('wf-') }
    s.rules.push(r)
    return r
  },

  updateRule: async (ws: string | null, id: string, body: Partial<WorkflowRule>): Promise<WorkflowRule> => {
    if (WORKFLOW_LIVE) return call(ws, 'PUT', safePath`/workflow/rules/${id}`, body)
    const s = await store()
    const i = s.rules.findIndex((r) => r.id === id)
    s.rules[i] = { ...s.rules[i], ...body, id }
    return s.rules[i]
  },

  deleteRule: async (ws: string | null, id: string): Promise<void> => {
    if (WORKFLOW_LIVE) return call(ws, 'DELETE', safePath`/workflow/rules/${id}`)
    const s = await store()
    s.rules = s.rules.filter((r) => r.id !== id)
    s.done = new Set([...s.done].filter((k) => !k.startsWith(`${id}|`)))
  },

  preview: async (ws: string | null, account: string, draft?: Omit<WorkflowRule, 'id'>): Promise<PreviewResult> => {
    if (WORKFLOW_LIVE) return call(ws, 'POST', safePath`/accounts/${account}/workflow/preview`, draft ? { rule: draft } : {})
    const { planned, n } = await samplePlan(account, draft ? { ...draft, id: 'draft' } : undefined)
    return { account, dry_run: true, draft: !!draft, findings_evaluated: n, evaluated_at: now(),
      counts: summarize(planned), actions: planned, note: ANNOTATION_NOTE }
  },

  /** On-demand run. Sample mode annotates in memory and sends nothing. */
  run: async (ws: string | null, account: string): Promise<{ counts: Record<string, number>; note: string }> => {
    if (WORKFLOW_LIVE) return call(ws, 'POST', safePath`/accounts/${account}/workflow/run`)
    const s = await store()
    const { planned } = await samplePlan(account)
    const counts = { applied: 0, recorded: 0, sent: 0, failed: 0, skipped: 0, demo_deliveries: 0 }
    for (const p of planned) {
      const key = `${p.rule_id}|${p.action_key}|${p.account}|${p.check_id}`
      if (p.outcome === 'noop' || p.outcome === 'superseded') { s.done.add(key); counts.recorded++; continue }
      if (p.outcome !== 'apply') { if (p.outcome === 'skip') counts.skipped++; continue }
      s.done.add(key)
      const e = p.effect
      const why = `workflow rule '${p.rule_name}'`
      if (p.action_type === 'assign') change(s, p.account, p.check_id, { assignee: e.assignee as string }, `rule:${p.rule_id}`, 'rule', why, p.rule_id)
      else if (p.action_type === 'set_status') change(s, p.account, p.check_id, { status_id: e.status_id as string }, `rule:${p.rule_id}`, 'rule', why, p.rule_id)
      else if (p.action_type === 'snooze') change(s, p.account, p.check_id, { snoozed_until: e.snoozed_until as number }, `rule:${p.rule_id}`, 'rule', why, p.rule_id)
      else if (p.action_type === 'label') {
        const cur = new Set(s.anns.get(annotationKey(p.account, p.check_id))?.labels ?? [])
        for (const l of e.add as string[]) cur.add(l)
        for (const l of e.remove as string[]) cur.delete(l)
        change(s, p.account, p.check_id, { labels: [...cur].sort() }, `rule:${p.rule_id}`, 'rule', why, p.rule_id)
      } else { counts.demo_deliveries++; continue }
      counts.applied++
    }
    return { counts, note: `${ANNOTATION_NOTE} Sample mode: nothing was sent to a connector.` }
  },

  annotations: async (ws: string | null, scope: string, org: boolean): Promise<AnnotationsView> => {
    if (WORKFLOW_LIVE) {
      return call(ws, 'GET', org ? '/org/workflow/annotations' : safePath`/accounts/${scope}/workflow/annotations`)
    }
    const s = await store()
    const t = now()
    const rows = [...s.anns.values()].filter((a) => org || a.account === scope).map((a) => annView(a, s.statuses, t))
    return { account: org ? undefined : scope, evaluated_at: t, annotations: rows, statuses: [...s.statuses],
      counts: { findings: 0, snoozed: rows.filter((r) => r.snoozed).length, assigned: rows.filter((r) => r.assignee).length,
        with_status: rows.filter((r) => r.custom_status).length, labelled: rows.filter((r) => r.labels.length).length },
      note: ANNOTATION_NOTE }
  },

  finding: async (ws: string | null, account: string, checkId: string): Promise<FindingWorkflow> => {
    if (WORKFLOW_LIVE) return call(ws, 'GET', safePath`/accounts/${account}/findings/${checkId}/workflow`)
    const s = await store()
    const key = annotationKey(account, checkId)
    const a = s.anns.get(key) ?? { account, check_id: checkId, assignee: null, labels: [], status_id: null,
      snoozed_until: null, updated_by: null, updated_at: null }
    return { account, check_id: checkId, finding_present: true, annotation: annView(a, s.statuses, now()),
      events: [...(s.events.get(key) ?? [])], statuses: [...s.statuses], note: ANNOTATION_NOTE }
  },

  annotate: async (ws: string | null, account: string, checkId: string, body: AnnotationChange): Promise<FindingWorkflow> => {
    if (WORKFLOW_LIVE) return call(ws, 'PUT', safePath`/accounts/${account}/findings/${checkId}/workflow`, body)
    const s = await store()
    const cur = s.anns.get(annotationKey(account, checkId))
    const ch: Partial<SampleAnn> = {}
    if (body.assignee !== undefined) ch.assignee = body.assignee || null
    const refused = (body.labels_add ?? []).map(closureProblem).find((p) => p)
    if (refused) throw new WorkflowApiError(400, `label ${refused}`)
    if (body.labels_add?.length || body.labels_remove?.length) {
      const l = new Set(cur?.labels ?? [])
      for (const x of body.labels_add ?? []) l.add(x)
      for (const x of body.labels_remove ?? []) l.delete(x)
      ch.labels = [...l].sort()
    }
    if (body.status_id !== undefined) ch.status_id = body.status_id || null
    if (body.snooze_days !== undefined) ch.snoozed_until = body.snooze_days ? now() + body.snooze_days * DAY : null
    if ((ch.status_id !== undefined || ch.snoozed_until !== undefined) && !body.reason?.trim()) {
      throw new WorkflowApiError(400, 'a status or snooze change needs a reason (it goes in the audit trail)')
    }
    change(s, account, checkId, ch, 'you (sample)', 'user', body.reason ?? '')
    return workflowApi.finding(ws, account, checkId)
  },
}

export interface AnnotationChange {
  assignee?: string
  labels_add?: string[]
  labels_remove?: string[]
  status_id?: string
  snooze_days?: number
  reason?: string
}
