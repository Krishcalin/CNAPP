/**
 * workflow.ts — the finding workflow (parity plan P0.5) on the console side.
 *
 * Two halves:
 *
 *  1. A MIRROR of hub/cnapp_workflow.py: the status-name refusal (`closureProblem`), the
 *     match predicate (`matches`) and the evaluation (`plan`). Sample mode runs the dry-run
 *     preview in the browser with it, and the authoring form uses `closureProblem` to say
 *     why a name will be refused before the hub refuses it. The Python is the oracle:
 *     scripts/gen_workflow_parity.py writes __fixtures__/workflow_parity.json and
 *     workflow.test.ts replays every case here, so a preview cannot quietly differ from
 *     what the hub would do.
 *
 *  2. VIEW logic for the Findings screen: how annotations attach to findings, and the
 *     default filter that hides a live snooze. The rule it holds is the doctrine's:
 *     an annotation sits BESIDE a finding's scan-verified state and never replaces it.
 *     A snoozed finding is hidden from the default list only; every count still counts it.
 */

// ── vocabulary (mirrors cnapp_workflow) ───────────────────────────────────────
export const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'] as const
export const SEV_RANK: Record<string, number> = { CRITICAL: 4, HIGH: 3, MEDIUM: 2, LOW: 1, INFO: 0 }
export const SCAN_STATUSES = ['FAIL', 'WARN']
export const ACTION_TYPES = ['assign', 'label', 'set_status', 'snooze', 'ticket', 'notify'] as const
export type ActionType = typeof ACTION_TYPES[number]
export const MAX_SNOOZE_DAYS = 90
export const MAX_LABELS = 20
export const DAY = 86400
export const TICKETING_TYPES = new Set(['jira', 'sdp', 'servicenow', 'freshservice', 'connectwise', 'github'])
const SINGLE_VALUED: Record<string, string> = { assign: 'assignee', set_status: 'status', snooze: 'snooze' }

const LIFECYCLE_WORDS = new Set(['open', 'new', 'reopened', 'resolved', 'suppressed', 'mutated',
  'pass', 'fail', 'warn', 'info'])
const CLOSURE_WORDS = new Set(['resolved', 'closed', 'fixed', 'remediated', 'mitigated', 'done',
  'complete', 'completed', 'verified', 'dismissed', 'archived', 'cleared', 'retired', 'suppressed',
  'snoozed', 'muted', 'hidden', 'silenced', 'passed', 'passing', 'compliant', 'secure', 'secured', 'safe'])
const EXCEPTION_PHRASES = ['accepted', 'acceptance', 'waived', 'waiver', 'exception', 'excepted',
  'exempt', 'exempted', 'ignored', 'ignore', 'false positive', 'not applicable', 'n a', 'wont fix',
  'not an issue', 'by design']
const PENDING_QUALIFIERS = new Set(['pending', 'requested', 'request', 'proposed', 'awaiting',
  'candidate', 'suspected', 'possible', 'review'])

export const ANNOTATION_NOTE =
  'Workflow annotations sit beside a finding and never change its scan-verified state. A finding is ' +
  'resolved only by a rescan that evaluated it, and leaves --fail-on gating only through an ' +
  'approver-bound waiver. A snoozed finding is hidden from the default view until the snooze ' +
  'expires, and is counted everywhere findings are counted.'

function tokens(text: string): string[] {
  return (text || '').toLowerCase().replace(/'/g, '').match(/[a-z0-9]+/g) ?? []
}

/** Why a status name or label would be refused, or null. Mirrors cnapp_workflow.closure_problem. */
export function closureProblem(text: string): string | null {
  const toks = tokens(text)
  const phrase = toks.join(' ')
  const padded = ` ${phrase} `
  const closed = [...new Set(toks.filter((t) => CLOSURE_WORDS.has(t)))].sort()
  if (closed.length) {
    return `'${text}' says the finding is ${closed[0]}, and only a rescan that evaluated it can ` +
      `say that (coverage-gated resolve). Name what is true instead, e.g. 'awaiting rescan' or 'ready for retest'`
  }
  if (LIFECYCLE_WORDS.has(phrase)) {
    return `'${text}' is a word the scan uses for a finding's own state; a custom status sits ` +
      'beside that state and may not repeat it'
  }
  const exc = EXCEPTION_PHRASES.filter((p) => padded.includes(` ${p} `))
  if (exc.length && !toks.some((t) => PENDING_QUALIFIERS.has(t))) {
    return `'${text}' grants an exception, and only an approver-bound waiver with an expiry can do ` +
      `that. Name the request instead, e.g. '${text} pending approval'`
  }
  return null
}

/** `*` any run, `?` one character, everything else literal; whole-string, case-sensitive. */
export function globMatch(pattern: string, value: string): boolean {
  let rx = ''
  for (const c of pattern) {
    if (c === '*') rx += '.*'
    else if (c === '?') rx += '.'
    else rx += c.replace(/[.*+?^${}()|[\]\\/-]/g, '\\$&')
  }
  return new RegExp(`^${rx}$`, 's').test(value ?? '')
}

// ── shapes ────────────────────────────────────────────────────────────────────
export interface WorkflowMatch {
  check_globs?: string[]; not_check_globs?: string[]; severities?: string[]; min_severity?: string
  sections?: string[]; account_globs?: string[]; on_attack_path?: boolean | null
  frameworks?: string[]; controls?: string[]; applications?: string[]; owners?: string[]
  labels_any?: string[]; labels_none?: string[]; statuses?: string[]; custom_statuses?: string[]
  unassigned?: boolean | null
}

export type WorkflowAction =
  | { type: 'assign'; assignee: string }
  | { type: 'label'; add: string[]; remove: string[] }
  | { type: 'set_status'; status_id: string }
  | { type: 'snooze'; days?: number; until?: number | string }
  | { type: 'ticket' | 'notify'; connector_id: string }

export interface WorkflowRule {
  id: string; name: string; description?: string; priority: number; enabled: boolean
  stop_on_match: boolean; match: WorkflowMatch; actions: WorkflowAction[]
  created_by?: string | null; created_at?: number; updated_at?: number
}

export interface WorkflowStatus { id: string; name: string; description: string; kind?: string }

/** The predicate input for one finding (cnapp_workflow.finding_view). */
export interface FindingView {
  account: string; check_id: string; section: string; severity: string; status: string
  compliance: Record<string, string>; on_attack_path: boolean; apps: string[]; owners: string[]
  labels: string[]; custom_status: string | null; assignee: string | null; snoozed_until?: number | null
}

export type Outcome = 'apply' | 'noop' | 'superseded' | 'skip' | 'done'

export interface Planned {
  rule_id: string; rule_name: string; action_index: number; action_key: string
  action_type: string; account: string; check_id: string; outcome: Outcome
  effect: Record<string, unknown>; note: string
}

/** One annotation as the hub serves it (cnapp_service._annotation_view). */
export interface Annotation {
  account: string; check_id: string; annotation: true
  assignee: string | null; assignee_kind: 'team' | 'principal' | null; labels: string[]
  custom_status: { id: string; name: string } | null
  snoozed_until: number | null; snoozed: boolean; snooze_expired: boolean
  finding_present?: boolean | null; updated_by: string | null; updated_at: number | null
}

export interface AnnotationsView {
  account?: string; evaluated_at: number; annotations: Annotation[]; statuses: WorkflowStatus[]
  counts: { findings: number; snoozed: number; assigned: number; with_status: number; labelled: number }
  note: string
}

export interface WorkflowEvent {
  id: number; field: string; old: unknown; new: unknown; actor: string; source: 'user' | 'rule'
  rule_id: string | null; scan_id: string | null; reason: string; created_at: number
}

export interface FindingWorkflow {
  account: string; check_id: string; finding_present: boolean; annotation: Annotation
  events: WorkflowEvent[]; statuses: WorkflowStatus[]; note: string
}

export interface PreviewResult {
  account: string; dry_run: true; draft: boolean; findings_evaluated: number; evaluated_at: number
  counts: Record<Outcome, number>; actions: Planned[]; note: string
}

// ── the predicate (mirrors cnapp_workflow.matches) ────────────────────────────
const nonEmpty = (xs: unknown[] | undefined | null): xs is unknown[] => !!xs && xs.length > 0

export function matches(m: WorkflowMatch, f: FindingView): boolean {
  const sev = (f.severity || '').toUpperCase()
  if (!(nonEmpty(m.statuses) ? m.statuses : SCAN_STATUSES).includes(f.status)) return false
  if (nonEmpty(m.severities) && !m.severities.includes(sev)) return false
  if (m.min_severity && (SEV_RANK[sev] ?? -1) < SEV_RANK[m.min_severity]) return false
  const cid = f.check_id || ''
  if (nonEmpty(m.check_globs) && !m.check_globs.some((g) => globMatch(g, cid))) return false
  if ((m.not_check_globs ?? []).some((g) => globMatch(g, cid))) return false
  if (nonEmpty(m.sections) && !m.sections.includes(f.section)) return false
  if (nonEmpty(m.account_globs) && !m.account_globs.some((g) => globMatch(g, f.account || ''))) return false
  if (m.on_attack_path !== null && m.on_attack_path !== undefined && !!f.on_attack_path !== m.on_attack_path) return false
  const comp = f.compliance || {}
  if (nonEmpty(m.frameworks) && !m.frameworks.some((fw) => Object.prototype.hasOwnProperty.call(comp, fw))) return false
  if (nonEmpty(m.controls)) {
    const vals = Object.values(comp).map(String)
    if (!m.controls.some((c) => vals.some((v) => globMatch(c, v)))) return false
  }
  if (nonEmpty(m.applications) && !m.applications.some((a) => (f.apps ?? []).includes(a))) return false
  if (nonEmpty(m.owners) && !m.owners.some((o) => (f.owners ?? []).includes(o))) return false
  const labels = new Set(f.labels ?? [])
  if (nonEmpty(m.labels_any) && !m.labels_any.some((l) => labels.has(l))) return false
  if ((m.labels_none ?? []).some((l) => labels.has(l))) return false
  if (nonEmpty(m.custom_statuses) && !m.custom_statuses.includes(f.custom_status as string)) return false
  if (m.unassigned && f.assignee) return false
  return true
}

// ── snooze ────────────────────────────────────────────────────────────────────
export function snoozeEnd(a: { days?: number; until?: number | string }, now: number): number | null {
  if (a.days !== undefined && a.days !== null) return now + Number(a.days) * DAY
  const until = Number(a.until || 0)
  if (until <= now) return null
  return Math.min(until, now + MAX_SNOOZE_DAYS * DAY)
}

/** A snooze is live while its end is in the future: read-time, so expiry needs no write. */
export function isSnoozed(a: { snoozed_until?: number | null } | null | undefined, now: number): boolean {
  const until = a?.snoozed_until
  return !!until && Number(until) > now
}

/** The ledger key of an action in THIS mirror: its canonical JSON (the hub hashes it). */
export function actionKey(a: WorkflowAction): string {
  const o = a as unknown as Record<string, unknown>
  return JSON.stringify(o, Object.keys(o).sort())
}

// ── the plan (mirrors cnapp_workflow.plan) ────────────────────────────────────
export interface PlanOptions {
  isDone: (ruleId: string, actionKey: string, account: string, checkId: string) => boolean
  now: number
  statuses: Record<string, string>
  connectors: Record<string, [string, boolean]>
  delivered?: (connectorId: string, account: string, checkId: string) => boolean
}

const cmp = (a: string, b: string) => (a < b ? -1 : a > b ? 1 : 0)

export function plan(rules: WorkflowRule[], findings: FindingView[], o: PlanOptions): Planned[] {
  const ordered = rules.filter((r) => r.enabled ?? true)
    .sort((a, b) => (Number(a.priority ?? 100) - Number(b.priority ?? 100)) || cmp(String(a.id), String(b.id)))
  const views = [...findings].sort((a, b) => cmp(a.account, b.account) || cmp(a.check_id, b.check_id))
  const delivered = o.delivered ?? (() => false)
  const out: Planned[] = []
  for (const f of views) {
    const claimed = new Map<string, string>()
    let labels = new Set(f.labels ?? [])
    for (const rule of ordered) {
      if (!matches(rule.match, f)) continue
      rule.actions.forEach((act, idx) => {
        const key = actionKey(act)
        const base = { rule_id: rule.id, rule_name: rule.name ?? '', action_index: idx, action_key: key,
          action_type: act.type, account: f.account, check_id: f.check_id }
        if (o.isDone(rule.id, key, f.account, f.check_id)) {
          out.push({ ...base, outcome: 'done', effect: {}, note: 'this rule already acted on this finding' })
          return
        }
        const fld = SINGLE_VALUED[act.type]
        if (fld && claimed.has(fld)) {
          out.push({ ...base, outcome: 'superseded', effect: {}, note: `rule ${claimed.get(fld)} set the ${fld} first (higher priority)` })
          return
        }
        const p = planAction(act, f, labels, o, delivered, base)
        out.push(p)
        if (fld && (p.outcome === 'apply' || p.outcome === 'noop')) claimed.set(fld, rule.id)
        if (act.type === 'label' && p.outcome === 'apply') {
          const add = p.effect.add as string[]
          const rem = new Set(p.effect.remove as string[])
          labels = new Set([...labels, ...add].filter((x) => !rem.has(x)))
        }
      })
      if (rule.stop_on_match) break
    }
  }
  return out
}

type Base = Omit<Planned, 'outcome' | 'effect' | 'note'>

function planAction(act: WorkflowAction, f: FindingView, labels: Set<string>, o: PlanOptions,
  delivered: NonNullable<PlanOptions['delivered']>, base: Base): Planned {
  const P = (outcome: Outcome, effect: Record<string, unknown> = {}, note = ''): Planned => ({ ...base, outcome, effect, note })
  switch (act.type) {
    case 'assign':
      return f.assignee === act.assignee ? P('noop', { assignee: act.assignee }, 'already assigned')
        : P('apply', { assignee: act.assignee })
    case 'label': {
      const add = act.add.filter((x) => !labels.has(x))
      const remove = act.remove.filter((x) => labels.has(x))
      if (!add.length && !remove.length) return P('noop', { add: [], remove: [] }, 'labels already as the rule sets them')
      const after = new Set([...labels, ...add].filter((x) => !remove.includes(x)))
      if (after.size > MAX_LABELS) return P('skip', { add, remove }, `a finding carries at most ${MAX_LABELS} labels`)
      return P('apply', { add, remove })
    }
    case 'set_status': {
      const sid = act.status_id
      if (!(sid in o.statuses)) return P('skip', {}, 'the custom status no longer exists')
      const eff = { status_id: sid, status_name: o.statuses[sid] }
      return f.custom_status === sid ? P('noop', eff, 'already has this status') : P('apply', eff)
    }
    case 'snooze': {
      const end = snoozeEnd(act, o.now)
      return end === null ? P('skip', {}, 'the snooze date has passed') : P('apply', { snoozed_until: end })
    }
    default: {
      const cid = act.connector_id
      const info = o.connectors[cid]
      if (!info) return P('skip', { connector_id: cid }, 'the connector is not available to this workspace')
      const [ctype, enabled] = info
      if (!enabled) return P('skip', { connector_id: cid }, 'the connector is disabled')
      if (act.type === 'ticket' && !TICKETING_TYPES.has(ctype)) return P('skip', { connector_id: cid }, `a ${ctype} connector does not file tickets`)
      if (delivered(cid, f.account, f.check_id)) return P('noop', { connector_id: cid }, 'a connector routing rule already delivered this finding there')
      return P('apply', { connector_id: cid, connector_type: ctype })
    }
  }
}

export function summarize(planned: Planned[]): Record<Outcome, number> {
  const c: Record<Outcome, number> = { apply: 0, noop: 0, superseded: 0, skip: 0, done: 0 }
  for (const p of planned) c[p.outcome] += 1
  return c
}

// ── the Findings screen ───────────────────────────────────────────────────────
export const annotationKey = (account: string, checkId: string) => `${account}|${checkId}`

export function indexAnnotations(rows: Annotation[]): Map<string, Annotation> {
  const m = new Map<string, Annotation>()
  for (const a of rows) m.set(annotationKey(a.account, a.check_id), a)
  return m
}

/** The account a catalog entry belongs to: org rows carry it; an account view's rows do not. */
export function entryAccount(e: { account?: string }, scope: string): string {
  return e.account ?? scope
}

/**
 * The list a screen shows by default, and what it hid. A live snooze hides a finding from
 * THIS list only; `total` is every finding, and nothing here drops a finding from a count.
 */
export function snoozeFilter<T extends { check_id: string; account?: string }>(
  rows: T[], ann: Map<string, Annotation>, scope: string, now: number, showSnoozed: boolean,
): { visible: T[]; snoozedHidden: number; snoozedTotal: number; total: number } {
  let snoozedTotal = 0
  const visible: T[] = []
  for (const e of rows) {
    const a = ann.get(annotationKey(entryAccount(e, scope), e.check_id))
    const live = isSnoozed(a, now)
    if (live) snoozedTotal += 1
    if (!live || showSnoozed) visible.push(e)
  }
  return { visible, snoozedHidden: showSnoozed ? 0 : snoozedTotal, snoozedTotal, total: rows.length }
}

/** The FindingView for a catalog entry plus its annotation (sample-mode preview). */
export function viewOf(e: { check_id: string; section?: string; severity?: string; status?: string;
  compliance?: Record<string, string>; account?: string }, account: string, a: Annotation | undefined,
  onPath: boolean): FindingView {
  return {
    account, check_id: e.check_id, section: e.section ?? '', severity: (e.severity ?? '').toUpperCase(),
    status: e.status ?? '', compliance: e.compliance ?? {}, on_attack_path: onPath, apps: [], owners: [],
    labels: [...new Set(a?.labels ?? [])].sort(), custom_status: a?.custom_status?.id ?? null,
    assignee: a?.assignee ?? null, snoozed_until: a?.snoozed_until ?? null,
  }
}

// ── authoring ─────────────────────────────────────────────────────────────────
/** Split a comma/space separated field into its entries. */
export function parseList(text: string): string[] {
  return [...new Set((text || '').split(/[,\s]+/).map((s) => s.trim()).filter(Boolean))]
}

const SELECTING: (keyof WorkflowMatch)[] = ['check_globs', 'severities', 'min_severity', 'sections',
  'account_globs', 'on_attack_path', 'frameworks', 'controls', 'applications', 'owners',
  'labels_any', 'custom_statuses', 'unassigned']

/** Why a draft rule cannot be saved, before the hub is asked (the hub stays the authority). */
export function draftProblems(r: { name: string; match: WorkflowMatch; actions: WorkflowAction[] }): string[] {
  const out: string[] = []
  if (!r.name.trim()) out.push('A rule needs a name.')
  const m = r.match as Record<string, unknown>
  if (!SELECTING.some((k) => { const v = m[k]; return v !== undefined && v !== null && v !== '' && !(Array.isArray(v) && !v.length) })) {
    out.push('A rule must say what it matches: a check pattern, a severity, a section, an account, a framework or control, an application, a label or a status.')
  }
  if (!r.actions.length) out.push('A rule needs at least one action.')
  for (const a of r.actions) {
    if (a.type === 'label') {
      for (const l of [...a.add, ...a.remove]) {
        const p = closureProblem(l)
        if (p) out.push(`Label ${p}`)
      }
    }
    if (a.type === 'snooze' && a.days !== undefined && (a.days < 1 || a.days > MAX_SNOOZE_DAYS)) {
      out.push(`A snooze lasts 1 to ${MAX_SNOOZE_DAYS} days.`)
    }
  }
  return out
}

/** YYYY-MM-DD (UTC) for an epoch in seconds. */
export function isoDate(epoch: number): string {
  return new Date(epoch * 1000).toISOString().split('T')[0]
}

/** A plain-language line for one action. */
export function describeAction(a: WorkflowAction, statuses: Record<string, string>,
  connectors: Record<string, string>): string {
  switch (a.type) {
    case 'assign': return `assign to ${a.assignee}`
    case 'label': return [a.add.length ? `add label ${a.add.join(', ')}` : '', a.remove.length ? `remove label ${a.remove.join(', ')}` : '']
      .filter(Boolean).join('; ')
    case 'set_status': return `set status "${statuses[a.status_id] ?? a.status_id}" (annotation)`
    case 'snooze': return a.days !== undefined ? `snooze ${a.days} day${a.days === 1 ? '' : 's'}`
      : `snooze until ${isoDate(Number(a.until))}`
    case 'ticket': return `file a ticket in ${connectors[a.connector_id] ?? a.connector_id}`
    case 'notify': return `notify ${connectors[a.connector_id] ?? a.connector_id}`
  }
}

/** A plain-language line for a match. */
export function describeMatch(m: WorkflowMatch, statuses: Record<string, string>): string {
  const parts: string[] = []
  if (m.check_globs?.length) parts.push(`check ${m.check_globs.join(' or ')}`)
  if (m.not_check_globs?.length) parts.push(`not ${m.not_check_globs.join(', ')}`)
  if (m.severities?.length) parts.push(`severity ${m.severities.join('/')}`)
  if (m.min_severity) parts.push(`severity ≥ ${m.min_severity}`)
  if (m.sections?.length) parts.push(`section ${m.sections.join('/')}`)
  if (m.account_globs?.length) parts.push(`account ${m.account_globs.join(' or ')}`)
  if (m.on_attack_path === true) parts.push('on an attack path')
  if (m.on_attack_path === false) parts.push('on no attack path')
  if (m.frameworks?.length) parts.push(`in ${m.frameworks.join('/')}`)
  if (m.controls?.length) parts.push(`control ${m.controls.join(' or ')}`)
  if (m.applications?.length) parts.push(`application ${m.applications.join('/')}`)
  if (m.owners?.length) parts.push(`owner ${m.owners.join('/')}`)
  if (m.labels_any?.length) parts.push(`labelled ${m.labels_any.join(' or ')}`)
  if (m.labels_none?.length) parts.push(`not labelled ${m.labels_none.join(', ')}`)
  if (m.custom_statuses?.length) parts.push(`status ${m.custom_statuses.map((s) => statuses[s] ?? s).join(' or ')}`)
  if (m.unassigned) parts.push('unassigned')
  const st = m.statuses?.length ? m.statuses : SCAN_STATUSES
  return `${parts.join(', ') || 'nothing'} (${st.join('/')} findings)`
}
