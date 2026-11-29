/**
 * apis — the APIs screen's logic (parity plan P6.1 / P6.2), pure and typed.
 *
 * The hub serves one shape for every cloud's API front doors (engine/
 * cnapp_api_inventory.py): `GET /scopes/{uid}/apis` for a scope (an AWS account id is a
 * scope uid too) and `GET /org/apis` for the workspace. Each entry states what the scan
 * established about exposure, authentication, throttling, WAF, TLS, logging and backends,
 * and for every property it did NOT establish, `not_established[prop]` says why.
 *
 * THE RULE THIS FILE ENFORCES: a withheld figure shows its REASON in place of the value,
 * never a dash. A dash reads as "none" or "off", and `null` here means "MonitorCloud did not
 * read this", which is the opposite claim. `cellOf` is the only place a property becomes
 * text, so the rule holds on every row and in the detail panel alike.
 *
 * `summarize` and `issuesOf` mirror `cnapp_api_inventory.summary` / `issues`, so the
 * sample fixture is checked against the hub's own arithmetic (apis.test.ts).
 */
import { serverCapNote } from './cap'

export type Exposure = 'public' | 'private' | null

/** A list the hub cut, with its true total beside it (cnapp_api_inventory.capped_list). */
export interface CappedList { items: string[]; total: number; truncated: boolean }

export interface ApiHost { host: string; base_path: string; source: string }

export interface ApiBackend {
  node: string | null
  kind: string
  auth: string
  target?: string
  identity?: string
}

export interface ApiEntry {
  provider: string
  entry_id: string
  kind: string
  name: string
  region: string
  hosts: ApiHost[]
  exposure: Exposure
  auth: string[] | null
  unauthenticated_routes: CappedList | null
  api_key_only_routes: CappedList | null
  routes: CappedList | null
  throttling: boolean | null
  waf: boolean | null
  tls: { policy: string | null; weak: boolean | null }
  access_logging: boolean | null
  backends: ApiBackend[] | null
  graph_node: string | null
  detail: Record<string, unknown>
  not_established: Record<string, string>
  issues: string[]
  /** doc ids of the specs bound to this entry (scope view only) */
  specs?: string[]
  /** the scope it belongs to (org view only) */
  scope_uid?: string
}

export interface ApiSummary {
  total: number
  exposure: { public: number; private: number; not_established: number }
  issues: Record<string, number>
  not_established: Record<string, number>
  by_provider: Record<string, number>
  by_kind: Record<string, number>
}

export interface ApiSource { source: string; read: boolean; detail: string }
export interface NotRead { surface: string; why: string }

export type BindingStatus = 'bound' | 'operator' | 'ambiguous' | 'unmatched'

export interface SpecBinding {
  status: BindingStatus
  entry_id: string | null
  candidates: string[]
  notes: string[]
}

export interface SpecFinding {
  rule: string
  status: 'FAIL' | 'WARN'
  severity: string
  title: string
  count: number
  items: string[]
  truncated: boolean
  detail: string
}

export interface ApiSpec {
  doc_id: string
  title: string
  version: string
  source_format: string
  source_tool: string | null
  target_resource: string | null
  ingested_epoch: number
  operations: number
  operations_truncated: boolean
  servers: string[]
  binding: SpecBinding
  findings: SpecFinding[]
  exposure: Exposure
  gaps: string[]
}

export interface SpecSummary {
  total: number
  bound: number
  ambiguous: number
  unmatched: number
  findings: Record<string, number>
}

/** `GET /scopes/{uid}/apis` (PlatformService.api_inventory). */
export interface ApiInventoryView {
  scope_uid: string
  provider: string | null
  scanned: boolean
  read: boolean
  entries: ApiEntry[]
  summary: ApiSummary
  sources: ApiSource[]
  not_read: NotRead[]
  specs: ApiSpec[]
  spec_summary: SpecSummary
}

/** `GET /org/apis` (PlatformService.org_api_inventory). */
export interface OrgApiView {
  scopes_scanned: number
  summary: ApiSummary
  entries: ApiEntry[]
  entries_total: number
  entries_truncated: boolean
  // What the entries do not cover (absent on an older hub, and then nothing is known
  // about it): every scope the caller may see, the ones no scan has reached, the scanned
  // ones whose scan carries no API inventory, and per scope the surfaces not read and the
  // sources whose read failed. Each list is cut by the hub, which declares the cut.
  scopes_total?: number
  scopes_without_scan?: string[]
  scopes_without_scan_total?: number
  scopes_not_read?: string[]
  scopes_not_read_total?: number
  not_read?: (NotRead & { scope_uid: string })[]
  not_read_total?: number
  sources?: (ApiSource & { scope_uid: string })[]
  sources_total?: number
}

/** The organization's coverage, carried beside the scope-shaped view. */
export interface OrgCoverage {
  scopes_scanned: number
  /** null: the hub did not say how many scopes there are */
  scopes_total: number | null
  /** in words: what the list leaves out; empty when the hub reports nothing left out */
  notes: string[]
}

/** The properties every entry states or explains (cnapp_api_inventory.PROPERTIES). */
export const PROPERTIES = ['exposure', 'auth', 'throttling', 'waf', 'tls', 'access_logging',
  'backends', 'routes'] as const
export type Property = (typeof PROPERTIES)[number]

/** The issue codes the hub derives (cnapp_api_inventory.ISSUES), in its order. */
export const ISSUES = ['unauthenticated', 'api_key_only', 'no_throttling', 'no_waf', 'weak_tls',
  'no_access_logging'] as const

export const ISSUE_LABEL: Record<string, string> = {
  unauthenticated: 'Unauthenticated route',
  api_key_only: 'API key only',
  no_throttling: 'No throttling',
  no_waf: 'No WAF',
  weak_tls: 'Weak TLS',
  no_access_logging: 'Access logging off',
}

export const PROPERTY_LABEL: Record<string, string> = {
  exposure: 'Exposure', auth: 'Authentication', throttling: 'Throttling', waf: 'WAF',
  tls: 'TLS', access_logging: 'Access logging', backends: 'Backends', routes: 'Routes',
  hosts: 'Hosts',
}

export const KIND_LABEL: Record<string, string> = {
  'aws.apigateway.rest': 'API Gateway REST API',
  'aws.apigateway.http': 'API Gateway HTTP API',
  'aws.apigateway.websocket': 'API Gateway WebSocket API',
  'aws.appsync': 'AppSync GraphQL API',
  'aws.lambda.url': 'Lambda function URL',
  'azure.apim': 'API Management',
  'gcp.cloud_run': 'Cloud Run service',
  'gcp.cloud_function': 'Cloud Function',
  'gcp.api_gateway': 'API Gateway (Google Cloud)',
}

export const AUTH_LABEL: Record<string, string> = {
  none: 'none', iam: 'IAM', jwt: 'JWT', oidc: 'OIDC', cognito: 'Cognito', api_key: 'API key',
  subscription_key: 'subscription key', mtls: 'mTLS', custom: 'custom authorizer', iap: 'IAP',
}

export const kindLabel = (kind: string): string => KIND_LABEL[kind] ?? kind
export const issueLabel = (code: string): string => ISSUE_LABEL[code] ?? code.replace(/_/g, ' ')

/** What a property's cell says, and how it is toned. `unknown` is a withheld figure. */
export interface Cell {
  text: string
  tone: 'ok' | 'bad' | 'warn' | 'unknown' | 'neutral'
  /** set only on a withheld figure: the reason the hub gave */
  reason?: string
}

/** The reason a withheld property carries, never a placeholder. */
export function reasonOf(e: Pick<ApiEntry, 'not_established'>, prop: string): string {
  const r = e.not_established?.[prop]
  return r && r.trim() ? r : `${PROPERTY_LABEL[prop] ?? prop} was not established by this scan`
}

const withheld = (e: ApiEntry, prop: string): Cell => {
  const reason = reasonOf(e, prop)
  return { text: reason, tone: 'unknown', reason }
}

const onOff = (e: ApiEntry, prop: 'throttling' | 'waf' | 'access_logging'): Cell => {
  const v = e[prop]
  if (v === null || v === undefined) return withheld(e, prop)
  return v ? { text: 'On', tone: 'ok' } : { text: 'Off', tone: prop === 'waf' && e.exposure !== 'public' ? 'neutral' : 'bad' }
}

/** One property of one entry as text. A null property renders its reason, always. */
export function cellOf(e: ApiEntry, prop: Property | 'unauthenticated'): Cell {
  switch (prop) {
    case 'exposure':
      if (e.exposure === null || e.exposure === undefined) return withheld(e, 'exposure')
      return e.exposure === 'public' ? { text: 'Public', tone: 'warn' } : { text: 'Private', tone: 'ok' }
    case 'auth': {
      if (!e.auth) return withheld(e, 'auth')
      if (e.auth.length === 0) return { text: 'none stated', tone: 'warn' }
      const text = e.auth.map((m) => AUTH_LABEL[m] ?? m).join(', ')
      return { text, tone: e.auth.includes('none') ? 'bad' : e.auth.every((m) => m === 'api_key') ? 'warn' : 'ok' }
    }
    case 'unauthenticated': {
      const u = e.unauthenticated_routes
      if (!u) return withheld(e, 'auth')
      if (u.total === 0) return { text: '0', tone: 'ok' }
      return { text: String(u.total), tone: e.exposure === 'public' ? 'bad' : 'warn' }
    }
    case 'throttling':
    case 'waf':
    case 'access_logging':
      return onOff(e, prop)
    case 'tls': {
      const t = e.tls ?? { policy: null, weak: null }
      if (t.weak === null || t.weak === undefined) return withheld(e, 'tls')
      const policy = t.policy || (t.weak ? 'weak policy' : 'TLS 1.2+')
      return t.weak ? { text: `${policy} (weak)`, tone: 'bad' } : { text: policy, tone: 'ok' }
    }
    case 'backends': {
      if (!e.backends) return withheld(e, 'backends')
      return { text: String(e.backends.length), tone: 'neutral' }
    }
    case 'routes': {
      if (!e.routes) return withheld(e, 'routes')
      return { text: String(e.routes.total), tone: 'neutral' }
    }
  }
}

/** Every property the entry did not establish, with its reason, in PROPERTIES order
 *  (plus `hosts` when the read named none). */
export function withheldOf(e: ApiEntry): { prop: string; label: string; reason: string }[] {
  const keys = [...PROPERTIES, 'hosts'].filter((p) => p in (e.not_established ?? {}))
  return keys.map((p) => ({ prop: p, label: PROPERTY_LABEL[p] ?? p, reason: reasonOf(e, p) }))
}

// ── the detail page ───────────────────────────────────────────────────────────
/** The six posture properties the detail page shows as tiles, in reading order. */
export const POSTURE = ['exposure', 'auth', 'throttling', 'waf', 'tls', 'access_logging'] as const

/** What an established value means, in a line. Keyed by property, then by the cell's tone. */
const MEANING: Record<string, Partial<Record<Cell['tone'], string>>> = {
  exposure: { warn: 'Reachable from the internet.', ok: 'Not reachable from the internet.' },
  auth: {
    bad: 'At least one route accepts a request with no credential.',
    warn: 'Callers present only a key, which identifies an application and not a user.',
    ok: 'Every route this scan read asks for a credential.',
  },
  throttling: { ok: 'A request-rate limit is configured.', bad: 'No request-rate limit is configured.' },
  waf: {
    ok: 'A web application firewall is attached.', bad: 'No web application firewall is attached, and the API is public.',
    neutral: 'No web application firewall is attached. The API is not public.',
  },
  tls: { ok: 'The minimum TLS version is current.', bad: 'The endpoint still accepts an outdated TLS version.' },
  access_logging: { ok: 'Requests are logged.', bad: 'Requests are not logged.' },
}

export interface PostureTile {
  prop: string
  label: string
  /** false when the scan did not establish the property: the tile says so, the reason is listed once below */
  established: boolean
  value: string
  tone: Cell['tone']
  meaning: string
}

/** One tile per posture property. A withheld one carries no value and no reason here. */
export function postureTiles(e: ApiEntry): PostureTile[] {
  return POSTURE.map((prop) => {
    const c = cellOf(e, prop)
    const established = c.tone !== 'unknown'
    return {
      prop, label: PROPERTY_LABEL[prop] ?? prop, established,
      value: established ? c.text : 'Not established', tone: c.tone,
      meaning: established ? (MEANING[prop]?.[c.tone] ?? '') : 'See “What this scan could not establish” below.',
    }
  })
}

export interface Headline { text: string; tone: 'bad' | 'warn' | 'ok' | 'unknown' }

const nRoutes = (n: number) => `${n.toLocaleString()} route${n === 1 ? '' : 's'}`

/**
 * The entry in one sentence, from what was established and nothing else: whether it is
 * reachable from the internet, and whether its routes ask for a credential. Either half
 * that the scan did not establish is said to be so.
 */
export function entryHeadline(e: ApiEntry): Headline {
  const reach = e.exposure === 'public' ? 'This API is reachable from the internet'
    : e.exposure === 'private' ? 'This API is not reachable from the internet'
      : 'Whether this API is reachable from the internet was not established'
  const u = e.unauthenticated_routes
  const k = e.api_key_only_routes
  if (!u) {
    return { text: `${reach}. Whether its routes ask for a credential was not established.`, tone: e.exposure === 'public' ? 'warn' : 'unknown' }
  }
  if (u.total > 0) {
    return {
      text: `${reach}, and ${nRoutes(u.total)} ${u.total === 1 ? 'accepts' : 'accept'} a request with no credential.`,
      tone: e.exposure === 'public' ? 'bad' : 'warn',
    }
  }
  if (k && k.total > 0) {
    return { text: `${reach}. ${nRoutes(k.total)} ${k.total === 1 ? 'asks' : 'ask'} only for an API key.`, tone: 'warn' }
  }
  return { text: `${reach}. Every route this scan read asks for a credential.`, tone: e.exposure === null || e.exposure === undefined ? 'unknown' : 'ok' }
}

/** "4 of 6 posture properties established", for the line under the headline. */
export function establishedCount(e: ApiEntry): { established: number; total: number } {
  const tiles = postureTiles(e)
  return { established: tiles.filter((t) => t.established).length, total: tiles.length }
}

// ── the hub's arithmetic, mirrored ─────────────────────────────────────────────
/** cnapp_api_inventory.issues: only ESTABLISHED facts raise an issue. */
export function issuesOf(e: ApiEntry): string[] {
  const out: string[] = []
  const pub = e.exposure === 'public'
  if (pub && e.unauthenticated_routes && e.unauthenticated_routes.total) out.push('unauthenticated')
  if (pub && e.api_key_only_routes && e.api_key_only_routes.total) out.push('api_key_only')
  if (e.throttling === false) out.push('no_throttling')
  if (pub && e.waf === false) out.push('no_waf')
  if (e.tls?.weak === true) out.push('weak_tls')
  if (e.access_logging === false) out.push('no_access_logging')
  return out
}

/** cnapp_api_inventory.summary over a list of entries. */
export function summarize(entries: ApiEntry[]): ApiSummary {
  const issues: Record<string, number> = Object.fromEntries(ISSUES.map((k) => [k, 0]))
  const ne: Record<string, number> = Object.fromEntries(PROPERTIES.map((k) => [k, 0]))
  const byProvider: Record<string, number> = {}
  const byKind: Record<string, number> = {}
  const exposure = { public: 0, private: 0, not_established: 0 }
  for (const e of entries) {
    byProvider[e.provider] = (byProvider[e.provider] ?? 0) + 1
    byKind[e.kind] = (byKind[e.kind] ?? 0) + 1
    exposure[e.exposure ?? 'not_established'] += 1
    for (const i of e.issues ?? []) issues[i] = (issues[i] ?? 0) + 1
    for (const p of Object.keys(e.not_established ?? {})) if (p in ne) ne[p] += 1
  }
  const sorted = (o: Record<string, number>) =>
    Object.fromEntries(Object.entries(o).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)))
  return { total: entries.length, exposure, issues, not_established: ne,
    by_provider: sorted(byProvider), by_kind: sorted(byKind) }
}

// ── filters and ordering ───────────────────────────────────────────────────────
export interface ApiFilter {
  q?: string
  publicOnly?: boolean
  withIssues?: boolean
  provider?: string | null
  issue?: string | null
}

export function filterEntries(entries: ApiEntry[], f: ApiFilter): ApiEntry[] {
  const q = (f.q ?? '').trim().toLowerCase()
  return entries.filter((e) => {
    if (f.publicOnly && e.exposure !== 'public') return false
    if (f.withIssues && !(e.issues?.length)) return false
    if (f.provider && e.provider !== f.provider) return false
    if (f.issue && !(e.issues ?? []).includes(f.issue)) return false
    if (q) {
      const hay = [e.name, e.entry_id, e.kind, kindLabel(e.kind), e.region,
        ...(e.hosts ?? []).map((h) => h.host + h.base_path)].join(' ').toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })
}

/** Most issues first, then provider, then name: what needs looking at leads. */
export function sortEntries(entries: ApiEntry[]): ApiEntry[] {
  return [...entries].sort((a, b) =>
    (b.issues?.length ?? 0) - (a.issues?.length ?? 0)
    || a.provider.localeCompare(b.provider) || a.name.localeCompare(b.name)
    || a.entry_id.localeCompare(b.entry_id))
}

/** "host/base" for a host row, or the host alone at the root. */
export const hostText = (h: ApiHost): string => `${h.host}${h.base_path || ''}`

// ── specs ──────────────────────────────────────────────────────────────────────
export interface BindingLabel { text: string; tone: 'ok' | 'warn' | 'bad'; detail: string }

/** How a spec's binding reads: bound specs name their API; an ambiguous one names the
 *  candidates it could describe; an unmatched one says it describes nothing in the scan. */
export function bindingLabel(b: SpecBinding, entries: ApiEntry[] = []): BindingLabel {
  const nameOf = (id: string | null) => {
    const e = entries.find((x) => x.entry_id === id)
    return e ? e.name : (id ?? '')
  }
  switch (b.status) {
    case 'bound':
      return { text: `Bound to ${nameOf(b.entry_id)}`, tone: 'ok', detail: 'matched by its servers\' host and base path' }
    case 'operator':
      return { text: `Bound to ${nameOf(b.entry_id)}`, tone: 'ok', detail: 'bound by the target_resource it was ingested with' }
    case 'ambiguous':
      return { text: `Ambiguous: ${b.candidates.length} candidate APIs`, tone: 'warn',
        detail: `could describe ${b.candidates.map(nameOf).join(', ')}; it is not bound to any of them` }
    default:
      return { text: 'Unmatched', tone: 'bad', detail: 'no API in the latest scan serves its hosts; its exposure is not established' }
  }
}

/** The specs bound to one entry. */
export function specsFor(e: ApiEntry, specs: ApiSpec[]): ApiSpec[] {
  return specs.filter((s) => s.binding?.entry_id === e.entry_id)
}

/** A spec finding's status tone: FAIL is a finding, WARN is "not established". */
export const findingIsWithheld = (f: SpecFinding): boolean => f.status === 'WARN'

const SEV_RANK: Record<string, number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3 }

/** A spec's findings, worst first. */
export function sortFindings(fs: SpecFinding[]): SpecFinding[] {
  return [...fs].sort((a, b) => (a.status === b.status ? 0 : a.status === 'FAIL' ? -1 : 1)
    || (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9) || a.rule.localeCompare(b.rule))
}

const listed = (ids: string[], total: number): string => {
  const more = serverCapNote(ids.length, total)
  return `${ids.join(', ')}${more ? `, ${more}` : ''}`
}

/** What the organization's API list leaves out, in words (CB-4). */
export function orgCoverage(o: OrgApiView): OrgCoverage {
  const notes: string[] = []
  const total = typeof o.scopes_total === 'number' ? o.scopes_total : null
  const without = o.scopes_without_scan ?? []
  const nWithout = o.scopes_without_scan_total ?? without.length
  const unread = o.scopes_not_read ?? []
  const nUnread = o.scopes_not_read_total ?? unread.length
  if (total === null) {
    notes.push('This hub does not say how many scopes the organization has, or which were not read. The list covers the scanned scopes only.')
  }
  if (nWithout) {
    notes.push(`${nWithout}${total !== null ? ` of ${total}` : ''} scope${(total ?? nWithout) === 1 ? '' : 's'} ${nWithout === 1 ? 'has' : 'have'} no stored scan (${listed(without, nWithout)}). Their APIs are not in this list.`)
  }
  if (nUnread) {
    notes.push(`${nUnread} scanned scope${nUnread === 1 ? '' : 's'} ${nUnread === 1 ? 'has' : 'have'} no API inventory in ${nUnread === 1 ? 'its' : 'their'} latest scan (${listed(unread, nUnread)}). Their APIs were not read.`)
  }
  return { scopes_scanned: o.scopes_scanned ?? 0, scopes_total: total, notes }
}

/**
 * The org view, in the scope view's shape, so the screen renders one thing.
 *
 * It used to answer `scanned: true, read: true, sources: [], not_read: []` whatever the
 * hub said, so an organization with no scanned scope read "0 APIs read from
 * configuration" and one with half its scopes unscanned read as whole (review
 * 2026-11-29, CB-4). `scanned` is now "at least one scope has a stored scan", `read` is
 * false when a scanned scope carries no inventory, and each scope's unread surfaces and
 * failed sources are carried into the cards the scope view already draws, named by scope.
 */
export function fromOrg(o: OrgApiView): ApiInventoryView & { entries_total: number; entries_truncated: boolean; org: OrgCoverage; not_read_note: string | null } {
  const notRead = o.not_read ?? []
  const sources = o.sources ?? []
  const moreNotRead = serverCapNote(notRead.length, o.not_read_total)
  const moreSources = serverCapNote(sources.length, o.sources_total)
  return {
    scope_uid: 'org', provider: null, scanned: (o.scopes_scanned ?? 0) > 0,
    read: (o.scopes_not_read_total ?? (o.scopes_not_read ?? []).length) === 0,
    entries: o.entries ?? [], summary: o.summary ?? summarize(o.entries ?? []),
    sources: sources.map((s) => ({ source: `${s.scope_uid}: ${s.source}`, read: s.read, detail: s.detail })),
    not_read: notRead.map((n) => ({ surface: `${n.scope_uid}: ${n.surface}`, why: n.why })),
    specs: [],
    spec_summary: { total: 0, bound: 0, ambiguous: 0, unmatched: 0, findings: {} },
    entries_total: o.entries_total ?? (o.entries ?? []).length,
    entries_truncated: !!o.entries_truncated,
    org: orgCoverage(o),
    not_read_note: [moreNotRead && `${moreNotRead} unread surfaces`, moreSources && `${moreSources} failed sources`].filter(Boolean).join('; ') || null,
  }
}

/** Port of PlatformService.org_api_inventory for sample mode: the scope views joined the
 *  way the hub joins them, with what they do not cover. */
export function orgFromViews(views: ApiInventoryView[]): OrgApiView {
  const scanned = views.filter((v) => v.scanned)
  const entries = sortEntries(scanned.flatMap((v) => v.entries.map((e) => ({ ...e, scope_uid: v.scope_uid }))))
  const without = views.filter((v) => !v.scanned).map((v) => v.scope_uid)
  const unread = scanned.filter((v) => !v.read).map((v) => v.scope_uid)
  const notRead = scanned.flatMap((v) => (v.not_read ?? []).map((n) => ({ ...n, scope_uid: v.scope_uid })))
  const sources = scanned.flatMap((v) => (v.sources ?? []).filter((s) => !s.read).map((s) => ({ ...s, scope_uid: v.scope_uid })))
  return {
    scopes_scanned: scanned.length, scopes_total: views.length,
    scopes_without_scan: without, scopes_without_scan_total: without.length,
    scopes_not_read: unread, scopes_not_read_total: unread.length,
    not_read: notRead, not_read_total: notRead.length,
    sources, sources_total: sources.length,
    summary: summarize(entries), entries, entries_total: entries.length, entries_truncated: false,
  }
}

/** An empty scope view: what sample mode answers for a scope with no fixture, and what a
 *  hub answers for a scope no scan has reached. */
export function emptyView(uid: string, provider: string | null, scanned = false): ApiInventoryView {
  return {
    scope_uid: uid, provider, scanned, read: false, entries: [], summary: summarize([]),
    sources: [], not_read: [], specs: [],
    spec_summary: { total: 0, bound: 0, ambiguous: 0, unmatched: 0, findings: {} },
  }
}
