import { useState, useCallback, type ReactNode } from 'react'
import {
  Settings2, Plus, X, Send, Trash2, Pencil, KeyRound, Power, ShieldCheck,
  ShieldAlert, Radio, Bell, FlaskConical, ChevronRight, ChevronDown, Check, Inbox,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, SevDot } from '../components/ui'
import { useDeepLinkPanel } from '../lib/deeplink'
import { cap, capNote } from '../lib/cap'
import { fromFormValues, toFormValues, type FieldSpec } from '../lib/connectorConfig'
import { disagreements, noteCell, scanCell, STATE_LABEL } from '../lib/tickets'
import { runAction } from '../lib/runAction'
import type { AccountTickets, Connector, ConnectorRule, ConnectorType, Delivery, TestResult, PreviewHit, PullSummary, TrustedRange } from '../api/types'

// ── per-type metadata: label, accent, config fields, and the secret's name ──────
type Group = 'Ticketing' | 'Chat & email' | 'SIEM' | 'Paging & webhooks' | 'Code scanners (inbound)'
interface TypeMeta {
  label: string; color: string; group: Group; secretLabel: string; secretOptional?: boolean
  fields: FieldSpec[]; blurb: string; ticketing?: boolean
  // P1.9: reads findings FROM the operator's scanner and delivers nothing
  // (cnapp_connectors.INBOUND_TYPES): no rules, no digests, a Pull button instead.
  inbound?: boolean
}

// Which project lands on which account (cnapp_connectors._scanner_bindings).
const BINDINGS = (projectKey: string, placeholder: string): FieldSpec => ({
  key: 'bindings', label: 'Bindings (JSON list)', kind: 'jsonlist',
  placeholder: `[\n  {"${projectKey}": "${placeholder}", "account": "123456789012",\n   "target_resource": "arn:aws:lambda:us-east-1:123456789012:function:api"}\n]`,
  hint: 'Each project maps to exactly one account or scope of this workspace. target_resource (optional) names the resource where the code is deployed.',
})

// A ticketing type can read its tickets' status back (cnapp_connectors._TICKETING).
const STATUS_SYNC: FieldSpec = {
  key: 'status_sync', label: 'Read ticket status back (hourly)', kind: 'bool',
  hint: 'Shows a closed ticket next to a finding that is still present. It never resolves a finding. Only a rescan does.',
}
const FIELD_MAP = (target: string): FieldSpec => ({
  key: 'field_map', label: `Field mapping (optional, JSON)`, kind: 'json',
  placeholder: '{\n  "customfield_10020": {"by_severity": {"CRITICAL": {"value": "Sev1"}}},\n  "customfield_10021": "${account}"\n}',
  hint: `${target}: a value is a template (\${severity}, \${check_id}, \${account}, \${section}), a {"by_severity": {...}} choice, or a literal.`,
})

const TYPES: Record<ConnectorType, TypeMeta> = {
  jira: {
    label: 'Jira', color: '#2b6cb0', group: 'Ticketing', secretLabel: 'API token', ticketing: true,
    blurb: 'Create one Jira Cloud issue for each finding. The description is written as ADF. Priority is mapped from severity, but this is not guaranteed.',
    fields: [
      { key: 'site', label: 'Site URL', placeholder: 'https://acme.atlassian.net' },
      { key: 'email', label: 'Account email', placeholder: 'bot@acme.com' },
      { key: 'project_key', label: 'Project key', placeholder: 'SEC' },
      { key: 'issue_type', label: 'Issue type', placeholder: 'Task' },
      FIELD_MAP('Jira custom fields (customfield_NNNNN)'), STATUS_SYNC,
    ],
  },
  sdp: {
    label: 'ServiceDesk Plus', color: '#1d4ed8', group: 'Ticketing', ticketing: true,
    secretLabel: 'Technician authtoken (on-prem) / OAuth token (cloud)',
    blurb: 'Create one ServiceDesk Plus request for each finding automatically. The request has the risk, remediation steps, affected resources, an SLA due date and a link back to the finding. One open finding creates only one ticket.',
    fields: [
      { key: 'base_url', label: 'Base URL', placeholder: 'https://sdp.internal.example', hint: 'Or paste the full /api/v3/requests endpoint' },
      { key: 'deployment', label: 'Deployment', kind: 'select', opts: ['onprem', 'cloud'] },
      { key: 'portal', label: 'Portal (cloud only)', placeholder: 'itdesk' },
      { key: 'group', label: 'Group (optional)', placeholder: 'Cloud Security', hint: 'Must already exist in SDP' },
      { key: 'category', label: 'Category (optional)', placeholder: 'Security' },
      { key: 'requester', label: 'Requester (optional)', placeholder: 'security@acme.com' },
      { key: 'technician', label: 'Technician (optional)' },
      { key: 'priority', label: 'Priority override (optional)', hint: 'Default maps from severity' },
      STATUS_SYNC,
    ],
  },
  servicenow: {
    label: 'ServiceNow', color: '#1f8476', group: 'Ticketing', ticketing: true,
    secretLabel: 'Password (basic) / bearer token (OAuth)',
    blurb: 'Create a record through the Table API (incident by default, or a Security Incident Response table). Impact and urgency are mapped from severity. correlation_id holds the finding identity.',
    fields: [
      { key: 'instance_url', label: 'Instance URL', placeholder: 'https://acme.service-now.com' },
      { key: 'table', label: 'Table', placeholder: 'incident', hint: 'e.g. sn_si_incident for Security Incident Response' },
      { key: 'auth', label: 'Authentication', kind: 'select', opts: ['basic', 'oauth'] },
      { key: 'username', label: 'Username (basic auth)', placeholder: 'overwatch.integration' },
      { key: 'assignment_group', label: 'Assignment group (optional)', placeholder: 'Cloud Security' },
      { key: 'caller_id', label: 'Caller (optional)' },
      { key: 'category', label: 'Category (optional)' },
      FIELD_MAP('ServiceNow fields (u_*, cmdb_ci, …)'), STATUS_SYNC,
    ],
  },
  freshservice: {
    label: 'Freshservice', color: '#0b7a3f', group: 'Ticketing', ticketing: true, secretLabel: 'API key',
    blurb: 'Open one Freshservice ticket for each finding (API v2). Priority is mapped from severity. The description is HTML with every resource name escaped.',
    fields: [
      { key: 'base_url', label: 'Base URL', placeholder: 'https://acme.freshservice.com' },
      { key: 'requester_email', label: 'Requester email', placeholder: 'secops@acme.com', hint: 'Freshservice requires a requester' },
      { key: 'group_id', label: 'Group ID (optional)', kind: 'int', placeholder: '17000012345' },
      { key: 'category', label: 'Category (optional)' },
      FIELD_MAP('Freshservice custom_fields'), STATUS_SYNC,
    ],
  },
  connectwise: {
    label: 'ConnectWise', color: '#c2410c', group: 'Ticketing', ticketing: true, secretLabel: 'API private key',
    blurb: 'Create a ConnectWise Manage (PSA) service ticket on a board. Priorities differ for each instance, so map them yourself or keep the board default.',
    fields: [
      { key: 'site_url', label: 'Site URL', placeholder: 'https://api-na.myconnectwise.net' },
      { key: 'api_path', label: 'API path (optional)', placeholder: 'v4_6_release/apis/3.0' },
      { key: 'company_id', label: 'Login company ID', placeholder: 'acme' },
      { key: 'public_key', label: 'API public key' },
      { key: 'client_id', label: 'clientId (developer GUID)', placeholder: '00000000-0000-0000-0000-000000000000' },
      { key: 'board', label: 'Service board', placeholder: 'Security' },
      { key: 'company_identifier', label: 'Ticket company identifier', placeholder: 'Acme' },
      { key: 'priority_map', label: 'Priority map (optional, JSON)', kind: 'json', placeholder: '{"CRITICAL": "Priority 1 - Emergency Response"}' },
      STATUS_SYNC,
    ],
  },
  github: {
    label: 'GitHub Issues', color: '#24292f', group: 'Ticketing', ticketing: true, secretLabel: 'Token (issues: write)',
    blurb: 'Open an issue in a repository. Resource names are placed inside code blocks, so a bucket named @team notifies nobody. GitHub Enterprise Server: set its API URL.',
    fields: [
      { key: 'repo', label: 'Repository', placeholder: 'acme/infrastructure' },
      { key: 'api_url', label: 'API URL (Enterprise only)', placeholder: 'https://github.acme.com/api/v3' },
      { key: 'labels', label: 'Extra labels (optional)', kind: 'list', placeholder: 'security, cloud' },
      { key: 'assignees', label: 'Assignees (optional)', kind: 'list', placeholder: 'octocat' },
      STATUS_SYNC,
    ],
  },
  slack: {
    label: 'Slack', color: '#7c3aed', group: 'Chat & email', secretLabel: 'Webhook URL / bot token',
    blurb: 'Post a Block Kit alert to a channel. Webhook mode posts to one fixed channel; chat mode uses a bot token and returns a message link.',
    fields: [
      { key: 'mode', label: 'Mode', kind: 'select', opts: ['webhook', 'chat'] },
      { key: 'channel', label: 'Channel ID (chat mode)', placeholder: 'C0123456789', hint: 'Use the channel ID, not #name' },
    ],
  },
  teams: {
    label: 'Microsoft Teams', color: '#4f52b2', group: 'Chat & email', secretLabel: 'Workflows webhook URL',
    blurb: 'Post an Adaptive Card through a Teams Workflows "post to a channel when a webhook request is received" flow. (Office 365 connector webhooks are retired by Microsoft.)',
    fields: [],
  },
  email: {
    label: 'Email', color: '#475569', group: 'Chat & email', secretLabel: 'SMTP password', secretOptional: true,
    blurb: 'Send a plain-text email per finding through your SMTP relay. TLS is required: implicit TLS, or STARTTLS that the server must advertise.',
    fields: [
      { key: 'smtp_host', label: 'SMTP host', placeholder: 'smtp.acme.com' },
      { key: 'smtp_port', label: 'Port', kind: 'int', placeholder: '587' },
      { key: 'security', label: 'Security', kind: 'select', opts: ['starttls', 'tls'] },
      { key: 'username', label: 'Username (optional)' },
      { key: 'from_addr', label: 'From', placeholder: 'overwatch@acme.com' },
      { key: 'to', label: 'To', kind: 'list', placeholder: 'secops@acme.com, cloud@acme.com' },
    ],
  },
  pagerduty: {
    label: 'PagerDuty', color: '#0e9d58', group: 'Paging & webhooks', secretLabel: 'Events API v2 routing key',
    blurb: 'Trigger a PagerDuty alert with a stable dedup key, so that later scans update the same incident. A CRITICAL finding on an attack path pages the on-call person.',
    fields: [{ key: 'region', label: 'Region', kind: 'select', opts: ['us', 'eu'] }],
  },
  webhook: {
    label: 'Webhook', color: '#0f766e', group: 'Paging & webhooks', secretLabel: 'Signing secret', secretOptional: true,
    blurb: 'POST a signed MonitorCloud event envelope to an HTTPS URL. Standard-Webhooks + X-Hub-Signature-256 headers. https-only; the IMDS address is always blocked.',
    fields: [{ key: 'url', label: 'Endpoint URL', placeholder: 'https://hooks.example.com/overwatch', hint: 'https only · no link-local hosts' }],
  },
  splunk: {
    label: 'Splunk HEC', color: '#c47d04', group: 'SIEM', secretLabel: 'HEC token',
    blurb: 'Send each finding as one HEC event to /services/collector/event, with indexed fields for dashboards and alerts.',
    fields: [
      { key: 'host', label: 'HEC host', placeholder: 'http-inputs-acme.splunkcloud.com' },
      { key: 'port', label: 'Port', kind: 'int', placeholder: '8088' },
      { key: 'index', label: 'Index (optional)', placeholder: 'cloudsec' },
      { key: 'sourcetype', label: 'Sourcetype', placeholder: 'overwatch:finding' },
    ],
  },
  syslog: {
    label: 'Syslog (CEF)', color: '#334155', group: 'SIEM', secretLabel: 'No secret (server-authenticated TLS)', secretOptional: true,
    blurb: 'Send RFC 5424 events over TLS (RFC 5425) in CEF, LEEF or JSON. This works with ArcSight, rsyslog, syslog-ng and any SIEM that reads CEF. Plaintext syslog is refused.',
    fields: [
      { key: 'host', label: 'Collector host', placeholder: 'siem.acme.internal' },
      { key: 'port', label: 'Port', kind: 'int', placeholder: '6514' },
      { key: 'format', label: 'Format', kind: 'select', opts: ['cef', 'leef', 'json'] },
      { key: 'facility', label: 'Facility (optional)', kind: 'int', placeholder: '13' },
      { key: 'hostname', label: 'HOSTNAME field (optional)', placeholder: 'overwatch' },
      { key: 'ca_pem', label: 'CA bundle (optional, PEM)', kind: 'textarea', placeholder: '-----BEGIN CERTIFICATE-----', hint: 'For a collector signed by an internal CA. Verification is never disabled.' },
    ],
  },
  qradar: {
    label: 'IBM QRadar', color: '#0f62fe', group: 'SIEM', secretLabel: 'No secret (server-authenticated TLS)', secretOptional: true,
    blurb: 'Send LEEF 2.0 events to a QRadar TLS syslog log source. Add a "TLS Syslog" log source on the receiving port.',
    fields: [
      { key: 'host', label: 'QRadar host', placeholder: 'qradar.acme.internal' },
      { key: 'port', label: 'Port', kind: 'int', placeholder: '6514' },
      { key: 'hostname', label: 'HOSTNAME field (optional)', placeholder: 'overwatch' },
      { key: 'ca_pem', label: 'CA bundle (optional, PEM)', kind: 'textarea', placeholder: '-----BEGIN CERTIFICATE-----' },
    ],
  },
  sentinel: {
    label: 'Microsoft Sentinel', color: '#0078d4', group: 'SIEM', secretLabel: 'App registration client secret',
    blurb: 'Write each finding to a custom Log Analytics table through the Logs Ingestion API. Deploy deploy/sentinel/overwatch-dcr.json first; its outputs fill the three DCR fields.',
    fields: [
      { key: 'environment', label: 'Cloud', kind: 'select', opts: ['public', 'usgov', 'china'] },
      { key: 'tenant_id', label: 'Tenant ID', placeholder: '00000000-0000-0000-0000-000000000000' },
      { key: 'client_id', label: 'Application (client) ID', placeholder: '00000000-0000-0000-0000-000000000000' },
      { key: 'dce_endpoint', label: 'Data collection endpoint', placeholder: 'https://overwatch-dce-xxxx.eastus-1.ingest.monitor.azure.com' },
      { key: 'dcr_immutable_id', label: 'DCR immutable ID', placeholder: 'dcr-…' },
      { key: 'stream_name', label: 'Stream', placeholder: 'Custom-OverWatchFindings' },
    ],
  },
  sumologic: {
    label: 'Sumo Logic', color: '#000099', group: 'SIEM', secretLabel: 'HTTP source URL',
    blurb: 'POST the MonitorCloud event envelope to a Hosted Collector HTTP Logs source. The source URL carries its own token, so it is the secret.',
    fields: [
      { key: 'category', label: 'Source category (optional)', placeholder: 'security/overwatch' },
      { key: 'source_name', label: 'Source name (optional)', placeholder: 'overwatch' },
    ],
  },
  elastic: {
    label: 'Elastic', color: '#00a9a5', group: 'SIEM', secretLabel: 'API key (encoded)',
    blurb: 'Index an ECS-shaped document per delivery. A retry rewrites the same document id; use "create" for a data stream.',
    fields: [
      { key: 'base_url', label: 'Elasticsearch URL', placeholder: 'https://acme.es.us-east-1.aws.found.io:9243' },
      { key: 'index', label: 'Index or data stream', placeholder: 'overwatch-findings' },
      { key: 'op_type', label: 'Write mode', kind: 'select', opts: ['index', 'create'] },
    ],
  },
  sonarqube: {
    label: 'SonarQube', color: '#126ed3', group: 'Code scanners (inbound)', inbound: true,
    secretLabel: 'User token (Browse on each project)',
    blurb: 'Pull security issues (and security hotspots, if you turn that option on) from SonarQube Server or SonarQube Cloud into each bound account’s code findings. Every pull is a full re-sync, because the API has no updated-since filter. SonarQube returns at most 10,000 results per search, and a project with more is reported as a partial pull. Resolved, won’t-fix and false-positive issues are imported with that status and are never counted as open.',
    fields: [
      { key: 'edition', label: 'Edition', kind: 'select', opts: ['server', 'cloud'] },
      { key: 'base_url', label: 'Base URL (Server)', placeholder: 'https://sonarqube.acme.internal', hint: 'An internal host must be listed in CNAPP_CONNECTOR_PRIVATE_HOSTS' },
      { key: 'organization', label: 'Organization (Cloud)', placeholder: 'acme' },
      { key: 'auth', label: 'Token scheme', kind: 'select', opts: ['bearer', 'basic'] },
      { key: 'hotspots', label: 'Also pull security hotspots (review candidates)', kind: 'bool' },
      { key: 'pull_interval_minutes', label: 'Pull interval (minutes, optional)', kind: 'int', placeholder: '60' },
      BINDINGS('project', 'acme:web-api'),
    ],
  },
  snyk: {
    label: 'Snyk', color: '#4b45a1', group: 'Code scanners (inbound)', inbound: true,
    secretLabel: 'API token (or OAuth access token)',
    blurb: 'Pull Snyk Code and Snyk IaC issues from the Snyk REST API into each bound account’s code findings. Each interval it pulls the issues updated since the last pull. Once a day it does a full re-sync, which resolves what Snyk no longer reports. Open-source package issues are imported through `snyk test --sarif` or an SBOM upload instead.',
    fields: [
      { key: 'region', label: 'Region', kind: 'select', opts: ['us-01', 'us-02', 'eu-01', 'au-01'] },
      { key: 'org_id', label: 'Org ID', placeholder: '00000000-0000-0000-0000-000000000000' },
      { key: 'auth', label: 'Token scheme', kind: 'select', opts: ['token', 'bearer'] },
      { key: 'types', label: 'Issue types (optional)', kind: 'list', placeholder: 'code, config' },
      { key: 'full_sync_hours', label: 'Full re-sync every (hours, optional)', kind: 'int', placeholder: '24' },
      { key: 'pull_interval_minutes', label: 'Pull interval (minutes, optional)', kind: 'int', placeholder: '60' },
      BINDINGS('project_id', '00000000-0000-0000-0000-000000000000'),
    ],
  },
  semgrep: {
    label: 'Semgrep', color: '#2f8b56', group: 'Code scanners (inbound)', inbound: true,
    secretLabel: 'API token (Web API access)',
    blurb: 'Pull Semgrep Code findings from the Semgrep AppSec Platform API into each bound account’s code findings. Every pull is a full re-sync: the API filters by when a finding was first detected, not when its status changed. Ignored findings are imported with their triage reason and are never counted as open.',
    fields: [
      { key: 'deployment_slug', label: 'Deployment slug', placeholder: 'acme' },
      { key: 'pull_interval_minutes', label: 'Pull interval (minutes, optional)', kind: 'int', placeholder: '60' },
      BINDINGS('project', 'acme/web-api'),
    ],
  },
}

const GROUPS: Group[] = ['Ticketing', 'Chat & email', 'SIEM', 'Paging & webhooks', 'Code scanners (inbound)']
const TYPE_ORDER: ConnectorType[] = GROUPS.flatMap((g) =>
  (Object.keys(TYPES) as ConnectorType[]).filter((t) => TYPES[t].group === g))

function TypeBadge({ t }: { t: ConnectorType }) {
  const m = TYPES[t]
  return (
    <span className="inline-flex items-center rounded-md px-2 py-0.5 text-[12px] font-bold"
      style={{ color: m.color, background: `color-mix(in srgb, ${m.color} 13%, transparent)` }}>
      {m.label}
    </span>
  )
}

function Field({ label, hint, children }: { label: string; hint?: string; children: ReactNode }) {
  return (
    <label className="flex flex-col gap-1">
      <span className="text-xs font-semibold text-ink2">{label}</span>
      {children}
      {hint && <span className="text-[12px] text-ink3">{hint}</span>}
    </label>
  )
}

const inputCls = 'rounded-lg border border-line bg-panel px-3 py-1.5 text-sm text-ink placeholder:text-ink3 outline-none focus:border-accent/50'

// ── add / edit connector modal ─────────────────────────────────────────────────
function ConnectorModal({ existing, onClose, onSaved }:
  { existing: Connector | null; onClose: () => void; onSaved: () => void }) {
  const editing = !!existing
  const [type, setType] = useState<ConnectorType>(existing?.type ?? 'slack')
  const [name, setName] = useState(existing?.name ?? '')
  const exDigest = (existing?.config?.digest ?? {}) as { enabled?: boolean; only_on_material_change?: boolean; min_new?: number }
  // The editor holds strings; lib/connectorConfig converts by each field's kind (lists,
  // integers, JSON, toggles) both ways. digest is a nested object, handled separately.
  const [config, setConfig] = useState<Record<string, string>>(
    () => toFormValues(existing?.config ?? {}, TYPES[existing?.type ?? 'slack'].fields))
  const [digestOn, setDigestOn] = useState(!!exDigest.enabled)
  const [digestMaterial, setDigestMaterial] = useState(exDigest.only_on_material_change ?? true)
  const [digestMinNew, setDigestMinNew] = useState(String(exDigest.min_new ?? 0))
  const [secret, setSecret] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const meta = TYPES[type]

  const setCfg = (k: string, v: string) => setConfig((c) => ({ ...c, [k]: v }))
  const save = async () => {
    setBusy(true); setErr(null)
    try {
      // Keys this editor has no field for (e.g. Jira's set_priority) are kept as they were.
      const fieldKeys = new Set(meta.fields.map((f) => f.key))
      const kept = Object.fromEntries(Object.entries(existing?.config ?? {})
        .filter(([k]) => !fieldKeys.has(k) && k !== 'digest'))
      const cfg: Record<string, unknown> = { ...kept, ...fromFormValues(config, meta.fields) }
      // an inbound connector delivers nothing, so it never carries a digest (the hub refuses one)
      if (digestOn && !meta.inbound) cfg.digest = { enabled: true, only_on_material_change: digestMaterial, min_new: Number(digestMinNew) || 0 }
      if (editing) {
        await api.updateConnector(existing!.connector_id, { name, config: cfg })
        if (secret) await api.rotateSecret(existing!.connector_id, secret)
      } else {
        await api.createConnector({ type, name, config: cfg, secret: secret || undefined })
      }
      onSaved()
    } catch (e) { setErr(String((e as Error)?.message ?? e)) } finally { setBusy(false) }
  }

  return (
    <div className="fixed inset-0 z-40">
      <div className="absolute inset-0 bg-black/30 backdrop-blur-sm" onClick={onClose} />
      <aside className="ow-fullpanel absolute inset-0 w-full bg-canvas border-l border-line shadow-2xl overflow-y-auto">
        <div className="sticky top-0 z-10 bg-canvas/90 backdrop-blur border-b border-line px-6 py-4 flex items-center gap-3">
          <span className="font-bold text-ink text-lg">{editing ? 'Edit connector' : 'Add connector'}</span>
          <button onClick={onClose} className="ml-auto h-8 w-8 grid place-items-center rounded-lg border border-line text-ink3 hover:text-ink"><X size={16} /></button>
        </div>
        <div className="p-6 flex flex-col gap-4">
          {!editing && (
            <div className="flex flex-col gap-2">
              {GROUPS.map((g) => (
                <div key={g}>
                  <div className="text-[11px] font-bold uppercase tracking-wide text-ink3 mb-1">{g}</div>
                  <div className="grid grid-cols-3 gap-1.5">
                    {TYPE_ORDER.filter((t) => TYPES[t].group === g).map((t) => (
                      <button key={t} onClick={() => setType(t)}
                        className="rounded-lg border px-1 py-2 text-[12px] font-bold transition-colors"
                        style={{ borderColor: type === t ? TYPES[t].color : 'var(--line)',
                          color: type === t ? TYPES[t].color : 'var(--ink3)',
                          background: type === t ? `color-mix(in srgb, ${TYPES[t].color} 10%, transparent)` : 'var(--panel)' }}>
                        {TYPES[t].label}
                      </button>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          )}
          <p className="text-xs text-ink3 leading-relaxed">{meta.blurb}</p>

          <Field label="Name"><input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} placeholder={`${meta.label} — SecOps`} /></Field>

          {meta.fields.map((f) => f.kind === 'bool' ? (
            <label key={f.key} className="flex items-start gap-2 text-sm text-ink cursor-pointer">
              <input type="checkbox" className="mt-0.5 accent-[var(--accent)]" checked={config[f.key] === 'true'}
                onChange={(e) => setCfg(f.key, e.target.checked ? 'true' : 'false')} />
              <span className="flex flex-col gap-0.5">
                <span className="font-semibold">{f.label}</span>
                {f.hint && <span className="text-[12px] text-ink3">{f.hint}</span>}
              </span>
            </label>
          ) : (
            <Field key={f.key} label={f.label} hint={f.hint}>
              {f.kind === 'select'
                ? <select className={inputCls} value={config[f.key] ?? f.opts![0]} onChange={(e) => setCfg(f.key, e.target.value)}>
                    {f.opts!.map((o) => <option key={o} value={o}>{o}</option>)}
                  </select>
                : f.kind === 'textarea' || f.kind === 'json' || f.kind === 'jsonlist'
                  ? <textarea className={`${inputCls} font-mono text-xs min-h-[84px]`} value={config[f.key] ?? ''}
                      onChange={(e) => setCfg(f.key, e.target.value)} placeholder={f.placeholder} spellCheck={false} />
                  : <input className={inputCls} value={config[f.key] ?? ''} onChange={(e) => setCfg(f.key, e.target.value)}
                      placeholder={f.placeholder} inputMode={f.kind === 'int' ? 'numeric' : undefined} />}
            </Field>
          ))}

          {/* drift digest — one summary per scan (independent of per-finding rules); an
              inbound connector delivers nothing, so it has none */}
          {!meta.inbound && <div className="rounded-xl border border-line p-3 flex flex-col gap-2.5" style={{ background: 'var(--panel2)' }}>
            <label className="flex items-center gap-2 text-sm font-semibold text-ink cursor-pointer">
              <input type="checkbox" checked={digestOn} onChange={(e) => setDigestOn(e.target.checked)} className="accent-[var(--accent)]" />
              <Bell size={13} className="text-accent" /> Send drift digests
              <span className="text-xs font-normal text-ink3">— one "what changed" summary per scan</span>
            </label>
            {digestOn && (
              <div className="flex items-center gap-4 pl-6 text-xs text-ink2 flex-wrap">
                <label className="flex items-center gap-1.5 cursor-pointer">
                  <input type="checkbox" checked={digestMaterial} onChange={(e) => setDigestMaterial(e.target.checked)} className="accent-[var(--accent)]" />
                  only when something changed
                </label>
                <label className="flex items-center gap-1.5">
                  min new
                  <input type="number" min={0} value={digestMinNew} onChange={(e) => setDigestMinNew(e.target.value)}
                    className="w-14 rounded-md border border-line bg-panel px-2 py-1 text-xs text-ink text-right tabular-nums" />
                </label>
              </div>
            )}
          </div>}

          <Field label={`${meta.secretLabel}${meta.secretOptional ? ' (optional)' : ''}`}
            hint={editing ? (existing!.secret_configured ? '•••••••• set — enter a new value to rotate, or leave blank to keep' : 'no secret set') : 'stored as a secret reference only — never shown again'}>
            <input className={inputCls} type="password" autoComplete="new-password" value={secret}
              onChange={(e) => setSecret(e.target.value)} placeholder={editing ? '•••••••• (unchanged)' : '••••••••'} />
          </Field>

          {err && <ErrorNote msg={err} />}
          <div className="flex gap-2 pt-1">
            <button disabled={busy || !name.trim()} onClick={save}
              className="rounded-lg px-4 py-2 text-sm font-semibold text-white ow-grad disabled:opacity-50">
              {busy ? 'Saving…' : editing ? 'Save changes' : 'Add connector'}
            </button>
            <button onClick={onClose} className="rounded-lg border border-line px-4 py-2 text-sm font-semibold text-ink2">Cancel</button>
          </div>
          <p className="text-[12px] text-ink3">New connectors start <b>disabled</b> and send nothing until you enable them.</p>
        </div>
      </aside>
    </div>
  )
}

// ── rules sub-panel ─────────────────────────────────────────────────────────────
const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']

function RuleEditor({ connectorId, onDone }: { connectorId: string; onDone: () => void }) {
  const [name, setName] = useState('')
  const [minSev, setMinSev] = useState('HIGH')
  const [checkGlob, setCheckGlob] = useState('')
  const [onPath, setOnPath] = useState<'any' | 'yes' | 'no'>('any')
  const [busy, setBusy] = useState(false)
  // a refused or failed request is shown; it used to vanish as an unhandled rejection (CB-11)
  const [err, setErr] = useState<string | null>(null)
  const create = async () => {
    setBusy(true)
    const ok = await runAction(() => api.createRule(connectorId, {
      name: name || 'rule', min_severity: minSev,
      check_globs: checkGlob.trim() ? [checkGlob.trim()] : [],
      on_attack_path: onPath === 'any' ? null : onPath === 'yes',
    }), setErr)
    setBusy(false)
    if (ok) onDone()
  }
  return (
    <div className="rounded-xl border border-line2 p-3 flex flex-col gap-2.5" style={{ background: 'var(--panel2)' }}>
      {err && <ErrorNote msg={err} title="The rule was not added." />}
      <div className="grid grid-cols-2 gap-2">
        <input className={inputCls} value={name} onChange={(e) => setName(e.target.value)} placeholder="Rule name" />
        <select className={inputCls} value={minSev} onChange={(e) => setMinSev(e.target.value)}>
          {SEVS.map((s) => <option key={s} value={s}>≥ {s}</option>)}
        </select>
        <input className={inputCls} value={checkGlob} onChange={(e) => setCheckGlob(e.target.value)} placeholder="Check glob e.g. S3-* (blank = any)" />
        <select className={inputCls} value={onPath} onChange={(e) => setOnPath(e.target.value as 'any' | 'yes' | 'no')}>
          <option value="any">Attack path: any</option>
          <option value="yes">On attack path only</option>
          <option value="no">Off attack path only</option>
        </select>
      </div>
      <div className="flex gap-2">
        <button disabled={busy} onClick={create} className="rounded-lg px-3 py-1.5 text-xs font-semibold text-white ow-grad disabled:opacity-50">Add rule</button>
        <button onClick={onDone} className="rounded-lg border border-line px-3 py-1.5 text-xs font-semibold text-ink2">Cancel</button>
      </div>
    </div>
  )
}

function RulesPanel({ connector, previewAccount, accountScoped }:
  { connector: Connector; previewAccount: string; accountScoped: boolean }) {
  const [nonce, setNonce] = useState(0)
  const bump = useCallback(() => setNonce((n) => n + 1), [])
  const { data: rules, loading, error: rulesError } = useFetch<ConnectorRule[]>(() => api.listRules(connector.connector_id), [connector.connector_id, nonce])
  const [adding, setAdding] = useState(false)
  const [preview, setPreview] = useState<PreviewHit[] | null>(null)
  const [previewing, setPreviewing] = useState(false)

  // a refused or failed request is shown beside the rules (CB-11)
  const [err, setErr] = useState<string | null>(null)
  const runPreview = async () => {
    setPreviewing(true)
    await runAction(async () => { setPreview(await api.previewRules(previewAccount)) }, setErr, 'The preview did not run')
    setPreviewing(false)
  }
  const del = async (id: number) => {
    if (await runAction(() => api.deleteRule(connector.connector_id, id), setErr, 'The rule was not deleted')) bump()
  }

  return (
    <div className="px-4 pb-4 pt-1 flex flex-col gap-2 border-t border-line2">
      {err && <div className="pt-2"><ErrorNote msg={err} title="That did not work." /></div>}
      <div className="flex items-center gap-2 pt-2">
        <span className="text-xs font-bold text-ink2 flex items-center gap-1.5"><Radio size={13} /> Routing rules</span>
        <span className="text-xs text-ink3">— a finding is sent when it matches any enabled rule</span>
        <button onClick={() => setAdding((v) => !v)} className="ml-auto text-xs font-semibold text-accent flex items-center gap-1"><Plus size={13} /> Rule</button>
        <button onClick={runPreview} disabled={previewing || !accountScoped}
          title={accountScoped ? 'Dry-run against the selected account' : 'Select a specific account to preview'}
          className="text-xs font-semibold text-ink2 flex items-center gap-1 disabled:opacity-40"><FlaskConical size={13} /> {previewing ? 'Previewing…' : 'Preview'}</button>
      </div>
      {adding && <RuleEditor connectorId={connector.connector_id} onDone={() => { setAdding(false); bump() }} />}
      {loading ? <div className="text-xs text-ink3 py-2">Loading rules…</div>
        : rulesError ? <ErrorNote msg={`This connector's rules did not load: ${rulesError}`} />
        : !rules || rules.length === 0 ? <div className="text-xs text-ink3 py-2">No rules. This connector sends nothing until you add one.</div>
        : (
          <div className="flex flex-col gap-1.5">
            {rules.map((r) => (
              <div key={r.id} className="flex items-center gap-2 rounded-lg border border-line px-3 py-2 bg-panel text-xs">
                <SevDot sev={r.min_severity} />
                <span className="font-semibold text-ink">{r.name || `rule ${r.id}`}</span>
                <span className="text-ink3">≥ {r.min_severity}</span>
                {r.check_globs.length > 0 && <span className="font-mono text-ink3">{r.check_globs.join(',')}</span>}
                {r.on_attack_path === true && <span className="text-[11px] font-bold px-1.5 py-0.5 rounded" style={{ background: 'var(--critbg)', color: 'var(--crit)' }}>on-path</span>}
                <span className="ml-auto text-ink3">{r.dedup_mode === 'renotify' ? 'renotify' : 'notify once'}</span>
                <button onClick={() => del(r.id)} className="h-6 w-6 grid place-items-center text-ink3 hover:text-crit"><Trash2 size={13} /></button>
              </div>
            ))}
          </div>
        )}
      {preview && (
        <div className="rounded-lg border border-line2 px-3 py-2 text-xs" style={{ background: 'var(--panel2)' }}>
          <div className="font-semibold text-ink2 mb-1">Dry run against account {previewAccount}: it would send {preview.filter((p) => p.connector_id === connector.connector_id).length} time(s). Nothing was sent.</div>
          <div className="flex gap-1.5 flex-wrap">
            {preview.filter((p) => p.connector_id === connector.connector_id).slice(0, 12).map((p, i) => (
              <span key={i} className="font-mono rounded px-1.5 py-0.5" style={{ background: 'var(--panel)', color: 'var(--ink2)' }}>{p.check_id}</span>
            ))}
            {capNote(12, preview.filter((p) => p.connector_id === connector.connector_id).length) && (
              <span className="text-ink3">{capNote(12, preview.filter((p) => p.connector_id === connector.connector_id).length)}</span>
            )}
            {preview.filter((p) => p.connector_id === connector.connector_id).length === 0 && <span className="text-ink3">no current findings match</span>}
          </div>
        </div>
      )}
    </div>
  )
}

// ── connector row ───────────────────────────────────────────────────────────────
function ConnectorRow({ c, previewAccount, accountScoped, onChanged, onEdit, dataTour }:
  { c: Connector; previewAccount: string; accountScoped: boolean; onChanged: () => void; onEdit: () => void; dataTour?: string }) {
  const [open, setOpen] = useState(false)
  const [test, setTest] = useState<TestResult | null>(null)
  const [testing, setTesting] = useState(false)
  // Enable, test and delete used to fail with nothing on screen: the request was refused
  // (a 403 for a member who may not manage connectors, a 5xx) and the row looked as it
  // did before (CB-11). The reason is now drawn under the row.
  const [err, setErr] = useState<string | null>(null)
  const toggle = async () => {
    if (await runAction(() => api.enableConnector(c.connector_id, !c.enabled), setErr,
      c.enabled ? 'The connector was not disabled' : 'The connector was not enabled')) onChanged()
  }
  const runTest = async () => {
    setTesting(true)
    await runAction(async () => { setTest(await api.testConnector(c.connector_id)) }, setErr, 'The test did not run')
    setTesting(false)
  }
  // P1.9: an inbound code-scanner connector is pulled, not sent to
  const inbound = !!TYPES[c.type].inbound
  const [pull, setPull] = useState<PullSummary | null>(null)
  const [pullErr, setPullErr] = useState<string | null>(null)
  const [pulling, setPulling] = useState(false)
  const runPull = async () => {
    setPulling(true); setPullErr(null)
    try { setPull(await api.pullConnector(c.connector_id)); onChanged() }
    catch (e) { setPullErr(String((e as Error)?.message ?? e)) } finally { setPulling(false) }
  }
  const remove = async () => {
    if (!confirm(`Delete connector “${c.name}” and its rules?`)) return
    if (await runAction(() => api.deleteConnector(c.connector_id), setErr, 'The connector was not deleted')) onChanged()
  }

  return (
    <div data-tour={dataTour} className="rounded-xl border border-line bg-panel">
      <div className="flex items-center gap-3 px-4 py-3">
        <button onClick={() => setOpen((v) => !v)} className="h-6 w-6 grid place-items-center text-ink3 hover:text-ink">
          {open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}
        </button>
        <TypeBadge t={c.type} />
        <span className="font-semibold text-ink">{c.name}</span>
        {c.secret_configured
          ? <span className="inline-flex items-center gap-1 text-[12px] font-semibold" style={{ color: 'var(--low)' }}><KeyRound size={12} /> secret set</span>
          : <span className="inline-flex items-center gap-1 text-[12px] font-semibold text-ink3"><KeyRound size={12} /> unauthenticated</span>}
        {c.last_test_status && (
          <span className="inline-flex items-center gap-1 text-[12px]" style={{ color: c.last_test_status === 'ok' ? 'var(--low)' : 'var(--crit)' }}>
            {c.last_test_status === 'ok' ? <ShieldCheck size={12} /> : <ShieldAlert size={12} />}{c.last_test_status === 'ok' ? 'test ok' : 'test failed'}
          </span>
        )}
        <div className="ml-auto flex items-center gap-1">
          {inbound && (
            <button onClick={runPull} disabled={pulling || !c.enabled} title={c.enabled ? 'Pull findings from the scanner now' : 'Enable the connector first'}
              className="h-8 px-2.5 grid place-items-center rounded-lg border border-line text-ink3 hover:text-ink text-xs font-semibold gap-1 flex disabled:opacity-50">
              <Inbox size={13} /> {pulling ? 'Pulling…' : 'Pull now'}
            </button>
          )}
          <button onClick={runTest} disabled={testing} title="Send a harmless test"
            className="h-8 px-2.5 grid place-items-center rounded-lg border border-line text-ink3 hover:text-ink text-xs font-semibold gap-1 flex disabled:opacity-50">
            <Send size={13} /> {testing ? 'Testing…' : 'Test'}
          </button>
          <button onClick={onEdit} title="Edit" className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink3 hover:text-ink"><Pencil size={13} /></button>
          <button onClick={remove} title="Delete" className="h-8 w-8 grid place-items-center rounded-lg border border-line text-ink3 hover:text-crit"><Trash2 size={13} /></button>
          <button onClick={toggle} title={c.enabled ? 'Disable' : 'Enable'}
            className="h-8 px-2.5 grid place-items-center rounded-lg text-xs font-bold gap-1 flex border transition-colors"
            style={{ borderColor: c.enabled ? 'var(--low)' : 'var(--line)',
              color: c.enabled ? 'var(--low)' : 'var(--ink3)',
              background: c.enabled ? 'color-mix(in srgb, var(--low) 12%, transparent)' : 'var(--panel)' }}>
            <Power size={13} /> {c.enabled ? 'Enabled' : 'Disabled'}
          </button>
        </div>
      </div>
      {err && <div className="mx-4 mb-2"><ErrorNote msg={err} title="That did not work." /></div>}
      {test && (
        <div className="mx-4 mb-2 rounded-lg px-3 py-2 text-xs flex items-center gap-2"
          style={{ background: test.ok ? 'color-mix(in srgb, var(--low) 10%, transparent)' : 'var(--critbg)', color: test.ok ? 'var(--low)' : 'var(--crit)' }}>
          {test.ok ? <Check size={14} /> : <ShieldAlert size={14} />}
          {test.ok ? `Delivered — ${test.detail || 'reachable'}` : `Failed — ${test.error || test.detail || 'HTTP ' + test.http_status}`}
        </div>
      )}
      {(pull || pullErr) && (
        <div className="mx-4 mb-2 rounded-lg px-3 py-2 text-xs flex flex-col gap-1"
          style={{ background: pullErr || (pull && pull.failed + pull.partial > 0) ? 'var(--critbg)' : 'color-mix(in srgb, var(--low) 10%, transparent)',
            color: pullErr || (pull && pull.failed + pull.partial > 0) ? 'var(--crit)' : 'var(--low)' }}>
          {pullErr ? `Pull failed — ${pullErr}` : pull && (
            <>
              <span>{pull.bindings} binding(s): {pull.complete} complete, {pull.partial} partial, {pull.failed} failed · {pull.imported} issue(s) imported, {pull.resolved} resolved</span>
              {pull.results.filter((r) => r.gap).map((r) => (
                <span key={`${r.account}-${r.project}`}>{r.project} → {r.account}: {r.status} — {r.gap}</span>
              ))}
            </>
          )}
        </div>
      )}
      {open && !inbound && <RulesPanel connector={c} previewAccount={previewAccount} accountScoped={accountScoped} />}
      {open && inbound && (
        <div className="mx-4 mb-3 text-xs text-ink3">
          An inbound connector reads findings from the scanner and delivers nothing, so it has no rules.
          Pulled findings appear on each bound account’s code findings.
        </div>
      )}
    </div>
  )
}

// ── deliveries tab ──────────────────────────────────────────────────────────────
function statusColor(s: string): string {
  return s === 'sent' ? 'var(--low)' : s === 'failed' ? 'var(--crit)' : 'var(--ink3)'
}
const DELIVERY_ROWS = 500
function DeliveriesTab() {
  const { data, loading, error } = useFetch<Delivery[]>(() => api.listDeliveries(), [])
  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data || data.length === 0) return <Card className="p-2"><Empty icon={<Bell size={26} />}>No deliveries yet. Enable a connector, add a rule, then run a scan.</Empty></Card>
  // The hub's delivery log has no limit. The newest DELIVERY_ROWS are drawn, and the cut
  // is stated beside the table (lib/cap).
  const shown = cap(data, DELIVERY_ROWS)
  return (
    <Card className="overflow-hidden">
      {shown.note && (
        <div role="status" className="px-4 py-2.5 text-xs text-ink2 border-b border-line">
          Showing the {shown.shown.length.toLocaleString()} most recent of {shown.total.toLocaleString()} deliveries ({shown.note}).
        </div>
      )}
      <div className="overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="text-left text-xs text-ink3 border-b border-line">
              <th className="px-4 py-2.5 font-semibold">Status</th>
              <th className="px-4 py-2.5 font-semibold">Account</th>
              <th className="px-4 py-2.5 font-semibold">Check</th>
              <th className="px-4 py-2.5 font-semibold">Kind</th>
              <th className="px-4 py-2.5 font-semibold">HTTP</th>
              <th className="px-4 py-2.5 font-semibold">Reference / error</th>
            </tr>
          </thead>
          <tbody>
            {shown.shown.map((d) => (
              <tr key={d.id} className="border-b border-line2 last:border-0">
                <td className="px-4 py-2.5"><span className="inline-flex items-center gap-1.5 font-semibold text-xs" style={{ color: statusColor(d.status) }}><span className="h-2 w-2 rounded-full" style={{ background: statusColor(d.status) }} />{d.status}</span></td>
                <td className="px-4 py-2.5 font-mono text-xs text-ink2">{d.account}</td>
                <td className="px-4 py-2.5 font-mono text-xs text-ink">{d.check_id ?? '—'}</td>
                <td className="px-4 py-2.5 text-xs text-ink3">{d.kind ?? '—'}</td>
                <td className="px-4 py-2.5 font-mono text-xs text-ink3 tabular-nums">{d.http_status ?? '—'}</td>
                <td className="px-4 py-2.5 text-xs">{d.error
                  ? <span style={{ color: 'var(--crit)' }}>{d.error}</span>
                  : <span className="font-mono text-ink2">{d.external_ref ?? '—'}</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  )
}

// ── tickets tab: what each tracker says, beside the finding it was filed for ──────
function ticketStateColor(s: string): string {
  return s === 'resolved' || s === 'closed' ? 'var(--low)' : s === 'unknown' ? 'var(--ink3)' : 'var(--med)'
}
function TicketsTab({ account, accountScoped }: { account: string; accountScoped: boolean }) {
  const [nonce, setNonce] = useState(0)
  const [syncing, setSyncing] = useState(false)
  const [syncMsg, setSyncMsg] = useState<string | null>(null)
  const { data, loading, error } = useFetch<AccountTickets | null>(
    () => (accountScoped ? api.accountTickets(account) : Promise.resolve(null)), [account, accountScoped, nonce])
  const sync = async () => {
    setSyncing(true); setSyncMsg(null)
    try {
      const r = await api.syncTickets()
      setSyncMsg(r.connectors === 0
        ? 'No enabled ticketing connector has status read-back turned on.'
        : `Read ${r.synced} ticket(s) across ${r.connectors} connector(s)${r.errors ? ` · ${r.errors} could not be read` : ''}.`)
      setNonce((n) => n + 1)
    } catch (e) { setSyncMsg(`Failed: ${String((e as Error)?.message ?? e)}`) } finally { setSyncing(false) }
  }
  const header = (
    <div className="mb-3 flex items-start gap-3">
      <p className="text-sm text-ink2">
        What your tracker says about each ticket MonitorCloud filed. A closed ticket <b>never</b> resolves
        a finding. Only a rescan that no longer finds it does. When the tracker and the scan disagree, this page shows the disagreement and changes nothing.
      </p>
      <button onClick={sync} disabled={syncing}
        className="ml-auto shrink-0 rounded-lg border border-line px-3 py-1.5 text-xs font-semibold text-ink hover:border-accent/40 disabled:opacity-40">
        {syncing ? 'Reading…' : 'Read status now'}
      </button>
    </div>
  )
  if (!accountScoped) return <>{header}<Card className="p-2"><Empty icon={<Inbox size={26} />}>Select a specific account in the scope switcher to see its tickets.</Empty></Card></>
  if (loading) return <>{header}<Loader /></>
  if (error) return <>{header}<ErrorNote msg={error} /></>
  return (
    <>
      {header}
      {syncMsg && <div className="mb-2 text-xs text-ink2">{syncMsg}</div>}
      {!data || data.tickets.length === 0
        ? <Card className="p-2"><Empty icon={<Inbox size={26} />}>No ticket status yet. Turn on “Read ticket status back” on a ticketing connector, then read status now.</Empty></Card>
        : (
          <Card className="overflow-hidden">
            {!data.scanned && (
              <div className="px-4 py-2.5 text-xs font-semibold border-b border-line" style={{ background: 'var(--medbg)', color: 'var(--med)' }}>
                No scan of this account is stored, so there is nothing to compare these tickets with. No ticket is shown as resolved or as disagreeing.
              </div>
            )}
            {disagreements(data) > 0 && (
              <div className="px-4 py-2.5 text-xs font-semibold border-b border-line" style={{ background: 'var(--critbg)', color: 'var(--crit)' }}>
                {disagreements(data)} ticket(s) disagree with the latest scan.
              </div>
            )}
            <div className="overflow-x-auto">
              <table className="w-full text-sm">
                <thead>
                  <tr className="text-left text-xs text-ink3 border-b border-line">
                    <th className="px-4 py-2.5 font-semibold">Check</th>
                    <th className="px-4 py-2.5 font-semibold">Connector</th>
                    <th className="px-4 py-2.5 font-semibold">Ticket</th>
                    <th className="px-4 py-2.5 font-semibold">Tracker says</th>
                    <th className="px-4 py-2.5 font-semibold">Latest scan</th>
                    <th className="px-4 py-2.5 font-semibold">Note</th>
                  </tr>
                </thead>
                <tbody>
                  {data.tickets.map((t) => (
                    <tr key={`${t.connector_id}:${t.external_ref}`} className="border-b border-line2 last:border-0">
                      <td className="px-4 py-2.5 font-mono text-xs text-ink">{t.check_id ?? '—'}</td>
                      <td className="px-4 py-2.5"><TypeBadge t={t.connector_type} /> <span className="text-xs text-ink2">{t.connector_name}</span></td>
                      <td className="px-4 py-2.5 font-mono text-xs text-ink2">{t.external_ref}</td>
                      <td className="px-4 py-2.5 text-xs">
                        <span className="font-semibold" style={{ color: ticketStateColor(t.state) }}>{STATE_LABEL[t.state]}</span>
                        {t.raw_status && t.raw_status !== STATE_LABEL[t.state] && <span className="text-ink3"> ({t.raw_status})</span>}
                      </td>
                      {/* what the scan established, or that it established nothing and why */}
                      <td className="px-4 py-2.5 text-xs" style={{ color: scanCell(t, data.scanned).established ? 'var(--ink2)' : 'var(--med)' }}>{scanCell(t, data.scanned).text}</td>
                      <td className="px-4 py-2.5 text-xs">
                        {noteCell(t, data.scanned).tone === 'crit'
                          ? <span className={t.error ? '' : 'font-semibold'} style={{ color: 'var(--crit)' }}>{noteCell(t, data.scanned).text}</span>
                          : <span className="text-ink3">{noteCell(t, data.scanned).text}</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        )}
    </>
  )
}

// ── trusted ranges tab (attack surface feature 8, part 2) ────────────────────────
function TrustedRangesTab() {
  const [nonce, setNonce] = useState(0)
  const [cidr, setCidr] = useState('')
  const [label, setLabel] = useState('')
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<string | null>(null)
  const { data, loading, error } = useFetch<TrustedRange[]>(() => api.listTrustedRanges(), [nonce])
  const add = async () => {
    setBusy(true); setMsg(null)
    try {
      await api.addTrustedRange({ cidr: cidr.trim(), label: label.trim() })
      setCidr(''); setLabel(''); setNonce((n) => n + 1)
    } catch (e) { setMsg(`Not added: ${String((e as Error)?.message ?? e)}`) } finally { setBusy(false) }
  }
  const remove = async (id: string) => {
    setMsg(null)
    try { await api.deleteTrustedRange(id); setNonce((n) => n + 1) }
    catch (e) { setMsg(`Not removed: ${String((e as Error)?.message ?? e)}`) }
  }
  return (
    <>
      <p className="mb-3 text-sm text-ink2">
        Public address ranges this workspace says are its own, such as an office or a VPN. On the Attack
        Surface screen, a security group range that lies wholly inside one is labelled “trusted”. Nothing is
        hidden and no finding changes. A range wider than /16 (IPv4) or /32 (IPv6), or one with no public
        address, is refused. MonitorCloud does not check who holds the addresses.
      </p>
      <div className="mb-3 flex flex-wrap items-end gap-2">
        <label className="text-xs text-ink3">Range
          <input value={cidr} onChange={(e) => setCidr(e.target.value)} placeholder="x.x.x.0/24"
            className="mt-1 block w-48 rounded-lg border border-line bg-transparent px-2.5 py-1.5 font-mono text-sm text-ink" />
        </label>
        <label className="text-xs text-ink3">Label
          <input value={label} onChange={(e) => setLabel(e.target.value)} placeholder="Head office VPN" maxLength={120}
            className="mt-1 block w-64 rounded-lg border border-line bg-transparent px-2.5 py-1.5 text-sm text-ink" />
        </label>
        <button onClick={add} disabled={busy || !cidr.trim() || !label.trim()}
          className="rounded-lg px-3.5 py-2 text-sm font-semibold text-white ow-grad flex items-center gap-1.5 disabled:opacity-40">
          <Plus size={15} /> {busy ? 'Adding…' : 'Add range'}
        </button>
      </div>
      {msg && <div className="mb-2 text-xs" style={{ color: 'var(--crit)' }}>{msg}</div>}
      {loading ? <Loader /> : error ? <ErrorNote msg={error} />
        : !data || data.length === 0
          ? <Card className="p-2"><Empty icon={<ShieldCheck size={26} />}>No trusted ranges yet.</Empty></Card>
          : (
            <Card className="overflow-hidden">
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead>
                    <tr className="text-left text-xs text-ink3 border-b border-line">
                      <th className="px-4 py-2.5 font-semibold">Range</th>
                      <th className="px-4 py-2.5 font-semibold">Label</th>
                      <th className="px-4 py-2.5 font-semibold">Added by</th>
                      <th className="px-4 py-2.5 font-semibold" />
                    </tr>
                  </thead>
                  <tbody>
                    {data.map((r) => (
                      <tr key={r.range_id} className="border-b border-line2 last:border-0">
                        <td className="px-4 py-2.5 font-mono text-xs text-ink">{r.cidr}</td>
                        <td className="px-4 py-2.5 text-xs text-ink2">{r.label}</td>
                        <td className="px-4 py-2.5 text-xs text-ink3">{r.created_by || 'not recorded'}</td>
                        <td className="px-4 py-2.5 text-right">
                          <button onClick={() => remove(r.range_id)} title="Remove"
                            className="h-8 w-8 inline-grid place-items-center rounded-lg border border-line text-ink3 hover:text-crit"><Trash2 size={13} /></button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </Card>
          )}
    </>
  )
}

// ── screen ───────────────────────────────────────────────────────────────────────
type Tab = 'integrations' | 'deliveries' | 'tickets' | 'trusted'

export function Settings() {
  const { scope } = useScope()
  // Preview + Send-now are per-account; in org scope there is no single target, so
  // they are disabled with a hint (rather than silently acting on a hardcoded id).
  const accountScoped = !isOrgScope(scope)
  const previewAccount = scope
  // active tab + the add/edit connector modal live in the URL (?tab, ?connector).
  const [tabParam, setTabRaw] = useDeepLinkPanel('tab')
  const tab: Tab = tabParam === 'deliveries' ? 'deliveries' : tabParam === 'tickets' ? 'tickets'
    : tabParam === 'trusted' ? 'trusted' : 'integrations'
  const setTab = (t: Tab) => setTabRaw(t === 'integrations' ? null : t)
  const [connParam, setConnParam] = useDeepLinkPanel('connector')   // 'new' | <connector_id>
  const [nonce, setNonce] = useState(0)
  const bump = useCallback(() => setNonce((n) => n + 1), [])
  const { data, loading, error } = useFetch<Connector[]>(() => api.listConnectors(), [nonce])
  const editConn = connParam && connParam !== 'new' ? (data?.find((c) => c.connector_id === connParam) ?? null) : null
  // render the modal for a fresh add, or once the edit target has resolved from the
  // loaded list — never mount it in "add" mode while an edit id is still resolving.
  const showModal = connParam === 'new' || editConn != null
  const [notifying, setNotifying] = useState(false)
  const [notifyMsg, setNotifyMsg] = useState<string | null>(null)

  const runNotify = async () => {
    setNotifying(true); setNotifyMsg(null)
    try {
      const r = await api.notifyAccount(previewAccount)
      setNotifyMsg(`Sent ${r.sent} · suppressed ${r.suppressed}${r.failed ? ` · failed ${r.failed}` : ''} for account ${previewAccount}.`)
      bump()
    } catch (e) { setNotifyMsg(`Failed: ${String((e as Error)?.message ?? e)}`) } finally { setNotifying(false) }
  }

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5 flex items-start gap-3">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><Settings2 size={22} className="text-accent" /> Settings — Integrations</h1>
          <p className="text-ink2 text-sm mt-1">Route findings to your own tools. Connectors are outbound-only; MonitorCloud never writes to a scanned AWS account. Secrets are stored as references and never shown again.</p>
        </div>
        {tab === 'integrations' && (
          <button onClick={() => setConnParam('new')} data-tour="add-connector"
            className="ml-auto shrink-0 rounded-lg px-3.5 py-2 text-sm font-semibold text-white ow-grad flex items-center gap-1.5"><Plus size={15} /> Add connector</button>
        )}
      </div>

      <div data-tour="settings-tabs" className="flex items-center gap-1 border-b border-line mb-4">
        {(['integrations', 'deliveries', 'tickets', 'trusted'] as Tab[]).map((t) => (
          <button key={t} onClick={() => setTab(t)} className="relative px-3.5 py-2 text-sm font-semibold transition-colors"
            style={{ color: tab === t ? 'var(--accent)' : 'var(--ink2)' }}>
            {t === 'integrations' ? 'Connectors' : t === 'deliveries' ? 'Deliveries' : t === 'tickets' ? 'Tickets' : 'Trusted ranges'}
            {tab === t && <span className="absolute left-2 right-2 -bottom-px h-[2px] rounded ow-grad" />}
          </button>
        ))}
      </div>

      {tab === 'deliveries' ? <DeliveriesTab /> : tab === 'tickets' ? <TicketsTab account={previewAccount} accountScoped={accountScoped} />
        : tab === 'trusted' ? <TrustedRangesTab /> : (
        <>
          {loading ? <Loader /> : error ? <ErrorNote msg={error} />
            : !data || data.length === 0 ? (
              <Card className="p-2"><Empty icon={<Inbox size={26} />}>
                No connectors yet. Add a ticketing system (Jira, ServiceNow, Freshservice, ConnectWise, GitHub, ServiceDesk Plus), chat or email, a SIEM (Splunk, Sentinel, QRadar, syslog, Sumo Logic, Elastic), PagerDuty or a webhook to start routing findings.
              </Empty></Card>
            ) : (
              <div className="flex flex-col gap-2.5">
                {data.map((c, i) => (
                  <ConnectorRow key={c.connector_id} c={c} previewAccount={previewAccount}
                    accountScoped={accountScoped} dataTour={i === 0 ? 'connector-row-0' : undefined}
                    onChanged={bump} onEdit={() => setConnParam(c.connector_id)} />
                ))}
              </div>
            )}

          <div className="mt-5 flex items-center gap-3 rounded-xl border border-line px-4 py-3" style={{ background: 'var(--panel2)' }}>
            <Bell size={16} className="text-accent shrink-0" />
            <div className="text-sm text-ink2">
              {accountScoped
                ? <>Send the findings of the latest scan for <b className="text-ink font-mono">{previewAccount}</b> through the enabled connectors. A finding already delivered is not sent again.</>
                : <>Select a specific account in the scope switcher to preview or send. Connectors send automatically after each scan.</>}
            </div>
            <button onClick={runNotify} disabled={notifying || !accountScoped}
              title={accountScoped ? '' : 'Select a specific account first'}
              className="ml-auto shrink-0 rounded-lg border border-line px-3 py-1.5 text-xs font-semibold text-ink hover:border-accent/40 disabled:opacity-40">
              {notifying ? 'Sending…' : 'Send now'}
            </button>
          </div>
          {notifyMsg && <div className="mt-2 text-xs text-ink2">{notifyMsg}</div>}
        </>
      )}

      {showModal && <ConnectorModal existing={editConn} onClose={() => setConnParam(null)}
        onSaved={() => { setConnParam(null); bump() }} />}
    </div>
  )
}
