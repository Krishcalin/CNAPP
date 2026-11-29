/**
 * gcpOnboarding.ts: the logic of the "Connect Google Cloud" form.
 *
 * The hub decides what a valid connection is (hub/cnapp_service_onboarding.connect_gcp). This
 * module mirrors its shape rules so a typo is caught in the form, and builds the request.
 * It never decides that a connection works: that is the hub's Validate, after creation.
 *
 * Two ways in, and the form says which is which:
 *   - keyless: the customer's workload identity pool provider trusts the hub's own
 *     identity. Nothing is stored.
 *   - a service account key: a long-lived secret. Accepted, stored behind a secret
 *     reference by the hub, never shown again, and marked as degraded.
 */

export type GcpRootKind = 'org' | 'folder' | 'project'
export type GcpAuth = 'workload_identity_federation' | 'service_account_key'

export const GCP_ROOT_KINDS: { id: GcpRootKind; label: string; hint: string }[] = [
  { id: 'org', label: 'Organization', hint: 'The organization number. Every folder and project under it is read.' },
  { id: 'folder', label: 'Folder', hint: 'The folder number. Every project under it is read.' },
  { id: 'project', label: 'Project', hint: 'The project id or the project number.' },
]

export interface GcpForm {
  rootKind: GcpRootKind
  rootId: string
  serviceAccountEmail: string
  auth: GcpAuth
  audience: string
  keyJson: string
  workspaceCustomerId: string
  workspaceAdminSubject: string
  displayName: string
}

export const EMPTY_GCP_FORM: GcpForm = {
  rootKind: 'org', rootId: '', serviceAccountEmail: '', auth: 'workload_identity_federation',
  audience: '', keyJson: '', workspaceCustomerId: '', workspaceAdminSubject: '', displayName: '',
}

const NUMBER = /^\d{6,20}$/
const PROJECT = /^(\d{6,20}|[a-z][a-z0-9-]{4,28}[a-z0-9])$/
const SERVICE_ACCOUNT = /^[a-z0-9][a-z0-9.-]{2,62}@[a-z0-9.-]+\.gserviceaccount\.com$/
const AUDIENCE = /^\/\/iam\.[a-z0-9.-]+\/projects\/\d+\/locations\/global\/workloadIdentityPools\/[a-z0-9-]{4,32}\/providers\/[a-z0-9-]{4,32}$/
const CUSTOMER = /^(my_customer|C[0-9a-z]{4,16})$/

/** What is wrong with each field, keyed by field. Empty when the form can be sent. */
export function gcpFormProblems(f: GcpForm): Partial<Record<keyof GcpForm, string>> {
  const p: Partial<Record<keyof GcpForm, string>> = {}
  const id = f.rootId.trim()
  if (f.rootKind === 'project') {
    if (!PROJECT.test(id)) p.rootId = 'Enter the project id or the project number.'
  } else if (!NUMBER.test(id)) {
    p.rootId = `Enter the ${f.rootKind === 'org' ? 'organization' : 'folder'} number (digits only).`
  }
  if (!SERVICE_ACCOUNT.test(f.serviceAccountEmail.trim().toLowerCase()))
    p.serviceAccountEmail = 'Enter the scanner service account (name@project.iam.gserviceaccount.com).'
  if (f.auth === 'workload_identity_federation') {
    if (!AUDIENCE.test(f.audience.trim()))
      p.audience = 'Enter the pool provider name: //iam.googleapis.com/projects/<number>/locations/global/workloadIdentityPools/<pool>/providers/<provider>.'
  } else {
    const key = keyAccount(f.keyJson)
    if (key === null) p.keyJson = 'Paste the service account key file (JSON).'
    else if (key !== f.serviceAccountEmail.trim().toLowerCase())
      p.keyJson = 'This key belongs to another service account than the one named above.'
    const c = f.workspaceCustomerId.trim()
    const s = f.workspaceAdminSubject.trim()
    if (Boolean(c) !== Boolean(s)) {
      const msg = 'The Workspace directory read needs both the customer id and an administrator, or neither.'
      if (!c) p.workspaceCustomerId = msg
      else p.workspaceAdminSubject = msg
    } else if (c) {
      if (!CUSTOMER.test(c)) p.workspaceCustomerId = 'Enter my_customer or the C... customer id.'
      if (!s.includes('@')) p.workspaceAdminSubject = "Enter the administrator's address."
    }
  }
  return p
}

/**
 * The account a pasted key is for, lower-cased; null when the text is not a service
 * account key. Reads two fields and keeps nothing: the key itself is only ever sent to
 * the hub, in the one request that stores it.
 */
export function keyAccount(text: string): string | null {
  try {
    const k = JSON.parse(text) as { type?: unknown; client_email?: unknown }
    if (!k || typeof k !== 'object' || k.type !== 'service_account') return null
    return typeof k.client_email === 'string' && k.client_email ? k.client_email.toLowerCase() : null
  } catch {
    return null
  }
}

export interface GcpConnectBody {
  root_scope_kind: GcpRootKind
  root_scope_native_id: string
  service_account_email: string
  auth_method: GcpAuth
  audience?: string
  key_json?: string
  workspace_customer_id?: string
  workspace_admin_subject?: string
  display_name?: string
}

/** The request for a valid form. Only the fields its method uses are sent. */
export function gcpConnectBody(f: GcpForm): GcpConnectBody {
  const body: GcpConnectBody = {
    root_scope_kind: f.rootKind,
    root_scope_native_id: f.rootId.trim(),
    service_account_email: f.serviceAccountEmail.trim().toLowerCase(),
    auth_method: f.auth,
  }
  if (f.displayName.trim()) body.display_name = f.displayName.trim()
  if (f.auth === 'workload_identity_federation') {
    body.audience = f.audience.trim()
  } else {
    body.key_json = f.keyJson
    if (f.workspaceCustomerId.trim()) {
      body.workspace_customer_id = f.workspaceCustomerId.trim()
      body.workspace_admin_subject = f.workspaceAdminSubject.trim()
    }
  }
  return body
}

/** The Terraform a customer applies first (deploy/gcp/terraform), for the form's root. */
export function gcpTerraformSnippet(f: Pick<GcpForm, 'rootKind' | 'rootId'>): string {
  return [
    'module "overwatch_scanner" {',
    '  source = "./deploy/gcp/terraform"',
    '',
    '  project_id           = "<the project that will hold the scanner account>"',
    `  root_scope_kind      = "${f.rootKind}"`,
    `  root_scope_native_id = "${f.rootId.trim() || '<number or project id>'}"`,
    '  hub_token_issuer     = "<the issuer of your MonitorCloud hub\'s identity token>"',
    '  hub_token_subject    = "<the subject of your MonitorCloud hub\'s identity token>"',
    '}',
    '',
    'output "overwatch" {',
    '  value = {',
    '    service_account_email = module.overwatch_scanner.service_account_email',
    '    audience              = module.overwatch_scanner.audience',
    '  }',
    '}',
  ].join('\n')
}
