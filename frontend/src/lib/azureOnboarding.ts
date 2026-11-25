/**
 * Azure onboarding: the parts that are decisions rather than layout, kept here so
 * they can be tested without a browser.
 *
 * THE FLOW. The hub issues a consent request bound to one workspace and returns
 * Microsoft's admin-consent link, which carries the request's `state`. The browser
 * leaves for Microsoft, and Microsoft sends it back to /onboarding/azure with that
 * state, the tenant id and `admin_consent=True` (or an `error`). The console posts
 * them back to the hub, which alone decides whether they bind the tenant.
 *
 * THE WORKSPACE TRAVELS WITH THE STATE. The hub binds a state to the workspace that
 * asked for it and answers 404 to any other, so the landing page must complete it
 * under the same workspace. The console remembers which, per state, in
 * sessionStorage: it survives the round trip in the same tab, and nothing in it is
 * a secret (the state is single-use, and useless outside the workspace it names).
 */

export const DEFAULT_WORKSPACE = 'ws-default'
/** The hub's consent request lifetime (hub/cnapp_consent.TTL_SECONDS). */
export const CONSENT_TTL_SECONDS = 900
export const RETURN_PATH = '/onboarding/azure'
const STORE_KEY = 'ow.azureConsent'

export type AzureCloud = 'public' | 'usgov' | 'china'

export const AZURE_CLOUDS: { id: AzureCloud; label: string; detail: string }[] = [
  { id: 'public', label: 'Azure', detail: 'The commercial cloud.' },
  { id: 'usgov', label: 'Azure Government', detail: 'US Government tenants.' },
  { id: 'china', label: 'Azure China', detail: 'Operated by 21Vianet.' },
]

/** The `az cloud set --name` value for each cloud, so a pasted command reaches the
 *  right one: the CLI defaults to the commercial cloud. */
export const AZ_CLI_CLOUD: Record<AzureCloud, string> = {
  public: 'AzureCloud', usgov: 'AzureUSGovernment', china: 'AzureChinaCloud',
}

// ── where the workspace comes from ──────────────────────────────────────────

/** The workspaces this user can connect a tenant into, and which to start with.
 *  Admin memberships first. A platform admin with none (the bootstrap user, the
 *  local dev server) acts in the default workspace. Unknown (no /auth/me) also
 *  means the default: the hub refuses what the caller may not do, and says so. */
export function workspaceChoices(me: {
  is_superadmin?: boolean
  memberships?: Record<string, string>
} | null): { options: string[]; initial: string } {
  const ms = me?.memberships ?? {}
  const admin = Object.keys(ms).filter((w) => ms[w] === 'admin').sort()
  const rest = Object.keys(ms).filter((w) => ms[w] !== 'admin').sort()
  const options = [...admin, ...rest]
  if (!options.length || me?.is_superadmin) {
    if (!options.includes(DEFAULT_WORKSPACE)) options.push(DEFAULT_WORKSPACE)
  }
  return { options, initial: options[0] }
}

// ── remembering a consent across the trip to Microsoft ──────────────────────

export interface PendingConsent {
  state: string
  workspace: string
  environment: AzureCloud
  startedAt: number          // epoch seconds
}

/** The slice of the Web Storage API used here, so tests can pass a plain object. */
export interface KeyValueStore {
  getItem(key: string): string | null
  setItem(key: string, value: string): void
  removeItem(key: string): void
}

function readAll(store: KeyValueStore): Record<string, PendingConsent> {
  try {
    const raw = store.getItem(STORE_KEY)
    const parsed = raw ? JSON.parse(raw) : {}
    return parsed && typeof parsed === 'object' ? parsed : {}
  } catch {
    return {}
  }
}

function writeAll(store: KeyValueStore, all: Record<string, PendingConsent>): void {
  try {
    if (Object.keys(all).length) store.setItem(STORE_KEY, JSON.stringify(all))
    else store.removeItem(STORE_KEY)
  } catch {
    /* storage refused: the landing page then asks which workspace */
  }
}

const fresh = (p: PendingConsent, now: number) => now - p.startedAt <= CONSENT_TTL_SECONDS

/** Remember a consent about to leave for Microsoft, dropping any that have expired. */
export function rememberConsent(store: KeyValueStore, p: PendingConsent, now: number): void {
  const all = readAll(store)
  for (const k of Object.keys(all)) if (!fresh(all[k], now)) delete all[k]
  all[p.state] = p
  writeAll(store, all)
}

/** The consent this browser started for `state`, or null when it did not start it
 *  or it has expired. Reads only: a render may run twice (React's StrictMode runs
 *  state initialisers twice), so removing it is `forgetConsent`'s job. */
export function peekConsent(store: KeyValueStore, state: string, now: number): PendingConsent | null {
  const p = readAll(store)[state]
  return p && fresh(p, now) ? p : null
}

/** Remove `state`, once its completion has been sent, so a refresh cannot send it again. */
export function forgetConsent(store: KeyValueStore, state: string): void {
  const all = readAll(store)
  if (!(state in all)) return
  delete all[state]
  writeAll(store, all)
}

/** `peekConsent` then `forgetConsent`. */
export function takeConsent(store: KeyValueStore, state: string, now: number): PendingConsent | null {
  const p = peekConsent(store, state, now)
  forgetConsent(store, state)
  return p
}

// ── leaving for Microsoft ───────────────────────────────────────────────────

/** Is this the admin-consent link the hub meant to send, for this state? The page
 *  navigates the whole tab to it, so anything else is refused rather than followed. */
export function isConsentUrl(url: string, state: string): boolean {
  try {
    const u = new URL(url)
    return u.protocol === 'https:' && /\/v2\.0\/adminconsent$/.test(u.pathname)
      && u.searchParams.get('state') === state
  } catch {
    return false
  }
}

// ── coming back ─────────────────────────────────────────────────────────────

export interface ConsentReturn {
  state: string
  tenant: string
  adminConsent: string
  error: string
  errorDescription: string
}

/** What Microsoft put on the redirect, or null when there is no state (someone
 *  opened /onboarding/azure by hand). Values are passed on as they came: the hub
 *  validates them, and the page renders them as text. */
export function parseConsentReturn(search: string): ConsentReturn | null {
  const q = new URLSearchParams(search)
  const state = q.get('state') ?? ''
  if (!state) return null
  return {
    state,
    tenant: q.get('tenant') ?? '',
    adminConsent: q.get('admin_consent') ?? '',
    error: q.get('error') ?? '',
    errorDescription: (q.get('error_description') ?? '').slice(0, 500),
  }
}

/** What a refused completion means to the person looking at it. The hub's own
 *  wording comes first; this says what to do about it. */
export function explainCompletion(status: number, detail: string): { title: string; next: string } {
  switch (status) {
    case 404:
      return { title: 'This consent was not started from this workspace',
        next: 'Start again from Cloud Accounts, on the Azure & Google Cloud tab, in the workspace the tenant belongs to.' }
    case 409:
      return detail.includes('already connected')
        ? { title: 'This tenant is already connected',
            next: 'A tenant can be connected once. If you cannot see it, it belongs to another workspace.' }
        : { title: 'This consent has already been used',
            next: 'If the tenant was connected, it is listed in Cloud Accounts, on the Azure & Google Cloud tab. If it is not listed, start again.' }
    case 410:
      return { title: 'This consent expired',
        next: `A consent link is valid for ${CONSENT_TTL_SECONDS / 60} minutes. Start again.` }
    case 403:
      return { title: 'Only a workspace admin can connect a tenant', next: 'Ask an admin of this workspace.' }
    case 501:
      return { title: 'Azure onboarding is not enabled on this hub',
        next: 'The hub needs CNAPP_AZURE_CLIENT_ID_<CLOUD> and CNAPP_AZURE_CONSENT_REDIRECT_URI.' }
    default:
      return { title: 'The tenant was not connected', next: 'Nothing was saved. Start again.' }
  }
}

// ── a connection's state, in one word ───────────────────────────────────────

export interface ConnectionLike { status: string; health: string }

/** The theme colours for each tone. */
export const TONE_STYLE: Record<'ok' | 'warn' | 'bad' | 'idle', { fg: string; bg: string }> = {
  ok: { fg: 'var(--low)', bg: 'var(--lowbg)' },
  warn: { fg: 'var(--med)', bg: 'var(--medbg)' },
  bad: { fg: 'var(--crit)', bg: 'var(--critbg)' },
  idle: { fg: 'var(--ink3)', bg: 'var(--panel2)' },
}

/** Status first (it is about the trust), then health (about the last attempt). A
 *  connection that has never been validated or scanned says so rather than "Unknown". */
export function connectionTone(c: ConnectionLike): { tone: 'ok' | 'warn' | 'bad' | 'idle'; label: string } {
  if (c.status === 'denied') return { tone: 'bad', label: 'Wrong tenant' }
  if (c.status === 'disabled') return { tone: 'idle', label: 'Disabled' }
  switch (c.health) {
    case 'healthy': return { tone: 'ok', label: 'Healthy' }
    case 'degraded': return { tone: 'warn', label: 'Degraded' }
    case 'unauthorized': return { tone: 'bad', label: 'Unauthorized' }
    case 'validating': return { tone: 'idle', label: 'Validating' }
    default: return { tone: 'idle', label: 'Not validated' }
  }
}

// ── granting Reader: consent cannot ─────────────────────────────────────────

/** The commands that grant Reader at the Tenant Root Group, for this connection.
 *  The service principal's object id is looked up from the app's client id, which
 *  the connection carries; the root group's id is the tenant id. */
export function readerGrantCommands(env: AzureCloud, tenantId: string, clientId: string): string[] {
  return [
    `az cloud set --name ${AZ_CLI_CLOUD[env]}`,
    `az login --tenant ${tenantId}`,
    `az role assignment create --assignee-object-id $(az ad sp show --id ${clientId} --query id -o tsv)`
      + ` --assignee-principal-type ServicePrincipal --role Reader`
      + ` --scope /providers/Microsoft.Management/managementGroups/${tenantId}`,
  ]
}

export function terraformSnippet(clientId: string): string {
  return [
    'module "overwatch_reader" {',
    '  source              = "github.com/Krishcalin/CNAPP//deploy/azure/terraform"',
    `  overwatch_client_id = "${clientId}"`,
    '}',
  ].join('\n')
}
