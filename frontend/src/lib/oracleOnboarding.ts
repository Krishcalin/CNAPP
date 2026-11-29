/**
 * Connect an Oracle Cloud (OCI) tenancy with an API key (deploy/oracle/README.md).
 *
 * The checks mirror the hub's (engine/oracle_inventory.connection_problem), so a mistake
 * shows here before anything is sent. The hub checks again and stores the private key
 * behind a secret reference; the form forgets it as soon as the hub answers.
 */

export const ORACLE_REALMS: { id: string; label: string }[] = [
  { id: 'oc1', label: 'Commercial (oc1)' },
  { id: 'oc2', label: 'US Government (oc2)' },
  { id: 'oc3', label: 'US Government (oc3)' },
  { id: 'oc4', label: 'UK Government (oc4)' },
]

export interface OracleForm {
  tenancy: string
  user: string
  fingerprint: string
  region: string
  realm: string
  privateKey: string
  displayName: string
}

export const EMPTY_ORACLE_FORM: OracleForm = {
  tenancy: '', user: '', fingerprint: '', region: '', realm: 'oc1', privateKey: '', displayName: '',
}

const OCID = /^ocid1\.[a-z0-9]+\.[a-z0-9-]+\.[a-z0-9-]*\.[a-z0-9]+$/
const FINGERPRINT = /^([0-9a-f]{2}:){15}[0-9a-f]{2}$/
const REGION = /^[a-z]+(-[a-z]+)+-[0-9]+$/

export function oracleFormProblems(f: OracleForm): Partial<Record<keyof OracleForm, string>> {
  const out: Partial<Record<keyof OracleForm, string>> = {}
  const tenancy = f.tenancy.trim()
  const user = f.user.trim()
  if (!OCID.test(tenancy) || !tenancy.startsWith('ocid1.tenancy.')) out.tenancy = 'A tenancy OCID (ocid1.tenancy...).'
  if (!OCID.test(user) || !user.startsWith('ocid1.user.')) out.user = 'A user OCID (ocid1.user...).'
  if (!FINGERPRINT.test(f.fingerprint.trim().toLowerCase())) out.fingerprint = "The API key's fingerprint: 16 pairs, aa:bb:..."
  if (!REGION.test(f.region.trim())) out.region = 'An OCI region name, such as us-ashburn-1.'
  if (!ORACLE_REALMS.some((r) => r.id === f.realm)) out.realm = 'Choose a realm.'
  if (!f.privateKey.includes('PRIVATE KEY-----')) out.privateKey = "The API key's PEM file."
  else if (f.privateKey.includes('ENCRYPTED')) out.privateKey = 'This key has a passphrase. Use a key without one.'
  return out
}

export interface OracleConnectBody {
  tenancy_ocid: string
  user_ocid: string
  fingerprint: string
  region: string
  environment: string
  private_key_pem: string
  display_name: string
}

export function oracleConnectBody(f: OracleForm): OracleConnectBody {
  return {
    tenancy_ocid: f.tenancy.trim(), user_ocid: f.user.trim(),
    fingerprint: f.fingerprint.trim().toLowerCase(), region: f.region.trim(),
    environment: f.realm, private_key_pem: f.privateKey, display_name: f.displayName.trim(),
  }
}

/** The policy the scanner's group needs, as deploy/oracle/README.md gives it. */
export function oraclePolicySnippet(group = 'monitorcloud-readers'): string {
  return [
    'inspect compartments', 'inspect users', 'read users', 'inspect tenancies',
    'inspect security-lists', 'inspect buckets', 'read buckets', 'inspect cloud-guard-config',
    'read public-ips', 'inspect private-ips', 'inspect dns-zones', 'read dns-zones',
    'read dns-records', 'inspect policies', 'inspect dynamic-groups', 'inspect groups',
    'read instances', 'inspect instances', 'inspect subnets', 'inspect route-tables',
    'inspect internet-gateways', 'inspect vnic-attachments', 'inspect vnics',
  ].map((grant) => `Allow group ${group} to ${grant} in tenancy`).join('\n')
}
