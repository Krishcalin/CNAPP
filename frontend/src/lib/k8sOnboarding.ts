/**
 * Connect a Kubernetes cluster with a token for MonitorCloud's reader role
 * (deploy/kubernetes/README.md).
 *
 * The checks mirror the hub's (engine/k8s_source.api_server_problem and ca_pem) as far as
 * a browser can: https with a host and no credentials, query or fragment; a CA that is
 * PEM or a kubeconfig's base64 certificate-authority-data; a token. The hub checks again,
 * refuses loopback and metadata addresses, reaches the cluster once to read its
 * kube-system UID, and keeps the token behind a secret reference. The form forgets the
 * token as soon as the hub answers.
 */

export const READER_STEPS = [
  'kubectl apply -f deploy/kubernetes/overwatch-reader.yaml',
  'kubectl create token overwatch-reader -n overwatch --duration=720h',
]

export interface K8sForm {
  apiServer: string
  caData: string
  token: string
  displayName: string
}

export const EMPTY_K8S_FORM: K8sForm = { apiServer: '', caData: '', token: '', displayName: '' }

const BASE64 = /^[A-Za-z0-9+/=\s]+$/

function apiServerProblem(text: string): string | undefined {
  let u: URL
  try { u = new URL(text) } catch { return 'The API server address, such as https://10.0.0.1:6443.' }
  if (u.protocol !== 'https:') return 'The API server address must be https.'
  if (!u.hostname) return 'The API server address has no host.'
  if (u.username || u.password || u.search || u.hash) {
    return 'The address may not carry credentials, a query or a fragment.'
  }
  return undefined
}

function caProblem(text: string): string | undefined {
  const raw = text.trim()
  if (!raw) return "The cluster's CA certificate."
  if (raw.includes('-----BEGIN CERTIFICATE-----')) {
    return raw.includes('-----END CERTIFICATE-----') ? undefined : 'The PEM certificate is cut short.'
  }
  return BASE64.test(raw) ? undefined
    : "PEM text, or the kubeconfig's base64 certificate-authority-data."
}

export function k8sFormProblems(f: K8sForm): Partial<Record<keyof K8sForm, string>> {
  const out: Partial<Record<keyof K8sForm, string>> = {}
  const api = apiServerProblem(f.apiServer.trim())
  if (api) out.apiServer = api
  const ca = caProblem(f.caData)
  if (ca) out.caData = ca
  if (!f.token.trim()) out.token = 'The token kubectl create token printed.'
  return out
}

export interface K8sConnectBody {
  api_server: string
  ca_data: string
  token: string
  display_name: string
}

export function k8sConnectBody(f: K8sForm): K8sConnectBody {
  return {
    api_server: f.apiServer.trim().replace(/\/+$/, ''), ca_data: f.caData.trim(),
    token: f.token.trim(), display_name: f.displayName.trim(),
  }
}
