/**
 * A Kubernetes connection whose reader role is older than the reads a scan now makes.
 *
 * The hub's probe (providers/k8s_plugin.py, KubernetesProvider.probe) records a missing
 * grant as "<cluster>: the token cannot list services, list ingresses.networking.k8s.io;
 * apply deploy/kubernetes/overwatch-reader.yaml". tests/test_k8s_outward.py pins that
 * wording, so this parser and the hub cannot drift apart unnoticed.
 */
export const READER_FILE = 'deploy/kubernetes/overwatch-reader.yaml'

export interface ConnectionHealth {
  provider: string
  health: string
  health_detail: string | null
}

/** The reads a cluster's token is missing (each without its "list " verb), when the
 *  hub's probe said to re-apply the reader role; null for anything else. */
export function missingClusterReads(c: ConnectionHealth): string[] | null {
  const detail = c.health_detail ?? ''
  if (c.provider !== 'kubernetes' || !detail.includes(READER_FILE)) return null
  const m = detail.match(/the token cannot (.+?); apply /)
  if (!m) return []
  return m[1].split(', ').map((s) => s.replace(/^list /, '').trim()).filter(Boolean)
}
