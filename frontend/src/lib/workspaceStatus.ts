/**
 * workspaceStatus.ts — a suspended or archived workspace says so (review 2026-11-22, A-3).
 *
 * The hub enforces a workspace's status where it resolves a request's workspace
 * (hub/cnapp_api.enforce_workspace_status):
 *   - suspended: reads answer and carry `X-OverWatch-Workspace-Status: suspended`;
 *     every write, scan and delivery is refused with 423 and a `detail` that starts
 *     "workspace suspended".
 *   - archived: every request is refused with 423 and "workspace archived".
 *
 * Without this the console would show a suspended workspace as usual until a button
 * failed, and an archived one as a page of failed panels. The banner states the status
 * and its reason once, above the screen (CLAUDE.md rule 16: a withheld figure shows its
 * reason).
 */

export const WORKSPACE_STATUS_HEADER = 'X-OverWatch-Workspace-Status'
/** What the hub answers a request it refuses for the workspace's status (423 Locked). */
export const WORKSPACE_STATUS_CODE = 423

export interface WorkspaceState {
  /** 'suspended' | 'archived', or a status this console does not know yet */
  status: string
  /** the hub's own sentence, when it refused the request */
  reason: string | null
}

/**
 * What one hub answer says about the workspace's status, or null when it says the
 * workspace is active (or says nothing). `detail` is the body's `detail` of a refusal.
 */
export function readWorkspaceState(httpStatus: number, header: string | null,
                                   detail: unknown): WorkspaceState | null {
  const named = (header ?? '').trim().toLowerCase()
  if (httpStatus === WORKSPACE_STATUS_CODE) {
    const reason = typeof detail === 'string' && detail ? detail : null
    const fromDetail = /^workspace (\w+)/.exec(reason ?? '')?.[1]?.toLowerCase()
    const status = named || fromDetail
    return status ? { status, reason } : null
  }
  return named && named !== 'active' ? { status: named, reason: null } : null
}

/** The banner's sentence, or null for an active workspace. */
export function workspaceStatusText(s: WorkspaceState | null | undefined): string | null {
  if (!s) return null
  if (s.status === 'suspended') {
    return 'This workspace is suspended. You can still read it. Changes, scans and ' +
      'deliveries are refused until a platform administrator restores it.'
  }
  if (s.status === 'archived') {
    return 'This workspace is archived. Nothing in it can be read or changed until a ' +
      'platform administrator restores it, so the screens below have nothing to show.'
  }
  return s.reason ?? `This workspace is ${s.status}, so the hub is refusing requests for it.`
}
