/**
 * chunkLoad.ts — what happens when a screen's code cannot be fetched, or the screen throws.
 *
 * Every screen but the landing one is loaded on demand (App.tsx, lib/lazyRoute.ts).
 * That adds a failure the single bundle never had: the request for a screen's chunk can
 * fail. The two ways it does:
 *
 *   - the network dropped, or the hub was restarting, when the screen was opened;
 *   - the console was redeployed while this tab was open. Chunk file names carry a content
 *     hash, so the names this tab knows no longer exist and the hub answers 404 for them
 *     (cnapp_api._SPAStatics: a missing file under /assets is a 404, never index.html).
 *
 * React keeps a rejected lazy import for good, and with no error boundary the screen area
 * would stay blank. So a failed load is tagged here as a ChunkLoadError, the boundary shows
 * it with its reason, and offers a retry (a fresh import) and a reload (a fresh index.html,
 * which names the current chunks).
 *
 * The failure is identified by WHERE it was raised (the import itself), not by matching the
 * browser's error text, which differs per browser.
 */

/** A screen's code could not be fetched. `cause` is what the import rejected with. */
export class ChunkLoadError extends Error {
  readonly screen: string
  constructor(screen: string, cause: unknown) {
    super(`The code for the ${screen} screen could not be loaded: ${reasonOf(cause)}`, { cause })
    this.name = 'ChunkLoadError'
    this.screen = screen
  }
}

/** The text of whatever was thrown: an Error's message, or the value itself. */
export function reasonOf(e: unknown): string {
  const m = (e as { message?: unknown } | null | undefined)?.message
  const text = typeof m === 'string' && m.trim() ? m : String(e)
  return text.trim() || 'no reason was given'
}

/**
 * Run a screen's import and pick its component. A rejected import becomes a ChunkLoadError;
 * so does a module that loaded but does not export the component, which is a broken build
 * and must not render as an empty screen.
 */
export async function loadScreen<M, K extends keyof M>(
  screen: string, load: () => Promise<M>, pick: K,
): Promise<{ default: M[K] }> {
  let mod: M
  try {
    mod = await load()
  } catch (e) {
    throw new ChunkLoadError(screen, e)
  }
  const component = mod?.[pick]
  if (typeof component !== 'function' && typeof component !== 'object') {
    throw new ChunkLoadError(screen, new Error(`the module has no export named ${String(pick)}`))
  }
  if (component === null) throw new ChunkLoadError(screen, new Error(`the export ${String(pick)} is empty`))
  return { default: component }
}

export interface ScreenErrorView {
  /** 'load': the code did not arrive. 'render': the screen itself threw. */
  kind: 'load' | 'render'
  title: string
  /** what happened, with the reason */
  detail: string
  /** what the two buttons will do, so the choice is an informed one */
  hint: string
}

/**
 * What the boundary shows for an error. A screen that threw while rendering is not a load
 * failure and is not described as one: retrying fetches nothing new, so the text says the
 * screen stopped and gives its error.
 */
export function screenErrorView(error: unknown, screen: string): ScreenErrorView {
  if (error instanceof ChunkLoadError) {
    return {
      kind: 'load',
      title: `The ${screen} screen could not be loaded.`,
      detail: reasonOf(error.cause),
      hint: 'The network may have dropped, or the console may have been updated since this page was opened. '
        + 'Try again fetches the screen once more. Reload the console fetches the current version; an unsaved form on this page is lost.',
    }
  }
  return {
    kind: 'render',
    title: `The ${screen} screen stopped with an error.`,
    detail: reasonOf(error),
    hint: 'Nothing on this screen is shown, because it did not finish drawing. This is not an empty result. '
      + 'Try again draws it once more; the other screens are not affected.',
  }
}
