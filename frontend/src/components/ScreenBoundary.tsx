import { Component, type ErrorInfo, type ReactNode } from 'react'
import { RefreshCw, RotateCcw, TriangleAlert } from 'lucide-react'
import { screenErrorView } from '../lib/chunkLoad'

/**
 * The error boundary around one screen (lib/lazyRoute.ts puts one around every screen that
 * is loaded on demand).
 *
 * Without it a screen whose code failed to load, or that threw while drawing, left the
 * content area blank under a working sidebar: a blank area reads as an empty result. The
 * boundary shows what happened and its reason, in the console's own error style, with a
 * retry. The shell around it (sidebar, top bar) keeps working, so the user can also leave.
 *
 * `onRetry` is called before the boundary clears itself, so the caller can drop the
 * rejected import: React keeps a failed lazy component failed for good.
 */
export class ScreenBoundary extends Component<
  { screen: string; onRetry: () => void; children?: ReactNode },
  { error: unknown; failed: boolean }
> {
  state = { error: null as unknown, failed: false }

  static getDerivedStateFromError(error: unknown) {
    return { error, failed: true }
  }

  componentDidCatch(error: unknown, info: ErrorInfo) {
    // the browser console only: the hub has no client-error route, and nothing is sent anywhere
    console.error(`[console] the ${this.props.screen} screen failed`, error, info.componentStack)
  }

  retry = () => {
    this.props.onRetry()
    this.setState({ error: null, failed: false })
  }

  render() {
    if (!this.state.failed) return this.props.children
    const view = screenErrorView(this.state.error, this.props.screen)
    return (
      <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
        <div role="alert" className="rounded-xl border border-line px-4 py-3 text-sm flex items-start gap-2.5"
          style={{ background: 'var(--critbg)', color: 'var(--crit)' }}>
          <TriangleAlert size={16} className="mt-0.5 shrink-0" />
          <div className="min-w-0 flex-1">
            <div><b>{view.title}</b> <span className="break-words">{view.detail}</span></div>
            <p className="text-ink2 text-xs mt-1.5 leading-relaxed">{view.hint}</p>
            <div className="flex items-center gap-2 mt-3 flex-wrap">
              <button onClick={this.retry}
                className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-panel px-3 py-1.5 text-xs font-semibold text-ink hover:bg-panel2">
                <RotateCcw size={13} /> Try again
              </button>
              {view.kind === 'load' && (
                <button onClick={() => window.location.reload()}
                  className="inline-flex items-center gap-1.5 rounded-lg border border-line bg-panel px-3 py-1.5 text-xs font-semibold text-ink hover:bg-panel2">
                  <RefreshCw size={13} /> Reload the console
                </button>
              )}
            </div>
          </div>
        </div>
      </div>
    )
  }
}
