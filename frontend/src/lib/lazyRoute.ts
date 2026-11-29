/**
 * lazyRoute — a screen whose code is fetched when it is first opened.
 *
 * The console built to one 1.8 MB script for 64 routes, so opening the Overview downloaded
 * and parsed the Graph Explorer, the registries editor and every other screen. A route
 * declared with `lazyRoute` is its own chunk; the shell, the navigation and the landing
 * screen stay in the entry script (App.tsx).
 *
 * What the returned component adds around the screen:
 *
 *   - a Suspense fallback that is the console's own loader, so a screen being fetched looks
 *     like a screen fetching its data, inside the shell;
 *   - an error boundary (components/ScreenBoundary) that shows a failed fetch with its
 *     reason and a retry, never a blank area. A retry makes a NEW lazy component, because
 *     React keeps a rejected one rejected.
 *
 * No JSX here on purpose: this file exports a factory, not a component, and stays a `.ts`
 * module like the rest of lib/.
 */
import { createElement, lazy, Suspense, useState, type ComponentType, type LazyExoticComponent } from 'react'
import { Loader } from '../components/ui'
import { ScreenBoundary } from '../components/ScreenBoundary'
import { loadScreen } from './chunkLoad'

// eslint-disable-next-line @typescript-eslint/no-explicit-any -- a screen with any props
type AnyComponent = ComponentType<any>

/**
 * `lazyRoute('Findings', () => import('../routes/Findings'), 'Findings')`
 *
 * `screen` is the name the user sees if the load fails. `pick` is the module's export; it
 * is typed against the module, so a renamed export fails the build, not the screen.
 */
export function lazyRoute<M extends Record<K, AnyComponent>, K extends keyof M & string>(
  screen: string, load: () => Promise<M>, pick: K,
): M[K] {
  const make = (): LazyExoticComponent<AnyComponent> => lazy(() => loadScreen(screen, load, pick))
  let Screen = make()

  function LazyScreen(props: Record<string, unknown>) {
    // bumped by a retry: it remounts the boundary's subtree on the fresh lazy component
    const [attempt, setAttempt] = useState(0)
    return createElement(
      ScreenBoundary,
      { screen, onRetry: () => { Screen = make(); setAttempt((n) => n + 1) } },
      createElement(
        Suspense,
        { key: attempt, fallback: createElement(Loader, { label: `Loading ${screen}…` }) },
        createElement(Screen, props),
      ),
    )
  }
  LazyScreen.displayName = `Lazy(${screen})`
  return LazyScreen as unknown as M[K]
}
