/**
 * lazyRoute and its boundary, rendered. There is no DOM in this suite, so the screens are
 * rendered with react-dom's server renderers: enough to prove that a lazy screen shows the
 * console's loader while its code is fetched, renders once it arrives, raises a
 * ChunkLoadError when it does not, and that the boundary draws that error with a retry.
 */
import { createElement, type ReactElement } from 'react'
import { renderToStaticMarkup, renderToString } from 'react-dom/server'
import { prerender } from 'react-dom/static'
import { describe, expect, it } from 'vitest'
import { lazyRoute } from './lazyRoute'
import { ChunkLoadError } from './chunkLoad'
import { ScreenBoundary } from '../components/ScreenBoundary'

const Hello = ({ who = 'world' }: { who?: string }) => createElement('h1', null, `hello ${who}`)

async function settled(el: ReactElement): Promise<{ html: string; errors: unknown[] }> {
  const errors: unknown[] = []
  const { prelude } = await prerender(el, { onError: (e) => { errors.push(e) } })
  return { html: await new Response(prelude).text(), errors }
}

describe('lazyRoute', () => {
  it('shows the console’s loader, naming the screen, while the code is being fetched', () => {
    const Screen = lazyRoute('Findings', () => new Promise<{ Hello: typeof Hello }>(() => {}), 'Hello')
    const html = renderToString(createElement(Screen))
    expect(html).toContain('Loading Findings…')
    expect(html).toContain('animate-spin')       // components/ui Loader
    expect(html).not.toContain('hello')
  })

  it('renders the screen, with its props, once the code has arrived', async () => {
    const Screen = lazyRoute('Findings', async () => ({ Hello }), 'Hello')
    const { html, errors } = await settled(createElement(Screen, { who: 'console' }))
    expect(html).toContain('hello console')
    expect(html).not.toContain('Loading Findings…')
    expect(errors).toEqual([])
  })

  it('picks a default export too', async () => {
    const Screen = lazyRoute('Roles & Access', async () => ({ default: Hello }), 'default')
    expect((await settled(createElement(Screen))).html).toContain('hello world')
  })

  it('a failed fetch raises a ChunkLoadError for that screen, not a blank render', async () => {
    const Screen = lazyRoute('Graph Explorer', () => Promise.reject<{ Hello: typeof Hello }>(new Error('HTTP 404')), 'Hello')
    const { html, errors } = await settled(createElement(Screen))
    expect(errors).toHaveLength(1)
    expect(errors[0]).toBeInstanceOf(ChunkLoadError)
    expect((errors[0] as ChunkLoadError).screen).toBe('Graph Explorer')
    expect(html).not.toContain('hello')
  })
})

describe('ScreenBoundary', () => {
  const failed = (error: unknown, onRetry = () => {}) => {
    const b = new ScreenBoundary({ screen: 'Findings', onRetry, children: createElement(Hello) })
    b.state = { ...b.state, ...ScreenBoundary.getDerivedStateFromError(error) }
    return b
  }

  it('draws its children when nothing failed', () => {
    const b = new ScreenBoundary({ screen: 'Findings', onRetry: () => {}, children: createElement(Hello) })
    expect(renderToStaticMarkup(b.render() as ReactElement)).toBe('<h1>hello world</h1>')
  })

  it('a failed load is an alert with the reason, a retry and a reload', () => {
    const html = renderToStaticMarkup(failed(new ChunkLoadError('Findings', new Error('HTTP 404'))).render() as ReactElement)
    expect(html).toContain('role="alert"')
    expect(html).toContain('The Findings screen could not be loaded.')
    expect(html).toContain('HTTP 404')
    expect(html).toContain('Try again')
    expect(html).toContain('Reload the console')
    expect(html).not.toContain('hello')
  })

  it('a screen that threw is shown as stopped, with a retry and no reload', () => {
    const html = renderToStaticMarkup(failed(new TypeError('x is undefined')).render() as ReactElement)
    expect(html).toContain('The Findings screen stopped with an error.')
    expect(html).toContain('x is undefined')
    expect(html).toContain('Try again')
    expect(html).not.toContain('Reload the console')
  })

  it('an undefined thrown value still counts as a failure', () => {
    expect(ScreenBoundary.getDerivedStateFromError(undefined)).toEqual({ error: undefined, failed: true })
  })

  it('retry tells the caller to drop the rejected import, then clears the error', () => {
    let retried = 0
    const b = failed(new ChunkLoadError('Findings', new Error('offline')), () => { retried += 1 })
    b.setState = ((s: object) => { b.state = { ...b.state, ...s } }) as typeof b.setState
    b.retry()
    expect(retried).toBe(1)
    expect(b.state).toEqual({ error: null, failed: false })
    expect(renderToStaticMarkup(b.render() as ReactElement)).toBe('<h1>hello world</h1>')
  })
})
