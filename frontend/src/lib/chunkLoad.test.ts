/**
 * Route code-splitting: a failed chunk load is an error with a reason and a retry, never a
 * blank screen; and the route table still names a real screen for every lazy route.
 */
import fs from 'node:fs'
import path from 'node:path'
import { describe, expect, it } from 'vitest'
import { ChunkLoadError, loadScreen, reasonOf, screenErrorView } from './chunkLoad'

describe('loadScreen', () => {
  const Screen = () => null

  it('hands React the picked export as the default', async () => {
    await expect(loadScreen('Findings', async () => ({ Findings: Screen, other: 1 }), 'Findings'))
      .resolves.toEqual({ default: Screen })
  })

  it('a rejected import is a ChunkLoadError that names the screen and keeps the reason', async () => {
    const boom = new TypeError('Failed to fetch dynamically imported module: /assets/Findings-abc.js')
    const err = await loadScreen('Findings', () => Promise.reject(boom), 'Findings' as never).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ChunkLoadError)
    expect((err as ChunkLoadError).screen).toBe('Findings')
    expect((err as ChunkLoadError).cause).toBe(boom)
    expect((err as ChunkLoadError).message).toMatch(/Findings screen could not be loaded: Failed to fetch/)
  })

  it('a module without the export is a load failure too, not an empty screen', async () => {
    const err = await loadScreen('Findings', async () => ({} as { Findings?: unknown }), 'Findings').catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ChunkLoadError)
    expect(reasonOf((err as ChunkLoadError).cause)).toBe('the module has no export named Findings')
  })

  it('a second call runs the import again, so a retry is a fresh request', async () => {
    let calls = 0
    const load = () => (++calls === 1 ? Promise.reject(new Error('offline')) : Promise.resolve({ S: Screen }))
    await expect(loadScreen('S', load, 'S' as never)).rejects.toBeInstanceOf(ChunkLoadError)
    await expect(loadScreen('S', load, 'S')).resolves.toEqual({ default: Screen })
    expect(calls).toBe(2)
  })
})

describe('screenErrorView', () => {
  it('a failed load says the screen could not be loaded, with the reason, and offers a reload', () => {
    const v = screenErrorView(new ChunkLoadError('Graph Explorer', new Error('HTTP 404')), 'Graph Explorer')
    expect(v.kind).toBe('load')
    expect(v.title).toBe('The Graph Explorer screen could not be loaded.')
    expect(v.detail).toBe('HTTP 404')
    expect(v.hint).toMatch(/may have been updated since this page was opened/)
    expect(v.hint).toMatch(/Reload the console/)
  })

  it('a screen that threw while drawing is not called a load failure, and not an empty result', () => {
    const v = screenErrorView(new TypeError('x is undefined'), 'Findings')
    expect(v.kind).toBe('render')
    expect(v.title).toBe('The Findings screen stopped with an error.')
    expect(v.detail).toBe('x is undefined')
    expect(v.hint).toMatch(/not an empty result/)
  })

  it('always has a reason to show, whatever was thrown', () => {
    expect(reasonOf('plain string')).toBe('plain string')
    expect(reasonOf(new Error(''))).toBe('Error')
    expect(reasonOf(undefined)).toBe('undefined')
    expect(reasonOf({ message: '  ' })).toBe('[object Object]')
  })
})

// ── the route table (App.tsx) ───────────────────────────────────────────────
const SRC = path.resolve(__dirname, '..')
const app = fs.readFileSync(path.join(SRC, 'App.tsx'), 'utf8').replace(/\r\n/g, '\n')
/** lazyRoute('Name', () => import('./routes/File'), 'Export') */
const LAZY = [...app.matchAll(/const (\w+) = lazyRoute\(\s*'([^']+)',\s*\(\) => import\('\.\/routes\/(\w+)'\),\s*'(\w+)'\)/g)]
  .map((m) => ({ local: m[1], screen: m[2], file: m[3], pick: m[4] }))
/** import … from './routes/File' (a static import: the screen is in the entry script) */
const EAGER = [...app.matchAll(/^import [^\n]* from '\.\/routes\/(\w+)'/gm)].map((m) => m[1])

describe('the route table', () => {
  it('keeps only the landing screen, the sign-in screen and the not-found screen in the entry script', () => {
    expect(EAGER.sort()).toEqual(['Login', 'Overview', 'Placeholder'])
  })

  it('keeps the shell and the navigation in the entry script', () => {
    expect(app).toMatch(/^import \{ AppShell \} from '\.\/components\/AppShell'/m)
    expect(app).toMatch(/^import AuthGate from '\.\/components\/AuthGate'/m)
    // the sidebar is the shell's own static import
    expect(fs.readFileSync(path.join(SRC, 'components', 'AppShell.tsx'), 'utf8')).toMatch(/import \{ Sidebar \} from '\.\/Sidebar'/)
  })

  it('loads every other screen on demand', () => {
    expect(LAZY.length).toBeGreaterThanOrEqual(55)
    // no dynamic import in App.tsx goes around lazyRoute, and so around its boundary
    expect([...app.matchAll(/import\('/g)].length).toBe(LAZY.length)
    expect(app).not.toMatch(/\blazy\(/)
  })

  it('every lazy route is used by a <Route>, and every routed screen is declared', () => {
    const used = new Set([...app.matchAll(/<(\w+)[\s/>]/g)].map((m) => m[1]))
    for (const r of LAZY) expect(used.has(r.local), `${r.local} is declared but routed nowhere`).toBe(true)
  })

  it('every lazy route names a file that exports that screen', () => {
    for (const r of LAZY) {
      const file = path.join(SRC, 'routes', `${r.file}.tsx`)
      expect(fs.existsSync(file), `${r.file}.tsx`).toBe(true)
      const src = fs.readFileSync(file, 'utf8')
      const named = new RegExp(`export (?:async )?function ${r.pick}\\b|export const ${r.pick}\\b`)
      expect(r.pick === 'default' ? /export default / : named, `${r.file} exports ${r.pick}`).toSatisfy((re: RegExp) => re.test(src))
    }
  })

  it('each screen file is imported once: two lazy routes from one file share its chunk', () => {
    const perFile = new Map<string, string[]>()
    for (const r of LAZY) perFile.set(r.file, [...(perFile.get(r.file) ?? []), r.pick])
    for (const [file, picks] of perFile) expect(new Set(picks).size, file).toBe(picks.length)
  })

  it('still declares the routes it had before the split', () => {
    // 64 <Route> elements: 62 literal paths, the shell's layout route, and the dashboards' computed one
    expect([...app.matchAll(/<Route /g)].length).toBeGreaterThanOrEqual(64)
    const paths = [...app.matchAll(/path="([^"]+)"/g)].map((m) => m[1])
    expect(paths.length).toBeGreaterThanOrEqual(62)
    expect(new Set(paths).size).toBe(paths.length)
    expect(app).toMatch(/path=\{`\/\$\{d\.slug\}`\}/)
  })
})
