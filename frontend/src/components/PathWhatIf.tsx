/**
 * Test a fix: pick a hop or a choke point of the path, and the hub says which ranked paths
 * that change would sever, which survive, and whether each target can still be reached.
 *
 * The hub does the work on a copy of the scan's stored graph with the scan's own path search
 * (engine/cnapp_whatif). Nothing is changed anywhere. A severed path is good news here, so
 * "cut off" is the one place on the path detail that uses the pass colour.
 */
import { useState } from 'react'
import { FlaskConical, Scissors, CircleAlert, CheckCircle2 } from 'lucide-react'
import { api } from '../api/client'
import { Card } from './ui'
import { PathChain } from './paths'
import { shortLabel } from '../lib/nodes'
import { cap } from '../lib/cap'
import { candidates, terminalText, type Candidate } from '../lib/whatIf'
import type { AttackPath, ChokePoint, WhatIfResult } from '../api/types'

const LIST = 6

function PathList({ title, paths, tone }: { title: string; paths: WhatIfResult['severed']; tone: string }) {
  if (paths.length === 0) return null
  const shown = cap(paths, LIST)
  return (
    <div>
      <div className="text-[12px] font-bold uppercase tracking-wide mb-1.5" style={{ color: tone }}>{title} · {paths.length}</div>
      <div className="flex flex-col gap-1.5">
        {shown.shown.map((p) => (
          <div key={p.nodes.join('>')} className="rounded-lg border border-line px-3 py-2">
            <PathChain nodes={p.nodes} terminalKind={p.terminal_kind ?? ''} />
          </div>
        ))}
      </div>
      {shown.note && <div className="text-[12px] text-ink3 mt-1">{shown.note}</div>}
    </div>
  )
}

/** `account` is the AWS account the path belongs to; `scope` any other cloud's scope. */
export function PathWhatIf({ path, chokes, account, scope = null }: { path: AttackPath; chokes: ChokePoint[]; account: string | null; scope?: string | null }) {
  const [picked, setPicked] = useState<Candidate | null>(null)
  const [result, setResult] = useState<WhatIfResult | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const options = candidates(path, chokes)

  function run(c: Candidate) {
    if (!account && !scope) return
    setPicked(c); setBusy(true); setError(null); setResult(null)
    ;(account ? api.pathWhatIf(account, [c.change]) : api.scopePathWhatIf(scope as string, [c.change]))
      .then(setResult)
      .catch((e: unknown) => setError((e as Error)?.message ?? String(e)))
      .finally(() => setBusy(false))
  }

  return (
    <Card dataTour="path-whatif" className="p-5">
      <div className="text-sm font-bold text-ink mb-1 flex items-center gap-1.5"><FlaskConical size={15} className="text-ink3" /> Test a fix</div>
      <p className="text-[12px] text-ink3 mb-3">Pick a hop or a choke point. The hub removes it from a copy of this scan’s graph, runs the path search again, and reports what that severs. Nothing is changed in your cloud or in the stored scan.</p>
      {!account && !scope ? (
        <div className="text-sm text-ink3">This path names no account or scope, so there is no stored graph to test a fix on.</div>
      ) : options.length === 0 ? (
        <div className="text-sm text-ink3">This path records no hop kind, so there is no hop to name to the hub.</div>
      ) : (
        <>
          <div className="flex flex-col gap-1.5">
            {options.map((c) => (
              <button key={c.key} type="button" onClick={() => run(c)} disabled={busy} aria-pressed={picked?.key === c.key}
                className={`text-left rounded-lg border px-3 py-2 transition-colors ${picked?.key === c.key ? 'border-accent bg-accentdim' : 'border-line hover:bg-panel2'}`}>
                <div className="text-sm font-semibold text-ink flex items-center gap-1.5"><Scissors size={12} className="text-ink3 shrink-0" /><span className="break-all">{c.label}</span></div>
                <div className="font-mono text-[12px] text-ink3 ml-[18px]">{c.detail}</div>
              </button>
            ))}
          </div>

          {busy && <div className="text-sm text-ink3 mt-3">Running the path search on the changed graph…</div>}
          {error && <div className="text-sm mt-3" style={{ color: 'var(--crit)' }}><b>The change could not be simulated.</b> <span className="text-ink2">{error}</span></div>}

          {result && (
            <div className="mt-4 flex flex-col gap-3">
              <div className="rounded-lg px-3 py-2.5" style={{ background: 'var(--panel2)' }}>
                <div className="text-[12px] text-ink3 mb-0.5">If you {result.changes.map((c) => c.description).join(', and ')}:</div>
                <div className="text-sm font-bold text-ink">{result.verdict}</div>
              </div>

              {result.terminals.length > 0 && (
                <div>
                  <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1.5">Targets</div>
                  <div className="flex flex-col gap-1">
                    {result.terminals.map((t) => {
                      const tt = terminalText(t)
                      return (
                        <div key={t.terminal} className="text-sm flex items-start gap-1.5" style={{ color: tt.cut ? 'var(--low)' : 'var(--ink2)' }}>
                          {tt.cut ? <CheckCircle2 size={14} className="shrink-0 mt-0.5" /> : <CircleAlert size={14} className="shrink-0 mt-0.5 text-ink3" />}
                          <span><b className="font-mono text-[12px]">{shortLabel(t.terminal)}</b> · {tt.text}</span>
                        </div>
                      )
                    })}
                  </div>
                </div>
              )}

              <PathList title="Severed" paths={result.severed} tone="var(--low)" />
              <PathList title="Still open" paths={result.surviving} tone="var(--high)" />
              <PathList title="Shown only after the change" paths={result.surfaced} tone="var(--high)" />

              {result.baseline.note && <div className="text-[12px]" style={{ color: 'var(--high)' }}>{result.baseline.note}</div>}
              <ul className="text-[12px] text-ink3 list-disc pl-4 flex flex-col gap-0.5">
                {result.caveats.map((c) => <li key={c}>{c}</li>)}
              </ul>
            </div>
          )}
        </>
      )}
    </Card>
  )
}
