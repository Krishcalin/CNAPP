/**
 * The Compliance screen's heatmap: accounts down, frameworks across, a cell per pair
 * coloured by pass rate on the same scale the framework cards use. A framework in which
 * nothing could be evaluated is hatched, never coloured as a score, and a framework an
 * account has no scorecard for is left empty; both are named in the legend.
 *
 * Every cell and every column heading opens that framework's page (for a single account's
 * row, in that account).
 */
import { useState } from 'react'
import { Link } from 'react-router'
import { Card } from './ui'
import { scoreColor } from '../lib/format'
import { ALL, cellText, type HeatCell, type Heatmap } from '../lib/complianceHeatmap'

const CELL = 26
const HATCH = 'repeating-linear-gradient(135deg, var(--line) 0 3px, transparent 3px 6px)'
const SCALE: [string, number][] = [['Below 40%', 0], ['40–59%', 40], ['60–79%', 60], ['80% and above', 80]]

function cellStyle(c: HeatCell): React.CSSProperties {
  if (c.state === 'scored') return { background: scoreColor(c.rate ?? 0) }
  if (c.state === 'unassessed') return { backgroundImage: HATCH, border: '1px solid var(--line)' }
  return { border: '1px dashed var(--line)' }
}

function hrefFor(framework: string, rowId: string): string {
  const base = `/compliance/framework/${encodeURIComponent(framework)}`
  return rowId === ALL ? base : `${base}?scope=${encodeURIComponent(rowId)}`
}

export function ComplianceHeatmap({ map, singleScope }: {
  map: Heatmap
  /** the scope a single-account view is already in; its links stay in it */
  singleScope: string | null
}) {
  // the cell under the pointer or focus, read out in words beside the legend
  const [at, setAt] = useState<{ row: string; col: string; text: string } | null>(null)
  const nNative = map.columns.filter((c) => c.native).length
  const href = (fw: string, rowId: string) => hrefFor(fw, singleScope ?? rowId)

  if (map.columns.length === 0 || map.rows.length === 0) {
    return <Card className="p-4 mb-6 text-sm text-ink3">No framework scorecard in this scope, so there is no heatmap to draw.</Card>
  }

  return (
    <Card className="p-4 mb-6" dataTour="compliance-heatmap">
      <div className="flex items-baseline justify-between gap-3 flex-wrap mb-3">
        <div className="text-xs font-bold uppercase tracking-wide text-ink3">Compliance heatmap</div>
        <div className="text-[12px] text-ink3">
          {map.rows.length > 1 ? 'Accounts down, frameworks across' : 'One cell per framework'} · pass rate of the controls that could be assessed · lowest pass rate on the left
        </div>
      </div>

      <div className="overflow-x-auto">
        <table className="border-separate" style={{ borderSpacing: 2 }}>
          <thead>
            <tr>
              <th />
              {nNative > 0 && <th colSpan={nNative} className="text-left text-[11px] font-semibold text-ink3 pb-1 whitespace-nowrap">Directly tested</th>}
              {map.columns.length > nNative && <th colSpan={map.columns.length - nNative} className="text-left text-[11px] font-semibold text-ink3 pb-1 pl-2 whitespace-nowrap">Crosswalk-derived via NIST 800-53</th>}
            </tr>
            <tr>
              <th />
              {map.columns.map((c, i) => (
                <th key={c.id} className="align-bottom font-normal p-0" style={{ paddingLeft: i === nNative && nNative > 0 ? 8 : 0 }}>
                  <Link to={href(c.id, ALL)} title={c.name}
                    className="block text-[11px] font-semibold text-ink2 hover:text-accent overflow-hidden text-ellipsis whitespace-nowrap"
                    style={{ writingMode: 'vertical-rl', transform: 'rotate(180deg)', width: CELL, maxHeight: 150, lineHeight: `${CELL}px` }}>
                    {c.id}
                  </Link>
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {map.rows.map((r) => (
              <tr key={r.id}>
                <th scope="row" className={`text-left pr-3 whitespace-nowrap text-xs ${r.id === ALL ? 'font-bold text-ink' : 'font-mono font-semibold text-ink2'}`}>{r.label}</th>
                {r.cells.map((cell, i) => {
                  const col = map.columns[i]
                  const text = `${col.name} · ${r.label}: ${cellText(cell)}`
                  const on = at?.row === r.id && at.col === col.id
                  const box = (
                    <span className="block rounded-[5px]" style={{
                      width: CELL, height: CELL, ...cellStyle(cell),
                      outline: on ? '2px solid var(--ink)' : undefined, outlineOffset: 1,
                    }} />
                  )
                  return (
                    <td key={col.id} className="p-0" style={{ paddingLeft: i === nNative && nNative > 0 ? 8 : 0 }}
                      onMouseEnter={() => setAt({ row: r.id, col: col.id, text })} onMouseLeave={() => setAt(null)}>
                      {cell.state === 'none'
                        ? <span title={text} aria-label={text} role="img">{box}</span>
                        : <Link to={href(col.id, r.id)} title={text} aria-label={text}
                            onFocus={() => setAt({ row: r.id, col: col.id, text })} onBlur={() => setAt(null)}
                            className="block rounded-[5px] focus:outline-none">{box}</Link>}
                    </td>
                  )
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 mt-3 text-[12px] text-ink3">
        {SCALE.map(([label, v]) => (
          <span key={label} className="inline-flex items-center gap-1.5">
            <i className="inline-block h-3 w-3 rounded-[3px]" style={{ background: scoreColor(v) }} />{label}
          </span>
        ))}
        <span className="inline-flex items-center gap-1.5">
          <i className="inline-block h-3 w-3 rounded-[3px]" style={{ backgroundImage: HATCH, border: '1px solid var(--line)' }} />Not evaluated (no control could be assessed)
        </span>
        <span className="inline-flex items-center gap-1.5">
          <i className="inline-block h-3 w-3 rounded-[3px]" style={{ border: '1px dashed var(--line)' }} />No scorecard
        </span>
      </div>
      <div className="mt-2 text-xs min-h-[1.25rem]" style={{ color: at ? 'var(--ink)' : 'var(--ink3)' }} aria-live="polite">
        {at ? at.text : 'Point at a cell to read its value. Select a cell to open that framework.'}
      </div>
    </Card>
  )
}
