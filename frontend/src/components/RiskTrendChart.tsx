/**
 * The Overview's risk trend: failed checks at each severity, over time, as lines.
 *
 * All four severities are drawn by default; choosing one draws that line alone on its own
 * scale. The figures are what each scan stored (lib/riskTrend.ts says how accounts scanned
 * at different moments are added up). Severity keeps its reserved colours, and every line
 * is named by the labelled chip above it, which is also the control, so identity is never
 * colour alone. A table of the same points sits under the graph.
 */
import { useEffect, useMemo, useState } from 'react'
import { TrendingUp } from 'lucide-react'
import { DATA_MODE } from '../api/client'
import { Card } from './ui'
import { sevColor } from '../lib/format'
import {
  axisTicks, coverageNote, dayLabel, riskDelta, riskTrend, riskTrendWithheld,
  RISK_LABEL, RISK_RANGES, RISK_SEVS, type RiskHistory, type RiskSev,
} from '../lib/riskTrend'

const H = 260
const M = { top: 14, right: 18, bottom: 28, left: 44 }

/** The element's width, kept current. A callback ref: the graph mounts only once data is in. */
function useWidth(): [(el: HTMLDivElement | null) => void, number] {
  const [el, setEl] = useState<HTMLDivElement | null>(null)
  const [w, setW] = useState(0)
  useEffect(() => {
    if (!el) return
    setW(el.clientWidth)
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(() => setW(el.clientWidth))
    ro.observe(el)
    return () => ro.disconnect()
  }, [el])
  return [setEl, w]
}

const signed = (n: number) => (n > 0 ? `+${n.toLocaleString()}` : n.toLocaleString())

export function RiskTrendChart({ histories, loading, error, none }: {
  histories: RiskHistory[] | null; loading: boolean; error: string | null
  /** no account has a completed scan */
  none: boolean
}) {
  const [days, setDays] = useState<number | null>(30)
  const [only, setOnly] = useState<RiskSev | null>(null)
  const [hover, setHover] = useState<number | null>(null)
  const [ref, width] = useWidth()
  const [now] = useState(() => Math.floor(Date.now() / 1000))
  const t = useMemo(() => (histories ? riskTrend(histories, now, days) : null), [histories, now, days])
  const shown = only ? [only] : [...RISK_SEVS]
  const pts = t?.points ?? []
  const why = t ? riskTrendWithheld(t) : null
  const last = pts.length ? pts[pts.length - 1] : null

  // scales
  const innerW = Math.max(10, width - M.left - M.right), innerH = H - M.top - M.bottom
  const ticks = axisTicks(Math.max(0, ...pts.flatMap((p) => shown.map((s) => p.counts[s]))))
  const top = ticks[ticks.length - 1]
  const x0 = pts.length ? pts[0].day : 0, x1 = last ? last.day : 0
  const x = (day: number) => M.left + (x1 === x0 ? innerW / 2 : ((day - x0) / (x1 - x0)) * innerW)
  const y = (v: number) => M.top + innerH - (v / top) * innerH
  // a date under the axis for a handful of the points, evenly spread, the last always
  const labelEvery = Math.max(1, Math.ceil(pts.length / Math.max(2, Math.floor(innerW / 90))))
  const labelled = pts.map((_, i) => (pts.length - 1 - i) % labelEvery === 0)
  const sameYear = pts.length > 0 && new Date(x0 * 1000).getUTCFullYear() === new Date(x1 * 1000).getUTCFullYear()
  const hp = hover !== null && hover < pts.length ? pts[hover] : null

  function onMove(e: React.MouseEvent<SVGSVGElement>) {
    if (!pts.length) return
    const px = e.clientX - e.currentTarget.getBoundingClientRect().left
    let best = 0
    for (let i = 1; i < pts.length; i++) if (Math.abs(x(pts[i].day) - px) < Math.abs(x(pts[best].day) - px)) best = i
    setHover(best)
  }

  const chip = 'rounded-lg border px-2.5 py-1.5 text-xs font-semibold transition-colors inline-flex items-center gap-1.5'
  return (
    <Card className="flex flex-col" dataTour="overview-risk-trend">
      <div className="flex items-start justify-between gap-3 px-5 pt-4 pb-3 flex-wrap">
        <div className="min-w-0">
          <h2 className="text-[16px] font-bold text-ink flex items-center gap-1.5"><TrendingUp size={16} className="text-ink3" /> Risk trend</h2>
          <div className="text-[12px] text-ink3 mt-0.5">Failed checks at each severity, as the scans reported them over time</div>
        </div>
        <div className="flex items-center gap-1" role="group" aria-label="Time range">
          {RISK_RANGES.map((r) => (
            <button key={r.label} type="button" aria-pressed={days === r.days} onClick={() => { setDays(r.days); setHover(null) }}
              className={`rounded-lg px-2.5 py-1 text-xs font-semibold transition-colors ${days === r.days ? 'bg-accentdim text-accent' : 'text-ink3 hover:bg-panel2'}`}>
              {r.label}
            </button>
          ))}
        </div>
      </div>

      <div className="px-5 pb-5">
        {none ? <div className="text-sm text-ink3 py-2">No account has a completed scan, so there is no history to draw.</div>
          : DATA_MODE !== 'live' ? <div className="text-sm text-ink3 py-2">The sample data has no scan history for each severity, so no line is drawn. A flat line at zero would be wrong. A live hub draws this from its stored scans.</div>
            : loading ? <div className="text-sm text-ink3 py-2">Loading…</div>
              : error ? <div className="text-sm py-1" style={{ color: 'var(--crit)' }}><b>The scan history could not be read.</b> <span className="text-ink2">{error}</span></div>
                : t && (
                  <>
                    {/* the legend is the control: all four, or one */}
                    <div className="flex items-center gap-1.5 flex-wrap mb-3" role="group" aria-label="Severity shown">
                      <button type="button" aria-pressed={only === null} onClick={() => setOnly(null)}
                        className={`${chip} ${only === null ? 'border-accent bg-accentdim text-accent' : 'border-line text-ink2 hover:bg-panel2'}`}>
                        All severities
                      </button>
                      {RISK_SEVS.map((s) => {
                        const d = riskDelta(t, s)
                        return (
                          <button key={s} type="button" aria-pressed={only === s} onClick={() => setOnly(only === s ? null : s)}
                            title={only === s ? 'Show all four severities' : `Show only ${RISK_LABEL[s]}`}
                            className={`${chip} ${only === s ? 'border-accent bg-accentdim text-ink' : 'border-line text-ink2 hover:bg-panel2'} ${only && only !== s ? 'opacity-60' : ''}`}>
                            <span className="h-2.5 w-2.5 rounded-full shrink-0" style={{ background: sevColor(s) }} />
                            {RISK_LABEL[s]}
                            {last && <span className="tabular-nums font-bold text-ink">{last.counts[s].toLocaleString()}</span>}
                            {d !== null && d !== 0 && <span className="tabular-nums text-ink3 font-normal">{signed(d)}</span>}
                          </button>
                        )
                      })}
                    </div>

                    <div ref={ref} className="relative">
                      {why ? <div className="text-sm text-ink3 py-6">{why}{days !== null ? ' Try a longer range.' : ''}</div> : width > 0 && (
                        <>
                          <svg width={width} height={H} role="img" onMouseMove={onMove} onMouseLeave={() => setHover(null)}
                            aria-label={`Failed checks by severity over ${pts.length} scan day${pts.length === 1 ? '' : 's'}; the table below holds the same figures`}>
                            {ticks.map((v) => (
                              <g key={v}>
                                <line x1={M.left} x2={width - M.right} y1={y(v)} y2={y(v)} stroke="var(--line)" strokeWidth={1} strokeDasharray={v === 0 ? undefined : '3 4'} />
                                <text x={M.left - 8} y={y(v) + 4} textAnchor="end" fontSize={11} fill="var(--ink3)">{v.toLocaleString()}</text>
                              </g>
                            ))}
                            {pts.map((p, i) => labelled[i] && (
                              <text key={p.day} x={x(p.day)} y={H - 8} fontSize={11} fill="var(--ink3)"
                                textAnchor={pts.length === 1 ? 'middle' : i === 0 ? 'start' : i === pts.length - 1 ? 'end' : 'middle'}>
                                {dayLabel(p.day, !sameYear)}
                              </text>
                            ))}
                            {hp && <line x1={x(hp.day)} x2={x(hp.day)} y1={M.top} y2={M.top + innerH} stroke="var(--ink3)" strokeWidth={1} />}
                            {shown.map((s) => (
                              <g key={s}>
                                {pts.length > 1 && (
                                  <polyline fill="none" stroke={sevColor(s)} strokeWidth={2} strokeLinejoin="round" strokeLinecap="round"
                                    points={pts.map((p) => `${x(p.day)},${y(p.counts[s])}`).join(' ')} />
                                )}
                                {/* a marker for each measured day while they fit; always for the hovered one */}
                                {pts.map((p, i) => (pts.length <= 45 || i === hover) && (
                                  <circle key={p.day} cx={x(p.day)} cy={y(p.counts[s])} r={i === hover ? 5 : 4}
                                    fill={sevColor(s)} stroke="var(--panel)" strokeWidth={2} />
                                ))}
                              </g>
                            ))}
                          </svg>
                          {hp && (
                            <div className="absolute z-10 pointer-events-none rounded-xl border border-line bg-panel shadow-lg px-3 py-2 text-xs"
                              style={{ top: M.top, left: Math.min(Math.max(8, x(hp.day) + 12), Math.max(8, width - 200)), width: 188 }}>
                              <div className="font-bold text-ink mb-1">{dayLabel(hp.day)} <span className="font-normal text-ink3">UTC</span></div>
                              {shown.map((s) => (
                                <div key={s} className="flex items-center justify-between gap-3 py-0.5">
                                  <span className="flex items-center gap-1.5 text-ink2"><span className="h-2 w-2 rounded-full" style={{ background: sevColor(s) }} />{RISK_LABEL[s]}</span>
                                  <span className="font-bold tabular-nums text-ink">{hp.counts[s].toLocaleString()}</span>
                                </div>
                              ))}
                              <div className="text-ink3 mt-1 pt-1 border-t border-line">
                                {hp.accounts} of {t.accounts} account{t.accounts === 1 ? '' : 's'} counted · {hp.scans} scan{hp.scans === 1 ? '' : 's'} that day
                              </div>
                            </div>
                          )}
                        </>
                      )}
                    </div>

                    {!why && (
                      <>
                        <div className="text-[12px] text-ink3 mt-2">
                          Each point is a day (UTC) on which a scan completed: the sum of every account’s most recent scan by then. Nothing is drawn after the last scan.
                          {pts.length === 1 && ' Only one day has a scan in this range, so there is no line yet.'}
                        </div>
                        {coverageNote(t) && <div className="text-[12px] mt-1.5" style={{ color: 'var(--high)' }}>{coverageNote(t)}</div>}
                        {t.unread.length > 0 && <div className="text-[12px] mt-1.5" style={{ color: 'var(--high)' }}>Not counted: {t.unread.length} account{t.unread.length === 1 ? '' : 's'} whose history could not be read ({t.unread.map((u) => u.account).join(', ')}).</div>}
                        <details className="mt-2">
                          <summary className="text-xs font-semibold text-accent cursor-pointer select-none">Show as a table</summary>
                          <div className="overflow-auto max-h-72 mt-2 rounded-xl border border-line">
                            <table className="w-full text-xs">
                              <thead>
                                <tr className="text-left text-ink3 bg-panel2">
                                  <th className="px-3 py-1.5 font-semibold">Day (UTC)</th>
                                  {shown.map((s) => <th key={s} className="px-3 py-1.5 font-semibold text-right">{RISK_LABEL[s]}</th>)}
                                  <th className="px-3 py-1.5 font-semibold text-right">Accounts counted</th>
                                </tr>
                              </thead>
                              <tbody>
                                {pts.map((p) => (
                                  <tr key={p.day} className="border-t border-line">
                                    <td className="px-3 py-1.5 text-ink2">{dayLabel(p.day)}</td>
                                    {shown.map((s) => <td key={s} className="px-3 py-1.5 text-right tabular-nums text-ink">{p.counts[s].toLocaleString()}</td>)}
                                    <td className="px-3 py-1.5 text-right tabular-nums text-ink3">{p.accounts} of {t.accounts}</td>
                                  </tr>
                                ))}
                              </tbody>
                            </table>
                          </div>
                        </details>
                      </>
                    )}
                  </>
                )}
      </div>
    </Card>
  )
}
