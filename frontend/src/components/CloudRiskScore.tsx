/**
 * The CloudRisk Score on the organization Overview: one number for the estate's risk, the
 * factors that carry it, the counts behind them, and the accounts ranked by their own score.
 *
 * The number is the hub's (GET /org/cloudrisk): the composite model of docs/RISK_MODEL.md,
 * the one the application scorecards are graded with, over the whole estate. Risk runs 0 to
 * 100 and higher is worse, so the gauge fills as risk rises. This panel draws what the hub
 * sent and nothing else: a refused score is "not scored" with the hub's reason, a factor
 * with no data is "not measured" with its reason, and what the score leaves out is listed
 * under it.
 */
import type { ReactNode } from 'react'
import { Link } from 'react-router'
import { ArrowRight, CircleAlert, Gauge, Layers, ShieldAlert } from 'lucide-react'
import { api } from '../api/client'
import { useFetch } from '../lib/useFetch'
import { useScope } from '../state/scope'
import { Card } from './ui'
import { gradeColor } from '../lib/format'
import { cap, serverCapNote } from '../lib/cap'
import {
  bandOf, bandSpans, bandText, coverageNotes, factorFill, gaugeArc, gaugePoint, rankFactors,
  signals, worstBandLine,
} from '../lib/cloudRisk'
import type { CloudRisk, CloudRiskAccount, CloudRiskFactor } from '../api/types'

const ACCOUNT_ROWS = 5

// ── the gauge ────────────────────────────────────────────────────────────────
const W = 260, H = 150, CX = 130, CY = 132, R = 100, STROKE = 16

/** A half-circle meter: the model's bands as the track, filled up to the risk. The band
 *  letters and the number are text; colour only repeats what they say. */
function RiskGauge({ c }: { c: CloudRisk }) {
  const risk = c.score.risk
  const band = c.band_withheld ? null : bandOf(risk, c.bands)
  const tone = band ? gradeColor(band.grade) : 'var(--ink3)'
  const spans = bandSpans(c.bands)
  const label = risk == null ? 'CloudRisk Score: not scored'
    : `CloudRisk Score ${risk} of 100, higher is worse${band ? `, band ${band.grade}` : ''}`
  return (
    <div className="relative mx-auto" style={{ width: W, maxWidth: '100%' }}>
      <svg viewBox={`0 0 ${W} ${H}`} width="100%" role="img" aria-label={label}>
        {/* the track, one segment per band, with a gap of the surface between them */}
        {spans.map((s, i) => (
          <path key={s.grade} fill="none" stroke="var(--line)" strokeWidth={STROKE}
            d={gaugeArc(s.from + (i ? 0.6 : 0), s.to - (i < spans.length - 1 ? 0.6 : 0), CX, CY, R)} />
        ))}
        {risk != null && risk > 0 && (
          <path fill="none" stroke={tone} strokeWidth={STROKE} strokeLinecap="butt" d={gaugeArc(0, risk, CX, CY, R)} />
        )}
        {spans.map((s) => {
          const p = gaugePoint((s.from + s.to) / 2, CX, CY, R + STROKE / 2 + 9)
          return <text key={s.grade} x={p.x} y={p.y} textAnchor="middle" dominantBaseline="middle" fontSize="11" fontWeight="700" fill="var(--ink3)">{s.grade}</text>
        })}
        <text x={CX - R} y={CY + 14} textAnchor="middle" fontSize="11" fill="var(--ink3)">0</text>
        <text x={CX + R} y={CY + 14} textAnchor="middle" fontSize="11" fill="var(--ink3)">100</text>
      </svg>
      <div className="absolute inset-x-0 flex flex-col items-center text-center" style={{ bottom: 14 }}>
        {risk == null ? (
          <div className="text-lg font-bold text-ink3">Not scored</div>
        ) : (
          <>
            <div className="text-5xl font-extrabold tabular-nums leading-none text-ink">{risk}</div>
            <div className="text-[12px] text-ink3 mt-1">of 100 · higher is worse</div>
          </>
        )}
      </div>
    </div>
  )
}

// ── the parts beside it ──────────────────────────────────────────────────────
function SideCard({ icon, title, children }: { icon: ReactNode; title: string; children: ReactNode }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-3.5 py-3">
      <div className="text-sm font-bold text-ink flex items-center gap-1.5">{icon}{title}</div>
      <div className="text-xs text-ink2 mt-1 leading-relaxed">{children}</div>
    </div>
  )
}

function FactorRow({ f }: { f: CloudRiskFactor }) {
  if (!f.available) {
    return (
      <div className="py-2">
        <div className="flex items-center justify-between gap-3">
          <span className="text-sm font-semibold text-ink2">{f.label}</span>
          <span className="text-xs font-semibold text-ink3 shrink-0">not measured</span>
        </div>
        <div className="text-[12px] text-ink3 mt-0.5 leading-snug">{f.reason}</div>
      </div>
    )
  }
  return (
    <div className="py-2" title={f.inputs}>
      <div className="flex items-center justify-between gap-3">
        <span className="text-sm font-semibold text-ink">{f.label}</span>
        <span className="text-xs text-ink2 shrink-0 tabular-nums"><b className="text-ink">{f.points}</b> of {f.weight_used_pct} points</span>
      </div>
      {/* a meter: how much of the points this factor could carry it does carry */}
      <div className="h-2 rounded-r mt-1" style={{ background: 'var(--line2)' }}>
        <div className="h-full rounded-r" style={{ width: `${factorFill(f)}%`, background: 'var(--accent)' }} />
      </div>
      <div className="text-[12px] text-ink3 mt-1 leading-snug">{f.basis}</div>
    </div>
  )
}

function AccountRow({ a, onOpen }: { a: CloudRiskAccount; onOpen: () => void }) {
  const tone = a.risk == null ? 'var(--ink3)' : gradeColor(a.grade)
  return (
    <button onClick={onOpen} className="w-full text-left grid items-center gap-x-3 px-2 py-2 rounded-lg hover:bg-panel2 transition-colors"
      style={{ gridTemplateColumns: 'minmax(8rem, 1fr) minmax(0, 1.4fr) auto' }}>
      <span className="font-mono text-sm font-bold text-ink truncate">{a.account}</span>
      <span className="text-[12px] text-ink3 truncate">
        {a.risk == null ? a.reason : a.top_factor ? `Mostly ${a.top_factor.label.toLowerCase()}` : ''}
      </span>
      {a.risk == null
        ? <span className="text-xs font-semibold text-ink3">not scored</span>
        : <span className="inline-flex items-center gap-1.5 text-sm font-bold tabular-nums text-ink">
            <i className="h-2 w-2 rounded-full inline-block" style={{ background: tone }} />{a.risk}<span className="text-[12px] font-semibold text-ink3">band {a.grade}</span>
          </span>}
    </button>
  )
}

function Methodology({ c }: { c: CloudRisk }) {
  const m = c.methodology
  return (
    <details className="mt-3 text-[12px] text-ink3">
      <summary className="cursor-pointer font-semibold text-accent">How this is calculated</summary>
      <div className="mt-2 flex flex-col gap-1.5 leading-relaxed">
        <p>The composite risk model of docs/RISK_MODEL.md ({m.label}, version <span className="font-mono">{m.model_version}</span>), the same one the application scorecards are graded with. {m.direction}</p>
        <p>Weights: {m.factors.map((f) => `${f.label} ${f.weight_normalised_pct}%`).join(' · ')}. {m.unavailable_factors}</p>
        <p>Bands, set by the risk: {c.bands.map((b) => `${b.grade} ${b.risk_from} to ${b.risk_to}`).join(' · ')}.</p>
        <p>This is not the posture score above. Posture is 100 minus the severity penalties of a scan’s failed checks. CloudRisk also counts exploitability, exposure and how the posture changes over time.</p>
      </div>
    </details>
  )
}

function Body({ c }: { c: CloudRisk }) {
  const { setScope } = useScope()
  // the hub withholds the band when too few accounts are scored (review 2026-11-22, CR-2)
  const band = c.band_withheld ? null : bandOf(c.score.risk, c.bands)
  const tone = band ? gradeColor(band.grade) : 'var(--ink3)'
  const worst = worstBandLine(c)
  const paths = c.signals.attack_paths
  const notes = coverageNotes(c)
  const rows = cap(c.accounts, ACCOUNT_ROWS)
  const serverCut = serverCapNote(c.accounts.length, c.accounts_total)
  return (
    <>
      <div className="grid grid-cols-1 lg:grid-cols-[1fr_auto_1.25fr] gap-5 items-start">
        {/* left: who is worst, and whether the estate is exposed */}
        <div className="flex flex-col gap-3">
          <SideCard icon={<Layers size={14} className="text-ink3" />} title="Accounts">
            {worst ?? 'No account has a score yet.'}
          </SideCard>
          <SideCard icon={<ShieldAlert size={14} className="text-ink3" />} title="Exposure">
            {!paths ? 'No security graph is stored, so no attack path was computed. This does not mean the estate is not exposed.' : (
              <>
                <b className="text-ink tabular-nums">{paths.lower_bound ? 'At least ' : ''}{paths.unconditioned.toLocaleString()}</b> of {paths.stored.toLocaleString()} stored attack path{paths.stored === 1 ? '' : 's'} hold{paths.unconditioned === 1 ? 's' : ''} with no unproven condition.
                {c.exposure_gate.tripped && <span className="block mt-1" style={{ color: 'var(--crit)' }}>Live exposure: {c.exposure_gate.reason}.</span>}
              </>
            )}
          </SideCard>
        </div>

        {/* centre: the number */}
        <div className="flex flex-col items-center min-w-0">
          <RiskGauge c={c} />
          {band && (
            <div className="text-xs font-semibold mt-1 inline-flex items-center gap-1.5 text-ink2">
              <i className="h-2 w-2 rounded-full inline-block" style={{ background: tone }} />{bandText(band, c.bands)}
            </div>
          )}
          {c.score.refused && <p className="text-xs text-ink2 mt-2 max-w-xs text-center leading-relaxed">{c.score.caveat}</p>}
          {!c.score.refused && c.band_withheld && <p className="text-xs text-ink2 mt-2 max-w-xs text-center leading-relaxed">{c.band_withheld}</p>}
        </div>

        {/* right: what carries it */}
        <div className="min-w-0">
          <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-0.5">What makes up the score</div>
          <div className="flex flex-col divide-y divide-line/60">
            {rankFactors(c.factors).map((f) => <FactorRow key={f.key} f={f} />)}
          </div>
        </div>
      </div>

      {/* the counts the factors were worked out from */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-2.5 mt-4">
        {signals(c).map((s) => (
          <Link key={s.key} to={s.to} className="rounded-xl border border-line bg-panel hover:bg-panel2 transition-colors px-3 py-2.5">
            {s.value === null
              ? <div className="text-[12px] font-semibold leading-tight text-ink3">{s.why}</div>
              : <div className="text-2xl font-extrabold tabular-nums leading-none text-ink">{s.atLeast ? <span className="text-sm font-bold text-ink3">at least </span> : null}{s.value.toLocaleString()}</div>}
            <div className="text-[12px] text-ink3 mt-1.5">{s.label}</div>
          </Link>
        ))}
      </div>

      {/* accounts by their own score */}
      {c.accounts.length > 0 && (
        <div className="mt-4">
          <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1">Accounts by CloudRisk · riskiest first</div>
          <div className="flex flex-col">
            {rows.shown.map((a) => <AccountRow key={a.account} a={a} onOpen={() => setScope(a.account)} />)}
          </div>
          {(rows.note || serverCut) && (
            <div className="text-[12px] text-ink3 mt-1 px-2">
              {rows.note ? `${rows.note} accounts, under Accounts by posture below.` : ''}{serverCut ? ` The hub listed ${c.accounts.length} of ${c.accounts_total} (${serverCut}).` : ''}
            </div>
          )}
        </div>
      )}

      {/* what the number rests on, and what it leaves out */}
      {(!c.score.refused && c.score.caveat) && <p className="text-[12px] text-ink3 mt-3 leading-relaxed"><span className="font-semibold text-ink2">What this score is based on.</span> {c.score.caveat}</p>}
      {notes.length > 0 && (
        <ul className="mt-2 flex flex-col gap-1">
          {notes.map((n) => (
            <li key={n} className="text-[12px] flex items-start gap-1.5" style={{ color: 'var(--high)' }}><CircleAlert size={12} className="mt-0.5 shrink-0" /><span className="text-ink2">{n}</span></li>
          ))}
        </ul>
      )}
      <Methodology c={c} />
    </>
  )
}

export function CloudRiskScore() {
  const { data, loading, error } = useFetch<CloudRisk>(() => api.cloudRisk(), [])
  return (
    <Card className="mb-4" dataTour="cloudrisk-score">
      <div className="flex items-start justify-between gap-3 px-5 pt-4 pb-3">
        <div className="min-w-0">
          <h2 className="text-[16px] font-bold text-ink flex items-center gap-2"><Gauge size={16} className="text-ink3" />CloudRisk Score</h2>
          <div className="text-[12px] text-ink3 mt-0.5">One number for the risk of the AWS estate, the factors that make it up, and the scores of its accounts</div>
        </div>
        <Link to="/scorecards" className="text-xs font-semibold text-accent hover:underline flex items-center gap-1 shrink-0 mt-0.5">Scorecards <ArrowRight size={12} /></Link>
      </div>
      <div className="px-5 pb-5">
        {loading ? <div className="text-sm text-ink3 py-2">Loading…</div>
          : error ? <div className="text-sm py-1 text-ink2"><b className="text-ink">The CloudRisk Score is not shown.</b> {error}</div>
            : data ? <Body c={data} /> : null}
      </div>
    </Card>
  )
}
