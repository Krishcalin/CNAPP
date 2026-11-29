/**
 * The coverage gate, drawn: what the figures on a screen rest on.
 *
 * `CoverageBanner` sits beside headline figures (the Overview, Compliance, NIST CSF) and says
 * how many of the scans behind them withheld something. It is quiet, one muted line, only
 * when every account is scanned and every scan withheld nothing. `EstateCoverage` is the
 * Coverage screen's organization view: every account with its verdict, least assured first.
 *
 * The verdicts are the hub's (GET /org/coverage-gate). A state is drawn in a neutral or caution
 * tone with its label; green is not used, because a complete scan says nothing about what it
 * found.
 */
import { Link } from 'react-router'
import { ArrowRight, CircleDashed, ScanSearch, ShieldAlert, ShieldCheck } from 'lucide-react'
import { api } from '../api/client'
import { useFetch } from '../lib/useFetch'
import { useScope } from '../state/scope'
import { Card } from './ui'
import { serverCapNote } from '../lib/cap'
import { checksText, gradeText, needsCaveat, stateTone, STATE_LABEL } from '../lib/coverageGate'
import type { OrgCoverageGate } from '../api/types'

const TONE = {
  full: { fg: 'var(--ink)', bg: 'var(--panel2)', icon: ShieldCheck },
  caveat: { fg: 'var(--med)', bg: 'var(--medbg)', icon: ShieldAlert },
  none: { fg: 'var(--ink3)', bg: 'var(--panel2)', icon: CircleDashed },
}

function State({ state, title }: { state: string; title?: string }) {
  const t = TONE[stateTone(state)]
  return (
    <span title={title} className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-bold whitespace-nowrap" style={{ color: t.fg, background: t.bg }}>
      <t.icon size={12} />{STATE_LABEL[state] ?? state}
    </span>
  )
}

/** One line or one card on what the figures of `what` rest on. Organization scope only. */
export function CoverageBanner({ what }: { what: string }) {
  const { data, loading, error } = useFetch<OrgCoverageGate>(() => api.orgCoverageGate(), [])
  if (loading) return null
  if (error) {
    return <div className="text-[12px] text-ink3 mb-3">What {what} rest on could not be read ({error}), so read them as unqualified.</div>
  }
  if (!data || data.summary.total === 0) return null
  if (!needsCaveat(data.summary)) {
    return (
      <div className="text-[12px] text-ink3 mb-3 flex items-center gap-1.5">
        <ShieldCheck size={13} /> {data.summary.headline} <Link to="/coverage" className="text-accent hover:underline">Coverage</Link>
      </div>
    )
  }
  return (
    <Card dataTour="coverage-banner" className="p-3 mb-4 flex items-start gap-2.5">
      <ShieldAlert size={16} className="shrink-0 mt-0.5" style={{ color: 'var(--med)' }} />
      <div className="min-w-0 flex-1 text-sm text-ink2">
        <b className="text-ink">What {what} rest on.</b> {data.summary.headline}
      </div>
      <Link to="/coverage" className="text-xs font-semibold text-accent hover:underline flex items-center gap-1 shrink-0 mt-0.5">By account <ArrowRight size={12} /></Link>
    </Card>
  )
}

/** The Coverage screen at organization scope: every account's verdict. */
export function EstateCoverage() {
  const { setScope } = useScope()
  const { data, loading, error } = useFetch<OrgCoverageGate>(() => api.orgCoverageGate(), [])
  if (loading) return <Card className="p-5 text-sm text-ink3">Reading coverage…</Card>
  if (error) return <Card className="p-5 text-sm" ><b style={{ color: 'var(--crit)' }}>Coverage could not be read.</b> <span className="text-ink2">{error}</span></Card>
  if (!data) return null
  const s = data.summary
  const cut = serverCapNote(data.accounts.length, data.accounts_total)
  const tiles: [number, string][] = [
    [s.total, 'Accounts'], [s.qualified, 'Nothing withheld'], [s.caveated, 'With a caveat'],
    [s.counts.no_record ?? 0, 'No record'], [s.counts.not_scanned ?? 0, 'Never scanned'],
  ]
  return (
    <>
      <Card className="p-5">
        <div className="flex items-start gap-3">
          <ScanSearch size={24} className="shrink-0 mt-0.5 text-ink3" />
          <div>
            <div className="text-lg font-semibold text-ink">What the organization’s figures rest on</div>
            <p className="text-sm text-ink2 mt-1">{s.headline}</p>
          </div>
        </div>
        <div className="flex flex-wrap gap-2 mt-4">
          {tiles.map(([n, label]) => (
            <div key={label} className="rounded-xl border border-line bg-panel px-3.5 py-2.5 min-w-[112px]">
              <div className="text-2xl font-extrabold tabular-nums leading-none text-ink">{n.toLocaleString()}</div>
              <div className="text-[12px] font-semibold uppercase tracking-wide mt-1.5 text-ink3">{label}</div>
            </div>
          ))}
        </div>
      </Card>

      <Card className="overflow-hidden">
        <div className="px-5 pt-4 pb-2">
          <div className="text-sm font-bold text-ink">By account</div>
          <div className="text-[12px] text-ink3 mt-0.5">Least assured first. Open an account for the checks, regions and permissions behind its verdict.</div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-[12px] uppercase tracking-wide text-ink3 border-y border-line bg-panel2">
                <th className="px-5 py-2 font-semibold">Account</th>
                <th className="px-3 py-2 font-semibold">Verdict</th>
                <th className="px-3 py-2 font-semibold">Checks evaluated</th>
                <th className="px-3 py-2 font-semibold">Regions</th>
                <th className="px-3 py-2 font-semibold">Grade</th>
                <th className="px-5 py-2" />
              </tr>
            </thead>
            <tbody>
              {data.accounts.map((a) => (
                <tr key={a.account} className="border-b border-line/60 align-top">
                  <td className="px-5 py-2.5">
                    <div className="font-mono font-semibold text-ink">{a.account}</div>
                    {a.alias && <div className="text-[12px] text-ink3">{a.alias}</div>}
                  </td>
                  <td className="px-3 py-2.5">
                    <State state={a.state} title={data.states.find((x) => x.id === a.state)?.meaning} />
                    <div className="text-[12px] text-ink2 mt-1 max-w-[30rem]">{a.headline}</div>
                    {a.reasons && a.reasons.shown.length > 0 && (
                      <div className="text-[12px] text-ink3 mt-1">
                        {a.reasons.shown.map((r) => `${r.reason} (${r.checks})`).join(' · ')}
                        {a.reasons.truncated && ` · and ${a.reasons.total - a.reasons.shown.length} more reasons`}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2.5 text-ink2 tabular-nums whitespace-nowrap">{checksText(a)}</td>
                  <td className="px-3 py-2.5 text-[12px] text-ink2 max-w-[18rem]">{a.regions ? a.regions.statement : a.state === 'not_scanned' ? 'No scan' : 'Not recorded'}</td>
                  <td className="px-3 py-2.5 text-ink2 whitespace-nowrap">{gradeText(a)}</td>
                  <td className="px-5 py-2.5 text-right">
                    {a.state !== 'not_scanned' && (
                      <button onClick={() => setScope(a.account)} className="text-xs font-semibold text-accent hover:underline whitespace-nowrap">Open</button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {cut && <div className="px-5 py-2 text-[12px] text-ink3">{cut}. The counts above are over all {data.accounts_total}.</div>}
      </Card>
    </>
  )
}
