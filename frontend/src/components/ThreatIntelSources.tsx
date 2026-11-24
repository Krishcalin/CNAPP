/**
 * The Threat Intel screen's sources: where the intelligence comes from, how fresh each
 * source is, a button that asks them again, and the newest reports they carry.
 *
 * The hub decides everything shown here (GET /org/threatintel/status). This polls that
 * status once a minute, so a scheduled refresh, or one somebody else ran, shows up without
 * a reload, and it tells the page when the feed itself changed so the CVE cards are read
 * again. A source that failed says so on its own row and keeps showing its last good pull,
 * marked stale: never as fresh, and never as nothing.
 */
import { useCallback, useEffect, useRef, useState } from 'react'
import { Loader2, RefreshCw, Rss, AlertTriangle, Users, Bug, Newspaper } from 'lucide-react'
import { api } from '../api/client'
import { Card, Chip } from './ui'
import {
  HOW_TO_ENABLE, ago, kindLabel, provenanceOf, skippedNotes, statusLine, threatLevel,
} from '../lib/threatFeeds'
import type { ThreatIntelStatus } from '../api/types'

const POLL_MS = 60_000

export function ThreatIntelSources({ onFeedChanged }: { onFeedChanged: () => void }) {
  const [st, setSt] = useState<ThreatIntelStatus | null>(null)
  const [loadErr, setLoadErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [now, setNow] = useState(() => Math.floor(Date.now() / 1000))
  const sha = useRef<string | null | undefined>(undefined)

  const take = useCallback((next: ThreatIntelStatus) => {
    setSt(next)
    setLoadErr(null)
    setNow(Math.floor(Date.now() / 1000))
    // the feed changed since this page last read it: have the page read its CVEs again
    if (sha.current !== undefined && sha.current !== next.feed_sha256) onFeedChanged()
    sha.current = next.feed_sha256
  }, [onFeedChanged])

  const load = useCallback(async () => {
    try { take(await api.threatIntelStatus()) } catch (e) { setLoadErr((e as Error).message) }
  }, [take])

  useEffect(() => {
    load()
    const t = window.setInterval(load, POLL_MS)
    return () => window.clearInterval(t)
  }, [load])

  const refresh = async () => {
    setBusy(true); setMsg(null)
    try {
      const next = await api.refreshThreatIntel()
      take(next)
      const failed = next.sources.filter((s) => !s.ok)
      // A refresh already running answers at once with the rows it had: that is not a
      // completed refresh (review 2026-11-22 follow-up, TF-5).
      setMsg(next.refreshing
        ? { ok: false, text: 'A refresh is already running. The rows below are from before that refresh. They update when it ends.' }
        : failed.length
        ? { ok: false, text: `Refreshed, but ${failed.length} of ${next.sources.length} source${next.sources.length === 1 ? '' : 's'} could not be read: ${failed.map((s) => s.name).join(', ')}. Each row gives the reason.` }
        : { ok: true, text: `All ${next.sources.length} source${next.sources.length === 1 ? '' : 's'} refreshed.` })
    } catch (e) {
      const text = (e as Error).message
      setMsg({ ok: false, text: /403|superadmin/i.test(text) ? 'Refreshing threat intelligence requires a platform-superadmin role.' : `The refresh failed: ${text}` })
    } finally { setBusy(false) }
  }

  if (loadErr && !st) {
    return <Card className="p-4 mb-4 text-sm" ><span style={{ color: 'var(--crit)' }} className="font-semibold">The intelligence sources could not be read.</span> <span className="text-ink2">{loadErr} The CVE context below still comes from the hub. Its source is not shown.</span></Card>
  }
  if (!st) return null

  return (
    <>
      <Card className="p-0 mb-4 overflow-hidden">
        <div className="flex items-start justify-between gap-4 flex-wrap px-5 pt-4 pb-3">
          <div className="min-w-0">
            <div className="text-sm font-bold text-ink flex items-center gap-1.5"><Rss size={15} className="text-accent" /> Intelligence sources</div>
            <div className="text-xs text-ink3 mt-1">{statusLine(st, now)}</div>
            <div className="text-xs text-ink2 mt-1 tabular-nums">
              {st.total.cves.toLocaleString()} CVEs with adversary context · {st.total.indicators.toLocaleString()} indicators to match, across the pack and the sources below
            </div>
          </div>
          <button onClick={refresh} disabled={busy || st.refreshing || !st.enabled}
            title={st.enabled ? 'Ask every source again' : 'Live sources are not enabled on this hub'}
            className="inline-flex items-center gap-1.5 rounded-lg px-3.5 py-2 text-sm font-semibold text-white ow-grad shadow-sm hover:opacity-90 disabled:opacity-50">
            {busy || st.refreshing ? <Loader2 size={15} className="animate-spin" /> : <RefreshCw size={15} />} {busy || st.refreshing ? 'Updating…' : 'Update now'}
          </button>
        </div>

        {msg && (
          <div role="status" className="mx-5 mb-3 text-xs px-3 py-2 rounded-lg"
            style={{ color: msg.ok ? 'var(--low)' : 'var(--crit)', background: msg.ok ? 'var(--lowbg)' : 'var(--critbg)' }}>{msg.text}</div>
        )}
        {st.last_error && (
          <div className="mx-5 mb-3 text-xs px-3 py-2 rounded-lg flex items-start gap-1.5" style={{ color: 'var(--high)', background: 'var(--highbg)' }}>
            <AlertTriangle size={13} className="mt-0.5 shrink-0" /> {st.last_error}
          </div>
        )}

        <div className="divide-y divide-line border-t border-line">
          {/* the pack shipped with the release (or the operator's own file): always there */}
          <div className="grid items-center gap-x-4 gap-y-1 px-5 py-3" style={{ gridTemplateColumns: 'minmax(0,1fr) auto auto' }}>
            <div className="min-w-0">
              <div className="text-sm font-semibold text-ink">{st.pack.name}</div>
              <div className="text-xs text-ink3">
                {st.pack.name === 'Operator feed' ? 'The feed file this hub was pointed at' : 'Shipped with this release'} · offline
                {st.pack.curated_through ? ` · curated through ${st.pack.curated_through}` : ''}
              </div>
            </div>
            <div className="text-xs text-ink2 tabular-nums text-right">{st.pack.cves.toLocaleString()} CVEs<br />{st.pack.indicators.toLocaleString()} indicators</div>
            <div className="text-xs font-semibold text-ink3 w-24 text-right">bundled</div>
          </div>

          {st.sources.map((s) => {
            const p = provenanceOf(s)
            const notes = skippedNotes(s)
            return (
              <div key={s.name} className="grid items-center gap-x-4 gap-y-1 px-5 py-3" style={{ gridTemplateColumns: 'minmax(0,1fr) auto auto' }}>
                <div className="min-w-0">
                  <div className="text-sm font-semibold text-ink flex items-center gap-2 flex-wrap">
                    {s.name}
                    <Chip>{kindLabel(s.kind)}</Chip>
                    {!s.ok && <AlertTriangle size={13} style={{ color: 'var(--crit)' }} aria-label="the last attempt failed" />}
                  </div>
                  <div className="text-xs text-ink3 font-mono truncate">{s.host}</div>
                  {s.detail && <div className="text-xs mt-0.5" style={{ color: s.ok ? 'var(--ink2)' : 'var(--crit)' }}>{s.detail}</div>}
                  {!s.ok && s.last_good_detail && <div className="text-xs text-ink3 mt-0.5">Shown: the last good pull ({s.last_good_detail}), {ago(s.fetched_at_epoch, now)}.</div>}
                  {notes.length > 0 && <div className="text-[12px] text-ink3 mt-0.5">Left out: {notes.join('; ')}.</div>}
                </div>
                <div className="text-xs text-ink2 tabular-nums text-right">{s.cves.toLocaleString()} CVEs<br />{s.indicators.toLocaleString()} indicators</div>
                <div className="w-24 text-right">
                  <div className="text-xs font-semibold" style={{ color: p.tone }} title={p.meaning}>{p.label}</div>
                  <div className="text-[12px] text-ink3">{ago(s.fetched_at_epoch, now)}</div>
                </div>
              </div>
            )
          })}

          {!st.enabled && (
            <div className="px-5 py-3 text-xs text-ink2">{HOW_TO_ENABLE}</div>
          )}
        </div>
      </Card>

      {st.reports_total > 0 && (
        <Card className="p-0 mb-4 overflow-hidden">
          <div className="px-5 pt-4 pb-2 flex items-baseline justify-between gap-3 flex-wrap">
            <div className="text-sm font-bold text-ink flex items-center gap-1.5"><Newspaper size={15} className="text-accent" /> Latest from the sources</div>
            <div className="text-xs text-ink3">
              {st.reports_truncated
                ? `${st.reports.length} of the ${st.reports_total} reports read`
                : `${st.reports_total} report${st.reports_total === 1 ? '' : 's'} read`} · most recently updated first · not limited to what your estate has
            </div>
          </div>
          <div className="max-h-[340px] overflow-y-auto divide-y divide-line/60 border-t border-line">
            {st.reports.map((r, i) => {
              const lvl = threatLevel(r.threat_level_id)
              return (
                <div key={`${r.source}|${r.timestamp}|${i}`} className="px-5 py-2.5">
                  <div className="flex items-start gap-2 flex-wrap">
                    <span className="text-sm text-ink flex-1 min-w-[220px]">{r.title || 'A report with no title'}</span>
                    {lvl && <span className="text-[12px] font-bold shrink-0" style={{ color: lvl.tone }}>{lvl.label}</span>}
                    <span className="text-[12px] text-ink3 font-mono shrink-0">{r.date || 'undated'}</span>
                  </div>
                  <div className="flex flex-wrap items-center gap-1.5 mt-1 text-[12px] text-ink3">
                    <span>{r.source}{r.org ? ` · ${r.org}` : ''}</span>
                    {r.actors.map((a) => <Chip key={`a${a}`} fg="var(--info)" bg="var(--panel2)"><Users size={10} className="mr-0.5" />{a}</Chip>)}
                    {r.ransomware.map((x) => <Chip key={`r${x}`} fg="var(--crit)" bg="var(--critbg)">{x}</Chip>)}
                    {r.cves.map((c) => <Chip key={c} mono><Bug size={10} className="mr-0.5" />{c}</Chip>)}
                    {r.indicator_count > 0 && <span>{r.indicator_count} indicator{r.indicator_count === 1 ? '' : 's'}</span>}
                  </div>
                </div>
              )
            })}
          </div>
        </Card>
      )}
    </>
  )
}
