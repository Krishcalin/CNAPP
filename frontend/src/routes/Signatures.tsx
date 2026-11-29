import { useCallback, useEffect, useState } from 'react'
import {
  DatabaseZap, RefreshCw, Loader2, Clock, CheckCircle2, AlertTriangle, ShieldCheck, Fingerprint,
} from 'lucide-react'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, CopyField } from '../components/ui'
import { failedSources, noSignaturesNote, offlineBundleNote } from '../lib/signatures'
import type { VulnDbStatus, VulnDbFeed } from '../api/types'

// "N days old" freshness, matching the per-feed age the console shows.
function freshness(epoch: number | null): string {
  if (!epoch) return 'never'
  const d = Math.floor(Date.now() / 1000 - epoch)
  if (d < 0) return 'just now'
  if (d < 3600) return 'less than an hour old'
  if (d < 86400) return `${Math.round(d / 3600)} hour${Math.round(d / 3600) === 1 ? '' : 's'} old`
  const days = Math.round(d / 86400)
  return `${days} day${days === 1 ? '' : 's'} old`
}

const PROVENANCE: Record<string, { label: string; tone: string }> = {
  live: { label: 'live', tone: 'var(--low)' },
  persisted: { label: 'persisted', tone: 'var(--ink2)' },
  unavailable: { label: 'not fetched', tone: 'var(--ink3)' },
}

// Preserve catalogue order while collecting feeds into their group sections.
function groupFeeds(feeds: VulnDbFeed[]): { group: string; feeds: VulnDbFeed[] }[] {
  const out: { group: string; feeds: VulnDbFeed[] }[] = []
  for (const f of feeds) {
    let sec = out.find((s) => s.group === f.group)
    if (!sec) { sec = { group: f.group, feeds: [] }; out.push(sec) }
    sec.feeds.push(f)
  }
  return out
}

// ── Vulnerability signature database — a grouped, per-feed catalogue of the public feeds
//    (CISA KEV, FIRST EPSS, OSV) MonitorCloud matches your inventory against, each refreshable
//    on its own so the small KEV catalog can update without re-pulling the heavy OSV archives ──
export function Signatures() {
  const [status, setStatus] = useState<VulnDbStatus | null>(null)
  const [loadErr, setLoadErr] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)        // 'all' | feed key | null
  // The outcome of the last update, and which feed it was for ('all' for the header
  // button). A feed's outcome is shown on its own row: the rows are a screen below the
  // header, and a message up there read as a button that did nothing.
  const [msg, setMsg] = useState<{ ok: boolean; text: string; feed: string } | null>(null)

  const load = useCallback(async () => {
    try { setStatus(await api.vulnDbStatus()); setLoadErr(null) }
    catch (e) { setLoadErr((e as Error).message) }
  }, [])
  useEffect(() => { load() }, [load])

  const refresh = async (feed?: string) => {
    setBusy(feed ?? 'all'); setMsg(null)
    try {
      const st = await api.refreshVulnDb(feed)
      setStatus(st)
      const label = feed ? st.feeds.find((f) => f.key === feed)?.name ?? feed : 'All feeds'
      // One feed's refresh answers 200 even when that feed could not be fetched: the hub
      // keeps the old data and says so in the status. The single-feed case skipped that
      // check and printed "updated" in green (adversarial review 2026-11-22).
      const one = feed ? st.feeds.find((f) => f.key === feed) : null
      if (feed && (st.any_source_failed || !one || !one.ok)) {
        setMsg({ ok: false, feed, text: `${label} was not updated: the feed could not be fetched${one?.detail ? ` (${one.detail})` : ''}. The data shown is what was held before.` })
      } else {
        const failed = failedSources(st)
        setMsg(st.any_source_failed
          ? { ok: false, feed: 'all', text: failed.length
              ? `Updated, but ${failed.length} source${failed.length === 1 ? '' : 's'} could not be reached: ${failed.join('; ')}. Their data is what was held before.`
              : 'Updated, but one or more feeds could not be reached. The hub did not say which.' }
          : { ok: true, feed: feed ?? 'all', text: `${label} updated.` })
      }
    } catch (e) {
      const text = (e as Error).message
      // the hub's own reason is what is thrown now ("requires platform superadmin"), not "403 ..."
      setMsg({ ok: false, feed: feed ?? 'all', text: /403|superadmin/i.test(text) ? 'Updating signatures requires a platform-superadmin role.' : `Update failed: ${text}` })
    } finally { setBusy(null) }
  }

  const enabled = status?.enabled === true
  const groups = status ? groupFeeds(status.feeds) : []

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="flex items-start justify-between gap-4 mb-5 flex-wrap">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
            <DatabaseZap size={22} className="text-accent" /> Vulnerability Signatures
          </h1>
          <p className="text-ink2 text-sm mt-1">
            The public feeds MonitorCloud matches your Windows, Linux and software inventory against.
            The database is shared by the whole platform: one refresh updates CVE matching for every workspace.
            Each feed updates separately over HTTPS. The hub downloads public data only. It sends no data about your estate.
          </p>
        </div>
        <button
          onClick={() => refresh()}
          disabled={!!busy || !enabled}
          title={enabled ? 'Fetch the latest of every feed' : 'Live updating is disabled on this hub'}
          className="inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold text-white ow-grad shadow-sm hover:opacity-90 disabled:opacity-50"
        >
          {busy === 'all' ? <Loader2 size={15} className="animate-spin" /> : <RefreshCw size={15} />} Update all
        </button>
      </div>

      {loadErr ? (
        <ErrorNote msg={`Could not load signature status: ${loadErr}`} />
      ) : !status ? (
        <Loader label="Loading signature status…" />
      ) : (
        <div className="space-y-6">
          {noSignaturesNote(status) && (
            <div role="alert" className="flex items-start gap-2.5 rounded-xl border px-4 py-3 text-sm"
              style={{ borderColor: 'var(--crit)', background: 'var(--critbg)', color: 'var(--crit)' }}>
              <AlertTriangle size={16} className="mt-0.5 shrink-0" />
              <div>{noSignaturesNote(status)}</div>
            </div>
          )}
          {msg && msg.feed === 'all' && (
            <div className="text-xs px-3 py-2 rounded-lg"
              style={{ color: msg.ok ? 'var(--low)' : 'var(--crit)', background: msg.ok ? 'var(--lowbg)' : 'var(--critbg)' }}>
              {msg.text}
            </div>
          )}

          {groups.map((sec) => (
            <section key={sec.group}>
              <div className="text-sm font-bold text-ink mb-2">{sec.group}</div>
              <Card className="p-0 overflow-hidden">
                {/* column header */}
                <div className="hidden md:grid items-center px-5 py-2.5 border-b border-line text-[12px] font-semibold uppercase tracking-wide text-ink3"
                  style={{ gridTemplateColumns: '1fr 7rem 10rem 7rem 7rem' }}>
                  <div>Feed</div>
                  <div className="text-right">Records</div>
                  <div>Freshness</div>
                  <div>Provenance</div>
                  <div />
                </div>
                <div className="divide-y divide-line">
                  {sec.feeds.map((f) => {
                    const prov = PROVENANCE[f.provenance] ?? PROVENANCE.unavailable
                    const rowBusy = busy === f.key
                    return (
                      <div key={f.key}
                        className="grid items-center gap-y-2 px-5 py-4 md:gap-0"
                        style={{ gridTemplateColumns: '1fr 7rem 10rem 7rem 7rem' }}>
                        <div className="col-span-full md:col-span-1 md:pr-4">
                          <div className="text-sm font-bold text-ink flex items-center gap-2">
                            {f.name}
                            {!f.ok && <AlertTriangle size={13} style={{ color: 'var(--crit)' }} />}
                          </div>
                          {!f.ok && <div className="text-xs mt-0.5" style={{ color: 'var(--crit)' }}>{f.detail || 'The last update of this feed failed.'}</div>}
                          <div className="text-xs text-ink2">{f.provider}</div>
                          <div className="text-xs text-ink3 mt-0.5">{f.description}</div>
                          <div className="text-[12px] text-ink3 mt-1">Licence: {f.licence}</div>
                        </div>
                        <div className="text-sm tabular-nums text-ink md:text-right md:pr-4">
                          <span className="md:hidden text-ink3 text-[12px] mr-2">Records</span>
                          {f.record_count.toLocaleString()}
                        </div>
                        <div className="text-xs text-ink2 inline-flex items-center gap-1.5">
                          <Clock size={13} className="text-ink3" /> {freshness(f.fetched_at_epoch)}
                        </div>
                        <div className="text-xs font-medium" style={{ color: prov.tone }}>{prov.label}</div>
                        <div className="md:justify-self-end">
                          <button
                            onClick={() => refresh(f.key)}
                            disabled={!!busy || !enabled}
                            title={enabled ? `Fetch the latest ${f.name}` : 'Live updating is disabled on this hub'}
                            className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-semibold text-white ow-grad shadow-sm hover:opacity-90 disabled:opacity-50"
                          >
                            {rowBusy ? <Loader2 size={13} className="animate-spin" /> : <RefreshCw size={13} />} {rowBusy ? 'Updating…' : 'Update'}
                          </button>
                        </div>
                        {msg && msg.feed === f.key && (
                          <div role="status" className="col-span-full mt-2 text-xs px-3 py-2 rounded-lg"
                            style={{ color: msg.ok ? 'var(--low)' : 'var(--crit)', background: msg.ok ? 'var(--lowbg)' : 'var(--critbg)' }}>
                            {msg.text}
                          </div>
                        )}
                      </div>
                    )
                  })}
                </div>
              </Card>
            </section>
          ))}

          {/* integrity / provenance detail */}
          {(status.feed_sha256 || status.persist_path || status.has_signatures) && (
            <Card className="p-5">
              <div className="text-sm font-bold text-ink mb-3">Database integrity</div>
              <div className="flex flex-col gap-3 text-xs">
                {status.has_signatures && (
                  <span className="inline-flex items-center gap-1.5 text-ink2">
                    <CheckCircle2 size={14} style={{ color: 'var(--low)' }} />
                    {status.record_count.toLocaleString()} OSV records · {status.kev_count.toLocaleString()} KEV · {status.epss_count.toLocaleString()} EPSS loaded
                    {status.signed ? <span className="inline-flex items-center gap-1 text-ink3"> · <ShieldCheck size={12} /> signed</span> : null}
                  </span>
                )}
                {status.feed_sha256 && (
                  <div>
                    <div className="text-[12px] text-ink3 mb-1 inline-flex items-center gap-1"><Fingerprint size={12} /> Feed digest (SHA-256)</div>
                    <CopyField text={status.feed_sha256} />
                  </div>
                )}
                {status.persist_path && (
                  <div className="text-[12px] text-ink3">
                    Persisted to <code className="font-mono text-ink2">{status.persist_path}</code>. It is kept when the hub restarts{status.signed ? ' and is Ed25519-signed' : ''}.
                  </div>
                )}
              </div>
            </Card>
          )}

          {!enabled && (
            <Card className="p-5">
              <div className="text-sm font-bold text-ink mb-2 flex items-center gap-2">
                <AlertTriangle size={15} style={{ color: 'var(--med)' }} /> Live updating is off on this hub
              </div>
              <p className="text-xs text-ink2">
                The feeds above are listed from the catalogue but have not been fetched. To turn on live
                fetching, set <code className="font-mono text-ink">CNAPP_VULNDB_LIVE_FETCH=1</code> on the hub.
                Updating a feed connects to the public internet and changes a database shared by the whole platform, so only a
                platform superadmin can do it.
              </p>
            </Card>
          )}

          <Card className="p-5">
            <div className="text-sm font-bold text-ink mb-2">Offline bundle (<code className="font-mono">CNAPP_VULN_DB</code>)</div>
            <p className="text-xs" style={{ color: offlineBundleNote(status).tone === 'crit' ? 'var(--crit)' : 'var(--ink2)' }}>
              {offlineBundleNote(status).text}
            </p>
          </Card>

          {status.last_error && (
            <div className="text-[12px] text-ink3">Last error: {status.last_error}</div>
          )}
        </div>
      )}
    </div>
  )
}
