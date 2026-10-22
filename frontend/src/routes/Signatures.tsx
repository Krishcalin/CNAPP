import { useCallback, useEffect, useState } from 'react'
import {
  DatabaseZap, RefreshCw, Loader2, CheckCircle2, AlertTriangle, ShieldCheck, Fingerprint,
} from 'lucide-react'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, CopyField } from '../components/ui'
import { relTime } from '../lib/format'
import type { VulnDbStatus } from '../api/types'

// ── a single big-number tile (OSV / KEV / EPSS) ───────────────────────────────
function Stat({ n, label, tone }: { n: number; label: string; tone?: string }) {
  return (
    <div className="rounded-2xl border border-line bg-panel shadow-sm px-4 py-3">
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>
        {n.toLocaleString()}
      </div>
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{label}</div>
    </div>
  )
}

function fmtBytes(b: number): string {
  if (!b) return ''
  if (b < 1024) return `${b} B`
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`
  return `${(b / (1024 * 1024)).toFixed(1)} MB`
}

// ── Vulnerability signature database — a first-class screen (the vuln-matching feeds
//    that drive CVE enrichment for the whole estate, plus the opt-in live refresh) ──
export function Signatures() {
  const [status, setStatus] = useState<VulnDbStatus | null>(null)
  const [loadErr, setLoadErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)

  const load = useCallback(async () => {
    try { setStatus(await api.vulnDbStatus()); setLoadErr(null) }
    catch (e) { setLoadErr((e as Error).message) }
  }, [])
  useEffect(() => { load() }, [load])

  const refresh = async () => {
    setBusy(true); setMsg(null)
    try {
      const st = await api.refreshVulnDb()
      setStatus(st)
      setMsg(st.any_source_failed
        ? { ok: false, text: 'Updated, but one or more feeds were unreachable — see sources below.' }
        : { ok: true, text: `Signatures updated: ${st.record_count.toLocaleString()} records, ${st.kev_count.toLocaleString()} KEV, ${st.epss_count.toLocaleString()} EPSS.` })
    } catch (e) {
      const text = (e as Error).message
      setMsg({ ok: false, text: /403/.test(text) ? 'Updating signatures requires a platform-superadmin role.' : `Update failed: ${text}` })
    } finally { setBusy(false) }
  }

  const enabled = status?.enabled === true

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="flex items-start justify-between gap-4 mb-5 flex-wrap">
        <div>
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
            <DatabaseZap size={22} className="text-accent" /> Vulnerability Signatures
          </h1>
          <p className="text-ink2 text-sm mt-1 max-w-3xl">
            The signature database is the public <b className="text-ink">CISA KEV</b>, <b className="text-ink">FIRST.org EPSS</b> and{' '}
            <b className="text-ink">OSV</b> feeds OverWatch matches your Windows, Linux and software inventory against.
            It is platform-global: one refresh updates CVE matching for every workspace. Updating fetches the latest
            feeds over HTTPS — public data in, nothing about your estate leaves.
          </p>
        </div>
        <button
          onClick={refresh}
          disabled={busy || !enabled}
          title={enabled ? 'Fetch the latest public feeds' : 'Live updating is disabled on this hub'}
          className="inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold text-white ow-grad shadow-sm hover:opacity-90 disabled:opacity-50"
        >
          {busy ? <Loader2 size={15} className="animate-spin" /> : <RefreshCw size={15} />} Fetch latest
        </button>
      </div>

      {loadErr ? (
        <ErrorNote msg={`Could not load signature status: ${loadErr}`} />
      ) : !status ? (
        <Loader label="Loading signature status…" />
      ) : (
        <div className="space-y-4">
          <div className="grid grid-cols-2 sm:grid-cols-3 gap-3">
            <Stat n={status.record_count} label="OSV records" />
            <Stat n={status.kev_count} label="KEV (exploited)" tone="var(--crit)" />
            <Stat n={status.epss_count} label="EPSS scores" />
          </div>

          <Card className="p-5">
            <div className="text-sm font-bold text-ink mb-3">Freshness</div>
            <div className="flex flex-col gap-3 text-xs">
              {status.has_signatures ? (
                <span className="inline-flex items-center gap-1.5 text-ink2">
                  <CheckCircle2 size={14} style={{ color: 'var(--low)' }} />
                  Last updated {relTime(status.fetched_at_epoch)}
                  {status.signed ? <span className="inline-flex items-center gap-1 text-ink3"> · <ShieldCheck size={12} /> signed</span> : null}
                  {status.triggered_by ? <span className="text-ink3"> · by {status.triggered_by}</span> : null}
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 text-ink3">
                  <AlertTriangle size={14} style={{ color: 'var(--med)' }} /> No signatures loaded yet.
                </span>
              )}
              {status.feed_sha256 && (
                <div>
                  <div className="text-[11px] text-ink3 mb-1 inline-flex items-center gap-1"><Fingerprint size={12} /> Feed digest (SHA-256)</div>
                  <CopyField text={status.feed_sha256} />
                </div>
              )}
              {status.persist_path && (
                <div className="text-[11px] text-ink3">
                  Persisted to <code className="font-mono text-ink2">{status.persist_path}</code> — survives a hub restart{status.signed ? ' and is Ed25519-signed' : ''}.
                </div>
              )}
            </div>
          </Card>

          {status.sources.length > 0 && (
            <Card className="p-0 overflow-hidden">
              <div className="px-5 py-3 border-b border-line text-sm font-bold text-ink">Feed sources</div>
              <div className="divide-y divide-line">
                {status.sources.map((s) => (
                  <div key={s.name} className="flex items-center justify-between px-5 py-2.5 text-xs">
                    <span className="font-mono text-ink2">{s.name}</span>
                    <span className="inline-flex items-center gap-2">
                      {s.bytes > 0 && <span className="text-ink3 tabular-nums">{fmtBytes(s.bytes)}</span>}
                      <span className="inline-flex items-center gap-1" style={{ color: s.ok ? 'var(--low)' : 'var(--crit)' }}>
                        {s.ok ? <CheckCircle2 size={12} /> : <AlertTriangle size={12} />} {s.detail || (s.ok ? 'ok' : 'failed')}
                      </span>
                    </span>
                  </div>
                ))}
              </div>
            </Card>
          )}

          {!enabled && (
            <Card className="p-5">
              <div className="text-sm font-bold text-ink mb-2 flex items-center gap-2">
                <AlertTriangle size={15} style={{ color: 'var(--med)' }} /> Live updating is off on this hub
              </div>
              <p className="text-xs text-ink2">
                Enable the opt-in live fetch by setting <code className="font-mono text-ink">CNAPP_VULNDB_LIVE_FETCH=1</code> on the hub,
                or keep the air-gapped path and load a signed offline bundle via <code className="font-mono text-ink">CNAPP_VULN_DB</code>.
                The refresh reaches the public internet and updates a platform-global database, so it is a
                platform-superadmin action.
              </p>
            </Card>
          )}

          {status.last_error && (
            <div className="text-[11px] text-ink3">Last error: {status.last_error}</div>
          )}

          {msg && (
            <div
              className="text-xs px-3 py-2 rounded-lg"
              style={{ color: msg.ok ? 'var(--low)' : 'var(--crit)', background: msg.ok ? 'var(--lowbg)' : 'var(--critbg)' }}
            >
              {msg.text}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
