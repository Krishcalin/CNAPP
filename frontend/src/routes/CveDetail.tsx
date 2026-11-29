/**
 * One CVE as a page: what the vulnerability is, how likely it is to be exploited, who
 * exploits it, and which resources in the accounts you can see carry it.
 *
 * Opened from a CVE on the Threat Intel screen. Three things the hub holds fill it (GET
 * /org/cves/{cve}): the signature database (NVD, the OSV advisories, EPSS, the KEV catalog),
 * the threat-intelligence feed, and the estate's own vulnerability records with their
 * reachability. Where the hub holds nothing, the page says which kind of nothing it is.
 */
import { type ReactNode } from 'react'
import { Link, useParams } from 'react-router'
import { ArrowLeft, ArrowRight, Bug, ExternalLink, Flame, Users } from 'lucide-react'
import { api } from '../api/client'
import { useFetch } from '../lib/useFetch'
import { Card, Chip, ErrorNote, Loader } from '../components/ui'
import { sevBg, sevColor } from '../lib/format'
import { shortLabel, nodeMeta } from '../lib/nodes'
import { cap, serverCapNote } from '../lib/cap'
import {
  cvssBand, cvssFigure, descriptionText, epssFigure, exposureTags, impactLines, intelNames, kevFigure,
  NO_INTEL, noAffectedText, versionText, httpHref, type Held,
} from '../lib/cveDetail'
import type { CveAffected, CveDetail as TCve } from '../api/types'

const AFFECTED_ROWS = 50

function Section({ title, sub, children }: { title: string; sub?: ReactNode; children: ReactNode }) {
  return (
    <Card className="p-5">
      <h2 className="text-[16px] font-bold text-ink">{title}</h2>
      {sub && <p className="text-xs text-ink3 mt-0.5 leading-relaxed">{sub}</p>}
      <div className="mt-3">{children}</div>
    </Card>
  )
}

/** A headline figure, or the reason there is none in its place. */
function Figure({ label, held, tone }: { label: string; held: Held; tone?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-4 py-3">
      <div className="text-[11px] font-bold uppercase tracking-wide text-ink3">{label}</div>
      {held.value === null
        ? <div className="text-xs font-semibold text-ink3 mt-1.5 leading-snug">{held.why}</div>
        : <>
            <div className="text-2xl font-extrabold tabular-nums leading-none mt-1.5" style={{ color: tone ?? 'var(--ink)' }}>{held.value}</div>
            <div className="text-[12px] text-ink3 mt-1 leading-snug">{held.why}</div>
          </>}
    </div>
  )
}

function Group({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div>
      <div className="text-[11px] font-bold uppercase tracking-wide text-ink3 mb-1.5">{label}</div>
      <div className="flex flex-wrap gap-1.5">{children}</div>
    </div>
  )
}

function AffectedRow({ r }: { r: CveAffected }) {
  const M = nodeMeta(r.node_kind || '')
  return (
    <tr className="border-b border-line2 last:border-0" style={r.suppressed ? { opacity: 0.6 } : undefined}>
      <td className="px-4 py-3">
        <div className="flex items-center gap-2 min-w-0">
          <M.icon size={14} className="shrink-0" style={{ color: M.tone }} />
          <div className="min-w-0">
            <div className="text-sm font-semibold text-ink truncate" title={r.node_id}>{shortLabel(r.node_id)}</div>
            <div className="text-[12px] text-ink3">{M.label}</div>
          </div>
        </div>
      </td>
      <td className="px-4 py-3 font-mono text-xs text-ink2">{r.account}</td>
      <td className="px-4 py-3">
        <div className="text-sm text-ink">{r.package || 'package not recorded'}</div>
        <div className="font-mono text-[12px] text-ink3">{versionText(r)}</div>
      </td>
      <td className="px-4 py-3">
        <div className="flex flex-wrap gap-1">
          {exposureTags(r).map((t) => (
            <span key={t.key} className="text-[12px] font-semibold rounded-full px-2 py-0.5"
              style={t.sev ? { color: sevColor(t.sev), background: sevBg(t.sev) } : { color: 'var(--ink3)', background: 'var(--panel2)' }}>{t.label}</span>
          ))}
        </div>
      </td>
      <td className="px-4 py-3 text-right whitespace-nowrap">
        {r.suppressed
          ? <Chip>set aside</Chip>
          : r.priority_band
            ? <span className="text-[12px] font-bold uppercase rounded-full px-2 py-0.5" style={{ color: sevColor(r.priority_band), background: sevBg(r.priority_band) }}>{r.priority_band}{r.priority_score != null ? ` · ${Math.round(r.priority_score)}` : ''}</span>
            : <span className="text-[12px] text-ink3">not ranked</span>}
      </td>
    </tr>
  )
}

function Body({ d }: { d: TCve }) {
  const ti = d.threat_intel
  const desc = descriptionText(d)
  const cvss = cvssFigure(d)
  const kev = kevFigure(d)
  const impact = impactLines(d)
  const rows = cap(d.affected, AFFECTED_ROWS)
  const serverCut = serverCapNote(d.affected.length, d.affected_total)
  const s = d.summary
  return (
    <>
      {/* what it is, in one line */}
      <div className="flex items-start gap-4 mb-4 flex-wrap">
        <span className="h-12 w-12 rounded-xl grid place-items-center shrink-0" style={{ background: 'var(--critbg)', color: 'var(--crit)' }}><Bug size={22} /></span>
        <div className="min-w-0 flex-1">
          <div className="text-[11px] font-bold uppercase tracking-wide text-ink3">Vulnerability</div>
          <h1 className="text-2xl font-extrabold tracking-tight text-ink leading-tight break-all">{d.cve}{d.name ? <span className="text-ink3 font-semibold"> · {d.name}</span> : null}</h1>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {ti?.actively_exploited && <span className="inline-flex items-center gap-1 rounded-full px-2.5 py-1 text-xs font-bold" style={{ color: 'var(--crit)', background: 'var(--critbg)' }}><Flame size={12} /> Actively exploited</span>}
          {d.kev && <span className="rounded-full px-2.5 py-1 text-xs font-bold" style={{ color: 'var(--crit)', background: 'var(--critbg)' }}>KEV listed</span>}
          {d.exploit_available && <span className="rounded-full px-2.5 py-1 text-xs font-bold" style={{ color: 'var(--high)', background: 'var(--highbg)' }}>Exploit available</span>}
        </div>
      </div>

      {/* the figures */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 mb-4">
        <Figure label="CVSS base score" held={cvss} tone={d.cvss ? sevColor(cvssBand(d.cvss.value).sev) : undefined} />
        <Figure label="Exploit likelihood" held={epssFigure(d)} />
        <Figure label="Known exploited" held={kev} tone={d.kev ? 'var(--crit)' : undefined} />
        <Figure label="Affected resources" held={{ value: s.resources.toLocaleString(), why: s.resources ? `in ${s.accounts} account${s.accounts === 1 ? '' : 's'}${s.suppressed ? ` · ${s.suppressed} more set aside` : ''}` : 'in the accounts you can see' }}
          tone={s.resources ? 'var(--high)' : undefined} />
        <Figure label="On an attack path" held={{ value: s.on_attack_path.toLocaleString(), why: s.reaches_crown ? `${s.reaches_crown} can reach crown jewels` : 'of the affected resources' }}
          tone={s.on_attack_path ? 'var(--crit)' : undefined} />
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-[1.5fr_1fr] gap-4 mb-4">
        {/* what the vulnerability is */}
        <div className="flex flex-col gap-4 min-w-0">
          <Section title="What it is" sub="From the signature database this hub holds.">
            {desc.text
              ? <p className="text-[15px] text-ink2 leading-relaxed">{desc.text}</p>
              : <p className="text-sm text-ink3">{desc.why}</p>}
            {d.cwe.length > 0 && (
              <div className="mt-4">
                <div className="text-[11px] font-bold uppercase tracking-wide text-ink3 mb-1.5">Weakness</div>
                <ul className="flex flex-col gap-1">
                  {d.cwe.map((c) => (
                    <li key={c.id} className="text-sm text-ink2"><b className="font-mono text-ink">{c.id}</b>{c.name ? ` · ${c.name}` : <span className="text-ink3"> · name not in the weakness catalogue held</span>}</li>
                  ))}
                </ul>
              </div>
            )}
          </Section>

          {d.advisories.length > 0 && (
            <Section title="Advisories" sub={serverCapNote(d.advisories.length, d.advisories_total) ? `${d.advisories.length} of ${d.advisories_total} advisories that name this CVE.` : 'The published advisories that name this CVE.'}>
              <div className="flex flex-col gap-4">
                {d.advisories.map((a) => (
                  <div key={a.id}>
                    <div className="flex flex-wrap items-baseline gap-x-2.5 gap-y-0.5">
                      <span className="font-mono text-sm font-bold text-ink">{a.id}</span>
                      {a.published && <span className="text-[12px] text-ink3">published {a.published.substring(0, 10)}</span>}
                      {a.modified && <span className="text-[12px] text-ink3">updated {a.modified.substring(0, 10)}</span>}
                    </div>
                    {a.summary && <div className="text-sm font-semibold text-ink2 mt-1">{a.summary}</div>}
                    {a.details && (
                      <details className="mt-1">
                        <summary className="cursor-pointer text-xs font-semibold text-accent">Technical details</summary>
                        <p className="text-sm text-ink2 leading-relaxed mt-1.5 whitespace-pre-wrap break-words">{a.details}{a.details_truncated ? ' … (cut at 4,000 characters)' : ''}</p>
                      </details>
                    )}
                    {a.severity.length > 0 && <div className="font-mono text-[12px] text-ink3 mt-1 break-all">{a.severity.map((x) => `${x.type ?? ''} ${x.score ?? ''}`.trim()).join(' · ')}</div>}
                  </div>
                ))}
              </div>
            </Section>
          )}

          {d.packages.length > 0 && (
            <Section title="Affected software" sub="The packages the advisories name, with the versions that introduced and fixed the flaw.">
              <div className="overflow-x-auto">
                <table className="w-full text-sm">
                  <thead><tr className="text-left text-xs text-ink3 border-b border-line">
                    <th className="py-2 pr-4 font-semibold">Package</th><th className="py-2 pr-4 font-semibold">Ecosystem</th>
                    <th className="py-2 pr-4 font-semibold">Introduced in</th><th className="py-2 font-semibold">Fixed in</th>
                  </tr></thead>
                  <tbody>
                    {d.packages.map((p) => (
                      <tr key={`${p.ecosystem}:${p.name}`} className="border-b border-line2 last:border-0 align-top">
                        <td className="py-2 pr-4 font-mono text-xs text-ink break-all">{p.name}</td>
                        <td className="py-2 pr-4 text-xs text-ink2">{p.ecosystem || 'not stated'}</td>
                        <td className="py-2 pr-4 font-mono text-xs text-ink2">{p.introduced.join(', ') || 'not stated'}</td>
                        <td className="py-2 font-mono text-xs" style={{ color: p.fixed.length ? 'var(--low)' : 'var(--ink3)' }}>{p.fixed.join(', ') || 'no fixed version stated'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
              {serverCapNote(d.packages.length, d.packages_total) && <p className="text-[12px] text-ink3 mt-2">{d.packages.length} of {d.packages_total} packages listed.</p>}
            </Section>
          )}
        </div>

        {/* who exploits it, and what it means here */}
        <div className="flex flex-col gap-4 min-w-0">
          <Section title="Who is exploiting it" sub="From the threat intelligence this hub holds.">
            {!ti ? <p className="text-sm text-ink3">{NO_INTEL}</p> : (
              <div className="flex flex-col gap-3.5">
                <div className="text-sm" style={{ color: ti.actively_exploited ? 'var(--crit)' : 'var(--ink2)' }}>
                  {ti.actively_exploited ? <b>Reported as actively exploited.</b> : 'Not reported as actively exploited by the sources held.'}
                </div>
                {ti.actors.length > 0 && <Group label="Threat actors">{ti.actors.map((a) => <Chip key={a} fg="var(--info)" bg="var(--panel2)"><Users size={10} className="inline -mt-0.5 mr-0.5" />{a}</Chip>)}</Group>}
                {ti.ransomware.length > 0 && <Group label="Ransomware">{ti.ransomware.map((r) => <Chip key={r} fg="var(--crit)" bg="var(--critbg)">{r}</Chip>)}</Group>}
                {(ti.malware ?? []).length > 0 && <Group label="Malware">{(ti.malware ?? []).map((m) => <Chip key={m} fg="var(--high)" bg="var(--highbg)">{m}</Chip>)}</Group>}
                {ti.campaigns.length > 0 && <Group label="Campaigns">{ti.campaigns.map((c) => <Chip key={c} mono>{c}</Chip>)}</Group>}
                {!intelNames(d) && <p className="text-sm text-ink3">The sources name no actor, ransomware family or campaign for it.</p>}
                {(ti.reports ?? []).length > 0 && (
                  <div>
                    <div className="text-[11px] font-bold uppercase tracking-wide text-ink3 mb-1">Mentioned in</div>
                    <ul className="flex flex-col gap-0.5 text-sm text-ink2 list-disc pl-5">
                      {(ti.reports ?? []).map((r) => <li key={r}>{r}</li>)}
                    </ul>
                    {(ti.reports_total ?? 0) > (ti.reports ?? []).length && <div className="text-[12px] text-ink3 mt-1">and {(ti.reports_total ?? 0) - (ti.reports ?? []).length} more reports.</div>}
                  </div>
                )}
                {(ti.sources ?? []).length > 0 && <div className="text-[12px] text-ink3">Reported by: {(ti.sources ?? []).join(', ')}</div>}
              </div>
            )}
          </Section>

          <Section title="Impact in your environment" sub="Calculated from the resources listed below.">
            {impact.length === 0 ? <p className="text-sm text-ink3">{noAffectedText(d)}</p> : (
              <ul className="flex flex-col gap-1.5 text-sm text-ink2 list-disc pl-5 leading-relaxed">
                {impact.map((l) => <li key={l}>{l}</li>)}
              </ul>
            )}
          </Section>

          {d.references.length > 0 && (
            <Section title="References" sub="Links the advisories give. They open on the publisher’s site.">
              <ul className="flex flex-col gap-1.5">
                {d.references.map((r) => (
                  <li key={r.url} className="text-xs flex items-start gap-1.5 min-w-0">
                    <ExternalLink size={12} className="mt-0.5 shrink-0 text-ink3" />
                    {httpHref(r.url)
                      ? <a href={httpHref(r.url)!} target="_blank" rel="noopener noreferrer" className="text-accent hover:underline break-all">{r.url}</a>
                      : <span className="text-ink2 break-all" title="Not an http or https address, so it is not a link.">{r.url}</span>}
                    {r.type && <span className="text-ink3 shrink-0">{r.type.toLowerCase()}</span>}
                  </li>
                ))}
              </ul>
              {serverCapNote(d.references.length, d.references_total) && <p className="text-[12px] text-ink3 mt-2">{d.references.length} of {d.references_total} references listed.</p>}
            </Section>
          )}
        </div>
      </div>

      {/* where it is */}
      <Card className="overflow-hidden">
        <div className="flex items-start justify-between gap-3 px-5 pt-4 pb-3 flex-wrap">
          <div>
            <h2 className="text-[16px] font-bold text-ink">Affected resources in your environment</h2>
            <p className="text-xs text-ink3 mt-0.5">Every resource recorded with this CVE in the accounts you can see, the most urgent first, with what MonitorCloud found about reaching it.</p>
          </div>
          <Link to="/vulnerabilities" className="text-xs font-semibold text-accent hover:underline flex items-center gap-1 mt-0.5">Vulnerabilities <ArrowRight size={12} /></Link>
        </div>
        {d.affected.length === 0 ? <div className="px-5 pb-5 text-sm text-ink3">{noAffectedText(d)}</div> : (
          <div className="overflow-x-auto">
            <table className="w-full">
              <thead><tr className="text-left text-xs text-ink3 border-y border-line">
                <th className="px-4 py-2.5 font-semibold">Resource</th><th className="px-4 py-2.5 font-semibold">Account</th>
                <th className="px-4 py-2.5 font-semibold">Package · installed → fixed</th><th className="px-4 py-2.5 font-semibold">Reachability</th>
                <th className="px-4 py-2.5 font-semibold text-right">Priority</th>
              </tr></thead>
              <tbody>{rows.shown.map((r) => <AffectedRow key={`${r.account}:${r.node_id}:${r.package}`} r={r} />)}</tbody>
            </table>
          </div>
        )}
        {(rows.note || serverCut) && (
          <div className="px-5 py-3 text-[12px] text-ink3">
            {rows.note ? `${rows.note} resources, on the Vulnerabilities screen.` : ''}{serverCut ? ` The hub listed ${d.affected.length} of ${d.affected_total}.` : ''}
          </div>
        )}
      </Card>
    </>
  )
}

export function CveDetail() {
  const { cve = '' } = useParams()
  const { data, loading, error } = useFetch<TCve>(() => api.cveDetail(cve), [cve])
  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <Link to="/threat-intel" className="inline-flex items-center gap-1.5 text-sm font-semibold text-accent hover:underline mb-4">
        <ArrowLeft size={15} /> Threat Intel
      </Link>
      {loading ? <Loader /> : error ? <ErrorNote title={`${cve} could not be shown`} msg={error} /> : data ? <Body d={data} /> : null}
    </div>
  )
}
