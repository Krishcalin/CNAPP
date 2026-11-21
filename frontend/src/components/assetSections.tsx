/**
 * The sections of a single-asset page (an internet-facing asset, a virtual machine): its
 * attacks, vulnerabilities, misconfigurations and fixes. Shared so the pages read alike
 * and a section that could not be loaded says so the same way everywhere.
 */
import { type ReactNode } from 'react'
import { Link } from 'react-router'
import { Card, ErrorNote, Chip, CopyField, SectionLabel } from './ui'
import { SeverityChip, PathBadges, PathChain } from './paths'
import { nodeMeta } from '../lib/nodes'
import { sevColor } from '../lib/format'
import { pathId } from '../lib/deeplink'
import { capNote } from '../lib/cap'
import { vulnFix, type Misconfiguration } from '../lib/surfaceDetail'
import type { IngestedVuln, AttackPath } from '../api/types'

export const VULN_ROWS = 25

/** A section that could not be read says so; it is never rendered as an empty list. */
export function Unread({ what, error }: { what: string; error: string }) {
  return <ErrorNote msg={`${what} could not be read, so none are shown here: ${error}`} />
}

export function Section({ n, icon, title, count, children }: {
  n: string; icon: ReactNode; title: string; count?: number; children: ReactNode
}) {
  return (
    <section className="mb-7">
      <SectionLabel n={n}>
        <span className="inline-flex items-center gap-1.5">{icon}{title}{count !== undefined && <span className="text-ink3 font-normal"> · {count}</span>}</span>
      </SectionLabel>
      <div className="flex flex-col gap-3">{children}</div>
    </section>
  )
}

export function Nothing({ children }: { children: ReactNode }) {
  return <Card className="p-4 text-sm text-ink2">{children}</Card>
}

export function Attack({ p, account }: { p: AttackPath; account: string }) {
  return (
    <Card className="p-4 flex flex-col gap-2.5">
      <div className="flex items-center gap-2 flex-wrap">
        <SeverityChip sev={p.severity} />
        <span className="font-mono text-lg font-extrabold tabular-nums" style={{ color: sevColor(p.severity) }}>{Math.round(p.score)}</span>
        <PathBadges p={p} />
        <span className="ml-auto text-xs text-ink3">
          ends at {p.terminal_kind === 'data' ? 'crown-jewel data' : 'an administrator capability'}
        </span>
      </div>
      <PathChain nodes={p.nodes} terminalKind={p.terminal_kind} />
      {p.rationale && <p className="text-xs text-ink2 leading-relaxed">{p.rationale}</p>}
      <div className="flex items-center gap-1.5 flex-wrap">
        {(p.driving_findings ?? []).map((c) => <Chip key={c} mono>{c}</Chip>)}
        <Link to={`/attack-paths?scope=${encodeURIComponent(account)}&path=${encodeURIComponent(pathId(p))}`}
              className="ml-auto text-xs font-semibold text-accent hover:underline">
          Open the path and its graph
        </Link>
      </div>
    </Card>
  )
}

export function Vulnerabilities({ rows }: { rows: IngestedVuln[] }) {
  const shown = rows.slice(0, VULN_ROWS)
  return (
    <Card className="p-0 overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left text-xs uppercase tracking-wide text-ink3 border-b border-line">
            <th className="px-4 py-2.5">CVE</th><th className="px-3 py-2.5">Severity</th>
            <th className="px-3 py-2.5">Package</th><th className="px-3 py-2.5">On</th>
            <th className="px-3 py-2.5">Fix</th>
          </tr>
        </thead>
        <tbody>
          {shown.map((v) => (
            <tr key={`${v.node_id}|${v.cve}|${v.package}`} className="border-b border-line2 last:border-0 align-top">
              <td className="px-4 py-2.5 font-mono text-ink whitespace-nowrap">
                {v.cve}
                <span className="ml-1.5 inline-flex gap-1">
                  {v.kev && <Chip fg="var(--crit)" bg="var(--critbg)">KEV</Chip>}
                  {v.suppressed && <Chip>suppressed by VEX</Chip>}
                </span>
              </td>
              <td className="px-3 py-2.5"><SeverityChip sev={v.severity} /></td>
              <td className="px-3 py-2.5 font-mono text-xs text-ink2">{v.package} {v.installed_version}</td>
              <td className="px-3 py-2.5 font-mono text-xs text-ink2 break-all">{nodeMeta(v.node_kind).label} {v.node_id.split('/').pop()}</td>
              <td className="px-3 py-2.5 text-xs text-ink2">
                {vulnFix(v) ?? <span className="text-ink3">No fixed version is recorded for this package.</span>}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      {capNote(shown.length, rows.length) && (
        <div className="px-4 py-2 text-xs text-ink3 border-t border-line">{capNote(shown.length, rows.length)}, ranked known-exploited first. The Vulnerabilities screen lists them all.</div>
      )}
    </Card>
  )
}

export function Misconfig({ m }: { m: Misconfiguration }) {
  const e = m.entry
  return (
    <Card className="p-4 flex flex-col gap-2.5">
      <div className="flex items-center gap-2 flex-wrap">
        <span className="font-mono font-extrabold text-ink">{e.check_id}</span>
        <SeverityChip sev={e.severity} />
        <Chip>{e.section}</Chip>
        {m.drives && <Chip fg="var(--crit)" bg="var(--critbg)">drives an attack from this asset</Chip>}
      </div>
      {m.found.length > 0 ? (
        <ul className="flex flex-col gap-1.5">
          {m.found.map((f, i) => (
            <li key={i} className="rounded-lg border border-line px-3 py-2" style={{ background: 'var(--panel2)' }}>
              <div className="font-mono text-xs font-semibold text-ink break-all">{f.resource}</div>
              {f.message
                ? <p className="text-sm text-ink2 leading-relaxed mt-1 break-words">{f.message}</p>
                : <p className="text-xs text-ink3 mt-1">This scan recorded the resource but not what was found on it.</p>}
            </li>
          ))}
        </ul>
      ) : (
        <p className="text-xs text-ink3">
          The engine names this check as a driver of a path from this asset. Its findings name no resource on the path by id.
        </p>
      )}
      {e.risk && <p className="text-sm text-ink2 leading-relaxed"><b className="text-ink">Risk. </b>{e.risk}</p>}
      {e.impact && <p className="text-sm text-ink2 leading-relaxed"><b className="text-ink">Business impact. </b>{e.impact}</p>}
    </Card>
  )
}

export function Resolution({ m }: { m: Misconfiguration }) {
  const e = m.entry
  if (e.steps.length === 0 && !e.remediation_cmd) return null
  return (
    <Card className="p-4 flex flex-col gap-2.5">
      <div className="flex items-center gap-2 flex-wrap">
        <span className="text-sm font-bold text-ink">Fix {e.check_id}</span>
        <SeverityChip sev={e.severity} />
        {m.found.length > 0 && (
          <span className="text-xs text-ink3 font-mono break-all">on {m.found.map((f) => f.resource).join(', ')}</span>
        )}
      </div>
      {e.steps.length > 0 && (
        <ol className="flex flex-col gap-2">
          {e.steps.map((s, i) => (
            <li key={i} className="flex gap-3 text-sm text-ink2">
              <span className="shrink-0 h-5 w-5 rounded-full grid place-items-center text-[11px] font-mono font-bold mt-0.5" style={{ background: 'var(--accentdim)', color: 'var(--accent)' }}>{i + 1}</span>
              <span className="leading-relaxed break-words">{s}</span>
            </li>
          ))}
        </ol>
      )}
      {e.remediation_cmd && <CopyField text={e.remediation_cmd} />}
    </Card>
  )
}

