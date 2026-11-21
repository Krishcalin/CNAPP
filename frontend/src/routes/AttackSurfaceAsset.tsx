import { type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import {
  ArrowLeft, Target, Waypoints, Bug, Settings2, Wrench, Scissors, Lock, Unlock, ShieldAlert,
} from 'lucide-react'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Chip, CopyField, SectionLabel } from '../components/ui'
import { SeverityChip, PathBadges, PathChain, ChokeRow } from '../components/paths'
import { nodeMeta } from '../lib/nodes'
import { sevColor } from '../lib/format'
import { pathId } from '../lib/deeplink'
import { capNote } from '../lib/cap'
import { assetDetail, vulnFix, type Misconfiguration } from '../lib/surfaceDetail'
import type { SurfaceAsset, IngestedVuln, AttackPath } from '../api/types'

const VULN_ROWS = 25

/** A section that could not be read says so; it is never rendered as an empty list. */
function Unread({ what, error }: { what: string; error: string }) {
  return <ErrorNote msg={`${what} could not be read, so none are shown here: ${error}`} />
}

function Section({ n, icon, title, count, children }: {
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

function Nothing({ children }: { children: ReactNode }) {
  return <Card className="p-4 text-sm text-ink2">{children}</Card>
}

function Exposure({ a }: { a: SurfaceAsset }) {
  const ex = a.exposure
  const rows: [string, string][] = [
    ['How it is reachable', ex.basis],
    ['Open ports', ex.ports ?? ''],
    ['Scheme', ex.scheme ?? ''],
    ['Authentication', ex.auth_posture ?? ''],
    ['Address', ex.ip_kind ? `${ex.ip_kind}${ex.stable ? ' (stable)' : ''}` : ''],
    ['Address family', ex.family ?? ''],
    ['Sensitive services', ex.sensitive_services.join(', ')],
  ]
  return (
    <Card className="p-5">
      <div className="flex flex-wrap items-center gap-3 mb-3 text-sm">
        <span className="inline-flex items-center gap-1 font-semibold"
              style={{ color: a.reachability === 'unconditional' ? 'var(--crit)' : 'var(--med)' }}>
          {a.reachability === 'unconditional' ? <Unlock size={14} /> : <Lock size={14} />}
          {a.reachability === 'unconditional'
            ? 'Reachable from the internet now'
            : 'Reachable only when a condition on the rule is met'}
        </span>
        {a.validated_exploit_path && (
          <span className="inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-bold"
                style={{ color: 'var(--crit)', background: 'var(--critbg)' }}>
            <ShieldAlert size={12} /> VALIDATED EXPLOIT PATH
          </span>
        )}
      </div>
      <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-x-6 gap-y-2 text-sm">
        {rows.filter(([, v]) => v).map(([k, v]) => (
          <div key={k}>
            <dt className="text-xs uppercase tracking-wide text-ink3">{k}</dt>
            <dd className="font-mono text-ink break-all">{v}</dd>
          </div>
        ))}
      </dl>
      <div className="mt-3 font-mono text-[11px] text-ink3 break-all">{a.id}</div>
    </Card>
  )
}

function Attack({ p, account }: { p: AttackPath; account: string }) {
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

function Vulnerabilities({ rows }: { rows: IngestedVuln[] }) {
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

function Misconfig({ m }: { m: Misconfiguration }) {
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

function Resolution({ m }: { m: Misconfiguration }) {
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

export function AttackSurfaceAsset() {
  const [qs] = useSearchParams()
  const account = qs.get('account') ?? ''
  const id = qs.get('id') ?? ''
  const surface = useFetch(() => api.externalSurface(account), [account])
  const paths = useFetch(() => api.paths(account), [account])
  const summary = useFetch(() => api.accountSummary(account), [account])
  const catalog = useFetch(() => api.findings(account), [account])
  const vulns = useFetch(() => api.listVulns(account), [account])

  const back = (
    <Link to="/attack-surface" className="inline-flex items-center gap-1.5 text-xs font-semibold text-accent hover:underline mb-4">
      <ArrowLeft size={13} /> Attack Surface
    </Link>
  )
  const frame = (body: ReactNode) => <div className="p-6 md:p-8 max-w-[1440px] mx-auto">{back}{body}</div>

  if (!account || !id) return frame(<ErrorNote msg="This link names no asset. Open one from the Attack Surface list." />)
  if (surface.loading) return <Loader />
  if (surface.error) return frame(<ErrorNote msg={`The attack surface of account ${account} could not be read: ${surface.error}`} />)
  const asset = surface.data?.assets.find((a) => a.id === id)
  if (!asset) {
    return frame(<Card className="p-5 text-sm text-ink2">
      Account <b className="text-ink font-mono">{account}</b> has no internet-facing asset with this id in its latest scan.
      It may no longer be exposed, or the link is from an earlier scan.
      <div className="mt-2 font-mono text-xs text-ink3 break-all">{id}</div>
    </Card>)
  }

  const d = assetDetail(id, paths.data ?? [], summary.data?.choke_points ?? [],
                        catalog.data ?? [], vulns.data ?? [])
  const meta = nodeMeta(asset.kind)
  const Icon = meta.icon
  const fixes = d.misconfigurations.filter((m) => m.entry.steps.length > 0 || m.entry.remediation_cmd)
  const fixable = d.vulnerabilities.filter((v) => !v.suppressed && vulnFix(v))

  return frame(
    <>
      <div className="mb-6 flex items-start gap-3">
        <span className="grid place-items-center h-10 w-10 rounded-xl shrink-0" style={{ background: 'var(--panel2)', color: meta.tone }}>
          <Icon size={20} />
        </span>
        <div className="min-w-0">
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2 flex-wrap">
            <Target size={20} className="text-accent" /> {asset.label} <SeverityChip sev={asset.severity} />
          </h1>
          <p className="text-ink2 text-sm mt-1">
            {meta.label}{asset.region ? ` in ${asset.region}` : ''}, account <span className="font-mono">{account}</span>.
            What an attacker on the internet can do from this asset, what is wrong on the resources along the way, and what to change.
          </p>
        </div>
      </div>

      <Section n="01" icon={<Target size={14} />} title="Exposure">
        <Exposure a={asset} />
      </Section>

      <Section n="02" icon={<Waypoints size={14} />} title="Possible attacks" count={paths.error ? undefined : d.attacks.length}>
        {paths.loading ? <Loader />
          : paths.error ? <Unread what="Attack paths" error={paths.error} />
          : d.attacks.length === 0
            ? <Nothing>No ranked path starts at this asset: it is reachable from the internet, and the scan found no route from it to crown-jewel data or to an administrator capability. That is a statement about the paths the engine ranks, not a guarantee.</Nothing>
            : d.attacks.map((p, i) => <Attack key={i} p={p} account={account} />)}
      </Section>

      <Section n="03" icon={<Bug size={14} />} title="Vulnerabilities" count={vulns.error ? undefined : d.vulnerabilities.length}>
        {vulns.loading ? <Loader />
          : vulns.error ? <Unread what="Vulnerabilities" error={vulns.error} />
          : d.vulnerabilities.length === 0
            ? <Nothing>No vulnerability is recorded on this asset or on a resource its paths cross. The hub holds vulnerabilities from the scan's own engines and from ingested scanner results; a resource none of them covered has none here.</Nothing>
            : <Vulnerabilities rows={d.vulnerabilities} />}
      </Section>

      <Section n="04" icon={<Settings2 size={14} />} title="Misconfigurations" count={catalog.error ? undefined : d.misconfigurations.length}>
        {catalog.loading ? <Loader />
          : catalog.error ? <Unread what="Findings" error={catalog.error} />
          : d.misconfigurations.length === 0
            ? <Nothing>No failing check names this asset or a resource its paths cross.</Nothing>
            : d.misconfigurations.map((m) => <Misconfig key={m.entry.check_id} m={m} />)}
      </Section>

      <Section n="05" icon={<Wrench size={14} />} title="Resolution">
        {d.chokes.length > 0 && (
          <Card className="p-4">
            <div className="flex items-center gap-1.5 text-sm font-bold text-ink mb-1"><Scissors size={14} /> Cut the path first</div>
            <p className="text-xs text-ink2 mb-3">Fixing one of these resources severs the most paths, including the ones from this asset.</p>
            <div className="flex flex-col gap-2.5">
              {d.chokes.map((c) => (
                <div key={c.node_id}>
                  <ChokeRow c={c} />
                  {c.remediation_hint && <p className="text-xs text-ink2 mt-1 pl-1">{c.remediation_hint}</p>}
                </div>
              ))}
            </div>
          </Card>
        )}
        {fixes.map((m) => <Resolution key={m.entry.check_id} m={m} />)}
        {fixable.length > 0 && (
          <Card className="p-4">
            <div className="text-sm font-bold text-ink mb-2">Patch the vulnerable packages</div>
            <ul className="flex flex-col gap-1 text-sm text-ink2">
              {fixable.slice(0, VULN_ROWS).map((v) => (
                <li key={`${v.node_id}|${v.cve}|${v.package}`}><span className="font-mono text-ink">{v.cve}</span>: {vulnFix(v)}</li>
              ))}
            </ul>
            {capNote(Math.min(VULN_ROWS, fixable.length), fixable.length) && (
              <div className="text-xs text-ink3 mt-2">{capNote(Math.min(VULN_ROWS, fixable.length), fixable.length)}</div>
            )}
          </Card>
        )}
        {d.chokes.length === 0 && fixes.length === 0 && fixable.length === 0 && (
          <Nothing>Nothing above carries a recorded fix. If the asset does not need to be public, remove its public entry point; that closes the exposure whatever lies behind it.</Nothing>
        )}
        {summary.error && <Unread what="Choke points" error={summary.error} />}
      </Section>
    </>,
  )
}
