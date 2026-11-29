import { type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import {
  ArrowLeft, Target, Waypoints, Bug, Settings2, Wrench, Scissors, Lock, Unlock, ShieldAlert,
} from 'lucide-react'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote } from '../components/ui'
import { SeverityChip, ChokeRow } from '../components/paths'
import {
  Section, Nothing, Unread, Attack, Vulnerabilities, Misconfig, Resolution, VULN_ROWS,
} from '../components/assetSections'
import { nodeMeta } from '../lib/nodes'
import { capNote } from '../lib/cap'
import { assetDetail, vulnFix, detailLimits, mayClaimNoFix } from '../lib/surfaceDetail'
import { vulnCutNote } from '../lib/vulns'
import type { SurfaceAsset } from '../api/types'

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
      <div className="mt-3 font-mono text-[12px] text-ink3 break-all">{a.id}</div>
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
  const vulns = useFetch(() => api.listVulnsView(account), [account])

  const back = (
    <Link to="/attack-surface" className="inline-flex items-center gap-1.5 text-xs font-semibold text-accent hover:underline mb-4">
      <ArrowLeft size={13} /> Attack Surface
    </Link>
  )
  const frame = (body: ReactNode) => <div className="p-6 md:p-8 max-w-[1440px] mx-auto">{back}{body}</div>

  if (!account || !id) return frame(<ErrorNote msg="This link does not name an asset. Open an asset from the Attack Surface list." />)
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
                        catalog.data ?? [], vulns.data?.vulns ?? [])
  // What this page could not check: the summary lists the top ten choke points only, the
  // scan's path list may be partial, and the hub may have cut the vulnerability list.
  const limits = detailLimits(summary.loading || summary.error ? null : summary.data)
  const vulnsCut = vulns.data ? vulnCutNote(vulns.data, 'The vulnerabilities on this page') : null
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
            This page shows what an attacker on the internet can do from this asset, what is wrong on the resources on the path, and what to change.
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
            ? <Nothing>{limits.pathsPartial
                ? 'No path in the scan\u2019s list starts at this asset. It is reachable from the internet. Whether a route leads from it to crown-jewel data or to an administrator capability is not established, because the list is partial.'
                : 'No ranked path starts at this asset. It is reachable from the internet, but the scan found no route from it to crown-jewel data or to an administrator capability. This covers only the paths the engine ranks. It is not a guarantee.'}</Nothing>
            : d.attacks.map((p, i) => <Attack key={i} p={p} account={account} />)}
        {!paths.loading && !paths.error && limits.pathsNote && <Nothing>{limits.pathsNote}</Nothing>}
      </Section>

      <Section n="03" icon={<Bug size={14} />} title="Vulnerabilities" count={vulns.error ? undefined : d.vulnerabilities.length}>
        {vulns.loading ? <Loader />
          : vulns.error ? <Unread what="Vulnerabilities" error={vulns.error} />
          : d.vulnerabilities.length === 0
            ? <Nothing>No vulnerability is recorded on this asset or on a resource that its paths pass through. The hub holds vulnerabilities from the scan's own engines and from ingested scanner results. A resource that none of them covered shows none here.</Nothing>
            : <Vulnerabilities rows={d.vulnerabilities} />}
        {vulnsCut && <Nothing>{vulnsCut} A vulnerability on this asset or its paths may be among the rows the hub did not send.</Nothing>}
      </Section>

      <Section n="04" icon={<Settings2 size={14} />} title="Misconfigurations" count={catalog.error ? undefined : d.misconfigurations.length}>
        {catalog.loading ? <Loader />
          : catalog.error ? <Unread what="Findings" error={catalog.error} />
          : d.misconfigurations.length === 0
            ? <Nothing>No failing check names this asset or a resource that its paths pass through.</Nothing>
            : d.misconfigurations.map((m) => <Misconfig key={m.entry.check_id} m={m} />)}
      </Section>

      <Section n="05" icon={<Wrench size={14} />} title="Resolution">
        {d.chokes.length > 0 && (
          <Card className="p-4">
            <div className="flex items-center gap-1.5 text-sm font-bold text-ink mb-1"><Scissors size={14} /> Cut the path first</div>
            <p className="text-xs text-ink2 mb-3">Fixing one of these resources cuts the most paths, including the paths from this asset.</p>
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
          <Nothing>
            {mayClaimNoFix(limits, { summaryUnread: Boolean(summary.error), vulnsCut: vulnsCut !== null }) ? 'No item above has a recorded fix. ' : ''}
            If the asset does not need to be public, remove its public entry point. That closes the exposure, whatever resources are behind it.
          </Nothing>
        )}
        {limits.chokesNote && <Nothing>{limits.chokesNote}</Nothing>}
        {summary.error && <Unread what="Choke points" error={summary.error} />}
      </Section>
    </>,
  )
}
