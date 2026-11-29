import { type ReactNode } from 'react'
import { Link, useSearchParams } from 'react-router'
import {
  ArrowLeft, Server, Waypoints, Bug, Settings2, Wrench, Scissors, ShieldPlus, RefreshCw, Network,
} from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Chip, CopyField } from '../components/ui'
import { SeverityChip, ChokeRow } from '../components/paths'
import {
  Section, Nothing, Unread, Attack, Vulnerabilities, Misconfig, Resolution, VULN_ROWS,
} from '../components/assetSections'
import { nodeMeta, shortLabel, prettyRel } from '../lib/nodes'
import { relTime } from '../lib/format'
import { capNote } from '../lib/cap'
import { ageDays, patchCollection, AGE_WITHHELD, PATCH_SEVERITIES, type PatchInstance as Instance, type PatchState } from '../lib/patch'
import { instanceDetail, seg, vulnFix, detailLimits, mayClaimNoFix } from '../lib/surfaceDetail'
import { vulnCutNote } from '../lib/vulns'
import type { GraphFull } from '../api/types'

const STATE: Record<PatchState, { label: string; fg: string; bg: string; meaning: string }> = {
  COMPLIANT: { label: 'Compliant', fg: 'var(--low)', bg: 'var(--lowbg)',
    meaning: 'Every patch its baseline approves is installed.' },
  NON_COMPLIANT: { label: 'Non-compliant', fg: 'var(--crit)', bg: 'var(--critbg)',
    meaning: 'One or more patches its baseline approves are missing.' },
  SCAN_FAILED: { label: 'Scan failed', fg: 'var(--high)', bg: 'var(--highbg)',
    meaning: 'Patch Manager could not assess this machine, so what it is missing is not known.' },
  UNMANAGED: { label: 'Unmanaged', fg: 'var(--ink3)', bg: 'var(--panel2)',
    meaning: 'This machine is not managed by Systems Manager, so its patch state is not known.' },
}

/** The values of a graph node worth a line: scalars only, never the bookkeeping keys. */
function nodeFacts(node: Record<string, unknown>): [string, string][] {
  const skip = new Set(['id', 'kind', 'account', 'label'])
  return Object.entries(node)
    .filter(([k, v]) => !skip.has(k) && v !== null && v !== '' && ['string', 'number', 'boolean'].includes(typeof v))
    .map(([k, v]) => [k.replace(/_/g, ' '), String(v)] as [string, string])
    .sort((a, b) => a[0].localeCompare(b[0]))
}

function Asset({ i, graph, graphError }: { i: Instance; graph: GraphFull | null; graphError: string | null }) {
  const st = STATE[i.state]
  const node = graph?.nodes.find((n) => seg(n.id) === seg(i.id))
  const edges = node ? graph!.edges.filter((e) => e.source === node.id || e.target === node.id) : []
  const rows: [string, string][] = [
    ['Instance', i.id], ['Account', i.account], ['Environment', i.environment],
    ['Operating system', i.os_family], ['Patch group', i.patch_group],
    ['Last patch scan', i.last_scan_epoch ? relTime(i.last_scan_epoch) : 'never'],
    ['Reboot', i.reboot_pending ? 'pending: installed patches are not active until it restarts' : 'not pending'],
  ]
  return (
    <>
      <Card className="p-5">
        <div className="flex items-center gap-2 flex-wrap mb-3 text-sm">
          <span className="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-xs font-semibold" style={{ color: st.fg, background: st.bg }}>{st.label}</span>
          <span className="text-ink2">{i.note ?? st.meaning}</span>
        </div>
        <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-x-6 gap-y-2 text-sm">
          {rows.map(([k, v]) => (
            <div key={k}><dt className="text-xs uppercase tracking-wide text-ink3">{k}</dt><dd className="text-ink break-words">{v}</dd></div>
          ))}
        </dl>
      </Card>
      <Card className="p-5">
        <div className="flex items-center gap-1.5 text-sm font-bold text-ink mb-2"><Network size={14} /> In the security graph</div>
        {graphError ? <Unread what="The security graph" error={graphError} />
          : !node ? (
            <p className="text-sm text-ink2">
              The latest scan of account <span className="font-mono">{i.account}</span> holds no graph node for this instance,
              so its network exposure, role and relationships are not known here. The patch data above comes from Systems Manager, which is read separately.
            </p>
          ) : (
            <>
              <dl className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-x-6 gap-y-2 text-sm mb-3">
                {nodeFacts(node).map(([k, v]) => (
                  <div key={k}><dt className="text-xs uppercase tracking-wide text-ink3">{k}</dt><dd className="font-mono text-ink break-all">{v}</dd></div>
                ))}
              </dl>
              {edges.length === 0 ? <p className="text-xs text-ink3">No relationship to another resource is recorded.</p> : (
                <div className="flex flex-col gap-1.5">
                  {edges.map((e, k) => {
                    const outward = e.source === node.id
                    return (
                      <div key={k} className="flex items-center gap-2 text-xs">
                        <span className="font-mono text-ink3">{i.name}</span>
                        <span className="ow-grad-text font-bold">{outward ? '→' : '←'}</span>
                        <Chip>{prettyRel(e.kind)}</Chip>
                        <span className="font-mono text-ink">{shortLabel(outward ? e.target : e.source)}</span>
                        <span className="text-ink3">{nodeMeta(graph!.nodes.find((n) => n.id === (outward ? e.target : e.source))?.kind ?? '').label}</span>
                      </div>
                    )
                  })}
                </div>
              )}
            </>
          )}
      </Card>
    </>
  )
}

function Patches({ i, asOf }: { i: Instance; asOf: number }) {
  const order = (s: string) => PATCH_SEVERITIES.indexOf(s as typeof PATCH_SEVERITIES[number])
  const rows = [...i.missing].sort((a, b) => order(a.severity) - order(b.severity) || a.released_epoch - b.released_epoch)
  return (
    <Card className="p-0 overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left text-xs uppercase tracking-wide text-ink3 border-b border-line">
            <th className="px-4 py-2.5">Patch</th><th className="px-3 py-2.5">Severity</th>
            <th className="px-3 py-2.5">Title</th><th className="px-3 py-2.5">Class</th>
            <th className="px-3 py-2.5">Released</th><th className="px-3 py-2.5">Fixes</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((p) => (
            <tr key={p.id} className="border-b border-line2 last:border-0 align-top">
              <td className="px-4 py-2.5 font-mono text-ink whitespace-nowrap">{p.id}</td>
              <td className="px-3 py-2.5"><SeverityChip sev={p.severity} /></td>
              <td className="px-3 py-2.5 text-ink2">{p.title}</td>
              <td className="px-3 py-2.5 text-xs text-ink2">{p.classification}</td>
              <td className="px-3 py-2.5 text-xs text-ink2 whitespace-nowrap tabular-nums">
                {asOf ? `${ageDays(p.released_epoch, asOf)} days ago`
                  : <span title={AGE_WITHHELD}>{new Date(p.released_epoch * 1000).toISOString().split('T')[0]}</span>}
              </td>
              <td className="px-3 py-2.5 font-mono text-xs text-ink2">{p.cve || <span className="text-ink3 font-sans">no CVE named</span>}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </Card>
  )
}

export function PatchInstance() {
  const { scope } = useScope()
  const [qs] = useSearchParams()
  const account = qs.get('account') ?? ''
  const id = qs.get('id') ?? ''
  // the patch dataset of the instance's own account, whatever scope the list was opened in
  const patch = useFetch(() => api.patchOverview(account), [account])
  const graph = useFetch(() => api.graph(account), [account])
  const paths = useFetch(() => api.paths(account), [account])
  const summary = useFetch(() => api.accountSummary(account), [account])
  const catalog = useFetch(() => api.findings(account), [account])
  const vulns = useFetch(() => api.listVulnsView(account), [account])

  const back = (
    <Link to={`/patch-management?scope=${encodeURIComponent(scope)}`} className="inline-flex items-center gap-1.5 text-xs font-semibold text-accent hover:underline mb-4">
      <ArrowLeft size={13} /> Patch Management
    </Link>
  )
  const frame = (body: ReactNode) => <div className="p-6 md:p-8 max-w-[1440px] mx-auto">{back}{body}</div>

  if (!account || !id) return frame(<ErrorNote msg="This link names no machine. Open one from the Patch Management list." />)
  if (patch.loading) return <Loader />
  if (patch.error) return frame(<ErrorNote msg={`The patch data of account ${account} could not be read: ${patch.error}`} />)
  const i = patch.data?.instances.find((x) => x.id === id && x.account === account)
  const col = patch.data ? patchCollection(patch.data) : null
  if (!i && col?.state === 'not_collected') {
    return frame(<Card className="p-5 text-sm text-ink2">
      Patch compliance was not collected for account <b className="text-ink font-mono">{account}</b>, so there is no patch data on machine <b className="text-ink font-mono">{id}</b>.
      <div className="mt-2">{col.reason}</div>
    </Card>)
  }
  if (!i) {
    return frame(<Card className="p-5 text-sm text-ink2">
      Account <b className="text-ink font-mono">{account}</b> has no machine <b className="text-ink font-mono">{id}</b> in its patch data.
      It may have been terminated, or the link is from an earlier scan.
      {col?.state === 'partial' && <div className="mt-2">This scan read patch compliance in part{col.regions.length ? ` (${col.regions.join(', ')} not read)` : ''}, so the machine may be in a region that was not read.</div>}
    </Card>)
  }

  const d = instanceDetail(i.id, [i.name], paths.data ?? [], summary.data?.choke_points ?? [],
                           catalog.data ?? [], vulns.data?.vulns ?? [])
  // What this page could not check: the summary lists the top ten choke points only, the
  // scan's path list may be partial, and the hub may have cut the vulnerability list.
  const limits = detailLimits(summary.loading || summary.error ? null : summary.data)
  const vulnsCut = vulns.data ? vulnCutNote(vulns.data, 'The vulnerabilities on this page') : null
  const assessable = i.state === 'COMPLIANT' || i.state === 'NON_COMPLIANT'
  const fixes = d.misconfigurations.filter((m) => m.entry.steps.length > 0 || m.entry.remediation_cmd)
  const fixable = d.vulnerabilities.filter((v) => !v.suppressed && vulnFix(v))
  const install = `aws ssm send-command --document-name "AWS-RunPatchBaseline" --targets "Key=InstanceIds,Values=${i.id}" --parameters "Operation=Install,RebootOption=RebootIfNeeded"`

  return frame(
    <>
      <div className="mb-6 flex items-start gap-3">
        <span className="grid place-items-center h-10 w-10 rounded-xl shrink-0" style={{ background: 'var(--panel2)', color: 'var(--accent)' }}>
          <Server size={20} />
        </span>
        <div className="min-w-0">
          <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2 flex-wrap">
            {i.name}
            {i.reboot_pending && <RefreshCw size={16} style={{ color: 'var(--high)' }} aria-label="reboot pending" />}
          </h1>
          <p className="text-ink2 text-sm mt-1">
            {i.os_family} virtual machine <span className="font-mono">{i.id}</span> in account <span className="font-mono">{account}</span>.
            What it is, the patches it is missing, and the vulnerabilities, misconfigurations and attack paths the latest scan holds on it.
          </p>
        </div>
      </div>

      <Section n="01" icon={<Server size={14} />} title="Asset">
        <Asset i={i} graph={graph.data} graphError={graph.error} />
      </Section>

      <Section n="02" icon={<ShieldPlus size={14} />} title="Missing patches" count={assessable ? i.missing.length : undefined}>
        {!assessable
          ? <Nothing>{i.note ?? STATE[i.state].meaning} No list of missing patches exists for it. This does not mean that no patch is missing.</Nothing>
          : i.missing.length === 0
            ? <Nothing>No approved patch is missing as of the last patch scan ({i.last_scan_epoch ? relTime(i.last_scan_epoch) : 'never run'}).</Nothing>
            : <Patches i={i} asOf={i.as_of_epoch || patch.data!.as_of_epoch || 0} />}
      </Section>

      <Section n="03" icon={<Bug size={14} />} title="Vulnerabilities" count={vulns.error ? undefined : d.vulnerabilities.length}>
        {vulns.loading ? <Loader />
          : vulns.error ? <Unread what="Vulnerabilities" error={vulns.error} />
          : d.vulnerabilities.length === 0
            ? <Nothing>No vulnerability is recorded on this machine by the scan's own engines or by an ingested scanner result. The CVEs its missing patches fix are listed with the patches above.</Nothing>
            : <Vulnerabilities rows={d.vulnerabilities} />}
        {vulnsCut && <Nothing>{vulnsCut} A vulnerability on this machine may be among the rows the hub did not send.</Nothing>}
      </Section>

      <Section n="04" icon={<Settings2 size={14} />} title="Misconfigurations" count={catalog.error ? undefined : d.misconfigurations.length}>
        {catalog.loading ? <Loader />
          : catalog.error ? <Unread what="Findings" error={catalog.error} />
          : d.misconfigurations.length === 0
            ? <Nothing>No failing check in the latest scan names this machine by its instance id or its name.</Nothing>
            : d.misconfigurations.map((m) => <Misconfig key={m.entry.check_id} m={m} />)}
      </Section>

      <Section n="05" icon={<Waypoints size={14} />} title="Attack paths through this machine" count={paths.error ? undefined : d.attacks.length}>
        {paths.loading ? <Loader />
          : paths.error ? <Unread what="Attack paths" error={paths.error} />
          : d.attacks.length === 0
            ? <Nothing>{limits.pathsPartial ? 'No attack path in the scan\u2019s list goes through this machine.' : 'No ranked attack path goes through this machine.'}</Nothing>
            : d.attacks.map((p, k) => <Attack key={k} p={p} account={account} />)}
        {!paths.loading && !paths.error && limits.pathsNote && <Nothing>{limits.pathsNote}</Nothing>}
      </Section>

      <Section n="06" icon={<Wrench size={14} />} title="Resolution">
        {assessable && i.missing.length > 0 && (
          <Card className="p-4 flex flex-col gap-2.5">
            <div className="text-sm font-bold text-ink">Install the missing patches</div>
            <p className="text-sm text-ink2 leading-relaxed">
              Run the patch baseline against this machine in a maintenance window. The command installs every approved missing patch
              and restarts the machine if a patch needs it, so plan a time for it. MonitorCloud does not run the command for you.
            </p>
            <CopyField text={install} />
          </Card>
        )}
        {i.reboot_pending && (
          <Card className="p-4 text-sm text-ink2">
            <b className="text-ink">Restart the machine. </b>
            Patches are installed and need a restart. Until the restart, the running kernel or services are still unpatched.
          </Card>
        )}
        {d.chokes.length > 0 && (
          <Card className="p-4">
            <div className="flex items-center gap-1.5 text-sm font-bold text-ink mb-2"><Scissors size={14} /> This machine is a choke point</div>
            <div className="flex flex-col gap-2.5">
              {d.chokes.map((c) => (
                <div key={c.node_id}><ChokeRow c={c} />{c.remediation_hint && <p className="text-xs text-ink2 mt-1 pl-1">{c.remediation_hint}</p>}</div>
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
        {!(assessable && i.missing.length > 0) && !i.reboot_pending && d.chokes.length === 0 && fixes.length === 0 && fixable.length === 0
          && mayClaimNoFix(limits, { summaryUnread: Boolean(summary.error), vulnsCut: vulnsCut !== null }) && (
          <Nothing>No item on this page has a recorded fix.</Nothing>
        )}
        {limits.chokesNote && <Nothing>{limits.chokesNote}</Nothing>}
        {summary.error && <Unread what="Choke points" error={summary.error} />}
      </Section>
    </>,
  )
}
