import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty } from '../components/ui'
import { FindingDetail } from '../components/FindingDetail'
import { FindingRow } from './Findings'
import { sevColor } from '../lib/format'
import { linkFor, useDeepLinkPanel, pathLinks } from '../lib/deeplink'
import type { PathLink } from '../lib/deeplink'
import { findingInDashboard, type DashboardSpec } from '../lib/dashboards'
import { NO_FINDINGS_TEXT } from '../lib/findingsView'
import type { AttackPath, FindingCatalogEntry } from '../api/types'
import { loadPaths, partialPathsNote, type Ranked } from '../lib/pathset'
import type { PathsState } from '../lib/findingCard'

const SEVS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'] as const

// A named roll-up over the finding_catalog for one risk domain. Same data as /findings,
// scoped to the dashboard's check-id prefixes — a dedicated, deep-linkable surface.
export function CategoryDashboard({ spec }: { spec: DashboardSpec }) {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  const Icon = spec.icon
  const { data, loading, error } = useFetch<FindingCatalogEntry[]>(
    () => (isOrg ? api.orgFindings() : api.findings(scope)), [scope, spec.slug])
  // The FULL path list wherever the hub serves one, as Findings reads it (R-38). This read
  // the summary's top ten as if it were every path, and looked a finding up by check id
  // alone: in the organization view the links are keyed by account, so no row was ever
  // marked there (adversarial review 2026-11-22, C-8 and C-15).
  const paths = useFetch<{ links: Record<string, PathLink>; set: Ranked<AttackPath> }>(
    () => loadPaths(scope, {
      orgOverview: api.orgOverview, accountSummary: api.accountSummary,
      accountPaths: api.paths, scopePaths: api.scopePaths,
    }).then((set) => ({ links: pathLinks(set.items), set })), [scope])
  const [openId, setOpenId] = useDeepLinkPanel('detail')

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  // In ORG scope the same check_id appears once per account, so key the open detail on
  // account+check_id — else clicking account B's row opens account A's (sorted-first) finding.
  const keyOf = (e: FindingCatalogEntry) => (e.account ? `${e.account}::${e.check_id}` : e.check_id)
  const rows = data.filter((e) => findingInDashboard(e, spec))
  const pathBy = paths.data?.links ?? {}
  const partial = paths.data ? partialPathsNote(paths.data.set, 'On-path markers') : null
  const pathsState: PathsState = paths.loading ? 'loading' : paths.error ? 'error' : 'ok'
  const open = openId ? (data.find((e) => keyOf(e) === openId) ?? null) : null
  const counts = SEVS.map((s) => ({ sev: s, n: rows.filter((r) => r.severity === s).length }))

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <Icon size={22} className="text-accent" /> {spec.title}
        </h1>
        <p className="text-ink2 text-sm mt-1">{spec.blurb}</p>
        <p className="text-ink3 text-xs mt-1">{isOrg ? 'Organization' : `Account ${scope}`} · {rows.length} finding{rows.length === 1 ? '' : 's'}</p>
        {/* without the paths no row carries an on-path marker, which reads as "none is on a path" */}
        {partial && <p className="text-ink3 text-xs mt-1">{partial}</p>}
        {paths.error && (
          <p className="text-ink3 text-xs mt-1">On-path markers are unavailable: the attack paths did not load ({paths.error}).</p>
        )}
      </div>

      {/* severity roll-up tiles */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-5">
        {counts.map(({ sev, n }) => (
          <Card key={sev} className="p-4">
            <div className="text-3xl font-extrabold tabular-nums leading-none" style={{ color: n ? sevColor(sev) : 'var(--ink3)' }}>{n}</div>
            <div className="text-xs font-semibold uppercase tracking-wide mt-2" style={{ color: 'var(--ink3)' }}>{sev}</div>
          </Card>
        ))}
      </div>

      {rows.length === 0 ? (
        <Card><Empty icon={<Icon size={26} />}>{data.length === 0 ? NO_FINDINGS_TEXT : `No ${spec.title.toLowerCase()} findings in this scope.`}</Empty></Card>
      ) : (
        <div className="flex flex-col gap-2">
          {rows.map((e, i) => (
            <FindingRow key={`${e.account ?? ''}${e.check_id}${i}`} e={e}
              onPath={linkFor(pathBy, e)} onOpen={() => setOpenId(keyOf(e))} />
          ))}
        </div>
      )}

      {open && <FindingDetail e={open} onPath={linkFor(pathBy, open) !== null} pathLink={linkFor(pathBy, open)}
        pathsState={pathsState} pathsComplete={paths.data?.set.complete ?? true} onClose={() => setOpenId(null)} />}
    </div>
  )
}
