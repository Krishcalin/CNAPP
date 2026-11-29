import { useState } from 'react'
import type { ReactNode } from 'react'
import { ArrowRight, CircleDashed, Globe, Link2, ShieldAlert, TriangleAlert, Users, Waypoints, Scissors, CircleCheck } from 'lucide-react'
import { api } from '../api/client'
import { Card, Chip, Loader, ErrorNote, Empty, SevDot } from '../components/ui'
import { useFetch } from '../lib/useFetch'
import { cap, ofTotal } from '../lib/cap'
import { nodeMeta, prettyRel } from '../lib/nodes'
import {
  LANE_LABEL, LANE_TONE, basisLabel, computedLine, coverageNotes, coverageStatements, emptyStatement, groupReach, hops, laneOf, lanesOf, nodeName,
  tileQualifier, unscannedNote,
  type CrossCloudView, type Lane, type XcNode,
} from '../lib/crosscloud'

/**
 * Cross-cloud: what one cloud lets another do.
 *
 * Every other screen reads one scope. This one reads the join the hub makes across a
 * workspace's scanned scopes, on the trusts each ACCEPTING cloud states: a role's trust
 * policy, a federated credential, a workload identity provider. It is the whole
 * workspace whatever scope is selected, and it never crosses into another workspace.
 *
 * The screen draws the hub's answer and adds nothing to it. A trust nothing scanned can
 * be matched to is listed as not established. A view the hub calls incomplete says so
 * at the top, with the hub's reasons, before any count.
 */

const ROWS = 25

function LaneBadge({ lane }: { lane: Lane }) {
  return (
    <span className="inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-[12px] font-semibold whitespace-nowrap"
      style={{ color: LANE_TONE[lane], background: 'var(--panel2)' }}>
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: LANE_TONE[lane] }} />
      {LANE_LABEL[lane]}
    </span>
  )
}

function NodeRef({ id, nodes }: { id: string; nodes: Record<string, XcNode> | undefined }) {
  const lane = laneOf(id, nodes)
  const kind = nodes?.[id]?.kind
  return (
    <span className="inline-flex items-center gap-1.5 min-w-0" title={id}>
      <span className="h-1.5 w-1.5 rounded-full shrink-0" style={{ background: LANE_TONE[lane] }} />
      <span className="font-mono text-xs text-ink truncate">{nodeName(id, nodes)}</span>
      {kind && <span className="text-[12px] text-ink3 whitespace-nowrap">{nodeMeta(kind).label}</span>}
    </span>
  )
}

function Section({ icon, title, count, total, children, note }: {
  icon: ReactNode; title: string; count: number; total?: number; children: ReactNode; note?: string
}) {
  return (
    <Card className="p-5">
      <div className="flex items-center gap-2 mb-1">
        {icon}
        <h2 className="text-sm font-bold text-ink">{title}</h2>
        <span className="text-xs text-ink3">{ofTotal(count, total ?? count)}</span>
      </div>
      {note && <p className="text-xs text-ink3 mb-3">{note}</p>}
      {children}
    </Card>
  )
}

function More({ note }: { note: string | null }) {
  return note ? <div className="text-xs text-ink3 pt-2">{note}, not shown here.</div> : null
}

function Tile({ label, value, tone, why }: { label: string; value: number; tone?: string; why?: string }) {
  return (
    <div className="rounded-xl border border-line bg-panel px-4 py-3">
      <div className="text-2xl font-extrabold tracking-tight" style={{ color: tone ?? 'var(--ink)' }}>{value}</div>
      <div className="text-xs text-ink3">{label}</div>
      {/* under an incomplete view a count is of what was read, and says so on the tile */}
      {why && <div className="text-[11px] text-ink3">{why}</div>}
    </div>
  )
}

function Coverage({ v }: { v: CrossCloudView }) {
  const gaps = coverageNotes(v)
  const said = coverageStatements(v)
  if (v.note) return null
  return (
    <Card className="p-4">
      <div className="flex items-start gap-3">
        {gaps.length === 0
          ? <CircleCheck size={18} className="mt-0.5 shrink-0" style={{ color: 'var(--low)' }} />
          : <TriangleAlert size={18} className="mt-0.5 shrink-0" style={{ color: 'var(--med)' }} />}
        <div className="text-sm text-ink2 flex flex-col gap-1 min-w-0">
          <div className="font-semibold text-ink">
            {gaps.length === 0 ? 'Every connected scope was joined' : 'This view is incomplete'}
          </div>
          {gaps.map((g) => <div key={g} className="break-words">{g}</div>)}
          {said.map((s) => <div key={s} className="text-xs text-ink3 break-words">{s}</div>)}
          <div className="text-xs text-ink3">
            Joined: {v.accounts.length} AWS account(s) and {v.scopes.length} other scope(s). An issuer that no connected scope
            holds is listed below as an open trust boundary. It is not established, and it is not clean.
          </div>
        </div>
      </div>
    </Card>
  )
}

function Paths({ v }: { v: CrossCloudView }) {
  const [open, setOpen] = useState<number | null>(null)
  const c = cap(v.paths, ROWS)
  return (
    <Section icon={<Waypoints size={16} className="text-accent" />} title="Paths that cross a cloud boundary"
      count={c.shown.length} total={v.paths_total ?? c.total}
      note="Each starts at the internet or a pod and ends at an administrator or a classified store in another cloud.">
      {c.shown.length === 0 ? <Empty icon={<Waypoints size={24} />}>{emptyStatement(v, 'No path crosses from one cloud into another')}</Empty> : (
        <div className="flex flex-col gap-2">
          {c.shown.map((p, i) => {
            const hs = hops(p, v.nodes)
            return (
              <div key={`${p.entry}>${p.terminal}>${i}`} className="rounded-xl border border-line">
                <button onClick={() => setOpen(open === i ? null : i)} className="w-full text-left px-3 py-2.5 flex items-center gap-3 flex-wrap">
                  <SevDot sev={p.severity} />
                  <span className="text-xs font-bold text-ink w-8">{Math.round(p.score)}</span>
                  <span className="flex items-center gap-1.5 flex-wrap">
                    {lanesOf(hs).map((l, j) => (
                      <span key={l} className="inline-flex items-center gap-1.5">
                        {j > 0 && <ArrowRight size={12} className="text-ink3" />}
                        <LaneBadge lane={l} />
                      </span>
                    ))}
                  </span>
                  <span className="font-mono text-xs text-ink2 truncate min-w-0 flex-1">{nodeName(p.entry, v.nodes)} to {nodeName(p.terminal, v.nodes)}</span>
                  {p.conditioned && <Chip fg="var(--med)" bg="var(--medbg)">conditioned</Chip>}
                </button>
                {open === i && (
                  <div className="px-3 pb-3 flex flex-col gap-1.5">
                    {hs.map((h, j) => (
                      <div key={h.id + j} className="flex flex-col gap-1.5">
                        {j > 0 && (
                          <div className="flex items-center gap-2 pl-4 text-[12px]" style={{ color: h.crosses ? 'var(--gold)' : 'var(--ink3)' }}>
                            <span className={`w-6 border-t ${h.crosses ? 'border-dashed' : ''}`} style={{ borderColor: 'currentColor' }} />
                            {prettyRel(h.rel) || 'leads to'}
                            {h.crosses && <span className="font-semibold">· crosses a trust boundary</span>}
                          </div>
                        )}
                        <div className="flex items-center gap-2 min-w-0">
                          <LaneBadge lane={h.lane} />
                          <span className="font-mono text-xs text-ink truncate" title={h.id}>{h.name}</span>
                          {h.kind && <span className="text-[12px] text-ink3 whitespace-nowrap">{nodeMeta(h.kind).label}</span>}
                        </div>
                      </div>
                    ))}
                    {p.rationale && <div className="text-[12px] text-ink3 pt-1 font-mono">{p.rationale}</div>}
                  </div>
                )}
              </div>
            )
          })}
        </div>
      )}
      <More note={c.note ?? ((v.paths_total ?? 0) > v.paths.length ? `+${(v.paths_total ?? 0) - v.paths.length} more` : null)} />
    </Section>
  )
}

function Chokes({ v }: { v: CrossCloudView }) {
  const c = cap(v.choke_points, ROWS)
  if (c.total === 0) return null
  return (
    <Section icon={<Scissors size={16} style={{ color: 'var(--gold)' }} />} title="Where to cut" count={c.shown.length} total={v.choke_points_total ?? c.total}
      note="One change at each of these removes the paths that pass through it.">
      <div className="flex flex-col divide-y divide-line">
        {c.shown.map((k) => (
          <div key={k.node_id} className="py-2 flex flex-col gap-1">
            <div className="flex items-center gap-3 flex-wrap">
              <NodeRef id={k.node_id} nodes={v.nodes} />
              <span className="text-xs text-ink3">cuts {k.paths_severed} of {k.total_paths} path(s)</span>
              {k.is_true_choke && <Chip fg="var(--gold)">every path passes here</Chip>}
            </div>
            {k.remediation_hint && <div className="text-xs text-ink2">{k.remediation_hint}</div>}
          </div>
        ))}
      </div>
      <More note={c.note} />
    </Section>
  )
}

function Subjects({ v }: { v: CrossCloudView }) {
  const c = cap(v.shared_subjects, ROWS)
  return (
    <Section icon={<Globe size={16} className="text-accent" />} title="Shared subjects" count={c.shown.length} total={v.shared_subjects_total ?? c.total}
      note="A CI workflow or other outside identity that one or more clouds trust. Internet-exposed means a trust admits any subject of a public issuer.">
      {c.shown.length === 0 ? <div className="text-sm text-ink3">{emptyStatement(v, 'No cloud trusts a subject of a shared issuer')}</div> : (
        <div className="flex flex-col divide-y divide-line">
          {c.shown.map((s) => (
            <div key={s.node} className="py-2 flex flex-col gap-1.5">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="text-sm font-semibold text-ink break-all">{s.name}</span>
                {s.internet_exposed && <Chip fg="var(--crit)" bg="var(--critbg)">internet-exposed</Chip>}
                {s.providers.map((p) => <LaneBadge key={p} lane={laneOf(p, { [p]: { kind: '', provider: p } })} />)}
              </div>
              <div className="text-xs text-ink3">
                Trusted by {s.trusted_by.length} identity(ies) · reaches {s.reaches_admin.length} administrator(s)
                {s.reaches_admin_conditioned.length > 0 && `, and ${s.reaches_admin_conditioned.length} more under a condition`}
              </div>
            </div>
          ))}
        </div>
      )}
      <More note={c.note} />
    </Section>
  )
}

const REACH_TONE = { proven: 'var(--crit)', conditioned: 'var(--med)', undetermined: 'var(--ink3)' } as const

function Groups({ v }: { v: CrossCloudView }) {
  const c = cap(v.shared_groups, ROWS)
  const read = v.coverage?.identity_center.read
  return (
    <Section icon={<Users size={16} className="text-accent" />} title="Identity-provider groups in more than one cloud" count={c.shown.length} total={v.shared_groups_total ?? c.total}
      note="People sign in through a group. A group is joined only when the id that another cloud stores equals the object id of a group that a connected directory read.">
      {c.shown.length === 0 ? (
        <div className="text-sm text-ink3">
          {emptyStatement(v, 'No group was joined across clouds')}{read === false && ' IAM Identity Center was not read, so this does not mean that no group is shared with AWS.'}
        </div>
      ) : (
        <div className="flex flex-col divide-y divide-line">
          {c.shown.map((g) => (
            <div key={g.node} className="py-2 flex flex-col gap-1.5">
              <div className="flex items-center gap-2 flex-wrap">
                <span className="font-mono text-xs text-ink break-all">{nodeName(g.node, v.nodes)}</span>
                <span className="text-xs text-ink3">
                  {g.members_read ? `${g.user_count ?? 0} user(s), transitive` : 'members not read'}
                </span>
              </div>
              <div className="flex flex-col gap-1">
                {groupReach(g).map((r) => (
                  <div key={r.lane + r.state} className="flex items-center gap-2 text-xs flex-wrap">
                    <LaneBadge lane={r.lane} />
                    <span className="font-semibold" style={{ color: REACH_TONE[r.state] }}>{r.state === 'undetermined' ? 'not established' : r.state}</span>
                    <span className="text-ink2 break-words">{r.detail}</span>
                  </div>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
      <More note={c.note} />
    </Section>
  )
}

function Edges({ v }: { v: CrossCloudView }) {
  const all = [
    ...v.federation_edges.map((e) => ({ key: `${e.source}>${e.target}>${e.name ?? ''}`, src: e.source, dst: e.target, basis: e.basis, subject: e.subject, conditioned: e.conditioned, condition: e.condition })),
    ...v.workload_identity_edges.map((e) => ({ key: `${e.service_account}>${e.managed_identity}>${e.fic_name}`, src: e.service_account, dst: e.managed_identity, basis: 'azure-workload-identity', subject: e.subject, conditioned: e.conditioned, condition: e.condition })),
  ]
  const c = cap(all, ROWS)
  const total = (v.federation_edges_total ?? v.federation_edges.length) + v.workload_identity_edges.length
  return (
    <Section icon={<Link2 size={16} className="text-accent" />} title="Trusts matched to a scanned identity" count={c.shown.length} total={total}
      note="The evidence for the paths: who can obtain a token, and what accepts it. This is read from the accepting cloud.">
      {c.shown.length === 0 ? <div className="text-sm text-ink3">{emptyStatement(v, 'No trust was matched to a scanned identity')}</div> : (
        <div className="flex flex-col divide-y divide-line">
          {c.shown.map((e) => (
            <div key={e.key} className="py-2 flex flex-col gap-1">
              <div className="flex items-center gap-2 flex-wrap min-w-0">
                <NodeRef id={e.src} nodes={v.nodes} />
                <ArrowRight size={12} className="text-ink3 shrink-0" />
                <NodeRef id={e.dst} nodes={v.nodes} />
                {e.conditioned && <Chip fg="var(--med)" bg="var(--medbg)">conditioned</Chip>}
              </div>
              <div className="text-[12px] text-ink3 break-all">{basisLabel(e.basis)} · subject {e.subject}{e.condition ? ` · ${e.condition}` : ''}</div>
            </div>
          ))}
        </div>
      )}
      <More note={c.note ?? (total > all.length ? `+${total - all.length} more` : null)} />
    </Section>
  )
}

function Boundaries({ v }: { v: CrossCloudView }) {
  const c = cap(v.open_boundaries, ROWS)
  return (
    <Section icon={<CircleDashed size={16} style={{ color: 'var(--med)' }} />} title="Open trust boundaries" count={c.shown.length} total={v.open_boundaries_total ?? c.total}
      note="Trusts that name an issuer or a subject that no connected scope holds. Not established: connect the other side to learn what can use them.">
      {c.shown.length === 0 ? <div className="text-sm text-ink3">{emptyStatement(v, 'Every trust that was read is matched')}</div> : (
        <div className="flex flex-col divide-y divide-line">
          {c.shown.map((b, i) => (
            <div key={`${b.target}>${b.issuer}>${b.subject}>${i}`} className="py-2 flex flex-col gap-1">
              <div className="flex items-center gap-2 flex-wrap min-w-0">
                <span className="w-6 border-t border-dashed shrink-0" style={{ borderColor: 'var(--med)' }} />
                <NodeRef id={b.target} nodes={v.nodes} />
              </div>
              <div className="text-[12px] text-ink3 break-all">{basisLabel(b.basis)} · issuer {b.issuer} · subject {b.subject}</div>
              <div className="text-xs text-ink2 break-words">{b.reason}</div>
            </div>
          ))}
        </div>
      )}
      <More note={c.note} />
    </Section>
  )
}

export function CrossCloud() {
  const { data: v, loading, error } = useFetch<CrossCloudView>(() => api.crossCloud(), [])
  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><ShieldAlert size={22} className="text-accent" /> Cross-Cloud</h1>
        <p className="text-ink2 text-sm mt-1">
          What one cloud lets another cloud do. This screen covers the whole workspace, whatever scope is selected.
        </p>
        {v && <p className="text-xs text-ink3 mt-1">{computedLine(v, Math.floor(Date.now() / 1000))}</p>}
      </div>
      {loading ? <Loader /> : error ? <ErrorNote msg={error} /> : !v ? null : v.note ? (
        <Card><Empty icon={<Waypoints size={28} />}>
          {v.note.charAt(0).toUpperCase() + v.note.slice(1)}.
          {/* a view that could not be built still says which connected scopes were never scanned */}
          {unscannedNote(v) && <span className="block mt-1">{unscannedNote(v)!.charAt(0).toUpperCase() + unscannedNote(v)!.slice(1)}</span>}
        </Empty></Card>
      ) : (
        <div className="flex flex-col gap-4">
          <Coverage v={v} />
          <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
            <Tile why={tileQualifier(v)} label="paths across clouds" value={v.paths_total ?? v.paths.length} tone={v.paths.length ? 'var(--crit)' : undefined} />
            <Tile why={tileQualifier(v)} label="trusts matched" value={(v.federation_edges_total ?? v.federation_edges.length) + v.workload_identity_edges.length} />
            <Tile why={tileQualifier(v)} label="shared subjects" value={v.shared_subjects_total ?? v.shared_subjects.length} />
            <Tile why={tileQualifier(v)} label="shared groups" value={v.shared_groups_total ?? v.shared_groups.length} />
            <Tile why={tileQualifier(v)} label="open trust boundaries" value={v.open_boundaries_total ?? v.open_boundaries.length} tone={v.open_boundaries.length ? 'var(--med)' : undefined} />
          </div>
          <Paths v={v} />
          <Chokes v={v} />
          <div className="grid lg:grid-cols-2 gap-4">
            <Subjects v={v} />
            <Groups v={v} />
          </div>
          <Edges v={v} />
          <Boundaries v={v} />
        </div>
      )}
    </div>
  )
}
