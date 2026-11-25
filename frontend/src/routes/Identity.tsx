import { useState } from 'react'
import { Link } from 'react-router'
import { KeyRound, ShieldAlert, Gem, Globe, ChevronDown, ChevronRight } from 'lucide-react'
import { useScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { loadGraph, unreadNote } from '../lib/orgdata'
import { Card, CARD, Loader, ErrorNote, Empty, Chip, StackBar } from '../components/ui'
import { nodeMeta, shortLabel, prettyRel } from '../lib/nodes'
import { useDeepLinkPanel } from '../lib/deeplink'
import { api } from '../api/client'
import { SeverityChip } from '../components/paths'
import { narrate, type NarratedRel, type Narration } from '../lib/identityNarration'
import type { GNode } from '../api/types'

type Pack = 'all' | 'privesc' | 'crown' | 'exposed'
type Rel = NarratedRel
interface Principal {
  id: string; kind: string; name: string; account: string
  privesc: boolean; crown: boolean; exposed: boolean; rels: Rel[]
  /** what the row says in words, and what the scan observed on this identity */
  story: Narration
}
const risk = (p: Principal) => Number(p.privesc) + Number(p.crown) + Number(p.exposed)
// Worst-risk tone: internet-exposed is the hottest, then privesc, then crown-read, then clean.
const riskTone = (p: Principal) => p.exposed ? 'var(--crit)' : p.privesc ? 'var(--high)' : p.crown ? 'var(--gold)' : 'var(--line)'

function Heading({ children }: { children: string }) {
  return <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mt-2">{children}</div>
}

function PrincipalCard({ p, open, onToggle, dataTour, findingsError }: {
  p: Principal; open: boolean; onToggle: () => void; dataTour?: string
  /** why the findings could not be read, when they could not */
  findingsError?: string | null
}) {
  const M = nodeMeta(p.kind)
  const Icon = M.icon
  const s = p.story
  return (
    <div data-tour={dataTour} className={`${CARD} overflow-hidden`} style={{ borderLeftWidth: 3, borderLeftColor: riskTone(p) }}>
      <div className="flex items-center gap-3 px-4 py-3">
        <span className="h-8 w-8 rounded-lg grid place-items-center shrink-0" style={{ background: 'var(--panel2)', color: M.tone }}><Icon size={15} /></span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-semibold text-ink truncate">{p.name}</div>
          <div className="font-mono text-[12px] text-ink3 truncate">{p.kind}{p.account ? ` · ${p.account}` : ''}</div>
          <div className="text-xs text-ink2 mt-1 leading-relaxed">{s.headline}</div>
        </div>
        <div className="flex gap-1 flex-wrap justify-end">
          {p.exposed && <Chip fg="var(--crit)" bg="var(--critbg)"><Globe size={10} className="inline -mt-0.5 mr-0.5" />exposed</Chip>}
          {p.privesc && <Chip fg="var(--high)" bg="var(--highbg)"><ShieldAlert size={10} className="inline -mt-0.5 mr-0.5" />can escalate</Chip>}
          {p.crown && <Chip fg="var(--gold)" bg="var(--goldbg)"><Gem size={10} className="inline -mt-0.5 mr-0.5" />reads crown</Chip>}
        </div>
        <button onClick={onToggle} className="h-6 w-6 grid place-items-center text-ink3 hover:text-ink shrink-0">{open ? <ChevronDown size={16} /> : <ChevronRight size={16} />}</button>
      </div>
      {open && (
        <div className="px-4 pb-3 border-t border-line2 pt-1 flex flex-col gap-1.5">
          {s.explanations.length > 0 && <Heading>What this means</Heading>}
          {s.explanations.map((x) => (
            <p key={x.title} className="text-sm text-ink2 leading-relaxed"><b className="text-ink">{x.title}. </b>{x.text}</p>
          ))}

          <Heading>What the scan observed on this identity</Heading>
          {findingsError
            ? <p className="text-xs" style={{ color: 'var(--med)' }}>The findings could not be read, so none are shown here: {findingsError}</p>
            : s.observations.length === 0
              ? <p className="text-xs text-ink3 leading-relaxed">{s.noObservations}</p>
              : s.observations.map((o, i) => (
                <div key={i} className="rounded-lg border border-line px-3 py-2" style={{ background: 'var(--panel2)' }}>
                  <div className="flex items-center gap-2 flex-wrap">
                    <Link to={`/findings?scope=${encodeURIComponent(p.account || 'org')}&detail=${encodeURIComponent(o.check_id)}`}
                          className="font-mono text-xs font-bold text-accent hover:underline">{o.check_id}</Link>
                    <SeverityChip sev={o.severity} />
                    {o.drivesEscalation && <Chip fg="var(--high)" bg="var(--highbg)">the escalation comes from this finding</Chip>}
                  </div>
                  <p className="text-sm text-ink2 leading-relaxed mt-1 break-words">{o.message}</p>
                </div>
              ))}

          <Heading>Relationships in the graph</Heading>
          {p.rels.length === 0 ? <span className="text-xs text-ink3">No mapped relationships.</span> : p.rels.map((r, i) => (
            <div key={i} className="flex items-center gap-2 text-xs">
              <span className="font-mono text-ink3 truncate max-w-[160px]">{p.name}</span>
              <span className="ow-grad-text font-bold">{r.dir === 'out' ? '→' : '←'}</span>
              <Chip>{prettyRel(r.rel)}</Chip>
              <span className="font-mono text-ink truncate">{shortLabel(r.target)}</span>
              {r.conditioned && <span className="text-ink3">only under a condition</span>}
            </div>
          ))}
          <Link to="/attack-paths" className="text-xs font-semibold text-accent mt-1">See attack paths through this principal →</Link>
        </div>
      )}
    </div>
  )
}

export function Identity() {
  const { scope } = useScope()
  const isOrg = scope === 'org'
  const { data, loading, error } = useFetch(() => loadGraph(scope), [scope])
  // The findings that name each identity. Read beside the graph, never in place of it: if
  // they fail to load the principals still list, and each says its findings are unread.
  const findings = useFetch(() => (isOrg ? api.orgFindings() : api.findings(scope)), [scope])
  const [pack, setPack] = useState<Pack>('all')
  const [open, setOpen] = useDeepLinkPanel('principal')   // expanded principal in the URL

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  const crownSet = new Set(data.nodes.filter((n) => n.crown_jewel).map((n) => n.id))
  const isPrincipal = (k: string) => k === 'IAMRole' || k === 'IAMUser'
  // an org catalog entry carries its account; an account's own does not, so it is tagged
  const catalog = (findings.data ?? []).map((e) => (e.account || isOrg ? e : { ...e, account: scope }))
  // the whole name: a finding names an identity in full, and a shortened label never matches
  const principalName = (id: string) => id.split('/').pop() || id

  const principals: Principal[] = (data.nodes as (GNode & { account?: unknown })[]).filter((n) => isPrincipal(n.kind)).map((n) => {
    const out = data.edges.filter((e) => e.source === n.id)
    const inc = data.edges.filter((e) => e.target === n.id)
    const props = (e: object) => e as { conditioned?: unknown; has_condition?: unknown; rules?: unknown }
    const rels: Rel[] = [
      ...out.map((e) => ({
        rel: e.kind, target: e.target, dir: 'out' as const,
        conditioned: Boolean(props(e).conditioned || props(e).has_condition),
        rules: Array.isArray(props(e).rules) ? (props(e).rules as unknown[]).map(String) : [],
        crown: crownSet.has(e.target),
      })),
      ...inc.filter((e) => e.kind === 'EXPOSED_TO' || e.kind === 'HAS_ROLE').map((e) => ({ rel: e.kind, target: e.source, dir: 'in' as const })),
    ]
    const name = typeof n.name === 'string' ? n.name : principalName(n.id)
    const account = String(n.account ?? '')
    return {
      id: n.id, kind: n.kind, name, account,
      story: narrate({ id: n.id, kind: n.kind, name, account, rels }, catalog),
      privesc: out.some((e) => e.kind === 'CAN_PRIVESC_TO' || e.kind === 'CAN_ASSUME'),
      crown: out.some((e) => e.kind === 'CAN_READ_DATA' && crownSet.has(e.target)),
      exposed: inc.some((e) => e.kind === 'EXPOSED_TO'),
      rels,
    }
  })

  const packs: { k: Pack; label: string; n: number }[] = [
    { k: 'all', label: 'All principals', n: principals.length },
    { k: 'privesc', label: 'Can escalate to admin', n: principals.filter((p) => p.privesc).length },
    { k: 'crown', label: 'Can read crown data', n: principals.filter((p) => p.crown).length },
    { k: 'exposed', label: 'Internet-exposed', n: principals.filter((p) => p.exposed).length },
  ]
  const shown = principals
    .filter((p) => pack === 'all' || (pack === 'privesc' && p.privesc) || (pack === 'crown' && p.crown) || (pack === 'exposed' && p.exposed))
    .sort((a, b) => risk(b) - risk(a) || a.name.localeCompare(b.name))

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2"><KeyRound size={22} className="text-accent" /> Identity &amp; Access</h1>
        <p className="text-ink2 text-sm mt-1">{isOrg ? 'Organization' : `Account ${scope}`} · {principals.length} principals · effective permissions over the graph</p>
        {unreadNote(data.unread) && <p className="text-xs mt-1" style={{ color: 'var(--high)' }}>{unreadNote(data.unread)}</p>}
      </div>

      {principals.length > 0 && (() => {
        const exposed = principals.filter((p) => p.exposed).length
        const privesc = principals.filter((p) => !p.exposed && p.privesc).length
        const crown = principals.filter((p) => !p.exposed && !p.privesc && p.crown).length
        const clean = principals.length - exposed - privesc - crown
        const parts = [
          { value: exposed, color: 'var(--crit)' }, { value: privesc, color: 'var(--high)' },
          { value: crown, color: 'var(--gold)' }, { value: clean, color: 'var(--line)' },
        ].filter((p) => p.value > 0)
        return (
          <Card className="p-4 mb-4">
            <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Access risk</div>
            <StackBar height={10} parts={parts.length ? parts : [{ value: 1, color: 'var(--line)' }]} />
            <div className="flex flex-wrap gap-x-3.5 gap-y-1 text-[12px] text-ink3 mt-2">
              <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--crit)' }} /><b className="text-ink2">{exposed}</b> internet-exposed</span>
              <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--high)' }} /><b className="text-ink2">{privesc}</b> can escalate</span>
              <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--gold)' }} /><b className="text-ink2">{crown}</b> reads crown</span>
              <span className="inline-flex items-center gap-1"><i className="h-2 w-2 rounded-sm inline-block" style={{ background: 'var(--line)' }} /><b className="text-ink2">{clean}</b> no flagged access</span>
            </div>
          </Card>
        )
      })()}

      <div className="flex gap-2 flex-wrap mb-5 items-center">
        {packs.map((p) => (
          <button key={p.k} onClick={() => setPack(p.k)} className="rounded-lg px-3 py-1.5 text-xs font-semibold border transition-colors"
            style={{ borderColor: pack === p.k ? 'var(--accent)' : 'var(--line)', background: pack === p.k ? 'var(--accentdim)' : 'var(--panel)', color: pack === p.k ? 'var(--accent)' : 'var(--ink2)' }}>
            {p.label} <span className="text-ink3">{p.n}</span>
          </button>
        ))}
        <span className="text-xs text-ink3 ml-auto tabular-nums">{shown.length} of {principals.length}</span>
      </div>

      {shown.length === 0 ? (
        <Card><Empty icon={<KeyRound size={26} />}>No principals match this filter.</Empty></Card>
      ) : (
        <div className="flex flex-col gap-2">
          {shown.map((p, i) => <PrincipalCard key={p.id} p={p} open={open === p.id} dataTour={i === 0 ? 'principal-row-0' : undefined} findingsError={findings.error} onToggle={() => setOpen(open === p.id ? null : p.id)} />)}
        </div>
      )}
    </div>
  )
}
