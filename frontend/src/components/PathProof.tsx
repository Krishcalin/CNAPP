/**
 * The proof of an attack path: for each hop, what the scan read to believe it, how firmly,
 * the read-only commands that re-read the same configuration, and what the evidence does
 * not establish. The hub works it out from the stored path and graph (engine/cnapp_pathproof);
 * this renders it.
 *
 * A strength is how sure the scan is, not whether the hop is good news: an "established" hop
 * is a real step for an attacker. So strengths are drawn in neutral and caution tones with a
 * label and an icon, never in the pass/fail colours.
 */
import { CheckCircle2, CircleDashed, CircleHelp, FileSearch, Terminal, TriangleAlert } from 'lucide-react'
import { api } from '../api/client'
import { useFetch } from '../lib/useFetch'
import { Card, CopyField } from './ui'
import { shortLabel } from '../lib/nodes'
import {
  factText, findProof, hopReasons, proofHeadline, requiresText, strengthTone, verifyNote, STRENGTH_LABEL,
} from '../lib/pathProof'
import type { AttackPath, HopProof, PathProofs } from '../api/types'

const TONE = {
  firm: { color: 'var(--ink)', bg: 'var(--panel2)', icon: CheckCircle2 },
  soft: { color: 'var(--med)', bg: 'var(--medbg)', icon: TriangleAlert },
  none: { color: 'var(--ink3)', bg: 'var(--panel2)', icon: CircleDashed },
}

function Strength({ strength }: { strength: string }) {
  const t = TONE[strengthTone(strength)]
  return (
    <span className="inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-bold shrink-0" style={{ color: t.color, background: t.bg }}>
      <t.icon size={12} />{STRENGTH_LABEL[strength] ?? strength}
    </span>
  )
}

const Label = ({ children }: { children: React.ReactNode }) => (
  <div className="text-[12px] font-bold uppercase tracking-wide text-ink3 mb-1.5">{children}</div>
)

function Hop({ h, n, withReasons = false }: { h: HopProof; n: number; withReasons?: boolean }) {
  const note = verifyNote(h)
  const reasons = withReasons ? hopReasons(h) : []
  const border = TONE[strengthTone(h.strength)].color
  return (
    <div className="rounded-xl border border-line bg-panel p-4 flex flex-col gap-3" style={{ borderLeftWidth: 3, borderLeftColor: h.known ? border : 'var(--line2)', borderLeftStyle: h.known ? 'solid' : 'dashed' }}>
      <div className="flex items-start gap-2.5 flex-wrap">
        <span className="shrink-0 h-6 min-w-6 px-1.5 rounded-full bg-accentdim text-accent text-xs font-bold tabular-nums inline-flex items-center justify-center">{n}</span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-bold text-ink break-all" title={`${h.from} → ${h.to}`}>{shortLabel(h.from)} <span className="text-ink3 font-normal">→</span> {shortLabel(h.to)}</div>
          <div className="font-mono text-[12px] text-ink3">{h.kind || 'edge kind not recorded'}{h.basis ? ` · basis ${h.basis}` : ''}</div>
        </div>
        <Strength strength={h.strength} />
      </div>

      <p className="text-sm text-ink2 leading-relaxed">{h.claim}</p>
      <p className="text-[12px] text-ink3 -mt-1.5">{h.strength_reason}</p>

      {(h.depends_on ?? []).length > 0 && (
        <div>
          <Label>Evaluated under</Label>
          <div className="flex flex-col gap-1">
            {(h.depends_on ?? []).map((d) => (
              <div key={d.layer} className="text-[12px] flex items-start gap-1.5" style={{ color: d.gap ? 'var(--med)' : 'var(--ink2)' }}>
                {d.gap ? <TriangleAlert size={12} className="shrink-0 mt-0.5" /> : <CheckCircle2 size={12} className="shrink-0 mt-0.5 text-ink3" />}
                <span><b>{d.layer}:</b> {d.statement ?? `recorded as “${d.status}”, an outcome this hub has no description for`}.</span>
              </div>
            ))}
          </div>
        </div>
      )}

      {h.escalation_rules.length > 0 && (
        <div>
          <Label>Escalation rules it satisfies</Label>
          <div className="flex flex-col gap-1.5">
            {h.escalation_rules.map((r) => (
              <div key={r.id} className="rounded-lg px-3 py-2 text-sm" style={{ background: 'var(--panel2)' }}>
                <span className="font-mono font-bold text-ink">{r.id}</span>
                {r.name ? <span className="text-ink"> · {r.name}</span> : <span className="text-ink3"> · this rule is not in the hub’s catalogue, so it has no description here</span>}
                {r.description && <div className="text-[12px] text-ink2 mt-0.5">{r.description}</div>}
                {requiresText(r.requires) && <div className="text-[12px] text-ink3 mt-0.5">Needs <span className="font-mono">{requiresText(r.requires)}</span></div>}
              </div>
            ))}
          </div>
        </div>
      )}

      {h.facts.length > 0 && (
        <div>
          <Label>What the graph recorded</Label>
          <div className="flex flex-wrap gap-1.5">
            {h.facts.map((f) => (
              <span key={f.name} className="font-mono text-[12px] rounded px-2 py-1" style={{ background: 'var(--panel2)', color: 'var(--ink2)' }}>
                <span className="text-ink3">{f.name} </span>{factText(f.value)}
              </span>
            ))}
          </div>
        </div>
      )}

      {h.reads.length > 0 && (
        <div>
          <Label><span className="inline-flex items-center gap-1"><FileSearch size={12} /> Read from</span></Label>
          <div className="flex flex-wrap gap-1.5">
            {h.reads.map((r) => <span key={r} className="font-mono text-[12px] rounded px-2 py-1 border border-line text-ink2">{r}</span>)}
          </div>
        </div>
      )}

      {(h.verify.length > 0 || note) && (
        <div>
          <Label><span className="inline-flex items-center gap-1"><Terminal size={12} /> Re-check it yourself · read-only</span></Label>
          <div className="flex flex-col gap-1.5">
            {h.verify.map((v) => <CopyField key={v.command} text={v.command} />)}
          </div>
          {note && <div className="text-[12px] text-ink3 mt-1.5">{note}</div>}
        </div>
      )}

      {reasons.length > 0 && (
        <div>
          <Label>{h.strength === 'conditioned' ? 'Why it is conditional' : 'What the scan could not read here'}</Label>
          <ul className="flex flex-col gap-1">
            {reasons.map((r) => <li key={r} className="text-[12px] text-ink2 flex items-start gap-1.5"><TriangleAlert size={12} className="shrink-0 mt-0.5" style={{ color: 'var(--med)' }} />{r}</li>)}
          </ul>
        </div>
      )}

      {h.limits.length > 0 && (
        <div>
          <Label>What this does not establish</Label>
          <ul className="flex flex-col gap-1">
            {h.limits.map((l) => <li key={l} className="text-[12px] text-ink2 flex items-start gap-1.5"><CircleHelp size={12} className="shrink-0 mt-0.5 text-ink3" />{l}</li>)}
          </ul>
        </div>
      )}
    </div>
  )
}

/**
 * `account` is the AWS account the path belongs to; `scope` any other cloud's scope, whose
 * proof the hub works out with that cloud's own rules. Neither: nothing to ask.
 */
export function PathProof({ path, account, scope = null }: { path: AttackPath; account: string | null; scope?: string | null }) {
  const { data, loading, error } = useFetch<PathProofs | null>(
    () => (account ? api.pathProofs(account) : scope ? api.scopePathProofs(scope) : Promise.resolve(null)),
    [account, scope])
  const proof = data ? findProof(data.paths, path) : null
  return (
    <Card dataTour="path-proof" className="p-5">
      <div className="text-sm font-bold text-ink mb-1">Proof of this path</div>
      <p className="text-[12px] text-ink3 mb-3">For each hop: what the scan read, how strong the evidence is, and how to read it again. Every command only reads: a describe, get, show or list call.</p>
      {!account && !scope ? (
        <div className="text-sm text-ink3">This path names no account or scope, so there is no stored scan to prove it from, and no proof is shown.</div>
      ) : data?.scanned === false ? (
        <div className="text-sm text-ink3">No scan has reached this scope, so there is nothing to prove the path from. That says nothing about the path itself.</div>
      ) : loading ? <div className="text-sm text-ink3">Loading…</div>
        : error ? <div className="text-sm" style={{ color: 'var(--crit)' }}><b>The proof could not be read.</b> <span className="text-ink2">{error}</span></div>
          : !proof ? (
            <div className="text-sm text-ink3">The hub holds no proof for this exact path. This happens when the path spans accounts, or when the account was rescanned after the list loaded. It says nothing about the path itself.</div>
          ) : (
            <>
              <div className="rounded-lg px-3 py-2.5 text-sm text-ink mb-3" style={{ background: 'var(--panel2)' }}>
                <b>{proofHeadline(proof)}</b>
                {proof.hops_with_rule < proof.hops_total && proof.graph_held && (
                  <span className="text-ink2"> {proof.hops_total - proof.hops_with_rule} of its hops {proof.hops_total - proof.hops_with_rule === 1 ? 'has' : 'have'} no proof rule written yet and show only what the graph recorded.</span>
                )}
              </div>
              <div className="flex flex-wrap gap-x-4 gap-y-1 text-[12px] text-ink3 mb-3">
                {data!.strengths.slice().reverse().map((s) => (
                  <span key={s.id} title={s.meaning} className="inline-flex items-center gap-1.5"><Strength strength={s.id} /></span>
                ))}
                <span>Hover over a label to see what it means.</span>
              </div>
              <div className="flex flex-col gap-2.5">
                {proof.hops.map((h, i) => <Hop key={`${h.from}${h.to}${i}`} h={h} n={i + 1} withReasons={!account} />)}
              </div>
              <div className="mt-3 rounded-lg border border-line px-3 py-2.5">
                <Label>Why the end of the path matters</Label>
                <div className="text-sm text-ink2"><span className="font-mono text-[12px] text-ink3">{shortLabel(proof.terminal_basis.node)}</span> · {proof.terminal_basis.statement}</div>
                {(proof.terminal_basis.data_categories ?? []).length > 0 && (
                  <div className="flex flex-wrap items-center gap-1.5 mt-2">
                    <span className="text-[12px] text-ink3">Reported contents:</span>
                    {(proof.terminal_basis.data_categories ?? []).map((c) => (
                      <span key={c} className="text-[12px] font-semibold rounded-full px-2 py-0.5" style={{ color: 'var(--crit)', background: 'var(--critbg)' }}>{c.replace(/_/g, ' ').toLowerCase()}</span>
                    ))}
                  </div>
                )}
                {proof.terminal_basis.contents_established === false && proof.terminal_basis.basis !== 'synthetic' && proof.terminal_basis.kind && (
                  <div className="text-[12px] text-ink3 mt-1.5 flex items-center gap-1"><CircleHelp size={12} /> What this resource holds has not been read by any scan.</div>
                )}
              </div>
            </>
          )}
    </Card>
  )
}
