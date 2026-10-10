import { useMemo, useState } from 'react'
import { Link } from 'react-router'
import {
  BrainCircuit, Search, RotateCcw, ShieldCheck, ShieldX, ShieldAlert, Eye, Target,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import { relTime } from '../lib/format'
import type { AidrView, OrgAidr, AidrDecision } from '../api/types'

// A verdict is evidence of a control working (BLOCKED) or of one that saw an attack and
// let it through (FLAGGED/ALLOWED). The distinction drives the colour.
const VERDICT: Record<string, { label: string; fg: string; bg: string; icon: typeof ShieldCheck }> = {
  BLOCKED: { label: 'Blocked', fg: 'var(--low)', bg: 'var(--lowbg)', icon: ShieldX },
  FLAGGED: { label: 'Flagged', fg: 'var(--med)', bg: 'var(--medbg)', icon: ShieldAlert },
  ALLOWED: { label: 'Allowed', fg: 'var(--crit)', bg: 'var(--critbg)', icon: Eye },
}
const vk = (v: string) => VERDICT[v] ?? VERDICT.FLAGGED

function Kpi({ label, value, tone, active, onClick }: {
  label: string; value: number | string; tone: string; active?: boolean; onClick?: () => void
}) {
  const Tag = onClick ? 'button' : 'div'
  return (
    <Tag onClick={onClick}
      className={`text-left rounded-2xl border bg-panel shadow-sm px-4 py-3 transition-all ${
        active ? 'border-transparent' : 'border-line'} ${onClick ? 'hover:bg-panel2' : ''}`}
      style={active ? { boxShadow: `0 0 0 2px ${tone}` } : undefined}>
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{value}</div>
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{label}</div>
    </Tag>
  )
}

function DecisionRow({ d, org }: { d: AidrDecision; org: boolean }) {
  const v = vk(d.verdict)
  return (
    <Card className="p-4 flex flex-col gap-2">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 flex items-start gap-2.5">
          <span className="grid place-items-center h-8 w-8 rounded-lg shrink-0" style={{ background: v.bg, color: v.fg }}>
            <v.icon size={16} />
          </span>
          <div className="min-w-0">
            <div className="text-sm font-bold text-ink truncate flex items-center gap-1.5">
              {d.category || 'uncategorized'}
              {d.reached_model ? <span className="text-[10px] font-bold uppercase tracking-wide" style={{ color: 'var(--crit)' }}>reached model</span> : null}
            </div>
            <div className="font-mono text-[11px] text-ink3 truncate">
              {d.detector || 'detector'}{d.rule ? ` · ${d.rule}` : ''}{org && d.account ? ` · ${d.account}` : ''}
            </div>
          </div>
        </div>
        <span className="shrink-0 inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[11px] font-bold uppercase tracking-wide"
              style={{ color: v.fg, background: v.bg }}>
          <v.icon size={11} /> {v.label}
        </span>
      </div>
      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        {d.severity && <Chip>{d.severity}</Chip>}
        {d.count > 1 && <Chip mono>×{d.count}</Chip>}
        {d.target && <span className="inline-flex items-center gap-1 text-ink3 font-mono truncate max-w-[280px]"><Target size={11} />{d.target}</span>}
        <span className="ml-auto text-[11px] text-ink3 font-mono">{relTime(d.last_seen_epoch)}</span>
      </div>
    </Card>
  )
}

// ── org roll-up ───────────────────────────────────────────────────────────────
function OrgAidrView({ data }: { data: OrgAidr }) {
  const o = data.overall
  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <Kpi label="Verdicts" value={o.total} tone="var(--ink)" />
        <Kpi label="Blocked" value={o.blocked} tone="var(--low)" />
        <Kpi label="Reached model" value={o.reached_model} tone={o.reached_model ? 'var(--crit)' : 'var(--ok)'} />
        <Kpi label="Block rate" value={o.block_rate == null ? '—' : `${o.block_rate}%`} tone="var(--info)" />
      </div>
      <Card className="p-2">
        <div className="grid grid-cols-[1fr_auto_auto_auto] gap-x-4 px-3 py-2 text-[11px] font-bold uppercase tracking-wide text-ink3">
          <span>Account</span><span className="text-right">Verdicts</span><span className="text-right">Reached</span><span className="text-right">Block rate</span>
        </div>
        {data.accounts.length === 0
          ? <Empty icon={<BrainCircuit size={22} />}>No AI-runtime-detection verdicts pushed yet.</Empty>
          : data.accounts.map((a) => (
            <Link key={a.account} to={`/ai-detections?scope=${a.account}`}
              className="grid grid-cols-[1fr_auto_auto_auto] gap-x-4 items-center px-3 py-2 rounded-lg hover:bg-panel2 transition-colors">
              <span className="font-mono text-sm text-ink truncate">{a.account}</span>
              <span className="text-sm tabular-nums text-ink2 text-right">{a.total}</span>
              <span className="text-sm tabular-nums text-right" style={{ color: a.reached_model ? 'var(--crit)' : 'var(--ink3)' }}>{a.reached_model}</span>
              <span className="text-sm tabular-nums text-right text-ink2">{a.block_rate == null ? '—' : `${a.block_rate}%`}</span>
            </Link>
          ))}
      </Card>
    </div>
  )
}

// ── per-account ───────────────────────────────────────────────────────────────
function AccountAidrView({ data }: { data: AidrView }) {
  const [q, setQ] = useState('')
  const [verdict, setVerdict] = useState<string | null>(null)
  const sm = data.summary
  const rows = data.decisions
  const visible = useMemo(() => rows.filter((d) => {
    if (verdict && d.verdict !== verdict) return false
    if (q) {
      const t = q.toLowerCase()
      if (!(d.category || '').toLowerCase().includes(t) && !(d.detector || '').toLowerCase().includes(t)
        && !(d.rule || '').toLowerCase().includes(t) && !(d.target || '').toLowerCase().includes(t)) return false
    }
    return true
  }), [rows, q, verdict])
  const dirty = q !== '' || verdict !== null
  const cats = Object.entries(sm.by_category).sort((a, b) => b[1] - a[1])

  return (
    <div className="flex flex-col gap-4">
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
        <Kpi label="Verdicts" value={sm.total} tone="var(--ink)"
             active={verdict !== null} onClick={verdict !== null ? () => setVerdict(null) : undefined} />
        <Kpi label="Blocked" value={sm.by_verdict.BLOCKED} tone="var(--low)"
             active={verdict === 'BLOCKED'} onClick={() => setVerdict((v) => v === 'BLOCKED' ? null : 'BLOCKED')} />
        <Kpi label="Reached model" value={sm.reached_model} tone={sm.reached_model ? 'var(--crit)' : 'var(--ok)'} />
        <Kpi label="Block rate" value={sm.block_rate == null ? '—' : `${sm.block_rate}%`} tone="var(--info)" />
      </div>

      <div className="flex flex-wrap items-center gap-x-5 gap-y-1 text-xs text-ink3">
        <span className="inline-flex items-center gap-1" style={{ color: 'var(--low)' }}>
          <ShieldCheck size={12} /> verdict-only · OverWatch never reads the prompt
        </span>
        {cats.map(([c, n]) => (
          <button key={c} onClick={() => setQ(c)} className="hover:text-ink2">
            <b className="text-ink2 tabular-nums">{n}</b> {c}
          </button>
        ))}
      </div>

      <Card className="p-3 flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[180px]">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={q} onChange={(e) => setQ(e.target.value)}
            placeholder="Search category, detector, rule, or target…"
            className="w-full rounded-lg border border-line bg-panel2 pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 focus:outline-none focus:border-accent" />
        </div>
        {dirty && (
          <button onClick={() => { setQ(''); setVerdict(null) }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2">
            <RotateCcw size={13} /> Reset
          </button>
        )}
      </Card>

      {rows.length === 0
        ? <Card className="p-4"><Empty icon={<BrainCircuit size={22} />}>No AI-runtime-detection verdicts. The lane is opt-in — a workspace admin enables it, then a runtime detector pushes verdicts to the hub.</Empty></Card>
        : visible.length === 0
          ? <Card className="p-4"><Empty icon={<BrainCircuit size={22} />}>No verdicts match these filters.</Empty></Card>
          : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {visible.map((d) => <DecisionRow key={d.detection_id} d={d} org={false} />)}
            </div>
          )}
    </div>
  )
}

export function AiDetections() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const { data, loading, error } = useFetch<{ org: OrgAidr | null; acct: AidrView | null }>(
    () => org
      ? api.orgAiDetections().then((d) => ({ org: d, acct: null }))
      : api.aiDetections(scope).then((d) => ({ org: null, acct: d })),
    [scope])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <BrainCircuit size={22} className="text-accent" /> AI Detections
        </h1>
        <p className="text-ink2 text-sm mt-1 max-w-3xl">
          AI-runtime-detection verdicts for your {org ? 'entire estate' : `account ${scope}`} — an{' '}
          <b>opt-in lane</b> that CONSUMES a runtime detector's content-blind decisions
          (prompt-injection, jailbreak, data-exfiltration). OverWatch does not inspect prompts:
          an inline LLM gateway is a sibling product's job, and the verdict arrives inbound with
          no prompt attached, so <b>what the request said never enters OverWatch</b>. A{' '}
          <span className="font-semibold" style={{ color: 'var(--crit)' }}>reached-model</span> verdict
          is the one to act on — the control saw an attack and let it through. <Link to="/ai-security" className="text-accent font-semibold">AI posture →</Link>
        </p>
      </div>
      {data.org ? <OrgAidrView data={data.org} /> : data.acct && <AccountAidrView data={data.acct} />}
    </div>
  )
}
