import { useState, type ReactNode } from 'react'
import { Loader2, Inbox, TriangleAlert, Copy, Check } from 'lucide-react'
import { sevColor, gradeColor } from '../lib/format'

export const CARD = 'rounded-2xl border border-line bg-panel shadow-sm'

// `dataTour` (optional) attaches a stable `data-tour` anchor for the product tour;
// when omitted React renders no attribute, so every existing call is unchanged.
export function Card({ className = '', children, dataTour }: { className?: string; children: ReactNode; dataTour?: string }) {
  return <div data-tour={dataTour} className={`${CARD} ${className}`}>{children}</div>
}

export function SectionLabel({ n, children }: { n?: string; children: ReactNode }) {
  return (
    <div className="flex items-center gap-2.5 mb-3">
      <span className="h-[3px] w-6 rounded ow-grad" />
      {n && <span className="font-mono text-xs text-ink3 font-semibold">{n}</span>}
      <span className="text-ink2 text-sm">{children}</span>
    </div>
  )
}

export function SevDot({ sev, size = 8 }: { sev: string; size?: number }) {
  return (
    <span
      className="inline-block rounded-full shrink-0"
      style={{ width: size, height: size, background: sevColor(sev) }}
    />
  )
}

export function Chip({ children, fg, bg, mono }: { children: ReactNode; fg?: string; bg?: string; mono?: boolean }) {
  return (
    <span
      className={`inline-flex items-center rounded-full px-2 py-0.5 text-xs font-semibold whitespace-nowrap ${mono ? 'font-mono' : ''}`}
      style={{ color: fg ?? 'var(--ink2)', background: bg ?? 'var(--panel2)' }}
    >
      {children}
    </span>
  )
}

export function Loader({ label = 'Loading…' }: { label?: string }) {
  return (
    <div className="flex items-center justify-center gap-2 py-16 text-ink3 text-sm">
      <Loader2 size={16} className="animate-spin" />
      {label}
    </div>
  )
}

export function ErrorNote({ msg, title = 'Couldn’t load data.' }: { msg: string; title?: string }) {
  return (
    <div className="flex items-start gap-2.5 rounded-xl border border-line px-4 py-3 text-sm" style={{ background: 'var(--critbg)', color: 'var(--crit)' }}>
      <TriangleAlert size={16} className="mt-0.5 shrink-0" />
      <div><b>{title}</b> {msg}</div>
    </div>
  )
}

export function Empty({ icon, children }: { icon?: ReactNode; children: ReactNode }) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 py-14 text-ink3 text-sm text-center">
      <div className="text-ink3/70">{icon ?? <Inbox size={26} />}</div>
      {children}
    </div>
  )
}

/** Conic-gradient posture dial (0–100 → A–F), matching the exported report component.
 *
 *  A null grade is a grade the hub WITHHELD and a null score is a posture nobody
 *  measured. Both render neutral and say so in words: the ring used to take the F's red
 *  and the letter slot went blank. The reason itself sits beside the dial (lib/posture). */
export function GradeDial({ score, grade, size = 128 }: { score: number | null; grade: string | null; size?: number }) {
  const color = gradeColor(grade)
  const deg = score == null ? 0 : Math.max(0, Math.min(360, Math.round((score / 100) * 360)))
  const ring = Math.round(size * 0.09)
  return (
    <div className="relative shrink-0" style={{ width: size, height: size }}>
      <div className="rounded-full h-full w-full" style={{ background: `conic-gradient(${color} ${deg}deg, var(--line) ${deg}deg)` }} />
      <div className="absolute rounded-full bg-panel flex flex-col items-center justify-center text-center" style={{ inset: ring }}>
        {grade
          ? <div className="font-mono font-extrabold leading-none" style={{ fontSize: size * 0.34, color }}>{grade}</div>
          : <div className="font-semibold leading-tight text-ink3" style={{ fontSize: size * 0.11 }}>{score == null ? 'not scored' : 'grade withheld'}</div>}
        {score != null && <div className="font-mono text-ink3 mt-1 tabular-nums" style={{ fontSize: size * 0.1 }}>{score.toFixed(0)}/100</div>}
      </div>
    </div>
  )
}

/** A copyable one-line code field. */
export function CopyField({ text, dataTour }: { text: string; dataTour?: string }) {
  const [ok, setOk] = useState(false)
  return (
    <div data-tour={dataTour} className="flex items-center gap-2 rounded-lg border border-line px-3 py-2" style={{ background: 'var(--panel2)' }}>
      <code className="font-mono text-xs text-ink2 flex-1 overflow-x-auto whitespace-nowrap">{text}</code>
      <button
        onClick={() => navigator.clipboard?.writeText(text).then(() => { setOk(true); setTimeout(() => setOk(false), 1200) })}
        className="shrink-0 h-7 w-7 grid place-items-center rounded-md hover:bg-panel text-ink3 hover:text-ink"
      >
        {ok ? <Check size={14} style={{ color: 'var(--low)' }} /> : <Copy size={14} />}
      </button>
    </div>
  )
}

/** A thin stacked proportion bar (e.g. severity histogram). */
export function StackBar({ parts, height = 9 }: { parts: { value: number; color: string }[]; height?: number }) {
  const total = parts.reduce((a, p) => a + p.value, 0) || 1
  return (
    <div className="flex w-full overflow-hidden rounded-full" style={{ height, background: 'var(--line)' }}>
      {parts.map((p, i) => (
        <span key={i} style={{ width: `${(p.value / total) * 100}%`, background: p.color }} />
      ))}
    </div>
  )
}
