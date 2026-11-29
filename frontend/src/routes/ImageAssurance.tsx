import { useMemo, useState } from 'react'
import {
  BadgeCheck, ShieldAlert, Search, RotateCcw, CircleCheck, CircleX, Boxes, Package, CircleHelp,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty, Chip } from '../components/ui'
import { cap } from '../lib/cap'
import { imageState, countsOf, licenseNote, type ImageState } from '../lib/imageassurance'
import { unscannedAccountsNote } from '../lib/orgdata'
import type { ImageAssuranceRow, ImageGatePolicy } from '../api/types'

function Kpi({ label, value, tone, active, dim, onClick }: {
  label: string; value: number; tone: string; active?: boolean; dim?: boolean; onClick?: () => void
}) {
  const Tag = onClick ? 'button' : 'div'
  return (
    <Tag onClick={onClick}
      className={`text-left rounded-2xl border bg-panel shadow-sm px-4 py-3 transition-all ${
        active ? 'border-transparent' : 'border-line'} ${onClick ? 'hover:bg-panel2' : ''} ${dim ? 'opacity-45' : ''}`}
      style={active ? { boxShadow: `0 0 0 2px ${tone}` } : undefined}>
      <div className="text-2xl font-extrabold tabular-nums leading-none" style={{ color: tone }}>{value.toLocaleString()}</div>
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{label}</div>
    </Tag>
  )
}

// The active gate policy, shown so a reader knows exactly what an image must clear.
function PolicyCard({ p }: { p: ImageGatePolicy }) {
  const enf = typeof p.enforcement === 'string'
    ? p.enforcement
    : Object.entries(p.enforcement).map(([e, m]) => `${e}:${m}`).join(' · ')
  const on = (b: boolean) => (b ? 'var(--crit)' : 'var(--ink3)')
  return (
    <Card className="p-4 mb-5">
      <div className="text-sm font-bold text-ink mb-3 flex items-center gap-1.5">
        <BadgeCheck size={15} className="text-accent" /> Active gate policy
        <span className="text-ink3 font-normal">— an image must pass this policy before it can deploy</span>
      </div>
      <div className="flex flex-wrap gap-1.5 text-xs">
        <Chip fg="var(--high)" bg="var(--highbg)">fail on ≥ {p.fail_on}</Chip>
        <Chip fg={on(p.block_kev)} bg="var(--panel2)">block KEV: {p.block_kev ? 'yes' : 'no'}</Chip>
        <Chip fg={on(p.block_reachable)} bg="var(--panel2)">block reachable: {p.block_reachable ? 'yes' : 'no'}</Chip>
        <Chip fg="var(--ink2)" bg="var(--panel2)">require fix: {p.require_fix ? 'yes' : 'no'}</Chip>
        <Chip fg={on(p.block_license_deny)} bg="var(--panel2)">block denied license: {p.block_license_deny ? 'yes' : 'no'}</Chip>
        <Chip fg="var(--ink2)" bg="var(--panel2)">ignore VEX-suppressed: {p.ignore_suppressed ? 'yes' : 'no'}</Chip>
        <Chip mono>enforcement: {enf}</Chip>
      </div>
    </Card>
  )
}

// Three states, never two: an image the gate was not given is drawn neutral, not green.
const STATE: Record<ImageState, { label: string; fg: string; bg: string; Icon: typeof CircleCheck }> = {
  pass: { label: 'Pass', fg: 'var(--low)', bg: 'var(--lowbg)', Icon: CircleCheck },
  blocked: { label: 'Blocked', fg: 'var(--crit)', bg: 'var(--critbg)', Icon: CircleX },
  not_evaluated: { label: 'Not evaluated', fg: 'var(--ink2)', bg: 'var(--panel2)', Icon: CircleHelp },
}

function ImageRow({ img, org, policy }: { img: ImageAssuranceRow; org: boolean; policy: ImageGatePolicy }) {
  const state = imageState(img)
  const { fg, bg, Icon, label } = STATE[state]
  const lic = licenseNote(img, policy)
  return (
    <Card className="p-4 flex flex-col gap-3">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 flex items-start gap-2.5">
          <span className="grid place-items-center h-8 w-8 rounded-lg shrink-0" style={{ background: 'var(--panel2)', color: 'var(--info)' }}>
            <Package size={16} />
          </span>
          <div className="min-w-0">
            <div className="text-sm font-bold text-ink truncate">{img.repository || img.image}</div>
            <div className="font-mono text-[12px] text-ink3 truncate" title={img.digest || ''}>{img.digest || img.image}</div>
          </div>
        </div>
        <span className="shrink-0 inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-[12px] font-bold uppercase tracking-wide"
              style={{ color: fg, background: bg }}>
          <Icon size={11} /> {label}
        </span>
      </div>

      <div className="flex flex-wrap items-center gap-1.5 text-xs">
        {img.deployed && <Chip fg="var(--low)" bg="var(--lowbg)">deployed</Chip>}
        {org && img.account && <Chip mono>{img.account}</Chip>}
        {typeof img.critical === 'number' && img.critical > 0 && <Chip fg="var(--crit)" bg="var(--critbg)">{img.critical} critical</Chip>}
        {typeof img.high === 'number' && img.high > 0 && <Chip fg="var(--high)" bg="var(--highbg)">{img.high} high</Chip>}
        {typeof img.vuln_count === 'number' && <Chip>{img.vuln_count} CVE{img.vuln_count === 1 ? '' : 's'} in the scan graph</Chip>}
        {(img.scan_sources ?? []).map((s) => <Chip key={s} mono>{s}</Chip>)}
      </div>

      {state === 'not_evaluated' ? (
        <div className="rounded-lg bg-panel2 px-3 py-2 text-xs text-ink2">
          {img.reason ?? 'The gate did not evaluate this image, and the hub gave no reason. This is not a pass.'}
        </div>
      ) : state === 'pass' ? (
        <div className="text-xs text-ink3">
          Passes the gate on the CVEs ingested for it. No policy violations.
          {lic && <span className="block text-ink2 mt-1">{lic}</span>}
        </div>
      ) : (
        (() => {
          const v = cap(img.violations, 6)
          return (
            <div className="rounded-lg bg-panel2 px-3 py-2 flex flex-col gap-1">
              <div className="text-[12px] font-semibold uppercase tracking-wide" style={{ color: 'var(--crit)' }}>
                {img.violation_count} violation{img.violation_count === 1 ? '' : 's'}
              </div>
              {v.shown.map((reason, i) => (
                <div key={i} className="text-xs text-ink2 flex items-start gap-1.5">
                  <ShieldAlert size={12} className="mt-0.5 shrink-0" style={{ color: 'var(--crit)' }} /> {reason}
                </div>
              ))}
              {v.note && <div className="text-[12px] text-ink3">{v.note}</div>}
            </div>
          )
        })()
      )}
    </Card>
  )
}

export function ImageAssurance() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  const { data, loading, error } = useFetch(
    () => (org ? api.orgImageAssurance() : api.imageAssurance(scope)), [scope])
  const [q, setQ] = useState('')
  const [failingOnly, setFailingOnly] = useState(false)

  const images = useMemo(() => data?.images ?? [], [data])
  const visible = useMemo(() => images.filter((i) => {
    if (failingOnly && imageState(i) !== 'blocked') return false
    if (q) {
      const s = q.toLowerCase()
      if (!(i.repository || '').toLowerCase().includes(s)
        && !(i.image || '').toLowerCase().includes(s)
        && !(i.digest || '').toLowerCase().includes(s)) return false
    }
    return true
  }), [images, q, failingOnly])
  const dirty = q !== '' || failingOnly

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (!data) return null
  const c = countsOf(data)

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <BadgeCheck size={22} className="text-accent" /> Image Assurance
        </h1>
        <p className="text-ink2 text-sm mt-1">
          The image gate for {org ? 'the scanned AWS accounts in view' : `account ${scope}`}. It lists the registry
          images the latest scan recorded with a digest, and what the assurance policy says of each. The policy checks
          known-exploited and reachable CVEs, a minimum severity, whether a fix is available, denied licenses, and VEX.
          The gate reads the CVEs and SBOM you have ingested for an image. An image with nothing ingested is
          not evaluated. That is not a pass, whatever the registry's own scan found. In CI the same policy fails the build for a
          blocked image.
        </p>
        {org && <p className="text-ink3 text-xs mt-1">{unscannedAccountsNote(data, 'these images')}</p>}
      </div>

      <PolicyCard p={data.policy} />

      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 mb-5">
        <Kpi label="Images" value={c.total} tone="var(--ink)" />
        <Kpi label="Passing" value={c.passed} tone="var(--low)" />
        <Kpi label="Not evaluated" value={c.not_evaluated} tone="var(--ink2)" />
        <Kpi label="Blocked" value={c.failed} tone="var(--crit)"
             active={failingOnly} dim={!failingOnly && q !== ''}
             onClick={() => setFailingOnly((v) => !v)} />
      </div>

      <Card className="p-3 mb-4 flex flex-wrap items-center gap-2">
        <div className="relative flex-1 min-w-[180px]">
          <Search size={14} className="absolute left-2.5 top-1/2 -translate-y-1/2 text-ink3" />
          <input value={q} onChange={(e) => setQ(e.target.value)}
            placeholder="Search repository, image, or digest…"
            className="w-full rounded-lg border border-line bg-panel2 pl-8 pr-3 py-1.5 text-sm text-ink placeholder:text-ink3 focus:outline-none focus:border-accent" />
        </div>
        <button onClick={() => setFailingOnly((v) => !v)}
          className={`inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-semibold transition-colors ${
            failingOnly ? 'bg-accentdim text-accent' : 'text-ink2 hover:bg-panel2 border border-line'}`}>
          <ShieldAlert size={13} /> Blocked only
        </button>
        {dirty && (
          <button onClick={() => { setQ(''); setFailingOnly(false) }}
            className="inline-flex items-center gap-1.5 rounded-lg border border-line px-3 py-1.5 text-sm text-ink2 hover:bg-panel2">
            <RotateCcw size={13} /> Reset
          </button>
        )}
      </Card>

      {images.length === 0
        ? <Card className="p-4"><Empty icon={<Boxes size={22} />}>No registry images in scope. Run a scan or ingest an image SBOM to fill this list.</Empty></Card>
        : visible.length === 0
          ? <Card className="p-4"><Empty icon={<BadgeCheck size={22} />}>No images match these filters.</Empty></Card>
          : (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
              {visible.map((img) => <ImageRow key={`${img.account ?? ''}:${img.node_id ?? img.image}`} img={img} org={org} policy={data.policy} />)}
            </div>
          )}
    </div>
  )
}
