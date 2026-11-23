import { useState } from 'react'
import { Link } from 'react-router'
import {
  GitPullRequestArrow, GitBranch, FolderGit2, ShieldAlert, ChevronRight,
  Copy, Check, FileCode2, ArrowRight,
} from 'lucide-react'
import { useScope, isOrgScope } from '../state/scope'
import { useFetch } from '../lib/useFetch'
import { isAwsScope } from '../lib/scopes'
import { api } from '../api/client'
import { Card, Loader, ErrorNote, Empty } from '../components/ui'
import { NotScanned } from '../components/NotScanned'
import type { CodeRemediationView, CodeRemediationProposal } from '../api/types'

const SEV_TONE: Record<string, string> = {
  CRITICAL: 'var(--crit)', HIGH: 'var(--high)', MEDIUM: 'var(--gold)', LOW: 'var(--info)', INFO: 'var(--ink3)',
}
const CONF_TONE: Record<string, string> = { high: 'var(--ok)', medium: 'var(--gold)', low: 'var(--ink3)' }

function Stat({ label, value, tone }: { label: string; value: string | number; tone?: string }) {
  return (
    <Card className="p-4">
      <div className="text-3xl font-extrabold tabular-nums leading-none" style={{ color: tone ?? 'var(--ink)' }}>{value}</div>
      <div className="text-xs font-semibold uppercase tracking-wide mt-2 text-ink3">{label}</div>
    </Card>
  )
}

function CopyBtn({ text, label }: { text: string; label: string }) {
  const [ok, setOk] = useState(false)
  return (
    <button
      onClick={async () => { try { await navigator.clipboard.writeText(text); setOk(true); setTimeout(() => setOk(false), 1500) } catch { /* blocked */ } }}
      className="shrink-0 inline-flex items-center gap-1 rounded-md px-2 py-1 text-[12px] font-semibold hover:bg-panel text-ink3 hover:text-ink border border-line">
      {ok ? <><Check size={12} style={{ color: 'var(--ok)' }} /> copied</> : <><Copy size={12} /> {label}</>}
    </button>
  )
}

// a unified diff, +/- lines tinted
function Diff({ diff }: { diff: string }) {
  return (
    <pre className="text-[12px] font-mono overflow-x-auto rounded-md p-2.5 leading-relaxed" style={{ background: 'var(--panel)' }}>
      {diff.split('\n').map((ln, i) => {
        let color = 'var(--ink2)'
        if (ln.startsWith('+') && !ln.startsWith('+++')) color = 'var(--ok)'
        else if (ln.startsWith('-') && !ln.startsWith('---')) color = 'var(--crit)'
        else if (ln.startsWith('@@')) color = 'var(--info)'
        else if (ln.startsWith('+++') || ln.startsWith('---')) color = 'var(--ink3)'
        return <div key={i} style={{ color }}>{ln || ' '}</div>
      })}
    </pre>
  )
}

function ProposalCard({ p, openerWired, account }: { p: CodeRemediationProposal; openerWired: boolean; account: string }) {
  const [open, setOpen] = useState(false)
  const [showBody, setShowBody] = useState(false)
  const [prResult, setPrResult] = useState<string | null>(null)
  const sev = (p.severity || '').toUpperCase()
  return (
    <div className="rounded-lg border border-line" style={{ background: 'var(--panel)' }}>
      <button onClick={() => setOpen((v) => !v)} className="w-full flex items-center gap-3 px-3 py-2.5 text-left hover:bg-panel2 transition-colors rounded-lg">
        <ChevronRight size={14} className="text-ink3 shrink-0 transition-transform" style={{ transform: open ? 'rotate(90deg)' : 'none' }} />
        <span className="rounded px-1.5 py-0.5 text-[11px] font-bold shrink-0" style={{ color: SEV_TONE[sev] ?? 'var(--ink3)', background: 'var(--panel2)' }}>{sev}</span>
        <div className="min-w-0 flex-1">
          <div className="text-sm font-semibold text-ink truncate">{p.title}</div>
          <div className="font-mono text-[12px] text-ink3 truncate">{p.check_id} · {p.resource}</div>
        </div>
        {p.deliverable
          ? <span className="shrink-0 inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[12px] font-bold" style={{ color: 'var(--ok)', background: 'var(--panel2)' }}><GitPullRequestArrow size={11} /> PR ready</span>
          : <span className="shrink-0 rounded px-1.5 py-0.5 text-[12px] font-semibold" style={{ color: 'var(--ink3)', background: 'var(--panel2)' }}>advisory</span>}
      </button>

      {open && (
        <div className="px-4 pb-4 pt-1 flex flex-col gap-3 text-[14px]">
          {p.provenance ? (
            <div className="flex items-center gap-2 flex-wrap text-[13px] text-ink3">
              <FolderGit2 size={13} /> <span className="font-mono text-ink2">{p.provenance.repo || 'repo'}</span>
              <FileCode2 size={13} />
              <span className="font-mono text-ink2">{p.provenance.file}:{p.provenance.line}</span>
              <span className="rounded px-1.5 py-0.5 text-[11px] font-bold" style={{ color: CONF_TONE[p.provenance.confidence] ?? 'var(--ink3)', background: 'var(--panel2)' }}>
                {p.provenance.confidence} confidence
              </span>
              <span className="text-ink3">· {p.provenance.evidence}</span>
            </div>
          ) : (
            <div className="text-[13px] text-ink3">{p.reason}</div>
          )}
          {p.provenance && !p.deliverable && p.reason && (
            <div className="text-[13px] text-ink3">{p.reason}</div>
          )}

          {p.deliverable && p.patch && (
            <div>
              <div className="flex items-center gap-2 mb-1">
                <span className="text-[12px] font-bold uppercase tracking-wide text-ink3">Source change · {p.patch.path}</span>
                <span className="ml-auto"><CopyBtn text={p.patch.diff} label="copy diff" /></span>
              </div>
              <Diff diff={p.patch.diff} />
            </div>
          )}

          {p.deliverable && p.pr && (
            <div className="rounded-lg border border-line p-3" style={{ background: 'var(--panel2)' }}>
              <div className="flex items-center gap-2 flex-wrap mb-2">
                <GitBranch size={13} className="text-accent" />
                <span className="font-mono text-[13px] text-ink2">{p.pr.branch}</span>
                <ArrowRight size={11} className="text-ink3" />
                <span className="font-mono text-[13px] text-ink3">{p.pr.base}</span>
                <span className="ml-auto flex gap-1.5">
                  <button onClick={() => setShowBody((v) => !v)} className="rounded-md px-2 py-1 text-[12px] font-semibold hover:bg-panel text-ink3 hover:text-ink border border-line">
                    {showBody ? 'hide' : 'preview'} PR
                  </button>
                  <CopyBtn text={p.pr.body} label="copy PR" />
                </span>
              </div>
              <div className="text-sm font-semibold text-ink">{p.pr.title}</div>
              <div className="flex flex-wrap gap-1 mt-1.5">
                {p.pr.labels.map((l) => <span key={l} className="rounded px-1.5 py-0.5 text-[11px] font-semibold text-ink3" style={{ background: 'var(--panel)' }}>{l}</span>)}
              </div>
              {showBody && (
                <pre className="mt-2 text-[12px] font-mono text-ink2 whitespace-pre-wrap rounded-md p-2.5 leading-relaxed" style={{ background: 'var(--panel)' }}>{p.pr.body}</pre>
              )}
              <div className="mt-3 flex items-center gap-2">
                <button
                  onClick={async () => {
                    try {
                      const r = await api.openCodeRemediationPr(account, p.proposal_id) as { detail?: string; status?: string } | null
                      setPrResult(r?.detail || r?.status || 'requested')
                    } catch (e) {
                      // a failed request printed "requested" (adversarial review 2026-11-22)
                      setPrResult(`The pull request was not opened: ${(e as Error)?.message ?? String(e)}`)
                    }
                  }}
                  className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-xs font-bold border transition-colors"
                  style={{ color: 'var(--accent)', borderColor: 'var(--accent)', background: 'transparent' }}>
                  <GitPullRequestArrow size={13} /> Open pull request
                </button>
                <span className="text-[12px] text-ink3">
                  {openerWired ? 'opens against the connected repo' : 'opt-in, off by default — live mode returns the exact PR it would open'}
                </span>
              </div>
              {prResult && <div className="mt-2 text-[12px] text-ink2">{prResult}</div>}
            </div>
          )}
        </div>
      )}
    </div>
  )
}

export function CodeFixes() {
  const { scope } = useScope()
  const org = isOrgScope(scope)
  // Another cloud's scope (P1.3): its findings are traced to azurerm_* / google_* blocks
  // and ARM resources, advisory only (no source patch is written for these clouds yet).
  const aws = org || isAwsScope(scope)
  const { data, loading, error } = useFetch<CodeRemediationView | null>(
    () => (org ? Promise.resolve(null) : api.codeRemediations(scope)), [scope, org])

  if (loading) return <Loader />
  if (error) return <ErrorNote msg={error} />
  if (data && data.scanned === false)
    return <div className="p-6 md:p-8 max-w-[1440px] mx-auto"><NotScanned uid={scope} what="code fixes" /></div>

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <GitPullRequestArrow size={22} className="text-accent" /> Code Fixes
        </h1>
        <p className="text-ink2 text-sm mt-1">
          Closed-loop code-to-cloud remediation. MonitorCloud traces a flagged resource back to the
          Terraform that provisioned it, writes the minimal source change, and opens a pull request
          against your repo — so the fix lands in the code and does not drift back on the next apply.
          Pairs with the runtime <Link to="/remediation" className="text-accent font-semibold">Remediation</Link> lane,
          which fixes the live resource now. Opening a PR is opt-in and off by default.
        </p>
      </div>

      {org ? (
        <Card className="p-4"><Empty icon={<GitPullRequestArrow size={22} />}>
          Code fixes are per-account. Pick an account from the scope selector to see its source remediations.
        </Empty></Card>
      ) : !data || data.counts.findings === 0 ? (
        <Card className="p-4"><Empty icon={<GitPullRequestArrow size={22} />}>
          {aws
            ? <>No auto-fixable findings for this account. Controls MonitorCloud can fix at the source include
              public S3, public/unencrypted databases, world-open security groups and over-privileged IAM roles.</>
            : <>No failing finding in this scope names a resource that Terraform or an ARM template
              declares, so there is nothing to trace back to code.</>}
        </Empty></Card>
      ) : (
        <div className="flex flex-col gap-4">
          {!aws && (
            <Card className="p-3 text-[13px] text-ink2 flex items-start gap-2">
              <FileCode2 size={14} className="shrink-0 mt-0.5 text-accent" />
              <div>
                Findings in this scope are traced to the <span className="font-mono">azurerm_*</span> /{' '}
                <span className="font-mono">google_*</span> block or ARM resource that declared them, by exact
                name and scope first and never by resource type alone. They are <span className="font-semibold">advisory</span>:
                MonitorCloud writes no automated source patch for this cloud yet, so each one names the file and
                line to change rather than a diff.
                {data.unparsed_files && data.unparsed_files.length > 0 && (
                  <> {data.unparsed_files.length} connected file(s) could not be parsed and were not searched.</>
                )}
              </div>
            </Card>
          )}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
            <Stat label={aws ? 'Auto-fixable findings' : 'Findings traceable to code'} value={data.counts.findings} />
            <Stat label="PRs ready" value={data.counts.deliverable} tone={data.counts.deliverable ? 'var(--ok)' : 'var(--ink3)'} />
            <Stat label="Unmatched in code" value={data.counts.unmatched} tone={data.counts.unmatched ? 'var(--gold)' : 'var(--ink3)'} />
            <Stat label="Advisory" value={data.counts.advisory} tone={data.counts.advisory ? 'var(--gold)' : 'var(--ink3)'} />
          </div>

          {!data.iac_connected ? (
            <Card className="p-4 text-[14px] text-ink2 flex items-start gap-2">
              <ShieldAlert size={16} className="text-gold shrink-0 mt-0.5" style={{ color: 'var(--gold)' }} />
              <div>
                No provisioning repository is connected, so the findings below show what MonitorCloud
                <span className="font-semibold"> could </span> auto-fix. Connect the account's IaC repo
                (POST its Terraform to <span className="font-mono text-[13px]">/accounts/{scope}/iac-source</span>)
                and each finding gains a matched file, a source diff and a ready-to-open pull request.
              </div>
            </Card>
          ) : (
            <Card className="p-3 text-[13px] text-ink3 flex items-center gap-2">
              <FolderGit2 size={14} /> Connected repo: <span className="font-mono text-ink2">{data.repo}</span>
              <span className="text-ink3">· base</span> <span className="font-mono text-ink2">{data.ref}</span>
            </Card>
          )}

          <Card className="p-4">
            <div className="text-xs font-bold uppercase tracking-wide text-ink3 mb-3">Source remediations (PRs ready first)</div>
            <div className="flex flex-col gap-2">
              {data.proposals.map((p) => (
                <ProposalCard key={p.proposal_id} p={p} openerWired={data.vcs_opener_wired} account={scope} />
              ))}
            </div>
          </Card>
        </div>
      )}
    </div>
  )
}
