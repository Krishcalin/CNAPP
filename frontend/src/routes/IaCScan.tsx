/**
 * IaCScan — shift-left: scan Terraform / CloudFormation before it ships and show
 * the PR gate verdict a CI job would enforce.
 *
 * Pure client tool: paste the IaC JSON (terraform show -json, a .tf.json, or a
 * CloudFormation JSON template), or load a sample, and it runs the same risk
 * checks the cloud scanner runs — on the declared resource, in the pull request,
 * before apply. The gate blocks on HIGH+ by default; the "PR comment" is exactly
 * what a GitHub/GitLab check would post back.
 */
import { useMemo, useState } from 'react'
import { GitPullRequest, Play, FileCode2, Ban, CheckCircle2, Copy, Check } from 'lucide-react'
import { Card, Empty, Chip } from '../components/ui'
import { sevColor, sevBg } from '../lib/format'
import { scanIac, prComment, type IacGatePolicy } from '../lib/iacscan'
import type { Sev } from '../lib/remediationloop'

const SEVS: Sev[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']

const SAMPLE_RISKY = JSON.stringify({
  Resources: {
    PublicLogs: { Type: 'AWS::S3::Bucket', Properties: { AccessControl: 'PublicRead' } },
    WebSg: { Type: 'AWS::EC2::SecurityGroup', Properties: {
      SecurityGroupIngress: [{ CidrIp: '0.0.0.0/0', FromPort: 22, ToPort: 22, IpProtocol: 'tcp' }] } },
    Db: { Type: 'AWS::RDS::DBInstance', Properties: { PubliclyAccessible: true, StorageEncrypted: false } },
    AdminPolicy: { Type: 'AWS::IAM::Policy', Properties: {
      PolicyDocument: { Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] } } },
  },
}, null, 2)

const SAMPLE_CLEAN = JSON.stringify({
  resource: {
    aws_s3_bucket: { logs: { acl: 'private', server_side_encryption_configuration: { rule: {} } } },
    aws_security_group: { web: { ingress: [{ cidr_blocks: ['10.0.0.0/8'], from_port: 443, to_port: 443, protocol: 'tcp' }] } },
    aws_db_instance: { main: { publicly_accessible: false, storage_encrypted: true } },
  },
}, null, 2)

function CopyBtn({ text, label }: { text: string; label: string }) {
  const [ok, setOk] = useState(false)
  return (
    <button onClick={async () => { try { await navigator.clipboard.writeText(text); setOk(true); setTimeout(() => setOk(false), 1500) } catch { /* blocked */ } }}
      className="inline-flex items-center gap-1 rounded-lg border border-line px-2 py-1 text-[12px] font-semibold text-ink2 hover:bg-panel2">
      {ok ? <Check size={11} style={{ color: 'var(--low)' }} /> : <Copy size={11} />} {ok ? 'Copied' : label}
    </button>
  )
}

export function IaCScan() {
  const [text, setText] = useState('')
  const [ran, setRan] = useState(false)
  const [blockSev, setBlockSev] = useState<Sev>('HIGH')

  const policy: IacGatePolicy = useMemo(() => ({ name: `Block ${blockSev} and above`, blockSeverity: blockSev }), [blockSev])
  const result = useMemo(() => (ran && text.trim() ? scanIac(text, policy) : null), [ran, text, policy])

  const load = (s: string) => { setText(s); setRan(false) }

  return (
    <div className="p-6 md:p-8 max-w-[1440px] mx-auto">
      <div className="mb-5">
        <h1 className="text-2xl font-extrabold tracking-tight text-ink flex items-center gap-2">
          <GitPullRequest size={22} className="text-accent" /> IaC Scan &amp; PR Gate
        </h1>
        <p className="text-ink2 text-sm mt-1">
          Scan Terraform or CloudFormation before it is deployed. This runs the same risk checks as
          the cloud scanner, on the declared resources, in the pull request. The gate blocks a merge
          when a finding is at or above the chosen severity.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-[1fr_1fr] gap-4">
        {/* input */}
        <Card className="p-4 flex flex-col">
          <div className="flex items-center gap-2 mb-2 flex-wrap">
            <FileCode2 size={15} className="text-ink3" />
            <span className="text-sm font-bold text-ink">IaC input</span>
            <span className="text-[12px] text-ink3">JSON — terraform show -json, .tf.json, or CloudFormation JSON</span>
            <span className="ml-auto flex items-center gap-1.5">
              <button onClick={() => load(SAMPLE_RISKY)} className="rounded-lg border border-line px-2 py-1 text-[12px] font-semibold text-ink2 hover:bg-panel2">Load risky sample</button>
              <button onClick={() => load(SAMPLE_CLEAN)} className="rounded-lg border border-line px-2 py-1 text-[12px] font-semibold text-ink2 hover:bg-panel2">Load clean sample</button>
            </span>
          </div>
          <textarea value={text} onChange={(e) => { setText(e.target.value); setRan(false) }}
            placeholder="Paste Terraform / CloudFormation JSON here…" spellCheck={false}
            className="w-full h-[360px] rounded-lg border border-line bg-panel2 p-3 font-mono text-[12px] text-ink2 focus:outline-none focus:border-accent resize-y" />
          <div className="flex items-center gap-2 mt-3">
            <button onClick={() => setRan(true)} disabled={!text.trim()}
              className="inline-flex items-center gap-1.5 rounded-lg px-3 py-1.5 text-sm font-semibold disabled:opacity-50"
              style={{ color: '#fff', background: 'var(--accent)' }}>
              <Play size={14} /> Scan &amp; gate
            </button>
            <span className="text-[12px] text-ink3 ml-1">Gate blocks on</span>
            <select value={blockSev} onChange={(e) => setBlockSev(e.target.value as Sev)}
              className="rounded-lg border border-line bg-panel px-2 py-1 text-xs text-ink focus:outline-none focus:border-accent">
              {SEVS.map((s) => <option key={s} value={s}>{s} and above</option>)}
            </select>
          </div>
        </Card>

        {/* result */}
        <div className="flex flex-col gap-3">
          {!result ? (
            <Card><Empty icon={<GitPullRequest size={26} />}>Paste IaC (or load a sample) and run the scan to see the gate verdict.</Empty></Card>
          ) : result.error ? (
            <Card className="p-4"><div className="text-sm" style={{ color: 'var(--crit)' }}>{result.error}</div></Card>
          ) : (
            <>
              <div className="rounded-2xl px-5 py-4 flex items-center gap-3"
                style={{ background: result.gate.verdict === 'block' ? 'var(--critbg)' : 'var(--lowbg)' }}>
                {result.gate.verdict === 'block'
                  ? <Ban size={26} style={{ color: 'var(--crit)' }} />
                  : <CheckCircle2 size={26} style={{ color: 'var(--low)' }} />}
                <div>
                  <div className="text-lg font-extrabold" style={{ color: result.gate.verdict === 'block' ? 'var(--crit)' : 'var(--low)' }}>
                    {result.gate.verdict === 'block' ? 'PR gate: BLOCKED' : 'PR gate: passed'}
                  </div>
                  <div className="text-xs text-ink2 mt-0.5">
                    {result.provider ?? 'unknown'} · {result.gate.resourcesScanned} resource{result.gate.resourcesScanned === 1 ? '' : 's'} scanned ·{' '}
                    {result.gate.verdict === 'block'
                      ? `${result.gate.blockedBy.length} at/above ${blockSev}`
                      : `nothing at/above ${blockSev}`}
                  </div>
                </div>
              </div>

              <div className="flex items-center gap-2 flex-wrap">
                {SEVS.map((s) => (
                  <span key={s} className="inline-flex items-center gap-1 rounded px-2 py-0.5 text-[12px] font-bold"
                    style={{ color: sevColor(s), background: sevBg(s) }}>{result.gate.counts[s]} {s.toLowerCase()}</span>
                ))}
              </div>

              <Card className="p-0 overflow-hidden">
                {result.findings.length === 0 ? (
                  <Empty icon={<CheckCircle2 size={24} />}>No risky resources in this IaC.</Empty>
                ) : (
                  <div className="divide-y" style={{ borderColor: 'var(--line2)' }}>
                    {result.findings.map((f, i) => (
                      <div key={i} className="px-4 py-2.5 border-l-2" style={{ borderColor: sevColor(f.severity) }}>
                        <div className="flex items-center gap-2 flex-wrap">
                          <span className="text-[11px] font-bold uppercase px-1.5 py-0.5 rounded" style={{ color: sevColor(f.severity), background: sevBg(f.severity) }}>{f.severity}</span>
                          <span className="font-mono text-[12px] font-bold text-ink">{f.id}</span>
                          <span className="text-[13px] text-ink">{f.title}</span>
                          <span className="font-mono text-[11px] text-ink3 ml-auto truncate max-w-[40%]" title={f.address}>{f.address}</span>
                        </div>
                        <div className="text-[12px] text-ink3 mt-1">{f.detail}</div>
                        <div className="text-[12px] mt-0.5" style={{ color: 'var(--ink2)' }}><b>Fix:</b> {f.fix}</div>
                      </div>
                    ))}
                  </div>
                )}
              </Card>

              <Card className="p-4">
                <div className="flex items-center gap-2 mb-2">
                  <Chip mono>PR comment</Chip>
                  <span className="text-[12px] text-ink3">what the CI check posts on the pull request</span>
                  <span className="ml-auto"><CopyBtn text={prComment(result)} label="Copy comment" /></span>
                </div>
                <pre className="rounded-lg border border-line bg-panel2 p-3 text-[12px] leading-relaxed overflow-x-auto whitespace-pre-wrap" style={{ color: 'var(--ink2)' }}>{prComment(result)}</pre>
              </Card>
            </>
          )}
        </div>
      </div>
    </div>
  )
}
