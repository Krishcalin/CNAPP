import { useState } from 'react'
import { Network, Plus, RefreshCw, Loader2, TriangleAlert, ChevronDown, ChevronRight, Cloud } from 'lucide-react'
import { Card, Chip, Loader, ErrorNote, Empty } from '../components/ui'
import { AzureConnectWizard, GrantReader, Problem, WorkspacePicker } from '../components/AzureOnboarding'
import { GcpConnectWizard } from '../components/GcpOnboarding'
import { OracleConnectWizard } from '../components/OracleOnboarding'
import { LIVE, errorText, listConnections, validateConnection, type Connection } from '../api/connections'
import { useFetch } from '../lib/useFetch'
import { useWorkspaceChoice } from '../lib/useWorkspace'
import { TONE_STYLE, connectionTone, type AzureCloud } from '../lib/azureOnboarding'
import { relTime } from '../lib/format'
import { PROVIDER_LABEL, type Provider } from '../lib/scopes'
import { ORACLE_POLICY_FILE, READER_FILE, missingClusterReads, missingOracleGrants } from '../lib/clusterReader'

/**
 * Cloud connections: the second tab of Cloud Accounts (routes/CloudAccounts.tsx), for every
 * cloud other than AWS, which keeps its own onboarding on the first tab.
 * Azure tenants are connected here by admin consent, and Google
 * Cloud through a read-only service account (keyless where the hub can be).
 *
 * Validation is the hub's: it opens a session, checks the token was issued for the
 * connection's own tenant, and lists what it can see. This screen shows what the
 * hub recorded and never decides health itself.
 */

const CREDENTIAL_TONE: Record<string, { label: string; fg: string; bg: string }> = {
  keyless: { label: 'keyless', fg: 'var(--low)', bg: 'var(--lowbg)' },
  asymmetric: { label: 'certificate', fg: 'var(--ink2)', bg: 'var(--panel2)' },
  shared_secret: { label: 'shared secret', fg: 'var(--med)', bg: 'var(--medbg)' },
}

function Row({ c, workspace, onChanged }: { c: Connection; workspace: string; onChanged: (c: Connection) => void }) {
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [open, setOpen] = useState(false)
  const tone = connectionTone(c)
  const style = TONE_STYLE[tone.tone]
  const cred = CREDENTIAL_TONE[c.credential_class ?? ''] ?? null
  const tenant = c.trust_binding?.tenant_id ?? ''
  const client = c.trust_binding?.client_id ?? ''
  const azureRoot = c.provider === 'azure' && c.root_scope_uid.startsWith('azure.tenant.') && tenant && client
  const staleReads = missingClusterReads(c)
  const oracleGrants = missingOracleGrants(c)

  const validate = async () => {
    setBusy(true); setErr(null)
    try {
      const v = await validateConnection(workspace, c.connection_id)
      onChanged({ ...c, health: v.health, status: v.status, health_detail: v.detail, updated_at: Math.floor(Date.now() / 1000) })
    } catch (e) { setErr(errorText(e)) } finally { setBusy(false) }
  }

  return (
    <div className="rounded-xl border border-line bg-panel">
      <div className="flex items-center gap-3 px-4 py-3">
        <span className="h-2.5 w-2.5 rounded-full shrink-0" style={{ background: style.fg }} />
        <div className="min-w-0 flex-1">
          <div className="text-sm font-semibold text-ink truncate">{c.display_name || c.root_scope_uid}</div>
          <div className="font-mono text-[12px] text-ink3 truncate">{c.root_scope_uid}</div>
        </div>
        <span className="text-xs text-ink3 hidden md:block w-32">{PROVIDER_LABEL[c.provider as Provider] ?? c.provider} · {c.environment}</span>
        {cred && <span className="hidden sm:block"><Chip fg={cred.fg} bg={cred.bg}>{cred.label}</Chip></span>}
        <span className="text-xs text-ink3 w-20 text-right hidden lg:block">{relTime(c.updated_at)}</span>
        <span className="text-xs font-semibold px-2 py-0.5 rounded-full whitespace-nowrap" style={{ color: style.fg, background: style.bg }}>{tone.label}</span>
        <button onClick={validate} disabled={busy || c.status === 'disabled'} title="Validate"
          className="h-7 w-7 grid place-items-center rounded-md text-ink3 hover:text-ink hover:bg-panel2 disabled:opacity-40">
          {busy ? <Loader2 size={14} className="animate-spin" /> : <RefreshCw size={14} />}
        </button>
      </div>
      {staleReads !== null && (
        <div className="mx-4 mb-3 rounded-lg border border-line bg-panel2 px-3 py-2.5 text-xs text-ink2">
          <div className="font-semibold text-ink flex items-center gap-1.5" style={{ color: style.fg }}>
            <TriangleAlert size={13} className="shrink-0" /> This cluster's reader role is out of date.
          </div>
          <div className="mt-1">
            {staleReads.length > 0 && <>The token cannot list {staleReads.join(', ')}. </>}
            Apply the file again: <span className="font-mono">kubectl apply -f {READER_FILE}</span>. Scans still run, and these lists are reported as not read.
          </div>
        </div>
      )}
      {oracleGrants !== null && (
        <div className="mx-4 mb-3 rounded-lg border border-line bg-panel2 px-3 py-2.5 text-xs text-ink2">
          <div className="font-semibold flex items-center gap-1.5" style={{ color: style.fg }}>
            <TriangleAlert size={13} className="shrink-0" /> This tenancy's policy is missing grants the scan needs.
          </div>
          <div className="mt-1">Add these statements in the root compartment, then validate again ({ORACLE_POLICY_FILE}):</div>
          <pre className="mt-1.5 font-mono text-[11px] whitespace-pre-wrap text-ink">
            {oracleGrants.map((g) => `Allow group <your group> to ${g} in tenancy`).join('\n')}
          </pre>
        </div>
      )}
      {c.health_detail && staleReads === null && oracleGrants === null && (
        <div className="flex items-start gap-2 px-4 pb-3 text-xs" style={{ color: style.fg }}>
          <TriangleAlert size={13} className="mt-0.5 shrink-0" /> {c.health_detail}
        </div>
      )}
      {err && <div className="px-4 pb-3"><Problem>{err}</Problem></div>}
      {azureRoot && tone.tone !== 'ok' && (
        <div className="px-4 pb-3">
          <button onClick={() => setOpen((o) => !o)} className="inline-flex items-center gap-1 text-xs font-semibold text-accent">
            {open ? <ChevronDown size={13} /> : <ChevronRight size={13} />} How to grant Reader
          </button>
          {open && <div className="mt-3"><GrantReader env={c.environment as AzureCloud} tenantId={tenant} clientId={client} /></div>}
        </div>
      )}
    </div>
  )
}

function SampleMode() {
  return (
    <Card className="p-6">
      <div className="flex items-start gap-3">
        <Network size={20} className="text-accent mt-0.5 shrink-0" />
        <div className="text-sm text-ink2 flex flex-col gap-2">
          <div className="font-semibold text-ink">Cloud connections need a live hub</div>
          <p>
            This console is showing sample data, so there is no hub to connect a tenant to. Connecting Azure
            takes three steps on a live hub: a Global Administrator consents to MonitorCloud's read-only Graph
            permissions, you grant it Reader at the Tenant Root Group, and you validate the connection.
          </p>
          <p className="text-xs text-ink3">Build the console with <code className="font-mono">VITE_DATA_SOURCE=live</code>, or use the console that the hub serves.</p>
        </div>
      </div>
    </Card>
  )
}

export function CloudConnections() {
  const { options, workspace, setWorkspace, ready } = useWorkspaceChoice(LIVE)
  const [wizard, setWizard] = useState(false)
  const [gcp, setGcp] = useState(false)
  const [oracle, setOracle] = useState(false)
  const [added, setAdded] = useState<Connection[]>([])
  const [changed, setChanged] = useState<Record<string, Connection>>({})
  const { data, loading, error } = useFetch<Connection[]>(
    () => (LIVE && ready ? listConnections(workspace) : Promise.resolve([])), [workspace, ready])

  // a connection made in this session is listed at once; the next load has it from the hub
  const known = new Set((data ?? []).map((c) => c.connection_id))
  const rows = [...(data ?? []), ...added.filter((c) => c.workspace_id === workspace && !known.has(c.connection_id))]
    .map((c) => changed[c.connection_id] ?? c)

  return (
    <div>
      <div className="flex items-center justify-between gap-4 mb-5 flex-wrap">
        <p className="text-ink2 text-sm">
          {LIVE && !loading && !error && ready ? `${rows.length} connection${rows.length === 1 ? '' : 's'} in ${workspace} · ` : ''}Azure tenants, Google Cloud and Oracle Cloud · read-only
        </p>
        {LIVE && (
          <div className="flex items-center gap-3">
            <WorkspacePicker options={options} value={workspace} onChange={setWorkspace} />
            <button onClick={() => setWizard(true)} disabled={!ready}
              className="inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold text-white ow-grad shadow-sm hover:opacity-90 disabled:opacity-50">
              <Plus size={16} /> Connect Azure tenant
            </button>
            <button onClick={() => setGcp(true)} disabled={!ready}
              className="inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold text-ink border border-line bg-panel hover:bg-panel2 disabled:opacity-50">
              <Plus size={16} /> Connect Google Cloud
            </button>
            <button onClick={() => setOracle(true)} disabled={!ready}
              className="inline-flex items-center gap-2 rounded-lg px-4 py-2 text-sm font-semibold text-ink border border-line bg-panel hover:bg-panel2 disabled:opacity-50">
              <Plus size={16} /> Connect Oracle Cloud
            </button>
          </div>
        )}
      </div>

      {!LIVE ? <SampleMode /> : loading || !ready ? <Loader /> : error ? <ErrorNote msg={error} /> : rows.length === 0 ? (
        <Card><Empty icon={<Cloud size={28} />}>No cloud connections in <span className="font-mono">{workspace}</span> yet. Connect an Azure tenant, Google Cloud or Oracle Cloud to add one.</Empty></Card>
      ) : (
        <div className="flex flex-col gap-2">
          {rows.map((c) => (
            <Row key={c.connection_id} c={c} workspace={workspace}
              onChanged={(n) => setChanged((m) => ({ ...m, [n.connection_id]: n }))} />
          ))}
        </div>
      )}

      {wizard && (
        <AzureConnectWizard workspace={workspace} options={options} onWorkspace={setWorkspace}
          onClose={() => setWizard(false)} />
      )}
      {gcp && (
        <GcpConnectWizard workspace={workspace} options={options} onWorkspace={setWorkspace}
          onClose={() => setGcp(false)}
          onConnected={(c) => {
            setAdded((a) => [...a.filter((x) => x.connection_id !== c.connection_id), c])
            setChanged((m) => ({ ...m, [c.connection_id]: c }))
          }} />
      )}
      {oracle && (
        <OracleConnectWizard workspace={workspace} options={options} onWorkspace={setWorkspace}
          onClose={() => setOracle(false)}
          onConnected={(c) => {
            setAdded((a) => [...a.filter((x) => x.connection_id !== c.connection_id), c])
            setChanged((m) => ({ ...m, [c.connection_id]: c }))
          }} />
      )}
    </div>
  )
}
