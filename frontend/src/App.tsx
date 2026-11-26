import { BrowserRouter, Routes, Route, Navigate, useLocation } from 'react-router'
import Login from './routes/Login'
import AuthGate from './components/AuthGate'
import Roles from './routes/Roles'
import Security from './routes/Security'
import { ScopeProvider } from './state/ScopeProvider'
import { WorkspaceProvider } from './state/workspace'
import { AppShell } from './components/AppShell'
import { Overview } from './routes/Overview'
import { AttackPaths } from './routes/AttackPaths'
import { ToxicRisks } from './routes/ToxicRisks'
import { CrossCloud } from './routes/CrossCloud'
import { Clusters } from './routes/Clusters'
import { ClusterDetail } from './routes/ClusterDetail'
import { IaCScan } from './routes/IaCScan'
import { AttackSurface } from './routes/AttackSurface'
import { AttackSurfaceAsset } from './routes/AttackSurfaceAsset'
import { ImageAssurance } from './routes/ImageAssurance'
import { ThreatIntel } from './routes/ThreatIntel'
import { CveDetail } from './routes/CveDetail'
import { PenTest } from './routes/PenTest'
import { NistCsf } from './routes/NistCsf'
import { Sensors } from './routes/Sensors'
import { AiDetections } from './routes/AiDetections'
import { Correlation } from './routes/Correlation'
import { WorkflowRules } from './routes/WorkflowRules'
import { Admission } from './routes/Admission'
import { Findings } from './routes/Findings'
import { Vulnerabilities } from './routes/Vulnerabilities'
import { Signatures } from './routes/Signatures'
import { SupplyChain } from './routes/SupplyChain'
import { Aspm } from './routes/Aspm'
import { CloudAccounts } from './routes/CloudAccounts'
import { AzureConsentReturn } from './routes/AzureConsentReturn'
import { Inventory } from './routes/Inventory'
import { Apis } from './routes/Apis'
import { Identity } from './routes/Identity'
import { Ciem } from './routes/Ciem'
import { CodeFixes } from './routes/CodeFixes'
import { Compliance } from './routes/Compliance'
import { FrameworkDetail } from './routes/ComplianceFramework'
import { CustomFrameworks } from './routes/CustomFrameworks'
import { FrameworkDetail as CustomFrameworkDetail } from './routes/FrameworkDetail'
import { Remediation } from './routes/Remediation'
import { Reports } from './routes/Reports'
import { Settings } from './routes/Settings'
import { SsoSettings } from './routes/SsoSettings'
import { VisibilityGroups } from './routes/VisibilityGroups'
import { Coverage } from './routes/Coverage'
import { Placeholder } from './routes/Placeholder'
import { CategoryDashboard } from './routes/CategoryDashboard'
import { ResourceDashboard } from './routes/ResourceDashboard'
import { Projects, ProjectView } from './routes/Projects'
import { Query } from './routes/Query'
import { Explorer } from './routes/Explorer'
import { Attack } from './routes/Attack'
import { D3fend } from './routes/D3fend'
import { Runtime } from './routes/Runtime'
import { Data } from './routes/Data'
import { PatchManagement } from './routes/PatchManagement'
import { PatchInstance } from './routes/PatchInstance'
import { Registries } from './routes/Registries'
import { Applications } from './routes/Applications'
import { Scorecards } from './routes/Scorecards'
import { ApplicationFindings, ApplicationFinding } from './routes/ApplicationFindings'
import { TopRisks } from './routes/TopRisks'
import { DASHBOARDS } from './lib/dashboards'
import { TourProvider } from './lib/tour/TourProvider'
import { TourOverlay } from './components/tour/TourOverlay'
import { TourLauncher } from './components/tour/TourLauncher'
import { CopilotPanel } from './components/CopilotPanel'

/** `/connections` was a screen of its own. It is the second tab of Cloud Accounts now, and
 *  a bookmark or an old link keeps its other parameters (scope, workspace). */
/** The risk dashboards drawn as resource cards (routes/ResourceDashboard.tsx). */
const RESOURCE_DASHBOARDS: ReadonlySet<string> = new Set(['exposure', 'ai-security'])

function ConnectionsRedirect() {
  const p = new URLSearchParams(useLocation().search)
  p.set('tab', 'connections')
  return <Navigate to={`/accounts?${p.toString()}`} replace />
}

export default function App() {
  // BrowserRouter is outermost so ScopeProvider (scope lives in `?scope=`) and the
  // tour engine can both use the router. TourOverlay/TourLauncher are siblings of
  // <Routes> so they survive navigation between screens.
  return (
    <BrowserRouter>
      <ScopeProvider>
        <TourProvider>
          <Routes>
            <Route path="/login" element={<Login />} />
            {/* WorkspaceProvider sits inside AuthGate (it reads /auth/me) and around the
                shell, so no screen reads before its workspace is known (R-60). */}
            <Route element={<AuthGate><WorkspaceProvider><AppShell /></WorkspaceProvider></AuthGate>}>
              <Route path="/" element={<Overview />} />
              <Route path="/attack-paths" element={<AttackPaths />} />
            <Route path="/toxic-risks" element={<ToxicRisks />} />
              <Route path="/cross-cloud" element={<CrossCloud />} />
              <Route path="/clusters" element={<Clusters />} />
              <Route path="/clusters/:uid" element={<ClusterDetail />} />
            <Route path="/iac-scan" element={<IaCScan />} />
              <Route path="/attack-surface" element={<AttackSurface />} />
              <Route path="/attack-surface/asset" element={<AttackSurfaceAsset />} />
              <Route path="/image-assurance" element={<ImageAssurance />} />
              <Route path="/threat-intel" element={<ThreatIntel />} />
              <Route path="/threat-intel/cve/:cve" element={<CveDetail />} />
              <Route path="/pentest" element={<PenTest />} />
              <Route path="/sensors" element={<Sensors />} />
              <Route path="/ai-detections" element={<AiDetections />} />
              <Route path="/correlation" element={<Correlation />} />
              <Route path="/workflow" element={<WorkflowRules />} />
              <Route path="/admission" element={<Admission />} />
              <Route path="/findings" element={<Findings />} />
              <Route path="/vulnerabilities" element={<Vulnerabilities />} />
              <Route path="/signatures" element={<Signatures />} />
            <Route path="/supply-chain" element={<SupplyChain />} />
              <Route path="/aspm" element={<Aspm />} />
              <Route path="/registries" element={<Registries />} />
              <Route path="/inventory" element={<Inventory />} />
              <Route path="/apis" element={<Apis />} />
              <Route path="/identity" element={<Identity />} />
              <Route path="/effective-access" element={<Ciem />} />
              <Route path="/compliance" element={<Compliance />} />
              <Route path="/compliance/framework/:id" element={<FrameworkDetail />} />
              <Route path="/nist-csf" element={<NistCsf />} />
              <Route path="/frameworks" element={<CustomFrameworks />} />
              <Route path="/frameworks/detail" element={<CustomFrameworkDetail />} />
              <Route path="/remediation" element={<Remediation />} />
              <Route path="/code-fixes" element={<CodeFixes />} />
              <Route path="/reports" element={<Reports />} />
              <Route path="/accounts" element={<CloudAccounts />} />
              {/* Cloud Connections is now a tab of Cloud Accounts; old links still land */}
              <Route path="/connections" element={<ConnectionsRedirect />} />
              {/* Microsoft returns the administrator here after admin consent
                  (CNAPP_AZURE_CONSENT_REDIRECT_URI). */}
              <Route path="/onboarding/azure" element={<AzureConsentReturn />} />
              <Route path="/coverage" element={<Coverage />} />
              <Route path="/settings" element={<Settings />} />
              <Route path="/roles" element={<Roles />} />
              <Route path="/sso" element={<SsoSettings />} />
              <Route path="/visibility" element={<VisibilityGroups />} />
              <Route path="/security" element={<Security />} />
              <Route path="/projects" element={<Projects />} />
              <Route path="/projects/:id" element={<ProjectView />} />
              <Route path="/query" element={<Query />} />
              <Route path="/explorer" element={<Explorer />} />
              <Route path="/attack" element={<Attack />} />
              <Route path="/d3fend" element={<D3fend />} />
              <Route path="/runtime" element={<Runtime />} />
              <Route path="/data" element={<Data />} />
              <Route path="/patch-management" element={<PatchManagement />} />
              <Route path="/patch-management/instance" element={<PatchInstance />} />
              <Route path="/top-risks" element={<TopRisks />} />
              <Route path="/applications" element={<Applications />} />
              <Route path="/scorecards" element={<Scorecards />} />
              <Route path="/scorecards/app/:appId" element={<ApplicationFindings />} />
              <Route path="/scorecards/app/:appId/finding" element={<ApplicationFinding />} />
              {/* The resource-card layout where it is built; the shared list elsewhere. The key
                  gives each dashboard its own filters instead of the last one's. */}
              {DASHBOARDS.map((d) => (
                <Route key={d.slug} path={`/${d.slug}`} element={RESOURCE_DASHBOARDS.has(d.slug)
                  ? <ResourceDashboard key={d.slug} spec={d} /> : <CategoryDashboard key={d.slug} spec={d} />} />
              ))}
              <Route path="*" element={<Placeholder />} />
            </Route>
          </Routes>
          <CopilotPanel />
          <TourOverlay />
          <TourLauncher />
        </TourProvider>
      </ScopeProvider>
    </BrowserRouter>
  )
}
