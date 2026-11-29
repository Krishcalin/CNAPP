import { BrowserRouter, Routes, Route, Navigate, useLocation } from 'react-router'
import Login from './routes/Login'
import AuthGate from './components/AuthGate'
import { ScopeProvider } from './state/ScopeProvider'
import { WorkspaceProvider } from './state/workspace'
import { AppShell } from './components/AppShell'
import { Overview } from './routes/Overview'
import { Placeholder } from './routes/Placeholder'
import { DASHBOARDS } from './lib/dashboards'
import { lazyRoute } from './lib/lazyRoute'
import { TourProvider } from './lib/tour/TourProvider'
import { TourOverlay } from './components/tour/TourOverlay'
import { TourLauncher } from './components/tour/TourLauncher'
import { CopilotPanel } from './components/CopilotPanel'

// ── screens loaded on demand ─────────────────────────────────────────────────────
// The shell (AuthGate, AppShell and its sidebar and top bar), the sign-in screen, the
// landing screen (Overview) and the not-found screen are in the entry script. Every other
// screen is its own chunk, fetched when it is first opened (lib/lazyRoute.ts): the console
// was one 1.8 MB script, and opening the Overview paid for all 64 routes.
//
// The first argument is the name shown if the screen cannot be loaded; the last is the
// module's export, checked against the module by the compiler. Keep one line per screen,
// in this shape: lib/chunkLoad.test.ts reads them.
const AttackPaths = lazyRoute('Attack Paths', () => import('./routes/AttackPaths'), 'AttackPaths')
const ToxicRisks = lazyRoute('Toxic Risks', () => import('./routes/ToxicRisks'), 'ToxicRisks')
const CrossCloud = lazyRoute('Cross-Cloud', () => import('./routes/CrossCloud'), 'CrossCloud')
const Clusters = lazyRoute('Clusters', () => import('./routes/Clusters'), 'Clusters')
const ClusterDetail = lazyRoute('Cluster', () => import('./routes/ClusterDetail'), 'ClusterDetail')
const IaCScan = lazyRoute('IaC Scan', () => import('./routes/IaCScan'), 'IaCScan')
const AttackSurface = lazyRoute('Attack Surface', () => import('./routes/AttackSurface'), 'AttackSurface')
const AttackSurfaceAsset = lazyRoute('Attack Surface asset', () => import('./routes/AttackSurfaceAsset'), 'AttackSurfaceAsset')
const ImageAssurance = lazyRoute('Image Assurance', () => import('./routes/ImageAssurance'), 'ImageAssurance')
const ThreatIntel = lazyRoute('Threat Intel', () => import('./routes/ThreatIntel'), 'ThreatIntel')
const CveDetail = lazyRoute('CVE', () => import('./routes/CveDetail'), 'CveDetail')
const PenTest = lazyRoute('Pen Test Planner', () => import('./routes/PenTest'), 'PenTest')
const NistCsf = lazyRoute('NIST CSF', () => import('./routes/NistCsf'), 'NistCsf')
const WorkQueue = lazyRoute('Work Queue', () => import('./routes/WorkQueue'), 'WorkQueue')
const Sensors = lazyRoute('Sensors', () => import('./routes/Sensors'), 'Sensors')
const AiDetections = lazyRoute('AI Detections', () => import('./routes/AiDetections'), 'AiDetections')
const Correlation = lazyRoute('Correlation', () => import('./routes/Correlation'), 'Correlation')
const WorkflowRules = lazyRoute('Workflow Rules', () => import('./routes/WorkflowRules'), 'WorkflowRules')
const Admission = lazyRoute('Admission Control', () => import('./routes/Admission'), 'Admission')
const Findings = lazyRoute('Findings', () => import('./routes/Findings'), 'Findings')
const Vulnerabilities = lazyRoute('Vulnerabilities', () => import('./routes/Vulnerabilities'), 'Vulnerabilities')
const Signatures = lazyRoute('Signatures', () => import('./routes/Signatures'), 'Signatures')
const SupplyChain = lazyRoute('Supply Chain', () => import('./routes/SupplyChain'), 'SupplyChain')
const Aspm = lazyRoute('ASPM', () => import('./routes/Aspm'), 'Aspm')
const CloudAccounts = lazyRoute('Cloud Accounts', () => import('./routes/CloudAccounts'), 'CloudAccounts')
const AzureConsentReturn = lazyRoute('Connect Azure', () => import('./routes/AzureConsentReturn'), 'AzureConsentReturn')
const Inventory = lazyRoute('Inventory', () => import('./routes/Inventory'), 'Inventory')
const Apis = lazyRoute('APIs', () => import('./routes/Apis'), 'Apis')
const Identity = lazyRoute('Identity', () => import('./routes/Identity'), 'Identity')
const Ciem = lazyRoute('Effective Access', () => import('./routes/Ciem'), 'Ciem')
const CodeFixes = lazyRoute('Code Fixes', () => import('./routes/CodeFixes'), 'CodeFixes')
const Compliance = lazyRoute('Compliance', () => import('./routes/Compliance'), 'Compliance')
const FrameworkDetail = lazyRoute('Compliance framework', () => import('./routes/ComplianceFramework'), 'FrameworkDetail')
const CustomFrameworks = lazyRoute('Frameworks', () => import('./routes/CustomFrameworks'), 'CustomFrameworks')
const CustomFrameworkDetail = lazyRoute('Framework', () => import('./routes/FrameworkDetail'), 'FrameworkDetail')
const Remediation = lazyRoute('Remediation', () => import('./routes/Remediation'), 'Remediation')
const Reports = lazyRoute('Reports', () => import('./routes/Reports'), 'Reports')
const Settings = lazyRoute('Settings', () => import('./routes/Settings'), 'Settings')
const Roles = lazyRoute('Roles & Access', () => import('./routes/Roles'), 'default')
const SsoSettings = lazyRoute('Single Sign-On', () => import('./routes/SsoSettings'), 'SsoSettings')
const VisibilityGroups = lazyRoute('Visibility Groups', () => import('./routes/VisibilityGroups'), 'VisibilityGroups')
const Claims = lazyRoute('Onboarding Claims', () => import('./routes/Claims'), 'Claims')
const Security = lazyRoute('My Security', () => import('./routes/Security'), 'default')
const Coverage = lazyRoute('Coverage', () => import('./routes/Coverage'), 'Coverage')
const CategoryDashboard = lazyRoute('risk dashboard', () => import('./routes/CategoryDashboard'), 'CategoryDashboard')
const ResourceDashboard = lazyRoute('risk dashboard', () => import('./routes/ResourceDashboard'), 'ResourceDashboard')
const Projects = lazyRoute('Projects', () => import('./routes/Projects'), 'Projects')
const ProjectView = lazyRoute('Project', () => import('./routes/Projects'), 'ProjectView')
const Query = lazyRoute('Query', () => import('./routes/Query'), 'Query')
const Explorer = lazyRoute('Graph Explorer', () => import('./routes/Explorer'), 'Explorer')
const Attack = lazyRoute('MITRE ATT&CK', () => import('./routes/Attack'), 'Attack')
const D3fend = lazyRoute('MITRE D3FEND', () => import('./routes/D3fend'), 'D3fend')
const Runtime = lazyRoute('Runtime', () => import('./routes/Runtime'), 'Runtime')
const Data = lazyRoute('Data Security', () => import('./routes/Data'), 'Data')
const PatchManagement = lazyRoute('Patch Management', () => import('./routes/PatchManagement'), 'PatchManagement')
const PatchInstance = lazyRoute('Patch instance', () => import('./routes/PatchInstance'), 'PatchInstance')
const Registries = lazyRoute('Registries', () => import('./routes/Registries'), 'Registries')
const Applications = lazyRoute('Applications', () => import('./routes/Applications'), 'Applications')
const Scorecards = lazyRoute('Scorecards', () => import('./routes/Scorecards'), 'Scorecards')
const ApplicationFindings = lazyRoute('Application findings', () => import('./routes/ApplicationFindings'), 'ApplicationFindings')
const ApplicationFinding = lazyRoute('Application finding', () => import('./routes/ApplicationFindings'), 'ApplicationFinding')
const TopRisks = lazyRoute('Top Risks', () => import('./routes/TopRisks'), 'TopRisks')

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
              <Route path="/work-queue" element={<WorkQueue />} />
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
              <Route path="/claims" element={<Claims />} />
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
