import {
  Globe, ShieldAlert, Scale, Server, IdCard, KeyRound, UserRound,
  Database, Table2, Container, Boxes, Bug, Radar, Circle,
  Archive, Zap, Lock, FileKey, KeySquare, ShieldCheck, ShieldX, Hexagon,
  BadgeCheck, UserCheck, Users, Package, Box, Cloud, Unlink, Network,
  Waypoints, Cog, Building2, BrainCircuit, Bot, Notebook,
  Siren, HardDrive, FolderTree, Fingerprint, Waves, MemoryStick, Search,
  Layers, Warehouse, Clock, FileCode, FolderOpen,
  type LucideIcon,
} from 'lucide-react'

export interface NodeMeta { icon: LucideIcon; label: string; tone: string }

const META: Record<string, NodeMeta> = {
  InternetSource: { icon: Globe, label: 'Internet', tone: 'var(--ink2)' },
  AdminCapability: { icon: ShieldAlert, label: 'Admin capability', tone: 'var(--crit)' },
  LoadBalancer: { icon: Scale, label: 'Load balancer', tone: 'var(--info)' },
  EC2Instance: { icon: Server, label: 'EC2 instance', tone: 'var(--info)' },
  InstanceProfile: { icon: IdCard, label: 'Instance profile', tone: 'var(--ink2)' },
  IAMRole: { icon: KeyRound, label: 'IAM role', tone: 'var(--accent)' },
  IAMUser: { icon: UserRound, label: 'IAM user', tone: 'var(--accent)' },
  RDSInstance: { icon: Database, label: 'RDS database', tone: 'var(--gold)' },
  DynamoDBTable: { icon: Table2, label: 'DynamoDB table', tone: 'var(--gold)' },
  ECRImage: { icon: Container, label: 'Container image', tone: 'var(--info)' },
  ECSTaskDefinition: { icon: Boxes, label: 'ECS task', tone: 'var(--info)' },
  Vulnerability: { icon: Bug, label: 'CVE', tone: 'var(--crit)' },
  // A static-analysis (SAST) weakness in source code, bound to the resource the code
  // deploys to. Toned like a finding (not estate) — it is an annotation, not a resource.
  CodeWeakness: { icon: FileCode, label: 'Code weakness', tone: 'var(--high)' },
  ThreatFinding: { icon: Radar, label: 'Threat', tone: 'var(--high)' },
  CdrDetection: { icon: Siren, label: 'Runtime detection', tone: 'var(--high)' },

  // Data terminals. S3Bucket had NO entry, so the node the flagship attack path
  // ends at was drawn as a grey circle labelled with its own class name. The rest of
  // this family arrives via _dspm_emit rather than a literal add_node, which is why
  // they were missed for as long as they were -- every one of them is a crown-jewel
  // terminal, i.e. exactly the node a reader is looking for.
  S3Bucket: { icon: Archive, label: 'S3 bucket', tone: 'var(--gold)' },
  RDSCluster: { icon: Layers, label: 'RDS cluster', tone: 'var(--gold)' },
  RedshiftCluster: { icon: Warehouse, label: 'Redshift cluster', tone: 'var(--gold)' },
  OpenSearchDomain: { icon: Search, label: 'OpenSearch domain', tone: 'var(--gold)' },
  EFSFileSystem: { icon: FolderTree, label: 'EFS file system', tone: 'var(--gold)' },
  FSxFileSystem: { icon: HardDrive, label: 'FSx file system', tone: 'var(--gold)' },
  MemoryDBCluster: { icon: MemoryStick, label: 'MemoryDB cluster', tone: 'var(--gold)' },
  KinesisStream: { icon: Waves, label: 'Kinesis stream', tone: 'var(--gold)' },
  TimestreamTable: { icon: Clock, label: 'Timestream table', tone: 'var(--gold)' },
  Secret: { icon: FileKey, label: 'Discovered secret', tone: 'var(--gold)' },
  SecretsManagerSecret: { icon: KeySquare, label: 'Secrets Manager secret', tone: 'var(--gold)' },
  KMSKey: { icon: Lock, label: 'KMS key', tone: 'var(--accent)' },

  // Compute and edge
  LambdaFunction: { icon: Zap, label: 'Lambda function', tone: 'var(--info)' },
  ECSFargateTask: { icon: Box, label: 'Fargate task', tone: 'var(--info)' },
  ECRRepository: { icon: Package, label: 'Image repository', tone: 'var(--info)' },
  ApiGateway: { icon: Network, label: 'API Gateway', tone: 'var(--info)' },
  CloudFrontDistribution: { icon: Cloud, label: 'CloudFront', tone: 'var(--info)' },
  NetworkInterface: { icon: Waypoints, label: 'Network interface', tone: 'var(--ink2)' },
  // GCP (Phase 2, GCP slice 3: VM Manager vulnerabilities on Compute Engine)
  GceInstance: { icon: Server, label: 'Compute Engine instance', tone: 'var(--info)' },
  // GCP (Phase 2, GCP slice 4: the access graph)
  GcpServiceAccount: { icon: IdCard, label: 'Service account', tone: 'var(--accent)' },
  GcpWorkloadIdentityProvider: { icon: Fingerprint, label: 'Workload identity provider', tone: 'var(--ink2)' },
  GcpFederatedPrincipal: { icon: UserCheck, label: 'Workload identity pool member', tone: 'var(--accent)' },
  GcpWorkforceGroup: { icon: Users, label: 'Workforce pool group', tone: 'var(--accent)' },
  GcpAnyUser: { icon: Users, label: 'Anyone (allUsers)', tone: 'var(--crit)' },
  GcpUser: { icon: UserCheck, label: 'Google user', tone: 'var(--accent)' },
  CloudRunService: { icon: Zap, label: 'Cloud Run service', tone: 'var(--info)' },
  CloudFunction: { icon: Zap, label: 'Cloud Function', tone: 'var(--info)' },
  GkeCluster: { icon: Boxes, label: 'GKE cluster', tone: 'var(--info)' },
  GcsBucket: { icon: Archive, label: 'Cloud Storage bucket', tone: 'var(--warn)' },
  BigQueryDataset: { icon: Table2, label: 'BigQuery dataset', tone: 'var(--warn)' },
  CloudSqlInstance: { icon: Database, label: 'Cloud SQL instance', tone: 'var(--warn)' },
  GcpSecret: { icon: FileKey, label: 'Secret Manager secret', tone: 'var(--warn)' },
  // AI-SPM on GCP: the AI resources whose service account the graph follows.
  VertexAiEndpoint: { icon: BrainCircuit, label: 'Vertex AI endpoint', tone: 'var(--info)' },
  VertexWorkbenchInstance: { icon: Notebook, label: 'Workbench instance', tone: 'var(--info)' },
  VertexAgentEngine: { icon: Bot, label: 'Agent Engine agent', tone: 'var(--info)' },
  DialogflowAgent: { icon: Bot, label: 'Dialogflow CX agent', tone: 'var(--info)' },
  GcpAgentIdentity: { icon: Fingerprint, label: 'Agent identity', tone: 'var(--accent)' },
  // Oracle Cloud (slice 4: the access graph, engine/oracle_graph.py)
  OracleInstance: { icon: Server, label: 'Oracle Cloud instance', tone: 'var(--info)' },
  OracleVnic: { icon: Waypoints, label: 'Oracle Cloud VNIC', tone: 'var(--ink2)' },
  OracleDynamicGroup: { icon: Fingerprint, label: 'Dynamic group', tone: 'var(--accent)' },
  OracleGroup: { icon: Users, label: 'Oracle Cloud group', tone: 'var(--accent)' },
  OracleUser: { icon: UserCheck, label: 'Oracle Cloud user', tone: 'var(--accent)' },
  // Azure (Phase 1, Azure slice 5)
  AzureVM: { icon: Server, label: 'Azure VM', tone: 'var(--info)' },
  AzureNetworkInterface: { icon: Waypoints, label: 'Azure network interface', tone: 'var(--ink2)' },
  AzureLoadBalancer: { icon: Scale, label: 'Azure load balancer', tone: 'var(--info)' },
  AzureApplicationGateway: { icon: Network, label: 'Application gateway', tone: 'var(--info)' },
  AzureManagedIdentity: { icon: Fingerprint, label: 'Managed identity', tone: 'var(--accent)' },
  EntraAgentIdentity: { icon: Fingerprint, label: 'Entra agent identity', tone: 'var(--accent)' },
  EntraServicePrincipal: { icon: Bot, label: 'Entra service principal', tone: 'var(--accent)' },
  EntraUser: { icon: UserCheck, label: 'Entra user', tone: 'var(--accent)' },
  EntraGroup: { icon: Users, label: 'Entra group', tone: 'var(--accent)' },
  IdentityCenterGroup: { icon: Users, label: 'Identity Center group', tone: 'var(--accent)' },
  IdentityCenterInstance: { icon: Building2, label: 'Identity Center instance', tone: 'var(--ink2)' },
  AzureStorageAccount: { icon: Archive, label: 'Storage account', tone: 'var(--warn)' },
  AzureKeyVault: { icon: FileKey, label: 'Key vault', tone: 'var(--warn)' },
  // Azure path #8: a container serving anonymous reads, a direct public data terminal.
  AzureBlobContainer: { icon: FolderOpen, label: 'Blob container', tone: 'var(--gold)' },
  // AI-SPM on Azure: the AI resources whose managed identity the graph follows.
  AzureAIServicesAccount: { icon: Bot, label: 'Azure OpenAI / Foundry account', tone: 'var(--info)' },
  AzureAIFoundryProject: { icon: FolderOpen, label: 'Foundry project', tone: 'var(--info)' },
  AzureAgentApplication: { icon: Bot, label: 'Foundry agent application', tone: 'var(--info)' },
  AzureMLWorkspace: { icon: BrainCircuit, label: 'Machine Learning workspace', tone: 'var(--info)' },
  AzureSearchService: { icon: Search, label: 'AI Search service', tone: 'var(--info)' },
  SecurityGroup: { icon: ShieldCheck, label: 'Security group', tone: 'var(--ink2)' },
  ObservedCidr: { icon: Globe, label: 'Observed CIDR', tone: 'var(--ink2)' },
  DanglingDNSRecord: { icon: Unlink, label: 'Dangling DNS', tone: 'var(--high)' },

  // Identity
  AWSAccount: { icon: Building2, label: 'AWS account', tone: 'var(--ink2)' },
  AnyPrincipal: { icon: Users, label: 'Any principal', tone: 'var(--crit)' },
  FederatedPrincipal: { icon: UserCheck, label: 'Federated principal', tone: 'var(--accent)' },
  // Cross-cloud (the stitcher): a token holder several clouds trust, e.g. a CI workflow.
  FederatedSubject: { icon: UserCheck, label: 'Federated subject', tone: 'var(--accent)' },
  IAMPrincipal: { icon: Fingerprint, label: 'IAM principal', tone: 'var(--accent)' },
  ServicePrincipal: { icon: Cog, label: 'Service principal', tone: 'var(--ink2)' },

  // Kubernetes
  KubePod: { icon: Hexagon, label: 'Pod', tone: 'var(--info)' },
  // a cluster's node, carrying which cloud instance it is (engine/k8s_nodes)
  KubeNode: { icon: Server, label: 'K8s node', tone: 'var(--info)' },
  // the image a pod runs, by digest, with its CVEs (engine/k8s_image_vulns)
  KubeImage: { icon: Container, label: 'Running image', tone: 'var(--info)' },
  KubeServiceAccount: { icon: BadgeCheck, label: 'K8s service account', tone: 'var(--accent)' },
  KubeUser: { icon: UserRound, label: 'K8s user', tone: 'var(--accent)' },
  KubeGroup: { icon: Users, label: 'K8s group', tone: 'var(--accent)' },
  KubeAdminCapability: { icon: ShieldX, label: 'K8s admin capability', tone: 'var(--crit)' },

  // AI. Deliberately distinct icons rather than one shared brain: a notebook, a
  // managed domain and an agent fail in different ways and get remediated
  // differently, and a graph that draws them identically hides that.
  SageMakerNotebook: { icon: Notebook, label: 'SageMaker notebook', tone: 'var(--info)' },
  SageMakerDomain: { icon: BrainCircuit, label: 'SageMaker Studio domain', tone: 'var(--gold)' },
  BedrockAgent: { icon: Bot, label: 'Bedrock agent', tone: 'var(--info)' },
  AIResource: { icon: BrainCircuit, label: 'AI resource', tone: 'var(--info)' },
  AgentCoreRuntime: { icon: Bot, label: 'AgentCore runtime', tone: 'var(--info)' },
  AgentCoreGateway: { icon: Waypoints, label: 'AgentCore gateway', tone: 'var(--gold)' },
  // A computed flow rather than a resource, so it is toned like a finding and
  // not like the estate — a reader should not mistake it for something that
  // exists in the account.
  ToxicFlow: { icon: Siren, label: 'Toxic flow', tone: 'var(--crit)' },
  // An operator's own adversarial-test result. Toned like a finding, and
  // labelled so a reader knows it came from their run, not from our scan.
  PentestResult: { icon: Bug, label: 'Pen-test result', tone: 'var(--high)' },
}

export const nodeMeta = (kind: string): NodeMeta =>
  META[kind] ?? { icon: Circle, label: kind || 'Resource', tone: 'var(--ink3)' }

/** Short, human label for a node id (ARN tail / internet / admin / CVE). */
export function shortLabel(nid: string): string {
  if (nid === 'internet') return 'Internet'
  if (nid.startsWith('capability:admin')) return 'Admin'
  if (nid.startsWith('CVE-')) return nid
  const tail = nid.split(/[:/]/).filter(Boolean).pop() ?? nid
  return tail.length > 26 ? tail.slice(0, 25) + '…' : tail
}

/** Infer the node kind from its id — attack-path nodes carry ids, not kinds. */
export function nodeKindOf(nid: string): string {
  if (nid === 'internet') return 'InternetSource'
  if (nid.startsWith('capability:admin')) return 'AdminCapability'
  if (nid.startsWith('CVE-')) return 'Vulnerability'
  if (nid.startsWith('threat:')) return 'ThreatFinding'
  if (nid.startsWith('lb/') || nid.includes('loadbalancer')) return 'LoadBalancer'
  if (nid.includes('.dkr.ecr.') || nid.includes('@sha256:')) return 'ECRImage'
  if (nid.includes(':task-definition/') || nid.includes(':task/')) return 'ECSTaskDefinition'
  if (nid.includes(':instance-profile/')) return 'InstanceProfile'
  if (nid.includes(':instance/')) return 'EC2Instance'
  if (nid.includes(':role/')) return 'IAMRole'
  if (nid.includes(':user/')) return 'IAMUser'
  if (nid.includes(':db:') || nid.includes(':rds:')) return 'RDSInstance'
  if (nid.includes(':table/')) return 'DynamoDBTable'
  return 'Resource'
}

const REL: Record<string, string> = {
  EXPOSED_TO: 'exposed to', TARGETS: 'targets', HAS_INSTANCE_PROFILE: 'has profile',
  HAS_ROLE: 'assumes role', HAS_VULN: 'has CVE', CAN_READ_DATA: 'can read',
  CAN_PRIVESC_TO: 'can escalate', CAN_ASSUME: 'can assume', RUNS_IMAGE: 'runs',
  THREAT_ON: 'threat on', ATTACHED_TO: 'attached to', HAS_WEAKNESS: 'has weakness',
  // An annotation, like HAS_VULN and THREAT_ON — deliberately NOT in E_PATH.
  // A probe the operator ran is not a capability an attacker holds.
  PROBED: 'probed',
}
export const prettyRel = (rel: string): string => REL[rel] ?? rel.toLowerCase().replace(/_/g, ' ')

// ── ATT&CK tactic per traversable edge kind ──────────────────────────────────
// OURS, not AWS's and not the scanner's: the correlator records a capability
// (`CAN_READ_DATA`), never a tactic. This maps each capability to the tactic an
// adversary exercising it would be performing, so a path reads as a sequence of
// intents rather than a sequence of graph relations.
//
// It is deliberately shallow — tactic only, no technique id. A technique claims
// a specific procedure, and the graph does not observe procedures; asserting
// T1078.004 from the existence of a CAN_ASSUME edge would be a fabrication.
// Annotation edge kinds (HAS_VULN, THREAT_ON, PROBED) are absent because they
// are not hops: nothing is being *done* along them.
const TACTIC: Record<string, string> = {
  EXPOSED_TO: 'Initial Access',
  TARGETS: 'Initial Access',
  ATTACHED_TO: 'Discovery',
  HAS_INSTANCE_PROFILE: 'Privilege Escalation',
  HAS_ROLE: 'Privilege Escalation',
  CAN_ASSUME: 'Defense Evasion',
  CAN_PRIVESC_TO: 'Privilege Escalation',
  CAN_READ_DATA: 'Collection',
  RUNS_IMAGE: 'Execution',
}

/** ATT&CK tactic for a hop, or '' when we have no honest mapping for it. */
export const hopTactic = (rel: string): string => TACTIC[rel] ?? ''

/** Verb phrase for the narrative: "<subject> <verb> <object>". */
const HOP_VERB: Record<string, string> = {
  EXPOSED_TO: 'can be reached from',
  TARGETS: 'is targeted from',
  ATTACHED_TO: 'is attached to',
  HAS_INSTANCE_PROFILE: 'carries the instance profile',
  HAS_ROLE: 'runs as',
  CAN_ASSUME: 'can assume',
  CAN_PRIVESC_TO: 'can escalate to',
  CAN_READ_DATA: 'can read',
  RUNS_IMAGE: 'runs the image',
}
export const hopVerb = (rel: string): string =>
  HOP_VERB[rel] ?? prettyRel(rel)
