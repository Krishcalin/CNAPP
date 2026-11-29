#!/usr/bin/env python3
"""cnapp_kinds.py — the graph vocabulary as data (F3/F8 of docs/MULTICLOUD_ROADMAP.md, §4.4).

``aws_correlate`` hard-codes its vocabulary: which edge kinds are attack-path hops, which
node kinds are data stores, which carry their own vulnerabilities, which inherit them
from an image, which may never be a choke point. Every one of those sets names AWS kinds
(``S3Bucket``, ``ECRImage``...), so a GCS bucket or an Artifact Registry image would
silently lose its scoring. This module states the same facts as PROPERTIES of each kind
(and each edge kind), so a provider adds its kinds and the correlation engine
(``cnapp_correlate``) derives its sets from them.

For AWS the derived sets are EXACTLY the frozen constants — tests/test_cnapp_correlate.py
pins ``vocabulary(("aws",))`` against ``aws_correlate`` itself.

Concrete kinds stay provider-specific (``S3Bucket``, ``AzureStorageAccount``, ``GcsBucket``)
so the console can label them; ``node_class`` is the neutral grouping.

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, FrozenSet, Iterable, Mapping, Optional, Tuple

#: The neutral node classes (§4.4), plus Entry / Account / AI for what AWS already has.
NODE_CLASSES = ("Entry", "Capability", "Identity", "Role", "Account", "Compute", "Function",
                "Pod", "Image", "NIC", "Front", "DataStore", "Secret", "Key", "AI",
                "Vulnerability", "Detection", "Other")


@dataclass(frozen=True)
class KindInfo:
    kind: str
    provider: str                     # a cnapp_ref provider, or "shared"
    node_class: str
    #: a data store that can be a DIRECT public terminal (internet -EXPOSED_TO-> store):
    #: the first hop is authoritative exposure, and it is never an intermediate hop.
    public_crown_capable: bool = False
    #: an object store whose public exposure is authoritative (the S3 weight)
    object_store: bool = False
    #: a workload that carries its own HAS_VULN exploit signal
    exploit_capable: bool = False
    #: an image whose vulnerabilities a workload inherits through RUNS_IMAGE
    image: bool = False
    #: may rank as a choke point (an entry / admin / data endpoint may not: it IS what
    #: the cut separates)
    choke_eligible: bool = True
    #: short label used in hop reasons ("authoritative internet->S3")
    label: str = ""
    #: the choke-point remediation hint for this kind, in the provider's own CLI
    remediation: Optional[str] = None

    def __post_init__(self):
        if self.node_class not in NODE_CLASSES:
            raise ValueError(f"{self.kind}: node_class {self.node_class!r} not in {NODE_CLASSES}")
        if self.public_crown_capable and self.choke_eligible:
            raise ValueError(f"{self.kind}: a public-crown data store is a terminal, never a choke")


def _k(kind, provider, cls, **flags) -> Tuple[str, KindInfo]:
    return kind, KindInfo(kind, provider, cls, **flags)


_AWS_DATASTORE = dict(public_crown_capable=True, choke_eligible=False)

#: Every node kind MonitorCloud draws today (tests/test_console_node_parity.KNOWN_KINDS).
KINDS: Dict[str, KindInfo] = dict([
    # entry points + capabilities
    _k("InternetSource", "shared", "Entry", choke_eligible=False),
    _k("AnyPrincipal", "aws", "Entry"), _k("ObservedCidr", "shared", "Entry"),
    # Every cloud's admin terminal (an AWS account's, an Azure subscription's), so shared;
    # the AWS vocabulary selects aws + shared kinds and is unchanged by it.
    _k("AdminCapability", "shared", "Capability", choke_eligible=False),
    _k("KubeAdminCapability", "kubernetes", "Capability", choke_eligible=False),
    # identity
    _k("IAMRole", "aws", "Role", remediation=(
        "Scope this role to least privilege / apply a permissions boundary "
        "(aws iam put-role-permissions-boundary ...).")),
    _k("IAMUser", "aws", "Identity"), _k("IAMPrincipal", "aws", "Identity"),
    _k("FederatedPrincipal", "aws", "Identity"), _k("ServicePrincipal", "aws", "Identity"),
    _k("InstanceProfile", "aws", "Role", remediation=(
        "Detach or re-scope this instance profile so the workload no longer inherits the "
        "privileged role.")),
    _k("AWSAccount", "aws", "Account"),
    # An IAM Identity Center group and the accounts it is assigned into (cross-cloud slice
    # 2, opt-in). No remediation hint: the AWS vocabulary must stay the frozen constants.
    _k("IdentityCenterGroup", "aws", "Identity"),
    # what one scan read of an Identity Center instance: an annotation, with no edge
    _k("IdentityCenterInstance", "aws", "Account"),
    # compute + edge
    _k("EC2Instance", "aws", "Compute", exploit_capable=True, remediation=(
        "Patch the exploitable CVE to its fixed version (or isolate the host) to break "
        "every path through it.")),
    _k("LambdaFunction", "aws", "Function", exploit_capable=True),
    _k("ECSTaskDefinition", "aws", "Compute"), _k("ECSFargateTask", "aws", "Compute"),
    _k("ECRImage", "aws", "Image", exploit_capable=True, image=True),
    _k("ECRRepository", "aws", "Image"),
    _k("LoadBalancer", "aws", "Front", remediation=(
        "Make this load balancer internal or scope its front-end security group so the "
        "internet cannot reach the workloads behind it (aws elbv2 set-security-groups / "
        "aws ec2 revoke-security-group-ingress ...).")),
    _k("ApiGateway", "aws", "Front"), _k("CloudFrontDistribution", "aws", "Front"),
    _k("NetworkInterface", "aws", "NIC", remediation=(
        "Revoke the public ingress feeding this interface "
        "(aws ec2 revoke-security-group-ingress ...).")),
    _k("SecurityGroup", "aws", "NIC"), _k("DanglingDNSRecord", "aws", "Front"),
    # azure (Phase 1, Azure slice 5: the access graph, engine/azure_graph.py)
    _k("AzureVM", "azure", "Compute", exploit_capable=True, remediation=(
        "Patch or isolate this VM, or remove its managed identity's privileged role "
        "assignment (az role assignment delete ...).")),
    _k("AzureNetworkInterface", "azure", "NIC", remediation=(
        "Remove the public IP or restrict the NSG rules that admit the internet "
        "(az network nsg rule update ...).")),
    # The public fronts an interface is reached through without a public IP of its own
    # (Phase 1, Azure L4/L7 exposure): choke points when many workloads sit behind one.
    _k("AzureLoadBalancer", "azure", "Front", remediation=(
        "Make the load balancer internal, or remove the rule or inbound NAT rule that "
        "forwards to the workload (az network lb rule delete ... / az network lb "
        "inbound-nat-rule delete ...).")),
    _k("AzureApplicationGateway", "azure", "Front", remediation=(
        "Take the listener off the public frontend, or route it away from the workload's "
        "backend pool (az network application-gateway rule update ...).")),
    # oracle (Oracle Cloud slice 4: the access graph, engine/oracle_graph.py)
    _k("OracleInstance", "oracle", "Compute", remediation=(
        "Remove the instance's public IP or the security list rule that admits the "
        "internet, or take it out of the privileged dynamic group "
        "(oci network security-list update ... / oci iam dynamic-group update ...).")),
    _k("OracleVnic", "oracle", "NIC", remediation=(
        "Remove the VNIC's public IP, or the 0.0.0.0/0 rule of its subnet's security list "
        "(oci network security-list update ...).")),
    _k("OracleDynamicGroup", "oracle", "Identity", remediation=(
        "Narrow the policy statement that lets this dynamic group manage the tenancy, or "
        "its matching rule (oci iam policy update ... / oci iam dynamic-group update ...).")),
    _k("OracleGroup", "oracle", "Identity", remediation=(
        "Narrow the policy statement that lets this group manage the tenancy "
        "(oci iam policy update ...).")),
    _k("OracleUser", "oracle", "Identity"),
    _k("AzureManagedIdentity", "azure", "Identity", remediation=(
        "Remove this managed identity's privileged role assignment, or scope it to what "
        "the workload manages (az role assignment delete ...).")),
    # The Entra agent identity a Foundry agent application runs as (engine/azure_graph).
    _k("EntraAgentIdentity", "azure", "Identity", remediation=(
        "Remove this agent identity's privileged role assignment, or scope it to what the "
        "agent's tools use (az role assignment delete --assignee <PRINCIPAL_ID> ...).")),
    # Entra ID objects on the identity plane (Phase 1, Azure paths #3 and #6).
    _k("EntraServicePrincipal", "azure", "Identity", remediation=(
        "Remove the escalating Graph permission or the privileged role assignment from "
        "this service principal (az ad app permission delete ... / az role assignment "
        "delete ...).")),
    # An Entra group whose members were read: what another cloud grants access to (Phase
    # 2, cross-cloud slice 2). Inside Azure its roles are already on its members.
    _k("EntraGroup", "azure", "Identity", remediation=(
        "Review who is in this group and what each cloud grants it: remove the role "
        "assignment, the Identity Center assignment or the workforce pool binding it does "
        "not need (az role assignment delete ...).")),
    _k("EntraUser", "azure", "Identity", remediation=(
        "Remove this user as an owner of the privileged application or service principal "
        "(az ad app owner remove ...).")),
    # Azure crown data reached through a control-plane capability, not direct exposure
    # (Phase 1, Azure paths #2 and #4): crowns by the crown_jewel prop, like the AWS
    # VPC-only stores, never a direct public terminal.
    _k("AzureStorageAccount", "azure", "DataStore", remediation=(
        "Disable shared-key access so data-plane RBAC cannot be bypassed with an account "
        "key (az storage account update --allow-shared-key-access false).")),
    _k("AzureKeyVault", "azure", "DataStore", remediation=(
        "Put the vault on Azure RBAC instead of access policies, so vaults/write no "
        "longer grants a data-plane grant (az keyvault update --enable-rbac-authorization "
        "true).")),
    # A blob container that serves anonymous reads (Phase 1, Azure path #8): a DIRECT
    # public terminal (internet -EXPOSED_TO-> container), scored like a public S3 bucket.
    _k("AzureBlobContainer", "azure", "DataStore", object_store=True,
       label="Blob container", public_crown_capable=True, choke_eligible=False),
    # AI resources whose managed identity the graph follows (AI-SPM, engine/azure_ai and
    # AZ-AI-13/14): no ingress is drawn to them, so they start no internet path.
    _k("AzureAIServicesAccount", "azure", "AI", remediation=(
        "Remove the privileged role from the account's managed identity, or give it a "
        "dedicated identity scoped to what its agents and deployments use "
        "(az role assignment delete ...).")),
    _k("AzureMLWorkspace", "azure", "AI", remediation=(
        "Scope the workspace's managed identity to its own storage, registry and vault "
        "(az role assignment delete ...).")),
    _k("AzureSearchService", "azure", "AI", remediation=(
        "Scope the search service's managed identity to the data sources its indexers read "
        "(az role assignment delete ...).")),
    # A Foundry project (its managed identity) and its agent applications (the Entra agent
    # identities they run as), engine/azure_graph.
    _k("AzureAIFoundryProject", "azure", "AI", remediation=(
        "Scope the project's managed identity to the connections and stores its agents use "
        "(az role assignment delete ...).")),
    _k("AzureAgentApplication", "azure", "AI", remediation=(
        "Remove the privileged role from the application's agent identity, or scope it to "
        "the resources the agents' tools use (az role assignment delete ...).")),
    # gcp (Phase 2, GCP slice 3: OS vulnerabilities from VM Manager, engine/gcp_osvuln.py).
    # The access graph (identities, exposure, data) joins it in a later slice.
    _k("GceInstance", "gcp", "Compute", exploit_capable=True, remediation=(
        "Patch the exploitable CVE to its fixed version (gcloud compute os-config "
        "patch-jobs execute ...) or isolate the instance to break every path through it.")),
    # gcp (Phase 2, GCP slice 4: the access graph, engine/gcp_graph.py)
    _k("GcpServiceAccount", "gcp", "Identity", remediation=(
        "Remove this service account's privileged role, or scope it to what its workload "
        "manages (gcloud projects remove-iam-policy-binding ...).")),
    _k("GcpWorkloadIdentityProvider", "gcp", "Entry", choke_eligible=False),
    # a workload identity pool's principals bound directly on the hierarchy or a resource
    # (direct resource access): an identity, and a fix point (remove the binding).
    _k("GcpFederatedPrincipal", "gcp", "Identity", remediation=(
        "Remove the role this workload identity pool holds directly, or narrow the member to "
        "one repository's principal set and add an attribute condition to the pool's "
        "providers (gcloud projects remove-iam-policy-binding ... --member=principalSet://...).")),
    _k("GcpAnyUser", "gcp", "Entry", choke_eligible=False),
    # A Google account (Workspace or Cloud Identity user) that holds a role.
    _k("GcpUser", "gcp", "Identity", remediation=(
        "Remove the role this user holds, or grant it to a group with the narrower role "
        "the person needs (gcloud projects remove-iam-policy-binding ... --member=user:...).")),
    # A workforce identity pool group bound on the hierarchy or a resource: people,
    # federated from an identity provider (cross-cloud slice 2).
    _k("GcpWorkforceGroup", "gcp", "Identity", remediation=(
        "Remove the role this workforce pool group holds, or bind a narrower group "
        "(gcloud projects remove-iam-policy-binding ... --member=principalSet://...)."
    )),
    _k("CloudRunService", "gcp", "Function", remediation=(
        "Require authentication on the service (remove the allUsers invoker binding) or run "
        "it as a least-privilege service account (gcloud run services update ...).")),
    _k("CloudFunction", "gcp", "Function", remediation=(
        "Require authentication on the function or run it as a least-privilege service "
        "account (gcloud functions deploy ... --no-allow-unauthenticated).")),
    _k("GkeCluster", "gcp", "Compute", remediation=(
        "Restrict the control plane to authorized networks or a private endpoint, and run node "
        "pools as a minimal service account (gcloud container clusters update ...).")),
    # Classified data terminals: direct public terminals when anyone can read them (a public
    # bucket, a public dataset, a Cloud SQL address open to the internet).
    _k("GcsBucket", "gcp", "DataStore", object_store=True, label="GCS",
       public_crown_capable=True, choke_eligible=False),
    _k("BigQueryDataset", "gcp", "DataStore", public_crown_capable=True, choke_eligible=False),
    _k("CloudSqlInstance", "gcp", "DataStore", public_crown_capable=True, choke_eligible=False),
    _k("GcpSecret", "gcp", "Secret"),
    # AI resources whose service account the graph follows (AI-SPM, GCP-AI-21/22): a
    # Vertex AI endpoint (its deployed models' accounts) and a Workbench instance.
    _k("VertexAiEndpoint", "gcp", "AI", remediation=(
        "Deploy the model with a dedicated, least-privilege service account "
        "(gcloud ai endpoints deploy-model ... --service-account=<DEDICATED_SA>).")),
    _k("VertexWorkbenchInstance", "gcp", "AI", remediation=(
        "Run the notebook as a dedicated service account scoped to its datasets "
        "(gcloud workbench instances create ... --service-account-email=<DEDICATED_SA>).")),
    # Agents (engine/gcp_graph): an Agent Engine agent, followed through the service account
    # its spec names (GCP-AI-21/22), and a Dialogflow CX agent, an asset only.
    _k("VertexAgentEngine", "gcp", "AI", remediation=(
        "Deploy the agent to Vertex AI Agent Engine with a dedicated, least-privilege service "
        "account (the ReasoningEngine's spec.serviceAccount).")),
    _k("DialogflowAgent", "gcp", "AI"),
    # An Agent Engine agent's own identity, followed through the roles granted to it
    # (principal://EFFECTIVE_IDENTITY, or its trust domain's principalSet).
    _k("GcpAgentIdentity", "gcp", "Identity", remediation=(
        "Remove the privileged role from the agent identity's IAM binding (gcloud projects "
        "remove-iam-policy-binding <PROJECT> --member=principal://<EFFECTIVE_IDENTITY> "
        "--role=<ROLE>).")),
    # kubernetes (Phase 1, Kubernetes slice 3: the KIEM identity graph, engine/k8s_kiem.py)
    _k("KubePod", "kubernetes", "Pod"), _k("KubeServiceAccount", "kubernetes", "Identity"),
    # the image a pod runs, by digest, carrying its CVEs (engine/k8s_image_vulns): a pod
    # inherits its exploit signal through RUNS_IMAGE, as a cloud workload does
    _k("KubeImage", "kubernetes", "Image", image=True),
    _k("KubeUser", "kubernetes", "Identity"), _k("KubeGroup", "kubernetes", "Identity"),
    # a cluster node, carrying which cloud instance its spec.providerID names
    # (engine/k8s_nodes); the cross-cloud stitcher joins it to that instance
    _k("KubeNode", "kubernetes", "Compute", remediation=(
        "Keep pods off the node's instance metadata endpoint (a network policy that denies "
        "egress to it, and no hostNetwork), and limit the instance's cloud identity to "
        "what the kubelet needs.")),
    # cross-cloud (Phase 2, the stitcher: engine/cnapp_stitch.py). One node per (issuer,
    # subject pattern) a federation trust names: a CI workflow, or "any identity of this
    # issuer". Its provider is "federation", not "shared", for two reasons: the AWS
    # vocabulary (aws + shared) must stay exactly the frozen constants, and a path from a
    # shared issuer into one cloud does cross a trust boundary, which is what the
    # cross-cloud view lists.
    _k("FederatedSubject", "federation", "Identity", remediation=(
        "Pin every trust that accepts this issuer to the exact subject it should admit "
        "(a repository and branch, a service account, an object id), or remove the trust: "
        "the role's trust policy in AWS, the federated credential in Azure, the provider's "
        "attribute condition in Google Cloud.")),
    # data
    _k("S3Bucket", "aws", "DataStore", object_store=True, label="S3", **_AWS_DATASTORE),
    _k("RDSInstance", "aws", "DataStore", **_AWS_DATASTORE),
    _k("RDSCluster", "aws", "DataStore", **_AWS_DATASTORE),
    _k("RedshiftCluster", "aws", "DataStore", **_AWS_DATASTORE),
    _k("DynamoDBTable", "aws", "DataStore", **_AWS_DATASTORE),
    _k("EFSFileSystem", "aws", "DataStore", **_AWS_DATASTORE),
    _k("OpenSearchDomain", "aws", "DataStore", **_AWS_DATASTORE),
    # VPC-only stores: crowns by the crown_jewel prop alone, never a direct public terminal
    _k("FSxFileSystem", "aws", "DataStore"), _k("MemoryDBCluster", "aws", "DataStore"),
    _k("KinesisStream", "aws", "DataStore"), _k("TimestreamTable", "aws", "DataStore"),
    _k("Secret", "aws", "Secret"), _k("SecretsManagerSecret", "aws", "Secret"),
    _k("KMSKey", "aws", "Key"),
    # annotations
    _k("Vulnerability", "shared", "Vulnerability"), _k("ThreatFinding", "aws", "Detection"),
    _k("CdrDetection", "aws", "Detection"), _k("ToxicFlow", "aws", "Detection"),
    _k("PentestResult", "aws", "Detection"), _k("CodeWeakness", "aws", "Detection"),
    # AI
    _k("SageMakerNotebook", "aws", "AI"), _k("SageMakerDomain", "aws", "AI"),
    _k("BedrockAgent", "aws", "AI"), _k("AIResource", "aws", "AI"),
    _k("AgentCoreRuntime", "aws", "AI"), _k("AgentCoreGateway", "aws", "AI"),
])

#: Edge kind -> its role in an attack path. Every kind listed here is TRAVERSABLE; an
#: edge kind not listed (HAS_VULN, RUNS_IMAGE, THREAT_ON, HAS_STALE_KEY...) is an
#: annotation that enriches a node and is never walked as a hop.
EDGE_ROLES: Dict[str, str] = {
    "EXPOSED_TO": "exposure",
    "ATTACHED_TO": "structural", "HAS_INSTANCE_PROFILE": "structural",
    "HAS_ROLE": "structural",
    "TARGETS": "front",
    "CAN_ASSUME": "assume",
    "CAN_PRIVESC_TO": "privesc",
    "CAN_READ_DATA": "read",
}
EDGE_ROLE_NAMES = ("exposure", "structural", "front", "assume", "privesc", "read")


def kind_info(kind: Optional[str]) -> KindInfo:
    """The registered info for ``kind``; an unregistered kind is an ordinary, choke-
    eligible node with no special role (exactly how aws_correlate treats one)."""
    return KINDS.get(kind or "") or KindInfo(kind or "", "shared", "Other")


def _select(providers: Iterable[str], flag: str) -> FrozenSet[str]:
    want = set(providers) | {"shared"}
    return frozenset(k for k, v in KINDS.items() if v.provider in want and getattr(v, flag))


def public_crown_kinds(providers: Iterable[str]) -> FrozenSet[str]:
    return _select(providers, "public_crown_capable")


def object_store_kinds(providers: Iterable[str]) -> FrozenSet[str]:
    return _select(providers, "object_store")


def exploit_kinds(providers: Iterable[str]) -> FrozenSet[str]:
    return _select(providers, "exploit_capable")


def image_kinds(providers: Iterable[str]) -> FrozenSet[str]:
    return _select(providers, "image")


def exclude_kinds(providers: Iterable[str]) -> FrozenSet[str]:
    want = set(providers) | {"shared"}
    return frozenset(k for k, v in KINDS.items() if v.provider in want and not v.choke_eligible)


def remediation_hints(providers: Iterable[str]) -> Mapping[str, str]:
    want = set(providers) | {"shared"}
    return {k: v.remediation for k, v in KINDS.items()
            if v.provider in want and v.remediation}
