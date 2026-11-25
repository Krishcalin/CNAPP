"""GKE checks: the control plane's exposure and authentication, the node identity, and
the cluster features that keep a pod compromise from becoming a project compromise.

Read from Cloud Asset Inventory: ``gke_clusters`` (the Cluster resource carries its node
pools in ``nodePools``) and ``gke_nodepools``. Autopilot clusters manage most node-level
settings themselves; the node checks say so rather than judging them.

The in-cluster view (RBAC, Pod Security, admission) is the Kubernetes provider's
(``engine/k8s_checks``); what is here is what the GCP control plane decides.
"""
from __future__ import annotations

from typing import Dict, List, Tuple

from engine import gcp_common as G
from engine.gcp_inventory import AssetRecord

SECTION = "GCP-GKE"

_D = [
    G.define("GCP-GKE-01", SECTION, "HIGH", G.BOUNDARY,
             "gcloud container clusters create <CLUSTER> --enable-private-nodes "
             "--enable-ip-alias --master-ipv4-cidr=<CIDR>",
             "The GKE cluster's nodes have public IP addresses (private nodes are off). Every "
             "node is then a VM on the internet. The kubelet, the node's metadata server and "
             "any NodePorts that exist can be reached from outside. A container escape on any "
             "pod reaches a host that the internet can reach. Private nodes keep the worker "
             "VMs on internal addresses and reach the internet through Cloud NAT.",
             "Every worker node is directly reachable from the internet.",
             ("Private nodes cannot be enabled on an existing cluster. Create a replacement "
              "with --enable-private-nodes and move the workloads to it.",
              "Give the nodes outbound internet access with Cloud NAT on the cluster's subnet.",
              "Enforce the organization policy compute.vmExternalIpAccess."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-02", SECTION, "HIGH", G.BOUNDARY,
             "gcloud container clusters update <CLUSTER> --enable-master-authorized-networks "
             "--master-authorized-networks=<CIDR>",
             "The GKE control plane's public endpoint is reachable from any address. Master "
             "authorized networks are disabled and the private endpoint is not the only one. "
             "Anyone on the internet can then try the Kubernetes API server with every stolen "
             "kubeconfig, every leaked service-account token and every API-server "
             "vulnerability. Authorized networks or a private-only endpoint limit it to the "
             "ranges that administer it.",
             "The Kubernetes API is reachable from the whole internet.",
             ("Enable authorized networks with the administrators' ranges: gcloud container "
              "clusters update <CLUSTER> --enable-master-authorized-networks "
              "--master-authorized-networks=<CIDR>.",
              "Or disable the public endpoint and administer through the private one "
              "(--enable-private-endpoint), via a bastion or Connect Gateway.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-03", SECTION, "HIGH", G.AUTHZ,
             "gcloud container clusters update <CLUSTER> --no-enable-legacy-authorization",
             "Legacy attribute-based access control (ABAC) is enabled on the cluster. ABAC "
             "gives broad permissions to every authenticated principal. It cannot express "
             "the per-namespace, per-verb rules that RBAC can. Kubernetes deprecated it years "
             "ago and GKE disables it by default. With it on, any pod's service-account "
             "token is in practice cluster-admin.",
             "Every authenticated identity in the cluster holds broad permissions.",
             ("Disable it: gcloud container clusters update <CLUSTER> "
              "--no-enable-legacy-authorization.",
              "Grant the needed permissions through RBAC Roles and RoleBindings.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-04", SECTION, "HIGH", G.SHARED_CRED,
             "gcloud container clusters update <CLUSTER> --no-issue-client-certificate",
             "The cluster issues a client certificate or has basic (username/password) "
             "authentication configured. Both are static cluster-admin credentials that do "
             "not expire and cannot be revoked. A leaked client certificate works until the "
             "cluster's CA is rotated. Basic auth is a password with no MFA, no lockout "
             "and no audit identity. Google and Kubernetes have removed basic auth. Client "
             "certificates remain only for legacy clients.",
             "A static cluster-admin credential that cannot be revoked exists.",
             ("Disable client certificate issuance (requires recreation on older versions): "
              "--no-issue-client-certificate.",
              "Remove any basic-auth username: gcloud container clusters update <CLUSTER> "
              "--no-enable-basic-auth.",
              "Authenticate with Google identities (OIDC) and RBAC."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-05", SECTION, "HIGH", G.LEAST_PRIV,
             "gcloud container clusters update <CLUSTER> --workload-pool=<PROJECT>.svc.id.goog",
             "Workload Identity is not enabled on the cluster. Pods therefore authenticate to "
             "Google APIs with the node's service account token from the metadata server. "
             "Every pod on the node then has whatever the node's account has. On a default "
             "node pool that is the Compute Engine default account with roles/editor. "
             "Workload Identity gives each Kubernetes service account its own Google "
             "identity and blocks the node token from pods.",
             "Any pod can use the node's service account against the project.",
             ("Enable the workload pool: gcloud container clusters update <CLUSTER> "
              "--workload-pool=<PROJECT>.svc.id.goog.",
              "Enable the GKE metadata server on each node pool: gcloud container node-pools "
              "update <POOL> --cluster=<CLUSTER> --workload-metadata=GKE_METADATA.",
              "Bind Kubernetes service accounts to least-privilege Google service accounts."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-06", SECTION, "HIGH", G.LEAST_PRIV,
             "gcloud container node-pools create <POOL> --cluster=<CLUSTER> "
             "--service-account=<DEDICATED_SA> --scopes=gke-default",
             "A node pool runs its nodes as the Compute Engine default service account. Every "
             "pod on the node can reach the node's token unless Workload Identity blocks "
             "the metadata server. By Google's default, the default account has roles/editor "
             "on the project. One compromised container is then a project editor. Node pools "
             "should run as a dedicated account with minimal privileges and the gke-default "
             "scopes.",
             "A compromised pod can become a project editor through the node identity.",
             ("Create a node service account with roles/container.defaultNodeServiceAccount "
              "only.",
              "Create a replacement pool with --service-account=<DEDICATED_SA> and drain the "
              "old one (the account cannot be changed on an existing pool).",
              "Enable Workload Identity (GCP-GKE-05)."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-07", SECTION, "MEDIUM", G.INTEGRITY,
             "gcloud container clusters update <CLUSTER> --enable-shielded-nodes",
             "Shielded GKE nodes are disabled. Shielded nodes verify the node's boot chain. "
             "They also let the control plane confirm that a node joining the cluster is a "
             "genuine GKE node, and not an attacker's VM that presents a stolen bootstrap "
             "credential. From such a false node an attacker can read every pod's secrets. "
             "Google enables it by default on new clusters.",
             "An attacker's VM can join the cluster as a node with a stolen bootstrap credential.",
             ("Enable it: gcloud container clusters update <CLUSTER> --enable-shielded-nodes.",
              "Enable Secure Boot and integrity monitoring on node pools (GCP-GKE-13).",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-08", SECTION, "MEDIUM", G.NETWORK,
             "gcloud container clusters update <CLUSTER> --enable-dataplane-v2",
             "Neither Kubernetes network policy enforcement nor Dataplane V2 is enabled. "
             "NetworkPolicy objects in the cluster are ignored and every pod can reach every "
             "other pod and every node on every port. Nothing then stops lateral movement "
             "inside the cluster. A compromised frontend reaches the database pods, the "
             "metadata server and the kube-system components. Dataplane V2 (Cilium) enforces "
             "policy and adds flow logging.",
             "NetworkPolicy is not enforced. Any pod reaches any other.",
             ("Enable Dataplane V2 (recreation on older clusters) or network policy: "
              "gcloud container clusters update <CLUSTER> --update-addons=NetworkPolicy=ENABLED "
              "then --enable-network-policy.",
              "Apply default-deny NetworkPolicies per namespace (the Kubernetes provider "
              "checks them).",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-09", SECTION, "MEDIUM", G.INTEGRITY,
             "gcloud container clusters update <CLUSTER> --binauthz-evaluation-mode=PROJECT_SINGLETON_POLICY_ENFORCE",
             "Binary Authorization is disabled on the cluster, so any image from any registry "
             "can be deployed. Binary Authorization requires images to carry attestations "
             "(signed by the build pipeline, by a vulnerability scan) before the API server "
             "admits them. It is the supply-chain control against a compromised registry, "
             "a typo-squatted image or a developer who deploys from a laptop. Without it the "
             "cluster trusts any image it is told to run.",
             "Unsigned and unscanned images are admitted to the cluster.",
             ("Define a Binary Authorization policy with the attestors the pipeline signs with.",
              "Enable enforcement: gcloud container clusters update <CLUSTER> "
              "--binauthz-evaluation-mode=PROJECT_SINGLETON_POLICY_ENFORCE.",
              "Start in dry-run (audit) mode and review denials first."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-10", SECTION, "LOW", G.PATCHING,
             "gcloud container clusters update <CLUSTER> --release-channel=regular",
             "The cluster is not enrolled in a release channel. Without a channel Google does "
             "not auto-upgrade the control plane on a schedule. The cluster then runs a "
             "Kubernetes version until someone upgrades it by hand. GKE versions reach "
             "end of life with known API-server and kubelet vulnerabilities unpatched. A "
             "channel keeps the control plane and (with auto-upgrade) the nodes on supported "
             "versions.",
             "The control plane can stay on an unsupported, vulnerable version with no time limit.",
             ("Enrol in a channel: gcloud container clusters update <CLUSTER> --release-channel=regular.",
              "Set maintenance windows and exclusions that fit the workload.",
              "Enable node auto-upgrade (GCP-GKE-11)."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-11", SECTION, "MEDIUM", G.PATCHING,
             "gcloud container node-pools update <POOL> --cluster=<CLUSTER> --enable-autoupgrade "
             "--enable-autorepair",
             "A node pool has auto-upgrade or auto-repair disabled. Without auto-upgrade the "
             "nodes' kubelet, container runtime and OS stay at the version they were created "
             "with. The container-escape and kubelet vulnerabilities that Google patches in "
             "new node images can still be exploited. Without auto-repair a node that fails "
             "its health checks keeps running pods in an unknown state. Both are on by "
             "default and should stay on.",
             "Nodes run unpatched kubelets and runtimes with no time limit.",
             ("Enable both: gcloud container node-pools update <POOL> --cluster=<CLUSTER> "
              "--enable-autoupgrade --enable-autorepair.",
              "Set a maintenance window.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-12", SECTION, "LOW", G.LOGGING,
             "gcloud container clusters update <CLUSTER> --logging=SYSTEM,WORKLOAD "
             "--monitoring=SYSTEM",
             "Cloud Logging or Cloud Monitoring is disabled for the cluster, or uses the "
             "legacy agents. The Kubernetes audit log, the control-plane components' logs and "
             "the node and pod metrics are then not in Cloud Operations. An investigation "
             "has nothing to read and an alert has no data to trigger on. Google's integrated "
             "logging and monitoring are the minimum for a cluster that anyone will have to "
             "investigate.",
             "Cluster audit logs and metrics are not retained anywhere.",
             ("Enable them: gcloud container clusters update <CLUSTER> --logging=SYSTEM,WORKLOAD "
              "--monitoring=SYSTEM.",
              "Route the logs to the organization's sink.",
              "Alert on the important audit events."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-13", SECTION, "LOW", G.INTEGRITY,
             "gcloud container node-pools update <POOL> --cluster=<CLUSTER> "
             "--shielded-secure-boot --shielded-integrity-monitoring",
             "A node pool's nodes do not have Secure Boot and integrity monitoring enabled. "
             "Secure Boot refuses unsigned kernel modules. A kernel-level rootkit installed "
             "through a container escape needs such a module. Integrity monitoring "
             "reports a boot that differs from the baseline. On nodes, many tenants' "
             "containers share one kernel, so this is the host-level integrity control.",
             "A kernel-level compromise of a node is neither prevented nor detected.",
             ("Enable on each pool: gcloud container node-pools update <POOL> "
              "--cluster=<CLUSTER> --shielded-secure-boot --shielded-integrity-monitoring.",
              "Use a Container-Optimized OS image (GCP-GKE-14).",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-14", SECTION, "LOW", G.CONFIG,
             "gcloud container node-pools update <POOL> --cluster=<CLUSTER> --image-type=COS_CONTAINERD",
             "A node pool uses a node image other than Container-Optimized OS with containerd. "
             "COS is Google's hardened node OS. It is minimal, has a read-only root and "
             "updates itself. Ubuntu and Windows images have a general-purpose package set "
             "and the attack surface that comes with it. The Docker runtime is deprecated in "
             "GKE. COS_CONTAINERD is the default and the image that Google's own security "
             "guidance assumes.",
             "Nodes carry a larger, less hardened attack surface than GKE's default image.",
             ("Switch the pool: gcloud container node-pools update <POOL> --cluster=<CLUSTER> "
              "--image-type=COS_CONTAINERD.",
              "Where a workload needs another OS, isolate it in its own pool with taints.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-15", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud container node-pools update <POOL> --cluster=<CLUSTER> --workload-metadata=GKE_METADATA",
             "A node pool exposes the Compute Engine metadata server to pods (workload "
             "metadata mode is not GKE_METADATA), or still serves the legacy v1beta1 "
             "metadata endpoints. A pod can then read the node's service-account token and "
             "instance metadata directly. That is the first step of the GKE escalation "
             "chain. The GKE metadata server gives pods only their Workload Identity and "
             "blocks the rest.",
             "Pods can read the node's service-account token from the metadata server.",
             ("Set the mode on each pool: gcloud container node-pools update <POOL> "
              "--cluster=<CLUSTER> --workload-metadata=GKE_METADATA.",
              "Ensure disable-legacy-endpoints=true in node metadata.",
              "Enable Workload Identity on the cluster (GCP-GKE-05)."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-16", SECTION, "LOW", G.AT_REST,
             "gcloud container clusters update <CLUSTER> --database-encryption-key=<KMS_KEY>",
             "Application-layer secrets encryption is off, so Kubernetes Secrets are stored in "
             "etcd encrypted only by Google's storage-layer keys. With a Cloud KMS key the "
             "secrets are encrypted before they reach etcd. An etcd backup or a storage-"
             "layer compromise then does not reveal them, and the organization can revoke the key.",
             "Kubernetes Secrets in etcd are not encrypted with a key the organization holds.",
             ("Create a key and grant the GKE service agent the encrypter/decrypter role.",
              "Enable it: gcloud container clusters update <CLUSTER> --database-encryption-key=<KMS_KEY>.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-17", SECTION, "LOW", G.LEAST_FUNC,
             "gcloud container clusters update <CLUSTER> --update-addons=KubernetesDashboard=DISABLED",
             "The Kubernetes Dashboard add-on is enabled, or the cluster runs an alpha "
             "version. The dashboard is a privileged web application with a history of "
             "authentication bypasses (it was the entry point of the Tesla cryptomining "
             "breach) and Google has removed it from GKE. An alpha cluster runs unsupported "
             "features, cannot be upgraded and expires after 30 days. Neither should be used "
             "in production.",
             "A privileged web console with a history of exploits runs in the cluster.",
             ("Disable the dashboard: gcloud container clusters update <CLUSTER> "
              "--update-addons=KubernetesDashboard=DISABLED.",
              "Replace an alpha cluster with a channel-enrolled one.",
              "Use the Cloud Console's GKE pages instead."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-18", SECTION, "LOW", G.AUTHZ,
             "gcloud container clusters update <CLUSTER> --security-group=gke-security-groups@<DOMAIN>",
             "Google Groups for RBAC is not configured, so RBAC bindings can name only "
             "individual Google users or service accounts. Permissions then build up for each "
             "person and are not removed when the person leaves the team. Binding Groups "
             "lets access follow the organization's own group membership and offboarding.",
             "Cluster permissions are granted per person and remain after team changes.",
             ("Create the gke-security-groups group in the organization's domain.",
              "Enable it: gcloud container clusters update <CLUSTER> "
              "--security-group=gke-security-groups@<DOMAIN>.",
              "Rebind RBAC roles to groups."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-19", SECTION, "LOW", G.NETWORK,
             "gcloud container clusters update <CLUSTER> --enable-intra-node-visibility",
             "Intranode visibility is off, so traffic between pods on the same node does not "
             "pass through the VPC. VPC Flow Logs and firewall rules do not see it. A compromised "
             "pod that moves laterally to a neighbour on the same node leaves no network record.",
             "Flow logs and firewall rules do not see pod-to-pod traffic on a node.",
             ("Enable it: gcloud container clusters update <CLUSTER> --enable-intra-node-visibility.",
              "Enable flow logs on the cluster's subnet (GCP-NET-08).",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-20", SECTION, "LOW", G.NETWORK,
             "gcloud container clusters create <CLUSTER> --enable-ip-alias",
             "The cluster is routes-based rather than VPC-native (alias IP ranges are off). "
             "Pod addresses then exist only as custom static routes that the cluster adds to "
             "the VPC. Firewall rules cannot target pods. VPC Flow Logs do not attribute pod "
             "traffic. Private nodes and Dataplane V2 cannot be enabled. Every node "
             "uses a route from the VPC's quota. A compromised pod on a routes-based "
             "cluster is reachable by anything that can reach the node, and nothing in the "
             "VPC can show it. Google deprecated routes-based clusters and makes new "
             "clusters VPC-native by default.",
             "VPC firewall rules and flow logs do not see pod traffic.",
             ("Alias IP cannot be enabled on an existing cluster. Create a replacement with "
              "--enable-ip-alias and secondary ranges for pods and services.",
              "Migrate workloads and delete the routes-based cluster.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-21", SECTION, "LOW", G.BOUNDARY,
             "gcloud container clusters update <CLUSTER> --no-enable-master-global-access",
             "Control-plane global access is enabled. The cluster's private endpoint is then "
             "reachable from every region of the VPC and from every network peered or "
             "connected to it, not only from the cluster's own region. The private endpoint "
             "is meant to be the narrow administrative path. When it is open to the whole "
             "connected estate, an attacker with first access in any peered VPC, any Cloud "
             "Interconnect or VPN-attached site, or a VM in another region can reach the "
             "Kubernetes API and try every stolen kubeconfig and token against it.",
             "The private Kubernetes API endpoint is reachable from the whole connected estate.",
             ("Disable it: gcloud container clusters update <CLUSTER> "
              "--no-enable-master-global-access.",
              "Administer through a bastion or Connect Gateway in the cluster's region.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-22", SECTION, "LOW", G.AT_REST,
             "gcloud container node-pools create <POOL> --cluster=<CLUSTER> "
             "--boot-disk-kms-key=<KMS_KEY>",
             "A node pool's boot disks are encrypted with Google-managed keys only "
             "(config.bootDiskKmsKey is unset). Node boot disks hold the kubelet's "
             "credentials, pulled container images, pod ephemeral storage and the logs of "
             "every container that ran on the node. A snapshot or a detached disk of one "
             "gives all of that to anyone who holds compute.disks permissions in the project. "
             "A customer-managed key lets the organization revoke access to those disks and "
             "see every decryption in the KMS audit log. Security Command Center's "
             "NODEPOOL_BOOT_CMEK_DISABLED detector reports the same condition.",
             "Node boot disks holding credentials and images cannot be revoked through a key the organization holds.",
             ("Create a key in the cluster's region and grant the Compute Engine service agent "
              "roles/cloudkms.cryptoKeyEncrypterDecrypter on it.",
              "The key cannot be set on an existing pool: create a replacement pool with "
              "--boot-disk-kms-key=<KMS_KEY> and drain the old one.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-23", SECTION, "MEDIUM", G.LEAST_PRIV,
             "gcloud container clusters update <CLUSTER> --enable-autoprovisioning "
             "--autoprovisioning-service-account=<DEDICATED_SA> --enable-autoprovisioning-autoupgrade "
             "--enable-autoprovisioning-autorepair --autoprovisioning-scopes=gke-default",
             "Node auto-provisioning is enabled without hardened defaults. Every node pool "
             "that the autoscaler creates by itself then gets whatever the defaults leave out: "
             "the Compute Engine default service account (roles/editor on the project), no "
             "auto-upgrade or auto-repair, and no Secure Boot or integrity monitoring. A pod "
             "only has to request resources that no existing pool can supply, and GKE builds a "
             "pool that nobody reviewed. A container escape onto it reaches a node that is a project "
             "editor. The defaults are the only place where those pools can be hardened in advance.",
             "Pools the autoscaler creates run as project editor with no patching or boot integrity.",
             ("Set the defaults: gcloud container clusters update <CLUSTER> "
              "--autoprovisioning-service-account=<DEDICATED_SA> "
              "--enable-autoprovisioning-autoupgrade --enable-autoprovisioning-autorepair "
              "--autoprovisioning-scopes=gke-default.",
              "Set Secure Boot and integrity monitoring for auto-provisioned pools through "
              "--autoprovisioning-config-file (shieldedInstanceConfig.enableSecureBoot and "
              "enableIntegrityMonitoring true).",
              "Recreate any auto-provisioned pool that was created under the old defaults."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-24", SECTION, "LOW", G.CONFIG,
             "gcloud container clusters update <CLUSTER> --security-posture=standard",
             "GKE security posture scanning (workload configuration auditing) is disabled or "
             "unset on the cluster. Google then does not audit the running workloads for "
             "privileged containers, host namespaces, hostPath mounts, added capabilities "
             "and the other concerns that turn a pod compromise into a node compromise. It "
             "also shows no security bulletins for the cluster. The findings appear in the "
             "security posture dashboard and Cloud Logging at no charge in the standard tier. "
             "Without them a misconfigured workload is found only by someone reading manifests.",
             "Privileged workloads and workloads open to container escape are not reported.",
             ("Enable it: gcloud container clusters update <CLUSTER> --security-posture=standard.",
              "Review the concerns on the GKE security posture dashboard and fix the workloads.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-25", SECTION, "LOW", G.PATCHING,
             "gcloud container clusters update <CLUSTER> --workload-vulnerability-scanning=standard",
             "GKE workload vulnerability scanning is disabled or unset on the cluster. The "
             "container images that are actually running are not scanned for known OS-package "
             "vulnerabilities (standard tier) or language-package vulnerabilities (enterprise "
             "tier). Registry scanning covers images at push time. A cluster that keeps running "
             "an image for a year is open to every CVE published since then, and nothing links a "
             "new critical CVE to the pods that have it. Scanning is off by default on new clusters.",
             "Running containers with known exploitable CVEs are not identified.",
             ("Enable it: gcloud container clusters update <CLUSTER> "
              "--workload-vulnerability-scanning=standard (or enterprise).",
              "Review and rank the findings on the security posture dashboard and redeploy patched images.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-26", SECTION, "LOW", G.AT_REST,
             "gcloud container clusters create <CLUSTER> --enable-confidential-nodes",
             "Confidential GKE Nodes are not enabled, so pod memory is not encrypted on the "
             "host. Confidential nodes run on AMD SEV Confidential VMs. Their memory is "
             "encrypted with a per-VM key that the hypervisor cannot read. This is the control "
             "against a compromised or coerced host, a neighbour that reads memory and a "
             "physical attack on the machine. For workloads that process regulated data or "
             "hold long-lived credentials in memory, it is the only encryption-in-use available.",
             "Pod memory, including loaded secrets, is readable by the host.",
             ("Confidential nodes are set at cluster creation: create a replacement cluster "
              "with --enable-confidential-nodes (N2D or C2D machine types) and migrate.",
              "Scope to clusters that process regulated data.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-27", SECTION, "LOW", G.CONFIG,
             "gcloud container node-pools create <POOL> --cluster=<CLUSTER> --sandbox type=gvisor",
             "No node pool offers GKE Sandbox (gVisor), so every pod shares the node's kernel "
             "directly. A kernel vulnerability reachable from a container is then a container "
             "escape onto the node. From there it reaches every other pod on the node and the "
             "node's service account. gVisor puts a user-space kernel between the container and "
             "the host, so a kernel exploit stops in the sandbox. It is the control for workloads "
             "that run untrusted or third-party code, multi-tenant jobs and anything that parses "
             "attacker-controlled input.",
             "Untrusted workloads share the host kernel with every other pod on the node.",
             ("Create a sandboxed pool: gcloud container node-pools create <POOL> "
              "--cluster=<CLUSTER> --sandbox type=gvisor.",
              "Schedule untrusted workloads onto it with the gvisor RuntimeClass and node taints.",
              "Scope to clusters that run untrusted or multi-tenant code."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-28", SECTION, "LOW", G.PATCHING,
             "gcloud container clusters update <CLUSTER> --remove-maintenance-exclusion=<NAME>",
             "A maintenance exclusion with the NO_UPGRADES scope is active on the cluster. "
             "It stops GKE from applying any control-plane or node upgrade, including the "
             "patch releases that fix API-server, kubelet and container-runtime "
             "vulnerabilities, until the exclusion ends. Release channels and node "
             "auto-upgrade (GCP-GKE-10, GCP-GKE-11) have no effect while it is active. An "
             "exclusion is meant to protect a release window for days. One that lasts months means "
             "the cluster gets no security patches while it reports itself as auto-upgraded.",
             "Security patches to the control plane and nodes are blocked while the exclusion is active.",
             ("List the exclusions: gcloud container clusters describe <CLUSTER> "
              "--format='value(maintenancePolicy.window.maintenanceExclusions)'.",
              "Remove or narrow it: gcloud container clusters update <CLUSTER> "
              "--remove-maintenance-exclusion=<NAME>, or re-add it with "
              "--add-maintenance-exclusion-scope=no_minor_upgrades so patches still apply.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-29", SECTION, "MEDIUM", G.BOUNDARY,
             "gcloud container node-pools update <POOL> --cluster=<CLUSTER> "
             "--no-enable-insecure-kubelet-readonly-port",
             "The kubelet's insecure read-only port (10255) is enabled on a node pool. The "
             "port answers unauthenticated requests from anything that can reach the node's "
             "address. It returns the specs of every pod on the node, including environment "
             "variables (where application secrets are often kept), image names, mounted "
             "volumes and service-account names. It also returns node metrics. A pod on any "
             "node, or a VM in the VPC, can list the whole cluster's workloads through it without "
             "any credential. Google disables it by default on new clusters since 1.32. "
             "Prisma Cloud and the CIS GKE Benchmark both flag it.",
             "Every pod's specification and environment is readable without authentication.",
             ("Disable it on each pool: gcloud container node-pools update <POOL> "
              "--cluster=<CLUSTER> --no-enable-insecure-kubelet-readonly-port.",
              "Set the cluster default so new pools inherit it: gcloud container clusters "
              "update <CLUSTER> --no-autoprovisioning-enable-insecure-kubelet-readonly-port.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-30", SECTION, "LOW", G.LOGGING,
             "gcloud container clusters update <CLUSTER> --logging=SYSTEM,WORKLOAD",
             "Cloud Logging is enabled for the cluster's system components but not for "
             "workloads (the WORKLOADS component is missing). Application container logs "
             "then stay on the node's disk and are lost when the pod is rescheduled or the "
             "node is recycled. An investigation into a compromised application has no "
             "record of what it did, and no log-based alert can trigger on it. The system logs "
             "that GCP-GKE-12 checks cover the control plane. This is the other half: it records "
             "the workloads where an attacker actually runs code.",
             "Application logs are lost with the node. A compromised workload leaves no record.",
             ("Enable workload logging: gcloud container clusters update <CLUSTER> "
              "--logging=SYSTEM,WORKLOAD.",
              "Route the logs to the organization's sink and alert on the important events.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-31", SECTION, "LOW", G.INVENTORY,
             "gcloud container clusters update <CLUSTER> --update-labels=owner=<TEAM>,env=<ENV>",
             "The cluster has no resource labels. Labels are how a finding on the cluster "
             "is assigned to an owner, an environment and a data classification. Nobody is "
             "alerted for a cluster with no labels, and nobody can place it in a production or "
             "regulated scope. That is how a forgotten cluster keeps running an unpatched "
             "version with a public endpoint for a year. Every runtime scanner in the "
             "open-source catalogue (CloudSploit, ScoutSuite, Steampipe, Checkov) and Prisma "
             "Cloud have this check.",
             "The cluster cannot be assigned to an owner or an environment.",
             ("Label it: gcloud container clusters update <CLUSTER> "
              "--update-labels=owner=<TEAM>,env=<ENV>.",
              "Enforce labels at creation through the organization's IaC policy.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-32", SECTION, "LOW", G.NETWORK,
             "gcloud container clusters create <CLUSTER> --network=<VPC> --subnetwork=<SUBNET>",
             "The cluster runs on the project's default VPC network. The default network is "
             "created with the default-allow-internal rule (every port, every protocol, from "
             "every address in the network) and with SSH, RDP and ICMP open from the whole "
             "internet. Every node is then reachable on every port from every VM in the "
             "project, and over SSH from anywhere if the nodes have public addresses. A "
             "cluster should run on a network built for it, with firewall rules that name the "
             "ports it serves.",
             "Nodes are reachable on every port from every VM in the project.",
             ("The network cannot be changed on an existing cluster. Create a replacement on "
              "a custom VPC with --network and --subnetwork and migrate.",
              "Delete the default network (GCP-NET-01) once nothing depends on it.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
    G.define("GCP-GKE-33", SECTION, "MEDIUM", G.BOUNDARY,
             "gcloud container clusters update <CLUSTER> --no-enable-dns-access",
             "The cluster's DNS-based control-plane endpoint allows external traffic. The DNS "
             "endpoint is reachable from the internet and is authenticated by IAM alone. "
             "Authorized networks do NOT apply to it. GCP-GKE-02 may show the cluster "
             "restricted to administrators' CIDRs, but through this endpoint the API server "
             "can be reached from anywhere by any holder of a Google identity with "
             "container.clusters.connect. Every stolen service-account key and every phished user "
             "session in the project then has a direct path to the Kubernetes API.",
             "The Kubernetes API is reachable from the internet through the DNS endpoint. Authorized networks do not apply to it.",
             ("Disable external traffic to the DNS endpoint: gcloud container clusters update "
              "<CLUSTER> --no-enable-dns-access, or keep it and restrict it with VPC Service "
              "Controls on container.googleapis.com.",
              "Administer through the private endpoint or Connect Gateway.",
              "Re-run the scan."),
             "gke_clusters", "list GKE clusters"),
]
DEFS = {d.id: d for d in _D}


def _autopilot(rec: AssetRecord) -> bool:
    return bool(G.prop(rec, "autopilot", "enabled"))


def _private_nodes(rec: AssetRecord) -> Tuple[str, str]:
    v = G.prop(rec, "privateClusterConfig", "enablePrivateNodes")
    if v is None:
        v = G.prop(rec, "networkConfig", "defaultEnablePrivateNodes")
    if v is None:
        return "FAIL", "private nodes not configured (public node addresses)"
    return ("PASS", "private nodes") if v else ("FAIL", "public node addresses")


def _master_access(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "privateClusterConfig", "enablePrivateEndpoint") or \
            G.prop(rec, "controlPlaneEndpointsConfig", "ipEndpointsConfig", "enablePublicEndpoint") is False:
        return "PASS", "private endpoint only"
    man = G.prop(rec, "masterAuthorizedNetworksConfig") or \
        G.prop(rec, "controlPlaneEndpointsConfig", "ipEndpointsConfig", "authorizedNetworksConfig") or {}
    if not man.get("enabled"):
        return "FAIL", "public endpoint with no authorized networks"
    blocks = [str(c.get("cidrBlock")) for c in man.get("cidrBlocks") or []]
    if G.internet_covering(blocks):
        return "FAIL", "authorized networks admit the whole internet"
    if man.get("gcpPublicCidrsAccessEnabled"):
        return "FAIL", ("authorized networks admit every Google Cloud public address "
                        "(gcpPublicCidrsAccessEnabled): any VM in any Google Cloud project")
    return "PASS", f"authorized networks: {', '.join(blocks) or 'none'}"


def _legacy_abac(rec: AssetRecord) -> Tuple[str, str]:
    v = G.prop(rec, "legacyAbac", "enabled")
    return ("FAIL", "legacy ABAC enabled") if v else ("PASS", "legacy ABAC disabled")


def _static_creds(rec: AssetRecord) -> Tuple[str, str]:
    auth = G.prop(rec, "masterAuth") or {}
    problems = []
    if auth.get("username"):
        problems.append("basic auth username set")
    if (auth.get("clientCertificateConfig") or {}).get("issueClientCertificate") or auth.get("clientCertificate"):
        problems.append("client certificate issued")
    if problems:
        return "FAIL", "; ".join(problems)
    return "PASS", "no static control-plane credential"


def _workload_identity(rec: AssetRecord) -> Tuple[str, str]:
    if _autopilot(rec):
        return "PASS", "Autopilot (Workload Identity always on)"
    if G.prop(rec, "workloadIdentityConfig", "workloadPool"):
        return "PASS", "workload pool " + str(G.prop(rec, "workloadIdentityConfig", "workloadPool"))
    return "FAIL", "Workload Identity not enabled"


def _pools(rec: AssetRecord) -> list:
    return G.prop(rec, "nodePools") or []


def _node_sa(rec: AssetRecord) -> Tuple[str, str]:
    if _autopilot(rec):
        return "PASS", "Autopilot (node identity managed by GKE)"
    pools = _pools(rec)
    if not pools:
        return "WARN", "nodePools not stated"
    bad = [str(p.get("name")) for p in pools
           if G.is_default_service_account(str((p.get("config") or {}).get("serviceAccount") or "default"))
           or str((p.get("config") or {}).get("serviceAccount") or "default") == "default"]
    if bad:
        return "FAIL", "node pools on the default service account: " + ", ".join(bad)
    return "PASS", "every node pool runs as a dedicated service account"


def _shielded_nodes(rec: AssetRecord) -> Tuple[str, str]:
    v = G.prop(rec, "shieldedNodes", "enabled")
    return ("PASS", "Shielded nodes") if v else ("FAIL", "Shielded nodes disabled")


def _network_policy(rec: AssetRecord) -> Tuple[str, str]:
    if _autopilot(rec):
        return "PASS", "Autopilot (Dataplane V2)"
    if str(G.prop(rec, "networkConfig", "datapathProvider") or "") == "ADVANCED_DATAPATH":
        return "PASS", "Dataplane V2"
    if G.prop(rec, "networkPolicy", "enabled"):
        return "PASS", "network policy enforcement enabled"
    return "FAIL", "no network policy enforcement"


def _binauthz(rec: AssetRecord) -> Tuple[str, str]:
    ba = G.prop(rec, "binaryAuthorization") or {}
    mode = str(ba.get("evaluationMode") or "")
    if ba.get("enabled") or (mode and mode not in ("DISABLED", "EVALUATION_MODE_UNSPECIFIED")):
        return "PASS", f"Binary Authorization {mode or 'enabled'}"
    return "FAIL", "Binary Authorization disabled"


def _release_channel(rec: AssetRecord) -> Tuple[str, str]:
    ch = str(G.prop(rec, "releaseChannel", "channel") or "")
    if ch and ch != "UNSPECIFIED":
        return "PASS", f"{ch} channel"
    return "FAIL", "no release channel"


def _auto_upgrade(rec: AssetRecord) -> Tuple[str, str]:
    if _autopilot(rec):
        return "PASS", "Autopilot (managed)"
    pools = _pools(rec)
    if not pools:
        return "WARN", "nodePools not stated"
    bad = []
    for p in pools:
        m = p.get("management") or {}
        if not m.get("autoUpgrade") or not m.get("autoRepair"):
            bad.append(str(p.get("name")))
    if bad:
        return "FAIL", "pools without auto-upgrade/auto-repair: " + ", ".join(bad)
    return "PASS", "auto-upgrade and auto-repair on every pool"


def _logging_monitoring(rec: AssetRecord) -> Tuple[str, str]:
    log = G.prop(rec, "loggingConfig", "componentConfig", "enableComponents")
    mon = G.prop(rec, "monitoringConfig", "componentConfig", "enableComponents")
    if log is None and mon is None:
        ls = str(G.prop(rec, "loggingService") or "")
        ms = str(G.prop(rec, "monitoringService") or "")
        if ls == "none" or ms == "none" or not ls or not ms:
            return "FAIL", f"logging={ls or 'unset'} monitoring={ms or 'unset'}"
        return "PASS", "legacy logging and monitoring services on"
    problems = []
    if not log:
        problems.append("logging has no components")
    if not mon:
        problems.append("monitoring has no components")
    if problems:
        return "FAIL", "; ".join(problems)
    return "PASS", "Cloud Logging and Monitoring on"


def _node_shielded(rec: AssetRecord) -> Tuple[str, str]:
    if _autopilot(rec):
        return "PASS", "Autopilot (Shielded nodes managed)"
    pools = _pools(rec)
    if not pools:
        return "WARN", "nodePools not stated"
    bad = []
    for p in pools:
        s = (p.get("config") or {}).get("shieldedInstanceConfig") or {}
        if not s.get("enableSecureBoot") or not s.get("enableIntegrityMonitoring"):
            bad.append(str(p.get("name")))
    if bad:
        return "FAIL", "pools without Secure Boot + integrity monitoring: " + ", ".join(bad)
    return "PASS", "Secure Boot and integrity monitoring on every pool"


def _node_image(rec: AssetRecord) -> Tuple[str, str]:
    if _autopilot(rec):
        return "PASS", "Autopilot (COS)"
    pools = _pools(rec)
    if not pools:
        return "WARN", "nodePools not stated"
    bad = [f"{p.get('name')}={(p.get('config') or {}).get('imageType')}" for p in pools
           if not str((p.get("config") or {}).get("imageType") or "").upper().startswith("COS")]
    if bad:
        return "FAIL", "non-COS node images: " + ", ".join(bad)
    return "PASS", "Container-Optimized OS on every pool"


def _metadata_mode(rec: AssetRecord) -> Tuple[str, str]:
    if _autopilot(rec):
        return "PASS", "Autopilot (GKE metadata server)"
    pools = _pools(rec)
    if not pools:
        return "WARN", "nodePools not stated"
    bad = []
    for p in pools:
        cfg = p.get("config") or {}
        mode = str((cfg.get("workloadMetadataConfig") or {}).get("mode") or "")
        legacy = str((cfg.get("metadata") or {}).get("disable-legacy-endpoints") or "true").lower()
        if mode != "GKE_METADATA" or legacy != "true":
            bad.append(f"{p.get('name')} ({mode or 'metadata exposed'}"
                       f"{', legacy endpoints' if legacy != 'true' else ''})")
    if bad:
        return "FAIL", "pools exposing node metadata: " + ", ".join(bad)
    return "PASS", "GKE metadata server on every pool"


def _secrets_encryption(rec: AssetRecord) -> Tuple[str, str]:
    state = str(G.prop(rec, "databaseEncryption", "state") or "")
    return ("PASS", "application-layer secrets encryption on") if state == "ENCRYPTED" else \
        ("FAIL", "secrets not encrypted with a customer key")


def _dashboard_alpha(rec: AssetRecord) -> Tuple[str, str]:
    problems = []
    if G.prop(rec, "enableKubernetesAlpha"):
        problems.append("alpha cluster")
    dash = G.prop(rec, "addonsConfig", "kubernetesDashboard")
    if dash is not None and not dash.get("disabled", False):
        problems.append("Kubernetes Dashboard enabled")
    if problems:
        return "FAIL", "; ".join(problems)
    return "PASS", "no dashboard, not alpha"


def _groups_rbac(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "authenticatorGroupsConfig", "enabled"):
        return "PASS", "Google Groups for RBAC"
    return "FAIL", "Google Groups for RBAC not configured"


def _intranode(rec: AssetRecord) -> Tuple[str, str]:
    if _autopilot(rec):
        return "PASS", "Autopilot (enabled)"
    v = G.prop(rec, "networkConfig", "enableIntraNodeVisibility")
    return ("PASS", "intranode visibility on") if v else ("FAIL", "intranode visibility off")


def _dataplane_v2(rec: AssetRecord) -> bool:
    return str(G.prop(rec, "networkConfig", "datapathProvider") or "") == "ADVANCED_DATAPATH"


def _vpc_native(rec: AssetRecord) -> Tuple[str, str]:
    if _autopilot(rec):
        return "PASS", "Autopilot (always VPC-native)"
    pol = G.prop(rec, "ipAllocationPolicy")
    if isinstance(pol, dict):
        if pol.get("useRoutes"):
            return "FAIL", "routes-based cluster (useRoutes)"
        if pol.get("useIpAliases"):
            return "PASS", "VPC-native (alias IP ranges)"
    # GKE refuses private nodes and Dataplane V2 on a routes-based cluster, so either one
    # states VPC-native without the field.
    if _dataplane_v2(rec) or G.prop(rec, "privateClusterConfig", "enablePrivateNodes"):
        return "PASS", "VPC-native (implied by Dataplane V2 or private nodes)"
    if isinstance(pol, dict):
        return "FAIL", "alias IP ranges not enabled (routes-based cluster)"
    return "WARN", "ipAllocationPolicy not stated"


def _master_global_access(rec: AssetRecord) -> Tuple[str, str]:
    pcc = G.prop(rec, "privateClusterConfig")
    if not isinstance(pcc, dict):
        return "WARN", "privateClusterConfig not stated"
    if (pcc.get("masterGlobalAccessConfig") or {}).get("enabled"):
        return "FAIL", "control-plane global access enabled on the private endpoint"
    return "PASS", "private endpoint reachable from the cluster's region only"


def _boot_disk_cmek(rec: AssetRecord) -> Tuple[str, str]:
    if _autopilot(rec):
        key = G.prop(rec, "autoscaling", "autoprovisioningNodePoolDefaults", "bootDiskKmsKey") or \
            G.prop(rec, "nodePoolDefaults", "nodeConfigDefaults", "bootDiskKmsKey")
        if key:
            return "PASS", "Autopilot node boot disks on a customer-managed key"
        return "WARN", "Autopilot: node boot-disk key not stated in the cluster record"
    pools = _pools(rec)
    if not pools:
        return "WARN", "nodePools not stated"
    bad = [str(p.get("name")) for p in pools if not (p.get("config") or {}).get("bootDiskKmsKey")]
    if bad:
        return "FAIL", "pools with Google-managed boot-disk keys: " + ", ".join(bad)
    return "PASS", "customer-managed boot-disk key on every pool"


def _nap_defaults(rec: AssetRecord) -> Tuple[str, str]:
    if _autopilot(rec):
        return "PASS", "Autopilot (node provisioning managed by GKE)"
    auto = G.prop(rec, "autoscaling")
    if not isinstance(auto, dict):
        return "WARN", "autoscaling not stated"
    if not auto.get("enableNodeAutoprovisioning"):
        return "PASS", "node auto-provisioning off"
    d = auto.get("autoprovisioningNodePoolDefaults") or {}
    problems = []
    sa = str(d.get("serviceAccount") or "default")
    if sa == "default" or G.is_default_service_account(sa):
        problems.append("default service account")
    mgmt = d.get("management") or {}
    if not mgmt.get("autoUpgrade") or not mgmt.get("autoRepair"):
        problems.append("no auto-upgrade/auto-repair")
    sh = d.get("shieldedInstanceConfig") or {}
    if not sh.get("enableSecureBoot") or not sh.get("enableIntegrityMonitoring"):
        problems.append("no Secure Boot/integrity monitoring")
    if problems:
        return "FAIL", "auto-provisioned pools default to: " + ", ".join(problems)
    return "PASS", "hardened node auto-provisioning defaults"


_POSTURE_ON = ("BASIC", "ENTERPRISE")
_VULN_ON = ("VULNERABILITY_BASIC", "VULNERABILITY_ENTERPRISE")


def _security_posture(rec: AssetRecord) -> Tuple[str, str]:
    cfg = G.prop(rec, "securityPostureConfig")
    if not isinstance(cfg, dict):
        return "WARN", "securityPostureConfig not stated"
    mode = str(cfg.get("mode") or "")
    if mode in _POSTURE_ON:
        return "PASS", f"security posture {mode}"
    return "FAIL", f"security posture scanning {mode or 'not enabled'}"


def _vuln_scanning(rec: AssetRecord) -> Tuple[str, str]:
    cfg = G.prop(rec, "securityPostureConfig")
    if not isinstance(cfg, dict):
        return "WARN", "securityPostureConfig not stated"
    mode = str(cfg.get("vulnerabilityMode") or "")
    if mode in _VULN_ON:
        return "PASS", f"workload vulnerability scanning {mode}"
    return "FAIL", f"workload vulnerability scanning {mode or 'not enabled'}"


def _confidential_nodes(rec: AssetRecord) -> Tuple[str, str]:
    cfg = G.prop(rec, "confidentialNodes")
    if not isinstance(cfg, dict):
        return "WARN", "confidentialNodes not stated"
    return ("PASS", "Confidential GKE Nodes") if cfg.get("enabled") else \
        ("FAIL", "Confidential GKE Nodes disabled")


def _sandbox(rec: AssetRecord) -> Tuple[str, str]:
    if _autopilot(rec):
        return "PASS", "Autopilot (gVisor available through the gvisor RuntimeClass)"
    pools = _pools(rec)
    if not pools:
        return "WARN", "nodePools not stated"
    boxed = [str(p.get("name")) for p in pools
             if str(((p.get("config") or {}).get("sandboxConfig") or {}).get("type") or "").upper() == "GVISOR"]
    if boxed:
        return "PASS", "GKE Sandbox pools: " + ", ".join(boxed)
    return "FAIL", "no node pool runs GKE Sandbox (gVisor)"


def _make_maintenance_exclusion(collected_at_of):
    def check(rec: AssetRecord) -> Tuple[str, str]:
        excl = G.prop(rec, "maintenancePolicy", "window", "maintenanceExclusions")
        if not excl:
            return "PASS", "no maintenance exclusion"
        items = excl.items() if isinstance(excl, dict) else enumerate(excl)
        blocking = []
        unknown = []
        for name, win in items:
            win = win or {}
            scope = str((win.get("maintenanceExclusionOptions") or {}).get("scope") or "NO_UPGRADES")
            if scope != "NO_UPGRADES":
                continue
            age = G.age_days(str(win.get("endTime") or ""), collected_at_of())
            if age is None:
                unknown.append(str(name))
            elif age < 0:
                blocking.append(str(name))
        if blocking:
            return "FAIL", "active NO_UPGRADES exclusions block patching: " + ", ".join(blocking)
        if unknown:
            return "WARN", "NO_UPGRADES exclusions whose end cannot be placed in time: " + ", ".join(unknown)
        return "PASS", "no active exclusion blocks upgrades"
    return check


def _kubelet_ro_port(rec: AssetRecord) -> Tuple[str, str]:
    cluster_default = G.prop(rec, "nodePoolDefaults", "nodeConfigDefaults", "nodeKubeletConfig",
                             "insecureKubeletReadonlyPortEnabled")
    if cluster_default is None:
        cluster_default = G.prop(rec, "nodePoolAutoConfig", "nodeKubeletConfig",
                                 "insecureKubeletReadonlyPortEnabled")
    if _autopilot(rec):
        if cluster_default is None:
            return "WARN", "Autopilot: kubelet read-only port setting not stated"
        return ("FAIL", "kubelet read-only port 10255 enabled") if cluster_default else \
            ("PASS", "kubelet read-only port disabled")
    pools = _pools(rec)
    if not pools:
        return "WARN", "nodePools not stated"
    bad, unstated = [], []
    for p in pools:
        v = ((p.get("config") or {}).get("kubeletConfig") or {}).get("insecureKubeletReadonlyPortEnabled")
        if v is None:
            v = cluster_default
        if v is None:
            unstated.append(str(p.get("name")))
        elif v:
            bad.append(str(p.get("name")))
    if bad:
        return "FAIL", "pools serving the kubelet read-only port 10255: " + ", ".join(bad)
    if unstated:
        return "WARN", "kubelet read-only port setting not stated for: " + ", ".join(unstated)
    return "PASS", "kubelet read-only port disabled on every pool"


def _workload_logging(rec: AssetRecord) -> Tuple[str, str]:
    comps = G.prop(rec, "loggingConfig", "componentConfig", "enableComponents")
    if comps is None:
        ls = str(G.prop(rec, "loggingService") or "")
        if ls.endswith("/kubernetes"):
            return "PASS", "legacy logging service (workload logs included)"
        return "FAIL", f"workload logging not configured (loggingService={ls or 'unset'})"
    if "WORKLOADS" in [str(c) for c in comps]:
        return "PASS", "workload logs sent to Cloud Logging"
    return "FAIL", "WORKLOADS missing from the logging components"


def _labels(rec: AssetRecord) -> Tuple[str, str]:
    labels = G.prop(rec, "resourceLabels")
    if labels:
        return "PASS", "labels: " + ", ".join(sorted(str(k) for k in labels))
    return "FAIL", "no resource labels"


def _default_network(rec: AssetRecord) -> Tuple[str, str]:
    net = G.prop(rec, "networkConfig", "network") or G.prop(rec, "network")
    if not net:
        return "WARN", "network not stated"
    name = str(net).rstrip("/").rsplit("/", 1)[-1]
    return ("FAIL", "cluster on the default network") if name == "default" else \
        ("PASS", f"network {name}")


def _dns_endpoint(rec: AssetRecord) -> Tuple[str, str]:
    cfg = G.prop(rec, "controlPlaneEndpointsConfig", "dnsEndpointConfig")
    if isinstance(cfg, dict) and cfg.get("allowExternalTraffic"):
        return "FAIL", "DNS-based control-plane endpoint allows external traffic"
    return "PASS", "DNS endpoint not open to external traffic"


# The collection time is per snapshot, so the exclusion check is bound at evaluate time.
_COLLECTED_AT = {"value": 0.0}


def _collected_at() -> float:
    return _COLLECTED_AT["value"]


def bind(snap) -> None:
    """Called by ``gcp_checks.evaluate`` before any check runs, so a maintenance
    exclusion is judged against the snapshot's collection time rather than today's."""
    _COLLECTED_AT["value"] = float(getattr(snap, "collected_at", 0.0) or 0.0)


CHECKS: Dict[str, tuple] = {
    "GCP-GKE-01": ("gke_clusters", _private_nodes),
    "GCP-GKE-02": ("gke_clusters", _master_access),
    "GCP-GKE-03": ("gke_clusters", _legacy_abac),
    "GCP-GKE-04": ("gke_clusters", _static_creds),
    "GCP-GKE-05": ("gke_clusters", _workload_identity),
    "GCP-GKE-06": ("gke_clusters", _node_sa),
    "GCP-GKE-07": ("gke_clusters", _shielded_nodes),
    "GCP-GKE-08": ("gke_clusters", _network_policy),
    "GCP-GKE-09": ("gke_clusters", _binauthz),
    "GCP-GKE-10": ("gke_clusters", _release_channel),
    "GCP-GKE-11": ("gke_clusters", _auto_upgrade),
    "GCP-GKE-12": ("gke_clusters", _logging_monitoring),
    "GCP-GKE-13": ("gke_clusters", _node_shielded),
    "GCP-GKE-14": ("gke_clusters", _node_image),
    "GCP-GKE-15": ("gke_clusters", _metadata_mode),
    "GCP-GKE-16": ("gke_clusters", _secrets_encryption),
    "GCP-GKE-17": ("gke_clusters", _dashboard_alpha),
    "GCP-GKE-18": ("gke_clusters", _groups_rbac),
    "GCP-GKE-19": ("gke_clusters", _intranode),
    "GCP-GKE-20": ("gke_clusters", _vpc_native),
    "GCP-GKE-21": ("gke_clusters", _master_global_access),
    "GCP-GKE-22": ("gke_clusters", _boot_disk_cmek),
    "GCP-GKE-23": ("gke_clusters", _nap_defaults),
    "GCP-GKE-24": ("gke_clusters", _security_posture),
    "GCP-GKE-25": ("gke_clusters", _vuln_scanning),
    "GCP-GKE-26": ("gke_clusters", _confidential_nodes),
    "GCP-GKE-27": ("gke_clusters", _sandbox),
    "GCP-GKE-28": ("gke_clusters", _make_maintenance_exclusion(_collected_at)),
    "GCP-GKE-29": ("gke_clusters", _kubelet_ro_port),
    "GCP-GKE-30": ("gke_clusters", _workload_logging),
    "GCP-GKE-31": ("gke_clusters", _labels),
    "GCP-GKE-32": ("gke_clusters", _default_network),
    "GCP-GKE-33": ("gke_clusters", _dns_endpoint),
}
PROJECT_CHECKS: Dict[str, tuple] = {}


def register():
    return DEFS, CHECKS, PROJECT_CHECKS
