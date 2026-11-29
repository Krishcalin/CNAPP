"""cnapp_pathproof_clouds — the per-hop proof rules for Azure, Google Cloud, Oracle and
Kubernetes paths.

``engine/cnapp_pathproof`` proves an AWS path hop by hop from the stored graph and a table
of rules. Its machinery is provider-neutral: the strength of a hop comes from the edge's
own properties, a hop with no rule shows its facts and is NOT counted as firm, and a
command that needs an id the graph does not hold is left out. This module is the rule
table for the other clouds, in the same shape, so ``cnapp_pathproof.prove_paths`` runs
over their graphs too.

Each rule returns (claim, reads, verify commands, limits):

  claim    words built from the edge's OWN properties (``via``, ``ports``, ``capability``,
           ``roles``, ``statement``): nothing here asserts more than the scan recorded;
  reads    what the collector read to draw the edge, named as the collector's own read
           table names it (``gcp_inventory.ACTIONS``, ``oracle_inventory.READS``);
  verify   read-only CLI commands, each checked against the vendor's command reference,
           with the ids filled in from the node ids; one that needs an id the graph does not
           hold is not emitted;
  limits   what the evidence does not establish.

Pure: no I/O, no SDK, no clock.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence, Tuple

from engine import cnapp_pathproof as PP

# ── reads, as the collectors name them ──────────────────────────────────────────────
_CAI_RESOURCE = "cloudasset.assets.listResource"        # gcp_inventory.ACTIONS["RESOURCE"]
_CAI_IAM = "cloudasset.assets.listIamPolicy"            # gcp_inventory.ACTIONS["IAM_POLICY"]
_GCP_DENY = "iam.denypolicies.list, iam.denypolicies.get (IAM deny policies)"
_ARM_RESOURCES = "Azure Resource Manager: the resource's own record"
_ARM_ROLES = "Azure Resource Manager: role assignments and role definitions"
_ARM_DENY = "Azure Resource Manager: deny assignments"
_K8S_RBAC = ("the cluster's own API: Roles, ClusterRoles, RoleBindings and ClusterRoleBindings "
             "(rbac.authorization.k8s.io/v1, list)")

#: Google Cloud node kind -> the asset type the collector lists it as.
_GCP_ASSET = {
    "GcsBucket": "storage.googleapis.com/Bucket",
    "BigQueryDataset": "bigquery.googleapis.com/Dataset",
    "CloudSqlInstance": "sqladmin.googleapis.com/Instance",
    "GcpSecret": "secretmanager.googleapis.com/Secret",
    "GceInstance": "compute.googleapis.com/Instance",
    "CloudRunService": "run.googleapis.com/Service",
    "CloudFunction": "cloudfunctions.googleapis.com/Function",
    "GkeCluster": "container.googleapis.com/Cluster",
    "GcpServiceAccount": "iam.googleapis.com/ServiceAccount",
}


def _cmd(command: str, operation: str) -> dict:
    """A verify entry in ``cnapp_pathproof``'s shape. Every command here names its own
    location (a zone, a region, a project) or needs none."""
    return {"operation": operation, "members": [], "command": command, "region_unstated": False}


def _text(v: Any) -> str:
    if isinstance(v, (list, tuple)):
        return ", ".join(str(x) for x in v)
    return str(v or "")


def _name(c: PP._Ctx, which: str = "dst") -> str:
    node = c.dst_node if which == "dst" else c.src_node
    nid = c.dst if which == "dst" else c.src
    return str((node or {}).get("name") or PP._last(nid) or nid)


# ── Google Cloud node ids (Cloud Asset Inventory names) ─────────────────────────────
_GCP_ID = re.compile(r"^//[a-z0-9.-]+\.googleapis\.com/(?P<path>.+)$")


def _gcp_parts(node_id: str) -> Dict[str, str]:
    """``projects/P/zones/Z/instances/N`` -> {projects: P, zones: Z, instances: N}."""
    m = _GCP_ID.match(node_id or "")
    if not m:
        return {}
    segs = m.group("path").split("/")
    return {segs[i]: segs[i + 1] for i in range(0, len(segs) - 1, 2)}


def _gcp_describe(node_id: str, kind: Optional[str]) -> Optional[dict]:
    """The describe command of a Google Cloud workload or store, or None."""
    p = _gcp_parts(node_id)
    if kind == "GcsBucket" and node_id.startswith("//storage.googleapis.com/"):
        return _cmd(f"gcloud storage buckets get-iam-policy gs://{PP._last(node_id)}",
                    "storage.buckets.getIamPolicy")
    if kind == "GceInstance" and {"projects", "zones", "instances"} <= set(p):
        return _cmd(f"gcloud compute instances describe {p['instances']} --zone={p['zones']} "
                    f"--project={p['projects']}", "compute.instances.get")
    if kind == "CloudSqlInstance" and {"projects", "instances"} <= set(p):
        return _cmd(f"gcloud sql instances describe {p['instances']} --project={p['projects']}",
                    "sql.instances.get")
    if kind == "CloudRunService" and {"projects", "locations", "services"} <= set(p):
        return _cmd(f"gcloud run services describe {p['services']} --region={p['locations']} "
                    f"--project={p['projects']}", "run.services.get")
    if kind == "CloudFunction" and {"projects", "locations", "functions"} <= set(p):
        return _cmd(f"gcloud functions describe {p['functions']} --region={p['locations']} "
                    f"--project={p['projects']}", "cloudfunctions.functions.get")
    if kind == "GkeCluster" and {"projects", "locations", "clusters"} <= set(p):
        return _cmd(f"gcloud container clusters describe {p['clusters']} "
                    f"--location={p['locations']} --project={p['projects']}",
                    "container.clusters.get")
    if kind == "GcpSecret" and {"projects", "secrets"} <= set(p):
        return _cmd(f"gcloud secrets get-iam-policy {p['secrets']} --project={p['projects']}",
                    "secretmanager.secrets.getIamPolicy")
    return None


def _sa_email(node_id: str) -> str:
    return node_id.split("ow:gcp:sa:", 1)[1] if node_id.startswith("ow:gcp:sa:") else ""


def _gcp_reads(kind: Optional[str]) -> List[str]:
    asset = _GCP_ASSET.get(kind or "")
    return [f"{_CAI_RESOURCE} ({asset})"] if asset else []


def _gcp_exposed(c: PP._Ctx):
    kind = (c.dst_node or {}).get("kind")
    how = _text(c.prop("via")) or (f"ports {_text(c.prop('ports'))}" if c.prop("ports") else "")
    claim = (f"The internet reaches {_name(c)}"
             + (f": {how}." if how else ", as the scan recorded it."))
    reads = _gcp_reads(kind)
    if kind == "GceInstance":
        reads.append(f"{_CAI_RESOURCE} (compute.googleapis.com/Firewall)")
    if kind in ("GcsBucket", "BigQueryDataset"):
        reads.append(f"{_CAI_IAM} ({_GCP_ASSET[kind]})")
    limits = []
    if c.prop("perimeter"):
        limits.append(f"The store is inside VPC Service Controls perimeter {c.prop('perimeter')}; "
                      f"the scan judged its ingress rules: {_text(c.prop('ingress')) or 'not stated'}.")
    return claim, reads, [_gcp_describe(c.dst, kind)], limits


def _gcp_runs_as(c: PP._Ctx):
    kind = (c.src_node or {}).get("kind")
    email = _sa_email(c.dst)
    claim = (f"{_name(c, 'src')} runs as service account {email or c.dst}"
             + (f" ({_text(c.prop('via'))})." if c.prop("via") else "."))
    limits = []
    if c.prop("scopes_ceiling"):
        limits.append("The instance's access scopes do not include cloud-platform, so they may "
                      "narrow what the account's roles allow from it.")
    return claim, _gcp_reads(kind), [_gcp_describe(c.src, kind)], limits


def _gcp_grant(c: PP._Ctx):
    """CAN_ASSUME, CAN_PRIVESC_TO and CAN_READ_DATA out of a Google identity: a role
    binding that grants the capability, read from the IAM policies of the hierarchy and of
    the resources (gcp_graph caps_of)."""
    who = _sa_email(c.src) or ("anyone (allUsers or allAuthenticatedUsers)" if c.src == "ow:gcp:anyone"
                               else _name(c, "src"))
    cap = _text(c.prop("capability")) or c.kind
    claim = f"{who} holds a role that grants {cap} on {_name(c)}."
    reads = [f"{_CAI_IAM} (the organization, folders, projects and resources)"]
    unread = c.prop("unreadable") or []
    if "deny-policies" not in unread:
        reads.append(_GCP_DENY)
    dst_kind = (c.dst_node or {}).get("kind")
    verify = []
    if dst_kind == "GcpServiceAccount" and _sa_email(c.dst):
        verify.append(_cmd(f"gcloud iam service-accounts get-iam-policy {_sa_email(c.dst)}",
                           "iam.serviceAccounts.getIamPolicy"))
    elif dst_kind in ("GcsBucket", "GcpSecret"):
        verify.append(_gcp_describe(c.dst, dst_kind))
    project = _gcp_parts(c.dst).get("projects") or str((c.dst_node or {}).get("project") or "")
    if project and not project.isdigit():
        verify.append(_cmd(f"gcloud projects get-iam-policy {project}",
                           "resourcemanager.projects.getIamPolicy"))
    limits = ["A role granted on a folder or the organization is not re-read by these "
              "commands."]
    return claim, reads, verify, limits


def _gcp_federation(c: PP._Ctx):
    """A workload identity provider whose pool may impersonate a service account
    (gcp_graph: the account's IAM policy binds the pool, or a principal of it)."""
    email = _sa_email(c.dst)
    claim = (f"Identities federated through {_name(c, 'src')} can act as service account "
             f"{email or c.dst} ({_text(c.prop('capability')) or 'workload identity federation'}).")
    reads = [f"{_CAI_RESOURCE} (iam.googleapis.com/WorkloadIdentityPoolProvider)",
             f"{_CAI_IAM} (iam.googleapis.com/ServiceAccount)"]
    verify = [_cmd(f"gcloud iam service-accounts get-iam-policy {email}",
                   "iam.serviceAccounts.getIamPolicy")] if email else []
    limits = []
    if c.prop("narrowed_by"):
        limits.append(f"The binding is narrowed to {_text(c.prop('narrowed_by'))}; who meets "
                      f"that is not established.")
    return claim, reads, verify, limits


def _gcp_vuln(c: PP._Ctx):
    pkg = _text(c.prop("package"))
    ver = _text(c.prop("installed_version"))
    claim = (f"{_name(c, 'src')} runs {pkg or 'a package'} {ver}".rstrip()
             + f", which {c.prop('cve') or c.dst} affects.")
    source = _text(c.prop("scan_source"))
    return claim, ["cloudasset.assets.listOSInventories (VM Manager OS inventory)"], [], [
        "The package and version are VM Manager's inventory of the instance"
        + (f"; the match is recorded as coming from {source}" if source else "")
        + ". Nothing on the instance was probed."]


# ── Azure node ids (ARM resource ids, lowercased) ───────────────────────────────────
def _azure_principal(node_id: str) -> str:
    return node_id.split("ow:azure:principal:", 1)[1] if node_id.startswith("ow:azure:principal:") else ""


def _az_show(node_id: str, kind: Optional[str]) -> Optional[dict]:
    if not node_id.startswith("/subscriptions/"):
        return None
    if kind == "AzureNetworkInterface":
        return _cmd(f"az network nic show --ids {node_id}", "Microsoft.Network/networkInterfaces/read")
    if kind == "AzureVM":
        return _cmd(f"az vm show --ids {node_id}", "Microsoft.Compute/virtualMachines/read")
    if kind == "AzureStorageAccount":
        return _cmd(f"az storage account show --ids {node_id}", "Microsoft.Storage/storageAccounts/read")
    return None


def _az_role_list(principal: str) -> Optional[dict]:
    if not principal:
        return None
    return _cmd(f"az role assignment list --assignee {principal} --all --include-inherited",
                "Microsoft.Authorization/roleAssignments/read")


_AZ_FRONT = re.compile(r"^/subscriptions/[^/]+/resourcegroups/[^/]+/providers/microsoft\.network/"
                       r"(loadbalancers|applicationgateways)/[^/]+$")


def _az_front_show(node_id: str) -> Optional[dict]:
    m = _AZ_FRONT.match(node_id or "")
    if not m:
        return None
    if m.group(1) == "loadbalancers":
        return _cmd(f"az network lb show --ids {node_id}", "Microsoft.Network/loadBalancers/read")
    return _cmd(f"az network application-gateway show --ids {node_id}",
                "Microsoft.Network/applicationGateways/read")


def _azure_dir(name: str) -> str:
    from engine import azure_directory as AD
    return f"Microsoft Graph: {name} ({AD.READ_PERMISSIONS.get(name, 'directory read')})"


def _azure_front(c: PP._Ctx):
    kind = (c.dst_node or {}).get("kind")
    what = {"AzureLoadBalancer": "load balancer",
            "AzureApplicationGateway": "application gateway"}.get(kind or "", "front")
    return (f"The internet reaches public {what} {_name(c)}.", [_ARM_RESOURCES],
            [_az_front_show(c.dst)], [])


def _azure_targets(c: PP._Ctx):
    ports = _text(c.prop("ports"))
    return (f"{_name(c, 'src')} forwards to network interface {_name(c)}"
            + (f" on {ports}." if ports else "."), [_ARM_RESOURCES],
            [_az_front_show(c.src), _az_show(c.dst, "AzureNetworkInterface")], [])


def _azure_public_container(c: PP._Ctx):
    account = str((c.dst_node or {}).get("account") or "")
    level = _text(c.prop("access_level"))
    claim = (f"Blob container {_name(c)}" + (f" in storage account {account}" if account else "")
             + " allows anonymous reads" + (f" ({level})." if level else "."))
    acct_id = str((c.dst_node or {}).get("account_id") or "").lower()
    return claim, [_ARM_RESOURCES], [_az_show(acct_id, "AzureStorageAccount")], [
        "The command shows the storage account, including whether it allows public blob "
        "access; the container's own access level is what the scan read."]


def _azure_directory_hop(c: PP._Ctx):
    """Entra ID: a directory role or a Graph permission that leads to administrator, an
    owner of a service principal, or a member of a group (azure_graph's directory edges)."""
    who = _name(c, "src")
    cap = _text(c.prop("capability"))
    if c.kind == "CAN_ASSUME":
        return (f"{who} is a member of group {_name(c)}.", [_azure_dir("group_members")], [], [])
    if cap == "owner":
        return (f"{who} owns {_name(c)} ({_text(c.prop('owns')) or 'the object'}), so it can "
                f"add credentials to it and act as it.", [_azure_dir("owners")], [], [])
    via = _text(c.prop("via"))
    reads = [_azure_dir("role_assignments")]
    if cap == "graph" or c.prop("permission") or c.prop("graph_permission"):
        reads.append(_azure_dir("service_principals"))
    return (f"{who} reaches administrator" + (f": {via}." if via else "."), reads, [], [
        "Directory roles and Graph app permissions are read through Microsoft Graph; no "
        "Azure CLI command is given for them here."])


def _azure_exposed(c: PP._Ctx):
    ports = _text(c.prop("ports"))
    claim = (f"The internet reaches network interface {_name(c)} directly"
             + (f" on {ports}" if ports else "")
             + ": the scan read its public IP and the network security rules that apply to it.")
    return claim, [_ARM_RESOURCES], [_az_show(c.dst, "AzureNetworkInterface")], []


def _azure_attached(c: PP._Ctx):
    return (f"Network interface {_name(c, 'src')} is attached to VM {_name(c)}.",
            [_ARM_RESOURCES], [_az_show(c.dst, "AzureVM")], [])


def _azure_runs_as(c: PP._Ctx):
    claim = (f"{_name(c, 'src')} runs as managed identity {_azure_principal(c.dst) or c.dst}"
             + (f" ({_text(c.prop('via'))})." if c.prop("via") else "."))
    return claim, [_ARM_RESOURCES], [_az_show(c.src, (c.src_node or {}).get("kind"))], []


def _azure_grant(c: PP._Ctx):
    principal = _azure_principal(c.src)
    what = _text(c.prop("capability")) or (f"role(s) {_text(c.prop('roles'))}" if c.prop("roles")
                                            else c.kind)
    claim = f"Identity {principal or c.src} holds {what}, reaching {_name(c)}."
    reads = [_ARM_ROLES]
    if "deny-assignments" not in (c.prop("unreadable") or []):
        reads.append(_ARM_DENY)
    return claim, reads, [_az_role_list(principal)], [
        "The command lists the identity's role assignments; whether a role grants the "
        "capability is read from its definition (az role definition list)."]


# ── Oracle node ids (OCIDs) ─────────────────────────────────────────────────────────
def _oci(read: str) -> str:
    from engine import oracle_inventory as OI
    r = OI.READS[read]
    return f"{r.operation} ({r.permission})"


def _oracle_exposed(c: PP._Ctx):
    ports = _text(c.prop("ports"))
    ip = _text(c.prop("public_ip"))
    claim = (f"VNIC {c.dst} has public IP {ip or '(not recorded)'}, and its subnet's security "
             f"lists admit the internet" + (f": {ports}." if ports else "."))
    reads = [_oci(r) for r in ("vnics", "subnets", "security_lists", "route_tables",
                                "internet_gateways")]
    verify = [_cmd(f"oci network vnic get --vnic-id {c.dst}", "GetVnic")] \
        if c.dst.startswith("ocid1.vnic.") else []
    limits = []
    if c.prop("condition"):
        limits.append(f"Route: {_text(c.prop('condition'))}.")
    return claim, reads, verify, limits


def _oracle_attached(c: PP._Ctx):
    verify = [_cmd(f"oci compute instance get --instance-id {c.dst}", "GetInstance")] \
        if c.dst.startswith("ocid1.instance.") else []
    return (f"VNIC {c.src} is attached to instance {c.dst}.",
            [_oci("vnic_attachments")], verify, [])


def _oracle_dynamic_group(c: PP._Ctx):
    verify = [_cmd(f"oci iam dynamic-group get --dynamic-group-id {c.dst}", "GetDynamicGroup")] \
        if c.dst.startswith("ocid1.dynamicgroup.") else []
    return (f"Instance {c.src} matches the rule of dynamic group {c.dst}.",
            [_oci("dynamic_groups"), _oci("instances")], verify,
            ["The command shows the group's matching rule; the instance's own compartment and "
             "tags are what the rule is matched against."])


def _oracle_member(c: PP._Ctx):
    verify = [_cmd(f"oci iam group list-users --group-id {c.dst} --all",
                   "ListUserGroupMemberships")] if c.dst.startswith("ocid1.group.") else []
    return (f"User {c.src} is a member of group {c.dst}.", [_oci("group_memberships")], verify, [])


def _oracle_policy(c: PP._Ctx):
    # the tenancy's administrator node ends at the tenancy OCID; a compartment's adds
    # ":<compartment OCID>" (oracle_graph.compartment_admin_id)
    tail = c.dst.split("oracle.tenancy.", 1)[1] if "oracle.tenancy." in c.dst else ""
    tenancy, _, compartment = tail.partition(":")
    stmt = _text(c.prop("statement"))
    policy = _text(c.prop("policy"))
    claim = (f"Policy {policy or '(unnamed)'} says: {stmt}." if stmt
             else f"A policy grants {_text(c.prop('grant'))}.")
    verify = [_cmd(f"oci iam policy list --compartment-id {tenancy} --all", "ListPolicies")] \
        if tenancy.startswith("ocid1.tenancy.") else []
    limits = ["The command lists the policies attached to the root compartment. A policy "
              "attached to a compartment under it is listed with that compartment's id, "
              "which the edge does not record."] if compartment else []
    return claim, [_oci("policies")], verify, limits


def _oracle_adds_member(c: PP._Ctx):
    """A holder that may change the members of a group (oracle_graph: ``adds_member``).
    No command is given: the statements are in the root compartment's policies, and the
    edge records neither the tenancy nor which policy holds which statement."""
    stmt = _text(c.prop("statement"))
    policy = _text(c.prop("policy"))
    claim = (f"{c.src} may change the members of group {c.dst}: policy "
             f"{policy or '(unnamed)'} says: {stmt}." if stmt
             else f"{c.src} may change the members of group {c.dst} "
                  f"({_text(c.prop('grant')) or 'grant not recorded'}).")
    return claim, [_oci("policies"), _oci("groups")], [], [
        "Adding a user to a group needs a grant on both groups and users; the statements "
        "above are the ones the scan read for each."]


# ── Kubernetes node ids (k8s:<cluster>:<namespace>:<Kind>:<name>) ───────────────────
def _k8s_admin(c: PP._Ctx):
    who = c.src.split(":", 2)[-1] if c.src.startswith("k8s:") else c.src
    via = _text(c.prop("via"))
    claim = (f"{who} reaches cluster-admin" + (f" through {via}." if via else "."))
    verify = [_cmd("kubectl get clusterrolebindings -o yaml", "list clusterrolebindings"),
              _cmd("kubectl get rolebindings --all-namespaces -o yaml", "list rolebindings")]
    limits = ["Run the commands against the cluster this scope names, with your own "
              "kubeconfig context."]
    if c.prop("condition"):
        limits.append(f"One step remains: {_text(c.prop('condition'))}.")
    return claim, [_K8S_RBAC], verify, limits


def _k8s_parts(node_id: str) -> Tuple[str, str, str]:
    """(namespace, kind, name) of ``k8s:<cluster>:<namespace>:<Kind>:<name>``; ``_`` is
    no namespace."""
    parts = node_id.split(":", 4) if node_id.startswith("k8s:") else []
    if len(parts) != 5:
        return "", "", ""
    return ("" if parts[2] == "_" else parts[2]), parts[3], parts[4]


def _k8s_exposed(c: PP._Ctx):
    ns, _kind, name = _k8s_parts(c.dst)
    via = _text(c.prop("via"))
    claim = f"The internet reaches pod {ns}/{name}" + (f" through {via}." if via else ".")
    verify = [_cmd(f"kubectl get services -n {ns} -o yaml", "list services"),
              _cmd(f"kubectl get ingresses -n {ns} -o yaml", "list ingresses")] if ns else []
    limits = ["Run the commands against the cluster this scope names, with your own "
              "kubeconfig context."]
    if c.prop("why"):
        limits.append(f"{_text(c.prop('why'))}.")
    return claim, ["the cluster's own API: Services and Ingresses (core/v1, "
                   "networking.k8s.io/v1, list)"], verify, limits


def _k8s_pod_identity(c: PP._Ctx):
    ns, _kind, name = _k8s_parts(c.src)
    _n2, _k2, sa = _k8s_parts(c.dst)
    claim = f"Pod {ns}/{name} runs as service account {ns}/{sa}"
    claim += " and mounts its API token." if c.prop("api_token") else "."
    verify = [_cmd(f"kubectl get pod {name} -n {ns} -o yaml", "get pod")] if ns and name else []
    return claim, ["the cluster's own API: Pods and ServiceAccounts (core/v1, list)"], verify, []


def _k8s_image_vuln(c: PP._Ctx):
    claim = (f"Image {_name(c, 'src')} carries {c.dst}"
             + (f" ({_text(c.prop('severity'))})" if c.prop("severity") else "")
             + (", which is known to be exploited." if c.prop("kev") else "."))
    sources = _text((c.src_node or {}).get("sources"))
    return claim, ["the in-cluster runner's image report and the registry scans"
                   + (f" ({sources})" if sources else "")], [], [
        "The image is matched to the pod by its digest; nothing in the running container "
        "was probed."]


def _kind(*kinds: str):
    return lambda node: bool(node) and node.get("kind") in kinds


def _src(*kinds):
    k = _kind(*kinds)
    return lambda c: k(c.src_node)


def _dst(*kinds):
    k = _kind(*kinds)
    return lambda c: k(c.dst_node)


_GCP_WORKLOADS = ("GceInstance", "CloudRunService", "CloudFunction", "GkeCluster",
                  "VertexAiEndpoint", "VertexWorkbenchInstance", "VertexAgentEngine")

#: Google Cloud identities that hold roles: an account, the public, a workload identity
#: pool member bound directly, a workforce pool group, a user.
_GCP_HOLDERS = ("GcpServiceAccount", "GcpAnyUser", "GcpFederatedPrincipal", "GcpWorkforceGroup",
                "GcpUser")

#: provider -> the rule table, in ``cnapp_pathproof.RULES``' shape. First match wins.
RULES_BY_PROVIDER: Dict[str, List[Tuple[Tuple[str, Optional[str]], Any, Any]]] = {
    "gcp": [
        (("EXPOSED_TO", None), lambda c: True, _gcp_exposed),
        (("HAS_ROLE", None), _src(*_GCP_WORKLOADS), _gcp_runs_as),
        (("CAN_ASSUME", None), _src(*_GCP_HOLDERS), _gcp_grant),
        (("CAN_PRIVESC_TO", None), _src(*_GCP_HOLDERS), _gcp_grant),
        (("CAN_READ_DATA", None), _src(*_GCP_HOLDERS), _gcp_grant),
        (("CAN_ASSUME", None), _src("GcpWorkloadIdentityProvider"), _gcp_federation),
        (("HAS_VULN", None), _dst("Vulnerability"), _gcp_vuln),
    ],
    "azure": [
        (("EXPOSED_TO", None), _dst("AzureNetworkInterface"), _azure_exposed),
        (("ATTACHED_TO", None), _dst("AzureVM"), _azure_attached),
        (("HAS_ROLE", None), _dst("AzureManagedIdentity"), _azure_runs_as),
        (("EXPOSED_TO", None), _dst("AzureLoadBalancer", "AzureApplicationGateway"), _azure_front),
        (("EXPOSED_TO", None), _dst("AzureBlobContainer"), _azure_public_container),
        (("TARGETS", None), _dst("AzureNetworkInterface"), _azure_targets),
        (("CAN_ASSUME", "group-membership"), lambda c: True, _azure_directory_hop),
        (("CAN_PRIVESC_TO", None),
         lambda c: str(c.prop("capability") or "") in ("owner", "graph", "directory-role"),
         _azure_directory_hop),
        (("CAN_PRIVESC_TO", None), _src("EntraGroup", "EntraUser"), _azure_directory_hop),
        (("CAN_PRIVESC_TO", None), _src("AzureManagedIdentity", "EntraServicePrincipal"),
         _azure_grant),
        (("CAN_READ_DATA", None), _src("AzureManagedIdentity", "EntraServicePrincipal"),
         _azure_grant),
    ],
    "oracle": [
        (("EXPOSED_TO", None), _dst("OracleVnic"), _oracle_exposed),
        (("ATTACHED_TO", None), _dst("OracleInstance"), _oracle_attached),
        (("HAS_ROLE", None), _dst("OracleDynamicGroup"), _oracle_dynamic_group),
        (("HAS_ROLE", None), _dst("OracleGroup"), _oracle_member),
        (("CAN_PRIVESC_TO", None), _dst("AdminCapability"), _oracle_policy),
        (("CAN_PRIVESC_TO", None), _dst("OracleGroup"), _oracle_adds_member),
    ],
    "kubernetes": [
        (("CAN_PRIVESC_TO", None), _dst("KubeAdminCapability"), _k8s_admin),
        (("EXPOSED_TO", None), _dst("KubePod"), _k8s_exposed),
        (("HAS_ROLE", None), _src("KubePod"), _k8s_pod_identity),
        (("HAS_VULN", None), _src("KubeImage"), _k8s_image_vuln),
    ],
}


def prove_scope_paths(provider: str, paths: Sequence[dict], graph: Optional[dict]) -> List[dict]:
    """The proof of every stored path of a non-AWS scope. A provider with no table proves
    nothing as firm: every hop shows its facts and says no rule is written."""
    return PP.prove_paths(paths, graph, rules=RULES_BY_PROVIDER.get(provider, []))
