"""The GCP access graph and the toxic paths (docs/MULTICLOUD_ROADMAP.md §6.2, Phase 2).

Built the way the Azure one was (engine/azure_graph.py), on the three shared engines:
exposure on ``cnapp_exposure`` (every gate must be open; an unreadable gate is undetermined,
never closed-as-clean), access on ``cnapp_access`` (only a provable denial drops an edge, a
condition downgrades it, an unreadable layer never drops), paths on ``cnapp_correlate`` with
the GCP vocabulary from ``cnapp_kinds``. It extends the vulnerability graph of
``gcp_checks_vuln`` (``GceInstance`` + ``HAS_VULN``), so a CVE on an exposed instance scores
the path exactly as an Inspector finding scores an AWS one.

What is drawn
-------------
* ``internet -EXPOSED_TO->`` a Compute Engine instance whose external address is admitted by
  the firewall, judged per interface and per address family (the rules of THAT interface's
  network, matched by project and name, from ranges of THAT family): hierarchical policies
  org -> folder first, then the network's policies and the VPC rules in the network's
  ``networkFirewallPolicyEnforcementOrder`` (VPC rules first unless it says
  BEFORE_CLASSIC_FIREWALL); lowest priority number first, deny winning a tie, implied deny
  at the end. A rule targeting secure tags, or an order whose network record is not in
  hand, leaves the ports it decides undetermined, never assumed. A Cloud Run service
  or Cloud Function with a public invoker and open ingress, a GKE cluster whose control
  plane is public with no authorized networks, a public bucket or BigQuery dataset, a Cloud
  SQL instance with a public address and an internet-covering authorized network. A bucket
  whose public access prevention is ``inherited`` takes it from the organization policy
  on its project or nearest ancestor, judged as GCP-ORG-06 judges it: enforced, the public
  grant is void and nothing is drawn; not established, the edge is conditioned and the row
  a WARN.
* a workload ``-HAS_ROLE->`` its service account (conditioned when the instance's access
  scopes leave out cloud-platform: the scopes are a ceiling, never a drop; always conditioned
  from a GKE cluster, because reaching a node's identity needs a workload compromise first).
* a service account ``-CAN_PRIVESC_TO->`` a project's admin terminal when a role it holds at
  the project or an ancestor can rewrite the project's IAM (owner, the IAM-admin roles, a
  custom role with ``resourcemanager.*.setIamPolicy``; ``iam.roles.update`` and
  ``orgpolicy.policy.set`` conditioned), ``-CAN_ASSUME->`` another service account it can
  impersonate (token creator, key creation unless the key-creation constraint is enforced,
  act-as paired with a deploy permission, the Cloud Build and Deployment Manager defaults,
  both derived from the project number because a Google-managed agent is never in the
  account listing), and ``-CAN_READ_DATA->`` a classified store (buckets, datasets, secrets,
  Cloud SQL) it can read, through an IAM binding, a dataset's own ``access[]`` entry or a
  bucket's ACL (read as the legacy role it equals; nothing under uniform bucket-level
  access). An account's IAM record may name it by email or by unique id; an id joins through
  the listing's ``uniqueId``, and one nothing listed carries is undetermined, never a phantom
  account that reaches nothing. Capabilities come from ``includedPermissions`` for custom
  roles and from a vendored table for the predefined roles; a predefined role the table does
  not know is UNDETERMINED and the path through it is a WARN, never a PASS and never an
  invented FAIL.
* a workload identity federation provider that admits any token from a shared public
  issuer (no ``attributeCondition``) is an entry of its own, ``-CAN_ASSUME->`` the service
  accounts whose IAM binds its pool.
* a workload identity pool's principals bound DIRECTLY (Google's "direct resource access"
  federation: ``principalSet://.../workloadIdentityPools/POOL/*``, ``.../attribute.A/V``,
  ``.../group/G``, ``principal://.../subject/S`` holding a role on the hierarchy, a bucket or
  a secret, with no service account between) are an identity of their own
  (``GcpFederatedPrincipal``), one node per member as the policy names it. Its holdings feed
  the same capability edges a service account's do; each provider of the pool
  ``-CAN_ASSUME->`` it, unconditioned only when the provider admits anyone AND the member is
  the whole pool (an attribute, group or subject narrowing is a condition nobody can prove
  holds, so it downgrades and never drops). A member whose pool has no provider in the
  snapshot is drawn with its holdings and no way in; no provider is invented. Workforce
  pools (people, not workloads) are not drawn: human principals have no internet entry here.
* ``allUsers`` / ``allAuthenticatedUsers`` holding a role on the hierarchy is an entry of its
  own (``GcpAnyUser``), reached from the internet.

Classification is the shared label vocabulary (``aws_deepplane.is_crown_jewel_by_tags``),
read off the store's labels. IAM deny policies (engine/gcp_reads, at every project and
every folder and organization above it) decide the deny layer of each edge an IAM binding
makes (``deny_outcome``); the layer is UNREADABLE where they were not read, or for an edge
no binding names a member for, and the path message says when they were not read.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

import ipaddress
import json
import re
from fnmatch import fnmatchcase
from dataclasses import dataclass, field
from typing import Callable, Dict, FrozenSet, Iterable, List, Mapping, Optional, Sequence, Set, Tuple

from engine import aws_checkdef as D
from engine import gcp_role_permissions as RP
from engine import aws_deepplane
from engine import cnapp_access as A
from engine import cnapp_correlate as C
from engine import cnapp_estate
from engine import cnapp_exposure as X
from engine import gcp_common as G
from engine import gcp_checks_governance as GOV
from engine import gcp_checks_org as ORG
from engine.aws_graph import SecurityGraph
from engine.gcp_inventory import FAMILIES, AssetRecord, Snapshot

SECTION = "GCP-PATHS"
VOCAB = C.vocabulary(("gcp",))

# ── node kinds (engine/cnapp_kinds) ──────────────────────────────────────────────────
K_INSTANCE = "GceInstance"
K_SA = "GcpServiceAccount"
K_WIF = "GcpWorkloadIdentityProvider"
K_FEDERATED = "GcpFederatedPrincipal"
K_WORKFORCE = "GcpWorkforceGroup"
#: A Google account (a Workspace or Cloud Identity user) that holds a role.
K_USER = "GcpUser"
K_ANYONE = "GcpAnyUser"
K_BUCKET = "GcsBucket"
K_DATASET = "BigQueryDataset"
K_SQL = "CloudSqlInstance"
K_SECRET = "GcpSecret"
K_RUN = "CloudRunService"
K_FUNCTION = "CloudFunction"
K_GKE = "GkeCluster"
# AI resources whose service account the graph follows (AI-SPM, GCP-AI-21/22). No ingress
# is drawn to them, so they start no internet path and are not workloads of the path rows.
K_VERTEX_ENDPOINT = "VertexAiEndpoint"
K_WORKBENCH = "VertexWorkbenchInstance"
#: A Vertex AI Agent Engine agent (aiplatform ReasoningEngine): its code runs as
#: ``spec.serviceAccount``, so GCP-AI-21/22 judge it as they judge an endpoint.
K_AGENT_ENGINE = "VertexAgentEngine"
#: A Dialogflow CX agent: an asset only; no identity is claimed for it.
K_DIALOGFLOW_AGENT = "DialogflowAgent"
#: An Agent Engine agent's own identity (identityType AGENT_IDENTITY). Google: grant it a
#: role as ``principal://EFFECTIVE_IDENTITY``, or every agent of a trust domain as
#: ``principalSet://<trust domain>/*``; EFFECTIVE_IDENTITY is the spec's effectiveIdentity
#: (agents.global.org-ORG.system.id.goog/resources/aiplatform/projects/N/locations/L/
#: reasoningEngines/ID).
K_AGENT_IDENTITY = "GcpAgentIdentity"
_AI_KINDS = (K_VERTEX_ENDPOINT, K_WORKBENCH, K_AGENT_ENGINE)
_AI_WHAT = {K_VERTEX_ENDPOINT: "Vertex AI endpoint", K_WORKBENCH: "Workbench instance",
            K_AGENT_ENGINE: "Agent Engine agent"}
_WORKLOAD_KINDS = (K_INSTANCE, K_RUN, K_FUNCTION, K_GKE)
_STORE_KINDS = (K_BUCKET, K_DATASET, K_SQL, K_SECRET)

INTERNET = "internet"


def sa_node(email: str) -> str:
    return f"ow:gcp:sa:{str(email or '').lower()}"


def admin_node(project: str) -> str:
    return f"ow:gcp:admin:gcp.project.{project}"


ANYONE = "ow:gcp:anyone"


def user_node(email: str) -> str:
    return f"ow:gcp:user:{str(email or '').strip().lower()}"


def federated_node(member: str) -> str:
    """The node of a workload identity pool member, keyed by the member exactly as the IAM
    policy names it (``principalSet://iam.googleapis.com/projects/N/.../POOL/*``)."""
    return f"ow:gcp:federated:{str(member or '').strip()}"


_POOL_MEMBER = re.compile(
    r"^(principalSet|principal)://iam\.googleapis\.com/"
    r"(projects/[^/]+/locations/[^/]+/workloadIdentityPools/[^/]+)/(.+)$")


_WORKFORCE_GROUP = re.compile(
    r"^principalSet://iam\.googleapis\.com/"
    r"(locations/[^/]+/workforcePools/[^/]+)/group/(.+)$")


def parse_workforce_group(member: str) -> Optional[Tuple[str, str]]:
    """``(pool, group id)`` of a workforce identity pool GROUP member, or None. Google
    documents the form as ``principalSet://iam.googleapis.com/locations/global/
    workforcePools/POOL_ID/group/GROUP_ID``, where the group id is whatever the provider's
    mapping puts in ``google.groups``: an object id by Entra's default, but an e-mail
    address or a display name if the customer mapped one (roadmap §13). The id is carried
    as written and compared, never interpreted. A whole pool (``/*``), an attribute set
    and a single subject are people too, but name no group another cloud could share, so
    they are not matched here."""
    m = _WORKFORCE_GROUP.match(str(member or "").strip())
    return (m.group(1), m.group(2)) if m else None


def workforce_node(member: str) -> str:
    return f"ow:gcp:workforce:{str(member or '').strip()}"


def parse_pool_member(member: str) -> Optional[Tuple[str, str]]:
    """``(pool, narrowing)`` of a workload identity pool member, or None for any other member.
    ``narrowing`` is ``*`` for the whole pool, else what narrows it (``attribute.A/V``,
    ``group/G``, ``subject/S``). Workforce pools (``locations/global/workforcePools/...``)
    are people, not workloads, and are not matched."""
    m = _POOL_MEMBER.match(str(member or "").strip())
    if not m:
        return None
    kind, pool, rest = m.group(1), m.group(2), m.group(3)
    if kind == "principal" and not rest.startswith("subject/"):
        return None
    if kind == "principalSet" and rest != "*" and not rest.startswith(("attribute.", "group/")):
        return None
    return pool, rest


#: The pool every GKE cluster of a project shares (``PROJECT_ID.svc.id.goog``). Google
#: manages it: it has no provider record, and a member of it is a Kubernetes
#: ServiceAccount of a cluster in that project.
_GKE_POOL = r"[a-z0-9.:-]+\.svc\.id\.goog"
_GKE_LEGACY = re.compile(rf"^serviceAccount:({_GKE_POOL})\[([^/\]]+)/([^\]]+)\]$")
_GKE_PRINCIPAL = re.compile(
    rf"^principal://iam\.googleapis\.com/projects/[^/]+/locations/global/"
    rf"workloadIdentityPools/({_GKE_POOL})/subject/ns/([^/]+)/sa/([^/]+)$")
_GKE_SET = re.compile(
    rf"^principalSet://iam\.googleapis\.com/projects/[^/]+/locations/global/"
    rf"workloadIdentityPools/({_GKE_POOL})/(.+)$")


def parse_gke_member(member: str) -> Optional[Tuple[str, str, str]]:
    """``(pool, namespace, service account)`` of a GKE Workload Identity member, or None.
    Two forms name ONE Kubernetes ServiceAccount: the older
    ``serviceAccount:PROJECT_ID.svc.id.goog[NAMESPACE/NAME]`` and the principal identifier
    ``principal://iam.googleapis.com/projects/NUMBER/locations/global/workloadIdentityPools/
    PROJECT_ID.svc.id.goog/subject/ns/NAMESPACE/sa/NAME``. A ``principalSet`` of the pool
    (a namespace, a cluster, the whole pool) names several and is ``(pool, "", "")``: it is
    reported, never expanded and never dropped."""
    m = str(member or "").strip()
    hit = _GKE_LEGACY.match(m) or _GKE_PRINCIPAL.match(m)
    if hit:
        return hit.group(1), hit.group(2), hit.group(3)
    hit = _GKE_SET.match(m)
    return (hit.group(1), "", "") if hit else None


def gke_issuer(rec: AssetRecord) -> str:
    """The OpenID issuer a GKE cluster's ServiceAccount tokens carry, in the form the
    cross-cloud stitcher compares (no scheme): the cluster's own name under the Kubernetes
    Engine API. It is COMPARED with the issuer a connected cluster states for itself and
    never called. If the form were wrong the cost is an unmatched trust (an open
    boundary), never a false edge: the join is an equality (roadmap section 13)."""
    pid, loc, name = _project_id_of(rec), str(G.prop(rec, "location") or ""), str(G.prop(rec, "name") or "")
    if not (pid and loc and name):
        return ""
    return f"container.googleapis.com/v1/projects/{pid}/locations/{loc}/clusters/{name}".lower()


# ── check declarations ───────────────────────────────────────────────────────────────
_PATHS = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.6", "NIST": "SC-7"}
_DATA = {"PCI-DSS": "7.2.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "AC-6"}
_PUBLIC = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "AC-3"}
_IDENTITY = {"PCI-DSS": "7.1.2", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-6"}

_IAM = ("resource_manager_iam", "service_account_iam", "custom_roles", "service_accounts",
        "org_policies", "projects")
_VM = ("instances", "firewalls", "firewall_policies")
_SERVERLESS = ("run_services", "run_service_iam", "functions", "function_iam")
_STORES = ("buckets", "bucket_iam", "bq_datasets", "sql_instances", "secrets", "secret_iam")

#: check -> the families whose gap makes it NOT EVALUATED
INPUTS: Dict[str, Tuple[str, ...]] = {
    "GCP-PATH-01": _VM + _IAM,
    "GCP-PATH-02": _VM + _SERVERLESS + ("gke_clusters",) + _IAM + _STORES,
    "GCP-PATH-03": _SERVERLESS + _IAM,
    "GCP-PATH-04": ("buckets", "bucket_iam", "bq_datasets", "projects"),
    "GCP-PATH-05": ("wif_providers",) + _IAM,
    "GCP-PATH-06": ("gke_clusters",) + _IAM,
    "GCP-PATH-07": ("sql_instances", "projects"),
    "GCP-PATH-08": ("resource_manager_iam", "projects"),
    # The AI blast radius: the AI families and the identity plane; no exposure input, as
    # no ingress is claimed (AWS AIPATH-01's rule).
    "GCP-AI-21": ("vertex_endpoints", "notebook_instances", "vertex_agent_engines") + _IAM,
    "GCP-AI-22": ("vertex_endpoints", "notebook_instances", "vertex_agent_engines") + _IAM
                 + _STORES,
}


def _perms(check: str, what: str) -> Tuple[D.Perm, ...]:
    actions = sorted({FAMILIES[f].action for f in INPUTS[check]})
    return tuple(D.Perm(a, f"{what}: the path is read through Cloud Asset Inventory and this "
                           f"permission lists part of it; refused, the check is NOT EVALUATED, "
                           f"never passed", provider="gcp") for a in actions)


#: Each capability's permissions in the form a deny policy names them, from Google's
#: list of permissions supported in deny policies (read 2026-11-29): the service FQDN,
#: then the permission without its service. cloudscheduler.jobs.create and
#: deploymentmanager.deployments.create are not on it, so a deny cannot remove a
#: capability that also rests on them.
_DENY_NAMES: Dict[str, str] = {
    "resourcemanager.projects.setIamPolicy": "cloudresourcemanager.googleapis.com/projects.setIamPolicy",
    "resourcemanager.folders.setIamPolicy": "cloudresourcemanager.googleapis.com/folders.setIamPolicy",
    "resourcemanager.organizations.setIamPolicy":
        "cloudresourcemanager.googleapis.com/organizations.setIamPolicy",
    "iam.roles.update": "iam.googleapis.com/roles.update",
    "orgpolicy.policy.set": "orgpolicy.googleapis.com/policy.set",
    "iam.serviceAccounts.getAccessToken": "iam.googleapis.com/serviceAccounts.getAccessToken",
    "iam.serviceAccounts.signBlob": "iam.googleapis.com/serviceAccounts.signBlob",
    "iam.serviceAccounts.signJwt": "iam.googleapis.com/serviceAccounts.signJwt",
    "iam.serviceAccounts.implicitDelegation": "iam.googleapis.com/serviceAccounts.implicitDelegation",
    "iam.serviceAccounts.setIamPolicy": "iam.googleapis.com/serviceAccounts.setIamPolicy",
    "iam.serviceAccountKeys.create": "iam.googleapis.com/serviceAccountKeys.create",
    "iam.serviceAccounts.actAs": "iam.googleapis.com/serviceAccounts.actAs",
    "compute.instances.create": "compute.googleapis.com/instances.create",
    "compute.instances.setServiceAccount": "compute.googleapis.com/instances.setServiceAccount",
    "cloudfunctions.functions.create": "cloudfunctions.googleapis.com/functions.create",
    "cloudfunctions.functions.update": "cloudfunctions.googleapis.com/functions.update",
    "run.services.create": "run.googleapis.com/services.create",
    "run.services.update": "run.googleapis.com/services.update",
    "dataflow.jobs.create": "dataflow.googleapis.com/jobs.create",
    "dataproc.clusters.create": "dataproc.googleapis.com/clusters.create",
    "composer.environments.create": "composer.googleapis.com/environments.create",
    "cloudbuild.builds.create": "cloudbuild.googleapis.com/builds.create",
    "storage.objects.get": "storage.googleapis.com/objects.get",
    "bigquery.tables.getData": "bigquery.googleapis.com/tables.getData",
    "secretmanager.versions.access": "secretmanager.googleapis.com/versions.access",
    "cloudsql.instances.connect": "cloudsql.googleapis.com/instances.connect",
}
_DENY_PUBLIC = "principalSet://goog/public:all"
_DENY_RANK = {A.DENIES: 3, A.DENIES_COND: 2, A.UNREADABLE: 1, A.NOT_APPLICABLE: 0}


def _role_permissions(role: str, customs: Optional[Mapping]) -> Optional[Set[str]]:
    """What a role holds, as far as a capability goes: a custom role's includedPermissions,
    a predefined role's from the generated reference table (engine/gcp_role_permissions);
    None when neither is known (the basic roles among them)."""
    rec = (customs or {}).get(role)
    if rec is not None:
        return {str(p) for p in (G.prop(rec, "includedPermissions") or ())}
    if role in RP.ROLE_PERMISSIONS:
        return set(RP.ROLE_PERMISSIONS[role])
    return None


def _deny_sets(cap: str, roles: Optional[Iterable[str]] = None,
               customs: Optional[Mapping] = None) -> List[FrozenSet[str]]:
    """The permission sets a deny must cover WHOLE to remove ``cap`` (one set per
    capability; ``act_as+deploy`` breaks when either half is removed). With the ``roles``
    that grant it, and every one's permissions known, the set is what those roles really
    hold; otherwise it is every permission that could grant the capability. A capability
    that rests on a permission a deny cannot name has no set."""
    held: Optional[Set[str]] = set()
    for r in roles or ():
        perms = _role_permissions(r, customs)
        if perms is None:
            held = None
            break
        held |= perms
    if not roles:
        held = None
    out = []
    for c in ((ACT_AS, DEPLOY) if cap == "act_as+deploy" else (cap,)):
        every = [p for p, cc in PERMISSION_CAPS.items() if cc == c]
        need = [p for p in every if held is not None and p in held] or every
        if need and all(p in _DENY_NAMES for p in need):
            out.append(frozenset(_DENY_NAMES[p] for p in need))
    return out


def _deny_principals(member: str) -> Set[str]:
    """An IAM allow-policy member in the principal identifiers a deny policy uses
    (Google's principal identifiers: principal://iam.googleapis.com/projects/-/
    serviceAccounts/EMAIL, principal://goog/subject/EMAIL, principalSet://goog/group/EMAIL;
    the federated and agent forms are the same in both)."""
    kind, _, rest = str(member).partition(":")
    if member.startswith(("principal://", "principalSet://")):
        return {member}
    if kind == "serviceAccount":
        return {f"principal://iam.googleapis.com/projects/-/serviceAccounts/{rest}"}
    if kind == "user":
        return {f"principal://goog/subject/{rest}"}
    if kind == "group":
        return {f"principalSet://goog/group/{rest}"}
    return set()


def _deny_rule(rule: Mapping, ids: Set[str], sets: List[FrozenSet[str]]) -> str:
    dr = rule.get("denyRule") if isinstance(rule.get("denyRule"), dict) else {}
    denied = {str(x) for x in dr.get("deniedPrincipals") or ()}
    excepted = {str(x) for x in dr.get("exceptionPrincipals") or ()}
    if ids & excepted:
        return A.NOT_APPLICABLE
    perms = [str(x) for x in dr.get("deniedPermissions") or ()]
    unperms = [str(x) for x in dr.get("exceptionPermissions") or ()]
    if not any(all(any(fnmatchcase(p, d) for d in perms) and
                   not any(fnmatchcase(p, e) for e in unperms) for p in s) for s in sets):
        return A.NOT_APPLICABLE
    direct = bool(ids & denied) or _DENY_PUBLIC in denied
    # a set the principal may belong to (a group, a domain, a pool), or an exception for
    # one: membership is not read here, so the rule may or may not apply
    maybe = any(d.startswith("principalSet://") and d != _DENY_PUBLIC and d not in ids
                for d in denied)
    excepted_maybe = any(e.startswith("principalSet://") for e in excepted)
    if direct and not excepted_maybe:
        return A.DENIES_COND if dr.get("denialCondition") else A.DENIES
    return A.UNREADABLE if (direct or maybe) else A.NOT_APPLICABLE


def deny_outcome(snap: Snapshot, member: Optional[str], cap: str,
                 project: Optional[str], roles: Optional[Iterable[str]] = None,
                 customs: Optional[Mapping] = None) -> str:
    """The deny-policies layer for ``member`` using ``cap`` in ``project``, from the deny
    policies attached to the project and every folder and organization above it. DENIES
    or DENIES_COND only when a rule denies every permission that grants the capability to
    this principal; UNREADABLE when a policy on the chain was not read, or a rule may apply
    through a set whose members are not read; never drops on uncertainty."""
    if member is None or not project or "deny_policies" not in snap.reads \
            or "deny_policies" in snap.gaps:
        return A.UNREADABLE
    sets = _deny_sets(cap, roles, customs)
    ids = _deny_principals(member)
    lists = {r.get("target"): r for r in snap.reads.get("deny_policies", [])}
    pols = {r.get("target"): r for r in snap.reads.get("deny_policy", [])}
    best = A.NOT_APPLICABLE
    chain = [f"cloudresourcemanager.googleapis.com/projects/{project}"] + \
        [f"cloudresourcemanager.googleapis.com/{a}" for a in snap.ancestors.get(project, [])]
    for att in chain:
        row = lists.get(att)
        if row is None or row.get("gap"):
            return A.UNREADABLE
        for pol in row.get("items") or ():
            pid = str((pol or {}).get("name") or "").rsplit("/", 1)[-1]
            prow = pols.get(f"{att}/{pid}")
            if prow is None or prow.get("gap"):
                best = max(best, A.UNREADABLE, key=_DENY_RANK.get)
                continue
            for rule in (prow.get("item") or {}).get("rules") or ():
                if isinstance(rule, dict):
                    best = max(best, _deny_rule(rule, ids, sets), key=_DENY_RANK.get)
    return best


def deny_note(snap: Snapshot) -> str:
    """What a path message says about the deny-policies layer."""
    if "deny_policies" in snap.gaps:
        return f"; IAM deny policies could not be read ({snap.gaps['deny_policies']})"
    if "deny_policies" not in snap.reads:
        return "; IAM deny policies were not read"
    if "deny_policies" in snap.partial or "deny_policy" in snap.partial \
            or "deny_policy" in snap.gaps:
        why = snap.partial.get("deny_policies") or snap.partial.get("deny_policy") \
            or snap.gaps.get("deny_policy")
        return f"; some IAM deny policies could not be read ({why})"
    return ""
#: The AWS AI blast-radius checks' tuples (AISPM-01 / AISPM-02).
_AI_ADMIN = {"PCI-DSS": "7.1.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-6"}
_AI_DATA = {"PCI-DSS": "7.1.2", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "AC-3"}

DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    D.CheckDef(
        id="GCP-PATH-01", section=SECTION, severity="CRITICAL", compliance=_PATHS,
        remediation="gcloud projects remove-iam-policy-binding <PROJECT> "
                    "--member=serviceAccount:<SA> --role=<ROLE>",
        risk="A Compute Engine instance reachable from the internet runs as a service account "
             "that can make itself an administrator of a project. It holds owner, an IAM-admin "
             "role or a custom role that can set the project's IAM policy, at the project or an "
             "ancestor, or it can impersonate an account that does. Code execution on the "
             "instance (an exploitable CVE, an application flaw, a stolen session) reads a token "
             "from the metadata server, and that token gives control of the project. This is the "
             "toxic combination that Wiz, Orca and Google's own threat reports name as the most "
             "common route from one host to a whole project.",
        impact="Compromise of the instance is compromise of the project.",
        steps=("Remove the external address or limit the firewall to the sources that need "
               "the instance (gcloud compute instances delete-access-config ...).",
               "Run the instance as a dedicated service account with only the roles its "
               "workload needs, and never a basic role (gcloud compute instances "
               "set-service-account ... --scopes=...).",
               "Keep the admin role only for break-glass (emergency) identities with no "
               "attached workload."),
        permissions=_perms("GCP-PATH-01", "decide the internet-to-admin path"), provider="gcp"),
    D.CheckDef(
        id="GCP-PATH-02", section=SECTION, severity="HIGH", compliance=_DATA,
        remediation="gcloud projects remove-iam-policy-binding <PROJECT> "
                    "--member=serviceAccount:<SA> --role=roles/storage.objectViewer",
        risk="A workload reachable from the internet (an exposed instance, a public Cloud Run "
             "service or function, a cluster with a public control plane) runs as a service "
             "account that can read a data store labelled as classified: a bucket, a BigQuery "
             "dataset, a secret or a Cloud SQL instance. One flaw in the workload is one step "
             "from the data that the labels mark as most important. The read leaves no record "
             "that the workload's own logs would show. The classification is the operator's own "
             "label vocabulary, never a guess from a name.",
        impact="Exfiltration of classified data through a reachable workload.",
        steps=("Limit the service account to the objects, datasets and secrets its workload "
               "needs, never a project-wide reader role.",
               "Where the workload does not need the internet, remove its exposure first. The "
               "data path closes with it.",
               "Keep the classification labels up to date. An unlabelled store is not watched."),
        permissions=_perms("GCP-PATH-02", "decide the internet-to-classified-data path"),
        provider="gcp"),
    D.CheckDef(
        id="GCP-PATH-03", section=SECTION, severity="CRITICAL", compliance=_PATHS,
        remediation="gcloud run services remove-iam-policy-binding <SERVICE> --region=<REGION> "
                    "--member=allUsers --role=roles/run.invoker",
        risk="A Cloud Run service or Cloud Function that anyone may invoke (allUsers or "
             "allAuthenticatedUsers holds the invoker role and ingress admits the internet) runs "
             "as a service account that can make itself an administrator of a project, or "
             "impersonate one that can. Serverless code is reached on every request. A request "
             "that finds an injection, a deserialisation or an SSRF flaw gets the runtime "
             "account's token, and with it the project. Google's Threat Horizons reports show "
             "public serverless URLs abused in large numbers.",
        impact="Compromise of the project through an unauthenticated request.",
        steps=("Require authentication: remove the public invoker binding and put Identity-Aware "
               "Proxy or an API gateway in front where the public must reach it.",
               "Run the service as a dedicated account with least privilege, never the default "
               "compute account (gcloud run services update <SERVICE> "
               "--service-account=<SA>).",
               "Set ingress to internal or internal-and-cloud-load-balancing where a load "
               "balancer with Cloud Armor is in front of it."),
        permissions=_perms("GCP-PATH-03", "decide the public-serverless-to-admin path"),
        provider="gcp"),
    D.CheckDef(
        id="GCP-PATH-04", section=SECTION, severity="CRITICAL", compliance=_PUBLIC,
        remediation="gcloud storage buckets update gs://<BUCKET> --public-access-prevention",
        risk="A Cloud Storage bucket or a BigQuery dataset that anyone on the internet can read "
             "has a label that classifies its data as sensitive. There is no path to "
             "list: the data is the first step. Scanners find public buckets "
             "within hours of appearing, and the label is the operator's own statement that "
             "this one should never have been public. Public access prevention on the bucket or "
             "the project closes it regardless of any binding.",
        impact="Classified data readable by anyone, without authentication.",
        steps=("Remove the allUsers / allAuthenticatedUsers bindings and ACL entries, and enforce "
               "public access prevention: gcloud storage buckets update gs://<BUCKET> "
               "--public-access-prevention.",
               "For a dataset, remove the allAuthenticatedUsers / allUsers access entries: "
               "bq update --source <ACL_FILE> <PROJECT>:<DATASET>.",
               "Enforce storage.publicAccessPrevention at the organization so no bucket can be "
               "made public again."),
        permissions=_perms("GCP-PATH-04", "decide the public classified store"), provider="gcp"),
    D.CheckDef(
        id="GCP-PATH-05", section=SECTION, severity="CRITICAL", compliance=_IDENTITY,
        remediation="gcloud iam workload-identity-pools providers update-oidc <PROVIDER> "
                    "--workload-identity-pool=<POOL> --location=global "
                    "--attribute-condition=\"assertion.repository_owner=='<ORG>'\"",
        risk="A workload identity federation provider trusts a shared public issuer (GitHub, "
             "GitLab, Bitbucket, Terraform Cloud) with no attribute condition. Also, either a "
             "service account's IAM binds the whole pool or the pool itself is bound directly "
             "on the project, a folder or the organization (direct resource access, no service "
             "account between). Any workflow in any repository on that issuer can create a token "
             "the provider accepts, exchange it for the account or the pool's own federated "
             "token, and get whatever is bound: here, a role that makes it an administrator of "
             "a project. This is the keyless path to the project. No credential has to leak "
             "for it to work.",
        impact="Any tenant of the shared issuer can become the project's administrator.",
        steps=("Add an attribute condition that restricts the issuer's tenant: "
               "assertion.repository_owner=='<ORG>' (GitHub), assertion.namespace_path "
               "(GitLab).",
               "Bind the service account to a specific principal or attribute "
               "(principalSet://.../attribute.repository/<ORG>/<REPO>), never the whole pool. "
               "Remove a binding that grants the whole pool a role on the hierarchy directly "
               "(gcloud projects remove-iam-policy-binding <PROJECT> "
               "--member=principalSet://.../workloadIdentityPools/<POOL>/* --role=<ROLE>).",
               "Limit the service account the workflow deploys with. A deploy identity that is "
               "owner is the second half of this finding."),
        permissions=_perms("GCP-PATH-05", "decide the federated-identity-to-admin path"),
        provider="gcp"),
    D.CheckDef(
        id="GCP-PATH-06", section=SECTION, severity="HIGH", compliance=_PATHS,
        remediation="gcloud container clusters update <CLUSTER> --location=<LOCATION> "
                    "--enable-master-authorized-networks --master-authorized-networks=<CIDRS>",
        risk="A GKE cluster's control plane is reachable from the internet with no authorized "
             "networks, and its node pools run as a service account that can make itself an "
             "administrator of a project, or impersonate one that can. A compromised workload "
             "in the cluster reads the node's token from the metadata server unless the GKE "
             "metadata server protects it, and the token gives control of the project. The path "
             "has a condition (a workload in the cluster must be reached first). It is reported "
             "as a conditional path, never as a direct step.",
        impact="A cluster workload compromise becomes project compromise.",
        steps=("Restrict the control plane: private endpoint, or authorized networks limited to "
               "the operators' addresses.",
               "Run node pools as a dedicated minimal service account and enable Workload "
               "Identity with the GKE metadata server on every pool.",
               "Never bind owner or an IAM-admin role to a node service account."),
        permissions=_perms("GCP-PATH-06", "decide the public-cluster-to-admin path"),
        provider="gcp"),
    D.CheckDef(
        id="GCP-PATH-07", section=SECTION, severity="HIGH", compliance=_PUBLIC,
        remediation="gcloud sql instances patch <INSTANCE> --clear-authorized-networks "
                    "--no-assign-ip",
        risk="A Cloud SQL instance labelled as classified has a public address and an "
             "authorized network that admits the whole internet. Authentication is still needed "
             "between the internet and the rows, so this is a network-reachable data terminal, "
             "not an open one. It is reported as exactly that. Every database on the public "
             "internet is scanned and brute-forced continuously. Cloud SQL's public address "
             "with 0.0.0.0/0 is the configuration that CIS 6.5 exists to forbid.",
        impact="Only one credential stands between classified data and the whole internet.",
        steps=("Remove the internet-covering authorized network and, where possible, the "
               "public address: gcloud sql instances patch <INSTANCE> "
               "--clear-authorized-networks --no-assign-ip.",
               "Reach the instance through private IP, the Cloud SQL Auth Proxy or Private "
               "Service Connect, with IAM database authentication."),
        permissions=_perms("GCP-PATH-07", "decide the public classified database"), provider="gcp"),
    D.CheckDef(
        id="GCP-PATH-08", section=SECTION, severity="CRITICAL", compliance=_IDENTITY,
        remediation="gcloud projects remove-iam-policy-binding <PROJECT> --member=allUsers "
                    "--role=<ROLE>",
        risk="allUsers or allAuthenticatedUsers holds a role on a project, a folder or the "
             "organization. allUsers is anyone on the internet. allAuthenticatedUsers is anyone "
             "with a Google account, which is anyone. Whatever the role grants is granted to "
             "everyone: a reader role reads every store the role covers, a writer changes "
             "them, and an admin or owner role controls the project. There is no path to trace "
             "because the first step is already inside.",
        impact="A role granted to everyone at the hierarchy level.",
        steps=("Remove the binding: gcloud projects remove-iam-policy-binding <PROJECT> "
               "--member=allUsers --role=<ROLE> (and for folders / the organization).",
               "Enforce iam.allowedPolicyMemberDomains so public members can never be bound "
               "again."),
        permissions=_perms("GCP-PATH-08", "decide the public hierarchy binding"), provider="gcp"),
    D.CheckDef(
        id="GCP-AI-21", section="GCP-AI", severity="HIGH", compliance=_AI_ADMIN,
        remediation="gcloud projects remove-iam-policy-binding <PROJECT> "
                    "--member=serviceAccount:<SA_EMAIL> --role=<ROLE>",
        risk="A Vertex AI endpoint's deployed model, or a Workbench notebook, runs as a "
             "service account that can make itself an administrator of a project. It has a role "
             "that rewrites the project's IAM, or a chain through impersonating, creating a "
             "key for, or deploying as another account that can. The metadata server gives "
             "the account's token to the serving container and the notebook. A "
             "poisoned model, a hijacked tool call or a stolen Jupyter session is then one step "
             "from control of the project. This is a statement of capability decided from "
             "configuration, not of an incident. No network ingress is claimed.",
        impact="A compromise of the model's or the notebook's code path is a compromise of "
               "the project.",
        steps=("Give the endpoint's model or the notebook a dedicated service account with "
               "only the roles it needs.",
               "Remove the escalating role, or the impersonation grant that the chain "
               "uses.",
               "Re-run the scan and confirm GCP-AI-21 passes."),
        permissions=_perms("GCP-AI-21", "decide the AI identity's reach to a project "
                                        "administrator"), provider="gcp"),
    D.CheckDef(
        id="GCP-AI-22", section="GCP-AI", severity="HIGH", compliance=_AI_DATA,
        remediation="gcloud storage buckets remove-iam-policy-binding gs://<BUCKET> "
                    "--member=serviceAccount:<SA_EMAIL> --role=<ROLE>",
        risk="A Vertex AI endpoint's deployed model, or a Workbench notebook, runs as a "
             "service account that can read a store labelled as holding classified data (a "
             "bucket, a BigQuery dataset, a secret or a Cloud SQL instance), directly or "
             "through an account it can act as. Anything that runs under the AI resource has "
             "that read access. An injected instruction or a poisoned model can then read and "
             "exfiltrate the data with no further compromise.",
        impact="One injected instruction is enough to reach classified data from the AI workload.",
        steps=("Limit the service account's data roles to the datasets the model or "
               "notebook needs.",
               "Put the classified store inside a VPC Service Controls perimeter.",
               "Re-run the scan and confirm GCP-AI-22 passes."),
        permissions=_perms("GCP-AI-22", "decide the AI identity's reach to classified data"),
        provider="gcp"),
)}


# ── capabilities ─────────────────────────────────────────────────────────────────────
ADMIN, ROLE_EDIT, ORGPOLICY = "admin", "role_edit", "orgpolicy"
IMPERSONATE, KEY, ACT_AS, DEPLOY, BUILD, DM = "impersonate", "key", "act_as", "deploy", "build", "dm"
READ_OBJECTS, READ_BQ, READ_SECRET, READ_SQL = "read_objects", "read_bq", "read_secret", "read_sql"
_READS = {K_BUCKET: READ_OBJECTS, K_DATASET: READ_BQ, K_SECRET: READ_SECRET, K_SQL: READ_SQL}

#: permission -> capability, for custom roles (includedPermissions) and the IAM module's
#: ESCALATING_PERMISSIONS vocabulary.
PERMISSION_CAPS: Dict[str, str] = {
    "resourcemanager.projects.setIamPolicy": ADMIN, "resourcemanager.folders.setIamPolicy": ADMIN,
    "resourcemanager.organizations.setIamPolicy": ADMIN,
    "iam.roles.update": ROLE_EDIT, "orgpolicy.policy.set": ORGPOLICY,
    "iam.serviceAccounts.getAccessToken": IMPERSONATE, "iam.serviceAccounts.signBlob": IMPERSONATE,
    "iam.serviceAccounts.signJwt": IMPERSONATE, "iam.serviceAccounts.implicitDelegation": IMPERSONATE,
    "iam.serviceAccounts.setIamPolicy": IMPERSONATE,
    "iam.serviceAccountKeys.create": KEY, "iam.serviceAccounts.actAs": ACT_AS,
    "compute.instances.create": DEPLOY, "compute.instances.setServiceAccount": DEPLOY,
    "cloudfunctions.functions.create": DEPLOY, "cloudfunctions.functions.update": DEPLOY,
    "run.services.create": DEPLOY, "run.services.update": DEPLOY, "cloudscheduler.jobs.create": DEPLOY,
    "dataflow.jobs.create": DEPLOY, "dataproc.clusters.create": DEPLOY,
    "composer.environments.create": DEPLOY,
    "cloudbuild.builds.create": BUILD, "deploymentmanager.deployments.create": DM,
    "storage.objects.get": READ_OBJECTS, "bigquery.tables.getData": READ_BQ,
    "secretmanager.versions.access": READ_SECRET, "cloudsql.instances.connect": READ_SQL,
}

#: Why a capability edge is conditioned, in words (``why_conditioned`` on the edge).
WHY_IAM_CONDITION = ("every binding that grants it carries an IAM condition, which the scan "
                     "does not evaluate")
WHY_SQL_LOGIN = ("the role lets it connect to the Cloud SQL instance (cloudsql.instances."
                 "connect); reading the data also needs a database login")
WHY_ROLE_EDIT = ("it reaches administrator only by rewriting a custom role "
                 "(iam.roles.update), not by granting a role directly")
WHY_ORGPOLICY = ("it reaches administrator only by setting organization policies "
                 "(orgpolicy.policy.set), not by granting a role directly")
WHY_DENY_CONDITION = ("an IAM deny policy covers it with a denial condition, which the scan "
                      "does not evaluate")

_ALL_CAPS = frozenset({ADMIN, IMPERSONATE, KEY, ACT_AS, DEPLOY, BUILD, DM, READ_OBJECTS, READ_BQ,
                       READ_SECRET, READ_SQL})
_NONE: FrozenSet[str] = frozenset()

#: The predefined roles decided here. A predefined role absent from this table is
#: UNDETERMINED: the path through it is a WARN that names the role, never a PASS.
PREDEFINED_CAPS: Dict[str, FrozenSet[str]] = {
    "roles/owner": _ALL_CAPS,
    # editor: keys, act-as, every deploy and every read; it cannot set the project's IAM
    "roles/editor": frozenset({KEY, ACT_AS, DEPLOY, BUILD, DM, READ_OBJECTS, READ_BQ, READ_SECRET,
                               READ_SQL}),
    "roles/viewer": frozenset({READ_OBJECTS, READ_BQ}),
    "roles/browser": _NONE,
    "roles/iam.securityAdmin": frozenset({ADMIN}),
    "roles/resourcemanager.projectIamAdmin": frozenset({ADMIN}),
    "roles/resourcemanager.folderAdmin": frozenset({ADMIN}),
    "roles/resourcemanager.folderIamAdmin": frozenset({ADMIN}),
    "roles/resourcemanager.organizationAdmin": frozenset({ADMIN}),
    "roles/iam.roleAdmin": frozenset({ROLE_EDIT}),
    "roles/iam.organizationRoleAdmin": frozenset({ROLE_EDIT}),
    "roles/orgpolicy.policyAdmin": frozenset({ORGPOLICY}),
    "roles/iam.serviceAccountTokenCreator": frozenset({IMPERSONATE}),
    "roles/iam.workloadIdentityUser": frozenset({IMPERSONATE}),
    "roles/iam.serviceAccountAdmin": frozenset({IMPERSONATE}),
    "roles/iam.serviceAccountKeyAdmin": frozenset({KEY}),
    "roles/iam.serviceAccountUser": frozenset({ACT_AS}),
    "roles/iam.serviceAccountOpenIdTokenCreator": _NONE,     # an id token, not an API token
    "roles/iam.serviceAccountViewer": _NONE, "roles/iam.securityReviewer": _NONE,
    "roles/compute.admin": frozenset({DEPLOY}), "roles/compute.instanceAdmin": frozenset({DEPLOY}),
    "roles/compute.instanceAdmin.v1": frozenset({DEPLOY}),
    "roles/compute.viewer": _NONE, "roles/compute.networkAdmin": _NONE,
    "roles/compute.securityAdmin": _NONE, "roles/compute.osLogin": _NONE,
    "roles/compute.osAdminLogin": _NONE,
    "roles/cloudfunctions.admin": frozenset({DEPLOY}), "roles/cloudfunctions.developer": frozenset({DEPLOY}),
    "roles/cloudfunctions.invoker": _NONE, "roles/cloudfunctions.viewer": _NONE,
    "roles/run.admin": frozenset({DEPLOY}), "roles/run.developer": frozenset({DEPLOY}),
    "roles/run.invoker": _NONE, "roles/run.viewer": _NONE,
    "roles/cloudbuild.builds.editor": frozenset({BUILD}), "roles/cloudbuild.builds.builder": _NONE,
    "roles/cloudbuild.builds.viewer": _NONE,
    "roles/deploymentmanager.editor": frozenset({DM}), "roles/deploymentmanager.viewer": _NONE,
    "roles/storage.admin": frozenset({READ_OBJECTS}), "roles/storage.objectAdmin": frozenset({READ_OBJECTS}),
    "roles/storage.objectViewer": frozenset({READ_OBJECTS}), "roles/storage.objectUser": frozenset({READ_OBJECTS}),
    "roles/storage.legacyBucketReader": frozenset({READ_OBJECTS}),
    "roles/storage.legacyBucketOwner": frozenset({READ_OBJECTS}),
    "roles/storage.legacyObjectReader": frozenset({READ_OBJECTS}),
    "roles/storage.legacyObjectOwner": frozenset({READ_OBJECTS}),
    "roles/storage.objectCreator": _NONE, "roles/storage.legacyBucketWriter": frozenset({READ_OBJECTS}),
    "roles/bigquery.admin": frozenset({READ_BQ}), "roles/bigquery.dataOwner": frozenset({READ_BQ}),
    "roles/bigquery.dataEditor": frozenset({READ_BQ}), "roles/bigquery.dataViewer": frozenset({READ_BQ}),
    "roles/bigquery.user": _NONE, "roles/bigquery.jobUser": _NONE, "roles/bigquery.metadataViewer": _NONE,
    "roles/secretmanager.admin": frozenset({READ_SECRET}),
    "roles/secretmanager.secretAccessor": frozenset({READ_SECRET}),
    "roles/secretmanager.viewer": _NONE, "roles/secretmanager.secretVersionManager": _NONE,
    "roles/cloudsql.admin": frozenset({READ_SQL}), "roles/cloudsql.editor": frozenset({READ_SQL}),
    "roles/cloudsql.client": frozenset({READ_SQL}), "roles/cloudsql.instanceUser": frozenset({READ_SQL}),
    "roles/cloudsql.viewer": _NONE,
    "roles/logging.viewer": _NONE, "roles/logging.logWriter": _NONE, "roles/logging.admin": _NONE,
    "roles/monitoring.viewer": _NONE, "roles/monitoring.metricWriter": _NONE,
    "roles/monitoring.admin": _NONE, "roles/monitoring.editor": _NONE,
    "roles/pubsub.publisher": _NONE, "roles/pubsub.subscriber": _NONE, "roles/pubsub.admin": _NONE,
    "roles/pubsub.editor": _NONE, "roles/pubsub.viewer": _NONE,
    "roles/cloudkms.admin": _NONE, "roles/cloudkms.cryptoKeyEncrypterDecrypter": _NONE,
    "roles/cloudkms.viewer": _NONE,
    "roles/artifactregistry.reader": _NONE, "roles/artifactregistry.writer": _NONE,
    "roles/artifactregistry.admin": _NONE, "roles/artifactregistry.repoAdmin": _NONE,
    "roles/container.admin": _NONE, "roles/container.developer": _NONE,
    "roles/container.viewer": _NONE, "roles/container.clusterViewer": _NONE,
    "roles/cloudasset.viewer": _NONE, "roles/cloudasset.owner": _NONE,
    "roles/errorreporting.writer": _NONE, "roles/cloudtrace.agent": _NONE,
    "roles/cloudprofiler.agent": _NONE, "roles/cloudtranslate.user": _NONE,
    "roles/dns.admin": _NONE, "roles/dns.reader": _NONE,
    "roles/serviceusage.serviceUsageConsumer": _NONE, "roles/serviceusage.serviceUsageViewer": _NONE,
    "roles/servicenetworking.serviceAgent": _NONE,
    "roles/essentialcontacts.viewer": _NONE, "roles/essentialcontacts.admin": _NONE,
    "roles/billing.viewer": _NONE, "roles/billing.user": _NONE,
    "roles/firebase.admin": _NONE, "roles/aiplatform.user": _NONE, "roles/aiplatform.viewer": _NONE,
    "roles/notebooks.runner": _NONE, "roles/notebooks.viewer": _NONE,
    "roles/datastore.user": _NONE, "roles/datastore.viewer": _NONE,
    "roles/spanner.databaseReader": _NONE, "roles/spanner.viewer": _NONE,
    "roles/bigtable.reader": _NONE, "roles/bigtable.user": _NONE,
    "roles/redis.viewer": _NONE, "roles/file.viewer": _NONE,
    "roles/composer.worker": frozenset({BUILD}), "roles/dataflow.developer": frozenset({BUILD}),
    "roles/dataflow.worker": _NONE, "roles/dataproc.worker": _NONE, "roles/dataproc.editor": frozenset({DEPLOY}),
}

#: Shared public token issuers: a provider that trusts one with no attribute condition
#: admits every tenant of the issuer.
SHARED_ISSUERS = ("token.actions.githubusercontent.com", "gitlab.com", "bitbucket.org",
                  "app.terraform.io", "accounts.google.com")


def role_caps(role: str, customs: Mapping[str, AssetRecord]) -> Optional[FrozenSet[str]]:
    """The capabilities a role confers; None when the role cannot be decided (a predefined
    role not in the table, or a custom role whose definition is not in the snapshot)."""
    if role in PREDEFINED_CAPS:
        return PREDEFINED_CAPS[role]
    rec = customs.get(role)
    if rec is None:
        return None
    perms = G.prop(rec, "includedPermissions")
    if perms is None or G.prop(rec, "deleted"):
        return None if perms is None else _NONE
    return frozenset(PERMISSION_CAPS[p] for p in (str(x) for x in perms) if p in PERMISSION_CAPS)


# ── exposure: the firewall ───────────────────────────────────────────────────────────
Interval = Tuple[int, int]
_FULL: Dict[str, List[Interval]] = {"tcp": [(0, 65535)], "udp": [(0, 65535)]}
_PROTO = {"tcp": "tcp", "6": "tcp", "udp": "udp", "17": "udp"}


def _l4(entries: Iterable[Mapping]) -> Dict[str, List[Interval]]:
    """A firewall rule's ``allowed`` / ``denied`` entries, or a policy rule's
    ``layer4Configs``, as {tcp|udp: intervals}. ``all`` (or no protocol) is every port of
    both; a protocol with no ports is every port of that protocol."""
    out: Dict[str, List[Interval]] = {}
    for e in entries or ():
        proto = str(e.get("IPProtocol") or e.get("ipProtocol") or "").lower()
        if proto in ("all", ""):
            return {k: list(v) for k, v in _FULL.items()}
        p = _PROTO.get(proto)
        if p is None:
            continue
        ports = e.get("ports") or []
        if not ports:
            out.setdefault(p, []).append((0, 65535))
            continue
        for s in ports:
            s = str(s)
            lo, _, hi = s.partition("-")
            if lo.isdigit():
                out.setdefault(p, []).append((int(lo), int(hi) if hi.isdigit() else int(lo)))
    return out


def _last(url: str) -> str:
    return str(url or "").rstrip("/").rsplit("/", 1)[-1]


def _project_id_of(rec: AssetRecord) -> str:
    """The project id a compute asset's CAI name carries (``.../projects/<id>/...``)."""
    s = str(rec.id or "")
    return s.split("/projects/", 1)[1].split("/", 1)[0] if "/projects/" in s else ""


_NETWORK = re.compile(r"(?:^|/)projects/([^/]+)/global/networks/([^/?#]+)")
NetKey = FrozenSet[Tuple[str, str]]


def _alias(ids: Optional[Mapping[str, str]]) -> Dict[str, str]:
    """A project's number -> id and id -> number, so a URL naming either matches."""
    out: Dict[str, str] = {}
    for num, pid in (ids or {}).items():
        if num and pid:
            out[str(num)] = str(pid)
            out[str(pid)] = str(num)
    return out


def _net_keys(url, rec: Optional[AssetRecord], alias: Mapping[str, str]) -> NetKey:
    """A VPC network as the (project, name) pairs that name it, the project by id and by
    number where either is known (R-46): two networks are the same network only when their
    pairs meet, never because they share a name. A URL that names no project
    (``global/networks/prod``) is a network of ``rec``'s own project."""
    s = str(url or "").strip().rstrip("/")
    if not s:
        return frozenset()
    own = {t for t in ((rec.project, _project_id_of(rec)) if rec is not None else ()) if t}
    m = _NETWORK.search(s)
    if m:
        tokens, name = {m.group(1)}, m.group(2)
        if tokens & own:
            tokens |= own
    else:
        tokens, name = set(own), _last(s)
    tokens |= {alias[t] for t in list(tokens) if t in alias}
    return frozenset((t, name) for t in tokens)


@dataclass(frozen=True)
class Nic:
    """One network interface: its network, and the address families it has an external
    address in. GCP judges the firewall per interface (the rules of THAT interface's
    network) and per family (an IPv4 range never admits an IPv6 address)."""
    name: str
    network: NetKey
    families: Tuple[int, ...]


def instance_nics(inst: AssetRecord, alias: Optional[Mapping[str, str]] = None) -> List[Nic]:
    out = []
    for i, nic in enumerate(G.prop(inst, "networkInterfaces") or []):
        fams = []
        if any(ac.get("natIP") for ac in (nic.get("accessConfigs") or [])):
            fams.append(4)
        if any(ac.get("externalIpv6") for ac in (nic.get("ipv6AccessConfigs") or [])):
            fams.append(6)
        out.append(Nic(f"nic{i}", _net_keys(nic.get("network"), inst, alias or {}), tuple(fams)))
    return out


def _instance_sas(inst: AssetRecord) -> List[Tuple[str, List[str]]]:
    return [(str(s.get("email") or ""), [str(x) for x in (s.get("scopes") or [])])
            for s in (G.prop(inst, "serviceAccounts") or []) if s.get("email")]


def address_index(inv: Mapping[str, List[AssetRecord]]) -> Dict[str, List[List[str]]]:
    """Every address a Compute Engine instance holds (internal, external, IPv6) -> the
    instance's node, one entry per interface. Firewall and proxy logs (engine/cnapp_netlog,
    P7.4) map onto the graph through it. Read from the same instance records the graph
    draws, so every entry names a node the graph holds."""
    out: Dict[str, List[List[str]]] = {}
    for inst in inv.get("instances", []):
        for nic in G.prop(inst, "networkInterfaces") or []:
            if not isinstance(nic, Mapping):
                continue
            addrs = {nic.get("networkIP"), nic.get("ipv6Address")}
            addrs |= {ac.get("natIP") for ac in nic.get("accessConfigs") or []
                      if isinstance(ac, Mapping)}
            addrs |= {ac.get("externalIpv6") for ac in nic.get("ipv6AccessConfigs") or []
                      if isinstance(ac, Mapping)}
            for addr in sorted(a for a in addrs if isinstance(a, str) and a):
                out.setdefault(addr, []).append([inst.id])
    return out


def _of_family(ranges: Iterable, family: int) -> List[str]:
    """The source ranges of one address family (``*`` is both)."""
    out = []
    for r in ranges or ():
        s = str(r).strip()
        if s == "*":
            out.append(s)
            continue
        try:
            if ipaddress.ip_network(s, strict=False).version == family:
                out.append(s)
        except ValueError:
            continue
    return out


def _from_internet(ranges: Iterable, family: int) -> bool:
    return bool(G.internet_covering(_of_family(ranges, family)))


def _vpc_rule_applies(rule: AssetRecord, inst: AssetRecord, nic: Nic, sa_emails: Set[str],
                      alias: Mapping[str, str]) -> bool:
    # A rule governs the interface whose network IS the rule's network: same name in
    # another project is another network (a shared VPC rule lives in the host project and
    # names its network there; the interface's URL names the host project too).
    if not (_net_keys(G.prop(rule, "network"), rule, alias) & nic.network):
        return False
    tags = set(G.prop(rule, "targetTags") or [])
    sas = {str(s).lower() for s in (G.prop(rule, "targetServiceAccounts") or [])}
    if not tags and not sas:
        return True
    inst_tags = set((G.prop(inst, "tags") or {}).get("items") or [])
    return bool(tags & inst_tags) or bool(sas & sa_emails)


def _first_nic(inst: AssetRecord, alias: Mapping[str, str]) -> Optional[Nic]:
    nics = instance_nics(inst, alias)
    return nics[0] if nics else None


def vpc_layer(firewalls: Sequence[AssetRecord], inst: AssetRecord, nic: Optional[Nic] = None,
              family: int = 4, ids: Optional[Mapping[str, str]] = None
              ) -> List[Tuple[int, str, Dict[str, List[Interval]]]]:
    """The VPC firewall rules that admit or refuse the internet to one interface of
    ``inst`` (``nic0`` unless given) in one address family (IPv4 unless given), as
    (priority, action, l4), sorted. Only ingress rules whose source ranges of that family
    cover the internet take part: a rule from an internal range neither opens nor closes
    an internet port."""
    alias = _alias(ids)
    nic = nic if nic is not None else _first_nic(inst, alias)
    return _vpc_rules(firewalls, inst, nic, family, alias) if nic is not None else []


def _vpc_rules(firewalls: Sequence[AssetRecord], inst: AssetRecord, nic: Nic, family: int,
               alias: Mapping[str, str]) -> List[Tuple[int, str, Dict[str, List[Interval]]]]:
    sas = {e.lower() for e, _ in _instance_sas(inst)}
    out = []
    for rule in firewalls:
        if G.prop(rule, "disabled"):
            continue
        if str(G.prop(rule, "direction") or "INGRESS").upper() != "INGRESS":
            continue
        if not _from_internet(G.prop(rule, "sourceRanges") or [], family):
            continue
        if not _vpc_rule_applies(rule, inst, nic, sas, alias):
            continue
        prio = _priority(G.prop(rule, "priority"))
        if G.prop(rule, "allowed"):
            out.append((prio, "allow", _l4(G.prop(rule, "allowed"))))
        if G.prop(rule, "denied"):
            out.append((prio, "deny", _l4(G.prop(rule, "denied"))))
    return sorted(out, key=_rule_order)


def _priority(value) -> int:
    """A rule's priority, 1000 (the API's default) only when it is ABSENT. Priority 0 is
    legal and the highest precedence there is; ``value or 1000`` read it as 1000 and
    inverted the verdict both ways (R-13)."""
    return 1000 if value is None or value == "" else int(value)


def _rule_order(rule: Tuple) -> Tuple[int, int]:
    """Lowest priority number first; at the same number a deny is evaluated before an
    allow, which is how a deny wins the tie."""
    return rule[0], 0 if rule[1] == "deny" else 1


def _maybe(rule: Tuple) -> bool:
    """A rule whose applicability to the instance is undetermined carries a fourth
    element, True: it may or may not take part (R-46, ``targetSecureTags``)."""
    return len(rule) > 3 and bool(rule[3])


def _policy_targets(policy: AssetRecord) -> Set[str]:
    return {str(a.get("attachmentTarget") or "") for a in (G.prop(policy, "associations") or [])}


def _policy_rules(pol: AssetRecord, nic: Nic, sas: Set[str], family: int,
                  alias: Mapping[str, str]) -> Optional[List[Tuple]]:
    """One policy's rules that take part for the interface in the family, sorted; None
    when the policy's rules are not stated."""
    rules = G.prop(pol, "rules")
    if rules is None:
        return None
    out: List[Tuple] = []
    for r in rules:
        if r.get("disabled"):
            continue
        if str(r.get("direction") or "INGRESS").upper() != "INGRESS":
            continue
        match = r.get("match") or {}
        if not _from_internet(match.get("srcIpRanges") or [], family):
            continue
        # targetResources names networks by URL: matched by project AND name (R-46)
        targets = [t for t in (r.get("targetResources") or []) if t]
        if targets and not any(_net_keys(t, pol, alias) & nic.network for t in targets):
            continue
        tsas = {str(s).lower() for s in (r.get("targetServiceAccounts") or [])}
        if tsas and not (tsas & sas):
            continue
        # targetSecureTags: the rule applies to an instance bound to one of its EFFECTIVE
        # tags. An instance's tag bindings are not in its Cloud Asset Inventory record, so
        # whether it applies is undetermined, never assumed either way. A rule whose tags
        # are all INEFFECTIVE is ignored by GCP.
        tags = [t for t in (r.get("targetSecureTags") or []) if isinstance(t, Mapping)]
        maybe = False
        if tags:
            if all(str(t.get("state") or "").upper() == "INEFFECTIVE" for t in tags):
                continue
            maybe = True
        action = str(r.get("action") or "").lower()
        if action not in ("allow", "deny", "goto_next"):
            continue
        l4 = _l4([{"IPProtocol": c.get("ipProtocol"), "ports": c.get("ports")}
                  for c in (match.get("layer4Configs") or [])]) if action != "goto_next" else \
            {k: list(v) for k, v in _FULL.items()}
        out.append((_priority(r.get("priority")), action, l4) + ((True,) if maybe else ()))
    return sorted(out, key=_rule_order)


def _is_network_attached(pol: AssetRecord, nic: Nic, alias: Mapping[str, str]) -> bool:
    return any("/networks/" in t and _net_keys(t, pol, alias) & nic.network for t in _policy_targets(pol))


def hierarchical_layers(policies: Sequence[AssetRecord], inst: AssetRecord, chain: Sequence[str],
                        nic: Nic, family: int, alias: Mapping[str, str]
                        ) -> Tuple[List[List[Tuple]], List[str]]:
    """The organization's policy, then each folder's from the top down: always evaluated
    first, whatever the network's enforcement order."""
    sas = {e.lower() for e, _ in _instance_sas(inst)}
    layers: List[List[Tuple]] = []
    unreadable: List[str] = []
    for node in reversed([a for a in chain if not a.startswith("projects/")]):
        for pol in policies:
            if node in _policy_targets(pol):
                rs = _policy_rules(pol, nic, sas, family, alias)
                if rs is None:
                    unreadable.append(_last(pol.id))
                else:
                    layers.append(rs)
    return layers, unreadable


def network_policy_layers(policies: Sequence[AssetRecord], inst: AssetRecord, nic: Nic, family: int,
                          alias: Mapping[str, str]) -> Tuple[List[List[Tuple]], List[str]]:
    """The network firewall policies attached to the interface's network (that network,
    in that project: never one of the same name elsewhere)."""
    sas = {e.lower() for e, _ in _instance_sas(inst)}
    layers: List[List[Tuple]] = []
    unreadable: List[str] = []
    for pol in policies:
        if _is_network_attached(pol, nic, alias):
            rs = _policy_rules(pol, nic, sas, family, alias)
            if rs is None:
                unreadable.append(_last(pol.id))
            else:
                layers.append(rs)
    return layers, unreadable


def policy_layers(policies: Sequence[AssetRecord], inst: AssetRecord, chain: Sequence[str],
                  nic: Optional[Nic] = None, family: int = 4, ids: Optional[Mapping[str, str]] = None
                  ) -> Tuple[List[List[Tuple]], List[str]]:
    """The hierarchical policies (organization, then folders from the top down) and then
    the network's, each as its sorted rules, for one interface (``nic0`` unless given) in
    one family (IPv4 unless given). Where the VPC rules sit among them is the network's
    enforcement order, which ``firewall_stacks`` decides. Returns (layers, unreadable): a
    policy whose rules are not stated is unreadable, and the gate it governs is
    undetermined."""
    alias = _alias(ids)
    nic = nic if nic is not None else _first_nic(inst, alias)
    if nic is None:
        return [], []
    hier, u1 = hierarchical_layers(policies, inst, chain, nic, family, alias)
    net, u2 = network_policy_layers(policies, inst, nic, family, alias)
    return hier + net, u1 + u2


BEFORE_CLASSIC = "BEFORE_CLASSIC_FIREWALL"
AFTER_CLASSIC = "AFTER_CLASSIC_FIREWALL"


def enforcement_order(nic: Nic, networks: Optional[Sequence[AssetRecord]],
                      alias: Mapping[str, str]) -> Optional[str]:
    """The interface's network's ``networkFirewallPolicyEnforcementOrder`` (R-45): Google's
    default, AFTER_CLASSIC_FIREWALL, when the network's record does not state it; None when
    the record is not in hand (the listing was not read, or does not carry the network),
    which leaves the order undetermined rather than assumed."""
    if networks is None:
        return None
    for n in networks:
        if _net_keys(n.id, n, alias) & nic.network:
            stated = str(G.prop(n, "networkFirewallPolicyEnforcementOrder") or "").upper()
            return BEFORE_CLASSIC if stated == BEFORE_CLASSIC else AFTER_CLASSIC
    return None


def _covers(l4: Mapping[str, List[Interval]], proto: str, lo: int, hi: int) -> bool:
    return any(a <= lo and hi <= b for a, b in l4.get(proto, ()))


_DENIED = frozenset(("deny",))


def _outcomes(layers: Sequence[Sequence[Tuple]], proto: str, lo: int, hi: int) -> FrozenSet[str]:
    """The verdicts one port segment can end in: within a layer the first rule that covers
    it decides (``goto_next`` hands it to the next layer); a rule whose applicability is
    undetermined may decide or be passed over, so both are possible; nothing matching
    anywhere is the implied deny. Walked from the end, so it is linear in the rules."""
    nxt = _DENIED
    for layer in reversed(layers):
        cur = nxt
        for r in reversed(layer):
            if not _covers(r[2], proto, lo, hi):
                continue
            hit = nxt if r[1] == "goto_next" else frozenset((r[1],))
            cur = (hit | cur) if _maybe(r) else hit
        nxt = cur
    return nxt


def _extend(out: List[Interval], lo: int, hi: int) -> None:
    if out and out[-1][1] == lo - 1:
        out[-1] = (out[-1][0], hi)
    else:
        out.append((lo, hi))


def decide(stacks: Sequence[Sequence[Sequence[Tuple]]]
           ) -> Tuple[Dict[str, List[Interval]], Dict[str, List[Interval]]]:
    """(open, undetermined) ports over one or more possible evaluation orders (``stacks``,
    each a list of layers): a port is open when every order and every undetermined rule
    admits it, undetermined when some do and some do not."""
    stacks = [[sorted(layer, key=_rule_order) for layer in layers] for layers in stacks]
    opened: Dict[str, List[Interval]] = {}
    unsure: Dict[str, List[Interval]] = {}
    for proto in ("tcp", "udp"):
        points: Set[int] = {0, 65536}
        for layers in stacks:
            for layer in layers:
                for r in layer:
                    for lo, hi in r[2].get(proto, ()):
                        points.add(lo)
                        points.add(hi + 1)
        bounds = sorted(points)
        o: List[Interval] = []
        u: List[Interval] = []
        for lo, nxt in zip(bounds, bounds[1:]):
            hi = nxt - 1
            outs: Set[str] = set()
            for layers in stacks:
                outs |= _outcomes(layers, proto, lo, hi)
            if outs == {"allow"}:
                _extend(o, lo, hi)
            elif "allow" in outs:
                _extend(u, lo, hi)
        if o:
            opened[proto] = o
        if u:
            unsure[proto] = u
    return opened, unsure


def decide_ports(layers: Sequence[Sequence[Tuple]]) -> Dict[str, List[Interval]]:
    """The ports the internet reaches once every layer has spoken: within a layer the
    lowest priority number decides and deny wins a tie; ``goto_next`` passes to the next
    layer; nothing matching anywhere is the implied deny."""
    return decide([layers])[0]


def firewall_stacks(hier: List[List[Tuple]], net: List[List[Tuple]], vpc: List[Tuple],
                    order: Optional[str]) -> List[List[List[Tuple]]]:
    """The evaluation order(s) of one interface's firewall (R-45): the hierarchical
    policies always first; then the network's policies before the VPC rules
    (BEFORE_CLASSIC_FIREWALL) or after them (AFTER_CLASSIC_FIREWALL, Google's default).
    An undetermined order is both, and a port the two orders disagree on is undetermined."""
    before = hier + net + [vpc]
    after = hier + [vpc] + net
    if not any(net) or order == AFTER_CLASSIC:
        return [after]
    if order == BEFORE_CLASSIC:
        return [before]
    return [before, after]


def _firewall_gates(inst: AssetRecord, nic: Nic, family: int, firewalls: Sequence[AssetRecord],
                    policies: Sequence[AssetRecord], chain: Sequence[str],
                    networks: Optional[Sequence[AssetRecord]], alias: Mapping[str, str]) -> List[X.Gate]:
    hier, u1 = hierarchical_layers(policies, inst, chain, nic, family, alias)
    net, u2 = network_policy_layers(policies, inst, nic, family, alias)
    if u1 or u2:
        return [X.Gate("firewall-policy", X.UNKNOWN,
                       detail=f"rules not stated for policy {', '.join(u1 + u2)}")]
    vpc = _vpc_rules(firewalls, inst, nic, family, alias)
    order = enforcement_order(nic, networks, alias) if any(net) else AFTER_CLASSIC
    opened, unsure = decide(firewall_stacks(hier, net, vpc, order))
    if opened:
        return [X.Gate("firewall", X.OPEN, allows=opened)]
    if not unsure:
        return [X.Gate("firewall", X.CLOSED, detail="no ingress allow from the internet")]
    gates = []
    if any(_maybe(r) for layer in hier + net for r in layer):
        gates.append(X.Gate("firewall-secure-tags", X.UNKNOWN,
                            detail="a firewall policy rule targets secure tags, and the instance's tag "
                                   "bindings are not in its inventory record"))
    if order is None:
        gates.append(X.Gate("firewall-policy-order", X.UNKNOWN,
                            detail=f"the enforcement order of network {_net_name(nic)} is not read"))
    return gates or [X.Gate("firewall", X.UNKNOWN, detail="the firewall's verdict is undetermined")]


def _net_name(nic: Nic) -> str:
    return sorted(f"{p}/{n}" for p, n in nic.network)[0] if nic.network else nic.name


def exposure_gates(inst: AssetRecord, firewalls: Sequence[AssetRecord],
                   policies: Sequence[AssetRecord], chain: Sequence[str],
                   networks: Optional[Sequence[AssetRecord]] = None,
                   ids: Optional[Mapping[str, str]] = None) -> List[List[X.Gate]]:
    """The gate chain of every way in to ``inst``: one per interface and address family it
    has an external address in (R-46), each the address and then that interface's
    firewall in that family (hierarchical policies, then the network's policies and VPC
    rules in the network's enforcement order, R-45). ``networks`` is the VPC network
    listing (None: not read, so an enforcement order that matters is undetermined);
    ``ids`` maps project numbers to ids."""
    alias = _alias(ids)
    chains: List[List[X.Gate]] = []
    for nic in instance_nics(inst, alias):
        for fam in nic.families:
            entry = X.Gate("external-address", X.OPEN, ports=(("tcp", 0, 65535), ("udp", 0, 65535)),
                           detail=f"{nic.name} IPv{fam}")
            chains.append([entry] + _firewall_gates(inst, nic, fam, firewalls, policies, chain,
                                                    networks, alias))
    return chains or [[X.Gate("external-address", X.CLOSED, detail="no interface has an external address")]]


def _merge(verdicts: Sequence[X.ExposureVerdict]) -> X.ExposureVerdict:
    """Reachable when any way in is, on the union of their ports; otherwise undetermined
    when a way in could not be decided (and no closed gate decided it), else closed."""
    open_ = [v for v in verdicts if v.reachable]
    if open_:
        ports = sorted({p for v in open_ for p in (v.ports or ())})
        return X.ExposureVerdict(True, tuple(ports) or None, None)
    unknown = tuple(dict.fromkeys(n for v in verdicts if v.blocking_gate is None for n in v.undetermined))
    return X.ExposureVerdict(False, None, None if unknown else
                             next((v.blocking_gate for v in verdicts), None), unknown)


def exposure(inst: AssetRecord, firewalls: Sequence[AssetRecord], policies: Sequence[AssetRecord],
             chain: Sequence[str], networks: Optional[Sequence[AssetRecord]] = None,
             ids: Optional[Mapping[str, str]] = None) -> X.ExposureVerdict:
    return _merge([X.evaluate(c) for c in exposure_gates(inst, firewalls, policies, chain, networks, ids)])


def _ports_text(ports) -> str:
    if not ports:
        return ""
    if any(lo == 0 and hi == 65535 for _p, lo, hi in ports):
        return "every port"
    return ", ".join(f"{p}/{lo}" if lo == hi else f"{p}/{lo}-{hi}" for p, lo, hi in ports[:6]) + \
        (" …" if len(ports) > 6 else "")


# ── the hierarchy and the holdings ───────────────────────────────────────────────────
def _hier_node(rec: AssetRecord) -> str:
    """``organizations/N`` / ``folders/N`` / ``projects/N`` of a Resource Manager record."""
    parts = rec.id.rstrip("/").split("/")
    return "/".join(parts[-2:]) if len(parts) >= 2 else rec.id


_GROUP_NOTE = (" (a group holds an administrator role in scope and its membership is not "
               "read; see the scan caveat)")


class _GroupAdmins:
    """project -> why its admin is not settled by the snapshot: a ``group:`` or
    ``domain:`` member holds an administrator role over it, and who belongs to that group
    or domain is not read. Computed once per project."""

    def __init__(self, snap: Snapshot, hier: Mapping[str, List["Holding"]], customs):
        self._snap, self._hier, self._customs = snap, hier, customs
        self._memo: Dict[str, str] = {}

    def get_for(self, project: str) -> str:
        if project not in self._memo:
            chain = set(project_chain(self._snap, project))
            held = []
            for member, holdings in sorted(self._hier.items()):
                if not str(member).startswith(("group:", "domain:")):
                    continue
                for h in holdings:
                    caps = role_caps(h.role, self._customs) if h.node in chain else None
                    if caps and (ADMIN in caps or ROLE_EDIT in caps):
                        held.append(f"{member} holds {h.role}")
                        break
            self._memo[project] = (
                f"{'; '.join(held[:3])}{' and more' if len(held) > 3 else ''} over the "
                f"project, and the membership of a group or domain is not read, so whether "
                f"this identity is a member is not established") if held else ""
        return self._memo[project]


def unread_ancestors(snap: Snapshot, iam_records: Sequence[AssetRecord]) -> Dict[str, str]:
    """project -> why its inherited roles are not established, for each project that has
    an ancestor ABOVE the scanned scope with no IAM policy in the snapshot.

    A scan rooted at a project or a folder lists only what is under that root. The
    organization (and any folder above the root) is where an owner grant often sits, and
    its policy is not in the listing. Such a scan passed "reaches no project admin" with
    the grant unread and coverage reported complete (quality review 2026-11-20). An
    ancestor AT or BELOW the root with no record is a node with no policy set, and is not
    reported: only what the scan could not have listed is."""
    try:
        from engine import gcp_inventory
        root = gcp_inventory.parent_of(snap.scope_uid)
    except Exception:                                   # noqa: BLE001
        return {}
    have = {_hier_node(r) for r in iam_records}
    out: Dict[str, str] = {}
    for p in snap.projects:
        chain = project_chain(snap, p)
        if root not in chain:
            continue
        above = [n for n in chain[chain.index(root) + 1:] if n not in have]
        if above:
            out[p] = (f"the IAM policy of {', '.join(above)} is above the scanned scope and "
                      f"was not read, so a role granted there is not seen")
    return out


def project_chain(snap: Snapshot, project: str) -> List[str]:
    return [f"projects/{project}"] + list(snap.ancestors.get(project, []))


@dataclass(frozen=True)
class Holding:
    role: str
    node: str            # a hierarchy node, or a resource's CAI id
    conditioned: bool


def hierarchy_holdings(records: Sequence[AssetRecord]) -> Dict[str, List[Holding]]:
    """member -> the roles it holds on the hierarchy (projects, folders, organizations)."""
    out: Dict[str, List[Holding]] = {}
    for rec in records:
        node = _hier_node(rec)
        for b in rec.iam.get("bindings") or ():
            role = str(b.get("role") or "")
            cond = bool(b.get("condition"))
            for m in b.get("members") or ():
                out.setdefault(str(m), []).append(Holding(role, node, cond))
    return out


def resource_holdings(records: Sequence[AssetRecord]) -> Dict[str, List[Holding]]:
    """member -> the roles it holds on individual resources (a service account, a bucket,
    a secret), keyed by the resource's CAI id."""
    out: Dict[str, List[Holding]] = {}
    for rec in records:
        for b in rec.iam.get("bindings") or ():
            role = str(b.get("role") or "")
            cond = bool(b.get("condition"))
            for m in b.get("members") or ():
                out.setdefault(str(m), []).append(Holding(role, rec.id, cond))
    return out


PUBLIC_MEMBERS = ("allUsers", "allAuthenticatedUsers")
#: The member the GcpAnyUser entry is judged as: both public members at once.
PUBLIC = "public"

#: BigQuery's basic dataset roles, as the IAM roles BigQuery documents them as equal to.
_BQ_BASIC = {"READER": "roles/bigquery.dataViewer", "WRITER": "roles/bigquery.dataEditor",
             "OWNER": "roles/bigquery.dataOwner"}
#: Cloud Storage ACL roles, as the legacy IAM roles Cloud Storage documents them as equal to:
#: a bucket ACL entry and a default object ACL entry (what new objects are readable by).
_ACL_BUCKET = {"READER": "roles/storage.legacyBucketReader", "WRITER": "roles/storage.legacyBucketWriter",
               "OWNER": "roles/storage.legacyBucketOwner"}
_ACL_OBJECT = {"READER": "roles/storage.legacyObjectReader", "OWNER": "roles/storage.legacyObjectOwner"}


def _email_member(email: str) -> str:
    """An email named outside an IAM binding (a dataset's ``userByEmail``, an ACL's
    ``user-<email>``) as the IAM member it is: a service account or a user."""
    e = str(email or "").strip().lower()
    return f"serviceAccount:{e}" if e.endswith(".gserviceaccount.com") else f"user:{e}"


def dataset_access_holdings(records: Sequence[AssetRecord]) -> Dict[str, List[Holding]]:
    """member -> the roles a dataset's own ``access[]`` list grants it (R-14): the ordinary
    way BigQuery access is granted, and not an IAM binding CAI lists separately. An entry
    for a special group, a domain, a view, a routine or another dataset names no single
    identity; a public entry is ``dataset_public``'s."""
    out: Dict[str, List[Holding]] = {}
    for rec in records:
        for e in G.prop(rec, "access") or []:
            if not isinstance(e, Mapping):
                continue
            raw = str(e.get("role") or "")
            role = _BQ_BASIC.get(raw.upper(), raw)
            if e.get("userByEmail"):
                member = _email_member(e.get("userByEmail"))
            elif e.get("groupByEmail"):
                member = f"group:{str(e.get('groupByEmail')).strip().lower()}"
            elif e.get("iamMember"):
                member = str(e.get("iamMember"))
            else:
                continue
            if not role or member in PUBLIC_MEMBERS:
                continue
            out.setdefault(member, []).append(Holding(role, rec.id, bool(e.get("condition"))))
    return out


def bucket_acl_holdings(records: Sequence[AssetRecord]) -> Dict[str, List[Holding]]:
    """member -> the legacy roles a bucket's ACL and default object ACL grant it (R-14).
    Under uniform bucket-level access ACLs grant nothing. ``allUsers`` is
    ``bucket_public``'s; a project convenience entity is the project's own roles."""
    out: Dict[str, List[Holding]] = {}
    for rec in records:
        if G.prop(rec, "iamConfiguration", "uniformBucketLevelAccess", "enabled") is True:
            continue
        for key, table in (("acl", _ACL_BUCKET), ("defaultObjectAcl", _ACL_OBJECT)):
            for e in G.prop(rec, key) or []:
                if not isinstance(e, Mapping):
                    continue
                role = table.get(str(e.get("role") or "").upper())
                entity = str(e.get("entity") or "")
                kind, _, who = entity.partition("-")
                if not role or kind not in ("user", "group"):
                    continue
                if "@" not in who:                       # user-<id> / group-<id>
                    who = str(e.get("email") or "")
                if not who:
                    continue
                member = _email_member(who) if kind == "user" else f"group:{who.strip().lower()}"
                out.setdefault(member, []).append(Holding(role, rec.id, False))
    return out


def key_creation_blocked(snap: Snapshot, org_policies: Sequence[AssetRecord], project: str) -> Optional[bool]:
    """Is ``iam.disableServiceAccountKeyCreation`` enforced on the project or its nearest
    ancestor that sets it? None when no visible node sets it."""
    by_node: Dict[str, bool] = {}
    for rec in org_policies:
        for pol in rec.org_policy:
            if str(pol.get("constraint") or "").endswith("iam.disableServiceAccountKeyCreation"):
                bp = pol.get("booleanPolicy")
                if isinstance(bp, Mapping):
                    by_node[_hier_node(rec)] = bool(bp.get("enforced"))
                elif pol.get("restoreDefault") is not None:
                    by_node[_hier_node(rec)] = False
    for node in project_chain(snap, project):
        if node in by_node:
            return by_node[node]
    return None


#: Public access prevention set by organization policy (R-48) is decided in one place,
#: ``gcp_checks_org.public_access_prevention``, which GCP-STG-03 asks too (R-74).
PAP_CONSTRAINT = ORG.PAP_CONSTRAINT
public_access_prevention = ORG.public_access_prevention


# ── the build ────────────────────────────────────────────────────────────────────────
@dataclass
class Build:
    graph: SecurityGraph
    admins: Dict[str, str]                       # project -> admin node
    crowns: Set[str]                             # classified store nodes
    exposed: Dict[str, str]                      # workload node -> how it is reached
    maybe: Dict[str, str]                        # workload node -> why exposure is undetermined
    unknown: Dict[str, str]                      # identity node -> the role nobody could decide
    public_stores: Dict[str, str]                # store node -> how it is public
    public_sql: Dict[str, str]                   # sql node -> the admitted range
    wif_entries: Dict[str, str]                  # provider node -> why it admits anyone
    wif_scoped: Dict[str, str]                   # provider node -> why it does not
    public_bindings: Dict[str, List[Tuple[str, str, str]]]   # project -> (member, role, node)
    #: hierarchy node (its IAM record id) -> the (member, role) a public member holds there
    public_nodes: Dict[str, List[Tuple[str, str]]] = field(default_factory=dict)
    #: public store node -> the enforced VPC Service Controls perimeter that restricts its
    #: service: the public setting is then not the whole story, and the row says so
    perimetered: Dict[str, str] = field(default_factory=dict)
    #: store -> why its perimeter's ingress rules admit the internet only in part
    ingress_note: Dict[str, str] = field(default_factory=dict)
    #: store -> (perimeter, why) when the perimeter's ingress rules admit no unauthenticated
    #: request from outside: its public binding grants nothing from the internet
    perimeter_closed: Dict[str, Tuple[str, str]] = field(default_factory=dict)
    kinds: Dict[str, str] = field(default_factory=dict)
    #: provider node -> the federated principal nodes of its pool (direct resource access)
    wif_direct: Dict[str, List[str]] = field(default_factory=dict)
    #: federated principal node -> the (role, hierarchy node) bindings it holds directly
    pool_bindings: Dict[str, List[Tuple[str, str]]] = field(default_factory=dict)
    #: identity node (in ``unknown``) -> where its undecided roles apply: project numbers,
    #: resource ids, or ``*`` for everywhere. A PASS about a store there is not established.
    unknown_scope: Dict[str, Set[str]] = field(default_factory=dict)
    #: public bucket -> why public access prevention is not established for it (R-48): the
    #: public binding may be void, so the store is a WARN, never a FAIL and never a PASS
    pap_unknown: Dict[str, str] = field(default_factory=dict)
    #: store -> a public grant through a custom role nobody could decide
    role_unknown: Dict[str, str] = field(default_factory=dict)
    #: project -> the groups or domains holding an admin role over it, whose members are
    #: not read (#74)
    group_admins: Dict[str, str] = field(default_factory=dict)
    #: AI resource node -> why the identity it runs as is not established (a deployed model
    #: that names no service account runs as a Google-managed agent nobody decided)
    ai_unstated: Dict[str, str] = field(default_factory=dict)
    #: what a path message says about the deny-policies layer (``deny_note``)
    deny_note: str = "; IAM deny policies were not read"


def _label_tags(labels: Optional[Mapping]) -> List[dict]:
    return [{"Key": str(k), "Value": str(v)} for k, v in (labels or {}).items()]


def _crown(labels: Optional[Mapping]) -> Optional[dict]:
    return aws_deepplane.is_crown_jewel_by_tags(_label_tags(labels))


class Undecided(str):
    """A public grant whose role could not be decided (a custom role whose definition is
    not in the snapshot). Not "public" and not "not public": the caller reports it as not
    established."""


def _is_custom_role(role: str) -> bool:
    return role.startswith(("projects/", "organizations/"))


def _public_read_binding(iam: Mapping, read_roles: Iterable[str],
                         customs: Optional[Mapping[str, AssetRecord]] = None,
                         perms: Iterable[str] = ()) -> Optional[str]:
    """How the public holds one of ``read_roles`` on this resource, or None.

    A CUSTOM role is judged by what it contains: one that includes any of ``perms`` is
    the same grant under another name. Matching only the predefined role names passed a
    classified bucket that ``allUsers`` could read through a custom get-only role, while
    the per-record check failed the same bucket (quality review 2026-11-20). A custom
    role whose definition is not in the snapshot is ``Undecided``."""
    roles, perms = set(read_roles), set(perms)
    undecided: Optional[str] = None
    for role, member in G.public_roles(iam):
        if role in roles:
            return f"{member} as {role}"
        if not perms or not _is_custom_role(role):
            continue
        rec = (customs or {}).get(role)
        included = G.prop(rec, "includedPermissions") if rec is not None else None
        if rec is None or included is None:
            undecided = undecided or (f"{member} as {role}, a custom role whose "
                                      f"permissions are not in the snapshot")
            continue
        if G.prop(rec, "deleted"):
            continue
        hit = sorted(perms & {str(x) for x in included})
        if hit:
            return f"{member} as {role} (a custom role that includes {hit[0]})"
    return Undecided(undecided) if undecided else None


_BUCKET_READ = {"roles/storage.objectViewer", "roles/storage.objectAdmin", "roles/storage.admin",
                "roles/storage.legacyBucketReader", "roles/storage.legacyObjectReader",
                "roles/storage.legacyBucketOwner", "roles/storage.legacyObjectOwner",
                "roles/storage.objectUser", "roles/viewer", "roles/editor", "roles/owner"}
_INVOKER = {"roles/run.invoker", "roles/cloudfunctions.invoker", "roles/run.admin",
            "roles/cloudfunctions.admin", "roles/owner", "roles/editor"}
#: the permission that IS the grant, for a custom role that carries it
_BUCKET_READ_PERMS = ("storage.objects.get",)
_INVOKE_PERMS = ("run.routes.invoke", "cloudfunctions.functions.invoke")


def bucket_public(rec: AssetRecord, iam: Optional[AssetRecord],
                  customs: Optional[Mapping[str, AssetRecord]] = None) -> Optional[str]:
    """How anyone on the internet reads this bucket, or None. Public access prevention
    closes it regardless of any binding or ACL. ``Undecided`` when the only public grant
    is through a custom role the snapshot does not define."""
    pap = str(G.prop(rec, "iamConfiguration", "publicAccessPrevention") or "").lower()
    if pap == "enforced":
        return None
    undecided = None
    if iam is not None and iam.iam:
        how = _public_read_binding(iam.iam, _BUCKET_READ, customs, _BUCKET_READ_PERMS)
        if how and not isinstance(how, Undecided):
            return how
        undecided = how
    for entry in G.prop(rec, "acl") or []:
        if str(entry.get("entity") or "") in PUBLIC_MEMBERS:
            return f"ACL {entry.get('entity')} as {entry.get('role')}"
    return undecided


def dataset_public(rec: AssetRecord) -> Optional[str]:
    for entry in G.prop(rec, "access") or []:
        if str(entry.get("specialGroup") or "") == "allAuthenticatedUsers":
            return f"allAuthenticatedUsers as {entry.get('role')}"
        if str(entry.get("iamMember") or "") in PUBLIC_MEMBERS:
            return f"{entry.get('iamMember')} as {entry.get('role')}"
    return None


def sql_public(rec: AssetRecord) -> Optional[str]:
    cfg = G.prop(rec, "settings", "ipConfiguration") or {}
    if not cfg.get("ipv4Enabled"):
        return None
    wide = G.internet_covering([str(n.get("value") or "") for n in (cfg.get("authorizedNetworks") or [])])
    return ", ".join(wide) if wide else None


def _run_public(rec: AssetRecord, iam: Optional[AssetRecord],
                customs: Optional[Mapping[str, AssetRecord]] = None) -> Optional[str]:
    ann = G.prop(rec, "metadata", "annotations") or {}
    ingress = str(ann.get("run.googleapis.com/ingress") or "all").lower()
    if ingress != "all":
        return None
    # The invoker IAM check can be switched off outright: the service then serves anyone,
    # with no allUsers binding for the policy read to find (parity plan P6.1 review).
    if str(ann.get("run.googleapis.com/invoker-iam-disabled") or "").lower() == "true":
        return "the invoker IAM check is disabled (run.googleapis.com/invoker-iam-disabled)"
    if iam is None or not iam.iam:
        return None
    return _public_read_binding(iam.iam, _INVOKER, customs, _INVOKE_PERMS)


def _function_gen2(rec: AssetRecord) -> bool:
    return rec.asset_type == "cloudfunctions.googleapis.com/Function"


def _function_public(rec: AssetRecord, iam: Optional[AssetRecord],
                     customs: Optional[Mapping[str, AssetRecord]] = None) -> Optional[str]:
    ingress = G.prop(rec, "serviceConfig", "ingressSettings") if _function_gen2(rec) \
        else G.prop(rec, "ingressSettings")
    if str(ingress or "ALLOW_ALL").upper() != "ALLOW_ALL":
        return None
    if iam is None or not iam.iam:
        return None
    return _public_read_binding(iam.iam, _INVOKER, customs, _INVOKE_PERMS)


def _default_compute_sa(project: str) -> str:
    return f"{project}-compute@developer.gserviceaccount.com"


def _function_sa(rec: AssetRecord, snap: Snapshot) -> str:
    if _function_gen2(rec):
        return str(G.prop(rec, "serviceConfig", "serviceAccountEmail") or _default_compute_sa(rec.project))
    pid = snap.project_ids.get(rec.project, "")
    return str(G.prop(rec, "serviceAccountEmail") or (f"{pid}@appspot.gserviceaccount.com" if pid
                                                     else _default_compute_sa(rec.project)))


def _run_sa(rec: AssetRecord) -> str:
    return str(G.prop(rec, "spec", "template", "spec", "serviceAccountName") or _default_compute_sa(rec.project))


def _gke_public(rec: AssetRecord) -> Optional[str]:
    if G.prop(rec, "privateClusterConfig", "enablePrivateEndpoint") or \
            G.prop(rec, "controlPlaneEndpointsConfig", "ipEndpointsConfig", "enablePublicEndpoint") is False:
        return None
    man = G.prop(rec, "masterAuthorizedNetworksConfig") or \
        G.prop(rec, "controlPlaneEndpointsConfig", "ipEndpointsConfig", "authorizedNetworksConfig") or {}
    if not man.get("enabled"):
        return "a public control plane with no authorized networks"
    blocks = [str(c.get("cidrBlock")) for c in man.get("cidrBlocks") or []]
    if G.internet_covering(blocks):
        return "a public control plane whose authorized networks admit the whole internet"
    return None


def workbench_accounts(rec: AssetRecord) -> List[Tuple[str, List[str]]]:
    """(email, scopes) of the account a Workbench instance runs as, in either API shape: the
    v2 ``gceSetup.serviceAccounts[]``, or the v1 ``serviceAccount`` / ``serviceAccountScopes``.
    Neither names one: the Compute Engine default account, as both APIs document."""
    data = rec.data if isinstance(rec.data, dict) else {}
    if "gceSetup" in data:
        accts = [(str(a.get("email") or ""), [str(x) for x in a.get("scopes") or []])
                 for a in G.prop(rec, "gceSetup", "serviceAccounts") or []]
    else:
        accts = [(str(G.prop(rec, "serviceAccount") or ""),
                  [str(x) for x in G.prop(rec, "serviceAccountScopes") or []])]
    accts = [(e, sc) for e, sc in accts if e]
    return accts or [(_default_compute_sa(rec.project), [])]


def _gke_sas(rec: AssetRecord) -> List[str]:
    out = []
    for p in G.prop(rec, "nodePools") or []:
        sa = str((p.get("config") or {}).get("serviceAccount") or "default")
        out.append(_default_compute_sa(rec.project) if sa == "default" else sa)
    if not out and G.prop(rec, "autopilot", "enabled"):
        out.append(_default_compute_sa(rec.project))
    return sorted(set(out))


def wif_admits_anyone(rec: AssetRecord) -> Tuple[Optional[str], Optional[str]]:
    """(why it admits anyone, None) or (None, why it does not) for a workload identity pool
    provider."""
    if str(G.prop(rec, "state") or "ACTIVE").upper() != "ACTIVE":
        return None, "the provider is not active"
    cond = str(G.prop(rec, "attributeCondition") or "").strip()
    if cond:
        claim = tenant_pin(cond)
        if claim:
            return None, f"an attribute condition compares {claim} to a fixed value ({cond[:60]})"
        # "true", "assertion.ref=='refs/heads/main'" and "x != ''" all were said to pin the
        # tenant. The condition is a CEL expression this does not evaluate, so whether it
        # does is not established (quality review 2026-11-20, #76).
        return None, Undecided(
            f"its attribute condition ({cond[:80]}) is not one recognised as pinning the "
            f"issuer's tenant, so whether it admits only your own workloads is not "
            f"established")
    issuer = str(G.prop(rec, "oidc", "issuerUri") or "")
    if G.prop(rec, "aws") is not None:
        return None, "an AWS account provider admits one account"
    host = issuer.split("//", 1)[-1].split("/", 1)[0].lower()
    if any(host == s or host.endswith("." + s) for s in SHARED_ISSUERS):
        return f"trusts the shared issuer {host} with no attribute condition", None
    if not issuer:
        return None, "no OIDC issuer stated"
    return None, f"a private issuer ({host})"


#: claims that identify the tenant (the GitHub owner or repository, the GitLab
#: namespace or project, an Azure tenant id, the subject) as the IAM docs' examples use them
_TENANT_CLAIMS = ("repository_owner_id", "repository_owner", "repository_id", "repository",
                  "namespace_id", "namespace_path", "project_id", "project_path", "tid",
                  "sub")
_PIN = re.compile(
    r"^\s*assertion\.(%s)\s*(==\s*(['\"])[^'\"]+\3|\.startsWith\(\s*(['\"])[^'\"]+\4\s*\))\s*$"
    % "|".join(_TENANT_CLAIMS))


def tenant_pin(cond: str) -> Optional[str]:
    """The tenant claim an attribute condition pins, or None. Recognised: one or more
    ``assertion.<claim> == 'literal'`` (or ``.startsWith('literal')``) terms joined by
    ``&&``, at least one of them on a tenant claim. Anything else, an ``||`` included, is
    not recognised: an OR can add a branch that admits anyone."""
    text = str(cond or "").strip()
    if not text or "||" in text:
        return None
    pinned = []
    for term in text.split("&&"):
        term = term.strip()
        while term.startswith("(") and term.endswith(")"):
            term = term[1:-1].strip()
        m = _PIN.match(term)
        if m:
            pinned.append(m.group(1))
    return f"assertion.{pinned[0]}" if pinned else None


def _wif_type(rec: AssetRecord) -> str:
    """Which kind of issuer a workload identity pool provider trusts: one of the four
    blocks the IAM API declares on it."""
    for kind in ("aws", "oidc", "saml", "x509"):
        if G.prop(rec, kind) is not None:
            return kind
    return ""


def _wif_pool(provider_name: str) -> str:
    """``projects/N/locations/global/workloadIdentityPools/POOL`` of a provider name."""
    name = str(provider_name or "")
    return name.split("/providers/")[0]


def _layers(outcome: str, deny: str = A.UNREADABLE) -> List[A.Layer]:
    return [A.Layer("iam-binding", A.GRANT, outcome),
            A.Layer("deny-policies", A.SUBTRACTIVE, deny)]


def build(snap: Snapshot, inv: Mapping[str, List[AssetRecord]],
          graph: Optional[SecurityGraph] = None) -> Build:
    """The access graph over the normalised inventory, extending ``graph`` (the
    vulnerability graph) when given."""
    g = graph if graph is not None else SecurityGraph()
    g.add_node(INTERNET, "InternetSource")
    kinds: Dict[str, str] = {}

    def node(nid: str, kind: str, **props) -> str:
        g.add_node(nid, kind, **props)
        kinds[nid] = kind
        return nid

    admins = {p: admin_node(p) for p in snap.projects}
    for p, a in admins.items():
        # the project id beside the number: an audit log names a project by its id, and
        # the cloud audit-log ingest places an entry against the scope by it (P7.1)
        pid = snap.project_ids.get(p)
        folders = [x.split("/", 1)[1] for x in snap.ancestors.get(p, []) if x.startswith("folders/")]
        node(a, "AdminCapability", scope=f"gcp.project.{p}", **({"project_id": pid} if pid else {}),
             **({"folders": folders} if folders else {}))

    customs = {str(G.prop(r, "name") or ""): r for r in inv.get("custom_roles", [])}
    hier = hierarchy_holdings(inv.get("resource_manager_iam", []))
    sa_iam = {r.id: r for r in inv.get("service_account_iam", [])}
    res = resource_holdings(inv.get("service_account_iam", []) + inv.get("bucket_iam", [])
                            + inv.get("secret_iam", []))
    # and the grants a store's own record carries rather than an IAM policy (R-14)
    for extra in (dataset_access_holdings(inv.get("bq_datasets", [])),
                  bucket_acl_holdings(inv.get("buckets", []))):
        for m, hs in extra.items():
            res.setdefault(m, []).extend(hs)
    sas_by_project: Dict[str, Set[str]] = {}
    sa_by_uid: Dict[str, str] = {}
    for r in inv.get("service_accounts", []):
        email = str(G.prop(r, "email") or r.name).lower()
        sas_by_project.setdefault(r.project, set()).add(email)
        uid = str(G.prop(r, "uniqueId") or "")
        if uid:
            sa_by_uid[uid] = email
    #: email -> the listing's uniqueId: the subject of the account's own ID tokens, which
    #: is what another cloud's trust names (engine/cnapp_stitch)
    uid_of_sa = {email: uid for uid, email in sa_by_uid.items()}
    unknown: Dict[str, str] = {}
    unknown_scope: Dict[str, Set[str]] = {}
    unread_above = unread_ancestors(snap, inv.get("resource_manager_iam", []))
    group_admins = _GroupAdmins(snap, hier, customs)
    above_unknown: Dict[str, List[str]] = {}

    def record_unknown(ident: str, where: str, why: str, *, replace: bool = False) -> None:
        """Record that ``ident`` holds a role nobody could decide, applying at ``where`` (a
        project number, a resource id, or ``*``)."""
        if replace:
            unknown[ident] = why
        else:
            unknown.setdefault(ident, why)
        unknown_scope.setdefault(ident, set()).add(where or "*")

    def account_of(rec_id: str) -> Tuple[str, bool]:
        """(email, resolved) of the account a service-account IAM record names. Cloud Asset
        Inventory names the asset ``.../serviceAccounts/<EMAIL>`` OR ``.../<UNIQUE_ID>``
        (R-11); an id joins its account through the listing's ``uniqueId``. An id the
        listing does not carry is returned unresolved, never drawn as if it were an email."""
        tail = _last(rec_id).lower()
        if "@" in tail:
            return tail, True
        if tail in sa_by_uid:
            return sa_by_uid[tail], True
        return tail, False

    def unresolved_account(uid: str, project: str) -> str:
        """The node for an account known only by a unique id nothing listed carries: its
        roles cannot be read, so whatever reaches it is undetermined, never a PASS."""
        nid = sa_node(uid)
        node(nid, K_SA, unique_id=uid, project=project, listed=False)
        record_unknown(nid, "*", f"service account {uid} is named only by a unique id no listed "
                                 f"account carries, so its roles are not established")
        return nid
    crowns: Set[str] = set()
    public_stores: Dict[str, str] = {}
    public_sql: Dict[str, str] = {}
    perimetered: Dict[str, str] = {}
    stores_by_project: Dict[Tuple[str, str], List[str]] = {}
    store_perimeter: Dict[str, str] = {}
    #: store -> its asset type (the service a perimeter restricts, for the ingress rules)
    store_asset: Dict[str, str] = {}

    # VPC Service Controls: the ENFORCED perimeters by project and the services each
    # restricts. A store inside a perimeter that restricts its service is reached from outside
    # the perimeter only through an ingress rule (``ingress_verdict``): a public setting is
    # open, conditioned or refused by them; an outside identity's read is unconditioned
    # only when a rule admits it from anywhere, and otherwise conditioned, never dropped.
    perims = GOV.perimeters_by_project(inv.get("service_perimeters", []))
    bridges = GOV.bridges_by_project(inv.get("service_perimeters", []))

    def bridge_between(home: str, project: str) -> str:
        """An enforced bridge holding both projects, or "". Google: a project must belong
        to a service perimeter before a bridge can connect it."""
        if not home or not project or not perims.get(home):
            return ""
        return next(iter(sorted(bridges.get(home, set()) & bridges.get(project, set()))), "")

    def bridge_note(home: str, project: str) -> str:
        if not home:
            return "the identity's home project is not known, so a perimeter bridge is not established"
        if not perims.get(home):
            return ("its home project is in no service perimeter, so no perimeter bridge can "
                    "connect it (Google: a project must belong to a service perimeter first)")
        return f"no perimeter bridge connects its home project to project {project}"
    ingress = GOV.perimeter_ingress(inv.get("service_perimeters", []))
    ingress_note: Dict[str, str] = {}
    perimeter_closed: Dict[str, Tuple[str, str]] = {}

    def group_admits(groups: Sequence[str], member: str) -> Tuple[str, str]:
        """Does one of ``groups`` (IAM v1 ``group:`` members) hold ``member``? "yes" with
        the group, "no", or "unknown" with why, from engine/gcp_reads
        workspace_group_member (members.hasMember: direct or nested)."""
        if not member.startswith("user:"):
            return "unknown", ("Google's group membership check (members.hasMember) covers "
                               "users only")
        rows = (getattr(snap, "reads", None) or {}).get("workspace_group_member")
        if rows is None:
            return "unknown", ("its members are not read (the connection has not opted in to "
                               "the Workspace directory read)")
        user, gaps = member[len("user:"):], []
        for grp in groups:
            row = next((r for r in rows if r.get("target") == f"{grp[len('group:'):]}/{user}"), None)
            if row is None or "item" not in row:
                gaps.append(f"{grp}: {(row or {}).get('gap') or 'no answer recorded'}")
            elif (row["item"] or {}).get("isMember") is True:
                return "yes", grp
        if gaps:
            return "unknown", "its membership could not be read (" + "; ".join(gaps) + ")"
        return "no", ""

    def ingress_verdict(perim: str, project: str, service: str,
                        member: Optional[str] = None) -> Tuple[str, str]:
        """Whether the perimeter's ingress rules admit an unauthenticated request from the
        internet to ``service`` in ``project`` (Google's ingress rules reference):
        identityType ANY_IDENTITY ("including unauthenticated requests"; ANY_USER_ACCOUNT and
        ANY_SERVICE_ACCOUNT do not), a source accessLevel "*" ("any network origin"),
        ingressTo resources "*" or the project or an ancestor, and an operation on the
        service ("*" for all services) with method "*". ``open`` when one rule does all of
        that; ``cond`` when one admits it only from an access level, to some methods, or
        through roles; ``closed`` when none does."""
        # ``member`` (an IAM v1 member, the form ingress identities use): the rule must
        # admit THAT identity: ANY_IDENTITY, ANY_SERVICE_ACCOUNT for a service account,
        # ANY_USER_ACCOUNT for a user, or the member named in ``identities``. A group named
        # there admits its members, whose membership is not read: conditioned.
        held = {f"projects/{project}"} | set(snap.ancestors.get(project, []))
        who = member or "unauthenticated requests"
        group_why = ""
        named_groups: List[str] = []
        best, why = "closed", (f"no ingress rule admits {who} from outside" if member else
                               "no ingress rule admits unauthenticated requests from outside")
        for pol in ingress.get(perim, []):
            frm = pol.get("ingressFrom") if isinstance(pol.get("ingressFrom"), Mapping) else {}
            to = pol.get("ingressTo") if isinstance(pol.get("ingressTo"), Mapping) else {}
            kind = str(frm.get("identityType") or "")
            named = {str(i) for i in frm.get("identities") or ()}
            via_group = False
            if member is None:
                if kind != "ANY_IDENTITY":
                    continue
            elif not (kind == "ANY_IDENTITY" or member in named
                      or (kind == "ANY_SERVICE_ACCOUNT" and member.startswith("serviceAccount:"))
                      or (kind == "ANY_USER_ACCOUNT" and member.startswith("user:"))):
                named_groups = sorted(i for i in named if i.startswith("group:"))
                if not named_groups:
                    continue
                answer, about = group_admits(named_groups, member)
                if answer == "no":
                    continue
                via_group = answer != "yes"
                group_why = about
            levels = [str(s.get("accessLevel")) for s in frm.get("sources") or ()
                      if isinstance(s, Mapping) and s.get("accessLevel")]
            if not levels:
                continue                  # projects, networks, PSC endpoints: not the internet
            res = {str(r) for r in to.get("resources") or ()}
            if "*" not in res and not res & held:
                continue
            title = str(pol.get("title") or "an ingress rule")
            ops = [o for o in to.get("operations") or () if isinstance(o, Mapping)
                   and str(o.get("serviceName") or "") in ("*", service)]
            if not ops:
                if to.get("roles"):
                    best, why = "cond", f"{title} admits unauthenticated requests through roles"
                continue
            whole = any(str(o.get("serviceName")) == "*" or any(
                str((m or {}).get("method") or "") == "*" for m in o.get("methodSelectors") or ())
                for o in ops)
            if via_group:
                best, why = "cond", (f"{title} admits {', '.join(named_groups)}: {group_why}, "
                                     f"so whether it admits {who} is not established")
                continue
            if "*" in levels and whole:
                return "open", f"{title} admits {who} from any network origin"
            best = "cond"
            why = (f"{title} admits {who} only from access level "
                   f"{next(lv for lv in levels if lv != '*')}" if "*" not in levels
                   else f"{title} admits {who} to some methods only")
        return best, why

    def perimeter_for(project: str, asset_type: str) -> str:
        service = GOV.STORE_SERVICES.get(asset_type, "")
        return next((n for n, svcs in perims.get(project, {}).items() if service in svcs), "")

    def public_edge(nid: str, project: str, asset_type: str, how: str, pap_unsettled: str = "") -> None:
        # A perimeter restricts a service's API. A bucket's or dataset's public read goes
        # through that API; a connection to a Cloud SQL public address does not, so the
        # perimeter conditions the first two and never the third. A bucket whose public
        # access prevention is not established is conditioned the same way (R-48).
        perim = perimeter_for(project, asset_type) if asset_type != "sqladmin.googleapis.com/Instance" else ""
        if perim:
            verdict, why = ingress_verdict(perim, project, GOV.STORE_SERVICES.get(asset_type, ""))
            if verdict == "closed":
                perimeter_closed[nid] = (perim, why)
                return                    # the perimeter refuses the public read
            if verdict == "open":
                g.add_edge(INTERNET, nid, "EXPOSED_TO", conditioned=bool(pap_unsettled), via=how,
                           perimeter=perim, ingress=why,
                           **({"public_access_prevention": pap_unsettled} if pap_unsettled else {}))
                return
            perimetered[nid] = perim
            ingress_note[nid] = why
        g.add_edge(INTERNET, nid, "EXPOSED_TO", conditioned=bool(perim or pap_unsettled), via=how,
                   **({"perimeter": perim, "ingress": ingress_note[nid]} if perim else {}),
                   **({"public_access_prevention": pap_unsettled} if pap_unsettled else {}))

    # ── stores ──
    # Public access prevention set by organization policy (R-48), one verdict per project.
    pap_of: Dict[str, Tuple[Optional[bool], str]] = {}

    def pap(project: str) -> Tuple[Optional[bool], str]:
        if project not in pap_of:
            pap_of[project] = public_access_prevention(snap, inv.get("org_policies", []), project)
        return pap_of[project]

    pap_unknown: Dict[str, str] = {}
    role_unknown: Dict[str, str] = {}
    bucket_iam = {r.name: r for r in inv.get("bucket_iam", [])}
    for b in inv.get("buckets", []):
        nid = node(b.id, K_BUCKET, name=b.name, project=b.project)
        crown = _crown(G.prop(b, "labels"))
        if crown:
            g.add_node(nid, K_BUCKET, crown_jewel=True, sensitivity=crown["sensitivity"])
            crowns.add(nid)
        stores_by_project.setdefault((b.project, K_BUCKET), []).append(nid)
        store_perimeter[nid] = perimeter_for(b.project, b.asset_type)
        store_asset[nid] = b.asset_type
        how = bucket_public(b, bucket_iam.get(b.name), customs)
        if isinstance(how, Undecided):
            role_unknown[nid] = str(how)        # not public, not private: not established
            how = None
        if how:
            # The bucket says ``inherited``: the constraint on its project or nearest
            # ancestor decides. Enforced, the public binding grants nothing.
            enforced, why = pap(b.project)
            if enforced is True:
                continue
            public_stores[nid] = how
            if enforced is None:
                pap_unknown[nid] = why
            public_edge(nid, b.project, b.asset_type, how, why if enforced is None else "")
    for d in inv.get("bq_datasets", []):
        nid = node(d.id, K_DATASET, name=d.name, project=d.project)
        crown = _crown(G.prop(d, "labels"))
        if crown:
            g.add_node(nid, K_DATASET, crown_jewel=True, sensitivity=crown["sensitivity"])
            crowns.add(nid)
        stores_by_project.setdefault((d.project, K_DATASET), []).append(nid)
        store_perimeter[nid] = perimeter_for(d.project, d.asset_type)
        store_asset[nid] = d.asset_type
        how = dataset_public(d)
        if how:
            public_stores[nid] = how
            public_edge(nid, d.project, d.asset_type, how)
    for s in inv.get("sql_instances", []):
        nid = node(s.id, K_SQL, name=s.name, project=s.project)
        crown = _crown(G.prop(s, "settings", "userLabels"))
        if crown:
            g.add_node(nid, K_SQL, crown_jewel=True, sensitivity=crown["sensitivity"])
            crowns.add(nid)
        stores_by_project.setdefault((s.project, K_SQL), []).append(nid)
        store_perimeter[nid] = perimeter_for(s.project, s.asset_type)
        store_asset[nid] = s.asset_type
        wide = sql_public(s)
        if wide:
            public_sql[nid] = wide
            public_edge(nid, s.project, s.asset_type, f"public address, authorized {wide}")
    for s in inv.get("secrets", []):
        nid = node(s.id, K_SECRET, name=s.name, project=s.project)
        crown = _crown(G.prop(s, "labels"))
        if crown:
            g.add_node(nid, K_SECRET, crown_jewel=True, sensitivity=crown["sensitivity"])
            crowns.add(nid)
        stores_by_project.setdefault((s.project, K_SECRET), []).append(nid)
        store_perimeter[nid] = perimeter_for(s.project, s.asset_type)
        store_asset[nid] = s.asset_type

    # ── identities and their edges ──
    def caps_of(member: str, project: str, *, resource: Optional[str] = None
                ) -> Tuple[Dict[str, bool], List[str]]:
        """{capability: conditioned} ``member`` holds over ``project`` (hierarchy bindings
        covering it, plus the public members' bindings) or over one ``resource``; and the
        roles that could not be decided."""
        chain = set(project_chain(snap, project))
        out: Dict[str, bool] = {}
        undecided: List[str] = []
        holdings: List[Holding] = []
        # A grant to allUsers / allAuthenticatedUsers is the public's, drawn once from the
        # GcpAnyUser entry (``PUBLIC``); it is not folded into every identity, or no
        # workload's own roles could ever be judged on their own.
        members = list(PUBLIC_MEMBERS) if member == PUBLIC else [member]
        for m in members:
            if resource is None:
                holdings += [h for h in hier.get(m, []) if h.node in chain]
            else:
                holdings += [h for h in res.get(m, []) if h.node == resource]
        granting: Dict[str, Set[str]] = {}
        for h in holdings:
            caps = role_caps(h.role, customs)
            if caps is None:
                undecided.append(h.role)
                continue
            for c in caps:
                out[c] = out.get(c, True) and h.conditioned
                granting.setdefault(c, set()).add(h.role)
        cap_roles[(member, project, resource)] = granting
        return out, undecided

    #: (member, project, resource) -> {capability: the roles that grant it}, for the deny
    #: layer (a deny need cover only what those roles hold)
    cap_roles: Dict[Tuple[str, str, Optional[str]], Dict[str, Set[str]]] = {}

    def add_cap_edge(src: str, dst: str, kind: str, conditioned: bool, *,
                     deny_by: Optional[tuple] = None, why: Sequence[str] = (),
                     **props) -> None:
        # why: the sentences that say why ``conditioned`` holds; with a conditional deny,
        # they are stored on the edge as ``why_conditioned``
        # deny_by: (the member, the project[, the roles that grant it, or {cap: roles}])
        # when the edge comes from an IAM binding; the deny-policies layer is then decided
        # from what was read, otherwise unreadable
        deny = A.UNREADABLE
        if deny_by:
            cap = str(props.get("capability") or "")
            granted = deny_by[2] if len(deny_by) > 2 else None
            if isinstance(granted, Mapping):
                granted = (set(granted.get(ACT_AS, ())) | set(granted.get(DEPLOY, ()))
                           if cap == "act_as+deploy" else granted.get(cap))
            deny = deny_outcome(snap, deny_by[0], cap, deny_by[1], roles=granted,
                                customs=customs)
        verdict = A.decide(_layers(A.ALLOWS_COND if conditioned else A.ALLOWS, deny))
        if verdict.verdict != A.DROP:
            reasons = list(why) if conditioned else []
            if "deny-policies" in verdict.conditioned_by:
                reasons.append(WHY_DENY_CONDITION)
            g.add_edge(src, dst, kind, conditioned=verdict.verdict == A.CONDITIONED,
                       unreadable=list(verdict.layers_unreadable), **props,
                       **({"why_conditioned": reasons}
                          if verdict.verdict == A.CONDITIONED and reasons else {}))

    def read_edge(ident: str, store: str, conditioned: bool, cap: str,
                  deny_by: Optional[Tuple[str, Optional[str]]] = None,
                  why: Sequence[str] = ()) -> None:
        """CAN_READ_DATA. When the store sits inside an enforced perimeter that restricts
        its service and the identity's home project is outside it, the read needs an
        ingress rule: one that admits the identity from any origin to the service makes it
        unconditioned, and so does an enforced perimeter bridge that holds both projects;
        otherwise it stays conditioned, with why. It is never dropped here: a service
        account can be used from a workload in another project, so its home project is not
        proof of where a request comes from."""
        why_grant = tuple(why)
        perim = store_perimeter.get(store, "")
        home = str(((g.node(ident) or {}).get("props") or {}).get("project") or "")
        outside = bool(perim) and perim not in perims.get(home, {})
        why = ""
        bridged: Dict[str, str] = {}
        if outside:
            member = deny_by[0] if deny_by else None
            project = str(((g.node(store) or {}).get("props") or {}).get("project") or "")
            service = GOV.STORE_SERVICES.get(store_asset.get(store, ""), "")
            # the public (allUsers, allAuthenticatedUsers) is admitted by ANY_IDENTITY only,
            # judged as unauthenticated requests; any narrower rule leaves it conditioned
            verdict, why = (ingress_verdict(perim, project, service) if member == PUBLIC
                            else ingress_verdict(perim, project, service, member) if member
                            else ("cond", "the identity's member is not known here"))
            # the public and a person have no project, so no bridge can connect them
            projectless = member == PUBLIC or str(member or "").startswith("user:")
            bridge = "" if verdict == "open" or projectless else bridge_between(home, project)
            if verdict == "open":
                outside = False
            elif bridge:
                outside = False
                bridged = {"perimeter": perim, "bridge": bridge}
            elif verdict == "closed" and not projectless:
                why += "; " + bridge_note(home, project)
        add_cap_edge(ident, store, "CAN_READ_DATA", conditioned or outside, capability=cap,
                     deny_by=deny_by, why=why_grant if conditioned else (),
                     **({"perimeter": perim, "ingress": why} if outside else bridged))

    def identity_edges(ident: str, member: str, project: str, label: str) -> None:
        """Every edge out of an identity (``member``, drawn as ``ident``) for one project."""
        caps, undecided = caps_of(member, project)
        if undecided:
            record_unknown(ident, project,
                           f"{label} holds role(s) {', '.join(sorted(set(undecided)))} whose "
                           f"capabilities are not decided (not in the predefined table, or a "
                           f"custom role not in the snapshot)", replace=True)
        admin = admins.get(project)
        by = (member, project, cap_roles.get((member, project, None), {}))
        if admin:
            if ADMIN in caps:
                add_cap_edge(ident, admin, "CAN_PRIVESC_TO", caps[ADMIN], capability=ADMIN,
                             deny_by=by, why=(WHY_IAM_CONDITION,))
            elif ROLE_EDIT in caps or ORGPOLICY in caps:
                edit = ROLE_EDIT in caps
                add_cap_edge(ident, admin, "CAN_PRIVESC_TO", True,
                             capability=ROLE_EDIT if edit else ORGPOLICY,
                             deny_by=by,
                             why=((WHY_ROLE_EDIT,) if edit else (WHY_ORGPOLICY,))
                             + ((WHY_IAM_CONDITION,) if caps[ROLE_EDIT if edit else ORGPOLICY]
                                else ()))
        # impersonation of every account in the project
        targets = sas_by_project.get(project, set()) - {member_email(member)}
        blocked = key_creation_blocked(snap, inv.get("org_policies", []), project)
        for cap in (IMPERSONATE, KEY):
            if cap not in caps:
                continue
            if cap == KEY and blocked:
                continue         # the constraint is a ceiling that provably removes it
            for t in sorted(targets):
                add_cap_edge(ident, sa_node(t), "CAN_ASSUME", caps[cap], capability=cap,
                             deny_by=by, why=(WHY_IAM_CONDITION,))
        if ACT_AS in caps and DEPLOY in caps:
            for t in sorted(targets):
                add_cap_edge(ident, sa_node(t), "CAN_ASSUME", caps[ACT_AS] or caps[DEPLOY],
                             capability="act_as+deploy", deny_by=by, why=(WHY_IAM_CONDITION,))
        if BUILD in caps:
            # The legacy Cloud Build account is a Google-managed service agent named by the
            # project NUMBER: it never appears in the account listing, so it is derived, not
            # looked up (R-12). Drawn through ``service_account`` so its own holdings (owner,
            # commonly) are drawn too, once.
            t = f"{project}@cloudbuild.gserviceaccount.com"
            if t != member_email(member):
                cb = service_account(t, project)
                node(cb, K_SA, google_managed=True)
                add_cap_edge(ident, cb, "CAN_ASSUME", caps[BUILD], capability=BUILD, deny_by=by,
                             why=(WHY_IAM_CONDITION,))
        if DM in caps:
            t = f"{project}@cloudservices.gserviceaccount.com"
            node(sa_node(t), K_SA, email=t, project=project, google_managed=True)
            add_cap_edge(ident, sa_node(t), "CAN_ASSUME", caps[DM], capability=DM,
                         why=(WHY_IAM_CONDITION,))
        # classified data in the project
        for kind, cap in _READS.items():
            if cap not in caps:
                continue
            for store in stores_by_project.get((project, kind), []):
                if store in crowns:
                    read_edge(ident, store, caps[cap] or kind == K_SQL, cap, deny_by=by,
                              why=((WHY_IAM_CONDITION,) if caps[cap] else ())
                              + ((WHY_SQL_LOGIN,) if kind == K_SQL else ()))

    def resource_edges(ident: str, member: str, *, skip_service_accounts: bool = False) -> None:
        """Edges from resource-level bindings: impersonation of one account, reads of one
        bucket or secret. ``skip_service_accounts`` leaves out the bindings on service
        accounts, for an identity whose service-account bindings are drawn elsewhere (a
        workload identity pool member: the federation section draws provider -> account)."""
        for h in res.get(member, []):
            if skip_service_accounts and (h.node in sa_iam or h.node.startswith("//iam.googleapis.com/")):
                continue
            caps = role_caps(h.role, customs)
            if caps is None:
                record_unknown(ident, h.node, f"{member} holds {h.role} on {h.node}, which is not decided")
                continue
            target_kind = kinds.get(h.node)
            if h.node in sa_iam or h.node.startswith("//iam.googleapis.com/"):
                email, resolved = account_of(h.node)
                home = sa_iam[h.node].project if h.node in sa_iam else ""

                def target() -> str:
                    return sa_node(email) if resolved else unresolved_account(email, home)
                if IMPERSONATE in caps or (KEY in caps and not key_creation_blocked(
                        snap, inv.get("org_policies", []), home)):
                    add_cap_edge(ident, target(), "CAN_ASSUME", h.conditioned,
                                 capability=IMPERSONATE if IMPERSONATE in caps else KEY,
                                 deny_by=(member, home or None, {h.role}))
                elif ACT_AS in caps:
                    # act-as on one account escalates only with a deploy permission somewhere
                    pcaps, _ = caps_of(member, home)
                    if DEPLOY in pcaps:
                        add_cap_edge(ident, target(), "CAN_ASSUME", h.conditioned,
                                     capability="act_as+deploy", deny_by=(member, home or None))
            elif target_kind in _STORE_KINDS and h.node in crowns and _READS[target_kind] in caps:
                read_edge(ident, h.node, h.conditioned, _READS[target_kind],
                          deny_by=(member, (g.node(h.node) or {}).get("props", {}).get("project"),
                                   {h.role}))

    drawn: Set[Tuple[str, str]] = set()

    def service_account(email: str, project: str) -> str:
        """The account's node, with its edges into EVERY project its hierarchy holdings
        cover (an owner at the organization reaches every project beneath), drawn once."""
        ident = node(sa_node(email), K_SA, email=email, project=project,
                     default=G.is_default_service_account(email),
                     unique_id=uid_of_sa.get(email))
        member = f"serviceAccount:{email}"
        first = (ident, "*") not in drawn
        drawn.add((ident, "*"))
        for p in sorted(set(snap.projects) | {project}):
            if p and (ident, p) not in drawn:
                drawn.add((ident, p))
                identity_edges(ident, member, p, f"service account {email}")
                if p in unread_above:
                    # A role granted above the scanned scope is not in this snapshot,
                    # so "reaches no admin" is not established for this project. Kept
                    # apart and merged last: a more specific reason wins.
                    above_unknown.setdefault(ident, []).append(p)
        if first:
            resource_edges(ident, member)
        return ident

    def agent_identity(eff: str, project: str) -> str:
        """An Agent Engine agent's own identity, with the holdings bound to it by name
        (``principal://EFFECTIVE_IDENTITY``) and to every agent of its trust domain
        (``principalSet://<trust domain>/*``), in every project, as an account's."""
        ident = node(f"ow:gcp:agent:{eff}", K_AGENT_IDENTITY, name=eff.rsplit("/", 1)[-1],
                     project=project, principal=f"principal://{eff}")
        members = (f"principal://{eff}", f"principalSet://{eff.split('/', 1)[0]}/*")
        if (ident, "*") in drawn:
            return ident
        drawn.add((ident, "*"))
        for p in sorted(set(snap.projects) | {project}):
            for m in members:
                identity_edges(ident, m, p, f"agent identity {eff}")
            if p in unread_above:
                above_unknown.setdefault(ident, []).append(p)
        for m in members:
            resource_edges(ident, m)
        return ident

    # every listed service account, so an impersonation target has its own edges
    for r in inv.get("service_accounts", []):
        service_account(str(G.prop(r, "email") or r.name).lower(), r.project)
    # and every service account a binding names that the listing does not carry (another
    # project's, a Google-managed agent, a listing that was truncated): drawn with the
    # holdings this snapshot shows for it, in every project those holdings cover
    numbers_by_id = {pid: num for num, pid in snap.project_ids.items()}
    for member in sorted(set(hier) | set(res)):
        if not member.startswith("serviceAccount:"):
            continue
        email = member_email(member)
        if sa_node(email) in kinds:
            continue
        home = numbers_by_id.get(email.split("@", 1)[-1].split(".", 1)[0], "")
        node(sa_node(email), K_SA, email=email, project=home,
             default=G.is_default_service_account(email), listed=False)
        for p in snap.projects:
            if (sa_node(email), p) not in drawn:
                drawn.add((sa_node(email), p))
                identity_edges(sa_node(email), member, p, f"service account {email}")
        resource_edges(sa_node(email), member)

    # Google accounts that hold a role: identities, drawn with the holdings the snapshot
    # shows for them. A person's sign-in is not an entry here, so they start no ranked
    # path; their edges say what each person can reach, and a read from outside a perimeter
    # is decided by the ingress rules for THAT user (a group a rule names is checked with
    # engine/gcp_reads workspace_group_member when the connection opts in).
    for member in sorted(set(hier) | set(res)):
        if not member.startswith("user:"):
            continue
        email = member_email(member)
        if not email:
            continue
        uid = node(user_node(email), K_USER, email=email, name=email)
        for p in snap.projects:
            identity_edges(uid, member, p, f"user {email}")
        resource_edges(uid, member)

    # ── workloads ──
    exposed: Dict[str, str] = {}
    maybe: Dict[str, str] = {}
    firewalls = inv.get("firewalls", [])
    policies = inv.get("firewall_policies", [])
    # the networks' enforcement order (R-45); a listing that was not read leaves it open
    networks = None if "networks" in snap.gaps else inv.get("networks", [])
    for inst in inv.get("instances", []):
        nid = node(inst.id, K_INSTANCE, name=inst.name, project=inst.project)
        v = exposure(inst, firewalls, policies, project_chain(snap, inst.project), networks,
                     snap.project_ids)
        if v.reachable:
            exposed[nid] = _ports_text(v.ports)
            g.add_edge(INTERNET, nid, "EXPOSED_TO", conditioned=False, ports=exposed[nid])
        elif v.undetermined and v.blocking_gate is None:
            # undetermined only when no closed gate decided it: an instance with no
            # external address is not exposed, whatever its firewall says (R-47)
            maybe[nid] = f"its exposure could not be determined ({', '.join(v.undetermined)})"
        for email, scopes in _instance_sas(inst):
            ident = service_account(email.lower(), inst.project)
            ceiling = not any(G.is_cloud_platform_scope(s) for s in scopes)
            g.add_edge(nid, ident, "HAS_ROLE", conditioned=ceiling, via="instance metadata",
                       scopes_ceiling=ceiling)
    run_iam = {r.id: r for r in inv.get("run_service_iam", [])}
    for svc in inv.get("run_services", []):
        nid = node(svc.id, K_RUN, name=svc.name, project=svc.project)
        how = _run_public(svc, run_iam.get(svc.id), customs)
        if isinstance(how, Undecided):
            maybe[nid] = f"whether the public may invoke it is not established ({how})"
            kinds.setdefault(nid, K_RUN)
            how = None
        if how:
            exposed[nid] = f"unauthenticated invoke ({how})"
            g.add_edge(INTERNET, nid, "EXPOSED_TO", conditioned=False, via=how)
        ident = service_account(_run_sa(svc).lower(), svc.project)
        g.add_edge(nid, ident, "HAS_ROLE", conditioned=False, via="runtime service account")
    fn_iam = {r.id: r for r in inv.get("function_iam", [])}
    for fn in inv.get("functions", []):
        nid = node(fn.id, K_FUNCTION, name=fn.name, project=fn.project)
        how = _function_public(fn, fn_iam.get(fn.id), customs)
        if isinstance(how, Undecided):
            maybe[nid] = f"whether the public may invoke it is not established ({how})"
            kinds.setdefault(nid, K_FUNCTION)
            how = None
        if how:
            exposed[nid] = f"unauthenticated invoke ({how})"
            g.add_edge(INTERNET, nid, "EXPOSED_TO", conditioned=False, via=how)
        ident = service_account(_function_sa(fn, snap).lower(), fn.project)
        g.add_edge(nid, ident, "HAS_ROLE", conditioned=False, via="runtime service account")
    for cl in inv.get("gke_clusters", []):
        nid = node(cl.id, K_GKE, name=cl.name, project=cl.project,
                   workload_pool=str(G.prop(cl, "workloadIdentityConfig", "workloadPool") or "")
                   or None, oidc_issuer=gke_issuer(cl) or None,
                   autopilot=(True if G.prop(cl, "autopilot", "enabled") is True else None))
        how = _gke_public(cl)
        if how:
            exposed[nid] = how
            g.add_edge(INTERNET, nid, "EXPOSED_TO", conditioned=False, via=how)
        for email in _gke_sas(cl):
            ident = service_account(email.lower(), cl.project)
            g.add_edge(nid, ident, "HAS_ROLE", conditioned=True, via="node pool service account",
                       reason="a workload in the cluster must be compromised first")

    # ── AI resources (AI-SPM, GCP-AI-21/22) ──
    # Each AI resource -HAS_ROLE-> the account its code runs as, drawn through
    # ``service_account`` so the account's own edges are there. No EXPOSED_TO is drawn: no
    # ingress is claimed, so no internet path starts here and the ranked paths are unchanged.
    ai_unstated: Dict[str, str] = {}
    for ep in inv.get("vertex_endpoints", []):
        nid = node(ep.id, K_VERTEX_ENDPOINT, name=str(G.prop(ep, "displayName") or ep.name),
                   project=ep.project)
        for m in G.prop(ep, "deployedModels") or []:
            email = str(m.get("serviceAccount") or "").lower()
            if not email:
                ai_unstated[nid] = ("a model deployed on it names no service account, so it "
                                    "runs as a Google-managed service agent whose grants are "
                                    "not decided")
                continue
            ident = service_account(email, ep.project)
            g.add_edge(nid, ident, "HAS_ROLE", conditioned=False,
                       via="deployed model service account")
    for nb in inv.get("notebook_instances", []):
        if nb.asset_type != "notebooks.googleapis.com/Instance":
            continue
        nid = node(nb.id, K_WORKBENCH, name=nb.name, project=nb.project)
        for email, scopes in workbench_accounts(nb):
            ident = service_account(email.lower(), nb.project)
            ceiling = bool(scopes) and not any(G.is_cloud_platform_scope(x) for x in scopes)
            g.add_edge(nid, ident, "HAS_ROLE", conditioned=ceiling, via="instance metadata",
                       scopes_ceiling=ceiling)
    # Agent Engine: the ReasoningEngine's spec says who its code runs as (aiplatform v1
    # GoogleCloudAiplatformV1ReasoningEngineSpec): ``serviceAccount``, or, when it is not
    # set, the project's Vertex AI Reasoning Engine Service Agent; ``identityType``
    # AGENT_IDENTITY means its own agent identity instead. Only a named account is followed.
    for ae in inv.get("vertex_agent_engines", []):
        nid = node(ae.id, K_AGENT_ENGINE, name=str(G.prop(ae, "displayName") or ae.name),
                   project=ae.project, ai_kind="vertex_agent_engine",
                   framework=str(G.prop(ae, "spec", "agentFramework") or "") or None)
        email = str(G.prop(ae, "spec", "serviceAccount") or "").strip().lower()
        if str(G.prop(ae, "spec", "identityType") or "").upper() == "AGENT_IDENTITY":
            eff = str(G.prop(ae, "spec", "effectiveIdentity") or "").strip()
            if not eff:
                ai_unstated[nid] = ("it runs as its own agent identity, which the record does "
                                    "not name (spec.effectiveIdentity), so its grants are not "
                                    "matched")
            else:
                g.add_edge(nid, agent_identity(eff, ae.project), "HAS_ROLE", conditioned=False,
                           via="agent identity")
                domain = eff.split("/", 1)[0]
                odd = sorted(m for m in set(hier) | set(res)
                             if m.startswith(f"principalSet://{domain}/")
                             and m != f"principalSet://{domain}/*")
                if odd:
                    ai_unstated[nid] = (f"a role is granted to an attribute-based set of its "
                                        f"trust domain's agents ({odd[0]}), which is not "
                                        f"matched to one agent")
        elif email:
            g.add_edge(nid, service_account(email, ae.project), "HAS_ROLE", conditioned=False,
                       via="agent service account")
        else:
            ai_unstated[nid] = ("it names no service account, so it runs as the Vertex AI "
                                "Reasoning Engine Service Agent, whose grants are not decided")
    for da in inv.get("dialogflow_agents", []):
        node(da.id, K_DIALOGFLOW_AGENT, name=str(G.prop(da, "displayName") or da.name),
             project=da.project, ai_kind="dialogflow_cx_agent")

    # ── federation entries ──
    def norm_pool(pool: str) -> str:
        """A pool path with its project as a NUMBER, the form IAM members use; a provider
        name or a member naming the project by id is mapped through the snapshot."""
        parts = str(pool or "").split("/")
        if len(parts) > 1 and parts[0] == "projects" and parts[1] in numbers_by_id:
            parts[1] = numbers_by_id[parts[1]]
        return "/".join(parts)

    wif_entries: Dict[str, str] = {}
    wif_scoped: Dict[str, str] = {}
    providers_by_pool: Dict[str, List[str]] = {}
    for prov in inv.get("wif_providers", []):
        why, not_why = wif_admits_anyone(prov)
        # What the provider trusts, stated on its node for the cross-cloud stitcher
        # (engine/cnapp_stitch): which kind of issuer, which AWS account, whether an
        # attribute condition narrows it, whether it is in use at all.
        active = (str(G.prop(prov, "state") or "ACTIVE").upper() == "ACTIVE"
                  and not G.prop(prov, "disabled"))
        nid = node(prov.id, K_WIF, name=prov.name, project=prov.project,
                   issuer=str(G.prop(prov, "oidc", "issuerUri") or ""),
                   provider_type=_wif_type(prov), active=active,
                   aws_account=str(G.prop(prov, "aws", "accountId") or "") or None,
                   attribute_condition=str(G.prop(prov, "attributeCondition") or "").strip()
                   or None)
        pool = _wif_pool(G.prop(prov, "name"))
        if pool:
            providers_by_pool.setdefault(norm_pool(pool), []).append(nid)
        if why:
            wif_entries[nid] = why
            g.add_edge(INTERNET, nid, "EXPOSED_TO", conditioned=False, via=why)
        else:
            wif_scoped[nid] = not_why if isinstance(not_why, Undecided) else (not_why or "")
        if not pool or not (why or active):
            continue
        pool_member = f"principalSet://iam.googleapis.com/{pool}/*"
        for rec in inv.get("service_account_iam", []):
            for b in rec.iam.get("bindings") or ():
                caps = role_caps(str(b.get("role") or ""), customs)
                if not caps or IMPERSONATE not in caps:
                    continue
                for m in b.get("members") or ():
                    m = str(m)
                    if m == pool_member:
                        cond = bool(b.get("condition"))
                    elif m.startswith(f"principalSet://iam.googleapis.com/{pool}/") or \
                            m.startswith(f"principal://iam.googleapis.com/{pool}/"):
                        cond = True       # scoped to an attribute or a subject
                    else:
                        continue
                    email, resolved = account_of(rec.id)
                    ident = service_account(email, rec.project) if resolved \
                        else unresolved_account(email, rec.project)
                    # A provider that admits nobody this scan can name is not an entry, so
                    # its edge is drawn for the record and conditioned. Where that is the
                    # ONLY reason (the whole pool, an unconditioned binding), the edge says
                    # so: the stitcher lifts it once it has drawn who does come through.
                    add_cap_edge(nid, ident, "CAN_ASSUME", cond or not why,
                                 capability="workload identity federation",
                                 why=(((WHY_IAM_CONDITION,) if m == pool_member and cond else
                                       ("the binding admits only the pool identities with one "
                                        "attribute or subject, which the scan cannot show "
                                        "anyone holds",) if cond else ())
                                      + (() if why else
                                         ("the provider admits nobody this scan can name",))),
                                 **({} if why or cond else {"gate": "provider"}))

    # ── workload identity pool members bound DIRECTLY (direct resource access) ──
    # A pool member holding a role on the hierarchy, a bucket or a secret needs no service
    # account: the pool's federated token carries the role itself. Each such member is an
    # identity of its own, with the same capability edges an account gets. A member that
    # holds roles only on service accounts is the federation block above (provider ->
    # account), so its service-account bindings are not drawn twice.
    wif_direct: Dict[str, List[str]] = {}
    pool_bindings: Dict[str, List[Tuple[str, str]]] = {}

    def _off_account(hs: Sequence[Holding]) -> bool:
        return any(not (h.node in sa_iam or h.node.startswith("//iam.googleapis.com/")) for h in hs)

    direct_members = sorted({m for m in hier if parse_pool_member(m)}
                            | {m for m, hs in res.items() if parse_pool_member(m) and _off_account(hs)})
    for member in direct_members:
        raw_pool, narrowing = parse_pool_member(member)
        pool = norm_pool(raw_pool)
        whole = narrowing == "*"
        ident = node(federated_node(member), K_FEDERATED,
                     name=f"{pool.rsplit('/', 1)[-1]} ({'every identity of the pool' if whole else narrowing})",
                     pool=pool, member=member, narrowed_by="" if whole else narrowing,
                     project=pool.split("/")[1] if pool.startswith("projects/") else "")
        pool_bindings[ident] = sorted({(h.role, h.node) for h in hier.get(member, [])})
        for p in snap.projects:
            identity_edges(ident, member, p, f"workload identity pool member {member}")
        resource_edges(ident, member, skip_service_accounts=True)
        for prov_nid in providers_by_pool.get(pool, []):
            # Unconditioned only when the provider admits anyone AND the member is the whole
            # pool. A narrowing (an attribute, a group, a subject) is a condition nobody can
            # prove holds, even one the issuer lets anyone mint: it downgrades, never drops.
            # A provider that does not admit anyone is not an entry (no EXPOSED_TO), so its
            # conditioned edge is drawn for the record and starts no path.
            add_cap_edge(prov_nid, ident, "CAN_ASSUME", prov_nid not in wif_entries or not whole,
                         capability="workload identity federation", binding="direct",
                         why=((() if whole else
                               (f"the member is narrowed to {narrowing}, a condition the scan "
                                f"cannot show anyone meets",))
                              + (() if prov_nid in wif_entries else
                                 ("the provider admits nobody this scan can name",))),
                         **({} if whole else {"narrowed_by": narrowing}),
                         **({"gate": "provider"} if whole and prov_nid not in wif_entries
                            else {}))
            wif_direct.setdefault(prov_nid, []).append(ident)

    # ── workforce identity pool groups (people, federated from an identity provider) ──
    # A workforce pool is how an organisation's people sign in with their own identity
    # provider. A binding to one of its GROUPS gives every member the role, and the group
    # id in the member is the identity provider's own (an Entra group's object id by
    # default), which is what the cross-cloud stitcher (engine/cnapp_stitch) compares with
    # the groups a connected directory read. The node has no edge in: nothing here exposes
    # a person, so it starts no path and moves no GCP-PATH row.
    for member in sorted({m for m in hier if parse_workforce_group(m)}
                         | {m for m in res if parse_workforce_group(m)}):
        pool, group_id = parse_workforce_group(member)
        ident = node(workforce_node(member), K_WORKFORCE,
                     name=f"{pool.rsplit('/', 1)[-1]} group {group_id}", pool=pool,
                     group_id=group_id, member=member)
        for p in snap.projects:
            identity_edges(ident, member, p, f"workforce pool group {member}")
        resource_edges(ident, member)
        # A role whose capabilities are not decided is recorded against the node. Nothing
        # exposed reaches a workforce group, so no GCP-PATH row would ever say so: it is
        # kept on the node, for the cross-cloud view's "what this group reaches".
        if unknown.get(ident):
            g.add_node(ident, K_WORKFORCE, undetermined=unknown[ident])

    # ── GKE Workload Identity: a Kubernetes ServiceAccount that may act as an account ──
    # Read from Google's side (decision #6): the binding on the service account names the
    # ServiceAccount, by namespace and name, in the project's workload pool. A pod
    # annotation is never read. EVERY cluster of the pool's project shares the pool, so one
    # binding admits that namespace and name in each of them ("identity sameness"): the
    # trust is stated once per cluster the inventory holds, with that cluster's issuer, for
    # the cross-cloud stitcher to match against a connected cluster (engine/cnapp_stitch).
    # In this cloud the cluster itself reaches the account, CONDITIONED: a pod running as
    # that ServiceAccount must be compromised or created first.
    clusters_by_pool: Dict[str, List[Tuple[str, AssetRecord]]] = {}
    for cl in inv.get("gke_clusters", []):
        pool = str(G.prop(cl, "workloadIdentityConfig", "workloadPool") or "").lower()
        if pool:
            clusters_by_pool.setdefault(pool, []).append((cl.id, cl))
    gke_trusts: Dict[str, List[dict]] = {}
    for rec in inv.get("service_account_iam", []):
        for b in rec.iam.get("bindings") or ():
            role = str(b.get("role") or "")
            caps = role_caps(role, customs)
            if caps is not None and IMPERSONATE not in caps:
                continue
            for m in b.get("members") or ():
                parsed = parse_gke_member(str(m))
                if not parsed:
                    continue
                pool, ns, name = parsed[0].lower(), parsed[1], parsed[2]
                email, resolved = account_of(rec.id)
                ident = service_account(email, rec.project) if resolved \
                    else unresolved_account(email, rec.project)
                why = []
                if caps is None:
                    why.append(f"what {role} confers is not decided")
                if b.get("condition"):
                    why.append("the binding carries an IAM condition, which is not evaluated")
                base = {"pool": pool, "role": role,
                        **({"unevaluated": "; ".join(why)} if why else {})}
                rows = gke_trusts.setdefault(ident, [])
                if not (ns and name):
                    rows.append({**base, "issuer": "", "subject": "",
                                 "unsupported": f"the binding admits a set of the pool's "
                                                f"identities ({m}), which is not expanded"})
                    continue
                subject = f"system:serviceaccount:{ns}:{name}"
                held = clusters_by_pool.get(pool, [])
                if not held:
                    rows.append({**base, "issuer": "", "subject": subject,
                                 "unsupported": f"no cluster of workload pool {pool} is in "
                                                f"the scanned inventory, so which cluster's "
                                                f"ServiceAccounts hold this account is not "
                                                f"established"})
                for cl_id, cl in held:
                    rows.append({**base, "issuer": gke_issuer(cl), "subject": subject,
                                 "cluster": cl.name})
                    g.add_edge(cl_id, ident, "HAS_ROLE", conditioned=True,
                               via=f"workload identity ({ns}/{name})",
                               reason=f"a pod running as {ns}/{name} must be compromised "
                                      f"or created first")
    for ident, rows in gke_trusts.items():
        uniq = sorted({json.dumps(r, sort_keys=True) for r in rows})
        g.add_node(ident, (g.node(ident) or {}).get("kind") or K_SA,
                   gke_trusts=[json.loads(r) for r in uniq])

    # ── the public as a principal ──
    public_bindings: Dict[str, List[Tuple[str, str, str]]] = {}
    for p in snap.projects:
        chain = set(project_chain(snap, p))
        rows = [(m, h.role, h.node) for m in PUBLIC_MEMBERS for h in hier.get(m, []) if h.node in chain]
        if rows:
            public_bindings[p] = sorted(rows)
    public_nodes: Dict[str, List[Tuple[str, str]]] = {}
    for rec in inv.get("resource_manager_iam", []):
        hits = [(str(m), str(b.get("role") or "")) for b in (rec.iam.get("bindings") or ())
                for m in (b.get("members") or ()) if str(m) in PUBLIC_MEMBERS]
        if hits:
            public_nodes[rec.id] = sorted(hits)
    if any(m in hier for m in PUBLIC_MEMBERS):
        node(ANYONE, K_ANYONE, name="allUsers / allAuthenticatedUsers")
        g.add_edge(INTERNET, ANYONE, "EXPOSED_TO", conditioned=False, via="any Google account")
        for p in public_bindings:
            identity_edges(ANYONE, PUBLIC, p, "the public")

    for ident, projects in above_unknown.items():
        for p in projects:
            record_unknown(ident, p, unread_above[p])
    return Build(deny_note=deny_note(snap),
                 graph=g, admins=admins, crowns=crowns, exposed=exposed, maybe=maybe,
                 unknown=unknown, public_stores=public_stores, public_sql=public_sql,
                 wif_entries=wif_entries, wif_scoped=wif_scoped, public_bindings=public_bindings,
                 public_nodes=public_nodes, perimetered=perimetered, kinds=kinds,
                 ingress_note=ingress_note, perimeter_closed=perimeter_closed,
                 wif_direct=wif_direct, pool_bindings=pool_bindings, unknown_scope=unknown_scope,
                 pap_unknown=pap_unknown, ai_unstated=ai_unstated,
                 role_unknown=role_unknown,
                 group_admins={p: group_admins.get_for(p) for p in snap.projects
                               if group_admins.get_for(p)})


def member_email(member: str) -> str:
    return G.member_email(member).lower()


# ── the analysis ─────────────────────────────────────────────────────────────────────
@dataclass
class Analysis:
    graph: SecurityGraph
    paths: List[C.AttackPath]
    chokes: List[C.ChokePoint]
    rows: List[Tuple[str, str, str, str]] = field(default_factory=list)   # status, id, resource, msg
    not_evaluated: Dict[str, str] = field(default_factory=dict)
    denied: Dict[str, str] = field(default_factory=dict)
    #: what the ranked paths and choke points could not cover, for the scan's caveats
    caveats: List[str] = field(default_factory=list)


def _uncond(e) -> bool:
    return not (e.get("props") or {}).get("conditioned")


def _named(g: SecurityGraph, nid: str) -> str:
    n = g.node(nid) or {}
    return str((n.get("props") or {}).get("name") or (n.get("props") or {}).get("email") or nid)


def _scope_of(g: SecurityGraph, admin: str) -> str:
    return str(((g.node(admin) or {}).get("props") or {}).get("scope") or admin)


def admin_routes(g: SecurityGraph, admins: Iterable[str], sources: Iterable[str]
                 ) -> Dict[Tuple[str, str], bool]:
    """{(source, admin): conditioned} for every admin each source reaches over the path
    edges. Decided by reachability, never read off the ranked (capped) list: an unconditioned
    route wins over a conditioned one."""
    admins = set(admins)
    out: Dict[Tuple[str, str], bool] = {}
    for src in sorted(sources):
        clean = set(g.reachable(src, VOCAB.path_edges, max_hops=64, edge_filter=_uncond)) & admins
        any_ = set(g.reachable(src, VOCAB.path_edges, max_hops=64)) & admins
        for a in any_:
            out[(src, a)] = a not in clean
    return out


def _routes_rows(check: str, b: Build, g: SecurityGraph, kind: str, found, sources: Dict[str, str],
                 what: str, none_pass: str, none_info: str, always_conditioned: bool = False
                 ) -> List[Tuple[str, str, str, str]]:
    rows = []
    for src in sorted(sources):
        hits = sorted(((a, c) for (s, a), c in found.items() if s == src), key=lambda x: x[0])
        name = _named(g, src)
        if hits:
            for admin, cond in hits:
                note = " (a hop on the path carries a condition)" if (cond or always_conditioned) else ""
                rows.append(("FAIL", check, src,
                             f"{name} is reachable from the internet ({sources[src]}), and its service "
                             f"account {what} {_scope_of(g, admin)}{note}{b.deny_note}"))
        elif src in b.unknown or any(n in b.unknown for n in g.reachable(src, VOCAB.path_edges, max_hops=64)):
            why = b.unknown.get(src) or next(b.unknown[n] for n in g.reachable(src, VOCAB.path_edges, max_hops=64)
                                             if n in b.unknown)
            rows.append(("WARN", check, src, f"NOT EVALUATED — {name} is reachable from the internet and {why}"))
        else:
            rows.append(("PASS", check, src,
                         f"{name} is reachable from the internet ({sources[src]}); its service account "
                         f"reaches no project admin"))
    for src, why in sorted(b.maybe.items()):
        if b.kinds.get(src) != kind:
            continue
        hits = sorted(a for (s, a) in found if s == src)
        if hits:
            rows.append(("WARN", check, src,
                         f"NOT EVALUATED — {_named(g, src)}'s service account {what} "
                         f"{', '.join(_scope_of(g, a) for a in hits)}, but {why}"))
            continue
        # Its exposure is undetermined AND whether its account reaches an admin is too: the
        # summary PASS below would claim both facts (R-47).
        reach = sorted(set(g.reachable(src, VOCAB.path_edges, max_hops=64)) | {src})
        unk = next((b.unknown[n] for n in reach if n in b.unknown), None)
        if unk:
            rows.append(("WARN", check, src,
                         f"NOT EVALUATED — {_named(g, src)}: {why}, and {unk}"))
    if rows:
        return rows
    if not any(k == kind for k in b.kinds.values()):
        return [("INFO", check, "", none_info)]
    return [("PASS", check, "", none_pass)]


def _ai_rows(b: Build, g: SecurityGraph) -> List[Tuple[str, str, str, str]]:
    """GCP-AI-21 (an AI resource's account can make itself a project administrator) and
    GCP-AI-22 (it can read a classified store), one verdict per AI resource, DECIDED BY
    REACHABILITY from the resource's node, never off the capped ranked list. An identity
    that is not established, or a role nobody could decide on the way, is a WARN."""
    ai = sorted(n for n, k in b.kinds.items() if k in _AI_KINDS)
    if not ai:
        msg = "No Vertex AI endpoints, Workbench instances or Agent Engine agents in scope"
        return [("INFO", "GCP-AI-21", "", msg), ("INFO", "GCP-AI-22", "", msg)]
    admins = set(b.admins.values())
    rows: List[Tuple[str, str, str, str]] = []
    for src in ai:
        what = _AI_WHAT[b.kinds[src]]
        name = f"{_named(g, src)} ({what})"
        if not g.out_edges(src, {"HAS_ROLE"}) and src not in b.ai_unstated:
            # An endpoint with nothing deployed: no code runs there under any account.
            for check in ("GCP-AI-21", "GCP-AI-22"):
                rows.append(("PASS", check, src, f"{name} has no model deployed, so nothing "
                                                 f"runs under a service account there"))
            continue
        reach_a = g.reachable(src, VOCAB.path_edges, max_hops=64)
        reach_u = g.reachable(src, VOCAB.path_edges, max_hops=64, edge_filter=_uncond)
        unstated = b.ai_unstated.get(src)
        undecided = unstated or next((b.unknown[n] for n in sorted(reach_a) if n in b.unknown),
                                     None)
        hits = sorted(admins & set(reach_a))
        for a in hits:
            note = "" if a in reach_u else " (a hop on the route carries a condition)"
            rows.append(("FAIL", "GCP-AI-21", src,
                         f"{name}'s service account can make itself an administrator of "
                         f"{_scope_of(g, a)}{note}{b.deny_note}"))
        if not hits:
            rows.append(("WARN", "GCP-AI-21", src,
                         f"NOT EVALUATED — whether {name} reaches a project administrator is "
                         f"not decided: {undecided}") if undecided else
                        ("PASS", "GCP-AI-21", src,
                         f"{name}'s service account reaches no project administrator"
                         f"{b.deny_note}"))
        stores = sorted(set(reach_a) & b.crowns)
        for store in stores:
            note = "" if store in reach_u else " (a hop on the route carries a condition)"
            rows.append(("FAIL", "GCP-AI-22", src,
                         f"{name}'s service account can read classified {_named(g, store)}"
                         f"{note}{b.deny_note}"))
        if stores:
            continue
        # A role nobody could decide, held where a classified store is, may read it.
        open_ = None
        for n in sorted(set(reach_a)):
            if n not in b.unknown:
                continue
            where = b.unknown_scope.get(n) or {"*"}
            for store in sorted(b.crowns):
                project = str(((g.node(store) or {}).get("props") or {}).get("project") or "")
                if "*" in where or store in where or (project and project in where):
                    open_ = b.unknown[n]
                    break
            if open_:
                break
        if unstated or open_:
            rows.append(("WARN", "GCP-AI-22", src,
                         f"NOT EVALUATED — whether {name} reads classified data is not "
                         f"decided: {unstated or open_}"))
        elif not b.crowns:
            rows.append(("PASS", "GCP-AI-22", src,
                         f"{name}'s service account reads no classified store: no data store "
                         f"in scope carries a classification label"))
        else:
            rows.append(("PASS", "GCP-AI-22", src,
                         f"{name}'s service account reads no classified store{b.deny_note}"))
    return rows


def analyze(snap: Snapshot, inv: Mapping[str, List[AssetRecord]],
            graph: Optional[SecurityGraph] = None) -> Analysis:
    """Every path check over the inventory, the ranked paths and the choke points."""
    b = build(snap, inv, graph)
    g = b.graph
    kind_of = lambda n: b.kinds.get(n) or (g.node(n) or {}).get("kind")      # noqa: E731
    scope = snap.scope_uid
    rows: List[Tuple[str, str, str, str]] = []
    not_eval: Dict[str, str] = {}
    denied: Dict[str, str] = {}

    def gapped(check: str) -> bool:
        gs = [f for f in INPUTS[check] if f in snap.gaps]
        if not gs:
            return False
        why = "; ".join(f"{f}: {snap.gaps[f]}" for f in gs)
        rows.append(("INFO", check, scope, f"NOT EVALUATED — the path is missing {why}"))
        not_eval[check] = why
        refused = [snap.denied[f] for f in gs if f in snap.denied]
        if refused:
            denied[check] = refused[0]
        return True

    admins = set(b.admins.values())
    exposed_by_kind = {k: {n: how for n, how in b.exposed.items() if b.kinds.get(n) == k}
                       for k in _WORKLOAD_KINDS}
    all_sources = set(b.exposed) | set(b.maybe) | set(b.wif_entries)
    found = admin_routes(g, admins, all_sources)

    def fix(rows_in):
        return [(st, cid, r or scope, msg) for st, cid, r, msg in rows_in]

    # #1 instances, #3 serverless, #6 clusters: internet -> workload -> identity -> admin
    if not gapped("GCP-PATH-01"):
        rows += fix(_routes_rows("GCP-PATH-01", b, g, K_INSTANCE, found, exposed_by_kind[K_INSTANCE],
                                 "can make itself an administrator of",
                                 "No internet-reachable Compute Engine instance runs as a service account "
                                 "that can make itself a project administrator",
                                 "No Compute Engine instances in scope"))
    if not gapped("GCP-PATH-03"):
        serverless = {**exposed_by_kind[K_RUN], **exposed_by_kind[K_FUNCTION]}
        sub = _routes_rows("GCP-PATH-03", b, g, K_RUN, found, serverless,
                           "can make itself an administrator of",
                           "No publicly invocable Cloud Run service or Cloud Function runs as a service "
                           "account that can make itself a project administrator",
                           "No Cloud Run services or Cloud Functions in scope")
        if sub and sub[0][0] == "INFO" and any(k == K_FUNCTION for k in b.kinds.values()):
            sub = [("PASS", "GCP-PATH-03", "", "No publicly invocable Cloud Run service or Cloud Function "
                    "runs as a service account that can make itself a project administrator")]
        rows += fix(sub)
    if not gapped("GCP-PATH-06"):
        rows += fix(_routes_rows("GCP-PATH-06", b, g, K_GKE, found, exposed_by_kind[K_GKE],
                                 "can make itself an administrator of",
                                 "No GKE cluster with a public control plane runs node pools as a service "
                                 "account that can make itself a project administrator",
                                 "No GKE clusters in scope", always_conditioned=True))

    # #2 internet -> workload -> identity -> classified store (reachability)
    if not gapped("GCP-PATH-02"):
        sub = []
        reach_u = g.reachable(INTERNET, VOCAB.path_edges, max_hops=64, edge_filter=_uncond)
        reach_a = g.reachable(INTERNET, VOCAB.path_edges, max_hops=64)
        maybe_reach: Dict[str, str] = {}
        for src, why in b.maybe.items():
            for n in g.reachable(src, VOCAB.path_edges, max_hops=64):
                maybe_reach.setdefault(n, f"{_named(g, src)} may reach it but {why}")
        # An identity the internet reaches (or may reach) holding a role nobody could
        # decide may read a store where that role applies: no PASS for the store (R-47).
        undecided_near = sorted(n for n in set(reach_a) | set(maybe_reach) | set(b.maybe)
                                if n in b.unknown)

        def undecided_reader(store: str) -> Optional[str]:
            project = str(((g.node(store) or {}).get("props") or {}).get("project") or "")
            for n in undecided_near:
                scope = b.unknown_scope.get(n) or {"*"}
                if "*" in scope or store in scope or (project and project in scope):
                    return f"{_named(g, n)} is reachable from the internet and {b.unknown[n]}"
            return None

        for store in sorted(b.crowns):
            path = reach_u.get(store) or reach_a.get(store)
            direct = store in b.public_stores or store in b.public_sql
            if path and len(path) > 2:
                workload = next((n for n in path if b.kinds.get(n) in _WORKLOAD_KINDS), None)
                note = "" if store in reach_u else " (a hop on the path carries a condition)"
                fed = next((n for n in path if b.kinds.get(n) == K_FEDERATED), None)
                if workload is not None:
                    who = (f"the service account of {_named(g, workload)}, which is reachable from "
                           f"the internet")
                elif fed is not None:
                    who = (f"workload identity pool member {_named(g, fed)}, bound directly and "
                           f"entered through {_named(g, path[1])}, which is reachable from the internet")
                elif ANYONE in path:
                    who = "anyone: allUsers or allAuthenticatedUsers holds a reader role on the hierarchy"
                else:
                    who = f"{_named(g, path[1])}, which is reachable from the internet"
                sub.append(("FAIL", "GCP-PATH-02", store,
                            f"classified {_named(g, store)} can be read by {who}{note}{b.deny_note}"))
            elif store in maybe_reach:
                sub.append(("WARN", "GCP-PATH-02", store, f"NOT EVALUATED — {maybe_reach[store]}"))
            elif direct:
                continue
            elif undecided_reader(store):
                sub.append(("WARN", "GCP-PATH-02", store,
                            f"NOT EVALUATED — whether classified {_named(g, store)} is read from the "
                            f"internet is not decided: {undecided_reader(store)}"))
            else:
                sub.append(("PASS", "GCP-PATH-02", store,
                            f"classified {_named(g, store)} is read by no internet-reachable identity"))
        # and each reachable workload whose identity reads no classified store: the per-
        # workload PASS, beside the per-store FAIL (one identity may read many stores)
        if b.crowns:
            for src, how in sorted(b.exposed.items()):
                if b.kinds.get(src) not in _WORKLOAD_KINDS:
                    continue
                reach = set(g.reachable(src, VOCAB.path_edges, max_hops=64))
                if not (reach & b.crowns) and not any(n in b.unknown for n in reach | {src}):
                    sub.append(("PASS", "GCP-PATH-02", src,
                                f"{_named(g, src)} is reachable from the internet ({how}); its service "
                                f"account reads no classified store"))
        if not sub:
            open_ = next((undecided_reader(s) for s in sorted(b.crowns) if undecided_reader(s)), None)
            sub = [("INFO", "GCP-PATH-02", "", "No data store carries a classification label")] \
                if not b.crowns else \
                [("WARN", "GCP-PATH-02", "", f"NOT EVALUATED — {open_}")] if open_ else \
                [("PASS", "GCP-PATH-02", "", "No internet-reachable identity reads a classified store")]
        rows += fix(sub)

    # The AI blast radius (GCP-AI-21/22), decided by reachability from each AI resource.
    ai_ok = {c: not gapped(c) for c in ("GCP-AI-21", "GCP-AI-22")}
    if any(ai_ok.values()):
        rows += fix([r for r in _ai_rows(b, g) if ai_ok[r[1]]])

    # #4 public classified store (direct)
    if not gapped("GCP-PATH-04"):
        sub = []
        for store, how in sorted(b.role_unknown.items()):
            if store in b.crowns and store not in b.public_stores:
                sub.append(("WARN", "GCP-PATH-04", store,
                            f"NOT EVALUATED — classified {_named(g, store)} has a public grant "
                            f"({how}), so whether anyone can read it is not established"))
        for store, how in sorted(b.public_stores.items()):
            if store in b.perimeter_closed:
                perim, why = b.perimeter_closed[store]
                sub.append(("PASS", "GCP-PATH-04", store,
                            f"{_named(g, store)} is public ({how}) but inside VPC Service Controls "
                            f"perimeter {perim}, which restricts its service: {why}"))
                continue
            if store in b.perimetered:
                # Inside an enforced perimeter that restricts the service, a public binding
                # admits nothing from outside unless an ingress rule does; an ingress rule
                # that admits it only in part (``ingress_verdict``) leaves it conditioned:
                # not the finding, and not a clean either.
                sub.append(("WARN", "GCP-PATH-04", store,
                            f"NOT EVALUATED — {_named(g, store)} is public ({how}) but inside VPC "
                            f"Service Controls perimeter {b.perimetered[store]}, which restricts its "
                            f"service; {b.ingress_note.get(store, 'whether an ingress rule admits the internet is not decided')}"))
            elif store in b.pap_unknown and store in b.crowns:
                # The bucket inherits public access prevention and nobody could read whether
                # the organization policy enforces it: the binding may grant nothing (R-48).
                sub.append(("WARN", "GCP-PATH-04", store,
                            f"NOT EVALUATED — classified {_named(g, store)} has a public grant ({how}) "
                            f"and inherits public access prevention, but {b.pap_unknown[store]}"))
            elif store in b.crowns:
                sub.append(("FAIL", "GCP-PATH-04", store,
                            f"classified {_named(g, store)} is readable by anyone: {how}"))
            else:
                sub.append(("PASS", "GCP-PATH-04", store,
                            f"{_named(g, store)} is public ({how}) but carries no classification label; "
                            f"the exposure itself is reported by the storage and BigQuery checks"))
        rows += fix(sub or [("PASS", "GCP-PATH-04", "", "No bucket or dataset is readable by anyone")])

    # #5 federation that admits anyone -> identity -> admin. The identity is a service
    # account bound to the pool, or the pool's own principals bound directly on the
    # hierarchy (direct resource access): the row names which.
    if not gapped("GCP-PATH-05"):
        sub = []
        reach_of: Dict[str, Set[str]] = {}

        def reaches(n: str) -> Set[str]:
            if n not in reach_of:
                reach_of[n] = set(g.reachable(n, VOCAB.path_edges, max_hops=64))
            return reach_of[n]

        for prov, why in sorted(b.wif_entries.items()):
            hits = sorted(a for (s, a) in found if s == prov)
            if hits:
                for a in hits:
                    direct = [pn for pn in b.wif_direct.get(prov, []) if a in reaches(pn)]
                    if direct:
                        held = "; ".join(
                            f"{(g.node(pn) or {}).get('props', {}).get('member', pn)} holds "
                            + (", ".join(f"{r} on {n}" for r, n in b.pool_bindings.get(pn, []))
                               or "a role on a resource")
                            for pn in direct)
                        note = " (a hop on the path carries a condition)" if found[(prov, a)] else ""
                        sub.append(("FAIL", "GCP-PATH-05", prov,
                                    f"{_named(g, prov)} {why}, and its pool is bound directly, with no "
                                    f"service account between ({held}), which can make it an administrator "
                                    f"of {_scope_of(g, a)}{note}{b.deny_note}"))
                    else:
                        note = " (the binding is scoped by attribute or subject)" if found[(prov, a)] else ""
                        sub.append(("FAIL", "GCP-PATH-05", prov,
                                    f"{_named(g, prov)} {why}, and a service account bound to its pool can "
                                    f"make itself an administrator of {_scope_of(g, a)}{note}{b.deny_note}"))
            elif any(n in b.unknown for n in reaches(prov)):
                why_unknown = next(b.unknown[n] for n in sorted(reaches(prov)) if n in b.unknown)
                sub.append(("WARN", "GCP-PATH-05", prov,
                            f"NOT EVALUATED — {_named(g, prov)} {why}, and {why_unknown}"))
            else:
                sub.append(("PASS", "GCP-PATH-05", prov,
                            f"{_named(g, prov)} {why}, but no service account bound to its pool, and no "
                            f"binding of the pool itself, reaches a project admin"))
        for prov, why in sorted(b.wif_scoped.items()):
            if isinstance(why, Undecided):
                sub.append(("WARN", "GCP-PATH-05", prov,
                            f"NOT EVALUATED — {_named(g, prov)}: {why}"))
            else:
                sub.append(("PASS", "GCP-PATH-05", prov, f"{_named(g, prov)}: {why}"))
        rows += fix(sub or [("INFO", "GCP-PATH-05", "", "No workload identity pool providers in scope")])

    # #7 public classified Cloud SQL (direct, authentication still stands)
    if not gapped("GCP-PATH-07"):
        sub = []
        # A perimeter restricts the sqladmin API, not a TCP connection to the database's
        # public address: the perimeter changes nothing here.
        for store, wide in sorted(b.public_sql.items()):
            if store in b.crowns:
                sub.append(("FAIL", "GCP-PATH-07", store,
                            f"classified {_named(g, store)} has a public address and authorizes {wide}; "
                            f"only database authentication stands between the internet and the data"))
            else:
                sub.append(("PASS", "GCP-PATH-07", store,
                            f"{_named(g, store)} has a public address authorizing {wide} but carries no "
                            f"classification label; the exposure itself is reported by the Cloud SQL checks"))
        rows += fix(sub or [("PASS", "GCP-PATH-07", "",
                             "No Cloud SQL instance authorizes the whole internet on a public address")])

    # #8 the public holding a role on a hierarchy node (an organization's or folder's binding
    # is inherited by every project beneath; it is reported on the node that carries it).
    # A workload identity pool bound on the node is NOT a public member here, even when one
    # of its providers admits any tenant of a shared issuer: whether it is effectively
    # public depends on the provider, which #5 judges and reports on the provider. Folding it
    # in here would report the same exposure twice under two different owners.
    if not gapped("GCP-PATH-08"):
        sub = []
        seen_nodes: Set[str] = set()
        for rec in inv.get("resource_manager_iam", []):
            if rec.id in seen_nodes:
                continue
            seen_nodes.add(rec.id)
            hits = b.public_nodes.get(rec.id)
            if hits:
                below = sorted(p for p, rows_ in b.public_bindings.items()
                               if any(n == _hier_node(rec) for _m, _r, n in rows_))
                sub.append(("FAIL", "GCP-PATH-08", rec.id,
                            "the public holds " + "; ".join(f"{m} as {r}" for m, r in hits)
                            + (f"; inherited by project(s) {', '.join(below)}" if below else "")))
            else:
                sub.append(("PASS", "GCP-PATH-08", rec.id, "no public member holds a role on this node"))
        rows += fix(sub or [("INFO", "GCP-PATH-08", "", "No IAM policies on the hierarchy in scope")])

    # the ranked paths and the choke points: one connected component at a time, so one
    # project's clique of owner accounts cannot spend the budget the rest of the estate
    # needs, and what the list could not cover is a caveat (R-75)
    sources = {INTERNET} | set(b.wif_entries)
    res = cnapp_estate.enumerate_estate(g, sources, admins, set(b.crowns), _uncond,
                                        aws_deepplane.is_exploitable, lambda n: False,
                                        vocab=VOCAB)
    paths = res.paths[:C.TOP_N]
    caveat = cnapp_estate.ranked_caveat(
        [res], len(paths), "the GCP-PATH rows are decided by reachability and are not "
                           "affected")

    def dominates(node_id, terminal):
        reach = g.reachable(INTERNET, VOCAB.path_edges, max_hops=64,
                            edge_filter=lambda e: e["src"] != node_id and e["dst"] != node_id)
        return terminal not in reach
    chokes = C.choke_points(paths, kind_of, label_of=lambda n: _named(g, n), vocab=VOCAB,
                            dominates=dominates)
    # Cloud Asset Inventory does not list who belongs to a group, and a service account
    # can be a member. A group holding an administrator role is therefore a route the
    # graph cannot draw. The path checks are decided on what was read, and say what was
    # not: on the scan, and on each PASS in such a project (quality review 2026-11-20,
    # #74; a WARN on every row would keep every group-owned project, the practice CIS
    # recommends, from ever passing).
    groups = sorted({why.split(" over the project")[0] for why in b.group_admins.values()})
    caveats = [caveat] if caveat else []
    if groups:
        caveats.append(
            f"Group membership is not read, so a route through a group is not drawn: "
            f"{'; '.join(groups[:5])}{' and more' if len(groups) > 5 else ''} over "
            f"{len(b.group_admins)} project(s). A GCP-PATH PASS in those projects means no "
            f"route was found through the identities that were read.")
        rows = [(st, cid, res, msg + _GROUP_NOTE)
                if st == "PASS" and cid.startswith("GCP-PATH-") and _GROUP_NOTE not in msg
                else (st, cid, res, msg) for st, cid, res, msg in rows]
    return Analysis(graph=g, paths=paths, chokes=chokes, rows=rows, not_evaluated=not_eval,
                    denied=denied, caveats=caveats)
