#!/usr/bin/env python3
"""cnapp_codetocloud.py — map an Azure or GCP finding back to the IaC that declared it (P1.3).

``aws_codetocloud`` does this for an AWS ARN. This is its neutral sibling for the clouds
whose resources are named differently: an Azure finding carries an ARM resource id
(``/subscriptions/<s>/resourceGroups/<rg>/providers/Microsoft.Storage/storageAccounts/<n>``),
a GCP finding a Cloud Asset Inventory full name (``//compute.googleapis.com/projects/<p>/
zones/<z>/instances/<n>``). Both are parsed into (type, name, scope), and the type picks the
Terraform resource types (``azurerm_storage_account``; ``google_compute_instance``) and the
ARM template types that could have declared it. The HCL comes from the same parser the IaC
checks use (``aws_codetocloud.parse_tf``).

THE SAME DISCIPLINE AS THE AWS MATCHER, ONE TIER STRICTER. A wrong match proposes editing
the wrong code, which is worse than no match, so:

  T1 high    the block's literal name is the resource's name AND its scope attribute (the
             resource group; the GCP project, zone or location) says the same
  T1 medium  the literal name matches and the scope is not written as a literal
  T2 high    a distinctive tag / label the finding carries matches exactly one resource
  T4 medium  the name is a template (``"${var.prefix}-data"``) whose literal parts match
             the resource's name and pin at least four characters, and only one block does
  ---        TYPE ALONE NEVER MATCHES. The AWS matcher's T5 ("the only bucket in the
             repo") is not carried over: one ``azurerm_storage_account`` in a repo says
             nothing about which of a subscription's accounts it created.

A literal scope that DISAGREES excludes the block (a ``resource_group_name = "rg-dev"``
cannot have created the account in ``rg-prod``). More than one block at the best tier is
ambiguous and returns None. A child resource (a blob container, an NSG rule) matches its
own Terraform block when one exists, and otherwise its parent, at medium confidence.

Pure: no network. Reads only the IaC text it is handed.
"""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from engine.aws_codetocloud import (HclError, IacMatch, IacResource, Unresolved, parse_tf,
                                    tf_reference)

#: lower-case ARM type -> the azurerm resource types that create it
AZURE_TF: Dict[str, Tuple[str, ...]] = {
    "microsoft.storage/storageaccounts": ("azurerm_storage_account",),
    "microsoft.storage/storageaccounts/blobservices/containers": ("azurerm_storage_container",),
    "microsoft.network/networksecuritygroups": ("azurerm_network_security_group",),
    "microsoft.network/networksecuritygroups/securityrules": ("azurerm_network_security_rule",),
    "microsoft.network/publicipaddresses": ("azurerm_public_ip",),
    "microsoft.network/virtualnetworks": ("azurerm_virtual_network",),
    "microsoft.network/virtualnetworks/subnets": ("azurerm_subnet",),
    "microsoft.network/applicationgateways": ("azurerm_application_gateway",),
    "microsoft.network/applicationgatewaywebapplicationfirewallpolicies":
        ("azurerm_web_application_firewall_policy",),
    "microsoft.keyvault/vaults": ("azurerm_key_vault",),
    "microsoft.web/sites": ("azurerm_linux_web_app", "azurerm_windows_web_app",
                            "azurerm_app_service", "azurerm_linux_function_app",
                            "azurerm_windows_function_app", "azurerm_function_app"),
    "microsoft.containerregistry/registries": ("azurerm_container_registry",),
    "microsoft.containerservice/managedclusters": ("azurerm_kubernetes_cluster",),
    "microsoft.cognitiveservices/accounts": ("azurerm_cognitive_account",),
    "microsoft.compute/virtualmachines": ("azurerm_linux_virtual_machine",
                                          "azurerm_windows_virtual_machine",
                                          "azurerm_virtual_machine"),
    "microsoft.sql/servers": ("azurerm_mssql_server", "azurerm_sql_server"),
    "microsoft.dbforpostgresql/flexibleservers": ("azurerm_postgresql_flexible_server",),
    "microsoft.managedidentity/userassignedidentities": ("azurerm_user_assigned_identity",),
    "microsoft.databricks/workspaces": ("azurerm_databricks_workspace",),
}
#: (CAI service host, collection) -> the google resource types that create it
GCP_TF: Dict[Tuple[str, str], Tuple[str, ...]] = {
    ("storage.googleapis.com", "buckets"): ("google_storage_bucket",),
    ("compute.googleapis.com", "instances"): ("google_compute_instance",),
    ("compute.googleapis.com", "firewalls"): ("google_compute_firewall",),
    ("compute.googleapis.com", "networks"): ("google_compute_network",),
    ("compute.googleapis.com", "subnetworks"): ("google_compute_subnetwork",),
    ("compute.googleapis.com", "instanceTemplates"): ("google_compute_instance_template",),
    ("compute.googleapis.com", "disks"): ("google_compute_disk",),
    ("sqladmin.googleapis.com", "instances"): ("google_sql_database_instance",),
    ("container.googleapis.com", "clusters"): ("google_container_cluster",),
    ("container.googleapis.com", "nodePools"): ("google_container_node_pool",),
    ("cloudkms.googleapis.com", "keyRings"): ("google_kms_key_ring",),
    ("cloudkms.googleapis.com", "cryptoKeys"): ("google_kms_crypto_key",),
    ("bigquery.googleapis.com", "datasets"): ("google_bigquery_dataset",),
    ("run.googleapis.com", "services"): ("google_cloud_run_service",
                                         "google_cloud_run_v2_service"),
    ("cloudfunctions.googleapis.com", "functions"): ("google_cloudfunctions_function",
                                                     "google_cloudfunctions2_function"),
    ("iam.googleapis.com", "serviceAccounts"): ("google_service_account",),
    ("pubsub.googleapis.com", "topics"): ("google_pubsub_topic",),
    ("secretmanager.googleapis.com", "secrets"): ("google_secret_manager_secret",),
}
#: the attribute that holds a resource's own name, where it is not ``name``
NAME_ATTR = {"google_bigquery_dataset": "dataset_id", "google_service_account": "account_id",
             "google_secret_manager_secret": "secret_id"}
#: child type -> the attributes naming its parent, and the parent's Terraform types
CHILD_PARENT = {
    "azurerm_storage_container": (("storage_account_name", "storage_account_id"),
                                  ("azurerm_storage_account",)),
    "azurerm_network_security_rule": (("network_security_group_name",),
                                      ("azurerm_network_security_group",)),
    "azurerm_subnet": (("virtual_network_name",), ("azurerm_virtual_network",)),
    "google_container_node_pool": (("cluster",), ("google_container_cluster",)),
    "google_kms_crypto_key": (("key_ring",), ("google_kms_key_ring",)),
}
_NON_IDENTIFYING = {"environment", "env", "stage", "name", "team", "owner", "project",
                    "costcenter", "cost-center", "department", "managedby", "terraform",
                    "application", "app", "tier", "role", "service"}


@dataclass(frozen=True)
class CloudRef:
    provider: str                   # azure | gcp
    rtype: str                      # azure: lower-case ARM type; gcp: "<service>/<collection>"
    name: str
    scope: Dict[str, str] = field(default_factory=dict)
    parent: Optional[Tuple[str, str]] = None      # (rtype, name) of the parent resource


_ARM_ID = re.compile(r"^/subscriptions/([^/]+)/resourcegroups/([^/]+)/providers/(.+)$",
                     re.IGNORECASE)


def parse_azure_id(rid: str) -> Optional[CloudRef]:
    """An ARM resource id as (type, name, scope); None for anything else."""
    m = _ARM_ID.match(str(rid or "").strip())
    if not m:
        return None
    sub, rg, rest = m.group(1), m.group(2), m.group(3).strip("/").split("/")
    if len(rest) < 3 or len(rest) % 2 == 0:
        return None
    namespace, pairs = rest[0], rest[1:]
    types, names = pairs[0::2], pairs[1::2]
    rtype = (namespace + "/" + "/".join(types)).lower()
    parent = None
    if len(types) > 1:
        ptypes, pnames = types[:-1], names[:-1]
        # blobServices/default is the account's one service, not a resource of its own
        if ptypes[-1].lower() == "blobservices":
            ptypes, pnames = ptypes[:-1], pnames[:-1]
        if ptypes:
            parent = ((namespace + "/" + "/".join(ptypes)).lower(), pnames[-1])
    return CloudRef("azure", rtype, names[-1], {"resource_group": rg, "subscription": sub},
                    parent)


def parse_gcp_name(name: str) -> Optional[CloudRef]:
    """A Cloud Asset Inventory full resource name as (type, name, scope)."""
    s = str(name or "").strip()
    if not s.startswith("//"):
        return None
    host, _, path = s[2:].partition("/")
    segs = [x for x in path.split("/") if x]
    if len(segs) < 2 or len(segs) % 2:
        return None
    pairs = list(zip(segs[0::2], segs[1::2]))
    scope = {}
    for k, v in pairs:
        if k == "projects" and v != "_":
            scope["project"] = v
        elif k in ("zones", "locations", "regions"):
            scope["location"] = v
    collection, leaf = pairs[-1]
    if host == "iam.googleapis.com" and collection == "serviceAccounts":
        leaf = leaf.split("@", 1)[0]
    parent = (f"{host}/{pairs[-2][0]}", pairs[-2][1]) if len(pairs) >= 2 and \
        pairs[-2][0] not in ("projects", "zones", "locations", "regions", "global") else None
    return CloudRef("gcp", f"{host}/{collection}", leaf, scope, parent)


def parse_cloud_id(rid: str) -> Optional[CloudRef]:
    return parse_azure_id(rid) or parse_gcp_name(rid)


def tf_types_for(ref: CloudRef) -> Tuple[str, ...]:
    if ref.provider == "azure":
        return AZURE_TF.get(ref.rtype, ())
    host, _, coll = ref.rtype.partition("/")
    return GCP_TF.get((host, coll), ())


# ═══════════════════════════════════════════════════════════════════════════════
#  The index
# ═══════════════════════════════════════════════════════════════════════════════
class CloudIacIndex:
    """The Azure and GCP resources a set of IaC files declares."""

    def __init__(self, resources: Sequence[IacResource]):
        self.resources = list(resources)
        self._addr = {(r.resource_type, r.logical_id): r for r in self.resources
                      if r.iac_kind == "terraform"}

    def block(self, rtype: str, name: str) -> Optional[IacResource]:
        return self._addr.get((rtype, name))


def _literal(v) -> Optional[str]:
    return str(v) if isinstance(v, (str, int)) and not isinstance(v, Unresolved) else None


def _resolve_locals(v, locals_: Mapping):
    if isinstance(v, Unresolved):
        m = re.fullmatch(r"local\.([A-Za-z_][\w-]*)", str(v).strip())
        if m and m.group(1) in locals_ and not isinstance(locals_[m.group(1)], Unresolved):
            return locals_[m.group(1)]
    return v


def _tf_resources(path: str, text: str, locals_: Mapping) -> List[IacResource]:
    out = []
    for b in parse_tf(text, path):
        if b.kind != "resource" or len(b.labels) != 2:
            continue
        rtype, name = b.labels
        if not rtype.startswith(("azurerm_", "google_")):
            continue
        body = b.body
        phys = _resolve_locals(body.get(NAME_ATTR.get(rtype, "name")), locals_)
        tags = body.get("tags") if rtype.startswith("azurerm_") else body.get("labels")
        tags = {str(k): str(v) for k, v in (tags or {}).items()
                if not isinstance(v, Unresolved)} if isinstance(tags, Mapping) else {}
        props = {"name_expr": phys if isinstance(phys, Unresolved) else None, "scope": {},
                 "parent": {}}
        for attr, key in (("resource_group_name", "resource_group"), ("project", "project"),
                          ("zone", "location"), ("location", "location"),
                          ("region", "location")):
            if attr in body:
                v = _resolve_locals(body[attr], locals_)
                props["scope"][key] = v
        for attr in CHILD_PARENT.get(rtype, ((), ()))[0]:
            if attr in body:
                props["parent"][attr] = _resolve_locals(body[attr], locals_)
        out.append(IacResource("terraform", path, b.line, rtype, name, _literal(phys), tags,
                               props))
    return out


def _arm_resources(path: str, text: str) -> List[IacResource]:
    try:
        doc = json.loads(text)
    except ValueError:
        return []
    if not (isinstance(doc, Mapping) and
            "deploymenttemplate.json" in str(doc.get("$schema") or "").lower()):
        return []
    from engine.cnapp_iac_azure import _Arm, _arm_line
    arm = _Arm(doc)
    seen: Dict[str, int] = {}
    out = []
    for rtype, name, res, _parent in arm.items:
        low = rtype.lower()
        n = seen.get(low, 0)
        seen[low] = n + 1
        value = arm.value(name)
        leaf = value.rsplit("/", 1)[-1] if isinstance(value, str) and \
            not isinstance(value, Unresolved) else None
        tags = arm.value(res.get("tags") or {})
        tags = {str(k): str(v) for k, v in tags.items() if not isinstance(v, Unresolved)} \
            if isinstance(tags, Mapping) else {}
        parent = value.rsplit("/", 1)[0] if leaf and "/" in value else None
        out.append(IacResource("arm", path, _arm_line(text, rtype, n), low,
                               str(value), leaf, tags,
                               {"name_expr": value if isinstance(value, Unresolved) else None,
                                "scope": {}, "parent": {"arm": parent} if parent else {}}))
    return out


def build_index(files: Mapping[str, str]) -> Tuple[CloudIacIndex, List[str]]:
    """The index over ``{path: text}``, and the paths that could not be parsed (reported,
    never silently empty: a repo whose HCL did not parse has not been searched)."""
    resources: List[IacResource] = []
    unparsed: List[str] = []
    by_dir: Dict[str, Dict[str, str]] = {}
    for path, text in sorted((files or {}).items()):
        p = str(path).replace("\\", "/")
        if p.endswith(".tf"):
            by_dir.setdefault(p.rsplit("/", 1)[0] if "/" in p else "", {})[p] = text or ""
        elif p.endswith(".json"):
            resources += _arm_resources(p, text or "")
    for d, members in sorted(by_dir.items()):
        locals_: Dict = {}
        parsed = {}
        for p, text in members.items():
            try:
                blocks = parse_tf(text, p)
            except HclError:
                unparsed.append(p)
                continue
            parsed[p] = text
            for b in blocks:
                if b.kind == "locals":
                    locals_.update(b.body)
        for p, text in parsed.items():
            resources += _tf_resources(p, text, locals_)
    return CloudIacIndex(resources), unparsed


# ═══════════════════════════════════════════════════════════════════════════════
#  The matcher
# ═══════════════════════════════════════════════════════════════════════════════
def _same(a: str, b: str, provider: str) -> bool:
    return a.lower() == b.lower() if provider == "azure" else a == b


def _template(expr: str) -> Optional[re.Pattern]:
    """A quoted HCL template as a regex over the name it produces: literal parts kept,
    each ``${...}`` any non-empty text. None unless at least four literal characters pin
    it (``"${var.name}"`` alone would match every resource)."""
    t = str(expr).strip()
    if not (t.startswith('"') and t.endswith('"')):
        return None
    body = t[1:-1]
    parts = re.split(r"\$\{[^}]*\}", body)
    if "%{" in body or sum(len(p) for p in parts) < 4:
        return None
    return re.compile("^" + ".+".join(re.escape(p) for p in parts) + "$", re.IGNORECASE)


def _scope_verdict(r: IacResource, ref: CloudRef) -> Optional[bool]:
    """True when every scope attribute the block writes as a literal agrees with the
    resource's; False when one disagrees; None when none is written as a literal."""
    scope = (r.raw_props or {}).get("scope") or {}
    agreed = None
    for key, cloud_v in ref.scope.items():
        if key not in scope:
            continue
        lit = _literal(scope[key])
        if lit is None:
            continue
        if key == "project" and cloud_v.isdigit():
            continue                              # CAI named it by number; the file by id
        if key == "location" and ref.provider == "gcp" and \
                not (cloud_v.startswith(lit) or lit.startswith(cloud_v)):
            return False
        if key != "location" and not _same(lit, cloud_v, ref.provider):
            return False
        agreed = True
    return agreed


def _parent_ok(r: IacResource, ref: CloudRef, index: CloudIacIndex) -> Optional[bool]:
    """For a child block, whether the parent it names is the resource's parent."""
    if ref.parent is None:
        return None
    pattrs = (r.raw_props or {}).get("parent") or {}
    if not pattrs:
        return None
    want = ref.parent[1]
    verdict = None
    for attr, v in pattrs.items():
        if attr == "arm":
            # "acct/default" for a container: the account is one of the path's segments
            return any(_same(seg, want, ref.provider) for seg in str(v).split("/"))
        tref = tf_reference(v)
        if tref is not None:
            blk = index.block(tref[0], tref[1])
            if blk is not None and blk.physical_name:
                return _same(blk.physical_name, want, ref.provider)
            continue
        lit = _literal(v)
        if lit is not None:
            return _same(lit.rsplit("/", 1)[-1], want, ref.provider)
    return verdict


def match_cloud_resource(resource_id: str, index: CloudIacIndex, *,
                         tags: Optional[Mapping[str, str]] = None) -> Optional[IacMatch]:
    """The IaC block that declared an Azure or GCP resource, or None when no block can
    be named without guessing."""
    ref = parse_cloud_id(resource_id)
    if ref is None:
        return None
    got = _match(ref, index, tags or {})
    if got is not None or ref.parent is None:
        return got
    # no block of the child's own type: the parent's, which is where the child is set
    parent = CloudRef(ref.provider, ref.parent[0], ref.parent[1], ref.scope)
    pm = _match(parent, index, {})
    if pm is None:
        return None
    return IacMatch(pm.iac_resource, "medium",
                    f"{pm.evidence}; the {ref.rtype.rsplit('/', 1)[-1]} {ref.name} is set "
                    f"on its parent")


def _match(ref: CloudRef, index: CloudIacIndex, tags: Mapping[str, str]) -> Optional[IacMatch]:
    tf_types = set(tf_types_for(ref))
    arm_type = ref.rtype if ref.provider == "azure" else None
    cands = [r for r in index.resources
             if (r.iac_kind == "terraform" and r.resource_type in tf_types)
             or (r.iac_kind == "arm" and arm_type and r.resource_type == arm_type)]
    cands = [r for r in cands if _scope_verdict(r, ref) is not False
             and _parent_ok(r, ref, index) is not False]
    if not cands:
        return None

    # T1 — literal name
    named = [r for r in cands if r.physical_name and _same(r.physical_name, ref.name,
                                                             ref.provider)]
    if len(named) == 1:
        r = named[0]
        pinned = _scope_verdict(r, ref) is True or _parent_ok(r, ref, index) is True
        return IacMatch(r, "high" if pinned else "medium",
                        "T1 exact name" + (" and scope" if pinned else
                                           " (scope not written as a literal)"))
    if len(named) > 1:
        pinned = [r for r in named if _scope_verdict(r, ref) is True]
        if len(pinned) == 1:
            return IacMatch(pinned[0], "high", "T1 exact name and scope")
        return None                                   # two blocks claim the name

    # T2 — a distinctive tag / label, unique across the whole index
    for k, v in sorted(tags.items()):
        if not v or k.lower() in _NON_IDENTIFYING:
            continue
        if sum(1 for r in index.resources if r.tags.get(k) == v) != 1:
            continue
        hit = [r for r in cands if r.tags.get(k) == v]
        if len(hit) == 1:
            return IacMatch(hit[0], "high", f"T2 unique tag {k}={v}")

    # T4 — a name template whose literal parts pin the name
    templ = []
    for r in cands:
        expr = (r.raw_props or {}).get("name_expr")
        rx = _template(expr) if expr is not None else None
        if rx is not None and rx.match(ref.name):
            templ.append(r)
    if len(templ) == 1:
        return IacMatch(templ[0], "medium", "T4 name template")
    return None                                       # type alone never matches


# ═══════════════════════════════════════════════════════════════════════════════
#  The console's code-to-cloud view of an Azure or GCP scope
# ═══════════════════════════════════════════════════════════════════════════════
def _pid(scope: str, check_id: str, resource: str) -> str:
    return "pr-" + hashlib.sha256(f"{scope}|{check_id}|{resource}".encode()).hexdigest()[:16]


def plan(finding_catalog: Sequence[Mapping], iac_files: Mapping[str, str],
         provenance: Optional[Mapping] = None, *, scope: str = "",
         max_per_check: int = 10) -> dict:
    """The code-to-cloud view of a non-AWS scope, in the shape ``aws_pr_remediation.plan``
    returns, so the console's Code Fixes screen reads both.

    Every failing finding whose resource is a type IaC can declare is listed. Matched, it
    names its file, line and confidence and is ADVISORY: MonitorCloud writes no automated
    source patch for Azure or GCP yet, so ``deliverable`` is always False and the reason
    says what to change, never a guessed diff. Unmatched, it says why."""
    provenance = provenance or {}
    repo, ref = provenance.get("repo") or "", provenance.get("ref") or "main"
    index, unparsed = build_index(iac_files or {})
    proposals = []
    seen = set()
    for entry in finding_catalog or []:
        if str(entry.get("status", "FAIL")).upper() != "FAIL":
            continue
        check_id = str(entry.get("check_id", ""))
        for resource in list(entry.get("affected") or [])[:max_per_check]:
            cref = parse_cloud_id(resource)
            if cref is None or not (tf_types_for(cref) or cref.parent):
                continue
            if (check_id, resource) in seen:
                continue
            seen.add((check_id, resource))
            risk = str(entry.get("risk") or "")
            title = str(entry.get("title") or (risk.split(". ")[0][:120] if risk else check_id))
            common = dict(proposal_id=_pid(scope, check_id, resource), check_id=check_id,
                          section=str(entry.get("section", "")),
                          severity=str(entry.get("severity", "")), resource=resource,
                          fix_key="", title=title, patch=None, pr=None)
            if not iac_files:
                proposals.append(dict(common, deliverable=False, provenance=None,
                                      reason="no IaC source connected — connect the "
                                             "provisioning repo to trace this resource"))
                continue
            m = match_cloud_resource(resource, index)
            if m is None:
                why = "resource could not be matched to the connected IaC source"
                if unparsed:
                    why += f" ({len(unparsed)} file(s) could not be parsed and were not searched)"
                proposals.append(dict(common, deliverable=False, provenance=None, reason=why))
                continue
            fix = str(entry.get("remediation_cmd") or "")
            proposals.append(dict(
                common, deliverable=False,
                reason=("matched to its source; MonitorCloud writes no automated source patch for "
                        "this cloud yet, so change the block by hand"
                        + (f" (the runtime fix is: {fix})" if fix else "")),
                provenance={"repo": repo, "ref": ref, "resource": resource, "file": m.file,
                            "line": m.line, "iac_kind": m.iac_resource.iac_kind,
                            "resource_type": m.iac_resource.resource_type,
                            "logical_id": m.iac_resource.logical_id,
                            "confidence": m.confidence, "evidence": m.evidence}))
    rank = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}
    proposals.sort(key=lambda p: (0 if p["provenance"] else 1,
                                  -rank.get(p["severity"].upper(), 0), p["check_id"],
                                  p["resource"]))
    counts = {"findings": len(proposals), "deliverable": 0,
              "unmatched": sum(1 for p in proposals if p["provenance"] is None),
              "advisory": sum(1 for p in proposals if p["provenance"] is not None)}
    out = {"proposals": proposals, "counts": counts, "repo": repo, "ref": ref,
           "iac_connected": bool(iac_files)}
    if unparsed:
        out["unparsed_files"] = sorted(unparsed)
    return out
