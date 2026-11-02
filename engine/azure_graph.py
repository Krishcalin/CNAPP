#!/usr/bin/env python3
"""azure_graph.py — the Azure access graph and its first attack path (Phase 1, Azure slice
5, of docs/MULTICLOUD_ROADMAP.md; §6.1 "Top attack paths", #1).

    internet -> network interface -> VM -> its managed identity -> Owner of a subscription

The VM's managed identity hands a token to anything running on the VM (the instance
metadata service needs no secret), so an internet-reachable VM whose identity can assign
roles is one remote exploit away from owning the subscription. This module builds that
graph from a Resource Graph snapshot and asks the provider-neutral engines the three
questions every cloud shares (Phase 0, F8-F10):

  * EXPOSURE (``cnapp_exposure``): is the NIC reachable from the internet? Its gates are
    the public IP, the subnet's NSG and the NIC's own NSG; Azure needs BOTH NSGs to allow
    inbound traffic, so the second narrows the first's ports. With no NSG at all, a
    Standard public IP admits nothing and a Basic one admits everything.
  * ACCESS (``cnapp_access``): can the identity make itself Owner of a subscription? The
    grant layer is a role assignment at the subscription, a management group above it, or
    the tenant root, whose role can write role assignments (Owner, User Access
    Administrator, or a custom role that grants it); a condition on the assignment makes
    the path conditioned. Deny assignments are not read yet: that layer is UNREADABLE,
    which never drops a path, and the path says so.
  * PATHS (``cnapp_correlate``), with a vocabulary of Azure kinds.

NEVER FALSE-CLEAN. AZ-PATH-01 is NOT EVALUATED when any read the graph rests on has a gap,
and a VM whose exposure could not be determined (a gate UNKNOWN) or whose identity holds a
role this snapshot cannot read is reported as such, never left out silently.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from fnmatch import fnmatchcase
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from engine import aws_checkdef as D
from engine import (aws_deepplane, azure_federation, cnapp_access as A,
                    cnapp_correlate as C, cnapp_exposure as X)
from engine.aws_graph import SecurityGraph
from engine.azure_inventory import FIC_ACTION, QUERIES, ResourceRecord, Snapshot, normalize

#: Built-in roles that can write role assignments, by their well-known definition ids.
OWNER = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
USER_ACCESS_ADMIN = "18d7d88d-d35e-4fb4-a5c3-7773c4a72abd"
_BUILTIN_ADMIN = {OWNER: "Owner", USER_ACCESS_ADMIN: "User Access Administrator"}
#: Built-in roles known NOT to write role assignments (Contributor's notActions exclude
#: Microsoft.Authorization/*/Write), so an identity holding only these is not reported
#: as undetermined when the snapshot carries no built-in definitions.
_BUILTIN_NOT_ADMIN = {"acdd72a7-3385-48ef-bd42-f606fba81ae7": "Reader",
                      "b24988ac-6180-42a0-ab88-20f7382dd24c": "Contributor"}
_ASSIGN_ROLES = "microsoft.authorization/roleassignments/write"
#: What the graph is built from. A gap in any of them makes AZ-PATH-01 NOT EVALUATED.
GRAPH_INPUTS = ("vm", "nic", "public_ip", "nsg", "vnet", "role_assignments",
                "role_definitions")
_INTERNET = {"*", "internet", "any", "0.0.0.0/0", "0.0.0.0", "::/0"}
_ALL_PORTS = (("tcp", 0, 65535), ("udp", 0, 65535))
VOCAB = C.vocabulary(("azure",))

_PATHS = {"PCI-DSS": "1.3.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.6", "NIST": "SC-7"}
_DATA = {"PCI-DSS": "7.2.1", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.1", "NIST": "AC-6"}
_WI = {"PCI-DSS": "7.1.2", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.3", "NIST": "AC-6"}

#: Each attack-path check and the reads its graph rests on. A gap in any of them makes
#: THAT check NOT EVALUATED (the others still run); #1 and #7 share the base graph.
_PATH_INPUTS = {
    "AZ-PATH-01": GRAPH_INPUTS,
    "AZ-PATH-02": GRAPH_INPUTS + ("storage",),
    "AZ-PATH-04": GRAPH_INPUTS + ("keyvault",),
    "AZ-PATH-07": GRAPH_INPUTS,
}


def _path_perms(inputs, what):
    return tuple(D.Perm(QUERIES[q].action, f"read the {QUERIES[q].noun} {what}",
                        provider="azure") for q in inputs)


DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    D.CheckDef(
        id="AZ-WI-01", section="AZ-IDENTITY", severity="LOW", compliance=_WI,
        remediation="az identity federated-credential list --identity-name <IDENTITY> "
                    "--resource-group <RG>",
        risk="A user-assigned managed identity has a federated identity credential that "
             "trusts a Kubernetes workload: a token whose issuer is a cluster's OpenID "
             "issuer and whose subject is a service account. Any pod that runs as that "
             "service account can exchange its projected token for this identity's, so "
             "whatever the identity may do in Azure is reachable from inside the cluster. "
             "This is the trust that carries a cluster compromise into the subscription; "
             "OverWatch draws the whole path once the cluster is also connected.",
        impact="A pod using the trusted service account inherits this identity's Azure "
               "access.",
        steps=("Confirm the credential names the intended cluster issuer and the exact "
               "service-account subject, not a wider or stale one.",
               "Scope the managed identity to least privilege, and connect the cluster so "
               "OverWatch can trace the full cross-cloud path."),
        permissions=(
            D.Perm(QUERIES["managed_identity"].action, "list the user-assigned managed "
                   "identities", provider="azure"),
            D.Perm(FIC_ACTION, "read each identity's federated credentials",
                   provider="azure")),
        provider="azure"),
    D.CheckDef(
        id="AZ-PATH-01", section="AZ-PATHS", severity="CRITICAL", compliance=_PATHS,
        remediation="az role assignment delete --assignee <PRINCIPAL_ID> --role Owner "
                    "--scope /subscriptions/<SUBSCRIPTION_ID>",
        risk="A virtual machine is reachable from the internet, and its managed identity "
             "can assign roles at subscription scope or above. Anything that runs code on "
             "the VM (an unpatched service, a weak password on an open port) can ask the "
             "instance metadata service for the identity's token, with no secret needed, "
             "and use it to make itself Owner of the subscription.",
        impact="One exploit on an exposed VM becomes ownership of the subscription.",
        steps=("Remove the privileged role assignment from the VM's managed identity, or "
               "scope it to the resources the workload actually manages.",
               "Close the exposure: remove the public IP, or restrict the NSG rules to "
               "trusted sources and put management behind Azure Bastion.",
               "Re-scan and confirm AZ-PATH-01 passes."),
        permissions=_path_perms(GRAPH_INPUTS, "the attack-path graph is built from"),
        provider="azure"),
    D.CheckDef(
        id="AZ-PATH-02", section="AZ-PATHS", severity="CRITICAL", compliance=_PATHS,
        remediation="az storage account update --name <ACCOUNT> --resource-group <RG> "
                    "--allow-shared-key-access false",
        risk="A virtual machine is reachable from the internet, and its managed identity "
             "can list the access keys of a storage account that still allows shared-key "
             "access (listKeys through Owner, Contributor or a custom role). An account "
             "key is the whole account: it reads and writes every blob, file, queue and "
             "table, and it bypasses data-plane RBAC entirely, so no data-plane role "
             "assignment contains it. Code on the exposed VM asks the metadata service "
             "for the identity's token and lists the key with it.",
        impact="One exploit on an exposed VM becomes full read/write of the storage "
               "account's data, outside RBAC.",
        steps=("Disable shared-key access on the account so only data-plane RBAC grants "
               "data access (az storage account update --allow-shared-key-access false).",
               "Remove the listKeys-bearing role from the VM's managed identity, or scope "
               "it away from this account.",
               "Close the VM's internet exposure, and re-scan."),
        permissions=_path_perms(_PATH_INPUTS["AZ-PATH-02"], "the listKeys path is built from"),
        provider="azure"),
    D.CheckDef(
        id="AZ-PATH-04", section="AZ-PATHS", severity="CRITICAL", compliance=_DATA,
        remediation="az keyvault update --name <VAULT> --enable-rbac-authorization true",
        risk="A virtual machine is reachable from the internet, and its managed identity "
             "can write the configuration of a key vault that is in access-policy mode "
             "(Microsoft.KeyVault/vaults/write, not on Azure RBAC). vaults/write lets the "
             "identity add an access policy granting itself get and list on the vault's "
             "secrets, keys and certificates — a control-plane permission turned into a "
             "data-plane one. Code on the exposed VM uses the identity's token to grant "
             "itself the policy and then read every secret the vault holds.",
        impact="One exploit on an exposed VM becomes read of every secret, key and "
               "certificate in the vault.",
        steps=("Move the vault to Azure RBAC, where vaults/write does not grant data "
               "access (az keyvault update --enable-rbac-authorization true).",
               "Remove the vaults/write-bearing role from the VM's managed identity, or "
               "scope it away from this vault.",
               "Close the VM's internet exposure, and re-scan."),
        permissions=_path_perms(_PATH_INPUTS["AZ-PATH-04"], "the Key Vault path is built from"),
        provider="azure"),
    D.CheckDef(
        id="AZ-PATH-07", section="AZ-PATHS", severity="CRITICAL", compliance=_PATHS,
        remediation="az role assignment delete --assignee <PRINCIPAL_ID> "
                    "--scope <VM_RESOURCE_ID>",
        risk="A virtual machine is reachable from the internet, and its managed identity "
             "can run code on another virtual machine whose own managed identity is "
             "privileged — through runCommand, a run-command resource or a VM extension, "
             "each of which executes an arbitrary script as the target VM. The exposed "
             "VM's identity runs code on the second VM, asks that VM's metadata service "
             "for its token, and uses it to make itself Owner of the subscription, so a "
             "foothold on one workload reaches the privilege of another.",
        impact="One exploit on an exposed VM becomes ownership of the subscription through "
               "a second workload's identity.",
        steps=("Remove the run-command or extension-write role from the first identity, "
               "or scope it away from the privileged VM.",
               "Reduce the second VM's identity to least privilege so running code on it "
               "is not a route to Owner.",
               "Close the first VM's internet exposure, and re-scan."),
        permissions=_path_perms(_PATH_INPUTS["AZ-PATH-07"], "the run-command path is built from"),
        provider="azure"),
)}
D.register(*DEFS.values())


def _low(x) -> str:
    return str(x or "").lower()


def _ports(spec) -> Optional[Tuple[int, int]]:
    s = str(spec or "").strip()
    if s in ("*", ""):
        return (0, 65535) if s == "*" else None
    lo, sep, hi = s.partition("-")
    if not lo.isdigit() or (sep and not hi.isdigit()):
        return None
    return (int(lo), int(hi or lo))


def _subtract(ranges: List[Tuple[int, int]], cut: Tuple[int, int]) -> List[Tuple[int, int]]:
    out = []
    for lo, hi in ranges:
        if cut[1] < lo or cut[0] > hi:
            out.append((lo, hi))
            continue
        if lo < cut[0]:
            out.append((lo, cut[0] - 1))
        if hi > cut[1]:
            out.append((cut[1] + 1, hi))
    return out


def nsg_inbound(nsg: ResourceRecord) -> Optional[Dict[str, List[Tuple[int, int]]]]:
    """The port ranges an NSG lets in from the whole internet, by protocol, or None when
    its rules were not reported. Rules are taken in priority order, so a higher-priority
    Deny blocks a later Allow for the ports they share (the default rules deny the rest)."""
    rules = (nsg.properties or {}).get("securityRules")
    if rules is None:
        return None
    ordered = sorted((r.get("properties") or {} for r in rules),
                     key=lambda p: int(p.get("priority") or 65000))
    allowed: Dict[str, List[Tuple[int, int]]] = {"tcp": [], "udp": []}
    undecided: Dict[str, List[Tuple[int, int]]] = {"tcp": [(0, 65535)], "udp": [(0, 65535)]}
    for p in ordered:
        if _low(p.get("direction")) != "inbound":
            continue
        sources = [p.get("sourceAddressPrefix")] + list(p.get("sourceAddressPrefixes") or [])
        if not any(_low(s) in _INTERNET for s in sources):
            continue
        protos = ("tcp", "udp") if _low(p.get("protocol") or "*") == "*" else \
            tuple(x for x in ("tcp", "udp") if x == _low(p.get("protocol")))
        specs = [p.get("destinationPortRange")] + list(p.get("destinationPortRanges") or [])
        for proto in protos:
            for rng in filter(None, map(_ports, specs)):
                hit = [(max(lo, rng[0]), min(hi, rng[1])) for lo, hi in undecided[proto]
                       if lo <= rng[1] and hi >= rng[0]]
                undecided[proto] = _subtract(undecided[proto], rng)
                if _low(p.get("access")) == "allow":
                    allowed[proto] += hit
    return {k: sorted(v) for k, v in allowed.items() if v}


@dataclass
class _Index:
    by_id: Dict[str, Dict[str, ResourceRecord]]
    subnet_nsg: Dict[str, Optional[str]]


def _index(inv: Mapping[str, List[ResourceRecord]]) -> _Index:
    by_id = {q: {_low(r.id): r for r in inv.get(q, [])} for q in GRAPH_INPUTS}
    subnet_nsg: Dict[str, Optional[str]] = {}
    for vnet in inv.get("vnet", []):
        for sn in (vnet.properties or {}).get("subnets") or []:
            nsg = ((sn.get("properties") or {}).get("networkSecurityGroup") or {}).get("id")
            subnet_nsg[_low(sn.get("id"))] = _low(nsg) or None
    return _Index(by_id, subnet_nsg)


def exposure_gates(nic: ResourceRecord, ix: _Index) -> List[X.Gate]:
    configs = [c.get("properties") or {} for c in
               (nic.properties or {}).get("ipConfigurations") or []]
    pip_ids = [_low((c.get("publicIPAddress") or {}).get("id")) for c in configs
               if (c.get("publicIPAddress") or {}).get("id")]
    if not pip_ids:
        return [X.Gate("public-ip", X.CLOSED, detail="no public IP")]
    pips = [ix.by_id["public_ip"].get(i) for i in pip_ids]
    if any(p is None for p in pips):
        return [X.Gate("public-ip", X.UNKNOWN, detail="its public IP is not in the snapshot")]
    gates = [X.Gate("public-ip", X.OPEN)]
    nsgs = []
    for c in configs:
        sid = _low((c.get("subnet") or {}).get("id"))
        if sid:
            if sid not in ix.subnet_nsg:
                gates.append(X.Gate("subnet-nsg", X.UNKNOWN, detail="subnet not in the snapshot"))
            elif ix.subnet_nsg[sid]:
                nsgs.append(("subnet-nsg", ix.subnet_nsg[sid]))
    own = _low(((nic.properties or {}).get("networkSecurityGroup") or {}).get("id"))
    if own:
        nsgs.append(("nic-nsg", own))
    if not nsgs and not any(g.outcome == X.UNKNOWN for g in gates):
        basic = any(_low((p.sku or {}).get("name")) == "basic" for p in pips)
        return gates + [X.Gate("no-nsg", X.OPEN, ports=_ALL_PORTS,
                               detail="a Basic public IP with no NSG admits everything")
                        if basic else
                        X.Gate("no-nsg", X.CLOSED,
                               detail="a Standard public IP with no NSG admits nothing")]
    opened = False
    for name, nsg_id in nsgs:
        row = ix.by_id["nsg"].get(nsg_id)
        allowed = nsg_inbound(row) if row is not None else None
        if allowed is None:
            gates.append(X.Gate(name, X.UNKNOWN, detail="its rules are not in the snapshot"))
        elif not allowed:
            gates.append(X.Gate(name, X.CLOSED, detail="no rule admits the internet"))
        elif not opened:
            gates.append(X.Gate(name, X.OPEN, ports=tuple(
                (proto, lo, hi) for proto, rs in sorted(allowed.items()) for lo, hi in rs)))
            opened = True
        else:
            gates.append(X.Gate(name, X.OPEN, allows=allowed))
    return gates


def _role_grants(definition: Optional[ResourceRecord], actions: Sequence[str]) -> Optional[bool]:
    """Whether a role definition grants any of ``actions`` (an ``Action`` is matched by a
    rule's ``actions``, a ``.../action`` too; both are refused when a ``notActions`` glob
    matches). None when the definition is not in the snapshot."""
    if definition is None:
        return None
    for p in (definition.properties or {}).get("permissions") or []:
        acts = [_low(a) for a in p.get("actions") or []]
        nots = [_low(a) for a in p.get("notActions") or []]
        for want in actions:
            if any(fnmatchcase(want, a) for a in acts) and \
                    not any(fnmatchcase(want, n) for n in nots):
                return True
    return False


def _assigns_roles(definition: Optional[ResourceRecord]) -> Optional[bool]:
    return _role_grants(definition, (_ASSIGN_ROLES,))


#: The resource-plane capabilities a role can carry, each as the RBAC action(s) that grant
#: it (Phase 1, Azure paths #2/#4/#7). A wildcard action (``*``, ``microsoft.storage/*``)
#: matches by fnmatch, so Owner and Contributor grant them without being listed by GUID.
_CAP_ACTIONS = {
    "listkeys": ("microsoft.storage/storageaccounts/listkeys/action",),
    "kv_write": ("microsoft.keyvault/vaults/write",),
    "run_command": ("microsoft.compute/virtualmachines/runcommand/action",
                    "microsoft.compute/virtualmachines/runcommands/write",
                    "microsoft.compute/virtualmachines/extensions/write"),
}
_RESOURCE_CAPS = tuple(_CAP_ACTIONS)
CONTRIBUTOR = "b24988ac-6180-42a0-ab88-20f7382dd24c"
READER = "acdd72a7-3385-48ef-bd42-f606fba81ae7"
#: Built-in roles whose grant of each resource capability is known without the definition:
#: Owner and Contributor carry the broad action set (Contributor's notActions exclude only
#: Authorization writes); Reader carries none. Any other built-in absent from the snapshot
#: is UNDETERMINED, never silently granted or silently cleared.
_BUILTIN_GRANTS = {c: {OWNER, CONTRIBUTOR} for c in _RESOURCE_CAPS}
_BUILTIN_DENIES = {c: {READER} for c in _RESOURCE_CAPS}


def _role_capability(definition: Optional[ResourceRecord], guid: str,
                     cap: str) -> Optional[bool]:
    if definition is not None:
        return _role_grants(definition, _CAP_ACTIONS[cap])
    if guid in _BUILTIN_GRANTS[cap]:
        return True
    if guid in _BUILTIN_DENIES[cap]:
        return False
    return None


def _covers(scope: str, sub: str, ancestors: Sequence[str]) -> bool:
    s = _low(scope).rstrip("/")
    if s == "":
        return True                                   # the tenant root, "/"
    if s == f"/subscriptions/{sub}":
        return True
    prefix = "/providers/microsoft.management/managementgroups/"
    return s.startswith(prefix) and s[len(prefix):] in ancestors


def _scope_covers(scope: str, resource_id: str, sub: str, ancestors: Sequence[str]) -> bool:
    """Whether a role assignment at ``scope`` reaches a specific resource: a subscription,
    management-group or tenant-root scope that ``_covers`` it, or a resource-group /
    resource scope the id sits under."""
    if _covers(scope, sub, ancestors):
        return True
    s = _low(scope).rstrip("/")
    rid = _low(resource_id)
    return bool(s) and (rid == s or rid.startswith(s + "/"))


@dataclass
class Analysis:
    graph: SecurityGraph
    paths: List[C.AttackPath]
    chokes: List[C.ChokePoint]
    rows: List[Tuple[str, str, str, str]] = field(default_factory=list)   # status, id, res, msg
    not_evaluated: Dict[str, str] = field(default_factory=dict)
    denied: Dict[str, str] = field(default_factory=dict)


def _identities(vm: ResourceRecord) -> List[str]:
    ident = vm.identity or {}
    pids = [ident.get("principalId")] if ident.get("principalId") else []
    pids += [v.get("principalId") for v in (ident.get("userAssignedIdentities") or {}).values()
             if (v or {}).get("principalId")]
    return [_low(p) for p in pids]


def _privesc_edges(g: SecurityGraph, ident: str, pid: str, by_principal, admins, snap, defs,
                   unknown: Dict[str, str], blame: str) -> None:
    """The CAN_PRIVESC_TO edges from one identity (``ident``, principal ``pid``) to each
    subscription admin it can reach, recording against ``blame`` when a role it holds is in
    a definition the snapshot could not read."""
    assignments = by_principal.get(pid, [])
    for sub, admin in admins.items():
        ancestors = snap.ancestors.get(sub, [])
        granting, conditioned, unreadable = [], [], []
        for ra in assignments:
            p = ra.properties or {}
            if not _covers(p.get("scope"), sub, ancestors):
                continue
            guid = _low(p.get("roleDefinitionId")).rsplit("/", 1)[-1]
            can = (True if guid in _BUILTIN_ADMIN else
                   False if guid in _BUILTIN_NOT_ADMIN and guid not in defs else
                   _assigns_roles(defs.get(guid)))
            if can is None:
                unreadable.append(guid)
            elif can:
                (conditioned if p.get("condition") else granting).append(guid)
        if unreadable and not granting:
            unknown[blame] = (f"its identity holds role(s) {', '.join(sorted(unreadable))} "
                              f"whose definition is not in the snapshot")
        outcome = A.ALLOWS if granting else A.ALLOWS_COND if conditioned else A.NO_GRANT
        verdict = A.decide([A.Layer("role-assignment", A.GRANT, outcome),
                            A.Layer("deny-assignments", A.SUBTRACTIVE, A.UNREADABLE)])
        if verdict.verdict != A.DROP:
            g.add_edge(ident, admin, "CAN_PRIVESC_TO",
                       conditioned=verdict.verdict == A.CONDITIONED,
                       roles=sorted(set(granting + conditioned)),
                       unreadable=list(verdict.layers_unreadable))


def _crown_storage(rec: ResourceRecord) -> bool:
    """A storage account whose keys bypass data-plane RBAC: shared-key access is enabled
    (the property's absence is Azure's default, which is enabled)."""
    return (rec.properties or {}).get("allowSharedKeyAccess") is not False


def _crown_vault(rec: ResourceRecord) -> bool:
    """A key vault in access-policy mode, where ``vaults/write`` can grant a data-plane
    access policy (RBAC-authorization mode, when enabled, does not)."""
    return (rec.properties or {}).get("enableRbacAuthorization") is not True


def _capability_edges(g: SecurityGraph, inv, by_principal, principals: Dict[str, str],
                      snap: Snapshot, defs) -> Dict[str, Dict[str, str]]:
    """Edges from an identity to what a resource-plane capability lets it reach: listKeys
    to a shared-key storage account and ``vaults/write`` to an access-policy key vault
    (CAN_READ_DATA, each a crown), and run-command/extension writes to a VM it can execute
    on (CAN_PRIVESC_TO, so the VM's own identity carries the path on). Returns, per
    capability, the resources whose exposure could not be determined — a built-in role
    absent from the snapshot — minus any an edge was actually drawn to."""
    targets = {
        "listkeys": [(r, "AzureStorageAccount", "CAN_READ_DATA", True)
                     for r in inv.get("storage", []) if _crown_storage(r)],
        "kv_write": [(r, "AzureKeyVault", "CAN_READ_DATA", True)
                     for r in inv.get("keyvault", []) if _crown_vault(r)],
        "run_command": [(r, "AzureVM", "CAN_PRIVESC_TO", False)
                        for r in inv.get("vm", []) if _identities(r)],
    }
    undetermined: Dict[str, Dict[str, str]] = {c: {} for c in _RESOURCE_CAPS}
    decided: Dict[str, set] = {c: set() for c in _RESOURCE_CAPS}
    for pid, ident in sorted(principals.items()):
        for ra in by_principal.get(pid, []):
            p = ra.properties or {}
            scope, cond = p.get("scope"), bool(p.get("condition"))
            guid = _low(p.get("roleDefinitionId")).rsplit("/", 1)[-1]
            for cap, items in targets.items():
                can = _role_capability(defs.get(guid), guid, cap)
                for rec, kind, edge, crown in items:
                    sub = rec.scope_uid.rsplit(".", 1)[-1]
                    if not _scope_covers(scope, rec.id, sub, snap.ancestors.get(sub, [])):
                        continue
                    rid = _low(rec.id)
                    if can:
                        props = {"name": rec.name, **({"crown_jewel": True} if crown else {})}
                        g.add_node(rid, kind, **props)
                        g.add_edge(ident, rid, edge, conditioned=cond, capability=cap)
                        decided[cap].add(rid)
                    elif can is None:
                        undetermined[cap].setdefault(rid, guid)
    for cap in _RESOURCE_CAPS:
        for rid in decided[cap]:
            undetermined[cap].pop(rid, None)
    return undetermined


def build(snap: Snapshot) -> Tuple[SecurityGraph, List[str], Dict[str, str],
                                   Dict[str, Dict[str, str]]]:
    """The graph, its admin terminals, {vm id: why its path could not be determined}, and
    the resource-plane capabilities (paths #2/#4/#7) whose reach could not be determined."""
    inv = normalize(snap)
    ix = _index(inv)
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    admins = {}
    for sub in snap.subscriptions:
        admins[sub] = f"ow:azure:admin:azure.sub.{sub}"
        g.add_node(admins[sub], "AdminCapability", scope=f"azure.sub.{sub}")
    unknown: Dict[str, str] = {}
    principals: Dict[str, str] = {}

    for nic in inv.get("nic", []):
        nid = _low(nic.id)
        g.add_node(nid, "AzureNetworkInterface", name=nic.name)
        verdict = X.evaluate(exposure_gates(nic, ix))
        vm_id = _low(((nic.properties or {}).get("virtualMachine") or {}).get("id"))
        if verdict.reachable:
            g.add_edge("internet", nid, "EXPOSED_TO", conditioned=False,
                       ports=",".join(f"{p}/{lo}" if lo == hi else f"{p}/{lo}-{hi}"
                                      for p, lo, hi in (verdict.ports or ())))
        elif verdict.undetermined and vm_id:
            unknown[vm_id] = (f"its exposure could not be determined "
                              f"({', '.join(verdict.undetermined)})")
        if vm_id:
            g.add_edge(nid, vm_id, "ATTACHED_TO", conditioned=False)

    defs = {_low(r.name): r for r in inv.get("role_definitions", [])}
    by_principal: Dict[str, List[ResourceRecord]] = {}
    for ra in inv.get("role_assignments", []):
        by_principal.setdefault(_low((ra.properties or {}).get("principalId")), []).append(ra)

    for vm in inv.get("vm", []):
        vid = _low(vm.id)
        g.add_node(vid, "AzureVM", name=vm.name)
        for pid in _identities(vm):
            ident = f"ow:azure:principal:{pid}"
            g.add_node(ident, "AzureManagedIdentity", principal_id=pid)
            g.add_edge(vid, ident, "HAS_ROLE", conditioned=False, via="instance metadata")
            principals[pid] = ident
            _privesc_edges(g, ident, pid, by_principal, admins, snap, defs, unknown, vid)

    # User-assigned managed identities read in their own right (Kubernetes slice 3): a pod
    # reaches one through workload identity, so it needs a node and its own privesc edges
    # even when no VM carries it. The federated trusts the join matches ride on the node.
    fed = azure_federation.by_principal(snap.federated_credentials)
    for mi in inv.get("managed_identity", []):
        pid = _low((mi.properties or {}).get("principalId"))
        if not pid:
            continue
        ident = f"ow:azure:principal:{pid}"
        g.add_node(ident, "AzureManagedIdentity", principal_id=pid, name=mi.name,
                   resource_id=mi.id,
                   client_id=str((mi.properties or {}).get("clientId") or "") or None,
                   federated_subjects=[t.to_dict() for t in fed.get(pid, [])] or None)
        principals[pid] = ident
        _privesc_edges(g, ident, pid, by_principal, admins, snap, defs, unknown, ident)
    cap_unknown = _capability_edges(g, inv, by_principal, principals, snap, defs)
    return g, sorted(admins.values()), unknown, cap_unknown


def _uncond(e) -> bool:
    return not e["props"].get("conditioned") and not e["props"].get("has_condition")


_WI_INPUTS = ("managed_identity", "federated_credentials")


def _wi_rows(snap: Snapshot, g: SecurityGraph):
    """AZ-WI-01 rows (the managed identities that federate to a Kubernetes service
    account), plus its not-evaluated / denied entries. A gap in the managed-identity
    listing or in any identity's federated-credential read is NOT EVALUATED, never clean."""
    tenant_scope = snap.scope_uid
    gaps = [q for q in _WI_INPUTS if q in snap.gaps]
    if gaps:
        why = "; ".join(f"{q}: {snap.gaps[q]}" for q in gaps)
        denied = next((snap.denied[q] for q in gaps if q in snap.denied), None)
        return ([("INFO", "AZ-WI-01", tenant_scope, f"NOT EVALUATED — {why}")],
                {"AZ-WI-01": why}, {"AZ-WI-01": denied} if denied else {})
    rows = []
    for n in g.nodes("AzureManagedIdentity"):
        for t in (n.get("props") or {}).get("federated_subjects") or []:
            if str(t.get("subject", "")).startswith("system:serviceaccount:"):
                name = (n.get("props") or {}).get("name") or n["id"]
                rows.append(("INFO", "AZ-WI-01", n["id"],
                             f"Managed identity {name} federates with Kubernetes workload "
                             f"{t['subject']} at issuer {t['issuer']}; a pod using that "
                             f"service account can assume it"))
    if rows:
        return rows, {}, {}
    if not snap.rows.get("managed_identity"):
        return [("INFO", "AZ-WI-01", tenant_scope, "No managed identities in scope")], {}, {}
    return ([("PASS", "AZ-WI-01", tenant_scope,
              "No user-assigned managed identity federates with a Kubernetes service "
              "account")], {}, {})


#: run-command run-code labels, for the AZ-PATH-07 message.
_RUN_COMMAND = "run_command"


def _has_run_command(p, g) -> bool:
    """A path whose reach to admin passes through a run-command hop (an identity that can
    execute on another VM) is AZ-PATH-07's, not AZ-PATH-01's."""
    for a, b in zip(p.nodes, p.nodes[1:]):
        for e in g.out_edges(a, {"CAN_PRIVESC_TO"}):
            if e["dst"] == b and e["props"].get("capability") == _RUN_COMMAND:
                return True
    return False


def _entry_vm(p, g, kind_of):
    vm = next((n for n in p.nodes if kind_of(n) == "AzureVM"), p.entry)
    name = (g.node(vm) or {}).get("props", {}).get("name", vm)
    entry = next((e for e in g.edges("EXPOSED_TO") if e["dst"] == p.nodes[1]), None)
    return vm, name, (entry or {}).get("props", {}).get("ports")


def _reachable_crown_rows(check, kind, cap, g, reach_u, reach_a, cap_unknown, snap,
                          kind_of, verb, noun):
    """FAIL for each crown of ``kind`` an exposed identity with ``cap`` can reach, WARN for
    each one whose role could not be read, else PASS/INFO."""
    rows = []
    hit = set()
    for n in g.nodes(kind):
        nid = n["id"]
        if not (n.get("props") or {}).get("crown_jewel"):
            continue
        path = reach_u.get(nid) or reach_a.get(nid)
        if path is None:
            continue
        hit.add(nid)
        name = (n.get("props") or {}).get("name", nid)
        vm = next((x for x in path if kind_of(x) == "AzureVM"), None)
        who = (g.node(vm) or {}).get("props", {}).get("name", vm) if vm else "an exposed workload"
        note = "" if nid in reach_u else " (a hop on the path carries a condition)"
        rows.append(("FAIL", check, nid,
                     f"{name} can be {verb} by {who}'s managed identity, which is reachable "
                     f"from the internet{note}"))
    for rid, guid in sorted(cap_unknown[cap].items()):
        if rid not in hit:
            rows.append(("WARN", check, rid,
                         f"NOT EVALUATED — a role ({guid}) whose definition is not in the "
                         f"snapshot may let an exposed identity {verb} this {noun}; could "
                         f"not determine"))
    if rows:
        return rows
    if not snap.rows.get("storage" if cap == "listkeys" else "keyvault"):
        return [("INFO", check, snap.scope_uid, f"No {noun}s in scope")]
    return [("PASS", check, snap.scope_uid,
             f"No internet-reachable workload can {verb} a {noun} this way")]


def analyze(snap: Snapshot) -> Analysis:
    g, admins, unknown, cap_unknown = build(snap)
    kind_of = lambda n: (g.node(n) or {}).get("kind")               # noqa: E731
    tenant = snap.scope_uid
    rows, not_eval, denied = [], {}, {}

    def gapped(check):
        gs = [q for q in _PATH_INPUTS[check] if q in snap.gaps]
        if not gs:
            return False
        why = "; ".join(f"{q}: {snap.gaps[q]}" for q in gs)
        rows.append(("INFO", check, tenant, f"NOT EVALUATED — the path is missing {why}"))
        not_eval[check] = why
        d = next((snap.denied[q] for q in gs if q in snap.denied), None)
        if d:
            denied[check] = d
        return True

    wi_rows, wi_ne, wi_denied = _wi_rows(snap, g)
    not_eval.update(wi_ne)
    denied.update(wi_denied)
    base_ok = not gapped("AZ-PATH-01")
    paths, chokes = [], []
    if base_ok:
        paths = C.enumerate_paths(g, {"internet"}, set(admins), set(), _uncond,
                                  aws_deepplane.is_exploitable, lambda n: False, vocab=VOCAB)

        def dominates(node, terminal):
            reach = g.reachable("internet", VOCAB.path_edges, max_hops=64,
                                edge_filter=lambda e: e["src"] != node and e["dst"] != node)
            return terminal not in reach
        chokes = C.choke_points(paths, kind_of, vocab=VOCAB, dominates=dominates)
        reach_u = g.reachable("internet", VOCAB.path_edges, max_hops=64, edge_filter=_uncond)
        reach_a = g.reachable("internet", VOCAB.path_edges, max_hops=64)

        # #1 and #7 share the admin enumeration; a run-command hop sorts a path into #7.
        split = {"AZ-PATH-01": [], "AZ-PATH-07": []}
        for p in paths:
            vm, name, ports = _entry_vm(p, g, kind_of)
            scope = (g.node(p.terminal) or {}).get("props", {}).get("scope", p.terminal)
            note = " (a hop on the path carries a condition)" if p.conditioned else ""
            where = f" on {ports}" if ports else ""
            if _has_run_command(p, g):
                split["AZ-PATH-07"].append(("FAIL", "AZ-PATH-07", vm,
                    f"{name} is reachable from the internet{where}, and its managed identity "
                    f"can run code on another VM whose identity can make itself Owner of "
                    f"{scope}{note}"))
            else:
                split["AZ-PATH-01"].append(("FAIL", "AZ-PATH-01", vm,
                    f"{name} is reachable from the internet{where}, and its managed identity "
                    f"can make itself Owner of {scope}{note}; deny assignments are not read yet"))

        def _admin_rows(check, warn_src, empty_pass):
            r = list(split[check])
            for res, why in sorted(warn_src.items()):
                if not any(x[2] == res for x in r):
                    r.append(("WARN", check, res, f"NOT EVALUATED — {why}"))
            if r:
                return r
            if not snap.rows.get("vm"):
                return [("INFO", check, tenant, "No virtual machines in scope")]
            return [("PASS", check, tenant, empty_pass)]

        rows += _admin_rows("AZ-PATH-01", unknown,
                            "No internet-reachable VM has a managed identity that can make "
                            "itself Owner of a subscription")
        rc_unknown = {rid: f"a role ({g_}) whose definition is not in the snapshot may let "
                      f"it run code on this VM" for rid, g_ in cap_unknown["run_command"].items()}
        rows += _admin_rows("AZ-PATH-07", rc_unknown,
                            "No internet-reachable VM's identity can run code on a VM whose "
                            "identity can make itself Owner")
        if not gapped("AZ-PATH-02"):
            rows += _reachable_crown_rows("AZ-PATH-02", "AzureStorageAccount", "listkeys",
                                          g, reach_u, reach_a, cap_unknown, snap, kind_of,
                                          "read", "storage account")
        if not gapped("AZ-PATH-04"):
            rows += _reachable_crown_rows("AZ-PATH-04", "AzureKeyVault", "kv_write", g,
                                          reach_u, reach_a, cap_unknown, snap, kind_of,
                                          "read", "key vault")
    else:
        gapped("AZ-PATH-02"); gapped("AZ-PATH-04"); gapped("AZ-PATH-07")
    return Analysis(g, paths, chokes, rows=rows + wi_rows, not_evaluated=not_eval,
                    denied=denied)
