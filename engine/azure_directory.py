#!/usr/bin/env python3
"""azure_directory.py — the Entra ID directory, read through Microsoft Graph (Phase 1,
Azure slice 4, of docs/MULTICLOUD_ROADMAP.md).

The Resource Graph inventory (``azure_inventory``) sees Azure resources; it cannot see
who can sign in, what an application may do in the directory, or whether MFA is
enforced. Those live in Entra ID and are read here, through the read-only Graph
application permissions the roadmap lists (§6.1): ``Policy.Read.All``,
``RoleManagement.Read.Directory``, ``Application.Read.All``, ``AuditLog.Read.All``.

As with Resource Graph, this module owns WHAT is asked and how the answers become a
snapshot; ``providers/azure_client.GraphSource`` makes the calls. And every way an answer
can be incomplete is a named gap, never an empty list: a refused permission, a throttle,
a feature the tenant's licence does not include (Conditional Access and the MFA
registration report need Entra ID P1), a cut-off listing, or a read whose input could not
be read (the Graph grants need the Microsoft Graph service principal first).

PER-OBJECT READS (Phase 1, Azure paths #3 and #6). Two things Graph lists only one object
at a time: each app registration's federated identity credentials, and the owners of the
service principals that hold an escalating Graph permission (and of their applications).
Each object's answer is its own row, ``{"object_id", "object_type", "items"}``, or the
same with ``"gap"`` when that object's read failed; any failure also names the read in
``gaps``. They need nothing beyond ``Application.Read.All``.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Protocol, Tuple

from engine.cnapp_collect import Page, ReadDenied, ReadThrottled, ReadUnavailable

#: The Microsoft Graph application's appId, the same in every tenant.
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
#: The Global Administrator role's template id, the same in every tenant.
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
#: The Privileged Role Administrator role's template id: it can assign any directory role.
PRIVILEGED_ROLE_ADMIN = "e8611ab8-c189-46e8-94e1-60213ab1f814"
#: Microsoft Graph application permissions that let their holder make itself Global
#: Administrator: assign a directory role, grant itself any app role, or add a credential
#: to an application that already holds one of those.
ESCALATING = ("RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All",
              "Application.ReadWrite.All",
              # The least-privileged permission for roleAssignmentScheduleRequests: an
              # "adminAssign" request at directory scope "/" assigns any role, Global
              # Administrator included, to any principal, itself among them.
              "RoleAssignmentSchedule.ReadWrite.Directory")
MAX_PAGES = 200
#: More objects than this to read one by one makes the read a gap, never a partial answer.
MAX_OBJECT_READS = 1000
_GRAPH_ID = re.compile(r"^[A-Za-z0-9-]{1,64}$")


@dataclass(frozen=True)
class GraphQuery:
    name: str
    path: str
    permission: str                  # the Graph application permission that allows it
    params: Tuple[Tuple[str, str], ...] = ()
    single: bool = False             # one object, not a collection


QUERIES: Dict[str, GraphQuery] = {q.name: q for q in (
    GraphQuery("security_defaults", "/policies/identitySecurityDefaultsEnforcementPolicy",
               "Policy.Read.All", single=True),
    GraphQuery("authorization_policy", "/policies/authorizationPolicy", "Policy.Read.All",
               single=True),
    GraphQuery("conditional_access", "/identity/conditionalAccess/policies",
               "Policy.Read.All"),
    GraphQuery("role_assignments", "/roleManagement/directory/roleAssignments",
               "RoleManagement.Read.Directory", params=(("$expand", "principal"),)),
    # PIM-eligible directory role assignments (rbacApplication: list
    # roleEligibilityScheduleInstances). Microsoft's permissions table lists
    # RoleManagement.Read.Directory among the permissions that allow it, the one the app
    # already holds for the active assignments.
    GraphQuery("role_eligibility", "/roleManagement/directory/roleEligibilityScheduleInstances",
               "RoleManagement.Read.Directory"),
    GraphQuery("applications", "/applications", "Application.Read.All",
               params=(("$select", "id,appId,displayName,passwordCredentials"),)),
    GraphQuery("graph_sp", "/servicePrincipals", "Application.Read.All",
               params=(("$filter", f"appId eq '{GRAPH_APP_ID}'"),
                       ("$select", "id,appId,appRoles"))),
    GraphQuery("service_principals", "/servicePrincipals", "Application.Read.All",
               params=(("$select", "id,appId,displayName,servicePrincipalType,"
                                   "appOwnerOrganizationId"),)),
    GraphQuery("registration", "/reports/authenticationMethods/userRegistrationDetails",
               "AuditLog.Read.All",
               params=(("$select", "id,userPrincipalName,userType,isAdmin,"
                                   "isMfaRegistered"),)),
)}

#: Read after ``graph_sp``: every application permission granted ON Microsoft Graph.
GRANTS = "graph_grants"
GRANTS_PERMISSION = "Application.Read.All"
#: Read per object after the listings (see the module docstring).
APP_FICS = "app_federated_credentials"
OWNERS = "owners"
#: Read per group that holds an Azure role (the scan passes their ids) or a tenant-wide
#: Global or Privileged Role Administrator assignment: its TRANSITIVE members, so a role
#: held through a group, nested groups included, is followed to the identities in it.
GROUP_MEMBERS = "group_members"
GROUP_MEMBERS_PERMISSION = "GroupMember.Read.All"
#: Every read ``collect`` makes, by name: each a GET under a ``.Read.`` permission.
READS: Tuple[str, ...] = (*QUERIES, GRANTS, APP_FICS, OWNERS, GROUP_MEMBERS)
#: The Graph permission each read needs.
READ_PERMISSIONS: Dict[str, str] = {**{q.name: q.permission for q in QUERIES.values()},
                                    GRANTS: GRANTS_PERMISSION, APP_FICS: GRANTS_PERMISSION,
                                    OWNERS: GRANTS_PERMISSION,
                                    GROUP_MEMBERS: GROUP_MEMBERS_PERMISSION}
#: Every Graph application permission the reads above need: what the MonitorCloud app
#: registration requests, and so what a customer's admin consent grants.
GRAPH_PERMISSIONS: Tuple[str, ...] = tuple(sorted(set(READ_PERMISSIONS.values())))


class GraphSource(Protocol):
    """A Graph client bound to one tenant's credential and its environment's Graph host.
    ``next_link`` is the ``@odata.nextLink`` of the previous page."""

    def get(self, path: str, params: Optional[Mapping[str, str]] = None,
            next_link: Optional[str] = None, single: bool = False) -> Page: ...


@dataclass
class DirectorySnapshot:
    tenant_id: str
    rows: Dict[str, List[dict]] = field(default_factory=dict)
    gaps: Dict[str, str] = field(default_factory=dict)
    denied: Dict[str, str] = field(default_factory=dict)    # name -> Graph permission
    calls: int = 0

    def to_dict(self) -> dict:
        return {"tenant_id": self.tenant_id, "rows": self.rows, "gaps": self.gaps,
                "denied": self.denied, "calls": self.calls}

    @classmethod
    def from_dict(cls, d: Mapping) -> "DirectorySnapshot":
        return cls(tenant_id=d["tenant_id"], rows={k: list(v) for k, v in d["rows"].items()},
                   gaps=dict(d.get("gaps", {})), denied=dict(d.get("denied", {})),
                   calls=int(d.get("calls", 0)))


def _fetch(source: GraphSource, snap: DirectorySnapshot, path: str, params=(),
           single=False, max_pages=MAX_PAGES) -> Tuple[List[dict], Optional[str], bool]:
    """One read, paged: (rows, why it is incomplete or None, whether it was refused)."""
    rows, link = [], None
    try:
        for _ in range(max_pages):
            page = source.get(path, dict(params) or None, next_link=link, single=single)
            snap.calls += 1
            rows += page.rows
            if page.truncated:
                return rows, "Graph said the answer was incomplete", False
            link = page.next_token
            if not link:
                return rows, None, False
        return rows, f"still paging after {max_pages} pages; the rest was not read", False
    except ReadDenied as e:
        return [], f"Graph refused the read ({e})", True
    except ReadThrottled as e:
        return [], f"Graph throttled the read after retries ({e})", False
    except ReadUnavailable as e:
        return [], f"Graph cannot answer for this tenant: {e.reason}", False


def _read(source: GraphSource, snap: DirectorySnapshot, name: str, path: str,
          permission: str, params=(), single=False, max_pages=MAX_PAGES) -> None:
    rows, gap, refused = _fetch(source, snap, path, params, single, max_pages)
    if gap:
        snap.gaps[name] = gap
    if refused:
        snap.denied[name] = permission
    snap.rows[name] = rows


def _read_each(source: GraphSource, snap: DirectorySnapshot, name: str,
               targets: List[Tuple[str, str, str]], max_pages: int) -> None:
    """One read per ``(object_type, object_id, path)``, each answer its own row."""
    permission = READ_PERMISSIONS[name]
    if len(targets) > MAX_OBJECT_READS:
        snap.rows[name] = []
        snap.gaps[name] = (f"{len(targets)} objects to read one by one, more than the "
                           f"{MAX_OBJECT_READS} a scan reads; none was read")
        return
    rows, failed = [], 0
    for kind, oid, path in targets:
        row = {"object_id": oid, "object_type": kind}
        if not _GRAPH_ID.match(oid):
            row["gap"] = "the object id is not a Graph object id, so it was not read"
        else:
            items, gap, refused = _fetch(source, snap, path, max_pages=max_pages)
            if gap:
                row["gap"] = gap
                if refused:
                    snap.denied[name] = permission
            else:
                row["items"] = items
        failed += "gap" in row
        rows.append(row)
    snap.rows[name] = rows
    if failed:
        snap.gaps[name] = f"the read failed for {failed} of {len(targets)} object(s)"


def _by(snap: DirectorySnapshot, name: str, key: str) -> Dict[str, dict]:
    return {str(r.get(key)): r for r in snap.rows.get(name, []) if r.get(key)}


def escalating_grants(snap: DirectorySnapshot) -> List[dict]:
    """The Graph grants that let a service principal make itself Global Administrator,
    each with its ``permission`` name added."""
    graph_sp = (snap.rows.get("graph_sp") or [{}])[0]
    roles = {r.get("id"): r.get("value") for r in graph_sp.get("appRoles") or []}
    return [{**g, "permission": roles[g.get("appRoleId")]}
            for g in snap.rows.get(GRANTS, [])
            if roles.get(g.get("appRoleId")) in ESCALATING
            and str(g.get("principalType") or "") == "ServicePrincipal"]


def application_of(snap: DirectorySnapshot, sp: Mapping) -> Optional[dict]:
    """The app registration behind a service principal, when this tenant holds it (a
    multi-tenant application registered elsewhere, or a managed identity, has none)."""
    return _by(snap, "applications", "appId").get(str(sp.get("appId") or ""))


def _owner_targets(snap: DirectorySnapshot) -> Tuple[List[Tuple[str, str, str]], Optional[str]]:
    needs = [n for n in ("graph_sp", GRANTS, "service_principals", "applications")
             if n in snap.gaps]
    if needs:
        return [], f"needs {', '.join(needs)}, which could not be read"
    sps = _by(snap, "service_principals", "id")
    targets, seen = [], set()
    for g in escalating_grants(snap):
        sp = sps.get(str(g.get("principalId")))
        if sp is None or sp.get("servicePrincipalType") == "ManagedIdentity":
            continue
        app = application_of(snap, sp)
        for kind, oid in (("servicePrincipal", str(sp["id"])),
                          ("application", str((app or {}).get("id") or ""))):
            if oid and (kind, oid) not in seen:
                seen.add((kind, oid))
                targets.append((kind, oid, f"/{kind}s/{oid}/owners"))
    return targets, None


def admin_role_groups(snap: DirectorySnapshot) -> List[str]:
    """The groups holding a tenant-wide Global or Privileged Role Administrator
    assignment (role-assignable groups)."""
    return sorted({str(a.get("principalId")) for a in snap.rows.get("role_assignments", [])
                   if a.get("roleDefinitionId") in (GLOBAL_ADMIN, PRIVILEGED_ROLE_ADMIN)
                   and (a.get("directoryScopeId") or "/") == "/"
                   and str(((a.get("principal") or {}).get("@odata.type")) or "")
                   .endswith(".group") and a.get("principalId")})


def group_members(snap: DirectorySnapshot) -> Dict[str, Optional[List[dict]]]:
    """{group id: its transitive members, or None when they could not be read}. A group
    that was never asked about is absent: the caller treats that as unread too."""
    out: Dict[str, Optional[List[dict]]] = {}
    for row in snap.rows.get(GROUP_MEMBERS, []):
        gid = str(row.get("object_id") or "").lower()
        out[gid] = None if "gap" in row else list(row.get("items") or [])
    return out


def collect(source: GraphSource, tenant_id: str, *, max_pages: int = MAX_PAGES,
            groups: Iterable[str] = ()) -> DirectorySnapshot:
    """Every query in ``QUERIES``, then the Graph grants (which need ``graph_sp``), then
    the per-object reads (which need the listings). ``groups`` are the groups holding an
    Azure role, from the resource snapshot; their members are read with the groups that
    hold a privileged directory role."""
    snap = DirectorySnapshot(tenant_id=tenant_id)
    for name, q in QUERIES.items():
        _read(source, snap, name, q.path, q.permission, q.params, q.single, max_pages)
    if "graph_sp" in snap.gaps:
        snap.rows[GRANTS] = []
        snap.gaps[GRANTS] = "the Microsoft Graph service principal could not be read"
    elif not snap.rows["graph_sp"]:
        snap.rows[GRANTS] = []
        snap.gaps[GRANTS] = ("the tenant's Microsoft Graph service principal was not "
                             "found, so the permissions granted on it cannot be read")
    else:
        sp = snap.rows["graph_sp"][0]
        _read(source, snap, GRANTS, f"/servicePrincipals/{sp['id']}/appRoleAssignedTo",
              GRANTS_PERMISSION, max_pages=max_pages)
    if "applications" in snap.gaps:
        snap.rows[APP_FICS] = []
        snap.gaps[APP_FICS] = "the app registrations could not be read"
    else:
        _read_each(source, snap, APP_FICS, [
            ("application", str(a.get("id") or ""),
             f"/applications/{a.get('id')}/federatedIdentityCredentials")
            for a in snap.rows["applications"]], max_pages)
    targets, why = _owner_targets(snap)
    if why:
        snap.rows[OWNERS] = []
        snap.gaps[OWNERS] = why
    else:
        _read_each(source, snap, OWNERS, targets, max_pages)
    wanted = sorted({str(g).lower() for g in groups if g} |
                    {g.lower() for g in admin_role_groups(snap)})
    if wanted:
        _read_each(source, snap, GROUP_MEMBERS, [
            ("group", gid, f"/groups/{gid}/transitiveMembers") for gid in wanted], max_pages)
    return snap


def collect_group_members(source: GraphSource, tenant_id: str, groups: Iterable[str], *,
                          max_pages: int = MAX_PAGES) -> DirectorySnapshot:
    """Only the transitive members of ``groups`` (GroupMember.Read.All), for a scan below a
    connection's root scope, where the rest of the directory is not read: a role assigned
    to a group there is followed to its members, and nothing else of the directory is
    claimed."""
    snap = DirectorySnapshot(tenant_id=tenant_id)
    wanted = sorted({str(g).lower() for g in groups if g})
    if wanted:
        _read_each(source, snap, GROUP_MEMBERS, [
            ("group", gid, f"/groups/{gid}/transitiveMembers") for gid in wanted], max_pages)
    return snap
