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

Pure: no SDK, no I/O.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Dict, List, Mapping, Optional, Protocol, Tuple

from engine.cnapp_collect import Page, ReadDenied, ReadThrottled, ReadUnavailable

#: The Microsoft Graph application's appId, the same in every tenant.
GRAPH_APP_ID = "00000003-0000-0000-c000-000000000000"
#: The Global Administrator role's template id, the same in every tenant.
GLOBAL_ADMIN = "62e90394-69f5-4237-9190-012177145e10"
MAX_PAGES = 200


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
    GraphQuery("applications", "/applications", "Application.Read.All",
               params=(("$select", "id,appId,displayName,passwordCredentials"),)),
    GraphQuery("graph_sp", "/servicePrincipals", "Application.Read.All",
               params=(("$filter", f"appId eq '{GRAPH_APP_ID}'"),
                       ("$select", "id,appId,appRoles"))),
    GraphQuery("registration", "/reports/authenticationMethods/userRegistrationDetails",
               "AuditLog.Read.All",
               params=(("$select", "id,userPrincipalName,isAdmin,isMfaRegistered"),)),
)}

#: Read after ``graph_sp``: every application permission granted ON Microsoft Graph.
GRANTS = "graph_grants"
GRANTS_PERMISSION = "Application.Read.All"
#: Every Graph application permission the reads above need: what the OverWatch app
#: registration requests, and so what a customer's admin consent grants.
GRAPH_PERMISSIONS: Tuple[str, ...] = tuple(sorted(
    {q.permission for q in QUERIES.values()} | {GRANTS_PERMISSION}))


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


def _read(source: GraphSource, snap: DirectorySnapshot, name: str, path: str,
          permission: str, params=(), single=False, max_pages=MAX_PAGES) -> None:
    rows, link = [], None
    try:
        for _ in range(max_pages):
            page = source.get(path, dict(params) or None, next_link=link, single=single)
            snap.calls += 1
            rows += page.rows
            if page.truncated:
                snap.gaps[name] = "Graph said the answer was incomplete"
                break
            link = page.next_token
            if not link:
                break
        else:
            snap.gaps[name] = f"still paging after {max_pages} pages; the rest was not read"
    except ReadDenied as e:
        snap.gaps[name] = f"Graph refused the read ({e})"
        snap.denied[name] = permission
        rows = []
    except ReadThrottled as e:
        snap.gaps[name] = f"Graph throttled the read after retries ({e})"
        rows = []
    except ReadUnavailable as e:
        snap.gaps[name] = f"Graph cannot answer for this tenant: {e.reason}"
        rows = []
    snap.rows[name] = rows


def collect(source: GraphSource, tenant_id: str, *, max_pages: int = MAX_PAGES
            ) -> DirectorySnapshot:
    """Every query in ``QUERIES``, then the Graph grants (which need ``graph_sp``)."""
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
    return snap
