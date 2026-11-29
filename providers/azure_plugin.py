#!/usr/bin/env python3
"""azure_plugin.py — the Azure provider plugin (Phase 1, Azure A, of
docs/MULTICLOUD_ROADMAP.md).

``scan`` collects a Resource Graph snapshot for the scope and evaluates the Azure checks
over it (``engine/azure_inventory``, ``engine/azure_checks``); the result has the shape
``serialize_scanner`` projects. ``open_session`` turns a stored connection into the
session ``scan`` needs, through the client factory (``providers/azure_client``).

The SDK is imported only inside ``open_session``. The hub builds its provider registry on
first use, so an install without the Azure SDK still scans AWS; it fails only when asked
to open an Azure session, and says why.

ENTRA IS READ ONCE PER TENANT. The directory (``engine/azure_directory``, through
Microsoft Graph) belongs to the tenant, not to a subscription, so it is read only when the
scope being scanned is the connection's ROOT scope. A subscription discovered under a
management-group connection is scanned for its resources alone; scanning each one would
repeat the tenant's Entra findings once per subscription.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

from engine import (azure_arm, azure_checks, azure_directory, azure_inventory,
                    azure_public_data)
from engine.cnapp_provider import IdentityMismatch, ScanRequest


@dataclass(frozen=True)
class AzureSession:
    environment: str
    scope_uid: str
    resource_graph: azure_inventory.ResourceGraphSource
    #: Microsoft Graph, on a connection's root scope only (see the module docstring).
    directory: Optional[azure_directory.GraphSource] = None
    #: Microsoft Graph below the root scope, read ONLY for the members of the groups that
    #: hold an Azure role there (GroupMember.Read.All, which the app already holds).
    member_source: Optional[azure_directory.GraphSource] = None
    tenant_id: str = ""
    #: Federated identity credentials, read per managed identity through ARM (Kubernetes
    #: slice 3): they are not in Resource Graph.
    fic_source: Optional[azure_inventory.FederatedCredentialSource] = None
    #: Blob containers, read per storage account through ARM (Azure path #8): they are not
    #: in Resource Graph either.
    container_source: Optional[azure_public_data.BlobContainerSource] = None
    #: The Resource Manager reads Resource Graph cannot answer (diagnostic settings,
    #: Defender plans and contacts, locks, Key Vault metadata, storage service properties):
    #: ``engine/azure_arm``, which also declares the allowlist this source enforces.
    arm_source: Optional[azure_arm.ArmSource] = None


def open_session(connection: Mapping[str, Any], secret_reader: Callable[[str], str], *,
                 assertion: Optional[Callable[[], str]] = None, bucket=None,
                 credential=None, scope_uid: Optional[str] = None,
                 fic_source=None, container_source=None, arm_source=None) -> AzureSession:
    """A session for a stored Azure connection (a ``cloud_connections`` row with its
    ``credential_ref`` and ``trust_binding``). The secret is resolved here, used to build
    the credential, and never kept on the session.

    IDENTITY IS ASSERTED BEFORE ANYTHING IS READ. The connection names its tenant; the
    token must have been issued for that tenant, or ``IdentityMismatch`` stops the scan.
    ``credential`` replaces the one built from the connection (tests use it)."""
    from providers import azure_client
    trust = connection.get("trust_binding") or {}
    tenant = str(trust.get("tenant_id") or "")
    ref = connection.get("credential_ref")
    env = connection.get("environment") or "public"
    cred = credential or azure_client.credential(
        env, tenant, str(trust.get("client_id") or ""), connection.get("auth_method") or "",
        secret=secret_reader(ref) if ref else None, assertion=assertion)
    issued_for = azure_client.token_tenant(cred, env)
    if issued_for.lower() != tenant.lower():
        raise IdentityMismatch(
            f"the credential was issued a token for tenant {issued_for or '(none)'}, not the "
            f"connection's tenant {tenant}; refusing to scan")
    scope_uid = scope_uid or connection["root_scope_uid"]
    directory = member_source = None
    if scope_uid == connection["root_scope_uid"]:
        directory = azure_client.GraphSource(cred, env, graph_host=trust.get("graph_host"))
    else:
        member_source = azure_client.GraphSource(cred, env, graph_host=trust.get("graph_host"))
    if fic_source is None:
        fic_source = azure_client.FederatedCredentialSource(cred, env)
    if container_source is None:
        container_source = azure_client.BlobContainerSource(cred, env)
    if arm_source is None:
        arm_source = azure_client.ArmReadSource(cred, env, allowed=azure_arm.ALLOWED,
                                                tenant_paths=azure_arm.TENANT_PATHS)
    return AzureSession(environment=env, scope_uid=scope_uid,
                        resource_graph=azure_client.ResourceGraphSource(
                            cred, env, scope_uid, bucket=bucket),
                        directory=directory, member_source=member_source, tenant_id=tenant,
                        fic_source=fic_source,
                        container_source=container_source, arm_source=arm_source)


class AzureProvider:
    name = "azure"
    #: The engine/cnapp_endpoints roles this plugin calls, which NETWORK.md reports as
    #: "Called today": Entra for tokens, Resource Manager for Resource Graph, and
    #: Microsoft Graph for the directory.
    endpoint_roles = ("token", "inventory", "directory")

    def open_session(self, connection, secret_reader, **kwargs) -> AzureSession:
        return open_session(connection, secret_reader, **kwargs)

    def classify_error(self, exc: BaseException) -> str:
        """``unauthorized`` when Entra refused the credential (or the connection cannot
        build one); everything else is ``transient``. By class name, so this module still
        imports nothing from the SDK."""
        names = {c.__name__ for c in type(exc).__mro__}
        if names & {"ClientAuthenticationError", "AzureClientError", "ReadDenied"}:
            return "unauthorized"
        return "transient"

    def probe(self, session: AzureSession) -> dict:
        """The cheapest proof a connection works: the subscriptions it can see. Opening the
        session has already asserted the tenant; this shows the grant reaches Resource
        Graph. Refusals leave as the collection outcomes ``classify_error`` maps. Like
        every probe, it returns ``healthy`` and a ``detail`` for the connection."""
        rows, token = [], None
        for _ in range(azure_inventory.MAX_PAGES):
            page = session.resource_graph.query(azure_inventory.SUBSCRIPTIONS_KQL, token)
            rows.extend(page.rows)
            token = page.next_token
            if not token:
                break
        subs = sorted({str(r.get("subscriptionId", "")).lower()
                       for r in rows if r.get("subscriptionId")})
        if not subs:
            return {"subscriptions": subs, "healthy": False,
                    "detail": "the connection works but sees no subscription. Assign Reader "
                              "at the management group that holds the tenant's subscriptions"}
        if session.directory is not None:
            # One cheap directory read: Resource Graph answering says nothing about Graph,
            # and a refused directory otherwise surfaces only at the first scan, as nine
            # Entra checks and two attack paths NOT EVALUATED.
            from engine.cnapp_collect import ReadDenied, ReadUnavailable
            q = azure_directory.QUERIES["authorization_policy"]
            try:
                session.directory.get(q.path, dict(q.params) or None, single=q.single)
            except (ReadDenied, ReadUnavailable) as e:
                return {"subscriptions": subs, "healthy": False,
                        "detail": f"{len(subs)} subscription(s) visible, but Microsoft Graph "
                                  f"refused the directory read ({e}). Grant admin consent "
                                  f"for the app's Graph permissions"}
        return {"subscriptions": subs, "healthy": True,
                "detail": f"{len(subs)} subscription(s) visible"}

    def scan(self, session: AzureSession, request: ScanRequest) -> azure_checks.AzureScan:
        snap = azure_inventory.collect(session.resource_graph, request.scope_uid)
        if session.fic_source is not None:
            azure_inventory.collect_federated_credentials(session.fic_source, snap)
        if session.container_source is not None:
            azure_public_data.collect_blob_containers(session.container_source, snap)
        if session.arm_source is not None:
            # Tenant-wide reads (the subscription transfer policy) go with the directory:
            # once per tenant, on the connection's root scope.
            azure_arm.collect(session.arm_source, snap, tenant=session.directory is not None)
        # The groups holding an Azure role: their members are read with the directory, so
        # a role held through a group is followed to the identities in it.
        groups = [r.properties.get("principalId")
                  for r in azure_inventory.normalize(snap).get("role_assignments", [])
                  if str((r.properties or {}).get("principalType") or "").lower() == "group"]
        # and the groups ELIGIBLE for a role (PIM), whose members it reaches once activated
        groups += [(e.get("properties") or {}).get("principalId")
                   for row in snap.arm.get("rbac_eligibility", [])
                   for e in row.get("items") or ()
                   if str(((e or {}).get("properties") or {}).get("principalType") or "").lower()
                   == "group"]
        directory = (azure_directory.collect(session.directory, session.tenant_id,
                                             groups=groups)
                     if session.directory is not None else None)
        # Below the root scope: only those groups' members, so their roles are followed
        memberships = (azure_directory.collect_group_members(
            session.member_source, session.tenant_id, groups)
            if directory is None and session.member_source is not None and groups else None)
        return azure_checks.evaluate(snap, environment=session.environment,
                                     directory=directory, memberships=memberships)


PROVIDER = AzureProvider()
