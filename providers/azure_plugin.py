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

What this slice does not do yet: the hub cannot queue an Azure scan (scan jobs are keyed
to AWS accounts), onboarding has no consent flow or tenant-match check, and there is no
Entra (Microsoft Graph) collection or attack-path graph. Each is a later Azure slice.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

from engine import azure_checks, azure_inventory
from engine.cnapp_provider import IdentityMismatch, ScanRequest


@dataclass(frozen=True)
class AzureSession:
    environment: str
    scope_uid: str
    resource_graph: azure_inventory.ResourceGraphSource


def open_session(connection: Mapping[str, Any], secret_reader: Callable[[str], str], *,
                 assertion: Optional[Callable[[], str]] = None, bucket=None,
                 credential=None, scope_uid: Optional[str] = None) -> AzureSession:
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
    return AzureSession(environment=env, scope_uid=scope_uid,
                        resource_graph=azure_client.ResourceGraphSource(
                            cred, env, scope_uid, bucket=bucket))


class AzureProvider:
    name = "azure"
    #: The engine/cnapp_endpoints roles this plugin calls, which NETWORK.md reports as
    #: "Called today". Microsoft Graph (the directory role) arrives with its collector.
    endpoint_roles = ("token", "inventory")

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

    def scan(self, session: AzureSession, request: ScanRequest) -> azure_checks.AzureScan:
        snap = azure_inventory.collect(session.resource_graph, request.scope_uid)
        return azure_checks.evaluate(snap, environment=session.environment)


PROVIDER = AzureProvider()
