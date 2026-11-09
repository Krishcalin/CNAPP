"""The Google Cloud provider plugin (docs/MULTICLOUD_ROADMAP.md Phase 2): the session a
stored GCP connection opens, the probe that proves it works, and the scan that collects
through Cloud Asset Inventory and runs the GCP checks.

The SDK is imported only inside ``open_session`` (through ``providers/gcp_client``), so
the hub, the registry and every test that injects a fake source never import it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

from engine import gcp_checks, gcp_inventory, gcp_osvuln
from engine.cnapp_provider import IdentityMismatch, ScanRequest


@dataclass(frozen=True)
class GcpSession:
    environment: str
    scope_uid: str
    assets: gcp_inventory.AssetSource
    service_account_email: str = ""


def open_session(connection: Mapping[str, Any], secret_reader: Callable[[str], str], *,
                 assertion: Optional[Callable[[], str]] = None, bucket=None,
                 credential=None, scope_uid: Optional[str] = None,
                 assets=None) -> GcpSession:
    """A session for a stored GCP connection (a ``cloud_connections`` row with its
    ``credential_ref`` and ``trust_binding``). The secret is resolved here, used to build
    the credential, and never kept on the session.

    IDENTITY IS ASSERTED BEFORE ANYTHING IS READ. The connection names the service account
    it expects to run as (``trust_binding.service_account_email``); the credential's own
    account must be that one, or ``IdentityMismatch`` stops the scan. ``credential`` and
    ``assets`` replace the ones built from the connection (tests use them)."""
    from providers import gcp_client
    trust = connection.get("trust_binding") or {}
    expected = str(trust.get("service_account_email") or "")
    ref = connection.get("credential_ref")
    env = connection.get("environment") or "public"
    method = connection.get("auth_method") or ""
    cred = credential or gcp_client.credential(
        env, method, secret=secret_reader(ref) if ref else None, assertion=assertion,
        audience=str(trust.get("audience") or ""), service_account_email=expected)
    actual = gcp_client.identity(cred)
    if not expected or actual.lower() != expected.lower():
        raise IdentityMismatch(
            f"the credential acts as {actual or '(unknown)'}, not the connection's service "
            f"account {expected or '(none declared)'}; refusing to scan")
    scope_uid = scope_uid or connection["root_scope_uid"]
    if assets is None:
        assets = gcp_client.AssetSource(cred, env, bucket=bucket)
    return GcpSession(environment=env, scope_uid=scope_uid, assets=assets,
                      service_account_email=expected)


class GcpProvider:
    name = "gcp"
    #: The engine/cnapp_endpoints roles this plugin calls, which NETWORK.md reports as
    #: "Called today": STS and IAM Credentials for tokens, Cloud Asset Inventory for reads.
    endpoint_roles = ("token", "inventory")

    def open_session(self, connection, secret_reader, **kwargs) -> GcpSession:
        return open_session(connection, secret_reader, **kwargs)

    def classify_error(self, exc: BaseException) -> str:
        """``unauthorized`` when Google refused the credential or the connection cannot
        build one; everything else is ``transient``. By class name, so this module still
        imports nothing from the SDK."""
        names = {c.__name__ for c in type(exc).__mro__}
        if names & {"RefreshError", "DefaultCredentialsError", "GcpClientError", "ReadDenied",
                    "PermissionDenied", "Unauthenticated"}:
            return "unauthorized"
        return "transient"

    def probe(self, session: GcpSession) -> dict:
        """The cheapest proof a connection works: the projects it can see under its scope.
        Like every probe, it returns ``healthy`` and a ``detail`` for the connection."""
        parent = gcp_inventory.parent_of(session.scope_uid)
        fam = gcp_inventory.FAMILIES["projects"]
        rows, token = [], None
        for _ in range(gcp_inventory.MAX_PAGES):
            page = session.assets.list_assets(parent, fam.content_type, fam.asset_types, token)
            rows.extend(page.rows)
            token = page.next_token
            if not token:
                break
        projects = sorted({str(((r.get("resource") or {}).get("data") or {}).get("projectId") or "")
                           for r in rows} - {""})
        if not projects:
            return {"projects": projects, "healthy": False,
                    "detail": "the connection works but sees no project; grant "
                              "roles/cloudasset.viewer and roles/browser at the organization "
                              "or folder the projects sit under"}
        return {"projects": projects, "healthy": True,
                "detail": f"{len(projects)} project(s) visible"}

    def scan(self, session: GcpSession, request: ScanRequest) -> gcp_checks.GcpScan:
        snap = gcp_inventory.collect(session.assets, request.scope_uid)
        # The hub's vulnerability bundle (OSV / EPSS / KEV), indexed once per scan, for the
        # own OS-inventory match and the known-exploited verdict (engine/gcp_osvuln).
        feed = gcp_osvuln.feed_from_bundle(request.vuln_bundle)
        return gcp_checks.evaluate(snap, environment=session.environment, vuln_feed=feed)


PROVIDER = GcpProvider()
