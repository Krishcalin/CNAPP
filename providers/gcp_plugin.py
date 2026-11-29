"""The Google Cloud provider plugin (docs/MULTICLOUD_ROADMAP.md Phase 2): the session a
stored GCP connection opens, the probe that proves it works, and the scan that collects
through Cloud Asset Inventory and runs the GCP checks.

The SDK is imported only inside ``open_session`` (through ``providers/gcp_client``), so
the hub, the registry and every test that injects a fake source never import it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

from engine import gcp_checks, gcp_inventory, gcp_osvuln, gcp_reads
from engine.cnapp_provider import IdentityMismatch, ScanRequest


@dataclass(frozen=True)
class GcpSession:
    environment: str
    scope_uid: str
    assets: gcp_inventory.AssetSource
    service_account_email: str = ""
    #: The declared API reads beyond CAI (engine/gcp_reads): None leaves them unrun, and
    #: their checks say so rather than pass.
    reads: Optional[Any] = None
    #: The Workspace directory read, only when the connection opted in (a customer id and
    #: an admin subject in its trust binding, on a service-account key credential).
    workspace: Optional[Any] = None
    workspace_customer: str = ""
    #: The Workspace group membership check, under the same opt-in, on its own scope.
    workspace_groups: Optional[Any] = None


def open_session(connection: Mapping[str, Any], secret_reader: Callable[[str], str], *,
                 assertion: Optional[Callable[[], str]] = None, bucket=None,
                 credential=None, scope_uid: Optional[str] = None,
                 assets=None, reads=None, workspace=None,
                 subject_token_type: Optional[str] = None) -> GcpSession:
    """A session for a stored GCP connection (a ``cloud_connections`` row with its
    ``credential_ref`` and ``trust_binding``). The secret is resolved here, used to build
    the credential, and never kept on the session.

    IDENTITY IS ASSERTED BEFORE ANYTHING IS READ. The connection names the service account
    it expects to run as (``trust_binding.service_account_email``); the credential's own
    account must be that one, or ``IdentityMismatch`` stops the scan. ``credential`` and
    ``assets`` replace the ones built from the connection (tests use them).
    ``subject_token_type`` says what ``assertion`` returns (the hub's is a JWT; see
    ``hub/cnapp_federation``); left out, the client's own default applies."""
    from providers import gcp_client
    trust = connection.get("trust_binding") or {}
    expected = str(trust.get("service_account_email") or "")
    ref = connection.get("credential_ref")
    env = connection.get("environment") or "public"
    method = connection.get("auth_method") or ""
    cred = credential or gcp_client.credential(
        env, method, secret=secret_reader(ref) if ref else None, assertion=assertion,
        audience=str(trust.get("audience") or ""), service_account_email=expected,
        **({"subject_token_type": subject_token_type} if subject_token_type else {}))
    actual = gcp_client.identity(cred)
    if not expected or actual.lower() != expected.lower():
        raise IdentityMismatch(
            f"the credential acts as {actual or '(unknown)'}, not the connection's service "
            f"account {expected or '(none declared)'}; refusing to scan")
    scope_uid = scope_uid or connection["root_scope_uid"]
    if assets is None:
        assets = gcp_client.AssetSource(cred, env, bucket=bucket)
    if reads is None:
        reads = gcp_client.ApiReadSource(cred, env, bucket=bucket)
    # The Workspace directory is read only where the connection opted in: a customer id and
    # the admin subject the scanner account may impersonate (domain-wide delegation), on a
    # key credential. Anything less leaves the read unrun and its checks saying so.
    customer = str(trust.get("workspace_customer_id") or "")
    subject = str(trust.get("workspace_admin_subject") or "")
    groups = None
    if workspace is None and customer and subject and method == "service_account_key":
        workspace = gcp_client.workspace_source(cred, env, subject, bucket=bucket)
        groups = gcp_client.workspace_groups_source(cred, env, subject, bucket=bucket)
    return GcpSession(environment=env, scope_uid=scope_uid, assets=assets,
                      service_account_email=expected, reads=reads, workspace=workspace,
                      workspace_customer=customer if workspace is not None else "",
                      workspace_groups=groups)


class GcpProvider:
    name = "gcp"
    #: The engine/cnapp_endpoints roles this plugin calls, which NETWORK.md reports as
    #: "Called today": STS and IAM Credentials for tokens; Cloud Asset Inventory, Organization
    #: Policy and Access Approval for reads; the Workspace directory only where a connection
    #: opted in.
    endpoint_roles = ("token", "inventory", "directory")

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
                    "detail": "the connection works but sees no project. Grant "
                              "roles/cloudasset.viewer and roles/browser at the organization "
                              "or folder that holds the projects"}
        return {"projects": projects, "healthy": True,
                "detail": f"{len(projects)} project(s) visible"}

    def scan(self, session: GcpSession, request: ScanRequest) -> gcp_checks.GcpScan:
        snap = gcp_inventory.collect(session.assets, request.scope_uid)
        # The declared reads beyond CAI (the effective organization policy, Access Approval,
        # the opted-in Workspace directory), recorded on the snapshot for the checks.
        gcp_reads.collect_all(session.reads, snap, workspace=session.workspace,
                              groups=getattr(session, "workspace_groups", None),
                              customer=session.workspace_customer)
        # The hub's vulnerability bundle (OSV / EPSS / KEV), indexed once per scan, for the
        # own OS-inventory match and the known-exploited verdict (engine/gcp_osvuln).
        feed = gcp_osvuln.feed_from_bundle(request.vuln_bundle)
        return gcp_checks.evaluate(snap, environment=session.environment, vuln_feed=feed)


PROVIDER = GcpProvider()
