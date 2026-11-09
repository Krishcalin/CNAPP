"""The ONE place a Google Cloud SDK object is built (D15 rule 3; docs/MULTICLOUD_ROADMAP.md
§6.2). Everything the GCP provider reads goes through Cloud Asset Inventory, so this module
builds exactly two things: a credential, and an ``AssetSource`` over the Asset API.

What it pins, and why each pin is here rather than left to the SDK's defaults:

* **Explicit credentials only.** A connection names its auth method and its material:
  a service-account key behind a secret ref (``service_account_key``, DEGRADED per the
  roadmap: a long-lived shared secret), or Workload Identity Federation
  (``workload_identity_federation``), where the hub presents an assertion it obtains
  itself and Google exchanges it through the STS endpoint for a token that impersonates
  the customer's scanner service account. ``google.auth.default`` (Application Default
  Credentials, which probes the GCE metadata server) is banned here and everywhere
  (``tests/test_zero_telemetry.py``).
* **The endpoints come from ``engine/cnapp_endpoints``.** The Asset API host, the STS
  token host and the IAM credentials host are the registry's for the connection's
  environment, passed explicitly; the SDK's universe-domain default is set to the same
  so a library fallback cannot reach a different host.
* **Identity is asserted before anything is read.** The connection names the service
  account it expects to run as; the credential's own account is compared with it, and a
  mismatch stops the scan (``IdentityMismatch`` in the plugin).
* **Read scopes only.** The credential asks for ``cloud-platform.read-only``; CAI needs
  nothing more and a stolen token could do nothing more.
* **Errors are classified, not swallowed.** PERMISSION_DENIED -> ``ReadDenied`` naming
  the cloudasset permission; RESOURCE_EXHAUSTED and the transient family -> retried
  through the token bucket, then ``ReadThrottled``; INVALID_ARGUMENT / NOT_FOUND ->
  ``ReadUnavailable``. Nothing here returns an empty page for an error.
"""
from __future__ import annotations

import json
from typing import Callable, Optional, Sequence

from google.api_core import exceptions as gexc
from google.api_core.client_options import ClientOptions
from google.auth import external_account, identity_pool
from google.auth.transport.requests import Request as _AuthRequest
from google.cloud import asset_v1
from google.oauth2 import service_account

from engine import cnapp_endpoints
from engine.cnapp_collect import Page, ReadDenied, ReadThrottled, ReadUnavailable
from engine.cnapp_ratelimit import TokenBucket
from engine.gcp_inventory import ACTIONS, PAGE_SIZE

READ_SCOPE = "https://www.googleapis.com/auth/cloud-platform.read-only"
RETRIES = 3
#: Cloud Asset Inventory's documented ListAssets quota is 100 requests per minute per
#: project; the default bucket stays under it with headroom for the hub's other reads.
DEFAULT_BUCKET = (60.0, 1.0)


class GcpClientError(ValueError):
    """The connection cannot build a credential (bad material, unknown method)."""


def _environment(name: str) -> cnapp_endpoints.Environment:
    try:
        return cnapp_endpoints.get("gcp", name)
    except KeyError as e:
        raise GcpClientError(f"unknown GCP environment {name!r}") from e


def _universe_domain(env: cnapp_endpoints.Environment) -> str:
    # The Asset host is <service>.<universe>; the universe domain is what follows the
    # service label. For the commercial cloud that is googleapis.com.
    host = env.inventory[0]
    return host.split(".", 1)[1]


def credential(environment: str, auth_method: str, *, secret: Optional[str] = None,
               assertion: Optional[Callable[[], str]] = None,
               audience: str = "", service_account_email: str = "",
               subject_token_type: str = "urn:ietf:params:aws:token-type:aws4_request"):
    """A credential for a stored GCP connection. ``secret`` is the resolved secret-ref
    material (a service-account key JSON) and is never kept; ``assertion`` supplies the
    federation subject token on demand."""
    env = _environment(environment)
    sts_host, iamcreds_host = env.token[0], env.token[1]
    if auth_method == "service_account_key":
        if not secret:
            raise GcpClientError("a service_account_key connection needs its key behind a secret ref")
        try:
            info = json.loads(secret)
        except (TypeError, ValueError) as e:
            raise GcpClientError("the service-account key is not JSON") from e
        if info.get("type") != "service_account" or not info.get("client_email"):
            raise GcpClientError("the secret is not a service-account key")
        cred = service_account.Credentials.from_service_account_info(
            info, scopes=[READ_SCOPE])
        return cred
    if auth_method == "workload_identity_federation":
        if assertion is None or not audience or not service_account_email:
            raise GcpClientError("a workload_identity_federation connection needs an assertion "
                                 "supplier, the pool provider audience and the service account")

        class _Supplier(identity_pool.SubjectTokenSupplier):
            def get_subject_token(self, context, request):
                return assertion()

        return identity_pool.Credentials(
            audience=audience, subject_token_type=subject_token_type,
            token_url=f"https://{sts_host}/v1/token",
            service_account_impersonation_url=(
                f"https://{iamcreds_host}/v1/projects/-/serviceAccounts/"
                f"{service_account_email}:generateAccessToken"),
            subject_token_supplier=_Supplier(), scopes=[READ_SCOPE])
    raise GcpClientError(f"unknown GCP auth method {auth_method!r}")


def identity(cred) -> str:
    """The service account the credential acts as, read from the credential itself (a
    key names its account; a federation credential names the account it impersonates).
    No network call."""
    email = getattr(cred, "service_account_email", None)
    if email and email != "default":
        return str(email)
    url = getattr(cred, "_service_account_impersonation_url", "") or ""
    if "/serviceAccounts/" in url:
        return url.split("/serviceAccounts/", 1)[1].split(":", 1)[0]
    return ""


def _classify(e: Exception):
    if isinstance(e, (gexc.PermissionDenied, gexc.Unauthenticated)):
        return "denied"
    if isinstance(e, (gexc.ResourceExhausted, gexc.ServiceUnavailable, gexc.DeadlineExceeded,
                      gexc.InternalServerError, gexc.Aborted)):
        return "throttled"
    if isinstance(e, (gexc.InvalidArgument, gexc.NotFound, gexc.FailedPrecondition)):
        return "unavailable"
    return "unknown"


class AssetSource:
    """``engine/gcp_inventory.AssetSource`` over the Cloud Asset API, one page per call."""

    def __init__(self, cred, environment: str, *, bucket: Optional[TokenBucket] = None,
                 client=None, page_size: int = PAGE_SIZE):
        env = _environment(environment)
        self.environment = environment
        self.bucket = bucket or TokenBucket(*DEFAULT_BUCKET)
        self.page_size = page_size
        if client is None:
            client = asset_v1.AssetServiceClient(
                credentials=cred,
                client_options=ClientOptions(api_endpoint=f"{env.inventory[0]}:443",
                                             universe_domain=_universe_domain(env)))
        self._client = client

    def list_assets(self, parent: str, content_type: str, asset_types: Sequence[str],
                    page_token: Optional[str] = None) -> Page:
        request = {"parent": parent, "content_type": content_type,
                   "asset_types": list(asset_types), "page_size": self.page_size}
        if page_token:
            request["page_token"] = page_token
        last: Optional[Exception] = None
        for _ in range(RETRIES):
            self.bucket.acquire()
            try:
                pager = self._client.list_assets(request=request)
                page = next(iter(pager.pages))
            except gexc.GoogleAPICallError as e:
                kind = _classify(e)
                if kind == "denied":
                    raise ReadDenied(ACTIONS.get(content_type, "cloudasset.assets.list"),
                                     str(e)[:200]) from e
                if kind == "unavailable":
                    raise ReadUnavailable(str(e)[:200]) from e
                last = e
                continue
            rows = [asset_v1.Asset.to_dict(a, preserving_proto_field_name=False,
                                           use_integers_for_enums=False) for a in page.assets]
            return Page(rows=rows, next_token=page.next_page_token or None)
        raise ReadThrottled(str(last)[:200] if last else "retries exhausted")


__all__ = ["AssetSource", "GcpClientError", "credential", "identity", "READ_SCOPE"]
