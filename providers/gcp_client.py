"""The ONE place a Google Cloud SDK object is built (D15 rule 3; docs/MULTICLOUD_ROADMAP.md
§6.2). Everything the GCP provider reads goes through Cloud Asset Inventory, so this module
builds exactly two things: a credential, and an ``AssetSource`` over the Asset API. (Plus
the declared GETs of ``ApiReadSource``, and — for a Google Cloud Marketplace listing only —
the ``MarketplaceReporter`` that sends the hub's own usage to Service Control.)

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

import base64
import json
import os
import re
from typing import Callable, Mapping, Optional, Sequence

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


# ── the declared API reads beyond Cloud Asset Inventory (engine/gcp_reads) ───────────
#: The Workspace directory read-only scope: an OAuth identifier the credential sends, not
#: a host this module reaches (tests/test_zero_telemetry._SCOPE_IDENTIFIERS).
DIRECTORY_SCOPE = "https://www.googleapis.com/auth/admin.directory.user.readonly"
#: The group membership check (members.hasMember), on a credential of its own so a
#: delegation that does not authorise it leaves the users read untouched.
GROUP_MEMBER_SCOPE = "https://www.googleapis.com/auth/admin.directory.group.member.readonly"
MAX_READ_PAGES = 200
_RETRY_STATUS = {429, 500, 502, 503, 504}


class ApiReadSource:
    """``engine/gcp_reads.ReadSource`` over google-auth's authorized session: the GETs Cloud
    Asset Inventory cannot answer (the effective organization policy, Access Approval
    settings, the Workspace directory).

    It sends ONLY the reads ``engine/gcp_reads.READS`` declares, with every parameter
    matching the pattern declared for it, to the host the environment registers for the
    read's role (``engine/cnapp_endpoints``; never a literal here). A next page is the
    same URL with the token URL-encoded, on the same host. A redirect is never followed.
    Errors are classified, never swallowed: 401/403 -> ``ReadDenied`` naming the
    permission, 429 and 5xx -> retried through the token bucket then ``ReadThrottled``,
    400/404 and any 3xx -> ``ReadUnavailable``."""

    def __init__(self, cred, environment: str, *, reads=None, bucket: Optional[TokenBucket] = None,
                 session=None):
        from engine import gcp_reads
        from google.auth.transport.requests import AuthorizedSession
        self.env = _environment(environment)
        self.environment = environment
        self.reads = dict(reads if reads is not None else gcp_reads.READS)
        self._validate = gcp_reads.validate_params
        self._session = session if session is not None else AuthorizedSession(cred)
        self._bucket = bucket or TokenBucket(*DEFAULT_BUCKET)

    def host_for(self, read, params: Optional[Mapping[str, str]] = None) -> str:
        """The registered host for ``read``: ``<host_prefix>``, or for a regional read
        ``<location>-<host_prefix>`` unless the location is ``global``. A host the
        environment does not register is refused."""
        prefix = read.host_prefix
        where = str((params or {}).get(read.regional, "global")) if getattr(read, "regional", "") else "global"
        if where != "global":
            prefix = f"{where}-{read.host_prefix}"
        hosts = self.env.inventory if read.role == "inventory" else self.env.directory
        for h in hosts:
            if h.split(".", 1)[0] == prefix:
                return h
        raise GcpClientError(f"the {self.environment} environment registers no "
                             f"{prefix} host for {read.role} reads; refusing")

    def url(self, name: str, **params: str) -> str:
        """The request URL, or GcpClientError when the read is not one that is declared."""
        from urllib.parse import quote, urlencode
        read = self.reads.get(name)
        if read is None:
            raise GcpClientError(f"{name!r} is not a declared read; refusing to send it")
        problem = self._validate(read, params)
        if problem:
            raise GcpClientError(problem)
        # Each value is encoded exactly once, for where it goes (R-76): a path segment by
        # ``quote`` (``/`` included, so it stays one segment), a query value by
        # ``urlencode``, as the page token is. Quoting first and then urlencoding the query
        # sent ``%250A`` for a newline: the server decoded it to a literal ``%0A``.
        raw = {k: str(v) for k, v in params.items()}
        path = read.path.format(**{k: quote(v, safe="") for k, v in raw.items()})
        query = {k: v.format(**raw) for k, v in read.query.items()}
        host = self.host_for(read, raw)
        return f"https://{host}{path}" + (f"?{urlencode(query)}" if query else "")

    def get(self, name: str, **params: str):
        url = self.url(name, **params)
        read = self.reads[name]
        rows = []
        token = None
        from urllib.parse import urlencode
        for _ in range(MAX_READ_PAGES):
            # the token is the server's opaque string: encoded, so it cannot add a parameter
            page_url = url + (("&" if "?" in url else "?") + urlencode({"pageToken": str(token)})
                              if token else "")
            body = self._fetch(page_url, read.permission)
            if not read.listing:
                return body if isinstance(body, dict) else {}
            body = body if isinstance(body, dict) else {}
            rows += [v for v in (body.get(read.items_key) or []) if isinstance(v, dict)]
            token = body.get("nextPageToken")
            if not token:
                return rows
        raise ReadUnavailable(f"still paging after {MAX_READ_PAGES} pages; the rest was not read")

    def _fetch(self, url: str, permission: str):
        last = None
        for _ in range(RETRIES):
            self._bucket.acquire()
            # A redirect is never followed: the declared read names its host and its target,
            # and a 3xx (from the service or from a proxy in between) would record another
            # resource's answer, or another host's, as this target's.
            try:
                resp = self._session.get(url, timeout=30, allow_redirects=False)
            except Exception as e:  # noqa: BLE001 — classified below, never swallowed
                from google.auth.exceptions import RefreshError
                if isinstance(e, RefreshError):
                    # a delegation that does not authorise the scope refuses the token
                    raise ReadDenied(permission, f"the token was refused: {str(e)[:160]}")
                raise
            status = int(getattr(resp, "status_code", 0) or 0)
            if 300 <= status < 400 or getattr(resp, "history", None):
                raise ReadUnavailable(f"HTTP {status}: the read was redirected; a declared read "
                                      f"is answered only by its own URL, so it is refused")
            if status in (401, 403):
                raise ReadDenied(permission, _body_text(resp)[:200])
            if status in (400, 404):
                raise ReadUnavailable(_body_text(resp)[:200])
            if status in _RETRY_STATUS:
                last = f"HTTP {status}"
                continue
            if status >= 400:
                raise ReadUnavailable(f"HTTP {status}: {_body_text(resp)[:160]}")
            try:
                return resp.json()
            except ValueError:
                raise ReadUnavailable("the answer was not JSON")
        raise ReadThrottled(last or "retries exhausted")


def _body_text(resp) -> str:
    try:
        return str(resp.text or "")
    except Exception:            # noqa: BLE001 — a body that cannot be read is no reason to crash
        return ""


def workspace_source(cred, environment: str, subject: str, **kw) -> ApiReadSource:
    """The Workspace directory read, opt-in per connection: a service-account key credential
    with domain-wide delegation impersonating the admin ``subject``, under the read-only
    directory scope. A credential that cannot delegate (federation) is refused."""
    if not subject or not hasattr(cred, "with_subject"):
        raise GcpClientError("the Workspace directory read needs a service-account key credential "
                             "with domain-wide delegation and an admin subject to impersonate")
    delegated = cred.with_subject(subject)
    if hasattr(delegated, "with_scopes"):
        delegated = delegated.with_scopes([DIRECTORY_SCOPE])
    return ApiReadSource(delegated, environment, **kw)


# ── Google Cloud Marketplace usage reporting (P0.8) ───────────────────────────────────────
#: Service Control: the API a Google Cloud Marketplace Kubernetes app reports usage to
#: (``services.check`` / ``services.report``). One documented host; no regional or sovereign
#: variant is documented, so none is guessed (D16: this is the hub's own purchase).
SERVICECONTROL_HOST = "servicecontrol.googleapis.com"
#: The narrowest scope ``services.report`` accepts (its reference lists this or cloud-platform).
SERVICECONTROL_SCOPE = "https://www.googleapis.com/auth/servicecontrol"
#: The only token endpoint a reporting key may name. The key comes from a Kubernetes Secret,
#: and a key edited to name another endpoint would post a signed assertion to it.
GOOGLE_TOKEN_URI = "https://oauth2.googleapis.com/token"
_SERVICE_NAME = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")


class MarketplaceReporter:
    """``hub/cnapp_marketplace_metering.meter_hourly_gcp``'s client: ``services.check`` and
    ``services.report`` on Service Control, as the reporting service account Google Cloud
    Marketplace provisions for the purchase.

    The key is the ``reporting-key`` of the reporting Secret Marketplace creates (Google's
    billing-integration guide: "a base64-encoded GCP JSON service account key"), mounted
    into the worker as a file. It is explicit, never ``google.auth.default``; it is decoded
    when the client is built and kept only inside the credential; its token endpoint must be
    Google's. Requests go only to ``SERVICECONTROL_HOST`` for a service name that is a DNS
    name, and a redirect is never followed: the bearer token would go with it.

    D11 (read-only on the customer's cloud) is untouched: a usage report is a billing record
    for the hub's own Marketplace purchase, sent to Google's billing API under the reporting
    account Marketplace provisions. It reads and writes no resource of any scanned project."""

    def __init__(self, key_info: dict, *, session=None):
        if not isinstance(key_info, dict) or key_info.get("type") != "service_account" \
                or not key_info.get("client_email") or not key_info.get("private_key"):
            raise GcpClientError("the Marketplace reporting key is not a service-account key")
        if key_info.get("token_uri") != GOOGLE_TOKEN_URI:
            raise GcpClientError("the Marketplace reporting key names a token endpoint other "
                                 "than Google's; refusing to send it a signed assertion")
        self.service_account = str(key_info["client_email"])
        if session is None:
            from google.auth.transport.requests import AuthorizedSession
            cred = service_account.Credentials.from_service_account_info(
                key_info, scopes=[SERVICECONTROL_SCOPE])
            session = AuthorizedSession(cred)
        self._session = session

    @staticmethod
    def decode_reporting_key(raw: str) -> dict:
        """The ``reporting-key`` file's content: base64 of the key JSON (Kubernetes has
        already removed the Secret's own layer of base64). A bare JSON key is accepted too."""
        text = (raw or "").strip()
        if text[:1] != "{":
            try:
                text = base64.b64decode(text, validate=False).decode("utf-8")
            except (ValueError, UnicodeDecodeError) as e:
                raise GcpClientError("the Marketplace reporting key is not base64") from e
        try:
            return json.loads(text)
        except ValueError as e:
            raise GcpClientError("the Marketplace reporting key is not JSON") from e

    @classmethod
    def from_secret_dir(cls, path: str, **kw) -> "MarketplaceReporter":
        with open(os.path.join(path, "reporting-key"), encoding="utf-8") as f:
            return cls(cls.decode_reporting_key(f.read()), **kw)

    @staticmethod
    def url(service_name: str, verb: str) -> str:
        if verb not in ("check", "report"):
            raise GcpClientError(f"{verb!r} is not a Service Control method this hub calls")
        if not _SERVICE_NAME.match(str(service_name or "")):
            raise GcpClientError(f"{service_name!r} is not a Service Control service name")
        return f"https://{SERVICECONTROL_HOST}/v1/services/{service_name}:{verb}"

    def check(self, service_name: str, operation: dict) -> dict:
        return self._post(self.url(service_name, "check"), {"operation": operation})

    def report(self, service_name: str, operations) -> dict:
        return self._post(self.url(service_name, "report"), {"operations": list(operations)})

    def _post(self, url: str, body: dict) -> dict:
        resp = self._session.post(url, json=body, timeout=30, allow_redirects=False)
        status = int(getattr(resp, "status_code", 0) or 0)
        if 300 <= status < 400 or getattr(resp, "history", None):
            raise GcpClientError(f"Service Control answered HTTP {status} with a redirect; "
                                 f"it is not followed")
        if status >= 400:
            raise GcpClientError(f"Service Control answered HTTP {status}: "
                                 f"{_body_text(resp)[:200]}")
        try:
            out = resp.json()
        except ValueError:
            raise GcpClientError("Service Control's answer was not JSON")
        return out if isinstance(out, dict) else {}


def workspace_groups_source(cred, environment: str, subject: str, **kw) -> ApiReadSource:
    """The group membership check, under the same opt-in and delegation as
    ``workspace_source`` but its own scope (GROUP_MEMBER_SCOPE)."""
    if not subject or not hasattr(cred, "with_subject"):
        raise GcpClientError("the Workspace group read needs a service-account key credential "
                             "with domain-wide delegation and an admin subject to impersonate")
    delegated = cred.with_subject(subject)
    if hasattr(delegated, "with_scopes"):
        delegated = delegated.with_scopes([GROUP_MEMBER_SCOPE])
    return ApiReadSource(delegated, environment, **kw)


__all__ = ["ApiReadSource", "AssetSource", "DIRECTORY_SCOPE", "GROUP_MEMBER_SCOPE", "GcpClientError",
           "MarketplaceReporter", "credential", "identity", "READ_SCOPE", "SERVICECONTROL_HOST",
           "workspace_groups_source", "workspace_source"]
