#!/usr/bin/env python3
"""azure_client.py — the Azure client factory: the ONLY place an Azure SDK object is built
(D15 rule 3; Phase 1, Azure A, of docs/MULTICLOUD_ROADMAP.md).

WHAT IT PINS, AND WHY EACH ONE
------------------------------
  * **Explicit credentials only.** A certificate, a client secret or a federated
    assertion, built from the connection. ``DefaultAzureCredential`` and every other
    ambient chain are banned (tests/test_zero_telemetry.py, D15 rule 2).
  * **The sovereign cloud, explicitly.** ``ResourceGraphClient`` falls back to
    ``azure.core.settings`` when no ``cloud_setting`` is given, and that setting can come
    from the environment, so a stray variable would quietly send a US Government tenant's
    queries elsewhere. The cloud is always passed, derived from the connection's
    environment, and the endpoint the SDK derives must equal the one in
    ``engine/cnapp_endpoints`` (which generates NETWORK.md), or the client is refused.
  * **The authority, explicitly, and no instance discovery.** Certificate and secret
    credentials go through MSAL, whose instance discovery would call the PUBLIC cloud's
    login host even for a sovereign tenant. It is switched off, and the authority is the
    environment's token host from the registry.
  * **A rate limit and bounded retries.** Resource Graph allows about 15 queries per 5
    seconds per identity (§6.1). Each query takes a token first, and the SDK retries a 429
    at most ``RETRIES`` times before the collector records the query as throttled.

Errors leave as ``engine/cnapp_collect`` outcomes: a refusal is ``ReadDenied``, a 429 is
``ReadThrottled``, a licence the tenant lacks is ``ReadUnavailable``, and anything else (a
failed token request included) propagates.

MICROSOFT GRAPH THROUGH azure-core, NOT msgraph-sdk. Graph is reached through azure-core's
own HTTP pipeline (``GraphSource``): the official Azure SDK's transport, already pinned,
with its retry and bearer-token policies. The Graph SDKs (msgraph-sdk, msgraph-core) are
asynchronous only and bring kiota and httpx with them; the collectors here are
synchronous, and a second HTTP stack would be a second egress surface for no gain. Same
D15 confinement: this file is still the only place an Azure client is built. The one
Resource Manager read with no SDK of its own here, a storage account's blob containers
(``BlobContainerSource``), goes the same way rather than adding azure-mgmt-storage.
"""
from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass
from typing import Callable, Optional, Sequence
from urllib.parse import quote, unquote, urlencode, urlparse

from azure.core import AzureClouds, PipelineClient
from azure.core.exceptions import HttpResponseError
from azure.core.pipeline.policies import (BearerTokenCredentialPolicy, HeadersPolicy,
                                          RetryPolicy, UserAgentPolicy)
from azure.core.rest import HttpRequest
from azure.identity import CertificateCredential, ClientAssertionCredential, ClientSecretCredential
from azure.mgmt.core.tools import get_arm_endpoints
from azure.mgmt.resourcegraph import ResourceGraphClient
from azure.mgmt.resourcegraph.models import QueryRequest, QueryRequestOptions

from engine import cnapp_endpoints, cnapp_ref
from engine.cnapp_collect import Page, ReadDenied, ReadThrottled, ReadUnavailable
from engine.cnapp_ratelimit import TokenBucket

#: The connection environment -> the SDK's own cloud, from which it derives its endpoints.
CLOUDS = {"public": AzureClouds.AZURE_PUBLIC_CLOUD,
          "usgov": AzureClouds.AZURE_US_GOVERNMENT,
          "china": AzureClouds.AZURE_CHINA_CLOUD}
#: Resource Graph's quota, about 15 queries per 5 seconds per identity.
ARG_BURST, ARG_RATE = 15, 3.0
RETRIES = 3
PAGE_SIZE = 1000
#: What a refused Resource Graph query needs: Reader on the scope covers every table here.
ARG_ACTION = "Microsoft.ResourceGraph/resources/read"


class AzureClientError(ValueError):
    """The connection cannot be turned into a client: a missing field, an auth method this
    hub cannot use, or an SDK endpoint that disagrees with the registry."""


def _environment(name: str):
    if name not in CLOUDS:
        raise AzureClientError(f"Azure environment must be one of {sorted(CLOUDS)}")
    return cnapp_endpoints.get("azure", name)


def credential(environment: str, tenant_id: str, client_id: str, auth_method: str, *,
               secret: Optional[str] = None,
               assertion: Optional[Callable[[], str]] = None):
    """An explicit Entra credential for one app registration in one tenant.

    ``secret`` is the resolved value behind the connection's credential_ref (a PEM for
    ``certificate``, the secret for ``client_secret``); ``assertion`` returns a signed JWT
    for ``federated_credential``. ``managed_identity`` needs a hub that runs in Azure and
    is not offered yet."""
    env = _environment(environment)
    if not tenant_id or not client_id:
        raise AzureClientError("an Azure connection needs tenant_id and client_id")
    authority = env.token[0]
    if auth_method == "certificate":
        if not secret:
            raise AzureClientError("certificate auth needs the certificate behind credential_ref")
        return CertificateCredential(tenant_id, client_id, certificate_data=secret.encode(),
                                     authority=authority, disable_instance_discovery=True)
    if auth_method == "client_secret":
        if not secret:
            raise AzureClientError("client_secret auth needs the secret behind credential_ref")
        return ClientSecretCredential(tenant_id, client_id, secret, authority=authority,
                                      disable_instance_discovery=True)
    if auth_method == "federated_credential":
        if assertion is None:
            raise AzureClientError("federated_credential auth needs an assertion provider")
        # Not MSAL: azure-identity's own token client, which does no instance discovery.
        return ClientAssertionCredential(tenant_id, client_id, assertion, authority=authority)
    raise AzureClientError(f"Azure auth method {auth_method!r} is not available on this hub")


def token_tenant(cred, environment: str) -> str:
    """The tenant (``tid``) the credential's Resource Manager token was issued for. Read
    from the token's claims, which came from the environment's own authority; nothing here
    trusts the token for anything but naming its tenant."""
    scope = get_arm_endpoints(CLOUDS[environment])["credential_scopes"][0]
    token = cred.get_token(scope).token
    try:
        part = token.split(".")[1]
        claims = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
    except (IndexError, ValueError) as e:
        raise AzureClientError(f"the token's claims could not be read ({type(e).__name__})")
    return str(claims.get("tid") or "")


def _classify(e: HttpResponseError):
    code = str(getattr(getattr(e, "error", None), "code", "") or "")
    if e.status_code == 429 or code.lower() in ("ratelimiting", "throttled"):
        return ReadThrottled(code or "429")
    if e.status_code in (401, 403) or code in ("AuthorizationFailed", "Forbidden"):
        return ReadDenied(ARG_ACTION, code or str(e.status_code))
    if e.status_code == 400:
        # The query is not one this cloud's Resource Graph can run (a table it does not
        # hold): that one family's gap, never an aborted scan of every other family.
        return ReadUnavailable(f"Resource Graph rejected the query ({code or 400})")
    return None


@dataclass
class _Scope:
    subscriptions: Optional[Sequence[str]] = None
    management_groups: Optional[Sequence[str]] = None


def _scope(scope_uid: str) -> _Scope:
    ref = cnapp_ref.parse_scope_uid(scope_uid)
    if ref.provider != "azure":
        raise AzureClientError(f"{scope_uid} is not an Azure scope")
    if ref.kind == "sub":
        return _Scope(subscriptions=[ref.native_id])
    # A tenant's root management group has the tenant's id.
    return _Scope(management_groups=[ref.native_id])


class ResourceGraphSource:
    """``engine/azure_inventory.ResourceGraphSource`` over the real SDK, bound to one scope."""

    def __init__(self, cred, environment: str, scope_uid: str, *,
                 bucket: Optional[TokenBucket] = None, transport=None):
        env = _environment(environment)
        cloud = CLOUDS[environment]
        arm = get_arm_endpoints(cloud)
        host = urlparse(arm["resource_manager"]).hostname
        if (host,) != env.inventory:
            raise AzureClientError(
                f"the SDK derives {host} for {environment}, the registry says "
                f"{env.inventory}; refusing until engine/cnapp_endpoints is reconciled")
        kwargs = {"transport": transport} if transport is not None else {}
        self.base_url = arm["resource_manager"]
        self._client = ResourceGraphClient(cred, base_url=self.base_url, cloud_setting=cloud,
                                           retry_total=RETRIES, logging_enable=False,
                                           **kwargs)
        self._scope = _scope(scope_uid)
        self._bucket = bucket or TokenBucket(ARG_BURST, ARG_RATE)

    def query(self, kql: str, skip_token: Optional[str] = None) -> Page:
        self._bucket.acquire()
        request = QueryRequest(
            query=kql, subscriptions=self._scope.subscriptions,
            management_groups=self._scope.management_groups,
            options=QueryRequestOptions(skip_token=skip_token, top=PAGE_SIZE,
                                        result_format="objectArray"))
        try:
            resp = self._client.resources(request)
        except HttpResponseError as e:
            mapped = _classify(e)
            if mapped is None:
                raise
            raise mapped from None
        truncated = str(getattr(resp.result_truncated, "value", resp.result_truncated)
                        or "").lower() == "true"
        return Page(rows=list(resp.data or []), next_token=resp.skip_token or None,
                    truncated=truncated)


# ── federated identity credentials (Kubernetes slice 3) ───────────────────────
#: Reading one user-assigned identity's federated credentials needs this action.
FIC_ACTION = "Microsoft.ManagedIdentity/userAssignedIdentities/federatedIdentityCredentials/read"


class FederatedCredentialSource:
    """``engine/azure_inventory.FederatedCredentialSource`` over azure-mgmt-msi. One
    ``ManagedServiceIdentityClient`` per subscription, each pinned to the environment's own
    Resource Manager host and token audience — the SDK must derive the registry's endpoint,
    or the source is refused, exactly as the Resource Graph client is."""

    def __init__(self, cred, environment: str, *, transport=None):
        env = _environment(environment)
        arm = get_arm_endpoints(CLOUDS[environment])
        host = urlparse(arm["resource_manager"]).hostname
        if (host,) != env.inventory:
            raise AzureClientError(
                f"the SDK derives {host} for {environment}, the registry says "
                f"{env.inventory}; refusing until engine/cnapp_endpoints is reconciled")
        self._cred = cred
        self._base_url = arm["resource_manager"]
        self._scope = arm["credential_scopes"][0]
        self._transport = transport
        self._clients: dict = {}

    def _client(self, subscription_id: str):
        client = self._clients.get(subscription_id)
        if client is None:
            from azure.mgmt.msi import ManagedServiceIdentityClient
            kwargs = {"transport": self._transport} if self._transport is not None else {}
            client = self._clients[subscription_id] = ManagedServiceIdentityClient(
                self._cred, subscription_id, base_url=self._base_url,
                credential_scopes=[self._scope], retry_total=RETRIES, logging_enable=False,
                **kwargs)
        return client

    def list(self, subscription_id: str, resource_group: str, resource_name: str):
        try:
            return [{"name": fic.name, "id": fic.id, "issuer": fic.issuer,
                     "subject": fic.subject, "audiences": list(fic.audiences or [])}
                    for fic in self._client(subscription_id).federated_identity_credentials.list(
                        resource_group, resource_name)]
        except HttpResponseError as e:
            if e.status_code == 429 or str(getattr(getattr(e, "error", None), "code", "")
                                           ).lower() in ("ratelimiting", "throttled"):
                raise ReadThrottled(str(e.status_code)) from None
            if e.status_code in (401, 403):
                raise ReadDenied(FIC_ACTION, str(e.status_code)) from None
            if e.status_code == 404 or (e.status_code or 0) >= 500:
                # One identity deleted since the listing, or one outage: that identity's
                # gap, never an aborted scan.
                raise ReadUnavailable(f"Resource Manager returned HTTP {e.status_code}") \
                    from None
            raise


# ── blob containers, through Resource Manager (Azure path #8) ────────────────
#: Listing one storage account's blob containers needs this action (Reader carries it).
CONTAINERS_ACTION = "Microsoft.Storage/storageAccounts/blobServices/containers/read"
#: The Microsoft.Storage API version the listing is read at. Old enough to be served in
#: every sovereign cloud; ``publicAccess`` has been on the container since 2016.
STORAGE_API_VERSION = "2023-01-01"
#: Resource Manager's read quota is far above a per-account listing; the bucket keeps a
#: burst of them polite.
ARM_BURST, ARM_RATE = 20, 10.0
#: A listing still paging after this many pages is cut off, and says so.
MAX_ARM_PAGES = 50
#: A subscription id, resource-group name or account name, as Resource Manager allows
#: them; anything else (a slash, a query, a fragment) never reaches the URL.
_ARM_SEGMENT = re.compile(r"^[\w.()\-]{1,90}$")


def _arm_error(status: int, body, action: str = CONTAINERS_ACTION) -> Exception:
    err = (body or {}).get("error") if isinstance(body, dict) else None
    code = str((err or {}).get("code") or "")
    if status == 429 or code.lower() in ("ratelimiting", "throttled", "toomanyrequests"):
        return ReadThrottled(code or "429")
    if status in (401, 403):
        return ReadDenied(action, code or str(status))
    if status == 404:
        return ReadUnavailable(f"Resource Manager has no such resource ({code or 404})")
    # Anything else, after the pipeline's own retries, is that one account's gap: it is
    # recorded and reaches the coverage ledger, where an exception here would abort the
    # scan of every other account and family. A fault that hits every account (a bad
    # API version) still shows: every account is a gap, so the check is NOT EVALUATED.
    return ReadUnavailable(f"Resource Manager returned HTTP {status} ({code})")


class BlobContainerSource:
    """``engine/azure_public_data.BlobContainerSource`` over azure-core's pipeline.

    Not azure-mgmt-storage: that would be a new package for one GET, for the same reason
    Microsoft Graph is read this way. Pinned like the other Resource Manager clients: the
    host the SDK derives for the environment must be the registry's, and the token is for
    that environment's own audience. It sends GET only, builds every URL from validated
    segments, and refuses a next page on any other host, since the token would go with it."""

    def __init__(self, cred, environment: str, *, bucket: Optional[TokenBucket] = None,
                 transport=None):
        env = _environment(environment)
        arm = get_arm_endpoints(CLOUDS[environment])
        host = urlparse(arm["resource_manager"]).hostname
        if (host,) != env.inventory:
            raise AzureClientError(
                f"the SDK derives {host} for {environment}, the registry says "
                f"{env.inventory}; refusing until engine/cnapp_endpoints is reconciled")
        self.host = host
        self.base_url = arm["resource_manager"].rstrip("/")
        self.scope = arm["credential_scopes"][0]
        policies = [HeadersPolicy(), UserAgentPolicy(sdk_moniker="overwatch"),
                    RetryPolicy(retry_total=RETRIES),
                    BearerTokenCredentialPolicy(cred, self.scope)]
        kwargs = {"transport": transport} if transport is not None else {}
        self._client = PipelineClient(base_url=self.base_url, policies=policies, **kwargs)
        self._bucket = bucket or TokenBucket(ARM_BURST, ARM_RATE)

    def url(self, subscription_id: str, resource_group: str, account_name: str) -> str:
        for part in (subscription_id, resource_group, account_name):
            # No Resource Manager name ends in a period, so "." and ".." never pass.
            if not _ARM_SEGMENT.match(str(part or "")) or str(part).endswith("."):
                raise AzureClientError(f"{part!r} is not a resource name Resource Manager "
                                       f"allows; refusing to build a URL from it")
        return (f"{self.base_url}/subscriptions/{subscription_id}/resourceGroups/"
                f"{quote(resource_group, safe='')}/providers/Microsoft.Storage/storageAccounts/"
                f"{account_name}/blobServices/default/containers"
                f"?api-version={STORAGE_API_VERSION}")

    def list(self, subscription_id: str, resource_group: str, account_name: str):
        url = self.url(subscription_id, resource_group, account_name)
        rows = []
        for _ in range(MAX_ARM_PAGES):
            self._bucket.acquire()
            resp = self._client.send_request(HttpRequest("GET", url))
            try:
                body = resp.json()
            except ValueError:
                body = None
            if resp.status_code >= 400:
                raise _arm_error(resp.status_code, body)
            body = body or {}
            rows += [{"id": c.get("id"), "name": c.get("name"),
                      "publicAccess": (c.get("properties") or {}).get("publicAccess")}
                     for c in body.get("value") or []]
            url = body.get("nextLink")
            if not url:
                return rows
            if urlparse(url).hostname != self.host:
                raise AzureClientError("Resource Manager returned a next page on another "
                                       "host; refusing to send the token to it")
        raise ReadUnavailable(f"still paging after {MAX_ARM_PAGES} pages; the rest was not "
                              f"read")


#: An api-version, as Resource Manager spells them.
_API_VERSION = re.compile(r"^\d{4}-\d{2}-\d{2}(-preview)?$")
_GUID = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-"
                   r"[0-9a-fA-F]{12}$")


class ArmReadSource:
    """``engine/azure_arm.ArmSource`` over azure-core's pipeline: the Resource Manager GETs
    Resource Graph cannot answer (diagnostic settings, Defender plans and contacts, a SQL
    server's auditing, an app's site configuration, a database server's parameters).

    Pinned like ``BlobContainerSource`` (the environment's own Resource Manager host and
    token audience, GET only, a next page on another host refused), and narrower in one
    way that matters for a general reader: it sends ONLY the reads ``engine/azure_arm``
    declares. ``allowed`` is that module's ``ALLOWED``, the (suffix, api-version) pairs; a
    path that does not start with a subscription, has a segment Resource Manager would
    not allow, or ends in anything else is refused before a request is built."""

    def __init__(self, cred, environment: str, *, allowed, tenant_paths=(),
                 bucket: Optional[TokenBucket] = None, transport=None):
        env = _environment(environment)
        arm = get_arm_endpoints(CLOUDS[environment])
        host = urlparse(arm["resource_manager"]).hostname
        if (host,) != env.inventory:
            raise AzureClientError(
                f"the SDK derives {host} for {environment}, the registry says "
                f"{env.inventory}; refusing until engine/cnapp_endpoints is reconciled")
        self.host = host
        self.base_url = arm["resource_manager"].rstrip("/")
        self.scope = arm["credential_scopes"][0]
        self.allowed = frozenset((str(s).lower(), str(v), str(t).lower())
                                 for s, v, t in allowed)
        self.tenant_paths = frozenset((str(s).lower(), str(v)) for s, v in tenant_paths)
        policies = [HeadersPolicy(), UserAgentPolicy(sdk_moniker="overwatch"),
                    RetryPolicy(retry_total=RETRIES),
                    BearerTokenCredentialPolicy(cred, self.scope)]
        kwargs = {"transport": transport} if transport is not None else {}
        self._client = PipelineClient(base_url=self.base_url, policies=policies, **kwargs)
        self._bucket = bucket or TokenBucket(ARM_BURST, ARM_RATE)

    def url(self, path: str, api_version: str) -> str:
        """The request URL, or AzureClientError when the read is not one that is declared."""
        if not _API_VERSION.match(str(api_version or "")):
            raise AzureClientError(f"{api_version!r} is not an api-version")
        p = str(path or "")
        low = p.lower()
        if (low, api_version) in self.tenant_paths:
            # A tenant-scoped read (the subscription transfer policy): only a declared path
            # in full, never something under it.
            return f"{self.base_url}{p}?api-version={api_version}"
        if not any(low.endswith(suffix) and version == api_version
                   and _parent_is(low[: len(low) - len(suffix)], kind)
                   for suffix, version, kind in self.allowed):
            raise AzureClientError(f"{p!r} at {api_version} is not a declared read; "
                                   f"refusing to send it")
        parts = p.split("/")
        if (len(parts) < 3 or parts[0] != "" or parts[1].lower() != "subscriptions"
                or not _GUID.match(parts[2])):
            raise AzureClientError(f"{p!r} does not start with a subscription")
        for part in parts[1:]:
            if not _ARM_SEGMENT.match(part) or part.endswith("."):
                # A resource's own name, not a programming error: that resource's gap, so
                # one odd name never aborts the reads of every other.
                raise ReadUnavailable(f"{part!r} is not a name this reader will put in a "
                                      f"URL")
        safe = "/".join(quote(part, safe="") for part in parts)
        return f"{self.base_url}{safe}?api-version={api_version}"

    def get(self, path: str, api_version: str, *, listing: bool):
        url = self.url(path, api_version)
        first_path = unquote(urlparse(url).path).lower()
        action = _action_for(path)
        rows = []
        for _ in range(MAX_ARM_PAGES):
            self._bucket.acquire()
            resp = self._client.send_request(HttpRequest("GET", url))
            try:
                body = resp.json()
            except ValueError:
                body = None
            if resp.status_code >= 400:
                raise _arm_error(resp.status_code, body, action)
            if not listing:
                return body if isinstance(body, dict) else {}
            body = body or {}
            rows += [v for v in body.get("value") or [] if isinstance(v, dict)]
            url = body.get("nextLink")
            if not url:
                return rows
            if urlparse(url).hostname != self.host:
                raise AzureClientError("Resource Manager returned a next page on another "
                                       "host; refusing to send the token to it")
            if unquote(urlparse(url).path).lower() != first_path:
                # A next page is the same read with a token; anything else is not declared.
                raise AzureClientError("Resource Manager returned a next page for another "
                                       "path; refusing to follow it")
        raise ReadUnavailable(f"still paging after {MAX_ARM_PAGES} pages; the rest was not "
                              f"read")


def _parent_is(parent: str, kind: str) -> bool:
    """Whether the path a declared suffix was appended to is a parent of the declared kind:
    exactly a subscription, or one resource of the declared Resource Manager type."""
    parts = parent.split("/")
    if kind == "subscription":
        return len(parts) == 3 and parts[1] == "subscriptions"
    # /subscriptions/<id>/resourcegroups/<rg>/providers/<namespace>/<type>/<name>, and a
    # child resource's further <type>/<name> pairs (accounts/<a>/projects/<p>): the type is
    # the namespace and every type segment, as Resource Manager writes it.
    return (len(parts) >= 9 and len(parts) % 2 == 1 and parts[1] == "subscriptions"
            and parts[3] == "resourcegroups" and parts[5] == "providers"
            and "/".join([parts[6]] + parts[7::2]) == kind)


def _action_for(path: str) -> str:
    """The read action a refused GET needed, from the engine's declaration of it."""
    from engine import azure_arm
    low = str(path).lower()
    for r in azure_arm.READS.values():
        if low.endswith(r.suffix.lower()):
            return r.action
    return "Microsoft.Resources/subscriptions/resources/read"


# ── Microsoft Graph ──────────────────────────────────────────────────────────
GRAPH_VERSION = "v1.0"
#: Graph throttles per application per tenant, far above what a posture read needs; the
#: bucket keeps a burst of directory pages polite rather than racing the limit.
GRAPH_BURST, GRAPH_RATE = 20, 10.0
#: A Graph error that no grant fixes: the tenant's licence does not include the feature.
_UNLICENSED_CODES = {"Authentication_RequestFromNonPremiumTenantOrB2CTenant"}


def _graph_error(status: int, body) -> Exception:
    err = (body or {}).get("error") if isinstance(body, dict) else None
    code = str((err or {}).get("code") or "")
    message = str((err or {}).get("message") or "")
    if status == 429 or code == "TooManyRequests":
        return ReadThrottled(code or "429")
    if code in _UNLICENSED_CODES or "premium" in message.lower() or \
            "licen" in message.lower():
        return ReadUnavailable(f"the tenant's licence does not include this ({code or status})")
    if status in (401, 403):
        return ReadDenied("", code or str(status))
    if status == 404:
        return ReadUnavailable(f"Graph has no such resource for this tenant ({code or 404})")
    return HttpResponseError(message=f"Graph returned HTTP {status} ({code})")


class GraphSource:
    """``engine/azure_directory.GraphSource`` over azure-core's pipeline, pinned to one
    environment's Graph host.

    ``graph_host`` picks among the environment's directory hosts (US Government has two:
    GCC High and DoD); anything not in the registry is refused. A ``@odata.nextLink`` that
    points at another host is refused rather than followed: the token would go with it."""

    def __init__(self, cred, environment: str, *, graph_host: Optional[str] = None,
                 bucket: Optional[TokenBucket] = None, transport=None):
        env = _environment(environment)
        host = graph_host or env.directory[0]
        if host not in env.directory:
            raise AzureClientError(f"{host!r} is not a Graph host of the {environment} "
                                   f"environment ({list(env.directory)})")
        self.host = host
        self.base_url = f"https://{host}/{GRAPH_VERSION}"
        policies = [HeadersPolicy(), UserAgentPolicy(sdk_moniker="overwatch"),
                    RetryPolicy(retry_total=RETRIES),
                    BearerTokenCredentialPolicy(cred, f"https://{host}/.default")]
        kwargs = {"transport": transport} if transport is not None else {}
        self._client = PipelineClient(base_url=self.base_url, policies=policies, **kwargs)
        self._bucket = bucket or TokenBucket(GRAPH_BURST, GRAPH_RATE)

    def get(self, path: str, params=None, next_link: Optional[str] = None,
            single: bool = False) -> Page:
        self._bucket.acquire()
        if next_link:
            if urlparse(next_link).hostname != self.host:
                raise AzureClientError(f"Graph returned a next page on another host; "
                                       f"refusing to send the token to it")
            url = next_link
        else:
            # OData options keep their $ and quotes; spaces travel as %20, as Graph documents.
            query = urlencode(dict(params), quote_via=quote, safe="$',") if params else ""
            url = self.base_url + path + ("?" + query if query else "")
        resp = self._client.send_request(HttpRequest("GET", url))
        try:
            body = resp.json()
        except ValueError:
            body = None
        if resp.status_code >= 400:
            raise _graph_error(resp.status_code, body)
        body = body or {}
        if single:
            return Page(rows=[body])
        return Page(rows=list(body.get("value") or []),
                    next_token=body.get("@odata.nextLink") or None)



# ── Azure Marketplace metering (P0.8): the Kubernetes application's custom meter ──────────
#: The Marketplace Metering Service. Commercial cloud only: Microsoft states that metered
#: billing through it "isn't yet supported on the Azure Government Cloud", and Kubernetes
#: applications are offered in commercial regions only, so there is no sovereign host to
#: pick and none is guessed (D16: this is the hub's own purchase, not a tenant connection).
MARKETPLACE_METERING_HOST = "marketplaceapi.microsoft.com"
MARKETPLACE_METERING_API_VERSION = "2018-08-31"
#: The resource a Marketplace metering token is issued for (Microsoft's "Marketplace
#: metering service authentication": use 20e940b3-4c77-4b0b-9a53-9e16a1b010a7).
MARKETPLACE_METERING_RESOURCE = "20e940b3-4c77-4b0b-9a53-9e16a1b010a7"
#: Instance Metadata Service: a Kubernetes application obtains the metering token for its
#: OWN managed identity here, named by the client id the cluster extension injects
#: (global.azure.identity.clientId). Link-local, inside the node; never a public host.
IMDS_TOKEN_URL = "http://169.254.169.254/metadata/identity/oauth2/token"
IMDS_API_VERSION = "2018-02-01"
#: Refresh a cached token this long before Entra says it expires.
_TOKEN_SLACK = 300


class MarketplaceMeteringClient:
    """``hub/cnapp_marketplace_metering.meter_hourly_azure``'s client: posts one usage event
    to the Marketplace Metering Service, authenticated as the application's own managed
    identity.

    WHY THE TOKEN COMES FROM IMDS DIRECTLY, AND NOT ``ManagedIdentityCredential``. Microsoft
    documents exactly one way for a Kubernetes application to authenticate its usage events:
    a token from the Instance Metadata Service for the managed identity whose client id the
    cluster extension injects. azure-identity's ``ManagedIdentityCredential`` picks its source
    from environment variables (App Service, Arc, Cloud Shell, workload-identity token files),
    so a stray variable could send the request elsewhere; one GET to IMDS, naming the client
    id, cannot. A client id is REQUIRED: IMDS without one answers for whatever identity the
    node has, which is the ambient behaviour D15 rule 2 bans.

    Only two requests leave: the IMDS GET (link-local) and the POST to
    ``MARKETPLACE_METERING_HOST``. No redirect is followed (the pipeline has no redirect
    policy). Returns ``(status, body)``; the caller decides what an answer means, so a 409
    ``Duplicate`` is a no-op there and not an exception here.

    D11 (read-only on the customer's cloud) is untouched: a usage event is a billing record
    for the hub's own Marketplace purchase, sent to Microsoft's billing API as the
    application's identity. It reads and writes no resource of any scanned subscription."""

    def __init__(self, client_id: str, *, transport=None, clock=None):
        if not _GUID.match(str(client_id or "")):
            raise AzureClientError("the Marketplace metering identity needs the managed "
                                   "identity's client id (a GUID); refusing the node's "
                                   "ambient identity")
        import time
        self.client_id = str(client_id)
        self._clock = clock or time.time
        policies = [HeadersPolicy(), UserAgentPolicy(sdk_moniker="overwatch"),
                    RetryPolicy(retry_total=RETRIES)]
        kwargs = {"transport": transport} if transport is not None else {}
        self._client = PipelineClient(base_url=f"https://{MARKETPLACE_METERING_HOST}",
                                      policies=policies, **kwargs)
        self._token: Optional[str] = None
        self._expires = 0.0

    def token_url(self) -> str:
        return IMDS_TOKEN_URL + "?" + urlencode({
            "api-version": IMDS_API_VERSION, "client_id": self.client_id,
            "resource": MARKETPLACE_METERING_RESOURCE})

    def usage_event_url(self) -> str:
        return (f"https://{MARKETPLACE_METERING_HOST}/api/usageEvent"
                f"?api-version={MARKETPLACE_METERING_API_VERSION}")

    def _access_token(self) -> str:
        now = float(self._clock())
        if self._token and now < self._expires - _TOKEN_SLACK:
            return self._token
        resp = self._client.send_request(
            HttpRequest("GET", self.token_url(), headers={"Metadata": "true"}))
        try:
            body = resp.json()
        except ValueError:
            body = None
        if resp.status_code != 200 or not isinstance(body, dict) or not body.get("access_token"):
            raise AzureClientError(
                f"the Instance Metadata Service issued no Marketplace metering token for "
                f"managed identity {self.client_id} (HTTP {resp.status_code})")
        self._token = str(body["access_token"])
        try:
            self._expires = float(body.get("expires_on") or 0)
        except (TypeError, ValueError):
            self._expires = 0.0
        return self._token

    def post_usage_event(self, event: dict):
        import uuid
        req = HttpRequest("POST", self.usage_event_url(), json=event, headers={
            "Authorization": f"Bearer {self._access_token()}",
            "Content-Type": "application/json",
            "x-ms-requestid": str(uuid.uuid4())})
        resp = self._client.send_request(req)
        try:
            body = resp.json()
        except ValueError:
            body = {}
        return resp.status_code, body if isinstance(body, dict) else {}
