"""The Alibaba Cloud client factory (D15): the only module that builds an Alibaba Cloud SDK
client (``alibabacloud_ram20150501``, ``alibabacloud_sts20150401``), so the SDK never
reaches the engine, the hub or the store.

* **Explicit credentials only.** Every client is built from an AccessKey id, secret and,
  for a session, a security token handed in by the caller. The SDK's default credential
  chain is never used: a client built with no credential refuses to sign.
* **Every session is an assumed role.** The scanner reads RAM only as the customer's
  scanner role, taken with ``sts:AssumeRole`` and the connection's ExternalId. The hub's own
  identity (an AccessKey pair, or the role an OIDC token is exchanged for) signs that one
  call and nothing else.
* **The endpoints come from ``engine/cnapp_endpoints``.** RAM answers on one central host
  (the SDK's ``central`` endpoint rule); STS on the region the connection names
  (``sts.{region}.aliyuncs.com``, the SDK's ``regional`` rule). Each host is passed to the
  SDK explicitly, with the endpoint suffix pinned as well: left unset, the SDK reads
  ``ALIBABA_CLOUD_ENDPOINT_SUFFIX`` from the process environment and rewrites the host, and
  one hub serves several partitions (D16), so nothing ambient may choose a host.
* **International site only.** Any other site, and any mainland China region, is refused
  before a client is built (``engine/ali_inventory``).
* **Reads only.** ListUsers (paged to the end), GetLoginProfile, GetUserMFAInfo and
  ListAccessKeys; and STS's AssumeRole, AssumeRoleWithOIDC and GetCallerIdentity, which
  change nothing in the account. RAM's ``NoPermission`` (and any 401 or 403) is
  ``ReadDenied``; ``Throttling.*`` or 429 is ``ReadThrottled``; anything else is
  ``ReadUnavailable``. ``EntityNotExist.User.LoginProfile`` and
  ``EntityNotExist.User.MFADevice`` are RAM's stated "this user has none".
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Mapping, Optional

from alibabacloud_ram20150501 import models as ram_models
from alibabacloud_ram20150501.client import Client as RamClient
from alibabacloud_sts20150401 import models as sts_models
from alibabacloud_sts20150401.client import Client as StsClient
from alibabacloud_tea_openapi import exceptions as sdk_errors
from alibabacloud_tea_openapi import utils_models as openapi_models

from engine import ali_inventory, cnapp_endpoints
from engine.ali_inventory import READS
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable

#: The role session name every scanner session carries, so ActionTrail shows whose it was.
SESSION_NAME = "monitorcloud-scanner"
#: ListUsers page size (the API allows 1 to 1000) and the most pages one read follows.
PAGE_SIZE = 1000
MAX_PAGES = 100
#: Milliseconds, the SDK's unit. Its own defaults are not relied on.
CONNECT_TIMEOUT_MS = 10_000
READ_TIMEOUT_MS = 30_000
#: The domain every registered Alibaba Cloud host sits under, pinned on each client.
_SUFFIX = "aliyuncs.com"
_NO_LOGIN_PROFILE = "EntityNotExist.User.LoginProfile"
_NO_MFA_DEVICE = "EntityNotExist.User.MFADevice"


class AliClientError(ValueError):
    """The connection cannot build a client as stored."""


def endpoint(environment: str, service: str, region: str = "") -> str:
    """The bare host of ``service`` (``ram`` or ``sts``) for the connection's site. STS is
    regional and needs ``region``; RAM is one central host."""
    problem = ali_inventory.environment_problem(environment)
    if problem:
        raise AliClientError(problem)
    env = cnapp_endpoints.get("alibaba", environment)
    if service == "ram":
        hosts = [h for h in env.directory if h.split(".", 1)[0] == "ram"]
    elif service == "sts":
        problem = ali_inventory.region_problem(region)
        if problem:
            raise AliClientError(problem)
        hosts = [h.format(region=region) for h in env.token if "{region}" in h]
    else:
        raise AliClientError(f"no {service} endpoint is registered for Alibaba Cloud")
    if not hosts or not hosts[0].endswith("." + _SUFFIX):
        raise AliClientError(f"the {environment} site registers no {service} host")
    return hosts[0]


def _config(host: str, credentials: Optional[Mapping[str, str]]) -> openapi_models.Config:
    """An SDK config pinned to ``host``. ``credentials`` None builds an unsigned client
    (AssumeRoleWithOIDC is the one anonymous call)."""
    creds = dict(credentials or {})
    return openapi_models.Config(
        access_key_id=creds.get("access_key_id") or None,
        access_key_secret=creds.get("access_key_secret") or None,
        security_token=creds.get("security_token") or None,
        endpoint=host, endpoint_suffix=_SUFFIX, protocol="https",
        connect_timeout=CONNECT_TIMEOUT_MS, read_timeout=READ_TIMEOUT_MS)


def _call(action: str, fn: Callable[[], Any], *, absent: str = "") -> Any:
    """Run one SDK call. ``absent`` is the error code that means "there is none", answered
    with ``None``; a refusal carries ``action``, the RAM action that was needed."""
    try:
        return fn()
    except sdk_errors.AlibabaCloudException as e:
        code, status = str(e.code or ""), e.status_code
        family = code.split(".", 1)[0]           # "NoPermission.NotTrusted" -> "NoPermission"
        if absent and code == absent:
            return None
        if isinstance(e, sdk_errors.ThrottlingException) or status == 429 \
                or family == "Throttling":
            raise ReadThrottled(f"{status} {code}") from None
        if status in (401, 403) or family == "NoPermission":
            raise ReadDenied(action, f"{status} {code}") from None
        raise ReadUnavailable(f"{status} {code}") from None
    except (ReadDenied, ReadThrottled, ReadUnavailable):
        raise
    except Exception as e:                      # the SDK's transport and retry errors
        raise ReadUnavailable(type(e).__name__) from None


def _session_credentials(body: Mapping) -> Dict[str, str]:
    """The temporary credentials of an AssumeRole* answer, or ``AliClientError``."""
    c = (body or {}).get("Credentials") or {}
    out = {"access_key_id": str(c.get("AccessKeyId") or ""),
           "access_key_secret": str(c.get("AccessKeySecret") or ""),
           "security_token": str(c.get("SecurityToken") or "")}
    if not all(out.values()):
        raise AliClientError("STS returned no usable temporary credentials")
    return out


def assume_role(environment: str, region: str, credentials: Mapping[str, str], *,
                role_arn: str, external_id: str, sts=None) -> Dict[str, str]:
    """The scanner role's temporary credentials: ``sts:AssumeRole`` with the ExternalId,
    signed by ``credentials`` (the hub's own identity). Never called without an ExternalId."""
    if not external_id:
        raise AliClientError("the scanner role is never assumed without an ExternalId")
    client = sts or StsClient(_config(endpoint(environment, "sts", region), credentials))
    resp = _call("sts:AssumeRole", lambda: client.assume_role(sts_models.AssumeRoleRequest(
        role_arn=role_arn, role_session_name=SESSION_NAME, external_id=external_id)))
    return _session_credentials(resp.body.to_map())


def oidc_credentials(environment: str, region: str, token: str, *, provider_arn: str,
                     role_arn: str, sts=None) -> Dict[str, str]:
    """The hub's own role, taken with an OIDC token (``AssumeRoleWithOIDC``, the one call
    that is not signed). The scanner role is then assumed from it with ``assume_role``."""
    if not token:
        raise AliClientError("the hub's OIDC token is empty")
    client = sts or StsClient(_config(endpoint(environment, "sts", region), None))
    resp = _call("sts:AssumeRoleWithOIDC", lambda: client.assume_role_with_oidc(
        sts_models.AssumeRoleWithOIDCRequest(
            oidcprovider_arn=provider_arn, oidctoken=token, role_arn=role_arn,
            role_session_name=SESSION_NAME)))
    return _session_credentials(resp.body.to_map())


def caller_account(environment: str, region: str, credentials: Mapping[str, str], *,
                   sts=None) -> str:
    """The account id STS says these credentials act in (GetCallerIdentity)."""
    client = sts or StsClient(_config(endpoint(environment, "sts", region), credentials))
    resp = _call("sts:GetCallerIdentity", lambda: client.get_caller_identity())
    return str(resp.body.to_map().get("AccountId") or "")


class RamSource:
    """``engine/ali_inventory.RamSource`` over the RAM API."""

    def __init__(self, credentials: Mapping[str, str], environment: str, *, client=None):
        self._client = client or RamClient(_config(endpoint(environment, "ram"), credentials))

    def list_users(self) -> List[dict]:
        out: List[dict] = []
        marker: Optional[str] = None
        for _ in range(MAX_PAGES):
            req = ram_models.ListUsersRequest(max_items=PAGE_SIZE, marker=marker)
            body = _call(READS["users"].permission,
                         lambda: self._client.list_users(req)).body.to_map()
            if not isinstance((body.get("Users") or {}).get("User"), list):
                raise ReadUnavailable("the ListUsers answer carries no user list")
            out.extend(body["Users"]["User"])
            if not body.get("IsTruncated"):
                return out
            marker = body.get("Marker")
            if not marker:
                raise ReadUnavailable("ListUsers was truncated and gave no marker")
        raise ReadUnavailable(f"ListUsers did not end within {MAX_PAGES} pages")

    def get_login_profile(self, user_name: str) -> Optional[dict]:
        resp = _call(READS["login_profiles"].permission,
                     lambda: self._client.get_login_profile(
                         ram_models.GetLoginProfileRequest(user_name=user_name)),
                     absent=_NO_LOGIN_PROFILE)
        if resp is None:
            return None
        profile = resp.body.to_map().get("LoginProfile")
        if not isinstance(profile, dict):
            raise ReadUnavailable("the GetLoginProfile answer carries no logon profile")
        return profile

    def get_user_mfa_info(self, user_name: str) -> Optional[dict]:
        resp = _call(READS["mfa_devices"].permission,
                     lambda: self._client.get_user_mfainfo(
                         ram_models.GetUserMFAInfoRequest(user_name=user_name)),
                     absent=_NO_MFA_DEVICE)
        if resp is None:
            return None
        device = resp.body.to_map().get("MFADevice")
        if not isinstance(device, dict) or not device:
            raise ReadUnavailable("the GetUserMFAInfo answer carries no MFA device")
        return device

    def list_access_keys(self, user_name: str) -> List[dict]:
        body = _call(READS["access_keys"].permission,
                     lambda: self._client.list_access_keys(
                         ram_models.ListAccessKeysRequest(user_name=user_name))).body.to_map()
        keys = (body.get("AccessKeys") or {}).get("AccessKey")
        if not isinstance(keys, list):
            raise ReadUnavailable("the ListAccessKeys answer carries no key list")
        return keys
