"""The Oracle Cloud (OCI) client factory (D15): the only module that builds an ``oci``
client, so the SDK never reaches the engine, the hub or the store.

* **Explicit credentials only.** An API key: the tenancy is the scope's OCID, the trust
  binding names the user, the key's fingerprint and the home region, and the private key is
  read from the connection's ``credential_ref`` here and handed to the SDK, never kept. No
  config file, no environment variable, no instance principal in this slice.
* **The endpoints come from ``engine/cnapp_endpoints``.** The Identity host of the
  connection's realm and home region (``identity.{region}.oci.<domain>``), and, per
  subscribed region, the Networking (``iaas.``) and Object Storage (``objectstorage.``)
  hosts, each with the region checked first. Every one is passed to the SDK explicitly, so
  the SDK resolves no region of its own.
* **Reads only.** ListCompartments, ListUsers, ListApiKeys, ListRegionSubscriptions,
  ListSecurityLists, GetNamespace, ListBuckets and GetBucket, each list paged to the end. A
  refusal is ``ReadDenied``: OCI answers a missing grant with 401, 403, or 404
  ``NotAuthorizedOrNotFound``. 429 is ``ReadThrottled``; anything else ``ReadUnavailable``.
"""
from __future__ import annotations

from typing import Any, Callable, Dict, List, Mapping

import oci

from engine import cnapp_endpoints
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable
from engine.oracle_inventory import FINGERPRINT as _FINGERPRINT
from engine.oracle_inventory import OCID as _OCID
from engine.oracle_inventory import READS
from engine.oracle_inventory import REGION as _REGION


class OracleClientError(ValueError):
    """The connection cannot build a client as stored."""


def endpoint(environment: str, region: str, service: str = "identity") -> str:
    """The endpoint of ``service`` (identity, iaas or objectstorage) for ``region`` in the
    connection's realm."""
    if not _REGION.match(region or ""):
        raise OracleClientError(f"{region!r} is not an OCI region name")
    try:
        env = cnapp_endpoints.get("oracle", environment)
    except KeyError as e:
        raise OracleClientError(str(e)) from None
    hosts = [h for h in env.directory + env.inventory if h.split(".", 1)[0] == service]
    if not hosts:
        raise OracleClientError(f"the {environment} realm registers no {service} host")
    return f"https://{hosts[0].format(region=region)}"


def config(tenancy: str, trust: Mapping[str, Any], private_key: str) -> Dict[str, str]:
    """The SDK config for an API-key connection, checked before any request."""
    user = str(trust.get("user_ocid") or "")
    fingerprint = str(trust.get("fingerprint") or "").lower()
    region = str(trust.get("region") or "")
    if not _OCID.match(tenancy) or not _OCID.match(user):
        raise OracleClientError("the tenancy and the trust binding's user_ocid must be OCIDs")
    if not _FINGERPRINT.match(fingerprint):
        raise OracleClientError("the trust binding's fingerprint is not a key fingerprint")
    if not _REGION.match(region):
        raise OracleClientError(f"the trust binding's region {region!r} is not an OCI region")
    if "PRIVATE KEY" not in (private_key or ""):
        raise OracleClientError("the credential is not a PEM private key")
    cfg = {"tenancy": tenancy, "user": user, "fingerprint": fingerprint, "region": region,
           "key_content": private_key}
    oci.config.validate_config(cfg)
    return cfg


def _call(read: str, fn: Callable[[], Any]) -> List[dict]:
    try:
        data = fn()
    except oci.exceptions.ServiceError as e:
        if e.status in (401, 403) or (e.status == 404 and e.code == "NotAuthorizedOrNotFound"):
            raise ReadDenied(READS[read].permission, f"{e.status} {e.code}") from None
        if e.status == 429:
            raise ReadThrottled(f"{e.status} {e.code}") from None
        raise ReadUnavailable(f"{e.status} {e.code}") from None
    except (oci.exceptions.RequestException, oci.exceptions.ConnectTimeout,
            oci.exceptions.ClientError) as e:
        raise ReadUnavailable(type(e).__name__) from None
    return [oci.util.to_dict(x) for x in data]


class IdentitySource:
    """``engine/oracle_inventory.IdentitySource`` over the OCI Identity API."""

    def __init__(self, cfg: Mapping[str, str], environment: str):
        self._cfg, self._env = dict(cfg), environment
        self._client = oci.identity.IdentityClient(
            dict(cfg), service_endpoint=endpoint(environment, cfg["region"]))
        self._regional: Dict[tuple, Any] = {}

    def _in(self, kind, service: str, region: str):
        """One SDK client per service and region, built on the region's own endpoint."""
        key = (service, region)
        if key not in self._regional:
            self._regional[key] = kind({**self._cfg, "region": region},
                                       service_endpoint=endpoint(self._env, region, service))
        return self._regional[key]

    def list_compartments(self, tenancy: str) -> List[dict]:
        return _call("compartments", lambda: oci.pagination.list_call_get_all_results(
            self._client.list_compartments, tenancy, compartment_id_in_subtree=True,
            access_level="ANY").data)

    def list_users(self, tenancy: str) -> List[dict]:
        return _call("users", lambda: oci.pagination.list_call_get_all_results(
            self._client.list_users, tenancy).data)

    def list_api_keys(self, user_id: str) -> List[dict]:
        return _call("api_keys", lambda: self._client.list_api_keys(user_id).data)

    def list_region_subscriptions(self, tenancy: str) -> List[dict]:
        return _call("regions", lambda: self._client.list_region_subscriptions(tenancy).data)

    def list_security_lists(self, region: str, compartment: str) -> List[dict]:
        net = self._in(oci.core.VirtualNetworkClient, "iaas", region)
        return _call("security_lists", lambda: oci.pagination.list_call_get_all_results(
            net.list_security_lists, compartment).data)

    def get_namespace(self, region: str) -> str:
        store = self._in(oci.object_storage.ObjectStorageClient, "objectstorage", region)
        (ns,) = _call("buckets", lambda: [store.get_namespace().data])
        return str(ns)

    def list_buckets(self, region: str, namespace: str, compartment: str) -> List[dict]:
        store = self._in(oci.object_storage.ObjectStorageClient, "objectstorage", region)
        return _call("buckets", lambda: oci.pagination.list_call_get_all_results(
            store.list_buckets, namespace, compartment).data)

    def get_bucket(self, region: str, namespace: str, name: str) -> dict:
        store = self._in(oci.object_storage.ObjectStorageClient, "objectstorage", region)
        (bucket,) = _call("bucket_details", lambda: [store.get_bucket(namespace, name).data])
        return bucket
