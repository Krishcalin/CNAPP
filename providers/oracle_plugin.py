"""The Oracle Cloud (OCI) provider plugin, first slice (docs/MULTICLOUD_ROADMAP.md, provider
order step 5): the session a stored OCI connection opens, the probe that proves it works,
and the scan that reads the Identity API and runs the OCI checks.

The SDK is imported only inside ``open_session`` (through ``providers/oracle_client``), so
the hub, the registry and every test that injects a fake source never import it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, List, Mapping, Optional

from engine import oracle_checks, oracle_inventory
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable
from engine.cnapp_provider import ScanRequest

#: The auth methods this slice can open. The others the hub stores (instance principal,
#: cross-tenancy) need a hub running in OCI and are refused with that reason.
SUPPORTED_AUTH = ("api_key",)


@dataclass(frozen=True)
class OracleSession:
    environment: str
    scope_uid: str
    identity: oracle_inventory.IdentitySource


class OracleConnectionError(ValueError):
    """The connection cannot be used as stored."""


def open_session(connection: Mapping[str, Any], secret_reader: Callable[[str], str], *,
                 scope_uid: Optional[str] = None, identity=None) -> OracleSession:
    """A session for a stored OCI connection. The private key is read here, handed to the
    SDK and never kept on the session. ``identity`` replaces the real source (tests)."""
    env = connection.get("environment") or "oc1"
    scope_uid = scope_uid or connection["root_scope_uid"]
    tenancy = oracle_inventory.tenancy_of(connection["root_scope_uid"])
    if identity is None:
        method = connection.get("auth_method") or ""
        if method not in SUPPORTED_AUTH:
            raise OracleConnectionError(
                f"auth method {method!r} is not supported yet: an Oracle Cloud connection "
                f"uses an API key in this release")
        from providers import oracle_client
        ref = connection.get("credential_ref")
        if not ref:
            raise OracleConnectionError("an API-key connection needs a credential_ref")
        cfg = oracle_client.config(tenancy, connection.get("trust_binding") or {},
                                   secret_reader(ref))
        identity = oracle_client.IdentitySource(cfg, env)
    return OracleSession(environment=env, scope_uid=scope_uid, identity=identity)


class OracleProvider:
    name = "oracle"
    #: The engine/cnapp_endpoints roles this plugin calls: the Identity API (directory)
    #: and the regional Networking and Object Storage APIs (inventory). An API key signs
    #: each request, so the auth host is not reached; Search is not read.
    endpoint_roles = ("directory", "inventory")

    def open_session(self, connection, secret_reader, **kwargs) -> OracleSession:
        return open_session(connection, secret_reader, **kwargs)

    def classify_error(self, exc: BaseException) -> str:
        """``unauthorized`` when OCI refused the key or the connection cannot build a
        client; everything else is ``transient``. By class name, so this module imports
        nothing from the SDK."""
        names = {c.__name__ for c in type(exc).__mro__}
        if names & {"ReadDenied", "OracleClientError", "OracleConnectionError",
                    "InvalidConfig", "InvalidPrivateKey"}:
            return "unauthorized"
        return "transient"

    def probe(self, session: OracleSession) -> dict:
        """Can the key make each read a scan makes? Each is tried once, in the home region
        and the root compartment, so a missing grant shows now, named, rather than as gaps
        in the next scan. The detail's wording ("the key cannot <grants>; apply the policy
        in deploy/oracle/README.md") is what the console parses
        (frontend/src/lib/clusterReader.ts), pinned by tests/test_oracle.py."""
        ident = session.identity
        tenancy = oracle_inventory.tenancy_of(session.scope_uid)
        missing: List[str] = []
        failed: List[str] = []
        seen: dict = {}

        def attempt(read: str, call):
            try:
                seen[read] = call()
            except ReadDenied:
                missing.extend(g for g in oracle_inventory.READS[read].grants
                               if g not in missing)
            except (ReadThrottled, ReadUnavailable) as e:
                failed.append(f"{read} ({e})")

        attempt("compartments", lambda: ident.list_compartments(tenancy))
        attempt("users", lambda: ident.list_users(tenancy))
        attempt("regions", lambda: ident.list_region_subscriptions(tenancy))
        attempt("policies", lambda: ident.list_policies(tenancy))
        attempt("dynamic_groups", lambda: ident.list_dynamic_groups(tenancy))
        attempt("groups", lambda: ident.list_groups(tenancy))
        users = [u for u in seen.get("users") or () if u.get("id")]
        if users:
            attempt("api_keys", lambda: ident.list_api_keys(users[0]["id"]))
        regions = seen.get("regions") or []
        home = next((str(r.get("region_name")) for r in regions if r.get("is_home_region")),
                    str(regions[0].get("region_name")) if regions else "")
        not_probed = []
        if home:
            attempt("security_lists", lambda: ident.list_security_lists(home, tenancy))
            attempt("cloud_guard", lambda: ident.get_cloud_guard_configuration(home, tenancy))
            attempt("public_ips_regional", lambda: ident.list_public_ips(home, "REGION", tenancy))
            attempt("availability_domains", lambda: ident.list_availability_domains(home, tenancy))
            ads = [a.get("name") for a in seen.get("availability_domains") or () if a.get("name")]
            if ads:
                attempt("public_ips_ad", lambda: ident.list_public_ips(
                    home, "AVAILABILITY_DOMAIN", tenancy, ads[0]))
            attempt("dns_zones", lambda: ident.list_zones(home, tenancy))
            attempt("instances", lambda: ident.list_instances(home, tenancy))
            attempt("subnets", lambda: ident.list_subnets(home, tenancy))
            attempt("vnic_attachments", lambda: ident.list_vnic_attachments(home, tenancy))
            try:
                ns = ident.get_namespace(home)
                attempt("buckets", lambda: ident.list_buckets(home, ns, tenancy))
            except (ReadDenied, ReadThrottled, ReadUnavailable) as e:
                failed.append(f"the Object Storage namespace ({e})")
            not_probed = ["read buckets", "read dns-records", "read dns-zones", "inspect vnics"]
        compartments = len(seen.get("compartments") or [])
        if missing:
            return {"healthy": False, "compartments": compartments,
                    "detail": f"the key cannot {', '.join(missing)}; apply the policy in "
                              f"deploy/oracle/README.md"}
        if failed:
            return {"healthy": False, "compartments": compartments,
                    "detail": f"these reads failed: {', '.join(failed)}"}
        tail = (f"; {', '.join(not_probed)} need a bucket, zone or VNIC to try and were not probed"
                if not_probed else "")
        return {"healthy": True, "compartments": compartments,
                "detail": f"{compartments} compartment(s) visible; every read probed is "
                          f"allowed{tail}"}

    def scan(self, session: OracleSession, request: ScanRequest) -> oracle_checks.OracleScan:
        snap = oracle_inventory.collect(session.identity, request.scope_uid)
        return oracle_checks.evaluate(snap, environment=session.environment)


PROVIDER = OracleProvider()
