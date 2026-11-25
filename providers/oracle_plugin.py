"""The Oracle Cloud (OCI) provider plugin, first slice (docs/MULTICLOUD_ROADMAP.md, provider
order step 5): the session a stored OCI connection opens, the probe that proves it works,
and the scan that reads the Identity API and runs the OCI checks.

The SDK is imported only inside ``open_session`` (through ``providers/oracle_client``), so
the hub, the registry and every test that injects a fake source never import it.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

from engine import oracle_checks, oracle_inventory
from engine.cnapp_collect import ReadDenied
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
        """The cheapest proof a connection works: the compartments it can list."""
        tenancy = oracle_inventory.tenancy_of(session.scope_uid)
        try:
            rows = session.identity.list_compartments(tenancy)
        except ReadDenied:
            return {"healthy": False, "compartments": 0,
                    "detail": "the key works but may not list compartments. Apply the "
                              "policy in deploy/oracle/README.md in the tenancy"}
        return {"healthy": True, "compartments": len(rows),
                "detail": f"{len(rows)} compartment(s) visible"}

    def scan(self, session: OracleSession, request: ScanRequest) -> oracle_checks.OracleScan:
        snap = oracle_inventory.collect(session.identity, request.scope_uid)
        return oracle_checks.evaluate(snap, environment=session.environment)


PROVIDER = OracleProvider()
