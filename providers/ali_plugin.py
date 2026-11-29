"""The Alibaba Cloud provider plugin, first slice (docs/MULTICLOUD_ROADMAP.md, Phase 4, A0):
the session a stored Alibaba Cloud connection opens, the probe that proves it works, and
the scan that reads RAM and runs the ALI checks. International site only.

HOW A SESSION IS OPENED. Every session is the customer's scanner role, assumed with
``sts:AssumeRole`` and an ExternalId (the confused-deputy guard), and the account STS
reports for it must be the account the connection names before anything is read. What
signs that AssumeRole is the hub's own identity, and the connection's ``auth_method`` says
which:

* ``access_key``: an AccessKey pair of the hub's own RAM user, behind ``credential_ref``.
  A long-lived shared secret, so the hub rates the connection DEGRADED (roadmap §3,
  principle 3). It is the one method a hub can use today.
* ``oidc_role``: the hub's OIDC token is exchanged for the hub's own role
  (``AssumeRoleWithOIDC``), keyless. Built to the SDK's API, but this release's hub has no
  token source for it (whether Alibaba Cloud accepts the hub's AWS-signed token is open,
  roadmap §13), so without an ``assertion`` it is refused with that reason.
* ``ecs_role``: stored, and refused at session time: it needs a hub running on ECS and a
  read of the instance metadata service, neither of which this release has.

The SDK is imported only inside ``open_session`` (through ``providers/ali_client``), so the
hub, the registry and every test that injects a fake source never import it.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, List, Mapping, Optional

from engine import ali_checks, ali_inventory
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable
from engine.cnapp_provider import ScanRequest

#: The auth methods this slice can open, and the ones it stores and refuses, with why.
SUPPORTED_AUTH = ("access_key", "oidc_role")
REFUSED_AUTH = {
    "ecs_role": "it needs a hub running on Alibaba Cloud ECS and a read of the instance "
                "metadata service, which this release does not have",
}
_NO_OIDC_SOURCE = ("this hub has no OIDC token source for Alibaba Cloud yet: whether "
                   "Alibaba Cloud accepts the hub's own signed token is not verified "
                   "(docs/MULTICLOUD_ROADMAP.md §13)")


@dataclass(frozen=True)
class AliSession:
    environment: str
    scope_uid: str
    ram: ali_inventory.RamSource


class AliConnectionError(ValueError):
    """The connection cannot be used as stored."""


def _json_secret(text: str, what: str) -> Mapping:
    try:
        doc = json.loads(text or "")
    except ValueError:
        doc = None
    if not isinstance(doc, dict):
        raise AliConnectionError(f"{what} is not a JSON object")
    return doc


def _hub_credentials(connection: Mapping[str, Any], secret_reader: Callable[[str], str],
                     trust: Mapping, env: str, assertion: Optional[Callable[[], str]]):
    """The hub's own identity for this connection: what signs the scanner role's
    AssumeRole. An AccessKey pair from the secret store, or the hub's role from OIDC."""
    from providers import ali_client
    method = connection.get("auth_method") or ""
    if method == "oidc_role":
        if assertion is None:
            raise AliConnectionError(f"an oidc_role connection cannot be opened: {_NO_OIDC_SOURCE}")
        return ali_client.oidc_credentials(
            env, str(trust["sts_region"]), assertion(),
            provider_arn=str(trust["oidc_provider_arn"]), role_arn=str(trust["hub_role_arn"]))
    ref = connection.get("credential_ref")
    if not ref:
        raise AliConnectionError("an access_key connection needs a credential_ref")
    doc = _json_secret(secret_reader(ref), "the AccessKey secret")
    key = {"access_key_id": str(doc.get("access_key_id") or ""),
           "access_key_secret": str(doc.get("access_key_secret") or "")}
    if not all(key.values()):
        raise AliConnectionError("the AccessKey secret must hold access_key_id and "
                                 "access_key_secret")
    return key


def open_session(connection: Mapping[str, Any], secret_reader: Callable[[str], str], *,
                 scope_uid: Optional[str] = None, ram=None,
                 assertion: Optional[Callable[[], str]] = None) -> AliSession:
    """A session for a stored Alibaba Cloud connection. The secrets are read here, handed
    to the SDK and never kept on the session. ``ram`` replaces the real source (tests);
    ``assertion`` supplies the hub's OIDC token for an ``oidc_role`` connection."""
    env = connection.get("environment") or ali_inventory.INTERNATIONAL
    problem = ali_inventory.environment_problem(env)
    if problem:
        raise AliConnectionError(problem)
    scope_uid = scope_uid or connection["root_scope_uid"]
    account = ali_inventory.account_of(connection["root_scope_uid"])
    if ram is None:
        method = connection.get("auth_method") or ""
        if method in REFUSED_AUTH:
            raise AliConnectionError(f"auth method {method!r} is not supported yet: "
                                     f"{REFUSED_AUTH[method]}")
        if method not in SUPPORTED_AUTH:
            raise AliConnectionError(f"auth method {method!r} is not one an Alibaba Cloud "
                                     f"connection uses")
        trust = connection.get("trust_binding") or {}
        problem = ali_inventory.trust_problem(account, trust, method)
        if problem:
            raise AliConnectionError(problem)
        external_id, problem = ali_inventory.external_id_of(account, _json_secret(
            secret_reader(str(trust["external_id_ref"])), "the ExternalId secret"))
        if problem:
            raise AliConnectionError(problem)
        from providers import ali_client
        region = str(trust["sts_region"])
        hub = _hub_credentials(connection, secret_reader, trust, env, assertion)
        scanner = ali_client.assume_role(env, region, hub, role_arn=str(trust["role_arn"]),
                                         external_id=external_id)
        actual = ali_client.caller_account(env, region, scanner)
        if actual != account:
            raise AliConnectionError(
                f"the assumed role acts in account {actual or '(unknown)'}, not the "
                f"connection's account {account}; refusing to scan")
        ram = ali_client.RamSource(scanner, env)
    return AliSession(environment=env, scope_uid=scope_uid, ram=ram)


class AliProvider:
    name = "alibaba"
    #: The engine/cnapp_endpoints roles this plugin calls: STS (token) for the scanner
    #: role, and RAM (directory). Resource Center (inventory) is not read.
    endpoint_roles = ("token", "directory")
    #: The sites a connection may be stored for and this plugin refuses to open.
    refused_environments = ("china",)

    def open_session(self, connection, secret_reader, **kwargs) -> AliSession:
        return open_session(connection, secret_reader, **kwargs)

    def classify_error(self, exc: BaseException) -> str:
        """``unauthorized`` when Alibaba Cloud refused the credential or the connection
        cannot build a client; everything else is ``transient``. By class name, so this
        module imports nothing from the SDK."""
        names = {c.__name__ for c in type(exc).__mro__}
        if names & {"ReadDenied", "AliClientError", "AliConnectionError"}:
            return "unauthorized"
        return "transient"

    def probe(self, session: AliSession) -> dict:
        """Can the role make each read a scan makes? Each is tried once (the per-user
        reads on the first user listed), so a missing grant shows now, named, rather than
        as gaps in the next scan."""
        ram = session.ram
        missing: List[str] = []
        failed: List[str] = []
        seen: dict = {}

        def attempt(read: str, call):
            try:
                seen[read] = call()
            except ReadDenied:
                grant = ali_inventory.READS[read].permission
                if grant not in missing:
                    missing.append(grant)
            except (ReadThrottled, ReadUnavailable) as e:
                failed.append(f"{read} ({e})")

        attempt("users", ram.list_users)
        users = [str(u["UserName"]) for u in seen.get("users") or () if u.get("UserName")]
        not_probed: List[str] = []
        if users:
            attempt("login_profiles", lambda: ram.get_login_profile(users[0]))
            attempt("mfa_devices", lambda: ram.get_user_mfa_info(users[0]))
            attempt("access_keys", lambda: ram.list_access_keys(users[0]))
        elif "users" in seen:
            not_probed = [ali_inventory.READS[r].permission
                          for r in ("login_profiles", "mfa_devices", "access_keys")]
        count = len(seen.get("users") or [])
        if missing:
            return {"healthy": False, "users": count,
                    "detail": f"the role cannot {', '.join(missing)}; attach the policy in "
                              f"deploy/alibaba/README.md"}
        if failed:
            return {"healthy": False, "users": count,
                    "detail": f"these reads failed: {', '.join(failed)}"}
        tail = (f"; {', '.join(not_probed)} need a RAM user to try and were not probed"
                if not_probed else "")
        return {"healthy": True, "users": count,
                "detail": f"{count} RAM user(s) visible; every read probed is allowed{tail}"}

    def scan(self, session: AliSession, request: ScanRequest) -> ali_checks.AliScan:
        snap = ali_inventory.collect(session.ram, request.scope_uid)
        return ali_checks.evaluate(snap, environment=session.environment)


PROVIDER = AliProvider()
