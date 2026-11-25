"""A fake OCI Identity API for the Oracle Cloud tests: deterministic, offline, able to refuse
or fail any read, and to fail one user's key read. Rows are in the shape
``oci.util.to_dict`` gives the SDK's models (snake_case keys, RFC 3339 times)."""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional

from engine.cnapp_collect import ReadDenied, ReadUnavailable
from engine.oracle_inventory import READS

TENANCY = "ocid1.tenancy.oc1..aaaaaaaatenancy0001"
SCOPE = f"oracle.tenancy.{TENANCY}"
COLLECTED_AT = 1_767_225_600.0    # 2026-01-01T00:00:00Z


def user(name: str, *, console: Optional[bool] = True, mfa: Optional[bool] = False,
         federated: bool = False, state: str = "ACTIVE") -> dict:
    caps = {} if console is None else {"can_use_console_password": console}
    out = {"id": f"ocid1.user.oc1..{name}", "name": name, "compartment_id": TENANCY,
           "lifecycle_state": state, "capabilities": caps,
           "identity_provider_id": "ocid1.saml2idp.oc1..idp" if federated else None}
    if mfa is not None:
        out["is_mfa_activated"] = mfa
    return out


def api_key(user_name: str, created: Optional[str], *, state: str = "ACTIVE",
            n: int = 1) -> dict:
    return {"key_id": f"{TENANCY}/ocid1.user.oc1..{user_name}/aa:bb:{n:02d}",
            "fingerprint": f"aa:bb:{n:02d}", "user_id": f"ocid1.user.oc1..{user_name}",
            "time_created": created, "lifecycle_state": state}


def estate() -> Dict[str, object]:
    return {
        "compartments": [{"id": "ocid1.compartment.oc1..prod", "name": "prod",
                          "compartment_id": TENANCY, "lifecycle_state": "ACTIVE"}],
        "users": [user("alice", console=True, mfa=False),          # FAIL
                  user("bob", console=True, mfa=True),             # PASS
                  user("svc-ci", console=False, mfa=False),        # PASS: no console
                  user("fed", federated=True),                     # INFO: federated
                  user("unknown", console=None),                   # WARN: unstated
                  user("gone", state="INACTIVE")],                 # not judged
        "keys": {
            "ocid1.user.oc1..svc-ci": [api_key("svc-ci", "2025-06-01T00:00:00+00:00", n=1),  # FAIL
                                       api_key("svc-ci", "2025-12-20T00:00:00+00:00", n=2),  # PASS
                                       api_key("svc-ci", "2024-01-01T00:00:00+00:00", n=3,
                                               state="INACTIVE")],                         # skipped
            "ocid1.user.oc1..bob": [api_key("bob", None, n=4)],                             # WARN
        },
    }


class FakeIdentity:
    """``engine/oracle_inventory.IdentitySource`` over a scripted estate."""

    def __init__(self, data: Optional[dict] = None, *, deny: Iterable[str] = (),
                 unavailable: Iterable[str] = (), fail_keys_for: Iterable[str] = ()):
        self.data = data if data is not None else estate()
        self.deny, self.unavailable = set(deny), set(unavailable)
        self.fail_keys_for = set(fail_keys_for)
        self.calls: List[str] = []

    def _gate(self, read: str):
        self.calls.append(read)
        if read in self.deny:
            raise ReadDenied(READS[read].permission, "scripted")
        if read in self.unavailable:
            raise ReadUnavailable("scripted")

    def list_compartments(self, tenancy: str) -> List[dict]:
        self._gate("compartments")
        return list(self.data.get("compartments", []))

    def list_users(self, tenancy: str) -> List[dict]:
        self._gate("users")
        return list(self.data.get("users", []))

    def list_api_keys(self, user_id: str) -> List[dict]:
        self._gate("api_keys")
        if user_id in self.fail_keys_for:
            raise ReadUnavailable("scripted")
        return list((self.data.get("keys") or {}).get(user_id, []))
