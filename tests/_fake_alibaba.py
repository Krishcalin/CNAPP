"""A fake RAM API for the Alibaba Cloud tests: deterministic, offline, able to refuse,
throttle or fail any read, and to fail one user's read. Rows are in the shape the SDK's
response models give through ``to_map()`` (the API's own field names, UTC times)."""
from __future__ import annotations

from typing import Dict, Iterable, List, Mapping, Optional

from engine.ali_inventory import READS
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable

ACCOUNT = "1234567890123456"
SCOPE = f"ali.account.{ACCOUNT}"
COLLECTED_AT = 1_767_225_600.0    # 2026-01-01T00:00:00Z
ROLE_ARN = f"acs:ram::{ACCOUNT}:role/monitorcloud-scanner"


def user(name: str) -> dict:
    return {"UserName": name, "UserId": f"2073290024939{len(name):02d}{ord(name[0]):03d}",
            "DisplayName": name, "CreateDate": "2025-01-23T12:33:18Z",
            "UpdateDate": "2025-01-23T12:33:18Z"}


def profile(name: str, *, bind_required: Optional[bool] = False) -> dict:
    out = {"UserName": name, "CreateDate": "2025-01-23T12:33:18Z",
           "PasswordResetRequired": False}
    if bind_required is not None:
        out["MFABindRequired"] = bind_required
    return out


def access_key(n: int, created: Optional[str], *, status: Optional[str] = "Active") -> dict:
    out = {"AccessKeyId": f"LTAI5tFAKEKEY{n:04d}"}
    if created is not None:
        out["CreateDate"] = created
    if status is not None:
        out["Status"] = status
    return out


def estate() -> Dict[str, object]:
    return {
        "users": [user("alice"), user("bob"), user("carol"), user("svc-ci"), user("dave")],
        "profiles": {"alice": profile("alice"),                        # console, no MFA: FAIL
                     "bob": profile("bob"),                            # console, VMFA: PASS
                     "carol": profile("carol", bind_required=True)},   # must bind, has not: FAIL
        "mfa": {"bob": {"SerialNumber": f"acs:ram::{ACCOUNT}:mfa/bob", "Type": "VMFA"}},
        "keys": {
            "svc-ci": [access_key(1, "2025-06-01T00:00:00Z"),                       # FAIL (214 d)
                       access_key(2, "2025-12-20T00:00:00Z"),                       # PASS
                       access_key(3, "2024-01-01T00:00:00Z", status="Inactive")],   # not judged
            "bob": [access_key(4, None)],                                           # WARN
            "dave": [access_key(5, "2025-01-01T00:00:00Z", status=None)],           # WARN
        },
    }


class FakeRam:
    """``engine/ali_inventory.RamSource`` over a scripted estate. ``deny``, ``throttle``
    and ``unavailable`` name whole reads; ``fail_for`` maps a read to the users it fails
    for."""

    def __init__(self, data: Optional[dict] = None, *, deny: Iterable[str] = (),
                 throttle: Iterable[str] = (), unavailable: Iterable[str] = (),
                 fail_for: Optional[Mapping[str, Iterable[str]]] = None):
        self.data = data if data is not None else estate()
        self.deny, self.throttle = set(deny), set(throttle)
        self.unavailable = set(unavailable)
        self.fail_for = {k: set(v) for k, v in (fail_for or {}).items()}
        self.calls: List[str] = []

    def _gate(self, read: str, user_name: str = ""):
        self.calls.append(read)
        if read in self.deny:
            raise ReadDenied(READS[read].permission, "scripted")
        if read in self.throttle:
            raise ReadThrottled("scripted")
        if read in self.unavailable or user_name in self.fail_for.get(read, ()):
            raise ReadUnavailable("scripted")

    def list_users(self) -> List[dict]:
        self._gate("users")
        return list(self.data.get("users", []))

    def get_login_profile(self, user_name: str) -> Optional[dict]:
        self._gate("login_profiles", user_name)
        return (self.data.get("profiles") or {}).get(user_name)

    def get_user_mfa_info(self, user_name: str) -> Optional[dict]:
        self._gate("mfa_devices", user_name)
        return (self.data.get("mfa") or {}).get(user_name)

    def list_access_keys(self, user_name: str) -> List[dict]:
        self._gate("access_keys", user_name)
        return list((self.data.get("keys") or {}).get(user_name, []))
