"""Oracle Cloud (OCI) inventory, first slice (docs/MULTICLOUD_ROADMAP.md, provider order
step 5): what one scan reads through the OCI Identity API, and how a refusal is recorded.

Three reads, each declared once in ``READS`` with the permission Oracle's IAM policy
reference gives the operation:

* ``compartments``: ListCompartments over the tenancy's whole subtree (COMPARTMENT_INSPECT,
  granted by ``inspect compartments``);
* ``users``: ListUsers at the tenancy (USER_INSPECT, ``inspect users``);
* ``api_keys``: ListApiKeys for each active user (USER_READ, ``read users``).

OCI Search is not read in this slice. Oracle says what Search returns "depend[s] on the
permissions you have in place for the resource type", so a Search inventory is whole only
under a grant on every type, which the read grammar refuses (``all-resources`` covers data).

THE INVARIANTS, shared with ``engine/gcp_inventory``:

* **Denied is a gap, never an empty list.** A refused read leaves its checks NOT EVALUATED
  with the permission in ``denied``. A list that really is empty says so.
* **One user's failed key read is that user's gap.** A read that failed for every user is a
  gap; one that failed for some says how many in ``partial``.
* **More users than ``MAX_USERS`` makes the key read a gap**, never a partial answer.
* **Freshness is recorded.** ``collected_at`` is stamped, so a key's age is judged against
  the scan, never against today; 0 leaves the age check NOT EVALUATED.

The rows are the SDK's models as ``oci.util.to_dict`` gives them (snake_case keys, RFC 3339
times), so a recorded snapshot replays offline. Pure: no SDK, no I/O.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Protocol

from engine import cnapp_ref
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable

#: More active users than this makes the API-key read a gap.
MAX_USERS = 5000


@dataclass(frozen=True)
class Read:
    name: str
    operation: str
    permission: str                 # an OCI policy grant, engine/aws_checkdef's grammar
    noun: str


READS: Dict[str, Read] = {r.name: r for r in (
    Read("compartments", "ListCompartments", "inspect compartments", "compartments"),
    Read("users", "ListUsers", "inspect users", "IAM users"),
    Read("api_keys", "ListApiKeys", "read users", "API keys"),
)}


class IdentitySource(Protocol):
    """The Identity reads a scan makes. Each returns the whole list or raises
    ``ReadDenied`` (``action`` = the permission), ``ReadThrottled`` or ``ReadUnavailable``;
    never a partial list as if it were whole. ``providers/oracle_client`` has the real one."""

    def list_compartments(self, tenancy: str) -> List[dict]: ...

    def list_users(self, tenancy: str) -> List[dict]: ...

    def list_api_keys(self, user_id: str) -> List[dict]: ...


def tenancy_of(scope_uid: str) -> str:
    """The tenancy OCID a scope is. Users and API keys live at the tenancy, so only a
    tenancy is scanned in this slice; a compartment is refused rather than half-read."""
    ref = cnapp_ref.parse_scope_uid(scope_uid)
    if ref.provider != "oracle":
        raise ValueError(f"{scope_uid} is not an Oracle Cloud scope")
    if ref.kind != "tenancy":
        raise ValueError(f"{scope_uid} is a {ref.kind}: an Oracle Cloud scan runs on the "
                         f"tenancy, which holds the users and API keys")
    return ref.native_id


@dataclass
class Snapshot:
    """Everything one collection saw. JSON-able, so it replays through the checks."""
    scope_uid: str
    tenancy: str = ""
    rows: Dict[str, List[dict]] = field(default_factory=dict)
    #: read name -> why its answer is incomplete. A read here is NOT EVALUATED.
    gaps: Dict[str, str] = field(default_factory=dict)
    #: read name -> the permission that was refused.
    denied: Dict[str, str] = field(default_factory=dict)
    #: read name -> how many of its targets could not be read (the rest were).
    partial: Dict[str, str] = field(default_factory=dict)
    caveats: List[str] = field(default_factory=list)
    calls: int = 0
    collected_at: float = 0.0

    def to_dict(self) -> dict:
        return {"scope_uid": self.scope_uid, "tenancy": self.tenancy, "rows": self.rows,
                "gaps": self.gaps, "denied": self.denied, "partial": self.partial,
                "caveats": self.caveats, "calls": self.calls,
                "collected_at": self.collected_at}

    @classmethod
    def from_dict(cls, d: Mapping) -> "Snapshot":
        return cls(scope_uid=d["scope_uid"], tenancy=d.get("tenancy", ""),
                   rows={k: list(v) for k, v in d.get("rows", {}).items()},
                   gaps=dict(d.get("gaps", {})), denied=dict(d.get("denied", {})),
                   partial=dict(d.get("partial", {})), caveats=list(d.get("caveats", [])),
                   calls=int(d.get("calls", 0)),
                   collected_at=float(d.get("collected_at", 0.0)))


def _outcome(snap: Snapshot, name: str, e: Exception) -> str:
    """The gap text for a read that did not complete, recording a refusal's permission."""
    if isinstance(e, ReadDenied):
        snap.denied[name] = getattr(e, "action", "") or READS[name].permission
        return f"the read was refused ({e})"
    if isinstance(e, ReadThrottled):
        return f"the read was throttled after retries ({e})"
    return f"the read could not be completed ({e})"


def _active(user: Mapping) -> bool:
    return str(user.get("lifecycle_state") or "").upper() == "ACTIVE"


def collect(source: IdentitySource, scope_uid: str, *,
            clock: Callable[[], float] = time.time) -> Snapshot:
    """Every declared read for the tenancy ``scope_uid`` names."""
    tenancy = tenancy_of(scope_uid)
    snap = Snapshot(scope_uid=scope_uid, tenancy=tenancy, collected_at=float(clock()))
    for name, call in (("compartments", source.list_compartments),
                       ("users", source.list_users)):
        try:
            snap.rows[name] = list(call(tenancy))
        except (ReadDenied, ReadThrottled, ReadUnavailable) as e:
            snap.rows[name] = []
            snap.gaps[name] = _outcome(snap, name, e)
        snap.calls += 1
    if "compartments" not in snap.gaps:
        snap.caveats.append(f"covers the tenancy and the {len(snap.rows['compartments'])} "
                            f"compartment(s) under it that this identity can list")
    if "users" in snap.gaps:
        snap.rows["api_keys"] = []
        snap.gaps["api_keys"] = "the users were not listed, so no user's API keys were read"
        return snap
    users = [u for u in snap.rows["users"] if _active(u) and u.get("id")]
    if len(users) > MAX_USERS:
        snap.rows["api_keys"] = []
        snap.gaps["api_keys"] = (f"{len(users)} active users exceed the limit of {MAX_USERS}; "
                                 f"no user's keys were read, rather than some")
        return snap
    rows, failed = [], 0
    for u in users:
        row: Dict[str, object] = {"user_id": u["id"]}
        try:
            row["items"] = list(source.list_api_keys(u["id"]))
        except (ReadDenied, ReadThrottled, ReadUnavailable) as e:
            row["gap"] = _outcome(snap, "api_keys", e)
            failed += 1
        snap.calls += 1
        rows.append(row)
    snap.rows["api_keys"] = rows
    if users and failed == len(users):
        snap.gaps["api_keys"] = f"the API keys of none of the {len(users)} active user(s) could be read"
    elif failed:
        snap.partial["api_keys"] = (f"the API keys of {failed} of {len(users)} active user(s) "
                                    f"could not be read")
    return snap
