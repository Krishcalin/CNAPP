"""Alibaba Cloud inventory, first slice (docs/MULTICLOUD_ROADMAP.md, Phase 4, A0): what one
scan reads through the RAM API (version 2015-05-01), and how a refusal is recorded.
International site only.

Four reads, each declared once in ``READS`` with the RAM action Alibaba's own API metadata
names for the operation (the ``ramActions`` of each operation's ``api.json`` on
api.alibabacloud.com, read on 2026-11-29):

* ``users``: ListUsers, paged to the end (``ram:ListUsers``);
* ``login_profiles``: GetLoginProfile for each user (``ram:GetLoginProfile``). RAM answers
  ``EntityNotExist.User.LoginProfile`` for a user with no console logon, which the source
  returns as ``None``: a stated absence, not a failure;
* ``mfa_devices``: GetUserMFAInfo for each user who has a logon profile
  (``ram:GetUserMFAInfo``). ``EntityNotExist.User.MFADevice`` ("The user has not bound any
  MFA device") is likewise ``None``;
* ``access_keys``: ListAccessKeys for each user (``ram:ListAccessKeys``).

THE INVARIANTS, shared with ``engine/oracle_inventory``:

* **Denied is a gap, never an empty list.** A refused read leaves its checks NOT EVALUATED
  with the RAM action in ``denied``. A list that really is empty says so.
* **One user's failed read is that user's gap.** A read that failed for every user is a
  gap; one that failed for some says how many in ``partial``.
* **More users than ``MAX_USERS`` makes the per-user reads a gap**, never a partial answer.
* **Freshness is recorded.** ``collected_at`` is stamped, so a key's age is judged against
  the scan, never against today; 0 leaves the age check NOT EVALUATED.
* **Only an account is scanned.** A Resource Directory or a folder is refused: the fan-out
  over member accounts is not built, and a directory is not one account's users.

The rows are the SDK's response models as their ``to_map()`` gives them (the API's own
field names: ``UserName``, ``CreateDate``, ``Status``), so a recorded snapshot replays
offline. Pure: no SDK, no I/O.
"""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Protocol, Tuple

from engine import cnapp_ref
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable

#: More RAM users than this makes the per-user reads a gap. A scan makes up to three calls
#: per user on one STS session, which lasts an hour unless the role allows longer.
MAX_USERS = 2000

#: The only site this release opens. The China site is a separate account system and its
#: support is deferred (roadmap decisions #10 and #11).
INTERNATIONAL = "international"

ACCOUNT_ID = re.compile(r"^[0-9]{1,32}$")
#: An Alibaba Cloud region id as STS's endpoint list writes them (``ap-southeast-1``,
#: ``cn-hongkong``, ``eu-central-1``).
REGION = re.compile(r"^[a-z]{2,3}(-[a-z0-9]+){1,3}$")
#: The STS region ids that are not in mainland China although they start with ``cn-``
#: (STS's endpoint list names it "China (Hong Kong)").
_NOT_MAINLAND = ("cn-hongkong",)
#: The ARN forms STS documents (``acs:ram::<account_id>:role/<role_name>``). The name is
#: checked only for shape: RAM's own naming rule is not restated here.
_ROLE_ARN = re.compile(r"^acs:ram::([0-9]{1,32}):role/([^\s/:*?]{1,128})$")
_OIDC_PROVIDER_ARN = re.compile(r"^acs:ram::([0-9]{1,32}):oidc-provider/[^\s/:*?]{1,128}$")
#: STS's own rule for ExternalId: 2 to 1,224 characters of ``[\w+=,.@:/-]``.
EXTERNAL_ID = re.compile(r"^[\w+=,.@:/\-]{2,1224}$")
#: The role name the roadmap's onboarding refuses (Phase 4): the scanner assumes its own
#: read-only role, never Resource Directory's account-access role.
REFUSED_ROLES = ("resourcedirectoryaccountaccessrole",)


@dataclass(frozen=True)
class Read:
    name: str
    operation: str
    permission: str                 # a RAM action, engine/aws_checkdef's Alibaba grammar
    noun: str


READS: Dict[str, Read] = {r.name: r for r in (
    Read("users", "ListUsers", "ram:ListUsers", "RAM users"),
    Read("login_profiles", "GetLoginProfile", "ram:GetLoginProfile", "console logon profiles"),
    Read("mfa_devices", "GetUserMFAInfo", "ram:GetUserMFAInfo", "MFA devices"),
    Read("access_keys", "ListAccessKeys", "ram:ListAccessKeys", "AccessKey pairs"),
)}


class RamSource(Protocol):
    """The RAM reads a scan makes. Each returns the whole answer or raises ``ReadDenied``
    (``action`` = the RAM action), ``ReadThrottled`` or ``ReadUnavailable``; never a partial
    list as if it were whole. ``None`` from the two per-user gets means RAM said the user
    has none. ``providers/ali_client`` has the real one."""

    def list_users(self) -> List[dict]: ...

    def get_login_profile(self, user_name: str) -> Optional[dict]: ...

    def get_user_mfa_info(self, user_name: str) -> Optional[dict]: ...

    def list_access_keys(self, user_name: str) -> List[dict]: ...


def account_of(scope_uid: str) -> str:
    """The account id a scope is. RAM users live in one account, so only an account is
    scanned in this slice; a Resource Directory or folder is refused, not half-read."""
    ref = cnapp_ref.parse_scope_uid(scope_uid)
    if ref.provider != "alibaba":
        raise ValueError(f"{scope_uid} is not an Alibaba Cloud scope")
    if ref.kind != "account":
        raise ValueError(f"{scope_uid} is a {ref.kind}: an Alibaba Cloud scan runs on one "
                         f"account, which holds the RAM users; the Resource Directory "
                         f"fan-out is not built yet")
    if not ACCOUNT_ID.match(ref.native_id):
        raise ValueError(f"{scope_uid}: an Alibaba Cloud account id is digits only")
    return ref.native_id


def environment_problem(environment: str) -> str:
    """Why this site is not opened, or '' for the international site."""
    if environment == INTERNATIONAL:
        return ""
    if environment == "china":
        return ("the Alibaba Cloud China site is not supported in this release: it is a "
                "separate account system and legal entity, and the China edition is "
                "deferred (docs/MULTICLOUD_ROADMAP.md, decisions #10 and #11)")
    return f"{environment!r} is not an Alibaba Cloud site this release opens"


def region_problem(region: str) -> str:
    """Why STS is not called in this region, or ''. A mainland China region is refused:
    the residency guard the roadmap requires before anything is read there is not built."""
    if not REGION.match(region or ""):
        return f"{region!r} is not an Alibaba Cloud region id"
    if region.startswith("cn-") and region not in _NOT_MAINLAND:
        return (f"{region} is a mainland China region: no mainland endpoint is called in "
                f"this release (the residency guard of docs/MULTICLOUD_ROADMAP.md §6.4 is "
                f"not built, and the China edition is deferred)")
    return ""


def role_problem(account: str, role_arn: str) -> str:
    """Why this is not the scanner role of ``account``, or ''."""
    m = _ROLE_ARN.match(role_arn or "")
    if not m:
        return "role_arn must be a RAM role ARN: acs:ram::<account id>:role/<role name>"
    if m.group(1) != account:
        return (f"role_arn names account {m.group(1)}, not the connection's account "
                f"{account}: the role assumed must live in the account scanned")
    if m.group(2).lower() in REFUSED_ROLES:
        return (f"{m.group(2)} is refused (docs/MULTICLOUD_ROADMAP.md, Phase 4 onboarding): "
                f"connect the dedicated read-only scanner role instead")
    return ""


def trust_problem(account: str, trust: Mapping, method: str) -> str:
    """Why a connection's trust binding cannot open a session, or ''. One definition for
    the plugin and, later, the hub's onboarding route."""
    problem = role_problem(account, str(trust.get("role_arn") or ""))
    if problem:
        return problem
    problem = region_problem(str(trust.get("sts_region") or ""))
    if problem:
        return f"sts_region: {problem}"
    if "external_id" in trust:
        return ("the ExternalId is never stored in the trust binding: name the secret that "
                "holds it in external_id_ref")
    if not str(trust.get("external_id_ref") or ""):
        return ("external_id_ref is required: the scanner role is assumed with an "
                "ExternalId, the confused-deputy guard, read from a secret reference")
    if method == "oidc_role":
        hub_role = _ROLE_ARN.match(str(trust.get("hub_role_arn") or ""))
        idp = _OIDC_PROVIDER_ARN.match(str(trust.get("oidc_provider_arn") or ""))
        if not hub_role or not idp:
            return ("an oidc_role connection names hub_role_arn (acs:ram::<hub account>:"
                    "role/<name>) and oidc_provider_arn (acs:ram::<hub account>:"
                    "oidc-provider/<name>)")
        if hub_role.group(1) != idp.group(1):
            return "hub_role_arn and oidc_provider_arn must be in the same account"
        if hub_role.group(2).lower() in REFUSED_ROLES:
            return f"{hub_role.group(2)} is refused as the hub's own role too"
    return ""


def external_id_of(account: str, document: Mapping) -> Tuple[str, str]:
    """``(external_id, problem)`` from the secret behind ``external_id_ref``. The secret is
    a JSON object naming the account it was minted for, so a reference to any other secret
    (another connection's, or a key) is refused before anything is sent to STS."""
    if not isinstance(document, Mapping):
        return "", "the ExternalId secret must be a JSON object with account_id and external_id"
    if str(document.get("account_id") or "") != account:
        return "", (f"the ExternalId secret was not minted for account {account}; "
                    f"refusing to present it")
    value = str(document.get("external_id") or "")
    if not EXTERNAL_ID.match(value):
        return "", "the ExternalId is not 2 to 1,224 characters of letters, digits and _+=,.@:/-"
    return value, ""


def user_arn(account: str, user_name: str) -> str:
    """A RAM user's ARN, in the form RAM's own authorization metadata writes it."""
    return f"acs:ram::{account}:user/{user_name}"


@dataclass
class Snapshot:
    """Everything one collection saw. JSON-able, so it replays through the checks."""
    scope_uid: str
    account: str = ""
    rows: Dict[str, List[dict]] = field(default_factory=dict)
    #: read name -> why its answer is incomplete. A read here is NOT EVALUATED.
    gaps: Dict[str, str] = field(default_factory=dict)
    #: read name -> the RAM action that was refused.
    denied: Dict[str, str] = field(default_factory=dict)
    #: read name -> how many of its targets could not be read (the rest were).
    partial: Dict[str, str] = field(default_factory=dict)
    caveats: List[str] = field(default_factory=list)
    calls: int = 0
    collected_at: float = 0.0

    def to_dict(self) -> dict:
        return {"scope_uid": self.scope_uid, "account": self.account, "rows": self.rows,
                "gaps": self.gaps, "denied": self.denied, "partial": self.partial,
                "caveats": self.caveats, "calls": self.calls,
                "collected_at": self.collected_at}

    @classmethod
    def from_dict(cls, d: Mapping) -> "Snapshot":
        return cls(scope_uid=d["scope_uid"], account=d.get("account", ""),
                   rows={k: list(v) for k, v in d.get("rows", {}).items()},
                   gaps=dict(d.get("gaps", {})), denied=dict(d.get("denied", {})),
                   partial=dict(d.get("partial", {})), caveats=list(d.get("caveats", [])),
                   calls=int(d.get("calls", 0)),
                   collected_at=float(d.get("collected_at", 0.0)))


def _outcome(snap: Snapshot, name: str, e: Exception) -> str:
    """The gap text for a read that did not complete, recording a refusal's RAM action."""
    if isinstance(e, ReadDenied):
        snap.denied[name] = getattr(e, "action", "") or READS[name].permission
        return f"the read was refused ({e})"
    if isinstance(e, ReadThrottled):
        return f"the read was throttled ({e})"
    return f"the read could not be completed ({e})"


def _per_user(snap: Snapshot, name: str, users: List[str], key: str,
              call: Callable[[str], object]) -> None:
    """One row per user for the read ``name``: ``{user_name, <key>: answer}``, or
    ``{user_name, gap}`` for a user whose read failed. All failed is a gap; some, partial."""
    rows, failed = [], 0
    for user_name in users:
        row: Dict[str, object] = {"user_name": user_name}
        try:
            row[key] = call(user_name)
        except (ReadDenied, ReadThrottled, ReadUnavailable) as e:
            row["gap"] = _outcome(snap, name, e)
            failed += 1
        snap.calls += 1
        rows.append(row)
    snap.rows[name] = rows
    noun = READS[name].noun
    if users and failed == len(users):
        snap.gaps[name] = f"the {noun} of none of the {len(users)} user(s) asked could be read"
    elif failed:
        snap.partial[name] = f"the {noun} of {failed} of {len(users)} user(s) could not be read"


def collect(source: RamSource, scope_uid: str, *,
            clock: Callable[[], float] = time.time) -> Snapshot:
    """Every declared read for the account ``scope_uid`` names."""
    account = account_of(scope_uid)
    snap = Snapshot(scope_uid=scope_uid, account=account, collected_at=float(clock()))
    snap.caveats.append(
        "covers the account's RAM users only: the account's own root identity, its RAM "
        "roles, policies and every regional resource are not read in this release")
    per_user = ("login_profiles", "mfa_devices", "access_keys")
    try:
        snap.rows["users"] = list(source.list_users())
    except (ReadDenied, ReadThrottled, ReadUnavailable) as e:
        snap.rows["users"] = []
        snap.gaps["users"] = _outcome(snap, "users", e)
    snap.calls += 1
    if "users" in snap.gaps:
        for name in per_user:
            snap.rows[name] = []
            snap.gaps[name] = f"the users were not listed, so no user's {READS[name].noun} were read"
        return snap
    unnamed = [u for u in snap.rows["users"] if not u.get("UserName")]
    names = [str(u["UserName"]) for u in snap.rows["users"] if u.get("UserName")]
    if unnamed:
        snap.partial["users"] = (f"{len(unnamed)} of {len(snap.rows['users'])} listed user(s) "
                                 f"carry no UserName and could not be read further")
    if len(names) > MAX_USERS:
        for name in per_user:
            snap.rows[name] = []
            snap.gaps[name] = (f"{len(names)} users exceed the limit of {MAX_USERS}; no "
                               f"user's {READS[name].noun} were read, rather than some")
        return snap
    _per_user(snap, "login_profiles", names, "profile", source.get_login_profile)
    _per_user(snap, "access_keys", names, "items",
              lambda n: list(source.list_access_keys(n)))
    if "login_profiles" in snap.gaps:
        snap.rows["mfa_devices"] = []
        snap.gaps["mfa_devices"] = ("no user's logon profile was read, so which users sign in "
                                    "to the console is unknown and no MFA device was read")
        return snap
    with_console = [str(r["user_name"]) for r in snap.rows["login_profiles"]
                    if r.get("profile") is not None]
    _per_user(snap, "mfa_devices", with_console, "device", source.get_user_mfa_info)
    return snap
