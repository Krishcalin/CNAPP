"""Fixture rows for the IAM and organization-policy checks added to engine/gcp_checks_iam
and engine/gcp_checks_org (GCP-IAM-15..36, GCP-ORG-19..52), merged into the estates by
tests/_fake_gcp._extensions().

HARDENED adds the rows the new checks need for a PASS in the hardened estate without
making any existing check fail: a disabled default service account, the LEGAL /
SUSPENSION / TECHNICAL contact (validated), and an enforcing policy for every new
constraint. EXPOSED adds a third project (acme-sandbox) whose IAM policy carries one of
each defect, the service accounts and keys that make the joins fail, an API key bound to
a service account, a consumer-domain and an invalid contact, a resource-level
setIamPolicy custom role, and a loosening policy for every new constraint on acme-dev.
"""
from __future__ import annotations

import os
import sys
from typing import Dict, List, Optional, Sequence

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
from engine import gcp_checks_org as O                                   # noqa: E402
from engine.gcp_inventory import PROJECT_TYPE                            # noqa: E402

SANDBOX = "222222222222"
SANDBOX_ID = "acme-sandbox"
SANDBOX_DEFAULT_SA = f"{SANDBOX}-compute@developer.gserviceaccount.com"
SANDBOX_ADMIN_SA = f"deploy-admin@{SANDBOX_ID}.iam.gserviceaccount.com"
#: its unique id: Cloud Asset Inventory names a ServiceAccountKey by THIS, never the email (R-11)
SANDBOX_ADMIN_UID = "104857600000000000001"
SANDBOX_DISABLED_SA = f"old-batch@{SANDBOX_ID}.iam.gserviceaccount.com"
SANDBOX_ORPHAN_SA = f"orphan@{SANDBOX_ID}.iam.gserviceaccount.com"
CROSS_PROJECT_SA = "deploy@acme-prod.iam.gserviceaccount.com"
EXPIRED = 'request.time < timestamp("2025-06-01T00:00:00Z")'
FUTURE = 'request.time < timestamp("2031-01-01T00:00:00Z")'

#: The check ids this module exists for.
NEW_IAM_IDS = tuple(f"GCP-IAM-{n}" for n in range(15, 37))
NEW_ORG_IDS = tuple(cid for cid in O.CONSTRAINTS if int(cid.rsplit("-", 1)[1]) >= 19)


# ── builders the core fake does not have ─────────────────────────────────────
def contact(email: str, *categories: str, validation: Optional[str] = None,
            project: str = F.PROJECT) -> dict:
    """An essential contact, optionally carrying CAI's ``validationState``."""
    a = F.essential_contact(email, *categories)
    if validation:
        a["resource"]["data"]["validationState"] = validation
    return a if project == F.PROJECT else F.in_project(a, project)


def org_contact(email: str, *categories: str) -> dict:
    """A contact set on the organization (inherited by every project)."""
    return F.asset("essentialcontacts.googleapis.com/Contact",
                   f"//essentialcontacts.googleapis.com/organizations/{F.ORG}/contacts/{F._stable_hash(email) % 10**6}",
                   {"email": email, "notificationCategorySubscriptions": list(categories) or ["ALL"],
                    "languageTag": "en"}, project="", location="global")


def api_key_bound(key_id: str, service_account: str, *, restrictions: Optional[dict] = None,
                  create_time: str = "2025-12-01T00:00:00Z") -> dict:
    """An API key bound to a service account (API Keys v2 ``serviceAccountEmail``)."""
    a = F.api_key(key_id, restrictions=restrictions, create_time=create_time)
    a["resource"]["data"]["serviceAccountEmail"] = service_account
    return a


def iam_asset(*bindings, number: str = F.PROJECT, audit: Optional[list] = None,
              node: str = "project") -> dict:
    """A hierarchy IAM policy whose bindings may carry a condition:
    ``iam_asset(("roles/x", ["group:a"], 'request.time < timestamp("...")'), ...)``."""
    pol: Dict = {"etag": "x", "bindings": []}
    for role, members, *cond in bindings:
        b: Dict = {"role": role, "members": list(members)}
        if cond and cond[0]:
            b["condition"] = {"title": "scoped", "expression": cond[0]}
        pol["bindings"].append(b)
    if audit is not None:
        pol["auditConfigs"] = audit
    if node == "org":
        return F.asset("cloudresourcemanager.googleapis.com/Organization",
                       f"//cloudresourcemanager.googleapis.com/organizations/{F.ORG}", iam=pol, project="")
    if node == "folder":
        return F.asset("cloudresourcemanager.googleapis.com/Folder",
                       "//cloudresourcemanager.googleapis.com/folders/555000555", iam=pol, project="",
                       ancestors=["folders/555000555", f"organizations/{F.ORG}"])
    return F.asset(PROJECT_TYPE, f"//cloudresourcemanager.googleapis.com/projects/{number}",
                   iam=pol, project=number)


def policy_asset(constraint: str, *, enforced: Optional[bool] = None, all_values: Optional[str] = None,
                 allowed: Sequence[str] = (), denied: Sequence[str] = (), node: str = "project",
                 project: str = F.PROJECT) -> dict:
    """One policy set on a project (any number) or on the organization, with the
    ``deniedValues`` the core builder lacks."""
    pol: Dict = {"constraint": f"constraints/{constraint}"}
    if enforced is not None:
        pol["booleanPolicy"] = {"enforced": enforced}
    else:
        lp: Dict = {}
        if all_values:
            lp["allValues"] = all_values
        if allowed:
            lp["allowedValues"] = list(allowed)
        if denied:
            lp["deniedValues"] = list(denied)
        pol["listPolicy"] = lp
    if node == "org":
        return F.asset("cloudresourcemanager.googleapis.com/Organization",
                       f"//cloudresourcemanager.googleapis.com/organizations/{F.ORG}",
                       org_policy=[pol], project="")
    return F.asset(PROJECT_TYPE, f"//cloudresourcemanager.googleapis.com/projects/{project}",
                   org_policy=[pol], project=project)


#: kind -> (kwargs that ENFORCE, kwargs that LOOSEN), for building both estates from
#: the catalogue so a constraint added to CONSTRAINTS gets its rows automatically.
_POLICY_SHAPES = {
    "boolean": (dict(enforced=True), dict(enforced=False)),
    "boolean_off": (dict(enforced=False), dict(enforced=True)),
    "deny_all": (dict(all_values="DENY"), dict(all_values="ALLOW")),
    "allow_list": (dict(allowed=["C0123abc"]), dict(all_values="ALLOW")),
    "list": (dict(allowed=[f"under:organizations/{F.ORG}"]), dict(all_values="ALLOW")),
    "loosen": (dict(all_values="DENY"), dict(allowed=["projects/acme-dev/x"])),
    "values": (dict(allowed=["DISABLE_KEY"]), dict(allowed=["WAIT_FOR_ABUSE"])),
}


def enforcing(cid: str, *, project: str = F.PROJECT, node: str = "project") -> dict:
    constraint, kind, _what = O.CONSTRAINTS[cid]
    return policy_asset(constraint, project=project, node=node, **_POLICY_SHAPES[kind][0])


def loosening(cid: str, *, project: str = F.PROJECT, node: str = "project") -> dict:
    constraint, kind, _what = O.CONSTRAINTS[cid]
    return policy_asset(constraint, project=project, node=node, **_POLICY_SHAPES[kind][1])


# ── the estates ───────────────────────────────────────────────────────────────
def _hardened() -> Dict[str, List[dict]]:
    return {
        "service_accounts": [F.service_account(F.DEFAULT_SA, disabled=True)],
        "essential_contacts": [contact("cloud-ops@acme.com", "LEGAL", "SUSPENSION", "TECHNICAL",
                                       validation="VALID")],
        "org_policies": [enforcing(cid) for cid in NEW_ORG_IDS],
    }


def _exposed() -> Dict[str, List[dict]]:
    sandbox_iam = iam_asset(
        ("roles/owner", ["user:a@acme.com", "user:b@acme.com", "group:sandbox-admins@acme.com",
                         "user:d@acme.com"]),
        ("roles/editor", ["group:sandbox-devs@acme.com", f"serviceAccount:{SANDBOX_ADMIN_SA}"]),
        ("roles/viewer", ["domain:acme.com", "deleted:user:gone@acme.com?uid=1234567890",
                          f"serviceAccount:{SANDBOX_DISABLED_SA}", f"serviceAccount:{CROSS_PROJECT_SA}"]),
        ("roles/iam.securityAdmin", ["group:sandbox-sec@acme.com"]),
        ("roles/iam.serviceAccountKeyAdmin", ["group:sandbox-ops@acme.com"]),
        ("roles/storage.admin", ["group:sandbox-temp@acme.com"], EXPIRED),
        number=SANDBOX, audit=F.full_audit())
    return {
        "projects": [F.project(SANDBOX, SANDBOX_ID)],
        "resource_manager_iam": [sandbox_iam],
        "service_accounts": [
            F.in_project(F.service_account(SANDBOX_ADMIN_SA, unique_id=SANDBOX_ADMIN_UID), SANDBOX),
            F.in_project(F.service_account(SANDBOX_DISABLED_SA, disabled=True), SANDBOX),
            F.in_project(F.service_account(SANDBOX_ORPHAN_SA), SANDBOX),
            F.in_project(F.service_account(SANDBOX_DEFAULT_SA), SANDBOX),
        ],
        # Named as Cloud Asset Inventory names them: by the account's unique id (R-11).
        "service_account_keys": [
            F.in_project(F.sa_key(SANDBOX_ADMIN_SA, "k1", unique_id=SANDBOX_ADMIN_UID), SANDBOX),
            F.in_project(F.sa_key(SANDBOX_ADMIN_SA, "k2", unique_id=SANDBOX_ADMIN_UID), SANDBOX),
        ],
        "service_account_iam": [F.service_account_iam("legacy@acme-prod.iam.gserviceaccount.com",
                                                      ("roles/editor", "group:legacy-ops@acme.com"))],
        "api_keys": [
            api_key_bound("k-sa", "app-sa@acme-prod.iam.gserviceaccount.com"),
            F.api_key("k-allapis", restrictions={"apiTargets": [{"service": "cloudapis.googleapis.com"}],
                                                 "serverKeyRestrictions": {"allowedIps": ["203.0.113.4"]}}),
        ],
        "essential_contacts": [contact("someone@gmail.com", "SECURITY"),
                               contact("bounced@acme.com", "TECHNICAL", validation="INVALID")],
        "custom_roles": [F.custom_role("bucketGranter", "storage.buckets.setIamPolicy",
                                       "storage.buckets.get")],
        "org_policies": [loosening(cid, project=F.DEV) for cid in NEW_ORG_IDS],
    }


def _lazy(builder):
    """family -> a callable that builds fresh rows, as ``_fake_gcp._merge`` expects, so
    no estate shares a row dict with another."""
    return {fam: (lambda f=fam: builder()[f]) for fam in builder()}


HARDENED = _lazy(_hardened)
EXPOSED = _lazy(_exposed)
