"""Fixture rows and scripted reads for the governance slice (engine/gcp_reads,
engine/gcp_checks_governance): VPC Service Controls perimeters as inventory rows, and the
declared API reads (the effective organization policy, Access Approval settings, the
Workspace directory) answered by ``FakeReads``.

``HARDENED``: one enforced perimeter around the production project restricting BigQuery
and Secret Manager (not storage, so the base estate's public-bucket findings stand), an
access policy, and reads that answer "enforced", "enrolled", "every user on 2-step".
``EXPOSED``: a dry-run-only perimeter around the other project, a classified dataset inside
the production perimeter (the PASS of GCP-VPCSC-01), reads that answer "not enrolled" for
the other project, a user without 2-step verification, and a super administrator who also
holds owner on the organization (the base estate binds user:someone@gmail.com).
"""
from __future__ import annotations

import copy
import os
import sys
from typing import Dict, Iterable, List, Mapping, Optional

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _fake_gcp as F                                                    # noqa: E402
from engine import gcp_reads                                             # noqa: E402
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable   # noqa: E402

POLICY = "accessPolicies/123456"
PROD_PERIMETER = f"{POLICY}/servicePerimeters/prod"
DEV_PERIMETER = f"{POLICY}/servicePerimeters/dev-dry-run"
CUSTOMER = "C01abcdef"
CLASSIFIED = {"data_classification": "confidential"}


# ── inventory rows ───────────────────────────────────────────────────────────────────
def access_policy() -> dict:
    return F.asset("accesscontextmanager.googleapis.com/AccessPolicy",
                   f"//accesscontextmanager.googleapis.com/{POLICY}",
                   {"name": POLICY, "parent": f"organizations/{F.ORG}", "title": "acme", "etag": "e1"},
                   project="", location="global")


def ingress_rule(*, identity="ANY_IDENTITY", level="*", service="*", method="*", resources=("*",),
                 title="open-ingress") -> dict:
    """One ingress policy (accesscontextmanager v1 IngressPolicy)."""
    op = {"serviceName": service}
    if service != "*":
        op["methodSelectors"] = [{"method": method}]
    return {"title": title, "ingressFrom": {"identityType": identity, "sources": [{"accessLevel": level}]},
            "ingressTo": {"operations": [op], "resources": list(resources)}}


def perimeter(name: str, projects: Iterable[str], services: Iterable[str], *, enforced: bool = True,
              ingress: Iterable[dict] = (), bridge: bool = False) -> dict:
    cfg = {"resources": [f"projects/{p}" for p in projects], "restrictedServices": list(services),
           "vpcAccessibleServices": {"enableRestriction": True, "allowedServices": ["RESTRICTED-SERVICES"]}}
    if ingress:
        cfg["ingressPolicies"] = list(ingress)
    if bridge:
        # a bridge holds projects only: no restricted services, no ingress rules
        cfg = {"resources": [f"projects/{p}" for p in projects]}
    data = {"name": name, "title": name.rsplit("/", 1)[-1],
            "perimeterType": "PERIMETER_TYPE_BRIDGE" if bridge else "PERIMETER_TYPE_REGULAR",
            "etag": "e2"}
    if enforced:
        data["status"] = cfg
    else:
        data["spec"] = cfg
        data["useExplicitDryRunSpec"] = True
    return F.asset("accesscontextmanager.googleapis.com/ServicePerimeter",
                   f"//accesscontextmanager.googleapis.com/{name}", data, project="", location="global")


def classified_dataset(name: str) -> dict:
    a = F.bq_dataset(name)
    a["resource"]["data"]["labels"] = dict(CLASSIFIED)
    return a


# ── read answers ─────────────────────────────────────────────────────────────────────
def effective_policy(constraint: str, *, enforce: Optional[bool] = None, allow_all: bool = False,
                     deny_all: bool = False, allowed: Iterable[str] = (), condition: str = "",
                     project: str = F.PROJECT) -> dict:
    rule: Dict[str, object] = {}
    if enforce is not None:
        rule["enforce"] = enforce
    if allow_all:
        rule["allowAll"] = True
    if deny_all:
        rule["denyAll"] = True
    if allowed:
        rule["values"] = {"allowedValues": list(allowed)}
    if condition:
        rule["condition"] = {"expression": condition}
    return {"name": f"projects/{project}/policies/{constraint}", "etag": "e3",
            "spec": {"etag": "e4", "rules": [rule] if rule else [], "updateTime": "2026-01-01T00:00:00Z"}}


def approval_settings(project: str, *, enrolled: bool = True, inherited: bool = False) -> dict:
    s = {"name": f"projects/{project}/accessApprovalSettings",
         "notificationEmails": ["security@acme.com"] if enrolled or inherited else [],
         "enrolledServices": [{"cloudProduct": "all", "enrollmentLevel": "BLOCK_ALL"}] if enrolled else [],
         "enrolledAncestor": inherited, "ancestorsEnrolledServices": []}
    return s


def user(email: str, *, two_step: bool = True, enforced: bool = True, admin: bool = False,
         suspended: bool = False, archived: bool = False, ou: str = "/") -> dict:
    return {"kind": "admin#directory#user", "id": str(F._stable_hash(email) % 10**15), "primaryEmail": email,
            "name": {"fullName": email.split("@")[0]}, "isAdmin": admin, "isDelegatedAdmin": False,
            "isEnrolledIn2Sv": two_step, "isEnforcedIn2Sv": enforced and two_step,
            "suspended": suspended, "archived": archived, "customerId": CUSTOMER,
            "lastLoginTime": "2026-01-01T00:00:00Z", "orgUnitPath": ou}


# ── a Dialogflow CX agent's intents, entity types, flows and pages (dialogflow v3) ──────
SYS = "projects/-/locations/-/agents/-/entityTypes/"
START_FLOW = "00000000-0000-0000-0000-000000000000"


def cx_path(agent: str, project: str = F.PROJECT) -> str:
    return f"projects/{project}/locations/global/agents/{agent}"


def cx_intent(agent: str, name: str, params) -> dict:
    """An Intent as INTENT_VIEW_PARTIAL lists it; ``params`` is (id, entity type, redact).
    A false redact is omitted, as proto3 JSON writes it."""
    return {"name": f"{cx_path(agent)}/intents/{name}", "displayName": name, "priority": 500000,
            "parameters": [{"id": i, "entityType": et, **({"redact": True} if red else {})}
                           for i, et, red in params]}


def cx_entity_type(agent: str, name: str, *, redact: bool) -> dict:
    return {"name": f"{cx_path(agent)}/entityTypes/{name}", "displayName": name,
            "kind": "KIND_MAP", "entities": [{"value": "x", "synonyms": ["x"]}],
            **({"redact": True} if redact else {})}


def cx_flow(agent: str, fid: str = START_FLOW) -> dict:
    return {"name": f"{cx_path(agent)}/flows/{fid}", "displayName": "Default Start Flow"}


def cx_page(agent: str, name: str, params, fid: str = START_FLOW) -> dict:
    """A Page whose form holds ``params``: (display name, entity type, redact). The entry
    fulfillment text is the kind of field the read does not keep."""
    return {"name": f"{cx_path(agent)}/flows/{fid}/pages/{name}", "displayName": name,
            "entryFulfillment": {"messages": [{"text": {"text": ["Your address, please"]}}]},
            "form": {"parameters": [{"displayName": d, "entityType": et, "required": True,
                                     **({"redact": True} if red else {})}
                                    for d, et, red in params]}}


def cx_answers(agent: str, intents, entity_types, pages, project: str = F.PROJECT) -> Dict[str, Dict[str, object]]:
    """The four reads' scripted answers for one global agent with one flow."""
    key = f"{project}/global/{agent}"
    return {"dialogflow_intents": {key: intents}, "dialogflow_entity_types": {key: entity_types},
            "dialogflow_flows": {key: [cx_flow(agent)]},
            "dialogflow_pages": {f"{key}/{START_FLOW}": pages}}


def _hardened_cx() -> Dict[str, Dict[str, object]]:
    return cx_answers("help-desk", [cx_intent("help-desk", "reset", [("account", SYS + "sys.number", True)])],
                      [], [])


def _exposed_cx() -> Dict[str, Dict[str, object]]:
    """open-desk: a card number not redacted, an email redacted by its entity type, and a
    home address on a page not redacted."""
    a = "open-desk"
    return cx_answers(a, [cx_intent(a, "pay-bill", [("card_number", SYS + "sys.number", False),
                                                    ("email", f"{cx_path(a)}/entityTypes/email-addr", False)])],
                      [cx_entity_type(a, "email-addr", redact=True)],
                      [cx_page(a, "collect-address", [("home_address", SYS + "sys.address", False)])])


class FakeReads:
    """``gcp_reads.ReadSource`` over scripted answers: ``{read name: {target key: answer}}``,
    where an answer is the payload, or an exception class to raise. A target with no script
    is ``ReadUnavailable`` (never a silent empty answer); ``default`` supplies an answer for
    any unscripted target of a read."""

    def __init__(self, scripted: Optional[Mapping[str, Mapping[str, object]]] = None, *,
                 default: Optional[Mapping[str, object]] = None, deny: Iterable[str] = (),
                 deny_all: bool = False, throttle: Iterable[str] = ()):
        self.scripted = {k: dict(v) for k, v in (scripted or {}).items()}
        self.default = dict(default or {})
        self.deny, self.deny_all, self.throttle = set(deny), deny_all, set(throttle)
        self.calls: List[str] = []

    def get(self, name: str, **params: str):
        read = gcp_reads.READS[name]
        problem = gcp_reads.validate_params(read, params)
        if problem:
            raise AssertionError(f"the fake was asked for an undeclared read: {problem}")
        key = gcp_reads.target_key(name, params)
        self.calls.append(f"{name}:{key}")
        if self.deny_all or name in self.deny:
            raise ReadDenied(read.permission, "scripted")
        if name in self.throttle:
            raise ReadThrottled("scripted")
        answer = self.scripted.get(name, {}).get(key, self.default.get(name, ReadUnavailable))
        if isinstance(answer, type) and issubclass(answer, Exception):
            raise answer(read.permission if answer is ReadDenied else "scripted")
        return copy.deepcopy(answer)


def hardened_reads() -> FakeReads:
    """Every effective policy enforced, every project enrolled, every user on 2-step."""
    return FakeReads(
        {"access_approval_settings": {F.PROJECT: approval_settings(F.PROJECT)},
         "workspace_users": {CUSTOMER: [user("alice@acme.com", admin=True), user("bob@acme.com")]},
         **_hardened_cx()},
        default={"effective_org_policy": effective_policy("x", enforce=True)})


def exposed_reads() -> FakeReads:
    """The hardened answers, plus the other project not enrolled, a user without 2-step
    verification, and a super administrator who is also owner on the organization."""
    r = hardened_reads()
    r.scripted["access_approval_settings"][F.DEV] = approval_settings(F.DEV, enrolled=False)
    r.scripted["workspace_users"][CUSTOMER] += [user("carol@acme.com", two_step=False, ou="/contractors"),
                                                user("someone@gmail.com", admin=True)]
    for name, answers in _exposed_cx().items():
        r.scripted[name].update(answers)
    return r


def _hardened() -> Dict[str, List[dict]]:
    return {"access_policies": [access_policy()],
            "service_perimeters": [perimeter(PROD_PERIMETER, [F.PROJECT],
                                             ["bigquery.googleapis.com", "secretmanager.googleapis.com"])]}


def _exposed() -> Dict[str, List[dict]]:
    return {"service_perimeters": [perimeter(DEV_PERIMETER, [F.DEV], ["storage.googleapis.com"], enforced=False)],
            # inside the production perimeter, which restricts BigQuery: GCP-VPCSC-01's PASS
            "bq_datasets": [classified_dataset("pii-analytics")]}


def _per_family(build) -> Dict[str, object]:
    return {fam: (lambda fam=fam: copy.deepcopy(build()[fam])) for fam in build()}


HARDENED = _per_family(_hardened)
EXPOSED = _per_family(_exposed)
