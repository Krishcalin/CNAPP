"""VPC Service Controls ingress rules decide whether a public store inside a perimeter is
readable from the internet.

Google's ingress rules reference: identityType ANY_IDENTITY "allows requests from all
identities, including unauthenticated requests" (ANY_USER_ACCOUNT and ANY_SERVICE_ACCOUNT
do not); a source accessLevel "*" "allows access from any network origin"; ingressTo
resources "*" is any resource in the perimeter; serviceName "*" is all services.

What must hold:

* no rule admits an unauthenticated request: the public binding grants nothing from the
  internet (a PASS that says why), never a FAIL;
* ANY_IDENTITY from "*" to the service and the project: the store is readable by anyone, so
  the path FAILs as it would with no perimeter;
* only from an access level, or to some methods, or through roles: conditioned, NOT
  EVALUATED with the rule named, never a PASS;
* a rule for user or service accounts only admits no unauthenticated request.
"""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_reads as XR                                         # noqa: E402
from engine import gcp_graph as GG                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402

PII = f"//bigquery.googleapis.com/projects/{F.PROJECT_ID}/datasets/pii"


def _row(*rules):
    estate = F.hardened_estate()
    estate["bq_datasets"] = [XR.classified_dataset("pii")]
    estate["bq_datasets"][0]["resource"]["data"]["access"] = [
        {"role": "READER", "specialGroup": "allAuthenticatedUsers"}]
    estate["service_perimeters"] = [XR.perimeter(XR.PROD_PERIMETER, [F.PROJECT],
                                                 ["bigquery.googleapis.com"], ingress=rules)]
    snap = I.collect(F.FakeAssets(estate), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    an = GG.analyze(snap, I.normalize(snap))
    return next((st, msg) for st, cid, res, msg in an.rows if cid == "GCP-PATH-04" and res == PII)


def test_no_rule_admits_the_internet():
    st, msg = _row()
    assert st == "PASS" and "no ingress rule admits unauthenticated requests from outside" in msg
    st, _m = _row(XR.ingress_rule(identity="ANY_USER_ACCOUNT"))
    assert st == "PASS"


def test_any_identity_from_anywhere_to_the_service_fails_as_if_unperimetered():
    for rule in (XR.ingress_rule(), XR.ingress_rule(service="bigquery.googleapis.com"),
                 XR.ingress_rule(resources=(f"projects/{F.PROJECT}",))):
        st, msg = _row(rule)
        assert st == "FAIL" and "readable by anyone" in msg, rule


def test_a_narrower_rule_is_not_evaluated_and_named():
    st, msg = _row(XR.ingress_rule(level="accessPolicies/1/accessLevels/office", title="office"))
    assert st == "WARN" and "office admits unauthenticated requests only from access level" in msg
    st, msg = _row(XR.ingress_rule(service="bigquery.googleapis.com", method="DatasetService.GetDataset",
                                   title="meta"))
    assert st == "WARN" and "to some methods only" in msg


def test_a_rule_for_another_service_or_project_admits_nothing_here():
    assert _row(XR.ingress_rule(service="storage.googleapis.com"))[0] == "PASS"
    assert _row(XR.ingress_rule(resources=("projects/111",)))[0] == "PASS"


# ── an outside identity's read of a store inside the perimeter ───────────────────────
OUTSIDER = "outsider@acme-dev.iam.gserviceaccount.com"


def _outsider_read(*rules, identities=None, extra=()):
    estate = F.hardened_estate()
    estate["projects"].append(F.project(F.DEV, F.DEV_ID))
    estate["bq_datasets"] = [XR.classified_dataset("pii")]
    estate["service_accounts"] = [F.in_project(F.service_account(OUTSIDER), F.DEV)]
    estate["resource_manager_iam"] = [F.project_iam(
        ("roles/bigquery.dataViewer", f"serviceAccount:{OUTSIDER}"))]
    estate["service_perimeters"] = [XR.perimeter(XR.PROD_PERIMETER, [F.PROJECT],
                                                 ["bigquery.googleapis.com"], ingress=rules),
                                    *extra]
    snap = I.collect(F.FakeAssets(estate), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    b = GG.build(snap, I.normalize(snap))
    (e,) = [e for e in b.graph.edges("CAN_READ_DATA")
            if e["src"] == GG.sa_node(OUTSIDER) and e["dst"] == PII]
    return e["props"]


def _named(*identities):
    r = XR.ingress_rule(title="named")
    r["ingressFrom"] = {"identities": list(identities), "sources": [{"accessLevel": "*"}]}
    return r


def test_a_rule_that_admits_the_identity_from_anywhere_unconditions_the_read():
    assert _outsider_read(XR.ingress_rule(identity="ANY_SERVICE_ACCOUNT"))["conditioned"] is False
    assert _outsider_read(_named(f"serviceAccount:{OUTSIDER}"))["conditioned"] is False


def test_no_admitting_rule_keeps_it_conditioned_and_says_why_never_drops_it():
    p = _outsider_read()
    assert p["conditioned"] is True
    assert ("its home project is in no service perimeter, so no perimeter bridge can connect it"
            in p["ingress"])
    assert f"no ingress rule admits serviceAccount:{OUTSIDER}" in p["ingress"]
    # a user-account rule does not admit a service account
    assert _outsider_read(XR.ingress_rule(identity="ANY_USER_ACCOUNT"))["conditioned"] is True


def test_a_group_or_an_access_level_leaves_it_conditioned():
    p = _outsider_read(_named("group:data-readers@acme.com"))
    assert p["conditioned"] is True and "covers users only" in p["ingress"]
    p = _outsider_read(XR.ingress_rule(identity="ANY_SERVICE_ACCOUNT",
                                       level="accessPolicies/1/accessLevels/corp"))
    assert p["conditioned"] is True and "only from access level" in p["ingress"]


def _public_read(*rules):
    estate = F.hardened_estate()
    estate["bq_datasets"] = [XR.classified_dataset("pii")]
    # a project binding of a public member: the "anyone" identity, not an ACL exposure
    estate["resource_manager_iam"] = [F.project_iam(("roles/bigquery.dataViewer", "allAuthenticatedUsers"))]
    estate["service_perimeters"] = [XR.perimeter(XR.PROD_PERIMETER, [F.PROJECT],
                                                 ["bigquery.googleapis.com"], ingress=rules)]
    snap = I.collect(F.FakeAssets(estate), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    b = GG.build(snap, I.normalize(snap))
    (e,) = [e for e in b.graph.edges("CAN_READ_DATA") if e["src"] == GG.ANYONE and e["dst"] == PII]
    return e["props"]


def test_the_public_is_judged_as_unauthenticated_requests_never_as_a_member():
    p = _public_read()
    assert p["conditioned"] is True
    # the public has no project, so no bridge note
    assert p["ingress"] == "no ingress rule admits unauthenticated requests from outside"
    # a user-account rule is not taken to admit the public: still conditioned, not dropped
    assert _public_read(XR.ingress_rule(identity="ANY_USER_ACCOUNT"))["conditioned"] is True
    assert _public_read(XR.ingress_rule())["conditioned"] is False


DEV_PERIMETER = f"{XR.POLICY}/servicePerimeters/dev"
BRIDGE = f"{XR.POLICY}/servicePerimeters/prod-dev-bridge"


def test_an_enforced_bridge_between_the_two_perimeters_unconditions_the_read():
    dev = XR.perimeter(DEV_PERIMETER, [F.DEV], ["bigquery.googleapis.com"])
    p = _outsider_read(extra=(dev, XR.perimeter(BRIDGE, [F.PROJECT, F.DEV], [], bridge=True)))
    assert p["conditioned"] is False and p["bridge"] == BRIDGE and "ingress" not in p
    # a dry-run bridge connects nothing
    p = _outsider_read(extra=(dev, XR.perimeter(BRIDGE, [F.PROJECT, F.DEV], [], bridge=True,
                                                enforced=False)))
    assert p["conditioned"] is True
    assert f"no perimeter bridge connects its home project to project {F.PROJECT}" in p["ingress"]


def test_a_bridge_is_not_a_perimeter_and_cannot_hold_a_project_outside_every_perimeter():
    # the outsider's project is only in a bridge: Google requires a regular perimeter first
    p = _outsider_read(extra=(XR.perimeter(BRIDGE, [F.PROJECT, F.DEV], [], bridge=True),))
    assert p["conditioned"] is True and "its home project is in no service perimeter" in p["ingress"]


CAROL = "carol@acme.com"
GROUP = "data-readers@acme.com"


def _user_read(*rules, reads=None):
    """A Workspace user granted the dataset's project role from outside the perimeter, with
    ``reads`` as the recorded group membership rows (None: the read did not run)."""
    estate = F.hardened_estate()
    estate["bq_datasets"] = [XR.classified_dataset("pii")]
    estate["resource_manager_iam"] = [F.project_iam(("roles/bigquery.dataViewer", f"user:{CAROL}"))]
    estate["service_perimeters"] = [XR.perimeter(XR.PROD_PERIMETER, [F.PROJECT],
                                                 ["bigquery.googleapis.com"], ingress=rules)]
    snap = I.collect(F.FakeAssets(estate), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    if reads is not None:
        snap.reads["workspace_group_member"] = reads
    b = GG.build(snap, I.normalize(snap))
    (e,) = [e for e in b.graph.edges("CAN_READ_DATA") if CAROL in e["src"] and e["dst"] == PII]
    return e["props"]


def test_a_group_that_holds_the_user_admits_her_as_if_named():
    rule = _named(f"group:{GROUP}")
    yes = [{"target": f"{GROUP}/{CAROL}", "item": {"isMember": True}}]
    assert _user_read(rule, reads=yes)["conditioned"] is False
    # not a member: the rule admits nothing of hers, so no ingress rule admits her
    no = [{"target": f"{GROUP}/{CAROL}", "item": {"isMember": False}}]
    p = _user_read(rule, reads=no)
    assert p["conditioned"] is True and f"no ingress rule admits user:{CAROL}" in p["ingress"]


def test_an_unread_group_membership_stays_conditioned_and_says_why():
    rule = _named(f"group:{GROUP}")
    p = _user_read(rule)
    assert p["conditioned"] is True and "has not opted in to the Workspace directory read" in p["ingress"]
    refused = [{"target": f"{GROUP}/{CAROL}", "gap": "the read was refused (x)"}]
    p = _user_read(rule, reads=refused)
    assert "its membership could not be read (group:data-readers@acme.com: the read was refused (x))" in p["ingress"]


def test_the_membership_targets_are_the_named_groups_and_the_bound_users():
    from engine import gcp_reads as R
    estate = F.hardened_estate()
    estate["resource_manager_iam"] = [F.project_iam(("roles/viewer", f"user:{CAROL}"))]
    estate["service_perimeters"] = [XR.perimeter(XR.PROD_PERIMETER, [F.PROJECT], ["bigquery.googleapis.com"],
                                                 ingress=[_named(f"group:{GROUP}")])]
    snap = I.collect(F.FakeAssets(estate), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    targets = R.group_member_targets(I.normalize(snap))
    assert {"group": GROUP, "member": CAROL} in targets
    assert all(t["group"] == GROUP for t in targets)
    # no group named anywhere: nothing to ask
    estate["service_perimeters"] = [XR.perimeter(XR.PROD_PERIMETER, [F.PROJECT], ["bigquery.googleapis.com"])]
    snap = I.collect(F.FakeAssets(estate), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    assert R.group_member_targets(I.normalize(snap)) == []
