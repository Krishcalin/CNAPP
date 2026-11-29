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
