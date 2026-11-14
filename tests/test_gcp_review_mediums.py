"""The MEDIUM findings of the 2026-11-09 adversarial review against the GCP catalogue, the
declared-read transport and Security Command Center ingest (R-41, R-43, R-44, R-49, R-50,
R-51), each stated as the input a real estate presents and the verdict it must receive.
"""
import base64
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_iam as X                                            # noqa: E402
import _fake_gcp_ext_reads as XR                                         # noqa: E402
from engine import gcp_cdr as CDR                                        # noqa: E402
from engine import gcp_checks as C, gcp_inventory as I                   # noqa: E402
from engine import gcp_checks_logging as L, gcp_checks_org as O          # noqa: E402
from engine.cnapp_collect import ReadUnavailable                         # noqa: E402

VM = "projects/acme-prod/zones/us-central1-a/instances/one-vm"


def _rows(cid, rows, *, reads=None):
    fams = C.PROJECT_CHECKS[cid][0]
    all_rows = {f: [] for f in fams}
    all_rows.update(rows)
    snap = I.Snapshot(scope_uid=F.SCOPE, rows=all_rows, projects=[F.PROJECT],
                      project_ids={F.PROJECT: F.PROJECT_ID},
                      ancestors={F.PROJECT: [f"organizations/{F.ORG}"]},
                      collected_at=F.COLLECTED_AT, reads=reads or {})
    out = [(r.status, r.message) for r in C.evaluate(snap).results if r.check_id == cid]
    assert len(out) == 1, out
    return out[0]


def _inherit(asset):
    """The asset's (single) list policy with ``inheritFromParent: true``."""
    asset["orgPolicy"][0]["listPolicy"]["inheritFromParent"] = True
    return asset


def _restore(constraint, node="project"):
    pol = {"constraint": f"constraints/{constraint}", "restoreDefault": {}}
    if node == "org":
        return F.asset("cloudresourcemanager.googleapis.com/Organization",
                       f"//cloudresourcemanager.googleapis.com/organizations/{F.ORG}",
                       org_policy=[pol], project="")
    return F.asset(I.PROJECT_TYPE, f"//cloudresourcemanager.googleapis.com/projects/{F.PROJECT}",
                   org_policy=[pol], project=F.PROJECT)


# ── R-41: a list policy that does not inherit REPLACES its ancestors' ───────────────────
@pytest.mark.parametrize("cid, org_kw, proj_denied", [
    ("GCP-ORG-07", dict(all_values="DENY"), [VM]),
    ("GCP-ORG-10", dict(all_values="DENY"), ["INTERNAL"]),
    ("GCP-ORG-04", dict(allowed=["C0123abc"]), ["C0999zzz"]),
])
def test_r41_a_deny_list_that_does_not_inherit_replaces_the_organizations_restriction(
        cid, org_kw, proj_denied):
    constraint = O.CONSTRAINTS[cid][0]
    org = X.policy_asset(constraint, node="org", **org_kw)
    proj = X.policy_asset(constraint, denied=proj_denied)
    status, msg = _rows(cid, {"org_policies": [org, proj]})
    assert status == "FAIL" and "at project" in msg, (status, msg)
    # with inheritFromParent the two merge, and the organization's restriction holds
    status, msg = _rows(cid, {"org_policies": [org, _inherit(X.policy_asset(constraint, denied=proj_denied))]})
    assert status == "PASS" and "organizations/" in msg, (status, msg)


def test_r41_an_allow_list_under_a_deny_all_is_the_projects_policy_not_the_organizations():
    c = "compute.vmExternalIpAccess"
    org = X.policy_asset(c, all_values="DENY", node="org")
    status, msg = _rows("GCP-ORG-07", {"org_policies": [org, X.policy_asset(c, allowed=[VM])]})
    assert status == "WARN" and "is set at project in a form" in msg, msg
    # inheriting, the deny-all wins the merge
    status, _m = _rows("GCP-ORG-07", {"org_policies": [org, _inherit(X.policy_asset(c, allowed=[VM]))]})
    assert status == "PASS"


def test_r41_an_inheriting_policy_with_nothing_visible_above_it_is_not_established():
    c = "compute.vmExternalIpAccess"
    status, msg = _rows("GCP-ORG-07", {"org_policies": [_inherit(X.policy_asset(c, denied=[VM]))]})
    assert status == "WARN" and "is set at project" in msg
    # ... unless every parent it could merge into gives the same answer: any deny list
    # merged into anything is a restriction for a "list" constraint
    lst = "gcp.restrictNonCmekServices"
    status, _m = _rows("GCP-ORG-32", {"org_policies": [_inherit(X.policy_asset(lst, denied=["storage.googleapis.com"]))]})
    assert status == "PASS"


def test_r41_the_walk_is_the_one_the_effective_policy_read_is_scheduled_from():
    """A project whose policy replaces the org's without deciding the check is one the
    getEffectivePolicy read must settle, so verdict_from_set_policies answers None."""
    c = "compute.vmExternalIpAccess"
    snap = I.Snapshot(scope_uid=F.SCOPE, rows={"org_policies": [X.policy_asset(c, all_values="DENY", node="org"),
                                                                X.policy_asset(c, allowed=[VM])]},
                      projects=[F.PROJECT], ancestors={F.PROJECT: [f"organizations/{F.ORG}"]},
                      collected_at=F.COLLECTED_AT)
    inv = I.normalize(snap)
    per = {"org_policies": [r for r in inv["org_policies"] if r.project == F.PROJECT],
           "_hierarchy": [r for r in inv["org_policies"] if not r.project]}
    assert O.verdict_from_set_policies(F.PROJECT, per, snap, "GCP-ORG-07") is None


# ── R-44: Google's restrictive default is enforcement, not "explicitly not enforced" ────
DEFAULT_IDS = sorted(cid for cid, (c, _k, _w) in O.CONSTRAINTS.items() if c in O.DEFAULT_SECURE)


def test_r44_the_default_secure_set_is_the_default_tier_and_covers_the_reported_four():
    assert {"iam.disableCrossProjectServiceAccountUsage", "iam.managed.disableServiceAccountApiKeyCreation",
            "cloudbuild.disableCreateDefaultServiceAccount",
            "iam.serviceAccountKeyExposureResponse"} <= O.DEFAULT_SECURE
    assert O.DEFAULT_SECURE == {c for c, t in O.TIER.items() if t == O.DEFAULT}
    assert len(DEFAULT_IDS) == len(O.DEFAULT_SECURE)


@pytest.mark.parametrize("cid", DEFAULT_IDS)
def test_r44_restore_default_on_a_default_tier_constraint_is_enforced(cid):
    constraint = O.CONSTRAINTS[cid][0]
    status, msg = _rows(cid, {"org_policies": [_restore(constraint)]})
    assert status == "PASS" and "enforced at project" in msg, (cid, status, msg)
    # restoreDefault beneath an organization's explicit loosening still restores the default
    status, _m = _rows(cid, {"org_policies": [X.loosening(cid, node="org"), _restore(constraint)]})
    assert status == "PASS", cid


@pytest.mark.parametrize("cid", DEFAULT_IDS)
def test_r44_an_effective_policy_with_no_rule_is_googles_restrictive_default(cid):
    constraint, kind, _what = O.CONSTRAINTS[cid]
    empty = {"name": f"projects/{F.PROJECT}/policies/{constraint}", "spec": {"rules": []}}
    assert O.effective_verdict(empty, kind, constraint) is True
    assert O.effective_verdict({"name": "x"}, kind, constraint) is True
    reads = {"effective_org_policy": [{"target": f"{F.PROJECT}/{constraint}", "item": empty}]}
    status, msg = _rows(cid, {"org_policies": []}, reads=reads)
    assert status == "PASS" and "getEffectivePolicy" in msg, (cid, status, msg)


def test_r44_other_tiers_still_read_their_default_as_unenforced():
    for cid in ("GCP-ORG-01", "GCP-ORG-07", "GCP-ORG-08"):          # baseline, recommended
        constraint, kind, _what = O.CONSTRAINTS[cid]
        assert _rows(cid, {"org_policies": [_restore(constraint)]})[0] == "FAIL", cid
        assert O.effective_verdict({"spec": {"rules": []}}, kind, constraint) is False, cid
    assert O.effective_verdict(XR.effective_policy("iam.disableCrossProjectServiceAccountUsage", enforce=False),
                               "boolean", "iam.disableCrossProjectServiceAccountUsage") is False, \
        "an explicit enforce: false is still the defect"


# ── R-43: a metric filter covers the event only if it matches all of it, for anyone ─────
CIS_FILTERS = {
    "GCP-LOG-04": ('(protoPayload.serviceName="cloudresourcemanager.googleapis.com") AND '
                   '(ProjectOwnership OR projectOwnerInvitee) OR '
                   '(protoPayload.serviceData.policyDelta.bindingDeltas.action="REMOVE" AND '
                   'protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner") OR '
                   '(protoPayload.serviceData.policyDelta.bindingDeltas.action="ADD" AND '
                   'protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner")'),
    "GCP-LOG-05": F.METRIC_FILTERS["audit"],
    "GCP-LOG-06": F.METRIC_FILTERS["role"],
    "GCP-LOG-07": F.METRIC_FILTERS["fw"],
    "GCP-LOG-08": F.METRIC_FILTERS["route"],
    "GCP-LOG-09": F.METRIC_FILTERS["net"],
    "GCP-LOG-10": F.METRIC_FILTERS["gcs"],
    "GCP-LOG-11": F.METRIC_FILTERS["sql"],
}


def _metric(cid, flt):
    return _rows(cid, {"log_metrics": [F.log_metric("m", flt)],
                       "alert_policies": [F.alert_policy("a", "m")]})


@pytest.mark.parametrize("cid", sorted(CIS_FILTERS))
def test_r43_cis_reference_filters_cover_their_events(cid):
    assert _metric(cid, CIS_FILTERS[cid])[0] == "PASS", cid
    # spelled differently (snake_case fields, implicit AND, NOT-free) still counts
    assert L.filter_coverage(CIS_FILTERS[cid].replace("protoPayload.", "proto_payload."),
                             L._METRIC_ALERTS[cid][1])[0] == "covers", cid


@pytest.mark.parametrize("cid, flt, why", [
    ("GCP-LOG-07", 'resource.type="gce_firewall_rule" AND protoPayload.methodName:"compute.firewalls.delete"',
     "does not match compute.firewalls.patch"),
    ("GCP-LOG-07", F.METRIC_FILTERS["fw"] + ' AND protoPayload.authenticationInfo.principalEmail="bob@acme.com"',
     "only under a further condition"),
    ("GCP-LOG-04", 'protoPayload.methodName="SetIamPolicy" AND NOT '
                   'protoPayload.serviceData.policyDelta.bindingDeltas.role="roles/owner"',
     "does not match a grant of roles/owner"),
    ("GCP-LOG-09", 'resource.type="gce_network" AND protoPayload.methodName:"compute.networks.addPeering"',
     "does not match compute.networks.insert"),
    ("GCP-LOG-11", 'protoPayload.methodName="cloudsql.instances.update" AND severity>=ERROR',
     "does not match cloudsql.instances.update"),
    ("GCP-LOG-06", 'resource.type="iam_role" AND protoPayload.methodName="google.iam.admin.v1.CreateRole"',
     "does not match google.iam.admin.v1.DeleteRole"),
    ("GCP-LOG-10", F.METRIC_FILTERS["gcs"] + ' -resource.labels.bucket_name="audit-logs"',
     "only under a further condition"),
    ("GCP-LOG-05", 'protoPayload.methodName="SetIamPolicy" AND '
                   'protoPayload.serviceData.policyDelta.auditConfigDeltas.action="REMOVE"',
     "does not match an audit configuration add"),
])
def test_r43_one_method_of_several_a_narrowed_filter_and_a_negated_term_do_not_cover(cid, flt, why):
    status, msg = _metric(cid, flt)
    assert status == "FAIL" and why in msg, (status, msg)


def test_r43_the_query_language_precedence_is_googles_not_pythons():
    # OR binds tighter than AND: this is "firewall AND (patch OR insert OR delete)" ...
    flt = ('resource.type="gce_firewall_rule" AND protoPayload.methodName:"compute.firewalls.patch" OR '
           'protoPayload.methodName:"compute.firewalls.insert" OR protoPayload.methodName:"compute.firewalls.delete"')
    assert _metric("GCP-LOG-07", flt)[0] == "PASS"
    # ... and NOT binds tightest: "NOT a OR b" is "(NOT a) OR b"
    tree = L.parse_filter('NOT a OR b c')
    assert tree == ("and", [("or", [("not", ("term", "a")), ("term", "b")]), ("term", "c")])


def test_r43_a_filter_that_cannot_be_read_is_a_warn_never_a_guess():
    for flt in ('protoPayload.methodName="cloudsql.instances.update" AND (severity>=NOTICE',
                'SEARCH("cloudsql.instances.update")',
                'protoPayload.methodName=~"cloudsql.instances.(update"'):
        status, msg = _metric("GCP-LOG-11", flt)
        assert status == "WARN" and "could not be read with confidence" in msg, (flt, status, msg)
    # without an alert on it, an unreadable metric cannot make a PASS: the row is a FAIL
    status, _m = _rows("GCP-LOG-11", {"log_metrics": [F.log_metric("m", 'SEARCH("x")')],
                                      "alert_policies": []})
    assert status == "FAIL"


def test_r43_a_metric_naming_the_projects_own_audit_log_still_covers():
    flt = (f'logName="projects/{F.PROJECT_ID}/logs/cloudaudit.googleapis.com%2Factivity" AND '
           + F.METRIC_FILTERS["sql"])
    assert _metric("GCP-LOG-11", flt)[0] == "PASS"
    assert _metric("GCP-LOG-11", 'log_id("cloudaudit.googleapis.com/activity") AND ' + F.METRIC_FILTERS["sql"])[0] == "PASS"
    flt = 'logName:"cloudaudit.googleapis.com%2Fdata_access" AND ' + F.METRIC_FILTERS["sql"]
    assert _metric("GCP-LOG-11", flt)[0] == "FAIL", "the data access log does not carry admin activity"
    flt = f'resource.labels.project_id="{F.PROJECT_ID}" AND ' + F.METRIC_FILTERS["sql"]
    assert _metric("GCP-LOG-11", flt)[0] == "PASS", "the metric's own project is no narrowing"
    # the retired Compute activity-log spelling: an audit entry has no jsonPayload at all
    old = ('resource.type="gce_firewall_rule" AND (jsonPayload.event_subtype="compute.firewalls.patch" OR '
           'jsonPayload.event_subtype="compute.firewalls.insert" OR jsonPayload.event_subtype="compute.firewalls.delete")')
    status, msg = _metric("GCP-LOG-07", old)
    assert status == "FAIL" and "does not match" in msg


def test_r43_every_metric_check_declares_its_events():
    for cid, (what, events) in L._METRIC_ALERTS.items():
        assert events and all(isinstance(e, L.AuditEvent) for e in events), cid


# ── R-49: a declared read never follows a redirect, and the page token is encoded ───────
class _Resp:
    def __init__(self, status, body=None):
        self.status_code, self._body, self.text = status, body, ""

    def json(self):
        return self._body


class _Session:
    def __init__(self, answers):
        self.answers, self.calls = list(answers), []

    def get(self, url, timeout=None, allow_redirects=True):
        self.calls.append((url, allow_redirects))
        return self.answers.pop(0)


def test_r49_a_redirect_answer_is_refused_and_redirects_are_never_requested():
    gcp_client = pytest.importorskip("providers.gcp_client")
    s = _Session([_Resp(307), _Resp(200, {"enrolledServices": []})])
    src = gcp_client.ApiReadSource(object(), "public", session=s)
    with pytest.raises(ReadUnavailable, match="redirected"):
        src.get("access_approval_settings", project="123")
    assert len(s.calls) == 1 and s.calls[0][1] is False


def test_r49_the_page_token_cannot_add_a_parameter():
    gcp_client = pytest.importorskip("providers.gcp_client")
    s = _Session([_Resp(200, {"users": [{"primaryEmail": "a@x"}], "nextPageToken": "a+b/c=&customer=C999"}),
                  _Resp(200, {"users": []})])
    gcp_client.ApiReadSource(object(), "public", session=s).get("workspace_users", customer="my_customer")
    second = s.calls[1][0]
    assert second.endswith("&pageToken=a%2Bb%2Fc%3D%26customer%3DC999")
    assert second.count("customer=") == 1


def test_r49_a_real_authorized_session_sends_one_request_and_refuses_the_redirect():
    gcp_client = pytest.importorskip("providers.gcp_client")
    requests = pytest.importorskip("requests")
    gcreds = pytest.importorskip("google.auth.credentials")
    transport = pytest.importorskip("google.auth.transport.requests")

    class Cred(gcreds.Credentials):
        def __init__(self):
            super().__init__()
            self.token = "BEARER"

        def refresh(self, request):
            self.token = "BEARER"

    for location in ("https://elsewhere.example.net/collect",
                     "https://accessapproval.googleapis.com/v1/projects/999/accessApprovalSettings"):
        sent = []

        class Adapter(requests.adapters.BaseAdapter):
            def send(self, request, **kw):
                sent.append(request.url)
                resp = requests.Response()
                resp.request, resp.url, resp.encoding = request, request.url, "utf-8"
                if "/projects/123/" in request.url:
                    resp.status_code, resp._content = 302, b""
                    resp.headers["Location"] = location
                else:
                    resp.status_code, resp._content = 200, json.dumps({"enrolledServices": []}).encode()
                    resp.headers["Content-Type"] = "application/json"
                return resp

            def close(self):
                pass
        sess = transport.AuthorizedSession(Cred())
        sess.mount("https://", Adapter())
        src = gcp_client.ApiReadSource(Cred(), "public", session=sess)
        with pytest.raises(ReadUnavailable, match="redirected"):
            src.get("access_approval_settings", project="123")
        assert sent == ["https://accessapproval.googleapis.com/v1/projects/123/accessApprovalSettings"], sent


# ── R-50: a Pub/Sub push delivery is decoded, or refused, never silently dropped ────────
BASTION = f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/us-central1-a/instances/bastion-1"


def _notification(name="organizations/123456789012/sources/555/findings/f1", resource=BASTION, **kw):
    finding = {"name": name, "resourceName": resource, "state": "ACTIVE", "category": "Malware: Bad IP",
               "severity": "HIGH", "findingClass": "THREAT", "eventTime": "2026-01-01T00:00:00Z", **kw}
    return {"notificationConfigName": "organizations/123456789012/notificationConfigs/ow",
            "finding": finding, "resource": {"name": resource, "type": "google.compute.Instance"}}


def _push(payload, *, raw=None):
    data = raw if raw is not None else base64.b64encode(json.dumps(payload).encode()).decode()
    return {"message": {"data": data, "messageId": "1", "publishTime": "2026-01-01T00:00:01Z",
                        "attributes": {}},
            "subscription": "projects/acme-sec/subscriptions/scc-push"}


def test_r50_a_push_delivery_normalises_as_its_notification_message():
    direct = CDR.normalize_scc(_notification())
    pushed = CDR.normalize_scc(_push(_notification()))
    assert pushed is not None and pushed == direct
    assert CDR.normalize_scc(_push(_notification(state="INACTIVE"))) is None, "an inactive finding stays dropped"


@pytest.mark.parametrize("body", [
    _push(None, raw="%%% not base64 %%%"),
    _push(None, raw=base64.b64encode(b"not json").decode()),
    _push({"subscription": "x"}),
    {"message": {"attributes": {}}, "subscription": "x"},
])
def test_r50_an_undecodable_push_delivery_raises(body):
    with pytest.raises(CDR.MalformedEnvelope):
        CDR.normalize_scc(body)


@pytest.fixture(scope="module")
def graph_dict():
    snap = I.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    return C.evaluate(snap).graph.to_dict()


def _service(graph):
    from hub import cnapp_connectors as cc
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from store import aws_state
    reg = AccountRegistry.open(":memory:")
    results = InMemoryResultStore()
    results.put(F.ORG_SCOPE, {"account": F.ORG_SCOPE, "graph_full": graph, "attack_paths": [],
                              "finding_catalog": [], "results": []})
    svc = PlatformService(registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
                          secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
                          connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
                          clock=lambda: 5000)
    return svc, results


def test_r50_the_hub_ingests_a_push_delivery_and_refuses_one_that_does_not_decode(graph_dict):
    svc, _results = _service(graph_dict)
    out = svc.ingest_detection(F.ORG_SCOPE, events=_push(_notification()), source="scc")
    assert out["normalized"] == 1 and out["mapped"] == 1 and out["incident_count"] == 1
    with pytest.raises(ValueError, match="undecodable scc push delivery"):
        svc.ingest_detection(F.ORG_SCOPE, events=[_push(None, raw="@@@")], source="scc")
    assert len(svc.list_detections(F.ORG_SCOPE)) == 1, "the refused batch stored nothing"


# ── R-51: an SCC finding unmapped at ingest re-maps once a scan draws its resource ──────
def test_r51_an_unmapped_finding_re_maps_on_refresh_once_the_scan_lands(graph_dict):
    svc, results = _service(None)
    svc.ingest_detection(F.ORG_SCOPE, events=[_notification()], source="scc")
    row = svc.list_detections(F.ORG_SCOPE)[0]
    assert row["mapping_status"] == "unmapped" and row["node_key"] == BASTION
    results.put(F.ORG_SCOPE, {"account": F.ORG_SCOPE, "graph_full": graph_dict, "attack_paths": [],
                              "finding_catalog": [], "results": []})
    refreshed = svc.refresh_detection_escalation(F.ORG_SCOPE)
    assert {k: refreshed[k] for k in ("reevaluated", "incident_count")} == {
        "reevaluated": 1, "incident_count": 1}
    row = svc.list_detections(F.ORG_SCOPE)[0]
    assert row["mapping_status"] == "resolved" and row["node_id"] == BASTION and row["incident"]


def test_r51_a_service_account_finding_stays_resolved_through_a_refresh(graph_dict):
    import _fake_gcp_ext_graph as XG
    from engine import gcp_graph as GG
    sa_res = f"//iam.googleapis.com/projects/{F.PROJECT_ID}/serviceAccounts/{XG.ADMIN_SA}"
    svc, _results = _service(graph_dict)
    svc.ingest_detection(F.ORG_SCOPE, events=[_notification(resource=sa_res)], source="scc")
    svc.refresh_detection_escalation(F.ORG_SCOPE)
    row = svc.list_detections(F.ORG_SCOPE)[0]
    assert row["mapping_status"] == "resolved" and row["node_id"] == GG.sa_node(XG.ADMIN_SA)
