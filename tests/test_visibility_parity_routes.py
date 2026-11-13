"""Visibility groups (P0.4) over the surfaces built beside them in the parity programme.

P0.4 was built on a base that did not yet have the organisation report (P0.6), scheduled
reports (P0.6) or the finding workflow (P0.5). Its source check caught the routes on
merge; these tests seed the HIDDEN account on each of those surfaces, so a restricted
member's answer is checked for content, not only for the presence of a filter:

* ``/org/reports/...`` is computed over the member's groups, and its cover says so;
* ``/report-schedules`` lists the schedules of visible accounts only (an organisation
  schedule reports the whole workspace, so it is not a restricted member's to see);
* ``/workflow/rules`` is configuration and is scrubbed of hidden account ids;
* ``/org/workflow/annotations`` is estate data and is filtered and declared;
* every write among them is refused to a restricted admin, which is what stops one
  mailing themselves the whole workspace through an organisation schedule.

Each leak check has a twin proving an unrestricted member does see the hidden data.
"""
import io
import json
import os
import sys
import zipfile

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

pytest.importorskip("fastapi")

from hub import cnapp_visibility as V                                   # noqa: E402
from hub.cnapp_workflow_store import WorkflowStore                      # noqa: E402
from test_visibility_route_walk import (A_HID, A_VIS, HID_MARK, WS,     # noqa: E402
                                        Hub)

MAIL = "conn-mail-walk"


@pytest.fixture(scope="module")
def hub():
    h = Hub()
    svc = h.svc
    svc.workflow = WorkflowStore(h.be, now=lambda: 5000)
    # an email connector that can carry a report, and a schedule on each surface
    svc.connectors.upsert_connector(MAIL, now_epoch=1, type="email", name="mail",
                                    config={"to": ["soc@corp.example"]},
                                    secret_ref="secretsmanager://mail", enabled=True)
    svc.workspaces.bind_connector(MAIL, WS, 1)
    h.schedules = {}
    for key, acct in (("vis", A_VIS), ("hid", A_HID), ("org", None)):
        h.schedules[key] = svc.create_report_schedule(
            name=f"weekly-{key}", template="posture", fmt="docx", cadence="weekly",
            connector_id=MAIL, account_id=acct, created_by="root", workspace_id=WS)
    # a workflow rule naming both accounts, and an annotation on each account's finding
    h.rule = svc.create_workflow_rule(WS, {
        "name": "named accounts", "match": {"account_globs": [A_VIS, A_HID]},
        "actions": [{"type": "label", "add": ["seen"]}]}, created_by="root")
    for acct, who in ((A_VIS, "vis-owner"), (A_HID, f"{HID_MARK}-owner")):
        assert svc.annotate_finding(acct, "IAM-01", {"assignee": who}, actor="root")
    return h


def _hidden_in(text: str) -> list:
    return [h for h in (A_HID, HID_MARK) if h in text]


# ── the organisation report ──────────────────────────────────────────────────
def test_the_org_report_inputs_cover_the_members_groups_only(hub):
    vis = hub.svc.visibility_for("carol", WS)
    assert vis is not None
    for template in ("posture", "vulnerability-summary", "compliance-mapping",
                     "pipeline-security"):
        inputs = hub.svc.report_inputs(template, workspace_id=WS, visible=vis)
        text = json.dumps(inputs, default=str)
        assert _hidden_in(text) == [], (template, _hidden_in(text))
        assert inputs["scanned"] == [A_VIS]
        assert inputs["visibility"]["restricted"] is True


def test_the_org_report_inputs_are_whole_for_an_unrestricted_member(hub):
    inputs = hub.svc.report_inputs("posture", workspace_id=WS)
    assert sorted(inputs["scanned"]) == sorted([A_VIS, A_HID])
    assert "visibility" not in inputs


def _docx_text(content: bytes) -> str:
    with zipfile.ZipFile(io.BytesIO(content)) as z:
        return "".join(z.read(n).decode("utf-8", "replace") for n in z.namelist()
                       if n.endswith(".xml"))


def test_the_org_report_route_renders_the_subset_and_says_so(hub):
    r = hub.client("carol", "admin").get("/org/reports/posture.docx")
    assert r.status_code == 200, r.text
    assert r.headers.get(V.HEADER) == V.RESTRICTED
    text = _docx_text(r.content)
    assert _hidden_in(text) == []
    assert "restricted to visibility group team-vis" in text


def test_a_restricted_members_account_report_carries_the_header_too(hub):
    """A report is returned as its own Response, which does not inherit the header the
    role gate sets; both report routes set it themselves."""
    r = hub.client("carol", "admin").get(f"/accounts/{A_VIS}/reports/posture.docx")
    assert r.status_code == 200, r.text
    assert r.headers.get(V.HEADER) == V.RESTRICTED
    assert hub.client("root", "admin").get(
        f"/accounts/{A_VIS}/reports/posture.docx").headers.get(V.HEADER) is None


def test_the_org_report_route_is_whole_for_an_unrestricted_member(hub):
    r = hub.client("root", "admin").get("/org/reports/posture.docx")
    assert r.status_code == 200
    assert A_HID in _docx_text(r.content)


# ── report schedules ─────────────────────────────────────────────────────────
def test_a_restricted_member_lists_only_their_accounts_schedules(hub):
    for who, role in (("alice", "auditor"), ("carol", "admin")):
        r = hub.client(who, role).get("/report-schedules")
        assert r.status_code == 200
        ids = {s["schedule_id"] for s in r.json()}
        assert ids == {hub.schedules["vis"]["schedule_id"]}, who
        assert _hidden_in(r.text) == []


def test_an_unrestricted_member_lists_every_schedule(hub):
    r = hub.client("root", "auditor").get("/report-schedules")
    assert {s["schedule_id"] for s in r.json()} == {
        s["schedule_id"] for s in hub.schedules.values()}


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/report-schedules", {"name": "exfil", "template": "posture", "fmt": "pdf",
                                   "cadence": "daily", "connector_id": MAIL}),
    ("POST", "/report-schedules/{org}/send-now", None),
    ("POST", "/report-schedules/{org}/enable", {"enabled": False}),
    ("DELETE", "/report-schedules/{hid}", None),
])
def test_a_restricted_admin_cannot_send_or_change_a_schedule(hub, method, path, body):
    """An organisation schedule mails the WHOLE workspace's report: a restricted admin who
    could create or trigger one would read every hidden account by email."""
    url = path.format(org=hub.schedules["org"]["schedule_id"],
                      hid=hub.schedules["hid"]["schedule_id"])
    r = hub.client("carol", "admin").request(method, url, json=body)
    assert r.status_code == 403, (method, url, r.status_code, r.text)


# ── the finding workflow ─────────────────────────────────────────────────────
def test_workflow_rules_are_scrubbed_of_hidden_accounts(hub):
    c = hub.client("alice", "auditor")
    for url in ("/workflow/rules", f"/workflow/rules/{hub.rule['id']}"):
        r = c.get(url)
        assert r.status_code == 200, (url, r.text)
        assert _hidden_in(r.text) == [], url
        assert A_VIS in r.text, url


def test_workflow_rules_are_whole_for_an_unrestricted_member(hub):
    r = hub.client("root", "auditor").get(f"/workflow/rules/{hub.rule['id']}")
    assert A_HID in r.text


def test_org_annotations_cover_the_members_accounts_and_say_so(hub):
    r = hub.client("alice", "auditor").get("/org/workflow/annotations")
    assert r.status_code == 200
    body = r.json()
    assert {a["account"] for a in body["annotations"]} == {A_VIS}
    assert body["counts"]["assigned"] == 1
    assert body["visibility"]["restricted"] is True
    assert _hidden_in(r.text) == []


def test_org_annotations_are_whole_for_an_unrestricted_member(hub):
    body = hub.client("root", "auditor").get("/org/workflow/annotations").json()
    assert {a["account"] for a in body["annotations"]} == {A_VIS, A_HID}
    assert "visibility" not in body


def test_the_org_api_inventory_covers_the_members_accounts_and_says_so(hub):
    """/org/apis (P6.1) arrived after P0.4: every visible scope's APIs, none of a hidden
    one's, and the subset declared."""
    from engine import cnapp_api_inventory as I
    for acct, mark in ((A_VIS, "vis"), (A_HID, HID_MARK)):
        p = dict(hub.svc.results.get_latest(acct))
        p["api_inventory"] = I.inventory([I.entry(
            provider="aws", entry_id=f"apigw/{mark}", kind="rest", name=f"{mark}-api",
            exposure="public")], provider="aws")
        hub.svc.results.put(acct, p)
    r = hub.client("alice", "auditor").get("/org/apis")
    assert r.status_code == 200, r.text
    names = {e["name"] for e in r.json()["entries"]}
    assert names == {"vis-api"} and _hidden_in(r.text) == []
    assert r.json()["visibility"]["restricted"] is True
    whole = hub.client("root", "auditor").get("/org/apis").json()
    assert {e["name"] for e in whole["entries"]} >= {"vis-api", f"{HID_MARK}-api"}


@pytest.mark.parametrize("method,path", [
    ("POST", "/workflow/rules"), ("PUT", "/workflow/rules/{rule}"),
    ("DELETE", "/workflow/rules/{rule}"), ("POST", "/workflow/statuses"),
])
def test_a_restricted_admin_cannot_change_workspace_workflow(hub, method, path):
    url = path.format(rule=hub.rule["id"])
    r = hub.client("carol", "admin").request(
        method, url, json={"name": "x", "match": {}, "actions": []})
    assert r.status_code == 403, (method, url, r.status_code)


def test_a_hidden_accounts_annotation_is_a_404_like_an_unknown_account(hub):
    c = hub.client("carol", "admin")
    hid = c.get(f"/accounts/{A_HID}/findings/IAM-01/workflow")
    unknown = c.get("/accounts/999999999999/findings/IAM-01/workflow")
    assert hid.status_code == unknown.status_code == 404
    assert hid.json() == unknown.json()
