"""The finding workflow's HTTP surface (parity plan P0.5): roles, refusals and tenancy.

Reads are auditor; annotating and the dry-run preview are analyst; rules, the status
vocabulary and an on-demand run are admin (a rule can send a finding to a connector).
Every {id} is workspace-bound and another tenant's id is a 404. The generic route walks in
tests/test_api_v2.py (/workflow) and tests/test_account_routes_scope_isolation.py
(/accounts/{account_id}/...) cover these routes too; this file pins what they cannot.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from hub import cnapp_api                                                   # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

import _workflow_estate as E                                               # noqa: E402

A, B = E.A, E.B


@pytest.fixture
def api():
    from fastapi.testclient import TestClient
    from hub.cnapp_api import Principal
    svc, http, clock = E.hub()

    def client(ws="ws-a", role="admin", *, superadmin=False, header=True):
        p = Principal(subject=f"{role}@{ws}", memberships={} if superadmin else {ws: role},
                      is_superadmin=superadmin)
        c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
        if header:
            c.headers.update({"X-Workspace-Id": ws})
        return c
    client.svc, client.http, client.clock = svc, http, clock
    return client


RULE = {"name": "crit to secops", "match": {"severities": ["CRITICAL"]},
        "actions": [{"type": "assign", "assignee": "team:secops"},
                    {"type": "label", "add": ["pci"]}]}


def test_the_routes_501_when_the_workflow_is_not_wired():
    from fastapi.testclient import TestClient
    from hub.cnapp_api import Principal
    svc, *_ = E.hub(workflow=False)
    p = Principal(subject="a", memberships={"ws-a": "admin"})
    c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
    c.headers.update({"X-Workspace-Id": "ws-a"})
    for method, path in (("GET", "/workflow/rules"), ("GET", "/workflow/statuses"),
                         ("GET", f"/accounts/{A}/workflow/annotations"),
                         ("POST", f"/accounts/{A}/workflow/preview")):
        assert c.request(method, path, json={}).status_code == 501, path


def test_roles(api):
    admin, analyst, auditor = api(), api(role="analyst"), api(role="auditor")
    assert auditor.post("/workflow/rules", json=RULE).status_code == 403
    assert analyst.post("/workflow/rules", json=RULE).status_code == 403
    assert analyst.post("/workflow/statuses", json={"name": "Triaged"}).status_code == 403
    r = admin.post("/workflow/rules", json=RULE)
    assert r.status_code == 201, r.text
    rid = r.json()["id"]
    assert auditor.get(f"/workflow/rules/{rid}").status_code == 200
    assert auditor.get("/workflow/rules").json()[0]["id"] == rid
    assert analyst.post(f"/accounts/{A}/workflow/run").status_code == 403
    assert auditor.post(f"/accounts/{A}/workflow/preview", json={}).status_code == 403
    assert analyst.post(f"/accounts/{A}/workflow/preview", json={}).status_code == 200
    assert auditor.put(f"/accounts/{A}/findings/S3-01/workflow",
                       json={"assignee": "x"}).status_code == 403
    assert analyst.put(f"/accounts/{A}/findings/S3-01/workflow",
                       json={"assignee": "x"}).status_code == 200
    assert admin.post(f"/accounts/{A}/workflow/run").json()["dry_run"] is False


def test_a_closure_status_is_a_400_that_says_why(api):
    admin = api()
    for name in ("Resolved", "Closed", "Fixed", "Risk accepted", "won't fix", "open"):
        r = admin.post("/workflow/statuses", json={"name": name})
        assert r.status_code == 400, name
    r = admin.post("/workflow/statuses", json={"name": "Resolved"})
    assert "rescan" in r.json()["detail"]
    assert admin.post("/workflow/statuses",
                      json={"name": "risk accepted pending approval"}).status_code == 201


def test_a_status_in_use_is_a_409(api):
    admin = api()
    sid = admin.post("/workflow/statuses", json={"name": "Triaged"}).json()["id"]
    admin.post("/workflow/rules", json={**RULE, "actions": [{"type": "set_status",
                                                            "status_id": sid}]})
    r = admin.delete(f"/workflow/statuses/{sid}")
    assert r.status_code == 409 and "crit to secops" in r.json()["detail"]


def test_another_tenant_cannot_see_touch_or_use_a_workspace_s_objects(api):
    a, b = api(), api("ws-b")
    sid = a.post("/workflow/statuses", json={"name": "Triaged"}).json()["id"]
    rid = a.post("/workflow/rules", json=RULE).json()["id"]
    a.put(f"/accounts/{A}/findings/S3-01/workflow",
          json={"assignee": "alice", "status_id": sid, "reason": "seen"})
    for method, path, body in (
            ("GET", f"/workflow/rules/{rid}", None), ("PUT", f"/workflow/rules/{rid}",
                                                     {"enabled": False}),
            ("DELETE", f"/workflow/rules/{rid}", None), ("GET", f"/workflow/statuses/{sid}", None),
            ("PUT", f"/workflow/statuses/{sid}", {"name": "Mine now"}),
            ("DELETE", f"/workflow/statuses/{sid}", None),
            ("GET", f"/accounts/{A}/workflow/annotations", None),
            ("GET", f"/accounts/{A}/workflow/actions", None),
            ("GET", f"/accounts/{A}/findings/S3-01/workflow", None),
            ("PUT", f"/accounts/{A}/findings/S3-01/workflow", {"assignee": "mallory"}),
            ("POST", f"/accounts/{A}/workflow/preview", {}),
            ("POST", f"/accounts/{A}/workflow/run", None)):
        r = b.request(method, path, json=body)
        assert r.status_code == 404, f"{method} {path}: {r.status_code}"
    # ws-b's own lists hold nothing of ws-a's, and a's objects are untouched
    for path in ("/workflow/rules", "/workflow/statuses", "/org/workflow/annotations"):
        text = b.get(path).text
        assert rid not in text and sid not in text and A not in text, path
    assert a.get(f"/workflow/rules/{rid}").json()["enabled"] is True
    ann = a.get(f"/accounts/{A}/findings/S3-01/workflow").json()["annotation"]
    assert ann["assignee"] == "alice" and ann["custom_status"]["name"] == "Triaged"
    # ws-b cannot use ws-a's status or connector in its own rules or annotations
    assert b.post("/workflow/rules", json={**RULE, "actions": [
        {"type": "set_status", "status_id": sid}]}).status_code == 400
    assert b.post("/workflow/rules", json={**RULE, "actions": [
        {"type": "ticket", "connector_id": api.svc.test_ids["jira"]}]}).status_code == 400
    assert b.put(f"/accounts/{B}/findings/S3-01/workflow",
                 json={"status_id": sid, "reason": "x"}).status_code == 400


def test_a_superadmin_with_no_workspace_must_pick_one_before_authoring(api):
    root = api(superadmin=True, header=False)
    assert root.post("/workflow/rules", json=RULE).status_code == 400
    assert root.post("/workflow/statuses", json={"name": "Triaged"}).status_code == 400


def test_annotating_a_finding_the_scan_does_not_hold_is_a_404(api):
    r = api(role="analyst").put(f"/accounts/{A}/findings/NOPE-01/workflow", json={"assignee": "x"})
    assert r.status_code == 404


def test_a_draft_preview_over_http_persists_nothing(api):
    analyst = api(role="analyst")
    r = analyst.post(f"/accounts/{A}/workflow/preview", json={"rule": {
        "name": "draft", "match": {"sections": ["EC2"]},
        "actions": [{"type": "label", "add": ["net"]}]}})
    assert r.status_code == 200 and r.json()["draft"] is True
    assert [(p["check_id"], p["outcome"]) for p in r.json()["actions"]] == [("EC2-07", "apply")]
    assert api().get("/workflow/rules").json() == []
    bad = analyst.post(f"/accounts/{A}/workflow/preview", json={"rule": {"name": "x",
                                                                         "match": {}}})
    assert bad.status_code == 400


def test_a_reasonless_status_change_is_a_400(api):
    a = api()
    sid = a.post("/workflow/statuses", json={"name": "Triaged"}).json()["id"]
    r = a.put(f"/accounts/{A}/findings/S3-01/workflow", json={"status_id": sid})
    assert r.status_code == 400 and "reason" in r.json()["detail"]
