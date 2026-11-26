"""The organization's lists across every cloud, and blast radius for any scope.

* GET /org/findings?clouds=all adds every non-AWS scope's catalog, each row naming its
  provider and scope; the default stays the AWS estate, which the roll-ups that read
  org_findings (MITRE, projects, reports) judge.
* GET /org/scope-paths serves every non-AWS scope's ranked paths under a declared cap,
  each naming its scope, for the org Attack Paths list.
* GET /scopes/{uid}/graph/blast-radius walks any scope's stored graph; an AWS account's
  answer is the account route's, and a scope no scan has reached says scanned: false.
* A scope whose ancestor's scan is also stored is not counted twice.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from hub import cnapp_api                                                # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

from hub import cnapp_worker                                             # noqa: E402
from test_azure_hub_scan import SCOPE, _hub                              # noqa: E402


def _scanned():
    svc, client, cid = _hub()
    a = client("ws-a")
    a.post(f"/scopes/{SCOPE}/scans")
    assert [r["status"] for r in cnapp_worker.drain_once(svc)] == ["done"]
    return svc, client, a


# ── findings ─────────────────────────────────────────────────────────────────
def test_the_default_org_queue_stays_the_aws_estate():
    svc, client, a = _scanned()
    rows = a.get("/org/findings").json()
    assert all(not r.get("account", "").startswith("azure.") for r in rows)
    assert svc.org_findings(workspace_id="ws-a") == rows, "the roll-ups read the same list"


def test_every_cloud_reaches_the_org_queue_naming_its_provider():
    svc, client, a = _scanned()
    rows = a.get("/org/findings", params={"clouds": "all"}).json()
    azure = [r for r in rows if r["provider"] == "azure"]
    assert azure and all(r["scope_uid"] == SCOPE and r["account"] == SCOPE for r in azure)
    catalog = a.get(f"/scopes/{SCOPE}/catalog").json()["findings"]
    assert sorted(r["check_id"] for r in azure) == sorted(e["check_id"] for e in catalog)
    assert all(r.get("provider") for r in rows), "every row names its cloud"
    only = a.get("/org/findings", params={"clouds": "all", "provider": "azure"}).json()
    assert {r["provider"] for r in only} == {"azure"} and len(only) == len(azure)
    assert client("ws-b").get("/org/findings", params={"clouds": "all"}).json() == [], \
        "another workspace sees none of it"


@pytest.mark.parametrize("params,says", [
    ({"clouds": "some"}, "clouds must be"),
    ({"provider": "azure"}, "needs clouds=all"),
    ({"clouds": "all", "provider": "azur"}, "provider must be one of"),
])
def test_a_filter_that_would_read_as_empty_is_a_400(params, says):
    _, client, _ = _hub()
    r = client("ws-a").get("/org/findings", params=params)
    assert r.status_code == 400 and says in r.json()["detail"]


def test_a_scope_under_a_scanned_ancestor_is_not_counted_twice():
    """A management group's scan read the subscription under it, so the subscription's
    own stored scan is not added again (the /org/clouds rule)."""
    svc, client, a = _scanned()
    payload = svc.results.get_latest(SCOPE)
    one = len(svc.org_findings(workspace_id="ws-a", clouds="all"))
    r = a.post("/connections", json={
        "provider": "azure", "environment": "public", "root_scope_kind": "mg",
        "root_scope_native_id": "mg-prod", "auth_method": "client_secret",
        "credential_ref": "secretsmanager://ow/mg", "display_name": "mg",
        "trust_binding": {"tenant_id": "0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55",
                          "client_id": "11111111-2222-3333-4444-555555555555"}})
    assert r.status_code == 201, r.text
    mg = r.json()["root_scope_uid"]
    sub = svc.scopes.add_child_scope(mg, "sub", "9a1f6471-1bf0-4dda-aec3-444455556666")
    sub = sub["scope_uid"] if isinstance(sub, dict) else sub
    svc.results.put(mg, dict(payload))
    svc.results.put(sub, dict(payload))
    rows = svc.org_findings(workspace_id="ws-a", clouds="all")
    assert {r["scope_uid"] for r in rows if r["provider"] == "azure"} == {SCOPE, mg}
    assert len(rows) == 2 * one - len([r for r in rows if r["provider"] == "aws"])
    assert svc.org_scope_paths(workspace_id="ws-a")["scopes_scanned"] == 2


# ── attack paths ─────────────────────────────────────────────────────────────
def test_org_scope_paths_name_their_scope_and_declare_the_cap():
    svc, client, a = _scanned()
    own = a.get(f"/scopes/{SCOPE}/paths").json()["attack_paths"]
    out = a.get("/org/scope-paths").json()
    assert own, "the exposed estate ranks paths"
    assert out["scopes_scanned"] == 1 and out["attack_paths_total"] == len(own)
    assert out["attack_paths_truncated"] is False
    assert all(p["provider"] == "azure" and p["scope_uid"] == SCOPE and p["account"] == SCOPE
               for p in out["attack_paths"])
    scores = [p["score"] for p in out["attack_paths"]]
    assert scores == sorted(scores, reverse=True)
    assert out["critical_attack_paths"] == sum(1 for p in own if p["severity"] == "CRITICAL")
    capped = svc.org_scope_paths(workspace_id="ws-a", limit=1)
    assert len(capped["attack_paths"]) == 1 and capped["attack_paths_truncated"] is (len(own) > 1)
    assert client("ws-b").get("/org/scope-paths").json()["attack_paths"] == []


# ── blast radius ─────────────────────────────────────────────────────────────
def test_blast_radius_walks_a_non_aws_scopes_graph():
    svc, client, a = _scanned()
    path = a.get(f"/scopes/{SCOPE}/paths").json()["attack_paths"][0]
    entry = path["nodes"][1] if path["nodes"][0] == "internet" else path["nodes"][0]
    r = a.get(f"/scopes/{SCOPE}/graph/blast-radius", params={"node": entry})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["scanned"] is True and body["provider"] == "azure" and body["exists"] is True
    assert path["terminal"] in {x["id"] for x in body["reaches"]}, \
        "the ranked path's terminal is in the node's forward reach"
    assert body["internet_reachable"] is (path["nodes"][0] == "internet")
    missing = a.get(f"/scopes/{SCOPE}/graph/blast-radius", params={"node": "no-such"}).json()
    assert missing["exists"] is False
    bare = a.get(f"/scopes/{SCOPE}/graph/blast-radius").json()
    assert bare["exists"] is False and "?node=" in bare["detail"]
    assert client("ws-b").get(f"/scopes/{SCOPE}/graph/blast-radius",
                              params={"node": entry}).status_code == 404


def test_an_unscanned_scope_says_so_rather_than_an_empty_radius():
    _, client, _ = _hub()
    body = client("ws-a").get(f"/scopes/{SCOPE}/graph/blast-radius",
                              params={"node": "x"}).json()
    assert body["scanned"] is False and "reaches" not in body
