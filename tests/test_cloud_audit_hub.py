"""AccuKnox parity P7.1 — Azure / Google Cloud audit logs pushed to the hub
(hub/cnapp_audit_feed, PlatformService.ingest_cloud_audit, POST|GET /scopes/{uid}/cloud-audit).

A forwarder pushes a windowed batch per scope. The hub runs the cloud's rule pack, folds the
detections onto the scope's graph with that cloud's engine, keeps the verdict rows and the
window, and never the records. The coverage view states, source by source, what was read
and what was not: a window no batch covered is a gap, never "no detections".
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import _fake_azure as F                                                  # noqa: E402
import _fake_gcp as FG                                                   # noqa: E402
import _fake_gcp_ext_graph as XG                                         # noqa: E402
from test_cloud_audit_rules import (RG, STORE, T_IN, TENANT, VM_WEB, _kv_get, audit,  # noqa: E402
                                    entry, rest, signin)
from engine import cnapp_cloud_audit as CA                               # noqa: E402
from hub import cnapp_audit_feed as FEED                                 # noqa: E402
from hub.cnapp_k8s_audit import Segment                                  # noqa: E402

ROOT_UID = f"azure.tenant.{TENANT}"
SUB_UID = f"azure.sub.{F.SUB}"
W = (CA.epoch(T_IN) - 60, CA.epoch(T_IN) + 3600)


@pytest.fixture(scope="module")
def azure_graph():
    from engine import azure_checks, azure_inventory as I
    return azure_checks.evaluate(I.collect(F.FakeResourceGraph(F.exposed_estate()),
                                           F.SCOPE)).graph.to_dict()


@pytest.fixture(scope="module")
def gcp_graph():
    from engine import gcp_checks, gcp_inventory as GI
    snap = GI.collect(FG.FakeAssets(FG.exposed_estate()), FG.ORG_SCOPE,
                      clock=lambda: FG.COLLECTED_AT)
    return gcp_checks.evaluate(snap).graph.to_dict()


def _service(azure_graph, gcp_graph, *, ent09=True):
    from hub import cnapp_scopes
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    from store import aws_state
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="Acme", now_epoch=1)
    ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    reg.upsert_account("111111111111", now_epoch=1, alias="aws")
    reg.set_onboarding_status("111111111111", "active", 1)
    reg.bind_account("111111111111", "ws-a", now_epoch=1)
    results = InMemoryResultStore()
    rows = ([{"status": "FAIL", "check_id": "AZ-ENT-09", "resource": "u-admin",
              "message": "Administrator a@contoso.com has no MFA method registered"}]
            if ent09 else [])
    results.put(ROOT_UID, {"account": ROOT_UID, "graph_full": azure_graph, "results": rows})
    results.put(SUB_UID, {"account": SUB_UID, "graph_full": azure_graph, "results": []})
    results.put(FG.ORG_SCOPE, {"account": FG.ORG_SCOPE, "graph_full": gcp_graph, "results": []})
    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
        state=aws_state.StateStore(reg._be), workspaces=ws,
        scopes=cnapp_scopes.ScopeStore(reg._be, resolvable_schemes=("secretsmanager://",),
                                       now=lambda: 1000),
        clock=lambda: 5000)
    svc.scopes.create_connection("ws-a", {
        "provider": "azure", "environment": "public", "root_scope_kind": "tenant",
        "root_scope_native_id": TENANT, "auth_method": "federated_credential",
        "trust_binding": {"tenant_id": TENANT}, "display_name": "contoso"})
    svc.scopes.add_child_scope(ROOT_UID, "sub", F.SUB)
    svc.scopes.create_connection("ws-a", {
        "provider": "gcp", "environment": "public", "root_scope_kind": "org",
        "root_scope_native_id": FG.ORG, "auth_method": "service_account_key",
        "credential_ref": "secretsmanager://gcp/key", "display_name": "acme",
        "trust_binding": {"service_account_email": "scanner@acme-sec.iam.gserviceaccount.com"}})
    return svc


@pytest.fixture
def svc(azure_graph, gcp_graph):
    return _service(azure_graph, gcp_graph)


def _push(svc, uid, source, events, window=W, complete=True):
    # the hub's clock stands at the end of the window being pushed (a forwarder posts a
    # window once it has closed); the tests of the clock bounds set svc.clock themselves
    if type(window[1]) is int and not getattr(svc, "_fixed_clock", False):
        svc.clock = lambda: max(5000, window[1])
    return svc.ingest_cloud_audit(uid, source=source, events=events, start=window[0],
                                  end=window[1], complete=complete)


# ── ingest: rule pack -> the cloud's engine -> the detection store ────────────────────
def test_an_activity_batch_escalates_on_the_azure_graph_and_records_its_window(svc):
    other = STORE.replace(F.SUB, "0b1f6471-1bf0-4dda-aec3-999999999999")
    out = _push(svc, SUB_UID, "azure-activity", [
        rest("Microsoft.Compute/virtualMachines/runCommand/action", f"{VM_WEB}/runCommand"),
        rest("Microsoft.Storage/storageAccounts/listKeys/action", other, eid="e2")])
    assert out["detections"] == 1 and out["incident_count"] == 1
    assert out["foreign"] == 1 and out["foreign_homes_total"] == 1
    assert out["incidents"][0]["on_attack_path"]
    assert out["window"]["complete_recorded"] is True
    assert out["coverage"]["state"] == "read" and out["coverage"]["start"] == W[0]
    rows = svc.list_detections(SUB_UID)
    assert [r["source"] for r in rows] == ["azure-activity"]
    (inc,) = svc.list_incidents(SUB_UID)
    assert inc["category"] == "execution" and inc["attack"][0]["technique_id"] == "T1651"


def test_a_redelivered_batch_is_an_idempotent_refresh(svc):
    batch = [rest("Microsoft.Compute/virtualMachines/runCommand/action", f"{VM_WEB}/runCommand")]
    _push(svc, SUB_UID, "azure-activity", batch)
    _push(svc, SUB_UID, "azure-activity", batch)
    assert len(svc.list_detections(SUB_UID)) == 1


def test_an_unmapped_detection_re_resolves_when_a_scan_draws_its_resource(svc, azure_graph):
    target = f"{RG}/Microsoft.Storage/storageAccounts/newstore"
    _push(svc, SUB_UID, "azure-activity", [
        rest("Microsoft.Storage/storageAccounts/listKeys/action", target, oid="nobody")])
    (row,) = svc.list_detections(SUB_UID)
    assert row["mapping_status"] == "unmapped" and row["node_key"] == target.lower()
    grown = json.loads(json.dumps(azure_graph))
    grown["nodes"].append({"id": target.lower(), "kind": "AzureStorageAccount", "name": "newstore",
                           "crown_jewel": True})
    svc.results.put(SUB_UID, {"account": SUB_UID, "graph_full": grown, "results": []})
    assert svc.refresh_detection_escalation(SUB_UID)["incident_count"] == 1
    (row,) = svc.list_detections(SUB_UID)
    assert row["mapping_status"] == "resolved" and row["node_id"] == target.lower()


def test_entra_belongs_to_the_root_scope_and_reads_the_admins_the_scan_found(svc):
    with pytest.raises(ValueError, match=f"root scope {ROOT_UID}"):
        _push(svc, SUB_UID, "entra", [signin("u-admin")])
    out = _push(svc, ROOT_UID, "entra", [signin("u-admin"), signin("u-other", sid="s2")])
    assert out["detections"] == 1 and out["undetermined"] == {}
    (row,) = svc.list_detections(ROOT_UID)
    assert row["type"] == "entra:entra-admin-no-mfa-signin"


def test_without_an_az_ent_09_verdict_the_admin_rule_says_it_could_not_judge(azure_graph, gcp_graph):
    svc = _service(azure_graph, gcp_graph, ent09=False)
    out = _push(svc, ROOT_UID, "entra", [signin("u-admin")])
    assert out["detections"] == 0 and out["undetermined"] == {"entra-admin-no-mfa-signin": 1}


def test_a_gcp_batch_from_pubsub_escalates_on_the_gcp_graph(svc):
    import base64
    key = entry("google.iam.admin.v1.CreateServiceAccountKey", "iam.googleapis.com",
                "projects/-/serviceAccounts/1", principal="someone@acme.example",
                request={"name": f"projects/-/serviceAccounts/{XG.ADMIN_SA}"})
    push = {"message": {"data": base64.b64encode(json.dumps(key).encode()).decode(),
                        "messageId": "1"}, "subscription": "projects/p/subscriptions/ow"}
    out = _push(svc, FG.ORG_SCOPE, "gcp-audit", [push, entry(
        "google.logging.v2.ConfigServiceV2.DeleteSink", "logging.googleapis.com",
        "projects/other/sinks/s", project="not-ours", insert="i2")])
    assert out["detections"] == 1 and out["incident_count"] == 1
    assert out["unverified"] == 1, "a project the org scan never drew is not placed"
    assert out["window"]["complete_recorded"] is False, "an unplaced record may have been ours"
    assert "could not be read or placed" in out["window"]["why_not_complete"]


# ── refusals ─────────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("uid, source, match", [
    (SUB_UID, "gcp-audit", "is a gcp log"), (FG.ORG_SCOPE, "azure-activity", "is a azure log"),
    ("111111111111", "azure-activity", "this is a aws scope"), (SUB_UID, "cloudtrail", "unknown")])
def test_a_source_of_another_cloud_is_refused(svc, uid, source, match):
    with pytest.raises(ValueError, match=match):
        _push(svc, uid, source, [])


def test_the_detection_route_points_an_audit_feed_at_its_own_route(svc):
    with pytest.raises(ValueError, match="cloud-audit"):
        svc.ingest_detection(SUB_UID, events=[], source="azure-activity")


@pytest.mark.parametrize("window", [(0, 10), (20, 10), (True, 10)])
def test_a_bad_window_is_refused(svc, window):
    with pytest.raises(ValueError, match="window"):
        _push(svc, SUB_UID, "azure-activity", [], window=window)


def test_an_oversized_or_undecodable_batch_is_refused_and_records_no_window(svc, monkeypatch):
    monkeypatch.setattr(CA, "MAX_EVENTS_PER_BATCH", 2)
    with pytest.raises(ValueError, match="at most 2"):
        _push(svc, SUB_UID, "azure-activity", [{}, {}, {}])
    with pytest.raises(ValueError, match="once its wrappers"):
        _push(svc, SUB_UID, "azure-activity", [{"records": [{}, {}, {}]}])
    with pytest.raises(ValueError, match="base64"):
        _push(svc, FG.ORG_SCOPE, "gcp-audit", [{"message": {"data": "!!"}, "subscription": "s"}])
    assert svc.cloud_audit_coverage(FG.ORG_SCOPE)["feeds"][0]["state"] == "unread"
    assert svc.list_detections(FG.ORG_SCOPE) == []


# ── coverage: a gap is never "no detections" ─────────────────────────────────────────
def test_with_no_batch_every_feed_is_unread_and_says_so(svc):
    cov = svc.cloud_audit_coverage(ROOT_UID)
    assert [f["source"] for f in cov["feeds"]] == ["azure-activity", "entra"]
    assert all(f["state"] == "unread" for f in cov["feeds"])
    assert "not that nothing happened" in cov["feeds"][0]["statement"]
    sub = svc.cloud_audit_coverage(SUB_UID)
    assert [f["state"] for f in sub["feeds"]] == ["unread", "not_applicable"]
    assert svc.cloud_audit_coverage("111111111111")["state"] == "not_applicable"


def test_a_window_no_batch_covered_is_listed_as_a_gap(svc):
    _push(svc, SUB_UID, "azure-activity", [], window=(1000, 2000))
    _push(svc, SUB_UID, "azure-activity", [], window=(5000, 6000))
    (cov, _entra) = svc.cloud_audit_coverage(SUB_UID)["feeds"]
    assert cov["state"] == "read" and (cov["start"], cov["end"]) == (5000, 6000)
    assert cov["gaps"] == [{"start": 2000, "end": 5000}] and cov["gaps_total"] == 1
    assert "each listed gap, nothing was read" in cov["statement"]


def test_a_batch_not_declared_complete_makes_the_feed_partial(svc):
    _push(svc, SUB_UID, "azure-activity", [], window=(1000, 2000))
    _push(svc, SUB_UID, "azure-activity", [], window=(2000, 3000), complete=False)
    (cov, _entra) = svc.cloud_audit_coverage(SUB_UID)["feeds"]
    assert cov["state"] == "partial" and cov["partial_windows"] == [{"start": 2000, "end": 3000}]
    assert "proves nothing" in cov["statement"]


def test_a_complete_claim_is_recorded_only_when_every_record_was_read(svc):
    out = _push(svc, SUB_UID, "azure-activity", [{"operationName": 7}])
    assert out["malformed"] == 1 and out["window"]["complete_recorded"] is False
    assert out["coverage"]["state"] == "partial"


def test_the_coverage_assessment_merges_contiguous_windows():
    segs = [Segment(100, 200, True), Segment(230, 300, True), Segment(1000, 1100, True)]
    a = FEED.assess("gcp-audit", segs)
    assert (a["state"], a["start"], a["end"]) == ("read", 1000, 1100)
    assert a["gaps"] == [(300, 1000)], "a 30 s seam is within the slack; 700 s is a gap"


# ── raw records are never stored ─────────────────────────────────────────────────────
def test_no_record_field_reaches_the_database(svc):
    body = {"Properties": {"RoleDefinitionId": f"/providers/x/roleDefinitions/{F.OWNER}",
                           "PrincipalId": "pid-new", "Description": "BODY-MARKER"}}
    _push(svc, SUB_UID, "azure-activity", [
        rest("Microsoft.Authorization/roleAssignments/write",
             f"/subscriptions/{F.SUB}/providers/Microsoft.Authorization/roleAssignments/r",
             body=body),
        *[_kv_get(f"s{i}", n=i) for i in range(5)]])
    _push(svc, ROOT_UID, "entra", [signin("u-admin"),
                                   audit("Add member to role", targets=[{"id": "u", "type": "User"}],
                                         modified=[("Role.TemplateId", "",
                                                    '"62e90394-69f5-4237-9190-012177145e10"')])])
    assert len(svc.list_detections(SUB_UID)) == 2 and len(svc.list_detections(ROOT_UID)) == 2
    be = svc.registry._be
    dump = []
    for t in be.query_all("SELECT name FROM sqlite_master WHERE type='table'"):
        dump += [json.dumps(dict(r), default=str) for r in be.query_all(f"SELECT * FROM {t['name']}")]
    text = "\n".join(dump)
    for marker in ("BODY-MARKER", "UA-MARKER", "TOKEN-ID-MARKER", "QUERY-MARKER",
                   "requestbody", "api-version"):
        assert marker not in text, marker


# ── the routes ───────────────────────────────────────────────────────────────────────
def _client(svc, ws_id, role="admin"):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from hub import cnapp_api
    from hub.cnapp_api import Principal
    p = Principal(subject=f"{role}@{ws_id}", memberships={ws_id: role})
    c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
    c.headers.update({"X-Workspace-Id": ws_id})
    return c


def _body(source="azure-activity", events=None, complete=True):
    return {"source": source, "window": {"start": W[0], "end": W[1], "complete": complete},
            "events": events if events is not None else [
                rest("Microsoft.Compute/virtualMachines/runCommand/action", f"{VM_WEB}/runCommand")]}


def test_the_ingest_tier_posts_an_auditor_reads_and_another_tenant_sees_nothing(svc):
    svc.clock = lambda: W[1]
    ingest, auditor = _client(svc, "ws-a", "ingest"), _client(svc, "ws-a", "auditor")
    other = _client(svc, "ws-b", "admin")
    path = f"/scopes/{SUB_UID}/cloud-audit"
    assert auditor.post(path, json=_body()).status_code == 403
    r = ingest.post(path, json=_body())
    assert r.status_code == 200, r.text
    assert r.json()["incident_count"] == 1
    assert auditor.get(path).json()["feeds"][0]["state"] == "read"
    assert other.post(path, json=_body()).status_code == 404
    assert other.get(path).status_code == 404
    assert ingest.post(path).status_code == 400
    assert ingest.post(path, json=_body(source="gcp-audit")).status_code == 400
    assert ingest.post(f"/scopes/{ROOT_UID}/cloud-audit",
                       json=_body(source="entra", events=[signin("u-admin")])).status_code == 200
    assert ingest.post(path, json=_body(source="entra")).status_code == 400


def test_the_coverage_view_reads_a_bounded_number_of_windows_and_says_how_many_it_left(svc):
    for i in range(4):
        _push(svc, SUB_UID, "azure-activity", [], window=(1000 + i * 100, 1100 + i * 100))
    segs, total = svc.audit_feed.segments(SUB_UID, "azure-activity", limit=2)
    assert total == 4 and [(s.start, s.end) for s in segs] == [(1200, 1300), (1300, 1400)]
    (cov, _e) = svc.cloud_audit_coverage(SUB_UID)["feeds"]
    assert cov["batches_total"] == 4 and cov["older_batches_not_assessed"] == 0
    assert (cov["start"], cov["end"]) == (1000, 1400)


def test_the_feed_ledger_key_cannot_collide_with_a_kubernetes_scope():
    with pytest.raises(ValueError):
        FEED.CloudAuditStore(None).key("k8s.cluster.x|azure-activity", "azure-activity")
    assert FEED.CloudAuditStore(None).key(SUB_UID, "azure-activity") == f"{SUB_UID}|azure-activity"


# ── the forwarder recipes post the contract the route takes ──────────────────────────
DEPLOY = os.path.join(os.path.dirname(HERE), "deploy", "cloud-audit")


def _read(rel):
    with open(os.path.join(DEPLOY, rel), encoding="utf-8") as fh:
        return fh.read()


def test_the_forwarder_recipes_post_the_contract_the_route_takes(svc):
    pytest.importorskip("fastapi")
    import re
    from hub import cnapp_api
    app = cnapp_api.create_app(svc)
    schemas = app.openapi()["components"]["schemas"]
    assert set(schemas["CloudAuditReq"]["properties"]) == {"source", "window", "events"}
    assert set(schemas["K8sAuditWindow"]["properties"]) == {"start", "end", "complete"}
    assert "/scopes/{scope_uid}/cloud-audit" in {getattr(r, "path", "") for r in app.routes}
    for rel in ("azure/forwarder.py", "gcp/forward.sh"):
        src = _read(rel)
        assert "/api/scopes/" in src and "/cloud-audit" in src, rel
        for key in ("source", "window", "start", "end", "complete", "events"):
            assert re.search(rf"\b{key}\b", src), (rel, key)
        assert "OW_INGEST_TOKEN" in src, rel
        assert not re.search(r"Bearer [A-Za-z0-9._\-]{12,}", src), f"{rel}: a literal token"
    # the setup scripts take the token on stdin, never as an argument
    assert "--file /dev/stdin" in _read("azure/setup.sh")
    assert "--data-file=-" in _read("gcp/setup.sh")


def test_the_readme_names_every_rule_and_every_source():
    from engine import azure_cdr_rules as AZ, gcp_cdr_rules as GC
    text = _read("README.md")
    rules = ([r.id for r in AZ.ACTIVITY_RULES + AZ.ACTIVITY_BURSTS]
             + [r.id for r in AZ.entra_rules(None) + AZ.ENTRA_BURSTS]
             + [r.id for r in GC.RULES + GC.BURSTS])
    missing = [r for r in rules if f"`{r}`" not in text]
    assert missing == []
    for source in FEED.ALL_SOURCES:
        assert f"`{source}`" in text


# ── the adversarial pass: what a batch may declare, and what a later one may undo ─────
def test_a_window_in_the_future_too_long_or_too_old_is_refused_and_records_nothing(svc):
    svc._fixed_clock = True
    now = W[1]
    svc.clock = lambda: now
    for window, why in [((now, now + FEED.CLOCK_SLACK + 1), "future"),
                        ((now - FEED.MAX_WINDOW_SECONDS - 1, now), "at most"),
                        ((now - FEED.MAX_BACKFILL_SECONDS - 10, now - FEED.MAX_BACKFILL_SECONDS),
                         "days ago")]:
        with pytest.raises(ValueError, match=why):
            _push(svc, SUB_UID, "azure-activity", [], window=window)
    # one batch cannot declare years of coverage: nothing was recorded
    assert svc.cloud_audit_coverage(SUB_UID)["feeds"][0]["state"] == "unread"
    # a forwarder a few minutes ahead of the hub is still taken
    _push(svc, SUB_UID, "azure-activity", [], window=(now - 60, now + FEED.CLOCK_SLACK))


def test_a_later_copy_of_a_record_cannot_lower_what_an_earlier_one_recorded(svc):
    """A detection id is one record and one rule. A forged or re-sent copy of the record
    that states a milder fact must not overwrite the stored severity."""
    grant = lambda role: [entry(                                         # noqa: E731
        "SetIamPolicy", "cloudresourcemanager.googleapis.com", f"projects/{FG.PROJECT_ID}",
        deltas=[("ADD", role, "user:eve@example.com")])]
    _push(svc, FG.ORG_SCOPE, "gcp-audit", grant("roles/owner"))
    (first,) = svc.list_detections(FG.ORG_SCOPE)
    assert first["severity"] == 9.0
    _push(svc, FG.ORG_SCOPE, "gcp-audit", grant("roles/editor"))
    (after,) = svc.list_detections(FG.ORG_SCOPE)
    assert after["severity"] == 9.0 and after["band"] == "Critical"


def test_an_aws_account_is_refused_before_any_batch_is_read(svc):
    with pytest.raises(ValueError, match="aws"):
        _push(svc, "111111111111", "gcp-audit", [])
