"""Security Command Center findings on a GCP scope (engine/gcp_cdr, the hub's scope
detection routes).

A finding is normalised onto the shared Detection, joined to the scope's graph by its own
Cloud Asset Inventory name, folded as THREAT_ON and re-ranked with the GCP vocabulary over
every project admin; a finding on an internet-to-admin path is an incident, one on an
unexposed instance is not, one about a resource the scope's graph does not hold is
unmapped and never folded elsewhere. The hub refuses a source of another cloud.
"""
import ast
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_graph as XG                                         # noqa: E402
import _gcp_discovery as DISC                                            # noqa: E402
from engine import cnapp_signals                                         # noqa: E402
from engine import gcp_cdr as CDR                                        # noqa: E402
from engine import gcp_checks as C                                       # noqa: E402
from engine import gcp_graph as GG                                       # noqa: E402
from engine import gcp_inventory as I                                    # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BASTION = f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/us-central1-a/instances/bastion-1"
WEB1 = f"//compute.googleapis.com/projects/{F.PROJECT_ID}/zones/us-central1-a/instances/web-1"
PII = "//storage.googleapis.com/acme-pii"
SA_RES = f"//iam.googleapis.com/projects/{F.PROJECT_ID}/serviceAccounts/{XG.ADMIN_SA}"


def finding(name="organizations/123456789012/sources/555/findings/f1", *, resource=BASTION,
            category="Malware: Bad IP", severity="HIGH", state="ACTIVE", mute="UNDEFINED",
            finding_class="THREAT", envelope=False):
    f = {"name": name, "parent": "organizations/123456789012/sources/555", "resourceName": resource,
         "state": state, "category": category, "severity": severity, "mute": mute,
         "findingClass": finding_class, "eventTime": "2026-01-01T00:00:00Z",
         "createTime": "2025-12-31T23:00:00Z", "externalUri": "https://console.cloud.google.com/x",
         "moduleName": "MALWARE_BAD_IP",
         "mitreAttack": {"primaryTactic": "COMMAND_AND_CONTROL", "primaryTechniques": ["T1071"]},
         "sourceProperties": {"ipAddress": "203.0.113.9"}}
    if not envelope:
        return f
    return {"notificationConfigName": "organizations/123456789012/notificationConfigs/ow",
            "finding": f, "resource": {"name": resource, "projectName": f"projects/{F.PROJECT}",
                                       "type": "google.compute.Instance"}}


@pytest.fixture(scope="module")
def graph_dict():
    snap = I.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    return C.evaluate(snap).graph.to_dict()


# ── the normaliser ───────────────────────────────────────────────────────────────────
def test_a_finding_and_its_pubsub_envelope_normalise_the_same_way():
    bare = CDR.normalize_scc(finding())
    wrapped = CDR.normalize_scc(finding(envelope=True))
    assert bare.id == wrapped.id == "scc:organizations/123456789012/sources/555/findings/f1"
    assert bare.source == "scc" and bare.type == "Malware: Bad IP" and bare.band == "High"
    assert bare.severity == 7.5 and bare.resource_arn == BASTION and bare.first_seen == "2026-01-01T00:00:00Z"
    assert bare.evidence["primary_tactic"] == "COMMAND_AND_CONTROL" and bare.evidence["primary_techniques"] == ["T1071"]
    assert wrapped.evidence["resource_type"] == "google.compute.Instance"
    assert wrapped.evidence["project"] == f"projects/{F.PROJECT}" and bare.evidence["project"] == ""


def test_inactive_muted_and_nameless_findings_are_not_detections():
    assert CDR.normalize_scc(finding(state="INACTIVE")) is None
    assert CDR.normalize_scc(finding(mute="MUTED")) is None
    assert CDR.normalize_scc({"category": "x"}) is None
    low = CDR.normalize_scc(finding(severity="LOW"))
    assert low.severity == 2.0 and low.band == "Low"
    assert CDR.normalize_scc(finding(severity="")).band == "Unknown"


def test_the_source_is_registered_as_a_gcp_signal_and_carries_no_content_keys():
    assert cnapp_signals.SOURCES["scc"] == "gcp"
    d = CDR.normalize_scc(finding())
    assert not any(cnapp_signals.is_content_key(k) for k in d.evidence)


def test_every_field_the_normaliser_reads_is_in_the_security_command_center_schema():
    """The same oracle the inventory checks answer to: Google's discovery document, vendored."""
    tree = DISC.load("securitycenter", "v1")
    assert tree is not None, "run tests/_gcp_discovery_refresh.py securitycenter.v1"
    declared = set()
    for schema in ("Finding", "Resource", "MitreAttack"):
        declared |= set(tree["schemas"][schema].get("properties", {}))
    src = open(os.path.join(ROOT, "engine", "gcp_cdr.py"), encoding="utf-8").read()
    keys = set()
    for node in ast.walk(ast.parse(src)):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "get" and node.args
                and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            keys.add(node.args[0].value)
    keys -= set(CDR.ENVELOPE_KEYS)
    keys -= set(CDR.PUSH_KEYS)       # Pub/Sub's push delivery around the envelope, not a finding
    keys -= {"kind", "props"}        # graph node fields, read off the SecurityGraph, not a finding
    unknown = sorted(k for k in keys if k not in declared)
    assert unknown == [], f"keys no Security Command Center schema declares: {unknown}"


# ── resolution and escalation on the GCP graph ───────────────────────────────────────
def test_a_finding_on_an_exposed_privileged_instance_is_an_incident(graph_dict):
    verdicts, incidents, g = CDR.compute_verdicts(graph_dict, [CDR.normalize_scc(finding())])
    v = next(iter(verdicts.values()))
    assert v["mapping_status"] == "resolved" and v["node_id"] == BASTION and v["node_kind"] == "GceInstance"
    assert v["on_attack_path"] and v["incident"] and v["reachable_from_internet"]
    assert v["driving_path"].startswith("internet -> ") and "ow:gcp:admin:" in v["driving_path"]
    assert incidents == [v] and v["priority_score"] >= 80
    assert g.has_out_edge(f"cdr:{v['id']}", "THREAT_ON")


def test_a_finding_on_an_unexposed_instance_ranks_by_its_band_and_is_no_incident(graph_dict):
    verdicts, incidents, _ = CDR.compute_verdicts(graph_dict, [CDR.normalize_scc(finding(resource=WEB1))])
    v = next(iter(verdicts.values()))
    assert v["mapping_status"] == "resolved" and not v["on_attack_path"] and not v["incident"]
    assert v["priority_score"] == 40 and v["priority_band"] in ("LOW", "MEDIUM")
    assert incidents == []


def test_a_finding_on_a_classified_store_is_an_incident_even_off_path(graph_dict):
    verdicts, incidents, _ = CDR.compute_verdicts(graph_dict, [CDR.normalize_scc(
        finding(resource=PII, category="Exfiltration: Cloud Storage", severity="MEDIUM"))])
    v = next(iter(verdicts.values()))
    assert v["hits_crown_node"] and v["incident"] and v["priority_score"] >= 55


def test_a_service_account_resource_resolves_to_its_identity_node(graph_dict):
    verdicts, _, _ = CDR.compute_verdicts(graph_dict, [CDR.normalize_scc(
        finding(resource=SA_RES, category="Persistence: IAM Anomalous Grant", severity="CRITICAL"))])
    v = next(iter(verdicts.values()))
    assert v["node_id"] == GG.sa_node(XG.ADMIN_SA) and v["node_kind"] == "GcpServiceAccount"
    assert v["on_attack_path"] and v["incident"], "the owner account sits on bastion-1's admin path"


def test_a_resource_the_scope_does_not_hold_is_unmapped_never_folded_elsewhere(graph_dict):
    other = "//compute.googleapis.com/projects/someone-else/zones/us-east1-b/instances/theirs"
    verdicts, incidents, g = CDR.compute_verdicts(graph_dict, [CDR.normalize_scc(finding(resource=other))])
    v = next(iter(verdicts.values()))
    assert v["mapping_status"] == "unmapped" and v["node_id"].startswith("cdr:unmapped:")
    assert not v["incident"] and incidents == []
    assert g.node(other) is None, "no node was invented for another scope's resource"


def test_without_a_scan_reachability_collapses_honestly():
    verdicts, incidents, _ = CDR.compute_verdicts(None, [CDR.normalize_scc(finding(severity="CRITICAL"))])
    v = next(iter(verdicts.values()))
    assert v["mapping_status"] == "unmapped" and not v["on_attack_path"] and not v["incident"]
    assert v["priority_score"] == 45 and v["driving_path"] is None


# ── the hub ──────────────────────────────────────────────────────────────────────────
def _service(graph):
    from hub import cnapp_connectors as cc
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from store import aws_state
    reg = AccountRegistry.open(":memory:")
    results = InMemoryResultStore()
    results.put(F.ORG_SCOPE, {"account": F.ORG_SCOPE, "graph_full": graph, "attack_paths": [],
                              "finding_catalog": [], "results": []})
    return PlatformService(registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
                           secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
                           connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
                           clock=lambda: 5000)


def test_the_hub_ingests_scc_on_a_gcp_scope_with_the_gcp_engine_and_lists_the_incident(graph_dict):
    svc = _service(graph_dict)
    out = svc.ingest_detection(F.ORG_SCOPE, events=[finding(envelope=True), finding(
        "organizations/123456789012/sources/555/findings/f2", resource=WEB1)], source="scc")
    assert out["accepted"] == 2 and out["normalized"] == 2 and out["mapped"] == 2
    assert out["incident_count"] == 1
    rows = svc.list_detections(F.ORG_SCOPE)
    assert {r["detection_id"] for r in rows} == {"scc:organizations/123456789012/sources/555/findings/f1",
                                                 "scc:organizations/123456789012/sources/555/findings/f2"}
    incidents = svc.list_incidents(F.ORG_SCOPE)
    assert [r["node_id"] for r in incidents] == [BASTION]
    # a refresh re-resolves the stored CAI node ids and keeps the verdicts, and says the
    # bounded path search settled every one of them (tests/test_review_followups.py)
    refreshed = svc.refresh_detection_escalation(F.ORG_SCOPE)
    assert {k: refreshed[k] for k in ("reevaluated", "incident_count")} == {
        "reevaluated": 2, "incident_count": 1}
    assert refreshed["reachability"]["complete"] is True
    assert out["reachability"] == refreshed["reachability"]


def test_the_hub_refuses_a_source_of_another_cloud(graph_dict):
    svc = _service(graph_dict)
    with pytest.raises(ValueError, match="aws signal"):
        svc.ingest_detection(F.ORG_SCOPE, events=[{"Id": "gd-1"}], source="guardduty")
    with pytest.raises(ValueError, match="gcp signal"):
        svc.ingest_detection("111122223333", events=[finding()], source="scc")


def test_the_scope_routes_serve_the_owner_and_hide_the_scope_from_others(graph_dict):
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from hub import cnapp_api, cnapp_scopes
    from hub import cnapp_connectors as cc
    from hub.cnapp_api import Principal
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    from store import aws_state
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="Acme", now_epoch=1)
    ws.create_workspace("ws-b", name="Beta", now_epoch=1)
    results = InMemoryResultStore()
    results.put(F.ORG_SCOPE, {"account": F.ORG_SCOPE, "graph_full": graph_dict, "attack_paths": [],
                              "finding_catalog": [], "results": []})
    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        workspaces=ws, scopes=cnapp_scopes.ScopeStore(reg._be, resolvable_schemes=("secretsmanager://",),
                                                     now=lambda: 1000),
        clock=lambda: 5000)
    svc.scopes.create_connection("ws-a", {
        "provider": "gcp", "environment": "public", "root_scope_kind": "org",
        "root_scope_native_id": F.ORG, "auth_method": "service_account_key",
        "credential_ref": "secretsmanager://gcp/key", "display_name": "acme",
        "trust_binding": {"service_account_email": "scanner@acme-sec.iam.gserviceaccount.com"}})

    def client(ws_id):
        p = Principal(subject=f"admin@{ws_id}", memberships={ws_id: "admin"})
        c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
        c.headers.update({"X-Workspace-Id": ws_id})
        return c
    a, b = client("ws-a"), client("ws-b")
    r = a.post(f"/scopes/{F.ORG_SCOPE}/detections", json={"events": [finding()], "source": "scc"})
    assert r.status_code == 200, r.text
    assert r.json()["incident_count"] == 1
    assert a.get(f"/scopes/{F.ORG_SCOPE}/incidents").json()[0]["node_id"] == BASTION
    assert a.get(f"/scopes/{F.ORG_SCOPE}/detections").json()[0]["source"] == "scc"
    assert a.post(f"/scopes/{F.ORG_SCOPE}/detections/refresh").json()["reevaluated"] == 1
    assert a.post(f"/scopes/{F.ORG_SCOPE}/detections").status_code == 400
    assert a.post(f"/scopes/{F.ORG_SCOPE}/detections",
                  json={"events": [{"Id": "x"}], "source": "guardduty"}).status_code == 400
    # another tenant cannot even learn the scope exists
    assert b.get(f"/scopes/{F.ORG_SCOPE}/incidents").status_code == 404
    assert b.post(f"/scopes/{F.ORG_SCOPE}/detections",
                  json={"events": [finding()], "source": "scc"}).status_code == 404
    assert BASTION not in b.get("/scopes").text
