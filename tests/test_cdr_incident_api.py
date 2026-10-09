"""GET /accounts/{id}/incidents (ATT&CK-labelled list) and
GET /accounts/{id}/incidents/{id} (full detail: ATT&CK + timeline + containment runbook).

Pins that the list rows carry their technique, the detail carries all three parity
pieces, the resource tail is interpolated into the runbook CLI, and an unknown id 404s.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from hub import cnapp_api
from hub.cnapp_api import Principal

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

from store import aws_state  # noqa: E402
from hub.cnapp_registry import AccountRegistry  # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService  # noqa: E402
from hub.cnapp_workspace import WorkspaceStore  # noqa: E402

SUPER = Principal(subject="root", is_superadmin=True)
T0 = 1_700_000_000
WS = "ws-a"
ACCT = "111111111111"


def _svc():
    reg = AccountRegistry.open(":memory:")
    return PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
        secret_reader=lambda r: "x", state=aws_state.StateStore(reg._be),
        workspaces=WorkspaceStore(reg._be), applications=None, clock=lambda: T0)


def _client(svc):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    return TestClient(cnapp_api.create_app(svc, current_principal=lambda: SUPER))


def _hdr():
    return {"X-Workspace-Id": WS}


def _account(svc, c):
    c.post("/workspaces", json={"workspace_id": WS, "name": WS})
    svc.registry.upsert_account(ACCT, now_epoch=T0)
    svc.registry.set_onboarding_status(ACCT, "active", T0)
    svc.registry.bind_account(ACCT, WS, T0)


def _seed(svc, did="d1", **kw):
    v = {"id": did, "source": "guardduty", "type": "CryptoCurrency:EC2/BitcoinTool.B!DNS",
         "title": "EC2 instance querying a crypto-mining domain",
         "node_id": "arn:aws:ec2:us-east-1:111111111111:instance/i-abc", "node_kind": "EC2Instance",
         "node_key": None, "mapping_status": "resolved", "severity": 8.0, "band": "High",
         "on_attack_path": True, "reaches_crown": False, "hits_crown_node": False,
         "reachable_from_internet": True, "priority_score": 72, "priority_band": "HIGH",
         "driving_path": "internet -> arn:aws:ec2:us-east-1:111111111111:instance/i-abc",
         "incident": True, "first_seen": "2026-01-01T00:00:00Z"}
    v.update(kw)
    with svc.state._be.transaction():
        svc.state.upsert_cdr_detection(ACCT, v, T0)


def test_incident_list_is_attack_labelled():
    svc = _svc()
    c = _client(svc)
    _account(svc, c)
    _seed(svc)
    r = c.get(f"/accounts/{ACCT}/incidents", headers=_hdr())
    assert r.status_code == 200, r.text
    rows = r.json()
    assert rows and rows[0]["category"] == "cryptomining"
    assert any(a["technique_id"] == "T1496" for a in rows[0]["attack"])
    assert "timeline" not in rows[0]        # list stays cheap


def test_incident_detail_has_attack_timeline_and_runbook():
    svc = _svc()
    c = _client(svc)
    _account(svc, c)
    _seed(svc)
    r = c.get(f"/accounts/{ACCT}/incidents/d1", headers=_hdr())
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["category"] == "cryptomining"
    assert any(a["technique_id"] == "T1496" for a in d["attack"])
    assert d["timeline"]["detection"]["node_label"] == "i-abc"
    assert d["timeline"]["path"][0]["label"] == "internet"
    assert [p["phase"] for p in d["containment"]["phases"]] == ["Contain", "Eradicate", "Recover"]
    assert any("i-abc" in (s["cli"] or "") for s in d["containment"]["phases"][0]["steps"])


def test_unknown_incident_is_404():
    svc = _svc()
    c = _client(svc)
    _account(svc, c)
    r = c.get(f"/accounts/{ACCT}/incidents/nope", headers=_hdr())
    assert r.status_code == 404
