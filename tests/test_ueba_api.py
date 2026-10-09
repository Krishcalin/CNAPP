"""POST /accounts/{id}/behavior/ingest — UEBA-lite end to end through the hub: a CloudTrail
window in, behavioural anomalies folded as 'ueba' detections, each queryable as an incident
with its ATT&CK technique. Pins the whole path: engine -> normalize -> verdict/store -> detail.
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
ROLE = "arn:aws:iam::111111111111:role/app"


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


import calendar
import time as _time

SPLIT = calendar.timegm(_time.strptime("2026-01-15T00:00:00", "%Y-%m-%dT%H:%M:%S"))


def _ct(name, region="us-east-1", svc="ec2.amazonaws.com", ip="203.0.113.5", when="2026-01-02T14:30:00Z"):
    return {"userIdentity": {"type": "AssumedRole", "arn": ROLE}, "eventName": name,
            "eventSource": svc, "awsRegion": region, "sourceIPAddress": ip, "eventTime": when}


def _window(deviation):
    # 6 baseline events BEFORE the split, one deviating event AFTER it
    return [_ct(f"Describe{i}") for i in range(6)] + [deviation]


def test_behavior_ingest_flags_new_region():
    svc = _svc()
    c = _client(svc)
    _account(svc, c)
    window = _window(_ct("RunInstances", region="eu-west-1", when="2026-02-01T14:30:00Z"))
    r = c.post(f"/accounts/{ACCT}/behavior/ingest",
               json={"cloudtrail": window, "split_epoch": SPLIT}, headers=_hdr())
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["anomalies"] >= 1 and "new-region" in body["anomaly_types"]


def test_behavior_detection_is_an_attack_mapped_incident_detail():
    svc = _svc()
    c = _client(svc)
    _account(svc, c)
    window = _window(_ct("CreateUser", svc="iam.amazonaws.com", when="2026-02-01T14:30:00Z"))
    c.post(f"/accounts/{ACCT}/behavior/ingest",
           json={"cloudtrail": window, "split_epoch": SPLIT}, headers=_hdr())
    dets = svc.list_detections(ACCT)
    ueba = [d for d in dets if d.get("source") == "ueba"]
    assert ueba, "no ueba detection stored"
    did = ueba[0]["detection_id"]
    d = c.get(f"/accounts/{ACCT}/incidents/{did}", headers=_hdr())
    assert d.status_code == 200, d.text
    detail = d.json()
    assert detail["category"] == "discovery"            # new-service -> discovery
    assert detail["attack"] and all("technique_id" in a for a in detail["attack"])
