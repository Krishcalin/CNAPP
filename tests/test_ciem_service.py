"""CIEM service + API layer: service.ciem / org_ciem over the stored graph (escalation /
assume / crown-read edges -> per-principal over-privilege score + findings + right-sizing),
and the GET /accounts/{id}/ciem + /org/ciem routes (auditor-gated, 404 without a scan).
Pure/offline — the deep statement-level engine is covered by test_ciem.py."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from store import aws_state
from hub import cnapp_connectors as cc
from engine.aws_graph import SecurityGraph
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_service import InMemoryResultStore, PlatformService

ACCT = "111122223333"
ROLE = "arn:aws:iam::111122223333:role/app-role"       # escalates + reads crown
QUIET = "arn:aws:iam::111122223333:role/quiet-role"    # no over-privilege signal
USER = "arn:aws:iam::111122223333:user/dev"            # can assume
TARGET = "arn:aws:iam::111122223333:role/target"
ADMIN = "cap:admin:111122223333"
CROWN = "arn:aws:s3:::crown-bucket"


def _graph():
    g = SecurityGraph()
    g.add_node(ADMIN, "AdminCapability")
    g.add_node(CROWN, "S3Bucket", name="crown", crown_jewel=True)
    g.add_node(ROLE, "IAMRole", name="app-role", account=ACCT)
    g.add_node(QUIET, "IAMRole", name="quiet-role", account=ACCT)
    g.add_node(USER, "IAMUser", name="dev", account=ACCT)
    g.add_node(TARGET, "IAMRole", name="target", account=ACCT)
    # app-role escalates to admin (unconditioned) AND reads the crown bucket
    g.add_edge(ROLE, ADMIN, "CAN_PRIVESC_TO", rules=["IAMPE-10"], conditioned=False)
    g.add_edge(ROLE, CROWN, "CAN_READ_DATA")
    # dev user can assume target role
    g.add_edge(USER, TARGET, "CAN_ASSUME")
    return g


def _svc(graph=None):
    reg = AccountRegistry.open(":memory:")
    results = InMemoryResultStore()
    payload = {"account": ACCT, "results": [], "attack_paths": [], "finding_catalog": []}
    if graph is not None:
        payload["graph_full"] = graph.to_dict()
    results.put(ACCT, payload)
    reg.upsert_account(ACCT, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
    reg.set_onboarding_status(ACCT, "active", 1000)
    return PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be), clock=lambda: 5000)


# ── service ──────────────────────────────────────────────────────────────────────
def test_ciem_none_without_scan():
    assert _svc(graph=None).ciem(ACCT) is None


def test_ciem_rollup_scores_and_sorts():
    out = _svc(_graph()).ciem(ACCT)
    assert out["basis"] == "graph"
    assert out["counts"]["principals"] == 4            # 3 roles + 1 user
    assert out["counts"]["privesc"] == 1               # only app-role escalates
    names = [p["name"] for p in out["principals"]]
    assert names[0] == "app-role"                      # worst (privesc + crown read) first
    assert out["principals"][-1]["name"] == "quiet-role" or out["principals"][-1]["risk_score"] == 0


def test_ciem_principal_record_shape():
    out = _svc(_graph()).ciem(ACCT)
    app = next(p for p in out["principals"] if p["name"] == "app-role")
    assert app["privesc"] is True and app["privesc_conditioned"] is False
    assert app["signals"]["crown_reads"] == 1
    assert app["signals"]["privesc_rules"] == ["IAMPE-10"]
    ids = {f["id"] for f in app["over_privilege"]}
    assert {"CIEM-PRIVESC", "CIEM-DATA"} <= ids
    assert app["risk_score"] >= 50                     # 40 privesc + 10 one crown read
    assert app["rightsize"]["basis"] == "graph" and app["rightsize"]["policy"] is None


def test_ciem_assume_signal_on_user():
    out = _svc(_graph()).ciem(ACCT)
    dev = next(p for p in out["principals"] if p["name"] == "dev")
    assert dev["signals"]["assumable"] == 1
    assert dev["privesc"] is False


def test_ciem_quiet_principal_has_no_findings():
    out = _svc(_graph()).ciem(ACCT)
    quiet = next(p for p in out["principals"] if p["name"] == "quiet-role")
    assert quiet["over_privilege"] == [] and quiet["risk_score"] == 0


def test_org_ciem_rollup():
    out = _svc(_graph()).org_ciem()
    assert out["counts"]["principals"] == 4 and out["counts"]["privesc"] == 1
    assert out["accounts"][0]["account"] == ACCT
    assert all(p["account"] == ACCT for p in out["principals"])


def test_org_ciem_names_the_accounts_it_does_not_cover():
    """CA-6: the roll-up is over accounts with a stored graph. An active account with no
    scan, or with a scan that stored no graph, is declared and not silently skipped."""
    svc = _svc(_graph())
    out = svc.org_ciem()
    assert out["accounts_without_scan"] == [] and out["accounts_without_scan_total"] == 0
    assert out["accounts_without_graph"] == [] and out["accounts_without_graph_truncated"] is False
    for acct, payload in (("222233334444", None),
                          ("333344445555", {"account": "333344445555", "results": []})):
        svc.registry.upsert_account(acct, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
        svc.registry.set_onboarding_status(acct, "active", 1000)
        if payload:
            svc.results.put(acct, payload)
    out = svc.org_ciem()
    assert out["counts"]["principals"] == 4                 # the scanned account's, unchanged
    assert out["accounts_without_scan"] == ["222233334444"]
    assert out["accounts_without_scan_total"] == 1
    assert out["accounts_without_graph"] == ["333344445555"]
    assert [a["account"] for a in out["accounts"]] == [ACCT]


# ── API ────────────────────────────────────────────────────────────────────────────
try:
    from hub import cnapp_api
    _HAVE_FASTAPI = cnapp_api._HAVE_FASTAPI
except Exception:
    _HAVE_FASTAPI = False

api = pytest.mark.skipif(not _HAVE_FASTAPI, reason="fastapi not installed")


def _client(svc, role="viewer"):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    return TestClient(cnapp_api.create_app(svc, current_role=lambda: role))


@api
def test_route_ciem_200_and_404():
    ok = _client(_svc(_graph())).get(f"/accounts/{ACCT}/ciem")
    assert ok.status_code == 200 and ok.json()["counts"]["privesc"] == 1
    missing = _client(_svc(graph=None)).get(f"/accounts/{ACCT}/ciem")
    assert missing.status_code == 404


@api
def test_route_org_ciem():
    r = _client(_svc(_graph())).get("/org/ciem")
    assert r.status_code == 200 and r.json()["counts"]["principals"] == 4


if __name__ == "__main__":
    sys.exit(pytest.main([__file__, "-q"]))
