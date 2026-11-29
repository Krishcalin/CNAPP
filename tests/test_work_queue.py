"""cnapp_workqueue and GET /org/workqueue: every open finding in one order.

The order is lexicographic over facts the hub already holds, and every row says why it is
where it is. The tests pin the ways one list could mislead:

  * a weighted score of its own standing in for the published risk model
  * an account with no path list ranked as if none of its findings were on a path
  * an open WARN (a check that could not answer) ranked as work, or silently dropped
  * a finding under an approved exception dropped from the list, or ranked as a breach
  * a waiver in one account pausing the same-keyed finding in another
  * a capped list whose summary counts only the rows it carries
  * another workspace's findings in the queue
"""
import os
import re
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import cnapp_workqueue as wq  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = 1_700_000_000
DAY = 86_400


def _item(key, sev="HIGH", age=1, path=None, exploited=0, sla="within", acct="111111111111", **over):
    return {"account": acct, "finding_key": key, "check_id": key.split("|")[0], "severity": sev,
            "first_seen_epoch": NOW - age * DAY, "path": path, "exploited": exploited,
            "sla": {"state": sla, "remaining_seconds": -3 * DAY if sla == "breached" else 2 * DAY},
            "owner": {"app_id": None}, **over}


PATH = {"score": 80, "paths": 2, "kev": False, "severity": "CRITICAL", "terminal": "t", "terminal_kind": "admin"}


# ── the order ───────────────────────────────────────────────────────────────

def test_the_tiers_are_taken_in_order():
    rows = wq.rank([
        _item("SEV|a", sev="CRITICAL"),
        _item("SLA|a", sev="LOW", sla="breached"),
        _item("KEV|a", sev="LOW", exploited=1),
        _item("PATH|a", sev="LOW", path=PATH),
    ], NOW)
    assert [(r["finding_key"], r["tier"], r["rank"]) for r in rows] == [
        ("PATH|a", "path", 1), ("KEV|a", "exploited", 2), ("SLA|a", "sla", 3), ("SEV|a", "severity", 4)]


def test_within_a_tier_the_next_fact_decides():
    rows = wq.rank([
        _item("P1|a", path={**PATH, "score": 60}), _item("P2|a", path={**PATH, "score": 95}),
        _item("B|a", sla="approaching"), _item("A|a", sla="breached"),
        _item("OLD|a", sev="MEDIUM", age=40), _item("NEW|a", sev="MEDIUM", age=2),
    ], NOW)
    assert [r["finding_key"] for r in rows] == ["P2|a", "P1|a", "A|a", "B|a", "OLD|a", "NEW|a"]


def test_a_paused_clock_stays_on_the_list_at_the_back_of_its_tier_and_says_so():
    rows = wq.rank([_item("PAUSED|a", sev="CRITICAL", sla="paused"), _item("OPEN|a", sev="LOW")], NOW)
    assert [r["finding_key"] for r in rows] == ["OPEN|a", "PAUSED|a"]
    assert "Its SLA clock is paused by an approved exception." in rows[1]["why"]


def test_every_row_says_why_in_the_order_of_the_tiers():
    r = wq.rank([_item("X|a", sev="CRITICAL", age=20, path=PATH, exploited=2, sla="breached")], NOW)[0]
    assert r["why"] == [
        "Drives 2 ranked attack paths; the highest scores 80.",
        "2 known-exploited vulnerabilities are recorded on this resource.",
        "Past its SLA window by 3 days.",
        "Critical severity, open 20 days.",
    ]


def test_the_order_is_stable_and_total():
    items = [_item(f"K{i}|a") for i in range(5)] + [_item("K0|a", acct="222222222222")]
    a = [(r["account"], r["finding_key"]) for r in wq.rank(items, NOW)]
    b = [(r["account"], r["finding_key"]) for r in wq.rank(list(reversed(items)), NOW)]
    assert a == b and len(set(a)) == 6


# ── the path index ──────────────────────────────────────────────────────────

def test_the_best_path_a_check_drives_and_how_many():
    idx = wq.path_index([
        {"score": 60, "driving_findings": ["ATTACK-01", "VULN-02:CVE-2021-44228"]},
        {"score": 90, "driving_findings": ["ATTACK-01"], "kev": True},
    ])
    assert idx["ATTACK-01"]["score"] == 90 and idx["ATTACK-01"]["paths"] == 2
    assert idx["VULN-02"]["score"] == 60 and idx["VULN-02"]["paths"] == 1
    twice = wq.path_index([{"score": 70, "driving_findings": ["VULN-02:CVE-a", "VULN-02:CVE-b"]}])
    assert twice["VULN-02"]["paths"] == 1


def test_no_path_list_is_not_an_empty_one():
    assert wq.path_index(None) is None
    assert wq.path_index([]) == {}


# ── the summary ─────────────────────────────────────────────────────────────

def test_the_summary_counts_each_signal_and_what_could_not_be_established():
    rows = wq.rank([
        _item("A|a", path=PATH), _item("B|a", exploited=1, sla="breached"),
        _item("C|a", sla="approaching", owner={"app_id": "pay"}),
        _item("D|a", sla="paused", path_why="no graph"),
    ], NOW)
    s = wq.summarize(rows)
    assert s == {"total": 4, "on_path": 1, "path_not_established": 1, "exploited": 1,
                 "breached": 1, "approaching": 1, "paused": 1, "unowned": 3,
                 "by_severity": {"HIGH": 4}}


def test_the_queue_computes_no_score_of_its_own():
    src = open(os.path.join(ROOT, "engine", "cnapp_workqueue.py"), encoding="utf-8").read()
    code = "\n".join(line.split("#")[0] for line in src.split('"""')[2::2])
    assert not re.search(r"\*\s*0?\.\d", code), "a weight multiplies a signal"
    assert "http" not in src


# ── the route ───────────────────────────────────────────────────────────────

A1, A2, A3 = "111111111111", "222222222222", "333333333333"


def _svc():
    from store import aws_state
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    reg = AccountRegistry.open(":memory:")
    return PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                           cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
                           secret_reader=lambda r: "x", state=aws_state.StateStore(reg._be),
                           workspaces=WorkspaceStore(reg._be), clock=lambda: NOW)


def _client(svc, principal):
    from hub import cnapp_api
    from fastapi.testclient import TestClient
    return TestClient(cnapp_api.create_app(svc, current_principal=lambda: principal))


def _finding(svc, acct, check, resource, sev, *, age, status="FAIL"):
    first = NOW - age * DAY
    svc.state._be.execute(
        "INSERT INTO findings(account,finding_key,check_id,section,resource,message,severity,"
        "result_status,status,first_seen_scan,first_seen_epoch,first_seen_iso,last_seen_scan,"
        "last_seen_epoch,last_seen_iso,last_scan_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (acct, f"{check}|{resource}", check, "IAM", resource, "m", sev, status, "open",
         "s1", first, "iso", "s1", NOW, "iso", "s1"))


def _setup():
    from hub import cnapp_api
    if not cnapp_api._HAVE_FASTAPI:
        pytest.skip("fastapi not installed")
    from hub.cnapp_api import Principal
    svc = _svc()
    root = _client(svc, Principal(subject="root", is_superadmin=True))
    for ws in ("ws-a", "ws-b"):
        root.post("/workspaces", json={"workspace_id": ws, "name": ws})
    for acct, ws in ((A1, "ws-a"), (A2, "ws-a"), (A3, "ws-b")):
        svc.registry.upsert_account(acct, now_epoch=1)
        svc.registry.set_onboarding_status(acct, "active", 1)
        svc.registry.bind_account(acct, ws, 1)
    return svc, root


def _get(c, ws="ws-a"):
    return c.get("/org/workqueue", headers={"X-Workspace-Id": ws})


def test_the_route_orders_the_workspaces_open_failures():
    svc, root = _setup()
    svc.results.put(A1, {"graph": {"nodes": 3}, "attack_paths": [
        {"score": 80, "severity": "CRITICAL", "terminal": "t", "terminal_kind": "admin",
         "driving_findings": ["ATTACK-01"]}]})
    _finding(svc, A1, "ATTACK-01", "i-1", "LOW", age=1)          # low, but drives a path
    _finding(svc, A1, "IAM-01", "root", "CRITICAL", age=40)      # past the 15-day window
    _finding(svc, A1, "S3-01", "bucket", "CRITICAL", age=1)
    _finding(svc, A1, "IAM-07", "report", "MEDIUM", age=1, status="WARN")
    _finding(svc, A3, "IAM-01", "root", "CRITICAL", age=90)      # another workspace
    d = _get(root).json()
    assert [(r["check_id"], r["tier"]) for r in d["items"]] == [
        ("ATTACK-01", "path"), ("IAM-01", "sla"), ("S3-01", "severity")]
    assert d["items"][1]["sla"]["state"] == "breached"
    assert d["summary"]["total"] == 3 and d["summary"]["not_established"] == 1
    assert d["items_total"] == 3 and d["items_truncated"] is False
    assert d["order"] == wq.ORDER_EXPLAINED and d["sla_days"]["CRITICAL"] == 15
    assert [r["account"] for r in _get(root, "ws-b").json()["items"]] == [A3]


def test_an_account_with_no_graph_is_ranked_without_the_path_tier_and_says_so():
    svc, root = _setup()
    _finding(svc, A2, "ATTACK-01", "i-1", "HIGH", age=1)         # no stored scan at all
    d = _get(root).json()
    row = d["items"][0]
    assert row["path"] is None and "stored no graph" in row["path_why"]
    assert d["summary"]["accounts_without_paths"] == [A2]
    assert d["summary"]["path_not_established"] == 1 and d["summary"]["on_path"] == 0


def test_a_waiver_pauses_only_its_own_accounts_finding():
    svc, root = _setup()
    # the same finding key in two accounts, both inside the 15-day CRITICAL window
    for acct in (A1, A2):
        _finding(svc, acct, "IAM-01", "root", "CRITICAL", age=5)
    svc.state.apply_waiver({"type": "exact", "finding_key": "IAM-01|root", "account": A1},
                           "ciso", "accepted for a quarter", NOW - DAY, NOW + 30 * DAY)
    d = _get(root).json()
    rows = {r["account"]: r for r in d["items"]}
    assert rows[A1]["sla"]["state"] == "paused"
    assert rows[A2]["sla"]["state"] == "within"      # the other account's clock still runs
    assert d["summary"]["paused"] == 1
    # the excepted finding is still on the list, behind the one nobody approved
    assert [r["account"] for r in d["items"]] == [A2, A1]


def test_ownership_without_a_registry_is_said_not_assumed():
    svc, root = _setup()
    _finding(svc, A1, "S3-01", "bucket", "HIGH", age=1)
    d = _get(root).json()
    assert d["ownership_established"] is False
    assert d["items"][0]["owner"]["app_id"] is None
    assert "no application registry" in d["items"][0]["owner"]["basis"]


def test_a_capped_queue_still_counts_every_row():
    svc, root = _setup()
    svc.WORK_QUEUE_ROWS = 2
    for i in range(5):
        _finding(svc, A1, f"S3-0{i}", f"b{i}", "HIGH", age=1)
    d = _get(root).json()
    assert len(d["items"]) == 2 and d["items_total"] == 5 and d["items_truncated"] is True
    assert d["summary"]["total"] == 5


def test_an_auditor_may_read_it_and_a_stranger_may_not():
    from hub.cnapp_api import Principal
    svc, _root = _setup()
    assert _get(_client(svc, Principal(subject="al", memberships={"ws-a": "auditor"}))).status_code == 200
    assert _get(_client(svc, Principal(subject="st", memberships={"ws-b": "admin"}))).status_code in (403, 404)
