"""Console v1: the hub's view of any scope, and posture by cloud (Phase 1, Platform;
docs/MULTICLOUD_ROADMAP.md).

WHAT THE CONSOLE NEEDED. Its per-account screens read /accounts/{id}/summary, /findings,
/paths and /graph behind account_gate, which knows only the AWS registry. A non-AWS
scope's scan is stored in the same shape (the worker runs every provider through
serialize_scanner) but was served only as flat v2 findings, so no screen could show an
Azure tenant or a cluster; deploy/local/seed_azure_demo.py said as much. The four
/scopes/{uid}/... routes serve the same slices for any scope, and /org/clouds rolls every
cloud up for the Overview.

WHAT MUST HOLD
  * A scope no scan has reached answers 200 with ``scanned: false`` and no numbers:
    never a 404, never an empty estate.
  * An AWS account reads the same through /scopes/{id}/... as through /accounts/{id}/...,
    so a screen moving over loses nothing, and the account route itself is unchanged.
  * Posture by cloud reports no posture for a cloud nobody scanned, and counts a scope
    under a scanned root as covered.
  * The isolation walk (tests/test_api_v2.py) reaches the new routes because they live
    under /scopes; the roll-up's isolation is checked here.
  * The sample fixtures are what the hub serves (scripts/gen_scope_samples.py --check),
    and the console's scope-uid grammar (frontend/src/lib/scopes.ts) is cnapp_ref's.
"""
from __future__ import annotations

import importlib.util
import json
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

from hub import cnapp_api                                                # noqa: E402

pytestmark = pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")

from engine import cnapp_ref                                             # noqa: E402
from hub import cnapp_worker                                             # noqa: E402
from test_api_v2 import CHILD_UID, MG_UID, estate                        # noqa: E402,F401
from test_cnapp_scopes import _api                                       # noqa: E402
from test_azure_hub_scan import SCOPE, _hub                              # noqa: E402
from test_frontend_contract import ACCT, _seeded                         # noqa: E402

SAMPLE = os.path.join(ROOT, "frontend", "public", "sample")
VIEWS = ("summary", "catalog", "paths", "graph")
#: what every /scopes/{uid} view opens with (contract v2's four fields, then ``scanned``)
HEAD = {"provider", "environment", "scope_uid", "scope_path", "scanned"}
#: what contract v2 adds to every v1 /accounts route that answers a JSON object
CONTRACT_V2 = ("provider", "environment", "scope_uid", "scope_path")


def _fixture(name):
    with open(os.path.join(SAMPLE, name), encoding="utf-8") as f:
        return json.load(f)


# ── an unscanned scope ──────────────────────────────────────────────────────

def test_a_scope_no_scan_has_reached_says_so_on_every_view():
    _, client, _ = _hub()
    a = client("ws-a")
    bodies = {v: a.get(f"/scopes/{SCOPE}/{v}") for v in VIEWS}
    assert all(r.status_code == 200 for r in bodies.values()), \
        {v: r.status_code for v, r in bodies.items()}
    for v, r in bodies.items():
        body = r.json()
        assert body["scanned"] is False and body["provider"] == "azure", (v, body)
        assert body["scope_uid"] == SCOPE
        assert "posture_score" not in body, f"{v}: a number for a scan that never ran"
    assert bodies["catalog"].json()["findings"] == []
    assert bodies["paths"].json() == {"provider": "azure", "environment": "public",
                                      "scope_uid": SCOPE, "scope_path": [SCOPE],
                                      "scanned": False, "attack_paths": [], "choke_points": []}
    assert bodies["graph"].json()["graph"] is None


# ── a scanned scope ─────────────────────────────────────────────────────────

def test_a_scanned_scope_serves_the_overviews_slices():
    svc, client, _ = _hub()
    a = client("ws-a")
    a.post(f"/scopes/{SCOPE}/scans")
    assert [r["status"] for r in cnapp_worker.drain_once(svc)] == ["done"]

    s = a.get(f"/scopes/{SCOPE}/summary").json()
    assert s["scanned"] is True and s["provider"] == "azure" and s["scope_uid"] == SCOPE
    assert isinstance(s["posture_score"], (int, float))
    assert set(s["severity_counts"]) == {"CRITICAL", "HIGH", "MEDIUM", "LOW"}
    assert s["coverage"] is not None, "the grade travels with what the scan did not see"
    assert "attack_paths_total" in s and "choke_points_total" in s

    c = a.get(f"/scopes/{SCOPE}/catalog").json()
    assert c["scanned"] is True and c["findings"]
    for e in c["findings"]:
        assert e["provider"] == "azure" and e["scope_uid"] == SCOPE
        assert {"check_id", "severity", "status", "risk", "impact", "steps", "affected",
                "count", "distinct", "compliance", "remediation_cmd"} <= set(e)
    assert all(e["check_id"].startswith(("AZ-", "AZURE-")) for e in c["findings"])

    p = a.get(f"/scopes/{SCOPE}/paths").json()
    assert p["scanned"] is True and isinstance(p["attack_paths"], list)
    assert s["attack_paths"] == p["attack_paths"][:10], \
        "the summary's capped list is the head of the full one"
    assert s["attack_paths_total"] == len(p["attack_paths"])

    g = a.get(f"/scopes/{SCOPE}/graph").json()
    assert g["scanned"] is True and g["graph"]["nodes"]


# ── an AWS account through the scope routes ─────────────────────────────────

def test_an_aws_account_reads_the_same_through_both_routes():
    c, _ = _seeded()
    for view, account_route in (("summary", f"/accounts/{ACCT}/summary"),
                                ("catalog", f"/accounts/{ACCT}/findings")):
        via_scope = c.get(f"/scopes/{ACCT}/{view}")
        assert via_scope.status_code == 200, via_scope.text
        body = via_scope.json()
        assert body["scanned"] is True and body["provider"] == "aws" and body["scope_uid"] == ACCT
        account = c.get(account_route).json()
        if view == "summary":
            # contract v2: the v1 route also says which scope it describes
            assert {k: account.pop(k) for k in CONTRACT_V2} == {
                "provider": "aws", "environment": "aws", "scope_uid": ACCT,
                "scope_path": [ACCT]}
            assert {k: v for k, v in body.items() if k not in HEAD} == account
        else:
            assert [{k: v for k, v in e.items() if k not in ("provider", "scope_uid")}
                    for e in body["findings"]] == account
            assert all(e["provider"] == "aws" and e["scope_uid"] == ACCT
                       for e in body["findings"])


def test_the_account_summary_route_is_byte_for_byte_what_it_was():
    """The summary body moved into ``_summary_of`` so a scope can share it. Its keys,
    in order, are the contract the console and the AWS fixtures were built against.

    ``posture_coverage`` is the one addition, appended so no existing key moves (R-37):
    without it the console was handed a None grade and no reason for it.

    Contract v2 (decision #7) puts its four provider fields first; the rest keep their
    order."""
    c, _ = _seeded()
    assert list(c.get(f"/accounts/{ACCT}/summary").json()) == [*CONTRACT_V2,
        "account", "region", "posture_score", "posture_grade", "summary", "severity_counts",
        "compliance_scorecard", "graph", "attack_paths", "attack_paths_total",
        "attack_paths_truncated", "choke_points", "choke_points_total",
        "choke_points_truncated", "coverage", "permission_ledger", "posture_coverage"]


def test_r37_a_withheld_grade_reaches_the_console_with_its_reason():
    """R-37: the hub withheld the letter grade below the coverage floor but did not
    forward the qualification, so the console drew a red, letterless dial with no
    reason. The summary now carries ``posture_coverage`` beside the None grade."""
    from engine import aws_live_scanner as als
    from engine.aws_riskscore import POSTURE_COVERAGE_FLOOR
    c, svc = _seeded()
    # Eight checks evaluated, two refused: 80 % coverage, under the 90 % floor.
    results = [type("R", (), {"check_id": f"S3-0{i}", "status": "PASS", "severity": ""})()
               for i in range(1, 9)]
    qual = als.qualified_posture(results, {"AGT-03": "AccessDenied", "AGT-04": "AccessDenied"})
    assert qual.withheld and qual.grade is None and qual.coverage < POSTURE_COVERAGE_FLOOR
    payload = dict(svc.results.get_latest(ACCT))
    payload.update(posture_grade=qual.grade, posture_coverage=qual.to_dict())
    svc.results.put(ACCT, payload)
    for route in (f"/accounts/{ACCT}/summary", f"/scopes/{ACCT}/summary"):
        body = c.get(route).json()
        assert body["posture_grade"] is None, route
        pc = body["posture_coverage"]
        assert pc["posture_grade_withheld"] is True, route
        assert pc["coverage_pct"] == 80.0 and pc["caveat"], route


def test_r37_the_console_states_the_engines_coverage_floor():
    """The console names the floor in its "grade withheld" reason. It must be the
    engine's floor, or the reason it renders is wrong."""
    from engine.aws_riskscore import POSTURE_COVERAGE_FLOOR
    m = re.search(r"export const POSTURE_COVERAGE_FLOOR_PCT\s*=\s*(\d+)", _ts("lib/posture.ts"))
    assert m, "lib/posture.ts names no POSTURE_COVERAGE_FLOOR_PCT"
    assert int(m.group(1)) == round(100 * POSTURE_COVERAGE_FLOOR)


# ── posture by cloud ────────────────────────────────────────────────────────

def test_posture_by_cloud_withholds_a_posture_nobody_measured():
    svc, client, _ = _hub()
    a = client("ws-a")
    before = a.get("/org/clouds").json()
    assert [p["provider"] for p in before["providers"]] == ["azure"]
    az = before["providers"][0]
    assert (az["scopes"], az["scanned"], az["covered"]) == (1, 0, 0)
    assert az["posture_score"] is None, "an unscanned cloud has no posture, not a perfect one"
    assert az["scopes_by_posture"] == [{
        "scope_uid": SCOPE, "kind": "sub", "display_name": "prod", "parent_uid": None,
        # pending: nobody has validated the connection yet, and the roll-up says so
        "status": "pending", "scanned": False, "covered": False, "posture_score": None,
        "posture_grade": None, "critical_paths": 0}]
    assert az["scopes_by_posture_total"] == 1 and az["scopes_by_posture_truncated"] is False

    a.post(f"/scopes/{SCOPE}/scans")
    cnapp_worker.drain_once(svc)
    after = a.get("/org/clouds").json()["providers"][0]
    summary = a.get(f"/scopes/{SCOPE}/summary").json()
    assert (after["scanned"], after["covered"]) == (1, 1)
    assert after["posture_score"] == round(summary["posture_score"], 1)
    assert after["severity_counts"] == summary["severity_counts"]
    assert after["summary"] == summary["summary"]
    assert after["critical_attack_paths"] == sum(
        1 for p in a.get(f"/scopes/{SCOPE}/paths").json()["attack_paths"]
        if p["severity"] == "CRITICAL")
    row = after["scopes_by_posture"][0]
    assert row["scanned"] is True and row["posture_score"] == summary["posture_score"]
    assert isinstance(after["computed_at"] if "computed_at" in after else 0, int)


def test_posture_by_cloud_is_the_callers_workspace_only():
    svc, client, _ = _hub()
    assert client("ws-b").get("/org/clouds").json()["providers"] == []
    assert client("ws-a").get("/org/clouds").json()["providers"][0]["scopes"] == 1


def test_a_scope_under_a_scanned_root_is_covered_without_a_scan_of_its_own(estate):
    client, sub_conn, mg_conn = estate
    svc = client.service
    svc.trigger_scope_scan(MG_UID, requested_by="t", is_superadmin=True)
    assert [r["status"] for r in cnapp_worker.drain_once(svc)] == ["done"]
    clouds = client("ws-a").get("/org/clouds").json()
    by = {p["provider"]: p for p in clouds["providers"]}
    assert set(by) == {"aws", "azure"}
    az = by["azure"]
    assert (az["scopes"], az["scanned"], az["covered"]) == (3, 1, 2), az
    rows = {r["scope_uid"]: r for r in az["scopes_by_posture"]}
    assert rows[MG_UID]["scanned"] is True and rows[MG_UID]["covered"] is True
    assert rows[CHILD_UID]["scanned"] is False and rows[CHILD_UID]["covered"] is True
    assert rows[sub_conn["root_scope_uid"]]["covered"] is False
    # the scanned root sorts first, the unscanned after it
    assert az["scopes_by_posture"][0]["scope_uid"] == MG_UID
    aws = by["aws"]
    # the account's stored payload carries results and no posture_score: scanned, and
    # honestly without a posture rather than with a made-up one
    # (the second AWS scope is the account the shared fixture onboarded for its claim: it
    # is counted, and counted as not scanned)
    assert (aws["scopes"], aws["scanned"], aws["posture_score"]) == (2, 1, None)
    assert clouds["computed_at"] == 5000


def test_posture_by_cloud_lists_providers_in_the_hubs_order_not_the_alphabets(estate):
    client, _, _ = estate
    a = client("ws-a")
    r = a.post("/connections", json={
        "provider": "alibaba", "environment": "international", "root_scope_kind": "rd",
        "root_scope_native_id": "rd-demo", "auth_method": "oidc_role", "display_name": "ali",
        "trust_binding": {"role_arn": "acs:ram::1234567890:role/overwatch-reader"}})
    assert r.status_code == 201, r.text
    order = [p["provider"] for p in a.get("/org/clouds").json()["providers"]]
    assert order == ["aws", "azure", "alibaba"], "cnapp_ref.PROVIDERS, which the alphabet is not"
    assert order == sorted(order, key=cnapp_ref.PROVIDERS.index)


# ── what the first mutation run found untested ───────────────────────────────

def test_an_aws_accounts_scope_catalog_keeps_the_display_only_overlays():
    """get_finding_catalog appends a configured control's WARN entry; the scope route must
    carry it too, or a screen moving to it loses a row the account route shows."""
    from test_controls import CTRL_EXPOSED, _graph
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    acct = "123456789012"
    reg = AccountRegistry.open(":memory:")
    results = InMemoryResultStore()
    results.put(acct, {"account": acct, "results": [], "attack_paths": [],
                       "finding_catalog": [{"check_id": "S3-01", "severity": "HIGH",
                                            "affected": ["b"], "account": acct}],
                       "graph_full": _graph().to_dict()})
    reg.upsert_account(acct, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
    reg.set_onboarding_status(acct, "active", 1000)
    svc = PlatformService(registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
                          secret_writer=lambda a, v: "x", secret_reader=lambda r: "x",
                          controls=[CTRL_EXPOSED], clock=lambda: 5000)
    account = svc.get_finding_catalog(acct)
    overlays = [e for e in account if e["check_id"] != "S3-01"]
    assert overlays, "an overlay must be present for this test to prove anything"
    via_scope = svc.scope_catalog(acct)["findings"]
    assert [{k: v for k, v in e.items() if k not in ("provider", "scope_uid")}
            for e in via_scope] == account


def test_the_paths_view_is_not_capped_like_the_summary():
    client = _api()
    paths = [{"score": 90 - i, "severity": "CRITICAL" if i < 3 else "HIGH",
              "nodes": ["internet", f"i-{i}"], "entry": "internet", "terminal": f"t{i}",
              "terminal_kind": "admin"} for i in range(12)]
    client.service.results.put("111111111111", {
        "account": "111111111111", "results": [], "attack_paths": paths,
        "choke_points": [], "finding_catalog": []})
    a = client("ws-a")
    full = a.get("/scopes/111111111111/paths").json()["attack_paths"]
    s = a.get("/scopes/111111111111/summary").json()
    assert len(full) == 12
    assert len(s["attack_paths"]) == 10 and s["attack_paths_total"] == 12
    assert s["attack_paths_truncated"] is True


def test_scopes_by_posture_puts_the_worst_scanned_first_then_the_unscanned():
    client = _api()
    svc, reg = client.service, client.service.registry
    for acct, score in (("333333333333", 10.0), ("444444444444", None), ("555555555555", 55.0)):
        reg.upsert_account(acct, now_epoch=1, alias=acct)
        reg.set_onboarding_status(acct, "active", 1)
        reg.bind_account(acct, "ws-a", now_epoch=1)
        if score is not None:
            svc.results.put(acct, {"account": acct, "results": [], "posture_score": score,
                                   "summary": {}, "attack_paths": [], "finding_catalog": []})
    rows = [r["scope_uid"] for r in
            client("ws-a").get("/org/clouds").json()["providers"][0]["scopes_by_posture"]]
    # 111111111111 is scanned (a payload of results) with no posture_score: it stays among
    # the scanned, after every scored one; 444444444444 was never scanned and comes last
    assert rows == ["333333333333", "555555555555", "111111111111", "444444444444"]


# ── the console's grammar, and the sample fixtures ───────────────────────────

def _ts(rel):
    with open(os.path.join(ROOT, "frontend", "src", rel), encoding="utf-8") as f:
        return f.read()


def test_the_console_scope_grammar_is_cnapp_refs():
    ts = _ts("lib/scopes.ts")
    table = re.search(r"const PREFIX[^=]*=\s*{([^}]*)}", ts)
    assert table, "lib/scopes.ts has no PREFIX table"
    pairs = dict(re.findall(r"(\w+):\s*'(\w+)'", table.group(1)))
    assert pairs == {prefix: provider for prefix, (provider, _) in cnapp_ref._SCOPE_PREFIX.items()}
    labels = re.search(r"const PROVIDER_LABEL[^=]*=\s*{([^}]*)}", ts)
    assert set(re.findall(r"(\w+):\s*'", labels.group(1))) == set(cnapp_ref.PROVIDERS)
    order = re.search(r"const PROVIDER_ORDER[^=]*=\s*\[([^\]]*)\]", ts)
    assert re.findall(r"'(\w+)'", order.group(1)) == list(cnapp_ref.PROVIDERS)
    kinds = re.search(r"const KIND_LABEL[^=]*=\s*{([^}]*)}", ts)
    named = set(re.findall(r"(\w+):\s*'", kinds.group(1)))
    for _prefix, (_provider, ks) in cnapp_ref._SCOPE_PREFIX.items():
        assert set(ks) <= named, f"lib/scopes.ts names no label for {set(ks) - named}"
    assert "account" in named
    # R-61: the console refuses a `?scope=` the hub's parse_scope_uid would refuse, so
    # its kinds-per-prefix table and its native-id rule are cnapp_ref's
    kinds_table = re.search(r"const SCOPE_KINDS[^=]*=\s*{(.*?)\n}", ts, re.S)
    assert kinds_table, "lib/scopes.ts has no SCOPE_KINDS table"
    per_prefix = {p: tuple(re.findall(r"'(\w+)'", ks))
                  for p, ks in re.findall(r"(\w+):\s*\[([^\]]*)\]", kinds_table.group(1))}
    assert per_prefix == {prefix: tuple(ks) for prefix, (_p, ks) in cnapp_ref._SCOPE_PREFIX.items()}
    native = re.search(r"const NATIVE_ID = /(.+)/\n", ts)
    # the same class: cnapp_ref escapes its trailing '-', the console (lint) does not
    assert native and native.group(1) == cnapp_ref._NATIVE.pattern.replace("\\-]", "-]")


def _generator():
    spec = importlib.util.spec_from_file_location(
        "gen_scope_samples", os.path.join(ROOT, "scripts", "gen_scope_samples.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_the_sample_fixtures_are_what_the_hub_serves():
    """SAMPLE == LIVE by construction: the fixtures are the hub's own answers over the
    synthetic estate, and a shape change here is a fixture change there."""
    gen = _generator()
    assert gen.check(gen.build()) == []


def test_every_scanned_sample_scope_has_its_four_files_and_no_other_does():
    scopes = _fixture("scopes.json")
    clouds = {p["provider"]: p for p in _fixture("org_clouds.json")["providers"]}
    assert set(clouds) == {s["provider"] for s in scopes}
    scanned_files = {}
    for s in scopes:
        uid = s["scope_uid"]
        present = [v for v in VIEWS if os.path.exists(os.path.join(SAMPLE, f"scope_{uid}_{v}.json"))]
        if s["provider"] == "aws":
            # AWS accounts keep their account_<id>_*.json fixtures; the console reads those.
            assert present == [], f"{uid}: an AWS account has no scope fixtures"
            scanned = os.path.exists(os.path.join(SAMPLE, f"account_{uid}_summary.json"))
        else:
            assert present in ([], list(VIEWS)), f"{uid}: a partial set of scope fixtures {present}"
            scanned = bool(present)
            if scanned:
                summary = _fixture(f"scope_{uid}_summary.json")
                assert summary["scanned"] is True and summary["provider"] == s["provider"]
                assert summary["scope_uid"] == uid
        scanned_files[s["provider"]] = scanned_files.get(s["provider"], 0) + int(scanned)
    for provider, c in clouds.items():
        assert c["scanned"] == scanned_files[provider], (provider, c["scanned"], scanned_files)
        assert c["scopes"] == sum(1 for s in scopes if s["provider"] == provider)
    assert {s["provider"] for s in scopes} >= {"aws", "azure", "kubernetes"}


def test_the_azure_sample_shows_the_gates_paths():
    """The sample tenant is the GA gate's estate: the Azure paths the engine reports
    must be in its catalog, or the console demonstrates a tenant with nothing in it."""
    catalog = _fixture("scope_azure.tenant.0c5e8f3a-7d21-4b6e-9a40-3f1d2c8b7e55_catalog.json")
    paths = {e["check_id"] for e in catalog["findings"] if e["check_id"].startswith("AZ-PATH-")}
    assert {"AZ-PATH-01", "AZ-PATH-02", "AZ-PATH-03", "AZ-PATH-04", "AZ-PATH-06",
            "AZ-PATH-07", "AZ-PATH-08"} <= paths
    # #5 crosses from the cluster into Azure; it is the estate view's, not the tenant's.
    assert "AZ-PATH-05" not in paths
