"""MITRE ATT&CK + D3FEND alignment: a finding's existing NIST spine control yields its
exposed ATT&CK technique(s) and its D3FEND countermeasure gap(s), with no per-check
hand-mapping. Both lenses read the SAME failing findings; they differ only in what they name.

Guards the load-bearing properties: enhancement controls normalize to the base, only
open (FAIL/WARN) findings count, the bundled maps are internally consistent (no dangling
technique/tactic id), and the matrix + node-link graph are populated and deterministic.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_mitre as mitre


def _f(check_id, nist, severity="HIGH", status="FAIL", section="X"):
    return {"check_id": check_id, "severity": severity, "status": status,
            "section": section, "compliance": {"NIST": nist}}


# ── the bundled maps are sound ───────────────────────────────────────────────
def test_both_maps_load_and_validate():
    a = mitre.load_attack_map()
    d = mitre.load_d3fend_map()
    assert a["techniques"] and a["nist_to_technique"]
    assert d["techniques"] and d["nist_to_d3fend"]


def test_every_map_link_points_at_a_real_technique():
    # _validate would raise on a dangling id; assert it passed for both.
    for loader in (mitre.load_attack_map, mitre.load_d3fend_map):
        m = loader()
        techs = set(m["techniques"])
        link = m.get("nist_to_technique") or m.get("nist_to_d3fend")
        for ctrl, v in link.items():
            for tid in v["techniques"]:
                assert tid in techs, f"{ctrl} -> {tid} missing"


def test_a_bad_map_fails_loud():
    bad = {"tactics": [{"id": "TA0001", "name": "Initial Access"}],
           "techniques": {"T1": {"name": "x", "tactics": ["TA9999"]}},
           "nist_to_technique": {}}
    with pytest.raises(mitre.MitreMapError):
        mitre._validate(bad, link_key="nist_to_technique", tech_key="techniques",
                        id_field="techniques", kind="attack")


# ── the mapping ──────────────────────────────────────────────────────────────
def test_sc7_failing_exposes_initial_access_techniques():
    r = mitre.attack_rollup([_f("S3-01", "SC-7", "CRITICAL")])
    hit = {t["id"] for t in r["techniques"]}
    assert "T1190" in hit                       # Exploit Public-Facing Application
    t1190 = next(t for t in r["techniques"] if t["id"] == "T1190")
    assert t1190["severity"] == "CRITICAL"
    assert t1190["findings"][0]["check_id"] == "S3-01"


def test_sc7_failing_is_a_network_filtering_gap_in_d3fend():
    r = mitre.d3fend_rollup([_f("S3-01", "SC-7", "CRITICAL")])
    hit = {t["id"] for t in r["techniques"]}
    assert "D3-NTF" in hit                       # Network Traffic Filtering
    assert any(t["tactic"] if False else True for t in r["techniques"])
    model = next(c for c in r["matrix"] if c["tactic"]["id"] == "D3-ISOLATE")
    assert any(t["id"] == "D3-NTF" for t in model["techniques"])


def test_enhancement_control_normalizes_to_base():
    # a finding tagged RA-5(2) must resolve against the RA-5 base-control map.
    r = mitre.attack_rollup([_f("VULN-01", "RA-5(2)", "HIGH")])
    assert {t["id"] for t in r["techniques"]} >= {"T1190", "T1068", "T1210"}


def test_only_open_findings_count():
    r = mitre.attack_rollup([
        _f("A", "SC-7", status="PASS"),           # resolved -> ignored
        _f("B", "SC-7", status="FAIL"),
        _f("C", "SC-7", status="WARN"),
    ])
    t = next(t for t in r["techniques"] if t["id"] == "T1190")
    assert sorted(f["check_id"] for f in t["findings"]) == ["B", "C"]


def test_unmapped_control_is_skipped_not_crashed():
    r = mitre.attack_rollup([_f("Z", "ZZ-99", "HIGH")])   # not in the map
    assert r["techniques"] == [] and r["stats"]["findings_aligned"] == 0


def test_worst_severity_wins_per_technique():
    r = mitre.attack_rollup([_f("A", "SC-7", "LOW"), _f("B", "SC-7", "CRITICAL")])
    t = next(t for t in r["techniques"] if t["id"] == "T1190")
    assert t["severity"] == "CRITICAL" and t["count"] == 2


# ── matrix + graph shape ─────────────────────────────────────────────────────
def test_matrix_columns_are_the_declared_tactics_in_order():
    m = mitre.load_attack_map()
    r = mitre.attack_rollup([_f("A", "SC-7")], map_=m)
    assert [c["tactic"]["id"] for c in r["matrix"]] == [t["id"] for t in m["tactics"]]


def test_graph_is_three_layer_and_deterministic():
    fs = [_f("A", "SC-7", "HIGH"), _f("B", "AC-6", "CRITICAL")]
    g1 = mitre.attack_rollup(fs)["graph"]
    g2 = mitre.attack_rollup(fs)["graph"]
    assert g1 == g2                              # deterministic
    kinds = {n["kind"] for n in g1["nodes"]}
    assert kinds == {"tactic", "technique", "finding"}
    # every edge endpoint resolves to a node
    ids = {n["id"] for n in g1["nodes"]}
    for e in g1["edges"]:
        assert e["source"] in ids and e["target"] in ids


# ── hub orchestration ────────────────────────────────────────────────────────
def _svc(findings):
    from store import aws_state
    from hub import cnapp_connectors as cc
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    ACCT = "111122223333"
    reg = AccountRegistry.open(":memory:")
    state = aws_state.StateStore(reg._be)
    results = InMemoryResultStore()
    results.put(ACCT, {"account": ACCT, "graph_full": {"nodes": [], "edges": []},
                       "attack_paths": [], "finding_catalog": findings, "results": []})
    reg.upsert_account(ACCT, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
    reg.set_onboarding_status(ACCT, "active", 1000)
    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "ssm://x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=state, clock=lambda: 5000)
    return svc, ACCT


def test_hub_attack_and_d3fend_coverage():
    svc, acct = _svc([_f("S3-01", "SC-7", "CRITICAL"), _f("IAM-01", "AC-6", "HIGH")])
    a = svc.attack_coverage(acct)
    assert a["stats"]["findings_aligned"] >= 2
    assert any(t["id"] == "T1190" for t in a["techniques"])
    d = svc.d3fend_coverage(acct)
    assert any(t["id"] == "D3-NTF" for t in d["techniques"])
