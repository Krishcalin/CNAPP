"""SAST ingest lane (CodeQL / Semgrep SARIF) — end to end.

A static-analysis result names a source-code weakness, not a CVE or a package, so it
was historically dropped from the ingest pipeline. It is now routed to a third lane
whose findings bind to the cloud resource the code is DEPLOYED to (the same
resolve_owner path a container finding uses) and rank by severity AMPLIFIED by that
resource's reachability. This verifies the thesis end to end:

  * a SAST weakness on an internet-exposed, path-to-crown host ranks high;
  * the same weakness on an isolated host ranks noise;
  * the weakness lands on the graph as a HAS_WEAKNESS annotation (read-time overlay),
    never as a traversable edge — so it never fabricates an attack path;
  * a mixed SARIF (Trivy CVE + CodeQL SAST) persists BOTH lanes from one upload;
  * re-uploading the same scan is idempotent.
"""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from store import aws_state
from hub import cnapp_connectors as cc
from engine import aws_ingest
from engine.aws_graph import SecurityGraph
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_service import InMemoryResultStore, PlatformService

ACCT = "111122223333"
INST = f"arn:aws:ec2:us-east-1:{ACCT}:instance/i-1"
ROLE = f"arn:aws:iam::{ACCT}:role/r-1"
PROF = f"arn:aws:iam::{ACCT}:instance-profile/p-1"
BUCKET = "arn:aws:s3:::crown-data"
ISOLATED = f"arn:aws:lambda:us-east-1:{ACCT}:function:lonely"


def _graph_with_path():
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node("eni-1", "NetworkInterface")
    g.add_node(INST, "EC2Instance", instance_id="i-1")
    g.add_edge("internet", "eni-1", "EXPOSED_TO", ports="tcp/443")
    g.add_edge("eni-1", INST, "ATTACHED_TO")
    g.add_node(PROF, "InstanceProfile")
    g.add_edge(INST, PROF, "HAS_INSTANCE_PROFILE")
    g.add_node(ROLE, "IAMRole", name="r-1")
    g.add_edge(PROF, ROLE, "HAS_ROLE")
    g.add_node(BUCKET, "S3Bucket", crown_jewel=True)
    g.add_edge(ROLE, BUCKET, "CAN_READ_DATA", conditioned=False)
    g.add_node(ISOLATED, "LambdaFunction", name="lonely")   # reachable from nothing
    return g


def _svc(with_graph=True):
    reg = AccountRegistry.open(":memory:")
    state = aws_state.StateStore(reg._be)
    results = InMemoryResultStore()
    if with_graph:
        results.put(ACCT, {"account": ACCT, "graph_full": _graph_with_path().to_dict(),
                           "attack_paths": [], "finding_catalog": [], "results": []})
    reg.upsert_account(ACCT, now_epoch=1000, role_arn="r", external_id_ref="ssm://x")
    reg.set_onboarding_status(ACCT, "active", 1000)
    return PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, val: "ssm://x", secret_reader=lambda r: "x",
        connectors=cc.ConnectorStore(reg._be), state=state, vuln_bundle={
            "records": [], "epss": {}, "kev": set(), "exploits": set()},
        clock=lambda: 5000)


def _codeql_sarif(rule="py/sql-injection", sev="9.0", cwe="089"):
    return {
        "version": "2.1.0", "runs": [{
            "tool": {"driver": {"name": "CodeQL", "rules": [{
                "id": rule, "name": "SQL injection",
                "shortDescription": {"text": "SQL injection"},
                "properties": {"tags": ["security", f"external/cwe/cwe-{cwe}"],
                               "security-severity": sev}}]}},
            "results": [{"ruleId": rule, "level": "error",
                         "message": {"text": "User input reaches a SQL sink"},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "app/db.py"},
                             "region": {"startLine": 42}}}]}],
        }],
    }


def _semgrep_sarif():
    return {
        "version": "2.1.0", "$schema": "sarif-2.1.0", "runs": [{
            "tool": {"driver": {"name": "Semgrep OSS", "rules": [{
                "id": "python.lang.security.dangerous-exec",
                "properties": {"cwe": ["CWE-95: eval injection"]}}]}},
            "results": [{"ruleId": "python.lang.security.dangerous-exec", "level": "warning",
                         "message": {"text": "exec() on user input"},
                         "locations": [{"physicalLocation": {
                             "artifactLocation": {"uri": "svc/run.py"},
                             "region": {"startLine": 7}}}]}],
        }],
    }


def _mixed_sarif():
    doc = _codeql_sarif()
    doc["runs"].insert(0, {
        "tool": {"driver": {"name": "Trivy", "rules": [{
            "id": "CVE-2021-44228", "properties": {"security-severity": "10.0"}}]}},
        "results": [{"ruleId": "CVE-2021-44228", "level": "error",
                     "message": {"text": "Package: log4j-core\nInstalled Version: 2.14.1"},
                     "locations": [{"physicalLocation": {"artifactLocation": {"uri": INST}}}]}],
    })
    return doc


# ── the thesis end to end ────────────────────────────────────────────────────
def test_codeql_reaches_sast_lane_not_dropped():
    svc = _svc()
    r = svc.ingest_document(ACCT, doc=_codeql_sarif(), target_resource=INST)
    assert r["lane"] == "sast"
    assert r["sast_count"] == 1
    rows = svc.get_sast_findings(ACCT)
    assert len(rows) == 1
    assert rows[0]["rule_id"] == "py/sql-injection"
    assert rows[0]["cwe"] == "CWE-89"
    assert rows[0]["node_id"] == INST


def test_on_path_host_ranks_above_isolated():
    svc = _svc()
    svc.ingest_document(ACCT, doc=_codeql_sarif(), target_resource=INST)
    svc.ingest_document(ACCT, doc=_codeql_sarif(), target_resource=ISOLATED)
    by_node = {r["node_id"]: r for r in svc.get_sast_findings(ACCT)}
    assert by_node[INST]["on_attack_path"] is True
    assert by_node[INST]["reaches_crown"] is True
    assert by_node[INST]["reachable_from_internet"] is True
    assert by_node[ISOLATED]["on_attack_path"] is False
    assert by_node[INST]["priority_score"] > by_node[ISOLATED]["priority_score"]


def test_weakness_is_annotation_never_a_path_hop():
    # HAS_WEAKNESS must not be a traversable edge — a static weakness is not a
    # capability an attacker holds. The allowlist guarantees it structurally.
    from engine import aws_correlate
    assert "HAS_WEAKNESS" not in aws_correlate.E_PATH


def test_overlay_puts_codeweakness_on_the_served_graph():
    svc = svc0 = _svc()
    svc.ingest_document(ACCT, doc=_codeql_sarif(), target_resource=INST)
    g = svc._graph_with_runtime(ACCT, svc.get_graph(ACCT))
    weaknesses = g.nodes("CodeWeakness")
    assert len(weaknesses) == 1
    # the edge exists and originates at the owning resource
    out = [e for e in g.out_edges(INST, {"HAS_WEAKNESS"})]
    assert len(out) == 1
    assert out[0]["dst"] == weaknesses[0]["id"]


def test_overlay_does_not_mutate_stored_graph_full():
    svc = _svc()
    svc.ingest_document(ACCT, doc=_codeql_sarif(), target_resource=INST)
    stored = svc.get_graph(ACCT)
    assert not any(n["kind"] == "CodeWeakness" for n in stored["nodes"])
    assert not any(e["kind"] == "HAS_WEAKNESS" for e in stored["edges"])


def test_semgrep_also_lands_in_sast_lane():
    svc = _svc()
    r = svc.ingest_document(ACCT, doc=_semgrep_sarif(), target_resource=INST)
    assert r["lane"] == "sast"
    row = svc.get_sast_findings(ACCT)[0]
    assert row["source_tool"].startswith("semgrep")
    assert row["cwe"] == "CWE-95"


def test_mixed_doc_persists_both_lanes():
    svc = _svc()
    r = svc.ingest_document(ACCT, doc=_mixed_sarif(), target_resource=INST)
    assert r["lane"] == "findings"          # a CVE present -> findings lane
    assert r["sast_count"] == 1             # the SAST result carried alongside
    assert len(svc.get_sast_findings(ACCT)) == 1
    assert len(svc.list_vulns(ACCT)) >= 1   # the CVE row too


def test_reupload_is_idempotent():
    svc = _svc()
    svc.ingest_document(ACCT, doc=_codeql_sarif(), target_resource=INST)
    svc.ingest_document(ACCT, doc=_codeql_sarif(), target_resource=INST)
    assert len(svc.get_sast_findings(ACCT)) == 1   # one weakness, not two


def test_filters_by_cwe_and_on_path():
    svc = _svc()
    svc.ingest_document(ACCT, doc=_codeql_sarif(), target_resource=INST)
    svc.ingest_document(ACCT, doc=_codeql_sarif(), target_resource=ISOLATED)
    assert len(svc.get_sast_findings(ACCT, cwe="CWE-89")) == 2
    assert len(svc.get_sast_findings(ACCT, on_path=True)) == 1
    assert svc.get_sast_findings(ACCT, on_path=True)[0]["node_id"] == INST


def test_cross_account_target_rejected():
    svc = _svc()
    with pytest.raises(ValueError):
        svc.ingest_document(ACCT, doc=_codeql_sarif(),
                            target_resource="arn:aws:ec2:us-east-1:999988887777:instance/i-9")


# ── surfacing: finding catalog + console ─────────────────────────────────────
def test_sast_folds_into_the_finding_catalog_grouped_by_cwe():
    svc = _svc()
    svc.ingest_document(ACCT, doc=_codeql_sarif(), target_resource=INST)
    svc.ingest_document(ACCT, doc=_codeql_sarif(), target_resource=ISOLATED)
    cat = svc.get_finding_catalog(ACCT)
    sast = [e for e in cat if e["section"] == "Code"]
    assert len(sast) == 1                       # one row per CWE, not per hit
    e = sast[0]
    assert e["check_id"] == "SAST-CWE-89"
    assert e["count"] == 2                       # both nodes under the one CWE
    assert e["on_attack_path"] is True           # the INST member is on a path
    assert e["status"] == "WARN"                 # display-only, never FAIL


def test_distinct_cwes_are_distinct_catalog_rows():
    svc = _svc()
    svc.ingest_document(ACCT, doc=_codeql_sarif(cwe="089"), target_resource=INST)
    svc.ingest_document(ACCT, doc=_codeql_sarif(rule="py/path-injection", cwe="022"),
                        target_resource=INST)
    sast = [e for e in svc.get_finding_catalog(ACCT) if e["section"] == "Code"]
    assert {e["check_id"] for e in sast} == {"SAST-CWE-89", "SAST-CWE-22"}


def test_no_sast_means_no_code_findings():
    svc = _svc()
    assert [e for e in svc.get_finding_catalog(ACCT) if e["section"] == "Code"] == []


def test_an_upload_takes_the_accounts_ingest_lock_before_it_reads_a_row():
    """Two tools uploading the same finding at once each read "no row" on Postgres and
    one tool was dropped from ``sources``. The upload's transaction takes the account's
    lock first (a no-op on SQLite, pg_advisory_xact_lock on Postgres)."""
    svc = _svc()
    be, calls = svc.state._be, []
    real_lock, real_query = be.lock_key, be.query_one

    def lock(name):
        calls.append(("lock", name, be._in_txn()))
        return real_lock(name)

    def query(sql, params=()):
        if "FROM sast_findings" in sql:
            calls.append(("read", "sast_findings", be._in_txn()))
        return real_query(sql, params)
    be.lock_key, be.query_one = lock, query
    try:
        svc.ingest_document(ACCT, doc=_codeql_sarif(), target_resource=INST)
    finally:
        be.lock_key, be.query_one = real_lock, real_query
    assert calls[0] == ("lock", "ingest:" + ACCT, True)
    assert ("read", "sast_findings", True) in calls[1:]
