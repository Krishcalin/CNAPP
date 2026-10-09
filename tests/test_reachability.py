"""Code reachability: the second ranking axis (is the vulnerable code invoked), via the
call-graph engine and SARIF code flows, and its effect on SAST rank. The noise-cut thesis:
a proven-unreachable weakness ranks below an unknown one, which ranks below a proven-reachable
one — on the same resource.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_reachability as rch
from engine import aws_ingest


# ── call-graph reachability (SCA lane) ───────────────────────────────────────
def test_callgraph_reaches_vulnerable_symbol():
    v = rch.callgraph_reachability(
        entrypoints=["main"],
        edges=[["main", "handler"], ["handler", "lib.parse"], ["orphan", "lib.evil"]],
        vulnerable={"CVE-1": ["lib.parse"], "CVE-2": ["lib.evil"]})
    assert v["CVE-1"]["code_reachable"] is True
    assert v["CVE-1"]["call_path"] == ["main", "handler", "lib.parse"]
    assert v["CVE-1"]["distance"] == 2
    assert v["CVE-2"]["code_reachable"] is False     # only reachable from 'orphan', not an entry
    assert v["CVE-2"]["call_path"] == []


def test_callgraph_handles_cycles():
    v = rch.callgraph_reachability(
        entrypoints=["a"], edges=[["a", "b"], ["b", "a"], ["b", "sink"]],
        vulnerable={"CVE": ["sink"]})
    assert v["CVE"]["code_reachable"] is True and v["CVE"]["distance"] == 2


def test_callgraph_unreached_is_false_not_error():
    v = rch.callgraph_reachability(entrypoints=["main"], edges=[], vulnerable={"CVE": ["x"]})
    assert v["CVE"]["code_reachable"] is False


# ── SARIF code flows (SAST lane) ─────────────────────────────────────────────
_FLOW_RESULT = {
    "ruleId": "py/sql-injection", "message": {"text": "user input reaches a SQL sink"},
    "codeFlows": [{"threadFlows": [{"locations": [
        {"location": {"physicalLocation": {"artifactLocation": {"uri": "app/views.py"},
                                           "region": {"startLine": 10}},
                      "message": {"text": "source: request.args"}}},
        {"location": {"physicalLocation": {"artifactLocation": {"uri": "app/db.py"},
                                           "region": {"startLine": 42}},
                      "message": {"text": "sink: cursor.execute"}}},
    ]}]}],
}
_NOFLOW_RESULT = {"ruleId": "py/weak-hash", "message": {"text": "MD5 used"}}


def test_sarif_flow_is_reachable_and_extracts_steps():
    assert rch.is_dataflow_reachable(_FLOW_RESULT) is True
    steps = rch.sarif_code_flow(_FLOW_RESULT)
    assert [s["file"] for s in steps] == ["app/views.py", "app/db.py"]
    assert steps[-1]["line"] == 42


def test_sarif_no_flow_is_unknown_not_unreachable():
    assert rch.is_dataflow_reachable(_NOFLOW_RESULT) is None
    assert rch.sarif_code_flow(_NOFLOW_RESULT) == []


def test_sast_adapter_sets_code_reachable_from_flow():
    f = aws_ingest._sast_adapter("codeql", _FLOW_RESULT, {"id": "py/sql-injection"}, "doc1")
    assert f.code_reachable is True
    g = aws_ingest._sast_adapter("codeql", _NOFLOW_RESULT, {"id": "py/weak-hash"}, "doc1")
    assert g.code_reachable is None


# ── scoring: code reachability moves the rank ────────────────────────────────
def test_multiplier():
    assert rch.code_reach_multiplier(True) > 1.0
    assert rch.code_reach_multiplier(False) < 1.0
    assert rch.code_reach_multiplier(None) == 1.0


def _finding(code_reachable, severity="HIGH"):
    return aws_ingest.SastFinding(
        rule_id="r", rule_name="r", message="m", severity=severity, cvss_base=None,
        location="app/db.py", start_line=42, cwe="CWE-89", source_tool="codeql",
        code_reachable=code_reachable)


def test_code_reachable_orders_rank_on_the_same_node():
    # minimal resource-reachability so the code-reachability factor stays below the 100 ceiling
    kw = dict(on_attack_path=False, reaches_crown=False, reachable_from_internet=False)
    reachable = aws_ingest.sast_priority(_finding(True, "MEDIUM"), **kw, code_reachable=True)
    unknown = aws_ingest.sast_priority(_finding(None, "MEDIUM"), **kw, code_reachable=None)
    unreachable = aws_ingest.sast_priority(_finding(False, "MEDIUM"), **kw, code_reachable=False)
    assert reachable > unknown > unreachable


def test_compute_sast_verdicts_threads_code_reachability():
    # two weaknesses on the SAME internet->crown node; only their code-reachability differs
    graph = {
        "directed": True, "multigraph": False,
        "nodes": [
            {"id": "internet", "kind": "InternetSource"},
            {"id": "ec2", "kind": "EC2Instance"},
            {"id": "s3", "kind": "S3Bucket", "crown_jewel": True},
        ],
        "edges": [
            {"source": "internet", "target": "ec2", "kind": "EXPOSED_TO"},
            {"source": "ec2", "target": "s3", "kind": "CAN_READ_DATA"},
        ],
    }
    owned = [
        {"node_id": "ec2", "weakness_id": "w-reach", "finding": _finding(True)},
        {"node_id": "ec2", "weakness_id": "w-unreach", "finding": _finding(False)},
    ]
    v = aws_ingest.compute_sast_verdicts(graph, owned)
    assert v[("ec2", "w-reach")]["priority_score"] > v[("ec2", "w-unreach")]["priority_score"]
