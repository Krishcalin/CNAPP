"""A failed read must say NOT EVALUATED, or the coverage gate resolves what it never saw.

Review R-04 made coverage-gated resolve skip rows that carry the NOT EVALUATED marker. The
LOW-batch work on R-80 found the rest of the defect: 146 failure rows raised from
``except`` handlers reported the bare exception ("str(e)", "Could not enumerate ...:
{e}") with no marker, and a handful wrote "NOT evaluated" / "not evaluated" in a case the
exact match missed. Each one counted as coverage, so a check whose listing failed resolved
its open findings: the same false RESOLVE, at sites the first fix could not see.

Two guards:
  * a static ratchet: every WARN/INFO ``self._add`` inside ``except ... as e`` whose
    message uses the exception must carry the marker (any case);
  * behaviour: a failed listing no longer resolves an open finding, and a lower-case
    marker is honoured by the store.
"""
from __future__ import annotations

import ast
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from store import aws_state  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SCANNER = os.path.join(ROOT, "engine", "aws_live_scanner.py")


def _literal_text(node) -> str:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.JoinedStr):
        return "".join(v.value for v in node.values if isinstance(v, ast.Constant))
    return "".join(_literal_text(c) for c in ast.iter_child_nodes(node))


def unmarked_failure_rows(source: str):
    """(line, check id) of every WARN/INFO self._add inside an ``except ... as <e>``
    handler whose message uses <e> but says nothing about not being evaluated."""
    out = []
    for handler in ast.walk(ast.parse(source)):
        if not isinstance(handler, ast.ExceptHandler) or not handler.name:
            continue
        for call in ast.walk(handler):
            if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                    and call.func.attr == "_add" and len(call.args) >= 5):
                continue
            status, msg = call.args[0], call.args[4]
            if not (isinstance(status, ast.Constant) and status.value in ("WARN", "INFO")):
                continue
            if not any(isinstance(n, ast.Name) and n.id == handler.name
                       for n in ast.walk(msg)):
                continue
            if "not evaluated" in _literal_text(msg).lower():
                continue
            cid = call.args[1].value if isinstance(call.args[1], ast.Constant) else "?"
            out.append((call.lineno, cid))
    return sorted(set(out))


def test_every_failure_row_in_the_scanner_carries_the_marker():
    with open(SCANNER, encoding="utf-8") as fh:
        bad = unmarked_failure_rows(fh.read())
    assert not bad, (
        f"{len(bad)} failure row(s) raised from an except handler carry no NOT EVALUATED "
        f"marker, so the coverage gate counts them as evaluation and resolves the check's "
        f"open findings: {bad[:10]}. Prefix the message with 'NOT EVALUATED — ' or use "
        f"self._read_failed(...).")


def test_the_ratchet_sees_each_shape_it_guards():
    src = '''
class S:
    def f(self):
        try:
            pass
        except Exception as e:
            self._add("WARN", "A-01", "A", "a", str(e))
            self._add("INFO", "B-01", "B", "b", f"could not list: {e}")
            self._add("WARN", "C-01", "C", "c", f"NOT EVALUATED - {e}")
            self._add("WARN", "D-01", "D", "d", f"listing NOT evaluated: {e}")
            self._add("FAIL", "E-01", "E", "e", str(e))
            self._add("WARN", "F-01", "F", "f", "no exception text")
'''
    assert unmarked_failure_rows(src) == [(7, "A-01"), (8, "B-01")]


def test_a_lower_case_marker_is_honoured():
    rows = [{"status": "WARN", "check_id": "BDR-01", "section": "BEDROCK",
             "resource": "bedrock",
             "message": "Model invocation logging NOT evaluated — missing permission"}]
    assert aws_state.is_not_evaluated(rows[0])
    assert "BDR-01" in aws_state.coverage_exclusions(rows)


def test_a_failed_listing_does_not_resolve_an_open_finding(tmp_path):
    """EKS-01 used to report a failed ListClusters as WARN str(e): coverage, so the
    open finding on cluster 'prod' resolved although nothing was looked at."""
    import contextlib
    import io
    from engine import aws_live_scanner as A
    from tests._fake_aws import FakeSession, ClientErrorSpec

    ident = {("sts", "GetCallerIdentity"): {"Account": "111111111111",
                                            "Arn": "arn:aws:iam::111111111111:user/t",
                                            "UserId": "AIDATEST"}}

    def describe(name, **_):
        return {"cluster": {"name": name, "resourcesVpcConfig": {
            "endpointPublicAccess": True, "publicAccessCidrs": ["0.0.0.0/0"]}}}

    store = aws_state.open(str(tmp_path / "s.db"))

    def scan(estate, epoch):
        with contextlib.redirect_stdout(io.StringIO()):
            s = A.AWSLiveScanner(region="us-east-1", sections=["EKS"],
                                 session=FakeSession({**ident, **estate}))
            s.run()
        ts = aws_state.make_scan_ts(epoch)
        sid = f"scan-{epoch}"
        store.record_scan(s.account, sid, ts, 0.0, {}, region=s.region)
        return store.classify_and_diff(
            s.account, sid, ts, s.results, region=s.region,
            not_evaluated=dict(s._coverage.not_evaluated))

    def prod_open():
        return [f for f in store.open_findings("111111111111")
                if f["check_id"] == "EKS-01" and f["resource"] == "prod"]

    scan({("eks", "ListClusters"): {"clusters": ["prod"]},
          ("eks", "DescribeCluster"): describe}, 1_700_000_000)
    assert prod_open(), "the first scan should open the EKS-01 finding on 'prod'"

    # The failure row itself opens a finding on resource 'eks'; what matters is that
    # the finding on 'prod', which this scan never looked at, is still open.
    drift = scan({("eks", "ListClusters"): ClientErrorSpec("InternalError")}, 1_700_086_400)
    assert "EKS-01|prod" not in (drift.get("resolved") or [])
    assert prod_open(), "a failed ListClusters resolved the open EKS-01 finding on 'prod'"
