"""R-80 (2026-11-09 adversarial review): a deleted resource's finding stayed open forever.

Most sections answer an empty listing with ONE row ("No Lambda functions in this
region", under LMB-01) and return, so every other check over that listing emits
nothing. Coverage is "check ids with a row", so those checks were never covered and the
coverage-gated resolve could not close a finding on the last function of a region
after the function was deleted. MTTR and SLA breach counts grew without bound and the
digest never reported the win.

The fix: ``aws_live_scanner.EMPTY_INVENTORY_COVERS`` declares, per empty-listing row,
the checks that run only over that listing, and ``aws_state.vacuous_coverage`` lets a
POSITIVELY observed empty listing resolve their open findings. These tests hold both
halves, and the invariant R-04 established: a denied or failed read resolves nothing.
"""
import ast
import os
import re
import sys
from unittest.mock import MagicMock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_live_scanner as als
from hub.cnapp_registry import AccountRegistry
from hub.cnapp_service import InMemoryResultStore, PlatformService
from store import aws_state as st
from test_live_scanner import MockClientError, MockPaginator, make_scanner

ACCT = "111122223333"
COVERS = als.EMPTY_INVENTORY_COVERS
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class R:
    def __init__(self, status, check_id, section, resource, message="m", severity="HIGH"):
        self.status, self.check_id, self.section = status, check_id, section
        self.resource, self.message, self.severity = resource, message, severity


def _fold(store, results, epoch, region="us-east-1", not_evaluated=None,
          covers=COVERS):
    sid = f"scan-{epoch}"
    ts = st.make_scan_ts(epoch)
    store.record_scan(ACCT, sid, ts, 90.0, st.severity_counts(results), region=region)
    return store.classify_and_diff(ACCT, sid, ts, results, region=region,
                                   global_sections=als.AWSLiveScanner.GLOBAL_SECTIONS,
                                   not_evaluated=not_evaluated,
                                   empty_inventory_covers=covers)


def _open(store):
    return sorted(f["finding_key"] for f in store.open_findings(ACCT))


EMPTY_LMB = R("INFO", "LMB-01", "LAMBDA", "lambda", "No Lambda functions in this region", "")


def _seed(store):
    _fold(store, [R("FAIL", "LMB-05", "LAMBDA", "fn-old", "Deprecated runtime python3.7"),
                  R("FAIL", "LMB-08", "LAMBDA", "fn-old", "Function URL AuthType NONE")], 1000)
    assert _open(store) == ["LMB-05|fn-old", "LMB-08|fn-old"]


# ── the defect ─────────────────────────────────────────────────────────────────
def test_r80_empty_listing_resolves_the_deleted_functions_findings():
    s = st.StateStore.open(":memory:")
    _seed(s)
    d = _fold(s, [EMPTY_LMB], 2000)
    assert sorted(d["resolved"]) == ["LMB-05|fn-old", "LMB-08|fn-old"]
    assert _open(s) == []


def test_r80_without_the_declaration_the_store_is_unchanged():
    """The store never guesses which checks an empty listing decides."""
    s = st.StateStore.open(":memory:")
    _seed(s)
    d = _fold(s, [EMPTY_LMB], 2000, covers=None)
    assert d["resolved"] == []


def test_r80_empty_listing_does_not_inflate_the_trend_coverage_denominator():
    s = st.StateStore.open(":memory:")
    _seed(s)
    _fold(s, [EMPTY_LMB], 2000)
    rows = s._be.query_all("SELECT check_id FROM scan_coverage WHERE scan_id='scan-2000'")
    assert [r["check_id"] for r in rows] == ["LMB-01"]


def test_r80_resolution_event_says_empty_inventory():
    s = st.StateStore.open(":memory:")
    _seed(s)
    _fold(s, [EMPTY_LMB], 2000)
    notes = {r["note"] for r in s._be.query_all(
        "SELECT note FROM finding_events WHERE scan_id='scan-2000' AND to_status='RESOLVED'")}
    assert notes == {"empty inventory"}


def test_r80_a_finding_in_another_region_label_is_untouched():
    """A single-region CLI scan labels coverage with its region."""
    s = st.StateStore.open(":memory:")
    _fold(s, [R("FAIL", "LMB-05", "LAMBDA", "fn-eu", "old runtime")], 1000, region="eu-west-1")
    d = _fold(s, [EMPTY_LMB], 2000, region="us-east-1")
    assert d["resolved"] == [] and _open(s) == ["LMB-05|fn-eu"]


def test_r80_a_listing_that_still_has_the_resource_keeps_it_open():
    s = st.StateStore.open(":memory:")
    _seed(s)
    d = _fold(s, [EMPTY_LMB, R("FAIL", "LMB-05", "LAMBDA", "fn-old", "Deprecated runtime python3.7")],
              2000, region="all")
    assert "LMB-05|fn-old" in _open(s) and "LMB-05|fn-old" not in d["resolved"]


# ── a read that did not happen resolves nothing ───────────────────────────────
def test_r80_denied_listing_in_another_region_blocks_the_empty_one():
    """Hosted fold: regions merge under 'all'. One region empty, one denied."""
    s = st.StateStore.open(":memory:")
    _seed(s)
    d = _fold(s, [EMPTY_LMB,
                  R("WARN", "LMB-01", "LAMBDA", "lambda",
                    "LMB-01 NOT EVALUATED — lambda:ListFunctions failed (AccessDenied). "
                    "Not assessed, not clean")], 2000, region="us-east-1")
    assert d["resolved"] == [] and len(_open(s)) == 2


def test_r80_unmarked_listing_failure_in_another_region_blocks_the_empty_one():
    """``WARN EKS-01 eks <error>`` carries no NOT EVALUATED marker; the same generic
    resource beside the empty row is how a failed region reads."""
    s = st.StateStore.open(":memory:")
    _fold(s, [R("FAIL", "EKS-02", "EKS", "prod", "public endpoint")], 1000)
    d = _fold(s, [R("INFO", "EKS-01", "EKS", "eks", "No EKS clusters in this region", ""),
                  R("WARN", "EKS-01", "EKS", "eks", "An error occurred (ThrottlingException)")],
              2000)
    assert d["resolved"] == [] and "EKS-02|prod" in _open(s)


def test_r80_lowercase_not_evaluated_marker_blocks():
    s = st.StateStore.open(":memory:")
    _fold(s, [R("FAIL", "SSM-02", "EC2", "i-1", "Non-compliant patches")], 1000)
    d = _fold(s, [R("INFO", "SSM-01", "EC2", "ssm", "No running EC2 instances in this region", ""),
                  R("WARN", "SSM-01", "EC2", "ssm",
                    "describe_instances failed (SSM coverage not evaluated): boom")], 2000)
    assert d["resolved"] == []


def test_r80_covered_check_on_the_ledger_blocks():
    s = st.StateStore.open(":memory:")
    _seed(s)
    d = _fold(s, [EMPTY_LMB], 2000,
              not_evaluated={"LMB-08": "AccessDenied — missing lambda:GetFunctionUrlConfig"})
    assert d["resolved"] == []


def test_r80_aborted_section_blocks():
    s = st.StateStore.open(":memory:")
    _seed(s)
    d = _fold(s, [EMPTY_LMB,
                  R("FAIL", "LAMBDA", "LAMBDA", "LAMBDA",
                    "Unhandled error in section LAMBDA (eu-west-1): ReadTimeoutError")], 2000)
    assert d["resolved"] == []


def test_r80_a_fail_in_the_empty_grammar_is_not_an_empty_listing():
    assert not st.is_empty_inventory(R("FAIL", "LOG-03", "LOGGING", "config",
                                       "No AWS Config recorders found"))
    assert not st.is_empty_inventory(R("WARN", "LMB-01", "LAMBDA", "lambda",
                                       "LMB-01 NOT EVALUATED — No functions found"))
    assert st.is_empty_inventory(EMPTY_LMB)


# ── the real engine rows ───────────────────────────────────────────────────────
def _lambda_scanner(funcs=(), list_error=None):
    s = make_scanner(sections=["LAMBDA"])
    lmb = MagicMock()
    if list_error is not None:
        def _boom(_name):
            raise list_error
        lmb.get_paginator.side_effect = _boom
    else:
        lmb.get_paginator.side_effect = lambda n: MockPaginator(
            "Functions", [{"FunctionName": f} for f in funcs])
    s._clients["lambda:us-east-1"] = lmb
    s._check_lambda()
    return s


def test_r80_engine_empty_lambda_section_resolves_through_the_cli_path():
    s = st.StateStore.open(":memory:")
    _seed(s)
    scanner = _lambda_scanner(funcs=())
    assert [(r.status, r.check_id) for r in scanner.results] == [("INFO", "LMB-01")]
    d = _fold(s, scanner.results, 2000)
    assert sorted(d["resolved"]) == ["LMB-05|fn-old", "LMB-08|fn-old"]


def test_r80_engine_denied_lambda_listing_resolves_nothing():
    s = st.StateStore.open(":memory:")
    _seed(s)
    scanner = _lambda_scanner(list_error=MockClientError("AccessDeniedException", "denied"))
    d = _fold(s, scanner.results, 2000,
              not_evaluated=dict(scanner._coverage.not_evaluated))
    assert d["resolved"] == [] and len(_open(s)) == 2


def test_r80_hosted_record_lifecycle_passes_the_declaration():
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                          cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
                          secret_reader=lambda r: "x", state=st.StateStore(reg._be),
                          clock=lambda: 1)
    row = lambda r: {"status": r.status, "check_id": r.check_id, "section": r.section,  # noqa: E731
                     "resource": r.resource, "message": r.message, "severity": r.severity}
    svc.record_lifecycle(ACCT, {"results": [row(R("FAIL", "LMB-05", "LAMBDA", "fn-old", "old"))]},
                         scan_id="j1", scan_epoch=1000)
    d = svc.record_lifecycle(ACCT, {"results": [row(EMPTY_LMB)]}, scan_id="j2", scan_epoch=2000)
    assert d["resolved"] == ["LMB-05|fn-old"]


# ── the declaration is held to a static proof ─────────────────────────────────
_CHECK_RE = re.compile(r"^[A-Z][A-Z0-9]*-[0-9]{2}[A-Z]?$")


def _ids(node):
    return [(n.lineno, n.value) for n in ast.walk(node)
            if isinstance(n, ast.Constant) and isinstance(n.value, str)
            and _CHECK_RE.match(n.value)]


def _empty_sites(tree):
    """{check_id: [(method, call, returns_next)]} for every INFO/WARN empty-listing row."""
    cls = next(n for n in tree.body if isinstance(n, ast.ClassDef)
               and n.name == "AWSLiveScanner")
    sites = {}
    for m in cls.body:
        if not isinstance(m, ast.FunctionDef):
            continue
        blocks = [getattr(n, f) for n in ast.walk(m) for f in ("body", "orelse")
                  if isinstance(getattr(n, f, None), list)]
        for blk in blocks:
            for i, stmt in enumerate(blk):
                call = getattr(stmt, "value", None) if isinstance(stmt, ast.Expr) else None
                if not (isinstance(call, ast.Call) and isinstance(call.func, ast.Attribute)
                        and call.func.attr == "_add" and len(call.args) >= 5
                        and all(isinstance(a, ast.Constant) for a in call.args[:3])):
                    continue
                msg = call.args[4]
                text = (msg.value if isinstance(msg, ast.Constant) else
                        "".join(v.value if isinstance(v, ast.Constant) else "{}"
                                for v in msg.values) if isinstance(msg, ast.JoinedStr) else "")
                if call.args[0].value in ("INFO", "WARN") and st.EMPTY_INVENTORY_RE.match(text):
                    ret = i + 1 < len(blk) and isinstance(blk[i + 1], ast.Return)
                    sites.setdefault(call.args[1].value, []).append((m, call, ret))
    return sites


def test_r80_every_declared_cover_is_only_reachable_through_its_empty_listing():
    """Each key is an empty-listing row followed by ``return``; each covered id is
    emitted only after it in the same method and in no other function of the module.
    So with the listing empty, no code path could have produced a row for it."""
    src = open(os.path.join(ROOT, "engine", "aws_live_scanner.py"), encoding="utf-8").read()
    tree = ast.parse(src)
    sites = _empty_sites(tree)
    funcs = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
    for key, covered in COVERS.items():
        assert key in sites, f"{key}: no empty-listing row in the grammar"
        assert len(sites[key]) == 1, f"{key}: more than one empty-listing row"
        m, call, ret = sites[key][0]
        assert ret, f"{key}: the section does not return after its empty-listing row"
        before = {v for ln, v in _ids(m) if ln <= call.end_lineno}
        after = {v for ln, v in _ids(m) if ln > call.end_lineno}
        outside = set()
        for f in funcs:
            inside = m.lineno <= f.lineno and f.end_lineno <= m.end_lineno
            encloses = f.lineno <= m.lineno and m.end_lineno <= f.end_lineno
            if not (inside or encloses):
                outside |= {v for _, v in _ids(f)}
        for cid in covered:
            assert cid in als.CHECK_SEVERITY, f"{key}: {cid} is not a catalogued check"
            assert cid in after, f"{key}: {cid} is not emitted after the empty row"
            assert cid not in before, f"{key}: {cid} also runs before the empty row"
            assert cid not in outside, f"{key}: {cid} is emitted outside {m.name}"


def test_r80_listings_that_can_be_empty_after_a_silent_failure_are_not_declared():
    """Each of these can print its "No ..." row after a read that failed and said
    nothing (or skips checks over an independent inventory); declaring one would turn
    a silent failure into a mass resolve."""
    for unsafe in ("IAMPE-01", "SNS-01", "AGC-00", "ENC-03", "EB-01", "LSAIL-06", "ECS-01"):
        assert unsafe not in COVERS
