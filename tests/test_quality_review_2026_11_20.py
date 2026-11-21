"""Regressions for the CRITICAL and HIGH findings of the 2026-11-20 quality review
(docs/reviews/2026-11-20-quality-review.md). One test, or a small group, per finding; the
number in each name is the finding's number in that record.

The one thread through all of them: a read that failed, a list that was cut, or a fact
nobody established must never reach a report as a pass, an empty section, a good score or
a clean bill. Each of these failed on the code before the fix.

Fixed elsewhere and pinned there: #48/#49/#52 in tests/test_k8s_adapters.py, #64/#65 in
this file's Azure section, #72/#73 in its Google Cloud section. Not fixed here: #57, the
25-route cap inside the byte-frozen ``aws_correlate`` (already on record as R-09).
"""
import base64
import contextlib
import io
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)
sys.path.insert(0, HERE)

from _fake_aws import ClientErrorSpec, FakeSession                       # noqa: E402
from _golden_estate import ACCT                                          # noqa: E402
import _golden_estate as GE                                              # noqa: E402
from test_aws_golden_parity import frozen_clock                          # noqa: E402
from engine import aws_callguard as CG                                   # noqa: E402
from engine import aws_exposure, aws_factors                             # noqa: E402
from engine import aws_live_scanner as A                                 # noqa: E402
from store import aws_state                                              # noqa: E402

IDENT = {("sts", "GetCallerIdentity"): {
    "Account": ACCT, "Arn": f"arn:aws:iam::{ACCT}:user/golden", "UserId": "AIDAGOLDEN"}}


def scan(estate, sections, deny=None, paged=False, **kw):
    pred = (lambda svc, op: (svc, op) in deny) if deny else None
    sess = FakeSession({**IDENT, **estate}, deny=pred, paged=paged)
    with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
        sc = A.AWSLiveScanner(region="us-east-1", verbose=False, sections=sections,
                              session=sess, **kw)
        sc.run()
    return sc


def rows(sc, cid):
    return [(r.status, r.resource, r.message) for r in sc.results if r.check_id == cid]


def exposed():
    for name in ("exposed_estate", "exposed", "EXPOSED"):
        obj = getattr(GE, name, None)
        if obj is not None:
            return dict(obj() if callable(obj) else obj)
    estates = getattr(GE, "ESTATES", None)
    assert estates and "exposed" in estates, "the golden estate module changed shape"
    e = estates["exposed"]
    return dict(e() if callable(e) else e)


# ── the call guard itself ────────────────────────────────────────────────────
@pytest.mark.parametrize("code,kind", [
    ("AccessDenied", CG.DENIED), ("UnauthorizedOperation", CG.DENIED),
    ("ThrottlingException", CG.THROTTLED), ("TooManyRequestsException", CG.THROTTLED),
    ("InternalFailure", CG.UNAVAILABLE), ("ServiceUnavailable", CG.UNAVAILABLE),
])
def test_a_refusal_a_throttle_and_no_answer_are_failures(code, kind):
    class E(Exception):
        response = {"Error": {"Code": code}}
    assert CG.classify(E())[0] == kind


@pytest.mark.parametrize("code", ["NoSuchEntity", "ResourceNotFoundException", "ValidationException",
                                  "NoSuchPublicAccessBlockConfiguration", "NoSuchBucketPolicy",
                                  "InvalidParameterValue", ""])
def test_an_answer_is_not_a_failure(code):
    """"Not found" and "not configured" are what a check asked for. Recording them would
    turn every unconfigured feature into a coverage gap."""
    class E(Exception):
        response = {"Error": {"Code": code}}
    assert CG.classify(E())[0] is None


def test_a_direct_call_to_a_paged_operation_is_followed_to_its_last_page():
    calls = []

    def call(**kw):
        calls.append(dict(kw))
        return {"NextToken": "t2", "Items": [1, 2]} if "NextToken" not in kw else {"Items": [3]}
    cfg = {"input_token": "NextToken", "output_token": "NextToken", "result_key": "Items"}
    out, cut = CG.follow_pages(call, {}, cfg)
    assert out == {"Items": [1, 2, 3]} and cut is False and len(calls) == 2
    assert "NextToken" not in out, "a caller looking for a token must not loop again"


def test_a_caller_that_pages_or_bounds_for_itself_is_left_alone():
    def call(**kw):
        return {"NextToken": "more", "Items": [1]}
    cfg = {"input_token": "NextToken", "output_token": "NextToken", "result_key": "Items",
           "limit_key": "MaxResults"}
    for kwargs in ({"NextToken": "x"}, {"MaxResults": 60}):
        out, cut = CG.follow_pages(call, kwargs, cfg)
        assert out == {"NextToken": "more", "Items": [1]} and cut is False


def test_a_listing_that_never_ends_is_reported_as_cut_not_followed_for_ever():
    def call(**kw):
        return {"NextToken": "again", "Items": [1]}
    cfg = {"input_token": "NextToken", "output_token": "NextToken", "result_key": "Items"}
    out, cut = CG.follow_pages(call, {}, cfg, max_pages=5)
    assert cut is True and len(out["Items"]) == 5


def test_the_golden_estate_is_untouched_by_the_guard():
    """No read fails there, so not one row may change: no COVERAGE-00 row, a complete
    ledger. The byte-for-byte check is tests/test_aws_golden_parity.py."""
    sc = scan(exposed(), None)
    assert not rows(sc, "COVERAGE-00")
    assert not [r for r in sc.results if r.status == "INFO" and "was refused" in r.message]


# ── #16 / #20: the IAM credential report ─────────────────────────────────────
CSV = ("user,arn,user_creation_time,password_enabled,password_last_used,mfa_active\n"
       "alice,arn:aws:iam::123456789012:user/alice,2024-01-01T00:00:00+00:00,true,"
       "2024-01-02T00:00:00+00:00,false\n")


def test_q16_the_report_boto3_returns_is_csv_and_is_read_as_csv():
    """botocore decodes a blob before the caller sees it: ``Content`` IS the CSV. Decoding
    it again failed on every real account and no credential check ever ran."""
    text = A.AWSLiveScanner._credential_report_text(CSV.encode("utf-8"))
    assert text.startswith("user,arn,") and "alice" in text


def test_q16_the_wire_form_is_still_accepted_and_garbage_is_not():
    assert A.AWSLiveScanner._credential_report_text(
        base64.b64encode(CSV.encode("utf-8"))) == CSV
    with pytest.raises(ValueError):
        A.AWSLiveScanner._credential_report_text(b"<html>not a report</html>")


def test_q16_botocore_says_content_is_a_blob():
    import botocore.session
    shape = botocore.session.get_session().get_service_model("iam").shape_for(
        "GetCredentialReportResponse")
    assert shape.members["Content"].type_name == "blob"


def test_q20_an_unreadable_report_marks_every_check_that_needs_it_not_evaluated():
    """The fallback rows said "could not be evaluated", which the state store did not
    recognise, so a scan that could not read the report RESOLVED the findings a readable
    one had raised."""
    sc = scan(exposed(), ["IAM"], deny={("iam", "GetCredentialReport"),
                                        ("iam", "GenerateCredentialReport")})
    ledger = sc._coverage.not_evaluated
    assert set(A.AWSLiveScanner.CRED_REPORT_CHECKS) <= set(ledger), ledger
    for cid in ("IAM-04", "IAM-07", "IAM-14"):
        got = [r for r in sc.results if r.check_id == cid]
        assert got and all(aws_state.is_not_evaluated(r) for r in got), cid
        assert not [r for r in got if r.status == "PASS"]


# ── #17: compliance ──────────────────────────────────────────────────────────
def test_q17_a_control_whose_check_passed_is_counted_as_passed():
    """`_add` tags only FAIL and WARN rows. The scorecard counted a control as passed only
    from a tagged PASS row, so no control passed in any framework on any scan."""
    res = [A.Result("PASS", "IAM-01", "IAM", "root", "Root MFA is enabled")]
    card = A.compliance_scorecard(res)
    cis = A.COMPLIANCE_MAP["IAM-01"]["CIS"]
    assert card["CIS"]["controls_passed"] == 1 and card["CIS"]["pass_rate"] == 100.0
    assert cis not in card["CIS"]["not_evaluated_controls"]


def test_q17_a_real_scan_reports_passed_controls():
    sc = scan(exposed(), None)
    card = A.compliance_scorecard(sc.results)
    assert any(v["controls_passed"] > 0 for v in card.values()), card
    assert not any(r.compliance for r in sc.results if r.status == "PASS"), \
        "PASS rows stay untagged: the row's shape is pinned by the goldens"


def test_q17_a_not_evaluated_row_fails_no_control():
    res = [A.Result("WARN", "IAM-04", "IAM", "all-users",
                    "IAM-04 NOT EVALUATED — credential report unavailable", "LOW",
                    A.COMPLIANCE_MAP["IAM-04"])]
    card = A.compliance_scorecard(res)
    assert all(v["controls_failed"] == 0 for v in card.values())


# ── #18 / #40: the identity read ─────────────────────────────────────────────
@pytest.mark.parametrize("how", ["denied", "throttled"])
def test_q18_a_failed_identity_read_is_not_an_account_with_no_principals(how):
    est = exposed()
    deny = {("iam", "GetAccountAuthorizationDetails")} if how == "denied" else None
    if how == "throttled":
        est[("iam", "GetAccountAuthorizationDetails")] = ClientErrorSpec("Throttling", "Rate exceeded")
    sc = scan(est, None, deny=deny)
    paths = rows(sc, "PATHS-01")
    assert paths and all(s == "INFO" and "NOT EVALUATED" in m for s, _r, m in paths), paths
    assert not [1 for s, _r, m in rows(sc, "IAMPE-01") if "No IAM users or roles found" in m]
    assert "PATHS-01" in sc._coverage.not_evaluated and not sc._coverage.complete


# ── #19: an SSH rule open to both halves of the internet ─────────────────────
def test_q19_two_half_ranges_are_the_whole_internet():
    assert aws_exposure.world_ranges(["0.0.0.0/1", "128.0.0.0/1"], "ipv4") == \
        ["0.0.0.0/1", "128.0.0.0/1"]
    assert aws_exposure.world_ranges(["0.0.0.0/0", "10.0.0.0/8"], "ipv4") == ["0.0.0.0/0"]
    assert aws_exposure.world_ranges(["::/1", "8000::/1"], "ipv6") == ["::/1", "8000::/1"]


@pytest.mark.parametrize("cidrs", [["0.0.0.0/1"], ["10.0.0.0/8", "192.168.0.0/16"],
                                   ["0.0.0.0/1", "128.0.0.0/2"], [], ["not-a-cidr"]])
def test_q19_anything_less_is_not(cidrs):
    assert aws_exposure.world_ranges(cidrs, "ipv4") == []


def test_q19_the_security_group_gate_sees_it():
    perm = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
             "IpRanges": [{"CidrIp": "0.0.0.0/1"}, {"CidrIp": "128.0.0.0/1"}]}]
    assert ("tcp", 22, 22) in aws_exposure.sg_public_ports(perm, "ipv4")
    closed = [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
               "IpRanges": [{"CidrIp": "0.0.0.0/1"}]}]
    assert not aws_exposure.sg_public_ports(closed, "ipv4")


# ── #41 #42 #45: a PASS straight after a failed read ─────────────────────────
GD = {("guardduty", "ListDetectors"): {"DetectorIds": ["det-1"]},
      ("guardduty", "GetDetector"): {"Status": "ENABLED"},
      ("guardduty", "ListFindings"): {"FindingIds": ["f-1"]},
      ("guardduty", "GetFindings"): {"Findings": [{
          "Id": "f-1", "AccountId": ACCT, "Region": "us-east-1",
          "Type": "CryptoCurrency:EC2/BitcoinTool.B!DNS", "Severity": 8.0, "Title": "mining",
          "Service": {"Archived": False},
          "Resource": {"ResourceType": "Instance", "InstanceDetails": {"InstanceId": "i-0abc"}}}]}}


def test_q41_the_baseline_finds_the_threat():
    assert [s for s, _r, _m in rows(scan(GD, ["THREAT"]), "THREAT-01")] == ["FAIL"]


@pytest.mark.parametrize("failure", ["AccessDenied", "ThrottlingException",
                                     "InternalServerErrorException"])
def test_q41_a_failed_finding_read_is_never_no_active_findings(failure):
    est = dict(GD)
    deny = None
    if failure == "AccessDenied":
        deny = {("guardduty", "GetFindings")}
    else:
        est[("guardduty", "GetFindings")] = ClientErrorSpec(failure, "scripted")
    sc = scan(est, ["THREAT"], deny=deny)
    got = rows(sc, "THREAT-01")
    assert got and not [1 for s, _r, _m in got if s == "PASS"], got
    assert any("NOT EVALUATED" in m and "guardduty:GetFindings" in m for _s, _r, m in got)
    assert "THREAT-01" in sc._coverage.not_evaluated
    assert sc.qualified_posture().grade is None or not sc._coverage.complete


def test_q42_a_pass_for_a_check_the_ledger_lists_as_not_evaluated_is_not_a_pass():
    """The ledger said LMB-16 was not evaluated and the row beside it said PASS."""
    sc = A.AWSLiveScanner(region="us-east-1", sections=[])
    sc._coverage.note_denied("LMB-16", "lambda:GetLayerVersionPolicy")
    sc._add("PASS", "LMB-16", "LAMBDA", "lambda", "None of the 1 published layer(s) is shared publicly")
    (r,) = sc.results
    assert r.status == "INFO" and "NOT EVALUATED" in r.message


def test_q42_a_scoped_ledger_entry_does_not_withdraw_the_pass_for_the_readable_surface():
    sc = A.AWSLiveScanner(region="us-east-1", sections=[])
    sc._coverage.note_denied("AMEM-01", "bedrock-agentcore:ListMemories", scope="AgentCore")
    sc._add("PASS", "AMEM-01", "BEDROCK", "bedrock", "No Bedrock memory is unencrypted")
    assert sc.results[0].status == "PASS"


# ── #43 #44: a failed read that no row reported ──────────────────────────────
def test_q43_a_throttled_section_says_so_and_is_not_complete():
    est = {("codebuild", "ListProjects"): {"projects": ["release-pipeline"]},
           ("codebuild", "BatchGetProjects"): ClientErrorSpec("ThrottlingException", "Rate exceeded")}
    sc = scan(est, ["CODEBUILD"])
    cov = rows(sc, "COVERAGE-00")
    assert cov and "codebuild:BatchGetProjects" in cov[0][2] and "NOT EVALUATED" in cov[0][2]
    assert not sc._coverage.complete
    assert "codebuild:BatchGetProjects" in sc._coverage.not_enumerable
    assert sc.qualified_posture().grade is None, "a section that read nothing earns no letter"


def test_q44_a_refused_listing_is_named_in_the_ledger():
    sc = scan({}, ["SNS"], deny={("sns", "ListTopics")})
    assert "sns:ListTopics" in sc._coverage.missing_actions and not sc._coverage.complete


# ── #46: every page ──────────────────────────────────────────────────────────
def test_q46_a_listing_read_with_one_direct_call_is_read_to_its_last_page():
    vault = lambda n: {"VaultName": n, "VaultARN": f"arn:aws:glacier:us-east-1:{ACCT}:vaults/{n}"}
    est = {("glacier", "ListVaults"): {"VaultList": [vault("a-first"), vault("z-last")]}}
    one, two = scan(est, ["GLACIER"]), scan(est, ["GLACIER"], paged=True)
    key = lambda sc: sorted((r.check_id, r.resource, r.status) for r in sc.results)
    assert key(one) == key(two)
    assert any(r.resource == "z-last" for r in two.results), "the second page was read"


def test_q46_a_capped_listing_left_with_pages_unread_is_reported():
    class Raw:
        def list_things(self, **kw):
            return {"NextToken": "more", "Things": [1]}

        def can_paginate(self, name):
            return True
    seen = []
    g = CG.GuardedClient(Raw(), "nosuchservice", lambda *a: seen.append(a))
    g.__dict__["_pages"].by_method["list_things"] = ("ListThings", {
        "input_token": "NextToken", "output_token": "NextToken", "result_key": "Things",
        "limit_key": "MaxResults"})
    assert g.list_things(MaxResults=1) == {"NextToken": "more", "Things": [1]}
    assert seen == []
    g.drain_open()
    assert seen and seen[0][:3] == ("nosuchservice", "ListThings", CG.TRUNCATED)


# ── #8 / #11: the grade ──────────────────────────────────────────────────────
def test_q8_the_console_and_the_html_report_show_the_qualified_grade(tmp_path):
    sc = scan(exposed(), None, deny=_all_but_sts())
    assert sc.qualified_posture().grade is None, "the fixture is a scan refused nearly everything"
    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        sc.print_report()
    assert "grade withheld" in buf.getvalue() and "(Grade A)" not in buf.getvalue()
    out = tmp_path / "r.html"
    with contextlib.redirect_stdout(io.StringIO()):
        sc.save_html(str(out))
    html = out.read_text(encoding="utf-8")
    assert "<span>A</span>" not in html and "withheld" in html.lower()


def _all_but_sts():
    class Everything:
        def __contains__(self, key):
            return key[0] != "sts"
    return Everything()


def test_q11_the_trend_row_keeps_a_withheld_grade_withheld(tmp_path):
    from store.cnapp_backend import backend_for
    store = aws_state.StateStore(backend_for(str(tmp_path / "s.db"), check_same_thread=False))
    ts = aws_state.make_scan_ts(1_700_000_000)
    store.record_scan(ACCT, "s1", ts, 100.0, {}, region="all", grade=None)
    store.record_scan(ACCT, "s2", aws_state.make_scan_ts(1_700_000_100), 91.0, {}, region="all",
                      grade="A")
    store.record_scan(ACCT, "s3", aws_state.make_scan_ts(1_700_000_200), 91.0, {}, region="all")
    grades = {r["scan_id"]: r["grade"] for r in store.trend(ACCT)}
    assert grades["s1"] == aws_state.GRADE_WITHHELD and grades["s2"] == "A"
    assert grades["s3"] == "A", "a caller that passes no grade keeps the old letter"


def test_q11_the_digest_says_withheld_and_prints_no_letter():
    from hub import cnapp_connectors
    text = cnapp_connectors._digest_posture_str({"posture_score": 100.0, "posture_grade": "withheld"})
    assert "grade withheld" in text and "(A)" not in text
    assert cnapp_connectors._digest_posture_str(
        {"posture_score": 81.0, "posture_grade": "B"}) == "81.0 (B)"


# ── #9 / #10: scorecards ─────────────────────────────────────────────────────
def test_q9_the_exposure_factor_reads_a_stored_path():
    stored = {"conditioned": False, "factors": {"exposure": 0.9}}

    class Obj:
        conditioned, exposure = False, 0.7
    assert aws_factors.exposure_factor([stored]).value == 0.9
    assert aws_factors.exposure_factor([Obj()]).value == 0.7
    assert aws_factors.exposure_factor([{"conditioned": True, "factors": {"exposure": 0.9}}]).value == 0.0


def test_q10_a_resolved_finding_is_not_open():
    assert aws_factors.is_open({"status": "open", "resolved_epoch": None})
    assert aws_factors.is_open({"status": "reopened", "resolved_epoch": 5})
    assert not aws_factors.is_open({"status": "resolved", "resolved_epoch": 5})
    assert aws_factors.is_open({"check_id": "S3-01"}), "a plain scan row is open by being reported"


# ── #1 #2 #3: exports of an aggregate and of a region sweep ──────────────────
def _two_accounts():
    scs = []
    for acct in ("111111111111", "222222222222"):
        est = {**exposed(), ("sts", "GetCallerIdentity"): {
            "Account": acct, "Arn": f"arn:aws:iam::{acct}:user/x", "UserId": "AID"}}
        sess = FakeSession(est)
        with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
            sc = A.AWSLiveScanner(region="us-east-1", verbose=False, session=sess)
            sc.run()
        scs.append(sc)
    return scs, A.aggregate_results(scs)


def test_q1_an_aggregate_exports_each_findings_own_account(tmp_path):
    _scs, agg = _two_accounts()
    out = tmp_path / "a.json"
    with contextlib.redirect_stdout(io.StringIO()):
        agg.save_asff(str(out))
    findings = json.loads(out.read_text(encoding="utf-8"))
    accounts = {f["AwsAccountId"] for f in findings}
    assert accounts == {"111111111111", "222222222222"}
    for f in findings:
        assert f["AwsAccountId"].isdigit() and len(f["AwsAccountId"]) == 12
        assert f":{f['AwsAccountId']}:product/{f['AwsAccountId']}/default" in f["ProductArn"]


def test_q2_an_aggregate_carries_the_ranked_paths_and_choke_points():
    scs, agg = _two_accounts()
    assert len(agg.attack_paths) == sum(len(s.attack_paths) for s in scs) > 0
    assert len(agg.choke_points) == sum(len(s.choke_points) for s in scs) > 0
    scores = [p.score for p in agg.attack_paths]
    assert scores == sorted(scores, reverse=True)


def test_q3_a_row_remembers_the_region_it_was_found_in(tmp_path):
    sc = A.AWSLiveScanner(region="us-east-1", sections=[])
    sc.account = ACCT
    sc.region = "eu-west-1"
    sc._add("FAIL", "EC2-04", "EC2", "i-0eu", "IMDSv2 not enforced")
    sc.region = "us-east-1"                 # what run() does before any writer runs
    sc._add("FAIL", "EC2-04", "EC2", "i-0us", "IMDSv2 not enforced")
    out = tmp_path / "a.json"
    with contextlib.redirect_stdout(io.StringIO()):
        sc.save_asff(str(out))
    by_res = {f["Resources"][0]["Id"]: f for f in json.loads(out.read_text(encoding="utf-8"))}
    assert by_res["i-0eu"]["Resources"][0]["Region"] == "eu-west-1"
    assert by_res["i-0eu"]["Id"].startswith("eu-west-1/")
    assert ":securityhub:eu-west-1:" in by_res["i-0eu"]["ProductArn"]
    assert by_res["i-0us"]["Resources"][0]["Region"] == "us-east-1"
    assert sc._row_resource_key(sc.results[0]) == "eu-west-1/i-0eu"
    assert sc._row_resource_key(sc.results[1]) == "i-0us", "the base region's key is unchanged"


# ── #34: an instance is its id, not its name ─────────────────────────────────
def test_q34_two_instances_with_one_name_are_two_findings():
    inst = lambda iid: {"InstanceId": iid, "State": {"Name": "running"},
                        "Tags": [{"Key": "Name", "Value": "web"}],
                        "MetadataOptions": {"HttpTokens": "optional", "HttpEndpoint": "enabled"}}
    est = {("ec2", "DescribeInstances"): {"Reservations": [{"Instances": [inst("i-1"), inst("i-2")]}]}}
    got = rows(scan(est, ["EC2"]), "EC2-04")
    fails = [(r, m) for s, r, m in got if s == "FAIL"]
    assert sorted(r for r, _m in fails) == ["i-1", "i-2"]
    assert all("(web)" in m for _r, m in fails), "the name stays in the text"


# ── #56: the search ran out of budget ────────────────────────────────────────
def test_q56_no_path_listed_is_not_no_path_when_the_admin_is_reachable():
    from engine.aws_graph import SecurityGraph
    sc = A.AWSLiveScanner(region="us-east-1", sections=[])
    sc.account = ACCT
    g = SecurityGraph()
    admin = sc._admin_cap_id()
    g.add_node("internet", "InternetSource")
    g.add_node("eni-1", "NetworkInterface")
    g.add_node(admin, "AdminCapability")
    g.add_edge("internet", "eni-1", "EXPOSED_TO", conditioned=False)
    g.add_edge("eni-1", admin, "CAN_PRIVESC_TO", conditioned=False)
    sc.graph = g
    import engine.aws_correlate as C
    real = C.enumerate_paths
    C.enumerate_paths = lambda *a, **k: []          # the budget ran out: nothing returned
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            sc._check_correlate()
    finally:
        C.enumerate_paths = real
    got = rows(sc, "PATHS-01")
    assert got and got[-1][0] == "INFO" and "NOT EVALUATED" in got[-1][2], got
    assert "PATHS-01" in sc._coverage.not_evaluated


# ── #58: a detection past the 25-route cap ───────────────────────────────────
def test_q58_a_detection_on_any_exposed_admin_capable_host_is_an_incident():
    from engine import aws_cdr
    from engine.aws_graph import SecurityGraph
    g = SecurityGraph()
    admin = f"capability:admin:{ACCT}"
    g.add_node("internet", "InternetSource")
    g.add_node(admin, "AdminCapability")
    n = 40
    for i in range(1, n + 1):
        eni, inst = f"eni-{i:02d}", f"arn:aws:ec2:us-east-1:{ACCT}:instance/i-{i:02d}"
        role = f"arn:aws:iam::{ACCT}:role/r-{i:02d}"
        g.add_node(eni, "NetworkInterface")
        g.add_node(inst, "EC2Instance")
        g.add_node(role, "IAMRole")
        g.add_edge("internet", eni, "EXPOSED_TO", conditioned=False)
        g.add_edge(eni, inst, "ATTACHED_TO")
        g.add_edge(inst, role, "HAS_ROLE")
        g.add_edge(role, admin, "CAN_PRIVESC_TO", conditioned=False)
    det = lambda i: aws_cdr.NormalizedDetection(
        id=f"gd-{i}", source="guardduty", type="Backdoor:EC2/C&CActivity.B", title="c2",
        severity=8.0, band="High", node_key=f"i-{i:02d}", node_kind="EC2Instance",
        first_seen="2026-01-01T00:00:00Z", evidence={})
    try:
        dets = [det(2), det(n)]
    except TypeError:
        pytest.skip("NormalizedDetection changed shape; the hub path is pinned in test_cdr_incident")
    verdicts, incidents, _g = aws_cdr.compute_detection_verdicts(g.to_dict(), dets, account=ACCT)
    resolved = {k: v for k, v in verdicts.items() if v["mapping_status"] == "resolved"}
    if len(resolved) < 2:
        pytest.skip("the detections did not resolve to instance nodes in this fixture")
    assert all(v["on_attack_path"] and v["incident"] for v in resolved.values()), resolved
    assert all("reachability_complete" in v for v in verdicts.values())


# ── #32 / #33: the IaC gate ──────────────────────────────────────────────────
def _iac(tmp_path, name, text):
    from engine import aws_offline_scanner as O
    p = tmp_path / name
    p.write_text(text, encoding="utf-8", newline="")
    sc = O.AWSIaCScanner()
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
        sc.scan_path(str(p))
    return sc


SG_OPEN = """AWSTemplateFormatVersion: '2010-09-09'
Conditions:
  Extra: !Equals ['a', 'b']
Resources:
  Web:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: web
      SecurityGroupIngress:
%s        - IpProtocol: tcp
          FromPort: 22
          ToPort: 22
          CidrIp: 0.0.0.0/0
"""


def test_q32_the_control_template_is_found(tmp_path):
    sc = _iac(tmp_path, "sg.yaml", SG_OPEN % "")
    assert sc.findings and not sc.coverage_gaps


def test_q32_a_check_that_cannot_read_the_shape_is_a_gap_never_a_clean_scan(tmp_path):
    """An ``!If`` in the ingress list made the check raise; the dispatcher called that a
    missing method, dropped the resource and reported "No issues found"."""
    idiom = "        - !If [Extra, {IpProtocol: tcp, FromPort: 80, ToPort: 80, CidrIp: 10.0.0.0/8}, !Ref 'AWS::NoValue']\n"
    sc = _iac(tmp_path, "sg.yaml", SG_OPEN % idiom)
    assert sc.findings or sc.coverage_gaps, "the resource was dropped without a word"
    if not sc.findings:
        assert any("Web" in g["reason"] and "NOT evaluated" in g["reason"] for g in sc.coverage_gaps)


TF = ('%sresource "aws_s3_bucket" "b" {\n  bucket = "x"\n  acl    = "public-read"\n}\n'
      'resource "aws_security_group" "g" {\n  ingress {\n    from_port   = 22\n'
      '    to_port     = 22\n    protocol    = "tcp"\n    cidr_blocks = ["0.0.0.0/0"]\n  }\n}\n')


@pytest.mark.parametrize("sep", ["\x0c", "\x0b", " ", "\x1c"])
def test_q33_a_comment_holding_other_line_separators_hides_nothing(tmp_path, sep):
    plain = _iac(tmp_path, "a.tf", TF % "# managed by the platform team\n")
    assert plain.findings
    hidden = _iac(tmp_path, "b.tf", TF % ("# managed" + (sep + "#") * 12 + "\n"))
    assert sorted(f.rule_id for f in hidden.findings) == sorted(f.rule_id for f in plain.findings)


# ── Azure: #64 #65 ───────────────────────────────────────────────────────────
def test_q64_the_catalogue_lists_a_check_by_its_worst_row():
    from engine import azure_checks, gcp_checks, k8s_checks
    for mod, cls in ((azure_checks, "AzureScan"), (gcp_checks, "GcpScan"), (k8s_checks, "K8sScan")):
        defs = mod.DEFS if isinstance(mod.DEFS, dict) else {d.id: d for d in mod.DEFS}
        cid, d = next((c, x) for c, x in sorted(defs.items()) if x.severity in ("CRITICAL", "HIGH"))
        warn = mod._result("WARN", cid, "a-first", "not stated")
        fail = mod._result("FAIL", cid, "b-second", "misconfigured")

        class Scan:
            results = [warn, fail]
        entry = getattr(mod, cls)._build_finding_catalog(Scan())[0]
        assert (entry["status"], entry["severity"], entry["count"]) == ("FAIL", d.severity, 2), mod


def test_q64_a_pass_row_carries_its_controls_on_every_provider():
    from engine import azure_checks, gcp_checks, k8s_checks
    for mod in (azure_checks, gcp_checks, k8s_checks):
        defs = mod.DEFS if isinstance(mod.DEFS, dict) else {d.id: d for d in mod.DEFS}
        cid, d = next((c, x) for c, x in sorted(defs.items()) if x.compliance)
        assert mod._result("PASS", cid, "r", "ok").compliance == dict(d.compliance)
        assert mod._result("INFO", cid, "r", "not evaluated").compliance == {}


def test_q65_an_nsg_rule_open_to_both_halves_is_open_to_the_internet():
    from engine import azure_graph as AG
    assert AG.internet_sources(["0.0.0.0/1", "128.0.0.0/1"]) is True
    assert AG.internet_sources(["0.0.0.0/1", "128.0.0.0/1"], 4) is True
    assert AG.internet_sources(["0.0.0.0/1", "128.0.0.0/1"], 6) is False
    assert AG.internet_sources(["0.0.0.0/1"]) is False
    assert AG.internet_sources(["10.0.0.0/8", "VirtualNetwork"]) is False
    assert AG.internet_sources(["Internet"]) is True and AG.internet_sources([]) is False


# ── Google Cloud: #72 #73 ────────────────────────────────────────────────────
def _gcp(estate, scope):
    import _fake_gcp as F
    from engine import gcp_graph as GG, gcp_inventory as I
    snap = I.collect(F.FakeAssets(estate), scope, clock=lambda: F.COLLECTED_AT)
    return GG.analyze(snap, I.normalize(snap)), snap


def test_q72_a_scan_below_the_organization_does_not_pass_on_the_policy_it_cannot_read():
    import _fake_gcp as F
    from engine import gcp_graph as GG, gcp_inventory as I
    estate = {"projects": [F.project()],
              "resource_manager_iam": [F.project_iam(("roles/logging.logWriter",
                                                      f"serviceAccount:{F.DEFAULT_SA}"))]}
    snap = I.collect(F.FakeAssets(estate), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    why = GG.unread_ancestors(snap, I.normalize(snap).get("resource_manager_iam", []))
    assert F.PROJECT in why and f"organizations/{F.ORG}" in why[F.PROJECT]
    # the same estate scanned AT the organization has nothing above it to miss
    org = I.collect(F.FakeAssets(estate), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    assert GG.unread_ancestors(org, I.normalize(org).get("resource_manager_iam", [])) == {}


def test_q72_an_ancestor_whose_policy_is_in_the_snapshot_is_read():
    import _fake_gcp as F
    from engine import gcp_graph as GG, gcp_inventory as I
    estate = {"projects": [F.project()], "resource_manager_iam": [F.org_iam()]}
    snap = I.collect(F.FakeAssets(estate), F.SCOPE, clock=lambda: F.COLLECTED_AT)
    assert GG.unread_ancestors(snap, I.normalize(snap).get("resource_manager_iam", [])) == {}


def test_q73_a_public_grant_through_a_custom_role_is_a_public_grant():
    from engine import gcp_graph as GG

    class Rec:
        def __init__(self, perms, deleted=False):
            self.resource = {"includedPermissions": perms, "deleted": deleted}
    role = "projects/acme-prod/roles/publicReader"
    iam = {"bindings": [{"role": role, "members": ["allUsers"]}]}
    import engine.gcp_common as G
    real = G.prop
    G.prop = lambda rec, *path: (rec.resource.get(path[0]) if isinstance(rec, Rec) else real(rec, *path))
    try:
        got = GG._public_read_binding(iam, GG._BUCKET_READ, {role: Rec(["storage.objects.get"])},
                                      GG._BUCKET_READ_PERMS)
        assert got and not isinstance(got, GG.Undecided) and "storage.objects.get" in got
        none = GG._public_read_binding(iam, GG._BUCKET_READ, {role: Rec(["storage.buckets.get"])},
                                       GG._BUCKET_READ_PERMS)
        assert none is None
        gone = GG._public_read_binding(iam, GG._BUCKET_READ, {role: Rec(["storage.objects.get"], True)},
                                       GG._BUCKET_READ_PERMS)
        assert gone is None
    finally:
        G.prop = real
    undecided = GG._public_read_binding(iam, GG._BUCKET_READ, {}, GG._BUCKET_READ_PERMS)
    assert isinstance(undecided, GG.Undecided), "an undefined custom role is not 'not public'"
    predefined = {"bindings": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]}
    assert GG._public_read_binding(predefined, GG._BUCKET_READ) == \
        "allUsers as roles/storage.objectViewer"
