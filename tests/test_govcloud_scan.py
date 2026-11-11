"""P0.9 follow-up — the live scanner is partition-aware: a GovCloud scan keys and joins on
``arn:aws-us-gov:`` ARNs, end to end, through tests/_fake_aws.

P0.9 made GovCloud onboarding work, which made the next gap reachable: the engine built
ARNs itself with a literal ``arn:aws:`` in about twenty places. AWS never writes that
partition for a GovCloud account, so every such ARN either named a node nothing else names
(a second ``arn:aws:s3:::bucket`` beside the ``arn:aws-us-gov:s3:::bucket`` that AWS-returned
references use), matched no policy (a crown bucket nobody could "read"), or was refused by
the API it was sent to (a DynamoDB table whose tags could not be read, so it was never
classified). None of those fail loudly. They read as a quieter account.

The scan below is the golden ``exposed`` estate (tests/_golden_estate.py) moved into
us-gov-west-1 — every ARN, account id and region rewritten as AWS would write them there —
plus the data plane the joins need: a Macie crown-jewel bucket that Access Analyzer
reports public, a role that can read it, a GuardDuty finding on it, and a tagged DynamoDB
table. ``tests/_fake_aws.FakeSession`` reports the region's real partition, as boto3 does.

Every assertion in the ``GovCloud`` group failed on the code before this change; the
report for the change lists what each one saw then. The ``control`` test pins two
detections that were already partition-agnostic, so the threading keeps them so.
"""
from __future__ import annotations

import contextlib
import copy
import io
import json
import os
import sys
import tempfile
from datetime import datetime, timezone

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from _fake_aws import ClientErrorSpec, FakeSession              # noqa: E402
from _golden_estate import ACCT, ESTATES                         # noqa: E402
from test_aws_golden_parity import frozen_clock                  # noqa: E402
from engine import aws_live_scanner as A                         # noqa: E402

GOV_REGION = "us-gov-west-1"
GOV_ACCT = "234567890123"
GOV = "arn:aws-us-gov"
INSTANCE = f"{GOV}:ec2:{GOV_REGION}:{GOV_ACCT}:instance/i-1"
APP_ROLE = f"{GOV}:iam::{GOV_ACCT}:role/app-role"
CROWN = f"{GOV}:s3:::gov-crown"
TABLE = f"{GOV}:dynamodb:{GOV_REGION}:{GOV_ACCT}:table/gov-ledger"


def _dt(y, m, d):
    return datetime(y, m, d, tzinfo=timezone.utc)


def _to_govcloud(v):
    """The same thing as AWS would write it in us-gov-west-1."""
    if isinstance(v, str):
        return (v.replace("arn:aws:", f"{GOV}:").replace(ACCT, GOV_ACCT)
                .replace("us-east-1", GOV_REGION))
    if isinstance(v, dict):
        return {k: _to_govcloud(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_to_govcloud(x) for x in v]
    return v


def _list_tags_of_resource(region, ResourceArn, **_kw):
    """DynamoDB, as AWS answers it: an ARN from another partition names no table here."""
    if not ResourceArn.startswith(f"{GOV}:dynamodb:{GOV_REGION}:{GOV_ACCT}:table/"):
        return ClientErrorSpec("ValidationException",
                               f"Invalid ResourceArn provided as input {ResourceArn}")
    return {"Tags": [{"Key": "DataClassification", "Value": "confidential"}]}


#: Every PolicyArn the scan asked ListEntitiesForPolicy about (IAM-13 / IAM-15).
POLICY_LOOKUPS: list = []


def _list_entities_for_policy(region, PolicyArn, **_kw):
    POLICY_LOOKUPS.append(PolicyArn)
    return {"PolicyGroups": [], "PolicyUsers": [], "PolicyRoles": [], "IsTruncated": False}


def _govcloud_estate() -> dict:
    estate = {k: _to_govcloud(copy.deepcopy(v)) for k, v in ESTATES["exposed"].items()}
    # the instance-profile role can also read the crown bucket's objects
    gaad = estate[("iam", "GetAccountAuthorizationDetails")]
    gaad["RoleDetailList"][0]["RolePolicyList"].append(
        {"PolicyName": "read-crown", "PolicyDocument": {
            "Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Action": "s3:GetObject", "Resource": f"{CROWN}/*"}]}})
    estate.update({
        # Macie: a crown-jewel bucket, public
        ("macie2", "GetMacieSession"): {"status": "ENABLED"},
        ("macie2", "DescribeBuckets"): {"buckets": [{
            "bucketName": "gov-crown", "bucketArn": CROWN, "accountId": GOV_ACCT,
            "classifiableObjectCount": 40, "sensitivityScore": 90,
            "publicAccess": {"effectivePermission": "PUBLIC"},
            "sharedAccess": "NOT_SHARED", "serverSideEncryption": {"type": "AES256"}}]},
        # Access Analyzer: the same bucket, by the ARN AWS writes for it
        ("accessanalyzer", "ListAnalyzers"): {"analyzers": [{
            "arn": f"{GOV}:access-analyzer:{GOV_REGION}:{GOV_ACCT}:analyzer/acct",
            "name": "acct", "type": "ACCOUNT", "status": "ACTIVE",
            "createdAt": _dt(2025, 1, 1)}]},
        ("accessanalyzer", "ListFindingsV2"): {"findings": [{
            "id": "aa-1", "resource": CROWN, "resourceType": "AWS::S3::Bucket",
            "resourceOwnerAccount": GOV_ACCT, "status": "ACTIVE",
            "findingType": "ExternalAccess", "createdAt": _dt(2025, 6, 1),
            "updatedAt": _dt(2025, 6, 1), "analyzedAt": _dt(2025, 6, 1)}]},
        ("accessanalyzer", "GetFindingV2"): {
            "id": "aa-1", "resource": CROWN, "resourceType": "AWS::S3::Bucket",
            "resourceOwnerAccount": GOV_ACCT, "status": "ACTIVE",
            "findingType": "ExternalAccess", "createdAt": _dt(2025, 6, 1),
            "updatedAt": _dt(2025, 6, 1), "analyzedAt": _dt(2025, 6, 1),
            "findingDetails": [], "externalAccessDetails": {
                "isPublic": True, "principal": {"AWS": "*"}, "action": ["s3:GetObject"]}},
        # GuardDuty: an active finding on the same bucket
        ("guardduty", "ListDetectors"): {"DetectorIds": ["det-1"]},
        ("guardduty", "GetDetector"): {"Status": "ENABLED", "ServiceRole": "r"},
        ("guardduty", "ListFindings"): {"FindingIds": ["gd-1"]},
        ("guardduty", "GetFindings"): {"Findings": [{
            "Id": "gd-1", "Type": "Exfiltration:S3/AnomalousBehavior", "Severity": 8.0,
            "Title": "Anomalous S3 reads", "AccountId": GOV_ACCT, "Region": GOV_REGION,
            "Partition": "aws-us-gov",
            "Arn": f"{GOV}:guardduty:{GOV_REGION}:{GOV_ACCT}:detector/det-1/finding/gd-1",
            "CreatedAt": "2026-01-10T00:00:00Z", "UpdatedAt": "2026-01-10T00:00:00Z",
            "SchemaVersion": "2.0", "Service": {"Archived": False},
            "Resource": {"ResourceType": "S3Bucket",
                         "S3BucketDetails": [{"Name": "gov-crown", "Arn": CROWN}]}}]},
        # DynamoDB: a table tagged confidential (DSPM reads its tags BY ARN)
        ("dynamodb", "ListTables"): {"TableNames": ["gov-ledger"]},
        ("dynamodb", "ListTagsOfResource"): _list_tags_of_resource,
        ("iam", "ListEntitiesForPolicy"): _list_entities_for_policy,
        # an HTTP API whose integration is a GovCloud Lambda function
        ("apigatewayv2", "GetApis"): {"Items": [
            {"ApiId": "a1", "Name": "gov-api", "ProtocolType": "HTTP"}]},
        ("apigatewayv2", "GetIntegrations"): {"Items": [
            {"IntegrationId": "i1", "IntegrationType": "AWS_PROXY",
             "IntegrationUri": f"{GOV}:lambda:{GOV_REGION}:{GOV_ACCT}:function:gov-fn"}]},
    })
    return estate


def _scan(estate: dict, sections=None) -> A.AWSLiveScanner:
    session = FakeSession(estate, region=GOV_REGION)
    with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
        s = A.AWSLiveScanner(region=GOV_REGION, sections=sections, session=session)
        s.run()
    s._fake_session = session
    return s


@pytest.fixture(scope="module")
def gov():
    return _scan(_govcloud_estate())


def _fired(s, check_id, status="FAIL"):
    return [r for r in s.results if r.check_id == check_id and r.status == status]


def _edges(s, kind):
    return {(e["src"], e["dst"]) for e in s.graph.edges(kind)}


# ── the scan decided its partition once ──────────────────────────────────────────────
def test_the_scan_runs_in_the_govcloud_partition(gov):
    assert gov.partition == "aws-us-gov"
    assert gov.account == GOV_ACCT


# ── GovCloud: each of these missed, or was keyed in the wrong partition, before ───────
def test_an_exposed_instance_attack_path_is_keyed_in_govcloud(gov):
    """ATTACK-01 still fired before; its instance node read arn:aws:ec2:us-gov-west-1:...,
    an ARN that does not exist, so nothing AWS-returned (Inspector, SSM, a CDR detection)
    could ever join onto it."""
    assert _fired(gov, "ATTACK-01")
    node = gov.graph.node(INSTANCE)
    assert node is not None and node["kind"] == "EC2Instance"
    on_path = [p for p in gov.attack_paths if INSTANCE in p.nodes]
    assert on_path, [p.nodes for p in gov.attack_paths]
    for p in on_path:
        assert APP_ROLE in p.nodes
        assert not [n for n in p.nodes if str(n).startswith("arn:aws:")], p.nodes


def test_a_public_crown_bucket_is_one_node_and_the_internet_reaches_it(gov):
    """Macie keyed the crown jewel arn:aws:s3:::gov-crown while Access Analyzer's public
    finding named arn:aws-us-gov:s3:::gov-crown: two nodes, one crown and unexposed, one
    exposed and not crown, so the internet -> crown-jewel path did not exist."""
    node = gov.graph.node(CROWN)
    assert node is not None and node["props"].get("crown_jewel") is True
    assert ("internet", CROWN) in _edges(gov, "EXPOSED_TO")
    assert gov.graph.node("arn:aws:s3:::gov-crown") is None
    assert any(p.nodes[0] == "internet" and p.nodes[-1] == CROWN for p in gov.attack_paths), \
        [p.nodes for p in gov.attack_paths]
    assert any(r.resource == "gov-crown" for r in _fired(gov, "DATA-02"))


def test_a_role_that_reads_the_crown_bucket_gets_its_can_read_data_edge(gov):
    """The read probe was arn:aws:s3:::gov-crown/probe; the role's policy grants
    arn:aws-us-gov:s3:::gov-crown/*, which never matched it — no edge, no EXTACCESS-03."""
    assert (APP_ROLE, CROWN) in _edges(gov, "CAN_READ_DATA")
    assert any(r.resource == "role:app-role" for r in _fired(gov, "EXTACCESS-03"))


def test_a_guardduty_threat_lands_on_the_govcloud_bucket(gov):
    assert ("threat:gd-1", CROWN) in _edges(gov, "THREAT_ON")


def test_a_tagged_dynamodb_table_is_found_at_all(gov):
    """DSPM read the table's tags by an ARN it built, arn:aws:dynamodb:..., which DynamoDB
    in GovCloud refuses. The refusal was swallowed per table, so the crown table simply
    never appeared: a miss, not a mis-key."""
    node = gov.graph.node(TABLE)
    assert node is not None and node["props"].get("crown_jewel") is True
    assert any(r.resource == "gov-ledger" for r in _fired(gov, "DSPM-01"))


def test_an_http_api_reaches_its_govcloud_lambda(gov):
    """The integration was found by searching the URI for 'arn:aws:lambda:', which a
    GovCloud function ARN does not contain: the API fronted nothing."""
    fn = f"{GOV}:lambda:{GOV_REGION}:{GOV_ACCT}:function:gov-fn"
    assert ("apigwv2/a1", fn) in _edges(gov, "TARGETS")


def test_a_govcloud_graph_names_no_commercial_arn(gov):
    graph = json.dumps(gov.graph.to_dict(), sort_keys=True, default=str)
    assert "arn:aws:" not in graph
    assert f"{GOV}:" in graph
    assert not [r for r in gov.results if "arn:aws:" in (r.resource or "")]


def test_the_asff_export_imports_into_govcloud_security_hub(gov):
    """BatchImportFindings in GovCloud requires an arn:aws-us-gov: ProductArn."""
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "f.asff.json")
        with contextlib.redirect_stdout(io.StringIO()):
            gov.save_asff(path)
        with open(path, encoding="utf-8") as fh:
            findings = json.load(fh)
    assert findings
    assert {f["ProductArn"] for f in findings} == {
        f"{GOV}:securityhub:{GOV_REGION}:{GOV_ACCT}:product/{GOV_ACCT}/default"}


# ── GovCloud, sections the full scan would mask ──────────────────────────────────────
def _partial_estate() -> dict:
    anon = f"{GOV}:iam::{GOV_ACCT}:role/anon"
    return {
        ("sts", "GetCallerIdentity"): {"Account": GOV_ACCT, "UserId": "AIDAGOV",
                                       "Arn": f"{GOV}:iam::{GOV_ACCT}:user/auditor"},
        # the identity graph has no principals to offer: COG-06 falls back to the
        # role's attached policies, its only evidence
        ("iam", "GetAccountAuthorizationDetails"): ClientErrorSpec("AccessDenied"),
        ("cognito-identity", "ListIdentityPools"): {"IdentityPools": [
            {"IdentityPoolId": f"{GOV_REGION}:0000-1111", "IdentityPoolName": "public-app"}]},
        ("cognito-identity", "DescribeIdentityPool"): {
            "IdentityPoolId": f"{GOV_REGION}:0000-1111", "IdentityPoolName": "public-app",
            "AllowUnauthenticatedIdentities": True},
        ("cognito-identity", "GetIdentityPoolRoles"): {
            "IdentityPoolId": f"{GOV_REGION}:0000-1111", "Roles": {"unauthenticated": anon}},
        ("iam", "ListAttachedRolePolicies"): {"AttachedPolicies": [
            {"PolicyName": "AdministratorAccess",
             "PolicyArn": f"{GOV}:iam::aws:policy/AdministratorAccess"}],
            "IsTruncated": False},
        # a trail whose log bucket is public
        ("cloudtrail", "DescribeTrails"): {"trailList": [{
            "Name": "main", "S3BucketName": "gov-trail-logs", "IsMultiRegionTrail": True,
            "HomeRegion": GOV_REGION, "LogFileValidationEnabled": True,
            "TrailARN": f"{GOV}:cloudtrail:{GOV_REGION}:{GOV_ACCT}:trail/main"}]},
        ("s3", "GetPublicAccessBlock"): ClientErrorSpec("NoSuchPublicAccessBlockConfiguration"),
        ("s3control", "GetPublicAccessBlock"): ClientErrorSpec(
            "NoSuchPublicAccessBlockConfiguration"),
        ("s3", "GetBucketPolicy"): {"Policy": json.dumps({
            "Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                "Resource": f"{GOV}:s3:::gov-trail-logs/*"}]})},
    }


@pytest.fixture(scope="module")
def gov_partial():
    return _scan(_partial_estate(), sections=["LOGGING", "COGNITO_IDENTITY"])


def test_an_anonymous_role_holding_govcloud_administratoraccess_is_cog06(gov_partial):
    """The admin-policy set was commercial ARNs, so the GovCloud AdministratorAccess on
    an identity pool's ANONYMOUS role matched none of them and COG-06 PASSED: 'shows no
    admin/privesc primitive' on a role that grants the internet the account."""
    assert [r.resource for r in _fired(gov_partial, "COG-06")] == ["public-app"]
    assert not _fired(gov_partial, "COG-06", "PASS")


def test_a_public_trail_bucket_is_keyed_in_govcloud(gov_partial):
    bucket = f"{GOV}:s3:::gov-trail-logs"
    assert gov_partial.graph.node(bucket) is not None
    assert ("internet", bucket) in _edges(gov_partial, "EXPOSED_TO")
    assert gov_partial.graph.node("arn:aws:s3:::gov-trail-logs") is None
    assert _fired(gov_partial, "LOG-09")


# ── control: already partition-agnostic before this change, and still so ───────────────
def test_control_identity_findings_were_already_keyed_by_aws_returned_arns(gov):
    """IAMPE-19 keys principals by the ARN GetAccountAuthorizationDetails returns, and
    IAM-13/IAM-15 already derived the managed-policy ARN from the region. Both passed
    before this change; they are pinned so the single scan partition keeps them so."""
    alice = f"{GOV}:iam::{GOV_ACCT}:user/alice"
    assert (alice, f"capability:admin:{GOV_ACCT}") in _edges(gov, "CAN_PRIVESC_TO")
    assert any("alice" in r.resource for r in _fired(gov, "IAMPE-19"))
    assert POLICY_LOOKUPS and all(a.startswith(f"{GOV}:iam::aws:policy/")
                                  for a in POLICY_LOOKUPS), POLICY_LOOKUPS


# ── the partition decision itself ─────────────────────────────────────────────────────
@pytest.mark.parametrize("region,partition", [
    ("us-east-1", "aws"), ("eu-west-1", "aws"), ("us-gov-west-1", "aws-us-gov"),
    ("us-gov-east-1", "aws-us-gov"), ("cn-north-1", "aws-cn"), ("cn-northwest-1", "aws-cn"),
    # partitions a connected hub refuses, which the scanner can still run inside
    ("us-iso-east-1", "aws-iso"), ("us-isob-east-1", "aws-iso-b"),
    ("us-isof-south-1", "aws-iso-f"), ("eu-isoe-west-1", "aws-iso-e"),
    ("eusc-de-east-1", "aws-eusc"),
    # a sovereign-looking region the hub's table does not list keeps its partition
    ("us-gov-central-1", "aws-us-gov"),
    # not a region at all: what the scanner assumed before it knew about partitions
    ("", "aws"), ("not a region", "aws"),
])
def test_scan_partition(region, partition):
    assert A.scan_partition(region) == partition


def test_arn_partition_reads_what_aws_wrote():
    assert A.arn_partition(f"{GOV}:iam::1:role/x") == "aws-us-gov"
    assert A.arn_partition("arn:aws-iso-b:s3:::b") == "aws-iso-b"
    assert A.arn_partition("arn:aws:s3:::b") == "aws"
    for v in ("", "role/x", "arn::s3:::b", None, 7):
        assert A.arn_partition(v) == ""


def _scan_in(region, estate):
    with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
        s = A.AWSLiveScanner(region=region, sections=["ROUTE53"],
                             session=FakeSession(estate, region=region))
        s.run()
    return s


def test_run_settles_the_partition_from_the_caller_identity():
    """Seeded from the region; the caller ARN is what AWS says, and it also names an
    air-gapped partition the region table could only guess."""
    iso = _scan_in("us-iso-east-1", {("sts", "GetCallerIdentity"): {
        "Account": GOV_ACCT, "UserId": "AIDAISO",
        "Arn": f"arn:aws-iso:iam::{GOV_ACCT}:user/auditor"}})
    assert iso.partition == "aws-iso"
    commercial = _scan_in("eu-west-1", {("sts", "GetCallerIdentity"): {
        "Account": ACCT, "UserId": "AIDA", "Arn": f"arn:aws:iam::{ACCT}:user/a"}})
    assert commercial.partition == "aws"


def test_the_tls_deny_compares_the_bucket_arn_in_the_scans_partition():
    """S3-07: a deny whose NotResource carves out this bucket's objects is NOT effective.
    Written in GovCloud's partition, the carve-out was not recognised and S3-07 PASSED."""
    f = A.AWSLiveScanner._stmt_denies_insecure_transport
    st = {"Effect": "Deny", "Principal": "*", "Action": "s3:*",
          "NotResource": [f"{GOV}:s3:::b/*"],
          "Condition": {"Bool": {"aws:SecureTransport": "false"}}}
    assert f(st, "b", partition="aws-us-gov") is False
    commercial = dict(st, NotResource=["arn:aws:s3:::b/*"])
    assert f(commercial, "b") is False                      # unchanged default
    assert f(commercial, "b", partition="aws") is False


# ── the pure modules the scan leans on ────────────────────────────────────────────────
def test_effperm_matches_the_account_root_in_the_callers_partition():
    from engine import aws_effperm
    caller = f"{GOV}:iam::{GOV_ACCT}:role/reader"
    princ = {"aws": [f"{GOV}:iam::{GOV_ACCT}:root"], "wildcard": False,
             "has_condition": False}
    assert aws_effperm.principal_matches(princ, caller, GOV_ACCT) is True
    com = {"aws": [f"arn:aws:iam::{ACCT}:root"], "wildcard": False, "has_condition": False}
    assert aws_effperm.principal_matches(com, f"arn:aws:iam::{ACCT}:role/r", ACCT) is True


def test_vectorstore_reads_any_partitions_wildcard_root_as_public():
    from engine import aws_vectorstore
    gov_policy = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": f"{GOV}:iam::*:root"},
                                 "Action": "s3vectors:*", "Resource": "*"}]}
    assert aws_vectorstore.bucket_policy_exposure(gov_policy, GOV_ACCT)["public"] is True
    data = [{"name": "p", "policy": [{"Rules": [{"Resource": ["collection/kb"]}],
                                      "Principal": [f"{GOV}:iam::*:root"]}]}]
    assert aws_vectorstore.access_policy_breadth("kb", data)["broad"] is True
    com = [{"name": "p", "policy": [{"Rules": [{"Resource": ["collection/kb"]}],
                                     "Principal": ["arn:aws:iam::*:root"]}]}]
    assert aws_vectorstore.access_policy_breadth("kb", com)["broad"] is True


def test_shadowai_collapses_a_session_into_its_own_partitions_role():
    from engine import aws_shadowai
    ev = {"userIdentity": {"arn": f"{GOV}:sts::{GOV_ACCT}:assumed-role/ml-builder/s1"}}
    assert aws_shadowai._principal(ev) == f"{GOV}:iam::{GOV_ACCT}:role/ml-builder"
    com = {"userIdentity": {"arn": f"arn:aws:sts::{ACCT}:assumed-role/ml-builder/s1"}}
    assert aws_shadowai._principal(com) == f"arn:aws:iam::{ACCT}:role/ml-builder"


def test_dataflow_lands_an_rds_export_in_the_snapshots_partition():
    from engine import aws_dataflow
    src = f"{GOV}:rds:{GOV_REGION}:{GOV_ACCT}:snapshot:nightly"
    (flow,) = aws_dataflow.rds_export_flows([{"SourceArn": src, "S3Bucket": "exports",
                                              "Status": "COMPLETE"}])
    assert flow["dst"] == f"{GOV}:s3:::exports"


def test_cdr_synthesizes_a_bucket_id_in_the_graphs_partition():
    from engine import aws_cdr
    from engine.aws_graph import SecurityGraph
    det = aws_cdr.NormalizedDetection(id="d1", source="guardduty", type="t", title="t",
                                      severity=8.0, band="High", node_kind="S3Bucket",
                                      node_key="unseen-bucket")
    g = SecurityGraph()
    g.add_node(f"{GOV}:iam::{GOV_ACCT}:role/r", "IAMRole")
    assert aws_cdr.resolve_detection_node(g, det)[0] == f"{GOV}:s3:::unseen-bucket"
    assert aws_cdr.resolve_detection_node(SecurityGraph(), det, partition="aws-us-gov")[0] \
        == f"{GOV}:s3:::unseen-bucket"
    assert aws_cdr.resolve_detection_node(SecurityGraph(), det)[0] == \
        "arn:aws:s3:::unseen-bucket"


def test_malware_names_the_bucket_in_the_findings_own_partition():
    from engine import aws_malware
    d = aws_malware.normalize_guardduty_malware({
        "Id": "gd-s3", "Type": "Object:S3/MaliciousFile", "Severity": 8.0, "Title": "x",
        "Partition": "aws-us-gov",
        "Resource": {"ResourceType": "S3Bucket", "S3BucketDetails": [{"Name": "crown"}]}})
    assert d.resource_arn == f"{GOV}:s3:::crown"
    by_arn = aws_malware.normalize_guardduty_malware({
        "Id": "gd-s3", "Type": "Object:S3/MaliciousFile", "Severity": 8.0, "Title": "x",
        "Arn": f"{GOV}:guardduty:{GOV_REGION}:{GOV_ACCT}:detector/d/finding/gd-s3",
        "Resource": {"ResourceType": "S3Bucket", "S3BucketDetails": [{"Name": "crown"}]}})
    assert by_arn.resource_arn == f"{GOV}:s3:::crown"


def test_codetocloud_and_remediation_parse_an_s3_arn_in_any_partition():
    from engine import aws_codetocloud, aws_ingest, aws_pr_remediation, aws_remediate
    assert aws_codetocloud._norm(f"{GOV}:s3:::Data-Bucket/key/x") == "data-bucket"
    assert aws_codetocloud._norm("arn:aws:s3:::data-bucket/k") == "data-bucket"
    assert "data-bucket" in aws_remediate._resource_keys(f"{GOV}:s3:::data-bucket", {})
    params = aws_remediate._extract_params(f"{GOV}:s3:::data-bucket", {}, [], [],
                                           GOV_REGION, GOV_ACCT, "aws-us-gov")
    assert params["bucket"] == "data-bucket"
    assert params["boundary_arn"] == f"{GOV}:iam::{GOV_ACCT}:policy/cnapp-boundary"
    assert aws_ingest._kind_from_arn(f"{GOV}:s3:::data-bucket") == "S3Bucket"
    assert aws_pr_remediation._live_type_for(
        "encrypt_at_rest", f"{GOV}:s3-object-lambda:{GOV_REGION}:1:accesspoint/ap") == "S3"
