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
        # Since P6.1 an integration is a backend only through a route that targets it (an
        # API with no route reaches nothing), so the API has its quick-create $default.
        ("apigatewayv2", "GetRoutes"): {"Items": [
            {"RouteKey": "$default", "AuthorizationType": "NONE",
             "Target": "integrations/i1"}]},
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


# ══ P0.9c — global AWS services in the scan's partition ═══════════════════════════════
# The follow-up above made every ARN partition-aware. The clients were not: account,
# cloudfront, iam (IAM-13/15), organizations, route53, route53domains and WAFv2's
# CLOUDFRONT scope were all built in us-east-1, which is in the commercial partition.
# Against real GovCloud those reads went to commercial endpoints with GovCloud credentials
# and were refused — ORG-* read "not a member of an AWS Organization", IAM-13 an ABSENT
# support role. The fake answered from anywhere, so nothing caught it: P0.9's "no client
# left GovCloud" assertion only ever ran the IAM section through the hub.
import botocore.session                                          # noqa: E402

from engine import aws_partition as P                            # noqa: E402

CN_REGION = "cn-north-1"
CN_ACCT = "345678901234"

#: botocore's own data, read the way the SDK reads it. ``get_data("endpoints")`` is the
#: shipped endpoints.json; the ruleset resolver is what a real request is sent with.
_BOTO = botocore.session.Session()
_BOTO.set_credentials("AKIDEXAMPLE", "not-a-secret")
_ENDPOINTS = {p["partition"]: p for p in _BOTO.get_data("endpoints")["partitions"]}
_RESOLVED: dict = {}


def _prefix(service: str) -> str:
    return _BOTO.get_service_model(service).metadata.get("endpointPrefix", service)


def _resolved_host(service: str, region: str) -> str:
    """The host a real botocore client for ``service`` in ``region`` sends to. Read
    through the endpoint RULESET, because that is what a request uses: ``meta.endpoint_url``
    comes from the legacy table and invents ``cloudfront.us-gov-west-1``, while the
    request itself goes to ``cloudfront.amazonaws.com``. Building a client opens nothing."""
    key = (service, region)
    if key not in _RESOLVED:
        c = _BOTO.create_client(service, region_name=region)
        op = c.meta.service_model.operation_model(c.meta.service_model.operation_names[0])
        ep = c._ruleset_resolver.construct_endpoint(op, {"AccountId": "123456789012"}, {})
        _RESOLVED[key] = ep.url.split("/")[2]
    return _RESOLVED[key]


def _host_in(partition: str, host: str) -> bool:
    if partition == P.GOVCLOUD:
        return "us-gov" in host
    if partition == P.CHINA:
        return host.endswith((".amazonaws.com.cn", ".amazonwebservices.com.cn"))
    raise AssertionError(partition)


def _assert_every_client_stays_in(session, partition):
    built = sorted({(svc, region) for svc, region, _e in session.clients})
    assert built
    outside = [(s, r) for s, r in built if A.scan_partition(r) != partition]
    assert not outside, f"clients built outside {partition}: {outside}"
    foreign = [(s, r, _resolved_host(s, r)) for s, r in built
               if not _host_in(partition, _resolved_host(s, r))]
    assert not foreign, f"clients whose endpoint leaves {partition}: {foreign}"
    assert not [e for _s, _r, e in session.clients if e], "no endpoint was overridden"
    return built


# ── the table is botocore's own data ─────────────────────────────────────────────────
_GLOBAL_ROWS = [(svc, p, region) for svc, row in P.GLOBAL_HOME.items()
                if svc != P.WAF_CLOUDFRONT for p, region in row.items()]


@pytest.mark.parametrize("service,partition,region", _GLOBAL_ROWS)
def test_the_global_home_is_read_from_botocores_endpoints_data(service, partition, region):
    """``partitions[p].services[<endpointPrefix>]`` in the pinned botocore's
    endpoints.json: a global service's ``partitionEndpoint`` names the region it signs
    in, a us-east-1-only service lists that one region, and a service the partition
    does not offer is absent from its block."""
    entry = _ENDPOINTS[partition]["services"].get(_prefix(service))
    if region is None:
        assert entry is None, f"botocore now lists {service} in {partition}: {entry}"
        assert not P.offered(service, partition)
        return
    assert entry is not None
    pe = entry.get("partitionEndpoint")
    if pe:
        assert entry["endpoints"][pe]["credentialScope"]["region"] == region
    else:
        plain = [k for k in entry["endpoints"] if "fips" not in k]
        assert plain == [region], plain


@pytest.mark.parametrize("service,partition,region",
                         [r for r in _GLOBAL_ROWS if r[2] is not None])
def test_every_home_region_resolves_inside_its_partition(service, partition, region):
    host = _resolved_host(service, region)
    assert A.scan_partition(region) == partition
    if partition != P.COMMERCIAL:
        assert _host_in(partition, host), host
    # global: any region of the partition reaches the same control plane
    if service != "route53domains":
        for other in _ENDPOINTS[partition]["regions"]:
            assert _resolved_host(service, other) == host, (service, other)


def test_a_govcloud_cloudfront_client_would_be_sent_to_the_commercial_host():
    """Why the scan must never BUILD a client for a service the partition lacks: the
    SDK resolves a GovCloud CloudFront client onto cloudfront.amazonaws.com, the
    commercial control plane, signed for us-gov-west-1."""
    assert _resolved_host("cloudfront", "us-gov-west-1") == "cloudfront.amazonaws.com"
    with pytest.raises(P.ServiceNotOffered,
                       match="cloudfront is not offered in partition aws-us-gov"):
        P.client_region("cloudfront", P.GOVCLOUD)


def test_the_partition_tables_agree_with_each_other():
    for svc, row in P.GLOBAL_HOME.items():
        for p, region in row.items():
            assert (region is None) == (not P.offered(svc, p)), (svc, p)
            if region is not None:
                assert A.scan_partition(region) == p
    for (svc, p), why in P.NOT_OFFERED.items():
        assert why and p in (P.GOVCLOUD, P.CHINA)
        with pytest.raises(P.ServiceNotOffered) as e:
            P.client_region(svc, p)
        assert str(e.value).startswith(f"{svc} is not offered in partition {p}: ")
    for (svc, p), why in P.UNCERTAIN.items():
        # an uncertain service is ATTEMPTED, inside the partition
        assert why and P.offered(svc, p) and P.client_region(svc, p)
        assert A.scan_partition(P.client_region(svc, p)) == p
    # a WAF CLOUDFRONT scope exists exactly where CloudFront does
    for p in (P.COMMERCIAL, P.GOVCLOUD, P.CHINA):
        assert P.offered(P.WAF_CLOUDFRONT, p) == P.offered("cloudfront", p)
    # a regional service, or a partition the table does not hold: the scan's own region
    assert P.client_region("ecr-public", P.COMMERCIAL) is None
    assert P.client_region("ec2", P.GOVCLOUD) is None
    assert P.client_region("iam", "aws-iso") is None
    assert P.client_region("route53domains", "aws-iso-b") is None


def test_the_ecr_public_rows_are_botocores_too():
    for p in (P.GOVCLOUD, P.CHINA):
        assert _ENDPOINTS[p]["services"].get(_prefix("ecr-public")) is None
    assert _ENDPOINTS[P.COMMERCIAL]["services"].get(_prefix("ecr-public")) is not None


# ── a whole GovCloud scan, every default section ─────────────────────────────────────
#: (service, check ids, resource) of every service GovCloud does not offer that a
#: default-section scan of the golden estate reaches.
_GOV_GAPS = [("cloudfront", ("CFN-01", "CFN-02", "CFN-03", "CFN-04", "CFN-05", "CFN-06"),
              "cloudfront"),
             ("cloudfront", ("EXPOSURE-03",), "cloudfront"),
             ("account", ("ACCT-01", "ACCT-02"), "account"),
             ("route53domains", ("R53-03",), "domains"),
             (P.WAF_CLOUDFRONT, ("WAF-01",), "CLOUDFRONT"),
             ("ecr-public", ("ECRPUB-01",), "ecr-public")]


def test_a_govcloud_scan_of_every_default_section_builds_no_client_outside_govcloud(gov):
    built = _assert_every_client_stays_in(gov._fake_session, P.GOVCLOUD)
    # the global control planes are asked at their GovCloud home
    for svc in ("iam", "organizations", "route53"):
        assert (svc, "us-gov-west-1") in built, svc
    # and the services GovCloud does not offer are never built at all
    assert not [b for b in built if b[0] in ("cloudfront", "account", "route53domains",
                                            "ecr-public")], built


@pytest.mark.parametrize("service,check_ids,resource", _GOV_GAPS)
def test_every_service_govcloud_does_not_offer_is_a_stated_gap(gov, service, check_ids,
                                                               resource):
    said = f"{service} is not offered in partition aws-us-gov"
    for cid in check_ids:
        rows = [r for r in gov.results if r.check_id == cid and said in r.message]
        assert rows and {r.status for r in rows} == {"INFO"}, (cid, rows)
        assert {r.resource for r in rows} == {resource}
        assert "NOT EVALUATED" in rows[0].message
        assert gov._coverage.not_evaluated[cid].startswith(said)
    # not a denial: no grant would answer it
    assert not [a for a in gov._coverage.missing_actions
                if a.startswith(service.split(":")[0] + ":")]


def test_a_service_govcloud_does_not_offer_is_never_a_pass(gov):
    for cid in ("CFN-01", "CFN-02", "CFN-03", "CFN-04", "CFN-05", "CFN-06", "ACCT-01",
                "ACCT-02", "R53-03", "ECRPUB-01"):
        assert not [r for r in gov.results if r.check_id == cid
                    and r.status in ("PASS", "FAIL", "WARN")], cid
    assert not [r for r in gov.results if r.check_id == "WAF-01"
                and r.resource == "CLOUDFRONT" and r.status != "INFO"]
    # nor an unhandled error: no section aborted
    assert not [r for r in gov.results if r.message.startswith("Unhandled error")]
    # the CloudFront axis of L7 exposure is unknowable here, so no aggregate all-clear
    assert not _fired(gov, "EXPOSURE-02", "PASS")


def test_the_gaps_reach_the_reports_coverage(gov):
    from hub import cnapp_service
    cov = json.dumps(cnapp_service.serialize_scanner(gov), default=str)
    assert "cloudfront is not offered in partition aws-us-gov" in cov
    assert "route53domains is not offered in partition aws-us-gov" in cov


# ── a whole China scan, every default section ────────────────────────────────────────
def _to_china(v):
    if isinstance(v, str):
        return (v.replace("arn:aws:", "arn:aws-cn:").replace(ACCT, CN_ACCT)
                .replace("us-east-1", CN_REGION))
    if isinstance(v, dict):
        return {k: _to_china(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_to_china(x) for x in v]
    return v


@pytest.fixture(scope="module")
def china():
    estate = {k: _to_china(copy.deepcopy(v)) for k, v in ESTATES["exposed"].items()}
    session = FakeSession(estate, region=CN_REGION)
    with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
        s = A.AWSLiveScanner(region=CN_REGION, session=session)
        s.run()
    s._fake_session = session
    return s


def test_a_china_scan_of_every_default_section_builds_no_client_outside_china(china):
    assert china.partition == "aws-cn"
    built = _assert_every_client_stays_in(china._fake_session, P.CHINA)
    assert ("iam", "cn-north-1") in built
    for svc in ("organizations", "route53", "cloudfront", "account"):
        assert (svc, "cn-northwest-1") in built, svc
    # the CLOUDFRONT scope is attempted where China's CloudFront lives
    assert ("wafv2", "cn-northwest-1") in built
    assert not [b for b in built if b[0] in ("route53domains", "ecr-public")], built


@pytest.mark.parametrize("service,check_id,resource", [
    ("route53domains", "R53-03", "domains"), ("ecr-public", "ECRPUB-01", "ecr-public")])
def test_every_service_china_does_not_offer_is_a_stated_gap(china, service, check_id,
                                                            resource):
    said = f"{service} is not offered in partition aws-cn"
    rows = [r for r in china.results if r.check_id == check_id]
    assert rows and all(r.status == "INFO" and said in r.message
                        and r.resource == resource for r in rows), rows
    assert china._coverage.not_evaluated[check_id].startswith(said)


def test_china_offers_cloudfront_so_it_is_assessed_not_skipped(china):
    assert not [r for r in china.results if "not offered in partition" in r.message
                and r.check_id.startswith(("CFN-", "ACCT-", "WAF-", "EXPOSURE-"))]
    assert not [r for r in china.results if r.message.startswith("Unhandled error")]


# ── the control: commercial and air-gapped scans keep their regions ─────────────────────
def _identity(partition, acct):
    return {("sts", "GetCallerIdentity"): {
        "Account": acct, "UserId": "AIDAX", "Arn": f"arn:{partition}:iam::{acct}:user/a"}}


def _scan_sections(region, estate, sections, all_regions=False):
    # An account with no password policy, as AWS answers it: the fake's empty output
    # would otherwise abort the IAM section before IAM-13/15 ever ask for a client.
    estate = {("iam", "GetAccountPasswordPolicy"): ClientErrorSpec("NoSuchEntity"),
              **estate}
    session = FakeSession(estate, region=region)
    with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
        s = A.AWSLiveScanner(region=region, sections=sections, session=session,
                             all_regions=all_regions)
        s.run()
    s._fake_session = session
    return s


def test_a_refused_uncertain_read_is_a_stated_gap_never_a_pass():
    """China's CLOUDFRONT WAF scope is where the documentation disagrees: attempted in
    cn-northwest-1, and AWS refusing it is reported as not evaluated, with the doubt."""
    def list_web_acls(region, Scope, **_kw):
        if Scope == "CLOUDFRONT":
            return ClientErrorSpec("WAFInvalidParameterException", "scope not supported")
        return {"WebACLs": []}
    s = _scan_sections(CN_REGION, {("wafv2", "ListWebACLs"): list_web_acls,
                                   **_identity("aws-cn", CN_ACCT)}, ["WAF"])
    rows = [r for r in s.results if r.check_id == "WAF-01" and r.resource == "CLOUDFRONT"]
    assert [r.status for r in rows] == ["WARN"]
    assert "NOT EVALUATED" in rows[0].message and "regional level only" in rows[0].message
    assert ("wafv2", "cn-northwest-1", None) in s._fake_session.clients


_GLOBAL_SECTIONS = ["ORGANIZATIONS", "IAM", "ROUTE53", "CLOUDFRONT", "WAF", "ECRPUBLIC"]


def test_a_commercial_scan_outside_us_east_1_still_asks_us_east_1():
    s = _scan_sections("eu-west-1", _identity("aws", ACCT), _GLOBAL_SECTIONS)
    built = {(svc, r) for svc, r, _e in s._fake_session.clients}
    for svc in ("organizations", "iam", "account", "route53", "route53domains",
                "cloudfront", "wafv2"):
        assert (svc, "us-east-1") in built, svc
    # ECR Public answers only in us-east-1 and us-west-2: both are read, and no client is
    # built in eu-west-1, where the host does not exist (tests/test_ecr_public_regions.py)
    assert {("ecr-public", "us-east-1"), ("ecr-public", "us-west-2")} <= built
    assert ("ecr-public", "eu-west-1") not in built
    assert not [r for r in s.results if "not offered in partition" in r.message]
    assert not [n for n in s._coverage.not_evaluated.values() if "not offered" in n]


def test_an_air_gapped_scan_asks_its_own_region_never_commercial():
    """A partition the table does not hold: the scan's own region, where the SDK resolves
    that partition's own global endpoint — never us-east-1."""
    s = _scan_sections("us-iso-east-1", _identity("aws-iso", GOV_ACCT), _GLOBAL_SECTIONS)
    assert s.partition == "aws-iso"
    assert {r for _s, r, _e in s._fake_session.clients} == {"us-iso-east-1"}
    assert not [r for r in s.results if "not offered in partition" in r.message]


# ── --all-regions sweeps the partition's regions ─────────────────────────────────────
def _regions(*names):
    return {("ec2", "DescribeRegions"): {"Regions": [
        {"RegionName": n, "Endpoint": f"ec2.{n}.amazonaws.com",
         "OptInStatus": "opt-in-not-required"} for n in names]}}


def test_all_regions_in_govcloud_sweeps_govclouds_regions_only():
    estate = {**_identity("aws-us-gov", GOV_ACCT),
              **_regions("us-gov-west-1", "us-gov-east-1")}
    # started from us-gov-east-1, so "home" and "the scan's region" differ
    s = _scan_sections("us-gov-east-1", estate,
                       ["IAM", "EC2", "ROUTE53", "WAF", "CLOUDFRONT"], all_regions=True)
    _assert_every_client_stays_in(s._fake_session, P.GOVCLOUD)
    ec2_regions = {r for svc, r, _e in s._fake_session.clients if svc == "ec2"}
    assert ec2_regions == {"us-gov-west-1", "us-gov-east-1"}
    # a global section is asked at home
    assert {r for svc, r, _e in s._fake_session.clients if svc == "route53"} == \
        {"us-gov-west-1"}
    assert ("iam", "us-gov-west-1", None) in s._fake_session.clients     # IAM-13/15
    # WAF is regional and runs in both regions, but the partition did not change
    # between them: its CLOUDFRONT-scope gap is stated once, not once per region
    gaps = [r for r in s.results if r.check_id == "WAF-01" and r.resource == "CLOUDFRONT"]
    assert [r.status for r in gaps] == ["INFO"]
    assert [r.check_id for r in s.results if r.check_id.startswith("CFN-")] == \
        ["CFN-01", "CFN-02", "CFN-03", "CFN-04", "CFN-05", "CFN-06"]


def test_a_region_of_another_partition_is_never_swept():
    """DescribeRegions answers per partition; if anything ever named a commercial region
    to a GovCloud scan it is dropped, and a list with nothing of our own is no list."""
    estate = {**_identity("aws-us-gov", GOV_ACCT),
              **_regions("us-gov-west-1", "us-east-1", "cn-north-1")}
    s = _scan_sections(GOV_REGION, estate, ["EC2"], all_regions=True)
    assert {r for _s, r, _e in s._fake_session.clients} == {GOV_REGION}
    assert A.REGION_LIST_UNREAD not in s._coverage.not_enumerable

    only_foreign = {**_identity("aws-us-gov", GOV_ACCT), **_regions("us-east-1")}
    s = _scan_sections(GOV_REGION, only_foreign, ["EC2"], all_regions=True)
    assert {r for _s, r, _e in s._fake_session.clients} == {GOV_REGION}
    assert "no region in this scan's partition (aws-us-gov" in \
        s._coverage.not_enumerable[A.REGION_LIST_UNREAD]


def test_the_cli_lists_org_accounts_at_organizations_home():
    for region, home in (("us-gov-east-1", "us-gov-west-1"), ("eu-west-1", "us-east-1"),
                         ("cn-north-1", "cn-northwest-1")):
        session = FakeSession({}, region=region)
        assert A.list_org_accounts(base_session=session, region=region) == []
        assert session.clients == [("organizations", home, None)]


# ── adversarial: R53-06 builds clients from a REGION IN A DNS NAME ─────────────────────
# A record can point anywhere, and a GovCloud zone aliasing commercial resources is the
# documented pattern (CloudFront is not offered there). The dangling-DNS check built a
# client in whatever region the target named — a commercial endpoint asked with GovCloud
# credentials — and a GovCloud head_bucket on a commercial bucket's name answers 404,
# which it reported as a CONFIRMED takeover.
def _zone(name, records):
    return {
        ("route53", "ListHostedZones"): {"HostedZones": [{
            "Id": "/hostedzone/Z1", "Name": name + ".", "CallerReference": "r",
            "Config": {"PrivateZone": False}}], "IsTruncated": False, "MaxItems": "100"},
        ("route53", "ListResourceRecordSets"): {"ResourceRecordSets": records,
                                                "IsTruncated": False, "MaxItems": "100"}}


def _cname(fqdn, target):
    return {"Name": fqdn + ".", "Type": "CNAME", "TTL": 300,
            "ResourceRecords": [{"Value": target}]}


def _r53_06(s, fqdn=None):
    return [r for r in s.results if r.check_id == "R53-06"
            and (fqdn is None or r.resource == fqdn)]


def test_a_govcloud_zone_aliasing_commercial_targets_is_never_read_in_commercial():
    estate = {**_identity("aws-us-gov", GOV_ACCT), **_zone("gov.example", [
        _cname("www.gov.example", "www.gov.example.s3-website-us-east-1.amazonaws.com"),
        _cname("lb.gov.example", "dualstack.app-1.us-east-1.elb.amazonaws.com"),
        _cname("eb.gov.example", "app.us-east-1.elasticbeanstalk.com"),
        _cname("cdn.gov.example", "d111.cloudfront.net"),
        _cname("gone.gov.example", "gone-1.us-gov-west-1.elb.amazonaws.com")])}
    s = _scan_sections(GOV_REGION, estate, ["ROUTE53"])
    _assert_every_client_stays_in(s._fake_session, P.GOVCLOUD)
    assert not [c for c in s._fake_session.calls if c[2] == "HeadBucket"]
    for fqdn in ("www.gov.example", "lb.gov.example", "eb.gov.example"):
        (row,) = _r53_06(s, fqdn)
        assert row.status == "WARN" and "NOT EVALUATED" in row.message
        assert "is in AWS partition aws, outside this scan's partition aws-us-gov" \
            in row.message
    (cdn,) = _r53_06(s, "cdn.gov.example")
    assert cdn.status == "WARN" and "cloudfront is not offered in partition aws-us-gov" \
        in cdn.message
    assert s._coverage.not_evaluated["R53-06"] == (
        "cloudfront is not offered in partition aws-us-gov (CloudFront alias targets)")
    # a GovCloud target is parsed now (it never matched the two-word region pattern),
    # and checked in its own region
    (gone,) = _r53_06(s, "gone.gov.example")
    assert gone.status == "WARN" and "not present in us-gov-west-1" in gone.message
    assert ("elbv2", "us-gov-west-1", None) in s._fake_session.clients
    # no verdict either way: no confirmed takeover, no all-clear
    assert not [r for r in _r53_06(s) if r.status in ("FAIL", "PASS")]
    assert s.graph is None or not list(s.graph.edges("CAN_TAKEOVER"))


def test_a_china_zones_cn_targets_are_classified_not_counted_clean():
    """China's service domains end in .cn, which the classifier did not match: a record
    pointing at a deleted China load balancer fell through to "not dangling" and the
    zone reported a PASS."""
    estate = {**_identity("aws-cn", CN_ACCT), **_zone("cn.example", [
        _cname("lb.cn.example", "gone-1.cn-north-1.elb.amazonaws.com.cn"),
        _cname("eb.cn.example", "gone.cn-north-1.elasticbeanstalk.com.cn"),
        _cname("cdn.cn.example", "d222.cloudfront.cn"),
        _cname("com.cn.example", "d333.cloudfront.net")])}
    s = _scan_sections(CN_REGION, estate, ["ROUTE53"])
    _assert_every_client_stays_in(s._fake_session, P.CHINA)
    assert not [r for r in _r53_06(s) if r.status == "PASS"]
    assert "not present in cn-north-1" in _r53_06(s, "lb.cn.example")[0].message
    assert _r53_06(s, "eb.cn.example")[0].status == "FAIL"     # its own region, read
    assert ("elasticbeanstalk", "cn-north-1", None) in s._fake_session.clients
    assert "not owned by this account" in _r53_06(s, "cdn.cn.example")[0].message
    assert "is in AWS partition aws, outside this scan's partition aws-cn" in \
        _r53_06(s, "com.cn.example")[0].message


def test_a_commercial_zone_is_classified_as_before():
    estate = {**_identity("aws", ACCT), **_zone("example.com", [
        _cname("eb.example.com", "gone.us-east-1.elasticbeanstalk.com"),
        _cname("cn.example.com", "d444.cloudfront.cn")])}
    s = _scan_sections("eu-west-1", estate, ["ROUTE53"])
    (eb,) = _r53_06(s, "eb.example.com")
    assert eb.status == "FAIL" and "TAKEABLE" in eb.message
    assert ("elasticbeanstalk", "us-east-1", None) in s._fake_session.clients
    assert "is in AWS partition aws-cn, outside this scan's partition aws" in \
        _r53_06(s, "cn.example.com")[0].message


def test_the_unknowable_cloudfront_axis_withholds_the_all_clear_in_every_region():
    """`_build_l7_exposure` resets its read-error flag per region, and CloudFront is
    enumerated once per scan: a gap remembered only in the first region would let the
    second report "no internet-reachable workloads" as a PASS."""
    estate = {**_identity("aws-us-gov", GOV_ACCT),
              **_regions("us-gov-west-1", "us-gov-east-1"),
              ("ec2", "DescribeNetworkInterfaces"): {"NetworkInterfaces": [{
                  "NetworkInterfaceId": "eni-1", "VpcId": "vpc-1", "SubnetId": "subnet-1",
                  "Groups": [], "Status": "in-use",
                  "PrivateIpAddresses": [{"PrivateIpAddress": "10.0.0.5", "Primary": True}],
                  "Attachment": {"InstanceId": "i-1"}}]}}
    s = _scan_sections(GOV_REGION, estate, ["IAMPRIVESC", "EXPOSURE"], all_regions=True)
    _assert_every_client_stays_in(s._fake_session, P.GOVCLOUD)
    agg = [r for r in s.results if r.check_id == "EXPOSURE-02" and r.resource == "all-enis"]
    assert [r.status for r in agg] == ["WARN", "WARN"], agg
    gap = [r for r in s.results if r.check_id == "EXPOSURE-03"
           and "cloudfront is not offered in partition aws-us-gov" in r.message]
    assert [r.status for r in gap] == ["INFO"]
