"""ECR Public is read in the two regions it answers in, whatever region the scan runs in.

Before this the ECRPUBLIC section built its client in the SCAN's region. Amazon ECR Public
answers only in us-east-1 and us-west-2 (botocore's endpoints data and the AWS General
Reference agree), so a commercial scan run from any other region reached a host that does
not exist, and the section ended silently: no public repositories, no gap. Neither source
says every repository is listed from one of the two, and the service's quotas are stated
per Region, so both are read.

Also pinned here: a region or a repository policy that could not be read is a stated gap
(denied or not), and "no policy" stays what it is, nobody else may write.
"""
import json
import os
import sys
from unittest.mock import MagicMock

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

from engine import aws_live_scanner as A                                # noqa: E402
from engine import aws_partition                                         # noqa: E402
from test_live_scanner import MockClientError, make_scanner              # noqa: E402

WRITE = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*",
                                   "Action": "ecr-public:PutImage"}]})


def _ep(repos, policy=WRITE, policy_error=None):
    ep = MagicMock()
    ep.describe_repositories.return_value = {
        "repositories": [{"repositoryName": n} for n in repos]}
    if policy_error is not None:
        ep.get_repository_policy.side_effect = policy_error
    else:
        ep.get_repository_policy.return_value = {"policyText": policy}
    return ep


def _scan(region="eu-west-1", **clients):
    s = make_scanner(sections=["ECRPUBLIC"])
    s.region = region
    for r, c in clients.items():
        s._clients[f"ecr-public:{r.replace('_', '-')}"] = c
    s._check_ecrpublic()
    return s


def _rows(s, status=None):
    return [r for r in s.results if r.check_id == "ECRPUB-01"
            and (status is None or r.status == status)]


def test_a_scan_from_another_region_reads_both_ecr_public_regions():
    s = _scan("eu-west-1", us_east_1=_ep(["tools"]), us_west_2=_ep(["mirror"]))
    assert "ecr-public:eu-west-1" not in s._clients, "no client in a region with no host"
    fails = {r.resource for r in _rows(s, "FAIL")}
    assert fails == {"tools", "mirror@us-west-2"}


def test_the_same_name_in_both_regions_is_two_findings_not_one():
    s = _scan("us-east-1", us_east_1=_ep(["app"]), us_west_2=_ep(["app"]))
    assert {r.resource for r in _rows(s, "FAIL")} == {"app", "app@us-west-2"}


def test_the_region_table_is_the_two_documented_regions():
    assert aws_partition.ECR_PUBLIC_REGIONS == {"aws": ("us-east-1", "us-west-2")}


@pytest.mark.parametrize("err,word", [
    (MockClientError("ThrottlingException", "slow"), "failed (ThrottlingException)"),
    (MockClientError("AccessDeniedException", "no"), "is denied"),
])
def test_a_region_that_did_not_answer_is_a_stated_gap(err, word):
    bad = MagicMock()
    bad.describe_repositories.side_effect = err
    s = _scan("eu-west-1", us_east_1=bad, us_west_2=_ep(["mirror"]))
    (gap,) = [r for r in _rows(s, "INFO") if "us-east-1" in r.resource]
    assert gap.message.startswith("NOT EVALUATED") and word in gap.message
    assert {r.resource for r in _rows(s, "FAIL")} == {"mirror@us-west-2"}
    assert ("ecr-public:DescribeRepositories" in s._coverage.missing_actions) == \
        (word == "is denied")


def test_no_policy_is_silent_and_an_unread_policy_is_a_gap():
    none = MockClientError("RepositoryPolicyNotFoundException", "no policy")
    s = _scan("us-east-1", us_east_1=_ep(["quiet"], policy_error=none),
              us_west_2=_ep([]))
    assert _rows(s) == []
    s = _scan("us-east-1", us_east_1=_ep(["slow"], policy_error=MockClientError(
        "ServerException", "boom")), us_west_2=_ep([]))
    (gap,) = _rows(s)
    assert gap.status == "INFO" and "failed (ServerException)" in gap.message


def test_ecr_public_runs_once_under_all_regions():
    assert "ECRPUBLIC" in A.AWSLiveScanner.GLOBAL_SECTIONS


# ── the scanner's denial vocabulary (found with P2.1b) ───────────────────────
@pytest.mark.parametrize("code", ["AccessDenied", "AccessDeniedException",
                                  "UnauthorizedOperation", "UnauthorizedAccess",
                                  "AuthorizationError"])
def test_every_aws_refusal_code_is_a_denial(code):
    assert A.AWSLiveScanner._is_access_denied(MockClientError(code, "no"))


@pytest.mark.parametrize("code", ["AuthFailure", "ThrottlingException", "NoSuchEntity"])
def test_bad_credentials_and_other_failures_are_not_a_missing_permission(code):
    assert not A.AWSLiveScanner._is_access_denied(MockClientError(code, "no"))


def test_the_scanner_agrees_with_the_worker_and_the_side_scan_on_ec2():
    """Three places classify AWS refusals. They had drifted: the worker and the EBS
    side-scan knew EC2's UnauthorizedOperation and the scanner did not."""
    from engine import aws_sidescan_ebs
    from hub import cnapp_worker
    for code in ("UnauthorizedOperation", "UnauthorizedAccess"):
        assert code in A.AWSLiveScanner.DENIED_CODES
        assert code in aws_sidescan_ebs._DENIED_CODES
        assert code in cnapp_worker._REFUSAL_CODES


def test_a_denied_ec2_read_names_its_action():
    """A refused ECR Public listing used to be noted only for AccessDenied; EC2-shaped
    refusals now land in the coverage ledger the same way."""
    bad = MagicMock()
    bad.describe_repositories.side_effect = MockClientError("UnauthorizedOperation", "no")
    s = _scan("us-east-1", us_east_1=bad, us_west_2=_ep([]))
    assert "ecr-public:DescribeRepositories" in s._coverage.missing_actions
