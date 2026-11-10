"""Review R-18: first-page-only reads at the call sites themselves.

The audit branch routed these listings through ``_paginate_strict`` and tested the
helper, not the call sites, so nothing stopped a site from drifting back to a bare
one-page call. Each test here scripts two resources and scans in ``FakeSession``'s
``paged`` mode, which hands back the first half of every list and the rest only behind
the continuation token: a site that reads one page never sees the second resource.
"""
from __future__ import annotations

import contextlib
import io
import os
import sys
from types import SimpleNamespace

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import aws_live_scanner as A  # noqa: E402
from tests._fake_aws import FakeSession  # noqa: E402

ACCT = "111111111111"
_IDENTITY = {("sts", "GetCallerIdentity"): {
    "Account": ACCT, "Arn": f"arn:aws:iam::{ACCT}:user/t", "UserId": "AIDATEST"}}


def _scan(estate, section, *, paged=True):
    estate = {**_IDENTITY, **estate}
    sess = FakeSession(estate, paged=paged)
    with contextlib.redirect_stdout(io.StringIO()):
        s = A.AWSLiveScanner(region="us-east-1", session=sess, sections=[section])
        s.run()
    return s, sess


def _rows(s, check_id):
    return [r for r in s.results if r.check_id == check_id]


def _names(s, check_id):
    return {r.resource for r in _rows(s, check_id)}


def _assert_second_page_read(sess, service, op):
    assert (service, op) in sess.split, \
        f"{service}.{op} was not split: the test would not prove a second page is read"


def test_r18_ec2_06_reads_every_volume_page():
    estate = {("ec2", "DescribeVolumes"): {"Volumes": [
        {"VolumeId": "vol-1", "Encrypted": True, "State": "in-use"},
        {"VolumeId": "vol-2", "Encrypted": False, "State": "in-use"}]}}
    s, sess = _scan(estate, "EC2")
    _assert_second_page_read(sess, "ec2", "DescribeVolumes")
    assert any(r.status == "FAIL" and r.resource == "vol-2" for r in _rows(s, "EC2-06"))


def test_r18_sqs_01_reads_every_queue_page():
    urls = [f"https://sqs.us-east-1.amazonaws.com/{ACCT}/q1",
            f"https://sqs.us-east-1.amazonaws.com/{ACCT}/q2"]
    estate = {("sqs", "ListQueues"): {"QueueUrls": urls},
              ("sqs", "GetQueueAttributes"): lambda **kw: {"Attributes": {}}}
    s, sess = _scan(estate, "SQS")
    _assert_second_page_read(sess, "sqs", "ListQueues")
    assert {"q1", "q2"} <= _names(s, "SQS-01")


def test_r18_eks_01_reads_every_cluster_page():
    def describe(name, **_):
        return {"cluster": {"name": name, "resourcesVpcConfig": {
            "endpointPublicAccess": True, "publicAccessCidrs": ["0.0.0.0/0"]}}}
    estate = {("eks", "ListClusters"): {"clusters": ["c1", "c2"]},
              ("eks", "DescribeCluster"): describe}
    s, sess = _scan(estate, "EKS")
    _assert_second_page_read(sess, "eks", "ListClusters")
    assert {"c1", "c2"} <= _names(s, "EKS-01")


def test_r18_ecs_reads_every_cluster_and_task_definition_page():
    td = [f"arn:aws:ecs:us-east-1:{ACCT}:task-definition/td{i}:1" for i in range(60)]
    seen = []

    def describe_td(taskDefinition, **_):
        seen.append(taskDefinition)
        return {"taskDefinition": {"taskDefinitionArn": taskDefinition,
                                   "containerDefinitions": []}}
    estate = {("ecs", "ListClusters"): {"clusterArns": [
                  f"arn:aws:ecs:us-east-1:{ACCT}:cluster/a",
                  f"arn:aws:ecs:us-east-1:{ACCT}:cluster/b"]},
              ("ecs", "ListTaskDefinitions"): {"taskDefinitionArns": td},
              ("ecs", "DescribeTaskDefinition"): describe_td}
    s, sess = _scan(estate, "ECS")
    _assert_second_page_read(sess, "ecs", "ListClusters")
    _assert_second_page_read(sess, "ecs", "ListTaskDefinitions")
    # every page, and no [:50] cap
    assert sorted(seen) == sorted(td)


def test_r18_ecs_describe_clusters_is_batched_by_100():
    arns = [f"arn:aws:ecs:us-east-1:{ACCT}:cluster/c{i:03d}" for i in range(150)]
    batches = []

    def describe(clusters, **_):
        assert len(clusters) <= 100, "DescribeClusters takes at most 100 clusters"
        batches.append(list(clusters))
        return {"clusters": [{"clusterArn": a, "clusterName": a.rsplit("/", 1)[1]}
                             for a in clusters]}
    estate = {("ecs", "ListClusters"): {"clusterArns": arns},
              ("ecs", "DescribeClusters"): describe}
    _scan(estate, "ECS", paged=False)
    assert sum(len(b) for b in batches) == 150 and len(batches) == 2


def test_r18_waf_06_reads_every_load_balancer_page():
    def lb(n):
        return {"LoadBalancerArn": f"arn:aws:elasticloadbalancing:us-east-1:{ACCT}:"
                                   f"loadbalancer/app/{n}/1",
                "LoadBalancerName": n, "Type": "application", "Scheme": "internet-facing"}
    estate = {("elbv2", "DescribeLoadBalancers"): {"LoadBalancers": [lb("alb1"), lb("alb2")]}}
    s, sess = _scan(estate, "WAF")
    _assert_second_page_read(sess, "elbv2", "DescribeLoadBalancers")
    assert {"alb1", "alb2"} <= _names(s, "WAF-06")


def test_r18_rs_01_reads_every_cluster_page():
    estate = {("redshift", "DescribeClusters"): {"Clusters": [
        {"ClusterIdentifier": "rs1", "Encrypted": True},
        {"ClusterIdentifier": "rs2", "Encrypted": False}]}}
    s, sess = _scan(estate, "REDSHIFT")
    _assert_second_page_read(sess, "redshift", "DescribeClusters")
    assert any(r.status == "FAIL" and r.resource == "rs2" for r in _rows(s, "RS-01"))


def test_r18_efs_01_reads_every_file_system_page():
    estate = {("efs", "DescribeFileSystems"): {"FileSystems": [
        {"FileSystemId": "fs-1", "Encrypted": True},
        {"FileSystemId": "fs-2", "Encrypted": False}]}}
    s, sess = _scan(estate, "EFS")
    _assert_second_page_read(sess, "efs", "DescribeFileSystems")
    assert any(r.status == "FAIL" and r.resource == "fs-2" for r in _rows(s, "EFS-01"))


def test_r18_emr_02_reads_every_cluster_page():
    estate = {("emr", "ListClusters"): {"Clusters": [{"Id": "j-1"}, {"Id": "j-2"}]},
              ("emr", "DescribeCluster"): lambda ClusterId, **_: {"Cluster": {"Id": ClusterId}}}
    s, sess = _scan(estate, "EMR")
    _assert_second_page_read(sess, "emr", "ListClusters")
    assert {"j-1", "j-2"} <= _names(s, "EMR-02")


def test_r18_cfn_01_reads_every_distribution_page():
    # ListDistributions nests its token (DistributionList.NextMarker), which the
    # model-backed fake cannot split, so this one drives the paginator by hand.
    def dist(i, policy):
        return {"Id": f"E{i}", "DomainName": f"d{i}.cloudfront.net", "Status": "Deployed",
                "DefaultCacheBehavior": {"ViewerProtocolPolicy": policy}}
    pages = [{"DistributionList": {"Items": [dist(1, "https-only")], "IsTruncated": True,
                                   "NextMarker": "m2"}},
             {"DistributionList": {"Items": [dist(2, "allow-all")], "IsTruncated": False}}]

    class CF:
        def get_paginator(self, op):
            assert op == "list_distributions"
            return SimpleNamespace(paginate=lambda **kw: iter(pages))

        def list_distributions(self, **kw):           # the one-page read this replaced
            return pages[0]

        def __getattr__(self, op):                     # every other CloudFront read: empty
            return lambda **kw: {}

    s = A.AWSLiveScanner.__new__(A.AWSLiveScanner)
    A.AWSLiveScanner.__init__(s, region="us-east-1", verbose=False, sections=["CLOUDFRONT"])
    s._client = lambda service, region=None: CF()
    with contextlib.redirect_stdout(io.StringIO()):
        s._check_cloudfront()
    assert any(r.status == "FAIL" and r.resource == "d2.cloudfront.net"
               for r in _rows(s, "CFN-01"))


@pytest.mark.parametrize("section", ["EC2", "SQS", "CLOUDFRONT", "EKS", "ECS", "WAF",
                                     "REDSHIFT", "EFS", "EMR"])
def test_r18_sections_under_test_are_real_sections(section):
    # A misspelt section would scan nothing and pass vacuously.
    assert section in A.SECTIONS
