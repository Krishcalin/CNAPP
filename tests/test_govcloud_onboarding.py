"""P0.9 — AWS GovCloud (US) onboarding, end to end, through tests/_fake_aws.

D16 (docs/DECISIONS.md): one hub serves commercial, US Gov and China tenants, and
sovereignty is per CONNECTION. So a GovCloud account must get, from the same hub:

* an ``arn:aws-us-gov:`` scanner role, and a Launch-Stack link on the GovCloud console
  carrying the hub's GovCloud role and a GovCloud-hosted template;
* its AssumeRole made by the hub's GovCloud identity, on a GovCloud REGIONAL STS host;
* its scan run in its own region, with no client ever built for a commercial region;

and a hub with no GovCloud identity must refuse BEFORE minting a secret or calling AWS,
without denying the account: the hub's configuration says nothing about the customer.

Every AWS call below goes to a ``FakeSession`` built from botocore's own service models;
nothing reaches the network (tests/conftest.py refuses it).
"""
from __future__ import annotations

import json
import os
import sys
import types

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from _fake_aws import ClientErrorSpec, FakeSession                       # noqa: E402
from engine import aws_live_scanner as als                               # noqa: E402
from engine import aws_partition as P                                    # noqa: E402
from engine import cnapp_endpoints                                       # noqa: E402
from hub import cnapp_onboarding, cnapp_server, cnapp_worker            # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService, ScanSpec  # noqa: E402

GOV_ACCT = "234567890123"
COM_ACCT = "123456789012"
HUB = "arn:aws:iam::555000111222:role/CnappHubRole"
GOV_HUB = "arn:aws-us-gov:iam::555000999888:role/CnappHubRole"
GOV_TEMPLATE = "https://ow-hub.s3.us-gov-west-1.amazonaws.com/cnapp-scanner-role.yaml"
EXTERNAL_ID = "ext-0123456789abcdef0123"
GOV_ROLE = f"arn:aws-us-gov:iam::{GOV_ACCT}:role/CnappScannerRole"


# ── the partition table ─────────────────────────────────────────────────────────
@pytest.mark.parametrize("region,partition", [
    ("us-east-1", "aws"), ("eu-west-1", "aws"), ("ap-southeast-4", "aws"),
    ("us-gov-west-1", "aws-us-gov"), ("us-gov-east-1", "aws-us-gov"),
    ("cn-north-1", "aws-cn"), ("cn-northwest-1", "aws-cn"),
])
def test_a_region_names_its_partition(region, partition):
    assert P.partition_for_region(region) == partition


@pytest.mark.parametrize("region", ["us-iso-east-1", "us-isob-east-1", "eusc-de-east-1",
                                    "us-gov-central-1", "cn-south-9", "", "not a region"])
def test_a_partition_this_hub_cannot_serve_is_refused_never_guessed(region):
    """Defaulting an unknown or air-gapped region to commercial is the defect itself."""
    with pytest.raises(P.UnsupportedPartition):
        P.partition_for_region(region)


def test_govcloud_hosts_arns_and_sovereignty():
    assert P.role_arn(GOV_ACCT, "CnappScannerRole", "aws-us-gov") == GOV_ROLE
    assert P.sts_host("us-gov-west-1") == "sts.us-gov-west-1.amazonaws.com"
    assert P.sts_host("us-gov-east-1") == "sts.us-gov-east-1.amazonaws.com"
    assert P.sts_host("cn-north-1") == "sts.cn-north-1.amazonaws.com.cn"
    assert P.get("aws-us-gov").console_host == "console.amazonaws-us-gov.com"
    assert P.home_region("aws-us-gov", ["us-east-1", "us-gov-east-1"]) == "us-gov-east-1"
    assert P.home_region("aws-us-gov", ["eu-west-1"]) == "us-gov-west-1"
    assert {P.sovereign(p) for p in P.PARTITIONS} <= set(cnapp_endpoints.PARTITIONS)
    assert P.sovereign("aws-us-gov") == "us-gov" and P.sovereign("aws-cn") == "china"


# ── the Launch-Stack link ───────────────────────────────────────────────────────
def test_a_commercial_link_is_unchanged():
    url = cnapp_onboarding.build_launch_url("https://t/x.yaml", HUB, "e", "us-east-1")
    assert url.startswith("https://console.aws.amazon.com/cloudformation/home"
                          "?region=us-east-1#/stacks/quickcreate?templateURL=")


def test_a_govcloud_link_opens_the_govcloud_console():
    url = cnapp_onboarding.build_launch_url(GOV_TEMPLATE, GOV_HUB, "e", "us-gov-west-1")
    assert url.startswith("https://console.amazonaws-us-gov.com/cloudformation/home"
                          "?region=us-gov-west-1#/stacks/quickcreate?")
    assert "console.aws.amazon.com" not in url


# ── the service ──────────────────────────────────────────────────────────────────
def _svc(*, partitions=True, **over):
    written = []

    def writer(account_id, value):
        written.append((account_id, value))
        return f"ssm://ow/{account_id}"

    kw = dict(registry=AccountRegistry.open(":memory:"), results=InMemoryResultStore(),
              hub_role_arn=HUB, cfn_template_url="https://t/x.yaml",
              secret_writer=writer, secret_reader=lambda ref: EXTERNAL_ID,
              id_gen=lambda: EXTERNAL_ID, clock=lambda: 1_700_000_000,
              aws_partitions=({"aws-us-gov": {"hub_role_arn": GOV_HUB,
                                              "cfn_template_url": GOV_TEMPLATE}}
                              if partitions else None))
    kw.update(over)
    svc = PlatformService(**kw)
    svc._written = written
    return svc


def test_onboarding_a_govcloud_account_uses_the_govcloud_identity_throughout():
    svc = _svc()
    out = svc.init_onboarding(GOV_ACCT, region="us-gov-west-1")
    assert out["partition"] == "aws-us-gov"
    acct = svc.registry.get_account(GOV_ACCT)
    assert acct["role_arn"] == GOV_ROLE
    assert acct["enabled_regions"] == ["us-gov-west-1"]
    url = out["cfn_launch_url"]
    assert url.startswith("https://console.amazonaws-us-gov.com/")
    assert "param_HubRoleArn=" + cnapp_onboarding.quote(GOV_HUB, safe="") in url
    assert "templateURL=" + cnapp_onboarding.quote(GOV_TEMPLATE, safe="") in url
    assert HUB not in url and "arn%3Aaws%3Aiam" not in url
    assert f"ParameterValue={GOV_HUB}" in out["cli"] and "--region us-gov-west-1" in out["cli"]


def test_the_same_hub_still_onboards_commercial_accounts_as_before():
    svc = _svc()
    out = svc.init_onboarding(COM_ACCT, region="us-east-1")
    assert out["partition"] == "aws"
    assert svc.registry.get_account(COM_ACCT)["role_arn"] == \
        f"arn:aws:iam::{COM_ACCT}:role/CnappScannerRole"
    assert out["cfn_launch_url"].startswith("https://console.aws.amazon.com/")
    assert "param_HubRoleArn=" + cnapp_onboarding.quote(HUB, safe="") in out["cfn_launch_url"]


def test_a_hub_without_a_govcloud_identity_refuses_before_minting_anything():
    svc = _svc(partitions=False)
    with pytest.raises(ValueError, match="no identity in AWS partition aws-us-gov"):
        svc.init_onboarding(GOV_ACCT, region="us-gov-west-1")
    assert svc._written == []                         # no orphaned ExternalId
    assert svc.registry.get_account(GOV_ACCT) is None


def test_a_commercial_hub_role_configured_for_govcloud_is_refused():
    svc = _svc(aws_partitions={"aws-us-gov": {"hub_role_arn": HUB,
                                              "cfn_template_url": GOV_TEMPLATE}})
    with pytest.raises(ValueError, match="not a aws-us-gov ARN"):
        svc.init_onboarding(GOV_ACCT, region="us-gov-west-1")
    assert svc._written == []


def test_an_account_cannot_be_moved_into_another_partition():
    svc = _svc()
    svc.init_onboarding(GOV_ACCT, region="us-gov-west-1")
    with pytest.raises(ValueError, match="is onboarded in AWS partition aws-us-gov"):
        svc.init_onboarding(GOV_ACCT, region="us-east-1")
    # re-onboarding INTO its own partition reuses the ExternalId and keeps the role
    again = svc.init_onboarding(GOV_ACCT, region="us-gov-east-1")
    assert again["reused"] is True and again["partition"] == "aws-us-gov"
    assert svc.registry.get_account(GOV_ACCT)["role_arn"] == GOV_ROLE


def test_the_api_maps_a_cross_partition_reonboard_to_409():
    pytest.importorskip("fastapi")
    from fastapi.testclient import TestClient
    from hub import cnapp_api
    svc = _svc()
    c = TestClient(cnapp_api.create_app(svc, current_role=lambda: "admin"))
    ok = c.post("/accounts", json={"account_id": GOV_ACCT, "region": "us-gov-west-1"})
    assert ok.status_code == 201, ok.text
    assert ok.json()["cfn_launch_url"].startswith("https://console.amazonaws-us-gov.com/")
    clash = c.post("/accounts", json={"account_id": GOV_ACCT, "region": "eu-west-1"})
    assert clash.status_code == 409
    unsupported = c.post("/accounts", json={"account_id": COM_ACCT, "region": "us-iso-east-1"})
    assert unsupported.status_code == 400


# ── the fakes: the hub's GovCloud identity and the customer's GovCloud account ──
def _hub_fake(seen):
    def assume_role(region, **kw):
        seen.append(dict(kw, region=region))
        if not kw["RoleArn"].startswith("arn:aws-us-gov:"):
            return ClientErrorSpec("InvalidClientTokenId", "GovCloud STS cannot see it")
        if kw.get("ExternalId") != EXTERNAL_ID:
            return ClientErrorSpec("AccessDenied")
        return {"Credentials": {"AccessKeyId": "ASIAGOVCLOUDFAKE0001", "SecretAccessKey": "s",
                                "SessionToken": "t", "Expiration": "2026-11-11T00:00:00Z"}}
    return FakeSession({("sts", "AssumeRole"): assume_role}, region="us-gov-west-1")


def _target_fake():
    return FakeSession({("sts", "GetCallerIdentity"): {
        "Account": GOV_ACCT, "UserId": "AROAFAKE:cnapp-scan",
        "Arn": f"arn:aws-us-gov:sts::{GOV_ACCT}:assumed-role/CnappScannerRole/cnapp-scan"},
        # An account with no password policy answers NoSuchEntity. The model's empty output
        # is an answer AWS never gives; it crashed the IAM section and left an unregistered
        # "IAM" FAIL in every recording of the suite (docs/CHECK_FIRING.md).
        ("iam", "GetAccountPasswordPolicy"): ClientErrorSpec("NoSuchEntity")},
        region="us-gov-west-1")


def test_validation_assumes_the_role_on_govcloud_sts_with_the_govcloud_identity():
    svc = _svc()
    svc.init_onboarding(GOV_ACCT, region="us-gov-west-1")
    seen, hub, target = [], None, _target_fake()
    hub = _hub_fake(seen)
    assume_fn, client_factory = cnapp_server._validation_seams(
        {"aws-us-gov": hub},
        client_for_creds=lambda creds, service, region, endpoint_url:
            target.client(service, region_name=region, endpoint_url=endpoint_url))
    svc.assume_role_fn, svc.client_factory = assume_fn, client_factory
    result = svc.validate_account(GOV_ACCT)
    assert result["health"] == "healthy", result
    assert svc.registry.get_account(GOV_ACCT)["onboarding_status"] == "active"
    assert seen[0]["RoleArn"] == GOV_ROLE and seen[0]["region"] == "us-gov-west-1"
    assert ("sts", "us-gov-west-1", "https://sts.us-gov-west-1.amazonaws.com") in hub.clients
    # nothing on either side was built for a commercial region or host
    for _svc_name, region, endpoint in hub.clients + target.clients:
        assert P.partition_for_region(region) == "aws-us-gov"
        assert endpoint in (None, "https://sts.us-gov-west-1.amazonaws.com")


def test_validation_without_a_govcloud_identity_refuses_and_denies_nothing():
    svc = _svc()
    svc.init_onboarding(GOV_ACCT, region="us-gov-west-1")
    svc.aws_partitions = {}                           # the hub lost its GovCloud config
    called = []
    svc.assume_role_fn = lambda *a: called.append(a)
    with pytest.raises(ValueError, match="no identity in AWS partition aws-us-gov"):
        svc.validate_account(GOV_ACCT)
    assert called == []
    assert svc.registry.get_account(GOV_ACCT)["onboarding_status"] == "pending"


# ── the scan worker, end to end ─────────────────────────────────────────────────
def _active_gov_svc(monkeypatch, base_sessions):
    reg = AccountRegistry.open(":memory:")
    svc = _svc(registry=reg)
    svc.init_onboarding(GOV_ACCT, region="us-gov-west-1")
    reg.set_onboarding_status(GOV_ACCT, "active", 1)
    target = _target_fake()
    built = []

    def session_ctor(**kw):
        built.append(kw)
        return target
    monkeypatch.setattr(als, "boto3", types.SimpleNamespace(Session=session_ctor))
    svc.session_factory = cnapp_worker.make_session_factory(
        reg, lambda ref: EXTERNAL_ID, region="us-east-1", base_sessions=base_sessions)
    return svc, target, built


def test_a_govcloud_scan_runs_in_govcloud_from_assume_role_to_results(monkeypatch):
    seen = []
    hub = _hub_fake(seen)
    svc, target, built = _active_gov_svc(monkeypatch, {"aws-us-gov": lambda: hub})
    (job_id,) = svc.trigger_scan([GOV_ACCT])
    job = svc.registry.get_scan_job(job_id)
    out = cnapp_worker.run_scan_job(
        svc, job, spec=ScanSpec(sections=["IAM"], all_regions=False))
    assert out["status"] == "done", out
    # the hub's GovCloud identity made the AssumeRole, on GovCloud's regional STS
    assert seen and seen[0]["RoleArn"] == GOV_ROLE and seen[0]["ExternalId"] == EXTERNAL_ID
    assert ("sts", "us-gov-west-1", "https://sts.us-gov-west-1.amazonaws.com") in hub.clients
    assert built[0]["region_name"] == "us-gov-west-1"
    # the scan ran in the account's own region, and no client left GovCloud
    payload = svc.results.get_latest(GOV_ACCT)
    assert payload["region"] == "us-gov-west-1"
    assert target.clients and all(P.partition_for_region(r) == "aws-us-gov"
                                  for _s, r, _e in target.clients)


def test_a_govcloud_scan_without_a_govcloud_identity_fails_and_denies_nothing(monkeypatch):
    svc, target, built = _active_gov_svc(monkeypatch, {})
    (job_id,) = svc.trigger_scan([GOV_ACCT])
    out = cnapp_worker.run_scan_job(svc, svc.registry.get_scan_job(job_id),
                                    spec=ScanSpec(sections=["IAM"], all_regions=False))
    assert out["status"] == "error"
    assert "no hub identity is configured for AWS partition aws-us-gov" in out["error"]
    assert built == [] and target.clients == []       # never reached AWS at all
    assert svc.registry.get_account(GOV_ACCT)["onboarding_status"] == "active"


def test_a_stored_bare_role_name_takes_its_partition_from_the_accounts_region(monkeypatch):
    """``assume_role_session`` accepts a bare role NAME; such a row carries no partition,
    so the account's enabled region decides it rather than a parse error or commercial."""
    reg = AccountRegistry.open(":memory:")
    reg.upsert_account(GOV_ACCT, now_epoch=1, role_arn="CnappScannerRole",
                       external_id_ref="ssm://x", enabled_regions=["us-gov-east-1"])
    seen = []
    hub = _hub_for_session = _hub_fake(seen)
    monkeypatch.setattr(als, "boto3", types.SimpleNamespace(Session=lambda **kw: kw))
    factory = cnapp_worker.make_session_factory(
        reg, lambda ref: EXTERNAL_ID, region="us-east-1", base_sessions={"aws-us-gov": hub})
    out = factory(GOV_ACCT)
    assert seen[0]["RoleArn"] == GOV_ROLE and out["region_name"] == "us-gov-east-1"
    assert _hub_for_session.clients[0][1] == "us-gov-east-1"


# ── P0.9c: the hub's DEFAULT scan — every section, every region — stays in GovCloud ──
def test_a_default_govcloud_hub_scan_never_builds_a_client_outside_govcloud(monkeypatch):
    """The assertion above ran the IAM section in one region, so it never saw the global
    clients (Organizations, Route 53, CloudFront, the account API, WAF's CLOUDFRONT
    scope) the scanner pinned to us-east-1. The hub's default spec is every section
    across every enabled region; this runs exactly that."""
    seen = []
    hub = _hub_fake(seen)
    svc, target, built = _active_gov_svc(monkeypatch, {"aws-us-gov": lambda: hub})
    target.estate[("ec2", "DescribeRegions")] = {"Regions": [
        {"RegionName": "us-gov-west-1"}, {"RegionName": "us-gov-east-1"}]}
    (job_id,) = svc.trigger_scan([GOV_ACCT])
    out = cnapp_worker.run_scan_job(svc, svc.registry.get_scan_job(job_id))
    assert out["status"] == "done", out
    assert built[0]["region_name"] == "us-gov-west-1"
    assert {r for _s, r, _e in target.clients} == {"us-gov-west-1", "us-gov-east-1"}
    services = {s for s, _r, _e in target.clients}
    assert not services & {"cloudfront", "account", "route53domains", "ecr-public"}
    assert {(s, r) for s, r, _e in target.clients if s in ("organizations", "route53")} \
        == {("organizations", "us-gov-west-1"), ("route53", "us-gov-west-1")}
    payload = svc.results.get_latest(GOV_ACCT)
    gaps = payload["coverage"]["not_evaluated"]
    assert gaps["CFN-01"] == "cloudfront is not offered in partition aws-us-gov"
    assert gaps["R53-03"] == "route53domains is not offered in partition aws-us-gov"
    assert gaps["ACCT-01"] == "account is not offered in partition aws-us-gov"


def test_a_denied_govcloud_connection_is_recorded_in_govcloud():
    """The worker's connection_health row for a GovCloud account said us-east-1."""
    svc = _svc()
    svc.init_onboarding(GOV_ACCT, region="us-gov-west-1")
    refused = cnapp_worker._Outcome("refused", "AccessDenied", "AccessDenied")
    cnapp_worker._record_connection(svc, GOV_ACCT, svc.registry.get_account(GOV_ACCT),
                                    refused, 1_700_000_000)
    svc.init_onboarding(COM_ACCT, region="us-east-1")
    cnapp_worker._record_connection(svc, COM_ACCT, svc.registry.get_account(COM_ACCT),
                                    refused, 1_700_000_000)
    rows = {r["account"]: r["region"] for r in svc.registry.health_due(10 ** 12)}
    assert rows == {GOV_ACCT: "us-gov-west-1", COM_ACCT: "us-east-1"}


# ── the engine's own assume-role helper ─────────────────────────────────────────
def test_assume_role_session_resolves_a_bare_role_in_the_regions_partition(monkeypatch):
    seen = []
    hub = _hub_fake(seen)
    monkeypatch.setattr(als, "boto3", types.SimpleNamespace(Session=lambda **kw: kw))
    out = als.assume_role_session(GOV_ACCT, "CnappScannerRole", external_id=EXTERNAL_ID,
                                  region="us-gov-east-1", base_session=hub)
    assert seen[0]["RoleArn"] == GOV_ROLE
    assert ("sts", "us-gov-east-1", "https://sts.us-gov-east-1.amazonaws.com") in hub.clients
    assert out["region_name"] == "us-gov-east-1"


def test_assume_role_session_refuses_a_role_from_another_partition():
    with pytest.raises(ValueError, match="across partitions"):
        als.assume_role_session(GOV_ACCT, GOV_ROLE, region="us-east-1",
                                base_session=FakeSession())


# ── the hub's configuration ──────────────────────────────────────────────────────
def test_partition_config_is_read_from_the_environment():
    env = {"CNAPP_AWS_PARTITIONS": json.dumps({"aws-us-gov": {
        "hub_role_arn": GOV_HUB, "cfn_template_url": GOV_TEMPLATE, "profile": "gov"}})}
    config, sessions, ambient = cnapp_server._aws_partitions_from_env(env)
    assert config == {"aws-us-gov": {"hub_role_arn": GOV_HUB,
                                     "cfn_template_url": GOV_TEMPLATE}}
    assert set(sessions) == {"aws-us-gov"} and callable(sessions["aws-us-gov"])
    assert ambient == "aws"
    assert cnapp_server._aws_partitions_from_env({}) == ({}, {}, "aws")


@pytest.mark.parametrize("doc,match", [
    ({"aws-us-gov": {"hub_role_arn": GOV_HUB, "cfn_template_url": GOV_TEMPLATE}}, "profile"),
    ({"aws-us-gov": {"hub_role_arn": HUB, "cfn_template_url": GOV_TEMPLATE,
                     "profile": "gov"}}, "not a aws-us-gov ARN"),
    ({"aws-iso": {"hub_role_arn": GOV_HUB, "cfn_template_url": "x", "profile": "p"}},
     "not served"),
    (["not", "an", "object"], "JSON object"),
])
def test_a_half_configured_partition_stops_the_hub_at_start_up(doc, match):
    with pytest.raises(ValueError, match=match):
        cnapp_server._aws_partitions_from_env({"CNAPP_AWS_PARTITIONS": json.dumps(doc)})
