"""Patch compliance collected by the AWS scan (engine/aws_patch + the EC2 section).

Review CA-1: the Patch Management screen read a ``patch_compliance`` slice of the stored
scan that nothing but the demo seed wrote, so every real scan drew a fully patched fleet
of zero instances. These pin the collection and, above all, that it is never a false
clean: a read that was refused, throttled, failed or capped is a stated gap, an instance
Systems Manager does not hold is UNMANAGED, and an instance whose state was not read is
never COMPLIANT.

The scans run over tests/_fake_aws.py (botocore's own service models), so an operation or
a field AWS does not have fails here instead of reading as an empty account.
"""
import contextlib
import io
import json
import os
import sys
from datetime import datetime, timezone

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from _fake_aws import ClientErrorSpec, FakeSession          # noqa: E402
from _golden_estate import ACCT, ESTATES, _patch_instance   # noqa: E402
from engine import aws_live_scanner as A                    # noqa: E402
from engine import aws_patch                                # noqa: E402

#: Every key of ``PatchInstance`` and ``MissingPatch`` in frontend/src/lib/patch.ts.
INSTANCE_KEYS = {"id", "name", "account", "environment", "os_family", "patch_group",
                 "state", "last_scan_epoch", "reboot_pending", "note", "missing"}
PATCH_KEYS = {"id", "title", "severity", "classification", "released_epoch", "cve"}
STATES = {"COMPLIANT", "NON_COMPLIANT", "SCAN_FAILED", "UNMANAGED"}
SEVERITIES = {"CRITICAL", "HIGH", "MEDIUM", "LOW"}

INFO = ("ssm", "DescribeInstanceInformation")
STATES_OP = ("ssm", "DescribeInstancePatchStates")
PATCHES = ("ssm", "DescribeInstancePatches")
INSTANCES = ("ec2", "DescribeInstances")


def _scan(estate, *, sections=("EC2",), paged=False, all_regions=False):
    sess = FakeSession(estate, paged=paged)
    with contextlib.redirect_stdout(io.StringIO()):
        s = A.AWSLiveScanner(region="us-east-1", session=sess,
                             sections=list(sections) if sections else None,
                             all_regions=all_regions)
        s.run()
    return s, sess


def _by_id(s):
    return {i["id"]: i for i in s.patch_compliance["instances"]}


def _calls(sess, op):
    return [c for c in sess.calls if (c[0], c[2]) == op]


# ── the pure shaping (engine/aws_patch) ──────────────────────────────────────
def test_severity_maps_the_vendor_words_and_says_when_none_was_stated():
    assert aws_patch.severity("Critical")["severity"] == "CRITICAL"
    assert aws_patch.severity("Important")["severity"] == "HIGH"
    assert aws_patch.severity("moderate")["severity"] == "MEDIUM"
    assert aws_patch.severity("Low") == {"severity": "LOW", "severity_stated": True,
                                         "vendor_severity": "Low"}
    for unrated in ("Unspecified", "None", "", None):
        got = aws_patch.severity(unrated)
        assert got["severity"] in SEVERITIES and got["severity_stated"] is False


def test_only_missing_and_failed_rows_are_missing_patches():
    rows = [{"KBId": "KB1", "Title": "one", "Classification": "Security",
             "Severity": "Critical", "State": "MISSING", "CVEIds": "CVE-2026-0001"},
            {"KBId": "KB2", "Title": "two", "Classification": "Security",
             "Severity": "Low", "State": "Failed"},
            {"KBId": "KB3", "Title": "three", "Classification": "Security",
             "Severity": "Critical", "State": "INSTALLED"},
            {"KBId": "KB4", "Title": "four", "Classification": "Security",
             "Severity": "Critical", "State": "NOT_APPLICABLE"},
            {"KBId": "KB5", "Title": "five", "Classification": "Security",
             "Severity": "Critical", "State": "AVAILABLE_SECURITY_UPDATE"},
            {"KBId": "KB6", "Title": "six", "Classification": "Security",
             "Severity": "Critical", "State": "INSTALLED_PENDING_REBOOT"}]
    got = aws_patch.missing_patches(rows)
    assert [m["id"] for m in got] == ["KB1", "KB2"]
    assert got[0]["cve"] == "CVE-2026-0001" and got[1]["cve"] is None
    assert all(PATCH_KEYS <= set(m) for m in got)
    # Systems Manager states no release date for a patch on an instance: never invented
    assert all(m["released_epoch"] is None for m in got)


def _info(ping="Online", **kw):
    return {"InstanceId": "i-0a000009", "PingStatus": ping, "PlatformType": "Linux",
            "PlatformName": "Amazon Linux", "PlatformVersion": "2", **kw}


def _state(**kw):
    return {"InstanceId": "i-0a000009", "PatchGroup": "g", "MissingCount": 0,
            "FailedCount": 0, "InstalledPendingRebootCount": 0,
            "OperationEndTime": datetime(2026, 1, 14, tzinfo=timezone.utc), **kw}


def _rec(**kw):
    kw.setdefault("ec2_row", {"InstanceId": "i-0a000009", "Tags": []})
    return aws_patch.managed_record(account=ACCT, region="us-east-1", **kw)


def test_a_clean_state_with_an_online_agent_is_compliant():
    r = _rec(info=_info(), state=_state(), patches=[])
    assert r["state"] == "COMPLIANT" and r["note"] is None
    assert r["last_scan_epoch"] == 1768348800 and r["os_family"] == "Amazon Linux 2"
    assert INSTANCE_KEYS <= set(r)


def test_a_missing_failed_or_non_compliant_count_is_non_compliant():
    for counts in ({"MissingCount": 1}, {"FailedCount": 2},
                   {"CriticalNonCompliantCount": 1}, {"SecurityNonCompliantCount": 1},
                   {"OtherNonCompliantCount": 1}):
        assert _rec(info=_info(), state=_state(**counts), patches=[])["state"] \
            == "NON_COMPLIANT", counts


def test_no_patch_state_is_scan_failed_never_compliant():
    r = _rec(info=_info(), state=None)
    assert r["state"] == "SCAN_FAILED" and "no patch state" in r["note"]
    assert r["last_scan_epoch"] is None and r["missing_stated"] is None


def test_a_clean_state_behind_an_agent_that_is_not_online_is_not_compliant():
    r = _rec(info=_info(ping="ConnectionLost"), state=_state(), patches=[])
    assert r["state"] == "SCAN_FAILED" and "ConnectionLost" in r["note"]
    # what it last reported missing is still a fact, and is kept
    r = _rec(info=_info(ping="Inactive"), state=_state(MissingCount=2), patches=[])
    assert r["state"] == "NON_COMPLIANT" and "Inactive" in r["note"]


def test_a_state_this_scan_could_not_read_is_scan_failed_and_says_why():
    r = _rec(info=_info(), state=None,
             state_unread="ssm:DescribeInstancePatchStates was throttled")
    assert r["state"] == "SCAN_FAILED"
    assert "ssm:DescribeInstancePatchStates was throttled" in r["note"]


def test_an_unread_patch_list_keeps_the_count_and_says_the_list_is_unread():
    r = _rec(info=_info(), state=_state(MissingCount=3, FailedCount=1), patches=None,
             patches_unread="ssm:DescribeInstancePatches was refused")
    assert r["state"] == "NON_COMPLIANT" and r["missing"] == []
    assert r["missing_stated"] == 4 and r["missing_read"] is False
    assert "4 missing or failed" in r["note"] and "was refused" in r["note"]


def test_tags_name_environment_and_patch_group():
    row = {"InstanceId": "i-0a000009", "Tags": [
        {"Key": "Name", "Value": "web"}, {"Key": "environment", "Value": "Staging"},
        {"Key": "Patch Group", "Value": "from-tag"}]}
    r = _rec(info=_info(), state=None, ec2_row=row)
    assert (r["name"], r["environment"], r["patch_group"]) == ("web", "Staging", "from-tag")
    # the patch state's own PatchGroup wins over the tag
    assert _rec(info=_info(), state=_state(), patches=[], ec2_row=row)["patch_group"] == "g"
    # tags read and no environment tag / no tag read at all: two different statements
    assert _rec(info=_info(), state=None)["environment"] == aws_patch.NOT_TAGGED
    r = _rec(info=_info(ComputerName="host.internal"), state=None, ec2_row=None)
    assert r["environment"] == aws_patch.NOT_STATED and r["name"] == "host.internal"


def test_a_windows_node_is_named_without_its_build_number():
    info = {"InstanceId": "i-0a000009", "PingStatus": "Online", "PlatformType": "Windows",
            "PlatformName": "Microsoft Windows Server 2022 Datacenter",
            "PlatformVersion": "10.0.20348"}
    assert aws_patch.os_family(info) == "Microsoft Windows Server 2022 Datacenter"
    assert aws_patch.os_family({}) == aws_patch.NOT_STATED


def test_gap_lists_an_action_only_when_it_was_refused():
    assert aws_patch.gap([]) is None
    g = aws_patch.gap([
        {"region": "eu-west-1", "action": "ssm:DescribeInstancePatches", "denied": True,
         "what": "eu-west-1: ssm:DescribeInstancePatches was refused, so x"},
        {"region": "us-east-1", "action": "ssm:DescribeInstancePatchStates",
         "denied": False, "what": "us-east-1: ssm:DescribeInstancePatchStates was throttled"},
        {"region": "eu-west-1", "action": "ssm:DescribeInstancePatches", "denied": True,
         "what": "eu-west-1: ssm:DescribeInstancePatches was refused, so x"}])
    assert g["missing_actions"] == ["ssm:DescribeInstancePatches"]
    assert g["regions"] == ["eu-west-1", "us-east-1"]
    assert g["reason"].count("was refused") == 1 and "was throttled" in g["reason"]
    assert set(g) == {"reason", "missing_actions", "regions"}


# ── the collection, over the fake ────────────────────────────────────────────
def test_the_collection_reads_every_instance_of_the_patched_estate():
    s, sess = _scan(ESTATES["patched"])
    assert s.patch_compliance_gap is None
    assert s.patch_compliance["as_of_epoch"] > 0
    got = _by_id(s)
    assert {k: v["state"] for k, v in got.items()} == {
        "i-0a000001": "COMPLIANT", "i-0a000002": "NON_COMPLIANT",
        "i-0a000003": "NON_COMPLIANT", "i-0a000004": "UNMANAGED",
        "i-0a000005": "SCAN_FAILED"}
    web = got["i-0a000002"]
    assert (web["name"], web["environment"], web["patch_group"]) == \
        ("web-01", "Production", "al2-prod")
    assert web["reboot_pending"] is True and web["account"] == ACCT
    assert sorted((m["id"], m["severity"]) for m in web["missing"]) == [
        ("curl.x86_64", "MEDIUM"), ("kernel.x86_64", "CRITICAL"),
        ("openssl.x86_64", "HIGH"), ("tzdata.noarch", "MEDIUM")]
    assert len(web["missing"]) == web["missing_stated"] == 4 and web["missing_read"]
    for inst in got.values():
        assert INSTANCE_KEYS <= set(inst) and inst["state"] in STATES
        assert isinstance(inst["name"], str) and isinstance(inst["environment"], str)
        for m in inst["missing"]:
            assert PATCH_KEYS <= set(m) and m["severity"] in SEVERITIES
    # the patch list is read only for an instance that counts one missing, and once
    assert sorted(c[2] for c in _calls(sess, PATCHES)) == ["DescribeInstancePatches"] * 2
    # the managed-node list and the patch states SSM-01/SSM-02 read are not asked again
    assert len(_calls(sess, INFO)) == 1 and len(_calls(sess, STATES_OP)) == 1


def test_the_collection_makes_only_read_calls():
    _s, sess = _scan(ESTATES["patched"])
    assert {c[2] for c in sess.calls if c[0] == "ssm"} <= {
        "DescribeInstanceInformation", "DescribeInstancePatchStates",
        "DescribeInstancePatches"}


def test_a_listing_split_across_pages_gives_the_same_slice():
    whole, _ = _scan(ESTATES["patched"])
    paged, sess = _scan(ESTATES["patched"], paged=True)
    assert ("ssm", "DescribeInstancePatches") in sess.split
    assert paged.patch_compliance["instances"] == whole.patch_compliance["instances"]
    assert paged.patch_compliance_gap is None


def test_an_account_with_no_managed_instance_is_a_stated_zero():
    s, _ = _scan(ESTATES["empty"])
    assert s.patch_compliance["instances"] == [] and s.patch_compliance["as_of_epoch"] > 0
    assert s.patch_compliance_gap is None


def test_an_instance_systems_manager_does_not_hold_is_unmanaged_not_absent():
    s, _ = _scan(ESTATES["exposed"])
    (inst,) = s.patch_compliance["instances"]
    assert (inst["id"], inst["name"], inst["state"]) == ("i-1", "web", "UNMANAGED")
    assert "no Systems Manager registration" in inst["note"] and inst["missing"] == []


def test_a_stopped_instance_systems_manager_does_not_hold_is_not_listed_as_unmanaged():
    estate = dict(ESTATES["exposed"])
    estate[INSTANCES] = {"Reservations": [{"Instances": [
        _patch_instance("i-0a000001", "parked", "Sandbox", State={"Name": "stopped"})]}]}
    s, _ = _scan(estate)
    assert s.patch_compliance["instances"] == []


def test_a_refused_managed_node_list_writes_no_slice_and_names_the_grant():
    from hub import cnapp_service
    estate = {**ESTATES["patched"], INFO: ClientErrorSpec("AccessDeniedException")}
    s, _ = _scan(estate)
    assert s.patch_compliance is None
    gap = s.patch_compliance_gap
    assert gap["missing_actions"] == ["ssm:DescribeInstanceInformation"]
    assert gap["regions"] == ["us-east-1"] and "was refused" in gap["reason"]
    payload = cnapp_service.serialize_scanner(s)
    assert "patch_compliance" not in payload
    assert payload["patch_compliance_gap"] == gap
    # and the report says the read failed: never silence, never a PASS for SSM-01
    assert any(r.check_id == "SSM-01" and "NOT EVALUATED" in r.message for r in s.results)
    assert not any(r.check_id in ("SSM-01", "SSM-02") and r.status == "PASS"
                   for r in s.results)


def test_a_throttled_patch_state_read_is_scan_failed_and_asks_for_no_grant():
    estate = {**ESTATES["patched"], STATES_OP: ClientErrorSpec("ThrottlingException")}
    s, _ = _scan(estate)
    got = _by_id(s)
    for iid in ("i-0a000001", "i-0a000002", "i-0a000003", "i-0a000005"):
        assert got[iid]["state"] == "SCAN_FAILED", iid
        assert "was throttled" in got[iid]["note"]
    assert got["i-0a000004"]["state"] == "UNMANAGED"
    gap = s.patch_compliance_gap
    assert gap["missing_actions"] == [] and gap["regions"] == ["us-east-1"]
    assert "ssm:DescribeInstancePatchStates was throttled" in gap["reason"]
    assert not any(i["state"] == "COMPLIANT" for i in got.values())


def test_a_refused_patch_list_keeps_the_counts_and_stops_asking():
    estate = {**ESTATES["patched"], PATCHES: ClientErrorSpec("AccessDeniedException")}
    s, sess = _scan(estate)
    got = _by_id(s)
    for iid, n in (("i-0a000002", 4), ("i-0a000003", 2)):
        assert got[iid]["state"] == "NON_COMPLIANT" and got[iid]["missing"] == []
        assert got[iid]["missing_stated"] == n and got[iid]["missing_read"] is False
        assert "was refused" in got[iid]["note"]
    assert got["i-0a000001"]["state"] == "COMPLIANT"
    assert s.patch_compliance_gap["missing_actions"] == ["ssm:DescribeInstancePatches"]
    assert len(_calls(sess, PATCHES)) == 1          # a missing grant is asked for once
    # the call guard reports the refusal in the scan itself
    assert any(r.check_id == "COVERAGE-00" and "DescribeInstancePatches" in r.message
               for r in s.results)


def test_a_failed_patch_list_is_not_asked_for_past_three_failures_in_a_row():
    rows = {**ESTATES["patched"]}
    ids = [f"i-0b{n:06d}" for n in range(6)]
    rows[INSTANCES] = {"Reservations": [{"Instances": [
        _patch_instance(i, i, "Sandbox") for i in ids]}]}
    rows[INFO] = {"InstanceInformationList": [
        {"InstanceId": i, "PingStatus": "Online", "ResourceType": "EC2Instance",
         "PlatformType": "Linux", "PlatformName": "Amazon Linux", "PlatformVersion": "2"}
        for i in ids]}
    rows[STATES_OP] = lambda region, InstanceIds=(), **_kw: {"InstancePatchStates": [
        {"InstanceId": i, "PatchGroup": "g", "BaselineId": "pb-0123456789abcdef0",
         "Operation": "Scan", "MissingCount": 1,
         "OperationStartTime": datetime(2026, 1, 14, tzinfo=timezone.utc),
         "OperationEndTime": datetime(2026, 1, 14, tzinfo=timezone.utc)}
        for i in InstanceIds]}
    rows[PATCHES] = ClientErrorSpec("InternalServerError")
    s, sess = _scan(rows)
    assert len(_calls(sess, PATCHES)) == 3
    assert all(i["state"] == "NON_COMPLIANT" and not i["missing_read"]
               for i in s.patch_compliance["instances"])
    assert s.patch_compliance_gap["missing_actions"] == []
    assert "ssm:DescribeInstancePatches failed" in s.patch_compliance_gap["reason"]


def test_a_refused_instance_listing_keeps_the_managed_nodes_and_says_what_is_missing():
    estate = {**ESTATES["patched"], INSTANCES: ClientErrorSpec("UnauthorizedOperation")}
    s, _ = _scan(estate)
    got = _by_id(s)
    assert "i-0a000004" not in got                  # cannot be told from "does not exist"
    assert got["i-0a000002"]["environment"] == aws_patch.NOT_STATED
    assert "ec2:DescribeInstances" in s.patch_compliance_gap["missing_actions"]
    assert "not listed" in s.patch_compliance_gap["reason"]


def test_the_instance_cap_is_declared_and_reaching_it_is_a_gap(monkeypatch):
    assert aws_patch.DETAIL_INSTANCE_CAP >= 1 and aws_patch.DETAIL_PAGE_CAP >= 1
    monkeypatch.setattr(aws_patch, "DETAIL_INSTANCE_CAP", 1)
    s, sess = _scan(ESTATES["patched"])
    got = _by_id(s)
    assert len(_calls(sess, PATCHES)) == 1
    assert len(got["i-0a000002"]["missing"]) == 4 and got["i-0a000002"]["missing_read"]
    capped = got["i-0a000003"]
    assert capped["state"] == "NON_COMPLIANT" and capped["missing"] == []
    assert capped["missing_stated"] == 2 and capped["missing_read"] is False
    assert "at most 1 instances" in capped["note"]
    gap = s.patch_compliance_gap
    assert "at most 1 instances" in gap["reason"] and gap["missing_actions"] == []
    assert gap["regions"] == ["us-east-1"]


def test_the_page_cap_reached_marks_the_list_incomplete(monkeypatch):
    monkeypatch.setattr(aws_patch, "DETAIL_PAGE_CAP", 1)
    s, _ = _scan(ESTATES["patched"], paged=True)    # every list is two pages long
    web = _by_id(s)["i-0a000002"]
    assert web["missing_read"] is False and "incomplete" in web["note"]
    assert len(web["missing"]) < web["missing_stated"]
    assert "at most 1 pages" in s.patch_compliance_gap["reason"]


def test_one_region_that_fails_leaves_a_partial_slice_beside_the_gap():
    estate = dict(ESTATES["patched"])
    estate[("ec2", "DescribeRegions")] = {"Regions": [
        {"RegionName": "us-east-1"}, {"RegionName": "eu-west-1"}]}
    whole = estate[INFO]
    estate[INFO] = lambda region, **_kw: (
        ClientErrorSpec("ThrottlingException") if region == "eu-west-1" else whole)
    s, _ = _scan(estate, all_regions=True)
    # us-east-1 was read in full; eu-west-1 adds no record and is named as not read
    assert {i["region"] for i in s.patch_compliance["instances"]} == {"us-east-1"}
    assert len(s.patch_compliance["instances"]) == 5
    gap = s.patch_compliance_gap
    assert gap["regions"] == ["eu-west-1"] and gap["missing_actions"] == []
    assert "eu-west-1: ssm:DescribeInstanceInformation was throttled" in gap["reason"]


def test_every_region_of_a_sweep_adds_its_own_instances():
    estate = dict(ESTATES["patched"])
    estate[("ec2", "DescribeRegions")] = {"Regions": [
        {"RegionName": "us-east-1"}, {"RegionName": "eu-west-1"}]}
    s, _ = _scan(estate, all_regions=True)
    regions = [i["region"] for i in s.patch_compliance["instances"]]
    assert regions.count("us-east-1") == 5 and regions.count("eu-west-1") == 5
    assert s.patch_compliance_gap is None


def test_a_scan_without_the_ec2_section_says_the_slice_was_not_collected():
    s, sess = _scan(ESTATES["patched"], sections=("SQS",))
    assert s.patch_compliance is None
    assert "EC2 section" in s.patch_compliance_gap["reason"]
    assert s.patch_compliance_gap["missing_actions"] == []
    assert s.patch_compliance_gap["regions"] == []
    assert not _calls(sess, INFO)


# ── a whole scan: the Windows check reuses the list, and both writers carry the slice ──
@pytest.fixture(scope="module")
def full_scan():
    return _scan(ESTATES["patched"], sections=None)


def test_the_windows_check_reuses_the_patch_list_the_collection_read(full_scan):
    s, sess = full_scan
    assert any(r.check_id == "WINVULN-01" and r.resource == "i-0a000003"
               for r in s.results)
    # two instances count a missing patch; the Windows one is not read a second time
    assert len(_calls(sess, PATCHES)) == 2


def test_the_cli_report_and_the_hub_payload_carry_the_same_slice(full_scan, tmp_path):
    from hub import cnapp_service
    s, _ = full_scan
    path = tmp_path / "report.json"
    with contextlib.redirect_stdout(io.StringIO()):
        s.save_json(str(path))
    report = json.loads(path.read_text(encoding="utf-8"))
    payload = json.loads(json.dumps(cnapp_service.serialize_scanner(s), default=str))
    assert report["patch_compliance"] == payload["patch_compliance"]
    assert len(payload["patch_compliance"]["instances"]) == 5
    assert "patch_compliance_gap" not in report and "patch_compliance_gap" not in payload


def test_the_hub_serves_a_scanned_payload_unchanged_in_shape(full_scan):
    """End to end: what the scanner produced is what ``patch_overview`` and ``org_patch``
    hand the console, in the shape frontend/src/lib/patch.ts reads."""
    from hub import cnapp_service
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    from store import aws_state
    s, _ = full_scan
    payload = json.loads(json.dumps(cnapp_service.serialize_scanner(s), default=str))
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
        secret_reader=lambda r: "x", state=aws_state.StateStore(reg._be),
        workspaces=WorkspaceStore(reg._be), applications=None, clock=lambda: 1_800_000_000)
    svc.registry.upsert_account(ACCT, now_epoch=1_800_000_000)
    svc.registry.set_onboarding_status(ACCT, "active", 1_800_000_000)
    svc.results.put(ACCT, payload)
    out = svc.patch_overview(ACCT)
    assert out["as_of_epoch"] == payload["patch_compliance"]["as_of_epoch"] > 0
    assert out["instances"] == payload["patch_compliance"]["instances"]
    for inst in out["instances"]:
        assert INSTANCE_KEYS <= set(inst) and inst["state"] in STATES
        assert isinstance(inst["reboot_pending"], bool)
        assert inst["last_scan_epoch"] is None or isinstance(inst["last_scan_epoch"], int)
        for m in inst["missing"]:
            assert PATCH_KEYS <= set(m) and m["severity"] in SEVERITIES
    org = svc.org_patch()
    assert sorted(i["id"] for i in org["instances"]) == \
        sorted(i["id"] for i in payload["patch_compliance"]["instances"])
