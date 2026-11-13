"""AccuKnox parity P7.4 — firewall and proxy logs at the hub: the address index each
provider's scan collects, the ingest route, escalation through the existing verdict path,
the feed-coverage ledger, and isolation.

End to end on real scans: the AWS golden estate through the real scanner, the GCP and
Azure fixture estates through their real collectors and checks. A FortiGate, PAN-OS or
Squid detection on a workload that sits on an internet-to-admin path is an incident; one
on an isolated workload is not; an address the scope's own index does not hold is
unmapped, never folded elsewhere; and the line itself is stored nowhere.
"""
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.dirname(HERE))

import _fake_azure as FA                                                 # noqa: E402
import _fake_gcp as FG                                                   # noqa: E402
from test_aws_golden_parity import ESTATES, FakeSession, frozen_clock    # noqa: E402
from test_netlog import T0, fgt, fgt_traffic, pan_threat, squid          # noqa: E402

from engine import azure_checks, azure_inventory, gcp_checks, gcp_inventory  # noqa: E402
from engine import cnapp_netlog as N                                     # noqa: E402
from hub import cnapp_scopes                                             # noqa: E402
from hub import cnapp_connectors as cc                                   # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402
from hub.cnapp_service import (DEFAULT_WORKSPACE, InMemoryResultStore,  # noqa: E402
                               PlatformService, net_index_block, serialize_scanner)
from hub.cnapp_workspace import WorkspaceStore                           # noqa: E402
from store import aws_state                                              # noqa: E402

ACCT = "123456789012"
INSTANCE = f"arn:aws:ec2:us-east-1:{ACCT}:instance/i-1"
WINDOW = dict(start=T0 - 60, end=T0 + 600)
BASTION = f"//compute.googleapis.com/projects/{FG.PROJECT_ID}/zones/us-central1-a/instances/bastion-1"
LONELY_NIC = "nic-lonely"


# ── the scans ────────────────────────────────────────────────────────────────
@pytest.fixture(scope="module")
def aws_scan():
    import contextlib
    import io
    from engine import aws_live_scanner as A
    with frozen_clock(), contextlib.redirect_stdout(io.StringIO()):
        sc = A.AWSLiveScanner(region="us-east-1", session=FakeSession(ESTATES["exposed"]))
        sc.run()
    return sc


def _payload(sc) -> dict:
    """What the worker stores: the serialised scan, and the index beside it."""
    return {**serialize_scanner(sc), **net_index_block(sc)}


@pytest.fixture(scope="module")
def gcp_payload():
    estate = FG.exposed_estate()          # the ext modules (bastion-1 among them) merge in
    for a in estate["instances"]:
        d = a["resource"]["data"]
        if d["name"] == "bastion-1":            # its own addresses; the rest share 10.0.0.5
            d["networkInterfaces"][0]["networkIP"] = "10.0.0.10"
            d["networkInterfaces"][0]["accessConfigs"][0]["natIP"] = "34.1.2.10"
    snap = gcp_inventory.collect(FG.FakeAssets(estate), FG.ORG_SCOPE,
                                 clock=lambda: FG.COLLECTED_AT)
    return _payload(gcp_checks.evaluate(snap))


def _azure_estate():
    e = FA.exposed_estate()
    for n in e["nic"]:
        cfg = n["properties"]["ipConfigurations"][0]["properties"]
        cfg["privateIPAddress"] = {"nic-web": "10.1.0.4", "nic-internal": "10.1.1.4"}.get(
            n["name"], "10.1.9.9")
    e["nic"].append(FA.nic(LONELY_NIC))
    e["nic"][-1]["properties"]["ipConfigurations"][0]["properties"]["privateIPAddress"] = "10.1.2.4"
    for p in e["public_ip"]:
        p["properties"]["ipAddress"] = {"pip-std": "20.30.40.50"}.get(p["name"], "20.30.40.99")
    return e


@pytest.fixture(scope="module")
def azure_payload():
    snap = azure_inventory.collect(FA.FakeResourceGraph(_azure_estate()), FA.SCOPE)
    return _payload(azure_checks.evaluate(snap))


# ── the hub ──────────────────────────────────────────────────────────────────
def _hub(payloads=None, *, clock=T0 + 700):
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    for w in ("ws-a", "ws-b", DEFAULT_WORKSPACE):
        ws.create_workspace(w, name=w, now_epoch=1)
    results = InMemoryResultStore()
    for acct, w in ((ACCT, "ws-a"), ("222222222222", "ws-b")):
        reg.upsert_account(acct, now_epoch=1, alias=acct)
        reg.set_onboarding_status(acct, "active", 1)
        reg.bind_account(acct, w, now_epoch=1)
    svc = PlatformService(
        registry=reg, results=results, hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        workspaces=ws, threat_intel=None,
        scopes=cnapp_scopes.ScopeStore(reg._be, resolvable_schemes=("secretsmanager://",),
                                       now=lambda: 1),
        clock=lambda: clock)
    for key, p in (payloads or {}).items():
        results.put(key, p)
    return svc


def _ingest(svc, scope, fmt, lines, *, complete=True, feed="edge-1", **win):
    w = dict(WINDOW, **win)
    return svc.ingest_netlog(scope, fmt=fmt, feed=feed, lines=lines, start=w["start"],
                             end=w["end"], complete=complete)


# ── the AWS address index: on the scanner, beside the report, never in it ────
def test_the_aws_scan_indexes_its_workload_addresses_without_changing_its_report(aws_scan):
    assert aws_scan.net_index["52.0.0.1"] == [[INSTANCE]]
    assert aws_scan.net_index["10.0.1.10"] == [[INSTANCE]]
    assert aws_scan.net_index_gaps == []
    assert "net_index" not in serialize_scanner(aws_scan), "the report is unchanged"
    block = net_index_block(aws_scan)["net_index"]
    assert block["addresses"] == [["10.0.1.10", [[INSTANCE]]], ["52.0.0.1", [[INSTANCE]]]]
    assert (block["addresses_total"], block["addresses_truncated"], block["gaps"]) == (2, False, [])


def test_an_unreadable_region_is_a_gap_in_the_index_not_an_empty_one():
    from engine import aws_live_scanner as A
    s = A.AWSLiveScanner.__new__(A.AWSLiveScanner)
    s.region, s.partition, s.account = "eu-west-1", "aws", ACCT
    s._index_addresses([], {}, False)
    assert s.net_index == {} and s.net_index_gaps == ["eu-west-1"]


def test_a_scan_object_without_an_index_adds_nothing_to_the_stored_payload():
    class Bare:
        net_index = None
    assert net_index_block(Bare()) == {} and net_index_block(object()) == {}


# ── AWS: escalation through the existing verdict path ────────────────────────
def test_an_ips_hit_on_an_internet_to_admin_workload_is_an_incident(aws_scan):
    svc = _hub({ACCT: _payload(aws_scan)})
    out = _ingest(svc, ACCT, "fortigate", [fgt(dstip="52.0.0.1"), fgt(dstip="52.0.0.1")])
    assert (out["accepted"], out["read"], out["normalized"], out["mapped"]) == (2, 2, 1, 1)
    assert out["incident_count"] == 1 and out["window"]["complete"] is True
    (inc,) = out["incidents"]
    assert inc["node_id"] == INSTANCE and inc["on_attack_path"] and inc["incident"]
    assert inc["driving_path"].startswith("internet -> eni-1 -> " + INSTANCE)
    assert inc["priority_band"] == "CRITICAL" and inc["source"] == "fortigate"
    listed = svc.list_incidents(ACCT)
    assert [r["detection_id"] for r in listed] == [inc["id"]]
    assert listed[0]["category"] == "initial-access"
    assert any(a["technique_id"] == "T1190" for a in listed[0]["attack"])


def test_an_isolated_or_unknown_address_is_no_incident_and_never_lands_elsewhere(aws_scan):
    svc = _hub({ACCT: _payload(aws_scan)})
    out = _ingest(svc, ACCT, "fortigate", [fgt(dstip="10.9.9.9")])
    assert out["normalized"] == 1 and out["mapped"] == 0 and out["incident_count"] == 0
    assert out["unmapped"] == {"not an address of this scope's workloads": 1}
    (row,) = svc.list_detections(ACCT)
    assert row["mapping_status"] == "unmapped" and row["node_id"].startswith("cdr:unmapped:")
    assert row["node_key"] == "net:10.9.9.9" and not row["incident"]


def test_allowed_traffic_becomes_nothing(aws_scan):
    svc = _hub({ACCT: _payload(aws_scan)})
    out = _ingest(svc, ACCT, "fortigate", [fgt_traffic(action='"accept"')] * 3)
    assert out["normalized"] == 0 and svc.list_detections(ACCT) == []
    assert out["not_security_relevant"] == {"allowed traffic (a SIEM's job, not a detection)": 3}


def test_a_denied_probe_on_an_exposed_workload_ranks_like_a_port_probe_finding(aws_scan):
    """A Low detection on a node of an attack path is an incident: the engine's rule for
    every source (GuardDuty's port-probe finding is the precedent), not a netlog fork."""
    svc = _hub({ACCT: _payload(aws_scan)})
    out = _ingest(svc, ACCT, "panos", [pan_traffic_line()])
    (row,) = svc.list_detections(ACCT)
    assert row["band"] == "Low" and row["type"] == "panos:recon:denied-sensitive-port"
    assert row["incident"] and out["incident_count"] == 1
    assert svc.list_incidents(ACCT)[0]["category"] == "network-reconnaissance"


def pan_traffic_line():
    from test_netlog import pan_traffic
    return pan_traffic(dst="52.0.0.1", dport="22")


def test_detections_posted_before_the_scan_map_on_the_refresh_after_it(aws_scan):
    svc = _hub()
    out = _ingest(svc, ACCT, "fortigate", [fgt(dstip="52.0.0.1")])
    assert out["address_index"] is False and out["incident_count"] == 0
    assert out["unmapped"] == {"the scope's last scan carries no address index (rescan to map)": 1}
    svc.results.put(ACCT, _payload(aws_scan))
    refreshed = svc.refresh_detection_escalation(ACCT)
    assert refreshed["incident_count"] == 1
    (row,) = svc.list_detections(ACCT)
    assert row["node_id"] == INSTANCE and row["mapping_status"] == "resolved"


def test_a_refresh_never_moves_an_old_attack_onto_whoever_holds_the_address_now(aws_scan):
    """Review: addresses are reused. A later index giving 52.0.0.1 to another instance must
    not move a resolved detection onto it."""
    svc = _hub({ACCT: _payload(aws_scan)})
    _ingest(svc, ACCT, "fortigate", [fgt(dstip="52.0.0.1")])
    other = f"arn:aws:ec2:us-east-1:{ACCT}:instance/i-2"
    moved = dict(_payload(aws_scan), net_index={
        "addresses": [["52.0.0.1", [[other]]]], "addresses_total": 1,
        "addresses_truncated": False, "gaps": []})
    svc.results.put(ACCT, moved)
    svc.refresh_detection_escalation(ACCT)
    (row,) = svc.list_detections(ACCT)
    assert row["node_id"] == INSTANCE and row["mapping_status"] == "resolved"


def test_an_old_unmapped_hit_is_not_mapped_through_a_newer_index(aws_scan):
    svc = _hub()
    _ingest(svc, ACCT, "fortigate", [fgt(dstip="10.0.1.10")])
    svc.results.put(ACCT, _payload(aws_scan))
    svc.clock = lambda: T0 + 700 + N.REMAP_SECONDS + 1
    svc.refresh_detection_escalation(ACCT)
    (row,) = svc.list_detections(ACCT)
    assert row["mapping_status"] == "unmapped" and not row["incident"]


def test_a_later_batch_never_lowers_what_an_earlier_one_recorded(aws_scan):
    """Review: the row is one signature on one workload on one day, overwritten by each
    batch. A blocked retry, or one forged low copy, must not erase that it got through."""
    svc = _hub({ACCT: _payload(aws_scan)})
    _ingest(svc, ACCT, "fortigate", [fgt(dstip="10.9.9.9", severity='"critical"',
                                         action='"detected"')])
    later = _ingest(svc, ACCT, "fortigate", [fgt(dstip="10.9.9.9", severity='"low"',
                                                 action='"dropped"',
                                                 eventtime=str((T0 + 620) * 10 ** 9))],
                    start=T0 + 600, end=T0 + 650)
    assert later["normalized"] == 1 and later["outside_window"] == 0
    (row,) = svc.list_detections(ACCT)
    assert (row["severity"], row["band"]) == (9.0, "Critical")
    assert row["title"].endswith(N.NOT_BLOCKED)


def test_the_line_is_stored_nowhere(aws_scan):
    svc = _hub({ACCT: _payload(aws_scan)})
    marker_url, marker_user = "/s3cr3t-path-7781", "zelda-marker"
    lines = [fgt(dstip="52.0.0.1", url=f'"{marker_url}"', user=f'"{marker_user}"'),
             squid(url=f"http://evil.example{marker_url}?tok=4242", user=marker_user),
             pan_threat(dst="52.0.0.1", url=f"www.example.com{marker_url}")]
    for fmt, line in zip(("fortigate", "squid", "panos"), lines):
        _ingest(svc, ACCT, fmt, [line])
    raw = svc.registry._be.raw
    tables = [r[0] for r in raw.execute("SELECT name FROM sqlite_master WHERE type='table'")]
    for t in tables:
        for row in raw.execute(f'SELECT * FROM "{t}"').fetchall():
            text = " ".join(str(v) for v in row)
            for marker in (marker_url, marker_user, "4242", "Eicar", "www.example.com"):
                if marker == "Eicar":
                    continue                       # the signature NAME is meant to be kept
                assert marker not in text, f"{marker!r} reached table {t}"


# ── the feed-coverage ledger ─────────────────────────────────────────────────
def test_no_feed_is_unread_and_says_an_empty_incident_list_proves_nothing():
    svc = _hub()
    cov = svc.netlog_coverage(ACCT)
    assert cov["state"] == "unread" and "not evidence" in cov["reason"]
    assert cov["feeds"] == [] and cov["address_index"]["present"] is False


def test_contiguous_complete_batches_fold_into_one_read_window(aws_scan):
    svc = _hub({ACCT: _payload(aws_scan)})
    for i in range(3):
        _ingest(svc, ACCT, "fortigate", [fgt(dstip="52.0.0.1")],
                start=T0 - 600 + i * 300, end=T0 - 300 + i * 300)
    cov = svc.netlog_coverage(ACCT)
    (feed,) = cov["feeds"]
    assert cov["state"] == "read" and feed["state"] == "read"
    assert feed["complete_run"] == [T0 - 600, T0 + 300] and feed["windows"] == 1
    assert feed["lines"] == 3 and feed["detections"] == 3 and feed["unread"] == 0
    assert cov["address_index"] == {"present": True, "addresses": 2, "truncated": False,
                                    "gaps": []}


def test_an_unread_line_makes_the_window_partial_whatever_was_declared(aws_scan):
    svc = _hub({ACCT: _payload(aws_scan)}, clock=T0 + 1500)
    _ingest(svc, ACCT, "fortigate", [fgt(dstip="52.0.0.1")])
    out = _ingest(svc, ACCT, "fortigate", [fgt(dstip="52.0.0.1"), "not a log line"],
                  start=T0 + 600, end=T0 + 1200)
    assert out["window"]["declared_complete"] is True and out["window"]["complete"] is False
    assert "could not be read" in out["window"]["why_partial"]
    assert out["unread"] == {"not a FortiGate log": 1}
    feed = svc.netlog_coverage(ACCT)["feeds"][0]
    assert feed["state"] == "partial" and "hole" in feed["reason"]


def test_two_feeds_and_two_formats_are_kept_apart(aws_scan):
    svc = _hub({ACCT: _payload(aws_scan)})
    _ingest(svc, ACCT, "fortigate", [fgt()], feed="edge-1")
    _ingest(svc, ACCT, "fortigate", [fgt()], feed="edge-2", complete=False)
    _ingest(svc, ACCT, "panos", [pan_threat()], feed="edge-1")
    cov = svc.netlog_coverage(ACCT)
    assert [(f["format"], f["feed"], f["state"]) for f in cov["feeds"]] == [
        ("fortigate", "edge-1", "read"), ("fortigate", "edge-2", "partial"),
        ("panos", "edge-1", "read")]
    assert cov["state"] == "partial" and "fortigate/edge-2" in cov["reason"]


# ── refusals ─────────────────────────────────────────────────────────────────
def test_a_kubernetes_scope_is_refused_and_says_where_logs_belong():
    svc = _hub()
    with pytest.raises(ValueError, match="cloud scope whose network the device protects"):
        _ingest(svc, "k8s.cluster.3c2b1a00-0000-4000-8000-000000000001", "fortigate", [fgt()])
    assert svc.netlog_coverage("k8s.cluster.3c2b1a00-0000-4000-8000-000000000001")["state"] \
        == "not_applicable"


@pytest.mark.parametrize("kw, why", [
    (dict(feed="bad feed"), "feed must be"),
    (dict(fmt="cef"), "format must be one of"),
    (dict(lines=["x"] * (N.MAX_LINES + 1)), "split it"),
    (dict(start=T0, end=T0 + N.MAX_WINDOW_SECONDS + 1), "at most"),
])
def test_a_batch_the_hub_will_not_take_is_a_value_error(kw, why):
    svc = _hub()
    args = dict(fmt="fortigate", lines=[fgt()], feed="edge-1")
    args.update(kw)
    with pytest.raises(ValueError, match=why):
        _ingest(svc, ACCT, args.pop("fmt"), args.pop("lines"), **args)


def test_without_a_detection_store_ingest_is_refused_not_dropped():
    svc = _hub()
    svc.state = None
    with pytest.raises(RuntimeError):
        _ingest(svc, ACCT, "fortigate", [fgt()])


# ── Squid: the hub's own indicator feed ─────────────────────────────────────
def test_a_proxied_request_to_an_indicator_is_a_c2_detection_on_the_client(aws_scan):
    svc = _hub({ACCT: _payload(aws_scan)})
    svc._threat_intel_data = {"ioc": {"domains": ["evil.example"], "cidrs": ["45.9.148.0/24"]}}
    svc._threat_intel_cache = None
    out = _ingest(svc, ACCT, "squid", [squid(url="http://c2.evil.example/b"),
                                       squid(url="http://45.9.148.7/x", client="10.0.1.10"),
                                       squid(url="http://fine.example/")])
    assert out["normalized"] == 2 and out["mapped"] == 2 and out["incident_count"] == 2
    assert out["not_security_relevant"] == {
        "no indicator match (a proxy log carries no verdict of its own)": 1}
    titles = sorted(r["title"] for r in svc.list_detections(ACCT))
    assert titles == ["Squid proxy request to indicator: 45.9.148.0/24 from 10.0.1.10 (not blocked)",
                      "Squid proxy request to indicator: evil.example from 10.0.1.10 (not blocked)"]
    assert svc.list_incidents(ACCT)[0]["category"] == "command-and-control"


def test_squid_with_no_indicator_feed_says_so(aws_scan):
    svc = _hub({ACCT: _payload(aws_scan)})
    svc._threat_intel_data = {"ioc": {}}
    svc._threat_intel_cache = None
    out = _ingest(svc, ACCT, "squid", [squid()])
    assert out["normalized"] == 0 and out["not_security_relevant"] == {
        "no indicator feed (a proxy log carries no verdict of its own)": 1}


# ── GCP and Azure: the same path, each cloud's own index and vocabulary ──────
def test_gcp_a_threat_on_the_exposed_owner_instance_is_an_incident(gcp_payload):
    scope = FG.ORG_SCOPE
    svc = _hub({scope: gcp_payload})
    out = _ingest(svc, scope, "panos", [pan_threat(dst="34.1.2.10", natdst="0.0.0.0")])
    assert out["mapped"] == 1 and out["incident_count"] == 1
    (inc,) = out["incidents"]
    assert inc["node_id"] == BASTION and inc["node_kind"] == "GceInstance"
    assert "ow:gcp:admin:" in inc["driving_path"]
    assert out["reachability"]["complete"] is True


def test_gcp_an_address_every_instance_shares_is_ambiguous_never_a_guess(gcp_payload):
    svc = _hub({FG.ORG_SCOPE: gcp_payload})
    out = _ingest(svc, FG.ORG_SCOPE, "panos", [pan_threat(dst="10.0.0.5", natdst="0.0.0.0")])
    assert out["mapped"] == 0 and out["unmapped"] == {"an address more than one workload holds": 1}


def test_azure_a_hit_on_the_exposed_owner_vm_is_an_incident_with_the_azure_vocabulary(
        azure_payload):
    scope = FA.SCOPE
    svc = _hub({scope: azure_payload})
    out = _ingest(svc, scope, "fortigate", [fgt(dstip="20.30.40.50")])
    assert out["mapped"] == 1 and out["incident_count"] == 1
    (inc,) = out["incidents"]
    assert inc["node_id"].endswith("/virtualmachines/vm-web") and inc["node_kind"] == "AzureVM"
    assert f"ow:azure:admin:azure.sub.{FA.SUB}" in inc["driving_path"]


def test_azure_an_isolated_interface_resolves_and_is_no_incident(azure_payload):
    svc = _hub({FA.SCOPE: azure_payload})
    out = _ingest(svc, FA.SCOPE, "fortigate", [fgt(srcip="10.1.2.4", dstip="203.0.113.80")])
    assert out["mapped"] == 1 and out["incident_count"] == 0
    (row,) = svc.list_detections(FA.SCOPE)
    assert row["node_id"].endswith("/networkinterfaces/" + LONELY_NIC)
    assert row["node_kind"] == "AzureNetworkInterface" and not row["incident"]


def test_an_azure_scope_no_longer_ranks_detections_with_the_aws_enumerator(azure_payload):
    """Before P7.4 every non-GCP scope went through aws_cdr: an Azure node id is not an
    ARN, so nothing resolved and no Azure detection could ever be an incident."""
    from engine import aws_cdr
    svc = _hub({FA.SCOPE: azure_payload})
    dets = N.detections(N.reduce("fortigate", [fgt(dstip="20.30.40.50")], complete=True,
                                 **WINDOW))
    svc._map_netlog(FA.SCOPE, dets)
    old, _, _ = aws_cdr.compute_detection_verdicts(azure_payload["graph_full"], dets)
    assert next(iter(old.values()))["incident"] is False
    new, _, _ = svc._detection_verdicts(FA.SCOPE, dets)
    assert next(iter(new.values()))["incident"] is True


# ── the API: ingest tier, the ingest gate, isolation ─────────────────────────
@pytest.fixture
def api(aws_scan, azure_payload):
    fastapi = pytest.importorskip("fastapi")              # noqa: F841
    from fastapi.testclient import TestClient
    from hub import cnapp_api
    from hub.cnapp_api import Principal
    svc = _hub({ACCT: _payload(aws_scan)})
    svc.scopes.create_connection("ws-a", {
        "provider": "azure", "environment": "public", "root_scope_kind": "sub",
        "root_scope_native_id": FA.SUB, "auth_method": "federated_credential",
        "trust_binding": {"tenant_id": FA.TENANT}, "display_name": "azure-a"})
    svc.results.put(FA.SCOPE, azure_payload)
    # an account onboarded but bound to no workspace: the R-57 shape
    svc.registry.upsert_account("333333333333", now_epoch=1, alias="unbound")
    svc.registry.set_onboarding_status("333333333333", "active", 1)

    def client(ws_id, role):
        p = Principal(subject=f"{role}@{ws_id}", memberships={ws_id: role})
        c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
        c.headers.update({"X-Workspace-Id": ws_id})
        return c
    return svc, client


def _body(lines, fmt="fortigate", **win):
    w = dict(WINDOW, complete=True, **win)
    return {"format": fmt, "feed": "edge-1", "window": w, "lines": lines}


def test_an_ingest_token_posts_a_batch_and_an_auditor_reads_the_coverage(api):
    svc, client = api
    r = client("ws-a", "ingest").post(f"/scopes/{ACCT}/netlog",
                                      json=_body([fgt(dstip="52.0.0.1")]))
    assert r.status_code == 200, r.text
    assert r.json()["incident_count"] == 1
    cov = client("ws-a", "auditor").get(f"/scopes/{ACCT}/netlog")
    assert cov.status_code == 200 and cov.json()["state"] == "read"
    r = client("ws-a", "ingest").post(f"/scopes/{FA.SCOPE}/netlog",
                                      json=_body([fgt(dstip="20.30.40.50")]))
    assert r.status_code == 200 and r.json()["incident_count"] == 1


def test_an_auditor_cannot_post_and_a_bodiless_probe_is_a_400(api):
    _, client = api
    assert client("ws-a", "auditor").post(f"/scopes/{ACCT}/netlog",
                                          json=_body([fgt()])).status_code == 403
    assert client("ws-a", "ingest").post(f"/scopes/{ACCT}/netlog").status_code == 400


@pytest.mark.parametrize("scope", [ACCT, FA.SCOPE])
def test_another_tenant_cannot_post_or_read_and_learns_nothing(api, scope):
    svc, client = api
    other = client("ws-b", "admin")
    assert other.post(f"/scopes/{scope}/netlog", json=_body([fgt()])).status_code == 404
    assert other.get(f"/scopes/{scope}/netlog").status_code == 404
    assert svc.list_detections(scope) == []


def test_an_unbound_aws_account_takes_no_pushed_logs_from_ws_default(api):
    """R-57 on the scope route: the read gate counts an unbound account as ws-default's;
    the ingest gate does not, so nothing can be seeded before the owner onboards it."""
    svc, client = api
    r = client(DEFAULT_WORKSPACE, "admin").post("/scopes/333333333333/netlog",
                                                json=_body([fgt()]))
    assert r.status_code == 404 and svc.list_detections("333333333333") == []


@pytest.mark.parametrize("body, code", [
    ({"format": "cef", "window": {"start": T0, "end": T0 + 1}, "lines": []}, 422),
    ({"format": "fortigate", "feed": "a b", "window": {"start": T0, "end": T0 + 1},
      "lines": []}, 422),
    ({"format": "fortigate", "window": {"start": T0, "end": T0 + 90000}, "lines": []}, 400),
    ({"format": "fortigate", "window": {"start": T0, "end": T0 + 1}, "lines": [1]}, 422),
])
def test_a_malformed_batch_is_refused_at_the_edge(api, body, code):
    _, client = api
    assert client("ws-a", "ingest").post(f"/scopes/{ACCT}/netlog", json=body).status_code \
        == code


def test_the_generic_detection_route_does_not_take_firewall_sources(api):
    """A firewall line goes through the adapter, never as a hand-built detection dict."""
    _, client = api
    r = client("ws-a", "admin").post(f"/accounts/{ACCT}/detections",
                                     json={"source": "fortigate", "events": [{"id": "x"}]})
    assert r.status_code == 400 and "unknown detection source" in r.json()["detail"]


# ── the adversarial review's findings at the route ───────────────────────────
@pytest.mark.parametrize("window, why", [
    ({"start": T0 + 3600, "end": T0 + 7200}, "in the future"),          # masks a dead feed
    ({"start": 2 ** 63, "end": 2 ** 63}, "epoch seconds"),             # was a 500 in sqlite
    ({"start": 10 ** 12, "end": 10 ** 12}, "epoch seconds"),
    ({"start": T0 - 40 * 86400, "end": T0 - 40 * 86400 + 60}, "days ago"),
])
def test_a_window_the_hubs_clock_cannot_hold_is_a_400_and_records_nothing(api, window, why):
    svc, client = api
    r = client("ws-a", "ingest").post(f"/scopes/{ACCT}/netlog", json={
        "format": "fortigate", "window": {**window, "complete": True}, "lines": []})
    assert r.status_code == 400 and why in r.json()["detail"]
    assert svc.netlog_coverage(ACCT)["feeds"] == []


def test_a_poisoned_line_through_the_route_costs_only_itself(api):
    svc, client = api
    r = client("ws-a", "ingest").post(f"/scopes/{ACCT}/netlog", json=_body([
        fgt(dstip="52.0.0.1"), '"1,2026/10/26 09:33:21,007200001234,THREAT,"',
        fgt(dstip="52.0.0.1", dstport="\u00b2")]))
    assert r.status_code == 200, r.text
    out = r.json()
    assert out["normalized"] == 1 and out["incident_count"] == 1
    assert sum(out["unread"].values()) == 2 and out["window"]["complete"] is False
