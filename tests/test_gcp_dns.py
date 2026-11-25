"""Google Cloud DNS in the outward view (attack surface feature 6, Google Cloud).

Held here:

* the record sets are one more Cloud Asset Inventory family (dns.googleapis.com/
  ResourceRecordSet), on the scan's existing cloudasset.viewer grant;
* a record set joins its zone by (project number, zone number) from its asset name, never
  by DNS name: a private zone serving the same name as a public one stays out;
* only a zone whose ``visibility`` says public is read; one that does not say is left out;
* A, AAAA and CNAME keep ``rrdatas``, and a routing policy's ``geo`` / ``wrr`` /
  ``primaryBackup`` record data and health-checked ``externalEndpoints``; other types are
  not kept;
* a public zone with no record set listed is a gap naming it; unlisted zones leave the
  inventory unread; unlisted record sets are one gap;
* ``held_public``: external addresses from five families (whole only when all five listed),
  and the Cloud Run, function, gateway and App Engine host names;
* every field the module reads resolves in Google's vendored discovery documents;
* the outward view classes Google Cloud records, and the hub reads Google Cloud scopes and
  records their address history.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_gcp as F                                                     # noqa: E402
import _gcp_discovery as DISC                                             # noqa: E402
from engine import cnapp_outward as W                                     # noqa: E402
from engine import gcp_checks, gcp_dns                                    # noqa: E402
from engine import gcp_inventory as I                                     # noqa: E402

PUBLIC_NUM, PRIVATE_NUM = "4471", "4472"
HELD, NOT_HELD = "34.1.2.3", "34.9.9.9"
RUN_HOST = "shop-abc123-uc.a.run.app"
FN_HOST = f"us-central1-{F.PROJECT_ID}.cloudfunctions.net"
APP_HOST = f"{F.PROJECT_ID}.uc.r.appspot.com"


def zone(num, name="example.com", visibility="public"):
    data = {"id": num, "name": f"zone-{num}", "dnsName": f"{name}."}
    if visibility is not None:
        data["visibility"] = visibility
    return F.asset("dns.googleapis.com/ManagedZone",
                   f"//dns.googleapis.com/projects/{F.PROJECT_ID}/managedZones/{num}",
                   data, location="global")


def rrset(num, name, rtype, rrdatas=None, routing=None):
    data = {"kind": "dns#resourceRecordSet", "name": f"{name}.", "type": rtype, "ttl": 300}
    if rrdatas is not None:
        data["rrdatas"] = rrdatas
    if routing is not None:
        data["routingPolicy"] = routing
    return F.asset("dns.googleapis.com/ResourceRecordSet",
                   f"//dns.googleapis.com/projects/{F.PROJECT}/locations/global/managedZones/"
                   f"{num}/rrsets/{name}./{rtype}", data, location="global")


def _run(name, url):
    a = F.run_service(name)
    a["resource"]["data"]["status"] = {"url": url}
    return a


def _estate():
    return {
        "dns_zones": [zone(PUBLIC_NUM), zone(PRIVATE_NUM, visibility="private")],
        "dns_record_sets": [
            rrset(PUBLIC_NUM, "www.example.com", "A", [HELD]),
            rrset(PUBLIC_NUM, "old.example.com", "A", [NOT_HELD]),
            rrset(PUBLIC_NUM, "v6.example.com", "AAAA", ["2600:1900:4000::1"]),
            rrset(PUBLIC_NUM, "shop.example.com", "CNAME", [f"{RUN_HOST}."]),
            rrset(PUBLIC_NUM, "legacy.example.com", "CNAME", ["legacy-zz9-uc.a.run.app."]),
            rrset(PUBLIC_NUM, "hook.example.com", "CNAME", [f"{FN_HOST}."]),
            rrset(PUBLIC_NUM, "geo.example.com", "A", routing={
                "geo": {"items": [{"location": "us-east1", "rrdatas": ["35.2.2.2"]}]},
                "primaryBackup": {"primaryTargets": {"externalEndpoints": ["35.3.3.3"]}}}),
            rrset(PUBLIC_NUM, "example.com", "TXT", ['"v=spf1 -all"']),
            # the private zone serves the same DNS name: its record must never show
            rrset(PRIVATE_NUM, "db.example.com", "A", ["10.0.0.9"]),
        ],
        "addresses": [F.address("web")],
        "instances": [F.instance("vm", public_ip=True)],
        "run_services": [_run("shop", f"https://{RUN_HOST}")],
        "functions": [F.function("hook")],
        "appengine": [F.asset("appengine.googleapis.com/Application",
                              f"//appengine.googleapis.com/apps/{F.PROJECT_ID}",
                              {"id": F.PROJECT_ID, "defaultHostname": APP_HOST})],
    }


def _snap(estate=None, **kw):
    return I.collect(F.FakeAssets(estate or _estate(), **kw), F.ORG_SCOPE,
                     clock=lambda: F.COLLECTED_AT)


# ── the read ───────────────────────────────────────────────────────────────────────
def test_the_record_sets_are_a_cai_family_on_the_same_grant():
    fam = I.FAMILIES["dns_record_sets"]
    assert fam.asset_types == ("dns.googleapis.com/ResourceRecordSet",)
    assert fam.content_type == I.RESOURCE and fam.action == "cloudasset.assets.listResource"
    assert DISC.ASSET_SCHEMAS["dns.googleapis.com/ResourceRecordSet"] == \
        (("dns", "v1", "ResourceRecordSet"),)


def test_every_field_the_module_reads_is_declared():
    reads = [
        ("dns.googleapis.com/ManagedZone", ("id",)),
        ("dns.googleapis.com/ManagedZone", ("dnsName",)),
        ("dns.googleapis.com/ManagedZone", ("visibility",)),
        ("dns.googleapis.com/ResourceRecordSet", ("name",)),
        ("dns.googleapis.com/ResourceRecordSet", ("type",)),
        ("dns.googleapis.com/ResourceRecordSet", ("rrdatas", "[]")),
        ("dns.googleapis.com/ResourceRecordSet", ("routingPolicy", "geo", "items", "[]", "rrdatas")),
        ("dns.googleapis.com/ResourceRecordSet", ("routingPolicy", "wrr", "items", "[]", "rrdatas")),
        ("dns.googleapis.com/ResourceRecordSet",
         ("routingPolicy", "geo", "items", "[]", "healthCheckedTargets", "externalEndpoints")),
        ("dns.googleapis.com/ResourceRecordSet",
         ("routingPolicy", "primaryBackup", "backupGeoTargets", "items", "[]", "rrdatas")),
        ("dns.googleapis.com/ResourceRecordSet",
         ("routingPolicy", "primaryBackup", "primaryTargets", "externalEndpoints", "[]")),
        ("compute.googleapis.com/Address", ("address",)),
        ("compute.googleapis.com/GlobalAddress", ("address",)),
        ("compute.googleapis.com/Instance", ("networkInterfaces", "[]", "accessConfigs", "[]", "natIP")),
        ("compute.googleapis.com/Instance",
         ("networkInterfaces", "[]", "ipv6AccessConfigs", "[]", "externalIpv6")),
        ("compute.googleapis.com/ForwardingRule", ("IPAddress",)),
        ("compute.googleapis.com/GlobalForwardingRule", ("IPAddress",)),
        ("sqladmin.googleapis.com/Instance", ("ipAddresses", "[]", "ipAddress")),
        ("container.googleapis.com/Cluster", ("endpoint",)),
        ("run.googleapis.com/Service", ("status", "url")),
        ("cloudfunctions.googleapis.com/Function", ("serviceConfig", "uri")),
        ("cloudfunctions.googleapis.com/CloudFunction", ("httpsTrigger", "url")),
        ("apigateway.googleapis.com/Gateway", ("defaultHostname",)),
        ("appengine.googleapis.com/Application", ("defaultHostname",)),
    ]
    bad = [(t, p, DISC.resolve_any(DISC.ASSET_SCHEMAS[t], p)) for t, p in reads
           if DISC.resolve_any(DISC.ASSET_SCHEMAS[t], p)[0] != DISC.OK]
    assert not bad, bad
    assert DISC.enum_of(DISC.ASSET_SCHEMAS["dns.googleapis.com/ManagedZone"],
                        ("visibility",)) == ("public", "private")


# ── the inventory ──────────────────────────────────────────────────────────────────
def test_records_join_their_zone_by_number_not_by_name():
    inv = gcp_dns.inventory(_snap())
    assert inv["read"] is True and inv["gaps"] == [] and inv["zones"] == ["example.com"]
    by = {r["name"]: (r["type"], r["targets"]) for r in inv["records"]}
    assert "db.example.com" not in by                  # the private zone's record
    assert by["www.example.com"] == ("A", [HELD])
    assert by["v6.example.com"] == ("AAAA", ["2600:1900:4000::1"])
    assert by["shop.example.com"] == ("CNAME", [f"{RUN_HOST}."])
    assert "example.com" not in by                     # TXT is not kept
    assert inv["records_total"] == 7 and inv["records_truncated"] is False


def test_a_routing_policy_gives_its_record_data_and_checked_endpoints():
    by = {r["name"]: r["targets"] for r in gcp_dns.inventory(_snap())["records"]}
    assert by["geo.example.com"] == ["35.2.2.2", "35.3.3.3"]


def test_a_public_zone_with_no_record_set_listed_is_a_gap_that_names_it():
    estate = _estate()
    estate["dns_zones"].append(zone("4473", "shop.example.net"))
    inv = gcp_dns.inventory(_snap(estate))
    assert any(g.startswith("zone shop.example.net:") and "not established" in g
               for g in inv["gaps"])


def test_a_zone_that_does_not_state_its_visibility_is_left_out():
    estate = _estate()
    estate["dns_zones"] = [zone(PUBLIC_NUM, visibility=None)]
    inv = gcp_dns.inventory(_snap(estate))
    assert inv["zones"] == [] and inv["records"] == []


def test_unlisted_zones_or_record_sets_are_never_an_empty_estate():
    inv = gcp_dns.inventory(_snap(deny=("dns_zones",)))
    assert inv["read"] is False and inv["records"] == []
    assert "Cloud DNS zones were not listed" in inv["gaps"][0]
    inv = gcp_dns.inventory(_snap(deny=("dns_record_sets",)))
    assert inv["records"] == []
    assert any("record sets of no zone were read" in g for g in inv["gaps"])


def test_what_the_scan_holds():
    hp = gcp_dns.held_public(_snap())
    assert hp["provider"] == "gcp" and hp["read"] is True and hp["gaps"] == []
    assert hp["addresses"] == [HELD]                   # the internal 10.0.0.5 is left out
    assert set(hp["hosts"]) == {RUN_HOST, FN_HOST, APP_HOST}
    for fam in gcp_dns.ADDRESS_FAMILIES:
        held = gcp_dns.held_public(_snap(deny=(fam,)))
        assert held["read"] is False and fam.replace("_", " ") in held["gaps"][0]


# ── the outward view ───────────────────────────────────────────────────────────────
def _payload(snap=None):
    from hub.cnapp_service import serialize_scanner
    return serialize_scanner(gcp_checks.evaluate(snap or _snap()))


def test_the_scan_stores_both_blocks():
    p = _payload()
    assert p["dns_inventory"]["zones"] == ["example.com"]
    assert p["held_public"]["provider"] == "gcp"
    assert "elastic_ips" not in p


def test_the_view_classes_google_cloud_records():
    v = W.view({F.ORG_SCOPE: _payload()}, [])
    rows = {r["name"]: r for r in v["records"]}
    for name in ("www.example.com", "shop.example.com", "hook.example.com"):
        assert name not in rows                        # held: counted, not listed
    assert v["counts"]["scanned"] == 3
    assert rows["old.example.com"]["class"] == "address_not_held"
    assert rows["legacy.example.com"]["class"] == "cloud_unmatched"
    assert rows["legacy.example.com"]["provider"] == "gcp"
    assert "not established" in rows["legacy.example.com"]["why"]
    assert "db.example.com" not in rows
    assert any("Google Cloud DNS public zones are read" in x for x in v["coverage"]["limits"])
    assert W.classify("x", RUN_HOST, set(), W.held({F.ORG_SCOPE: _payload()}))[2] == \
        "a scanned Cloud Run service, function, API gateway or App Engine app holds it"


def test_an_incomplete_address_list_is_never_called_not_held():
    snap = _snap(deny=("forwarding_rules",))
    v = W.view({F.ORG_SCOPE: _payload(snap)}, [])
    row = {r["name"]: r for r in v["records"]}["old.example.com"]
    assert row["class"] == "address_not_established"
    assert "Elastic IP" not in row["why"]
    assert W.public_addresses(_payload(snap))[1] is False
    assert W.public_addresses(_payload()) == ({HELD}, True)


# ── the hub ────────────────────────────────────────────────────────────────────────
@pytest.fixture()
def svc():
    from store import aws_state
    from hub import cnapp_scopes
    from hub import cnapp_connectors as cc
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    reg = AccountRegistry.open(":memory:")
    ws = WorkspaceStore(reg._be)
    ws.create_workspace("ws-a", name="a", now_epoch=1)
    s = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "secretsmanager://x", secret_reader=lambda r: "s",
        connectors=cc.ConnectorStore(reg._be), state=aws_state.StateStore(reg._be),
        workspaces=ws,
        scopes=cnapp_scopes.ScopeStore(reg._be, resolvable_schemes=("secretsmanager://",),
                                       now=lambda: 1000),
        clock=lambda: 5000)
    s.scopes.create_connection("ws-a", {
        "provider": "gcp", "environment": "public", "root_scope_kind": "org",
        "root_scope_native_id": F.ORG, "auth_method": "service_account_key",
        "credential_ref": "secretsmanager://gcp/key", "display_name": "acme",
        "trust_binding": {"service_account_email": "scanner@acme-sec.iam.gserviceaccount.com"}})
    return s


def test_the_hub_reads_google_cloud_scopes_and_keeps_their_address_history(svc):
    svc.results.put(F.ORG_SCOPE, _payload())
    v = svc.outside_estate(workspace_id="ws-a")
    assert {r["name"] for r in v["records"]} >= {"old.example.com", "legacy.example.com"}
    assert all(r["account"] == F.ORG_SCOPE for r in v["records"])
    assert svc.record_address_history(F.ORG_SCOPE) is not None
    # the next scan no longer holds the address: a record still pointing at it is an
    # address the scope released
    p = _payload()
    p["held_public"]["addresses"] = []
    svc.results.put(F.ORG_SCOPE, p)
    svc.clock = lambda: 6000
    svc.record_address_history(F.ORG_SCOPE)
    rows = {r["name"]: r for r in svc.outside_estate(workspace_id="ws-a")["records"]}
    assert rows["www.example.com"]["class"] == "address_released"
    assert rows["www.example.com"]["last_held_by"] == F.ORG_SCOPE
