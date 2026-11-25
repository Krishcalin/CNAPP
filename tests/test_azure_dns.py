"""Azure DNS in the outward view (attack surface feature 6, Azure).

Held here:

* the scan lists the DNS zones (Resource Graph) and reads each PUBLIC zone's record sets
  (Resource Manager, Record Sets - List By Dns Zone, 2018-05-01); a private zone is not read;
* A, AAAA, CNAME and alias records keep their documented fields (``fqdn``,
  ``ARecords[].ipv4Address``, ``AAAARecords[].ipv6Address``, ``CNAMERecord.cname``,
  ``targetResource.id``); other types are not kept;
* a zone whose record sets were not read is a gap naming it, and an unlisted zone family
  makes the whole inventory unread;
* ``held_public``: the public IP addresses (whole only when that query had no gap), the
  apps' and storage accounts' host names, and the public IP ids;
* the outward view: an address an Azure scan holds is scanned; a host an Azure scan holds
  is scanned; an Azure host no scan holds, and an alias to a resource no scan read, are
  NOT ESTABLISHED, never "outside"; an Azure record at an AWS-held target is scanned;
* the hub reads the workspace's Azure scopes and records their address history.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as F                                                   # noqa: E402
from engine import azure_arm, azure_checks, azure_dns                     # noqa: E402
from engine import azure_inventory as I                                   # noqa: E402
from engine import cnapp_outward as W                                     # noqa: E402

ZONE = "Microsoft.Network/dnsZones"
PIP_ADDR, OTHER_ADDR = "52.168.1.10", "52.170.9.9"


def zone(name, zone_type=None):
    props = {} if zone_type is None else {"zoneType": zone_type}
    return F._row(ZONE, name, properties=props)


def rs(zone_name, label, rtype, **props):
    return {"name": label, "type": f"Microsoft.Network/dnszones/{rtype}",
            "properties": {"fqdn": f"{label}.{zone_name}." if label != "@" else f"{zone_name}.",
                           **props}}


def _estate():
    return {
        "dns_zones": [zone("contoso.com"), zone("corp.internal", "Private")],
        "public_ip": [F._row("Microsoft.Network/publicIPAddresses", "pip-web",
                             properties={"ipAddress": PIP_ADDR})],
        "webapp": [F._row("Microsoft.Web/sites", "shop",
                          properties={"defaultHostName": "shop.azurewebsites.net",
                                      "hostNames": ["shop.azurewebsites.net", "shop.contoso.com"],
                                      "enabledHostNames": ["shop.azurewebsites.net"]})],
        "storage": [F._row("Microsoft.Storage/storageAccounts", "stweb",
                           properties={"primaryEndpoints": {
                               "blob": "https://stweb.blob.core.windows.net/",
                               "web": "https://stweb.z13.web.core.windows.net/",
                               "internetEndpoints": {"blob": "x"}}})],
    }


def _records():
    pip_id = F.rid("Microsoft.Network/publicIPAddresses", "pip-web")
    return [
        rs("contoso.com", "www", "A", ARecords=[{"ipv4Address": PIP_ADDR}]),
        rs("contoso.com", "old", "A", ARecords=[{"ipv4Address": OTHER_ADDR}]),
        rs("contoso.com", "v6", "AAAA", AAAARecords=[{"ipv6Address": "2603:1030::5"}]),
        rs("contoso.com", "shop", "CNAME", CNAMERecord={"cname": "shop.azurewebsites.net"}),
        rs("contoso.com", "legacy", "CNAME", CNAMERecord={"cname": "legacy.azurewebsites.net"}),
        rs("contoso.com", "static", "CNAME",
           CNAMERecord={"cname": "stweb.z13.web.core.windows.net"}),
        rs("contoso.com", "apex", "A", ARecords=[], targetResource={"id": pip_id}),
        rs("contoso.com", "gone", "A", ARecords=[],
           targetResource={"id": F.rid("Microsoft.Network/publicIPAddresses", "pip-deleted")}),
        rs("contoso.com", "@", "TXT", TXTRecords=[{"value": ["v=spf1 -all"]}]),
        rs("contoso.com", "@", "NS", NSRecords=[{"nsdname": "ns1-01.azure-dns.com."}]),
    ]


def _snap(*, arm=None, deny=(), unavailable=(), estate=None):
    snap = I.collect(F.FakeResourceGraph(estate or _estate()), F.SCOPE)
    z = F.rid(ZONE, "contoso.com").lower()
    azure_arm.collect(F.FakeArm(arm if arm is not None else {"dns_record_sets": {z: _records()}},
                                deny=deny, unavailable=unavailable), snap)
    return snap


# ── the reads ──────────────────────────────────────────────────────────────────────
def test_the_reads_are_declared_and_only_public_zones_are_read():
    q, r = I.QUERIES["dns_zones"], azure_arm.READS["dns_record_sets"]
    assert q.types == ("microsoft.network/dnszones",) and q.table == "resources"
    assert q.action == "Microsoft.Network/dnszones/read"
    assert (r.parent, r.suffix, r.api_version) == ("dns_zones", "/recordsets", "2018-05-01")
    assert r.action == "Microsoft.Network/dnszones/recordsets/read"
    assert ("/recordsets", "2018-05-01", "microsoft.network/dnszones") in azure_arm.ALLOWED
    fake = F.FakeArm({})
    snap = I.collect(F.FakeResourceGraph(_estate()), F.SCOPE)
    azure_arm.collect(fake, snap)
    dns_calls = [c for c in fake.calls if c.startswith("dns_record_sets:")]
    assert dns_calls == [f"dns_record_sets:{F.rid(ZONE, 'contoso.com').lower()}"]


# ── the inventory ──────────────────────────────────────────────────────────────────
def test_the_records_keep_their_documented_fields():
    inv = azure_dns.inventory(_snap())
    assert inv["read"] is True and inv["gaps"] == [] and inv["zones"] == ["contoso.com"]
    by = {r["name"]: (r["type"], r["targets"]) for r in inv["records"]}
    assert by["www.contoso.com"] == ("A", [PIP_ADDR])
    assert by["v6.contoso.com"] == ("AAAA", ["2603:1030::5"])
    assert by["shop.contoso.com"] == ("CNAME", ["shop.azurewebsites.net"])
    assert by["apex.contoso.com"] == ("A", [F.rid("Microsoft.Network/publicIPAddresses",
                                                  "pip-web")])
    assert "contoso.com" not in by                # TXT and NS are not kept
    assert inv["records_total"] == 8 and inv["records_truncated"] is False


def test_an_unread_zone_is_a_gap_that_names_it():
    inv = azure_dns.inventory(_snap(unavailable=("dns_record_sets",)))
    assert inv["read"] is True and inv["records"] == []
    assert any("contoso.com" in g and "could not be completed" in g for g in inv["gaps"])
    denied = azure_dns.inventory(_snap(deny=("dns_record_sets",)))
    assert any("record sets of no zone were read" in g for g in denied["gaps"])


def test_zones_that_were_not_listed_leave_the_whole_inventory_unread():
    snap = I.collect(F.FakeResourceGraph(_estate(), deny=("dns_zones",)), F.SCOPE)
    fake = F.FakeArm({})
    azure_arm.collect(fake, snap)
    assert not [c for c in fake.calls if c.startswith("dns_record_sets")]
    inv = azure_dns.inventory(snap)
    assert inv["read"] is False and inv["records"] == []
    assert inv["gaps"] and "DNS zones were not listed" in inv["gaps"][0]


def test_what_the_scan_holds():
    hp = azure_dns.held_public(_snap())
    assert hp["read"] is True and hp["addresses"] == [PIP_ADDR]
    assert {"shop.azurewebsites.net", "shop.contoso.com", "stweb.blob.core.windows.net",
            "stweb.z13.web.core.windows.net"} <= set(hp["hosts"])
    assert hp["ids"] == [F.rid("Microsoft.Network/publicIPAddresses", "pip-web").lower()]
    snap = _snap()
    snap.gaps["public_ip"] = "scripted"
    assert azure_dns.held_public(snap)["read"] is False


# ── the outward view ───────────────────────────────────────────────────────────────
def _payload(snap=None):
    from hub.cnapp_service import serialize_scanner
    return serialize_scanner(azure_checks.evaluate(snap or _snap()))


def test_the_scan_stores_both_blocks():
    p = _payload()
    assert p["dns_inventory"]["zones"] == ["contoso.com"]
    assert p["held_public"]["provider"] == "azure"
    assert "elastic_ips" not in p


def test_the_view_classes_azure_records():
    v = W.view({F.SCOPE: _payload()}, [])
    rows = {r["name"]: r for r in v["records"]}
    # held by the scan: counted, not listed
    for name in ("www.contoso.com", "shop.contoso.com", "static.contoso.com",
                 "apex.contoso.com"):
        assert name not in rows
    assert v["counts"]["scanned"] == 4
    assert rows["old.contoso.com"]["class"] == "address_not_held"
    assert rows["legacy.contoso.com"]["class"] == "cloud_unmatched"
    assert "not established" in rows["legacy.contoso.com"]["why"]
    assert rows["gone.contoso.com"]["class"] == "cloud_unmatched"
    assert rows["gone.contoso.com"]["provider"] == "azure"
    assert any("Azure DNS and Google Cloud DNS public zones are read" in x
               for x in v["coverage"]["limits"])


def test_an_incomplete_address_list_is_never_called_not_held():
    snap = _snap()
    snap.gaps["public_ip"] = "scripted"
    v = W.view({F.SCOPE: _payload(snap)}, [])
    assert {r["name"]: r["class"] for r in v["records"]}["old.contoso.com"] == \
        "address_not_established"
    assert W.public_addresses(_payload(snap))[1] is False
    assert W.public_addresses(_payload()) == ({PIP_ADDR}, True)


def test_an_azure_record_at_an_aws_held_target_is_scanned():
    from test_outside_estate import _payload as aws_payload
    p = _payload()
    p["dns_inventory"]["records"].append(
        {"zone": "contoso.com", "name": "api.contoso.com", "type": "CNAME",
         "targets": ["my-alb-1.us-east-1.elb.amazonaws.com"]})
    aws = aws_payload([])
    aws["graph_full"]["nodes"].append({"id": "alb", "kind": "LoadBalancer",
                                       "props": {"dns": "my-alb-1.us-east-1.elb.amazonaws.com"}})
    v = W.view({F.SCOPE: p, "111111111111": aws}, ["111111111111"])
    assert "api.contoso.com" not in {r["name"] for r in v["records"]}


def test_a_scope_with_no_dns_inventory_says_so_as_a_scope():
    p = _payload()
    del p["dns_inventory"]
    gaps = W.view({F.SCOPE: p}, [])["coverage"]["gaps"]
    assert any(g.startswith(f"Scope {F.SCOPE}:") and "DNS zones were not read" in g
               for g in gaps)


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
        "provider": "azure", "environment": "public", "root_scope_kind": "sub",
        "root_scope_native_id": F.SUB, "auth_method": "federated_credential",
        "trust_binding": {"tenant_id": "72f988bf-86f1-41af-91ab-2d7cd011db47"},
        "display_name": "prod-sub"})
    return s


def test_the_hub_reads_azure_scopes_and_keeps_their_address_history(svc):
    svc.results.put(F.SCOPE, _payload())
    v = svc.outside_estate(workspace_id="ws-a")
    assert {r["name"] for r in v["records"]} >= {"old.contoso.com", "legacy.contoso.com"}
    assert all(r["account"] == F.SCOPE for r in v["records"])
    assert svc.record_address_history(F.SCOPE) is not None
    # the next scan no longer holds the address: a record still pointing at it is
    # an address the scope released
    p = _payload()
    p["held_public"]["addresses"] = []
    svc.results.put(F.SCOPE, p)
    svc.clock = lambda: 6000
    svc.record_address_history(F.SCOPE)
    rows = {r["name"]: r for r in svc.outside_estate(workspace_id="ws-a")["records"]}
    assert rows["www.contoso.com"]["class"] == "address_released"
    assert rows["www.contoso.com"]["last_held_by"] == F.SCOPE
