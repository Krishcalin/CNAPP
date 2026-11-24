"""The local demo's two AWS accounts show every part of the attack surface features.

deploy/local/seed_demo.py builds its accounts by hand, so on its own it showed no DNS
records, no surface history and no outside-in result. Held here, through the real hub
service over the seeder's own payloads:

* the outward view names one record of each class (bucket website and addresses held,
  an own-zone name, a CloudFront name no scan holds, an API Gateway name not
  established, an address no scan holds, another host) and the organisation's one
  active account that is not onboarded, and reads as complete;
* the records are built by the scanner's own helpers;
* the seeded nmap scan judges as corroborated (443), conflict (22, which configuration
  does not open), agrees_closed (8080) and unmatched (an address nothing holds);
* each account's seed is its surface-history baseline.
"""
from __future__ import annotations

import importlib.util
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)


def _seed():
    spec = importlib.util.spec_from_file_location(
        "seed_demo", os.path.join(ROOT, "deploy", "local", "seed_demo.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _hub(m):
    from store import aws_state
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a", cfn_template_url="b",
        secret_writer=lambda a, v: "x", secret_reader=lambda r: "x",
        state=aws_state.StateStore(reg._be), clock=lambda: m.NOW)
    for acct, g in {m.DEV: m._dev_graph(), m.PROD: m._prod_graph()}.items():
        reg.upsert_account(acct, now_epoch=m.NOW)
        reg.set_onboarding_status(acct, "active", m.NOW)
        svc.results.put(acct, {**m._payload(acct, g), **m._outward(acct, g)})
        m.seed_released_address(svc, acct)
        svc.record_surface_history(acct, scan_id=f"demo-{acct}")
    return svc


def test_the_outward_view_shows_one_record_of_each_class():
    m = _seed()
    v = _hub(m).outside_estate()
    assert {r["class"]: r["name"] for r in v["records"]} == {
        "address_released": "old-vpn.example.com",
        "cloud_not_held": "beta.dev.example.com",
        "cloud_unmatched": "api.dev.example.com",
        "address_not_held": "legacy.example.com",
        "other_host": "status.example.com"}
    assert v["counts"]["scanned"] == 3 and v["counts"]["own_zone"] == 1
    assert [a["id"] for a in v["org_accounts_not_onboarded"]] == ["999999999999"]
    assert v["coverage"]["complete"] is True
    released = v["records"][0]
    assert released["last_held_by"] == m.PROD
    assert released["last_held_at"] == m.PROD_RELEASED_SEEN and released["released_at"] == m.NOW


def test_the_records_have_the_shape_the_scanner_writes():
    from engine import aws_live_scanner as als
    m = _seed()
    inv = m._outward(m.DEV, m._dev_graph())["dns_inventory"]
    kept: list = []
    for rr in m._DEV_RECORDS:
        als._dns_record(kept, m._DEV_ZONE, rr)
    assert inv == als._dns_inventory(True, [m._DEV_ZONE], kept, [])


def test_the_seeded_outside_scan_judges_four_ways():
    m = _seed()
    svc = _hub(m)
    out = svc.ingest_outside_in(m.DEV, fmt="nmap_xml", content=m.DEMO_NMAP)
    assert out["counts"] == {"corroborated": 1, "conflict": 1, "agrees_closed": 1,
                             "unmatched": 1}
    eni = f"arn:aws:ec2:us-east-1:{m.DEV}:network-interface/eni-1"
    surf = svc.get_external_surface(m.DEV)
    web = next(a for a in surf["assets"] if a["id"] == eni)
    assert web["outside_in"]["verdict"] == "conflict"


def test_each_seed_is_the_accounts_baseline():
    m = _seed()
    svc = _hub(m)
    surf = svc.get_external_surface(m.DEV)
    assert surf["assets"] and all(a["baseline"] is True and a["first_seen"] == m.NOW
                                  for a in surf["assets"])


def test_the_demo_assets_carry_their_owner_names_and_chain():
    m = _seed()
    svc = _hub(m)
    surf = svc.get_external_surface(m.DEV, own_ctx=svc.surface_ownership_ctx())
    by = {a["id"]: a for a in surf["assets"]}
    eni = by[f"arn:aws:ec2:us-east-1:{m.DEV}:network-interface/eni-1"]
    # www.example.com (prod's zone) points at web.dev.example.com, which points at dev-web
    assert eni["dns_names"] == ["web.dev.example.com", "www.example.com"]
    assert eni["ownership"]["ou_path"] == ["Root", "Workloads", "Dev"]
    assert eni["ownership"]["account_name"] == "dev"
    api = by["apigw/demo-public-api"]
    assert [h["label"] for h in api["why"]["hops"]] == ["dev-web"]
    assert "no_edge_auth" in [f["factor"] for f in api["factors"]]
    assert surf["ownership"]["dns_read"] is True and surf["ownership"]["tags_read"] is False
