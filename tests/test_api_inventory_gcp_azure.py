"""Parity plan P6.1 on Google Cloud and Azure: the API inventory from configuration, and
the two API Management checks.

GCP: Cloud Run services, HTTP-triggered Cloud Functions and API Gateway gateways, read from
Cloud Asset Inventory under the one cloudasset.viewer grant. Azure: API Management services
from Resource Graph. Both state what their read does not carry (Cloud Armor through a load
balancer, APIM's child APIs and policies) instead of reporting it as absent.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as FA                                                 # noqa: E402
import _fake_gcp as F                                                    # noqa: E402
import _fake_gcp_ext_apis as FX                                          # noqa: E402
from engine import azure_apis, azure_checks, azure_inventory             # noqa: E402
from engine import cnapp_api_inventory as INV                            # noqa: E402
from engine import gcp_apis, gcp_checks, gcp_graph, gcp_inventory        # noqa: E402


# ── Google Cloud ──────────────────────────────────────────────────────────────
def _gcp(estate):
    snap = gcp_inventory.collect(F.FakeAssets(estate), F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT)
    return gcp_checks.evaluate(snap)


def _run(name, ann, *, url=True):
    a = F.run_service(name, ingress=None)
    a["resource"]["data"]["metadata"]["annotations"].update(ann)
    if url:
        a["resource"]["data"]["status"] = {"url": f"https://{name}-abc-uc.a.run.app"}
    return a


@pytest.fixture(scope="module")
def gcp_exposed():
    return _gcp(F.exposed_estate())


def _entries(scan):
    return {e["entry_id"]: e for e in scan.api_inventory["entries"]}


def test_the_gcp_scan_carries_its_inventory_with_the_gateway(gcp_exposed):
    inv = gcp_exposed.api_inventory
    kinds = {e["kind"] for e in inv["entries"]}
    assert {"gcp.cloud_run", "gcp.api_gateway"} <= kinds
    gw = next(e for e in inv["entries"] if e["kind"] == "gcp.api_gateway")
    assert gw["hosts"][0]["host"] == FX.GATEWAY_HOST and gw["exposure"] == "public"
    assert gw["auth"] is None and "OpenAPI document" in gw["not_established"]["auth"]
    assert {s["source"] for s in inv["sources"]} >= {"gcp.run_services", "gcp.api_gateways"}
    assert {n["surface"] for n in inv["not_read"]} >= {"Apigee API proxies and environments",
                                                      "Cloud Endpoints services"}


def test_the_hub_serializer_carries_the_gcp_inventory(gcp_exposed):
    from hub.cnapp_service import serialize_scanner
    assert serialize_scanner(gcp_exposed)["api_inventory"]["provider"] == "gcp"


def test_a_public_cloud_run_service_open_to_all_users(gcp_exposed):
    legacy = next(e for e in gcp_exposed.api_inventory["entries"]
                  if e["name"] == "legacy-api")
    # the exposed estate's legacy-api: ingress all; whether allUsers holds run.invoker
    # decides the auth, and the inventory agrees with the access graph's entry edge
    graph_public = any(e["dst"] == legacy["graph_node"]
                       for e in gcp_exposed.graph.edges("EXPOSED_TO"))
    assert legacy["exposure"] == "public"
    assert (legacy["auth"] == ["none"]) is graph_public


def test_cloud_run_exposure_follows_ingress_and_the_invoker():
    e = F.exposed_estate()
    e["run_services"] += [_run("svc-open", {"run.googleapis.com/ingress": "all"}),
                          _run("svc-iap", {"run.googleapis.com/ingress": "all",
                                           "run.googleapis.com/iap-enabled": "true"}),
                          _run("svc-internal", {"run.googleapis.com/ingress": "internal"}),
                          _run("svc-lb", {"run.googleapis.com/ingress":
                                          "internal-and-cloud-load-balancing"}),
                          _run("svc-noiam", {"run.googleapis.com/ingress": "all",
                                             "run.googleapis.com/invoker-iam-disabled": "true"})]
    e["run_service_iam"].append(F.run_service_iam("svc-open", ("roles/run.invoker", "allUsers")))
    scan = _gcp(e)
    by = {x["name"]: x for x in scan.api_inventory["entries"] if x["kind"] == "gcp.cloud_run"}
    assert by["svc-open"]["auth"] == ["none"] and "unauthenticated" in by["svc-open"]["issues"]
    assert by["svc-open"]["hosts"][0]["host"] == "svc-open-abc-uc.a.run.app"
    assert by["svc-iap"]["auth"] == ["iap"] and by["svc-iap"]["exposure"] == "public"
    assert by["svc-internal"]["exposure"] == "private"
    assert by["svc-lb"]["exposure"] is None and "load balancer" in \
        by["svc-lb"]["not_established"]["exposure"]
    # the invoker check switched off is public with no allUsers binding to find
    assert by["svc-noiam"]["auth"] == ["none"]
    entry_edges = {x["dst"] for x in scan.graph.edges("EXPOSED_TO")}
    assert by["svc-noiam"]["graph_node"] in entry_edges
    assert by["svc-iap"]["graph_node"] not in entry_edges
    # Cloud Armor and throttling are never reported as absent: they are not in the read
    for x in by.values():
        assert x["waf"] is None and x["throttling"] is None
        assert "no_waf" not in x["issues"] and "no_throttling" not in x["issues"]


def test_run_public_reads_the_invoker_iam_disabled_annotation():
    rec = gcp_inventory.normalize(gcp_inventory.collect(F.FakeAssets({
        "projects": [F.project()],
        "run_services": [_run("x", {"run.googleapis.com/ingress": "all",
                                    "run.googleapis.com/invoker-iam-disabled": "true"})]}),
        F.ORG_SCOPE, clock=lambda: F.COLLECTED_AT))["run_services"][0]
    assert "invoker IAM check is disabled" in gcp_graph._run_public(rec, None)


def test_a_first_gen_function_accepting_plain_http_is_weak_tls():
    e = F.exposed_estate()
    e["functions"].append(F.function("plain", ingress="ALLOW_ALL",
                                     security_level="SECURE_OPTIONAL"))
    by = {x["name"]: x for x in _gcp(e).api_inventory["entries"]
          if x["kind"] == "gcp.cloud_function"}
    assert by["plain"]["tls"] == {"policy": "SECURE_OPTIONAL (plain HTTP accepted)", "weak": True}
    assert by["plain"]["exposure"] == "public" and "weak_tls" in by["plain"]["issues"]


def test_an_event_triggered_function_is_not_an_api():
    e = F.exposed_estate()
    ev = F.function("on-upload")
    data = ev["resource"]["data"]
    data.pop("httpsTrigger")
    data["eventTrigger"] = {"eventType": "google.storage.object.finalize"}
    e["functions"].append(ev)
    assert "on-upload" not in {x["name"] for x in _gcp(e).api_inventory["entries"]}


def test_a_family_that_could_not_be_listed_is_a_source_not_an_empty_inventory():
    snap = gcp_inventory.collect(F.FakeAssets(F.exposed_estate()), F.ORG_SCOPE,
                                 clock=lambda: F.COLLECTED_AT)
    snap.gaps["api_gateways"] = "scripted refusal"
    inv = gcp_apis.inventory(snap, gcp_inventory.normalize(snap))
    src = {s["source"]: s for s in inv["sources"]}
    assert src["gcp.api_gateways"]["read"] is False
    assert not any(e["kind"] == "gcp.api_gateway" for e in inv["entries"])


# ── Azure API Management ──────────────────────────────────────────────────────
def _azure(estate):
    snap = azure_inventory.collect(FA.FakeResourceGraph(estate), FA.SCOPE)
    return azure_checks.evaluate(snap)


@pytest.fixture(scope="module")
def azure_exposed():
    return _azure(FA.exposed_estate())


def test_az_apim_01_fails_a_pre_2018_service_on_its_default_protocols(azure_exposed):
    rows = {(r.resource.rsplit("/", 1)[-1], r.check_id): r for r in azure_exposed.results
            if r.check_id.startswith("AZ-APIM")}
    legacy = rows[("apim-legacy", "AZ-APIM-01")]
    assert legacy.status == "FAIL" and "default" in legacy.message
    assert rows[("apim-good", "AZ-APIM-01")].status == "PASS"
    assert rows[("apim-legacy", "AZ-APIM-02")].status == "FAIL"
    assert rows[("apim-good", "AZ-APIM-02")].status == "PASS"


def _rec(**kw):
    row = FA.apim("x", **kw)
    return azure_inventory.ResourceRecord(
        id=row["id"], name=row["name"], type=row["type"], scope_uid=FA.SCOPE,
        location="eastus", resource_group="rg", properties=row["properties"],
        sku=row["sku"], tags={})


@pytest.mark.parametrize("kw,want", [
    ({"legacy": FA.APIM_OFF}, "PASS"),
    ({"legacy": {**FA.APIM_OFF, "Backend.Protocols.Tls11": "True"}}, "FAIL"),
    ({}, "PASS"),                                         # created 2023: default off
    ({"created": "2018-04-01T10:00:00Z"}, "FAIL"),        # on the cut-off day: default on
    ({"created": ""}, "WARN"),                            # no date: the default is unknown
    ({"sku": "Consumption"}, "WARN"),
])
def test_az_apim_01_applies_azures_documented_default(kw, want):
    assert azure_apis.tls_check(_rec(**kw))[0] == want


@pytest.mark.parametrize("min_api,want", [
    (None, "FAIL"), ("2019-01-01", "FAIL"), ("2019-12-01", "PASS"), ("2022-08-01", "PASS")])
def test_az_apim_02_needs_a_floor_of_2019_12_01(min_api, want):
    assert azure_apis.min_api_check(_rec(min_api=min_api))[0] == want


def test_the_apim_entry_states_what_resource_graph_does_not_index(azure_exposed):
    by = {e["name"]: e for e in azure_exposed.api_inventory["entries"]}
    good = by["apim-good"]
    assert good["kind"] == "azure.apim" and good["exposure"] == "public"
    assert good["hosts"][0]["host"] == "apim-good.azure-api.net"
    for prop in ("auth", "throttling", "access_logging", "backends"):
        assert good[prop] is None and "not" in good["not_established"][prop], prop
    assert good["tls"]["weak"] is False and by["apim-legacy"]["tls"]["weak"] is True
    assert "weak_tls" in by["apim-legacy"]["issues"]


def test_an_internal_apim_published_through_a_waf_gateway_is_public_and_protected():
    e = FA.exposed_estate()
    e["apim"] = [FA.apim("apim-int", vnet="Internal", legacy=FA.APIM_OFF, min_api="2021-08-01")]
    agw = FA.app_gateway("agw-api")
    agw["properties"]["backendAddressPools"][0]["properties"] = {
        "backendAddresses": [{"fqdn": "apim-int.azure-api.net"}]}
    agw["properties"]["sku"] = {"name": "WAF_v2", "tier": "WAF_v2"}
    agw["properties"]["webApplicationFirewallConfiguration"] = {"enabled": True}
    e["app_gateway"] = [agw]
    (entry,) = _azure(e).api_inventory["entries"]
    assert entry["exposure"] == "public" and entry["waf"] is True
    assert entry["detail"]["fronted_by"] == [agw["id"]]


def test_an_internal_apim_with_nothing_in_front_is_private():
    e = FA.exposed_estate()
    e["apim"] = [FA.apim("apim-int", vnet="Internal")]
    (entry,) = _azure(e).api_inventory["entries"]
    assert entry["exposure"] == "private" and "no_waf" not in entry["issues"]


def test_a_refused_apim_query_is_an_unread_source():
    snap = azure_inventory.collect(FA.FakeResourceGraph(FA.exposed_estate(), deny={"apim"}),
                                   FA.SCOPE)
    inv = azure_checks.evaluate(snap).api_inventory
    assert inv["entries"] == [] and inv["sources"][0]["read"] is False
    assert inv["not_read"] == [INV.KUBERNETES_NOT_READ]
