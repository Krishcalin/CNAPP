"""Outside-in scan results the customer ran (attack surface feature 5).

Held here:

* nmap XML, Nuclei and httpx JSON lines, and CSV are each read into observations; an XML
  document declaring a DOCTYPE or ENTITY, a file that is not nmap's, a line that is not
  JSON, and a CSV without its header are refused with the reason;
* each observation is judged against the configuration-proven surface: corroborated,
  conflict, not_observed, agrees_closed or unmatched, and a port seen CLOSED where
  configuration says open is never a pass (rule 2);
* the hub keeps an upload once, refuses one past the scope's bound, serves the judged
  view, and annotates the surface's assets;
* a CSV must name its tool.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from engine import cnapp_outside_in as OI                                 # noqa: E402

NMAP = """<?xml version="1.0"?>
<nmaprun scanner="nmap" start="1764000000">
  <host starttime="1764000000" endtime="1764000100">
    <address addr="203.0.113.7" addrtype="ipv4"/>
    <hostnames><hostname name="web.example.com" type="PTR"/></hostnames>
    <ports>
      <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="9.6"/></port>
      <port protocol="tcp" portid="443"><state state="closed"/><service name="https"/></port>
      <port protocol="tcp" portid="3389"><state state="open|filtered"/></port>
    </ports>
  </host>
  <host><address addr="198.51.100.9" addrtype="ipv4"/>
    <ports><port protocol="tcp" portid="80"><state state="open"/></port></ports></host>
</nmaprun>"""


# ── parsing ────────────────────────────────────────────────────────────────────────
def test_nmap_xml_reads_every_port_with_its_state():
    obs = OI.parse("nmap_xml", NMAP)
    got = {(o.address, o.port): (o.state, o.host, o.service) for o in obs}
    assert got[("203.0.113.7", 22)] == ("open", "web.example.com", "ssh")
    assert got[("203.0.113.7", 443)][0] == "closed"
    assert got[("203.0.113.7", 3389)][0] == "filtered"
    assert obs[0].observed_at == 1764000100 and obs[0].detail == "OpenSSH 9.6"


@pytest.mark.parametrize("doc,why", [
    ('<!DOCTYPE x [<!ENTITY a "b">]><nmaprun/>', "DOCTYPE or an ENTITY"),
    ("<other/>", "not nmap XML"),
    ("<nmaprun><host>", "could not be parsed"),
])
def test_an_unsafe_or_foreign_xml_is_refused(doc, why):
    with pytest.raises(OI.OutsideInError, match=why):
        OI.parse("nmap_xml", doc)


def test_nuclei_lines_are_services_that_answered():
    text = ('{"template-id":"exposed-panel","info":{"name":"Admin panel","severity":"high"},'
            '"host":"admin.example.com","matched-at":"https://admin.example.com/login",'
            '"ip":"203.0.113.9","timestamp":"2026-11-20T10:00:00Z"}\n')
    (o,) = OI.parse("nuclei_jsonl", text)
    assert (o.host, o.address, o.port, o.state, o.service) == (
        "admin.example.com", "203.0.113.9", 443, "open", "exposed-panel")
    assert o.detail == "Admin panel (high)" and o.observed_at


def test_httpx_lines_are_web_endpoints():
    text = ('{"url":"http://shop.example.com:8080","status_code":200,"title":"Shop",'
            '"a":["203.0.113.10"]}\n')
    (o,) = OI.parse("httpx_jsonl", text)
    assert (o.host, o.address, o.port, o.service) == ("shop.example.com", "203.0.113.10",
                                                      8080, "http")
    assert o.detail == "status 200 Shop"


def test_a_line_that_is_not_json_is_refused():
    with pytest.raises(OI.OutsideInError, match="line 2"):
        OI.parse("httpx_jsonl", '{"url":"a.example.com"}\nnot json\n')


def test_csv_needs_its_header_and_valid_states():
    ok = "host,port,protocol,state\nweb.example.com,22,tcp,open\n"
    (o,) = OI.parse("csv", ok)
    assert (o.host, o.port, o.proto, o.state) == ("web.example.com", 22, "tcp", "open")
    with pytest.raises(OI.OutsideInError, match="header"):
        OI.parse("csv", "name,port\nx,1\n")
    with pytest.raises(OI.OutsideInError, match="state must be"):
        OI.parse("csv", "host,state\nx.example.com,maybe\n")


def test_an_empty_or_unknown_upload_is_refused():
    with pytest.raises(OI.OutsideInError, match="empty"):
        OI.parse("csv", "  ")
    with pytest.raises(OI.OutsideInError, match="format must be"):
        OI.parse("masscan", "x")


# ── judging ────────────────────────────────────────────────────────────────────────
SURFACE = {"assets": [
    {"id": "eni-web", "exposure": {"ports": "tcp/22, tcp/443"}},
    {"id": "lb/1", "exposure": {"ports": None}},
]}
NET = {"addresses": [["203.0.113.7", [["eni-web"]]], ["10.0.0.5", [["eni-internal"]]]]}
GRAPH = {"nodes": [{"id": "lb/1", "kind": "LoadBalancer",
                    "props": {"dns": "lb-1.us-east-1.elb.amazonaws.com"}}]}


def _o(state, port, address="203.0.113.7", host="", tool="nmap"):
    return {"host": host, "address": address, "port": port, "proto": "tcp", "state": state,
            "service": "", "detail": "", "observed_at": 1, "tool": tool}


@pytest.mark.parametrize("obs,label", [
    (_o("open", 22), "corroborated"),
    (_o("open", 8080), "conflict"),                       # a port configuration does not open
    (_o("closed", 443), "not_observed"),                  # configuration stands
    (_o("filtered", 8080), "agrees_closed"),
    (_o("open", 80, address="10.0.0.5"), "conflict"),     # held, but not on the surface
    (_o("open", 80, address="192.0.2.1"), "unmatched"),
    (_o("open", 443, address="", host="lb-1.us-east-1.elb.amazonaws.com"), "corroborated"),
])
def test_each_observation_is_judged_against_configuration(obs, label):
    j = OI.judge([obs], SURFACE, net_index=NET, graph=GRAPH)
    assert j["rows"][0]["label"] == label


def test_a_closed_observation_never_turns_an_open_asset_into_a_pass():
    j = OI.judge([_o("closed", 22), _o("closed", 443)], SURFACE, net_index=NET, graph=GRAPH)
    assert j["per_asset"]["eni-web"]["verdict"] == "not_observed"


def test_a_conflict_outranks_a_corroboration_on_one_asset():
    j = OI.judge([_o("open", 22), _o("open", 8080)], SURFACE, net_index=NET, graph=GRAPH)
    assert j["per_asset"]["eni-web"]["verdict"] == "conflict"
    assert j["per_asset"]["eni-web"]["tools"] == ["nmap"]


# ── the hub ────────────────────────────────────────────────────────────────────────
def _svc():
    from engine.aws_graph import SecurityGraph
    from store import aws_state
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "x", secret_reader=lambda r: "x",
        state=aws_state.StateStore(reg._be), clock=lambda: 1000)
    g = SecurityGraph()
    g.add_node("internet", "InternetSource")
    g.add_node("eni-web", "NetworkInterface")
    g.add_edge("internet", "eni-web", "EXPOSED_TO", ports="tcp/22, tcp/443")
    svc.results.put("111111111111", {
        "account": "111111111111", "graph_full": g.to_dict(), "attack_paths": [],
        "results": [{"check_id": "EXPOSURE-02", "status": "PASS", "message": "ok"}],
        "coverage": {}, "net_index": NET})
    return svc


def test_the_hub_keeps_an_upload_once_and_judges_it():
    svc = _svc()
    a = svc.ingest_outside_in("111111111111", fmt="nmap_xml", content=NMAP)
    b = svc.ingest_outside_in("111111111111", fmt="nmap_xml", content=NMAP)
    assert a["doc_id"] == b["doc_id"] and a["tool"] == "nmap"
    v = svc.outside_in_view("111111111111")
    assert v["observations"] == 4
    assert v["counts"] == {"corroborated": 1, "not_observed": 1, "agrees_closed": 1,
                           "unmatched": 1}
    surf = svc.get_external_surface("111111111111")
    (web,) = surf["assets"]
    # 22 seen open (corroborated) outranks 443 seen closed (not observed)
    assert web["outside_in"]["verdict"] == "corroborated"
    assert web["outside_in"]["labels"]["not_observed"] == 1
    assert surf["outside_in"]["observations"] == 4


def test_a_csv_must_name_its_tool():
    svc = _svc()
    with pytest.raises(ValueError, match="name the tool"):
        svc.ingest_outside_in("111111111111", fmt="csv",
                              content="host,state\nweb.example.com,open\n")
    out = svc.ingest_outside_in("111111111111", fmt="csv", tool="censys-export",
                                content="address,port,protocol,state\n203.0.113.7,22,tcp,open\n")
    assert out["tool"] == "censys-export"


def test_an_upload_past_the_scopes_bound_is_refused(monkeypatch):
    from hub import cnapp_outside_in
    monkeypatch.setattr(cnapp_outside_in, "MAX_ROWS_PER_SCOPE", 3)
    svc = _svc()
    with pytest.raises(ValueError, match="bound"):
        svc.ingest_outside_in("111111111111", fmt="nmap_xml", content=NMAP)
    assert svc.outside_in_view("111111111111")["observations"] == 0


def test_a_tool_name_is_refused_rather_than_cut():
    svc = _svc()
    with pytest.raises(ValueError, match="longer than 64"):
        svc.ingest_outside_in("111111111111", fmt="nmap_xml", content=NMAP, tool="x" * 65)
