"""Each scope's internet-facing assets across scans (attack surface feature 4).

Held here:

* a scope's first tracked scan is a baseline: no "newly" events, and its assets are not
  shown as new;
* a later scan records ``newly_internet_facing`` and ``newly_opened_sensitive_port``;
* an asset gone from a COMPLETE surface is ``no_longer_exposed`` (verified closed); gone
  from an INCOMPLETE one it is only ``not_seen``, never called closed (rule 2), and its
  return is not news;
* the surface carries each asset's first-seen date and what changed recently;
* the drift digest carries the changes, and they make it material;
* the worker path (``record_surface_history``) reads the stored scan.
"""
from __future__ import annotations

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from hub import cnapp_connectors as cc                                    # noqa: E402
from hub.cnapp_registry import AccountRegistry                            # noqa: E402
from hub.cnapp_surface_history import SurfaceHistory                      # noqa: E402

S = "111111111111"


def _asset(aid, *sens, ports="tcp/443"):
    return {"id": aid, "kind": "NetworkInterface", "label": aid,
            "exposure": {"ports": ports, "sensitive_services": list(sens)}}


def _surface(*assets, complete=True):
    return {"assets": list(assets), "coverage": {"complete": complete}}


def _store():
    return SurfaceHistory(AccountRegistry.open(":memory:")._be)


def test_the_first_scan_is_a_baseline():
    h = _store()
    out = h.update(S, scan_id="s1", at=100, surface=_surface(_asset("eni-a")))
    assert out["baseline"] is True and not any(out[k] for k in out["counts"])
    assert h.rows(S)["eni-a"]["baseline"] == 1


def test_a_later_scan_records_what_is_new_and_what_opened():
    h = _store()
    h.update(S, scan_id="s1", at=100, surface=_surface(_asset("eni-a")))
    out = h.update(S, scan_id="s2", at=200, surface=_surface(
        _asset("eni-a", "SSH"), _asset("eni-b")))
    assert [e["asset_id"] for e in out["newly_internet_facing"]] == ["eni-b"]
    assert out["newly_opened_sensitive_port"] == [
        {"asset_id": "eni-a", "label": "eni-a", "kind": "NetworkInterface", "detail": "SSH"}]
    rows = h.rows(S)
    assert rows["eni-b"]["first_seen"] == 200 and rows["eni-b"]["baseline"] == 0
    assert rows["eni-a"]["first_seen"] == 100


def test_gone_from_a_complete_surface_is_a_verified_close():
    h = _store()
    h.update(S, scan_id="s1", at=100, surface=_surface(_asset("eni-a")))
    out = h.update(S, scan_id="s2", at=200, surface=_surface())
    assert [e["asset_id"] for e in out["no_longer_exposed"]] == ["eni-a"]
    assert h.rows(S)["eni-a"]["state"] == "closed"


def test_gone_from_an_incomplete_surface_is_only_not_seen_and_its_return_is_not_news():
    h = _store()
    h.update(S, scan_id="s1", at=100, surface=_surface(_asset("eni-a")))
    out = h.update(S, scan_id="s2", at=200, surface=_surface(complete=False))
    assert out["no_longer_exposed"] == [] and [e["asset_id"] for e in out["not_seen"]] == ["eni-a"]
    assert h.rows(S)["eni-a"]["state"] == "not_seen"
    back = h.update(S, scan_id="s3", at=300, surface=_surface(_asset("eni-a")))
    assert back["newly_internet_facing"] == []
    assert h.rows(S)["eni-a"]["state"] == "open" and h.rows(S)["eni-a"]["first_seen"] == 100


def test_reopening_after_a_verified_close_is_news():
    h = _store()
    h.update(S, scan_id="s1", at=100, surface=_surface(_asset("eni-a")))
    h.update(S, scan_id="s2", at=200, surface=_surface())
    out = h.update(S, scan_id="s3", at=300, surface=_surface(_asset("eni-a")))
    assert out["newly_internet_facing"][0]["detail"] == "open again after a verified close"


def test_the_events_of_a_scan_read_back():
    h = _store()
    h.update(S, scan_id="s1", at=100, surface=_surface(_asset("eni-a")))
    h.update(S, scan_id="s2", at=200, surface=_surface(_asset("eni-a"), _asset("eni-b")))
    assert [e["asset_id"] for e in h.events(S, "s2")["newly_internet_facing"]] == ["eni-b"]
    assert not any(h.events(S, "s1").values())


def test_the_surface_carries_first_seen_and_recent_changes():
    h = _store()
    h.update(S, scan_id="s1", at=100, surface=_surface(_asset("eni-a"), _asset("eni-b")))
    h.update(S, scan_id="s2", at=200, surface=_surface(_asset("eni-a")))
    surf = h.annotate(S, _surface(_asset("eni-a")), now=300)
    assert surf["assets"][0]["first_seen"] == 100 and surf["assets"][0]["baseline"] is True
    assert [c["asset_id"] for c in surf["history"]["recently_closed"]] == ["eni-b"]
    assert surf["history"]["tracked_since"] == 100


def test_the_digest_carries_the_changes_and_they_are_material():
    d = cc.build_drift_digest(
        account=S, scan_id="s2", scan_epoch=200, drift={}, trend=[], mttr={},
        catalog_by_check={}, onpath=set(), window_id="w",
        surface_changes={"newly_internet_facing": [{"asset_id": "eni-b", "label": "eni-b",
                                                    "kind": "NetworkInterface",
                                                    "detail": "first seen"}],
                         "newly_opened_sensitive_port": [], "no_longer_exposed": [],
                         "not_seen": []})
    assert d["material_change"] is True
    assert d["surface"]["counts"]["newly_internet_facing"] == 1
    assert "+1 internet-facing" in d["headline"]


def test_only_not_seen_is_listed_but_not_material():
    d = cc.build_drift_digest(
        account=S, scan_id="s2", scan_epoch=200, drift={}, trend=[], mttr={},
        catalog_by_check={}, onpath=set(), window_id="w",
        surface_changes={"not_seen": [{"asset_id": "eni-a", "label": "eni-a", "kind": "",
                                       "detail": "x"}]})
    assert d["material_change"] is False and d["surface"]["counts"]["not_seen"] == 1


def test_the_worker_path_reads_the_stored_scan():
    from engine.aws_graph import SecurityGraph
    from store import aws_state
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    reg = AccountRegistry.open(":memory:")
    svc = PlatformService(
        registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
        cfn_template_url="b", secret_writer=lambda a, v: "x", secret_reader=lambda r: "x",
        state=aws_state.StateStore(reg._be), clock=lambda: 500)

    def scan(*enis):
        g = SecurityGraph()
        g.add_node("internet", "InternetSource")
        for e in enis:
            g.add_node(e, "NetworkInterface")
            g.add_edge("internet", e, "EXPOSED_TO", ports="tcp/443")
        return {"account": S, "graph_full": g.to_dict(), "attack_paths": [],
                "results": [{"check_id": "EXPOSURE-02", "status": "PASS", "message": "ok"}],
                "coverage": {}}
    svc.results.put(S, scan("eni-a"))
    assert svc.record_surface_history(S, scan_id="s1")["baseline"] is True
    svc.results.put(S, scan("eni-a", "eni-b"))
    out = svc.record_surface_history(S, scan_id="s2")
    assert [e["asset_id"] for e in out["newly_internet_facing"]] == ["eni-b"]
    assert svc._surface_changes(S, "s2")["newly_internet_facing"][0]["asset_id"] == "eni-b"
    surf = svc.get_external_surface(S)
    assert {a["id"]: a["first_seen"] for a in surf["assets"]} == {"eni-a": 500, "eni-b": 500}
