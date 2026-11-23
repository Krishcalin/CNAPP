"""F15 of docs/MULTICLOUD_ROADMAP.md — the DNS egress replay (tests/_egress_replay.py)
over what MonitorCloud runs without a cloud: both golden AWS scans, every parameterless GET
route of a freshly built hub, and a scheduler tick. Each must resolve no name and open no
connection beyond loopback.

The first test is the replay seen to work: a lookup, an HTTP request and a raw connect
are each caught and refused, and the real functions are back afterwards.
"""
import os
import socket
import sys
import urllib.error
import urllib.request

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from _egress_replay import egress_replay                                 # noqa: E402
from _golden_estate import ESTATES                                       # noqa: E402
from hub import cnapp_api                                                # noqa: E402


def test_the_replay_catches_a_lookup_a_request_and_a_connect():
    real = socket.getaddrinfo
    with egress_replay() as seen:
        with pytest.raises(OSError):
            socket.getaddrinfo("telemetry.example.invalid", 443)
        with pytest.raises(urllib.error.URLError):
            urllib.request.urlopen("http://beacon.example.invalid/ping", timeout=1)
        with pytest.raises(OSError):
            socket.create_connection(("203.0.113.9", 443), timeout=1)
    hosts = {h for _how, h in seen}
    assert {"telemetry.example.invalid", "beacon.example.invalid", "203.0.113.9"} <= hosts
    assert socket.getaddrinfo is real, "the replay did not restore the resolver"


def test_an_allowed_host_is_recorded_but_let_through():
    with egress_replay(allow={"allowed.example.invalid"}) as seen:
        with pytest.raises(socket.gaierror):          # let through, and it does not exist
            socket.getaddrinfo("allowed.example.invalid", 443)
    assert seen == [("getaddrinfo", "allowed.example.invalid")]


@pytest.mark.parametrize("estate", sorted(ESTATES))
def test_a_golden_aws_scan_resolves_nothing(estate):
    from test_aws_golden_parity import golden_outputs
    with egress_replay() as seen:
        out = golden_outputs(estate)
    assert out["report.json"] and seen == []


@pytest.mark.skipif(not cnapp_api._HAVE_FASTAPI, reason="fastapi not installed")
def test_the_hub_resolves_nothing(tmp_path, monkeypatch):
    """Built, served and ticked inside the replay, so a start-up fetch is caught too."""
    from fastapi.testclient import TestClient
    from hub import cnapp_server, cnapp_worker
    from hub.cnapp_api import Principal
    monkeypatch.setenv("CNAPP_DB_URL", "sqlite:///%s" % (tmp_path / "ow.db"))
    with egress_replay() as seen:
        svc = cnapp_server.build_service()
        boss = Principal(subject="replay@local", is_superadmin=True)
        client = TestClient(cnapp_api.create_app(svc, current_principal=lambda: boss),
                            raise_server_exceptions=False)
        routes = sorted({r.path for r in client.app.routes
                         if "GET" in (getattr(r, "methods", None) or ()) and "{" not in r.path})
        codes = {path: client.get(path).status_code for path in routes}
        cnapp_worker.scheduler_tick(svc)
    assert len(routes) >= 40, "the route sweep found almost nothing to call"
    assert sum(c == 200 for c in codes.values()) >= 30, "most routes did not even run"
    assert seen == [], f"the hub reached out: {sorted(set(seen))}"
