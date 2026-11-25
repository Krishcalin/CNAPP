"""Trusted ranges (attack surface feature 8, second part).

Held here:

* a range is refused when it is not a range, holds no public address, or is wider than
  EXPOSURE-04's "wide" limit (/16 for IPv4, /32 for IPv6), the whole internet included;
* a security group range is labelled only when it lies wholly inside a trusted range,
  by the narrowest one that holds it; every row is kept and nothing else changes;
* a range belongs to one workspace: another workspace neither lists nor deletes it;
* the routes: an auditor reads, an admin adds and removes, a refused range is a 400, and
  the account's external surface carries the labels of its own workspace only.
"""
from __future__ import annotations

import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from hub import cnapp_api  # noqa: E402
from hub import cnapp_trusted_ranges as TR  # noqa: E402
from hub.cnapp_api import Principal  # noqa: E402
from hub.cnapp_registry import AccountRegistry  # noqa: E402
from hub.cnapp_service import InMemoryResultStore, PlatformService  # noqa: E402
from hub.cnapp_workspace import WorkspaceStore  # noqa: E402

A, B = "111111111111", "222222222222"

LE = {"read": True, "items_total": 2, "items_truncated": False, "interfaces_judged": 3,
      "wide": 1, "nacl": "not evaluated for a range",
      "items": [
          {"id": "eni-1", "resource": "i-1", "region": "us-east-1", "sg_ids": ["sg-1"],
           "ranges": [{"cidr": "81.2.69.0/24", "width": "narrow", "ports": "tcp/22",
                       "family": "ipv4"},
                      {"cidr": "82.0.0.0/8", "width": "wide", "ports": "tcp/443",
                       "family": "ipv4"}]},
          {"id": "eni-2", "resource": "i-2", "region": "eu-west-1", "sg_ids": ["sg-2"],
           "ranges": [{"cidr": "2a01:4f8:1::/48", "width": "narrow", "ports": "tcp/22",
                       "family": "ipv6"}]}]}


# ── what is refused ────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("cidr, says", [
    ("not-a-range", "is not an IP address range"),
    ("", "is not an IP address range"),
    ("10.0.0.0/8", "holds no public address"),
    ("192.168.1.0/24", "holds no public address"),
    ("198.51.100.0/24", "holds no public address"),     # a documentation range
    ("0.0.0.0/0", "wider than /16"),
    ("52.0.0.0/8", "wider than /16"),
    ("::/0", "wider than /32"),
    ("2600::/16", "wider than /32"),
])
def test_a_range_that_could_hide_exposure_is_refused(cidr, says):
    with pytest.raises(ValueError, match=says):
        TR.parse_range(cidr)


def test_an_accepted_range_is_kept_in_canonical_form():
    assert TR.parse_range(" 81.2.69.7/24 ") == ("81.2.69.0/24", "ipv4")
    assert TR.parse_range("52.10.0.0/16") == ("52.10.0.0/16", "ipv4")
    assert TR.parse_range("2600:1f18::/32") == ("2600:1f18::/32", "ipv6")


# ── the labels ─────────────────────────────────────────────────────────────────────
def test_only_a_range_wholly_inside_a_trusted_range_is_labelled():
    out = TR.annotate(LE, [{"cidr": "81.2.0.0/16", "label": "Head office"},
                           {"cidr": "82.10.20.0/24", "label": "VPN"}])
    r = out["items"][0]["ranges"]
    assert r[0]["trusted"] == {"cidr": "81.2.0.0/16", "label": "Head office"}
    # 82.0.0.0/8 only overlaps 82.10.20.0/24: most of it is vouched for by nobody
    assert "trusted" not in r[1]
    assert "trusted" not in out["items"][1]["ranges"][0]
    assert out["trusted"] == 1 and out["trusted_ranges"] == 2


def test_the_narrowest_trusted_range_names_the_row_and_families_never_mix():
    out = TR.annotate(LE, [{"cidr": "81.2.0.0/16", "label": "Region"},
                           {"cidr": "81.2.69.0/24", "label": "Office"},
                           {"cidr": "2a01:4f8::/32", "label": "v6 office"}])
    assert out["items"][0]["ranges"][0]["trusted"]["label"] == "Office"
    assert out["items"][1]["ranges"][0]["trusted"]["label"] == "v6 office"
    assert out["trusted"] == 2


def test_labelling_keeps_every_row_and_leaves_the_stored_block_untouched():
    before = repr(LE)
    out = TR.annotate(LE, [{"cidr": "81.2.69.0/24", "label": "Office"}])
    assert repr(LE) == before
    assert [i["id"] for i in out["items"]] == ["eni-1", "eni-2"]
    assert [len(i["ranges"]) for i in out["items"]] == [2, 1]
    assert (out["wide"], out["items_total"], out["nacl"]) == (1, 2, LE["nacl"])
    assert TR.annotate(LE, [])["trusted"] == 0


# ── the store and the hub ──────────────────────────────────────────────────────────
class Hub:
    def __init__(self):
        reg = AccountRegistry.open(":memory:")
        self.ws = WorkspaceStore(reg._be)
        self.results = InMemoryResultStore()
        self.svc = PlatformService(registry=reg, results=self.results, hub_role_arn="a",
                                   cfn_template_url="b", workspaces=self.ws,
                                   secret_writer=lambda a, v: "ssm://x",
                                   secret_reader=lambda r: "",
                                   clock=lambda: 1_700_000_000)
        self.ws.create_workspace("ws-a", name="Acme", now_epoch=1)
        self.ws.create_workspace("ws-b", name="Beta", now_epoch=1)
        for acct, w in ((A, "ws-a"), (B, "ws-b")):
            reg.upsert_account(acct, now_epoch=1)
            reg.set_onboarding_status(acct, "active", 1)
            reg.bind_account(acct, w, now_epoch=1)
            self.results.put(acct, {"account": acct, "results": [], "attack_paths": [],
                                    "graph_full": {"nodes": [], "edges": []},
                                    "limited_exposure": LE})


@pytest.fixture()
def hub():
    return Hub()


def test_a_range_belongs_to_one_workspace(hub):
    r = hub.svc.add_trusted_range(workspace_id="ws-a", cidr="81.2.69.0/24",
                                  label="Head office", created_by="admin@a")
    assert r["range_id"].startswith("tr-") and r["created_at"] == 1_700_000_000
    assert [x["cidr"] for x in hub.svc.list_trusted_ranges(workspace_id="ws-a")] == [
        "81.2.69.0/24"]
    assert hub.svc.list_trusted_ranges(workspace_id="ws-b") == []
    assert hub.svc.delete_trusted_range(r["range_id"], workspace_id="ws-b") is False
    assert hub.svc.delete_trusted_range(r["range_id"], workspace_id="ws-a") is True
    assert hub.svc.list_trusted_ranges(workspace_id="ws-a") == []
    assert hub.svc.delete_trusted_range("not-an-id", workspace_id="ws-a") is False


def test_a_duplicate_an_empty_label_and_the_cap_are_refused(hub, monkeypatch):
    add = lambda cidr, label="x": hub.svc.add_trusted_range(   # noqa: E731
        workspace_id="ws-a", cidr=cidr, label=label, created_by="a")
    add("81.2.69.0/24")
    with pytest.raises(ValueError, match="already a trusted range"):
        add("81.2.69.9/24")
    with pytest.raises(ValueError, match="needs a label"):
        add("82.10.20.0/24", label="  ")
    monkeypatch.setattr(TR, "MAX_RANGES", 1)
    with pytest.raises(ValueError, match="the most it may hold"):
        add("82.10.20.0/24")
    # the same range may be trusted by another workspace
    assert hub.svc.add_trusted_range(workspace_id="ws-b", cidr="81.2.69.0/24",
                                     label="theirs", created_by="b")["cidr"]


# ── the routes ─────────────────────────────────────────────────────────────────────
def _client(svc, ws, role):
    TestClient = pytest.importorskip("fastapi.testclient").TestClient
    p = Principal(subject="u@" + ws, memberships={ws: role})
    c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: p))
    c.headers.update({"X-Workspace-Id": ws})
    return c


def test_the_routes(hub):
    admin = _client(hub.svc, "ws-a", "admin")
    r = admin.post("/trusted-ranges", json={"cidr": "81.2.69.0/24", "label": "Office"})
    assert r.status_code == 201, r.text
    rid = r.json()["range_id"]
    auditor = _client(hub.svc, "ws-a", "auditor")
    assert [x["range_id"] for x in auditor.get("/trusted-ranges").json()] == [rid]
    assert auditor.post("/trusted-ranges", json={"cidr": "82.10.20.0/24",
                                                 "label": "x"}).status_code == 403
    assert auditor.delete(f"/trusted-ranges/{rid}").status_code == 403
    bad = admin.post("/trusted-ranges", json={"cidr": "0.0.0.0/0", "label": "all"})
    assert bad.status_code == 400 and "wider than /16" in bad.json()["detail"]
    other = _client(hub.svc, "ws-b", "admin")
    assert other.get("/trusted-ranges").json() == []
    assert other.delete(f"/trusted-ranges/{rid}").status_code == 404
    assert admin.delete(f"/trusted-ranges/{rid}").status_code == 204
    assert admin.get("/trusted-ranges").json() == []


def test_the_surface_carries_its_own_workspaces_labels_only(hub):
    hub.svc.add_trusted_range(workspace_id="ws-a", cidr="81.2.69.0/24",
                              label="Office", created_by="a")
    a = _client(hub.svc, "ws-a", "auditor").get(f"/accounts/{A}/external-surface").json()
    assert a["limited_exposure"]["trusted"] == 1
    assert a["limited_exposure"]["items"][0]["ranges"][0]["trusted"]["label"] == "Office"
    b = _client(hub.svc, "ws-b", "auditor").get(f"/accounts/{B}/external-surface").json()
    assert b["limited_exposure"]["trusted"] == 0
    assert "trusted" not in b["limited_exposure"]["items"][0]["ranges"][0]
    # a caller that asks for no workspace's labels gets the stored block as it is
    assert "trusted" not in hub.svc.get_external_surface(A)["limited_exposure"]
