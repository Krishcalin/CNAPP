"""cnapp_whatif and POST /accounts/{id}/paths/whatif: what a proposed fix would sever.

A choke point's "fix one node, sever N paths" is read off the paths the scan listed. This
applies the change to a copy of the stored graph and runs the scan's own path search again.
The tests pin the ways a simulation could mislead:

  * a change naming an edge or node the graph does not hold applied as a no-op
  * the stored graph modified by a simulation
  * a route the bounded search had hidden counted as "surviving", or not reported
  * a target called unreachable because no path was listed, with a route still open
  * a baseline that does not reproduce the stored paths passing silently
  * a simulation on another workspace's account
"""
import copy
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from engine import cnapp_whatif as wi  # noqa: E402

ACCT = "111111111111"
ENI_A, ENI_B = "eni-a", "eni-b"
INST_A = f"arn:aws:ec2:us-east-1:{ACCT}:instance/i-a"
INST_B = f"arn:aws:ec2:us-east-1:{ACCT}:instance/i-b"
PROF = f"arn:aws:iam::{ACCT}:instance-profile/app"
ROLE = f"arn:aws:iam::{ACCT}:role/app-role"
ADMIN = f"capability:admin:{ACCT}"
KINDS = {"EXPOSED_TO", "ATTACHED_TO", "HAS_INSTANCE_PROFILE", "HAS_ROLE", "CAN_PRIVESC_TO"}


def _graph():
    """Two exposed instances share one profile and role, which can escalate to admin."""
    nodes = [("internet", "InternetSource"), (ENI_A, "NetworkInterface"), (ENI_B, "NetworkInterface"),
             (INST_A, "EC2Instance"), (INST_B, "EC2Instance"), (PROF, "InstanceProfile"),
             (ROLE, "IAMRole"), (ADMIN, "AdminCapability")]
    edges = [("internet", ENI_A, "EXPOSED_TO", {"ports": "tcp/22"}),
             ("internet", ENI_B, "EXPOSED_TO", {"ports": "tcp/443"}),
             (ENI_A, INST_A, "ATTACHED_TO", {}), (ENI_B, INST_B, "ATTACHED_TO", {}),
             (INST_A, PROF, "HAS_INSTANCE_PROFILE", {}), (INST_B, PROF, "HAS_INSTANCE_PROFILE", {}),
             (PROF, ROLE, "HAS_ROLE", {}),
             (ROLE, ADMIN, "CAN_PRIVESC_TO", {"rules": ["IAMPE-19"], "conditioned": False})]
    return {"nodes": [{"id": i, "kind": k} for i, k in nodes],
            "edges": [{"source": s, "target": t, "kind": k, **p} for s, t, k, p in edges]}


def _all_paths(graph, cap=None):
    """Every simple path internet -> admin over the path kinds; `cap` keeps the first N,
    the way the real search bounds routes per pair."""
    out = {}
    for e in graph["edges"]:
        if e["kind"] in KINDS:
            out.setdefault(e["source"], []).append((e["target"], e["kind"]))
    found = []

    def walk(node, nodes, edges):
        if node == ADMIN:
            found.append({"entry": "internet", "terminal": ADMIN, "terminal_kind": "admin",
                          "nodes": list(nodes), "edges": list(edges), "score": 80, "severity": "CRITICAL"})
            return
        for nxt, kind in sorted(out.get(node, [])):
            if nxt not in nodes:
                walk(nxt, nodes + [nxt], edges + [[node, nxt, kind]])

    walk("internet", ["internet"], [])
    return found[:cap] if cap else found


def _sim(changes, graph=None, stored=None, cap=None):
    g = graph or _graph()
    return wi.simulate(g, _all_paths(g, cap) if stored is None else stored, changes,
                       evaluate=lambda gd: _all_paths(gd, cap), path_kinds=KINDS)


EDGE_A = {"op": "remove_edge", "source": "internet", "target": ENI_A, "kind": "EXPOSED_TO"}
ROLE_EDGE = {"op": "remove_edge", "source": ROLE, "target": ADMIN, "kind": "CAN_PRIVESC_TO"}


# ── what a change severs ────────────────────────────────────────────────────

def test_closing_one_entry_severs_its_path_and_leaves_the_other():
    r = _sim([EDGE_A])
    assert [p["nodes"][1] for p in r["severed"]] == [ENI_A]
    assert [p["nodes"][1] for p in r["surviving"]] == [ENI_B]
    assert r["surfaced"] == []
    assert r["verdict"] == ("This change severs 1 of 2 ranked paths. Every target it touches "
                            "can still be reached another way.")
    t = r["terminals"][0]
    assert (t["paths_before"], t["paths_after"], t["reachable_after"]) == (2, 1, True)


def test_removing_the_shared_hop_severs_every_path_and_cuts_the_target_off():
    r = _sim([ROLE_EDGE])
    assert len(r["severed"]) == 2 and r["surviving"] == []
    t = r["terminals"][0]
    assert t["reachable_before"] is True and t["reachable_after"] is False
    assert r["verdict"] == ("This change severs 2 of 2 ranked paths. 1 of 1 target can no longer "
                            "be reached from internet at all.")


def test_removing_a_node_removes_every_edge_that_touches_it():
    r = _sim([{"op": "remove_node", "node": PROF}])
    assert len(r["severed"]) == 2
    assert r["changes"][0]["description"] == f"remove {PROF} and every edge that touches it"


def test_a_change_off_every_path_severs_nothing_and_says_so():
    g = _graph()
    g["nodes"].append({"id": "sg/x", "kind": "SecurityGroup"})
    g["edges"].append({"source": ENI_A, "target": "sg/x", "kind": "IN_SG"})
    r = _sim([{"op": "remove_edge", "source": ENI_A, "target": "sg/x", "kind": "IN_SG"}], graph=g)
    assert r["severed"] == [] and r["verdict"] == "This change severs none of the 2 ranked paths."


# ── a bounded search can hide a route ───────────────────────────────────────

def test_a_route_the_bound_had_hidden_is_surfaced_not_called_surviving():
    # the search keeps one route; closing it shows the other, which was always there
    r = _sim([EDGE_A], cap=1)
    assert len(r["severed"]) == 1 and r["surviving"] == []
    assert [p["nodes"][1] for p in r["surfaced"]] == [ENI_B]
    assert r["terminals"][0]["reachable_after"] is True
    assert "1 route the scan's list did not show appears" in r["verdict"]
    assert "can no longer be reached" not in r["verdict"]


# ── refusing what cannot be applied ─────────────────────────────────────────

@pytest.mark.parametrize("changes,msg", [
    ([], "no change was given"),
    ([{"op": "remove_edge", "source": "internet", "target": "eni-zzz", "kind": "EXPOSED_TO"}], "holds no EXPOSED_TO edge"),
    ([{"op": "remove_edge", "source": "internet", "target": ENI_A, "kind": "CAN_ASSUME"}], "holds no CAN_ASSUME edge"),
    ([{"op": "remove_edge", "source": "internet"}], "needs source, target and kind"),
    ([{"op": "remove_node", "node": "nope"}], "holds no node nope"),
    ([{"op": "add_edge", "source": "a", "target": "b", "kind": "X"}], "unknown change"),
    ([EDGE_A] * 11, "at most 10 changes"),
])
def test_a_change_that_cannot_be_applied_is_refused(changes, msg):
    with pytest.raises(wi.ChangeError, match=msg):
        _sim(changes)


def test_no_stored_graph_is_refused_rather_than_answered_with_nothing_severed():
    with pytest.raises(wi.ChangeError, match="stored no graph"):
        wi.simulate(None, [], [EDGE_A], evaluate=lambda g: [], path_kinds=KINDS)


def test_the_stored_graph_is_not_modified():
    g = _graph()
    before = copy.deepcopy(g)
    _sim([ROLE_EDGE, {"op": "remove_node", "node": ENI_B}], graph=g)
    assert g == before


# ── its own footing ─────────────────────────────────────────────────────────

def test_a_baseline_that_does_not_reproduce_the_stored_paths_says_so():
    ok = _sim([EDGE_A])
    assert ok["baseline"] == {"stored_paths": 2, "recomputed_paths": 2, "matches_stored": True, "note": None}
    off = _sim([EDGE_A], stored=_all_paths(_graph())[:1])
    assert off["baseline"]["matches_stored"] is False and "did not reproduce" in off["baseline"]["note"]


def test_every_result_carries_the_caveat_that_nothing_was_changed():
    assert any("Nothing was changed" in c for c in _sim([EDGE_A])["caveats"])


def test_a_graph_with_no_path_has_nothing_to_sever():
    g = _graph()
    g["edges"] = [e for e in g["edges"] if e["kind"] != "CAN_PRIVESC_TO"] + [
        {"source": ROLE, "target": ADMIN, "kind": "OTHER"}]
    r = _sim([EDGE_A], graph=g)
    assert r["verdict"].startswith("The scan's graph has no ranked path")


# ── the route, on the scan's real engine ────────────────────────────────────

def _svc():
    from hub.cnapp_registry import AccountRegistry
    from hub.cnapp_service import InMemoryResultStore, PlatformService
    from hub.cnapp_workspace import WorkspaceStore
    reg = AccountRegistry.open(":memory:")
    return PlatformService(registry=reg, results=InMemoryResultStore(), hub_role_arn="a",
                           cfn_template_url="b", secret_writer=lambda a, v: "ssm://x",
                           secret_reader=lambda r: "x", workspaces=WorkspaceStore(reg._be))


def _golden():
    import json
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "golden", "exposed")
    return json.load(open(os.path.join(root, "hub.serialized.json"), encoding="utf-8"))


def test_the_scans_own_search_reproduces_the_stored_paths_of_the_golden_estate():
    """The baseline check on real output: the hub's evaluate over the golden graph gives
    exactly the paths that scan stored."""
    svc = _svc()
    p = _golden()
    assert p["attack_paths"], "the exposed golden estate has paths"
    svc.results.put(p["account"], p)
    hop = p["attack_paths"][0]["edges"][0]
    r = svc.path_whatif(p["account"], [{"op": "remove_edge", "source": hop[0], "target": hop[1], "kind": hop[2]}])
    assert r["baseline"]["matches_stored"] is True, r["baseline"]
    assert len(r["severed"]) >= 1


def test_the_route_simulates_refuses_and_stays_in_the_workspace():
    from hub import cnapp_api
    if not cnapp_api._HAVE_FASTAPI:
        pytest.skip("fastapi not installed")
    from fastapi.testclient import TestClient
    from hub.cnapp_api import Principal
    svc = _svc()
    p = _golden()
    acct = p["account"]
    root = TestClient(cnapp_api.create_app(svc, current_principal=lambda: Principal(subject="r", is_superadmin=True)))
    for ws in ("ws-a", "ws-b"):
        root.post("/workspaces", json={"workspace_id": ws, "name": ws})
    svc.registry.upsert_account(acct, now_epoch=1)
    svc.registry.set_onboarding_status(acct, "active", 1)
    svc.registry.bind_account(acct, "ws-a", 1)
    svc.results.put(acct, p)
    hop = p["attack_paths"][0]["edges"][-1]
    body = {"changes": [{"op": "remove_edge", "source": hop[0], "target": hop[1], "kind": hop[2]}]}
    hdr = {"X-Workspace-Id": "ws-a"}
    d = root.post(f"/accounts/{acct}/paths/whatif", json=body, headers=hdr)
    assert d.status_code == 200 and d.json()["severed"]
    # the stored scan is what it was
    assert svc.results.get_latest(acct)["graph_full"] == p["graph_full"]
    bad = {"changes": [{"op": "remove_node", "node": "no-such-node"}]}
    r = root.post(f"/accounts/{acct}/paths/whatif", json=bad, headers=hdr)
    assert r.status_code == 422 and "holds no node" in r.json()["detail"]
    svc.registry.upsert_account("222222222222", now_epoch=1)
    svc.registry.bind_account("222222222222", "ws-a", 1)
    assert root.post("/accounts/222222222222/paths/whatif", json=body, headers=hdr).status_code == 404
    auditor = Principal(subject="al", memberships={"ws-a": "auditor"})
    c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: auditor))
    assert c.post(f"/accounts/{acct}/paths/whatif", json=body, headers=hdr).status_code == 200
    stranger = Principal(subject="st", memberships={"ws-b": "admin"})
    c = TestClient(cnapp_api.create_app(svc, current_principal=lambda: stranger))
    assert c.post(f"/accounts/{acct}/paths/whatif", json=body, headers=hdr).status_code in (403, 404)
