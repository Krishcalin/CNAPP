"""Test a fix on every cloud (engine/cnapp_whatif_scopes, POST /scopes/{uid}/paths/whatif).

What must hold:

* on each cloud's golden graph, the rebuilt search reproduces the paths the scan stored,
  exactly: a what-if that reran a different search would compare against the wrong list;
* removing a hop of a stored path severs that path, and the answer says whether its target
  can still be reached;
* a cloud with no search is refused, never answered "nothing severed";
* a Kubernetes path starts at a pod holding a token, and the reachability walk starts there.
"""
import json
import os
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

from engine import cnapp_whatif, cnapp_whatif_scopes as W                 # noqa: E402

CLOUDS = ("azure", "gcp", "kubernetes", "oracle")


def _golden(cloud):
    with open(os.path.join(HERE, "golden", "clouds", f"{cloud}.serialized.json"), encoding="utf-8") as fh:
        d = json.load(fh)
    found = {}

    def walk(o):
        if isinstance(o, dict):
            if "graph" not in found and isinstance(o.get("edges"), list) and \
                    isinstance(o.get("nodes"), list) and o["nodes"] and isinstance(o["nodes"][0], dict):
                found["graph"] = o
            if "paths" not in found and isinstance(o.get("attack_paths"), list):
                found["paths"] = o["attack_paths"]
            for v in o.values():
                walk(v)
        elif isinstance(o, list):
            for v in o:
                walk(v)
    walk(d)
    return found["graph"], found.get("paths") or []


@pytest.mark.parametrize("cloud", CLOUDS)
def test_the_rebuilt_search_reproduces_the_stored_paths(cloud):
    graph, paths = _golden(cloud)
    got = W.evaluate(cloud, graph)
    assert [p["nodes"] for p in got] == [p["nodes"] for p in paths]


@pytest.mark.parametrize("cloud", ("azure", "gcp", "oracle"))
def test_removing_a_hop_severs_its_path_and_says_where_it_stands(cloud):
    graph, paths = _golden(cloud)
    src, dst, kind = paths[0]["edges"][0][:3]
    r = W.simulate(cloud, graph, paths, [{"op": "remove_edge", "source": src, "target": dst, "kind": kind}])
    assert r["baseline"]["matches_stored"] is True
    assert paths[0]["nodes"] in [p["nodes"] for p in r["severed"]]
    t = next(x for x in r["terminals"] if x["terminal"] == paths[0]["terminal"])
    assert t["reachable_before"] is True
    assert r["verdict"].startswith("This change severs ")


def test_a_change_the_graph_cannot_take_is_refused():
    graph, paths = _golden("oracle")
    with pytest.raises(cnapp_whatif.ChangeError):
        W.simulate("oracle", graph, paths, [{"op": "remove_edge", "source": "nope", "target": "nada",
                                             "kind": "HAS_ROLE"}])
    with pytest.raises(cnapp_whatif.ChangeError):
        W.simulate("oracle", None, paths, [{"op": "remove_node", "node": "x"}])
    assert not W.supported("alibaba")


def test_a_kubernetes_path_starts_at_a_pod_holding_a_token():
    pod, sa = "k8s:c1:app:Pod:web", "k8s:c1:app:ServiceAccount:ci"
    admin = "ow:k8s:cluster-admin:c1"
    graph = {"directed": True, "multigraph": False, "graph": {},
             "nodes": [{"id": pod, "kind": "KubePod"}, {"id": sa, "kind": "KubeServiceAccount"},
                       {"id": admin, "kind": "KubeAdminCapability"}],
             "edges": [{"source": pod, "target": sa, "kind": "HAS_ROLE", "conditioned": False, "api_token": True},
                       {"source": sa, "target": admin, "kind": "CAN_PRIVESC_TO", "conditioned": False}]}
    paths = W.evaluate("kubernetes", graph)
    assert [p["nodes"] for p in paths] == [[pod, sa, admin]]
    assert W.entries("kubernetes", graph) == [pod]
    r = W.simulate("kubernetes", graph, paths, [{"op": "remove_edge", "source": sa, "target": admin,
                                                 "kind": "CAN_PRIVESC_TO"}])
    assert r["severed"] and r["terminals"][0]["reachable_after"] is False
    assert "can no longer be reached from any of its starting points at all" in r["verdict"]


def test_the_service_routes_a_scope_to_its_own_search_and_refuses_an_unknown_cloud():
    from hub.cnapp_service import PlatformService
    graph, paths = _golden("oracle")

    class R:
        def get_latest(self, _):
            return {"attack_paths": paths, "graph_full": graph}
    svc = PlatformService.__new__(PlatformService)
    svc.results = R()
    svc.scope_fields = lambda uid: {"scope_uid": uid}
    svc._scope_provider = lambda uid: uid.split(".", 1)[0]
    src, dst, kind = paths[0]["edges"][0][:3]
    out = svc.scope_path_whatif("oracle.tenancy.x", [{"op": "remove_edge", "source": src, "target": dst,
                                                      "kind": kind}])
    assert out["provider"] == "oracle" and out["scanned"] is True and out["severed"]
    with pytest.raises(cnapp_whatif.ChangeError, match="no path search"):
        svc.scope_path_whatif("alibaba.account.x", [{"op": "remove_node", "node": src}])
