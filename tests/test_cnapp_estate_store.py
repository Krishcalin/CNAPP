"""hub/cnapp_estate — graph rows, the materialised estate, and its job (schema v30).

What these pin:
  * a scope's graph survives the row round trip exactly, is rewritten only when it
    changed (its version moves then, and only then), and can be removed;
  * the estate cache stores and returns a payload under its fingerprint;
  * the estate job COALESCES: requests while queued are one job; a request while it runs
    makes it run once more, rather than being lost; a dead worker's lease is reaped;
  * the in-memory twin behaves exactly as the backend store does;
  * on a real Postgres, concurrent claimers take each estate job exactly once.
"""
import os
import secrets
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _synthetic_estate as SE                                           # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402
from hub import cnapp_estate as ES                                       # noqa: E402
from hub.cnapp_registry import AccountRegistry                           # noqa: E402

PG_URL = os.environ.get("CNAPP_TEST_POSTGRES_URL")
pg_only = pytest.mark.skipif(not PG_URL, reason="set CNAPP_TEST_POSTGRES_URL for Postgres")
BACKENDS = ["sqlite", pytest.param("postgres", marks=pg_only)]


@pytest.fixture
def backend(request):
    reg = AccountRegistry.open(":memory:" if request.param == "sqlite" else PG_URL)
    tag = secrets.token_hex(4)
    yield reg._be, tag
    if request.param == "postgres":
        be = reg._be
        for t in ("graph_nodes", "graph_edges", "graph_scopes"):
            be.execute(f"DELETE FROM {t} WHERE scope_uid LIKE ?", (f"t{tag}%",))
        for t in ("estate_results", "estate_jobs"):
            be.execute(f"DELETE FROM {t} WHERE workspace_id LIKE ?", (f"t{tag}%",))
    reg.close()


def _norm(gd):
    """A graph dict compared as sets: rows come back ordered by id, to_dict in insertion
    order, and neither order is part of the graph."""
    g = SecurityGraph.from_dict(gd)
    nodes = sorted((n["id"], n["kind"], sorted(n["props"].items())) for n in g.nodes())
    edges = sorted((e["src"], e["dst"], e["kind"], sorted(e["props"].items()))
                   for e in g.edges())
    return nodes, edges


def _graph(seed=3):
    return SE.generate(seed, accounts=3, planted=8, decoys=8).graph.to_dict()


# ── graph rows ───────────────────────────────────────────────────────────────
@pytest.mark.parametrize("backend", BACKENDS, indirect=True)
def test_a_graph_survives_the_row_round_trip_exactly(backend):
    be, tag = backend
    rows, key, gd = ES.GraphRows(be), f"t{tag}-acct", _graph()
    assert rows.replace(key, gd, now=100) == 1
    (back,) = rows.graphs([key]).values()
    assert _norm(back) == _norm(gd)
    assert back["nodes"] and back["edges"]


@pytest.mark.parametrize("backend", BACKENDS, indirect=True)
def test_the_version_moves_only_when_the_graph_changes(backend):
    be, tag = backend
    rows, key = ES.GraphRows(be), f"t{tag}-acct"
    assert rows.replace(key, _graph(1), now=100) == 1
    assert rows.replace(key, _graph(1), now=200) == 1, "an unchanged graph keeps its version"
    assert rows.replace(key, _graph(2), now=300) == 2
    assert rows.versions([key]) == {key: 2}
    assert _norm(rows.graphs([key])[key]) == _norm(_graph(2)), "the old rows are gone"


@pytest.mark.parametrize("backend", BACKENDS, indirect=True)
def test_a_removed_graph_is_absent_not_empty(backend):
    be, tag = backend
    rows, key = ES.GraphRows(be), f"t{tag}-acct"
    rows.replace(key, _graph(), now=100)
    rows.remove(key)
    assert rows.versions([key]) == {} and rows.graphs([key]) == {}


@pytest.mark.parametrize("backend", BACKENDS, indirect=True)
def test_many_scopes_are_read_in_chunks(backend):
    be, tag = backend
    rows = ES.GraphRows(be)
    keys = [f"t{tag}-{i:04d}" for i in range(ES.CHUNK + 7)]
    tiny = {"nodes": [{"id": "n", "kind": "IAMRole"}], "edges": []}
    for k in keys:
        rows.replace(k, tiny, now=1)
    assert set(rows.versions(keys)) == set(keys)
    assert set(rows.graphs(keys)) == set(keys)


def test_graph_props_keep_their_types_and_reserved_names_stay_reserved():
    be, tag = AccountRegistry.open(":memory:")._be, "x"
    rows = ES.GraphRows(be)
    gd = {"nodes": [{"id": "a", "kind": "IAMRole", "crown_jewel": True, "n": 3,
                     "tags": ["x", "y"], "meta": {"k": None}}],
          "edges": [{"source": "a", "target": "b", "kind": "CAN_ASSUME",
                     "conditioned": False, "roles": ["Owner"]}]}
    rows.replace("s", gd, now=1)
    back = rows.graphs(["s"])["s"]
    (node,) = [n for n in back["nodes"] if n["id"] == "a"]
    assert node["crown_jewel"] is True and node["n"] == 3 and node["tags"] == ["x", "y"]
    (edge,) = back["edges"]
    assert edge["conditioned"] is False and edge["roles"] == ["Owner"]


# ── the estate cache and its job: the backend store and its in-memory twin ────
STORES = ["sqlite", "memory"]


@pytest.fixture
def store(request):
    if request.param == "memory":
        return ES.InMemoryEstateStore()
    return ES.EstateStore(AccountRegistry.open(":memory:")._be)


@pytest.mark.parametrize("store", STORES, indirect=True)
def test_the_estate_is_stored_under_its_fingerprint(store):
    assert store.get("ws-a") is None
    store.put("ws-a", "fp-1", 100, {"aws": {"paths": [1, 2]}})
    assert store.get("ws-a") == {"fingerprint": "fp-1", "computed_at": 100,
                                 "payload": {"aws": {"paths": [1, 2]}}}
    store.put("ws-a", "fp-2", 200, {"aws": {"paths": []}})
    assert store.get("ws-a")["fingerprint"] == "fp-2"


@pytest.mark.parametrize("store", STORES, indirect=True)
def test_a_requested_estate_is_claimed_once_and_finished(store):
    store.request("ws-a", 10)
    assert store.claim(11) == "ws-a"
    assert store.claim(12) is None, "a running job is not claimed twice"
    assert store.heartbeat("ws-a", 13) is True
    assert store.finish("ws-a", 14) == "done"
    assert store.heartbeat("ws-a", 15) is False
    assert store.claim(16) is None


@pytest.mark.parametrize("store", STORES, indirect=True)
def test_requests_while_queued_are_one_job(store):
    for t in range(5):
        store.request("ws-a", t)
    assert store.claim(10) == "ws-a" and store.claim(11) is None


@pytest.mark.parametrize("store", STORES, indirect=True)
def test_a_request_while_it_runs_makes_it_run_once_more(store):
    """The scan that lands mid-computation is not in this run's inputs, so the estate it
    changed must be computed again — once, however many scans landed."""
    store.request("ws-a", 1)
    assert store.claim(2) == "ws-a"
    store.request("ws-a", 3)
    store.request("ws-a", 4)
    assert store.finish("ws-a", 5) == "queued"
    assert store.claim(6) == "ws-a"
    assert store.finish("ws-a", 7) == "done"
    assert store.claim(8) is None


@pytest.mark.parametrize("store", STORES, indirect=True)
def test_a_failed_estate_is_recorded_and_requested_again_by_the_next_scan(store):
    store.request("ws-a", 1)
    store.claim(2)
    assert store.finish("ws-a", 3, error="MemoryError: boom") == "error"
    assert store.job("ws-a")["error"] == "MemoryError: boom"
    store.request("ws-a", 4)
    assert store.claim(5) == "ws-a" and store.job("ws-a")["error"] is None


@pytest.mark.parametrize("store", STORES, indirect=True)
def test_a_dead_workers_lease_is_reaped(store):
    store.request("ws-a", 1)
    store.request("ws-b", 1)
    store.claim(100)                       # ws-a, heartbeat at 100
    store.claim(900)                       # ws-b, heartbeat at 900
    assert store.reap(1000, lease=600) == ["ws-a"]
    assert store.job("ws-a")["status"] == "error"
    assert "lease" in store.job("ws-a")["error"]
    assert store.job("ws-b")["status"] == "running"


@pytest.mark.parametrize("store", STORES, indirect=True)
def test_workspaces_are_claimed_each_once_in_key_order(store):
    for ws in ("ws-c", "ws-a", "ws-b"):
        store.request(ws, 1)
    claimed = []
    while (k := store.claim(2)) is not None:
        claimed.append(k)
    assert claimed == ["ws-a", "ws-b", "ws-c"]


def test_an_unreadable_estate_row_is_no_estate():
    be = AccountRegistry.open(":memory:")._be
    be.execute("INSERT INTO estate_results(workspace_id, fingerprint, computed_at, "
               "payload_json) VALUES('ws-a','fp',1,'not json')")
    assert ES.EstateStore(be).get("ws-a") is None


# ── fingerprints and digests ─────────────────────────────────────────────────
def test_the_fingerprint_follows_every_input_and_nothing_else():
    a = ES.fingerprint({"acct-1": 1, "k8s.cluster.x": 3})
    assert a == ES.fingerprint({"k8s.cluster.x": 3, "acct-1": 1}), "order is not an input"
    assert a != ES.fingerprint({"acct-1": 2, "k8s.cluster.x": 3}), "a rescan is"
    assert a != ES.fingerprint({"acct-1": 1}), "a scope leaving is"
    assert a != ES.fingerprint({"acct-1": 1, "k8s.cluster.x": 3, "new": 1}), "and joining"


def test_the_digest_ignores_key_order():
    assert ES.graph_digest({"nodes": [], "edges": [], "x": 1}) == \
        ES.graph_digest({"x": 1, "edges": [], "nodes": []})
    assert ES.graph_digest({"nodes": [{"id": "a"}]}) != ES.graph_digest({"nodes": []})


# ── a real Postgres ──────────────────────────────────────────────────────────
@pg_only
def test_concurrent_claimers_on_a_real_postgres_take_each_estate_once():
    """FOR UPDATE SKIP LOCKED on estate_jobs, one pool per claimer as one per worker
    process. Writes only rows under its own prefix and deletes them afterwards; a queued
    estate job of the local stack's own (none exist unless its worker is v30) would be
    claimed and is finished again here."""
    import collections
    import threading
    tag = secrets.token_hex(4)
    setup = AccountRegistry.open(PG_URL)
    keys = [f"t{tag}-{i:03d}" for i in range(30)]
    try:
        store = ES.EstateStore(setup._be)
        for k in keys:
            store.request(k, 1)
        claims, lock = collections.Counter(), threading.Lock()

        def worker(n):
            reg = AccountRegistry.open(PG_URL)
            try:
                s = ES.EstateStore(reg._be)
                while (k := s.claim(100 + n)) is not None:
                    with lock:
                        claims[k] += 1
                    s.finish(k, 200 + n)
            finally:
                reg.close()
        threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        mine = {k: c for k, c in claims.items() if k.startswith(f"t{tag}")}
        assert mine == {k: 1 for k in keys}
    finally:
        setup._be.execute("DELETE FROM estate_jobs WHERE workspace_id LIKE ?", (f"t{tag}%",))
        setup.close()
