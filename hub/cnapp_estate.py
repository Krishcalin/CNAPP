#!/usr/bin/env python3
"""cnapp_estate.py — graph rows and the materialised estate (the Platform slice of
docs/MULTICLOUD_ROADMAP.md; §4.8 "Storage, scale, concurrency").

THE PROBLEM. The estate views (``/org/attack-paths``, ``/org/cross-cloud/attack-paths``)
unioned every scope's stored graph ON EACH REQUEST, reading each one out of its whole scan
payload. That is a full parse and a full path search per page load, and the roadmap's
"what breaks first".

THREE PIECES:

  * **Graph rows** (``GraphRows``, schema v30 ``graph_scopes`` / ``graph_nodes`` /
    ``graph_edges``). A scope's graph is written as rows when its scan is stored, replaced
    whole, and only when it changed (``digest``); ``version`` moves exactly then. The
    estate is read from the rows, never from the payloads.
  * **The materialised estate** (``EstateStore``, ``estate_results``). One row per
    workspace: both estate views, and the FINGERPRINT of the inputs they were computed
    from (each scope's graph version). A request whose fingerprint still matches is served
    from it; one that does not is recomputed, so a cached estate is never served stale.
  * **The estate job** (``estate_jobs``). Storing a scan requests a recompute of its
    workspace, which the worker runs after the scan queues, so requests normally find a
    warm estate. One row per workspace coalesces: a scan landing mid-run bumps
    ``requested_seq`` past ``claimed_seq``, and the job runs once more, not once per scan.
    Claimed with ``FOR UPDATE SKIP LOCKED`` on Postgres and a compare-and-set on SQLite
    (single-worker mode), under a lease the reaper enforces, like the scan queues.

The in-memory twins (``InMemoryGraphRows``-style behaviour lives on
``cnapp_service.InMemoryResultStore``; ``InMemoryEstateStore`` here) keep a hub with no
backend, and every test that builds one, behaving the same.
"""
from __future__ import annotations

import hashlib
import json
import threading
from typing import Dict, Iterable, List, Mapping, Optional, Sequence

from store.aws_state import bound_key

#: Keys per ``IN (...)`` read, so a large estate does not build one enormous statement.
CHUNK = 500
#: How long an estate job's lease lasts without a heartbeat (as the scan queues').
LEASE_SECONDS = 600
#: The estate key of a hub that serves one tenant (no WorkspaceStore wired).
ALL = "*"
#: The longest node id stored in a key column, in UTF-8 bytes (review PG-4). graph_edges'
#: primary key holds two of them beside the scope and the kind, and a PostgreSQL index row
#: is limited to 2704 bytes. A longer id is stored bounded (``aws_state.bound_key``) with
#: the whole id in the row's props under ``FULL_ID`` / ``FULL_SRC`` / ``FULL_DST``, and is
#: read back whole, so an edge still names its nodes exactly.
GRAPH_ID_MAX_BYTES = 900
FULL_ID, FULL_SRC, FULL_DST = "__full_id", "__full_source", "__full_target"


def _key_and_props(props: dict, *ids) -> tuple:
    """Each of ``ids`` is (a full id, the props name that keeps it when it is too long to
    be a key). Returns the stored key of each, then the props as JSON."""
    keys = []
    for full, name in ids:
        key = bound_key(full, GRAPH_ID_MAX_BYTES)
        if key != full:
            props = {**props, name: full}
        keys.append(key)
    return (*keys, json.dumps(props, default=str, sort_keys=True))


def graph_digest(graph: Optional[Mapping]) -> str:
    """A stable digest of a graph dict, so an unchanged graph is not rewritten and does
    not invalidate a materialised estate."""
    blob = json.dumps(graph or {}, sort_keys=True, default=str, separators=(",", ":"))
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def fingerprint(versions: Mapping[str, Optional[int]]) -> str:
    """The inputs an estate is computed from: every scope it read, at the graph version it
    read. A scope added, removed or rescanned with a different graph changes it."""
    body = json.dumps(sorted((k, versions[k]) for k in versions), separators=(",", ":"))
    return hashlib.sha256(body.encode("utf-8")).hexdigest()


def chunks(items: Sequence[str]) -> Iterable[Sequence[str]]:
    for i in range(0, len(items), CHUNK):
        yield items[i:i + CHUNK]


def _loads(text) -> dict:
    try:
        v = json.loads(text) if text else {}
    except (TypeError, ValueError):
        return {}
    return v if isinstance(v, dict) else {}


# ── graph rows ───────────────────────────────────────────────────────────────
class GraphRows:
    """A scope's graph as rows, on the hub backend."""

    def __init__(self, backend):
        self._be = backend

    def replace(self, scope_uid: str, graph: Optional[Mapping], now: int) -> Optional[int]:
        """Replace ``scope_uid``'s rows with ``graph`` (a ``SecurityGraph.to_dict``), unless
        it is unchanged. Returns the scope's graph version afterwards (None when there is
        no graph to store and none stored)."""
        scope_uid = str(scope_uid)
        digest = graph_digest(graph)
        row = self._be.query_one(
            "SELECT version, digest FROM graph_scopes WHERE scope_uid=?", (scope_uid,))
        if row is not None and dict(row)["digest"] == digest:
            # Unchanged: the version stays, so the estate stays valid; the time follows the
            # payload, which is how a stale row is recognised (BackendResultStore).
            self._be.execute("UPDATE graph_scopes SET updated_at=? WHERE scope_uid=?",
                             (int(now), scope_uid))
            return int(dict(row)["version"])
        nodes = []
        for n in (graph or {}).get("nodes", []):
            if n.get("id") is None:
                continue
            key, props = _key_and_props(
                {k: v for k, v in n.items() if k not in ("id", "kind")},
                (str(n["id"]), FULL_ID))
            nodes.append((scope_uid, key, str(n.get("kind") or "Unknown"), props))
        edges = []
        for e in (graph or {}).get("edges", []):
            if e.get("source") is None or e.get("target") is None:
                continue
            src, dst, props = _key_and_props(
                {k: v for k, v in e.items() if k not in ("source", "target", "kind")},
                (str(e["source"]), FULL_SRC), (str(e["target"]), FULL_DST))
            edges.append((scope_uid, src, dst, str(e.get("kind") or ""), props))
        with self._be.transaction():
            self._be.execute("DELETE FROM graph_nodes WHERE scope_uid=?", (scope_uid,))
            self._be.execute("DELETE FROM graph_edges WHERE scope_uid=?", (scope_uid,))
            if nodes:
                self._be.executemany(
                    "INSERT INTO graph_nodes(scope_uid, node_id, kind, props_json) "
                    "VALUES(?,?,?,?) ON CONFLICT DO NOTHING", nodes)
            if edges:
                self._be.executemany(
                    "INSERT INTO graph_edges(scope_uid, src, dst, kind, props_json) "
                    "VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING", edges)
            self._be.execute(
                "INSERT INTO graph_scopes(scope_uid, version, digest, node_count, "
                "edge_count, updated_at) VALUES(?,1,?,?,?,?) ON CONFLICT(scope_uid) DO "
                "UPDATE SET version = graph_scopes.version + 1, digest = excluded.digest, "
                "node_count = excluded.node_count, edge_count = excluded.edge_count, "
                "updated_at = excluded.updated_at",
                (scope_uid, digest, len(nodes), len(edges), int(now)))
        return self.versions([scope_uid]).get(scope_uid)

    def remove(self, scope_uid: str) -> None:
        """Forget a scope's graph (a payload that carries none): it is then absent from the
        estate, as an unscanned scope is, rather than present and empty."""
        with self._be.transaction():
            for table in ("graph_nodes", "graph_edges", "graph_scopes"):
                self._be.execute(f"DELETE FROM {table} WHERE scope_uid=?", (str(scope_uid),))

    def versions(self, scope_uids: Iterable[str]) -> Dict[str, int]:
        keys = sorted({str(k) for k in scope_uids})
        out: Dict[str, int] = {}
        for part in chunks(keys):
            marks = ",".join("?" for _ in part)
            for r in self._be.query_all(
                    f"SELECT scope_uid, version FROM graph_scopes WHERE scope_uid IN "
                    f"({marks})", tuple(part)):
                r = dict(r)
                out[r["scope_uid"]] = int(r["version"])
        return out

    def graphs(self, scope_uids: Iterable[str]) -> Dict[str, dict]:
        """Each scope's graph, rebuilt from its rows in ``SecurityGraph.to_dict`` shape.
        A scope with no stored graph is absent."""
        keys = sorted({str(k) for k in scope_uids})
        out: Dict[str, dict] = {}
        for part in chunks(keys):
            marks = ",".join("?" for _ in part)
            stored = {dict(r)["scope_uid"] for r in self._be.query_all(
                f"SELECT scope_uid FROM graph_scopes WHERE scope_uid IN ({marks})",
                tuple(part))}
            for k in stored:
                out[k] = {"directed": True, "multigraph": False, "nodes": [], "edges": []}
            for r in self._be.query_all(
                    f"SELECT scope_uid, node_id, kind, props_json FROM graph_nodes WHERE "
                    f"scope_uid IN ({marks}) ORDER BY scope_uid, node_id", tuple(part)):
                r = dict(r)
                props = _loads(r["props_json"])
                node_id = props.pop(FULL_ID, r["node_id"])
                out[r["scope_uid"]]["nodes"].append(
                    {**props, "id": node_id, "kind": r["kind"]})
            for r in self._be.query_all(
                    f"SELECT scope_uid, src, dst, kind, props_json FROM graph_edges WHERE "
                    f"scope_uid IN ({marks}) ORDER BY scope_uid, src, dst, kind",
                    tuple(part)):
                r = dict(r)
                props = _loads(r["props_json"])
                src, dst = props.pop(FULL_SRC, r["src"]), props.pop(FULL_DST, r["dst"])
                out[r["scope_uid"]]["edges"].append(
                    {**props, "source": src, "target": dst, "kind": r["kind"]})
        return out


# ── the materialised estate and its job ─────────────────────────────────────
class EstateStore:
    """``estate_results`` and ``estate_jobs`` on the hub backend."""

    def __init__(self, backend):
        self._be = backend

    def get(self, key: str) -> Optional[dict]:
        row = self._be.query_one(
            "SELECT fingerprint, computed_at, payload_json FROM estate_results WHERE "
            "workspace_id=?", (key,))
        if row is None:
            return None
        row = dict(row)
        payload = _loads(row["payload_json"])
        if not payload:
            return None                     # an unreadable row is no estate, not an empty one
        return {"fingerprint": row["fingerprint"], "computed_at": int(row["computed_at"]),
                "payload": payload}

    def put(self, key: str, fp: str, computed_at: int, payload: dict) -> None:
        self._be.upsert(
            "estate_results", cols=("workspace_id", "fingerprint", "computed_at",
                                    "payload_json"),
            conflict_cols=("workspace_id",),
            update_cols=("fingerprint", "computed_at", "payload_json"),
            params=(key, fp, int(computed_at), json.dumps(payload, default=str)))

    # the job queue
    def request(self, key: str, now: int) -> None:
        """Ask for ``key``'s estate to be recomputed. Idempotent while queued; while
        running, it makes the job run once more after it finishes."""
        self._be.execute(
            "INSERT INTO estate_jobs(workspace_id, status, requested_seq, claimed_seq, "
            "requested_at) VALUES(?, 'queued', 1, 0, ?) ON CONFLICT(workspace_id) DO UPDATE "
            "SET requested_seq = estate_jobs.requested_seq + 1, "
            "requested_at = excluded.requested_at, "
            "status = CASE WHEN estate_jobs.status = 'running' THEN 'running' "
            "ELSE 'queued' END", (key, int(now)))

    def claim(self, now: int) -> Optional[str]:
        """Atomically move one queued estate job to running and return its key."""
        from store.aws_state_dialect import PostgresDialect
        now = int(now)
        if isinstance(getattr(self._be, "dialect", None), PostgresDialect):
            with self._be.transaction():
                row = self._be.query_one(
                    "UPDATE estate_jobs SET status='running', claimed_seq=requested_seq, "
                    "started_at=?, heartbeat_at=?, error=NULL WHERE workspace_id = ("
                    "SELECT workspace_id FROM estate_jobs WHERE status='queued' "
                    "ORDER BY workspace_id LIMIT 1 FOR UPDATE SKIP LOCKED) "
                    "RETURNING workspace_id", (now, now))
            return dict(row)["workspace_id"] if row else None
        while True:
            with self._be.transaction():
                row = self._be.query_one(
                    "SELECT workspace_id FROM estate_jobs WHERE status='queued' "
                    "ORDER BY workspace_id LIMIT 1")
                if row is None:
                    return None
                key = dict(row)["workspace_id"]
                res = self._be.execute(
                    "UPDATE estate_jobs SET status='running', claimed_seq=requested_seq, "
                    "started_at=?, heartbeat_at=?, error=NULL "
                    "WHERE workspace_id=? AND status='queued'", (now, now, key))
            if res.rowcount == 1:
                return key

    def heartbeat(self, key: str, now: int) -> bool:
        res = self._be.execute("UPDATE estate_jobs SET heartbeat_at=? WHERE workspace_id=? "
                               "AND status='running'", (int(now), key))
        return res.rowcount == 1

    def finish(self, key: str, now: int, *, error: Optional[str] = None) -> str:
        """End a running job. A request that arrived while it ran sends it back to the
        queue rather than being lost. Returns the status it ended in."""
        self._be.execute(
            "UPDATE estate_jobs SET status = CASE WHEN requested_seq > claimed_seq THEN "
            "'queued' ELSE ? END, finished_at=?, error=? WHERE workspace_id=? AND "
            "status='running'", ("error" if error else "done", int(now), error, key))
        return self.job(key)["status"]

    def reap(self, now: int, lease: int = LEASE_SECONDS) -> List[str]:
        """Fail every running estate job whose lease lapsed: its worker died. The next scan
        in that workspace requests it again, and a request is recomputed in the meantime."""
        stale = [dict(r)["workspace_id"] for r in self._be.query_all(
            "SELECT workspace_id FROM estate_jobs WHERE status='running' AND "
            "heartbeat_at < ?", (int(now) - int(lease),))]
        for key in stale:
            self._be.execute(
                "UPDATE estate_jobs SET status='error', finished_at=?, error=? WHERE "
                "workspace_id=? AND status='running'",
                (int(now), "the worker stopped renewing its lease", key))
        return stale

    def job(self, key: str) -> Optional[dict]:
        row = self._be.query_one("SELECT * FROM estate_jobs WHERE workspace_id=?", (key,))
        return dict(row) if row else None


class InMemoryEstateStore:
    """``EstateStore`` without a backend: the same semantics, in a process."""

    def __init__(self):
        self._results: Dict[str, dict] = {}
        self._jobs: Dict[str, dict] = {}
        self._lock = threading.Lock()

    def get(self, key: str) -> Optional[dict]:
        r = self._results.get(key)
        return None if r is None else {**r, "payload": json.loads(json.dumps(r["payload"]))}

    def put(self, key: str, fp: str, computed_at: int, payload: dict) -> None:
        self._results[key] = {"fingerprint": fp, "computed_at": int(computed_at),
                              "payload": json.loads(json.dumps(payload, default=str))}

    def request(self, key: str, now: int) -> None:
        with self._lock:
            j = self._jobs.get(key)
            if j is None:
                self._jobs[key] = {"workspace_id": key, "status": "queued", "requested_seq": 1,
                                   "claimed_seq": 0, "requested_at": int(now),
                                   "started_at": None, "heartbeat_at": None,
                                   "finished_at": None, "error": None}
                return
            j["requested_seq"] += 1
            j["requested_at"] = int(now)
            if j["status"] != "running":
                j["status"] = "queued"

    def claim(self, now: int) -> Optional[str]:
        with self._lock:
            for key in sorted(self._jobs):
                j = self._jobs[key]
                if j["status"] == "queued":
                    j.update(status="running", claimed_seq=j["requested_seq"],
                             started_at=int(now), heartbeat_at=int(now), error=None)
                    return key
        return None

    def heartbeat(self, key: str, now: int) -> bool:
        j = self._jobs.get(key)
        if j is None or j["status"] != "running":
            return False
        j["heartbeat_at"] = int(now)
        return True

    def finish(self, key: str, now: int, *, error: Optional[str] = None) -> str:
        with self._lock:
            j = self._jobs[key]
            if j["status"] == "running":
                j["status"] = ("queued" if j["requested_seq"] > j["claimed_seq"]
                               else "error" if error else "done")
                j.update(finished_at=int(now), error=error)
            return j["status"]

    def reap(self, now: int, lease: int = LEASE_SECONDS) -> List[str]:
        stale = [k for k, j in self._jobs.items()
                 if j["status"] == "running" and j["heartbeat_at"] < int(now) - int(lease)]
        for k in stale:
            self._jobs[k].update(status="error", finished_at=int(now),
                                 error="the worker stopped renewing its lease")
        return stale

    def job(self, key: str) -> Optional[dict]:
        j = self._jobs.get(key)
        return dict(j) if j else None
