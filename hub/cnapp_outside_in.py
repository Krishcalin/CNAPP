"""The outside-in observations a scope's customer uploaded (attack surface feature 5).

Persistence over a ``cnapp_backend.Backend`` (``outside_observations``, schema v48).
Parsing and judging are ``engine/cnapp_outside_in``; this keeps what was uploaded, per
upload, and reads back the latest observation of each (host, address, port, protocol).
"""
from __future__ import annotations

import hashlib
from typing import Dict, List, Sequence

from engine import cnapp_outside_in as OI

#: The most observations a scope keeps. A new upload that would pass it is refused, and
#: says so, rather than older evidence being dropped without a word.
MAX_ROWS_PER_SCOPE = 100000


class OutsideInStore:
    def __init__(self, backend):
        self._be = backend

    def record(self, scope_uid: str, *, fmt: str, tool: str,
               observations: Sequence[OI.Observation], received_at: int) -> dict:
        """Keep one upload. Its ``doc_id`` is the hash of what was kept, so the same file
        uploaded twice is stored once."""
        rows = [o.to_dict() for o in observations]
        digest = hashlib.sha256(repr((fmt, tool, sorted(map(repr, rows)))).encode()).hexdigest()
        doc_id = f"oi-{digest[:16]}"
        held = int(self._be.scalar(
            "SELECT COUNT(*) FROM outside_observations WHERE scope_uid=? AND doc_id<>?",
            (scope_uid, doc_id)) or 0)
        if held + len(rows) > MAX_ROWS_PER_SCOPE:
            raise OI.OutsideInError(
                f"this scope already holds {held} observations; {len(rows)} more would pass "
                f"its bound of {MAX_ROWS_PER_SCOPE}, so this upload is not kept")
        with self._be.transaction():
            for r in rows:
                self._be.upsert(
                    "outside_observations",
                    ["scope_uid", "doc_id", "tool", "format", "host", "address", "port",
                     "proto", "state", "service", "detail", "observed_at", "received_at"],
                    ["scope_uid", "doc_id", "host", "address", "port", "proto"],
                    ["tool", "format", "state", "service", "detail", "observed_at",
                     "received_at"],
                    [scope_uid, doc_id, tool, fmt, r["host"], r["address"], int(r["port"]),
                     r["proto"], r["state"], r["service"][:200], r["detail"][:500],
                     r["observed_at"], int(received_at)])
        return {"doc_id": doc_id, "observations": len(rows)}

    def latest(self, scope_uid: str) -> List[dict]:
        """The latest observation of each (host, address, port, protocol), across every
        upload: a later scan of the same endpoint supersedes an earlier one."""
        best: Dict[tuple, dict] = {}
        for r in self._be.query_all(
                "SELECT tool, format, host, address, port, proto, state, service, detail, "
                "observed_at, received_at FROM outside_observations WHERE scope_uid=?",
                (scope_uid,)):
            r = dict(r)
            key = (r["host"], r["address"], int(r["port"]), r["proto"])
            when = (int(r["observed_at"] or 0), int(r["received_at"]))
            cur = best.get(key)
            if cur is None or when > cur["_when"]:
                best[key] = {**r, "port": int(r["port"]), "_when": when}
        return [{k: v for k, v in r.items() if k != "_when"}
                for _k, r in sorted(best.items())]
