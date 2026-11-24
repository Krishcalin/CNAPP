"""Each scope's internet-facing assets across scans (attack surface feature 4).

The hub keeps one scan payload per scope, so "when did this become reachable" and "was
it actually closed" were not answerable. After every scan the worker hands the scope's
freshly computed surface to ``SurfaceHistory.update``, which compares it with the stored
rows (``surface_assets``, schema v47) and records what changed (``surface_events``):

* ``newly_internet_facing``: an asset not open before (never seen, or closed earlier);
* ``newly_opened_sensitive_port``: an asset already open that now exposes a sensitive
  service (SSH, RDP, a database...) it did not before;
* ``no_longer_exposed``: an asset open before and absent now, from a COMPLETE surface: the
  scan read its gates shut, so this is a verified close;
* ``not_seen``: an asset open before and absent now, but the surface was INCOMPLETE (a
  read failed, a region was skipped): whether it closed is not established, so it is
  not called closed (CLAUDE.md rule 2).

A scope's FIRST tracked scan is a baseline: its assets are recorded with ``baseline`` set
and no "newly" events, so turning the feature on does not report the whole estate as new.

Between scans (feature 9), ``record_kev`` keeps a row in ``kev_exposure_events`` (schema
v49): a resource the latest scan proved reachable from the internet carries a CVE that
has just joined the known-exploited list, found by a signature refresh.

Feature 6 keeps the public addresses each scope's scans held (``held_addresses``, schema
v50), because the hub stores one scan per scope and could not otherwise say an address
was held BEFORE. ``update_addresses`` marks an address a scan no longer holds
``released`` only when that scan read every address list whole; otherwise ``not_seen``.
The outward view (``engine/cnapp_outward``) joins DNS records against the released ones.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Mapping, Optional

#: how many events one scan may record per kind; past it the digest says it was cut
EVENT_CAP = 500
#: how long a closed or not-seen asset stays on the surface's "recently changed" list
RECENT_SECONDS = 30 * 86400
#: how long a released address is remembered. Past it the row is dropped, and a record
#: still pointing at the address reads "no scanned account holds it" (still listed).
ADDRESS_RETENTION_SECONDS = 90 * 86400


def _sensitive(asset: Mapping) -> List[str]:
    return sorted(set((asset.get("exposure") or {}).get("sensitive_services") or []))


class SurfaceHistory:
    """Persistence over a ``cnapp_backend.Backend`` (``surface_assets`` and
    ``surface_events``, schema v47)."""

    def __init__(self, backend):
        self._be = backend

    def rows(self, scope_uid: str) -> Dict[str, dict]:
        return {r["asset_id"]: dict(r) for r in self._be.query_all(
            "SELECT asset_id, kind, label, first_seen, last_seen, ports, sensitive, state, "
            "changed_at, baseline FROM surface_assets WHERE scope_uid=?", (scope_uid,))}

    def update(self, scope_uid: str, *, scan_id: str, at: int, surface: Mapping) -> dict:
        """Fold one scan's surface into the history and return what changed."""
        assets = {a["id"]: a for a in surface.get("assets") or [] if a.get("id")}
        complete = bool((surface.get("coverage") or {}).get("complete"))
        before = self.rows(scope_uid)
        baseline = not before
        events: Dict[str, List[dict]] = {k: [] for k in (
            "newly_internet_facing", "newly_opened_sensitive_port", "no_longer_exposed",
            "not_seen")}
        with self._be.transaction():
            for aid, a in sorted(assets.items()):
                sens = _sensitive(a)
                prev = before.get(aid)
                ports = str((a.get("exposure") or {}).get("ports") or "")
                if prev is None or prev["state"] == "closed":
                    if not baseline:
                        events["newly_internet_facing"].append(
                            {"asset_id": aid, "label": a.get("label") or aid,
                             "kind": a.get("kind") or "",
                             "detail": ("open again after a verified close" if prev is not None
                                        else "first seen")})
                    first = int(prev["first_seen"]) if prev is not None else int(at)
                    changed = int(at)
                elif prev["state"] == "not_seen":
                    # Listed again after a scan that could not see it: it may never have
                    # closed, so this is not news, only the end of not knowing.
                    first = int(prev["first_seen"])
                    changed = int(at)
                else:
                    first = int(prev["first_seen"])
                    changed = int(prev["changed_at"])
                    added = sorted(set(sens) - set(filter(None, str(prev["sensitive"]).split(","))))
                    if added:
                        events["newly_opened_sensitive_port"].append(
                            {"asset_id": aid, "label": a.get("label") or aid,
                             "kind": a.get("kind") or "", "detail": ", ".join(added)})
                        changed = int(at)
                self._be.upsert(
                    "surface_assets",
                    ["scope_uid", "asset_id", "kind", "label", "first_seen", "last_seen",
                     "ports", "sensitive", "state", "changed_at", "baseline"],
                    ["scope_uid", "asset_id"],
                    ["kind", "label", "first_seen", "last_seen", "ports", "sensitive", "state",
                     "changed_at", "baseline"],
                    [scope_uid, aid, a.get("kind") or "", a.get("label") or aid, first,
                     int(at), ports, ",".join(sens), "open", changed,
                     1 if (baseline or (prev is not None and prev["baseline"]
                                        and prev["state"] in ("open", "not_seen"))) else 0])
            for aid, prev in sorted(before.items()):
                if aid in assets or prev["state"] != "open":
                    continue
                state = "closed" if complete else "not_seen"
                events["no_longer_exposed" if complete else "not_seen"].append(
                    {"asset_id": aid, "label": prev["label"] or aid, "kind": prev["kind"] or "",
                     "detail": ("the scan read its gates shut" if complete else
                                "not listed, but the surface was incomplete, so whether it "
                                "closed is not established")})
                self._be.execute(
                    "UPDATE surface_assets SET state=?, changed_at=? WHERE scope_uid=? "
                    "AND asset_id=?", (state, int(at), scope_uid, aid))
            for event, rows in events.items():
                for r in rows[:EVENT_CAP]:
                    self._be.upsert(
                        "surface_events",
                        ["scope_uid", "scan_id", "at", "event", "asset_id", "label", "kind",
                         "detail"],
                        ["scope_uid", "scan_id", "event", "asset_id"],
                        ["at", "label", "kind", "detail"],
                        [scope_uid, scan_id, int(at), event, r["asset_id"], r["label"],
                         r["kind"], r["detail"]])
        return {"baseline": baseline, "complete": complete,
                "counts": {k: len(v) for k, v in events.items()},
                **{k: v[:EVENT_CAP] for k, v in events.items()}}

    def events(self, scope_uid: str, scan_id: str) -> dict:
        """What one scan changed, as ``update`` returned it."""
        out: Dict[str, List[dict]] = {k: [] for k in (
            "newly_internet_facing", "newly_opened_sensitive_port", "no_longer_exposed",
            "not_seen")}
        for r in self._be.query_all(
                "SELECT event, asset_id, label, kind, detail FROM surface_events WHERE "
                "scope_uid=? AND scan_id=? ORDER BY event, asset_id", (scope_uid, scan_id)):
            out.setdefault(r["event"], []).append(
                {"asset_id": r["asset_id"], "label": r["label"], "kind": r["kind"],
                 "detail": r["detail"]})
        return out

    def record_kev(self, scope_uid: str, *, refresh_id: str, at: int,
                   items: List[Mapping]) -> int:
        """Keep one row per resource for a signature refresh;
        ``items`` are ``{node_id, node_kind, cve}``. Returns how many were kept."""
        by_node: Dict[str, dict] = {}
        for it in items:
            row = by_node.setdefault(str(it["node_id"]), {"kind": it.get("node_kind") or "",
                                                          "cves": set()})
            row["cves"].add(str(it["cve"]))
        kept = sorted(by_node.items())[:EVENT_CAP]
        with self._be.transaction():
            for node, row in kept:
                self._be.upsert(
                    "kev_exposure_events",
                    ["scope_uid", "refresh_id", "at", "node_id", "node_kind", "cves"],
                    ["scope_uid", "refresh_id", "node_id"],
                    ["at", "node_kind", "cves"],
                    [scope_uid, refresh_id, int(at), node, row["kind"],
                     ", ".join(sorted(row["cves"]))])
        return len(kept)

    def recent_kev(self, scope_uid: str, since: Optional[int]) -> List[dict]:
        """The KEV exposure rows at or after ``since``, newest first."""
        rows = self._be.query_all(
            "SELECT at, node_id, node_kind, cves FROM kev_exposure_events WHERE "
            "scope_uid=? AND at>=? ORDER BY at DESC, node_id", (scope_uid, int(since or 0)))
        return [{"asset_id": r["node_id"], "label": str(r["node_id"]).split("/")[-1],
                 "kind": r["node_kind"], "cves": r["cves"], "at": int(r["at"])}
                for r in rows]

    def update_addresses(self, scope_uid: str, *, at: int, addresses: Iterable[str],
                         complete: bool) -> dict:
        """Fold the public addresses one scan holds into ``held_addresses``.

        An address held before and absent now is ``released`` when ``complete`` (the
        scan read every address list whole and skipped no region), else ``not_seen``.
        A released row older than ``ADDRESS_RETENTION_SECONDS`` is dropped."""
        now_held = {str(a) for a in addresses}
        before = {r["address"]: dict(r) for r in self._be.query_all(
            "SELECT address, first_seen, last_seen, state FROM held_addresses "
            "WHERE scope_uid=?", (scope_uid,))}
        gone_state = "released" if complete else "not_seen"
        counts = {"held": len(now_held), "new": 0, "released": 0, "not_seen": 0}
        with self._be.transaction():
            # first the addresses that went, so the bulk "still held" stamp below leaves
            # their last_seen at the last scan that really held them
            for addr, prev in sorted(before.items()):
                if addr in now_held or prev["state"] in (gone_state, "released"):
                    continue
                counts[gone_state] += 1
                self._be.execute(
                    "UPDATE held_addresses SET state=?, changed_at=? WHERE scope_uid=? "
                    "AND address=?", (gone_state, int(at), scope_uid, addr))
            self._be.execute("UPDATE held_addresses SET last_seen=? WHERE scope_uid=? "
                             "AND state='held'", (int(at), scope_uid))
            # then the addresses that are new, or held again after being gone
            for addr in sorted(now_held):
                prev = before.get(addr)
                if prev is not None and prev["state"] == "held":
                    continue
                counts["new"] += prev is None
                self._be.upsert(
                    "held_addresses",
                    ["scope_uid", "address", "first_seen", "last_seen", "state", "changed_at"],
                    ["scope_uid", "address"], ["last_seen", "state", "changed_at"],
                    [scope_uid, addr, int(at), int(at), "held", int(at)])
            self._be.execute(
                "DELETE FROM held_addresses WHERE scope_uid=? AND state='released' "
                "AND changed_at<?", (scope_uid, int(at) - ADDRESS_RETENTION_SECONDS))
        return counts

    def released_addresses(self, scope_uids: Iterable[str]) -> Dict[str, dict]:
        """address -> ``{account, last_seen, released_at}`` for every address one of
        ``scope_uids`` held at an earlier scan and released. When several scopes
        released the same address, the one that held it last."""
        out: Dict[str, dict] = {}
        for uid in sorted({str(u) for u in scope_uids}):
            for r in self._be.query_all(
                    "SELECT address, last_seen, changed_at FROM held_addresses WHERE "
                    "scope_uid=? AND state='released'", (uid,)):
                cur = out.get(r["address"])
                if cur is None or int(r["last_seen"]) > cur["last_seen"]:
                    out[r["address"]] = {"account": uid, "last_seen": int(r["last_seen"]),
                                         "released_at": int(r["changed_at"])}
        return out

    def annotate(self, scope_uid: str, surface: dict, *, now: Optional[int] = None) -> dict:
        """The surface with each asset's ``first_seen`` / ``baseline`` and a ``history``
        block: when tracking began, and the assets closed or not seen recently."""
        rows = self.rows(scope_uid)
        for a in surface.get("assets") or []:
            r = rows.get(a.get("id"))
            if r is not None:
                a["first_seen"] = int(r["first_seen"])
                a["baseline"] = bool(r["baseline"])
        since = (int(now) - RECENT_SECONDS) if now is not None else None
        changed = sorted(
            ({"asset_id": aid, "label": r["label"], "kind": r["kind"], "state": r["state"],
              "changed_at": int(r["changed_at"]), "first_seen": int(r["first_seen"])}
             for aid, r in rows.items() if r["state"] != "open"
             and (since is None or int(r["changed_at"]) >= since)),
            key=lambda x: (-x["changed_at"], x["asset_id"]))
        surface["history"] = {
            "tracked": bool(rows),
            "tracked_since": min((int(r["first_seen"]) for r in rows.values()), default=None),
            "recently_closed": [c for c in changed if c["state"] == "closed"],
            "recently_not_seen": [c for c in changed if c["state"] == "not_seen"],
            # resources whose CVE joined the known-exploited list between scans (feature 9)
            "recently_kev_exposed": self.recent_kev(scope_uid, since),
        }
        return surface
