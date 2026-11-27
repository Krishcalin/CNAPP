"""The organization dashboard's data: what is covered, compliance by framework across
every cloud, trends, runtime analytics, an arrangeable Overview, secrets in connected code
and imported DAST results.

Everything here is read from what the hub already stores, and every figure that the hub
does not hold is returned as None with its reason, never as 0 (CLAUDE.md rules 2 and 16):
a source that is not connected, a scope no scan has reached, a cloud whose scans do not
feed the lifecycle store.

Stores: ``LayoutStore`` (schema v55, which Overview panels a user shows) and ``DastStore``
(schema v56, the latest imported DAST report per scope, D38). The rest is pure.
"""
from __future__ import annotations

import json
import re
from typing import Dict, Iterable, List, Optional, Tuple

#: A panel id on the arrangeable Overview: lower-case words joined by dashes.
PANEL_ID = re.compile(r"^[a-z][a-z0-9-]{1,40}$")
MAX_PANELS = 40


class LayoutError(ValueError):
    pass


def check_layout(panels) -> List[dict]:
    """The layout as stored: an ordered list of ``{"id", "hidden"}``, ids unique."""
    if not isinstance(panels, list):
        raise LayoutError("panels must be a list")
    if len(panels) > MAX_PANELS:
        raise LayoutError(f"a layout holds at most {MAX_PANELS} panels")
    out, seen = [], set()
    for i, p in enumerate(panels):
        if not isinstance(p, dict) or not PANEL_ID.match(str(p.get("id") or "")):
            raise LayoutError(f"panels[{i}] needs an id of lower-case words joined by dashes")
        if p["id"] in seen:
            raise LayoutError(f"panels[{i}] repeats {p['id']!r}")
        if "hidden" in p and not isinstance(p["hidden"], bool):
            raise LayoutError(f"panels[{i}].hidden must be true or false")
        seen.add(p["id"])
        out.append({"id": p["id"], "hidden": bool(p.get("hidden", False))})
    return out


class LayoutStore:
    """Which Overview panels a user shows, and in what order, per workspace."""

    def __init__(self, backend):
        self._be = backend

    def get(self, subject: str, workspace_id: str) -> Optional[dict]:
        r = self._be.query_one("SELECT layout_json, updated_at FROM overview_layouts WHERE "
                               "subject = ? AND workspace_id = ?", (subject, workspace_id))
        if not r:
            return None
        r = dict(r)
        return {"panels": json.loads(r["layout_json"]), "updated_at": r["updated_at"]}

    def put(self, subject: str, workspace_id: str, panels, *, now: int) -> dict:
        clean = check_layout(panels)
        with self._be.transaction():
            self._be.execute("DELETE FROM overview_layouts WHERE subject = ? AND "
                             "workspace_id = ?", (subject, workspace_id))
            self._be.execute("INSERT INTO overview_layouts(subject, workspace_id, layout_json, "
                             "updated_at) VALUES(?,?,?,?)",
                             (subject, workspace_id, json.dumps(clean), int(now)))
        return {"panels": clean, "updated_at": int(now)}

    def reset(self, subject: str, workspace_id: str) -> None:
        self._be.execute("DELETE FROM overview_layouts WHERE subject = ? AND workspace_id = ?",
                         (subject, workspace_id))


class DastStore:
    """The latest imported DAST report per scope (D38)."""

    def __init__(self, backend):
        self._be = backend

    def put(self, scope_uid: str, report: dict, *, imported_by: str, now: int) -> None:
        with self._be.transaction():
            self._be.execute("DELETE FROM dast_reports WHERE scope_uid = ?", (scope_uid,))
            self._be.execute(
                "INSERT INTO dast_reports(scope_uid, tool, generated, imported_by, imported_at, "
                "findings_json) VALUES(?,?,?,?,?,?)",
                (scope_uid, report["tool"], report.get("generated") or "", imported_by or "",
                 int(now), json.dumps({k: report[k] for k in (
                     "findings", "findings_total", "findings_truncated", "unrated", "version")})))

    def get(self, scope_uid: str) -> Optional[dict]:
        r = self._be.query_one("SELECT * FROM dast_reports WHERE scope_uid = ?", (scope_uid,))
        if not r:
            return None
        r = dict(r)
        body = json.loads(r.pop("findings_json"))
        return {**r, **body}


# ── compliance by framework, across every cloud ─────────────────────────────────────
def framework_meta(fw) -> Dict[str, dict]:
    """id -> {name, version} from the crosswalk's framework list."""
    items = fw.values() if isinstance(fw, dict) else (fw or [])
    return {m["id"]: {"name": m.get("name") or m["id"], "version": m.get("version") or ""}
            for m in items if isinstance(m, dict) and m.get("id")}


def rate(failed: int, passed: int) -> Optional[float]:
    """The share of evaluated controls that failed, or None when none was evaluated."""
    n = failed + passed
    return round(100.0 * failed / n, 1) if n else None


def compliance_by_framework(per_scope: Iterable[Tuple[str, str, dict]], meta: Dict[str, dict],
                            *, worst: int = 5) -> List[dict]:
    """One row per framework from ``(scope_uid, provider, {framework: scorecard})``: the
    summed controls, the failure rate, and its worst scopes by failure rate."""
    acc: Dict[str, dict] = {}
    for uid, provider, cards in per_scope:
        for fw, c in (cards or {}).items():
            a = acc.setdefault(fw, {"framework": fw, "passed": 0, "failed": 0,
                                    "not_evaluated": 0, "scopes": [], "providers": set()})
            p, f = int(c.get("controls_passed", 0)), int(c.get("controls_failed", 0))
            ne = int(c.get("controls_not_evaluated", 0))
            a["passed"] += p
            a["failed"] += f
            a["not_evaluated"] += ne
            a["providers"].add(provider)
            a["scopes"].append({"scope_uid": uid, "provider": provider, "passed": p,
                                "failed": f, "not_evaluated": ne, "rate": rate(f, p)})
    out = []
    for fw, a in acc.items():
        ranked = sorted([s for s in a["scopes"] if s["rate"] is not None],
                        key=lambda s: (-s["rate"], -s["failed"], s["scope_uid"]))
        m = meta.get(fw, {"name": fw, "version": ""})
        out.append({"framework": fw, "name": m["name"], "version": m["version"],
                    "passed": a["passed"], "failed": a["failed"],
                    "not_evaluated": a["not_evaluated"], "rate": rate(a["failed"], a["passed"]),
                    "providers": sorted(a["providers"]), "scopes": len(a["scopes"]),
                    "worst": ranked[:worst], "worst_total": len(ranked),
                    "unevaluated_scopes": len(a["scopes"]) - len(ranked)})
    out.sort(key=lambda r: (r["rate"] is None, -(r["rate"] or 0), r["framework"]))
    return out


# ── trends ──────────────────────────────────────────────────────────────────────────
def trend_window(rows: List[dict], since: int) -> Optional[dict]:
    """New, resolved and open findings and the posture change over one account's scans in
    the window; None when no scan fell in it."""
    inside = [r for r in rows if int(r.get("ts_epoch") or 0) >= since]
    if not inside:
        return None
    before = [r for r in rows if int(r.get("ts_epoch") or 0) < since]
    start = before[-1] if before else inside[0]
    last = inside[-1]
    return {"scans": len(inside),
            "new": sum(int(r.get("new_count") or 0) for r in inside),
            "resolved": sum(int(r.get("resolved_count") or 0) for r in inside),
            "open": int(last.get("total_open") or 0),
            "posture_from": start.get("posture_score"), "posture_to": last.get("posture_score"),
            "first_scan_in_window": not before}


# ── runtime analytics ───────────────────────────────────────────────────────────────
_K8S = re.compile(r"^k8s:[^:]+:([^:]*):([^:]+):(.+)$")


def k8s_place(node_id: str) -> Tuple[Optional[str], Optional[str], Optional[str]]:
    """(namespace, kind, name) of a Kubernetes graph node id, else (None, None, None)."""
    m = _K8S.match(str(node_id or ""))
    if not m:
        return None, None, None
    ns = None if m.group(1) in ("", "_") else m.group(1)
    return ns, m.group(2), m.group(3)


def runtime_groups(detections: Iterable[Tuple[str, dict]], proposed: Dict[str, set],
                   policy_name, *, top: int = 10) -> dict:
    """Detections grouped by source, band, workload and namespace; each workload says
    whether a policy the scan PROPOSED (audit mode) covers it. ``proposed`` is scope ->
    the names of its proposed policies; ``policy_name(node_id)`` is how a pod's policy is
    named."""
    by_source: Dict[str, int] = {}
    by_band: Dict[str, int] = {}
    workloads: Dict[Tuple[str, str], dict] = {}
    namespaces: Dict[Tuple[str, str], dict] = {}
    incidents = n = 0
    for uid, d in detections:
        n += 1
        incidents += int(bool(d.get("incident")))
        src = str(d.get("source") or "not stated")
        by_source[src] = by_source.get(src, 0) + 1
        band = str(d.get("band") or d.get("priority_band") or "not stated")
        by_band[band] = by_band.get(band, 0) + 1
        node = str(d.get("node_id") or "")
        w = workloads.setdefault((uid, node or "not mapped"), {
            "scope_uid": uid, "node_id": node or None, "node_kind": d.get("node_kind"),
            "count": 0, "incidents": 0,
            "proposed_policy": bool(node) and policy_name(node) in proposed.get(uid, set())})
        w["count"] += 1
        w["incidents"] += int(bool(d.get("incident")))
        ns, _, _ = k8s_place(node)
        if ns:
            x = namespaces.setdefault((uid, ns), {"scope_uid": uid, "namespace": ns, "count": 0})
            x["count"] += 1
    wl = sorted(workloads.values(), key=lambda w: (-w["count"], str(w["node_id"])))
    nss = sorted(namespaces.values(), key=lambda x: (-x["count"], x["namespace"]))
    return {"detections": n, "incidents": incidents,
            "by_source": dict(sorted(by_source.items(), key=lambda kv: -kv[1])),
            "by_band": dict(sorted(by_band.items(), key=lambda kv: -kv[1])),
            "workloads": wl[:top], "workloads_total": len(wl), "workloads_truncated": len(wl) > top,
            "namespaces": nss[:top], "namespaces_total": len(nss),
            "namespaces_truncated": len(nss) > top,
            "covered_by_proposed_policy": sum(1 for w in wl if w["proposed_policy"])}


# ── secrets in connected code (D38) ─────────────────────────────────────────────────
#: A file larger than this is not scanned, and the result says how many were skipped.
MAX_FILE_BYTES = 1_000_000


def code_secrets(scope_uid: str, source: dict, scan) -> dict:
    """Secrets found in the files a connected repository holds (``iac_source``), by the
    content patterns ``scan`` applies. Only a first-4...last-4 preview is kept, never the
    secret, and nothing is ever tried against the service it belongs to."""
    files = (source or {}).get("files") or {}
    rows, skipped = [], 0
    for path in sorted(files):
        text = files[path]
        if len(text.encode("utf-8", "replace")) > MAX_FILE_BYTES:
            skipped += 1
            continue
        for f in scan(text, source=path):
            rows.append({"scope_uid": scope_uid, "repo": source.get("repo") or "",
                         "ref": source.get("ref") or "", "path": f.path, "line": f.line,
                         "kind": f.kind, "preview": f.match_preview})
    return {"files": len(files), "skipped_large": skipped, "findings": rows}
