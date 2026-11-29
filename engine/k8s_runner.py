#!/usr/bin/env python3
"""k8s_runner.py — the contract between the in-cluster runner and the hub (AccuKnox parity
P2.4, with P5.7).

The runner (``engine/cnapp_cluster_runner``, installed by
``deploy/helm/overwatch-cluster-runner``) runs inside the customer's cluster and PUSHES
inbound: ``POST /api/scopes/k8s.cluster.<uid>/k8s-runner`` on the ``ingest`` RBAC tier. The
hub never calls it. Three kinds of batch arrive, each stating the window it was collected
in and the interval the runner runs at:

  * ``cluster`` (the CronJob): the nodes the API lists, the TLS posture of in-cluster
    Services, and the AI inference servers found running. It carries the cluster's
    kube-system UID, which must be the scope's: a runner pointed at the wrong scope is
    refused, never folded into another cluster's results.
  * ``node`` (the opt-in DaemonSet, one per node): the node's OS packages, the CIS facts of
    ``engine/k8s_node_cis``, and which images its container runtime's content store holds.
  * ``image``: one image's components, read from a node's content store, keyed by the
    image manifest's digest (with the index digests that point at it). A running container's
    ``imageID`` (``<repository>@sha256:...``) joins to it, which is the identity the
    registry plane gives an image (``ECRImage`` nodes are ``<repositoryUri>@<digest>``).

WHAT THE HUB KEEPS
------------------
``reduce_batch`` rebuilds every fact FIELD BY FIELD from an allowlist, with every string
cut and every list bounded, so a runner (or anything holding its token) cannot store a file,
a certificate or a response body through this route. No content is ever sent: packages are
name/version rows, a certificate is its validity, names and key, an AI server is its kind,
version and whether it answered without a credential, a kubelet is the keys the checks read.

NEVER CLEAN BY ABSENCE
----------------------
``assemble`` folds what the hub holds into ``RunnerFacts``. No report at all is
``unread``: the runner was never deployed, and the checks say "not established" as the
audit feed's checks do. Once a runner reports, a node the cluster lists that has not
reported, a report older than three of its own intervals, a node report the cluster's own
node list does not vouch for, and a Service the runner could not probe are all GAPS, each
named, never an empty clean list.

Pure: no I/O, no clock (``now`` is passed in).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from engine import k8s_node_cis, k8s_probe

KINDS = ("cluster", "node", "image")
#: Bounds on one batch. A runner splits or cuts (declaring the cut); the hub refuses more.
MAX_NODES = 5000
MAX_TLS_TARGETS = 5000
MAX_SKIPPED = 5000
MAX_AI_SERVERS = 1000
MAX_PACKAGES = 30000
MAX_COMPONENTS = 30000
MAX_MANIFESTS = 2000
#: How many image reports the hub keeps per cluster (node reports: MAX_NODES). A batch for a
#: subject beyond the bound is refused, never an older one evicted for it.
MAX_IMAGES = 5000
MAX_NOTES = 50
MAX_STR = 256
#: A report is current for three of the runner's own intervals, never less than a day and
#: never more than two weeks.
STALE_INTERVALS = 3
MIN_FRESH, MAX_FRESH = 86400, 14 * 86400
RUNNER_CHART = "deploy/helm/overwatch-cluster-runner"

_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_NODE = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
#: The package-row fields, in order, as ``aws_sidescan.Package`` holds them.
PACKAGE_FIELDS = ("name", "version", "arch", "source", "source_version", "ecosystem", "purl",
                  "origin")
_ORIGINS = frozenset({"dpkg", "rpm", "apk", "npm", "pypi", "go", "golang", "gem", "rubygems",
                      "cargo", "crates.io", "maven", "nuget", "composer"})
_TLS_STATES = frozenset({"tls", "plaintext_http", "not_tls", "closed", "no_answer", "error",
                         "not_probed"})
_PROBE = frozenset({k8s_probe.ACCEPTED, k8s_probe.REFUSED, k8s_probe.UNTESTED})
_SECTION_STATES = frozenset({"read", "unread", "off", "unsupported", "partial"})
_FILE_STATES = frozenset({k8s_node_cis.FOUND, k8s_node_cis.ABSENT, k8s_node_cis.UNREADABLE})


class RunnerBatchError(ValueError):
    """A batch the hub will not accept; the message says why (the API's 400)."""


# ── field builders: every fact is rebuilt from these, never copied ───────────
def _s(v, cap: int = MAX_STR) -> str:
    return v[:cap] if isinstance(v, str) else ""


def _i(v) -> Optional[int]:
    return v if isinstance(v, int) and not isinstance(v, bool) else None


def _b(v) -> Optional[bool]:
    return v if isinstance(v, bool) else None


def _list(v, what: str, cap: int) -> list:
    if v is None:
        return []
    if not isinstance(v, list):
        raise RunnerBatchError(f"{what} must be a list")
    if len(v) > cap:
        raise RunnerBatchError(f"{what} holds {len(v)} entries; at most {cap} per batch "
                               f"(send fewer, and state the total)")
    return v


def _d(v) -> Mapping:
    return v if isinstance(v, Mapping) else {}


def _ips(v) -> List[str]:
    out = []
    for a in (v if isinstance(v, list) else [])[:16]:
        if isinstance(a, str) and k8s_probe.address_problem(a) is None:
            out.append(a)
    return out


def _total(section: Mapping, key: str, rows: list) -> Tuple[int, bool]:
    """The declared total of a cut list: never less than what arrived."""
    total = _i(section.get(f"{key}_total"))
    total = max(total if total is not None else len(rows), len(rows))
    return total, total > len(rows)


def _state(v, default: str = "unread") -> str:
    return v if v in _SECTION_STATES else default


def _package(row) -> Optional[list]:
    if not isinstance(row, (list, tuple)) or len(row) != len(PACKAGE_FIELDS):
        return None
    vals = [_s(x) for x in row]
    if not vals[0] or not vals[1] or vals[7] not in _ORIGINS:
        return None
    return vals


def _packages(section: Mapping, what: str, cap: int) -> dict:
    rows = [p for p in (_package(r) for r in _list(section.get("items"), what, cap)) if p]
    total, cut = _total(section, "items", rows)
    return {"state": _state(section.get("state")), "reason": _s(section.get("reason"), 512),
            "items": rows, "items_total": total, "items_truncated": cut}


def _os(v) -> Optional[dict]:
    v = _d(v)
    if not v.get("id"):
        return None
    return {k: _s(v.get(k), 64) for k in ("id", "version_id", "ecosystem", "pkgmgr")}


def _notes(v) -> List[str]:
    return [_s(n, 300) for n in (v if isinstance(v, list) else [])[:MAX_NOTES]
            if isinstance(n, str)]


def _cert(v) -> Optional[dict]:
    v = _d(v)
    if not v:
        return None
    return {"not_before": _i(v.get("not_before")), "not_after": _i(v.get("not_after")),
            "subject_cn": _s(v.get("subject_cn")), "issuer_cn": _s(v.get("issuer_cn")),
            "self_issued": bool(v.get("self_issued")), "signature": _s(v.get("signature"), 64),
            "key": _s(v.get("key"), 32), "key_bits": _i(v.get("key_bits")),
            "san_dns": [_s(x) for x in (v.get("san_dns") or [])[:k8s_probe.MAX_SANS]
                        if isinstance(x, str)],
            "san_ip": _ips(v.get("san_ip")),
            "san_total": _i(v.get("san_total")), "san_truncated": bool(v.get("san_truncated"))}


def _tls_target(v) -> Optional[dict]:
    v = _d(v)
    port, state = _i(v.get("port")), v.get("state")
    if not v.get("service") or port is None or state not in _TLS_STATES:
        return None
    addr = v.get("address") if isinstance(v.get("address"), str) else ""
    if addr and k8s_probe.address_problem(addr):
        return None
    return {"service": _s(v.get("service")), "port": port, "address": addr,
            "via": _s(v.get("via"), 16), "state": state, "reason": _s(v.get("reason"), 300),
            "version": _s(v.get("version"), 16), "cipher": _s(v.get("cipher"), 64),
            "legacy": {k: v["legacy"][k] for k in k8s_probe.LEGACY_VERSIONS
                       if isinstance(v.get("legacy"), Mapping)
                       and v["legacy"].get(k) in _PROBE},
            "weak": {k: v["weak"][k] for k in k8s_probe.WEAK_SUITES
                     if isinstance(v.get("weak"), Mapping) and v["weak"].get(k) in _PROBE},
            "cert": _cert(v.get("cert"))}


def _ai_server(v) -> Optional[dict]:
    v = _d(v)
    if v.get("kind") not in k8s_probe.AI_KINDS or not v.get("namespace") or not v.get("pod"):
        return None
    addr = v.get("address") if isinstance(v.get("address"), str) else ""
    if addr and k8s_probe.address_problem(addr):
        addr = ""
    return {"namespace": _s(v.get("namespace"), 63), "pod": _s(v.get("pod")),
            "owner": _s(v.get("owner")), "container": _s(v.get("container"), 63),
            "kind": v["kind"], "image": _s(v.get("image")), "declared": bool(v.get("declared")),
            "address": addr, "port": _i(v.get("port")), "via": _s(v.get("via"), 16),
            "service": _s(v.get("service")), "confirmed": bool(v.get("confirmed")),
            "version": _s(v.get("version"), 64), "reachable": _b(v.get("reachable")),
            "list_status": _i(v.get("list_status")),
            "unauthenticated": _b(v.get("unauthenticated")),
            "same_namespace": bool(v.get("same_namespace")),
            "models": _i(v.get("models")), "reason": _s(v.get("reason"), 300)}


def _node_info(v) -> Optional[dict]:
    v = _d(v)
    name = v.get("name")
    if not isinstance(name, str) or not _NODE.match(name):
        return None
    return {"name": name, "uid": _s(v.get("uid"), 64), "internal_ips": _ips(v.get("internal_ips")),
            "os_image": _s(v.get("os_image")), "kernel": _s(v.get("kernel"), 128),
            "runtime": _s(v.get("runtime"), 128), "kubelet": _s(v.get("kubelet"), 64),
            "arch": _s(v.get("arch"), 16), "control_plane": bool(v.get("control_plane"))}


def _cluster_facts(f: Mapping) -> dict:
    tls, ai = _d(f.get("tls")), _d(f.get("ai"))
    nodes = [n for n in (_node_info(x) for x in _list(f.get("nodes"), "nodes", MAX_NODES)) if n]
    targets = [t for t in (_tls_target(x) for x in
                           _list(tls.get("targets"), "tls.targets", MAX_TLS_TARGETS)) if t]
    skipped = [{"service": _s(_d(x).get("service")), "reason": _s(_d(x).get("reason"), 300)}
               for x in _list(tls.get("skipped"), "tls.skipped", MAX_SKIPPED)]
    servers = [s for s in (_ai_server(x) for x in
                           _list(ai.get("servers"), "ai.servers", MAX_AI_SERVERS)) if s]
    t_total, t_cut = _total(tls, "targets", targets)
    s_total, s_cut = _total(tls, "skipped", skipped)
    a_total, a_cut = _total(ai, "servers", servers)
    reads = {k: _s(v, 200) for k, v in _d(f.get("reads")).items()
             if k in ("nodes", "pods", "services", "endpointslices")}
    return {"namespace": _s(f.get("namespace"), 63), "cluster_domain": _s(f.get("cluster_domain"), 128),
            "node_scan": bool(f.get("node_scan")), "reads": reads, "nodes": nodes,
            "nodes_listed": bool(f.get("nodes_listed")),
            "tls": {"state": _state(tls.get("state")), "reason": _s(tls.get("reason"), 300),
                    "targets": targets, "targets_total": t_total, "targets_truncated": t_cut,
                    "skipped": skipped, "skipped_total": s_total, "skipped_truncated": s_cut},
            "ai": {"state": _state(ai.get("state")), "reason": _s(ai.get("reason"), 300),
                   "servers": servers, "servers_total": a_total, "servers_truncated": a_cut}}


def _file_fact(v) -> dict:
    v = _d(v)
    state = v.get("state") if v.get("state") in _FILE_STATES else k8s_node_cis.UNREADABLE
    return {"state": state, "path": _s(v.get("path")), "mode": _i(v.get("mode")),
            "uid": _i(v.get("uid")), "gid": _i(v.get("gid")), "reason": _s(v.get("reason"), 200)}


def _kubelet_fact(v) -> dict:
    v = _d(v)
    cfg = {k: k8s_node_cis._scalar(val) for k, val in _d(v.get("config")).items()
           if k in k8s_node_cis.CONFIG_KEYS}
    flags = {k: _s(val, k8s_node_cis.MAX_VALUE) for k, val in _d(v.get("flags")).items()
             if k in k8s_node_cis.FLAGS and isinstance(val, str)}
    st = lambda x: x if x in _FILE_STATES else k8s_node_cis.UNREADABLE   # noqa: E731
    return {"config_state": st(v.get("config_state")), "config_path": _s(v.get("config_path")),
            "config": cfg, "flags_state": st(v.get("flags_state")), "flags": flags,
            "flags_source": [_s(x) for x in (v.get("flags_source") or [])[:16]
                             if isinstance(x, str)],
            "reason": _s(v.get("reason"), 300)}


def _node_facts(f: Mapping) -> dict:
    cis, imgs = _d(f.get("cis")), _d(f.get("images"))
    manifests = []
    for x in _list(imgs.get("manifests"), "images.manifests", MAX_MANIFESTS):
        x = _d(x)
        if not isinstance(x.get("digest"), str) or not _DIGEST.match(x["digest"]):
            continue
        manifests.append({"digest": x["digest"],
                          "aliases": [a for a in (x.get("aliases") or [])[:16]
                                      if isinstance(a, str) and _DIGEST.match(a)],
                          "state": _s(x.get("state"), 16), "reason": _s(x.get("reason"), 300)})
    m_total, m_cut = _total(imgs, "manifests", manifests)
    return {"os": _os(f.get("os")),
            "packages": _packages(_d(f.get("packages")), "packages.items", MAX_PACKAGES),
            "cis": {"state": _state(cis.get("state")), "reason": _s(cis.get("reason"), 300),
                    "files": {role: _file_fact(_d(cis.get("files")).get(role))
                              for role in k8s_node_cis.FILE_ROLES
                              if role in _d(cis.get("files"))},
                    "kubelet": _kubelet_fact(cis.get("kubelet"))},
            "images": {"state": _state(imgs.get("state")), "reason": _s(imgs.get("reason"), 300),
                       "content_store": _s(imgs.get("content_store")),
                       "manifests": manifests, "manifests_total": m_total,
                       "manifests_truncated": m_cut}}


def _image_facts(f: Mapping) -> dict:
    comps = _packages(_d(f.get("components")), "components.items", MAX_COMPONENTS)
    return {"aliases": [a for a in (f.get("aliases") or [])[:16]
                        if isinstance(a, str) and _DIGEST.match(a)],
            "os": _os(f.get("os")), "state": "scanned" if f.get("state") == "scanned" else "failed",
            "reason": _s(f.get("reason"), 300), "components": comps,
            "notes": _notes(f.get("notes"))}


@dataclass(frozen=True)
class Report:
    kind: str
    subject: str                      # "cluster", a node name, or a manifest digest
    window_start: int
    window_end: int
    interval: int
    complete: bool
    facts: dict
    node: str = ""                    # node batches: the host IP it declared
    received_at: int = 0


def reduce_batch(cluster_uid: str, body: Mapping) -> Report:
    """PURE. Validate one pushed batch and rebuild its facts from the allowlist. Raises
    ``RunnerBatchError`` (the API's 400) with the reason."""
    if not isinstance(body, Mapping):
        raise RunnerBatchError("a runner batch is a JSON object")
    kind = body.get("kind")
    if kind not in KINDS:
        raise RunnerBatchError(f"kind must be one of {', '.join(KINDS)}")
    w = _d(body.get("window"))
    start, end = _i(w.get("start")), _i(w.get("end"))
    if start is None or end is None or start <= 0 or end < start:
        raise RunnerBatchError("window.start and window.end must be epoch seconds, start <= end")
    interval = _i(body.get("interval"))
    if interval is None or not 300 <= interval <= 30 * 86400:
        raise RunnerBatchError("interval (the runner's schedule, in seconds) must be between "
                               "300 and 2592000")
    facts = _d(body.get("facts"))
    complete = bool(body.get("complete"))
    if kind == "cluster":
        if str(body.get("cluster_uid") or "").lower() != str(cluster_uid).lower():
            raise RunnerBatchError("the batch's cluster_uid is not this scope's cluster; "
                                   "the runner is pointed at the wrong scope")
        return Report(kind, "cluster", start, end, interval, complete, _cluster_facts(facts))
    if kind == "node":
        name = facts.get("node")
        if not isinstance(name, str) or not _NODE.match(name):
            raise RunnerBatchError("facts.node must be the node's name")
        host_ip = facts.get("host_ip") if isinstance(facts.get("host_ip"), str) else ""
        if not host_ip or k8s_probe.address_problem(host_ip):
            raise RunnerBatchError("facts.host_ip must be the node's IP address")
        return Report(kind, name, start, end, interval, complete, _node_facts(facts),
                      node=host_ip)
    digest = facts.get("digest")
    if not isinstance(digest, str) or not _DIGEST.match(digest):
        raise RunnerBatchError("facts.digest must be the image manifest's sha256 digest")
    name = facts.get("node") if isinstance(facts.get("node"), str) else ""
    return Report(kind, digest, start, end, interval, complete,
                  dict(_image_facts(facts), node=name if _NODE.match(name or "-") else ""))


# ── assembly: what a scan reads ──────────────────────────────────────────────
def fresh_for(interval: int) -> int:
    return max(MIN_FRESH, min(MAX_FRESH, STALE_INTERVALS * int(interval or 0)))


def _age(now: int, t: int) -> str:
    d = max(0, now - t)
    return f"{d // 86400} day(s)" if d >= 86400 else f"{d // 3600} hour(s)"


@dataclass
class NodeView:
    name: str
    info: dict
    report: Optional[Report] = None
    gap: str = ""                     # why there is no current report for it


@dataclass
class RunnerFacts:
    """What the hub holds for one cluster, current as of ``now``. ``state`` is ``unread``
    when no runner has ever reported."""
    state: str
    cluster: Optional[Report] = None
    cluster_gap: str = ""
    nodes: Dict[str, NodeView] = field(default_factory=dict)
    images: Dict[str, Report] = field(default_factory=dict)       # digest or alias -> report
    unmatched: List[str] = field(default_factory=list)            # node reports not vouched for
    now: int = 0

    @property
    def node_scan(self) -> bool:
        return bool(self.cluster and self.cluster.facts.get("node_scan"))

    @property
    def tls(self) -> Mapping:
        return (self.cluster.facts.get("tls") if self.cluster else None) or {}

    @property
    def ai(self) -> Mapping:
        return (self.cluster.facts.get("ai") if self.cluster else None) or {}

    def image(self, digest: str) -> Optional[Report]:
        return self.images.get(digest)


UNREAD = RunnerFacts(state="unread")


def assemble(reports: Iterable[Report], now: int) -> RunnerFacts:
    """PURE. ``RunnerFacts`` from every stored report for one cluster scope."""
    reports = list(reports or ())
    if not reports:
        return RunnerFacts(state="unread", now=now)
    out = RunnerFacts(state="read", now=now)
    cluster = next((r for r in reports if r.kind == "cluster"), None)

    def current(r: Report) -> bool:
        return now - int(r.received_at or r.window_end) <= fresh_for(r.interval)

    if cluster is None:
        out.cluster_gap = ("the cluster runner (the CronJob) has not reported, so the nodes "
                           "and Services it would list are unknown")
    elif not current(cluster):
        out.cluster_gap = (f"the cluster runner last reported {_age(now, cluster.received_at)} "
                           f"ago, more than three of its intervals; its facts are not used")
    else:
        out.cluster = cluster
    node_reports = {r.subject: r for r in reports if r.kind == "node"}
    if out.cluster is not None:
        listed = {n["name"]: n for n in out.cluster.facts.get("nodes") or []}
        for name, info in sorted(listed.items()):
            view = NodeView(name, info)
            r = node_reports.get(name)
            if not out.node_scan:
                view.gap = ("the runner's node scan is not enabled (nodeScan.enabled in "
                            f"{RUNNER_CHART})")
            elif r is None:
                view.gap = "the node has not reported (its node-scan pod is not running there)"
            elif r.node not in (info.get("internal_ips") or []):
                view.gap = (f"the node report came from {r.node}, which is not an internal IP "
                            f"the API lists for {name}; it is not used")
            elif not current(r):
                view.gap = f"the node last reported {_age(now, r.received_at)} ago"
            else:
                view.report = r
            out.nodes[name] = view
        out.unmatched = sorted(set(node_reports) - set(listed))
    # Aliases first (the newest report wins one), then each report under its own digest: an
    # alias never displaces an image's own report, so a batch for another image (an index
    # two manifests share, or a forged one) cannot answer for this one.
    images = sorted((r for r in reports if r.kind == "image" and current(r)),
                    key=lambda r: (r.received_at, r.subject))
    for r in images:
        for a in r.facts.get("aliases") or []:
            out.images[a] = r
    for r in images:
        out.images[r.subject] = r
    return out


def node_unread(report: Optional[Report]) -> List[str]:
    """PURE. What a node's current report says it could NOT read, as ``"<part>: <why>"``:
    the same four parts the runner's own ``complete`` flag is the conjunction of. Empty for
    a report that read everything it was asked to (or for no report: ``NodeView.gap`` says
    that)."""
    if report is None:
        return []
    f = report.facts
    out = []
    pk, im = _d(f.get("packages")), _d(f.get("images"))
    kubelet = _d(_d(f.get("cis")).get("kubelet"))
    if pk.get("state") != "read":
        out.append(f"packages: {pk.get('reason') or pk.get('state') or 'not reported'}")
    if im.get("state") not in ("read", "off"):
        out.append(f"images: {im.get('reason') or im.get('state') or 'not reported'}")
    for part, key in (("kubelet config", "config_state"), ("kubelet flags", "flags_state")):
        if kubelet.get(key) == "unreadable":
            out.append(f"{part}: {kubelet.get('reason') or 'unreadable'}")
    return out


def reports_summary(facts: RunnerFacts) -> dict:
    """What ``GET /scopes/{uid}/k8s-runner`` shows: per node, whether it is current, and
    whether the report it sent was complete. A node whose scan read nothing still
    ``reported``; ``complete`` and ``unread`` are what keep that from reading as covered."""
    c = facts.cluster
    return {
        "state": facts.state,
        "cluster": None if c is None else {
            "received_at": c.received_at, "window": [c.window_start, c.window_end],
            "interval": c.interval, "complete": c.complete, "node_scan": facts.node_scan,
            "tls_targets": len(facts.tls.get("targets") or []),
            "tls_skipped": len(facts.tls.get("skipped") or []),
            "ai_servers": len(facts.ai.get("servers") or [])},
        "cluster_gap": facts.cluster_gap,
        "nodes": [{"node": v.name, "reported": v.report is not None, "gap": v.gap,
                   "received_at": v.report.received_at if v.report else None,
                   "complete": v.report.complete if v.report else None,
                   "unread": node_unread(v.report)}
                  for v in facts.nodes.values()],
        "unmatched_node_reports": list(facts.unmatched),
        "images": len({id(r) for r in facts.images.values()}),
    }


def packages_of(rows: Sequence[Sequence[str]]):
    """The stored rows as ``aws_sidescan.Package`` objects, for the OSV matcher."""
    from engine import aws_sidescan
    return [aws_sidescan.Package(*[str(x) for x in r]) for r in rows or ()
            if len(r) == len(PACKAGE_FIELDS)]
