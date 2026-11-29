"""What a cluster holds, per namespace and per workload, as the Clusters screen shows it.

Built at scan time from the reads ``engine/k8s_source`` already makes and the scan's own
results, and stored with the scan (``K8sScan.cluster_inventory``). Nothing here is read
from the cluster a second time.

* **Namespaces**: every namespace listed, with how many pods and workloads run in it and
  how many of the scan's failing results name an object in it.
* **Workloads**: a pod's controller, from its ``metadata.ownerReferences`` (the entry with
  ``controller: true``, else the first). A Deployment's pods are owned by a ReplicaSet;
  Kubernetes documents that "the name of the ReplicaSet is always formatted as
  [DEPLOYMENT-NAME]-[HASH]" and that "the HASH string is the same as the
  pod-template-hash label", so a ReplicaSet whose name ends in ``-<pod-template-hash>``
  of its pod is shown as that Deployment, marked ``inferred_from`` the ReplicaSet. Any
  other owner is shown as itself; a pod with no owner is its own workload.
* **Nodes** (decision D37): the count, how many report the ``Ready`` condition as
  ``True``, ``False`` or ``Unknown``, how many are ``spec.unschedulable`` (cordoned), and
  the ``status.nodeInfo.kubeletVersion`` values, as Kubernetes' Node reference and node
  status pages give the fields; and ``node_identity``, how many nodes name each kind of
  cloud instance in ``spec.providerID`` and how many name none, with the reasons
  (``engine/k8s_nodes``). Nothing else of a node is kept.

NEVER A FALSE ZERO. A list the scan did not read is ``None`` in ``counts`` with the reason
in ``gaps``; a cluster scanned before this module has no inventory at all, and the hub says
so. Long lists are cut with the cut declared (``*_total``, ``*_truncated``). Pure.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional, Tuple

from engine import k8s_core as C, k8s_nodes

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
NAMESPACE_CAP = 500
WORKLOAD_CAP = 2000
#: Running image references kept, and pods named per reference; past either the cut is
#: declared.
RUNNING_IMAGE_CAP = 2000
PODS_PER_IMAGE_CAP = 50
VERSION = 1


def _meta(obj) -> dict:
    return (obj.get("metadata") or {}) if isinstance(obj, dict) else {}


def workload_of(pod: dict) -> Tuple[str, str, Optional[str]]:
    """(kind, name, inferred_from) of the workload a pod belongs to."""
    meta = _meta(pod)
    refs = [r for r in meta.get("ownerReferences") or () if isinstance(r, dict)]
    owner = next((r for r in refs if r.get("controller") is True), refs[0] if refs else None)
    if owner is None or not owner.get("kind") or not owner.get("name"):
        return "Pod", str(meta.get("name") or "?"), None
    kind, name = str(owner["kind"]), str(owner["name"])
    if kind == "ReplicaSet":
        h = str((meta.get("labels") or {}).get("pod-template-hash") or "")
        if h and name.endswith(f"-{h}") and len(name) > len(h) + 1:
            return "Deployment", name[: -len(h) - 1], f"ReplicaSet {name}"
    return kind, name, None


def _parse(resource: str, uid: str) -> Optional[Tuple[str, str, str]]:
    """(namespace, kind, name) of a result's resource id, ``k8s:{uid}:{ns|_}:{Kind}:{name}``
    (``k8s_source.node_id``); None for anything else or another cluster's id."""
    prefix = f"k8s:{uid}:"
    if not str(resource).startswith(prefix):
        return None
    parts = str(resource)[len(prefix):].split(":", 2)
    if len(parts) != 3:
        return None
    ns, kind, name = parts
    return (None if ns == "_" else ns), kind, name


def _sev() -> Dict[str, int]:
    return {s: 0 for s in SEVERITIES}


def _capped(rows: List[dict], cap: int, key: str) -> dict:
    return {key: rows[:cap], f"{key}_total": len(rows), f"{key}_truncated": len(rows) > cap}


def _nodes(items: Optional[List[dict]]) -> Optional[dict]:
    if items is None:
        return None
    ready = {"True": 0, "False": 0, "Unknown": 0}
    unschedulable, versions = 0, {}
    for n in items:
        if not isinstance(n, dict):
            continue
        cond = next((c for c in ((n.get("status") or {}).get("conditions") or ())
                     if isinstance(c, dict) and c.get("type") == "Ready"), None)
        state = str((cond or {}).get("status") or "Unknown")
        ready[state if state in ready else "Unknown"] += 1
        if (n.get("spec") or {}).get("unschedulable") is True:
            unschedulable += 1
        v = str(((n.get("status") or {}).get("nodeInfo") or {}).get("kubeletVersion") or "")
        versions[v or "not stated"] = versions.get(v or "not stated", 0) + 1
    return {"ready": ready["True"], "not_ready": ready["False"], "unknown": ready["Unknown"],
            "unschedulable": unschedulable,
            "kubelet_versions": dict(sorted(versions.items()))}


def inventory(collection, results: Iterable, uid: str) -> dict:
    """The stored inventory of one cluster scan (see the module docstring)."""
    get = collection.get
    gaps = {n: (collection.explain(n) if n in collection.not_evaluated
                else f"the scan did not list {n}")
            for n in ("namespaces", "pods", "nodes") if get(n) is None}
    namespaces, pods, nodes = get("namespaces"), get("pods"), get("nodes")

    workloads: Dict[Tuple[str, str, str], dict] = {}
    pod_owner: Dict[Tuple[str, str], Tuple[str, str, str]] = {}
    for p in pods or ():
        meta = _meta(p)
        ns = str(meta.get("namespace") or "default")
        kind, name, inferred = workload_of(p)
        key = (ns, kind, name)
        w = workloads.setdefault(key, {"namespace": ns, "kind": kind, "name": name,
                                       "pods": 0, "findings": _sev(), "failing": 0,
                                       **({"inferred_from": inferred} if inferred else {})})
        w["pods"] += 1
        pod_owner[(ns, str(meta.get("name") or ""))] = key

    ns_rows: Dict[str, dict] = {}
    for n in namespaces or ():
        name = str(_meta(n).get("name") or "")
        if name:
            ns_rows[name] = {"name": name, "system": C.is_system_namespace(name),
                             "pods": 0 if pods is not None else None,
                             "workloads": 0 if pods is not None else None,
                             "findings": _sev(), "failing": 0}
    for (ns, _, _), w in workloads.items():
        row = ns_rows.setdefault(ns, {"name": ns, "system": C.is_system_namespace(ns),
                                      "pods": 0, "workloads": 0, "findings": _sev(),
                                      "failing": 0, "listed": False})
        row["pods"] += w["pods"]
        row["workloads"] += 1

    for r in results:
        if getattr(r, "status", "") != "FAIL":
            continue
        at = _parse(getattr(r, "resource", ""), uid)
        if at is None or at[0] is None:
            continue
        ns, kind, name = at
        sev = getattr(r, "severity", "") or ""
        targets = []
        if ns in ns_rows:
            targets.append(ns_rows[ns])
        key = pod_owner.get((ns, name)) if kind == "Pod" else (ns, kind, name)
        if key in workloads:
            targets.append(workloads[key])
        for t in targets:
            t["failing"] += 1
            if sev in t["findings"]:
                t["findings"][sev] += 1

    nss = sorted(ns_rows.values(), key=lambda x: (-x["failing"], x["system"], x["name"]))
    wls = sorted(workloads.values(), key=lambda x: (-x["failing"], x["namespace"], x["kind"],
                                                    x["name"]))
    return {"version": VERSION,
            "counts": {"namespaces": len(ns_rows) if namespaces is not None else None,
                       "pods": len(pods) if pods is not None else None,
                       "workloads": len(workloads) if pods is not None else None,
                       "nodes": len(nodes) if nodes is not None else None},
            "gaps": gaps,
            "nodes": _nodes(nodes),
            # which cloud instances the nodes are (engine/k8s_nodes); None when unread
            "node_identity": k8s_nodes.summary(nodes),
            **_capped(nss, NAMESPACE_CAP, "namespaces"),
            **_capped(wls, WORKLOAD_CAP, "workloads"),
            "running_images": _running_images(pods)}


def _running_images(pods) -> Optional[dict]:
    """The images the pods run, by the ``imageID`` each container status reports
    (``<repository>@sha256:...``, the registry plane's image identity; parsed once, in
    ``k8s_runner_checks.running_images``), with the pods running each. None when the pods
    were not read: then no image is known to run or not to run."""
    if pods is None:
        return None
    from engine.k8s_runner_checks import running_images
    refs, nodigest = running_images(pods)
    rows = [{"ref": ref, "digest": ref.split("@", 1)[1],
             "repository": ref.split("@", 1)[0],
             "pods": sorted(who)[:PODS_PER_IMAGE_CAP], "pods_total": len(who)}
            for ref, who in sorted(refs.items())]
    return {"images": rows[:RUNNING_IMAGE_CAP], "images_total": len(rows),
            "images_truncated": len(rows) > RUNNING_IMAGE_CAP,
            # a running container whose status names no digest cannot be matched
            "no_digest": len(nodigest)}
