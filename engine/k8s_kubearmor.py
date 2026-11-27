"""Audit-mode KubeArmor policies proposed from a cluster's proven attack paths.

ACCUKNOX PARITY P3.6, FIRST SLICE: "for each choke point and each reachable, exploitable
CVE on a ranked path, propose the narrowest runtime policy that severs it". This slice
covers the in-cluster path the identity graph proves (``k8s_kiem.analyze``):

    pod --HAS_ROLE (holds its API token)--> service account --CAN_PRIVESC_TO--> cluster-admin

Its first hop is the pod holding the service account's token, so the narrowest runtime
rule watches that token being read. Each proposal is a ``KubeArmorPolicy`` in AUDIT mode:

* **It blocks nothing.** KubeArmor's policy specification says a policy's action defaults
  to Block, and its CRD sets no default, so ``action: Audit`` is written explicitly at the
  policy, the section and the rule. ``tests/test_k8s_kubearmor.py`` holds all three.
* **MonitorCloud applies nothing.** It writes a document; the customer reviews it and
  applies it with their own tooling. The read-only charter (D11) is unchanged, and an
  enforcement plane remains decision D17's.
* **It does not sever the path.** Audit records which processes read the token, which is
  what an operator needs before promoting a rule that allows only the legitimate reader.
  A proposal never says the path is cut.

What a proposal is checked against, and what it does not claim:

* The schema is KubeArmor's own CRD (``security.kubearmor.com/v1``, kind
  ``KubeArmorPolicy``, namespaced), vendored for the tests under
  ``tests/fixtures/kubearmor/``; every proposal is validated against it there.
* The selector is the pod's own labels less the four that Kubernetes' controllers set per
  revision or instance (``REVISION_LABELS``), so a rollout does not orphan the policy.
  Each proposal lists every pod in the namespace the selector matches today: a selector
  that also matches pods off the path is shown, never hidden.
* A pod with no usable labels gets no policy, and says why.
* The token directory is the one this repository already reads in-cluster
  (``cnapp_cluster_runner.SA_DIR``, held equal by the tests). KubeArmor matches the
  path a process opens; whether an image reaches it through a link (``/var/run`` to
  ``/run``) is not known from here, so each proposal says to confirm the audit log names
  the reads before promoting.
* Paths that leave the cluster through a workload identity (IRSA, Azure workload
  identity) read a different, projected token, and are joined in the hub, after this
  runs. This slice proposes only for the in-cluster path ``k8s_kiem`` proves, which ends
  at cluster-admin; it writes no rule for a token file it has not sourced.
"""
from __future__ import annotations

import hashlib
from typing import Dict, Iterable, List, Mapping, Optional

API_VERSION = "security.kubearmor.com/v1"
KIND = "KubeArmorPolicy"
AUDIT = "Audit"
#: The service-account token directory, the one engine/cnapp_cluster_runner.py reads
#: in-cluster (its SA_DIR; tests/test_k8s_kubearmor.py holds the two equal). Not
#: imported: nothing the hub runs may import the cluster runner (Section H of
#: tests/test_zero_telemetry.py). The CRD's ``dir`` must end in "/".
TOKEN_DIR = "/var/run/secrets/kubernetes.io/serviceaccount/"
TAGS = ("MonitorCloud", "attack-path")

#: Labels Kubernetes' own controllers put on a pod for ONE revision or ONE instance. A
#: selector that kept one would match only the pods of today's rollout (or a single
#: replica). Each is named on the Kubernetes documentation pages for well-known labels,
#: Deployments, StatefulSets and Jobs; a label not on this list stays in the selector,
#: and the proposal's ``selects`` list shows what it matches.
REVISION_LABELS = frozenset({
    "pod-template-hash",                          # Deployment -> ReplicaSet -> pods
    "statefulset.kubernetes.io/pod-name",         # one StatefulSet pod
    "apps.kubernetes.io/pod-index",               # one StatefulSet ordinal
    "batch.kubernetes.io/job-completion-index",   # one Indexed Job completion
})

NOT_PROPOSED_NO_LABELS = ("the pod carries no label a policy could select it by (only "
                          "per-revision labels, or none)")
CONFIRM = ("Audit only: this records every read of the service-account token and blocks "
           "nothing. Before promoting, confirm the audit log names the token reads (an "
           "image that reaches it through a link may log another path) and add the "
           "legitimate reader as fromSource.")


def selector_labels(labels: Optional[Mapping[str, str]]) -> Dict[str, str]:
    """The pod's labels a policy can select it by: all of them less REVISION_LABELS."""
    return {k: v for k, v in sorted((labels or {}).items())
            if k not in REVISION_LABELS and isinstance(v, str)}


def _matches(selector: Mapping[str, str], labels: Optional[Mapping[str, str]]) -> bool:
    have = labels or {}
    return all(have.get(k) == v for k, v in selector.items())


def _severity(score: float) -> int:
    """The path's 0-100 score on KubeArmor's 1-10 scale (the CRD's minimum and maximum)."""
    return max(1, min(10, int(-(-float(score or 0) // 10))))


def _name(pod_id: str) -> str:
    digest = hashlib.sha256(pod_id.encode("utf-8")).hexdigest()[:12]
    return f"monitorcloud-audit-sa-token-{digest}"


def policy_name(pod_id: str) -> str:
    """The name of the policy proposed for the pod ``pod_id`` (its graph node id), so a
    detection on that pod can be matched to its proposal exactly."""
    return _name(pod_id)


def policy(namespace: str, selector: Mapping[str, str], score: float, pod: str,
           service_account: str, pod_id: str) -> dict:
    """One audit-mode policy watching the service-account token directory."""
    message = (f"MonitorCloud: {namespace}/{pod} read its service account's token "
               f"({service_account}), the first hop of a proven path to cluster-admin")
    return {
        "apiVersion": API_VERSION,
        "kind": KIND,
        "metadata": {"name": _name(pod_id), "namespace": namespace},
        "spec": {
            "selector": {"matchLabels": dict(selector)},
            "action": AUDIT,
            "severity": _severity(score),
            "message": message,
            "tags": list(TAGS),
            "file": {
                "action": AUDIT,
                "matchDirectories": [
                    {"dir": TOKEN_DIR, "recursive": True, "action": AUDIT},
                ],
            },
        },
    }


def _hop(path, kind: str):
    for src, dst, k in (path.get("edges") if isinstance(path, dict) else path.edges):
        if k == kind:
            yield src, dst


def propose(graph, paths: Iterable, pods: Optional[List[dict]] = None) -> List[dict]:
    """One proposal per pod that enters a proven in-cluster path to cluster-admin.

    ``graph`` is the identity graph ``k8s_kiem.analyze`` built (its pod nodes carry
    ``namespace``, ``name``, ``service_account`` and ``labels``); ``paths`` its ranked
    paths; ``pods`` the collection's pod list, read only to say what a selector matches.
    Ordered by the best path the pod enters, then by pod id."""
    best: Dict[str, dict] = {}
    for path in paths:
        d = path if isinstance(path, dict) else path.to_dict()
        if d.get("terminal_kind") != "admin":
            continue
        for src, _dst in _hop(d, "HAS_ROLE"):
            node = graph.node(src) if graph is not None else None
            if not node or node.get("kind") != "KubePod":
                continue
            row = best.setdefault(src, {"pod_id": src, "props": node.get("props") or {},
                                        "score": 0.0, "paths": 0})
            row["paths"] += 1
            row["score"] = max(row["score"], float(d.get("score") or 0))
    out = []
    for row in sorted(best.values(), key=lambda r: (-r["score"], r["pod_id"])):
        props = row["props"]
        ns, name = props.get("namespace") or "", props.get("name") or ""
        sa = props.get("service_account") or ""
        sel = selector_labels(props.get("labels"))
        rec = {"pod": row["pod_id"], "namespace": ns, "name": name,
               "service_account": sa, "paths": row["paths"], "score": row["score"],
               "mode": AUDIT}
        if not sel:
            rec.update(policy=None, reason=NOT_PROPOSED_NO_LABELS)
        else:
            selects = sorted(
                (p.get("metadata") or {}).get("name", "?") for p in (pods or [])
                if (p.get("metadata") or {}).get("namespace") == ns
                and _matches(sel, (p.get("metadata") or {}).get("labels")))
            rec.update(policy=policy(ns, sel, row["score"], name, sa, row["pod_id"]),
                       selects=selects, note=CONFIRM)
        out.append(rec)
    return out
