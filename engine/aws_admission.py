#!/usr/bin/env python3
"""aws_admission.py — the K8s admission-control decision engine (opt-in in-cluster SKU).

MonitorCloud is agentless by default. For teams that accept an in-cluster component, this is
the decision brain of a ValidatingAdmissionWebhook: given the object the API server is
about to admit (a Pod, or a workload whose template is a Pod), it evaluates it against a
policy and returns allow / deny + reasons — KSPM enforced at admission time, so a
privileged or host-namespaced pod is stopped BEFORE it runs, not just flagged after.

Pure and stdlib-only (no network primitive, no K8s client — it decides over the plain
AdmissionReview dict the webhook forwards). It never calls the cluster; the in-cluster
webhook pod (deploy/admission/) does the mTLS dance with the API server and forwards the
object here. Rule parity with aws_kube's CIS 4.2.x pod-escape checks, re-implemented
standalone so the decision path stays dependency-free and fast.
"""
from __future__ import annotations

from typing import Dict, List, Optional

#: Capabilities that grant node-escape / kernel reach — a container adding any is denied.
#: ``ALL`` is every capability at once; the scanner's set always had it, this one did not, so
#: the webhook admitted the pod the scanner then flagged. Must stay a superset of
#: ``AWSLiveScanner._DANGEROUS_CAPS`` (test_phase_minus1_defects pins that).
DANGEROUS_CAPS = frozenset({"ALL", "NET_ADMIN", "SYS_ADMIN", "SYS_PTRACE", "SYS_MODULE",
                            "SYS_BOOT", "SYS_RAWIO", "BPF", "DAC_READ_SEARCH", "NET_RAW",
                            "SYS_CHROOT"})

#: Workload kinds whose Pod template lives at a known path.
_TEMPLATE_KINDS = frozenset({"Deployment", "StatefulSet", "DaemonSet", "ReplicaSet",
                             "ReplicationController", "Job"})

#: The shipped default policy. mode: enforce (deny blocks) | warn (deny -> warning, admit)
#: | dryrun (audit only, admit). allowed_registries empty = any registry allowed.
DEFAULT_POLICY: dict = {
    "mode": "enforce",
    "allowed_registries": [],
    "require_resource_limits": True,     # WARN when a container has no cpu/memory limit
    "warn_latest_tag": True,             # WARN on :latest / untagged / no-digest images
    "warn_automount_sa": True,           # WARN when the SA token is auto-mounted (the default)
}

_MODES = ("enforce", "warn", "dryrun")


def normalize_policy(policy: Optional[dict]) -> dict:
    p = dict(DEFAULT_POLICY)
    if policy:
        if not isinstance(policy, dict):
            raise ValueError("admission policy must be an object")
        unknown = sorted(set(policy) - set(DEFAULT_POLICY))
        if unknown:
            raise ValueError("unknown admission policy key(s): %s" % unknown)
        p.update(policy)
    if p["mode"] not in _MODES:
        raise ValueError("mode must be one of %s" % (_MODES,))
    p["allowed_registries"] = [str(r) for r in (p.get("allowed_registries") or [])]
    return p


def _pod_spec(obj: dict) -> dict:
    """Extract the Pod spec from the admitted object (Pod, workload template, or CronJob)."""
    kind = obj.get("kind")
    spec = obj.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec") or {}
    if kind in _TEMPLATE_KINDS:
        return (spec.get("template") or {}).get("spec") or {}
    # best-effort: a template if present, else the spec itself
    return (spec.get("template") or {}).get("spec") or spec


def _all_containers(podspec: dict) -> List[dict]:
    return ((podspec.get("containers") or []) + (podspec.get("initContainers") or [])
            + (podspec.get("ephemeralContainers") or []))


def _registry_of(image: str) -> str:
    """The registry host of an image ref (the part before the first '/' when it looks like
    a host, else '' = Docker Hub implicit)."""
    if not image:
        return ""
    first = image.split("/", 1)[0]
    return first if ("." in first or ":" in first or first == "localhost") else ""


def _image_unpinned(image: str) -> bool:
    if not image:
        return True
    if "@sha256:" in image:
        return False
    tag = image.rsplit("/", 1)[-1]
    return ":" not in tag or image.endswith(":latest")


def evaluate(obj: dict, policy: Optional[dict] = None) -> dict:
    """Decide whether to admit ``obj``. Returns
    ``{allowed, mode, kind, name, namespace, denials[], warnings[]}``. A denial blocks only
    in ``enforce`` mode; in ``warn``/``dryrun`` denials are reported as warnings and the
    object is admitted (so an operator can roll the policy out safely)."""
    p = normalize_policy(policy)
    meta = (obj or {}).get("metadata") or {}
    podspec = _pod_spec(obj or {})
    denials: List[str] = []
    warnings: List[str] = []

    for host in ("hostNetwork", "hostPID", "hostIPC"):
        if podspec.get(host):
            denials.append(f"{host} is set — shares the node namespace")
    for v in podspec.get("volumes") or []:
        hp = v.get("hostPath")
        if hp:
            denials.append(f"hostPath mount {hp.get('path') or '?'} — node filesystem access")

    allowed_regs = p["allowed_registries"]
    for c in _all_containers(podspec):
        cname = c.get("name", "?")
        sc = c.get("securityContext") or {}
        if sc.get("privileged"):
            denials.append(f"container {cname} is privileged")
        if sc.get("allowPrivilegeEscalation") is True:
            warnings.append(f"container {cname} allows privilege escalation")
        add = {str(x).replace("CAP_", "").upper() for x in ((sc.get("capabilities") or {}).get("add") or [])}
        risky = sorted(add & DANGEROUS_CAPS)
        if risky:
            denials.append(f"container {cname} adds dangerous capabilities {risky}")
        if sc.get("runAsNonRoot") is not True:
            warnings.append(f"container {cname} is not pinned runAsNonRoot")
        if sc.get("readOnlyRootFilesystem") is not True:
            warnings.append(f"container {cname} has a writable root filesystem")
        image = c.get("image") or ""
        if allowed_regs and _registry_of(image) not in allowed_regs:
            denials.append(f"container {cname} image {image!r} is not from an allowed registry")
        if p["warn_latest_tag"] and _image_unpinned(image):
            warnings.append(f"container {cname} image {image!r} is not pinned to a digest/tag")
        if p["require_resource_limits"] and not ((c.get("resources") or {}).get("limits")):
            warnings.append(f"container {cname} has no resource limits")

    if p["warn_automount_sa"] and podspec.get("automountServiceAccountToken") is not False:
        warnings.append("the service-account token is auto-mounted (set automountServiceAccountToken: false)")

    admit = (p["mode"] != "enforce") or not denials
    if p["mode"] in ("warn", "dryrun"):
        warnings = denials + warnings      # surface would-be denials without blocking
        denials = []
    return {"allowed": admit, "mode": p["mode"],
            "kind": obj.get("kind"), "name": meta.get("name"),
            "namespace": meta.get("namespace"), "denials": denials, "warnings": warnings}


def decision_message(d: dict) -> str:
    if d["denials"]:
        return "MonitorCloud admission: DENIED — " + "; ".join(d["denials"])
    if d["warnings"]:
        return "MonitorCloud admission: admitted with warnings"
    return "MonitorCloud admission: admitted"


def admission_response(review: dict, policy: Optional[dict] = None) -> dict:
    """Decide over a full AdmissionReview and build the AdmissionReview RESPONSE the API
    server expects: ``{apiVersion, kind, response:{uid, allowed, status:{message}, warnings[]}}``.
    The injected webhook pod returns this verbatim."""
    req = (review or {}).get("request") or {}
    d = evaluate(req.get("object") or {}, policy)
    resp = {"uid": req.get("uid", ""), "allowed": bool(d["allowed"])}
    if d["warnings"]:
        resp["warnings"] = d["warnings"]
    if not d["allowed"]:
        resp["status"] = {"message": decision_message(d)}
    return {"apiVersion": review.get("apiVersion", "admission.k8s.io/v1"),
            "kind": "AdmissionReview", "response": resp, "_decision": d}
