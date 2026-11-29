#!/usr/bin/env python3
"""cnapp_iac_k8s.py — Kubernetes IaC checks: manifests and Terraform ``kubernetes_*`` (P1.3).

The live ``K8S-*`` checks decide a running pod with ``k8s_core``: ``pod_primitives`` (what
the spec lets a container do on its node), ``secret_env_refs``, ``pod_service_account``, and
``evaluate_rbac`` over the RBAC objects. A manifest is the same object before it is applied,
so the same functions decide it: a Deployment's pod template IS the spec its pods will run.
The ids, severities and CIS Kubernetes citations are the live checks' own.

Sources, all reduced to the manifest shape before any check runs:
  * YAML or JSON manifests (``List`` objects expanded), including the rendered output of
    Helm and Kustomize, which ``cnapp_iac`` admits only once no ``{{ }}`` is left in it;
  * Terraform ``kubernetes_*`` resources (the provider's snake_case blocks, each repeated
    block a list item: ``container`` -> ``containers``), and ``kubernetes_manifest``, whose
    ``manifest`` is already the object. The kubernetes provider defaults ``namespace`` to
    ``default``, so a Terraform workload with no namespace IS in the default namespace,
    where a YAML manifest with none is not established (``kubectl -n`` decides it).

Like the live checks, workloads in the system namespaces (``kube-*``) are not judged, and
neither are the RBAC grants Kubernetes creates for itself: the exact subjects it ships on
its own bindings (``k8s_rbac_defaults``), and roles carrying its bootstrap label.

One check has no live counterpart: ``IAC-K8S-01``, a container image with no tag or the
``latest`` tag (and no digest), so what runs is whatever the tag points at on the day.

Pure: no I/O.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from engine import k8s_checks, k8s_rbac_defaults
from engine import k8s_core as C
from engine import cnapp_iac as I
from engine.aws_codetocloud import Blocks, Unresolved

#: live check id -> (pod_primitives key, the live check's label), as k8s_checks wires them
POD_PRIMITIVES = {
    "K8S-POD-01": ("privileged", "privileged containers"),
    "K8S-POD-02": ("host_pid", "shares the node's process namespace"),
    "K8S-POD-03": ("host_ipc", "shares the node's IPC namespace"),
    "K8S-POD-04": ("host_network", "uses the node's network"),
    "K8S-POD-05": ("privilege_escalation", "containers that allow privilege escalation"),
    "K8S-POD-06": ("root", "containers that may run as root"),
    "K8S-POD-07": ("net_raw", "containers that keep NET_RAW"),
    "K8S-POD-08": ("capabilities", "added capabilities"),
    "K8S-POD-09": ("host_process", "Windows HostProcess containers"),
    "K8S-POD-10": ("host_path", "hostPath volumes"),
    "K8S-POD-11": ("host_port", "containers with a hostPort"),
    "K8S-POD-12": ("seccomp", "containers with no seccomp profile"),
}
TITLES = {
    "K8S-POD-01": "Container runs privileged",
    "K8S-POD-02": "Pod shares the node's process namespace (hostPID)",
    "K8S-POD-03": "Pod shares the node's IPC namespace (hostIPC)",
    "K8S-POD-04": "Pod uses the node's network (hostNetwork)",
    "K8S-POD-05": "Container allows privilege escalation",
    "K8S-POD-06": "Container may run as root",
    "K8S-POD-07": "Container does not drop NET_RAW",
    "K8S-POD-08": "Container adds Linux capabilities",
    "K8S-POD-09": "Windows container runs as HostProcess",
    "K8S-POD-10": "Pod mounts a hostPath volume",
    "K8S-POD-11": "Container binds a hostPort",
    "K8S-POD-12": "Container runs without a seccomp profile",
    "K8S-SEC-01": "Container takes a Secret as environment variables",
    "K8S-SA-01": "Default service account automounts its token",
    "K8S-SA-02": "Pod runs as the default service account",
    "K8S-NS-01": "Workload runs in the default namespace",
    "K8S-RBAC-01": "Role bound to the anonymous or all-authenticated groups",
    "K8S-RBAC-02": "Binding grants cluster-wide administration",
    "K8S-RBAC-04": "Role or ClusterRole uses a wildcard",
}
LIVE_IDS = tuple(TITLES)
IMAGE_CHECK = "IAC-K8S-01"

for _fmt in (I.KUBERNETES, I.TERRAFORM):
    for _cid in LIVE_IDS:
        if _cid not in k8s_checks.CHECKS:
            raise ValueError(f"{_cid} is not a live Kubernetes check")
        I.define(_fmt, _cid, TITLES[_cid], provider="kubernetes", live=k8s_checks.DEFS[_cid])
    I.define(_fmt, IMAGE_CHECK, "Container image is not pinned (no tag, or :latest)",
             provider="kubernetes", severity="MEDIUM", cwe="CWE-1104",
             remediation="Pin the image to a version tag, or better a digest "
                         "(image: registry/app@sha256:...).",
             risk="An image with no tag or the latest tag runs whatever the tag points at "
                  "when the pod starts. A rebuilt or replaced image reaches production "
                  "without a manifest change, nothing records which build is running, and "
                  "a rollback cannot name the build to return to.")

#: kind -> the path to its pod template
WORKLOADS: Dict[str, Tuple[str, ...]] = {
    "Pod": (), "Deployment": ("spec", "template"), "StatefulSet": ("spec", "template"),
    "DaemonSet": ("spec", "template"), "ReplicaSet": ("spec", "template"),
    "ReplicationController": ("spec", "template"), "Job": ("spec", "template"),
    "CronJob": ("spec", "jobTemplate", "spec", "template"),
}


@dataclass(frozen=True)
class Obj:
    """One Kubernetes object to judge, wherever it came from."""
    fmt: str                   # kubernetes | terraform
    file: str
    line: int
    label: str                 # the resource name a finding shows
    doc: Mapping
    #: the namespace when the source fixes it, None when it does not (a YAML manifest
    #: with no namespace lands wherever it is applied)
    namespace: Optional[str]


def _get(d, *path):
    for p in path:
        if not isinstance(d, Mapping):
            return None
        d = d.get(p)
    return d


def _label(doc: Mapping, ns: Optional[str]) -> str:
    name = _get(doc, "metadata", "name") or "?"
    return f"{doc.get('kind')}/{ns + '/' if ns else ''}{name}"


# ═══════════════════════════════════════════════════════════════════════════════
#  The checks
# ═══════════════════════════════════════════════════════════════════════════════
def _image_unpinned(image) -> Optional[str]:
    if not isinstance(image, str) or isinstance(image, Unresolved) or not image.strip():
        return None
    img = image.strip()
    if "@sha256:" in img or "@sha512:" in img:
        return None
    last = img.rsplit("/", 1)[-1]
    if ":" not in last:
        return "no tag"
    return "the latest tag" if last.rsplit(":", 1)[1] == "latest" else None


def _workload(o: Obj, sink: I.Sink) -> None:
    path = WORKLOADS[o.doc.get("kind")]
    template = _get(o.doc, *path) if path else o.doc
    if not isinstance(template, Mapping):
        return
    ns = o.namespace
    if C.is_system_namespace(ns):
        return
    spec = template.get("spec")
    if spec is not None and not isinstance(spec, (Mapping, Unresolved)):
        # Judging a malformed spec as an empty one would pass every pod check on it.
        sink.gap(o.file, o.fmt, f"{o.label}: the pod spec is not an object; not judged")
        return
    pod = {"metadata": {"namespace": ns, "name": _get(o.doc, "metadata", "name")},
           "spec": spec if spec is not None else {}}
    got, touched, err = I.run_live(C.pod_primitives, pod)
    if err:
        sink.gap(o.file, o.fmt, f"pod checks could not be evaluated on {o.label}: {err}")
        return
    for cid, (key, label) in POD_PRIMITIVES.items():
        if touched:
            sink.verdict(o.fmt, cid, o.file, o.line, o.label, ("FAIL", ""), touched)
            continue
        hit = got[key]
        if hit:
            where = ", ".join(hit) if isinstance(hit, list) else "the pod"
            sink.add(I.FAIL, o.fmt, cid, o.file, o.line, o.label, f"{label}: {where}")
    refs, touched, err = I.run_live(C.secret_env_refs, pod)
    if err:
        sink.gap(o.file, o.fmt, f"K8S-SEC-01 could not be evaluated on {o.label}: {err}")
    elif touched or refs:
        sink.verdict(o.fmt, "K8S-SEC-01", o.file, o.line, o.label,
                     ("FAIL", "Secrets taken as environment variables: " + ", ".join(refs or [])),
                     touched)
    sa, touched, err = I.run_live(C.pod_service_account, pod)
    if err:
        sink.gap(o.file, o.fmt, f"K8S-SA-02 could not be evaluated on {o.label}: {err}")
    elif touched or sa == "default":
        sink.verdict(o.fmt, "K8S-SA-02", o.file, o.line, o.label,
                     ("FAIL", "The pod runs as the default service account"), touched)
    if ns == "default":
        sink.add(I.FAIL, o.fmt, "K8S-NS-01", o.file, o.line, o.label,
                 "The workload runs in the default namespace")
    elif ns is None:
        sink.add(I.OPEN, o.fmt, "K8S-NS-01", o.file, o.line, o.label,
                 "not established: the manifest names no namespace, so it lands in "
                 "whichever one it is applied to (default, unless told otherwise)")
    containers = C.all_containers(pod) if not isinstance(pod["spec"], Unresolved) else []
    for c in containers:
        if not isinstance(c, Mapping):
            continue
        img = c.get("image")
        if isinstance(img, Unresolved):
            sink.add(I.OPEN, o.fmt, IMAGE_CHECK, o.file, o.line, o.label,
                     f"not established: the image is {I._show(img)}")
            continue
        why = _image_unpinned(img)
        if why:
            sink.add(I.FAIL, o.fmt, IMAGE_CHECK, o.file, o.line, o.label,
                     f"container {c.get('name') or '?'} runs {img} ({why})")


def _service_account(o: Obj, sink: I.Sink) -> None:
    if _get(o.doc, "metadata", "name") != "default" or C.is_system_namespace(o.namespace):
        return
    v = o.doc.get("automountServiceAccountToken")
    if isinstance(v, Unresolved):
        sink.add(I.OPEN, o.fmt, "K8S-SA-01", o.file, o.line, o.label,
                 f"not established: automountServiceAccountToken is {I._show(v)}")
    elif C.sa_automounts_token(o.doc):
        sink.add(I.FAIL, o.fmt, "K8S-SA-01", o.file, o.line, o.label,
                 f"The default service account in {o.namespace or 'its namespace'} mounts "
                 f"its token into every pod that uses it")


def _rbac(objs: Sequence[Obj], sink: I.Sink) -> None:
    """``evaluate_rbac`` over the RBAC objects of one source set, with bindings attributed
    to the object that makes them. Built-in roles (``cluster-admin``) are known by name."""
    by_kind: Dict[str, List[Obj]] = {}
    for o in objs:
        by_kind.setdefault(o.doc.get("kind"), []).append(o)

    def docs(kind, ns_fill=False):
        out = []
        for o in by_kind.get(kind, []):
            d = dict(o.doc)
            if ns_fill:
                d["metadata"] = {**(d.get("metadata") or {}), "namespace": o.namespace}
            out.append(d)
        return out

    def builtin(o: Obj) -> bool:
        labels = _get(o.doc, "metadata", "labels") or {}
        return isinstance(labels, Mapping) and \
            labels.get("kubernetes.io/bootstrapping") == "rbac-defaults"

    crs, roles = docs("ClusterRole"), docs("Role", ns_fill=True)
    for kind in ("ClusterRoleBinding", "RoleBinding"):
        for o in by_kind.get(kind, []):
            d = dict(o.doc)
            d["metadata"] = {**(d.get("metadata") or {}), "namespace": o.namespace}
            # The grants Kubernetes itself ships are left out by the table of them, never
            # by the bootstrap label, which a manifest may wear over any subject
            # (adversarial review 2026-11-22, K-1). A value that is not stated matches no
            # row, so it stays and is judged or left open below.
            subjects = d.get("subjects")
            if isinstance(subjects, list) and subjects:
                d["subjects"] = [s for s in subjects if not k8s_rbac_defaults.is_shipped(
                    d, s, kind == "ClusterRoleBinding")]
                if not d["subjects"]:
                    continue
            touched: List[str] = []
            tracked = I.track(d, touched)
            try:
                ev = C.evaluate_rbac(crs, [tracked] if kind == "ClusterRoleBinding" else [],
                                     roles, [tracked] if kind == "RoleBinding" else [])
            except Exception:                           # noqa: BLE001
                ev = None
            if touched or ev is None:
                for cid in ("K8S-RBAC-01", "K8S-RBAC-02"):
                    sink.add(I.OPEN, o.fmt, cid, o.file, o.line, o.label,
                             f"not established: depends on "
                             f"{I._show(touched[0]) if touched else 'an unreadable binding'}")
                continue
            for a in ev["anonymous"]:
                sink.add(I.FAIL, o.fmt, "K8S-RBAC-01", o.file, o.line, o.label,
                         f"{a['binding']} binds {a['role']} to {a['subject'].get('name')}"
                         + (" (an administrator role)" if a["admin"] else ""))
            for a in ev["cluster_admin"]:
                if C.is_system_account(a["subject"]):
                    continue        # a `system:` name is no exemption (K-4)
                sink.add(I.FAIL, o.fmt, "K8S-RBAC-02", o.file, o.line, o.label,
                         f"{a['binding']} gives {C.subject_label(a['subject'])} cluster-wide "
                         f"administration ({a['role']})")
    for kind in ("ClusterRole", "Role"):
        for o in by_kind.get(kind, []):
            name = str(_get(o.doc, "metadata", "name") or "")
            if builtin(o) or name.startswith("system:") or o.doc.get("aggregationRule"):
                continue
            got, touched, _ = I.run_live(C._rules_wildcard, o.doc.get("rules") or [])
            if touched or got:
                sink.verdict(o.fmt, "K8S-RBAC-04", o.file, o.line, o.label,
                             ("FAIL", f"{kind} {name} uses '*' in its rules"), touched)


def evaluate_objects(objs: Sequence[Obj], sink: I.Sink) -> None:
    rbac = []
    for o in objs:
        kind = o.doc.get("kind")
        if kind in WORKLOADS:
            _workload(o, sink)
        elif kind == "ServiceAccount":
            _service_account(o, sink)
        elif kind in ("ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding"):
            rbac.append(o)
    if rbac:
        _rbac(rbac, sink)


def evaluate_manifests(manifests: Sequence[Tuple[str, Mapping, int]], sink: I.Sink) -> None:
    """Every manifest of the scan, judged together (a binding in one file may name a role
    defined in another)."""
    objs = []
    for path, doc, line in manifests:
        kind = doc.get("kind")
        ns = _get(doc, "metadata", "namespace")
        ns = ns if isinstance(ns, str) and ns else None
        if kind in ("ClusterRole", "ClusterRoleBinding"):
            ns = None
        objs.append(Obj(I.KUBERNETES, path, line, _label(doc, ns), doc, ns))
    evaluate_objects(objs, sink)


# ═══════════════════════════════════════════════════════════════════════════════
#  Terraform kubernetes_* -> manifests
# ═══════════════════════════════════════════════════════════════════════════════
#: Terraform type (without the _v1/_v2 suffix) -> kind
TF_KINDS = {
    "kubernetes_pod": "Pod", "kubernetes_deployment": "Deployment",
    "kubernetes_stateful_set": "StatefulSet", "kubernetes_daemonset": "DaemonSet",
    "kubernetes_daemon_set": "DaemonSet", "kubernetes_replication_controller":
        "ReplicationController", "kubernetes_job": "Job", "kubernetes_cron_job": "CronJob",
    "kubernetes_service_account": "ServiceAccount",
    "kubernetes_cluster_role": "ClusterRole", "kubernetes_role": "Role",
    "kubernetes_cluster_role_binding": "ClusterRoleBinding",
    "kubernetes_role_binding": "RoleBinding",
}
#: repeated blocks, which the API holds as a list under a plural name
_PLURAL = {"container": "containers", "init_container": "initContainers",
           "ephemeral_container": "ephemeralContainers", "volume": "volumes",
           "env": "env", "env_from": "envFrom", "port": "ports", "subject": "subjects",
           "rule": "rules", "volume_mount": "volumeMounts", "toleration": "tolerations",
           "image_pull_secrets": "imagePullSecrets"}
_SPECIAL = {"host_pid": "hostPID", "host_ipc": "hostIPC", "job_template": "jobTemplate"}
#: maps whose keys are data, never field names
_MAPS = {"labels", "annotations", "selector", "match_labels", "node_selector"}


def _camel(k: str) -> str:
    if k in _SPECIAL:
        return _SPECIAL[k]
    head, *rest = k.split("_")
    return head + "".join(p[:1].upper() + p[1:] for p in rest)


def to_manifest(body, m: I.TfModule, _depth: int = 0):
    """A kubernetes provider block as the API object it creates."""
    if _depth > 30 or not isinstance(body, Mapping):
        return m.resolve(body)
    out = {}
    for k, v in body.items():
        if k == "__labels__":
            continue
        if k in _MAPS:
            out[_camel(k)] = m.resolve(v)
        elif isinstance(v, Blocks):
            items = [to_manifest(x, m, _depth + 1) for x in v]
            if k in _PLURAL:
                out[_PLURAL[k]] = items
            else:
                out[_camel(k)] = items[0] if len(items) == 1 else items
        elif isinstance(v, Unresolved):
            out[_PLURAL.get(k, _camel(k))] = m.resolve(v)
        else:
            out[_camel(k)] = m.resolve(v)
    return out


def _tf_kind(rtype: str) -> Optional[str]:
    return TF_KINDS.get(re.sub(r"_v\d+$", "", rtype))


def evaluate_terraform(m: I.TfModule, sink: I.Sink) -> None:
    objs: List[Obj] = []
    for res in m.resources:
        if res.type == "kubernetes_manifest":
            man = m.resolve(res.body.get("manifest"))
            if isinstance(man, Unresolved) or not isinstance(man, Mapping):
                continue
            kind = man.get("kind")
            if not isinstance(kind, str) or isinstance(kind, Unresolved):
                continue
            ns = _get(man, "metadata", "namespace")
            ns = ns if isinstance(ns, str) and not isinstance(ns, Unresolved) else (
                None if kind in ("ClusterRole", "ClusterRoleBinding") else "default")
            objs.append(Obj(I.TERRAFORM, res.file, res.line, res.address, man, ns))
            continue
        if res.type == "helm_release":
            chart = m.resolve(res.body.get("chart"))
            sink.note(
                res.file,
                f"{res.file}:{res.line}: {res.address} deploys chart "
                f"{chart if isinstance(chart, str) else '?'}, which is rendered at apply "
                f"time and not evaluated here; scan its 'helm template' output")
            continue
        kind = _tf_kind(res.type)
        if kind is None:
            continue
        doc = to_manifest(res.body, m)
        doc["kind"] = kind
        if kind == "ServiceAccount" and "automountServiceAccountToken" not in doc:
            doc["automountServiceAccountToken"] = True        # the provider's default
        ns = _get(doc, "metadata", "namespace")
        if kind in ("ClusterRole", "ClusterRoleBinding"):
            ns = None
        elif ns is None:
            ns = "default"                                     # the provider's default
        elif isinstance(ns, Unresolved):
            ns = None
        objs.append(Obj(I.TERRAFORM, res.file, res.line, res.address, doc, ns))
    if objs:
        evaluate_objects(objs, sink)
