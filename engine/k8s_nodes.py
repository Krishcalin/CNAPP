#!/usr/bin/env python3
"""k8s_nodes.py — which cloud instance a Kubernetes node is (docs/MULTICLOUD_ROADMAP.md
§6.5 "Node identity").

A node on a cloud runs on an instance, and the instance has a cloud identity of its own (an
instance profile, a managed identity, a service account). A pod that reaches the instance's
metadata endpoint acts as that identity. This module reads the one field that names the
instance, ``spec.providerID``, and draws ``KubePod -ATTACHED_TO-> KubeNode`` on the cluster's
graph. The edge from the node to the cloud's own instance node is drawn by the cross-cloud
stitcher (``cnapp_stitch.stitch_nodes``), and only when a connected scope's graph holds
that instance.

THE SHAPES ARE THE CLOUD PROVIDERS' OWN, read on 2026-11-29 from the code that builds and
parses the field (docs/MULTICLOUD_ROADMAP.md §13 holds each file, commit and quoted line):

  * AWS (kubernetes/cloud-provider-aws, ``pkg/providers/v1/instances.go``):
    ``aws:///<zone>/<instance id>`` and ``aws:////<instance id>``, the id matching
    ``^i-[^/]*$``; and ``aws:///<zone>/fargate-<address>`` for a Fargate node, which is not
    an instance.
  * Google Cloud (kubernetes/cloud-provider-gcp, ``providers/gce/gce_util.go``):
    ``gce://<project id>/<zone>/<instance name>``.
  * Azure (kubernetes-sigs/cloud-provider-azure, ``pkg/provider/azure_vmss.go``):
    ``azure:///subscriptions/<id>/resourceGroups/<rg>/providers/Microsoft.Compute/
    virtualMachines/<name>`` for an availability-set or flexible scale-set machine, and
    ``.../virtualMachineScaleSets/<set>/virtualMachines/<number>`` for a uniform scale-set
    instance. The provider compares these ignoring case, and so does this module.

NEVER GUESSED. A ``spec.providerID`` that is none of these is UNDETERMINED, with the reason,
even when its scheme names one of the three clouds; a node that states none is "not stated".
Neither is dropped and neither is read as "not a cloud instance". What the sources do NOT
establish, and this module therefore does not claim: that a managed service's nodes (EKS,
GKE, AKS) are written by exactly this code on every node kind.

THE POD'S HOP IS CONDITIONED. Whether a pod can reach its node's metadata endpoint depends
on the instance's metadata settings and on the network rules that apply to the pod, and
none of that is read. So ``KubePod -ATTACHED_TO-> KubeNode`` is conditioned and says why,
except for a pod with ``hostNetwork: true``, which is on the node's own network.

Pure: no I/O.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple

from engine import k8s_core as K
from engine.k8s_source import cluster_scope_uid, node_id

Row = Tuple[str, str, str]            # (status, resource, message)

KIND = "KubeNode"
EDGE = "ATTACHED_TO"
#: the basis the pod -> node edge carries, and the one the stitcher's node -> instance edge
#: carries (``cnapp_stitch.BASIS_NODE``)
BASIS_POD = "kubernetes-pod-node"

EC2, FARGATE, GCE, AZURE_VM, AZURE_VMSS_VM = (
    "ec2-instance", "fargate", "gce-instance", "azure-vm", "azure-vmss-vm")
#: instance kind -> (cloud, what a row calls it)
INSTANCE_KINDS: Dict[str, Tuple[str, str]] = {
    EC2: ("aws", "AWS EC2 instances"),
    FARGATE: ("aws", "AWS Fargate nodes, which are not instances"),
    GCE: ("gcp", "Google Compute Engine instances"),
    AZURE_VM: ("azure", "Azure virtual machines"),
    AZURE_VMSS_VM: ("azure", "Azure scale set instances"),
}
#: providerID scheme -> the cloud it names
_SCHEMES = {"aws": "aws", "gce": "gcp", "azure": "azure"}

_AWS = re.compile(r"^aws:///([^/]*)/([^/]+)$")
_AWS_INSTANCE = re.compile(r"^i-[^/]+$")
_AWS_FARGATE = "fargate-"
_GCE = re.compile(r"^gce://([^/]+)/([^/]+)/([^/]+)$")
_AZURE_VM = re.compile(
    r"^azure://(/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Compute/"
    r"virtualMachines/[^/]+)$", re.IGNORECASE)
_AZURE_VMSS = re.compile(
    r"^azure://((/subscriptions/[^/]+/resourceGroups/[^/]+/providers/Microsoft\.Compute/"
    r"virtualMachineScaleSets/[^/]+)/virtualMachines/\d+)$", re.IGNORECASE)
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*)://")

NOT_STATED = "spec.providerID is not stated"
#: why a pod's hop to its node is conditioned, and why a hostNetwork pod's is not
CONDITION = ("whether this pod can reach its node's instance metadata endpoint is not read "
             "(it depends on the instance's metadata settings and on the network rules "
             "that apply to the pod), so whether it can obtain the node's cloud "
             "credentials is not established")
ON_NODE = "the pod shares the node's network namespace (hostNetwork)"
#: node names listed in one row
_NAMED = 5


@dataclass(frozen=True)
class NodeRef:
    """What one ``spec.providerID`` establishes."""
    provider_id: str = ""
    cloud: str = ""                   # aws | gcp | azure, or "" when not established
    instance_kind: str = ""           # a key of INSTANCE_KINDS, or ""
    #: why no instance is named; "" when one is
    undetermined: str = ""
    #: the scheme the field carries, when it has one
    scheme: str = ""
    aws_zone: str = ""
    aws_instance_id: str = ""
    gcp_project: str = ""
    gcp_zone: str = ""
    gcp_instance: str = ""
    #: the instance's Azure resource id, lower-cased (the provider compares ignoring case)
    azure_resource_id: str = ""
    #: the scale set's resource id, lower-cased, for a uniform scale-set instance
    azure_scale_set: str = ""

    def props(self) -> dict:
        """The facts as graph-node props: only what is stated."""
        out = {k: v for k, v in self.__dict__.items() if v}
        out["provider_id"] = self.provider_id or None
        return out


def parse_provider_id(value) -> NodeRef:
    """What ``spec.providerID`` names, by the verified shapes only (module docstring)."""
    pid = value if isinstance(value, str) else ""
    if not pid:
        return NodeRef(undetermined=NOT_STATED)
    m = _SCHEME.match(pid)
    scheme = m.group(1) if m else ""
    m = _AWS.match(pid)
    if m and _AWS_INSTANCE.match(m.group(2)):
        return NodeRef(pid, "aws", EC2, scheme=scheme, aws_zone=m.group(1),
                       aws_instance_id=m.group(2))
    if m and m.group(2).startswith(_AWS_FARGATE) and len(m.group(2)) > len(_AWS_FARGATE):
        return NodeRef(pid, "aws", FARGATE, scheme=scheme, aws_zone=m.group(1))
    m = _GCE.match(pid)
    if m:
        return NodeRef(pid, "gcp", GCE, scheme=scheme, gcp_project=m.group(1),
                       gcp_zone=m.group(2), gcp_instance=m.group(3))
    m = _AZURE_VM.match(pid)
    if m:
        return NodeRef(pid, "azure", AZURE_VM, scheme=scheme,
                       azure_resource_id=m.group(1).lower())
    m = _AZURE_VMSS.match(pid)
    if m:
        return NodeRef(pid, "azure", AZURE_VMSS_VM, scheme=scheme,
                       azure_resource_id=m.group(1).lower(),
                       azure_scale_set=m.group(2).lower())
    if scheme in _SCHEMES:
        why = (f"spec.providerID has the scheme {scheme}:// but not a shape verified for "
               f"it, so which instance it names is not established")
    elif scheme:
        why = (f"spec.providerID names the provider {scheme}://, which is not one "
               f"MonitorCloud joins a node to an instance for")
    else:
        why = ("spec.providerID carries no scheme, so which cloud it belongs to is not "
               "established")
    return NodeRef(pid, undetermined=why, scheme=scheme)


def _name(obj) -> str:
    meta = obj.get("metadata") if isinstance(obj, dict) else None
    return str((meta or {}).get("name") or "")


def node_refs(nodes: Iterable) -> Dict[str, NodeRef]:
    """node name -> what its ``spec.providerID`` establishes."""
    out: Dict[str, NodeRef] = {}
    for n in nodes or ():
        name = _name(n)
        if name:
            out[name] = parse_provider_id((n.get("spec") or {}).get("providerID"))
    return out


def summary(nodes: Optional[List[dict]]) -> Optional[dict]:
    """The node identities of one cluster, as the inventory stores them: how many nodes
    name each kind of cloud instance, and how many name none, with the reasons. None when
    the nodes were not read: then nothing is known about any of them."""
    if nodes is None:
        return None
    refs = node_refs(nodes)
    kinds: Dict[str, int] = {}
    reasons: Dict[str, int] = {}
    for ref in refs.values():
        if ref.instance_kind:
            kinds[ref.instance_kind] = kinds.get(ref.instance_kind, 0) + 1
        else:
            reasons[ref.undetermined] = reasons.get(ref.undetermined, 0) + 1
    return {"nodes": len(refs), "instance_kinds": dict(sorted(kinds.items())),
            "undetermined": sum(reasons.values()),
            "undetermined_reasons": dict(sorted(reasons.items()))}


def _listed(names: List[str]) -> str:
    names = sorted(names)
    more = len(names) - _NAMED
    return ", ".join(names[:_NAMED]) + (f" and {more} more" if more > 0 else "")


def _count(n: int) -> str:
    return f"{n} node{'' if n == 1 else 's'}"


def rows(nodes: List[dict], cluster_id: str) -> List[Row]:
    """K8S-NI-01's rows: which cloud instances the nodes are, as a relationship to
    review. A node whose record names no instance is a WARN (the record does not state
    the fact), except one that names a provider MonitorCloud joins nothing for, which is
    said as it is. Rows are per kind, never per node."""
    refs = node_refs(nodes)
    if not refs:
        return [("INFO", cluster_id, "The API server listed no nodes")]
    by_kind: Dict[str, List[str]] = {}
    by_reason: Dict[Tuple[bool, str], List[str]] = {}
    for name, ref in refs.items():
        if ref.instance_kind:
            by_kind.setdefault(ref.instance_kind, []).append(name)
        else:
            other = bool(ref.scheme) and ref.scheme not in _SCHEMES
            by_reason.setdefault((other, ref.undetermined), []).append(name)
    out: List[Row] = []
    for kind, names in sorted(by_kind.items()):
        what = INSTANCE_KINDS[kind][1]
        if kind == FARGATE:
            tail = "no instance identity is behind them"
        else:
            tail = ("a pod that reaches its node's instance metadata endpoint acts as the "
                    "instance's cloud identity; the cross-cloud view joins each node to "
                    "its instance when the scope that holds it is connected")
        out.append(("INFO", cluster_id,
                    f"{_count(len(names))} ({_listed(names)}) "
                    f"{'is' if len(names) == 1 else 'are'} {what}: {tail}"))
    for (other, why), names in sorted(by_reason.items()):
        out.append(("INFO" if other else "WARN", cluster_id,
                    f"{_count(len(names))} ({_listed(names)}): {why}. Whether "
                    f"{'it is a cloud instance' if len(names) == 1 else 'they are cloud instances'}"
                    f" with an identity of {'its' if len(names) == 1 else 'their'} own is "
                    f"NOT established"))
    return out


def attach(g, uid: str, nodes: List[dict], pods: Optional[List[dict]],
           also: Iterable[Tuple[Optional[str], str]] = ()) -> Dict[str, str]:
    """Draw the cluster's nodes on its graph, and the pods that run on them.

    Every listed node becomes a ``KubeNode`` carrying what its ``spec.providerID``
    establishes. A pod is joined to the node its ``spec.nodeName`` names (a listed node
    only) when it is already on the graph, when ``also`` names it by ``(namespace, name)``
    (the pods the internet reaches), or when it is a ``hostNetwork`` pod outside the
    system namespaces; the last two are then drawn. The other pods are not: they would
    each start a conditioned path and nothing else. The edge is conditioned unless the pod
    is ``hostNetwork`` (module docstring). Returns node name -> graph id."""
    also = set(also)
    ids: Dict[str, str] = {}
    scope = cluster_scope_uid(uid)
    for name, ref in sorted(node_refs(nodes).items()):
        nid = ids[name] = node_id(uid, "Node", None, name)
        g.add_node(nid, KIND, name=name, cluster_uid=uid, scope=scope, **ref.props())
    for p in pods or ():
        meta = p.get("metadata") or {}
        spec = p.get("spec") or {}
        node = ids.get(str(spec.get("nodeName") or ""))
        if node is None:
            continue
        ns, name = meta.get("namespace"), meta.get("name", "?")
        pod_id = node_id(uid, "Pod", ns, name)
        host = spec.get("hostNetwork") is True
        if g.node(pod_id) is None:
            if (ns, meta.get("name")) not in also \
                    and (not host or K.is_system_namespace(ns)):
                continue
            g.add_node(pod_id, "KubePod", namespace=ns, name=meta.get("name"),
                       service_account=K.pod_service_account(p),
                       labels=dict(meta.get("labels") or {}) or None)
        if host:
            g.add_edge(pod_id, node, EDGE, conditioned=False, basis=BASIS_POD,
                       host_network=True, via=ON_NODE)
        else:
            g.add_edge(pod_id, node, EDGE, conditioned=True, basis=BASIS_POD,
                       host_network=False, condition=CONDITION)
    return ids
