#!/usr/bin/env python3
"""k8s_plugin.py — the generic Kubernetes connector (Phase 1, Kubernetes slice 2, of
docs/MULTICLOUD_ROADMAP.md; §6.5).

Any conformant cluster (kubeadm, k3s, RKE2, OpenShift, or a managed one reached directly)
is read through its own API server with a token the customer registers for MonitorCloud's
``overwatch-reader`` ClusterRole (deploy/kubernetes). The token and the cluster's CA are
kept together behind the connection's ``credential_ref``; the connection carries the API
server address and the CA's fingerprint, so a CA swapped in the secret store is refused.

IDENTITY IS ASSERTED BEFORE ANYTHING IS READ. A connection is rooted at the cluster's
``kube-system`` namespace UID (``k8s.cluster.<uid>``); the session reads it again and
refuses to scan a cluster that answers with another one (``IdentityMismatch``), which is
what a re-pointed address or a rebuilt cluster looks like.

A token is a long-lived shared secret, which the hub rates DEGRADED (roadmap §3.3). The
keyless alternatives, a cluster that trusts the hub's own token issuer, and the cloud
tokens for EKS, AKS and GKE, come with their adapters.

This module imports no SDK and opens no socket: the transport is ``aws_kube``'s, the one
GET-only, CA-pinned Kubernetes transport in the product.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

from engine import cnapp_ref, k8s_checks, k8s_runner, k8s_source
from engine.cnapp_collect import ReadDenied, ReadThrottled, ReadUnavailable
from engine.cnapp_provider import IdentityMismatch, ScanRequest


class K8sConnectionError(ValueError):
    """The connection cannot be used as stored: its secret is unreadable or its CA is
    not the one it was made with."""


@dataclass
class KubernetesSession:
    scope_uid: str
    transport: k8s_source.Transport
    cluster: k8s_source.ClusterInfo


def read_credential(raw: str) -> dict:
    """The secret behind a connection: ``{"token": ..., "ca_pem": ...}``."""
    try:
        cred = json.loads(raw)
    except (TypeError, ValueError):
        raise K8sConnectionError("the connection's secret is not a MonitorCloud cluster "
                                 "credential") from None
    if not isinstance(cred, dict) or not cred.get("token") or not cred.get("ca_pem"):
        raise K8sConnectionError("the connection's secret has no token or no CA")
    return cred


def open_session(connection: Mapping[str, Any], secret_reader: Callable[[str], str], *,
                 transport: Optional[k8s_source.Transport] = None,
                 scope_uid: Optional[str] = None) -> KubernetesSession:
    """A session for a stored cluster connection. The secret is resolved here, used to
    build the transport, and never kept on the session. ``transport`` replaces the real
    one (tests use it)."""
    trust = connection.get("trust_binding") or {}
    if transport is None:
        ref = connection.get("credential_ref")
        if not ref:
            raise K8sConnectionError("the connection has no credential")
        cred = read_credential(secret_reader(ref))
        if k8s_source.ca_fingerprint(cred["ca_pem"]) != trust.get("ca_sha256"):
            raise K8sConnectionError("the stored CA is not the one this connection was "
                                     "made with; refusing to trust it")
        from engine import aws_kube
        transport = aws_kube.bearer_transport(str(trust.get("api_server") or ""),
                                              cred["ca_pem"], cred["token"])
    root = connection["root_scope_uid"]
    expected = cnapp_ref.parse_scope_uid(root).native_id.lower()
    cluster = k8s_source.discover(transport)
    if cluster.uid != expected:
        raise IdentityMismatch(
            f"the API server answered as cluster {cluster.uid}, not the connection's "
            f"cluster {expected}; refusing to scan")
    return KubernetesSession(scope_uid=scope_uid or root, transport=transport,
                             cluster=cluster)


class KubernetesProvider:
    name = "kubernetes"
    #: A cluster's API server is the connection's own address; there is no fixed host
    #: to register (engine/cnapp_endpoints "kubernetes").
    endpoint_roles = ()

    def open_session(self, connection, secret_reader, **kwargs) -> KubernetesSession:
        return open_session(connection, secret_reader, **kwargs)

    def classify_error(self, exc: BaseException) -> str:
        """``unauthorized`` when the API server refused the token, or the connection
        cannot be used as stored; everything else is ``transient``."""
        if isinstance(exc, (ReadDenied, K8sConnectionError)):
            return "unauthorized"
        return "transient"

    def probe(self, session: KubernetesSession) -> dict:
        """Can the token make each read a scan makes? One item from each list, so a
        missing grant shows now rather than as gaps in the next scan."""
        missing, failed = [], []
        reads = {**k8s_source.RESOURCES,
                 **{n: k8s_source.ADAPTER_RESOURCES[n]
                    for n in k8s_source.adapter_reads(session.cluster.groups)}}
        for name, res in reads.items():
            try:
                k8s_source.list_all(session.transport, res.path, limit=1, max_pages=1)
            except ReadDenied:
                missing.append(f"list {res.resource}")
            except (ReadThrottled, ReadUnavailable) as e:
                failed.append(f"{name} ({e})")
        c = session.cluster
        who = f"cluster {c.uid}, {c.distro}{' ' + c.version if c.version else ''}"
        if missing:
            return {"healthy": False, "cluster": c.uid, "distro": c.distro,
                    "detail": f"{who}: the token cannot {', '.join(missing)}; apply "
                              f"deploy/kubernetes/overwatch-reader.yaml"}
        if failed:
            return {"healthy": False, "cluster": c.uid, "distro": c.distro,
                    "detail": f"{who}: these reads failed: {', '.join(failed)}"}
        return {"healthy": True, "cluster": c.uid, "distro": c.distro,
                "detail": f"{who}: every read a scan makes is allowed"}

    def scan(self, session: KubernetesSession, request: ScanRequest) -> k8s_checks.K8sScan:
        # Every cluster's reads, plus the ones only its distribution serves (OpenShift's
        # security context constraints, where the API server lists that group).
        col = k8s_source.collect(session.transport, tuple(k8s_source.RESOURCES)
                                 + k8s_source.adapter_reads(session.cluster.groups))
        issuer = k8s_source.read_issuer(session.transport)
        # The API does not serve its audit log and this connection holds only a cluster
        # token, so the audit activity comes from a forwarder the customer runs, pushed to
        # the hub and attached to the request by the worker (hub/cnapp_k8s_audit). Without
        # one, K8S-KIEM-03/05 prove use from pods and report the rest "not established"
        # (engine/k8s_unused); they never call an identity unused on no evidence.
        activity = request.k8s_activity
        if activity is not None and getattr(activity, "state", "unread") == "unread":
            activity = None                     # no feed: exactly the old behaviour
        # What the in-cluster runner (deploy/helm/overwatch-cluster-runner) pushed: node CIS,
        # node and running-image packages, in-cluster TLS posture, AI inference servers. The
        # hub assembles it and the worker attaches it; with none, its checks do not run and
        # a scan caveat says so. Node and image packages are matched against the hub's
        # bundle here.
        runner = request.k8s_runner if request.k8s_runner is not None else k8s_runner.UNREAD
        return k8s_checks.evaluate(col, session.cluster, issuer=issuer, activity=activity,
                                   runner=runner, vuln_bundle=request.vuln_bundle,
                                   image_vulns=request.image_vulns)


PROVIDER = KubernetesProvider()
