#!/usr/bin/env python3
"""gcp_apis.py — Google Cloud's API front doors in the API inventory (parity plan P6.1).

Three surfaces Cloud Asset Inventory holds, all under the scan's one grant
(``roles/cloudasset.viewer``):

  * **Cloud Run services** — the Knative-shaped v1 record: ingress, the invoker IAM check
    (``run.googleapis.com/invoker-iam-disabled``), Identity-Aware Proxy
    (``run.googleapis.com/iap-enabled``), the URL, the runtime service account; with the
    service's IAM policy for the ``run.invoker`` role.
  * **HTTP-triggered Cloud Functions** — both generations, with the invoker binding and
    (1st gen) whether plain HTTP is accepted.
  * **API Gateway gateways** — the gateway's default host and the API config it serves.
    The config's OpenAPI document (its security definitions and quotas) is not in the
    read; an OpenAPI spec ingested through the hub and bound to the gateway's host
    (engine/cnapp_openapi) is how its operations are judged.

What none of them carry is stated per property: Cloud Armor applies only through an
external load balancer whose backends Cloud Asset Inventory does not list, Cloud Run and
Cloud Functions have no request-rate setting, and their TLS is Google-managed.

Exposure is the same verdict the access graph draws (``gcp_graph``): reachable from the
internet at all, which for Cloud Run and Cloud Functions is the ingress setting. The
invoker decides whether a reachable endpoint needs a credential. An ingress that admits
only Cloud Load Balancing is not established: whether an external load balancer fronts
it is not in the read.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

from typing import Dict, List, Mapping, Optional

from engine import cnapp_api_inventory as INV
from engine import gcp_common as G
from engine import gcp_graph

#: Surfaces this provider has and the scan does not read.
NOT_READ = (
    {"surface": "Apigee API proxies and environments",
     "why": ("Apigee organizations, environments and proxies are not among the Cloud Asset "
             "Inventory families the scan lists")},
    {"surface": "Cloud Endpoints services",
     "why": ("Service Management's managed services are not among the Cloud Asset "
             "Inventory families the scan lists")},
    INV.KUBERNETES_NOT_READ,
)

_LB_ONLY = ("ingress admits Cloud Load Balancing only; whether an external load balancer "
            "fronts it is not in Cloud Asset Inventory, whose backend services do not list "
            "their serverless network endpoint groups")
_ARMOR = ("Cloud Armor applies only through an external load balancer, and the load "
          "balancer's serverless backends are not in Cloud Asset Inventory")
_NO_RATE = "{what} has no request-rate setting; instance and concurrency limits cap capacity, not callers"
_MANAGED_TLS = "the endpoint's TLS is managed by Google and not in the read"
_LOGS = "request logs go to Cloud Logging; whether they are kept is judged by the logging checks"


def _ann(rec) -> Mapping:
    return G.prop(rec, "metadata", "annotations") or {}


def _invoker_public(iam_rec) -> bool:
    """True when allUsers / allAuthenticatedUsers may invoke. CAI lists an IAM_POLICY only
    for an asset that has one, so a read family with no record for the asset means no
    binding at all."""
    if iam_rec is None:
        return False
    return bool(gcp_graph._public_read_binding(iam_rec.iam or {}, gcp_graph._INVOKER))


def run_entry(svc, iam_rec, iam_read: bool) -> dict:
    ann = _ann(svc)
    why: Dict[str, str] = {"throttling": _NO_RATE.format(what="Cloud Run"),
                           "waf": _ARMOR, "tls": _MANAGED_TLS, "access_logging": _LOGS}
    ingress = str(ann.get("run.googleapis.com/ingress") or "all").lower()
    if ingress == "all":
        exposure = "public"
    elif ingress == "internal":
        exposure = "private"
    else:
        exposure = None
        why["exposure"] = _LB_ONLY
    iam_off = str(ann.get("run.googleapis.com/invoker-iam-disabled") or "").lower() == "true"
    iap = str(ann.get("run.googleapis.com/iap-enabled") or "").lower() == "true"
    public_invoker = _invoker_public(iam_rec) if iam_read else None
    if iam_off or public_invoker:
        auth: Optional[List[str]] = ["none"]
    elif public_invoker is None:
        auth = None
        why["auth"] = "the service's IAM policy (who holds run.invoker) was not read"
    else:
        auth = ["iap"] if iap else ["iam"]
    url = G.prop(svc, "status", "url")
    hosts = [INV.host_entry(INV.host_of_url(url)[0])] if isinstance(url, str) else []
    open_routes = None if auth is None else (["ANY /{proxy+}"] if auth == ["none"] else [])
    ident = gcp_graph._run_sa(svc).lower()
    return INV.entry(
        provider="gcp", entry_id=svc.id, kind="gcp.cloud_run", name=svc.name,
        region=svc.location, hosts=hosts, exposure=exposure, auth=auth,
        unauthenticated_routes=open_routes, api_key_only_routes=[] if auth else None,
        routes=["$default"], throttling=None, waf=None, tls_policy=None, tls_weak=None,
        access_logging=None,
        backends=[{"node": svc.id, "kind": gcp_graph.K_RUN,
                   "auth": "none" if auth == ["none"] else "authenticated",
                   "identity": ident}],
        graph_node=svc.id, not_established=why,
        detail={"ingress": ingress, "invoker_iam_disabled": iam_off, "iap": iap,
                "project": svc.project})


def _is_http_function(fn) -> bool:
    if gcp_graph._function_gen2(fn):
        return not G.prop(fn, "eventTrigger") and bool(G.prop(fn, "serviceConfig", "uri"))
    return G.prop(fn, "httpsTrigger") is not None


def function_entry(fn, iam_rec, iam_read: bool) -> dict:
    gen2 = gcp_graph._function_gen2(fn)
    why: Dict[str, str] = {"throttling": _NO_RATE.format(what="Cloud Functions"),
                           "waf": _ARMOR, "access_logging": _LOGS}
    ingress = str((G.prop(fn, "serviceConfig", "ingressSettings") if gen2
                   else G.prop(fn, "ingressSettings")) or "ALLOW_ALL").upper()
    if ingress == "ALLOW_ALL":
        exposure = "public"
    elif ingress == "ALLOW_INTERNAL_ONLY":
        exposure = "private"
    else:
        exposure = None
        why["exposure"] = _LB_ONLY
    public_invoker = _invoker_public(iam_rec) if iam_read else None
    if public_invoker:
        auth: Optional[List[str]] = ["none"]
    elif public_invoker is None:
        auth = None
        why["auth"] = "the function's IAM policy (who may invoke it) was not read"
    else:
        auth = ["iam"]
    if gen2:
        url = G.prop(fn, "serviceConfig", "uri")
        tls_policy, weak = None, None
        why["tls"] = _MANAGED_TLS
    else:
        url = G.prop(fn, "httpsTrigger", "url")
        level = str(G.prop(fn, "httpsTrigger", "securityLevel") or "").upper()
        if level == "SECURE_OPTIONAL":
            tls_policy, weak = "SECURE_OPTIONAL (plain HTTP accepted)", True
        elif level == "SECURE_ALWAYS":
            tls_policy, weak = "SECURE_ALWAYS", False
        else:
            tls_policy, weak = None, None
            why["tls"] = "the trigger's securityLevel was not reported"
    hosts = [INV.host_entry(INV.host_of_url(url)[0])] if isinstance(url, str) else []
    open_routes = None if auth is None else (["ANY /{proxy+}"] if auth == ["none"] else [])
    return INV.entry(
        provider="gcp", entry_id=fn.id, kind="gcp.cloud_function", name=fn.name,
        region=fn.location, hosts=hosts, exposure=exposure, auth=auth,
        unauthenticated_routes=open_routes, api_key_only_routes=[] if auth else None,
        routes=["$default"], throttling=None, waf=None, tls_policy=tls_policy, tls_weak=weak,
        access_logging=None,
        backends=[{"node": fn.id, "kind": gcp_graph.K_FUNCTION,
                   "auth": "none" if auth == ["none"] else "authenticated"}],
        graph_node=fn.id, not_established=why,
        detail={"ingress": ingress, "generation": 2 if gen2 else 1, "project": fn.project})


def gateway_entry(gw) -> dict:
    host = G.prop(gw, "defaultHostname")
    cfg = "the gateway's API config (its OpenAPI document)"
    return INV.entry(
        provider="gcp", entry_id=gw.id, kind="gcp.api_gateway",
        name=str(G.prop(gw, "displayName") or gw.name), region=gw.location,
        hosts=[INV.host_entry(host)] if isinstance(host, str) else [],
        exposure="public", auth=None, routes=None, throttling=None, waf=None,
        tls_policy=None, tls_weak=None, access_logging=None, backends=None, graph_node=None,
        not_established={
            "auth": f"{cfg} holds the security definitions and is not read; ingest the "
                    "spec through the hub to judge its operations",
            "routes": f"{cfg} holds the paths and is not read",
            "throttling": f"{cfg} holds the quotas and is not read",
            "backends": f"{cfg} names the backends (x-google-backend) and is not read",
            "waf": "API Gateway has no WAF attachment of its own",
            "tls": _MANAGED_TLS, "access_logging": _LOGS},
        detail={"api_config": G.prop(gw, "apiConfig"), "state": G.prop(gw, "state"),
                "project": gw.project})


def inventory(snap, inv: Mapping[str, list]) -> dict:
    """The GCP scan's API inventory block. A family the scan could not list is a source
    marked unread, and contributes no entry (rather than an entry with nothing known)."""
    entries: List[dict] = []
    sources = []
    gaps = snap.gaps

    def read(fam: str) -> bool:
        ok = fam not in gaps
        sources.append(INV.source(f"gcp.{fam}", read=ok, detail=gaps.get(fam, "")))
        return ok

    if read("run_services"):
        iam_ok = read("run_service_iam")
        iam = {r.id: r for r in inv.get("run_service_iam", [])}
        entries += [run_entry(s, iam.get(s.id), iam_ok) for s in inv.get("run_services", [])]
    if read("functions"):
        iam_ok = read("function_iam")
        iam = {r.id: r for r in inv.get("function_iam", [])}
        entries += [function_entry(f, iam.get(f.id), iam_ok)
                    for f in inv.get("functions", []) if _is_http_function(f)]
    if read("api_gateways"):
        entries += [gateway_entry(g) for g in inv.get("api_gateways", [])]
    return INV.inventory(entries, provider="gcp", sources=sources, not_read=list(NOT_READ))
