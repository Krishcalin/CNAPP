#!/usr/bin/env python3
"""azure_apis.py — Azure API Management in the API inventory, and its two posture checks
(parity plan P6.1).

Resource Graph indexes the API Management SERVICE (``microsoft.apimanagement/service``):
its gateway hosts, its network mode, its protocol settings and its management-API version
constraint. It does NOT index what sits inside the service: the APIs, their subscription
requirements, the policies (``validate-jwt``, ``rate-limit``, ``ip-filter``), the
backends and the diagnostic loggers are child resources reached only through Resource
Manager, one service at a time. So an APIM entry here states exposure and TLS, and says
plainly that authentication, throttling, logging and backends are not in the read. An
OpenAPI spec bound to the service's gateway host (engine/cnapp_openapi) is how an
operator fills in the operation-level picture.

The two checks (declared in ``engine/azure_checks``, evaluated here):

  * ``AZ-APIM-01`` — the gateway accepts TLS 1.0, TLS 1.1 or SSL 3.0 from clients or to
    backends. Azure documents the default when a protocol is not set: enabled for a
    service created on or before 1 April 2018, disabled after. That default is applied
    from ``createdAtUtc``; without the date the verdict is not established.
  * ``AZ-APIM-02`` — the service accepts management-API versions older than 2019-12-01,
    which return the service's secrets (subscription keys, named values) to callers with
    only read access. No constraint at all accepts every version.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

import types
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from engine import cnapp_api_inventory as INV

_PROTO = "microsoft.windowsazure.apimanagement.gateway.security."
#: (customProperties key suffix, what enabling it accepts)
_LEGACY = (("protocols.tls10", "TLS 1.0 from clients"),
           ("protocols.tls11", "TLS 1.1 from clients"),
           ("protocols.ssl30", "SSL 3.0 from clients"),
           ("backend.protocols.tls10", "TLS 1.0 to backends"),
           ("backend.protocols.tls11", "TLS 1.1 to backends"),
           ("backend.protocols.ssl30", "SSL 3.0 to backends"))
#: Services created on or before this date default the legacy protocols to enabled.
DEFAULT_CUTOFF = "2018-04-01"
#: The oldest management-API version that withholds the service's secrets from readers.
MIN_API_VERSION = "2019-12-01"


def _prop(r, *path):
    v = r.properties
    for p in path:
        if not isinstance(v, Mapping) or p not in v:
            return None
        v = v[p]
    return v


def legacy_protocols(r) -> Tuple[List[str], List[str]]:
    """(protocols the gateway accepts, protocols whose setting is not established)."""
    custom = {str(k).lower(): v for k, v in (_prop(r, "customProperties") or {}).items()}
    created = str(_prop(r, "createdAtUtc") or "")[:10]
    consumption = str((r.sku or {}).get("name") or "").lower() == "consumption"
    on, unknown = [], []
    for suffix, label in _LEGACY:
        v = custom.get(_PROTO + suffix)
        if v is None:
            if consumption or not created:
                unknown.append(label)
            elif created <= DEFAULT_CUTOFF:
                on.append(f"{label} (the default for a service created on or before "
                          f"{DEFAULT_CUTOFF})")
            continue
        if str(v).strip().lower() == "true":
            on.append(label)
    return on, unknown


def tls_check(r) -> Tuple[str, str]:
    on, unknown = legacy_protocols(r)
    if on:
        return "FAIL", f"The gateway accepts {', '.join(on)}"
    if unknown:
        why = ("the Consumption tier's protocol settings" if
               str((r.sku or {}).get("name") or "").lower() == "consumption"
               else "createdAtUtc, which decides Azure's default")
        return "WARN", (f"NOT EVALUATED — Resource Graph did not report {why}, so whether the "
                        f"gateway accepts {', '.join(unknown)} is not established")
    return "PASS", "TLS 1.0, TLS 1.1 and SSL 3.0 are off on the client and backend sides"


def min_api_check(r) -> Tuple[str, str]:
    v = str((_prop(r, "apiVersionConstraint") or {}).get("minApiVersion") or "").strip()
    if not v:
        return "FAIL", ("No minimum management-API version is set, so every version is "
                        "accepted, including those that return the service's secrets")
    if v[:10] < MIN_API_VERSION:
        return "FAIL", f"The minimum management-API version is {v}, older than {MIN_API_VERSION}"
    return "PASS", f"The minimum management-API version is {v}"


# ── the inventory ─────────────────────────────────────────────────────────────
_CHILDREN = ("APIs, subscriptions and policies are child resources of the service that "
             "Resource Graph does not index")


def _hosts(r) -> List[dict]:
    out = []
    gw = _prop(r, "gatewayUrl")
    if isinstance(gw, str):
        out.append(INV.host_entry(INV.host_of_url(gw)[0]))
    for hc in _prop(r, "hostnameConfigurations") or []:
        if isinstance(hc, Mapping) and str(hc.get("type") or "").lower() == "proxy" \
                and hc.get("hostName"):
            out.append(INV.host_entry(hc["hostName"], source="custom-domain"))
    return [h for h in out if h]


def _fronting_gateways(hosts: Sequence[str], gateways) -> List:
    """Application gateways with a backend pool member naming one of ``hosts``."""
    want = {h for h in hosts if h}
    out = []
    for agw in gateways or ():
        for pool in _prop(agw, "backendAddressPools") or []:
            addrs = ((pool or {}).get("properties") or {}).get("backendAddresses") or []
            if any(INV.norm_host(str((a or {}).get("fqdn") or "")) in want for a in addrs):
                out.append(agw)
                break
    return out


def _agw_public(agw) -> bool:
    return any(((fe or {}).get("properties") or {}).get("publicIPAddress")
               for fe in _prop(agw, "frontendIPConfigurations") or [])


def apim_entries(inv: Mapping[str, list]) -> List[dict]:
    """One inventory entry per API Management service in the normalised inventory."""
    from engine import azure_cis                  # the application gateway WAF verdict
    ctx = types.SimpleNamespace(inv=inv)
    out = []
    for r in inv.get("apim", []):
        hosts = _hosts(r)
        why: Dict[str, str] = {
            "auth": f"{_CHILDREN}; subscription-key and validate-jwt requirements are not read",
            "routes": f"{_CHILDREN}; the service's operations are not read",
            "throttling": f"{_CHILDREN}; rate-limit and quota policies are not read",
            "access_logging": ("the service's diagnostic settings and loggers are not read"),
            "backends": f"{_CHILDREN}; backends and API service URLs are not read",
        }
        fronts = _fronting_gateways([h["host"] for h in hosts], inv.get("app_gateway"))
        public_fronts = [a for a in fronts if _agw_public(a)]
        vnet = str(_prop(r, "virtualNetworkType") or "").lower()
        pna = str(_prop(r, "publicNetworkAccess") or "").lower()
        if public_fronts:
            exposure = "public"
        elif pna == "disabled" or vnet == "internal":
            exposure = "private"
        elif vnet in ("", "none", "external"):
            exposure = "public"
        else:
            exposure = None
            why["exposure"] = f"the service's virtualNetworkType {vnet!r} is not one this reads"
        waf = None
        verdicts = [azure_cis._agw_waf(ctx, a)[0] for a in public_fronts]
        if "PASS" in verdicts:
            waf = True
        elif public_fronts and all(v == "FAIL" for v in verdicts) and vnet == "internal":
            waf = False                    # its only public way in has no firewall
        else:
            why["waf"] = ("no application gateway with a web application firewall is found in "
                          "front of the gateway; a Front Door or third-party firewall in front "
                          "of it is not read")
        on, unknown = legacy_protocols(r)
        weak = True if on else (None if unknown else False)
        if weak is None:
            why["tls"] = "the gateway's protocol settings, or the date that decides their default, are not reported"
        mtls = any(isinstance(hc, Mapping) and hc.get("negotiateClientCertificate")
                   for hc in _prop(r, "hostnameConfigurations") or []) or \
            _prop(r, "enableClientCertificate") is True
        out.append(INV.entry(
            provider="azure", entry_id=r.id, kind="azure.apim", name=r.name,
            region=r.location, hosts=hosts, exposure=exposure, auth=None,
            throttling=None, waf=waf,
            tls_policy=("legacy protocols on: " + ", ".join(on)) if on else (
                "TLS 1.2+" if weak is False else None),
            tls_weak=weak, access_logging=None, backends=None, graph_node=None,
            not_established=why,
            detail={"sku": (r.sku or {}).get("name"), "virtual_network_type": vnet or None,
                    "client_certificates": bool(mtls),
                    "fronted_by": sorted(a.id for a in fronts)}))
    return out


def inventory(snap, inv: Mapping[str, list]) -> dict:
    """The Azure scan's API inventory block."""
    gap = snap.gaps.get("apim")
    sources = [INV.source("azure.apim", read=gap is None, detail=gap or "")]
    return INV.inventory(apim_entries(inv) if gap is None else [], provider="azure",
                         sources=sources, not_read=[INV.KUBERNETES_NOT_READ])
