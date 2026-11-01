"""A stand-in for Azure Resource Graph, for the Azure plugin's offline tests: the
``engine/azure_inventory.ResourceGraphSource`` interface, answered from a scripted estate.

It recognises only the queries ``engine/azure_inventory`` actually sends (by their exact
KQL), so a query the module does not define fails loudly instead of returning nothing.
Like tests/_fake_aws.py it can refuse, throttle, truncate and paginate, which is what the
plugin conformance suite needs:

  * ``deny``      query names that raise ReadDenied ("subscriptions" is the visibility read);
  * ``throttle``  query names that raise ReadThrottled;
  * ``truncate``  query names whose first page says resultTruncated;
  * ``page_size`` rows per page, with a skip token to the next. 0 means one page.
"""
from __future__ import annotations

from typing import Dict, Iterable, List, Optional

from engine.azure_inventory import QUERIES, SUBSCRIPTIONS_KQL
from engine.cnapp_collect import Page, ReadDenied, ReadThrottled

SUB = "0b1f6471-1bf0-4dda-aec3-111122223333"
SCOPE = f"azure.sub.{SUB}"
_BY_KQL = {q.kql: name for name, q in QUERIES.items()}
_BY_KQL[SUBSCRIPTIONS_KQL] = "subscriptions"


class FakeResourceGraph:
    def __init__(self, estate: Optional[Dict[str, List[dict]]] = None, *,
                 subscriptions: Iterable[str] = (SUB,), deny: Iterable[str] = (),
                 deny_all: bool = False, throttle: Iterable[str] = (),
                 truncate: Iterable[str] = (), page_size: int = 0):
        self.estate = {k: list(v) for k, v in (estate or {}).items()}
        self.subscriptions = [{"subscriptionId": s, "name": f"sub-{s[:4]}"}
                              for s in subscriptions]
        self.deny, self.deny_all = set(deny), deny_all
        self.throttle, self.truncate = set(throttle), set(truncate)
        self.page_size = page_size
        self.calls: List[str] = []
        self.split = 0

    def query(self, kql: str, skip_token: Optional[str] = None) -> Page:
        name = _BY_KQL.get(kql)
        if name is None:
            raise AssertionError(f"the fake does not know this query: {kql!r}")
        self.calls.append(name)
        if self.deny_all or name in self.deny:
            raise ReadDenied("Microsoft.ResourceGraph/resources/read", "scripted")
        if name in self.throttle:
            raise ReadThrottled("scripted")
        rows = self.subscriptions if name == "subscriptions" else self.estate.get(name, [])
        if name in self.truncate:
            return Page(rows=rows[:1], truncated=True)
        if not self.page_size or len(rows) <= self.page_size:
            return Page(rows=list(rows))
        start = int(skip_token or 0)
        end = start + self.page_size
        if start == 0:
            self.split += 1
        return Page(rows=rows[start:end], next_token=str(end) if end < len(rows) else None)


# ── estate builders: rows in Resource Graph's objectArray shape ──────────────
def _row(rtype, name, *, sub=SUB, rg="rg-app", properties=None, sku=None):
    rid = (f"/subscriptions/{sub}/resourceGroups/{rg}/providers/"
           f"{rtype}/{name}")
    return {"id": rid, "name": name, "type": rtype.lower(), "location": "eastus",
            "subscriptionId": sub, "resourceGroup": rg, "tags": {}, "kind": "",
            "sku": sku or {}, "properties": properties or {}}


def storage(name, **props):
    return _row("Microsoft.Storage/storageAccounts", name, properties=props)


def nsg(name, *rules):
    return _row("Microsoft.Network/networkSecurityGroups", name,
                properties={"securityRules": list(rules)})


def rule(name, *, port="22", source="*", access="Allow", direction="Inbound",
         protocol="Tcp", ports=None, sources=None):
    return {"name": name, "properties": {
        "access": access, "direction": direction, "protocol": protocol,
        "sourceAddressPrefix": source, "sourceAddressPrefixes": sources or [],
        "destinationPortRange": port, "destinationPortRanges": ports or [],
        "priority": 100}}


def public_ip(name, sku_name):
    return _row("Microsoft.Network/publicIPAddresses", name,
                sku={"name": sku_name} if sku_name else {})


def vault(name, **props):
    return _row("Microsoft.KeyVault/vaults", name, properties=props)


def webapp(name, **props):
    return _row("Microsoft.Web/sites", name, properties=props)


def registry(name, **props):
    return _row("Microsoft.ContainerRegistry/registries", name, properties=props)


def aks(name, **props):
    return _row("Microsoft.ContainerService/managedClusters", name, properties=props)


def exposed_estate() -> Dict[str, List[dict]]:
    """One well-configured and one badly-configured resource of every family the checks
    read, so every check has a PASS and a FAIL to find."""
    good_net = {"defaultAction": "Deny"}
    return {
        "storage": [
            storage("goodstore", allowBlobPublicAccess=False, supportsHttpsTrafficOnly=True,
                    minimumTlsVersion="TLS1_2", allowSharedKeyAccess=False,
                    networkAcls=good_net),
            storage("leakystore", allowBlobPublicAccess=True, supportsHttpsTrafficOnly=False,
                    minimumTlsVersion="TLS1_0", networkAcls={"defaultAction": "Allow"}),
        ],
        "nsg": [nsg("nsg-ok", rule("ssh-from-office", source="203.0.113.0/24")),
                nsg("nsg-open", rule("ssh-anywhere"), rule("rdp-range", port="3000-4000",
                                                           source="Internet"))],
        "public_ip": [public_ip("pip-std", "Standard"), public_ip("pip-basic", "Basic")],
        "keyvault": [vault("kv-good", enablePurgeProtection=True,
                           enableRbacAuthorization=True, networkAcls=good_net),
                     vault("kv-legacy")],
        "webapp": [webapp("app-good", httpsOnly=True), webapp("app-http", httpsOnly=False)],
        "acr": [registry("acrgood", adminUserEnabled=False, anonymousPullEnabled=False),
                registry("acrleaky", adminUserEnabled=True, anonymousPullEnabled=True)],
        "aks": [aks("aks-private", disableLocalAccounts=True,
                    apiServerAccessProfile={"enablePrivateCluster": True}),
                aks("aks-public", apiServerAccessProfile={})],
    }


class FakeCredential:
    """An Entra credential that never calls Entra: ``get_token`` returns an unsigned token
    whose claims name ``tid``, which is all the plugin reads from it."""

    def __init__(self, tid: str):
        self.tid = tid
        self.scopes: List[str] = []

    def get_token(self, *scopes, **_kw):
        import base64
        import json
        import types
        self.scopes += list(scopes)
        body = base64.urlsafe_b64encode(json.dumps({"tid": self.tid}).encode()).decode()
        return types.SimpleNamespace(token=f"e30.{body.rstrip('=')}.unsigned", expires_on=0)
