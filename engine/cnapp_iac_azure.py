#!/usr/bin/env python3
"""cnapp_iac_azure.py — Azure IaC checks: Terraform ``azurerm`` and ARM templates (P1.3).

Both front ends build the same thing: the ``azure_inventory.ResourceRecord`` that Azure
Resource Graph will hold for the resource once it is deployed (ARM ``type``, ``properties``
in the REST API's own names, ``sku``, ``kind``). The record goes to the LIVE check, read
from the live registries (``azure_checks.CHECKS`` and ``azure_cis.CHECKS``), so an IaC
``AZ-STG-01`` and a live ``AZ-STG-01`` are one decision.

TERRAFORM: what is absent is the provider's DEFAULT, not unknown. ``azurerm_storage_account``
without ``shared_access_key_enabled`` deploys with Shared Key on, so the record says so.
Where a default changed between provider majors (``cross_tenant_replication_enabled``: on in
3.x, off in 4.x; ``azurerm_public_ip`` ``sku``: Basic in 3.x, Standard in 4.x) the record
carries the default of the major ``required_providers`` pins, and nothing when it pins none,
which the live check reports as unstated, i.e. not established.

A setting made by a SEPARATE block counts: ``azurerm_storage_account_network_rules`` and
``azurerm_network_security_rule`` are folded into the account and the NSG they point at.
One that points somewhere this module cannot follow (``storage_account_id = var.id``) makes
the setting unresolved for every account it might belong to, rather than letting an account
pass or fail on half its configuration.

ARM: what is absent is the REST API's default, which Resource Graph would report as the
property missing. The live checks already know what Azure documents an absence to mean
(``allowSharedKeyAccess`` absent is allowed); for the rest a missing property is not
established, except where the API default is documented and stable (``httpsOnly``,
``adminUserEnabled``, ``anonymousPullEnabled``: false). ``[parameters('x')]`` is overridable
at deploy time and is unresolved; ``[variables('x')]`` is resolved when the variable is a
literal.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

import re
from typing import Dict, List, Mapping, Optional, Sequence, Tuple

from engine import azure_checks, azure_cis
from engine import cnapp_iac as I
from engine.aws_codetocloud import Unresolved, tf_reference
from engine.azure_inventory import ResourceRecord

_MISSING = object()

# ── the checks, by the record family they judge ──────────────────────────────
#: family -> (live check ids, in report order)
FAMILY_CHECKS: Dict[str, Tuple[str, ...]] = {
    "storage": ("AZ-STG-01", "AZ-STG-02", "AZ-STG-03", "AZ-STG-04", "AZ-STG-05", "AZ-STG-07",
                "AZ-STG-11", "AZ-STG-12", "AZ-STG-13", "AZ-STG-19"),
    "nsg": ("AZ-NSG-01", "AZ-NSG-02", "AZ-NSG-03", "AZ-NSG-04"),
    "public_ip": ("AZ-PIP-01",),
    "keyvault": ("AZ-KV-01", "AZ-KV-02", "AZ-KV-03", "AZ-KV-08"),
    "webapp": ("AZ-APP-01",),
    "acr": ("AZ-ACR-01", "AZ-ACR-02"),
    "aks": ("AZ-AKS-01", "AZ-AKS-02"),
    "ai_account": ("AZ-AI-01",),
    "waf_policy": ("AZ-WAF-01",),
    "app_gateway": ("AZ-AGW-01", "AZ-AGW-02", "AZ-AGW-03"),
}

TITLES = {
    "AZ-STG-01": "Storage account allows anonymous blob access",
    "AZ-STG-02": "Storage account does not require secure transfer (HTTPS)",
    "AZ-STG-03": "Storage account accepts TLS below 1.2",
    "AZ-STG-04": "Storage account allows Shared Key authorization",
    "AZ-STG-05": "Storage account accepts connections from every network",
    "AZ-STG-07": "Storage account public network access is not disabled",
    "AZ-STG-11": "Storage account blob soft delete is off",
    "AZ-STG-12": "Storage account container soft delete is off",
    "AZ-STG-13": "Storage account blob versioning is off",
    "AZ-STG-19": "Storage account allows cross-tenant object replication",
    "AZ-NSG-01": "NSG allows SSH (22) from the internet",
    "AZ-NSG-02": "NSG allows RDP (3389) from the internet",
    "AZ-NSG-03": "NSG allows UDP from the internet",
    "AZ-NSG-04": "NSG allows HTTP/HTTPS straight to VMs from the internet",
    "AZ-PIP-01": "Public IP uses the Basic SKU (open by default)",
    "AZ-KV-01": "Key vault purge protection is off",
    "AZ-KV-02": "Key vault uses access policies instead of Azure RBAC",
    "AZ-KV-03": "Key vault accepts connections from every network",
    "AZ-KV-08": "Key vault public network access is not disabled",
    "AZ-APP-01": "App Service app accepts plain HTTP",
    "AZ-ACR-01": "Container registry admin user is enabled",
    "AZ-ACR-02": "Container registry allows anonymous pull",
    "AZ-AKS-01": "AKS cluster keeps local accounts",
    "AZ-AKS-02": "AKS API server is public with no authorized IP ranges",
    "AZ-AI-01": "AI services account accepts API keys from every network",
    "AZ-WAF-01": "WAF policy does not inspect request bodies",
    "AZ-AGW-01": "Application gateway runs no web application firewall",
    "AZ-AGW-02": "Application gateway TLS policy accepts TLS 1.0/1.1",
    "AZ-AGW-03": "Application gateway does not serve HTTP/2",
}

def live_def(cid: str):
    """The live declaration of an Azure check, from the module that declares it."""
    return azure_checks.DEFS.get(cid) or azure_cis.DEFS[cid]


for _fam, _ids in FAMILY_CHECKS.items():
    for _cid in _ids:
        if _cid not in azure_checks.CHECKS and _cid not in azure_cis.CHECKS:
            raise ValueError(f"{_cid} is in neither live Azure registry")
        for _fmt in (I.TERRAFORM, I.ARM):
            I.define(_fmt, _cid, TITLES[_cid], provider="azure", live=live_def(_cid))


# ── running a live check over one record ──────────────────────────────────────
class _Ctx:
    """What ``azure_cis``' checks read from their context, over the records of one file:
    ``inv`` (records by family), ``scope``, and ``arm`` (the per-resource ARM reads, here
    the storage account's blob service properties)."""

    def __init__(self, inv: Mapping[str, list], arm: Mapping[tuple, tuple]):
        self.inv = inv
        self._arm = arm
        self.snap = None
        self.directory = None

    @property
    def scope(self) -> str:
        return "iac"

    def arm(self, name: str, parent: str):
        return self._arm.get((name, str(parent).lower()), (None, None))

    def subscriptions(self) -> List[str]:
        return []


def _judge(cid: str, rec: ResourceRecord, related: Mapping[str, list],
           arm: Mapping[tuple, object]):
    """(verdict, unresolved values read, error) for ``cid`` on ``rec``."""
    touched: List[str] = []
    tracked = I.track_record(rec, touched)
    try:
        if cid in azure_checks.CHECKS:
            got = azure_checks.CHECKS[cid][1](tracked)
        else:
            family = next(f for f, ids in FAMILY_CHECKS.items() if cid in ids)
            inv = {family: [tracked]}
            for fam, recs in related.items():
                if fam != family:
                    inv[fam] = [I.track_record(x, touched) for x in recs]
            reads = {k: (I.track(v, touched) if v is not None else None, None)
                     for k, v in arm.items()}
            rows = azure_cis.CHECKS[cid][1](_Ctx(inv, reads))
            got = None
            for status, rid, msg in rows:
                if rid == rec.id and status != "INFO":
                    got = (status, str(msg).rsplit(" | ", 1)[0])
    except Exception as e:                              # noqa: BLE001
        if touched:
            return None, touched, ""
        return None, [], f"{type(e).__name__}: {e}"
    return got, touched, ""


def _report(sink: I.Sink, fmt: str, family: str, rec: ResourceRecord, file: str, line: int,
            resource: str, related: Mapping[str, list] = None, arm=None,
            suffix: str = "") -> None:
    whole = rec.properties.get("__unresolved__") if isinstance(rec.properties, Mapping) else None
    if whole is not None:
        for cid in FAMILY_CHECKS[family]:
            sink.add(I.OPEN, fmt, cid, file, line, resource,
                     f"not established: the whole properties object is {I._show(whole)}")
        return
    for cid in FAMILY_CHECKS[family]:
        got, touched, err = _judge(cid, rec, related or {}, arm or {})
        if err:
            sink.gap(file, fmt, f"{cid} could not be evaluated on {resource}: {err}")
            continue
        if touched and family == "nsg":
            probed = _deny_probe(cid, rec)
            if probed is not None:
                got, touched = probed, []
        if got is not None and suffix and got[0] == "FAIL" and not touched:
            got = (got[0], got[1] + suffix)
        sink.verdict(fmt, cid, file, line, resource, got, touched)


def _has_unresolved(v) -> bool:
    if isinstance(v, Unresolved):
        return True
    if isinstance(v, Mapping):
        return any(_has_unresolved(x) for x in v.values())
    if isinstance(v, list):
        return any(_has_unresolved(x) for x in v)
    return False


def _deny_probe(cid: str, rec: ResourceRecord) -> Optional[Tuple[str, str]]:
    """An NSG whose verdict read an unresolved rule is still a FAIL if it fails with that
    rule at its most restrictive: a Deny of everything from everywhere, at the rule's own
    priority (or the highest, when the priority is the unknown). The evaluation is
    monotone -- a rule can only close what that probe closes -- so a FAIL that survives
    the probe survives whatever the rule turns out to be. Anything else stays open."""
    rules = rec.properties.get("securityRules") if isinstance(rec.properties, Mapping) else None
    if not isinstance(rules, list):
        return None
    probed = []
    for r in rules:
        if not _has_unresolved(r):
            probed.append(r)
            continue
        props = r.get("properties") if isinstance(r, Mapping) else None
        prio = props.get("priority") if isinstance(props, Mapping) else None
        prio = prio if isinstance(prio, int) else 100
        probed.append({"name": "(unresolved rule, probed as deny-all)",
                       "properties": {"direction": "Inbound", "access": "Deny", "protocol": "*",
                                      "priority": prio, "sourceAddressPrefix": "*",
                                      "destinationPortRange": "*",
                                      "destinationAddressPrefix": "*"}})
    from dataclasses import replace
    got, touched, err = _judge(cid, replace(rec, properties={**rec.properties,
                                                             "securityRules": probed}), {}, {})
    if err or touched or got is None or got[0] != "FAIL":
        return None
    return got[0], got[1] + " (even if the unresolved rule denies everything at its priority)"


def _record(rid: str, name, rtype: str, props: Mapping, sku=None, kind="",
            tags=None) -> ResourceRecord:
    return ResourceRecord(id=rid, name=str(name), type=rtype.lower(), scope_uid="iac",
                          location="", resource_group="", properties=props,
                          sku=sku or {}, tags=tags or {}, identity=None,
                          kind=kind if isinstance(kind, str) else "")


def _enabled(v):
    """A Terraform bool as the REST API's Enabled/Disabled; unresolved stays unresolved."""
    if isinstance(v, Unresolved) or v is None:
        return v
    return "Enabled" if v else "Disabled"


def _not(v):
    return v if isinstance(v, Unresolved) or v is None else (not v)


# ═══════════════════════════════════════════════════════════════════════════════
#  Terraform azurerm
# ═══════════════════════════════════════════════════════════════════════════════
WEBAPP_TYPES = ("azurerm_linux_web_app", "azurerm_windows_web_app", "azurerm_app_service",
                "azurerm_linux_function_app", "azurerm_windows_function_app",
                "azurerm_function_app")


class _Tf:
    """One resource's attributes with locals resolved and provider defaults applied."""

    def __init__(self, res: I.TfResource, m: I.TfModule):
        self.res, self.m, self.b = res, m, res.body

    def get(self, *names, default=None):
        for n in names:
            if n in self.b:
                return self.m.resolve(self.b[n])
        return default

    def block(self, name):
        return I.first_block(self.b, name)

    def blocks(self, name):
        return I.blocks(self.b, name)


def _tf_name(t: _Tf) -> str:
    n = t.get("name")
    return n if isinstance(n, str) and not isinstance(n, Unresolved) else t.res.address


def _rule_props(t_get, block_get=None) -> dict:
    """An NSG rule's REST properties from its Terraform attributes (absent stays absent:
    the evaluator reads an absent destination as any, as Azure does)."""
    mapping = (("direction", "direction"), ("access", "access"), ("protocol", "protocol"),
               ("priority", "priority"), ("source_address_prefix", "sourceAddressPrefix"),
               ("source_address_prefixes", "sourceAddressPrefixes"),
               ("destination_port_range", "destinationPortRange"),
               ("destination_port_ranges", "destinationPortRanges"),
               ("destination_address_prefix", "destinationAddressPrefix"),
               ("destination_address_prefixes", "destinationAddressPrefixes"))
    out = {}
    for tf, rest in mapping:
        v = t_get(tf)
        if v is not None:
            out[rest] = [str(x) for x in v] if isinstance(v, list) else v
    for tf, rest in (("source_application_security_group_ids", "sourceApplicationSecurityGroups"),
                     ("destination_application_security_group_ids",
                      "destinationApplicationSecurityGroups")):
        v = t_get(tf)
        if isinstance(v, Unresolved):
            out[rest] = v
        elif v:
            out[rest] = [{"id": str(x)} for x in v]
    return out


def _tf_storage(t: _Tf, m: I.TfModule):
    major = m.provider_major("azurerm")
    modern = major is None or major >= 3
    props: dict = {
        "allowBlobPublicAccess": t.get("allow_nested_items_to_be_public",
                                       "allow_blob_public_access", default=modern),
        "supportsHttpsTrafficOnly": t.get("https_traffic_only_enabled",
                                          "enable_https_traffic_only", default=True),
        "minimumTlsVersion": t.get("min_tls_version", default="TLS1_2" if modern else "TLS1_0"),
        "allowSharedKeyAccess": t.get("shared_access_key_enabled", default=True),
        "publicNetworkAccess": _enabled(t.get("public_network_access_enabled", default=True)),
        "isHnsEnabled": t.get("is_hns_enabled", default=False),
    }
    cross = t.get("cross_tenant_replication_enabled", default=_MISSING)
    if cross is _MISSING:
        cross = {3: True, 4: False}.get(major, _MISSING)
    if cross is not _MISSING:
        props["allowCrossTenantReplication"] = cross
    nr = t.block("network_rules")
    if isinstance(nr, Unresolved):
        props["networkAcls"] = nr
    elif isinstance(nr, Mapping):
        props["networkAcls"] = {"defaultAction": m.resolve(nr.get("default_action"))}
    else:
        linked, unknown = [], []
        for x in m.of_type("azurerm_storage_account_network_rules"):
            how = m.links(x, ("storage_account_id", "storage_account_name"), t.res)
            (linked if how == "yes" else unknown if how == "unknown" else []).append(x)
        if linked:
            props["networkAcls"] = {"defaultAction": m.resolve(linked[0].body.get("default_action"))}
        elif unknown:
            props["networkAcls"] = Unresolved(
                f"{unknown[0].address}.storage_account_id (cannot tell which account it governs)")
        else:
            props["networkAcls"] = {"defaultAction": "Allow"}   # no rules: every network
    kind = t.get("account_kind", default="StorageV2")
    rec = _record(t.res.address, _tf_name(t), "Microsoft.Storage/storageAccounts", props,
                  kind=kind)
    arm = {}
    if not (isinstance(kind, str) and kind == "FileStorage"):
        bp = t.block("blob_properties")
        if isinstance(bp, Unresolved):
            blob = {"properties": bp}
        else:
            bp = bp or {}
            blob_props = {"isVersioningEnabled": m.resolve(bp.get("versioning_enabled", False))}
            for tf, rest in (("delete_retention_policy", "deleteRetentionPolicy"),
                             ("container_delete_retention_policy",
                              "containerDeleteRetentionPolicy")):
                pol = I.first_block(bp, tf)
                if isinstance(pol, Unresolved):
                    blob_props[rest] = pol
                elif isinstance(pol, Mapping):
                    blob_props[rest] = {"enabled": True,
                                        "days": m.resolve(pol.get("days", 7))}
            blob = {"properties": blob_props}
        arm[("blob_service", rec.id.lower())] = blob
    return rec, arm


def _nsg_rules_tf(m: I.TfModule, nsg: I.TfResource):
    rules = []
    inline = I.blocks(nsg.body, "security_rule")
    if isinstance(inline, Unresolved):
        return inline
    for sr in inline:
        rules.append({"name": m.resolve(sr.get("name")) or "?",
                      "properties": _rule_props(lambda k, s=sr: m.resolve(s.get(k)))})
    for x in m.of_type("azurerm_network_security_rule"):
        how = m.links(x, ("network_security_group_name", "network_security_group_id"), nsg)
        if how == "yes":
            rules.append({"name": m.resolve(x.body.get("name")) or x.address,
                          "properties": _rule_props(lambda k, s=x.body: m.resolve(s.get(k)))})
        elif how == "unknown":
            rules.append(Unresolved(f"{x.address} (its NSG cannot be followed)"))
    return rules


def _tf_webapp(t: _Tf) -> ResourceRecord:
    return _record(t.res.address, _tf_name(t), "Microsoft.Web/sites",
                   {"httpsOnly": t.get("https_only", default=False)})


def _tf_keyvault(t: _Tf) -> ResourceRecord:
    props = {"enablePurgeProtection": t.get("purge_protection_enabled", default=False),
             "enableRbacAuthorization": t.get("rbac_authorization_enabled",
                                              "enable_rbac_authorization", default=False),
             "publicNetworkAccess": _enabled(t.get("public_network_access_enabled",
                                                   default=True))}
    acl = t.block("network_acls")
    if isinstance(acl, Unresolved):
        props["networkAcls"] = acl
    elif isinstance(acl, Mapping):
        props["networkAcls"] = {"defaultAction": t.m.resolve(acl.get("default_action"))}
    return _record(t.res.address, _tf_name(t), "Microsoft.KeyVault/vaults", props)


def _tf_aks(t: _Tf) -> ResourceRecord:
    prof = t.block("api_server_access_profile")
    if isinstance(prof, Unresolved):
        ranges = prof
    elif isinstance(prof, Mapping):
        ranges = t.m.resolve(prof.get("authorized_ip_ranges", []))
    else:
        ranges = t.get("api_server_authorized_ip_ranges", default=[])
    return _record(t.res.address, _tf_name(t), "Microsoft.ContainerService/managedClusters",
                   {"disableLocalAccounts": t.get("local_account_disabled", default=False),
                    "apiServerAccessProfile": {
                        "enablePrivateCluster": t.get("private_cluster_enabled", default=False),
                        "authorizedIPRanges": ranges}})


def _tf_ai(t: _Tf) -> ResourceRecord:
    props = {"disableLocalAuth": _not(t.get("local_auth_enabled", default=True)),
             "publicNetworkAccess": _enabled(t.get("public_network_access_enabled",
                                                   default=True))}
    acl = t.block("network_acls")
    if isinstance(acl, Unresolved):
        props["networkAcls"] = acl
    elif isinstance(acl, Mapping):
        props["networkAcls"] = {"defaultAction": t.m.resolve(acl.get("default_action"))}
    return _record(t.res.address, _tf_name(t), "Microsoft.CognitiveServices/accounts", props,
                   kind=t.get("kind", default=""))


def _tf_waf(t: _Tf) -> ResourceRecord:
    ps = t.block("policy_settings")
    if isinstance(ps, Unresolved):
        settings = ps
    else:
        ps = ps or {}
        on = t.m.resolve(ps.get("enabled", True))
        settings = {"state": _enabled(on),
                    "requestBodyCheck": t.m.resolve(ps.get("request_body_check", True))}
    return _record(t.res.address, _tf_name(t),
                   "Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies",
                   {"policySettings": settings})


def _ssl_policy(blk, m: I.TfModule):
    if isinstance(blk, Unresolved):
        return blk
    if not isinstance(blk, Mapping):
        return None
    out = {}
    for tf, rest in (("policy_type", "policyType"), ("policy_name", "policyName"),
                     ("min_protocol_version", "minProtocolVersion"),
                     ("disabled_protocols", "disabledSslProtocols")):
        if tf in blk:
            out[rest] = m.resolve(blk[tf])
    return out


def _tf_agw(t: _Tf, m: I.TfModule) -> ResourceRecord:
    sku = t.block("sku")
    tier = m.resolve(sku.get("tier")) if isinstance(sku, Mapping) else sku
    props: dict = {"sku": {"tier": tier}, "enableHttp2": t.get("enable_http2", default=False)}
    fp = t.get("firewall_policy_id")
    if fp is not None:
        ref = tf_reference(fp)
        if ref and ref[0] == "azurerm_web_application_firewall_policy" and m.get(ref[0], ref[1]):
            props["firewallPolicy"] = {"id": f"{ref[0]}.{ref[1]}"}
        else:
            props["firewallPolicy"] = {"id": fp if isinstance(fp, Unresolved) else str(fp)}
    wc = t.block("waf_configuration")
    if isinstance(wc, Unresolved):
        props["webApplicationFirewallConfiguration"] = wc
    elif isinstance(wc, Mapping):
        props["webApplicationFirewallConfiguration"] = {"enabled": m.resolve(wc.get("enabled"))}
    pol = _ssl_policy(t.block("ssl_policy"), m)
    if pol is not None:
        props["sslPolicy"] = pol
    profiles = t.blocks("ssl_profile")
    if isinstance(profiles, Unresolved):
        props["sslProfiles"] = profiles
    else:
        props["sslProfiles"] = [
            {"id": str(m.resolve(p.get("name"))), "name": m.resolve(p.get("name")),
             "properties": {"sslPolicy": _ssl_policy(I.first_block(p, "ssl_policy"), m) or {}}}
            for p in profiles]
    listeners = t.blocks("http_listener")
    if isinstance(listeners, Unresolved):
        props["httpListeners"] = listeners
    else:
        props["httpListeners"] = [
            {"properties": ({"sslProfile": {"id": str(m.resolve(x["ssl_profile_name"]))}}
                            if x.get("ssl_profile_name") else {})} for x in listeners]
    return _record(t.res.address, _tf_name(t), "Microsoft.Network/applicationGateways", props)


def evaluate_terraform(m: I.TfModule, sink: I.Sink) -> None:
    fmt = I.TERRAFORM
    for res in m.of_type("azurerm_storage_account"):
        rec, arm = _tf_storage(_Tf(res, m), m)
        _report(sink, fmt, "storage", rec, res.file, res.line, res.address, arm=arm)

    nsg_rule_owner: Dict[str, str] = {}
    for res in m.of_type("azurerm_network_security_group"):
        rules = _nsg_rules_tf(m, res)
        for x in m.of_type("azurerm_network_security_rule"):
            if m.links(x, ("network_security_group_name", "network_security_group_id"),
                       res) == "yes":
                nsg_rule_owner[x.address] = res.address
        rec = _record(res.address, _tf_name(_Tf(res, m)),
                      "Microsoft.Network/networkSecurityGroups", {"securityRules": rules})
        _report(sink, fmt, "nsg", rec, res.file, res.line, res.address)
    for x in m.of_type("azurerm_network_security_rule"):
        if x.address in nsg_rule_owner:
            continue
        # Its NSG is not in this module: the rule is judged as written. A higher-priority
        # Deny in that NSG would shadow it, which the message says.
        rec = _record(x.address, x.address, "Microsoft.Network/networkSecurityGroups",
                      {"securityRules": [{"name": m.resolve(x.body.get("name")) or x.address,
                                          "properties": _rule_props(
                                              lambda k, s=x.body: m.resolve(s.get(k)))}]})
        _report(sink, fmt, "nsg", rec, x.file, x.line, x.address,
                suffix=" (the rule's NSG is not in this module, so a higher-priority Deny "
                       "there is not ruled out)")

    major = m.provider_major("azurerm")
    for res in m.of_type("azurerm_public_ip"):
        t = _Tf(res, m)
        sku = t.get("sku", default={4: "Standard", 3: "Basic", 2: "Basic"}.get(major))
        rec = _record(res.address, _tf_name(t), "Microsoft.Network/publicIPAddresses", {},
                      sku={"name": sku} if sku is not None else {})
        _report(sink, fmt, "public_ip", rec, res.file, res.line, res.address)

    simple = (("azurerm_key_vault", "keyvault", _tf_keyvault),
              ("azurerm_container_registry", "acr", lambda t: _record(
                  t.res.address, _tf_name(t), "Microsoft.ContainerRegistry/registries",
                  {"adminUserEnabled": t.get("admin_enabled", default=False),
                   "anonymousPullEnabled": t.get("anonymous_pull_enabled", default=False)})),
              ("azurerm_kubernetes_cluster", "aks", _tf_aks),
              ("azurerm_cognitive_account", "ai_account", _tf_ai))
    for rtype, family, build in simple:
        for res in m.of_type(rtype):
            _report(sink, fmt, family, build(_Tf(res, m)), res.file, res.line, res.address)
    for res in m.of_type(*WEBAPP_TYPES):
        _report(sink, fmt, "webapp", _tf_webapp(_Tf(res, m)), res.file, res.line, res.address)

    wafs = [(res, _tf_waf(_Tf(res, m)))
            for res in m.of_type("azurerm_web_application_firewall_policy")]
    for res, rec in wafs:
        _report(sink, fmt, "waf_policy", rec, res.file, res.line, res.address)
    for res in m.of_type("azurerm_application_gateway"):
        rec = _tf_agw(_Tf(res, m), m)
        _report(sink, fmt, "app_gateway", rec, res.file, res.line, res.address,
                related={"waf_policy": [r for _, r in wafs]})


# ═══════════════════════════════════════════════════════════════════════════════
#  ARM templates
# ═══════════════════════════════════════════════════════════════════════════════
ARM_FAMILIES = {
    "microsoft.storage/storageaccounts": "storage",
    "microsoft.network/networksecuritygroups": "nsg",
    "microsoft.network/publicipaddresses": "public_ip",
    "microsoft.keyvault/vaults": "keyvault",
    "microsoft.web/sites": "webapp",
    "microsoft.containerregistry/registries": "acr",
    "microsoft.containerservice/managedclusters": "aks",
    "microsoft.cognitiveservices/accounts": "ai_account",
    "microsoft.network/applicationgatewaywebapplicationfirewallpolicies": "waf_policy",
    "microsoft.network/applicationgateways": "app_gateway",
}
#: Documented, stable REST API defaults an ARM template may leave out.
ARM_DEFAULTS = {
    "webapp": {"httpsOnly": False},
    "acr": {"adminUserEnabled": False, "anonymousPullEnabled": False},
}
_VARIABLE = re.compile(r"^\[\s*variables\(\s*'([^']+)'\s*\)\s*\]$")


class _Arm:
    """A template's resources, flattened, with expressions as ``Unresolved``."""

    def __init__(self, doc: Mapping):
        self.variables = doc.get("variables") if isinstance(doc.get("variables"), Mapping) else {}
        self.items: List[Tuple[str, str, Mapping, Optional[str]]] = []   # (type, name, res, parent)
        self._collect(doc, None, None)

    def value(self, v, _depth: int = 0):
        if _depth > 8:
            return v
        if isinstance(v, str):
            if v.startswith("[[") or not v.startswith("["):
                return v[1:] if v.startswith("[[") else v
            m = _VARIABLE.match(v.strip())
            if m and m.group(1) in self.variables:
                inner = self.variables[m.group(1)]
                if not (isinstance(inner, str) and inner.startswith("[") and
                        not inner.startswith("[[")):
                    return self.value(inner, _depth + 1)
            return Unresolved(v)
        if isinstance(v, Mapping):
            return {k: self.value(x, _depth + 1) for k, x in v.items()}
        if isinstance(v, list):
            return [self.value(x, _depth + 1) for x in v]
        return v

    def _collect(self, doc: Mapping, parent_type: Optional[str], parent_name: Optional[str]):
        res = doc.get("resources")
        if isinstance(res, Mapping):                       # languageVersion 2.0
            res = list(res.values())
        for r in res or []:
            if not isinstance(r, Mapping) or not isinstance(r.get("type"), str):
                continue
            rtype = r["type"]
            if parent_type and "/" not in rtype:          # a nested child: short type
                rtype = f"{parent_type}/{rtype}"
            name = r.get("name")
            if parent_name is not None and isinstance(name, str) and not name.startswith("["):
                name = f"{parent_name}/{name}"
            self.items.append((rtype, name, r, parent_name))
            if r.get("resources"):
                self._collect(r, rtype, name if isinstance(name, str) else None)
            if rtype.lower() == "microsoft.resources/deployments":
                tpl = (r.get("properties") or {}).get("template")
                if isinstance(tpl, Mapping):
                    inner = _Arm(tpl)
                    self.items += inner.items


def _arm_line(text: str, rtype: str, nth: int) -> int:
    """The line of the ``nth`` occurrence of this type string (JSON keeps no positions)."""
    pat = re.compile(r'"type"\s*:\s*"' + re.escape(rtype) + '"', re.IGNORECASE)
    hits = [m.start() for m in pat.finditer(text)]
    if nth < len(hits):
        return text.count("\n", 0, hits[nth]) + 1
    return 1


def evaluate_arm(path: str, text: str, doc: Mapping, sink: I.Sink) -> None:
    fmt = I.ARM
    arm = _Arm(doc)
    seen: Dict[str, int] = {}
    entries = []
    for rtype, name, res, _parent in arm.items:
        n = seen.get(rtype.lower(), 0)
        seen[rtype.lower()] = n + 1
        entries.append((rtype, arm.value(name), res, _arm_line(text, rtype, n)))

    def short(name) -> str:
        return str(name) if not isinstance(name, Unresolved) else f"<{name}>"

    def leaf(name) -> Optional[str]:
        return name.rsplit("/", 1)[0] if isinstance(name, str) and \
            not isinstance(name, Unresolved) and "/" in name else None

    # child resources folded into their parent: an NSG's securityRules, an account's blob
    # service. A child whose parent name is an expression cannot be attributed.
    nsg_children: Dict[str, list] = {}
    blob_children: Dict[str, Mapping] = {}
    orphan_rules = orphan_blob = None
    for rtype, name, res, _line in entries:
        low = rtype.lower()
        if low == "microsoft.network/networksecuritygroups/securityrules":
            parent = leaf(name)
            item = {"name": short(name), "properties": arm.value(res.get("properties") or {})}
            if parent is None:
                orphan_rules = Unresolved(f"securityRules child {short(name)} (its NSG name "
                                          f"is an expression)")
            else:
                nsg_children.setdefault(parent.lower(), []).append(item)
        elif low == "microsoft.storage/storageaccounts/blobservices":
            parent = leaf(name)
            if parent is None:
                orphan_blob = Unresolved(f"blobServices child {short(name)} (its account "
                                         f"name is an expression)")
            else:
                blob_children[parent.lower()] = arm.value(res.get("properties") or {})

    wafs = []
    for rtype, name, res, line in entries:
        family = ARM_FAMILIES.get(rtype.lower())
        if family != "waf_policy":
            continue
        rec = _arm_record(arm, rtype, name, res, family)
        wafs.append(rec)
    for rtype, name, res, line in entries:
        family = ARM_FAMILIES.get(rtype.lower())
        if family is None:
            continue
        rec = _arm_record(arm, rtype, name, res, family)
        extra = {}
        if family == "nsg":
            rules = rec.properties.get("securityRules")
            if not isinstance(rules, Unresolved):
                rules = list(rules or [])
                if isinstance(name, str) and not isinstance(name, Unresolved):
                    rules += nsg_children.get(name.lower(), [])
                if orphan_rules is not None:
                    rules.append(orphan_rules)
                rec = _replace_props(rec, securityRules=rules)
        if family == "storage" and not (rec.kind == "FileStorage"):
            if isinstance(name, str) and not isinstance(name, Unresolved) and \
                    name.lower() in blob_children:
                blob = {"properties": blob_children[name.lower()]}
            elif orphan_blob is not None:
                blob = {"properties": orphan_blob}
            else:
                blob = {"properties": {}}      # no blob service child: the service defaults
            extra = {("blob_service", rec.id.lower()): blob}
        _report(sink, fmt, family, rec, path, line, f"{rtype}/{short(name)}", arm=extra,
                related={"waf_policy": wafs} if family == "app_gateway" else None)


def _replace_props(rec: ResourceRecord, **changes) -> ResourceRecord:
    from dataclasses import replace
    return replace(rec, properties={**rec.properties, **changes})


def _api_at_least(res: Mapping, version: str) -> bool:
    v = res.get("apiVersion")
    return isinstance(v, str) and not v.startswith("[") and v[:10] >= version


def _arm_record(arm: _Arm, rtype: str, name, res: Mapping, family: str) -> ResourceRecord:
    props = arm.value(res.get("properties") or {})
    if isinstance(props, Mapping):
        props = dict(props)
        for k, v in ARM_DEFAULTS.get(family, {}).items():
            props.setdefault(k, v)
        if family == "storage":
            if _api_at_least(res, "2019-04-01"):
                props.setdefault("supportsHttpsTrafficOnly", True)
            # no networkAcls: the account's firewall admits every network
            props.setdefault("networkAcls", {"defaultAction": "Allow"})
    sku = arm.value(res.get("sku") or {})
    kind = arm.value(res.get("kind") or "")
    rid = f"{rtype}/{name}".lower()
    return _record(rid, name, rtype, props if isinstance(props, Mapping) else
                   {"__unresolved__": props}, sku=sku if isinstance(sku, Mapping) else {},
                   kind=kind if isinstance(kind, str) and not isinstance(kind, Unresolved)
                   else "")
