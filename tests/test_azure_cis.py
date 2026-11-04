"""engine/azure_cis — the CIS Microsoft Azure Foundations checks (Phase 1, Azure A).

Each check's verdicts on a configured, a misconfigured and (where a property can go
unreported) an unstated input, driven through the real collectors (Resource Graph and the
Resource Manager reads) over the fakes in tests/_fake_azure.py, at a fixed collection time.
Then what a gap, a partial read and an absent directory do: never a PASS.
"""
import os
import sys
from datetime import datetime, timezone

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import _fake_azure as F                                                  # noqa: E402
from engine import azure_arm as A, azure_cis as C                        # noqa: E402
from engine import azure_directory as Dir, azure_inventory as I          # noqa: E402

NOW = datetime(2026, 11, 4, tzinfo=timezone.utc).timestamp()
OTHER = "11111111-2222-4333-8444-555555555555"
SID = F.rid(F.STORAGE_T, "s").lower()
KV_T = "Microsoft.KeyVault/vaults"
DBX_T = "Microsoft.Databricks/workspaces"


def _run(rg=None, arm=None, *, subs=(F.SUB,), directory=None, tenant=False, ancestors=None):
    fake = F.FakeResourceGraph(rg or {}, subscriptions=subs)
    if ancestors:
        fake.subscriptions = [{"subscriptionId": s, "name": s, "properties": {
            "managementGroupAncestorsChain": [{"name": m} for m in ancestors.get(s, [])]}}
            for s in subs]
    snap = I.collect(fake, F.SCOPE, clock=lambda: NOW)
    A.collect(F.FakeArm(arm or {}), snap, tenant=tenant)
    return C.evaluate(snap, directory)


def _st(cid, rg=None, arm=None, **kw):
    return {r[0] for r in _run(rg, arm, **kw)[0] if r[1] == cid}


def _days_ago(n):
    return datetime.fromtimestamp(NOW - n * 86400, tz=timezone.utc).isoformat()


def stg(**p):
    return {"storage": [F.storage("s", **p)]}


def blob(**p):
    return {"blob_service": {SID: {"properties": p}}}


def files(**p):
    return {"file_service": {SID: {"properties": p}}}


_PE = [{"id": "pe", "properties": {"privateLinkServiceConnectionState": {"status": "Approved"}}}]
_PENDING = [{"id": "pe", "properties": {"privateLinkServiceConnectionState": {"status": "Pending"}}}]
_CROWN = {"DataClassification": "confidential"}
_SMB = lambda **s: {"protocolSettings": {"smb": s}}                       # noqa: E731

STORAGE = [
    ("AZ-STG-07", stg(publicNetworkAccess="Disabled"), None, {"PASS"}),
    ("AZ-STG-07", stg(), None, {"FAIL"}),
    ("AZ-STG-07", stg(publicNetworkAccess="SecuredByPerimeter"), None, {"WARN"}),
    ("AZ-STG-08", stg(), files(shareDeleteRetentionPolicy={"enabled": True, "days": 7}), {"PASS"}),
    ("AZ-STG-08", stg(), files(), {"FAIL"}),
    ("AZ-STG-08", {"storage": [F.storage("s", kind="BlobStorage")]}, None, {"INFO"}),
    ("AZ-STG-09", stg(), files(**_SMB(versions="SMB3.1.1")), {"PASS"}),
    ("AZ-STG-09", stg(), files(**_SMB(versions="SMB3.0;SMB3.1.1")), {"FAIL"}),
    ("AZ-STG-09", stg(), files(), {"FAIL"}),                        # unset: every version
    ("AZ-STG-10", stg(), files(**_SMB(channelEncryption="AES-256-GCM")), {"PASS"}),
    ("AZ-STG-10", stg(), files(**_SMB(channelEncryption="AES-128-GCM;AES-256-GCM")), {"FAIL"}),
    ("AZ-STG-10", stg(), files(), {"FAIL"}),
    ("AZ-STG-11", stg(), blob(deleteRetentionPolicy={"enabled": True, "days": 7}), {"PASS"}),
    ("AZ-STG-11", stg(), blob(deleteRetentionPolicy={"enabled": False}), {"FAIL"}),
    ("AZ-STG-11", {"storage": [F.storage("s", kind="FileStorage")]}, None, {"INFO"}),
    ("AZ-STG-12", stg(), blob(containerDeleteRetentionPolicy={"enabled": True}), {"PASS"}),
    ("AZ-STG-12", stg(), blob(), {"FAIL"}),
    ("AZ-STG-13", stg(), blob(isVersioningEnabled=True), {"PASS"}),
    ("AZ-STG-13", stg(), blob(), {"FAIL"}),
    ("AZ-STG-13", stg(isHnsEnabled=True), blob(), {"WARN"}),               # a Data Lake account
    ("AZ-STG-14", stg(keyPolicy={"keyExpirationPeriodInDays": 90}), None, {"PASS"}),
    ("AZ-STG-14", stg(allowSharedKeyAccess=False), None, {"PASS"}),
    ("AZ-STG-14", stg(), None, {"FAIL"}),
    ("AZ-STG-15", stg(keyCreationTime={"key1": _days_ago(10), "key2": _days_ago(80)}), None,
     {"PASS"}),
    ("AZ-STG-15", stg(keyCreationTime={"key1": _days_ago(10), "key2": _days_ago(400)}), None,
     {"FAIL"}),
    ("AZ-STG-15", stg(), None, {"WARN"}),                           # never recorded
    ("AZ-STG-15", stg(allowSharedKeyAccess=False), None, {"PASS"}),
    ("AZ-STG-16", stg(privateEndpointConnections=_PE), None, {"PASS"}),
    ("AZ-STG-16", stg(privateEndpointConnections=_PENDING), None, {"FAIL"}),
    ("AZ-STG-17", stg(defaultToOAuthAuthentication=True), None, {"PASS"}),
    ("AZ-STG-17", stg(), None, {"FAIL"}),
    ("AZ-STG-18", stg(networkAcls={"bypass": "Logging, AzureServices"}), None, {"PASS"}),
    ("AZ-STG-18", stg(networkAcls={"bypass": "None"}), None, {"FAIL"}),
    ("AZ-STG-18", stg(), None, {"WARN"}),
    ("AZ-STG-19", stg(allowCrossTenantReplication=False), None, {"PASS"}),
    ("AZ-STG-19", stg(allowCrossTenantReplication=True), None, {"FAIL"}),
    ("AZ-STG-19", stg(), None, {"WARN"}),
    ("AZ-STG-20", stg(), {"locks": {F.sub_id(): [F.lock(F.rid(F.STORAGE_T, "s"))]}}, {"PASS"}),
    ("AZ-STG-20", stg(), {"locks": {F.sub_id(): [F.lock(
        f"{F.sub_id()}/resourceGroups/rg-app", level="ReadOnly")]}}, {"PASS"}),
    ("AZ-STG-20", stg(), {"locks": {F.sub_id(): [F.lock(F.rid(F.STORAGE_T, "s2"))]}}, {"FAIL"}),
    ("AZ-STG-21", {"storage": [dict(F.storage("s", tags=_CROWN), sku={"name": "Standard_LRS"})]},
     None, {"FAIL"}),
    ("AZ-STG-21", {"storage": [F.storage("s", tags=_CROWN)]}, None, {"WARN"}),     # no SKU
    ("AZ-STG-21", {"storage": [dict(F.storage("s", tags=_CROWN), sku={"name": "Standard_RAGZRS"})]},
     None, {"PASS"}),
    ("AZ-STG-21", stg(), None, {"INFO"}),                           # not marked critical
]


def nsg(*rules):
    return {"nsg": [F.nsg("n", *rules)]}


def _flows(*logs):
    return {"flow_logs": list(logs)}


NSG_ID = F.rid(F.NSG_T, "n")
VNET_ID = F.rid(F.VNET_T, "v")


def _agw(**props):
    row = F.app_gateway("gw")
    row["properties"].update(props)
    return {"app_gateway": [row]}


WAF_ID = F.rid("Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies", "w")


def _waf_disabled():
    w = F.waf_policy("w")
    w["properties"]["policySettings"]["state"] = "Disabled"
    return w


def _with_location(row, location):
    row["location"] = location
    return row


NETWORK = [
    ("AZ-NSG-02", nsg(F.rule("rdp", port="3389")), None, {"FAIL"}),
    ("AZ-NSG-02", nsg(F.rule("ssh", port="22")), None, {"PASS"}),
    ("AZ-NSG-03", nsg(F.rule("dns", port="53", protocol="Udp")), None, {"FAIL"}),
    ("AZ-NSG-03", nsg(F.rule("ssh", port="22")), None, {"PASS"}),
    ("AZ-NSG-04", nsg(F.rule("web", port="443")), None, {"FAIL"}),
    ("AZ-NSG-04", nsg(F.rule("web", port="443", source="203.0.113.0/24")), None, {"PASS"}),
    ("AZ-NET-01", _flows(F.flow_log("f", NSG_ID, days=30)), None, {"FAIL"}),
    ("AZ-NET-01", _flows(F.flow_log("f", NSG_ID, days=90)), None, {"PASS"}),
    ("AZ-NET-01", _flows(F.flow_log("f", NSG_ID, days=0)), None, {"PASS"}),    # forever
    ("AZ-NET-01", _flows(F.flow_log("f", NSG_ID, days=30, retention=False)), None, {"PASS"}),
    ("AZ-NET-01", _flows(F.flow_log("f", NSG_ID, enabled=False)), None, {"FAIL"}),
    ("AZ-NET-01", _flows(F.flow_log("f", VNET_ID)), None, {"INFO"}),
    ("AZ-NET-03", _flows(F.flow_log("f", VNET_ID, days=7)), None, {"FAIL"}),
    ("AZ-NET-03", _flows(F.flow_log("f", VNET_ID, days=120)), None, {"PASS"}),
    ("AZ-NET-02", {"vnet": [F.vnet("v")], "network_watcher": [F.network_watcher("eastus")]},
     None, {"PASS"}),
    ("AZ-NET-02", {"vnet": [_with_location(F.vnet("v"), "westus")],
                   "network_watcher": [F.network_watcher("eastus")]}, None, {"FAIL"}),
    ("AZ-NET-02", {}, None, {"INFO"}),
    ("AZ-NET-04", {"vpn_gateway": [F.vpn_gateway("g")]}, None, {"PASS"}),
    ("AZ-NET-04", {"vpn_gateway": [F.vpn_gateway("g", auth=("AAD", "Certificate"))]}, None,
     {"FAIL"}),
    ("AZ-NET-04", {"vpn_gateway": [F.vpn_gateway("g", p2s=False)]}, None, {"INFO"}),
    ("AZ-NET-05", {"vnet": [F.vnet("v", web=None)]}, None, {"FAIL"}),
    ("AZ-NET-05", {"vnet": [F.vnet("v", web="n")]}, None, {"PASS"}),
    ("AZ-NET-05", {"vnet": [F.vnet("v", GatewaySubnet=None)]}, None, {"INFO"}),
    ("AZ-NET-06", {"vm": [F.vm("m", nics=[])], "bastion": [F.bastion("b")]}, None, {"PASS"}),
    ("AZ-NET-06", {"vm": [F.vm("m", nics=[])]}, None, {"FAIL"}),
    ("AZ-NET-06", {}, None, {"INFO"}),
    ("AZ-NET-07", {"vnet": [dict(F.vnet("v"), properties={"enableDdosProtection": True})]},
     None, {"PASS"}),
    ("AZ-NET-07", {"vnet": [F.vnet("v")]}, None, {"FAIL"}),
    ("AZ-AGW-01", {**_agw(sku={"tier": "WAF_v2"}, firewallPolicy={"id": WAF_ID}),
                   "waf_policy": [F.waf_policy("w")]}, None, {"PASS"}),
    ("AZ-AGW-01", {**_agw(sku={"tier": "WAF_v2"}, firewallPolicy={"id": WAF_ID}),
                   "waf_policy": [_waf_disabled()]}, None, {"FAIL"}),     # review #5
    ("AZ-AGW-01", _agw(sku={"tier": "WAF_v2"}, firewallPolicy={"id": WAF_ID}), None, {"WARN"}),
    ("AZ-AGW-01", _agw(sku={"tier": "WAF_v2"},
                       webApplicationFirewallConfiguration={"enabled": True}), None, {"PASS"}),
    ("AZ-AGW-01", _agw(sku={"tier": "WAF_v2"}), None, {"FAIL"}),
    ("AZ-AGW-01", _agw(sku={"tier": "Standard_v2"}), None, {"FAIL"}),
    ("AZ-AGW-01", _agw(), None, {"WARN"}),
    ("AZ-AGW-02", _agw(sslPolicy={"policyType": "Predefined",
                                  "policyName": "AppGwSslPolicy20150501"}), None, {"FAIL"}),
    ("AZ-AGW-02", _agw(sslPolicy={"policyType": "Predefined",
                                  "policyName": "AppGwSslPolicy20220101S"}), None, {"PASS"}),
    ("AZ-AGW-02", _agw(sslPolicy={"policyType": "CustomV2", "minProtocolVersion": "TLSv1_2"}),
     None, {"PASS"}),
    ("AZ-AGW-02", _agw(sslPolicy={"policyType": "Custom", "minProtocolVersion": "TLSv1_1"}),
     None, {"FAIL"}),
    ("AZ-AGW-02", _agw(defaultPredefinedSslPolicy="AppGwSslPolicy20220101"), None, {"PASS"}),
    ("AZ-AGW-02", _agw(defaultPredefinedSslPolicy="AppGwSslPolicy20150501"), None, {"FAIL"}),
    ("AZ-AGW-02", _agw(), None, {"WARN"}),
    ("AZ-AGW-03", _agw(enableHttp2=True), None, {"PASS"}),
    ("AZ-AGW-03", _agw(), None, {"FAIL"}),
    ("AZ-WAF-01", {"waf_policy": [F.waf_policy("w")]}, None, {"PASS"}),
    ("AZ-WAF-01", {"waf_policy": [F.waf_policy("w", body=False)]}, None, {"FAIL"}),
    ("AZ-WAF-01", {"waf_policy": [dict(F.waf_policy("w"), properties={})]}, None, {"WARN"}),
    ("AZ-WAF-02", {"waf_policy": [F.waf_policy("w")]}, None, {"PASS"}),
    ("AZ-WAF-02", {"waf_policy": [F.waf_policy("w", bots=False)]}, None, {"FAIL"}),
    ("AZ-WAF-01", {"waf_policy": [_waf_disabled()]}, None, {"FAIL"}),        # review #5
    ("AZ-WAF-02", {"waf_policy": [_waf_disabled()]}, None, {"FAIL"}),
]

UAA = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"


def _owners(n, scope=None):
    return [F.role_assignment(f"p{i}", F.OWNER, scope, name=f"o{i}") for i in range(n)]


def _role(guid, actions, scopes=None):
    d = F.role_definition(guid, f"role-{guid[-4:]}", actions)
    d["properties"]["assignableScopes"] = scopes or [F.sub_id()]
    return d


RBAC = [
    ("AZ-RBAC-01", {"role_assignments": [F.role_assignment("p", UAA, "/")]}, None, {"FAIL"}),
    ("AZ-RBAC-01", {"role_assignments": _owners(2)}, None, {"PASS"}),
    ("AZ-RBAC-01", {}, None, {"INFO"}),
    ("AZ-RBAC-02", {"role_definitions": [_role("c0ffee00-0000-4000-8000-0000000000a1", ["*"])]},
     None, {"FAIL"}),
    ("AZ-RBAC-02", {"role_definitions": [_role("c0ffee00-0000-4000-8000-0000000000a1", ["*"],
                                               [f"{F.sub_id()}/resourceGroups/rg"])]},
     None, {"PASS"}),
    ("AZ-RBAC-02", {}, None, {"INFO"}),
    ("AZ-RBAC-03", {"role_definitions": [_role("c0ffee00-0000-4000-8000-0000000000a2",
                                               ["Microsoft.Authorization/locks/*"])]},
     None, {"PASS"}),
    ("AZ-RBAC-03", {"role_definitions": [_role("c0ffee00-0000-4000-8000-0000000000a3", ["*"])]},
     None, {"FAIL"}),                                    # an Owner clone is not a lock role
    ("AZ-RBAC-05", {"role_assignments": _owners(2)}, None, {"PASS"}),
    ("AZ-RBAC-05", {"role_assignments": _owners(1)}, None, {"FAIL"}),
    ("AZ-RBAC-05", {"role_assignments": _owners(4)}, None, {"FAIL"}),
    ("AZ-RBAC-05", {"role_assignments": _owners(1) + _owners(3, f"{F.sub_id()}/resourceGroups/rg")},
     None, {"FAIL"}),                                    # only the subscription's own count
]


def _vaults(rbac=True):
    return {"keyvault": [F.vault("kv", enableRbacAuthorization=rbac)]}


def _kv(read, *items):
    return {read: {F.rid(KV_T, "kv").lower(): list(items)}}


KEYVAULT = [
    ("AZ-KV-04", _vaults(), _kv("keyvault_keys", F.kv_item("k")), {"PASS"}),
    ("AZ-KV-04", _vaults(), _kv("keyvault_keys", F.kv_item("k", exp=False)), {"FAIL"}),
    ("AZ-KV-04", _vaults(), _kv("keyvault_keys", F.kv_item("k", exp=False, enabled=False)),
     {"PASS"}),
    ("AZ-KV-04", _vaults(False), _kv("keyvault_keys", F.kv_item("k", exp=False)), {"INFO"}),
    ("AZ-KV-04", _vaults(), _kv("keyvault_keys", {"name": "k", "properties": {             # LOW f
        "attributes": {"enabled": True, "exp": 0}}}), {"PASS"}),          # 1970 is an expiry
    ("AZ-KV-05", _vaults(False), _kv("keyvault_keys", F.kv_item("k", exp=False)), {"FAIL"}),
    ("AZ-KV-05", _vaults(False), None, {"PASS"}),                   # no keys at all
    ("AZ-KV-06", _vaults(), _kv("keyvault_secrets", F.kv_item("s", exp=False)), {"FAIL"}),
    ("AZ-KV-06", _vaults(), _kv("keyvault_secrets", F.kv_item("s")), {"PASS"}),
    ("AZ-KV-07", _vaults(False), _kv("keyvault_secrets", F.kv_item("s", exp=False)), {"FAIL"}),
    ("AZ-KV-07", _vaults(False), _kv("keyvault_secrets", F.kv_item("s")), {"PASS"}),
    ("AZ-KV-08", {"keyvault": [F.vault("kv", publicNetworkAccess="Disabled")]}, None, {"PASS"}),
    ("AZ-KV-08", {"keyvault": [F.vault("kv", networkAcls={"defaultAction": "Deny"})]}, None,
     {"FAIL"}),                                          # a firewall is not "disabled"
    ("AZ-KV-09", {"keyvault": [F.vault("kv", privateEndpointConnections=_PE)]}, None, {"PASS"}),
    ("AZ-KV-09", {"keyvault": [F.vault("kv")]}, None, {"FAIL"}),
]


def _sub_diag(*settings):
    return {"sub_diagnostics": {F.sub_id(): list(settings)}}


_FOUR = ("Administrative", "Alert", "Policy", "Security")

MONITOR = [
    ("AZ-MON-01", None, _sub_diag(F.diag("d", categories=("Administrative",))), {"PASS"}),
    ("AZ-MON-01", None, _sub_diag(F.diag("d", categories=("Administrative",), workspace=False)),
     {"FAIL"}),                                          # exports to nowhere
    ("AZ-MON-01", None, None, {"FAIL"}),
    ("AZ-MON-02", None, _sub_diag(F.diag("d", categories=_FOUR)), {"PASS"}),
    ("AZ-MON-02", None, _sub_diag(F.diag("d", groups=("allLogs",))), {"PASS"}),
    ("AZ-MON-02", None, _sub_diag(F.diag("d", categories=_FOUR[:3])), {"FAIL"}),
    ("AZ-MON-03", stg(encryption={"keySource": "Microsoft.Keyvault"}),
     _sub_diag(F.diag("d", categories=_FOUR, storage_account="s")), {"PASS"}),
    ("AZ-MON-03", stg(encryption={"keySource": "Microsoft.Storage"}),
     _sub_diag(F.diag("d", categories=_FOUR, storage_account="s")), {"FAIL"}),
    ("AZ-MON-03", None, _sub_diag(F.diag("d", categories=_FOUR, storage_account="s")),
     {"WARN"}),                                          # the account is not in the snapshot
    ("AZ-MON-03", None, _sub_diag(F.diag("d", categories=_FOUR)), {"INFO"}),
    ("AZ-MON-04", _vaults(), _kv("keyvault_diagnostics", F.diag("a", groups=("audit",))), {"PASS"}),
    ("AZ-MON-04", _vaults(), _kv("keyvault_diagnostics", F.diag("a", categories=("AuditEvent",))),
     {"PASS"}),
    ("AZ-MON-04", _vaults(), _kv("keyvault_diagnostics", F.diag("a", categories=("Metrics",))),
     {"FAIL"}),
    ("AZ-MON-05", _flows(F.flow_log("f", NSG_ID, analytics=True)), None, {"PASS"}),
    ("AZ-MON-05", _flows(F.flow_log("f", NSG_ID)), None, {"FAIL"}),
    ("AZ-MON-06", {"vnet": [F.vnet("v")], **_flows(F.flow_log("f", VNET_ID, analytics=True))},
     None, {"PASS"}),
    ("AZ-MON-06", {"vnet": [F.vnet("v", a=None)], **_flows(
        F.flow_log("f", f"{VNET_ID}/subnets/a", analytics=True))}, None, {"PASS"}),
    ("AZ-MON-06", {"vnet": [F.vnet("v", a=None, b=None)], **_flows(            # review #8
        F.flow_log("f", f"{VNET_ID}/subnets/a", analytics=True))}, None, {"FAIL"}),
    ("AZ-MON-06", {"vnet": [F.vnet("v")], **_flows(F.flow_log("f", VNET_ID))}, None, {"FAIL"}),
    ("AZ-MON-06", {"vnet": [F.vnet("v")]}, None, {"FAIL"}),
    ("AZ-MON-07", {"app_insights": [F.app_insights("a")]}, None, {"PASS"}),
    ("AZ-MON-07", {"app_insights": [F.app_insights("a", sub=OTHER)]}, None, {"FAIL"}),
]


def _pricings(*items):
    return {"defender_pricings": {F.sub_id(): list(items)}}


def _contacts(*items):
    return {"security_contacts": {F.sub_id(): list(items)}}


_LEGACY = {"name": "default", "properties": {
    "emails": "a@contoso.com", "notificationsByRole": {"state": "On", "roles": ["Owner"]},
    "alertNotifications": {"state": "On", "minimalSeverity": "Medium"}}}

DEFENDER = [
    ("AZ-DEF-03", None, _pricings(F.pricing("VirtualMachines")), {"PASS"}),
    ("AZ-DEF-03", None, _pricings(F.pricing("VirtualMachines", "Free")), {"FAIL"}),
    ("AZ-DEF-03", None, _pricings(F.pricing("Arm")), {"WARN"}),     # not listed
    ("AZ-DEF-04", None, {"vuln_settings": {F.sub_id(): [
        {"kind": "AzureServersSetting", "properties": {"selectedProvider": "MdeTvm"}}]}}, {"PASS"}),
    ("AZ-DEF-04", None, None, {"FAIL"}),
    ("AZ-DEF-05", None, {"security_settings": {F.sub_id(): [
        {"name": "WDATP", "properties": {"enabled": True}}]}}, {"PASS"}),
    ("AZ-DEF-05", None, {"security_settings": {F.sub_id(): [
        {"name": "WDATP", "properties": {"enabled": False}}]}}, {"FAIL"}),
    ("AZ-DEF-05", None, None, {"WARN"}),
    ("AZ-DEF-06", None, _pricings(F.pricing("VirtualMachines", sub_plan="P2", extensions={
        "AgentlessVmScanning": True})), {"PASS"}),
    ("AZ-DEF-06", None, _pricings(F.pricing("VirtualMachines", sub_plan="P2", extensions={
        "AgentlessVmScanning": False})), {"FAIL"}),
    ("AZ-DEF-06", None, _pricings(F.pricing("VirtualMachines", sub_plan="P1")), {"FAIL"}),
    ("AZ-DEF-07", None, _pricings(F.pricing("VirtualMachines", sub_plan="P2", extensions={
        "FileIntegrityMonitoring": True})), {"PASS"}),
    ("AZ-DEF-07", None, _pricings(F.pricing("VirtualMachines", "Free")), {"FAIL"}),
    ("AZ-DEF-17", {"update_assessments": [F.update_assessment("m", "Unhealthy")]}, None, {"FAIL"}),
    ("AZ-DEF-17", {"update_assessments": [F.update_assessment("m", "Healthy")]}, None, {"PASS"}),
    ("AZ-DEF-17", {"update_assessments": [F.update_assessment("m", "NotApplicable")]}, None,
     {"INFO"}),
    ("AZ-DEF-18", {"policy_assignments": [F.policy_assignment("asc")]}, None, {"PASS"}),
    ("AZ-DEF-18", {"policy_assignments": [F.policy_assignment("asc", a="Disabled")]}, None,
     {"FAIL"}),
    ("AZ-DEF-18", {"policy_assignments": [F.policy_assignment("t", "/providers/x/tag")]}, None,
     {"FAIL"}),
    ("AZ-DEF-19", None, _contacts(F.contact()), {"PASS"}),
    ("AZ-DEF-19", None, _contacts(F.contact(owners=False)), {"FAIL"}),
    ("AZ-DEF-19", None, _contacts(_LEGACY), {"PASS"}),
    ("AZ-DEF-19", None, None, {"FAIL"}),                           # no contact at all
    ("AZ-DEF-20", None, _contacts(F.contact()), {"PASS"}),
    ("AZ-DEF-20", None, _contacts(F.contact(emails="")), {"FAIL"}),
    ("AZ-DEF-21", None, _contacts(F.contact()), {"PASS"}),
    ("AZ-DEF-21", None, _contacts(_LEGACY), {"PASS"}),
    ("AZ-DEF-21", None, _contacts(F.contact(alert=None)), {"FAIL"}),
    ("AZ-DEF-21", None, _contacts(F.contact(enabled=False)), {"FAIL"}),
    ("AZ-DEF-22", None, _contacts(F.contact()), {"PASS"}),
    ("AZ-DEF-22", None, _contacts(F.contact(attack=None)), {"FAIL"}),
    ("AZ-DEF-23", {"easm": [F.easm_workspace("e")]}, None, {"PASS"}),
    ("AZ-DEF-23", {}, None, {"FAIL"}),
    ("AZ-IOT-01", {"iot_hub": [F.iot_hub("h")], "iot_security": [F.iot_solution("s", ["h"])]},
     None, {"PASS"}),
    ("AZ-IOT-01", {"iot_hub": [F.iot_hub("h")],
                   "iot_security": [F.iot_solution("s", ["h"], status="Disabled")]}, None, {"FAIL"}),
    ("AZ-IOT-01", {"iot_hub": [F.iot_hub("h")]}, None, {"FAIL"}),
]


def _dbx(**kw):
    return {"databricks": [F.databricks("w", **kw)], "vnet": [
        F.vnet("vnet-dbx", host="nsg-ok", container="nsg-ok"), F.vnet("vnet-half", host="nsg-ok",
                                                                       container=None)]}


DATABRICKS = [
    ("AZ-DBX-01", _dbx(vnet_name="vnet-dbx"), None, {"PASS"}),
    ("AZ-DBX-01", _dbx(), None, {"FAIL"}),
    ("AZ-DBX-02", _dbx(vnet_name="vnet-dbx"), None, {"PASS"}),
    ("AZ-DBX-02", _dbx(vnet_name="vnet-half"), None, {"FAIL"}),
    ("AZ-DBX-02", _dbx(vnet_name="vnet-gone"), None, {"WARN"}),
    ("AZ-DBX-02", _dbx(), None, {"INFO"}),
    ("AZ-DBX-03", _dbx(), {"databricks_diagnostics": {F.rid(DBX_T, "w").lower(): [
        F.diag("d", groups=("allLogs",))]}}, {"PASS"}),
    ("AZ-DBX-03", _dbx(), None, {"FAIL"}),
    ("AZ-DBX-04", _dbx(cmk=True), None, {"PASS"}),
    ("AZ-DBX-04", _dbx(), None, {"FAIL"}),
    ("AZ-DBX-05", _dbx(), None, {"PASS"}),
    ("AZ-DBX-05", _dbx(npip=False), None, {"FAIL"}),
    ("AZ-DBX-06", _dbx(), None, {"PASS"}),
    ("AZ-DBX-06", _dbx(pna="Enabled"), None, {"FAIL"}),
    ("AZ-DBX-07", _dbx(endpoint=True), None, {"PASS"}),
    ("AZ-DBX-07", _dbx(), None, {"FAIL"}),
]


@pytest.mark.parametrize("cid, rg, arm, want",
                         STORAGE + NETWORK + RBAC + KEYVAULT + MONITOR + DEFENDER + DATABRICKS)
def test_each_check_on_a_configured_a_misconfigured_and_an_unstated_input(cid, rg, arm, want):
    assert _st(cid, rg, arm) == want


_PLAN_IDS = [(cid, name) for cid, name, _l, _w in C._PLANS]


@pytest.mark.parametrize("cid, name", _PLAN_IDS)
def test_each_defender_plan_is_on_off_or_not_reported(cid, name):
    assert _st(cid, arm=_pricings(F.pricing(name))) == {"PASS"}
    assert _st(cid, arm=_pricings(F.pricing(name, "Free"))) == {"FAIL"}
    # A plan the subscription's list does not hold is unreported, never off: a renamed or
    # retired plan name would otherwise FAIL every subscription.
    assert _st(cid, arm=_pricings()) == {"WARN"}


@pytest.mark.parametrize("cid, field_name, value", [(c, f, v) for c, f, v, _w, _y in C._ALERTS])
def test_each_activity_log_alert(cid, field_name, value):
    op = value if field_name == "operationName" else None
    cat = value if field_name == "category" else None

    def alerts(*rows):
        return {"activity_alerts": list(rows)}
    assert _st(cid, alerts(F.activity_alert("a", operation=op, category=cat))) == {"PASS"}
    assert _st(cid, alerts(F.activity_alert("a", operation=op, category=cat, any_of=True))) \
        == ({"PASS"} if op else {"PASS"})
    assert _st(cid, alerts(F.activity_alert("a", operation=op, category=cat, enabled=False))) \
        == {"FAIL"}
    assert _st(cid, alerts(F.activity_alert("a", operation=op, category=cat, sub=OTHER))) \
        == {"FAIL"}                                  # another subscription's alert
    assert _st(cid, alerts()) == {"FAIL"}


def test_an_alert_matching_through_contains_any_counts():
    row = F.activity_alert("a")
    row["properties"]["condition"]["allOf"].append(
        {"field": "operationName",
         "containsAny": ["Microsoft.Network/publicIPAddresses/write",
                         "Microsoft.Network/publicIPAddresses/delete"]})
    assert _st("AZ-ALERT-09", {"activity_alerts": [row]}) == {"PASS"}
    assert _st("AZ-ALERT-10", {"activity_alerts": [row]}) == {"PASS"}


def test_mcsb_assigned_at_a_management_group_above_covers_the_subscription():
    a = F.policy_assignment("asc", scope="/providers/Microsoft.Management/managementGroups/mg-root")
    assert _st("AZ-DEF-18", {"policy_assignments": [a]}, ancestors={F.SUB: ["mg-root"]}) \
        == {"PASS"}
    assert _st("AZ-DEF-18", {"policy_assignments": [a]}) == {"FAIL"}       # not an ancestor


def test_a_lock_role_assignable_at_a_management_group_above_counts():
    d = _role("c0ffee00-0000-4000-8000-0000000000a4",
              ["Microsoft.Authorization/locks/write", "Microsoft.Authorization/locks/delete"],
              ["/providers/Microsoft.Management/managementGroups/mg-root"])
    assert _st("AZ-RBAC-03", {"role_definitions": [d]}, ancestors={F.SUB: ["mg-root"]}) == {"PASS"}


# ── tenant-wide: VM sign-in MFA (3.1.1) and the subscription transfer policy (5.6) ──
VM_ADMIN = "1c0163c0-47e6-4577-8991-ea5c82e286e4"


def _directory(registered=None, groups=None, *, gaps=None):
    regs = [{"id": uid, "userPrincipalName": f"{uid}@contoso.com", "userType": "member",
             "isAdmin": False, "isMfaRegistered": v} for uid, v in (registered or {}).items()]
    rows = {"registration": regs, Dir.GROUP_MEMBERS: [
        {"object_type": "group", "object_id": gid, **({"items": m} if m is not None
                                                      else {"gap": "refused"})}
        for gid, m in (groups or {}).items()]}
    return Dir.DirectorySnapshot(tenant_id=F.TENANT, rows=rows, gaps=dict(gaps or {}))


def _vm_estate(*assignments):
    return {"vm": [F.vm("m", nics=[])], "role_assignments": list(assignments)}


def _login(pid, kind="User", scope=None):
    ra = F.role_assignment(pid, VM_ADMIN, scope)
    ra["properties"]["principalType"] = kind
    return ra


def test_a_vm_sign_in_role_held_without_mfa_fails_and_with_it_passes():
    rg = _vm_estate(_login("u1"), _login("u2"))
    rows = [r for r in _run(rg, directory=_directory({"u1": False, "u2": True}))[0]
            if r[1] == "AZ-VM-01"]
    assert {(r[0], r[2]) for r in rows} == {("FAIL", "u1"), ("PASS", "u2")}


def test_a_vm_sign_in_role_through_a_group_is_followed_to_its_members():
    rg = _vm_estate(_login("grp", kind="Group"))
    members = {"grp": [{"@odata.type": "#microsoft.graph.user", "id": "u3"},
                       {"@odata.type": "#microsoft.graph.group", "id": "nested"}]}
    rows = [r for r in _run(rg, directory=_directory({"u3": False}, members))[0]
            if r[1] == "AZ-VM-01"]
    assert [(r[0], r[2]) for r in rows] == [("FAIL", "u3")]
    assert "through group grp" in rows[0][3]
    unread = [r for r in _run(rg, directory=_directory({}, {"grp": None}))[0]
              if r[1] == "AZ-VM-01"]
    assert [r[0] for r in unread] == ["WARN"]


def test_vm_sign_in_is_judged_only_where_it_reaches_a_vm_and_only_with_the_directory():
    elsewhere = _login("u1", scope=f"{F.sub_id()}/resourceGroups/rg-other")
    rows = [r for r in _run(_vm_estate(elsewhere), directory=_directory({"u1": False}))[0]
            if r[1] == "AZ-VM-01"]
    assert [r[0] for r in rows] == ["PASS"]          # no holder over a VM
    assert _st("AZ-VM-01", _vm_estate(_login("u1"))) == set()      # no directory: no row
    gap = _directory({}, gaps={"registration": "AuditLog.Read.All was refused"})
    rows, ne, _d, _p = _run(_vm_estate(_login("u1")), directory=gap)
    assert [r[0] for r in rows if r[1] == "AZ-VM-01"] == ["INFO"] and "AZ-VM-01" in ne


@pytest.mark.parametrize("policy, want", [
    ({"blockSubscriptionsLeavingTenant": True, "blockSubscriptionsIntoTenant": True}, {"PASS"}),
    ({"blockSubscriptionsLeavingTenant": True, "blockSubscriptionsIntoTenant": False}, {"FAIL"}),
    ({"blockSubscriptionsLeavingTenant": True}, {"WARN"}),
])
def test_the_subscription_transfer_policy(policy, want):
    arm = {"subscription_policy": {"tenant": {"properties": policy}}}
    assert _st("AZ-RBAC-04", arm=arm, tenant=True) == want
    assert _st("AZ-RBAC-04", arm=arm) == set()       # not the root scope: not read here


# ── what a gap and a partial read do ─────────────────────────────────────────
def test_a_refused_read_is_not_evaluated_and_names_the_action():
    fake = F.FakeArm(deny={"defender_pricings"})
    snap = I.collect(F.FakeResourceGraph({}), F.SCOPE, clock=lambda: NOW)
    A.collect(fake, snap)
    rows, ne, denied, partial = C.evaluate(snap)
    plan = [r for r in rows if r[1] == "AZ-DEF-03"]
    assert [r[0] for r in plan] == ["INFO"] and "NOT EVALUATED" in plan[0][3]
    assert denied["AZ-DEF-03"] == "Microsoft.Security/pricings/read"
    assert "AZ-DEF-03" not in partial


def test_one_vault_that_could_not_be_read_is_a_warn_and_the_rest_are_judged():
    snap = I.collect(F.FakeResourceGraph({"keyvault": [
        F.vault("kv-a", enableRbacAuthorization=True), F.vault("kv-b", enableRbacAuthorization=True)]}),
        F.SCOPE, clock=lambda: NOW)
    bad = F.rid(KV_T, "kv-b").lower()
    A.collect(F.FakeArm({"keyvault_keys": {F.rid(KV_T, "kv-a").lower(): [F.kv_item("k", exp=False)]}},
                        deny={f"keyvault_keys:{bad}"}), snap)
    rows, ne, denied, partial = C.evaluate(snap)
    by = {r[2].lower(): r[0] for r in rows if r[1] == "AZ-KV-04"}
    assert by == {F.rid(KV_T, "kv-a").lower(): "FAIL", bad: "WARN"}
    assert "AZ-KV-04" in partial and "1 of 2" in ne["AZ-KV-04"]
    assert denied["AZ-KV-04"] == "Microsoft.KeyVault/vaults/keys/read"


def test_the_scan_notes_a_partial_denial_with_the_surface_it_cost():
    from engine import azure_checks
    snap = I.collect(F.FakeResourceGraph({"keyvault": [F.vault("kv-a"), F.vault("kv-b")]}),
                     F.SCOPE, clock=lambda: NOW)
    A.collect(F.FakeArm(deny={f"keyvault_keys:{F.rid(KV_T, 'kv-b').lower()}"}), snap)
    cov = azure_checks.evaluate(snap)._coverage
    assert cov.not_evaluated["AZ-KV-05"].startswith(
        "AccessDenied for the Key Vault keys (metadata) of 1 of 2 key vaults")
    assert "Microsoft.KeyVault/vaults/keys/read" in cov.missing_actions


def test_a_key_age_needs_to_know_when_the_snapshot_was_taken():
    snap = I.collect(F.FakeResourceGraph(stg(keyCreationTime={"key1": _days_ago(400),
                                                              "key2": _days_ago(1)})),
                     F.SCOPE, clock=lambda: 0.0)
    A.collect(F.FakeArm(), snap)
    rows = [r for r in C.evaluate(snap)[0] if r[1] == "AZ-STG-15"]
    assert [r[0] for r in rows] == ["WARN"]


def test_the_exposed_estate_has_every_new_check_evaluated_and_coverage_complete():
    """Through the plugin, with every reader: each check reaches a verdict somewhere and
    nothing is left NOT EVALUATED."""
    from engine.cnapp_provider import ScanRequest
    from providers import azure_plugin
    session = azure_plugin.AzureSession(
        "public", F.SCOPE, F.FakeResourceGraph(F.exposed_estate()),
        directory=F.FakeGraph(F.entra_estate()), tenant_id=F.TENANT,
        container_source=F.FakeBlobContainers(), arm_source=F.FakeArm(F.exposed_arm()))
    sc = azure_plugin.PROVIDER.scan(session, ScanRequest(scope_uid=F.SCOPE))
    seen = {}
    for r in sc.results:
        seen.setdefault(r.check_id, set()).add(r.status)
    assert set(C.CHECKS) <= set(seen)
    assert sc._coverage.complete, sc._coverage.to_dict()
    assert not [c for c in C.CHECKS if seen[c] <= {"INFO"} and
                any("NOT EVALUATED" in r.message for r in sc.results if r.check_id == c)]
    planted = {"AZ-MON-02", "AZ-MON-03", "AZ-DEF-01", "AZ-DEF-04", "AZ-DEF-05", "AZ-DEF-06",
               "AZ-DEF-17", "AZ-DEF-18", "AZ-DEF-19", "AZ-DEF-22", "AZ-STG-20", "AZ-KV-04",
               "AZ-KV-07", "AZ-RBAC-04", "AZ-NET-01", "AZ-NET-03", "AZ-NET-04", "AZ-MON-06",
               "AZ-WAF-01", "AZ-WAF-02", "AZ-IOT-01", "AZ-DBX-01", "AZ-DBX-05", "AZ-DBX-06",
               "AZ-ALERT-02", "AZ-NSG-02", "AZ-MON-05"}
    assert planted <= {c for c in C.CHECKS if "FAIL" in seen[c]}


def test_every_check_has_a_case_that_fails_it_and_one_that_passes_it():
    """The tables above are the specification: a check with no FAIL case could be wired to
    a property that is never set, and one with no PASS case to a property that is never
    good; either would read right on every estate for the wrong reason."""
    cases = STORAGE + NETWORK + RBAC + KEYVAULT + MONITOR + DEFENDER + DATABRICKS
    fail = {c for c, _r, _a, w in cases if "FAIL" in w} | {c for c, _n in _PLAN_IDS} |         {c for c, *_ in C._ALERTS} | {"AZ-VM-01", "AZ-RBAC-04"}
    passes = {c for c, _r, _a, w in cases if "PASS" in w} | {c for c, _n in _PLAN_IDS} |         {c for c, *_ in C._ALERTS} | {"AZ-VM-01", "AZ-RBAC-04"}
    assert set(C.CHECKS) - fail == set()
    assert set(C.CHECKS) - passes == set()


# ── the adversarial review's defects, each pinned ───────────────────────────
@pytest.mark.parametrize("deny, allow, cid", [
    ("::/0", "*", "AZ-NSG-02"), ("0.0.0.0/0", "Internet", "AZ-NSG-02"),
    ("::/0", "*", "AZ-NSG-01"), ("0.0.0.0/0", "Internet", "AZ-NSG-01"),
])
def test_a_deny_for_one_address_family_never_shadows_the_other(deny, allow, cid):
    """Review #1: a ::/0 Deny matches IPv6 only, so an any-source Allow still opens IPv4."""
    port = "3389" if cid == "AZ-NSG-02" else "22"

    def rule(name, priority, source, access):
        r = F.rule(name, port=port, source=source, access=access)
        r["properties"]["priority"] = priority
        return r
    rg = nsg(rule("deny-one", 100, deny, "Deny"), rule("allow-all", 200, allow, "Allow"))
    if cid == "AZ-NSG-01":
        from engine import azure_checks
        rec = I.normalize(I.Snapshot(scope_uid=F.SCOPE, rows=rg))["nsg"][0]
        assert azure_checks.CHECKS[cid][1](rec)[0] == "FAIL"
    else:
        assert _st(cid, rg) == {"FAIL"}


_POLICY_WRITE = "Microsoft.Authorization/policyAssignments/write"


@pytest.mark.parametrize("extra, want", [
    ({"field": "status", "equals": "Failed"}, {"FAIL"}),
    ({"field": "resourceGroup", "equals": "rg-nobody-uses"}, {"FAIL"}),
    ({"field": "caller", "equals": "someone@contoso.com"}, {"FAIL"}),
    ({"field": "resourceProvider", "equals": "Microsoft.Authorization"}, {"PASS"}),
    ({"field": "resourceType", "equals": "Microsoft.Authorization/policyAssignments"}, {"PASS"}),
])
def test_an_alert_narrowed_below_the_subscription_does_not_count(extra, want):
    """Review #2: any other condition that can stop the alert firing makes it not count."""
    a = F.activity_alert("a", operation=_POLICY_WRITE)
    a["properties"]["condition"]["allOf"].append(extra)
    assert _st("AZ-ALERT-01", {"activity_alerts": [a]}) == want


def test_an_alert_on_the_wrong_category_or_notifying_nobody_does_not_count():
    security = F.activity_alert("a", operation=_POLICY_WRITE, category="Security")
    silent = F.activity_alert("a", operation=_POLICY_WRITE, action_groups=0)
    assert _st("AZ-ALERT-01", {"activity_alerts": [security]}) == {"FAIL"}
    rows = [r for r in _run({"activity_alerts": [silent]})[0] if r[1] == "AZ-ALERT-01"]
    assert [r[0] for r in rows] == ["FAIL"] and "notifies no action group" in rows[0][3]


def test_a_benchmark_assignment_whose_not_scopes_exclude_the_subscription_does_not_count():
    """Review #3."""
    a = F.policy_assignment("asc", scope="/providers/Microsoft.Management/managementGroups/mg-root")
    a["properties"]["notScopes"] = [F.sub_id()]
    rows = [r for r in _run({"policy_assignments": [a]}, ancestors={F.SUB: ["mg-root"]})[0]
            if r[1] == "AZ-DEF-18"]
    assert [r[0] for r in rows] == ["FAIL"] and "notScopes" in rows[0][3]


def _profiled(gateway_policy, profile_policy):
    row = F.app_gateway("gw")
    gid = F.agw_id("gw", "sslProfiles", "legacy")
    row["properties"]["sslPolicy"] = gateway_policy
    row["properties"]["sslProfiles"] = [{"id": gid, "name": "legacy",
                                         "properties": {"sslPolicy": profile_policy}}]
    row["properties"]["httpListeners"][0]["properties"]["sslProfile"] = {"id": gid}
    return {"app_gateway": [row]}


def test_a_weak_ssl_profile_on_a_listener_fails_the_gateway():
    """Review #4: a profile replaces the gateway policy for the listeners bound to it."""
    new = {"policyType": "Predefined", "policyName": "AppGwSslPolicy20220101"}
    old = {"policyType": "Predefined", "policyName": "AppGwSslPolicy20150501"}
    assert _st("AZ-AGW-02", _profiled(new, old)) == {"FAIL"}
    assert _st("AZ-AGW-02", _profiled(old, new)) == {"PASS"}   # the only listener uses the profile


@pytest.mark.parametrize("disabled, want", [
    (["TLSv1_0", "TLSv1_1"], {"PASS"}), (["TLSv1_0"], {"FAIL"}), ([], {"WARN"})])
def test_the_legacy_ssl_policy_shape_is_decided(disabled, want):
    """Review LOW d: sslPolicy with only disabledSslProtocols."""
    assert _st("AZ-AGW-02", _agw(sslPolicy={"disabledSslProtocols": disabled})) == want


def test_a_guest_holding_a_vm_sign_in_role_is_a_question_not_a_failure():
    """Review #7: a guest registers MFA in their home tenant."""
    d = _directory({"g1": False})
    d.rows["registration"][0]["userType"] = "guest"
    rows = [r for r in _run(_vm_estate(_login("g1")), directory=d)[0] if r[1] == "AZ-VM-01"]
    assert [r[0] for r in rows] == ["WARN"] and "home tenant" in rows[0][3]


def test_a_contributor_clone_is_named_for_what_it_is():
    """Review #9: notActions taking role-assignment writes away make it Contributor, not
    Owner. Still a FAIL: the benchmark asks for no '*' role at subscription scope."""
    clone = _role("c0ffee00-0000-4000-8000-0000000000a5", ["*"])
    clone["properties"]["permissions"][0]["notActions"] = [
        "Microsoft.Authorization/*/Write", "Microsoft.Authorization/*/Delete"]
    owner = _role("c0ffee00-0000-4000-8000-0000000000a6", ["*"])
    rows = {r[2].rsplit("/", 1)[-1]: r for r in _run({"role_definitions": [clone, owner]})[0]
            if r[1] == "AZ-RBAC-02"}
    assert rows["c0ffee00-0000-4000-8000-0000000000a5"][3].endswith(
        "Contributor (role-assignment writes excluded)")
    assert rows["c0ffee00-0000-4000-8000-0000000000a6"][3].endswith("an unlisted Owner")


def test_the_transfer_policy_on_the_root_with_no_reader_says_so():
    """Review LOW c: it vanished without a ledger entry."""
    snap = I.collect(F.FakeResourceGraph({}), F.SCOPE, clock=lambda: NOW)
    rows, ne, _d, _p = C.evaluate(snap, _directory({}))
    assert [r[0] for r in rows if r[1] == "AZ-RBAC-04"] == ["INFO"] and "AZ-RBAC-04" in ne


def test_member_mfa_over_no_member_is_info_not_pass():
    """Review LOW e."""
    from engine import azure_entra
    d = Dir.DirectorySnapshot(tenant_id=F.TENANT, rows={"registration": [
        {"id": "g", "userPrincipalName": "g@x.com", "userType": "guest", "isAdmin": False,
         "isMfaRegistered": False}]})
    rows = [r for r in azure_entra.evaluate(d)[0] if r[1] == "AZ-ENT-10"]
    assert [r[0] for r in rows] == ["INFO"]
