"""AccuKnox parity P7.1 — the Azure Activity Log / Entra and Google Cloud Audit Logs rule
packs (engine/azure_cdr_rules, engine/gcp_cdr_rules, engine/cnapp_cloud_audit), their join
to each cloud's graph (engine/azure_cdr, engine/gcp_cdr) and their ATT&CK mapping.

Every rule is proved twice: it fires on the record its attack leaves, and it stays quiet on
the benign record nearest to it (the admin activity that looks the same). Every field a
rule reads is resolved against a vendored schema: Google's discovery documents
(tests/_gcp_discovery.py) and, for Azure, the Activity Log REST specification, Microsoft
Graph's CSDL and the documented record shapes (tests/azure_schemas/).

THE RECORDS ARE BUILT FROM DOCUMENTATION SAMPLES, not captured from a live tenant: the
Activity Log administrative sample and its Event Hubs mapping, Google's CreateServiceAccount
Key and SetIamPolicy samples, and the Entra resource-log records Elastic's integration
fixtures hold. A field a real export writes differently from its documentation would pass
here and read nothing there; the schema checks below narrow that, they do not close it.
"""
import ast
import base64
import json
import os
import re
import sys

import pytest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
sys.path.insert(0, ROOT)

import _fake_azure as F                                                  # noqa: E402
import _fake_gcp as FG                                                   # noqa: E402
import _fake_gcp_ext_graph as XG                                         # noqa: E402
import _gcp_discovery as DISC                                            # noqa: E402
from engine import aws_cdr_incident as INC                               # noqa: E402
from engine import azure_cdr, azure_cdr_rules as AZ                      # noqa: E402
from engine import cnapp_cloud_audit as CA                               # noqa: E402
from engine import cnapp_signals                                         # noqa: E402
from engine import gcp_cdr, gcp_cdr_rules as GC                          # noqa: E402
from engine.aws_graph import SecurityGraph                               # noqa: E402

SUB = F.SUB
OTHER_SUB = "0b1f6471-1bf0-4dda-aec3-999999999999"
TENANT = "72f988bf-86f1-41af-91ab-2d7cd011db47"
RG = f"/subscriptions/{SUB}/resourceGroups/rg-app/providers"
VM_WEB = f"{RG}/Microsoft.Compute/virtualMachines/vm-web"
STORE = f"{RG}/Microsoft.Storage/storageAccounts/leakystore"
VAULT = f"{RG}/Microsoft.KeyVault/vaults/kv-legacy"
NSG = f"{RG}/Microsoft.Network/networkSecurityGroups/nsg-web"
OWNER_DEF = f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/{F.OWNER}"
READER_DEF = f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleDefinitions/{F.READER}"
WINDOW = (1793000000, 1793003600)
T_IN = "2026-10-26T10:00:00.1234567Z"          # inside WINDOW
OID_CLAIM = "http://schemas.microsoft.com/identity/claims/objectidentifier"
UPN_CLAIM = "http://schemas.xmlsoap.org/ws/2005/05/identity/claims/upn"

SUB_SCOPE = AZ.AzureScope(subscriptions=frozenset({SUB}), root=True, tenant=TENANT, exact=True)
NOT_ROOT = AZ.AzureScope(subscriptions=frozenset({SUB}), root=False, tenant=TENANT, exact=True)


def _window():
    return (CA.epoch(T_IN) - 60, CA.epoch(T_IN) + 3600)


# ── Activity Log records, in the two documented shapes ───────────────────────────────
def rest(op, rid, *, status="Succeeded", sub_status="", oid="pid-web", body=None,
         response=None, eid="evt-1", ts=T_IN, status_code="OK"):
    """The REST shape: the Administrative category sample of the Activity log event
    schema page."""
    props = {"statusCode": status_code, "serviceRequestId": "x"}
    if body is not None:
        props["requestbody"] = body if isinstance(body, str) else json.dumps(body)
    if response is not None:
        props["responseBody"] = json.dumps(response)
    return {"authorization": {"action": op, "scope": rid}, "caller": "rob@contoso.com",
            "channels": "Operation",
            "claims": {OID_CLAIM: oid, UPN_CLAIM: "rob@contoso.com", "uti": "TOKEN-ID-MARKER",
                       "appid": "00001111-aaaa-2222-bbbb-3333cccc4444"},
            "correlationId": "corr-1", "eventDataId": eid,
            "eventName": {"value": "EndRequest"},
            "category": {"value": "Administrative"}, "eventTimestamp": ts,
            "operationName": {"value": op}, "resourceId": rid,
            "status": {"value": status}, "subStatus": {"value": sub_status},
            "subscriptionId": SUB, "properties": props,
            "httpRequest": {"clientIpAddress": "203.0.113.7", "method": "PUT",
                            "uri": "https://management.azure.com/x?secret=QUERY-MARKER"}}


def hub(op, rid, *, result="Success", oid="pid-web", body=None, ts=T_IN, corr="corr-2",
        evidence_role="Owner", category="Write"):
    """The resource-log shape Diagnostic Settings writes to Event Hubs (the mapping table
    and sample of the same page), whose identity.authorization.evidence names the CALLER's
    role, not the one a write creates."""
    props = {"eventCategory": "Administrative", "statusCode": "OK"}
    if body is not None:
        props["requestbody"] = json.dumps(body)
    return {"time": ts, "resourceId": rid, "operationName": op, "category": category,
            "resultType": result, "resultSignature": "Succeeded.OK",
            "callerIpAddress": "198.51.100.4", "correlationId": corr,
            "identity": {"authorization": {"scope": rid, "action": op, "evidence": {
                "role": evidence_role, "roleDefinitionId": F.OWNER.replace("-", ""),
                "principalId": "abc", "principalType": "User"}},
                "claims": {OID_CLAIM: oid, UPN_CLAIM: "admin@contoso.com"}},
            "level": "Information", "location": "global", "properties": props}


def ra_body(role_def, principal="pid-new", ptype="ServicePrincipal"):
    # the Authorization provider logs its own PascalCase form
    return {"Id": "x", "Properties": {"PrincipalId": principal, "PrincipalType": ptype,
                                      "RoleDefinitionId": role_def, "Scope": f"/subscriptions/{SUB}"}}


def run_activity(*records, scope=SUB_SCOPE, known=lambda k: False, window=None):
    return AZ.run(AZ.SOURCE_ACTIVITY, list(records), scope=scope, window=window or _window(),
                  known=known)


def rules_of(batch):
    return sorted(d.evidence["rule_id"] for d in batch.detections)


# ── the Activity Log rules ───────────────────────────────────────────────────────────
def test_owner_assigned_at_subscription_scope_is_critical_and_joins_the_assignee():
    rid = f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments/ra-1"
    b = run_activity(rest("Microsoft.Authorization/roleAssignments/write", rid,
                          body=ra_body(OWNER_DEF)))
    (d,) = b.detections
    assert d.source == "azure-activity" and d.type == "azure-activity:az-role-owner"
    assert (d.severity, d.band) == (9.0, "Critical")
    assert d.node_key == "ow:azure:principal:pid-new", "the assignee is the first join"
    assert d.evidence["subject"] == "Owner at subscription scope"


def test_the_event_hubs_shape_in_capitals_reads_the_same():
    """An Event Hubs export can write operationName and resourceId in capitals (Elastic's
    raw fixture does), so every comparison is case-insensitive."""
    rid = f"/SUBSCRIPTIONS/{SUB.upper()}/PROVIDERS/MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/RA-2"
    b = run_activity(hub("MICROSOFT.AUTHORIZATION/ROLEASSIGNMENTS/WRITE", rid,
                         body=ra_body(OWNER_DEF.upper())))
    assert rules_of(b) == ["az-role-owner"]


def test_the_callers_own_role_in_the_evidence_is_never_read_as_the_role_granted():
    """THE TRAP: identity.authorization.evidence names the role that AUTHORISED the caller.
    An Owner granting Reader, or doing anything else, is not an Owner assignment."""
    rid = f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments/ra-3"
    b = run_activity(hub("Microsoft.Authorization/roleAssignments/write", rid,
                         body=ra_body(READER_DEF), evidence_role="Owner"),
                     hub("Microsoft.Compute/virtualMachines/write", VM_WEB, corr="c9"))
    assert b.detections == [] and b.stats.evaluated == 2


def test_a_role_write_that_does_not_state_its_role_is_undetermined_not_a_detection():
    rid = f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments/ra-4"
    b = run_activity(rest("Microsoft.Authorization/roleAssignments/write", rid))
    assert b.detections == [] and b.stats.undetermined == {"az-role-owner": 1}


def test_only_the_succeeded_record_fires_so_a_write_is_one_detection():
    rid = f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments/ra-5"
    started = hub("Microsoft.Authorization/roleAssignments/write", rid, result="Start",
                  body=ra_body(OWNER_DEF))
    failed = hub("Microsoft.Authorization/roleAssignments/write", rid, result="Failure",
                 body=ra_body(OWNER_DEF), corr="c3")
    done = hub("Microsoft.Authorization/roleAssignments/write", rid, body=ra_body(OWNER_DEF),
               corr="c4")
    assert rules_of(run_activity(started, failed, done)) == ["az-role-owner"]


def test_a_narrow_owner_assignment_is_high_and_a_root_one_is_above_critical():
    narrow = f"{RG}/Microsoft.Storage/storageAccounts/x/providers/Microsoft.Authorization/roleAssignments/r"
    root = "/providers/Microsoft.Management/managementGroups/mg/providers/Microsoft.Authorization/roleAssignments/r"
    (d1,) = run_activity(rest("Microsoft.Authorization/roleAssignments/write", narrow,
                              body=ra_body(OWNER_DEF))).detections
    (d2,) = run_activity(rest("Microsoft.Authorization/roleAssignments/write", root,
                              body=ra_body(OWNER_DEF), eid="e2")).detections
    assert d1.severity == 7.5 and d2.severity == 9.5
    assert d2.evidence["subscription"] == "", "a management-group record is tenant-level"


def test_elevate_access_is_tenant_level_and_belongs_to_the_root_scope():
    rec = rest("Microsoft.Authorization/elevateAccess/action",
               "/providers/Microsoft.Authorization")
    assert rules_of(run_activity(rec)) == ["az-elevate-access"]
    b = run_activity(rec, scope=NOT_ROOT)
    assert b.detections == [] and b.stats.foreign == 1


def test_a_key_vault_access_policy_grant_fires_and_a_removal_does_not():
    add = rest("Microsoft.KeyVault/vaults/accessPolicies/write", f"{VAULT}/accessPolicies/add",
               body={"properties": {"accessPolicies": [{"tenantId": TENANT,
                                                        "objectId": "pid-new",
                                                        "permissions": {"secrets": ["get"]}}]}})
    rm = rest("Microsoft.KeyVault/vaults/accessPolicies/write",
              f"{VAULT}/accessPolicies/remove", eid="e2")
    (d,) = run_activity(add, rm).detections
    assert d.evidence["rule_id"] == "az-kv-access-policy"
    assert d.node_key == "ow:azure:principal:pid-new"


def _kv_get(secret, *, oid="pid-x", n=0):
    return {"time": T_IN, "resourceId": VAULT.upper(), "operationName": "SecretGet",
            "operationVersion": "7.4", "category": "AuditEvent", "resultType": "Success",
            "resultSignature": "OK", "callerIpAddress": "10.0.0.5", "correlationId": f"c{n}",
            "identity": {"claim": {OID_CLAIM: oid, "appid": "app-1"}},
            "properties": {"id": f"https://kv-legacy.vault.azure.net/secrets/{secret}/v{n}",
                           "clientInfo": "UA-MARKER/1.0",
                           "requestUri": "https://kv-legacy.vault.azure.net/secrets/x?api-version=7.4"}}


def test_a_secret_harvest_is_a_burst_and_one_app_rereading_its_secret_is_not():
    harvest = [_kv_get(f"s{i}", n=i) for i in range(5)]
    (d,) = run_activity(*harvest).detections
    assert d.evidence["rule_id"] == "az-kv-secret-burst" and d.evidence["event_count"] == 5
    benign = [_kv_get("db-password", oid="pid-app", n=i) for i in range(50)]
    assert run_activity(*benign).detections == []


def test_storage_keys_listed_is_medium():
    (d,) = run_activity(rest("Microsoft.Storage/storageAccounts/listKeys/action", STORE)).detections
    assert d.evidence["rule_id"] == "az-storage-listkeys" and d.band == "Medium"


def _rule(source="*", ports="22", access="Allow", direction="Inbound", **more):
    return {"properties": {"access": access, "direction": direction, "protocol": "Tcp",
                           "sourceAddressPrefix": source, "destinationPortRange": ports,
                           "priority": 100, **more}}


@pytest.mark.parametrize("body, sev", [
    (_rule("*", "22"), 8.5), (_rule("Internet", "443"), 7.5), (_rule("0.0.0.0/0", "*"), 8.5),
    (_rule(None, None, sourceAddressPrefixes=["10.0.0.0/8", "::/0"],
           destinationPortRanges=["3380-3390"]), 8.5),
    (_rule("10.0.0.0/8", "22"), None), (_rule("*", "22", access="Deny"), None),
    (_rule("*", "22", direction="Outbound"), None)])
def test_an_nsg_rule_opened_to_the_internet(body, sev):
    b = run_activity(rest("Microsoft.Network/networkSecurityGroups/securityRules/write",
                          f"{NSG}/securityRules/r1", body=body))
    assert [d.severity for d in b.detections] == ([sev] if sev else [])


def test_an_nsg_rule_write_without_a_body_is_undetermined():
    b = run_activity(rest("Microsoft.Network/networkSecurityGroups/securityRules/write",
                          f"{NSG}/securityRules/r1"))
    assert b.detections == [] and b.stats.undetermined == {"az-nsg-open": 1}


def test_a_whole_nsg_write_with_an_open_rule_is_medium_and_says_it_may_restate_one():
    (d,) = run_activity(rest("Microsoft.Network/networkSecurityGroups/write", NSG,
                             body={"properties": {"securityRules": [_rule("*", "3389")]}})).detections
    assert d.evidence["rule_id"] == "az-nsg-write-open" and d.band == "Medium"
    assert "may restate" in d.evidence["subject"]


def test_run_command_targets_the_vm():
    (d,) = run_activity(rest("Microsoft.Compute/virtualMachines/runCommand/action",
                             f"{VM_WEB}/runCommand")).detections
    assert d.evidence["rule_id"] == "az-vm-run-command"
    assert d.node_key == VM_WEB.lower()


@pytest.mark.parametrize("name, body, want, undetermined", [
    ("ext1", {"properties": {"publisher": "Microsoft.Azure.Extensions", "type": "CustomScript"}},
     ["az-vm-script-extension"], 0),
    ("ext2", {"properties": {"publisher": "Microsoft.OSTCExtensions", "type": "VMAccessForLinux"}},
     ["az-vm-access-extension"], 0),
    ("MDE.Linux", {"properties": {"publisher": "Microsoft.Azure.AzureDefenderForServers",
                                  "type": "MDE.Linux"}}, [], 0),
    ("CustomScript", None, ["az-vm-script-extension"], 0),
    ("MDE.Linux", None, [], 1)])
def test_vm_extensions_fire_on_what_they_run_not_on_the_agents_policy_installs(
        name, body, want, undetermined):
    b = run_activity(rest("Microsoft.Compute/virtualMachines/extensions/write",
                          f"{VM_WEB}/extensions/{name}", body=body))
    assert rules_of(b) == want
    assert sum(b.stats.undetermined.values()) == undetermined


def test_a_diagnostic_setting_deleted_targets_the_resource_it_watched():
    (d,) = run_activity(rest("Microsoft.Insights/diagnosticSettings/delete",
                             f"{VAULT}/providers/Microsoft.Insights/diagnosticSettings/to-la")).detections
    assert d.evidence["rule_id"] == "az-diag-delete" and d.node_key == VAULT.lower()


@pytest.mark.parametrize("tier, fires", [("Free", True), ("Standard", False)])
def test_a_defender_plan_set_to_free(tier, fires):
    b = run_activity(rest("Microsoft.Security/pricings/write",
                          f"/subscriptions/{SUB}/providers/Microsoft.Security/pricings/VirtualMachines",
                          body={"properties": {"pricingTier": tier}}))
    assert rules_of(b) == (["az-defender-downgrade"] if fires else [])


def test_lock_deletion_and_datastore_deletion():
    b = run_activity(
        rest("Microsoft.Authorization/locks/delete",
             f"{STORE}/providers/Microsoft.Authorization/locks/no-delete"),
        rest("Microsoft.Storage/storageAccounts/delete", STORE, eid="e2"))
    assert rules_of(b) == ["az-lock-delete", "az-resource-destruction"]
    assert {d.node_key for d in b.detections} == {STORE.lower()}


def test_a_federated_credential_on_a_managed_identity_joins_the_identity_node():
    mi = F.rid(F.MI_T, "mi-app")
    g = SecurityGraph()
    g.add_node("ow:azure:principal:pid-mi", "AzureManagedIdentity", resource_id=mi)
    (d,) = run_activity(rest("Microsoft.ManagedIdentity/userAssignedIdentities/"
                             "federatedIdentityCredentials/write", f"{mi}/federatedIdentityCredentials/gh"),
                        known=azure_cdr.known(g)).detections
    assert d.evidence["rule_id"] == "az-mi-federated-credential"
    assert azure_cdr.resolve_node(g, d) == ("ow:azure:principal:pid-mi", "AzureManagedIdentity",
                                            "resolved")


def test_an_authorization_failure_sweep_is_a_burst_and_four_are_not():
    def denied(i):
        return rest("Microsoft.Storage/storageAccounts/listKeys/action", f"{STORE}{i}",
                    status="Failed", sub_status="Forbidden", eid=f"d{i}")
    assert rules_of(run_activity(*[denied(i) for i in range(4)])) == []
    (d,) = run_activity(*[denied(i) for i in range(5)]).detections
    assert d.evidence["rule_id"] == "az-denied-burst" and d.evidence["event_count"] == 5


# ── placement: another scope's record is never folded ────────────────────────────────
def test_another_subscriptions_record_is_foreign_and_counted_by_home():
    rec = rest("Microsoft.Storage/storageAccounts/listKeys/action",
               STORE.replace(SUB, OTHER_SUB))
    b = run_activity(rec)
    assert b.detections == [] and b.stats.foreign == 1
    assert b.stats.foreign_homes == {f"subscription {OTHER_SUB}": 1}


def test_under_a_tenant_scope_an_unscanned_subscription_is_unverified_not_foreign():
    tenant = AZ.AzureScope(subscriptions=frozenset({SUB}), root=True, tenant=TENANT)
    rec = rest("Microsoft.Storage/storageAccounts/listKeys/action", STORE.replace(SUB, OTHER_SUB))
    b = run_activity(rec, scope=tenant)
    assert b.detections == [] and (b.stats.unverified, b.stats.foreign) == (1, 0)
    never_scanned = AZ.AzureScope(subscriptions=None, root=True, tenant=TENANT)
    assert run_activity(rest("Microsoft.Storage/storageAccounts/listKeys/action", STORE),
                        scope=never_scanned).stats.unverified == 1


def test_an_entra_record_posted_as_activity_is_another_feed_and_garbage_is_malformed():
    signin = {"category": "SignInLogs", "tenantId": TENANT, "operationName": "Sign-in activity",
              "properties": {"id": "s1"}}
    b = run_activity(signin, {"no": "operation"}, "not a record",
                     rest("Microsoft.Storage/storageAccounts/listKeys/action", STORE))
    assert (b.stats.other_feed, b.stats.malformed, len(b.detections)) == (1, 2, 1)


def test_event_hubs_message_bodies_are_opened():
    msg = {"records": [hub("Microsoft.Storage/storageAccounts/listKeys/action", STORE),
                       hub("Microsoft.Storage/storageAccounts/listKeys/action", STORE, corr="c2")]}
    b = run_activity(msg)
    assert b.stats.records == 2 and len(b.detections) == 2


def test_a_record_outside_the_declared_window_is_counted():
    b = run_activity(rest("Microsoft.Storage/storageAccounts/listKeys/action", STORE),
                     window=(1, 2))
    assert b.stats.outside_window == 1 and len(b.detections) == 1


def test_the_batch_is_bounded_after_wrappers_are_opened(monkeypatch):
    monkeypatch.setattr(CA, "MAX_EVENTS_PER_BATCH", 3)
    msg = {"records": [hub("Microsoft.Storage/storageAccounts/listKeys/action", STORE,
                           corr=f"c{i}") for i in range(4)]}
    with pytest.raises(CA.BatchTooLarge):
        run_activity(msg)


def test_an_oversized_request_body_is_not_parsed():
    huge = json.dumps({"pad": "x" * (AZ.MAX_BODY + 10)})
    b = run_activity(rest("Microsoft.Authorization/roleAssignments/write",
                          f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments/r",
                          body=huge))
    assert b.detections == [] and b.stats.undetermined == {"az-role-owner": 1}


# ── Entra ────────────────────────────────────────────────────────────────────────────
def audit(activity, *, modified=(), targets=None, result="success", rid="Directory_1",
          actor="admin-oid", diag=True, tenant=TENANT):
    tr = targets if targets is not None else [{"id": "app-obj-1", "type": "Application",
                                               "displayName": "app"}]
    if tr:
        tr[0] = {**tr[0], "modifiedProperties": [
            {"displayName": n, "oldValue": o, "newValue": v} for n, o, v in modified]}
    inner = {"id": rid, "category": "ApplicationManagement", "correlationId": "c",
             "activityDisplayName": activity, "activityDateTime": T_IN,
             "loggedByService": "Core Directory", "operationType": "Update", "result": result,
             "resultReason": "", "initiatedBy": {"user": {"id": actor,
                                                          "userPrincipalName": "a@contoso.com",
                                                          "ipAddress": "203.0.113.9"}},
             "targetResources": tr}
    if not diag:
        return inner
    return {"category": "AuditLogs", "correlationId": "c", "durationMs": 0,
            "identity": "Admin", "level": "Informational", "operationName": activity,
            "operationVersion": "1.0", "properties": inner,
            "resourceId": f"/tenants/{TENANT}/providers/Microsoft.aadiam",
            "resultSignature": "None", "tenantId": tenant, "time": T_IN}


def signin(user="u-admin", *, code=0, requirement="singleFactorAuthentication",
           risk="none", state="none", interactive=True, ip="198.51.100.20", upn=None,
           sid=None, category="SignInLogs", tenant=TENANT):
    inner = {"id": sid or f"si-{user}-{code}-{ip}", "createdDateTime": T_IN, "userId": user,
             "userPrincipalName": upn or f"{user}@contoso.com", "ipAddress": ip,
             "isInteractive": interactive, "authenticationRequirement": requirement,
             "riskLevelDuringSignIn": risk, "riskState": state,
             "status": {"errorCode": code}, "userAgent": "UA-MARKER/1.0",
             "appId": "c44b4083-3bb0-49c1-b47d-974e53cbdf3c"}
    return {"Level": "4", "callerIpAddress": ip, "category": category, "correlationId": "c",
            "durationMs": 0, "identity": "U", "location": "FR",
            "operationName": "Sign-in activity", "operationVersion": "1.0", "properties": inner,
            "resourceId": f"/tenants/{TENANT}/providers/Microsoft.aadiam",
            "resultType": str(code), "tenantId": tenant, "time": T_IN}


def run_entra(*records, admins=frozenset({"u-admin"}), scope=SUB_SCOPE, known=lambda k: False):
    return AZ.run(AZ.SOURCE_ENTRA, list(records), scope=scope, window=_window(), known=known,
                  admins_without_mfa=admins)


def test_a_federated_credential_added_to_an_application():
    fic = '[{"Name":"gh","Issuer":"https://token.actions.githubusercontent.com","Subject":"repo:x"}]'
    b = run_entra(audit("Update application", modified=[("FederatedIdentityCredentials", "", fic)]),
                  audit("Update application", rid="D2",
                        modified=[("DisplayName", "a", "b")]))
    assert rules_of(b) == ["entra-app-federated-credential"]


def test_a_credential_added_fires_and_a_credential_removed_does_not():
    k1, k2 = ("11111111-1111-1111-1111-111111111111", "22222222-2222-2222-2222-222222222222")
    old = f'["[KeyIdentifier={k1},KeyType=Password]"]'
    new = f'["[KeyIdentifier={k1},KeyType=Password]","[KeyIdentifier={k2},KeyType=Password]"]'
    act = "Update application – Certificates and secrets management "
    b = run_entra(audit(act, modified=[("KeyDescription", old, new)]),
                  audit(act, rid="D2", modified=[("KeyDescription", new, old)]),
                  audit("Add service principal credentials", rid="D3",
                        targets=[{"id": "sp-1", "type": "ServicePrincipal"}]),
                  audit(act, rid="D4", modified=[("Included Updated Properties", "", "x")]))
    assert rules_of(b) == ["entra-sp-credential", "entra-sp-credential"]
    assert b.stats.undetermined == {"entra-sp-credential": 1}


@pytest.mark.parametrize("scopes, sev", [
    ("Scope: User.Read openid profile", None), ("Scope:  Mail.Read User.Read", 7.5),
    ("Scope: RoleManagement.ReadWrite.Directory.", 9.0)])
def test_consent_fires_on_high_privilege_permissions_only(scopes, sev):
    rec = audit("Consent to application", targets=[{"id": "sp-9", "type": "ServicePrincipal"}],
                modified=[("ConsentContext.IsAdminConsent", "", "True"),
                          ("ConsentAction.Permissions", "", f"[] => [[Id: x, {scopes}, ]]; ")])
    assert [d.severity for d in run_entra(rec).detections] == ([sev] if sev else [])


def test_a_high_privilege_application_permission_granted_joins_the_grantee():
    rec = audit("Add app role assignment to service principal",
                targets=[{"id": "graph-sp", "type": "ServicePrincipal"}],
                modified=[("AppRole.Value", "", '"RoleManagement.ReadWrite.Directory"'),
                          ("ServicePrincipal.ObjectID", "", '"pid-web"')])
    (d,) = run_entra(rec, known=lambda k: k == "ow:azure:principal:pid-web").detections
    assert d.severity == 9.0 and d.node_key == "ow:azure:principal:pid-web"


@pytest.mark.parametrize("activity, template, fires", [
    ("Add member to role", "62e90394-69f5-4237-9190-012177145e10", True),
    ("Add eligible member to role", "e8611ab8-c189-46e8-94e1-60213ab1f814", True),
    ("Add member to role completed (PIM activation)", "62e90394-69f5-4237-9190-012177145e10", False),
    ("Add member to role", "88d8e3e3-8f55-4a1e-953a-9b9898b8876b", False)])
def test_a_privileged_directory_role_assigned_and_never_a_pim_activation(activity, template, fires):
    rec = audit(activity, targets=[{"id": "u-2", "type": "User"}],
                modified=[("Role.TemplateId", "", f'"{template}"')])
    assert rules_of(run_entra(rec)) == (["entra-privileged-role"] if fires else [])


def test_an_administrator_with_no_mfa_registered_signing_in():
    b = run_entra(signin("u-admin"), signin("u-admin", requirement="multiFactorAuthentication",
                                            sid="s2"),
                  signin("u-other", sid="s3"), signin("u-admin", code=50126, sid="s4"),
                  signin("u-admin", interactive=False, sid="s5",
                         category="NonInteractiveUserSignInLogs"))
    (d,) = b.detections
    assert d.evidence["rule_id"] == "entra-admin-no-mfa-signin"
    assert d.node_key == "ow:azure:principal:u-admin"


def test_without_the_administrator_set_a_sign_in_is_undetermined_never_judged():
    b = run_entra(signin("u-admin"), admins=None)
    assert b.detections == [] and b.stats.undetermined == {"entra-admin-no-mfa-signin": 1}


@pytest.mark.parametrize("risk, state, code, sev", [
    ("high", "atRisk", 0, 8.0), ("medium", "none", 0, 6.0), ("low", "atRisk", 0, 6.0),
    ("none", "confirmedCompromised", 0, 9.0), ("hidden", "none", 0, None),
    ("high", "atRisk", 53003, None)])
def test_a_risky_sign_in_that_succeeded(risk, state, code, sev):
    b = run_entra(signin("u-x", risk=risk, state=state, code=code), admins=frozenset())
    assert [d.severity for d in b.detections] == ([sev] if sev else [])


def test_a_password_spray_is_many_accounts_from_one_address():
    spray = [signin(f"u{i}", code=50126, ip="192.0.2.1") for i in range(10)]
    (d,) = run_entra(*spray, admins=frozenset()).detections
    assert d.evidence["rule_id"] == "entra-password-spray" and d.evidence["event_count"] == 10
    nine = [signin(f"u{i}", code=50126, ip="192.0.2.1") for i in range(9)]
    one_user = [signin("u1", code=50126, ip="192.0.2.1", sid=f"x{i}") for i in range(20)]
    assert run_entra(*nine, *one_user, admins=frozenset()).detections == []


def test_entra_placement_another_tenant_is_foreign_and_an_unstated_one_is_counted():
    other = run_entra(signin("u-admin", tenant="11111111-2222-3333-4444-555555555555"))
    assert other.detections == [] and other.stats.foreign == 1
    graph_obj = audit("Add member to role", diag=False,
                      targets=[{"id": "u-2", "type": "User"}],
                      modified=[("Role.DisplayName", "", '"Global Administrator"')])
    b = run_entra(graph_obj)
    assert rules_of(b) == ["entra-privileged-role"] and b.stats.unstated == 1
    assert run_entra(signin("u-admin"), scope=NOT_ROOT).stats.foreign == 1


def test_a_graph_page_is_opened():
    page = {"@odata.context": "x", "value": [audit("Add member to role", diag=False, rid=f"r{i}",
                                                    targets=[{"id": "u", "type": "User"}],
                                                    modified=[("Role.TemplateId", "",
                                                               '"62e90394-69f5-4237-9190-012177145e10"')])
                                              for i in range(2)]}
    assert len(run_entra(page).detections) == 2


# ── Google Cloud Audit Logs ──────────────────────────────────────────────────────────
PROJ = FG.PROJECT_ID
GSCOPE = GC.GcpScope(kind="org", native="123456789012",
                     projects=frozenset({FG.PROJECT, PROJ}))


def entry(method, service, resource_name, *, request=None, deltas=None, audit_deltas=None,
          code=0, principal="admin-sa@acme-prod.iam.gserviceaccount.com", project=PROJ,
          insert="i-1", log="activity"):
    pp = {"@type": "type.googleapis.com/google.cloud.audit.AuditLog",
          "serviceName": service, "methodName": method, "resourceName": resource_name,
          "authenticationInfo": {"principalEmail": principal},
          "requestMetadata": {"callerIp": "203.0.113.50",
                              "callerSuppliedUserAgent": "UA-MARKER gcloud/450"},
          "authorizationInfo": [{"resource": resource_name, "permission": "x", "granted": True}]}
    if code:
        pp["status"] = {"code": code, "message": "PERMISSION_DENIED"}
    if request is not None:
        pp["request"] = request
    if deltas is not None or audit_deltas is not None:
        pd = {}
        if deltas is not None:
            pd["bindingDeltas"] = [{"action": a, "role": r, "member": m} for a, r, m in deltas]
        if audit_deltas is not None:
            pd["auditConfigDeltas"] = [{"action": a, "service": s, "logType": "DATA_READ"}
                                       for a, s in audit_deltas]
        pp["serviceData"] = {"@type": "type.googleapis.com/google.iam.v1.logging.AuditData",
                             "policyDelta": pd}
    return {"protoPayload": pp, "insertId": insert,
            "resource": {"type": "project", "labels": {"project_id": project}},
            "timestamp": "2026-10-26T10:00:00.135Z", "severity": "NOTICE",
            "logName": f"projects/{project}/logs/cloudaudit.googleapis.com%2F{log}",
            "receiveTimestamp": "2026-10-26T10:00:01Z"}


def run_gcp(*entries, scope=GSCOPE, known=lambda k: False):
    return GC.run(list(entries), scope=scope, window=_window(), known=known)


@pytest.mark.parametrize("deltas, want", [
    ([("ADD", "roles/owner", "serviceAccount:app-sa@acme-prod.iam.gserviceaccount.com")], [9.0]),
    ([("ADD", "roles/editor", "user:dev@acme.example")], [6.5]),
    ([("REMOVE", "roles/owner", "user:dev@acme.example")], []),
    ([("ADD", "roles/viewer", "user:dev@acme.example")], [])])
def test_an_owner_or_editor_grant(deltas, want):
    b = run_gcp(entry("SetIamPolicy", "cloudresourcemanager.googleapis.com",
                      f"projects/{PROJ}", deltas=deltas))
    assert [d.severity for d in b.detections if d.evidence["rule_id"] == "gcp-admin-role-grant"] == want


def test_an_owner_grant_to_a_service_account_joins_that_account():
    (d,) = run_gcp(entry("SetIamPolicy", "cloudresourcemanager.googleapis.com", f"projects/{PROJ}",
                         deltas=[("ADD", "roles/owner",
                                  "serviceAccount:app-sa@acme-prod.iam.gserviceaccount.com")]),
                   known=lambda k: k.startswith("ow:gcp:sa:")).detections
    assert d.node_key == "ow:gcp:sa:app-sa@acme-prod.iam.gserviceaccount.com"


def test_a_public_grant_and_a_public_bucket_are_their_own_rules_never_an_owner_grant():
    b = run_gcp(
        entry("SetIamPolicy", "run.googleapis.com", f"projects/{PROJ}/locations/x/services/s",
              deltas=[("ADD", "roles/run.invoker", "allUsers")]),
        entry("storage.setIamPermissions", "storage.googleapis.com",
              "projects/_/buckets/acme-pii", insert="i-2",
              deltas=[("ADD", "roles/storage.objectViewer", "allAuthenticatedUsers")]),
        entry("SetIamPolicy", "cloudresourcemanager.googleapis.com", f"projects/{PROJ}",
              insert="i-3", deltas=[("ADD", "roles/owner", "allUsers")]))
    assert rules_of(b) == ["gcp-bucket-public", "gcp-public-grant", "gcp-public-grant"]
    bucket = next(d for d in b.detections if d.evidence["rule_id"] == "gcp-bucket-public")
    assert bucket.node_key == "//storage.googleapis.com/acme-pii"


def test_a_service_account_key_names_the_account_by_its_email():
    """Google's own sample: request.name holds the email, resourceName the unique id."""
    (d,) = run_gcp(entry("google.iam.admin.v1.CreateServiceAccountKey", "iam.googleapis.com",
                         "projects/-/serviceAccounts/123456789012345678901",
                         request={"@type": "type.googleapis.com/google.iam.admin.v1.CreateServiceAccountKeyRequest",
                                  "name": f"projects/-/serviceAccounts/{XG.ADMIN_SA}"})).detections
    assert d.node_key == f"ow:gcp:sa:{XG.ADMIN_SA}" and d.band == "High"


def test_logging_tamper():
    ls = "logging.googleapis.com"
    b = run_gcp(
        entry("google.logging.v2.ConfigServiceV2.DeleteSink", ls, f"projects/{PROJ}/sinks/s"),
        entry("google.logging.v2.ConfigServiceV2.UpdateSink", ls, f"projects/{PROJ}/sinks/s",
              insert="i2", request={"sinkName": "s", "sink": {"name": "s", "disabled": True}}),
        entry("google.logging.v2.ConfigServiceV2.UpdateSink", ls, f"projects/{PROJ}/sinks/s",
              insert="i3", request={"sinkName": "s", "sink": {"name": "s", "filter": "x"}}),
        entry("google.logging.v2.ConfigServiceV2.CreateExclusion", ls,
              f"projects/{PROJ}/exclusions/e", insert="i4"),
        entry("SetIamPolicy", "cloudresourcemanager.googleapis.com", f"projects/{PROJ}",
              insert="i5", audit_deltas=[("REMOVE", "allServices")]),
        entry("SetIamPolicy", "cloudresourcemanager.googleapis.com", f"projects/{PROJ}",
              insert="i6", audit_deltas=[("ADD", "storage.googleapis.com")]))
    got = sorted((d.evidence["rule_id"], d.severity) for d in b.detections)
    assert got == [("gcp-audit-config-removed", 7.5), ("gcp-log-exclusion", 6.5),
                   ("gcp-sink-deleted", 8.0), ("gcp-sink-updated", 5.0),
                   ("gcp-sink-updated", 8.0)]


def _fw(**req):
    base = {"@type": "type.googleapis.com/compute.firewalls.insert", "name": "fw",
            "network": f"projects/{PROJ}/global/networks/default"}
    return {**base, **req}


@pytest.mark.parametrize("method, req, sev, undetermined", [
    ("v1.compute.firewalls.insert", _fw(sourceRanges=["0.0.0.0/0"],
                                        allowed=[{"IPProtocol": "tcp", "ports": ["22"]}]), 8.5, 0),
    ("beta.compute.firewalls.insert", _fw(sourceRanges=["::/0"],
                                          allowed=[{"IPProtocol": "tcp", "ports": ["443"]}]), 7.5, 0),
    ("v1.compute.firewalls.insert", _fw(sourceRanges=["0.0.0.0/0"], allowed=[{"IPProtocol": "all"}]), 8.5, 0),
    ("v1.compute.firewalls.insert", _fw(sourceRanges=["10.0.0.0/8"],
                                        allowed=[{"IPProtocol": "tcp", "ports": ["22"]}]), None, 0),
    ("v1.compute.firewalls.insert", _fw(sourceRanges=["0.0.0.0/0"], direction="EGRESS",
                                        allowed=[{"IPProtocol": "tcp"}]), None, 0),
    ("v1.compute.firewalls.insert", _fw(sourceRanges=["0.0.0.0/0"], disabled=True,
                                        allowed=[{"IPProtocol": "tcp"}]), None, 0),
    ("v1.compute.firewalls.insert", _fw(sourceRanges=["0.0.0.0/0"],
                                        denied=[{"IPProtocol": "tcp"}]), None, 0),
    ("v1.compute.firewalls.insert", _fw(sourceTags=["web"], allowed=[{"IPProtocol": "tcp"}]), None, 0),
    ("v1.compute.firewalls.patch", _fw(description="x"), None, 1),
    ("v1.compute.firewalls.patch", _fw(sourceRanges=["0.0.0.0/0"]), None, 1)])
def test_a_firewall_opened_to_the_internet(method, req, sev, undetermined):
    b = run_gcp(entry(method, "compute.googleapis.com", f"projects/{PROJ}/global/firewalls/fw",
                      request=req))
    assert [d.severity for d in b.detections] == ([sev] if sev else [])
    assert sum(b.stats.undetermined.values()) == undetermined


@pytest.mark.parametrize("method, service, req, sev", [
    ("google.cloud.orgpolicy.v2.OrgPolicy.UpdatePolicy", "orgpolicy.googleapis.com",
     {"policy": {"name": f"projects/{PROJ}/policies/iam.disableServiceAccountKeyCreation",
                 "spec": {"rules": [{"enforce": False}]}}}, 7.5),
    ("google.cloud.orgpolicy.v2.OrgPolicy.UpdatePolicy", "orgpolicy.googleapis.com",
     {"policy": {"name": f"projects/{PROJ}/policies/iam.disableServiceAccountKeyCreation",
                 "spec": {"rules": [{"enforce": True}]}}}, None),
    ("google.cloud.orgpolicy.v2.OrgPolicy.CreatePolicy", "orgpolicy.googleapis.com",
     {"policy": {"name": f"projects/{PROJ}/policies/iam.allowedPolicyMemberDomains",
                 "spec": {"rules": [{"allowAll": True}]}}}, 7.5),
    ("google.cloud.orgpolicy.v2.OrgPolicy.UpdatePolicy", "orgpolicy.googleapis.com",
     {"policy": {"name": f"projects/{PROJ}/policies/custom.notInTheCatalogue",
                 "spec": {"rules": [{"enforce": False}]}}}, 5.5),
    ("SetOrgPolicy", "cloudresourcemanager.googleapis.com",
     {"resource": f"projects/{PROJ}", "policy": {"constraint": "constraints/iam.disableServiceAccountKeyCreation",
                                                "booleanPolicy": {}}}, 7.5),
    ("SetOrgPolicy", "cloudresourcemanager.googleapis.com",
     {"policy": {"constraint": "constraints/iam.allowedPolicyMemberDomains",
                 "listPolicy": {"allValues": "ALLOW"}}}, 7.5),
    ("google.cloud.orgpolicy.v2.OrgPolicy.DeletePolicy", "orgpolicy.googleapis.com",
     {"name": f"projects/{PROJ}/policies/storage.uniformBucketLevelAccess"}, 6.0),
    ("google.cloud.orgpolicy.v2.OrgPolicy.DeletePolicy", "orgpolicy.googleapis.com",
     {"name": f"projects/{PROJ}/policies/custom.notInTheCatalogue"}, None)])
def test_an_organization_policy_relaxed(method, service, req, sev):
    b = run_gcp(entry(method, service, f"projects/{PROJ}", request=req))
    assert [d.severity for d in b.detections] == ([sev] if sev else [])


def test_perimeter_kms_and_destruction():
    acm = "accesscontextmanager.googleapis.com"
    b = run_gcp(
        entry("google.identity.accesscontextmanager.v1.AccessContextManager.DeleteServicePerimeter",
              acm, "accessPolicies/1/servicePerimeters/p"),
        entry("google.identity.accesscontextmanager.v1.AccessContextManager.UpdateServicePerimeter",
              acm, "accessPolicies/1/servicePerimeters/p", insert="i2"),
        entry("DestroyCryptoKeyVersion", "cloudkms.googleapis.com",
              f"projects/{PROJ}/locations/global/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
              insert="i3"),
        entry("storage.buckets.delete", "storage.googleapis.com", "projects/_/buckets/acme-pii",
              insert="i4"))
    got = sorted((d.evidence["rule_id"], d.severity) for d in b.detections)
    assert got == [("gcp-kms-destroy", 8.0), ("gcp-perimeter-change", 6.0),
                   ("gcp-perimeter-change", 8.0), ("gcp-resource-destruction", 7.5)]


def test_a_failed_call_fires_nothing_and_a_denied_sweep_is_a_burst():
    one = entry("SetIamPolicy", "cloudresourcemanager.googleapis.com", f"projects/{PROJ}",
                code=7, deltas=[("ADD", "roles/owner", "user:x@y")])
    assert run_gcp(one).detections == []
    sweep = [entry("storage.buckets.get", "storage.googleapis.com", f"projects/_/buckets/b{i}",
                   code=7, insert=f"d{i}", log="data_access") for i in range(5)]
    (d,) = run_gcp(*sweep).detections
    assert d.evidence["rule_id"] == "gcp-denied-burst" and d.evidence["event_count"] == 5


def test_pubsub_deliveries_are_opened_and_an_undecodable_one_refuses_the_batch():
    e = entry("google.logging.v2.ConfigServiceV2.DeleteSink", "logging.googleapis.com",
              f"projects/{PROJ}/sinks/s")
    data = base64.b64encode(json.dumps(e).encode()).decode()
    push = {"message": {"data": data, "messageId": "1", "attributes": {}},
            "subscription": "projects/p/subscriptions/ow"}
    pull = {"receivedMessages": [{"ackId": "a", "message": {"data": data, "messageId": "2"}}]}
    listed = {"entries": [e]}
    assert len(run_gcp(push, pull, listed).detections) == 3
    with pytest.raises(CA.MalformedEnvelope):
        run_gcp({"message": {"data": "not base64 !!"}, "subscription": "s"})


def test_a_non_audit_entry_is_another_feed():
    plain = {"logName": f"projects/{PROJ}/logs/syslog", "insertId": "x", "textPayload": "hi"}
    other = {"logName": f"projects/{PROJ}/logs/x", "insertId": "y",
             "protoPayload": {"@type": "type.googleapis.com/google.appengine.logging.v1.RequestLog"}}
    b = run_gcp(plain, other)
    assert b.stats.other_feed == 2 and b.detections == []


def test_gcp_placement():
    sink = lambda project, **kw: entry("google.logging.v2.ConfigServiceV2.DeleteSink",
                                       "logging.googleapis.com", f"projects/{project}/sinks/s",
                                       project=project, **kw)
    project_scope = GC.GcpScope(kind="project", native=FG.PROJECT,
                                projects=frozenset({FG.PROJECT, PROJ}))
    assert len(run_gcp(sink(PROJ), scope=project_scope).detections) == 1
    b = run_gcp(sink("someone-else"), scope=project_scope)
    assert b.detections == [] and b.stats.foreign_homes == {"project someone-else": 1}
    # under an organization, a project the last scan did not draw may be new: unverified
    assert run_gcp(sink("brand-new")).stats.unverified == 1
    assert run_gcp(sink(PROJ), scope=GC.GcpScope("project", FG.PROJECT, None)).stats.unverified == 1
    org = dict(entry("google.logging.v2.ConfigServiceV2.DeleteSink", "logging.googleapis.com",
                     "organizations/123456789012/sinks/s"),
               logName="organizations/123456789012/logs/cloudaudit.googleapis.com%2Factivity")
    assert len(run_gcp(org).detections) == 1
    assert run_gcp(dict(org, logName="organizations/999/logs/x")).stats.foreign == 1
    folder = dict(org, logName="folders/55/logs/cloudaudit.googleapis.com%2Factivity")
    assert run_gcp(folder).stats.unverified == 1, "an org scope cannot place a folder it never read"


# ── escalation: each cloud's own engine, unchanged ───────────────────────────────────
@pytest.fixture(scope="module")
def azure_graph():
    from engine import azure_checks, azure_inventory as I
    return azure_checks.evaluate(I.collect(F.FakeResourceGraph(F.exposed_estate()),
                                           F.SCOPE)).graph.to_dict()


def test_run_command_on_the_exposed_owner_path_vm_is_an_incident(azure_graph):
    g = SecurityGraph.from_dict(azure_graph)
    b = run_activity(rest("Microsoft.Compute/virtualMachines/runCommand/action",
                          f"{VM_WEB}/runCommand", oid="someone"),
                     rest("Microsoft.Storage/storageAccounts/listKeys/action",
                          f"{RG}/Microsoft.Storage/storageAccounts/notdrawn", oid="nobody",
                          eid="e2"),
                     known=azure_cdr.known(g))
    verdicts, incidents, _ = azure_cdr.compute_verdicts(azure_graph, b.detections)
    by_rule = {v["type"]: v for v in verdicts.values()}
    rc = by_rule["azure-activity:az-vm-run-command"]
    assert rc["mapping_status"] == "resolved" and rc["on_attack_path"] and rc["incident"]
    assert rc["driving_path"].startswith("internet -> ")
    lk = by_rule["azure-activity:az-storage-listkeys"]
    assert lk["mapping_status"] == "unmapped" and not lk["incident"]
    assert lk["node_key"].endswith("/notdrawn"), "kept under its key, re-resolves on refresh"
    assert incidents == [rc]


def test_a_detection_on_a_classified_vault_is_an_incident_off_path(azure_graph):
    g = SecurityGraph.from_dict(azure_graph)
    b = run_activity(rest("Microsoft.KeyVault/vaults/accessPolicies/write",
                          f"{VAULT}/accessPolicies/add", oid="human-admin"),
                     known=azure_cdr.known(g))
    (v,) = azure_cdr.compute_verdicts(azure_graph, b.detections)[0].values()
    assert v["node_id"] == VAULT.lower() and v["hits_crown_node"] and v["incident"]


def test_the_actor_on_the_path_joins_when_the_resource_is_not_drawn(azure_graph):
    g = SecurityGraph.from_dict(azure_graph)
    b = run_activity(rest("Microsoft.Authorization/locks/delete",
                          f"{RG}/Microsoft.Sql/servers/s/providers/Microsoft.Authorization/locks/l",
                          oid="pid-web"), known=azure_cdr.known(g))
    (v,) = azure_cdr.compute_verdicts(azure_graph, b.detections)[0].values()
    assert v["node_id"] == "ow:azure:principal:pid-web" and v["on_attack_path"]


@pytest.fixture(scope="module")
def gcp_graph():
    from engine import gcp_checks, gcp_inventory as GI
    snap = GI.collect(FG.FakeAssets(FG.exposed_estate()), FG.ORG_SCOPE,
                      clock=lambda: FG.COLLECTED_AT)
    return gcp_checks.evaluate(snap).graph.to_dict()


def test_the_gcp_admin_nodes_carry_the_project_id_audit_logs_name(gcp_graph):
    g = SecurityGraph.from_dict(gcp_graph)
    assert g.node(f"ow:gcp:admin:gcp.project.{FG.PROJECT}")["props"]["project_id"] == PROJ


def test_gcp_escalation(gcp_graph):
    g = SecurityGraph.from_dict(gcp_graph)
    b = run_gcp(
        entry("google.iam.admin.v1.CreateServiceAccountKey", "iam.googleapis.com",
              "projects/-/serviceAccounts/1", principal="someone@acme.example",
              request={"name": f"projects/-/serviceAccounts/{XG.ADMIN_SA}"}),
        entry("storage.setIamPermissions", "storage.googleapis.com", "projects/_/buckets/acme-pii",
              insert="i2", principal="dev@acme.example",
              deltas=[("ADD", "roles/storage.objectViewer", "allUsers")]),
        entry("v1.compute.firewalls.insert", "compute.googleapis.com",
              f"projects/{PROJ}/global/firewalls/fw", insert="i3", principal="dev@acme.example",
              request=_fw(sourceRanges=["0.0.0.0/0"], allowed=[{"IPProtocol": "tcp", "ports": ["22"]}])),
        known=GC.known(g))
    verdicts, incidents, _ = gcp_cdr.compute_verdicts(gcp_graph, b.detections)
    by_rule = {v["type"].split(":")[1]: v for v in verdicts.values()}
    assert by_rule["gcp-sa-key-created"]["on_attack_path"], "the owner account is on bastion-1's path"
    assert by_rule["gcp-bucket-public"]["hits_crown_node"]
    fw = by_rule["gcp-firewall-open"]
    assert fw["mapping_status"] == "unmapped" and not fw["incident"]
    assert len(incidents) == 2


# ── what a detection carries ─────────────────────────────────────────────────────────
def test_no_detection_carries_a_token_a_query_string_a_user_agent_or_a_body():
    rid = f"/subscriptions/{SUB}/providers/Microsoft.Authorization/roleAssignments/r"
    body = ra_body(OWNER_DEF)
    body["Properties"]["Description"] = "BODY-MARKER"
    dets = (run_activity(rest("Microsoft.Authorization/roleAssignments/write", rid, body=body),
                         *[_kv_get(f"s{i}", n=i) for i in range(5)]).detections
            + run_entra(signin("u-admin")).detections
            + run_gcp(entry("google.logging.v2.ConfigServiceV2.DeleteSink",
                            "logging.googleapis.com", f"projects/{PROJ}/sinks/s")).detections)
    assert len(dets) == 4
    text = repr([d.__dict__ for d in dets])
    for marker in ("TOKEN-ID-MARKER", "QUERY-MARKER", "UA-MARKER", "BODY-MARKER",
                   "requestUri", "api-version"):
        assert marker not in text, marker
    for d in dets:
        assert not any(cnapp_signals.is_content_key(k) for k in d.evidence)


def test_the_sources_are_registered_with_their_cloud():
    assert cnapp_signals.SOURCES["azure-activity"] == "azure"
    assert cnapp_signals.SOURCES["entra"] == "azure"
    assert cnapp_signals.SOURCES["gcp-audit"] == "gcp"


def test_no_claim_uri_or_documentation_url_is_written_in_the_engine():
    """The zero-telemetry sweep reads every URL in shipped code as an egress host; the
    claims are matched by their tail, and the citations live in deploy/cloud-audit."""
    for mod in ("azure_cdr_rules.py", "gcp_cdr_rules.py", "cnapp_cloud_audit.py", "azure_cdr.py"):
        src = open(os.path.join(ROOT, "engine", mod), encoding="utf-8").read()
        assert "http://" not in src and "https://" not in src, mod


# ── the ATT&CK mapping ───────────────────────────────────────────────────────────────
def _all_rules():
    out = [(AZ.SOURCE_ACTIVITY, r.id) for r in AZ.ACTIVITY_RULES + AZ.ACTIVITY_BURSTS]
    out += [(AZ.SOURCE_ENTRA, r.id) for r in AZ.entra_rules(None) + AZ.ENTRA_BURSTS]
    out += [(GC.SOURCE, r.id) for r in GC.RULES + GC.BURSTS]
    return out


def test_every_rule_has_its_own_attack_technique_and_no_entry_is_stale():
    m = INC.load_map()
    mapped = {k for k in m["audit_rule"] if not k.startswith("_")}
    rules = {f"{s}:{r}" for s, r in _all_rules()}
    assert len(rules) == len(_all_rules()), "a rule id is used twice"
    assert mapped == rules
    for key in rules:
        rows = INC.attack_for_detection(key, INC.classify_detection(type_=key, source=key.split(":")[0]))
        assert rows and all(r["technique_id"] in m["techniques"] for r in rows), key


def test_the_incident_carries_the_rules_technique_not_only_its_categorys():
    (row,) = INC.attach_attack([{"type": "gcp-audit:gcp-firewall-open", "source": "gcp-audit",
                                 "title": "VPC firewall rule opened to the internet"}])
    assert row["category"] == "defense-evasion"
    assert [(a["technique_id"], a["tactic_id"]) for a in row["attack"]] == [("T1686.001", "TA0112")]
    (aws,) = INC.attach_attack([{"type": "cloudtrail:logging-tamper", "source": "cloudtrail",
                                 "title": "x"}])
    assert [a["technique_id"] for a in aws["attack"]] == ["T1562", "T1070"], \
        "the CloudTrail rows keep their category's techniques"


def test_a_map_entry_naming_an_unknown_technique_fails_loud(tmp_path):
    m = json.load(open(os.path.join(ROOT, "mitre", "cdr_attack_map.json"), encoding="utf-8"))
    m["audit_rule"]["gcp-audit:gcp-firewall-open"]["techniques"] = ["T9999"]
    p = tmp_path / "m.json"
    p.write_text(json.dumps(m), encoding="utf-8")
    with pytest.raises(INC.CdrMapError, match="T9999"):
        INC.load_map(str(p))


# ── every field read is a field the schema declares ──────────────────────────────────
AZ_SCHEMAS = os.path.join(HERE, "azure_schemas")
AZ_ROOTS = {
    "activity.rest": ("activitylog.rest.json", "EventData"),
    "activity.resourcelog": ("documented.json", "ActivityResourceLog"),
    "keyvault.auditevent": ("documented.json", "KeyVaultAuditEvent"),
    "graph.signIn": ("graph.v1.0.json", "signIn"),
    "graph.signIn.beta": ("graph.beta.json", "signIn"),
    "graph.directoryAudit": ("graph.v1.0.json", "directoryAudit"),
    "entra.resourcelog": ("documented.json", "EntraResourceLog"),
    "arm.roleAssignment": ("documented.json", "ArmRoleAssignment"),
    "arm.securityRule": ("documented.json", "ArmSecurityRule"),
    "arm.networkSecurityGroup": ("documented.json", "ArmNetworkSecurityGroup"),
    "arm.pricing": ("documented.json", "ArmPricing"),
    "arm.vmExtension": ("documented.json", "ArmVmExtension"),
    "arm.vaultAccessPolicy": ("documented.json", "ArmVaultAccessPolicy"),
}


def _az_doc(name):
    with open(os.path.join(AZ_SCHEMAS, name), encoding="utf-8") as fh:
        return json.load(fh)


def _segments(path):
    out = []
    for part in path.split("."):
        if part.endswith("[]"):
            out += [part[:-2], "[]"]
        else:
            out.append(part)
    return out


def _all_reads(rules):
    return sorted({r for rule in rules for r in rule.reads})


def test_every_azure_field_a_rule_declares_is_in_its_schema():
    rules = AZ.ACTIVITY_RULES + AZ.ACTIVITY_BURSTS + AZ.entra_rules(None) + AZ.ENTRA_BURSTS
    bad = []
    for read in _all_reads(rules):
        schema, path = read.split(":", 1)
        fname, root = AZ_ROOTS[schema]
        verdict, where = DISC.resolve(_az_doc(fname), root, _segments(path))
        if verdict not in (DISC.OK, DISC.OPAQUE):
            bad.append((read, verdict, where))
    assert bad == []


GCP_DOCS = {"logging.v2": ("logging", "v2"), "servicecontrol.v1": ("servicecontrol", "v1"),
            "iam.v1": ("iam", "v1"), "compute.v1": ("compute", "v1"),
            "orgpolicy.v2": ("orgpolicy", "v2"),
            "cloudresourcemanager.v1": ("cloudresourcemanager", "v1")}
#: Paths Google's discovery documents do not declare, each with why it is read anyway.
KNOWN_DIVERGENCES = {
    "iam.v1.AuditData:policyDelta.auditConfigDeltas[].action":
        "google/iam/v1/policy.proto PolicyDelta.audit_config_deltas (AuditConfigDelta.action); "
        "IAM's discovery document declares binding_deltas only. CIS GCP 5.0.0 2.5's reference "
        "filter reads protoPayload.serviceData.policyDelta.auditConfigDeltas",
    "iam.v1.AuditData:policyDelta.auditConfigDeltas[].service":
        "the same proto message, AuditConfigDelta.service",
    "iam.v1.CreateServiceAccountKeyRequest:name":
        "the audit log records the proto request (google/iam/admin/v1/iam.proto "
        "CreateServiceAccountKeyRequest.name); the REST body omits it because it is the URL "
        "path. Google's own audit sample shows request.name = projects/-/serviceAccounts/EMAIL "
        "(IAM 'Audit logging examples: service accounts')",
}


def test_every_gcp_field_a_rule_declares_is_in_googles_schema():
    bad, used = [], set()
    for read in _all_reads(GC.RULES + GC.BURSTS):
        schema, path = read.split(":", 1)
        doc, root = schema.rsplit(".", 1)
        tree = DISC.load(*GCP_DOCS[doc])
        assert tree is not None, f"run tests/_gcp_discovery_refresh.py {doc}"
        verdict, where = DISC.resolve(tree, root, _segments(path))
        if verdict in (DISC.OK, DISC.OPAQUE):
            continue
        if read in KNOWN_DIVERGENCES:
            used.add(read)
            continue
        bad.append((read, verdict, where))
    assert bad == []
    assert used == set(KNOWN_DIVERGENCES), "a known divergence nothing reads is stale"


def _get_keys(module):
    src = open(os.path.join(ROOT, "engine", module), encoding="utf-8").read()
    keys = set()
    for node in ast.walk(ast.parse(src)):
        if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                and node.func.attr == "get" and node.args
                and isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str)):
            keys.add(node.args[0].value)                  # every .get("field") counts
        if (isinstance(node, ast.Compare) and isinstance(node.left, ast.Constant)
                and isinstance(node.left.value, str) and any(isinstance(o, ast.In) for o in node.ops)
                and re.search(r"[A-Z@]", node.left.value)
                and re.fullmatch(r"@?[A-Za-z_][A-Za-z0-9_]*", node.left.value)):
            # a "field" in record test; a substring test on a value ("/extensions/" in rid,
            # "forbidden" in status) is not a field read
            keys.add(node.left.value)
    return keys


def _names(tree):
    out = set()
    for spec in (tree.get("schemas") or {}).values():
        out |= set(spec.get("properties") or {})
        for p in (spec.get("properties") or {}).values():
            out |= set((p.get("properties") or {}))
            out |= set(((p.get("items") or {}).get("properties") or {}))
    return out


def test_every_key_the_azure_pack_reads_is_a_property_of_a_vendored_schema():
    declared = set()
    for fname in {f for f, _r in AZ_ROOTS.values()}:
        declared |= _names(_az_doc(fname))
    wrappers = {"records", "value"}          # an Event Hubs message body; a Graph list page
    unknown = sorted(_get_keys("azure_cdr_rules.py") - declared - wrappers)
    assert unknown == [], f"keys no vendored Azure schema declares: {unknown}"


def test_every_key_the_gcp_pack_reads_is_a_property_of_googles_schema():
    declared = set()
    for api, ver in list(GCP_DOCS.values()) + [("pubsub", "v1")]:
        declared |= _names(DISC.load(api, ver))
    allowed = set(GC.ENVELOPE_KEYS) | {
        "@type",                  # the protobuf Any type URL of protoPayload / request
        "auditConfigDeltas", "service",    # KNOWN_DIVERGENCES above (AuditConfigDelta)
        "project_id",             # a label of the monitored resource (MonitoredResource.labels)
        "sink", "policy",         # UpdateSinkRequest.sink, Create/UpdatePolicyRequest.policy
    }
    # the request bodies (UpdateSinkRequest.sink, *PolicyRequest.policy, ClearOrgPolicy's
    # constraint) are proto requests the discovery documents describe only as the method's
    # body; their members are the vendored resources resolved above
    unknown = sorted(_get_keys("gcp_cdr_rules.py") - declared - allowed)
    assert unknown == [], f"keys no Google schema declares: {unknown}"


# ── adversarial review regressions (P7.1) ────────────────────────────────────────────
def test_a_tenant_level_record_of_another_tenant_is_not_folded_onto_the_root():
    """elevateAccess has no subscription in its resource id; the REST shape states the
    tenant, the Event Hubs shape only the caller's token tenant claim."""
    mine = rest("Microsoft.Authorization/elevateAccess/action", "/providers/Microsoft.Authorization")
    theirs = dict(mine, tenantId="99999999-0000-0000-0000-000000000000", eventDataId="e2")
    unstated = dict(mine, eventDataId="e3")
    unstated["claims"] = {OID_CLAIM: "pid-web"}
    b = run_activity(dict(mine, tenantId=TENANT), theirs, unstated)
    assert rules_of(b) == ["az-elevate-access", "az-elevate-access"]
    assert (b.stats.unverified, b.stats.unstated) == (1, 1)


def test_a_policy_write_with_no_delta_is_undetermined_never_read_as_nothing_granted():
    b = run_gcp(entry("SetIamPolicy", "cloudresourcemanager.googleapis.com", f"projects/{PROJ}"))
    assert b.detections == [] and b.stats.undetermined == {"gcp-admin-role-grant": 1}


def test_a_folder_the_org_scan_drew_is_placed_and_one_it_did_not_is_not():
    folder = lambda f: dict(entry("google.logging.v2.ConfigServiceV2.DeleteSink",
                                  "logging.googleapis.com", f"folders/{f}/sinks/s"),
                            logName=f"folders/{f}/logs/cloudaudit.googleapis.com%2Factivity")
    scope = GC.GcpScope(kind="org", native="123456789012", projects=frozenset({PROJ}),
                        folders=frozenset({"55"}))
    assert len(run_gcp(folder("55"), scope=scope).detections) == 1
    assert run_gcp(folder("66"), scope=scope).stats.unverified == 1


def test_a_record_id_the_forwarder_inflated_is_hashed_into_a_bounded_key():
    long_id = "x" * 5000
    (d,) = run_activity(rest("Microsoft.Storage/storageAccounts/listKeys/action", STORE,
                             eid=long_id)).detections
    assert len(d.id) < 100 and long_id not in d.id
    assert CA.stable_key("Evt-1") == "evt-1"


def test_the_gcp_admin_nodes_carry_the_folders_above_them():
    from engine import gcp_graph, gcp_inventory as GI
    snap = GI.Snapshot(scope_uid="gcp.org.1")
    snap.projects = ["111"]
    snap.project_ids = {"111": "acme"}
    snap.ancestors = {"111": ["folders/55", "folders/7", "organizations/1"]}
    b = gcp_graph.build(snap, {})
    g = b.graph
    props = g.node("ow:gcp:admin:gcp.project.111")["props"]
    assert props["project_id"] == "acme" and props["folders"] == ["55", "7"]


# ── the GCP pack's identity, detection-tamper and credential-access rules ─────────────
SA_RES = f"projects/{PROJ}/serviceAccounts/app-sa@acme-prod.iam.gserviceaccount.com"


@pytest.mark.parametrize("role, member, fires", [
    ("roles/iam.serviceAccountTokenCreator", "user:eve@example.com", True),
    ("roles/iam.serviceAccountUser", "serviceAccount:x@acme-prod.iam.gserviceaccount.com", True),
    ("roles/iam.workloadIdentityUser", "principalSet://iam.googleapis.com/p", True),
    ("roles/viewer", "user:eve@example.com", False),
    # a public member is the public-grant rule's, never reported twice
    ("roles/iam.serviceAccountTokenCreator", "allUsers", False),
])
def test_an_impersonation_role_granted_on_a_service_account(role, member, fires):
    b = run_gcp(entry("google.iam.admin.v1.SetIAMPolicy", "iam.googleapis.com", SA_RES,
                      deltas=[("ADD", role, member)]))
    got = [d for d in b.detections if d.evidence["rule_id"] == "gcp-sa-impersonation-grant"]
    assert bool(got) is fires
    if fires:
        assert got[0].severity == 7.0 and role.lower() in got[0].evidence["subject"]
        # the account that can now be impersonated is what the detection is about
        assert got[0].node_key == _sa("app-sa@acme-prod.iam.gserviceaccount.com")


def _sa(email):
    from engine import gcp_graph
    return gcp_graph.sa_node(email)


def test_an_impersonation_role_removed_fires_nothing():
    b = run_gcp(entry("google.iam.admin.v1.SetIAMPolicy", "iam.googleapis.com", SA_RES,
                      deltas=[("REMOVE", "roles/iam.serviceAccountTokenCreator", "user:e@x.com")]))
    assert b.detections == []


def test_identity_federation_detection_tamper_api_keys_and_log_buckets():
    wif = f"projects/{PROJ}/locations/global/workloadIdentityPools/p/providers/gh"
    scc = "securitycenter.googleapis.com"
    b = run_gcp(
        entry("google.iam.v1.WorkloadIdentityPools.CreateWorkloadIdentityPoolProvider",
              "iam.googleapis.com", wif),
        entry("google.cloud.securitycenter.v1.SecurityCenter.DeleteNotificationConfig", scc,
              "organizations/123456789012/notificationConfigs/n", insert="i2"),
        entry("google.cloud.securitycenter.v2.SecurityCenter.BulkMuteFindings", scc,
              "organizations/123456789012", insert="i3"),
        entry("google.api.apikeys.v2.ApiKeys.CreateKey", "apikeys.googleapis.com",
              f"projects/{PROJ}/locations/global", insert="i4"),
        entry("google.logging.v2.ConfigServiceV2.DeleteBucket", "logging.googleapis.com",
              f"projects/{PROJ}/locations/global/buckets/b", insert="i5"),
        # a read of the same services is nothing
        entry("google.cloud.securitycenter.v1.SecurityCenter.ListFindings", scc,
              "organizations/123456789012", insert="i6"),
        # a method of the same NAME on another service is not the rule's
        entry("x.Y.CreateKey", "cloudkms.googleapis.com", "k", insert="i7"))
    got = sorted((d.evidence["rule_id"], d.severity) for d in b.detections)
    assert got == [("gcp-api-key-created", 6.0), ("gcp-log-bucket-deleted", 8.0),
                   ("gcp-scc-tamper", 6.5), ("gcp-scc-tamper", 7.5),
                   ("gcp-wif-provider-change", 7.0)]


def test_a_failed_tamper_call_fires_nothing():
    b = run_gcp(entry("google.logging.v2.ConfigServiceV2.DeleteBucket", "logging.googleapis.com",
                      "projects/p/locations/global/buckets/b", code=7))
    assert b.detections == []


def _access(secret, *, principal="app-sa@acme-prod.iam.gserviceaccount.com", n=0, code=0):
    return entry("google.cloud.secretmanager.v1.SecretManagerService.AccessSecretVersion",
                 "secretmanager.googleapis.com",
                 f"projects/{PROJ}/secrets/{secret}/versions/{n + 1}", principal=principal,
                 insert=f"s-{secret}-{n}", log="data_access", code=code)


def test_a_secret_harvest_is_a_burst_of_distinct_secrets_never_of_versions_or_rereads():
    harvest = [_access(f"s{i}") for i in range(5)]
    (d,) = run_gcp(*harvest).detections
    assert d.evidence["rule_id"] == "gcp-secret-access-burst"
    assert d.evidence["event_count"] == 5
    # one application reading five versions of its one secret, twenty times
    assert run_gcp(*[_access("db-password", n=i % 5) for i in range(20)]).detections == []
    # four secrets is under the threshold
    assert run_gcp(*harvest[:4]).detections == []
    # denied reads are the denied-burst rule's, never counted as secrets read
    denied = [_access(f"s{i}", code=7) for i in range(5)]
    assert [x.evidence["rule_id"] for x in run_gcp(*denied).detections] == ["gcp-denied-burst"]


def test_the_gcp_pack_is_no_thinner_than_the_cloudtrail_pack_it_mirrors():
    from engine import aws_cdr_rules
    assert len(GC.RULES) + len(GC.BURSTS) >= len(aws_cdr_rules.RULES) + len(
        aws_cdr_rules.AGGREGATE_RULES)
    assert len(AZ.ACTIVITY_RULES + AZ.ACTIVITY_BURSTS) + len(AZ.entra_rules(None)) \
        + len(AZ.ENTRA_BURSTS) >= len(aws_cdr_rules.RULES) + len(aws_cdr_rules.AGGREGATE_RULES)


def test_role_account_export_and_project_metadata_changes():
    b = run_gcp(
        entry("google.iam.admin.v1.UpdateRole", "iam.googleapis.com",
              f"projects/{PROJ}/roles/deployer"),
        entry("google.iam.admin.v1.CreateServiceAccount", "iam.googleapis.com",
              f"projects/{PROJ}", insert="i2"),
        entry("cloudsql.instances.export", "sqladmin.googleapis.com",
              f"projects/{PROJ}/instances/db", insert="i3"),
        entry("v1.compute.projects.setCommonInstanceMetadata", "compute.googleapis.com",
              f"projects/{PROJ}", insert="i4"),
        # one instance's metadata, a role read and a failed export are not these rules'
        entry("v1.compute.instances.setMetadata", "compute.googleapis.com",
              f"projects/{PROJ}/zones/z/instances/i", insert="i5"),
        entry("google.iam.admin.v1.GetRole", "iam.googleapis.com",
              f"projects/{PROJ}/roles/deployer", insert="i6"),
        entry("cloudsql.instances.export", "sqladmin.googleapis.com",
              f"projects/{PROJ}/instances/db", insert="i7", code=7))
    got = sorted((d.evidence["rule_id"], d.severity) for d in b.detections)
    assert got == [("gcp-custom-role-change", 5.0), ("gcp-project-metadata-change", 5.5),
                   ("gcp-sa-created", 4.0), ("gcp-sql-export", 6.0)]
    meta = next(d for d in b.detections if d.evidence["rule_id"] == "gcp-project-metadata-change")
    assert "does not say which key" in meta.evidence["subject"]
