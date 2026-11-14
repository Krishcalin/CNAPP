"""azure_cdr_rules.py — the Azure Activity Log and Microsoft Entra detection rule packs
(AccuKnox parity P7.1), the counterparts of the CloudTrail pack (``aws_cdr_rules``).

A customer-side forwarder pushes the records inbound (Diagnostic Settings -> Event Hubs ->
a small forwarder; ``deploy/cloud-audit``). Nothing here calls Azure and no SDK is
imported. Two sources, each a ``cnapp_signals.SOURCES`` entry of the ``azure`` cloud:

``azure-activity`` reads two record shapes, both documented on the Azure Monitor page
"Activity log event schema" (the field paths below are that page's; the deploy README
cites each with its URL):

* the REST shape (the Administrative category sample and its property table):
  ``operationName.value``, ``category.value``, ``status.value``, ``subStatus.value``,
  ``resourceId``, ``caller``, ``claims``, ``eventDataId``, ``eventTimestamp``,
  ``httpRequest.clientIpAddress``, ``properties.requestbody``,
  ``properties.responseBody``, ``properties.statusCode``. The same fields are the
  ``EventData`` definition of azure-rest-api-specs' ``activityLogs_API.json``.
* the resource-log shape Diagnostic Settings writes to Event Hubs and storage ("Schema
  from storage account and event hubs"): ``time``, ``resourceId``, ``operationName``,
  ``category``, ``resultType``, ``resultSignature``, ``callerIpAddress``,
  ``correlationId``, ``identity.claims``, ``properties`` (``eventCategory``,
  ``requestbody``, ``statusCode``). Key Vault's ``AuditEvent`` category travels the same
  pipeline in the same shape (Key Vault "logging" page), with ``identity.claim`` and the
  object URI in ``properties.id``; the secret-harvesting burst reads it.

``entra`` reads the Microsoft Graph ``signIn`` and ``directoryAudit`` resources, bare (a
Graph pull) or as the ``properties`` of the resource-log records Diagnostic Settings
streams for the ``SignInLogs`` / ``NonInteractiveUserSignInLogs`` / ``AuditLogs``
categories (top-level ``category``, ``tenantId``, ``time``, ``resultType``). Activity
names are the ones the Entra "Audit log activities" reference lists.

WHAT IS NEVER READ: a token beyond the two claims that name the caller (its object id and
UPN), a request URI or its query string, a user agent, a request body's values beyond the
identifiers a rule decides on. WHAT IS NEVER KEPT: the record. A detection carries the
identifiers below, written out field by field; the hub stores only the verdict row.

ESCALATION reuses the Azure graph (``azure_cdr``); this module never builds an engine.

THE TRAP THIS MODULE DOES NOT FALL INTO. ``identity.authorization.evidence`` in the
resource-log shape names the role assignment that AUTHORISED THE CALLER, not the one the
call created: reading its ``role`` as the role granted would raise "Owner assigned" on
every write an Owner makes. The assigned role is read from the request (or response) body
of the role-assignment write itself, and a write whose body is absent is ``Undetermined``.

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from engine import azure_directory as Dir
from engine import azure_graph, cnapp_signals
from engine import cnapp_cloud_audit as CA
from engine.cnapp_cloud_audit import Burst, Hit, Rule, Undetermined

Detection = cnapp_signals.Detection

SOURCE_ACTIVITY = "azure-activity"
SOURCE_ENTRA = "entra"
SOURCES = (SOURCE_ACTIVITY, SOURCE_ENTRA)

#: A request body larger than this is not parsed (the rule that needed it is Undetermined),
#: so one record cannot cost the hub an unbounded JSON parse.
MAX_BODY = 64 * 1024

#: The Entra categories Diagnostic Settings streams (resource-log ``category``).
ENTRA_SIGNIN_CATEGORIES = frozenset({"signinlogs", "noninteractiveusersigninlogs",
                                     "serviceprincipalsigninlogs",
                                     "managedidentitysigninlogs"})
ENTRA_AUDIT_CATEGORY = "auditlogs"


# ── small readers ─────────────────────────────────────────────────────────────────────
def _low(x) -> str:
    return str(x or "").strip().lower()


def _ci(d, key: str):
    """``d[key]`` matched case-insensitively. ARM writes a request body in whatever case
    the caller sent, and the Authorization provider logs its own PascalCase form."""
    if not isinstance(d, Mapping):
        return None
    if key in d:
        return d[key]
    k = key.lower()
    return next((v for kk, v in d.items() if isinstance(kk, str) and kk.lower() == k), None)


def _claim(claims, *names: str) -> str:
    """The first claim present among ``names``, each matched as the short JWT name or as
    the tail of the URI form (``.../claims/objectidentifier``), so no claim URI is
    written here."""
    if not isinstance(claims, Mapping):
        return ""
    for name in names:
        for k, v in claims.items():
            kl = str(k).lower()
            if kl == name or kl.endswith("/" + name):
                return str(v or "").strip()
    return ""


def _body(raw) -> Optional[Mapping]:
    """A request/response body: a JSON string or an object. None when absent; raises
    Undetermined when present but unreadable or too large."""
    if raw is None or raw == "":
        return None
    if isinstance(raw, Mapping):
        return raw
    if not isinstance(raw, str) or len(raw) > MAX_BODY:
        raise Undetermined("the body is too large to read")
    try:
        out = json.loads(raw)
    except ValueError:
        raise Undetermined("the body is not JSON")
    return out if isinstance(out, Mapping) else None


def _principal(oid) -> str:
    return f"ow:azure:principal:{_low(oid)}" if _low(oid) else ""


def _upto(rid: str, segment: str) -> str:
    """``rid`` cut after ``/<segment>/<name>`` (the parent resource of a child operation),
    or "" when the id has no such segment."""
    m = re.match(rf"^(.*?/{re.escape(segment)}/[^/]+)", rid)
    return m.group(1) if m else ""


def _before(rid: str, marker: str) -> str:
    """``rid`` up to the ``marker`` an extension resource hangs off (``/providers/
    microsoft.insights/diagnosticsettings``): the resource it is attached to."""
    i = rid.find(marker)
    return rid[:i] if i > 0 else ""


_SUB = re.compile(r"^/subscriptions/([^/]+)")
_STATUS = {"success": "succeeded", "succeeded": "succeeded", "failure": "failed",
           "failed": "failed", "start": "started", "started": "started"}


# ── the Activity Log view ─────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class ActivityEvent:
    key: str
    time: Optional[int]
    time_text: str
    operation: str            # lowercased
    category: str             # lowercased
    status: str               # succeeded | failed | started | other
    forbidden: bool
    resource_id: str          # lowercased
    subscription: str         # lowercased, "" for a tenant-level record
    caller_oid: str
    caller: str
    caller_ip: str
    raw_request: Any
    raw_response: Any
    secret: str = ""          # Key Vault AuditEvent: the object name a read touched
    #: The record's tenant: the REST shape's ``tenantId``, else the caller token's tenant
    #: claim (which, for a Lighthouse caller, is the MANAGING tenant: a mismatch is
    #: unverified, never proof). Used only for tenant-level records.
    tenant: str = ""

    def request(self) -> Optional[Mapping]:
        return _body(self.raw_request)

    def body(self) -> Optional[Mapping]:
        """The request body, else the response body (a role assignment's response restates
        the assignment)."""
        return self.request() or _body(self.raw_response)


_SECRET_NAME = re.compile(r"/secrets/([^/?#]+)", re.I)


def activity_view(rec) -> Optional[ActivityEvent]:
    """One Activity Log (or Key Vault AuditEvent) record in either documented shape;
    None for an Entra record (the ``entra`` source's); ValueError when it is neither."""
    if not isinstance(rec, Mapping):
        raise ValueError("not a record")
    op = rec.get("operationName")
    props = rec.get("properties") if isinstance(rec.get("properties"), Mapping) else {}
    if isinstance(op, Mapping):                                   # the REST shape
        cat = rec.get("category")
        category = cat.get("value") if isinstance(cat, Mapping) else cat
        status = (rec.get("status") or {}).get("value")
        sub_status = (rec.get("subStatus") or {}).get("value")
        claims = rec.get("claims")
        caller = rec.get("caller") or _claim(claims, "upn", "name", "appid")
        ip = (rec.get("httpRequest") or {}).get("clientIpAddress")
        time_text = rec.get("eventTimestamp")
        operation = op.get("value")
        stated_key = rec.get("eventDataId")
        tenant = rec.get("tenantId") or _claim(claims, "tenantid", "tid")
    elif isinstance(op, str):                                     # the resource-log shape
        if _low(rec.get("category")) in ENTRA_SIGNIN_CATEGORIES | {ENTRA_AUDIT_CATEGORY}:
            return None
        category = props.get("eventCategory") or rec.get("category")
        status = rec.get("resultType")
        sub_status = rec.get("resultSignature")
        ident = rec.get("identity") if isinstance(rec.get("identity"), Mapping) else {}
        claims = ident.get("claims") or ident.get("claim")       # Key Vault writes "claim"
        caller = _claim(claims, "upn", "name", "appid")
        ip = rec.get("callerIpAddress")
        time_text = rec.get("time")
        operation = op
        stated_key = None
        tenant = _claim(claims, "tenantid", "tid")
    else:
        if "activityDisplayName" in rec or "createdDateTime" in rec:
            return None                                           # a bare Graph object
        raise ValueError("a record without operationName")
    operation, resource_id = _low(operation), _low(rec.get("resourceId"))
    if not operation:
        raise ValueError("a record without operationName")
    m = _SUB.match(resource_id)
    oid = _claim(claims, "objectidentifier", "oid")
    status_l = _STATUS.get(_low(status), _low(status))
    forbidden = status_l == "failed" and (
        "forbidden" in _low(sub_status) or "authorizationfailed" in _low(sub_status)
        or _low(props.get("statusCode")) == "forbidden")
    secret = ""
    if _low(category) == "auditevent":
        sm = _SECRET_NAME.search(str(props.get("id") or ""))
        secret = _low(sm.group(1)) if sm else ""
    return ActivityEvent(
        key=CA.stable_key(stated_key, rec.get("correlationId"), operation, resource_id,
                          time_text, status_l, secret),
        tenant=_low(tenant),
        time=CA.epoch(time_text), time_text=str(time_text or ""), operation=operation,
        category=_low(category), status=status_l, forbidden=forbidden,
        resource_id=resource_id, subscription=m.group(1) if m else "",
        caller_oid=_low(oid), caller=str(caller or ""), caller_ip=str(ip or ""),
        raw_request=props.get("requestbody"), raw_response=props.get("responseBody"),
        secret=secret)


def flatten_activity(item) -> List[Any]:
    """An Event Hubs message body is ``{"records": [...]}``; anything else is a record."""
    if isinstance(item, Mapping) and isinstance(item.get("records"), list) \
            and "operationName" not in item:
        return list(item["records"])
    return [item]


# ── Activity Log rules ────────────────────────────────────────────────────────────────
_ROLE_NAMES = {azure_graph.OWNER: "Owner", azure_graph.USER_ACCESS_ADMIN:
               "User Access Administrator"}
_RA_MARKER = "/providers/microsoft.authorization/roleassignments/"


def _ok(v: ActivityEvent) -> bool:
    return v.status == "succeeded"


def _guid_tail(x) -> str:
    return _low(str(x or "").rstrip("/").rsplit("/", 1)[-1])


def _role_assignment(v: ActivityEvent) -> Optional[Hit]:
    if v.operation != "microsoft.authorization/roleassignments/write" or not _ok(v):
        return None
    body = v.body()
    if body is None:
        raise Undetermined("the write carries no request or response body")
    p = _ci(body, "properties")
    role = _guid_tail(_ci(p, "roleDefinitionId"))
    if not role:
        raise Undetermined("the body names no role definition")
    if role not in _ROLE_NAMES:
        return None
    scope = v.resource_id.split(_RA_MARKER)[0] if _RA_MARKER in v.resource_id else ""
    if scope in ("", "/") or scope.startswith("/providers/microsoft.management/"):
        level, sev = "tenant or management group", 9.5
    elif re.fullmatch(r"/subscriptions/[^/]+", scope):
        level, sev = "subscription", 9.0
    else:
        level, sev = "resource group or resource", 7.5
    return Hit(targets=(_principal(_ci(p, "principalId")), _principal(v.caller_oid)),
               subject=f"{_ROLE_NAMES[role]} at {level} scope", severity=sev)


def _elevate_access(v: ActivityEvent) -> Optional[Hit]:
    if v.operation == "microsoft.authorization/elevateaccess/action" and _ok(v):
        return Hit(targets=(_principal(v.caller_oid),),
                   subject="User Access Administrator at root scope")
    return None


def _kv_access_policy(v: ActivityEvent) -> Optional[Hit]:
    if v.operation != "microsoft.keyvault/vaults/accesspolicies/write" or not _ok(v):
        return None
    if v.resource_id.endswith("/accesspolicies/remove"):
        return None                                   # access taken away, not granted
    grantees = []
    try:
        body = v.request()
    except Undetermined:
        body = None
    for pol in (_ci(_ci(body, "properties"), "accessPolicies") or []):
        grantees.append(_principal(_ci(pol, "objectId")))
    return Hit(targets=(*grantees, _upto(v.resource_id, "vaults"), _principal(v.caller_oid)),
               subject="Key Vault access policy granted")


def _list_keys(v: ActivityEvent) -> Optional[Hit]:
    if v.operation == "microsoft.storage/storageaccounts/listkeys/action" and _ok(v):
        return Hit(targets=(_upto(v.resource_id, "storageaccounts"), _principal(v.caller_oid)),
                   subject="storage account keys listed")
    return None


_ALL_PORTS = (0, 65535)
_REMOTE_ADMIN = (22, 3389)


def _open_rule(p) -> Optional[str]:
    """The ports an inbound Allow rule opens to the internet ("" for none), from a
    security rule's ``properties``; Undetermined when the rule does not state it."""
    access, direction = _low(_ci(p, "access")), _low(_ci(p, "direction"))
    if not access or not direction:
        raise Undetermined("the rule states no access or direction")
    if access != "allow" or direction != "inbound":
        return ""
    sources = [_ci(p, "sourceAddressPrefix")] + list(_ci(p, "sourceAddressPrefixes") or [])
    if not any(azure_graph.internet_source(s) for s in sources if s):
        return ""
    ports = [_ci(p, "destinationPortRange")] + list(_ci(p, "destinationPortRanges") or [])
    ports = [str(x) for x in ports if x not in (None, "")]
    return ",".join(ports) or "*"


def _port_severity(ports: str) -> float:
    for spec in ports.split(","):
        r = azure_graph._ports(spec)
        if r is None:
            continue
        if r == _ALL_PORTS or any(r[0] <= p <= r[1] for p in _REMOTE_ADMIN):
            return 8.5
    return 7.5


def _nsg_rule_open(v: ActivityEvent) -> Optional[Hit]:
    if v.operation != "microsoft.network/networksecuritygroups/securityrules/write" \
            or not _ok(v):
        return None
    body = v.request()
    if body is None:
        raise Undetermined("the write carries no request body")
    ports = _open_rule(_ci(body, "properties"))
    if not ports:
        return None
    return Hit(targets=(_upto(v.resource_id, "networksecuritygroups"),
                        _principal(v.caller_oid)),
               subject=f"inbound {ports} from the internet", severity=_port_severity(ports))


def _nsg_write_open(v: ActivityEvent) -> Optional[Hit]:
    """A whole-NSG write restates every rule, so an open rule here may be one that was
    already open: Medium, and said so."""
    if v.operation != "microsoft.network/networksecuritygroups/write" or not _ok(v):
        return None
    body = v.request()
    if body is None:
        raise Undetermined("the write carries no request body")
    opened = []
    for rule in (_ci(_ci(body, "properties"), "securityRules") or []):
        try:
            ports = _open_rule(_ci(rule, "properties"))
        except Undetermined:
            continue
        if ports:
            opened.append(ports)
    if not opened:
        return None
    return Hit(targets=(v.resource_id, _principal(v.caller_oid)),
               subject=f"inbound {';'.join(opened)} from the internet (may restate a rule)")


_RUN_COMMAND = frozenset({
    "microsoft.compute/virtualmachines/runcommand/action",
    "microsoft.compute/virtualmachines/runcommands/write",
    "microsoft.compute/virtualmachinescalesets/virtualmachines/runcommand/action",
    "microsoft.compute/virtualmachinescalesets/virtualmachines/runcommands/write"})


def _vm_of(rid: str) -> str:
    """The VM (or scale-set instance, else scale set) a child operation acts on."""
    if "/virtualmachinescalesets/" in rid:
        m = re.match(r"^(.*?/virtualmachinescalesets/[^/]+(?:/virtualmachines/[^/]+)?)", rid)
        return m.group(1) if m else ""
    return _upto(rid, "virtualmachines")


def _run_command(v: ActivityEvent) -> Optional[Hit]:
    if v.operation in _RUN_COMMAND and _ok(v):
        return Hit(targets=(_vm_of(v.resource_id), _principal(v.caller_oid)),
                   subject="run command on a virtual machine")
    return None


_EXTENSION_WRITES = frozenset({"microsoft.compute/virtualmachines/extensions/write",
                               "microsoft.compute/virtualmachinescalesets/extensions/write"})
#: Extension types (``properties.type``) that run code the caller supplies, and those that
#: reset a VM's credentials. Matched on the type the body states, else on the extension's
#: name; a name that matches neither, with no body, is Undetermined.
SCRIPT_EXTENSIONS = frozenset({"customscript", "customscriptextension", "customscriptforlinux",
                               "runcommandlinux", "runcommandwindows",
                               "runcommandhandlerlinux", "runcommandhandlerwindows"})
ACCESS_EXTENSIONS = frozenset({"vmaccessforlinux", "vmaccessagent"})


def _extension_type(v: ActivityEvent) -> str:
    body = v.request()
    stated = _low(_ci(_ci(body, "properties"), "type")) if body else ""
    if stated:
        return stated
    name = v.resource_id.rsplit("/extensions/", 1)[-1] if "/extensions/" in v.resource_id else ""
    if name in SCRIPT_EXTENSIONS or name in ACCESS_EXTENSIONS:
        return name
    raise Undetermined("the extension's type is not stated")


def _script_extension(v: ActivityEvent) -> Optional[Hit]:
    if v.operation in _EXTENSION_WRITES and _ok(v) and _extension_type(v) in SCRIPT_EXTENSIONS:
        return Hit(targets=(_vm_of(v.resource_id), _principal(v.caller_oid)),
                   subject="script extension installed")
    return None


def _access_extension(v: ActivityEvent) -> Optional[Hit]:
    if v.operation in _EXTENSION_WRITES and _ok(v):
        try:
            kind = _extension_type(v)
        except Undetermined:
            return None                   # counted once, by the script-extension rule
        if kind in ACCESS_EXTENSIONS:
            return Hit(targets=(_vm_of(v.resource_id), _principal(v.caller_oid)),
                       subject="VM access (credential reset) extension installed")
    return None


_DIAG_DELETES = {"microsoft.insights/diagnosticsettings/delete":
                 "/providers/microsoft.insights/diagnosticsettings",
                 "microsoft.insights/logprofiles/delete": "",
                 "microsoft.aadiam/diagnosticsettings/delete": ""}


def _diag_delete(v: ActivityEvent) -> Optional[Hit]:
    if v.operation in _DIAG_DELETES and _ok(v):
        marker = _DIAG_DELETES[v.operation]
        attached = _before(v.resource_id, marker) if marker else ""
        return Hit(targets=(attached, _principal(v.caller_oid)),
                   subject="diagnostic setting deleted")
    return None


def _defender_downgrade(v: ActivityEvent) -> Optional[Hit]:
    if v.operation != "microsoft.security/pricings/write" or not _ok(v):
        return None
    body = v.request()
    if body is None:
        raise Undetermined("the write carries no request body")
    tier = _low(_ci(_ci(body, "properties"), "pricingTier"))
    if not tier:
        raise Undetermined("the body states no pricing tier")
    if tier != "free":
        return None
    plan = v.resource_id.rsplit("/pricings/", 1)[-1] if "/pricings/" in v.resource_id else ""
    return Hit(targets=(_principal(v.caller_oid),),
               subject=f"Defender plan {plan or '?'} set to Free")


def _lock_delete(v: ActivityEvent) -> Optional[Hit]:
    if v.operation == "microsoft.authorization/locks/delete" and _ok(v):
        return Hit(targets=(_before(v.resource_id, "/providers/microsoft.authorization/locks"),
                            _principal(v.caller_oid)),
                   subject="resource lock deleted")
    return None


def _mi_federated_credential(v: ActivityEvent) -> Optional[Hit]:
    if v.operation == ("microsoft.managedidentity/userassignedidentities/"
                       "federatedidentitycredentials/write") and _ok(v):
        return Hit(targets=(_upto(v.resource_id, "userassignedidentities"),
                            _principal(v.caller_oid)),
                   subject="federated credential added to a managed identity")
    return None


_DESTRUCTION = frozenset({
    "microsoft.storage/storageaccounts/delete", "microsoft.keyvault/vaults/delete",
    "microsoft.sql/servers/delete", "microsoft.sql/servers/databases/delete",
    "microsoft.documentdb/databaseaccounts/delete",
    "microsoft.dbforpostgresql/flexibleservers/delete",
    "microsoft.dbformysql/flexibleservers/delete"})


def _destruction(v: ActivityEvent) -> Optional[Hit]:
    if v.operation in _DESTRUCTION and _ok(v):
        return Hit(targets=(v.resource_id, _principal(v.caller_oid)),
                   subject=v.operation.rsplit("/", 1)[0])
    return None


_REST = "activity.rest"
_RL = "activity.resourcelog"
_KV = "keyvault.auditevent"
#: Paths every activity rule reads through ``activity_view``.
_ACTIVITY_COMMON = (f"{_REST}:operationName.value", f"{_REST}:status.value",
                    f"{_REST}:resourceId", f"{_REST}:claims", f"{_REST}:tenantId",
                    f"{_REST}:eventDataId", f"{_RL}:operationName",
                    f"{_RL}:resultType", f"{_RL}:resourceId", f"{_RL}:identity.claims")

ACTIVITY_RULES: Tuple[Rule, ...] = (
    Rule("az-role-owner", "Owner or User Access Administrator assigned", 9.0,
         _ACTIVITY_COMMON + (f"{_REST}:properties.requestbody", f"{_REST}:properties.responseBody",
                             "arm.roleAssignment:properties.roleDefinitionId",
                             "arm.roleAssignment:properties.principalId"),
         _role_assignment),
    Rule("az-elevate-access", "Global Administrator elevated to User Access Administrator "
         "at root scope", 9.5, _ACTIVITY_COMMON, _elevate_access),
    Rule("az-kv-access-policy", "Key Vault access policy granted", 7.0,
         _ACTIVITY_COMMON + (f"{_REST}:properties.requestbody",
                             "arm.vaultAccessPolicy:properties.accessPolicies[].objectId"),
         _kv_access_policy),
    Rule("az-storage-listkeys", "Storage account keys listed", 5.5, _ACTIVITY_COMMON,
         _list_keys),
    Rule("az-nsg-open", "NSG rule opened to the internet", 7.5,
         _ACTIVITY_COMMON + (f"{_REST}:properties.requestbody",
                             "arm.securityRule:properties.access",
                             "arm.securityRule:properties.direction",
                             "arm.securityRule:properties.sourceAddressPrefix",
                             "arm.securityRule:properties.sourceAddressPrefixes",
                             "arm.securityRule:properties.destinationPortRange",
                             "arm.securityRule:properties.destinationPortRanges"),
         _nsg_rule_open),
    Rule("az-nsg-write-open", "NSG written with an internet-open inbound rule", 6.0,
         _ACTIVITY_COMMON + (f"{_REST}:properties.requestbody",
                             "arm.networkSecurityGroup:properties.securityRules"),
         _nsg_write_open),
    Rule("az-vm-run-command", "Run command executed on a virtual machine", 7.5,
         _ACTIVITY_COMMON, _run_command),
    Rule("az-vm-script-extension", "Script extension installed on a virtual machine", 7.5,
         _ACTIVITY_COMMON + (f"{_REST}:properties.requestbody",
                             "arm.vmExtension:properties.type"),
         _script_extension),
    Rule("az-vm-access-extension", "VM access extension installed (credential reset)", 7.5,
         _ACTIVITY_COMMON + (f"{_REST}:properties.requestbody",
                             "arm.vmExtension:properties.type"),
         _access_extension),
    Rule("az-diag-delete", "Diagnostic setting deleted", 8.0, _ACTIVITY_COMMON, _diag_delete),
    Rule("az-defender-downgrade", "Defender for Cloud plan set to Free", 8.0,
         _ACTIVITY_COMMON + (f"{_REST}:properties.requestbody",
                             "arm.pricing:properties.pricingTier"),
         _defender_downgrade),
    Rule("az-lock-delete", "Resource lock deleted", 6.0, _ACTIVITY_COMMON, _lock_delete),
    Rule("az-mi-federated-credential", "Federated credential added to a managed identity",
         7.5, _ACTIVITY_COMMON, _mi_federated_credential),
    Rule("az-resource-destruction", "Datastore or vault deleted", 7.5, _ACTIVITY_COMMON,
         _destruction),
)


def _secret_read(v: ActivityEvent) -> Optional[str]:
    if v.category == "auditevent" and v.operation in ("secretget", "secretbackup") and _ok(v):
        return v.secret or None
    return None


def _denied(v: ActivityEvent) -> Optional[str]:
    return f"{v.operation} {v.resource_id}" if v.forbidden else None


ACTIVITY_BURSTS: Tuple[Burst, ...] = (
    Burst("az-kv-secret-burst", "Key Vault secret-harvesting burst", 8.0, 5,
          (f"{_KV}:operationName", f"{_KV}:category", f"{_KV}:resultType",
           f"{_KV}:identity.claim", f"{_KV}:properties.id"),
          group=lambda v: v.caller_oid or v.caller or v.caller_ip or None,
          member=_secret_read,
          targets=lambda v: (_principal(v.caller_oid), _upto(v.resource_id, "vaults"))),
    Burst("az-denied-burst", "Authorization-failure enumeration burst", 6.0, 5,
          (f"{_REST}:subStatus.value", f"{_RL}:resultSignature",
           f"{_REST}:properties.statusCode"),
          group=lambda v: v.caller_oid or v.caller or None, member=_denied,
          targets=lambda v: (_principal(v.caller_oid),)),
)


# ── the Entra view ────────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class EntraEvent:
    key: str
    time: Optional[int]
    time_text: str
    kind: str                         # signin | audit
    tenant: str                       # lowercased, "" when the record does not state it
    # sign-in
    user_id: str = ""
    user: str = ""
    ip: str = ""
    error_code: Optional[int] = None
    requirement: str = ""             # authenticationRequirement, lowercased
    risk_during: str = ""
    risk_state: str = ""
    interactive: Optional[bool] = None
    # audit
    activity: str = ""                # activityDisplayName, normalised
    result: str = ""
    actor_id: str = ""
    actor: str = ""
    targets: Tuple[Tuple[str, str], ...] = ()                 # (id, type)
    modified: Tuple[Tuple[str, str, str], ...] = ()           # (name, old, new)


def _norm_activity(x) -> str:
    """Lowercased, dashes unified (the export writes an en dash where the reference page
    writes a hyphen), whitespace collapsed."""
    s = str(x or "").replace("–", "-").replace("—", "-").lower()
    return " ".join(s.split())


def _int(x) -> Optional[int]:
    try:
        return int(str(x).strip())
    except (TypeError, ValueError):
        return None


def entra_view(rec) -> Optional[EntraEvent]:
    """One Entra record: a Graph ``signIn`` / ``directoryAudit`` object, or the
    resource-log record that carries one as ``properties``. None for anything else."""
    if not isinstance(rec, Mapping):
        raise ValueError("not a record")
    cat = _low(rec.get("category")) if isinstance(rec.get("category"), str) else ""
    tenant = ""
    outer_code = None
    outer_time = None
    if cat in ENTRA_SIGNIN_CATEGORIES | {ENTRA_AUDIT_CATEGORY} \
            and isinstance(rec.get("properties"), Mapping):
        inner = rec["properties"]
        kind = "audit" if cat == ENTRA_AUDIT_CATEGORY else "signin"
        tenant = _low(rec.get("tenantId"))
        outer_code = _int(rec.get("resultType"))
        outer_time = rec.get("time")
    elif "activityDisplayName" in rec:
        inner, kind = rec, "audit"
    elif "createdDateTime" in rec and ("userId" in rec or "status" in rec):
        inner, kind = rec, "signin"
        tenant = _low(rec.get("resourceTenantId"))
    else:
        return None
    rid = str(inner.get("id") or "")
    if kind == "signin":
        status = inner.get("status") if isinstance(inner.get("status"), Mapping) else {}
        code = _int(status.get("errorCode"))
        time_text = inner.get("createdDateTime") or outer_time
        inter = inner.get("isInteractive")
        if inter is None and cat:
            inter = cat == "signinlogs"
        return EntraEvent(
            key="signin:" + CA.stable_key(rid, inner.get("userId"), time_text),
            time=CA.epoch(time_text), time_text=str(time_text or ""), kind=kind, tenant=tenant,
            user_id=_low(inner.get("userId")), user=_low(inner.get("userPrincipalName")),
            ip=str(inner.get("ipAddress") or ""),
            error_code=code if code is not None else outer_code,
            requirement=_low(inner.get("authenticationRequirement")),
            risk_during=_low(inner.get("riskLevelDuringSignIn")),
            risk_state=_low(inner.get("riskState")),
            interactive=inter if isinstance(inter, bool) else None)
    by = inner.get("initiatedBy") if isinstance(inner.get("initiatedBy"), Mapping) else {}
    user = by.get("user") if isinstance(by.get("user"), Mapping) else {}
    app = by.get("app") if isinstance(by.get("app"), Mapping) else {}
    targets, modified = [], []
    for t in inner.get("targetResources") or []:
        if not isinstance(t, Mapping):
            continue
        targets.append((_low(t.get("id")), _low(t.get("type"))))
        for mp in t.get("modifiedProperties") or []:
            if isinstance(mp, Mapping):
                modified.append((_low(mp.get("displayName")), str(mp.get("oldValue") or ""),
                                 str(mp.get("newValue") or "")))
    time_text = inner.get("activityDateTime") or outer_time
    return EntraEvent(
        key="audit:" + CA.stable_key(rid, inner.get("activityDisplayName"), time_text),
        time=CA.epoch(time_text), time_text=str(time_text or ""), kind=kind, tenant=tenant,
        activity=_norm_activity(inner.get("activityDisplayName")),
        result=_low(inner.get("result")),
        actor_id=_low(user.get("id") or app.get("servicePrincipalId")),
        actor=str(user.get("userPrincipalName") or app.get("appId") or ""),
        targets=tuple(targets), modified=tuple(modified))


def flatten_entra(item) -> List[Any]:
    if isinstance(item, Mapping) and isinstance(item.get("records"), list) \
            and "category" not in item:
        return list(item["records"])
    if isinstance(item, Mapping) and isinstance(item.get("value"), list) \
            and "createdDateTime" not in item and "activityDisplayName" not in item:
        return list(item["value"])                    # a Graph list page
    return [item]


# ── Entra rules ───────────────────────────────────────────────────────────────────────
#: Microsoft Graph permissions that let their holder make itself Global Administrator
#: (``azure_directory.ESCALATING``, the set the AZ-PATH-03 graph uses).
ESCALATING = frozenset(p.lower() for p in Dir.ESCALATING)
#: High-privilege permissions short of that: tenant-wide directory writes, every
#: mailbox, every file, Conditional Access. A consent or grant of one is a detection; a
#: grant of an everyday permission (User.Read, openid) is not.
HIGH_PRIVILEGE = frozenset(p.lower() for p in (
    "Directory.ReadWrite.All", "Directory.AccessAsUser.All", "User.ReadWrite.All",
    "Group.ReadWrite.All", "Domain.ReadWrite.All", "Policy.ReadWrite.ConditionalAccess",
    "Mail.Read", "Mail.ReadWrite", "Mail.Send", "MailboxSettings.ReadWrite",
    "Files.Read.All", "Files.ReadWrite.All", "Sites.Read.All", "Sites.ReadWrite.All",
    "Sites.FullControl.All", "full_access_as_app"))
_PERM_TOKEN = re.compile(r"[A-Za-z_][A-Za-z0-9_.]*")
#: Directory-role grants: a direct or eligible assignment made, never a PIM activation of
#: an assignment already held (that is the everyday use of an approved role).
ROLE_GRANTS = frozenset({"add member to role", "add eligible member to role",
                         "add scoped member to role",
                         "add member to role in pim completed (permanent)",
                         "add member to role in pim completed (timebound)"})
_PRIVILEGED_ROLES = {Dir.GLOBAL_ADMIN: "Global Administrator",
                     Dir.PRIVILEGED_ROLE_ADMIN: "Privileged Role Administrator"}
_PRIVILEGED_NAMES = {n.lower(): n for n in _PRIVILEGED_ROLES.values()}


def _mod(v: EntraEvent, name: str) -> Optional[Tuple[str, str]]:
    return next(((o, n) for nm, o, n in v.modified if nm == name), None)


def _target_ids(v: EntraEvent, *types: str) -> Tuple[str, ...]:
    return tuple(_principal(i) for i, t in v.targets if i and (not types or t in types))


def _actor(v: EntraEvent) -> str:
    return _principal(v.actor_id)


def _permissions(text: str) -> Tuple[Tuple[str, ...], Tuple[str, ...]]:
    """(escalating, high-privilege) permission names in a modified-property value."""
    toks = {t.lower().rstrip(".") for t in _PERM_TOKEN.findall(text or "")}
    return tuple(sorted(toks & ESCALATING)), tuple(sorted(toks & HIGH_PRIVILEGE))


def _audit_ok(v: EntraEvent) -> bool:
    return v.kind == "audit" and v.result == "success"


def _app_fic(v: EntraEvent) -> Optional[Hit]:
    if not (_audit_ok(v) and v.activity == "update application"):
        return None
    change = _mod(v, "federatedidentitycredentials")
    if change is None:
        return None
    old, new = change
    if new.strip() in ("", "[]") or new == old:
        return None
    return Hit(targets=(*_target_ids(v, "application"), _actor(v)),
               subject="federated credential added or changed on an application")


_KEY_ID = re.compile(r"KeyIdentifier=([0-9a-fA-F-]{36})")


def _sp_credential(v: EntraEvent) -> Optional[Hit]:
    if not _audit_ok(v):
        return None
    if v.activity == "add service principal credentials":
        return Hit(targets=(*_target_ids(v, "serviceprincipal"), _actor(v)),
                   subject="credential added to a service principal")
    if v.activity == "update application - certificates and secrets management":
        change = _mod(v, "keydescription")
        if change is None:
            raise Undetermined("the event names no KeyDescription change")
        added = set(_KEY_ID.findall(change[1])) - set(_KEY_ID.findall(change[0]))
        if not added:
            return None                               # a credential removed, not added
        return Hit(targets=(*_target_ids(v, "application"), _actor(v)),
                   subject="credential added to an application")
    return None


def _privilege_hit(esc, high, what: str, targets) -> Optional[Hit]:
    if esc:
        return Hit(targets=targets, subject=f"{what}: {', '.join(esc)}", severity=9.0)
    if high:
        return Hit(targets=targets, subject=f"{what}: {', '.join(high)}")
    return None


def _consent(v: EntraEvent) -> Optional[Hit]:
    if not (_audit_ok(v) and v.activity == "consent to application"):
        return None
    change = _mod(v, "consentaction.permissions")
    if change is None:
        raise Undetermined("the consent names no permissions")
    esc, high = _permissions(change[1])
    return _privilege_hit(esc, high, "consented",
                          (*_target_ids(v, "serviceprincipal"), _actor(v)))


def _app_role(v: EntraEvent) -> Optional[Hit]:
    if not (_audit_ok(v) and v.activity == "add app role assignment to service principal"):
        return None
    change = _mod(v, "approle.value")
    if change is None:
        raise Undetermined("the assignment names no app role value")
    esc, high = _permissions(change[1])
    grantee = _mod(v, "serviceprincipal.objectid")
    first = (_principal(grantee[1].strip().strip('"')),) if grantee else ()
    return _privilege_hit(esc, high, "granted", (*first, *_target_ids(v), _actor(v)))


def _privileged_role(v: EntraEvent) -> Optional[Hit]:
    if not (_audit_ok(v) and v.activity in ROLE_GRANTS):
        return None
    tmpl, name = _mod(v, "role.templateid"), _mod(v, "role.displayname")
    if tmpl is None and name is None:
        raise Undetermined("the grant names no role")
    tid = _low((tmpl or ("", ""))[1].strip().strip('"'))
    nm = _low((name or ("", ""))[1].strip().strip('"'))
    role = _PRIVILEGED_ROLES.get(tid) or _PRIVILEGED_NAMES.get(nm)
    if not role:
        return None
    return Hit(targets=(*_target_ids(v, "user", "serviceprincipal"), _actor(v)),
               subject=role)


def _signed_in(v: EntraEvent) -> bool:
    return v.kind == "signin" and v.error_code == 0


def _risky(v: EntraEvent) -> Optional[Hit]:
    if not _signed_in(v):
        return None
    if v.risk_state == "confirmedcompromised":
        sev, why = 9.0, "risk state confirmedCompromised"
    elif v.risk_during == "high":
        sev, why = 8.0, "risk level high during sign-in"
    elif v.risk_during == "medium" or v.risk_state == "atrisk":
        sev, why = 6.0, (f"risk level {v.risk_during} during sign-in"
                         if v.risk_during == "medium" else "risk state atRisk")
    else:
        return None                       # none / low / hidden (no Entra ID P2): no claim
    return Hit(targets=(_principal(v.user_id),), subject=why, severity=sev)


def _admin_without_mfa(admins: Optional[FrozenSet[str]]):
    def match(v: EntraEvent) -> Optional[Hit]:
        if not _signed_in(v) or v.interactive is False:
            return None
        if admins is None:
            raise Undetermined("no administrator-without-MFA set for this scope "
                               "(AZ-ENT-09 has not been evaluated)")
        if v.user_id not in admins or v.requirement == "multifactorauthentication":
            return None
        how = (" with single-factor authentication" if v.requirement == "singlefactorauthentication"
               else "")
        return Hit(targets=(_principal(v.user_id),),
                   subject=f"administrator with no MFA method registered signed in{how}")
    return match


def _spray_member(v: EntraEvent) -> Optional[str]:
    # 50126: invalid username or password (the error a password spray produces)
    return (v.user or v.user_id or None) if v.kind == "signin" and v.error_code == 50126 else None


_GRAPH_SIGNIN = "graph.signIn"
_GRAPH_AUDIT = "graph.directoryAudit"
_ENTRA_RL = "entra.resourcelog"
_SIGNIN_COMMON = (f"{_GRAPH_SIGNIN}:id", f"{_GRAPH_SIGNIN}:createdDateTime",
                  f"{_GRAPH_SIGNIN}:userId", f"{_GRAPH_SIGNIN}:status.errorCode",
                  f"{_GRAPH_SIGNIN}:isInteractive", f"{_GRAPH_SIGNIN}:resourceTenantId",
                  f"{_ENTRA_RL}:category", f"{_ENTRA_RL}:tenantId", f"{_ENTRA_RL}:resultType",
                  f"{_ENTRA_RL}:properties")
_AUDIT_COMMON = (f"{_GRAPH_AUDIT}:id", f"{_GRAPH_AUDIT}:activityDisplayName",
                 f"{_GRAPH_AUDIT}:activityDateTime", f"{_GRAPH_AUDIT}:result",
                 f"{_GRAPH_AUDIT}:initiatedBy.user.id", f"{_GRAPH_AUDIT}:initiatedBy.app.servicePrincipalId",
                 f"{_GRAPH_AUDIT}:targetResources[].id", f"{_GRAPH_AUDIT}:targetResources[].type",
                 f"{_GRAPH_AUDIT}:targetResources[].modifiedProperties[].displayName",
                 f"{_GRAPH_AUDIT}:targetResources[].modifiedProperties[].oldValue",
                 f"{_GRAPH_AUDIT}:targetResources[].modifiedProperties[].newValue",
                 f"{_ENTRA_RL}:category", f"{_ENTRA_RL}:tenantId", f"{_ENTRA_RL}:properties")


def entra_rules(admins_without_mfa: Optional[FrozenSet[str]]) -> Tuple[Rule, ...]:
    """The Entra rules, given the scope's administrators with no MFA method registered
    (AZ-ENT-09's FAIL rows, by user object id), or None when that is not established."""
    return (
        Rule("entra-app-federated-credential", "Federated credential added to an application",
             7.5, _AUDIT_COMMON, _app_fic),
        Rule("entra-sp-credential", "Credential added to a service principal or application",
             7.0, _AUDIT_COMMON, _sp_credential),
        Rule("entra-consent-high-privilege", "Consent to an application with high-privilege "
             "Microsoft Graph permissions", 7.5, _AUDIT_COMMON, _consent),
        Rule("entra-app-role-high-privilege", "High-privilege Microsoft Graph application "
             "permission granted", 7.5, _AUDIT_COMMON, _app_role),
        Rule("entra-privileged-role", "Privileged directory role assigned", 9.0,
             _AUDIT_COMMON, _privileged_role),
        Rule("entra-admin-no-mfa-signin", "Sign-in by an administrator with no MFA method "
             "registered", 8.0,
             _SIGNIN_COMMON + ("graph.signIn.beta:authenticationRequirement",),
             _admin_without_mfa(admins_without_mfa)),
        Rule("entra-risky-signin", "Risky sign-in succeeded", 6.0,
             _SIGNIN_COMMON + (f"{_GRAPH_SIGNIN}:riskLevelDuringSignIn",
                               f"{_GRAPH_SIGNIN}:riskState"),
             _risky),
    )


ENTRA_BURSTS: Tuple[Burst, ...] = (
    Burst("entra-password-spray", "Password spray (one address, many accounts)", 6.5, 10,
          _SIGNIN_COMMON + (f"{_GRAPH_SIGNIN}:ipAddress", f"{_GRAPH_SIGNIN}:userPrincipalName"),
          group=lambda v: v.ip or None, member=_spray_member, targets=lambda v: ()),
)


# ── scope placement ───────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class AzureScope:
    """What the hub knows of the scope a batch was posted to.

    ``subscriptions``: the subscriptions it covers (lowercased), None when no scan has
    said. ``root``: the connection's root scope, the only one that takes tenant-level
    records (Entra, and Activity Log records with no subscription). ``tenant``: the
    connection's tenant id, lowercased, "" when not known."""
    subscriptions: Optional[FrozenSet[str]]
    root: bool
    tenant: str = ""
    #: A subscription scope: another subscription is FOREIGN. Under a tenant or
    #: management group, a subscription the last scan did not draw may be new, so it is
    #: UNVERIFIED (not folded either way).
    exact: bool = False


def place_activity(scope: AzureScope):
    def place(v: ActivityEvent) -> Tuple[str, str]:
        if not v.subscription:
            # a tenant-level record (no subscription in its resource id): the root scope's,
            # and only when the record's tenant, where it states one, is the connection's
            if not scope.root:
                return CA.FOREIGN, "tenant-level (post it to the connection's root scope)"
            if not v.tenant:
                return CA.IN_UNSTATED, "tenant-level, tenant not stated by the record"
            if scope.tenant and v.tenant != scope.tenant:
                return CA.UNVERIFIED, f"tenant {v.tenant}"
            return CA.IN, f"tenant {v.tenant}"
        if scope.subscriptions is None:
            return CA.UNVERIFIED, f"subscription {v.subscription}"
        if v.subscription in scope.subscriptions:
            return CA.IN, f"subscription {v.subscription}"
        return (CA.FOREIGN if scope.exact else CA.UNVERIFIED), f"subscription {v.subscription}"
    return place


def place_entra(scope: AzureScope):
    def place(v: EntraEvent) -> Tuple[str, str]:
        if not scope.root:
            return CA.FOREIGN, "tenant-level (post it to the connection's root scope)"
        if v.tenant and scope.tenant and v.tenant != scope.tenant:
            return CA.FOREIGN, f"tenant {v.tenant}"
        if v.tenant and not scope.tenant:
            return CA.UNVERIFIED, f"tenant {v.tenant}"
        return (CA.IN, f"tenant {v.tenant}") if v.tenant else             (CA.IN_UNSTATED, "tenant not stated by the record")
    return place


# ── detections ────────────────────────────────────────────────────────────────────────
def _activity_detection(v: ActivityEvent, *, key: str, rule_id: str, title: str,
                        severity: float, subject: str, targets: Sequence[str],
                        count: Optional[int], known) -> Detection:
    node = CA.pick(targets, known)
    return Detection(
        id=f"{SOURCE_ACTIVITY}:{key}", source=SOURCE_ACTIVITY,
        type=f"{SOURCE_ACTIVITY}:{rule_id}", title=title, severity=severity,
        band=CA.band_of(severity), node_kind=None, node_key=node, resource_arn=node,
        first_seen=v.time_text or None,
        evidence={"rule_id": rule_id, "operation": v.operation, "subject": subject,
                  "resource_id": v.resource_id, "subscription": v.subscription,
                  "caller_object_id": v.caller_oid, "caller": v.caller,
                  "source_ip": v.caller_ip, "event_count": count})


def _entra_detection(v: EntraEvent, *, key: str, rule_id: str, title: str,
                     severity: float, subject: str, targets: Sequence[str],
                     count: Optional[int], known) -> Detection:
    node = CA.pick(targets, known)
    return Detection(
        id=f"{SOURCE_ENTRA}:{key}", source=SOURCE_ENTRA, type=f"{SOURCE_ENTRA}:{rule_id}",
        title=title, severity=severity, band=CA.band_of(severity), node_kind=None,
        node_key=node, resource_arn=node, first_seen=v.time_text or None,
        evidence={"rule_id": rule_id, "activity": v.activity or None, "subject": subject,
                  "user_object_id": v.user_id or None, "user": v.user or None,
                  "actor_object_id": v.actor_id or None, "actor": v.actor or None,
                  "source_ip": v.ip or None, "event_count": count})


def run(source: str, events, *, scope: AzureScope, window: Tuple[int, int], known,
        admins_without_mfa: Optional[FrozenSet[str]] = None) -> CA.Batch:
    """Run the pack of ``source`` over one pushed batch. ``known(key)`` says whether the
    scope's graph holds a node (``azure_cdr.known``)."""
    if source == SOURCE_ACTIVITY:
        return CA.run(events, flatten=flatten_activity, view=activity_view,
                      place=place_activity(scope), rules=ACTIVITY_RULES,
                      bursts=ACTIVITY_BURSTS, window=window,
                      emit=lambda v, **kw: _activity_detection(v, known=known, **kw))
    if source == SOURCE_ENTRA:
        return CA.run(events, flatten=flatten_entra, view=entra_view,
                      place=place_entra(scope), rules=entra_rules(admins_without_mfa),
                      bursts=ENTRA_BURSTS, window=window,
                      emit=lambda v, **kw: _entra_detection(v, known=known, **kw))
    raise ValueError(f"not an Azure audit source: {source!r}")
