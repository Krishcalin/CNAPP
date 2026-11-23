"""gcp_cdr_rules.py — the Google Cloud Audit Logs detection rule pack (AccuKnox parity
P7.1), the counterpart of the CloudTrail pack (``aws_cdr_rules``).

A customer-side forwarder pushes the entries inbound: a Log Router sink publishes Admin
Activity audit logs (and Data Access logs where the customer enables them: only
``gcp-secret-access-burst`` and the denied-call burst read those) to Pub/Sub, and a small forwarder posts them to the hub
(``deploy/cloud-audit``). Nothing here calls Google and no SDK is imported. The source is
``gcp-audit``, a ``cnapp_signals.SOURCES`` entry of the ``gcp`` cloud.

WHAT IS READ, and the schema each field is resolved against in
``tests/test_cloud_audit_rules.py`` (the same vendored discovery documents the GCP checks
answer to, ``tests/_gcp_discovery.py``):

* the ``LogEntry`` (Logging v2): ``logName``, ``insertId``, ``timestamp``,
  ``resource.labels``, ``protoPayload``;
* its ``protoPayload``, a ``google.cloud.audit.AuditLog`` (the ``AuditLog`` schema of the
  Service Control v1 document): ``serviceName``, ``methodName``, ``resourceName``,
  ``authenticationInfo.principalEmail``, ``requestMetadata.callerIp``, ``status.code``,
  ``request``, ``serviceData``;
* ``serviceData`` of an IAM policy change, a ``google.iam.v1.logging.AuditData`` (IAM v1's
  ``AuditData``): ``policyDelta.bindingDeltas[].action|role|member``, and the
  ``auditConfigDeltas`` CIS GCP 2.5 filters on (declared in ``google/iam/v1/policy.proto``;
  IAM's discovery document omits it, so the test names it as a known divergence);
* a ``request`` body only where the rule needs it, read as the REST resource it carries:
  a firewall (Compute v1 ``Firewall``), an organization policy (Org Policy v2 ``Policy``,
  Resource Manager v1 ``OrgPolicy``), a log sink (Logging v2 ``LogSink``), a service
  account key request (``name``).

A Pub/Sub delivery is opened here (push: ``{"message": {"data": <base64>}}``; pull:
``{"receivedMessages": [...]}``), the same envelope Security Command Center findings use
(``gcp_cdr``); one that does not decode refuses the batch, so Pub/Sub retries it rather
than acknowledging a loss.

NEVER READ: ``requestMetadata.callerSuppliedUserAgent``, request attributes, a response
body, any value of a request beyond the fields a rule decides on. NEVER KEPT: the entry.

DECLINED: "``actAs`` / ``getAccessToken`` by an unusual principal". "Unusual" needs a
baseline of who normally impersonates whom; the hub keeps no raw history (it never stores
an entry), and the IAM graph draws impersonation only where it reaches an admin or a
classified store, so "absent from the graph" would mean "unknown to MonitorCloud", not
unusual. Those calls are also Data Access logs, off by default. Not built.

Pure: stdlib only, no I/O.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, FrozenSet, List, Mapping, Optional, Sequence, Tuple

from engine import cnapp_signals, gcp_graph
from engine import cnapp_cloud_audit as CA
from engine import gcp_checks_org as ORG
from engine.cnapp_cloud_audit import Burst, Hit, Rule, Undetermined

Detection = cnapp_signals.Detection

SOURCE = "gcp-audit"
AUDIT_LOG_TYPE = "type.googleapis.com/google.cloud.audit.AuditLog"
#: The keys of a Pub/Sub delivery around a LogEntry (Pub/Sub's, not Logging's): a push
#: body, a ``ReceivedMessage`` of a pull, a bare ``PubsubMessage``, and the list
#: wrappers of a pull response and of ``entries.list``.
ENVELOPE_KEYS = ("message", "data", "subscription", "ackId", "receivedMessages", "entries")


def _low(x) -> str:
    return str(x or "").strip().lower()


def _decode(data) -> Mapping:
    if not isinstance(data, str) or not data:
        raise CA.MalformedEnvelope("a Pub/Sub message without base64 data")
    try:
        inner = json.loads(base64.b64decode(data, validate=True).decode("utf-8"))
    except (binascii.Error, ValueError) as e:
        raise CA.MalformedEnvelope(f"a Pub/Sub message whose data is not base64 JSON: {e}")
    if not isinstance(inner, Mapping):
        raise CA.MalformedEnvelope("a Pub/Sub message whose data is not a log entry")
    return inner


def flatten(item) -> List[Any]:
    """The log entries a delivery carries."""
    if not isinstance(item, Mapping) or "protoPayload" in item:
        return [item]
    if isinstance(item.get("entries"), list):
        return [e for x in item["entries"] for e in flatten(x)]
    if isinstance(item.get("receivedMessages"), list):
        return [e for x in item["receivedMessages"] for e in flatten(x)]
    msg = item.get("message")
    if isinstance(msg, Mapping):
        return [_decode(msg.get("data"))]
    if "data" in item and ("messageId" in item or "attributes" in item):
        return [_decode(item.get("data"))]
    return [item]


# ── the entry view ────────────────────────────────────────────────────────────────────
_HOME = re.compile(r"^(projects|organizations|folders|billingAccounts)/([^/]+)/logs/")


@dataclass(frozen=True)
class AuditEntry:
    key: str
    time: Optional[int]
    time_text: str
    home_kind: str            # projects | organizations | folders | billingAccounts | ""
    home_id: str
    project_id: str
    service: str
    method: str
    resource_name: str
    principal: str            # lowercased
    caller_ip: str
    status_code: int
    request: Mapping
    deltas: Tuple[Tuple[str, str, str], ...]          # (action, role, member)
    audit_deltas: Tuple[Tuple[str, str], ...]         # (action, service)

    @property
    def ok(self) -> bool:
        return self.status_code == 0


def view(rec) -> Optional[AuditEntry]:
    """One Cloud Audit Logs entry; None for a log entry that is not an AuditLog."""
    if not isinstance(rec, Mapping):
        raise ValueError("not a log entry")
    pp = rec.get("protoPayload")
    if not isinstance(pp, Mapping):
        if "logName" in rec or "insertId" in rec:
            return None                              # a jsonPayload / textPayload entry
        raise ValueError("not a log entry")
    if pp.get("@type") not in (None, AUDIT_LOG_TYPE):
        return None
    log_name = str(rec.get("logName") or "")
    m = _HOME.match(log_name)
    labels = (rec.get("resource") or {}).get("labels") or {}
    auth = pp.get("authenticationInfo") or {}
    meta = pp.get("requestMetadata") or {}
    status = pp.get("status") or {}
    sd = pp.get("serviceData") if isinstance(pp.get("serviceData"), Mapping) else {}
    delta = sd.get("policyDelta") if isinstance(sd.get("policyDelta"), Mapping) else {}
    deltas = tuple((_low(d.get("action")), _low(d.get("role")), str(d.get("member") or ""))
                   for d in delta.get("bindingDeltas") or [] if isinstance(d, Mapping))
    audit = tuple((_low(d.get("action")), _low(d.get("service")))
                  for d in delta.get("auditConfigDeltas") or [] if isinstance(d, Mapping))
    method = str(pp.get("methodName") or "")
    if not method:
        raise ValueError("an audit entry without methodName")
    try:
        code = int(status.get("code") or 0)
    except (TypeError, ValueError):
        code = -1
    insert = str(rec.get("insertId") or "")
    key = hashlib.sha1(json.dumps([log_name, insert, rec.get("timestamp") if not insert
                                   else ""]).encode()).hexdigest()[:24]
    req = pp.get("request") if isinstance(pp.get("request"), Mapping) else {}
    return AuditEntry(
        key=key, time=CA.epoch(rec.get("timestamp")), time_text=str(rec.get("timestamp") or ""),
        home_kind=m.group(1) if m else "", home_id=_low(m.group(2)) if m else "",
        project_id=_low(labels.get("project_id")), service=_low(pp.get("serviceName")),
        method=method, resource_name=str(pp.get("resourceName") or ""),
        principal=_low(auth.get("principalEmail")), caller_ip=str(meta.get("callerIp") or ""),
        status_code=code, request=req, deltas=deltas, audit_deltas=audit)


# ── joins ─────────────────────────────────────────────────────────────────────────────
def _actor(v: AuditEntry) -> str:
    return gcp_graph.sa_node(v.principal) if v.principal.endswith(".gserviceaccount.com") else ""


def _member_node(member: str) -> str:
    kind, _, who = member.partition(":")
    return gcp_graph.sa_node(who) if kind == "serviceAccount" and who else ""


def cai_name(v: AuditEntry) -> str:
    """The Cloud Asset Inventory full name of the resource an entry is about, which is
    how the GCP graph keys its nodes (``//service/resource``). A bucket's audit resource
    name is ``projects/_/buckets/<b>[/objects/...]``; its CAI name is
    ``//storage.googleapis.com/<b>``."""
    rn = v.resource_name.strip("/")
    if not rn or not v.service:
        return ""
    if v.service == "storage.googleapis.com":
        m = re.match(r"^projects/_/buckets/([^/]+)", rn)
        return f"//storage.googleapis.com/{m.group(1)}" if m else ""
    return f"//{v.service}/{rn}"


# ── rules ─────────────────────────────────────────────────────────────────────────────
_PUBLIC = ("allusers", "allauthenticatedusers")
#: Roles that make their holder an administrator of what they are granted on: owner, and
#: the two that can grant themselves anything (organization and security administrator).
ADMIN_ROLES = frozenset({"roles/owner", "roles/resourcemanager.organizationadmin",
                         "roles/iam.securityadmin"})
EDITOR = "roles/editor"


def _adds(v: AuditEntry):
    return [(role, member) for action, role, member in v.deltas if action == "add"]


_SET_IAM = re.compile(r"(^|\.)(SetIamPolicy|SetIAMPolicy|setIamPermissions|setIamPolicy)$")


def _admin_grant(v: AuditEntry) -> Optional[Hit]:
    if not v.ok:
        return None
    if _SET_IAM.search(v.method) and not v.deltas and not v.audit_deltas:
        # a policy write whose entry carries no policy delta cannot be judged: counted
        # here, once, rather than read as "nothing was granted"
        raise Undetermined("the policy write carries no serviceData.policyDelta")
    grants = [(r, m) for r, m in _adds(v)
              if (r in ADMIN_ROLES or r == EDITOR) and _low(m) not in _PUBLIC]
    if not grants:
        return None
    admin = [g for g in grants if g[0] in ADMIN_ROLES]
    role, member = (admin or grants)[0]
    return Hit(targets=(_member_node(member), cai_name(v), _actor(v)),
               subject=f"{role} granted to {member.partition(':')[0] or 'a member'}",
               severity=9.0 if admin else 6.5)


def _public_grants(v: AuditEntry) -> List[str]:
    return [r for r, m in _adds(v) if _low(m) in _PUBLIC]


def _public_grant(v: AuditEntry) -> Optional[Hit]:
    if not v.ok or v.service == "storage.googleapis.com":
        return None
    roles = _public_grants(v)
    if not roles:
        return None
    return Hit(targets=(cai_name(v), _actor(v)),
               subject=f"{', '.join(sorted(set(roles)))} granted to allUsers or "
                       f"allAuthenticatedUsers")


def _bucket_public(v: AuditEntry) -> Optional[Hit]:
    if not v.ok or v.service != "storage.googleapis.com":
        return None
    roles = _public_grants(v)
    if not roles:
        return None
    return Hit(targets=(cai_name(v), _actor(v)),
               subject=f"{', '.join(sorted(set(roles)))} granted to allUsers or "
                       f"allAuthenticatedUsers")


def _sa_key(v: AuditEntry) -> Optional[Hit]:
    if v.method != "google.iam.admin.v1.CreateServiceAccountKey" or not v.ok:
        return None
    # request.name names the account by email (Google's own sample); resourceName by
    # its unique id, which joins only where the graph knows it
    name = str(v.request.get("name") or "")
    tail = name.rsplit("/serviceAccounts/", 1)[-1] if "/serviceAccounts/" in name else ""
    rn = v.resource_name.split("/keys/")[0]
    return Hit(targets=(gcp_graph.sa_node(tail) if "@" in tail else "",
                        f"//iam.googleapis.com/{rn}" if "/serviceAccounts/" in rn else "",
                        _actor(v)),
               subject="user-managed service account key created")


def _logging(method_suffix: str):
    def is_it(v: AuditEntry) -> bool:
        return v.service == "logging.googleapis.com" and v.method.endswith(
            "ConfigServiceV2." + method_suffix) and v.ok
    return is_it


def _sink_deleted(v: AuditEntry) -> Optional[Hit]:
    if _logging("DeleteSink")(v):
        return Hit(targets=(_actor(v),), subject="log sink deleted")
    return None


def _sink_updated(v: AuditEntry) -> Optional[Hit]:
    if not _logging("UpdateSink")(v):
        return None
    sink = v.request.get("sink") if isinstance(v.request.get("sink"), Mapping) else {}
    if sink.get("disabled") is True:
        return Hit(targets=(_actor(v),), subject="log sink disabled", severity=8.0)
    return Hit(targets=(_actor(v),), subject="log sink changed (destination or filter)")


def _exclusion(v: AuditEntry) -> Optional[Hit]:
    if _logging("CreateExclusion")(v) or _logging("UpdateExclusion")(v):
        return Hit(targets=(_actor(v),), subject="log exclusion created or changed")
    return None


def _audit_config_removed(v: AuditEntry) -> Optional[Hit]:
    if v.ok and any(a == "remove" for a, _s in v.audit_deltas):
        services = sorted({s or "allServices" for a, s in v.audit_deltas if a == "remove"})
        return Hit(targets=(_actor(v),),
                   subject=f"Data Access audit logging removed for {', '.join(services)}")
    return None


_FIREWALL = re.compile(r"^(v1|beta|alpha)\.compute\.firewalls\.(insert|patch|update)$")
_INTERNET = ("0.0.0.0/0", "::/0")
_ADMIN_PORTS = (22, 3389)


def _port_set(allowed) -> Tuple[str, float]:
    """(ports text, severity) of a firewall's ``allowed`` list."""
    sev, texts = 7.5, []
    for a in allowed:
        if not isinstance(a, Mapping):
            continue
        proto = _low(a.get("IPProtocol"))
        ports = [str(p) for p in a.get("ports") or []]
        if proto == "all" or not ports:
            texts.append(f"{proto or '?'}:all")
            sev = 8.5
            continue
        for p in ports:
            lo, _, hi = p.partition("-")
            if lo.isdigit() and any(int(lo) <= x <= int(hi or lo) for x in _ADMIN_PORTS):
                sev = 8.5
        texts.append(f"{proto}:{','.join(ports)}")
    return ";".join(texts), sev


def _firewall_open(v: AuditEntry) -> Optional[Hit]:
    if not (v.service == "compute.googleapis.com" and _FIREWALL.match(v.method) and v.ok):
        return None
    req = v.request
    if not req or "sourceRanges" not in req:
        if v.method.endswith(".insert") and (req.get("sourceTags")
                                             or req.get("sourceServiceAccounts")):
            return None                              # its sources are tagged instances
        raise Undetermined("the entry does not state the firewall's source ranges")
    if _low(req.get("direction") or "INGRESS") != "ingress" or req.get("disabled") is True:
        return None
    if not any(str(r).strip() in _INTERNET for r in req.get("sourceRanges") or []):
        return None
    if req.get("denied") and not req.get("allowed"):
        return None
    if "allowed" not in req:
        raise Undetermined("the patch does not state what the firewall allows")
    ports, sev = _port_set(req.get("allowed") or [])
    if not ports:
        return None
    return Hit(targets=(cai_name(v), _actor(v)),
               subject=f"ingress {ports} from the internet", severity=sev)


#: constraint name -> how a set policy is read (``gcp_checks_org.CONSTRAINTS``): the
#: guardrails the posture checks judge are the ones whose relaxation is High.
CONSTRAINT_KINDS = {c: kind for c, kind, _what in ORG.CONSTRAINTS.values()}
_BOOLEAN_KINDS = ("boolean", "boolean_off")


def _constraint(name: str) -> str:
    n = str(name or "")
    if "/policies/" in n:
        return n.rsplit("/policies/", 1)[1]
    return n.rsplit("constraints/", 1)[-1]


def _relaxed_v2(constraint: str, policy: Mapping) -> Optional[bool]:
    """Whether a v2 policy's rules relax ``constraint``; None when they do not say."""
    spec = policy.get("spec") if isinstance(policy.get("spec"), Mapping) else {}
    rules = [r for r in spec.get("rules") or [] if isinstance(r, Mapping)]
    if not rules:
        return None
    kind = CONSTRAINT_KINDS.get(constraint, "")
    for r in rules:
        if r.get("allowAll") is True:
            return True
        if "enforce" in r:
            off = r.get("enforce") is False
            if (kind == "boolean_off" and not off) or (kind != "boolean_off" and off):
                return True
    return False


def _relaxed_v1(constraint: str, policy: Mapping) -> Optional[bool]:
    bp = policy.get("booleanPolicy") if isinstance(policy.get("booleanPolicy"), Mapping) else None
    lp = policy.get("listPolicy") if isinstance(policy.get("listPolicy"), Mapping) else None
    if bp is not None:
        off = bp.get("enforced") is not True
        return off if CONSTRAINT_KINDS.get(constraint) != "boolean_off" else not off
    if lp is not None:
        return _low(lp.get("allValues")) == "allow"
    return None


def _org_policy(v: AuditEntry) -> Optional[Hit]:
    if not v.ok:
        return None
    m = v.method.rsplit(".", 1)[-1]
    req = v.request
    if v.service == "orgpolicy.googleapis.com" and m in ("CreatePolicy", "UpdatePolicy"):
        policy = req.get("policy") if isinstance(req.get("policy"), Mapping) else None
        if policy is None:
            raise Undetermined("the entry does not state the policy")
        c = _constraint(policy.get("name"))
        relaxed = _relaxed_v2(c, policy)
    elif v.service == "cloudresourcemanager.googleapis.com" and m == "SetOrgPolicy":
        policy = req.get("policy") if isinstance(req.get("policy"), Mapping) else None
        if policy is None:
            raise Undetermined("the entry does not state the policy")
        c = _constraint(policy.get("constraint"))
        relaxed = _relaxed_v1(c, policy)
    elif (v.service == "orgpolicy.googleapis.com" and m == "DeletePolicy") or \
            (v.service == "cloudresourcemanager.googleapis.com" and m == "ClearOrgPolicy"):
        c = _constraint(req.get("name") or req.get("constraint") or v.resource_name)
        if c not in CONSTRAINT_KINDS:
            return None
        return Hit(targets=(_actor(v),), severity=6.0,
                   subject=f"{c} policy removed (the inherited or default policy applies)")
    else:
        return None
    if relaxed is None:
        raise Undetermined("the policy states no rule this pack can read")
    if not relaxed:
        return None
    return Hit(targets=(_actor(v),), subject=f"{c} relaxed",
               severity=7.5 if c in CONSTRAINT_KINDS else 5.5)


_PERIMETER = {"DeleteServicePerimeter": 8.0, "DeleteAccessPolicy": 8.0,
              "UpdateServicePerimeter": 6.0, "ReplaceServicePerimeters": 6.0,
              "CommitServicePerimeters": 6.0}


def _perimeter(v: AuditEntry) -> Optional[Hit]:
    if v.service != "accesscontextmanager.googleapis.com" or not v.ok:
        return None
    m = v.method.rsplit(".", 1)[-1]
    if m not in _PERIMETER:
        return None
    return Hit(targets=(_actor(v),), subject=f"VPC Service Controls {m}",
               severity=_PERIMETER[m])


def _kms_destroy(v: AuditEntry) -> Optional[Hit]:
    if v.service == "cloudkms.googleapis.com" and v.method.endswith("DestroyCryptoKeyVersion") \
            and v.ok:
        key = v.resource_name.split("/cryptoKeyVersions/")[0]
        return Hit(targets=(f"//cloudkms.googleapis.com/{key}" if key else "", _actor(v)),
                   subject="key version scheduled for destruction")
    return None


_DESTROY = {"storage.buckets.delete": "bucket", "cloudsql.instances.delete": "Cloud SQL instance"}


def _destruction(v: AuditEntry) -> Optional[Hit]:
    what = _DESTROY.get(v.method)
    if what and v.ok:
        return Hit(targets=(cai_name(v), _actor(v)), subject=f"{what} deleted")
    return None


#: Roles that let their holder act as the service account they are granted on (mint its
#: tokens, attach it to a workload, federate into it, or mint it a key).
IMPERSONATION_ROLES = frozenset({
    "roles/iam.serviceaccounttokencreator", "roles/iam.serviceaccountuser",
    "roles/iam.workloadidentityuser", "roles/iam.serviceaccountopenidtokencreator",
    "roles/iam.serviceaccountkeyadmin", "roles/iam.serviceaccountadmin"})


def _impersonation_grant(v: AuditEntry) -> Optional[Hit]:
    """An impersonation role ADDed on a service account's own policy. The same role
    granted on a project is wider and is not this rule's: the entry is then about the
    project, and the scan's access graph is what draws who can act as whom there."""
    if not v.ok or "/serviceAccounts/" not in v.resource_name:
        return None
    grants = [(r, m) for r, m in _adds(v)
              if r in IMPERSONATION_ROLES and _low(m) not in _PUBLIC]
    if not grants:
        return None
    role, member = grants[0]
    tail = v.resource_name.rsplit("/serviceAccounts/", 1)[-1].split("/")[0]
    return Hit(targets=(gcp_graph.sa_node(tail) if "@" in tail else "", cai_name(v),
                        _member_node(member), _actor(v)),
               subject=f"{role} granted to {member.partition(':')[0] or 'a member'}")


_WIF = ("CreateWorkloadIdentityPoolProvider", "UpdateWorkloadIdentityPoolProvider",
        "UndeleteWorkloadIdentityPoolProvider")


def _wif_provider(v: AuditEntry) -> Optional[Hit]:
    m = v.method.rsplit(".", 1)[-1]
    if v.service != "iam.googleapis.com" or m not in _WIF or not v.ok:
        return None
    return Hit(targets=(cai_name(v), _actor(v)),
               subject=f"workload identity federation {m}")


#: Security Command Center calls that stop a finding from reaching anyone: the export a
#: SIEM (or this hub) reads deleted, or findings muted.
_SCC_TAMPER = {"DeleteNotificationConfig": 7.5, "DeleteBigQueryExport": 7.5,
               "CreateMuteConfig": 6.5, "UpdateMuteConfig": 6.5, "BulkMuteFindings": 6.5}


def _scc_tamper(v: AuditEntry) -> Optional[Hit]:
    if v.service != "securitycenter.googleapis.com" or not v.ok:
        return None
    m = v.method.rsplit(".", 1)[-1]
    if m not in _SCC_TAMPER:
        return None
    return Hit(targets=(_actor(v),), subject=f"Security Command Center {m}",
               severity=_SCC_TAMPER[m])


def _api_key(v: AuditEntry) -> Optional[Hit]:
    if v.service == "apikeys.googleapis.com" and v.method.endswith(".ApiKeys.CreateKey") \
            and v.ok:
        return Hit(targets=(_actor(v),), subject="API key created")
    return None


def _log_bucket_deleted(v: AuditEntry) -> Optional[Hit]:
    if _logging("DeleteBucket")(v):
        return Hit(targets=(_actor(v),), subject="log bucket deleted")
    return None



_ROLE_CHANGE = ("google.iam.admin.v1.CreateRole", "google.iam.admin.v1.UpdateRole",
                "google.iam.admin.v1.UndeleteRole")


def _custom_role(v: AuditEntry) -> Optional[Hit]:
    """A custom role created or changed. Which permissions it gained is in the request
    body, which this rule does not read: the scan's access graph judges the role."""
    if v.method in _ROLE_CHANGE and v.ok:
        return Hit(targets=(cai_name(v), _actor(v)),
                   subject=f"custom role {v.method.rsplit('.', 1)[-1]}")
    return None


def _sa_created(v: AuditEntry) -> Optional[Hit]:
    if v.method == "google.iam.admin.v1.CreateServiceAccount" and v.ok:
        return Hit(targets=(_actor(v),), subject="service account created")
    return None


def _sql_export(v: AuditEntry) -> Optional[Hit]:
    if v.method == "cloudsql.instances.export" and v.ok:
        return Hit(targets=(cai_name(v), _actor(v)), subject="Cloud SQL instance exported")
    return None


_METADATA = re.compile(r"^(v1|beta|alpha)\.compute\.projects\.setCommonInstanceMetadata$")


def _project_metadata(v: AuditEntry) -> Optional[Hit]:
    """Project-wide instance metadata holds the SSH keys and startup scripts every
    instance inherits. The entry does not say which key changed, and the subject says so."""
    if _METADATA.match(v.method) and v.ok:
        return Hit(targets=(_actor(v),),
                   subject="project-wide instance metadata changed (SSH keys and startup "
                           "scripts live there; the entry does not say which key)")
    return None



_LE = "logging.v2.LogEntry"
_AL = "servicecontrol.v1.AuditLog"
_AD = "iam.v1.AuditData"
_COMMON = (f"{_LE}:logName", f"{_LE}:insertId", f"{_LE}:timestamp", f"{_LE}:resource.labels",
           f"{_LE}:protoPayload", f"{_AL}:serviceName", f"{_AL}:methodName",
           f"{_AL}:resourceName", f"{_AL}:authenticationInfo.principalEmail",
           f"{_AL}:requestMetadata.callerIp", f"{_AL}:status.code")
_DELTAS = (f"{_AL}:serviceData", f"{_AD}:policyDelta.bindingDeltas[].action",
           f"{_AD}:policyDelta.bindingDeltas[].role", f"{_AD}:policyDelta.bindingDeltas[].member")

RULES: Tuple[Rule, ...] = (
    Rule("gcp-admin-role-grant", "Owner or editor-class role granted", 9.0, _COMMON + _DELTAS,
         _admin_grant),
    Rule("gcp-public-grant", "IAM role granted to allUsers or allAuthenticatedUsers", 7.5,
         _COMMON + _DELTAS, _public_grant),
    Rule("gcp-bucket-public", "Cloud Storage bucket made public", 8.0, _COMMON + _DELTAS,
         _bucket_public),
    Rule("gcp-sa-key-created", "Service account key created", 7.0,
         _COMMON + (f"{_AL}:request", "iam.v1.CreateServiceAccountKeyRequest:name"), _sa_key),
    Rule("gcp-sink-deleted", "Log sink deleted", 8.0, _COMMON, _sink_deleted),
    Rule("gcp-sink-updated", "Log sink changed", 5.0,
         _COMMON + (f"{_AL}:request", "logging.v2.LogSink:disabled"), _sink_updated),
    Rule("gcp-log-exclusion", "Log exclusion created or changed", 6.5, _COMMON, _exclusion),
    Rule("gcp-audit-config-removed", "Data Access audit logging removed", 7.5,
         _COMMON + (f"{_AL}:serviceData", f"{_AD}:policyDelta.auditConfigDeltas[].action",
                    f"{_AD}:policyDelta.auditConfigDeltas[].service"),
         _audit_config_removed),
    Rule("gcp-firewall-open", "VPC firewall rule opened to the internet", 7.5,
         _COMMON + (f"{_AL}:request", "compute.v1.Firewall:direction",
                    "compute.v1.Firewall:disabled", "compute.v1.Firewall:sourceRanges",
                    "compute.v1.Firewall:allowed[].IPProtocol",
                    "compute.v1.Firewall:allowed[].ports", "compute.v1.Firewall:denied",
                    "compute.v1.Firewall:sourceTags",
                    "compute.v1.Firewall:sourceServiceAccounts"),
         _firewall_open),
    Rule("gcp-org-policy-relaxed", "Organization policy constraint relaxed", 7.5,
         _COMMON + (f"{_AL}:request", "orgpolicy.v2.GoogleCloudOrgpolicyV2Policy:name",
                    "orgpolicy.v2.GoogleCloudOrgpolicyV2Policy:spec.rules[].enforce",
                    "orgpolicy.v2.GoogleCloudOrgpolicyV2Policy:spec.rules[].allowAll",
                    "cloudresourcemanager.v1.OrgPolicy:constraint",
                    "cloudresourcemanager.v1.OrgPolicy:booleanPolicy.enforced",
                    "cloudresourcemanager.v1.OrgPolicy:listPolicy.allValues"),
         _org_policy),
    Rule("gcp-perimeter-change", "VPC Service Controls perimeter changed or deleted", 6.0,
         _COMMON, _perimeter),
    Rule("gcp-kms-destroy", "Cloud KMS key version scheduled for destruction", 8.0, _COMMON,
         _kms_destroy),
    Rule("gcp-resource-destruction", "Bucket or Cloud SQL instance deleted", 7.5, _COMMON,
         _destruction),
    Rule("gcp-sa-impersonation-grant", "Impersonation role granted on a service account", 7.0,
         _COMMON + _DELTAS, _impersonation_grant),
    Rule("gcp-wif-provider-change", "Workload identity federation provider created or changed",
         7.0, _COMMON, _wif_provider),
    Rule("gcp-scc-tamper", "Security Command Center export deleted or findings muted", 6.5,
         _COMMON, _scc_tamper),
    Rule("gcp-api-key-created", "API key created", 6.0, _COMMON, _api_key),
    Rule("gcp-log-bucket-deleted", "Log bucket deleted", 8.0, _COMMON, _log_bucket_deleted),
    Rule("gcp-custom-role-change", "Custom IAM role created or changed", 5.0, _COMMON,
         _custom_role),
    Rule("gcp-sa-created", "Service account created", 4.0, _COMMON, _sa_created),
    Rule("gcp-sql-export", "Cloud SQL instance exported", 6.0, _COMMON, _sql_export),
    Rule("gcp-project-metadata-change", "Project-wide instance metadata changed", 5.5, _COMMON,
         _project_metadata),
)


def _denied(v: AuditEntry) -> Optional[str]:
    # google.rpc.Code 7: PERMISSION_DENIED
    return f"{v.method} {v.resource_name}" if v.status_code == 7 else None


def _secret_read(v: AuditEntry) -> Optional[str]:
    """The SECRET a successful AccessSecretVersion read (its versions are one secret).
    A Data Access entry: the rule sees nothing unless the customer exports those logs."""
    if not (v.service == "secretmanager.googleapis.com" and v.ok
            and v.method.endswith(".AccessSecretVersion")):
        return None
    name = v.resource_name.split("/versions/")[0]
    return name if "/secrets/" in name else None


BURSTS: Tuple[Burst, ...] = (
    Burst("gcp-secret-access-burst", "Secret Manager harvest: many secrets read by one principal",
          7.5, 5, _COMMON, group=lambda v: v.principal or None, member=_secret_read,
          targets=lambda v: (_actor(v),)),
    Burst("gcp-denied-burst", "Permission-denied enumeration burst", 6.0, 5, _COMMON,
          group=lambda v: v.principal or None, member=_denied,
          targets=lambda v: (_actor(v),)),
)


# ── scope placement ───────────────────────────────────────────────────────────────────
@dataclass(frozen=True)
class GcpScope:
    """The scope a batch was posted to: its kind (project | folder | org), its native id,
    and the projects (ids and numbers, lowercased) its last scan covered, None when no
    scan has said."""
    kind: str
    native: str
    projects: Optional[FrozenSet[str]]
    #: The folders above those projects (their numbers), from the same scan.
    folders: FrozenSet[str] = frozenset()


def place(scope: GcpScope):
    def where(v: AuditEntry) -> Tuple[str, str]:
        kind, home = v.home_kind, v.home_id
        if not kind:
            kind, home = ("projects", v.project_id) if v.project_id else ("", "")
        if kind == "projects":
            if scope.kind == "project" and home == scope.native:
                return CA.IN, f"project {home}"
            if scope.projects is None:
                return CA.UNVERIFIED, f"project {home}"
            if home in scope.projects:
                return CA.IN, f"project {home}"
            # under an organization or folder, a project the last scan did not see may be
            # new: not placed, rather than called another tenant's
            return (CA.FOREIGN if scope.kind == "project" else CA.UNVERIFIED,
                    f"project {home}")
        if kind == "folders":
            if (scope.kind == "folder" and home == scope.native) or home in scope.folders:
                return CA.IN, f"folder {home}"
            return (CA.UNVERIFIED if scope.kind == "org" else CA.FOREIGN), f"folder {home}"
        if kind == "organizations":
            if scope.kind == "org" and home == scope.native:
                return CA.IN, f"organization {home}"
            return CA.FOREIGN, f"organization {home}"
        return (CA.FOREIGN if kind else CA.UNVERIFIED), (f"{kind} {home}" if kind
                                                         else "no log name or project")
    return where


# ── detections ────────────────────────────────────────────────────────────────────────
def _detection(v: AuditEntry, *, key: str, rule_id: str, title: str, severity: float,
               subject: str, targets: Sequence[str], count: Optional[int], known) -> Detection:
    node = CA.pick(targets, known)
    return Detection(
        id=f"{SOURCE}:{key}", source=SOURCE, type=f"{SOURCE}:{rule_id}", title=title,
        severity=severity, band=CA.band_of(severity), node_kind=None, node_key=node,
        resource_arn=node, first_seen=v.time_text or None,
        evidence={"rule_id": rule_id, "method": v.method, "service": v.service,
                  "subject": subject, "resource_name": v.resource_name,
                  "principal": v.principal or None, "source_ip": v.caller_ip or None,
                  "home": f"{v.home_kind}/{v.home_id}" if v.home_kind else None,
                  "event_count": count})


def run(events, *, scope: GcpScope, window: Tuple[int, int], known) -> CA.Batch:
    """Run the pack over one pushed batch. ``known(key)`` says whether the scope's graph
    holds a node."""
    return CA.run(events, flatten=flatten, view=view, place=place(scope), rules=RULES,
                  bursts=BURSTS, window=window,
                  emit=lambda v, **kw: _detection(v, known=known, **kw))


def known(g) -> Any:
    """A ``key -> bool`` predicate over a GCP graph, with the service-account join
    ``gcp_cdr.resolve_node`` makes."""
    def k(key: str) -> bool:
        if g.node(key) is not None:
            return True
        if "/serviceAccounts/" in key:
            return g.node(gcp_graph.sa_node(key.rsplit("/", 1)[-1])) is not None
        return False
    return k
