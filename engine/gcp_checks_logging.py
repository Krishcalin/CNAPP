"""GCP logging and monitoring checks: audit logging, log export, retention and the
log-metric alerts the CIS benchmark asks for on every project.

Read from Cloud Asset Inventory: ``resource_manager_iam`` (the project's IAM policy
carries its ``auditConfigs``), ``log_sinks``, ``log_buckets``, ``log_metrics``,
``alert_policies`` and ``enabled_services``.

The metric-and-alert checks are PROJECT checks: a metric without an alert on it is a
counter nobody watches, and an alert on a metric with the wrong filter watches the wrong
thing, so each check needs a log-based metric whose filter covers the event AND an enabled
alert policy whose condition reads that metric. A filter is not matched byte-for-byte,
because CIS's reference filters are one correct spelling among several: it is parsed in
Cloud Logging's query language and evaluated against each audit event the check names
(``filter_coverage``). It covers the check only if it matches EVERY event, for any
principal and any resource; a filter that watches one method of several, adds a condition
on who or what, or negates a required term does not. One that cannot be read with
confidence makes the row a WARN, never a PASS.
"""
from __future__ import annotations

import itertools
import re
from typing import Dict, List, Mapping, Optional, Tuple

from engine import gcp_common as G
from engine.gcp_inventory import AssetRecord, Snapshot

SECTION = "GCP-LOGGING"

class AuditEvent:
    """One Admin Activity audit-log entry a metric must count: the fields every such entry
    carries (pinned), and the fields whose value this module does not know but which do
    not vary between entries of the event (``vague``). Every other field (the principal,
    the caller's address, the resource's name and labels) varies per entry, so a filter
    that conditions on it watches some of the events, not the event."""

    __slots__ = ("label", "fields", "vague")

    def __init__(self, label: str, method: str, service: str = "", rtype: str = "",
                 extra: Mapping[str, object] = None, vague: Tuple[str, ...] = ()):
        self.label = label
        fields: Dict[str, object] = {"protoPayload.methodName": method, "severity": "NOTICE",
                                     "protoPayload.@type": "type.googleapis.com/google.cloud.audit.AuditLog"}
        if service:
            fields["protoPayload.serviceName"] = service
        if rtype:
            fields["resource.type"] = rtype
        fields.update(extra or {})
        self.fields = fields
        self.vague = vague


_CRM, _IAM, _GCE, _GCS = ("cloudresourcemanager.googleapis.com", "iam.googleapis.com",
                          "compute.googleapis.com", "storage.googleapis.com")
_DELTA = "protoPayload.serviceData.policyDelta"


def _binding(action: str, role: str = "", member: str = "") -> Dict[str, str]:
    out = {f"{_DELTA}.bindingDeltas.action": action}
    if role:
        out[f"{_DELTA}.bindingDeltas.role"] = role
    if member:
        out[f"{_DELTA}.bindingDeltas.member"] = member
    return out


def _gce(kind: str, rtype: str, *verbs: str) -> Tuple[AuditEvent, ...]:
    # Compute Engine records the API version in the method: v1.compute.firewalls.insert
    return tuple(AuditEvent(f"compute.{kind}.{v}", f"v1.compute.{kind}.{v}", _GCE, rtype)
                 for v in verbs)


#: (check id, what the metric must watch, the audit events its filter must match: ALL of
#: them, under any principal and on any resource). The CIS ones are the events CIS GCP
#: Foundations 5.0.0 §2.4-2.11 name in their reference filters, which must and do match.
_METRIC_ALERTS = {
    "GCP-LOG-04": ("project ownership assignments or changes",
                   (AuditEvent("a grant of roles/owner", "SetIamPolicy", _CRM, "project",
                               _binding("ADD", "roles/owner")),
                    AuditEvent("a removal of roles/owner", "SetIamPolicy", _CRM, "project",
                               _binding("REMOVE", "roles/owner")))),
    "GCP-LOG-05": ("audit configuration changes",
                   tuple(AuditEvent(f"an audit configuration {a.lower()}", "SetIamPolicy", _CRM,
                                    "project", {f"{_DELTA}.auditConfigDeltas.action": a})
                         for a in ("ADD", "REMOVE"))),
    "GCP-LOG-06": ("custom role changes",
                   tuple(AuditEvent(f"google.iam.admin.v1.{m}", f"google.iam.admin.v1.{m}", _IAM,
                                    "iam_role") for m in ("CreateRole", "DeleteRole", "UpdateRole"))),
    "GCP-LOG-07": ("VPC firewall rule changes",
                   _gce("firewalls", "gce_firewall_rule", "patch", "insert", "delete")),
    "GCP-LOG-08": ("VPC route changes", _gce("routes", "gce_route", "delete", "insert")),
    "GCP-LOG-09": ("VPC network changes",
                   _gce("networks", "gce_network", "insert", "patch", "delete", "removePeering",
                        "addPeering")),
    "GCP-LOG-10": ("Cloud Storage IAM permission changes",
                   (AuditEvent("storage.setIamPermissions", "storage.setIamPermissions", _GCS,
                               "gcs_bucket"),)),
    "GCP-LOG-11": ("Cloud SQL instance configuration changes",
                   (AuditEvent("cloudsql.instances.update", "cloudsql.instances.update",
                               "cloudsql.googleapis.com", "cloudsql_database"),)),
}

def _iam_admin(*methods: str) -> Tuple[AuditEvent, ...]:
    return tuple(AuditEvent(f"google.iam.admin.v1.{m}", f"google.iam.admin.v1.{m}", _IAM,
                            "service_account") for m in methods)


#: Metric-and-alert pairs beyond the CIS set: (check id, what, events, who else asks for
#: it). Each is an event an attacker produces when taking or keeping a foothold, and each
#: is recorded in the Admin Activity audit log, so the metric costs nothing to collect.
_BEYOND_CIS_ALERTS = {
    "GCP-LOG-13": ("service account creation or deletion",
                   _iam_admin("CreateServiceAccount", "DeleteServiceAccount"),
                   "Security Command Center's Event Threat Detection and Google's security "
                   "foundations blueprint both watch it: a new service account is the least visible "
                   "way for an attacker to keep access, and a deleted one is a destroyed record"),
    "GCP-LOG-14": ("service account key creation",
                   _iam_admin("CreateServiceAccountKey"),
                   "a user-managed key is a credential that does not expire and works from anywhere. "
                   "Creating one is how a compromised identity keeps access after a password reset, "
                   "and Google's security foundations blueprint alerts on it"),
    "GCP-LOG-15": ("Cloud Storage bucket deletion",
                   (AuditEvent("storage.buckets.delete", "storage.buckets.delete", _GCS,
                               "gcs_bucket"),),
                   "deleting a bucket destroys data and, for the buckets that hold exported logs, "
                   "the audit trail itself. The deletion cannot be undone once the soft-delete window "
                   "passes"),
    "GCP-LOG-16": ("Cloud KMS key destruction, disablement or update",
                   # disabling a version is UpdateCryptoKeyVersion (Cloud KMS has no Disable
                   # method); the monitored-resource type of each is not pinned here
                   tuple(AuditEvent(label, m, "cloudkms.googleapis.com", vague=("resource.type",))
                         for label, m in (("a key version destruction", "DestroyCryptoKeyVersion"),
                                          ("a key version disablement", "UpdateCryptoKeyVersion"),
                                          ("a key update", "UpdateCryptoKey"))),
                   "scheduling a key version for destruction or disabling it makes every disk, "
                   "bucket, table and secret encrypted under it unreadable. That is the basic "
                   "ransomware method in a cloud that encrypts everything with CMEK"),
    "GCP-LOG-17": ("organization policy changes",
                   (AuditEvent("SetOrgPolicy (v1)", "SetOrgPolicy", _CRM),)
                   + tuple(AuditEvent(f"{m} (v2)", f"google.cloud.orgpolicy.v2.OrgPolicy.{m}",
                                      "orgpolicy.googleapis.com")
                           for m in ("CreatePolicy", "UpdatePolicy", "DeletePolicy")),
                   "an organization policy is the guardrail under every project (public access "
                   "prevention, key creation, external IPs, domain restriction). Weakening one is "
                   "the step before the misconfiguration it prevented, and Google's security "
                   "foundations blueprint alerts on it"),
    "GCP-LOG-18": ("IAM grants to allUsers or allAuthenticatedUsers",
                   # any service's SetIamPolicy, any role: neither is pinned
                   tuple(AuditEvent(f"a grant to {m}", "SetIamPolicy", extra=_binding("ADD", member=m))
                         for m in ("allUsers", "allAuthenticatedUsers")),
                   "a binding to allUsers makes a bucket, function, secret or topic public in one "
                   "call. The Admin Activity log records the member in the binding delta, so the "
                   "exposure can raise an alert within a minute instead of being found in a breach "
                   "report"),
    "GCP-LOG-19": ("Compute Engine instance changes",
                   _gce("instances", "gce_instance", "insert", "delete", "setMetadata",
                        "setServiceAccount", "setIamPolicy", "start", "stop"),
                   "Prowler has this pair: a new instance in a project with little activity is a "
                   "cryptominer or a host used to move to other systems, and setMetadata is how an "
                   "SSH key is secretly put on an existing one"),
}

_D = [
    G.define("GCP-LOG-01", SECTION, "HIGH", G.LOGGING,
             "gcloud projects set-iam-policy <PROJECT> policy.json  # with auditConfigs for "
             "allServices: ADMIN_READ, DATA_READ, DATA_WRITE",
             "The project's audit configuration does not enable Data Access audit logs "
             "(ADMIN_READ, DATA_READ and DATA_WRITE) for all services, or it exempts "
             "members from them. Admin Activity logs are always on, but they record only "
             "configuration changes. Who read which object, queried which table or fetched "
             "which secret is in the Data Access logs, and these are off by default for most "
             "services. Without them nobody can measure how much a breach reached. An "
             "exempted member is an identity whose reads are not recorded on purpose.",
             "Reads of data and secrets by any identity leave no audit record.",
             ("Export the policy: gcloud projects get-iam-policy <PROJECT> --format=json > policy.json.",
              "Add an auditConfigs entry for service allServices with logTypes ADMIN_READ, "
              "DATA_READ and DATA_WRITE and no exemptedMembers, then gcloud projects "
              "set-iam-policy <PROJECT> policy.json.",
              "Set the same at the organization so every project inherits it, and size the "
              "log bucket for the volume."),
             "resource_manager_iam", "read the IAM policies of the hierarchy"),
    G.define("GCP-LOG-02", SECTION, "MEDIUM", G.LOG_PROTECT,
             "gcloud logging sinks create <SINK> <DESTINATION> --include-children "
             "--organization=<ORG>",
             "No log sink exports every log entry (a sink with an empty filter and no "
             "exclusion that drops an audit log) from the project or from an ancestor that "
             "includes it. Cloud Logging's own buckets hold "
             "logs for a default 30 days, in the project that generated them, under the "
             "project's own IAM. An attacker who owns the project can delete them or wait "
             "until they expire. A sink to a destination outside the project (a central log "
             "bucket, BigQuery or Pub/Sub in a locked-down project) keeps the audit trail "
             "safe when the project it records is compromised.",
             "Audit logs exist only where the attacker already has control, for 30 days.",
             ("Create a central logging project and destination.",
              "Create an aggregated sink at the organization with --include-children and no "
              "filter: gcloud logging sinks create <SINK> <DESTINATION> --include-children "
              "--organization=<ORG>.",
              "Grant the sink's writer identity on the destination and verify entries arrive."),
             "log_sinks", "list log sinks"),
    G.define("GCP-LOG-03", SECTION, "LOW", G.LOG_PROTECT,
             "gcloud logging buckets update <BUCKET> --location=<LOC> --retention-days=365 "
             "--locked",
             "The log bucket's retention is not locked (or is below a year). If anyone with "
             "logging.buckets.update can shorten the retention, an attacker with that "
             "permission can erase the logs. A locked bucket refuses to shorten "
             "or delete until every entry has aged out. For the bucket that holds the audit "
             "trail, the lock is what makes the retention policy certain to hold.",
             "Audit logs can be deleted early by anyone who can update the bucket.",
             ("Set the retention the organization requires: gcloud logging buckets update "
              "<BUCKET> --location=<LOC> --retention-days=365.",
              "Lock it, which cannot be undone: add --locked.",
              "Apply to the central audit log bucket first."),
             "log_buckets", "list log buckets"),
    G.define("GCP-LOG-12", SECTION, "LOW", G.INVENTORY,
             "gcloud services enable cloudasset.googleapis.com --project=<PROJECT>",
             "The Cloud Asset Inventory API is not enabled on the project. Without it the "
             "project's resources, IAM policies and organization policies cannot be "
             "listed, searched or exported as a whole, and change history is not "
             "retained. The inventory that every posture tool reads, including this one, "
             "is missing for the project. Enabling the API has no cost and records history "
             "from the moment it is on.",
             "The project's assets cannot be inventoried or their history reconstructed.",
             ("Enable it: gcloud services enable cloudasset.googleapis.com --project=<PROJECT>.",
              "Grant roles/cloudasset.viewer to the scanning identity at the organization.",
              "Re-run the scan. The project's families then fill with data."),
             "enabled_services", "list enabled APIs"),
]
for _cid, (_what, _events) in _METRIC_ALERTS.items():
    _D.append(G.define(
        _cid, SECTION, "LOW", G.MONITOR,
        "gcloud logging metrics create <METRIC> --description='<DESC>' "
        "--log-filter='<FILTER>' && gcloud alpha monitoring policies create --policy-from-file=<POLICY>",
        f"The project has no log-based metric watching {_what}, or no enabled alert policy "
        f"on that metric. Audit logs record the event, but a record nobody is notified of "
        f"is found only in the review after an incident. The metric-and-alert pair is what "
        f"turns the log line into an alert to the on-call person. CIS asks for this pair on each "
        f"of the control-plane changes an attacker makes to keep or to expand access, and "
        f"this one is among them. A metric whose filter does not cover the event, or an "
        f"alert that is disabled, counts as absent.",
        f"Nobody is notified when {_what} occur.",
        ("Create the metric with a filter covering the event (CIS GCP Foundations section 2 "
         "gives a reference filter): gcloud logging metrics create <METRIC> --log-filter='<FILTER>'.",
         "Create an alert policy on logging.googleapis.com/user/<METRIC> with a notification "
         "channel the on-call person reads.",
         "Prefer doing this once in a central project over an aggregated sink."),
        "log_metrics", "list log-based metrics"))
for _cid, (_what, _events, _why) in _BEYOND_CIS_ALERTS.items():
    _D.append(G.define(
        _cid, SECTION, "LOW", G.MONITOR,
        "gcloud logging metrics create <METRIC> --description='<DESC>' "
        "--log-filter='<FILTER>' && gcloud alpha monitoring policies create --policy-from-file=<POLICY>",
        f"The project has no log-based metric watching {_what}, or no enabled alert policy "
        f"on that metric. The Admin Activity audit log records the event whatever the "
        f"project's audit configuration is, but a record nobody is notified of is found only in "
        f"the review after an incident. This pair is not in the CIS GCP Foundations set. It is "
        f"here because {_why}. A metric whose filter does not cover the event, or an alert "
        f"that is disabled, counts as absent.",
        f"Nobody is notified when {_what} occur.",
        ("Create the metric with a filter on the event's methodName (and resource type where "
         "it has one): gcloud logging metrics create <METRIC> --log-filter='<FILTER>'.",
         "Create an alert policy on logging.googleapis.com/user/<METRIC> with a notification "
         "channel the on-call person reads.",
         "Prefer doing this once in a central project over an aggregated sink."),
        "log_metrics", "list log-based metrics"))
    _METRIC_ALERTS[_cid] = (_what, _events)
_D += [
    G.define("GCP-LOG-20", SECTION, "LOW", G.LOG_PROTECT,
             "gcloud logging sinks update <SINK> <DESTINATION_IN_THE_ORGANIZATION> --project=<PROJECT>",
             "A log sink routes the project's logs to a destination in a project outside the "
             "scanned scope (under an organization scan: a project the organization does not "
             "hold). The logs of a project carry request payloads, identities, IP addresses "
             "and the audit trail of every administrative action. A sink is a permanent export "
             "of all of that to wherever its destination is. A destination outside the "
             "organization is one the organization's IAM, VPC Service Controls and retention "
             "policies do not govern. An attacker with logging.sinks.create uses exactly this "
             "to copy logs out to a project they own. A legitimate central logging project is "
             "visible under the organization and passes there. Under a narrower scan the "
             "finding says the export leaves the scope, and an organization scan decides it.",
             "The project's logs are exported to a project outside the scanned scope.",
             ("Identify the destination: gcloud logging sinks describe <SINK> --project=<PROJECT>.",
              "Point it at the organization's logging project, or delete it: gcloud logging "
              "sinks delete <SINK> --project=<PROJECT>.",
              "Enforce a VPC Service Controls perimeter around logging.googleapis.com."),
             "log_sinks", "list log sinks"),
    G.define("GCP-LOG-21", SECTION, "LOW", G.AT_REST,
             "gcloud logging buckets update <BUCKET> --location=<LOC> --cmek-kms-key-name=<KMS_KEY>",
             "The log bucket is encrypted with Google-managed keys only (no CMEK). Logs hold "
             "request payloads, identities, addresses and the audit trail of every "
             "administrative action, and Cloud Logging keeps them for the bucket's full "
             "retention. A customer-managed key lets the organization revoke access to the "
             "whole archive and audit every read of it through the KMS log. Regulated "
             "audit retention requires this. The _Required bucket cannot be configured and is "
             "not judged.",
             "The log archive cannot be revoked or audited through a key the organization holds.",
             ("Create a key in the bucket's location and grant the Logging service account "
              "roles/cloudkms.cryptoKeyEncrypterDecrypter on it.",
              "Set it: gcloud logging buckets update <BUCKET> --location=<LOC> "
              "--cmek-kms-key-name=<KMS_KEY>.",
              "Scope to the buckets that hold audit logs."),
             "log_buckets", "list log buckets"),
    G.define("GCP-LOG-22", SECTION, "LOW", G.LOG_PROTECT,
             "gcloud logging buckets update _Default --location=global --retention-days=90",
             "The project's _Default log bucket keeps entries for fewer than 90 days. "
             "Everything that is not routed elsewhere by a sink goes to _Default, including "
             "Data Access audit logs and application logs. An intrusion found at the median "
             "dwell time has, with the 30-day default, no logs left from its first weeks. Then "
             "the entry point and the first lateral moves cannot be reconstructed. Ninety days "
             "is the minimum PCI DSS sets for immediately available history. GCP-LOG-03's "
             "year-long locked retention is the target for the central audit bucket.",
             "Logs of an intrusion's first weeks are deleted before it is found.",
             ("Raise the retention: gcloud logging buckets update _Default --location=global "
              "--retention-days=90 (or more).",
              "Route audit logs to a locked central bucket as well (GCP-LOG-02, GCP-LOG-03).",
              "Re-run the scan."),
             "log_buckets", "list log buckets"),
    G.define("GCP-LOG-23", SECTION, "MEDIUM", G.LOGGING,
             "gcloud logging sinks update _Default --clear-exclusions --project=<PROJECT>",
             "The project's _Default sink has an active exclusion filter. An exclusion on "
             "_Default drops the matching log entries before they are stored anywhere. They "
             "do not reach the _Default bucket, cannot be queried, and are not counted by a "
             "log-based metric, so no alert in this section sees them. Exclusions "
             "are added to cut ingestion cost. They are also exactly how an attacker with "
             "logging.sinks.update stops the Data Access logs of the service they are "
             "reading from. A filter such as resource.type=gcs_bucket or severity<ERROR on "
             "_Default is a gap in the audit trail, whoever added it.",
             "Log entries matching the exclusion are discarded and never recorded.",
             ("List them: gcloud logging sinks describe _Default --project=<PROJECT>.",
              "Remove them: gcloud logging sinks update _Default --clear-exclusions "
              "--project=<PROJECT>, and cut cost with a shorter retention or a cheaper "
              "destination instead.",
              "Alert on logging.sinks.update in the project."),
             "log_sinks", "list log sinks"),
]
DEFS = {d.id: d for d in _D}


def _audit_verdict(iam: Mapping) -> Tuple[str, str]:
    """One node's own audit configuration: full, or what is missing."""
    cfgs = iam.get("auditConfigs") or []
    all_services = [c for c in cfgs if str(c.get("service")) == "allServices"]
    if not all_services:
        return "FAIL", "no auditConfigs for allServices"
    types = set()
    exempt = []
    for c in all_services:
        for lc in c.get("auditLogConfigs") or []:
            types.add(str(lc.get("logType")))
            exempt += [str(m) for m in (lc.get("exemptedMembers") or [])]
    missing = [t for t in ("ADMIN_READ", "DATA_READ", "DATA_WRITE") if t not in types]
    problems = []
    if missing:
        problems.append("log types missing: " + ", ".join(missing))
    if exempt:
        problems.append("exempted members: " + ", ".join(sorted(set(exempt))))
    if problems:
        return "FAIL", "; ".join(problems)
    return "PASS", "Data Access logs on for all services with no exemptions"


def _audit_config(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    """A project's audit configuration is the one set on it, or the one it INHERITS from
    the organization or a folder above it (Google merges them, so a full configuration
    anywhere up the chain covers the project). Only when no node on the chain is full is
    the project failed, with the nearest node's shortfall."""
    resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
    own = [r for r in inv.get("resource_manager_iam", []) if r.project == project
           and f"/projects/{project}" in r.id and r.iam]
    chain = [r for r in inv.get("_hierarchy", []) if r.iam]
    if not own and not chain:
        return [("WARN", resource, f"IAM policy not stated by Cloud Asset Inventory | project {project}")]
    verdicts = [(r.id.rsplit("/", 2)[-2] + "/" + r.name, _audit_verdict(r.iam)) for r in own + chain]
    for where, (status, message) in verdicts:
        if status == "PASS":
            return [("PASS", resource, f"{message} (set at {where}) | project {project}")]
    configured = [(w, v) for w, v in verdicts if not v[1].startswith("no auditConfigs")]
    where, (status, message) = (configured or verdicts)[0]
    return [("FAIL", resource, f"{message} (nearest configuration at {where}) | project {project}")]


def _lock(rec: AssetRecord) -> Tuple[str, str]:
    if rec.name == "_Required":
        return "PASS", "_Required bucket (Google-managed retention)"
    days = G.prop(rec, "retentionDays")
    locked = G.prop(rec, "locked")
    if days is None:
        return "WARN", "retentionDays not stated"
    if locked and int(days) >= 365:
        return "PASS", f"locked, {days} days"
    if locked:
        return "FAIL", f"locked but only {days} days"
    return "FAIL", f"not locked ({days} days)"


def _cai_enabled(rec: AssetRecord) -> Tuple[str, str]:
    name = str(G.prop(rec, "name") or rec.id)
    if not name.endswith("cloudasset.googleapis.com"):
        return "PASS", "other service"
    state = str(G.prop(rec, "state") or "")
    if not state:
        return "WARN", "state not stated"
    return ("PASS", "Cloud Asset Inventory API enabled") if state == "ENABLED" else \
        ("FAIL", f"Cloud Asset Inventory API {state}")


def _bucket_cmek(rec: AssetRecord) -> Tuple[str, str]:
    if rec.name == "_Required":
        return "PASS", "_Required bucket (not configurable)"
    if G.prop(rec, "cmekSettings", "kmsKeyName"):
        return "PASS", "customer-managed key"
    return "FAIL", "Google-managed encryption only"


DEFAULT_BUCKET_MIN_DAYS = 90


def _default_retention(rec: AssetRecord) -> Tuple[str, str]:
    if rec.name != "_Default":
        return "PASS", "not the _Default bucket"
    days = G.prop(rec, "retentionDays")
    if days is None:
        return "WARN", "retentionDays not stated"
    try:
        n = int(days)
    except (TypeError, ValueError):
        return "WARN", f"retentionDays unreadable ({days!r})"
    if n < DEFAULT_BUCKET_MIN_DAYS:
        return "FAIL", f"_Default keeps logs {n} days"
    return "PASS", f"_Default keeps logs {n} days"


def _default_sink_exclusions(rec: AssetRecord) -> Tuple[str, str]:
    if rec.name != "_Default":
        return "PASS", "not the _Default sink"
    active = [str(e.get("name") or "?") for e in (G.prop(rec, "exclusions") or [])
              if not e.get("disabled")]
    if active:
        return "FAIL", "active exclusions on _Default: " + ", ".join(active)
    if G.prop(rec, "disabled"):
        return "WARN", "_Default sink disabled; whether another sink stores these logs is not stated"
    return "PASS", "_Default sink stores every entry it receives"


# The sink-destination check needs the visible projects, so it is bound at evaluate time.
_SNAPSHOT = {"snap": None}


def bind(snap: Snapshot) -> None:
    """Called by ``gcp_checks.evaluate`` before any check runs."""
    _SNAPSHOT["snap"] = snap


def destination_project(destination: str) -> str:
    """The project id or number a sink destination names, '' when it names none (a Cloud
    Storage bucket destination carries no project)."""
    parts = str(destination or "").strip("/").split("/")
    for i, p in enumerate(parts[:-1]):
        if p == "projects":
            return parts[i + 1]
    return ""


def _sink_destination(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "disabled"):
        return "PASS", "sink disabled"
    dest = str(G.prop(rec, "destination") or "")
    if not dest:
        return "WARN", "destination not stated"
    target = destination_project(dest)
    if not target:
        return "WARN", f"destination {dest.split('/', 1)[0]} names no project; not judged"
    snap = _SNAPSHOT["snap"]
    visible = set(snap.projects) | set(snap.project_ids.values()) if snap else set()
    if target in visible:
        return "PASS", f"destination in project {target} (visible under this scope)"
    if snap is not None and str(snap.scope_uid).startswith("gcp.org."):
        return "FAIL", f"destination project {target} is not visible under the organization"
    return "FAIL", (f"destination project {target} is outside the scanned scope; scan the "
                    f"organization to confirm it is the organization's")


def _leaves_project(destination: str, project: str, project_id: str) -> bool:
    """Does a sink destination lie outside the project that writes to it? A destination
    naming this project (a dataset, topic or log bucket of its own) does not; a Cloud
    Storage bucket cannot be placed from its name and is accepted."""
    d = str(destination or "")
    if f"/projects/{project}/" in d + "/" or (project_id and f"/projects/{project_id}/" in d + "/"):
        return False
    return True


def _sink_exclusions(sink: AssetRecord, ids: Tuple[str, ...]) -> Tuple[str, str, str]:
    """(verdict, exclusion, why) over a sink's ACTIVE exclusions: 'drops' when one drops
    audit entries, else 'unsure' when one may, else 'spares' (no active exclusion, or
    none that touches an audit log)."""
    unsure: Optional[Tuple[str, str, str]] = None
    for e in G.prop(sink, "exclusions") or []:
        if not isinstance(e, Mapping) or e.get("disabled"):
            continue
        verdict, why = exclusion_verdict(str(e.get("filter") or ""), ids)
        name = str(e.get("name") or "?")
        if verdict == "drops":
            return "drops", name, why
        if verdict == "unsure" and unsure is None:
            unsure = ("unsure", name, why)
    return unsure or ("spares", "", "")


def _export_all(project: str, inv, snap: Snapshot):
    """A sink with an empty filter to a destination OUTSIDE the project, on the project
    itself or on an ancestor with includeChildren. A sink into the project's own bucket
    or dataset keeps the logs where the attacker already has control. An empty filter is
    not the whole story: a sink's exclusions are applied after it, so one that drops an
    audit log leaves that trail in the project (R-71), and one whose effect on the audit
    logs cannot be judged makes the row a WARN, never a PASS."""
    resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
    pid = snap.project_ids.get(project, "")
    ids = (project, pid)
    own = [s for s in inv.get("log_sinks", []) if not str(G.prop(s, "filter") or "").strip()
           and not G.prop(s, "disabled")
           and _leaves_project(G.prop(s, "destination"), project, pid)]
    inherited = [s for s in inv.get("_hierarchy", [])
                 if not str(G.prop(s, "filter") or "").strip() and G.prop(s, "includeChildren")
                 and not G.prop(s, "disabled")]
    judged = [(s, False, _sink_exclusions(s, ids)) for s in own] + \
             [(s, True, _sink_exclusions(s, ids)) for s in inherited]
    for s, ancestor, (verdict, _e, _why) in judged:
        if verdict != "spares":
            continue
        if ancestor:
            return [("PASS", resource, f"ancestor sink {s.name} exports all logs with "
                                       f"includeChildren | project {project}")]
        return [("PASS", resource, f"sink {s.name} exports all logs to "
                                   f"{G.prop(s, 'destination')} | project {project}")]
    for s, ancestor, (verdict, excl, why) in judged:
        if verdict == "unsure":
            return [("WARN", resource,
                     f"{'ancestor ' if ancestor else ''}sink {s.name} has no filter, but whether its "
                     f"exclusion {excl} drops audit logs is not established: {why} | project {project}")]
    if judged:
        s, ancestor, (_v, excl, why) = judged[0]
        return [("FAIL", resource,
                 f"{'ancestor ' if ancestor else ''}sink {s.name} has no filter, but its exclusion "
                 f"{excl} drops audit logs ({why}); no sink exports every audit entry | project {project}")]
    return [("FAIL", resource, f"no sink exports every log entry | project {project}")]


# ── metric filters: Cloud Logging's query language, read as far as a coverage verdict needs ──
#
# A filter COVERS an event when it matches every entry of it, whoever the principal and
# whatever the resource: each AuditEvent is evaluated in three-valued logic (True, False,
# None for "depends on a field this module does not pin"). The language's own rules apply:
# NOT binds tightest, then OR, then AND (so ``a AND b OR c`` is ``a AND (b OR c)``); a
# juxtaposition is AND; ``-`` is NOT; ``=`` and ``:`` ignore case, ``:`` is a substring;
# a bare word or string searches every field; a repeated field matches when any element
# does. A filter this module cannot read with confidence is NOT judged: its metric is a WARN
# rather than a guess either way.

class FilterUnparsed(ValueError):
    """A metric filter this module cannot read with confidence."""


_TOKEN = re.compile(r'\s*(?:(?P<lp>\()|(?P<rp>\))|(?P<op>!=|=~|!~|<=|>=|=|:|<|>)'
                    r'|(?P<str>"(?:[^"\\]|\\.)*")|(?P<word>[^\s()=:<>!"]+))')
_SEVERITY = {"DEFAULT": 0, "DEBUG": 100, "INFO": 200, "NOTICE": 300, "WARNING": 400,
             "ERROR": 500, "CRITICAL": 600, "ALERT": 700, "EMERGENCY": 800}
_ACTIVITY_LOG = "cloudaudit.googleapis.com/activity"
_MAX_FREE = 10


def _tokens(text: str) -> List[tuple]:
    """(kind, value, start, end) tokens; kind in ( ) op str word."""
    out: List[tuple] = []
    pos = 0
    while text[pos:].strip():
        m = _TOKEN.match(text, pos)
        if not m or m.end() == pos:
            raise FilterUnparsed(f"cannot read the filter at {text[pos:pos + 24].strip()!r}")
        kind = m.lastgroup
        start, end = m.start(kind), m.end()
        value = m.group(kind)
        if kind == "str":
            value = re.sub(r"\\(.)", r"\1", value[1:-1])
        if (kind == "str" and out and out[-1][0] == "word" and out[-1][1].endswith(".")
                and out[-1][3] == start):
            # a quoted path segment: labels."compute.googleapis.com/resource_id"
            out[-1] = ("word", out[-1][1] + value, out[-1][2], end)
        else:
            out.append((kind, value, start, end))
        pos = end
    return out


class _Parser:
    def __init__(self, toks: List[tuple]):
        self.toks, self.i = toks, 0

    def peek(self) -> tuple:
        return self.toks[self.i] if self.i < len(self.toks) else (None, None, -1, -1)

    def take(self) -> tuple:
        tok = self.peek()
        self.i += 1
        return tok

    def parse(self):
        tree = self.conj()
        if self.i < len(self.toks):
            raise FilterUnparsed(f"unexpected {self.peek()[1]!r}")
        return tree

    def conj(self):                          # AND, explicit or by juxtaposition: lowest
        items = [self.disj()]
        while self.peek()[0] not in (None, "rp"):
            if self.peek()[:2] == ("word", "AND"):
                self.take()
            items.append(self.disj())
        return items[0] if len(items) == 1 else ("and", items)

    def disj(self):                          # OR binds tighter than AND
        items = [self.unary()]
        while self.peek()[:2] == ("word", "OR"):
            self.take()
            items.append(self.unary())
        return items[0] if len(items) == 1 else ("or", items)

    def unary(self):                         # NOT and - bind tightest
        kind, value, start, end = self.peek()
        if kind == "word" and value in ("NOT", "-"):
            self.take()
            return ("not", self.unary())
        if kind == "word" and value.startswith("-"):
            self.toks[self.i] = ("word", value[1:], start + 1, end)
            return ("not", self.unary())
        return self.primary()

    def primary(self):
        kind, value, _start, end = self.take()
        if kind == "lp":
            tree = self.conj()
            if self.take()[0] != "rp":
                raise FilterUnparsed("an unbalanced parenthesis")
            return tree
        if kind is None:
            raise FilterUnparsed("the filter ends where an operand was expected")
        if kind not in ("word", "str") or (kind == "word" and value in ("AND", "OR", "NOT")):
            raise FilterUnparsed(f"unexpected {value!r}")
        nxt = self.peek()
        if kind == "word" and nxt[0] == "lp" and nxt[2] == end:          # a function call
            self.take()
            arg = self.take()
            if value.lower() != "log_id" or arg[0] != "str" or self.take()[0] != "rp":
                raise FilterUnparsed(f"the function {value}() is not read by this check")
            return ("logid", arg[1])
        if nxt[0] == "op":
            if kind != "word":
                raise FilterUnparsed(f"a quoted field name {value!r}")
            op = self.take()[1]
            operand = self.take()
            if operand[0] not in ("word", "str"):
                raise FilterUnparsed(f"{value}{op} has no value this check can read")
            return ("cmp", value, op, operand[1])
        return ("term", value)


def parse_filter(text: str):
    """The filter as a tree, or FilterUnparsed."""
    return _Parser(_tokens(text or "")).parse()


def _norm(path: str) -> str:
    """A field path compared the way Logging accepts it (protoPayload == proto_payload)."""
    return path.replace("_", "").lower()


def _sev(v: str) -> Optional[int]:
    v = v.strip().upper()
    return int(v) if v.isdigit() else _SEVERITY.get(v)


def _one(actual: str, op: str, want: str, field: str) -> bool:
    if op == "=~":
        try:
            return re.search(want, actual) is not None
        except re.error as e:
            raise FilterUnparsed(f"an unreadable regular expression {want!r}: {e}")
    if op == ":":
        return want.lower() in actual.lower()
    if field == "severity":
        a, w = _sev(actual), _sev(want)
        if a is None or w is None:
            raise FilterUnparsed(f"an unknown severity {want!r}")
    else:
        a, w = actual.lower(), want.lower()
    return {"=": a == w, "<": a < w, "<=": a <= w, ">": a > w, ">=": a >= w}[op]


class _Entry:
    """One AuditEvent as an entry of the project's own Admin Activity log."""

    def __init__(self, event: AuditEvent, project_ids: Tuple[str, ...]):
        self.fields = {_norm(k): [str(x) for x in (v if isinstance(v, (list, tuple)) else (v,))]
                       for k, v in event.fields.items()}
        self.vague = {_norm(f) for f in event.vague}
        self.log_names = [f"projects/{p}/logs/{_ACTIVITY_LOG.replace('/', s)}".lower()
                          for p in project_ids if p for s in ("%2F", "/")] or \
                         [f"logs/{_ACTIVITY_LOG}".lower()]
        # the metric counts its own project's entries: the project label is not a narrowing
        project_id = next((p for p in project_ids if p and not p.isdigit()), "")
        if project_id:
            self.fields.setdefault(_norm("resource.labels.project_id"), [project_id])

    def compare(self, field: str, op: str, want: str, assume: Mapping) -> Optional[bool]:
        nf = _norm(field)
        if nf.startswith(("jsonpayload", "textpayload")):
            # An audit entry carries protoPayload, never these: a comparison on a missing
            # payload field fails (and != fails too, as Logging defines it)
            return False
        if nf == "logname":
            if op in (":", "=", "!="):
                hit = any((want.lower() in n) if op == ":" else (want.lower() == n)
                          for n in self.log_names)
                return (not hit) if op == "!=" else hit
            return None
        if nf in self.vague:
            return assume.get(("cmp", nf, op, want.lower()))
        values = self.fields.get(nf)
        if values is None:
            if op == ":" and want == "*" and any(k.startswith(nf + ".") for k in self.fields):
                return True                  # a message whose pinned members exist
            return None                      # a field that varies per entry, or is unknown
        if op == ":" and want == "*":
            return True
        if op in ("!=", "!~"):
            return not any(_one(v, "=" if op == "!=" else "=~", want, nf) for v in values)
        return any(_one(v, op, want, nf) for v in values)

    def term(self, text: str, assume: Mapping) -> Optional[bool]:
        t = text.lower()
        if any(t in v.lower() for vs in self.fields.values() for v in vs) or \
                any(t in n for n in self.log_names):
            return True
        return assume.get(("term", t))

    def log_id(self, name: str) -> bool:
        """``LOG_ID("...")``: is this entry in that log?"""
        return name.lower() == _ACTIVITY_LOG


class _AuditStreamEntry(_Entry):
    """ANY entry of one Cloud Audit Logs stream, for judging an exclusion rather than a
    metric: only what every entry of the stream carries is pinned (its log name and its
    payload type). Every other field (the method, the principal, the resource, the
    severity) differs from entry to entry, so a comparison on it is undetermined (None),
    never a guess either way."""

    def __init__(self, stream: str, project_ids: Tuple[str, ...]):
        self.stream = f"cloudaudit.googleapis.com/{stream}"
        self.fields = {_norm("protoPayload.@type"): ["type.googleapis.com/google.cloud.audit.AuditLog"]}
        self.vague = set()
        self.log_names = [f"projects/{p}/logs/{self.stream.replace('/', s)}".lower()
                          for p in project_ids if p for s in ("%2F", "/")] or \
                         [f"logs/{self.stream}".lower()]

    def log_id(self, name: str) -> bool:
        return name.lower() == self.stream


def _eval(node, entry: _Entry, assume: Mapping) -> Optional[bool]:
    tag = node[0]
    if tag in ("and", "or"):
        results = [_eval(n, entry, assume) for n in node[1]]
        stop = tag == "or"                   # OR: any True decides; AND: any False decides
        if any(r is stop for r in results):
            return stop
        return None if any(r is None for r in results) else (not stop)
    if tag == "not":
        r = _eval(node[1], entry, assume)
        return None if r is None else not r
    if tag == "term":
        return entry.term(node[1], assume)
    if tag == "logid":
        return entry.log_id(node[1])
    return entry.compare(node[1], node[2], node[3], assume)


def _free(node, entry: _Entry, positive: bool = True, out=None) -> set:
    """The facts about the event's entries this module cannot see: a search word in a
    positive position (whether the entry's text carries it), and a comparison on a field
    whose value is fixed per event but not pinned here. A NEGATED search word is not one:
    excluding entries that mention a word is a narrowing, whatever the word."""
    out = set() if out is None else out
    tag = node[0]
    if tag in ("and", "or"):
        for n in node[1]:
            _free(n, entry, positive, out)
    elif tag == "not":
        _free(node[1], entry, not positive, out)
    elif tag == "term" and positive:
        out.add(("term", node[1].lower()))
    elif tag == "cmp" and _norm(node[1]) in entry.vague:
        out.add(("cmp", _norm(node[1]), node[2], node[3].lower()))
    return out


def _event_verdict(tree, entry: _Entry) -> str:
    """'match' | 'miss' | 'narrowed' | 'unseen' for one event's entries."""
    r = _eval(tree, entry, {})
    if r is True:
        return "match"
    if r is False:
        return "miss"
    free = sorted(_free(tree, entry))
    if len(free) > _MAX_FREE:
        return "unseen"
    for bits in itertools.product((True, False), repeat=len(free)):
        if _eval(tree, entry, dict(zip(free, bits))) is True:
            return "unseen"                  # true for some content this scan cannot see
    return "narrowed"


def filter_coverage(filter_text: str, events, project_ids: Tuple[str, ...] = ()
                    ) -> Tuple[str, str]:
    """Does a metric filter count every entry of every event? ('covers', ''),
    ('misses', why) or ('unsure', why): a filter that cannot be read, or whose match
    depends on entry text this scan cannot see, is unsure, never a guess."""
    if not (filter_text or "").strip():
        return "misses", "its filter is empty, so it counts every entry rather than the event"
    try:
        tree = parse_filter(filter_text)
        unsure = []
        for event in events:
            v = _event_verdict(tree, _Entry(event, project_ids))
            if v == "miss":
                return "misses", f"it does not match {event.label}"
            if v == "narrowed":
                return "misses", (f"it matches {event.label} only under a further condition (on a "
                                  f"principal, a resource or another field that varies per entry)")
            if v == "unseen":
                unsure.append(event.label)
    except FilterUnparsed as e:
        return "unsure", f"its filter could not be read with confidence: {e}"
    if unsure:
        return "unsure", (f"whether it matches {', '.join(unsure)} depends on text in the entry "
                          f"that this scan cannot see")
    return "covers", ""


#: Every Cloud Audit Logs stream: what an export sink exists to carry out of the project.
AUDIT_STREAMS = ("activity", "data_access", "system_event", "policy")


def exclusion_verdict(filter_text: str, project_ids: Tuple[str, ...] = ()) -> Tuple[str, str]:
    """Does a sink exclusion drop audit-log entries (R-71)? ('drops', why) when it matches
    every entry of some audit stream, ('spares', '') when it provably matches none of any
    stream (a log name or a payload no audit entry has), ('unsure', why) otherwise: a
    filter that cannot be read, or whose match on an audit entry depends on a field that
    varies per entry (a resource type, a method, a severity, a sample), is not judged."""
    if not (filter_text or "").strip():
        return "drops", "its filter is empty, so it drops every entry"
    try:
        tree = parse_filter(filter_text)
        hits, unsure = [], []
        for stream in AUDIT_STREAMS:
            r = _eval(tree, _AuditStreamEntry(stream, project_ids), {})
            if r is True:
                hits.append(stream)
            elif r is None:
                unsure.append(stream)
    except FilterUnparsed as e:
        return "unsure", f"its filter could not be read with confidence: {e}"
    if hits:
        return "drops", f"it drops every entry of the {', '.join(hits)} audit log(s)"
    if unsure:
        return "unsure", (f"whether it drops entries of the {', '.join(unsure)} audit log(s) "
                          f"depends on fields that vary per entry")
    return "spares", ""


def _alerted(name: str, alert_filters: List[str]) -> bool:
    return any(re.search(r"logging\.googleapis\.com/user/" + re.escape(name) + r"(?![\w\-])", f)
               for f in alert_filters)


def _metric_alert(cid: str):
    what, events = _METRIC_ALERTS[cid]

    def check(project: str, inv, snap: Snapshot):
        resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
        ids = (project, str((getattr(snap, "project_ids", None) or {}).get(project) or ""))
        alert_filters = [
            str((c.get("conditionThreshold") or c.get("conditionAbsent") or
                 c.get("conditionMatchedLog") or {}).get("filter") or "")
            for a in inv.get("alert_policies", []) if G.prop(a, "enabled", default=True)
            for c in (G.prop(a, "conditions") or [])]
        judged = sorted((str(G.prop(m, "name") or m.name),
                         *filter_coverage(str(G.prop(m, "filter") or ""), events, ids))
                        for m in inv.get("log_metrics", []))
        covering = [n for n, verdict, _why in judged if verdict == "covers"]
        for name in covering:
            if _alerted(name, alert_filters):
                return [("PASS", resource, f"metric {name} with enabled alert | project {project}")]
        unsure = [(n, why) for n, verdict, why in judged
                  if verdict == "unsure" and _alerted(n, alert_filters)]
        if unsure:
            name, why = unsure[0]
            return [("WARN", resource, f"metric {name} has an enabled alert, but whether it watches "
                                       f"{what} is not established: {why} | project {project}")]
        if covering:
            return [("FAIL", resource,
                     f"metric watches {what} but no enabled alert reads it | project {project}")]
        near = next(((n, why) for n, verdict, why in judged if verdict != "covers"), None)
        detail = f" (metric {near[0]}: {near[1]})" if near else ""
        return [("FAIL", resource, f"no log-based metric watches {what}{detail} | project {project}")]
    return check


CHECKS = {
    "GCP-LOG-03": ("log_buckets", _lock),
    "GCP-LOG-12": ("enabled_services", _cai_enabled),
    "GCP-LOG-20": ("log_sinks", _sink_destination),
    "GCP-LOG-21": ("log_buckets", _bucket_cmek),
    "GCP-LOG-22": ("log_buckets", _default_retention),
    "GCP-LOG-23": ("log_sinks", _default_sink_exclusions),
}
PROJECT_CHECKS: Dict[str, tuple] = {
    "GCP-LOG-01": (("resource_manager_iam",), _audit_config),
    "GCP-LOG-02": (("log_sinks",), _export_all),
}
for _cid in _METRIC_ALERTS:
    PROJECT_CHECKS[_cid] = (("log_metrics", "alert_policies"), _metric_alert(_cid))


def register():
    return DEFS, CHECKS, PROJECT_CHECKS
