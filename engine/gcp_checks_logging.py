"""GCP logging and monitoring checks: audit logging, log export, retention and the
log-metric alerts the CIS benchmark asks for on every project.

Read from Cloud Asset Inventory: ``resource_manager_iam`` (the project's IAM policy
carries its ``auditConfigs``), ``log_sinks``, ``log_buckets``, ``log_metrics``,
``alert_policies`` and ``enabled_services``.

The metric-and-alert checks are PROJECT checks: a metric without an alert on it is a
counter nobody watches, and an alert on a metric with the wrong filter watches the wrong
thing, so each check needs a log-based metric whose filter covers the event AND an enabled
alert policy whose condition reads that metric. The filters are matched on the event's
distinguishing terms rather than byte-for-byte, because CIS's reference filters are one
correct spelling among several.
"""
from __future__ import annotations

import re
from typing import Dict, List, Mapping, Tuple

from engine import gcp_common as G
from engine.gcp_inventory import AssetRecord, Snapshot

SECTION = "GCP-LOGGING"

#: (check id, what the metric must watch, the terms its filter must contain)
_METRIC_ALERTS = {
    "GCP-LOG-04": ("project ownership assignments or changes",
                   (("roles/owner", "ProjectOwnership", "projectOwnerInvitee"),)),
    "GCP-LOG-05": ("audit configuration changes",
                   (("SetIamPolicy",), ("auditConfigDeltas",))),
    "GCP-LOG-06": ("custom role changes",
                   (("CreateRole", "DeleteRole", "UpdateRole"), ())),
    "GCP-LOG-07": ("VPC firewall rule changes",
                   (("gce_firewall_rule",), ("firewalls.patch", "firewalls.insert", "firewalls.delete"))),
    "GCP-LOG-08": ("VPC route changes",
                   (("gce_route",), ("routes.delete", "routes.insert"))),
    "GCP-LOG-09": ("VPC network changes",
                   (("gce_network",), ("networks.insert", "networks.patch", "networks.delete",
                                       "networks.removePeering", "networks.addPeering"))),
    "GCP-LOG-10": ("Cloud Storage IAM permission changes",
                   (("gcs_bucket",), ("storage.setIamPermissions",))),
    "GCP-LOG-11": ("Cloud SQL instance configuration changes",
                   (("cloudsql.instances.update",), ())),
}

#: Metric-and-alert pairs beyond the CIS set: (check id, what, terms, who else asks for
#: it). Each is an event an attacker produces when taking or keeping a foothold, and each
#: is recorded in the Admin Activity audit log, so the metric costs nothing to collect.
_BEYOND_CIS_ALERTS = {
    "GCP-LOG-13": ("service account creation or deletion",
                   (("CreateServiceAccount",), ("DeleteServiceAccount",)),
                   "Security Command Center's Event Threat Detection and Google's security "
                   "foundations blueprint both watch it: a new service account is the quietest "
                   "persistence an attacker can create, and a deleted one is a destroyed trail"),
    "GCP-LOG-14": ("service account key creation",
                   (("CreateServiceAccountKey",), ()),
                   "a user-managed key is a non-expiring credential that works from anywhere; "
                   "minting one is how a compromised identity survives a password reset, and "
                   "Google's security foundations blueprint alerts on it"),
    "GCP-LOG-15": ("Cloud Storage bucket deletion",
                   (("storage.buckets.delete",), ()),
                   "deleting a bucket destroys data and, for the buckets that hold exported logs, "
                   "the audit trail itself; the event is unrecoverable once the soft-delete window "
                   "passes"),
    "GCP-LOG-16": ("Cloud KMS key destruction, disablement or update",
                   (("cloudkms", "CryptoKey"),
                    ("DestroyCryptoKeyVersion", "DisableCryptoKeyVersion", "UpdateCryptoKey")),
                   "scheduling a key version for destruction or disabling it makes every disk, "
                   "bucket, table and secret encrypted under it unreadable, which is the "
                   "ransomware primitive in a cloud that encrypts everything with CMEK"),
    "GCP-LOG-17": ("organization policy changes",
                   (("OrgPolicy",), ()),
                   "an organization policy is the guardrail under every project (public access "
                   "prevention, key creation, external IPs, domain restriction); relaxing one is "
                   "the step before the misconfiguration it prevented, and Google's security "
                   "foundations blueprint alerts on it"),
    "GCP-LOG-18": ("IAM grants to allUsers or allAuthenticatedUsers",
                   (("SetIamPolicy",), ("allUsers", "allAuthenticatedUsers")),
                   "a binding to allUsers makes a bucket, function, secret or topic public in one "
                   "call; the Admin Activity log records the member in the binding delta, so the "
                   "exposure can be paged within a minute instead of found in a breach report"),
    "GCP-LOG-19": ("Compute Engine instance changes",
                   (("gce_instance", "compute.instances"),
                    ("compute.instances.insert", "compute.instances.delete",
                     "compute.instances.setMetadata", "compute.instances.setServiceAccount",
                     "compute.instances.setIamPolicy", "compute.instances.start",
                     "compute.instances.stop")),
                   "Prowler carries this pair: a new instance in a quiet project is a cryptominer "
                   "or a pivot host, and setMetadata is how an SSH key is planted on an existing "
                   "one"),
}

_D = [
    G.define("GCP-LOG-01", SECTION, "HIGH", G.LOGGING,
             "gcloud projects set-iam-policy <PROJECT> policy.json  # with auditConfigs for "
             "allServices: ADMIN_READ, DATA_READ, DATA_WRITE",
             "The project's audit configuration does not enable Data Access audit logs "
             "(ADMIN_READ, DATA_READ and DATA_WRITE) for all services, or it exempts "
             "members from them. Admin Activity logs are always on, but they record only "
             "configuration changes: who read which object, queried which table or fetched "
             "which secret is in the Data Access logs, which are off by default for most "
             "services. Without them a breach's blast radius cannot be measured, and an "
             "exempted member is an identity whose reads are deliberately unrecorded.",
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
             "No log sink exports every log entry (a sink with an empty filter) from the "
             "project or from an ancestor that includes it. Cloud Logging's own buckets hold "
             "logs for a default 30 days, in the project that generated them, under the "
             "project's own IAM; an attacker who owns the project can delete them or wait "
             "them out. A sink to a destination outside the project (a central log bucket, "
             "BigQuery or Pub/Sub in a locked-down project) is what makes the audit trail "
             "survive the compromise it records.",
             "Audit logs live only where the attacker already has control, for 30 days.",
             ("Create a central logging project and destination.",
              "Create an aggregated sink at the organization with --include-children and no "
              "filter: gcloud logging sinks create <SINK> <DESTINATION> --include-children "
              "--organization=<ORG>.",
              "Grant the sink's writer identity on the destination and verify entries arrive."),
             "log_sinks", "list log sinks"),
    G.define("GCP-LOG-03", SECTION, "LOW", G.LOG_PROTECT,
             "gcloud logging buckets update <BUCKET> --location=<LOC> --retention-days=365 "
             "--locked",
             "The log bucket's retention is not locked (or is below a year). Retention that "
             "can be shortened by anyone with logging.buckets.update is retention an "
             "attacker with that permission can erase; a locked bucket refuses to shorten "
             "or delete until every entry has aged out. For the bucket that holds the audit "
             "trail, locking is what turns a policy into a guarantee.",
             "Audit logs can be deleted early by anyone who can update the bucket.",
             ("Set the retention the organization requires: gcloud logging buckets update "
              "<BUCKET> --location=<LOC> --retention-days=365.",
              "Lock it, which is irreversible: add --locked.",
              "Apply to the central audit log bucket first."),
             "log_buckets", "list log buckets"),
    G.define("GCP-LOG-12", SECTION, "LOW", G.INVENTORY,
             "gcloud services enable cloudasset.googleapis.com --project=<PROJECT>",
             "The Cloud Asset Inventory API is not enabled on the project. Without it the "
             "project's resources, IAM policies and organization policies cannot be "
             "listed, searched or exported as a whole, and change history is not "
             "retained: the inventory that every posture tool, including this one, reads "
             "is missing for the project. Enabling the API has no cost and records history "
             "from the moment it is on.",
             "The project's assets cannot be inventoried or their history reconstructed.",
             ("Enable it: gcloud services enable cloudasset.googleapis.com --project=<PROJECT>.",
              "Grant roles/cloudasset.viewer to the scanning identity at the organization.",
              "Re-run the scan; the project's families then populate."),
             "enabled_services", "list enabled APIs"),
]
for _cid, (_what, _terms) in _METRIC_ALERTS.items():
    _D.append(G.define(
        _cid, SECTION, "LOW", G.MONITOR,
        "gcloud logging metrics create <METRIC> --description='<DESC>' "
        "--log-filter='<FILTER>' && gcloud alpha monitoring policies create --policy-from-file=<POLICY>",
        f"The project has no log-based metric watching {_what}, or no enabled alert policy "
        f"on that metric. Audit logs record the event, but a record nobody is notified of "
        f"is found only in the post-incident review; the metric-and-alert pair is what "
        f"turns the log line into a page to the on-call. CIS asks for this pair on each of "
        f"the control-plane changes an attacker makes to persist or to expand access, and "
        f"this one is among them. A metric whose filter does not cover the event, or an "
        f"alert that is disabled, counts as absent.",
        f"Nobody is notified when {_what} occur.",
        ("Create the metric with a filter covering the event (CIS GCP Foundations section 2 "
         "gives a reference filter): gcloud logging metrics create <METRIC> --log-filter='<FILTER>'.",
         "Create an alert policy on logging.googleapis.com/user/<METRIC> with a notification "
         "channel the on-call reads.",
         "Prefer doing this once in a central project over an aggregated sink."),
        "log_metrics", "list log-based metrics"))
for _cid, (_what, _terms, _why) in _BEYOND_CIS_ALERTS.items():
    _D.append(G.define(
        _cid, SECTION, "LOW", G.MONITOR,
        "gcloud logging metrics create <METRIC> --description='<DESC>' "
        "--log-filter='<FILTER>' && gcloud alpha monitoring policies create --policy-from-file=<POLICY>",
        f"The project has no log-based metric watching {_what}, or no enabled alert policy "
        f"on that metric. The Admin Activity audit log records the event whatever the "
        f"project's audit configuration, but a record nobody is notified of is found only in "
        f"the post-incident review. This pair is not in the CIS GCP Foundations set; it is "
        f"here because {_why}. A metric whose filter does not cover the event, or an alert "
        f"that is disabled, counts as absent.",
        f"Nobody is notified when {_what} occur.",
        ("Create the metric with a filter on the event's methodName (and resource type where "
         "it has one): gcloud logging metrics create <METRIC> --log-filter='<FILTER>'.",
         "Create an alert policy on logging.googleapis.com/user/<METRIC> with a notification "
         "channel the on-call reads.",
         "Prefer doing this once in a central project over an aggregated sink."),
        "log_metrics", "list log-based metrics"))
    _METRIC_ALERTS[_cid] = (_what, _terms)
_D += [
    G.define("GCP-LOG-20", SECTION, "LOW", G.LOG_PROTECT,
             "gcloud logging sinks update <SINK> <DESTINATION_IN_THE_ORGANIZATION> --project=<PROJECT>",
             "A log sink routes the project's logs to a destination in a project outside the "
             "scanned scope (under an organization scan: a project the organization does not "
             "hold). The logs of a project carry request payloads, identities, IP addresses "
             "and the audit trail of every administrative action; a sink is a standing export "
             "of all of that to wherever its destination lives, and a destination outside the "
             "organization is one the organization's IAM, VPC Service Controls and retention "
             "policies do not govern. An attacker with logging.sinks.create uses exactly this "
             "to siphon logs to a project they own. A legitimate central logging project is "
             "visible under the organization and passes there; under a narrower scan the "
             "finding says the export leaves the scope, and an organization scan settles it.",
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
             "retention; a customer-managed key lets the organization revoke access to the "
             "whole archive and audit every read of it through the KMS log, which regulated "
             "audit retention requires. The _Required bucket cannot be configured and is not "
             "judged.",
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
             "Everything that is not routed elsewhere by a sink lands in _Default, including "
             "Data Access audit logs and application logs; an intrusion found at the median "
             "dwell time has, with the 30-day default, no logs left from its first weeks, so "
             "the entry point and the first lateral moves cannot be reconstructed. Ninety days "
             "is the floor PCI DSS sets for immediately available history, and GCP-LOG-03's "
             "year-long locked retention is the target for the central audit bucket.",
             "Logs of an intrusion's first weeks are gone before it is found.",
             ("Raise the retention: gcloud logging buckets update _Default --location=global "
              "--retention-days=90 (or more).",
              "Route audit logs to a locked central bucket as well (GCP-LOG-02, GCP-LOG-03).",
              "Re-run the scan."),
             "log_buckets", "list log buckets"),
    G.define("GCP-LOG-23", SECTION, "MEDIUM", G.LOGGING,
             "gcloud logging sinks update _Default --clear-exclusions --project=<PROJECT>",
             "The project's _Default sink carries an active exclusion filter. An exclusion on "
             "_Default drops the matching log entries before they are stored anywhere: they "
             "do not reach the _Default bucket, cannot be queried, and are not counted by a "
             "log-based metric, so every alert in this section is blind to them. Exclusions "
             "are added to cut ingestion cost and are exactly how an attacker with "
             "logging.sinks.update silences the Data Access logs of the service they are "
             "reading from; a filter such as resource.type=gcs_bucket or severity<ERROR on "
             "_Default is a hole in the audit trail whoever added it.",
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


def _export_all(project: str, inv, snap: Snapshot):
    """A sink with an empty filter to a destination OUTSIDE the project, on the project
    itself or on an ancestor with includeChildren. A sink into the project's own bucket
    or dataset keeps the logs where the attacker already has control."""
    resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
    pid = snap.project_ids.get(project, "")
    own = [s for s in inv.get("log_sinks", []) if not str(G.prop(s, "filter") or "").strip()
           and not G.prop(s, "disabled")
           and _leaves_project(G.prop(s, "destination"), project, pid)]
    if own:
        return [("PASS", resource, f"sink {own[0].name} exports all logs to "
                                   f"{G.prop(own[0], 'destination')} | project {project}")]
    inherited = [s for s in inv.get("_hierarchy", [])
                 if not str(G.prop(s, "filter") or "").strip() and G.prop(s, "includeChildren")
                 and not G.prop(s, "disabled")]
    if inherited:
        return [("PASS", resource, f"ancestor sink {inherited[0].name} exports all logs with "
                                   f"includeChildren | project {project}")]
    return [("FAIL", resource, f"no sink exports every log entry | project {project}")]


def _covers(filter_text: str, groups) -> bool:
    f = filter_text or ""
    for group in groups:
        if group and not any(term in f for term in group):
            return False
    return True


def _metric_alert(cid: str):
    what, groups = _METRIC_ALERTS[cid]

    def check(project: str, inv, snap: Snapshot):
        resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
        metrics = [m for m in inv.get("log_metrics", [])
                   if _covers(str(G.prop(m, "filter") or ""), groups)]
        if not metrics:
            return [("FAIL", resource, f"no log-based metric watches {what} | project {project}")]
        names = {str(G.prop(m, "name") or m.name) for m in metrics}
        for a in inv.get("alert_policies", []):
            if not G.prop(a, "enabled", default=True):
                continue
            for c in G.prop(a, "conditions") or []:
                flt = str((c.get("conditionThreshold") or c.get("conditionAbsent") or
                           c.get("conditionMatchedLog") or {}).get("filter") or "")
                if any(re.search(r"logging\.googleapis\.com/user/" + re.escape(n) + r"(?![\w\-])", flt)
                       for n in names):
                    return [("PASS", resource,
                             f"metric {sorted(names)[0]} with enabled alert | project {project}")]
        return [("FAIL", resource,
                 f"metric watches {what} but no enabled alert reads it | project {project}")]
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
