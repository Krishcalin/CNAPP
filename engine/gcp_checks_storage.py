"""GCP Cloud Storage checks: bucket access controls, protection settings and encryption.

Read from Cloud Asset Inventory: ``buckets`` (the bucket resource) and ``bucket_iam`` (its
IAM policy). A bucket's public exposure is judged on its IAM policy; the account-level
settings that would have prevented it (uniform bucket-level access, public access
prevention) are judged on the resource. Both are reported, because the first is the
exposure and the second is why it could happen.
"""
from __future__ import annotations

from typing import Tuple

from engine import gcp_checks_org as ORG
from engine import gcp_common as G
from engine.gcp_inventory import AssetRecord, Snapshot, normalize

SECTION = "GCP-STORAGE"

_D = [
    G.define("GCP-STG-01", SECTION, "HIGH", G.PUBLIC_DATA,
             "gcloud storage buckets remove-iam-policy-binding gs://<BUCKET> --member=allUsers "
             "--role=roles/storage.objectViewer",
             "The bucket's IAM policy grants a role to allUsers or allAuthenticatedUsers. With "
             "objectViewer every object is readable by anyone on the internet (or by any "
             "Google account); with legacyBucketReader the listing is; with objectCreator or "
             "an admin role anyone can write or delete. Public buckets are the most common "
             "cloud data breach there is, and in GCP a bucket is public the moment one "
             "binding says so, regardless of what the organization intended for it.",
             "Every object in the bucket is readable, or writable, by anyone.",
             ("Read the policy: gcloud storage buckets get-iam-policy gs://<BUCKET>.",
              "Remove each public binding: gcloud storage buckets remove-iam-policy-binding "
              "gs://<BUCKET> --member=allUsers --role=<ROLE> (and allAuthenticatedUsers).",
              "Enforce public access prevention on the bucket (GCP-STG-03) and the organization "
              "policy storage.publicAccessPrevention so it cannot recur, then review the "
              "bucket's data access logs for reads while it was public."),
             "bucket_iam", "read the IAM policies of buckets"),
    G.define("GCP-STG-02", SECTION, "MEDIUM", G.AUTHZ,
             "gcloud storage buckets update gs://<BUCKET> --uniform-bucket-level-access",
             "The bucket does not enforce uniform bucket-level access, so object ACLs are "
             "still evaluated beside IAM. An object can then be made public by its own ACL "
             "without any change to the bucket's IAM policy, which is where every audit "
             "looks. Two permission systems on one bucket is how a bucket that passes a "
             "policy review still serves public objects.",
             "Objects can be exposed by ACLs that IAM reviews never see.",
             ("Check the setting: gcloud storage buckets describe gs://<BUCKET> "
              "--format='value(iamConfiguration.uniformBucketLevelAccess.enabled)'.",
              "Enable it: gcloud storage buckets update gs://<BUCKET> --uniform-bucket-level-access "
              "(object ACLs stop applying; grant equivalent IAM roles first).",
              "Enforce the organization policy storage.uniformBucketLevelAccess for new buckets."),
             "buckets", "list buckets"),
    G.define("GCP-STG-03", SECTION, "MEDIUM", G.PUBLIC_DATA,
             "gcloud storage buckets update gs://<BUCKET> --public-access-prevention",
             "Public access prevention is not enforced on the bucket. Enforced, it refuses any "
             "IAM binding or ACL that would make the bucket or its objects public, whoever "
             "makes it and whatever the intent. Inherited means the bucket relies on the "
             "organization policy storage.publicAccessPrevention on its project or an "
             "ancestor; this check judges that policy as GCP-ORG-06 does, so an inherited "
             "bucket under an enforced policy passes, one under a policy explicitly not "
             "enforced fails, and one whose policy this scan cannot establish is a WARN. "
             "Enforcing it on the bucket as well is what still protects it if the policy "
             "is later removed or exempted.",
             "A single misplaced binding can publish the bucket's objects.",
             ("Check: gcloud storage buckets describe gs://<BUCKET> "
              "--format='value(iamConfiguration.publicAccessPrevention)'.",
              "Enforce it: gcloud storage buckets update gs://<BUCKET> --public-access-prevention.",
              "Set the organization policy storage.publicAccessPrevention so every bucket "
              "inherits it."),
             "buckets", "list buckets"),
    G.define("GCP-STG-04", SECTION, "LOW", G.RECOVERY,
             "gcloud storage buckets update gs://<BUCKET> --versioning",
             "Object versioning is off. Without it an overwrite or delete, by a mistaken "
             "job, a compromised identity or ransomware, is final: the previous content is "
             "gone the moment the request succeeds. Versioning keeps the noncurrent "
             "generation so the object can be restored, and with a lifecycle rule the cost "
             "is bounded. For a bucket that holds anything that cannot be regenerated, this "
             "is the difference between an incident and a loss.",
             "Overwritten or deleted objects cannot be recovered.",
             ("Enable versioning: gcloud storage buckets update gs://<BUCKET> --versioning.",
              "Add a lifecycle rule to expire noncurrent versions after the retention the "
              "data needs.",
              "Consider a retention policy (GCP-STG-06) for data that must not be altered."),
             "buckets", "list buckets"),
    G.define("GCP-STG-05", SECTION, "LOW", G.LOGGING,
             "gcloud storage buckets update gs://<BUCKET> --log-bucket=<LOG_BUCKET>",
             "The bucket has neither usage logging to a log bucket nor (what Google now "
             "recommends instead) is it evident that Data Access audit logs cover it. Without "
             "access records there is no way to say which objects were read while a binding "
             "was public, by whom, or when; an exposure can only be presumed total. Data "
             "Access logs for storage.googleapis.com, or legacy usage logs, make an exposure "
             "measurable.",
             "Object reads and writes leave no record the organization holds.",
             ("Prefer enabling Data Access audit logs for Cloud Storage on the project "
              "(GCP-LOG-01 covers the audit configuration).",
              "Or set usage logging: gcloud storage buckets update gs://<BUCKET> "
              "--log-bucket=<LOG_BUCKET> --log-object-prefix=<PREFIX>.",
              "Retain the logs for the period the organization's policy requires."),
             "buckets", "list buckets"),
    G.define("GCP-STG-06", SECTION, "LOW", G.AT_REST,
             "gcloud storage buckets update gs://<BUCKET> --default-encryption-key=<KMS_KEY>",
             "The bucket has no customer-managed default encryption key. Google encrypts "
             "every object with Google-managed keys, so this is not a plaintext finding; it "
             "is a control finding. A CMEK lets the organization revoke access to the data by "
             "disabling the key, log every use of it, enforce separation between storage "
             "administrators and key administrators, and meet regulations that require the "
             "customer to hold the key. For regulated or crown-jewel data that control is "
             "the requirement; for the rest it is a choice this check makes visible.",
             "The organization cannot revoke, audit or control the key protecting the data.",
             ("Create a key ring and key in the bucket's location: gcloud kms keys create ...",
              "Grant the Cloud Storage service agent roles/cloudkms.cryptoKeyEncrypterDecrypter "
              "on the key, then set it: gcloud storage buckets update gs://<BUCKET> "
              "--default-encryption-key=<KMS_KEY>.",
              "Existing objects stay under their current key; rewrite them if the data requires."),
             "buckets", "list buckets"),
    G.define("GCP-STG-07", SECTION, "LOW", G.INTEGRITY,
             "gcloud storage buckets update gs://<BUCKET> --retention-period=<DURATION> "
             "&& gcloud storage buckets update gs://<BUCKET> --lock-retention-period",
             "The bucket holds a retention policy that is not locked, or none at all. An "
             "unlocked retention policy can be shortened or removed by anyone with bucket "
             "update permission, so it protects against accidents but not against an "
             "attacker or an insider with that permission. For audit logs, backups and "
             "records whose integrity matters, a locked policy is the only setting Google "
             "itself cannot undo before the period ends.",
             "Retained objects can be deleted early by anyone who can update the bucket.",
             ("Decide the retention the data needs and set it: gcloud storage buckets update "
              "gs://<BUCKET> --retention-period=<DURATION>.",
              "Lock it once confident, because locking is irreversible: gcloud storage "
              "buckets update gs://<BUCKET> --lock-retention-period.",
              "Apply this to log and backup buckets first."),
             "buckets", "list buckets"),
    G.define("GCP-STG-08", SECTION, "HIGH", G.PUBLIC_DATA,
             "gcloud storage buckets update gs://<BUCKET> --uniform-bucket-level-access",
             "The bucket's legacy ACL, or its default object ACL, grants allUsers or "
             "allAuthenticatedUsers an entry. ACLs are the pre-IAM permission system and are "
             "still evaluated when uniform bucket-level access is off; a public READER entry "
             "on the default object ACL makes every object uploaded from now on public at "
             "the moment it lands, without any IAM binding changing, which is why an IAM "
             "review of the bucket can come back clean while the objects are public.",
             "Objects are, or become on upload, readable by anyone through an ACL no IAM review shows.",
             ("Read both ACLs: gcloud storage buckets describe gs://<BUCKET> "
              "--format='json(acl,defaultObjectAcl)'.",
              "Switch the bucket to uniform bucket-level access, which stops ACLs being "
              "evaluated: gcloud storage buckets update gs://<BUCKET> --uniform-bucket-level-access.",
              "Grant the needed access through IAM roles and review objects uploaded while the "
              "default ACL was public."),
             "buckets", "list buckets"),
    G.define("GCP-STG-09", SECTION, "LOW", G.CONFIG,
             "gcloud storage buckets update gs://<BUCKET> --lifecycle-file=lifecycle.json",
             "The bucket has object versioning on but no lifecycle rule, so every overwritten "
             "and deleted object's noncurrent generation is kept forever. Versioning without "
             "a lifecycle is how a bucket grows without bound and why versioning gets turned "
             "off in a cost review, which removes the recovery protection it was meant to "
             "give. A rule that deletes noncurrent versions after the retention the data "
             "needs keeps versioning affordable and therefore kept on.",
             "Versioning becomes a cost problem and is switched off, losing recoverability.",
             ("Write a lifecycle rule with a Delete action on noncurrent versions older than "
              "the recovery window (condition numNewerVersions or daysSinceNoncurrentTime).",
              "Apply it: gcloud storage buckets update gs://<BUCKET> --lifecycle-file=lifecycle.json.",
              "Re-run the scan."),
             "buckets", "list buckets"),
    G.define("GCP-STG-10", SECTION, "LOW", G.RECOVERY,
             "gcloud storage buckets update gs://<BUCKET> --soft-delete-duration=7d",
             "Soft delete is disabled on the bucket (retention duration 0). Soft delete keeps a "
             "deleted or overwritten object recoverable for the configured window regardless "
             "of versioning, which is the control against a mistaken or malicious bulk "
             "delete; Google enables a 7-day default on new buckets and this one has opted "
             "out, so a deletion here is final the moment it succeeds.",
             "Deleted objects cannot be restored.",
             ("Set a soft-delete window: gcloud storage buckets update gs://<BUCKET> "
              "--soft-delete-duration=7d (up to 90 days).",
              "Budget for the retained storage, which is billed.",
              "Pair it with versioning (GCP-STG-04) for data that cannot be regenerated."),
             "buckets", "list buckets"),
    G.define("GCP-STG-11", SECTION, "LOW", G.LOG_PROTECT,
             "gcloud storage buckets update gs://<BUCKET> --log-bucket=<SEPARATE_LOG_BUCKET>",
             "The bucket writes its usage logs to itself. An identity that can delete the "
             "bucket's objects can then delete the record of having done so, and a public "
             "binding on the bucket publishes its own access log, which names every reader "
             "and their addresses. Logs belong in a bucket with its own, tighter, policy and "
             "a locked retention.",
             "The bucket's access log can be deleted or read by whoever can touch the bucket.",
             ("Create a dedicated log bucket with a locked retention policy (GCP-STG-07).",
              "Point the bucket's logging at it: gcloud storage buckets update gs://<BUCKET> "
              "--log-bucket=<SEPARATE_LOG_BUCKET>.",
              "Grant the Cloud Storage service account objectCreator on the log bucket only."),
             "buckets", "list buckets"),
    G.define("GCP-STG-12", SECTION, "MEDIUM", G.PUBLIC_DATA,
             "gcloud storage buckets update gs://<BUCKET> --clear-web-main-page-suffix "
             "--clear-web-error-page",
             "The bucket is configured as a static website (a main page suffix or error page "
             "is set). Website configuration only works when the objects are public, so it "
             "declares the intent to serve the bucket's contents to the internet; with that "
             "intent in place a later upload of anything private, a backup or an export, is "
             "published too. A bucket that serves a website should hold the website and "
             "nothing else, behind a load balancer with Cloud CDN and Cloud Armor rather than "
             "the bucket's own public binding.",
             "The bucket is meant to be public, so anything placed in it is published.",
             ("Confirm the bucket holds only the static site's files.",
              "Serve the site through an external HTTPS load balancer with a backend bucket, "
              "and clear the website configuration if the bucket should not be public: gcloud "
              "storage buckets update gs://<BUCKET> --clear-web-main-page-suffix --clear-web-error-page.",
              "Enforce public access prevention on every other bucket (GCP-STG-03)."),
             "buckets", "list buckets"),
    G.define("GCP-STG-13", SECTION, "LOW", G.INVENTORY,
             "gcloud storage buckets update gs://<BUCKET> --update-labels=owner=<TEAM>,data=<CLASS>",
             "The bucket carries no labels. Labels are how an estate records who owns a "
             "bucket and what class of data it holds, which is what every other finding on "
             "the bucket needs to be routed and prioritised: a public bucket labelled "
             "data=public is a website, one labelled data=confidential is an incident. "
             "Without labels, the attack-path and ownership layers cannot tell the two apart "
             "and neither can the person reading the report.",
             "Findings on the bucket cannot be routed to an owner or weighed by its data class.",
             ("Agree a label vocabulary (owner, data classification, environment).",
              "Apply it: gcloud storage buckets update gs://<BUCKET> --update-labels=owner=<TEAM>,data=<CLASS>.",
              "Enforce it on creation with an organization policy or IaC validation."),
             "buckets", "list buckets"),
    G.define("GCP-STG-14", SECTION, "CRITICAL", G.PUBLIC_DATA,
             "gcloud storage buckets remove-iam-policy-binding gs://<BUCKET> --member=allUsers "
             "--role=roles/storage.objectCreator",
             "The bucket's IAM policy grants a role that WRITES (objectCreator, objectUser, "
             "objectAdmin, legacyBucketWriter, legacyBucketOwner, admin) to allUsers or "
             "allAuthenticatedUsers. Beyond the read exposure GCP-STG-01 reports, anyone can "
             "upload, overwrite or delete objects: a website bucket becomes a malware host, a "
             "data bucket is wiped or poisoned, and a bucket that feeds a pipeline injects "
             "whatever the attacker chooses into it. Public write is the most severe binding "
             "a bucket can carry.",
             "Anyone can write to, overwrite or delete the bucket's objects.",
             ("Remove the public write binding immediately: gcloud storage buckets "
              "remove-iam-policy-binding gs://<BUCKET> --member=allUsers --role=<ROLE>.",
              "Inventory the bucket for objects written while it was open and treat them as "
              "untrusted.",
              "Enforce public access prevention (GCP-STG-03) and review the pipeline that "
              "reads from the bucket."),
             "bucket_iam", "read the IAM policies of buckets"),
]
DEFS = {d.id: d for d in _D}


def _public(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    pub = G.public_roles(rec.iam)
    if pub:
        return "FAIL", "public bindings: " + ", ".join(f"{m} as {r}" for r, m in pub)
    return "PASS", "no public binding"


def _ubla(rec: AssetRecord) -> Tuple[str, str]:
    v = G.prop(rec, "iamConfiguration", "uniformBucketLevelAccess", "enabled")
    return G.flag(v is not None, not bool(v), fail="uniform bucket-level access disabled",
                  ok="uniform bucket-level access enabled",
                  unstated="iamConfiguration.uniformBucketLevelAccess not stated")


# STG-03 judges an ``inherited`` bucket by its project's organization policy, so it needs
# the snapshot; bound at evaluate time, as the logging checks bind theirs.
_SNAPSHOT: dict = {"snap": None, "org_policies": None}


def bind(snap: Snapshot) -> None:
    """Called by ``gcp_checks.evaluate`` before any check runs."""
    _SNAPSHOT["snap"] = snap
    _SNAPSHOT["org_policies"] = None


def _org_policies(snap: Snapshot) -> list:
    """The snapshot's organization policies as records, normalised once per bind."""
    if _SNAPSHOT["org_policies"] is None:
        only = Snapshot(scope_uid=snap.scope_uid, rows={"org_policies": snap.rows.get("org_policies", [])})
        _SNAPSHOT["org_policies"] = list(normalize(only).get("org_policies", []))
    return _SNAPSHOT["org_policies"]


def _pap(rec: AssetRecord) -> Tuple[str, str]:
    """Enforced on the bucket: PASS. ``inherited`` (``unspecified`` is its former name):
    the bucket takes ``storage.publicAccessPrevention`` from its project's chain, judged by
    the organization-policy walk and the recorded effective policy that GCP-ORG-06 and the
    access graph use (R-74): enforced there is a PASS, explicitly not enforced a FAIL, not
    established a WARN."""
    v = G.prop(rec, "iamConfiguration", "publicAccessPrevention")
    if v is None:
        return "WARN", "iamConfiguration.publicAccessPrevention not stated"
    if str(v) == "enforced":
        return "PASS", "public access prevention enforced"
    if str(v) not in ("inherited", "unspecified"):
        return "FAIL", f"public access prevention is {v}"
    snap = _SNAPSHOT["snap"]
    if snap is None:
        return "WARN", (f"public access prevention is {v}, and the organization policy it inherits "
                        f"was not available to this check")
    if "org_policies" in snap.gaps:
        return "WARN", (f"public access prevention is {v}, and the organization policies could not "
                        f"be read: {snap.gaps['org_policies']}")
    enforced, how = ORG.public_access_prevention(snap, _org_policies(snap), rec.project)
    if enforced is True:
        return "PASS", f"public access prevention is {v}: {how}"
    if enforced is False:
        return "FAIL", f"public access prevention is {v}, and {how}"
    return "WARN", f"public access prevention is {v}, and {how}"


def _versioning(rec: AssetRecord) -> Tuple[str, str]:
    v = G.prop(rec, "versioning", "enabled")
    if v is None:
        return "FAIL", "versioning not configured"
    return ("PASS", "versioning enabled") if bool(v) else ("FAIL", "versioning disabled")


def _logging(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "logging", "logBucket"):
        return "PASS", "usage logging to " + str(G.prop(rec, "logging", "logBucket"))
    return "FAIL", "no usage logging configured"


def _cmek(rec: AssetRecord) -> Tuple[str, str]:
    if G.prop(rec, "encryption", "defaultKmsKeyName"):
        return "PASS", "customer-managed default key"
    return "FAIL", "Google-managed encryption only"


def _retention(rec: AssetRecord) -> Tuple[str, str]:
    pol = G.prop(rec, "retentionPolicy")
    if not pol:
        return "FAIL", "no retention policy"
    if pol.get("isLocked"):
        return "PASS", "retention policy locked"
    return "FAIL", "retention policy not locked"


WRITE_ROLES = ("roles/storage.objectCreator", "roles/storage.objectUser",
               "roles/storage.objectAdmin", "roles/storage.legacyBucketWriter",
               "roles/storage.legacyBucketOwner", "roles/storage.admin")


def _acl_public(rec: AssetRecord) -> Tuple[str, str]:
    acl = G.prop(rec, "acl")
    default = G.prop(rec, "defaultObjectAcl")
    if acl is None and default is None:
        if G.prop(rec, "iamConfiguration", "uniformBucketLevelAccess", "enabled"):
            return "PASS", "uniform bucket-level access (ACLs not evaluated)"
        return "WARN", "acl and defaultObjectAcl not stated"
    hits = []
    for kind, entries in (("acl", acl), ("defaultObjectAcl", default)):
        for e in entries or []:
            if str(e.get("entity") or "") in G.PUBLIC_MEMBERS:
                hits.append(f"{kind}: {e.get('entity')} {e.get('role')}")
    if hits:
        return "FAIL", "public ACL entries: " + "; ".join(hits)
    return "PASS", "no public ACL entry"


def _lifecycle(rec: AssetRecord) -> Tuple[str, str]:
    if not G.prop(rec, "versioning", "enabled"):
        return "PASS", "versioning off (lifecycle not required by this check)"
    rules = G.prop(rec, "lifecycle", "rule") or []
    if rules:
        return "PASS", f"{len(rules)} lifecycle rule(s)"
    return "FAIL", "versioned bucket with no lifecycle rule"


def _soft_delete(rec: AssetRecord) -> Tuple[str, str]:
    pol = G.prop(rec, "softDeletePolicy")
    if pol is None:
        return "WARN", "softDeletePolicy not stated"
    secs = str(pol.get("retentionDurationSeconds") or "0").rstrip("s")
    try:
        n = float(secs)
    except ValueError:
        return "WARN", f"retentionDurationSeconds {secs} not understood"
    return ("PASS", f"soft delete {int(n // 86400)} days") if n > 0 else ("FAIL", "soft delete disabled")


def _logs_to_self(rec: AssetRecord) -> Tuple[str, str]:
    target = G.prop(rec, "logging", "logBucket")
    if not target:
        return "PASS", "no usage logging (GCP-STG-05 reports that)"
    if str(target) == str(G.prop(rec, "name") or rec.name):
        return "FAIL", "usage logs written to the bucket itself"
    return "PASS", f"usage logs written to {target}"


def _website(rec: AssetRecord) -> Tuple[str, str]:
    web = G.prop(rec, "website") or {}
    if web.get("mainPageSuffix") or web.get("notFoundPage"):
        return "FAIL", "static website configuration set"
    return "PASS", "no website configuration"


def _labels(rec: AssetRecord) -> Tuple[str, str]:
    labels = G.prop(rec, "labels")
    if labels:
        return "PASS", f"{len(labels)} label(s)"
    return "FAIL", "no labels"


def _public_write(rec: AssetRecord) -> Tuple[str, str]:
    if not rec.iam:
        return "WARN", "IAM policy not stated by Cloud Asset Inventory"
    bad = [(r, m) for r, m in G.public_roles(rec.iam) if r in WRITE_ROLES]
    if bad:
        return "FAIL", "public write: " + ", ".join(f"{m} as {r}" for r, m in bad)
    return "PASS", "no public write binding"


CHECKS = {
    "GCP-STG-01": ("bucket_iam", _public),
    "GCP-STG-02": ("buckets", _ubla),
    "GCP-STG-03": ("buckets", _pap),
    "GCP-STG-04": ("buckets", _versioning),
    "GCP-STG-05": ("buckets", _logging),
    "GCP-STG-06": ("buckets", _cmek),
    "GCP-STG-07": ("buckets", _retention),
    "GCP-STG-08": ("buckets", _acl_public),
    "GCP-STG-09": ("buckets", _lifecycle),
    "GCP-STG-10": ("buckets", _soft_delete),
    "GCP-STG-11": ("buckets", _logs_to_self),
    "GCP-STG-12": ("buckets", _website),
    "GCP-STG-13": ("buckets", _labels),
    "GCP-STG-14": ("bucket_iam", _public_write),
}
PROJECT_CHECKS = {}


def register():
    return DEFS, CHECKS, PROJECT_CHECKS
