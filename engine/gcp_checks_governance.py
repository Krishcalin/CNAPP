"""GCP checks that read beyond Cloud Asset Inventory (``engine/gcp_reads``) or across its
VPC Service Controls families: Access Approval (CIS GCP 2.16), the Workspace directory's
2-step verification (CIS 1.3) and super administrators used for Cloud administration (CIS
1.1.2), and the perimeters around classified data.

Three-state like every GCP check, with one more honest state: a declared read that did not
run (no source on the session, or the Workspace read not opted into) is a WARN that names
what would make it run, never a PASS and never an INFO that reads as "nothing here".
"""
from __future__ import annotations

from typing import Dict, List, Mapping, Optional, Set, Tuple

from engine import aws_checkdef as D
from engine import gcp_common as G
from engine.gcp_inventory import AssetRecord, Snapshot

SECTION = "GCP-GOVERNANCE"

#: The service a classified store's reads go through, for the perimeter that restricts it.
STORE_SERVICES = {"storage.googleapis.com/Bucket": "storage.googleapis.com",
                  "bigquery.googleapis.com/Dataset": "bigquery.googleapis.com",
                  "sqladmin.googleapis.com/Instance": "sqladmin.googleapis.com",
                  "secretmanager.googleapis.com/Secret": "secretmanager.googleapis.com"}
#: The roles a super administrator must not also hold on the Cloud hierarchy (CIS 1.1.2).
_CLOUD_ADMIN_ROLES = ("roles/owner", "roles/editor", "roles/resourcemanager.organizationAdmin",
                      "roles/resourcemanager.folderAdmin", "roles/resourcemanager.projectIamAdmin",
                      "roles/iam.securityAdmin", "roles/billing.admin")


def _cis(cid: str, compliance: Mapping[str, str]) -> Mapping[str, str]:
    homes = G._CIS_HOMES
    return {**compliance, "CIS-GCP": homes[cid]} if cid in homes else dict(compliance)


def _perm(action: str, why: str) -> D.Perm:
    return D.Perm(action, why, provider="gcp")


_PROJECTS = G.perm("projects", "list the projects whose settings are read")
_APPROVAL = _perm("accessapproval.settings.get",
                  "read each project's Access Approval settings: whether Google support and "
                  "engineering access to the project's data needs the customer's approval; "
                  "declining leaves GCP-GOV-01 NOT EVALUATED, never passed")
_DIRECTORY = _perm("admin.directory.users.list",
                   "list the Workspace directory's users (2-step verification, super admin), "
                   "through domain-wide delegation of the scanner account to an admin subject "
                   "the connection names; declining leaves the identity checks NOT EVALUATED")

DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    D.CheckDef(
        id="GCP-GOV-01", section=SECTION, severity="MEDIUM", compliance=_cis("GCP-GOV-01", G.PRIV_USE),
        remediation="gcloud access-approval settings update --project=<PROJECT> "
                    "--enrolled_services=all --notification_emails=<EMAIL>",
        risk="The project is not enrolled in Access Approval. When Google support or "
             "engineering needs to access the project's data to resolve a case, the access "
             "goes ahead without the customer's explicit approval. Access Transparency logs the "
             "access afterwards. Access Approval is the control that requires a person to "
             "decide before it. CIS Google Cloud Platform Foundation Benchmark 2.16 asks for it on "
             "every project holding regulated or sensitive data.",
        impact="Provider access to the project's data without the customer's approval.",
        steps=("Enroll the project: gcloud access-approval settings update --project=<PROJECT> "
               "--enrolled_services=all --notification_emails=<EMAIL>.",
               "Prefer enrolling at the organization or folder so new projects inherit it, and "
               "send the notifications to a monitored mailbox or Pub/Sub topic."),
        permissions=_PROJECTS + (_APPROVAL,), provider="gcp"),
    D.CheckDef(
        id="GCP-GOV-02", section=SECTION, severity="HIGH", compliance=_cis("GCP-GOV-02", G.AUTHZ),
        remediation="gcloud identity groups memberships list --group-email=<GROUP>  # then enforce "
                    "2-step verification in the Admin console: Security > Authentication > 2-step "
                    "verification > Enforcement",
        risk="A human account in the Workspace or Cloud Identity directory is not enrolled in "
             "2-step verification. Every IAM binding to a user is only as strong as that "
             "user's sign-in. A password alone is the credential most often phished, "
             "reused and sold. CIS Google Cloud Platform Foundation Benchmark 1.3 asks that "
             "multi-factor authentication be enforced for every human account that reaches "
             "Google Cloud.",
        impact="A phished or reused password is enough to act as a Cloud identity.",
        steps=("Enforce 2-step verification for every organizational unit in the Admin console "
               "(Security > Authentication > 2-step verification), with an enrollment period "
               "that ends.",
               "Suspend or archive accounts that are no longer in use rather than leaving them "
               "unenrolled."),
        permissions=_PROJECTS + (_DIRECTORY,), provider="gcp"),
    D.CheckDef(
        id="GCP-GOV-03", section=SECTION, severity="HIGH", compliance=_cis("GCP-GOV-03", G.PRIV_ACCOUNTS),
        remediation="gcloud organizations remove-iam-policy-binding <ORG> --member=user:<SUPER_ADMIN> "
                    "--role=roles/owner",
        risk="A Workspace super administrator also holds an administrative role on the Google "
             "Cloud hierarchy. The super administrator can reset any user's password and "
             "recover the organization, so it is the account an attacker wants most. Using it "
             "for daily Cloud administration exposes it on every console session and "
             "every token. CIS Google Cloud Platform Foundation Benchmark 1.1.2 asks that the "
             "super-admin account not be used for Google Cloud administration.",
        impact="Compromise of one account is compromise of the directory and the Cloud estate.",
        steps=("Give Cloud administrators their own accounts with the Cloud roles they need, and "
               "remove the Cloud bindings from the super-admin accounts.",
               "Use super-admin accounts only for break-glass (emergency) access, with hardware "
               "security keys and monitored sign-ins."),
        permissions=G.perm("resource_manager_iam", "read the hierarchy's IAM bindings") + (_DIRECTORY,),
        provider="gcp"),
    D.CheckDef(
        id="GCP-VPCSC-01", section=SECTION, severity="MEDIUM", compliance=_cis("GCP-VPCSC-01", G.BOUNDARY),
        remediation="gcloud access-context-manager perimeters update <PERIMETER> "
                    "--add-resources=projects/<PROJECT_NUMBER> --add-restricted-services=<SERVICE>",
        risk="A data store labelled as classified is in a project no VPC Service Controls "
             "perimeter protects for its service. A perimeter is the control that stops a "
             "stolen credential, a misconfigured binding or a public ACL from being enough. "
             "Requests from outside it are refused, whatever IAM says. Without one, nothing "
             "else limits the identity paths and public settings the other checks report. "
             "With one, the classified data has an enforced boundary.",
        impact="Classified data is protected by IAM alone.",
        steps=("Put the project in a perimeter that restricts the store's service "
               "(storage.googleapis.com, bigquery.googleapis.com, sqladmin.googleapis.com, "
               "secretmanager.googleapis.com), in dry-run first to read the violations.",
               "Add ingress rules for the identities and networks that legitimately reach it, "
               "then enforce."),
        permissions=G.perm("service_perimeters", "list the VPC Service Controls perimeters")
        + G.perm("buckets", "list the stores whose labels classify them"), provider="gcp"),
    D.CheckDef(
        id="GCP-VPCSC-02", section=SECTION, severity="LOW", compliance=_cis("GCP-VPCSC-02", G.BOUNDARY),
        remediation="gcloud access-context-manager perimeters dry-run enforce <PERIMETER>",
        risk="A VPC Service Controls perimeter exists only as a dry-run configuration. It logs "
             "what it would have refused and refuses nothing. A dry run is the right first "
             "step, but it is wrong as a permanent state. A perimeter left in dry run for "
             "months enforces nothing, but every report counts it as a control.",
        impact="A boundary that logs and does not enforce.",
        steps=("Review the dry-run violations in the audit logs and add the ingress and egress "
               "rules they show are needed.",
               "Enforce: gcloud access-context-manager perimeters dry-run enforce <PERIMETER>."),
        permissions=G.perm("service_perimeters", "list the VPC Service Controls perimeters"),
        provider="gcp"),
)}


# ── the reads ────────────────────────────────────────────────────────────────────────
def _read_rows(snap: Snapshot, name: str) -> Optional[List[dict]]:
    return (getattr(snap, "reads", None) or {}).get(name)


def _access_approval(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    resource = f"//cloudresourcemanager.googleapis.com/projects/{project}"
    rows = _read_rows(snap, "access_approval_settings")
    if rows is None:
        return [("WARN", resource, "Access Approval settings not read: the session has no API read "
                                   "source (grant accessapproval.settings.get and scan through the hub)")]
    row = next((r for r in rows if r.get("target") == project), None)
    if row is None or "item" not in row:
        why = (row or {}).get("gap") or "no answer recorded for this project"
        return [("WARN", resource, f"Access Approval settings could not be read: {why}")]
    s = row["item"] or {}
    services = [str((e or {}).get("cloudProduct") or "") for e in (s.get("enrolledServices") or [])]
    inherited = bool(s.get("enrolledAncestor")) or bool(s.get("ancestorsEnrolledServices"))
    if services or inherited:
        where = "inherited from an ancestor" if (inherited and not services) else ", ".join(services)
        return [("PASS", resource, f"Access Approval enrolled ({where})")]
    return [("FAIL", resource, "Access Approval not enrolled for any service")]


def _workspace_rows(snap: Snapshot) -> Tuple[Optional[dict], str]:
    rows = _read_rows(snap, "workspace_users")
    if rows is None:
        return None, ("the Workspace directory is not read: the connection carries no "
                      "workspace_customer_id and workspace_admin_subject (an opt-in read through "
                      "domain-wide delegation)")
    row = rows[0] if rows else None
    if row is None or "items" not in row:
        return None, f"the Workspace directory could not be read: {(row or {}).get('gap') or 'no answer'}"
    return row, ""


def _active(u: Mapping) -> bool:
    return not u.get("suspended") and not u.get("archived")


def _two_step(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    """One row per organizational unit (2-step verification is enforced per unit in the
    Admin console), emitted for the first project only: the directory is the
    organization's, and a many-project scope must not repeat it."""
    if project != (snap.projects[0] if snap.projects else project):
        return []
    row, why = _workspace_rows(snap)
    customer = f"//admin.googleapis.com/customers/{(row or {}).get('target', 'unknown')}"
    if row is None:
        return [("WARN", customer, f"2-step verification not established: {why}")]
    units: Dict[str, List[Mapping]] = {}
    for u in row["items"]:
        if isinstance(u, Mapping) and _active(u):
            units.setdefault(str(u.get("orgUnitPath") or "/"), []).append(u)
    if not units:
        return [("WARN", customer, "the directory lists no active user; the read may be scoped to a "
                                   "subset of the customer")]
    out = []
    for path, users in sorted(units.items()):
        resource = f"{customer}/orgUnits{path if path.startswith('/') else '/' + path}"
        missing = sorted(str(u.get("primaryEmail") or u.get("id") or "") for u in users
                         if not u.get("isEnrolledIn2Sv"))
        if missing:
            shown = ", ".join(missing[:10]) + (f" and {len(missing) - 10} more" if len(missing) > 10 else "")
            out.append(("FAIL", resource, f"{len(missing)} of {len(users)} active user(s) in {path} not "
                                          f"enrolled in 2-step verification: {shown}"))
        else:
            unenforced = sum(1 for u in users if u.get("isEnforcedIn2Sv") is False)
            note = f"; {unenforced} enrolled but not enforced" if unenforced else ""
            out.append(("PASS", resource, f"every one of {len(users)} active user(s) in {path} is enrolled "
                                          f"in 2-step verification{note}"))
    return out


def _super_admins(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    """One row per super administrator, for the first project only (the directory is the
    organization's): FAIL where the account also holds a Cloud administrative role on the
    hierarchy this scan sees."""
    if project != (snap.projects[0] if snap.projects else project):
        return []
    row, why = _workspace_rows(snap)
    customer = f"//admin.googleapis.com/customers/{(row or {}).get('target', 'unknown')}"
    if row is None:
        return [("WARN", customer, f"super-admin use for Cloud administration not established: {why}")]
    admins = sorted({str(u.get("primaryEmail") or "").lower() for u in row["items"]
                     if isinstance(u, Mapping) and u.get("isAdmin") and _active(u)} - {""})
    if not admins:
        return [("WARN", customer, "the directory lists no super administrator; the read may be "
                                   "scoped to a subset of the customer")]
    held: Dict[str, Set[str]] = {}
    for rec in inv.get("resource_manager_iam", []) + inv.get("_hierarchy", []):
        for b in rec.iam.get("bindings") or ():
            role = str(b.get("role") or "")
            if role not in _CLOUD_ADMIN_ROLES:
                continue
            for m in b.get("members") or ():
                m = str(m)
                if m.startswith("user:") and m[5:].lower() in admins:
                    held.setdefault(m[5:].lower(), set()).add(role)
    out = []
    for email in admins:
        resource = f"{customer}/users/{email}"
        if email in held:
            out.append(("FAIL", resource, f"super administrator {email} also holds "
                                          f"{', '.join(sorted(held[email]))} on the Cloud hierarchy"))
        else:
            out.append(("PASS", resource, f"super administrator {email} holds no Cloud administrative "
                                          f"role on the hierarchy this scan sees"))
    return out


# ── VPC Service Controls ─────────────────────────────────────────────────────────────
def _enforced(p: AssetRecord) -> Optional[Mapping]:
    """The perimeter's enforced configuration, or None when it only dry-runs."""
    status = G.prop(p, "status")
    if isinstance(status, Mapping) and (status.get("resources") or status.get("restrictedServices")):
        return status
    return None


def perimeter_ingress(perimeters: List[AssetRecord]) -> Dict[str, List[Mapping]]:
    """perimeter name -> its ENFORCED ingress policies (ServicePerimeterConfig
    ingressPolicies; a list Google omits when empty, which admits nothing from outside)."""
    out: Dict[str, List[Mapping]] = {}
    for p in perimeters:
        status = _enforced(p)
        if status is not None:
            out[str(G.prop(p, "name") or p.name)] = [
                x for x in status.get("ingressPolicies") or () if isinstance(x, Mapping)]
    return out


BRIDGE = "PERIMETER_TYPE_BRIDGE"


def _is_bridge(p: AssetRecord) -> bool:
    return str(G.prop(p, "perimeterType") or "") == BRIDGE


def perimeters_by_project(perimeters: List[AssetRecord]) -> Dict[str, Dict[str, Set[str]]]:
    """project number -> {perimeter name: the services it restricts} over the ENFORCED
    configurations of REGULAR perimeters only (a dry run protects nothing; a bridge
    restricts nothing, it connects perimeters: ``bridges_by_project``)."""
    out: Dict[str, Dict[str, Set[str]]] = {}
    for p in perimeters:
        status = _enforced(p)
        if status is None or _is_bridge(p):
            continue
        services = {str(s) for s in (status.get("restrictedServices") or [])}
        for r in status.get("resources") or []:
            r = str(r)
            if r.startswith("projects/"):
                out.setdefault(r.split("/", 1)[1], {})[str(G.prop(p, "name") or p.name)] = services
    return out


def bridges_by_project(perimeters: List[AssetRecord]) -> Dict[str, Set[str]]:
    """project number -> the ENFORCED perimeter bridges that hold it. Google: "A perimeter
    bridge allows projects in different service perimeters to communicate", it is
    bidirectional, and "A project from one service perimeter cannot indirectly gain access
    to projects in other perimeters" (no chaining)."""
    out: Dict[str, Set[str]] = {}
    for p in perimeters:
        status = _enforced(p)
        if status is None or not _is_bridge(p):
            continue
        for r in status.get("resources") or []:
            r = str(r)
            if r.startswith("projects/"):
                out.setdefault(r.split("/", 1)[1], set()).add(str(G.prop(p, "name") or p.name))
    return out


def _classified(rec: AssetRecord) -> bool:
    from engine import aws_deepplane
    labels = G.prop(rec, "settings", "userLabels") if rec.asset_type == "sqladmin.googleapis.com/Instance" \
        else G.prop(rec, "labels")
    return bool(aws_deepplane.is_crown_jewel_by_tags(
        [{"Key": str(k), "Value": str(v)} for k, v in (labels or {}).items()]))


def _classified_in_perimeter(project: str, inv, snap: Snapshot) -> List[Tuple[str, str, str]]:
    # Perimeters belong to the organization's access policy, so a project check sees them
    # in its inherited layer (``_hierarchy``), never under the project's own records.
    perimeters = [r for r in inv.get("service_perimeters", []) + inv.get("_hierarchy", [])
                  if r.asset_type == "accesscontextmanager.googleapis.com/ServicePerimeter"]
    by_project = perimeters_by_project(perimeters)
    rows: List[Tuple[str, str, str]] = []
    for fam in ("buckets", "bq_datasets", "sql_instances", "secrets"):
        for rec in inv.get(fam, []):
            if rec.project != project or not _classified(rec):
                continue
            service = STORE_SERVICES.get(rec.asset_type, "")
            covering = [n for n, svcs in by_project.get(project, {}).items() if service in svcs]
            if covering:
                rows.append(("PASS", rec.id, f"classified {rec.name} is inside perimeter "
                                             f"{covering[0]}, which restricts {service}"))
            elif by_project.get(project):
                rows.append(("FAIL", rec.id, f"classified {rec.name} is inside a perimeter that does not "
                                             f"restrict {service}"))
            else:
                rows.append(("FAIL", rec.id, f"classified {rec.name} is in a project no VPC Service Controls "
                                             f"perimeter protects"))
    return rows


def _dry_run_only(rec: AssetRecord) -> Tuple[str, str]:
    if _enforced(rec) is not None:
        return "PASS", "the perimeter is enforced"
    if G.prop(rec, "useExplicitDryRunSpec") or G.prop(rec, "spec"):
        return "FAIL", "dry-run configuration only; the perimeter refuses nothing"
    if G.prop(rec, "status") is None:
        return "WARN", "neither status nor spec stated"
    return "FAIL", "the enforced configuration protects no project and restricts no service"


CHECKS: Dict[str, tuple] = {"GCP-VPCSC-02": ("service_perimeters", _dry_run_only)}
PROJECT_CHECKS: Dict[str, tuple] = {
    "GCP-GOV-01": (("projects",), _access_approval),
    "GCP-GOV-02": (("projects",), _two_step),
    "GCP-GOV-03": (("resource_manager_iam",), _super_admins),
    "GCP-VPCSC-01": (("service_perimeters", "buckets", "bq_datasets", "sql_instances", "secrets"),
                     _classified_in_perimeter),
}


def register():
    return DEFS, CHECKS, PROJECT_CHECKS
