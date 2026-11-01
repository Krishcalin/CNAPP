#!/usr/bin/env python3
"""azure_entra.py — the Entra ID posture checks, over a Graph directory snapshot (Phase 1,
Azure slice 4, of docs/MULTICLOUD_ROADMAP.md).

Each check is a ``CheckDef(provider="azure")`` whose permissions are the read-only Graph
application permissions it needs. Most are tenant-wide (one verdict for the tenant), the
rest name the application, service principal or user at fault.

THE SAME RULES AS THE RESOURCE CHECKS (engine/azure_checks.py): a check whose read has a
gap is NOT EVALUATED with the gap's cause; a property Graph did not report is a WARN; a
summary PASS is given only when the read it rests on is complete. Two more, specific to
the directory:
  * MFA enforcement is settled by EITHER source. Security defaults on means MFA is
    required whatever Conditional Access says; only when they are off does an unreadable
    Conditional Access make the verdict NOT EVALUATED.
  * Role assignments are ACTIVE assignments. A Privileged Identity Management eligible
    assignment is not counted yet, and the Global Administrator count says so.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple

from engine import aws_checkdef as D
from engine.azure_directory import GLOBAL_ADMIN, GRANTS, DirectorySnapshot

_MFA = {"PCI-DSS": "8.3.1", "HIPAA": "164.312(d)", "SOC2": "CC6.1", "NIST": "IA-2(1)"}
_PRIVILEGED = {"PCI-DSS": "7.2.2", "HIPAA": "164.308(a)(4)", "SOC2": "CC6.3",
               "NIST": "AC-6(5)"}
_ACCOUNTS = {"PCI-DSS": "8.2.4", "HIPAA": "164.308(a)(4)", "SOC2": "CC6.2", "NIST": "AC-2"}
_ROTATION = {"PCI-DSS": "8.6.3", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.2", "NIST": "IA-5(1)"}

#: Microsoft Graph application permissions that let their holder make itself Global
#: Administrator: assign a directory role, grant itself any app role, or add a credential
#: to an application that already holds one of those.
ESCALATING = ("RoleManagement.ReadWrite.Directory", "AppRoleAssignment.ReadWrite.All",
              "Application.ReadWrite.All")
#: authorizationPolicy.guestUserRoleId values, documented by Microsoft.
GUEST_SAME_AS_MEMBERS = "a0b1b346-4d3e-4e8b-98f8-753987be4970"
GUEST_LIMITED = ("10dae51f-b6af-4016-8d66-8c2a99b929b3", "2af84b1e-32c8-42b7-82bc-daa82404023b")
MAX_GLOBAL_ADMINS = 4
MAX_SECRET_DAYS = 365
_REST = "az rest --method {verb} --url https://<GRAPH_HOST>/v1.0{path}"


def _perms(*reads) -> Tuple[D.Perm, ...]:
    return tuple(D.Perm(perm, why, provider="azure") for perm, why in reads)


def _def(cid, severity, compliance, remediation, risk, impact, steps, reads):
    return D.CheckDef(id=cid, section="AZ-ENTRA", severity=severity, compliance=compliance,
                      remediation=remediation, risk=risk, impact=impact, steps=tuple(steps),
                      permissions=_perms(*reads), provider="azure")


_POLICY = ("Policy.Read.All", "read the tenant's identity and authorization policies")
_ROLES = ("RoleManagement.Read.Directory", "read who holds which directory role")
_APPS = ("Application.Read.All", "read app registrations and the permissions granted to them")
_AUDIT = ("AuditLog.Read.All", "read which users have registered an MFA method")

DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    _def("AZ-ENT-01", "HIGH", _MFA,
         _REST.format(verb="PATCH", path="/policies/identitySecurityDefaultsEnforcementPolicy")
         + " --body '{\"isEnabled\": true}'",
         "Neither security defaults nor any enabled Conditional Access policy requires "
         "multi-factor authentication for every user. A password alone is then enough to "
         "sign in to the tenant, and passwords are phished, sprayed and reused at scale; "
         "this is how most Entra ID compromises begin.",
         "Any phished or guessed password signs in to the tenant.",
         ["Create a Conditional Access policy that requires MFA for all users and all "
          "cloud apps (exclude only break-glass accounts), or enable security defaults "
          "if the tenant has no Entra ID P1 licence.",
          "Start it in report-only mode, review the sign-in impact, then enforce it.",
          "Re-scan and confirm AZ-ENT-01 passes."],
         [_POLICY]),
    _def("AZ-ENT-02", "MEDIUM", _PRIVILEGED,
         _REST.format(verb="DELETE", path="/roleManagement/directory/roleAssignments/<ASSIGNMENT_ID>"),
         "More than four principals hold an active Global Administrator assignment. Global "
         "Administrator controls every setting, identity and application in the tenant, "
         "and each additional holder is one more account whose compromise is total. "
         "Microsoft recommends fewer than five, with the rest of the work done in "
         "narrower roles.",
         "Each extra Global Administrator is another route to full tenant compromise.",
         ["Move each holder that does not need tenant-wide control to a narrower role.",
          "Make the remaining assignments eligible through Privileged Identity Management "
          "rather than permanently active.",
          "Re-scan and confirm AZ-ENT-02 passes."],
         [_ROLES]),
    _def("AZ-ENT-03", "HIGH", _PRIVILEGED,
         _REST.format(verb="DELETE", path="/roleManagement/directory/roleAssignments/<ASSIGNMENT_ID>"),
         "A guest user or a service principal holds Global Administrator. A guest's "
         "account is governed by another organisation's security, and a service "
         "principal's credential is a secret or certificate that sits in pipelines and "
         "configuration, so either one hands control of the whole tenant to something "
         "this tenant's administrators do not fully control.",
         "Full tenant control rests on an identity the tenant does not govern.",
         ["Remove the Global Administrator assignment from the guest or service principal.",
          "Grant the narrowest role that covers what it actually does.",
          "Re-scan and confirm AZ-ENT-03 passes."],
         [_ROLES]),
    _def("AZ-ENT-04", "MEDIUM", _ACCOUNTS,
         _REST.format(verb="PATCH", path="/policies/authorizationPolicy")
         + " --body '{\"defaultUserRolePermissions\": {\"allowedToCreateApps\": false}}'",
         "Every user can register applications. A registered application can request "
         "consent to read mail, files and directory data, and is the usual vehicle for "
         "illicit-consent phishing; letting any user create one means nobody reviews an "
         "application before it starts asking users to trust it.",
         "Any user can create an application that phishes for consent.",
         ["Turn off application registration for users.",
          "Give the Application Developer role to the people who build applications.",
          "Re-scan and confirm AZ-ENT-04 passes."],
         [_POLICY]),
    _def("AZ-ENT-05", "MEDIUM", _ACCOUNTS,
         _REST.format(verb="PATCH", path="/policies/authorizationPolicy")
         + " --body '{\"allowInvitesFrom\": \"adminsAndGuestInviters\"}'",
         "Anyone, including existing guests, can invite new guest users into the tenant. "
         "Each guest is an external identity whose password, MFA and offboarding are "
         "controlled elsewhere, and an open invitation setting lets an attacker who has "
         "compromised one guest bring in more.",
         "External identities can be added without an administrator involved.",
         ["Restrict guest invitations to administrators and the Guest Inviter role.",
          "Review the guests already in the tenant.",
          "Re-scan and confirm AZ-ENT-05 passes."],
         [_POLICY]),
    _def("AZ-ENT-06", "MEDIUM", _ACCOUNTS,
         _REST.format(verb="PATCH", path="/policies/authorizationPolicy")
         + " --body '{\"guestUserRoleId\": \"10dae51f-b6af-4016-8d66-8c2a99b929b3\"}'",
         "Guest users have the same directory access as members. They can enumerate every "
         "user, group and application in the tenant, which is the reconnaissance an "
         "attacker needs to pick targets for phishing and privilege escalation, granted to "
         "every external account the tenant has ever invited.",
         "Every guest can enumerate the whole directory.",
         ["Set guest access to the limited (or restricted) level.",
          "Confirm no collaboration scenario relies on guests reading the directory.",
          "Re-scan and confirm AZ-ENT-06 passes."],
         [_POLICY]),
    _def("AZ-ENT-07", "MEDIUM", _ROTATION,
         "az ad app credential delete --id <APP_ID> --key-id <KEY_ID>",
         "An app registration holds a client secret valid for more than a year. A client "
         "secret is a bearer password for the application: it is copied into pipelines and "
         "configuration, rarely rotated, and stays usable long after the people who knew it "
         "have gone. A stale secret on a privileged application is a standing route to "
         "whatever that application can do.",
         "A long-lived secret keeps working long after it has leaked.",
         ["Move the application to a certificate or a federated credential.",
          "If a secret must stay, replace it with one that expires within a year and "
          "delete the long-lived one.",
          "Re-scan and confirm AZ-ENT-07 passes."],
         [_APPS]),
    _def("AZ-ENT-08", "CRITICAL", _PRIVILEGED,
         _REST.format(verb="DELETE", path="/servicePrincipals/<SP_ID>/appRoleAssignments/<ASSIGNMENT_ID>"),
         "A service principal holds a Microsoft Graph application permission that lets it "
         "make itself Global Administrator: assigning directory roles, granting itself any "
         "permission, or adding credentials to an application that holds one. Whoever holds "
         "that application's secret or certificate is one API call away from full control "
         "of the tenant.",
         "Whoever holds the application's credential can take over the tenant.",
         ["Remove the escalating permission, or replace it with the narrowest permission "
          "that does the job.",
          "Rotate the application's credentials and review its sign-in logs.",
          "Re-scan and confirm AZ-ENT-08 passes."],
         [_APPS]),
    _def("AZ-ENT-09", "HIGH", _MFA,
         _REST.format(verb="POST", path="/users/<USER_ID>/revokeSignInSessions"),
         "A user who holds an administrative role has no MFA method registered. Whatever "
         "policy requires MFA, an administrator without a registered method is either "
         "exempt or will register one at their next sign-in, which an attacker holding "
         "their password can do first, binding the attacker's device to the account.",
         "An administrator's password alone controls their account.",
         ["Require MFA registration through Conditional Access, from a trusted "
          "location, for every administrative role.",
          "Revoke the administrator's sessions so their next sign-in goes through that "
          "registration, then confirm a phishing-resistant method is registered.",
          "Re-scan and confirm AZ-ENT-09 passes."],
         [_AUDIT]),
)}

D.register(*DEFS.values())

_Row = Tuple[str, str, str]                     # (status, resource, message)


def _one(snap: DirectorySnapshot, name: str) -> dict:
    rows = snap.rows.get(name) or []
    return rows[0] if rows else {}


def _mfa(snap, tenant) -> List[_Row]:
    sd = _one(snap, "security_defaults").get("isEnabled")
    if sd is True:
        return [("PASS", tenant, "Security defaults are enabled, so every user needs MFA")]
    if sd is None:
        return [("WARN", tenant,
                 "NOT EVALUATED — Graph did not report whether security defaults are on")]
    if "conditional_access" in snap.gaps:
        return [("INFO", tenant, "NOT EVALUATED — security defaults are off and "
                                 f"Conditional Access could not be read: "
                                 f"{snap.gaps['conditional_access']}")]
    for p in snap.rows.get("conditional_access", []):
        cond = p.get("conditions") or {}
        users = (cond.get("users") or {}).get("includeUsers") or []
        apps = (cond.get("applications") or {}).get("includeApplications") or []
        grant = p.get("grantControls") or {}
        requires_mfa = "mfa" in (grant.get("builtInControls") or []) or \
            bool(grant.get("authenticationStrength"))
        if p.get("state") == "enabled" and "All" in users and "All" in apps and requires_mfa:
            return [("PASS", tenant, f"Conditional Access policy "
                                     f"'{p.get('displayName', '?')}' requires MFA for all users")]
    return [("FAIL", tenant, "Security defaults are off and no enabled Conditional Access "
                             "policy requires MFA for all users and apps (report-only "
                             "policies do not enforce)")]


def _global_admins(snap) -> List[dict]:
    return [a for a in snap.rows.get("role_assignments", [])
            if a.get("roleDefinitionId") == GLOBAL_ADMIN and
            (a.get("directoryScopeId") or "/") == "/"]


def _ga_count(snap, tenant) -> List[_Row]:
    holders = {a.get("principalId") for a in _global_admins(snap)}
    if not holders:
        return [("WARN", tenant, "No active Global Administrator assignment was visible; "
                                 "PIM-eligible assignments are not read yet")]
    n = len(holders)
    status = "FAIL" if n > MAX_GLOBAL_ADMINS else "PASS"
    return [(status, tenant, f"{n} active Global Administrator(s); Microsoft recommends "
                             f"fewer than five (PIM-eligible assignments are not counted)")]


def _ga_kind(snap, tenant) -> List[_Row]:
    out = []
    for a in _global_admins(snap):
        p = a.get("principal") or {}
        kind = str(p.get("@odata.type") or "").rsplit(".", 1)[-1]
        name = p.get("userPrincipalName") or p.get("displayName") or a.get("principalId")
        if kind == "servicePrincipal":
            out.append(("FAIL", a.get("principalId", "?"),
                        f"Service principal {name} holds Global Administrator"))
        elif "#EXT#" in str(p.get("userPrincipalName") or ""):
            out.append(("FAIL", a.get("principalId", "?"),
                        f"Guest user {name} holds Global Administrator"))
    if out:
        return out
    if not _global_admins(snap):
        return [("INFO", tenant, "No active Global Administrator assignment was visible")]
    return [("PASS", tenant, "Every Global Administrator is a member user or a group")]


def _authz(prop_path, fail_when, fail, ok):
    def check(snap, tenant) -> List[_Row]:
        v = _one(snap, "authorization_policy")
        for p in prop_path:
            v = v.get(p) if isinstance(v, dict) else None
        if v is None:
            return [("WARN", tenant, f"NOT EVALUATED — Graph did not report "
                                     f"{'.'.join(prop_path)}")]
        return [("FAIL", tenant, fail) if fail_when(v) else ("PASS", tenant, ok)]
    return check


def _parse(ts) -> Optional[datetime]:
    try:
        return datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
    except (TypeError, ValueError):
        return None


def _secrets(snap, tenant) -> List[_Row]:
    apps = snap.rows.get("applications", [])
    out = []
    for app in apps:
        for cred in app.get("passwordCredentials") or []:
            start, end = _parse(cred.get("startDateTime")), _parse(cred.get("endDateTime"))
            if start and end and (end - start).days > MAX_SECRET_DAYS:
                out.append(("FAIL", app.get("appId") or app.get("id", "?"),
                            f"Client secret '{cred.get('displayName') or cred.get('keyId')}' "
                            f"on {app.get('displayName', '?')} is valid for "
                            f"{(end - start).days} days"))
    if out:
        return out
    if not apps:
        return [("INFO", tenant, "No app registrations in the tenant")]
    return [("PASS", tenant, f"No client secret on the {len(apps)} app registration(s) is "
                             f"valid for more than {MAX_SECRET_DAYS} days")]


def _escalating(snap, tenant) -> List[_Row]:
    roles = {r.get("id"): r.get("value") for r in (_one(snap, "graph_sp").get("appRoles") or [])}
    out = []
    for g in snap.rows.get(GRANTS, []):
        perm = roles.get(g.get("appRoleId"))
        if perm in ESCALATING and str(g.get("principalType") or "") == "ServicePrincipal":
            out.append(("FAIL", g.get("principalId", "?"),
                        f"Service principal {g.get('principalDisplayName', '?')} holds "
                        f"{perm}, which can make it Global Administrator"))
    return out or [("PASS", tenant, "No service principal holds a Graph permission that "
                                    "can make it Global Administrator")]


def _admin_mfa(snap, tenant) -> List[_Row]:
    regs = snap.rows.get("registration", [])
    out = [("FAIL", r.get("id", "?"), f"Administrator {r.get('userPrincipalName', '?')} "
                                      f"has no MFA method registered")
           for r in regs if r.get("isAdmin") is True and r.get("isMfaRegistered") is False]
    if out:
        return out
    if not regs:
        return [("INFO", tenant, "No user registration details were returned")]
    return [("PASS", tenant, "Every administrator has an MFA method registered")]


#: check id -> (the reads it needs, its evaluation over the snapshot)
CHECKS: Dict[str, Tuple[Tuple[str, ...], Callable[[DirectorySnapshot, str], List[_Row]]]] = {
    "AZ-ENT-01": (("security_defaults",), _mfa),
    "AZ-ENT-02": (("role_assignments",), _ga_count),
    "AZ-ENT-03": (("role_assignments",), _ga_kind),
    "AZ-ENT-04": (("authorization_policy",), _authz(
        ("defaultUserRolePermissions", "allowedToCreateApps"), lambda v: v is True,
        "Every user can register applications", "Only privileged roles can register "
                                                "applications")),
    "AZ-ENT-05": (("authorization_policy",), _authz(
        ("allowInvitesFrom",), lambda v: v == "everyone",
        "Anyone, guests included, can invite guest users", "Guest invitations are restricted")),
    "AZ-ENT-06": (("authorization_policy",), _authz(
        ("guestUserRoleId",), lambda v: v == GUEST_SAME_AS_MEMBERS or v not in GUEST_LIMITED,
        "Guests have the same directory access as members (or an unrecognised level)",
        "Guest directory access is limited")),
    "AZ-ENT-07": (("applications",), _secrets),
    "AZ-ENT-08": (("graph_sp", GRANTS), _escalating),
    "AZ-ENT-09": (("registration",), _admin_mfa),
}


def evaluate(snap: DirectorySnapshot) -> Tuple[List[Tuple[str, str, str, str]],
                                              Dict[str, str], Dict[str, str]]:
    """Every Entra check over ``snap``: (rows of (status, check_id, resource, message),
    {check_id: why not evaluated}, {check_id: the refused Graph permission})."""
    tenant = f"azure.tenant.{snap.tenant_id}"
    rows, not_evaluated, denied = [], {}, {}
    for cid, (needs, check) in CHECKS.items():
        gaps = [n for n in needs if n in snap.gaps]
        if gaps:
            not_evaluated[cid] = "; ".join(snap.gaps[n] for n in gaps)
            refused = [snap.denied[n] for n in gaps if n in snap.denied]
            if refused:
                denied[cid] = refused[0]
            rows.append(("INFO", cid, tenant, f"NOT EVALUATED — {not_evaluated[cid]}"))
            continue
        for status, resource, message in check(snap, tenant):
            # A check can decide for itself that it is not evaluated (AZ-ENT-01, when
            # security defaults are off and Conditional Access is unreadable); the ledger
            # must hear about it, or coverage reads fuller than it is.
            if status == "INFO" and message.startswith("NOT EVALUATED"):
                not_evaluated[cid] = message.split("— ", 1)[-1]
            rows.append((status, cid, resource, message))
    return rows, not_evaluated, denied
