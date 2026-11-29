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
    assignment (``role_eligibility``) is reported beside the active count, never added to
    it: Microsoft's "fewer than five" guidance does not say whether it counts them.

Pure: no SDK, no I/O.
"""
from __future__ import annotations

from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple

from engine import aws_checkdef as D
from engine.azure_directory import (ESCALATING, GLOBAL_ADMIN, GRANTS,  # noqa: F401
                                    DirectorySnapshot, escalating_grants, group_members)

_MFA = {"PCI-DSS": "8.3.1", "HIPAA": "164.312(d)", "SOC2": "CC6.1", "NIST": "IA-2(1)"}
_PRIVILEGED = {"PCI-DSS": "7.2.2", "HIPAA": "164.308(a)(4)", "SOC2": "CC6.3",
               "NIST": "AC-6(5)"}
_ACCOUNTS = {"PCI-DSS": "8.2.4", "HIPAA": "164.308(a)(4)", "SOC2": "CC6.2", "NIST": "AC-2"}
#: A guest is a non-organizational user: who may bring one in is IA-8, not account management.
_GUESTS = dict(_ACCOUNTS, NIST="IA-8")
_ROTATION = {"PCI-DSS": "8.6.3", "HIPAA": "164.312(a)(1)", "SOC2": "CC6.2", "NIST": "IA-5(1)"}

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
_GROUPS = ("GroupMember.Read.All", "read the members of groups that hold Global Administrator")

DEFS: Dict[str, D.CheckDef] = {d.id: d for d in (
    _def("AZ-ENT-01", "HIGH", {**_MFA, "CIS-AZURE": "5.1.1"},
         _REST.format(verb="PATCH", path="/policies/identitySecurityDefaultsEnforcementPolicy")
         + " --body '{\"isEnabled\": true}'",
         "Neither security defaults nor any enabled Conditional Access policy requires "
         "multi-factor authentication for every user. A password alone is then enough to "
         "sign in to the tenant. Passwords are phished, sprayed and reused in large numbers. "
         "This is how most Entra ID compromises begin.",
         "Any phished or guessed password signs in to the tenant.",
         ["Create a Conditional Access policy that requires MFA for all users and all "
          "cloud apps (exclude only break-glass accounts). If the tenant has no Entra ID "
          "P1 licence, enable security defaults instead.",
          "Start it in report-only mode, review the sign-in impact, then enforce it.",
          "Re-scan and confirm AZ-ENT-01 passes."],
         [_POLICY]),
    _def("AZ-ENT-02", "MEDIUM", _PRIVILEGED,
         _REST.format(verb="DELETE", path="/roleManagement/directory/roleAssignments/<ASSIGNMENT_ID>"),
         "More than four principals hold an active Global Administrator assignment. Global "
         "Administrator controls every setting, identity and application in the tenant. "
         "Each additional holder is one more account that gives full control of the tenant "
         "if it is compromised. Microsoft recommends fewer than five, with the rest of the "
         "work done in narrower roles.",
         "Each extra Global Administrator is another way to compromise the whole tenant.",
         ["Move each holder that does not need tenant-wide control to a narrower role.",
          "Make the remaining assignments eligible through Privileged Identity Management "
          "rather than permanently active.",
          "Re-scan and confirm AZ-ENT-02 passes."],
         [_ROLES, _GROUPS]),
    _def("AZ-ENT-03", "HIGH", _PRIVILEGED,
         _REST.format(verb="DELETE", path="/roleManagement/directory/roleAssignments/<ASSIGNMENT_ID>"),
         "A guest user or a service principal holds Global Administrator. A guest's "
         "account is governed by another organisation's security. A service "
         "principal's credential is a secret or certificate that is stored in pipelines and "
         "configuration. So either one gives control of the whole tenant to something "
         "this tenant's administrators do not fully control.",
         "Full tenant control depends on an identity that the tenant does not govern.",
         ["Remove the Global Administrator assignment from the guest or service principal.",
          "Grant the narrowest role that covers what it actually does.",
          "Re-scan and confirm AZ-ENT-03 passes."],
         [_ROLES, _GROUPS]),
    _def("AZ-ENT-04", "MEDIUM", _ACCOUNTS,
         _REST.format(verb="PATCH", path="/policies/authorizationPolicy")
         + " --body '{\"defaultUserRolePermissions\": {\"allowedToCreateApps\": false}}'",
         "Every user can register applications. A registered application can request "
         "consent to read mail, files and directory data, and it is the usual tool for "
         "illicit-consent phishing. If any user can create one, nobody reviews an "
         "application before it starts asking users to trust it.",
         "Any user can create an application that phishes for consent.",
         ["Turn off application registration for users.",
          "Give the Application Developer role to the people who build applications.",
          "Re-scan and confirm AZ-ENT-04 passes."],
         [_POLICY]),
    _def("AZ-ENT-05", "MEDIUM", _GUESTS,
         _REST.format(verb="PATCH", path="/policies/authorizationPolicy")
         + " --body '{\"allowInvitesFrom\": \"adminsAndGuestInviters\"}'",
         "Anyone, including existing guests, can invite new guest users into the tenant. "
         "Each guest is an external identity whose password, MFA and offboarding are "
         "controlled elsewhere. With an open invitation setting, an attacker who has "
         "compromised one guest can bring in more.",
         "External identities can be added without an administrator involved.",
         ["Restrict guest invitations to administrators and the Guest Inviter role.",
          "Review the guests already in the tenant.",
          "Re-scan and confirm AZ-ENT-05 passes."],
         [_POLICY]),
    _def("AZ-ENT-06", "MEDIUM", _ACCOUNTS,
         _REST.format(verb="PATCH", path="/policies/authorizationPolicy")
         + " --body '{\"guestUserRoleId\": \"10dae51f-b6af-4016-8d66-8c2a99b929b3\"}'",
         "Guest users have the same directory access as members. They can list every "
         "user, group and application in the tenant. This is the information an "
         "attacker needs to choose targets for phishing and privilege escalation. It is "
         "given to every external account the tenant has ever invited.",
         "Every guest can list the whole directory.",
         ["Set guest access to the limited (or restricted) level.",
          "Confirm no collaboration scenario relies on guests reading the directory.",
          "Re-scan and confirm AZ-ENT-06 passes."],
         [_POLICY]),
    _def("AZ-ENT-07", "MEDIUM", _ROTATION,
         "az ad app credential delete --id <APP_ID> --key-id <KEY_ID>",
         "An app registration holds a client secret valid for more than a year. A client "
         "secret is a bearer password for the application. It is copied into pipelines and "
         "configuration, rarely rotated, and stays usable long after the people who knew it "
         "have left. An old secret on a privileged application is a permanent way to do "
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
         "make itself Global Administrator. It can do this by assigning directory roles, by "
         "granting itself any permission, or by adding credentials to an application that "
         "holds one. Anyone who holds that application's secret or certificate needs only "
         "one API call to get full control of the tenant.",
         "Whoever holds the application's credential can take over the tenant.",
         ["Remove the escalating permission, or replace it with the narrowest permission "
          "that does the job.",
          "Rotate the application's credentials and review its sign-in logs.",
          "Re-scan and confirm AZ-ENT-08 passes."],
         [_APPS]),
    _def("AZ-ENT-09", "HIGH", {**_MFA, "CIS-AZURE": "5.1.3"},
         _REST.format(verb="POST", path="/users/<USER_ID>/revokeSignInSessions"),
         "A user who holds an administrative role has no MFA method registered. Whatever "
         "policy requires MFA, an administrator without a registered method is either "
         "exempt or will register one at their next sign-in. An attacker who holds their "
         "password can do that first, and this ties the attacker's device to the account.",
         "An administrator's password alone controls their account.",
         ["Require MFA registration through Conditional Access, from a trusted "
          "location, for every administrative role.",
          "Revoke the administrator's sessions so their next sign-in goes through that "
          "registration, then confirm a phishing-resistant method is registered.",
          "Re-scan and confirm AZ-ENT-09 passes."],
         [_AUDIT]),
    # CIS Azure Foundations 6.0.0 5.1.3 asks for MFA on every user; the administrators are
    # AZ-ENT-09's, so a person is reported once. Registration, not the legacy per-user
    # enforcement state, which has no Graph v1.0 API.
    _def("AZ-ENT-10", "MEDIUM", {**_MFA, "CIS-AZURE": "5.1.3"},
         _REST.format(verb="POST", path="/users/<USER_ID>/revokeSignInSessions"),
         "A member user has no MFA method registered. Unless something enforces MFA at "
         "sign-in, their password alone opens the account. If something does enforce it, the "
         "first sign-in asks them to register a method, and anyone who holds the password can "
         "do that first. Password spraying against a tenant finds exactly these accounts. A "
         "member account reads the directory and every resource it was granted.",
         "A member user's password alone controls their account.",
         ["Require MFA registration for every member user, through security defaults or a "
          "Conditional Access registration policy from a trusted location.",
          "Contact the user and confirm the account is theirs and in use. Disable it if not.",
          "Re-scan and confirm AZ-ENT-10 passes."],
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
    narrowed = []
    for p in snap.rows.get("conditional_access", []):
        cond = p.get("conditions") or {}
        users = (cond.get("users") or {}).get("includeUsers") or []
        apps = (cond.get("applications") or {}).get("includeApplications") or []
        if not (p.get("state") == "enabled" and "All" in users and "All" in apps
                and _requires_mfa(p.get("grantControls") or {})):
            continue
        why = _narrowing(cond)
        if not why:
            skipped = [x for x in (cond.get("users") or {}).get("excludeUsers") or []
                       if str(x).lower() != "guestsorexternalusers"]
            note = (f", except {len(skipped)} individually excluded user(s) (accepted as "
                    f"emergency-access accounts; confirm that is what they are)"
                    if skipped else "")
            return [("PASS", tenant, f"Conditional Access policy "
                                     f"'{p.get('displayName', '?')}' requires MFA for all "
                                     f"users{note}")]
        narrowed.append(f"'{p.get('displayName', '?')}' ({', '.join(why)})")
    if narrowed:
        return [("FAIL", tenant, f"Security defaults are off, and the enforced policies that "
                                 f"require MFA for all users apply only under conditions: "
                                 f"{'; '.join(narrowed)}")]
    return [("FAIL", tenant, "Security defaults are off and no enabled Conditional Access "
                             "policy requires MFA for all users and apps (report-only "
                             "policies do not enforce)")]


def _requires_mfa(grant: dict) -> bool:
    """MFA is the only way through: an authentication strength or the mfa control, and,
    under OR, no other control that satisfies the policy without it (a compliant device)."""
    controls = [str(c).lower() for c in grant.get("builtInControls") or []]
    has = "mfa" in controls or bool(grant.get("authenticationStrength"))
    if not has:
        return False
    return str(grant.get("operator") or "OR").upper() == "AND" or \
        not [c for c in controls if c != "mfa"]


def _narrowing(cond: dict) -> List[str]:
    """The conditions that make an all-users policy apply to only some sign-ins: a risk
    level, a location, a platform, a client-app type, an excluded application, an
    excluded directory role, an excluded group, excluded guests, a device filter or an
    authentication-flow condition.

    Individually excluded users are not counted: excluding emergency-access accounts is
    the practice Microsoft recommends, and the PASS text states how many there are. A
    role, a group or all guests is a different thing: the scan cannot know how many
    identities it removes, and a policy that excluded the Global Administrator role read
    "requires MFA for all users" (quality review 2026-11-20, #66)."""
    out = []
    users = cond.get("users") or {}
    if users.get("excludeRoles"):
        out.append(f"not for {len(users['excludeRoles'])} excluded directory role(s)")
    if users.get("excludeGroups"):
        out.append(f"not for {len(users['excludeGroups'])} excluded group(s)")
    if users.get("excludeGuestsOrExternalUsers") or \
            "guestsorexternalusers" in [str(x).lower() for x in users.get("excludeUsers") or []]:
        out.append("not for guests or external users")
    if (cond.get("devices") or {}).get("deviceFilter"):
        out.append("only for the devices a filter selects")
    if cond.get("authenticationFlows"):
        out.append("only for some authentication flows")
    if cond.get("signInRiskLevels"):
        out.append("only for risky sign-ins")
    if cond.get("userRiskLevels"):
        out.append("only for risky users")
    loc = cond.get("locations") or {}
    if (loc.get("includeLocations") and loc.get("includeLocations") != ["All"]) or \
            loc.get("excludeLocations"):
        out.append("not from every location")
    plat = cond.get("platforms") or {}
    if (plat.get("includePlatforms") and [str(x).lower() for x in plat["includePlatforms"]]
            != ["all"]) or plat.get("excludePlatforms"):
        out.append("not on every platform")
    apps_types = [str(x).lower() for x in cond.get("clientAppTypes") or []]
    if apps_types and apps_types != ["all"]:
        out.append(f"only for client apps {', '.join(apps_types)}")
    if (cond.get("applications") or {}).get("excludeApplications"):
        out.append("not for every application")
    return out


def _global_admins(snap) -> List[dict]:
    return [a for a in snap.rows.get("role_assignments", [])
            if a.get("roleDefinitionId") == GLOBAL_ADMIN and
            (a.get("directoryScopeId") or "/") == "/"]


def _is_group(a: dict) -> bool:
    return str(((a.get("principal") or {}).get("@odata.type")) or "").endswith(".group")


def _holders(snap) -> Tuple[Dict[str, Tuple[dict, Optional[dict]]], List[dict]]:
    """Who holds Global Administrator: {principal id: (the principal, the group it holds the
    role through, or None)} for direct holders and for the members of a holding group, and
    the holding groups whose members could not be read."""
    members = group_members(snap)
    out: Dict[str, Tuple[dict, Optional[dict]]] = {}
    unread: List[dict] = []
    for a in _global_admins(snap):
        p = a.get("principal") or {}
        if not _is_group(a):
            out.setdefault(str(a.get("principalId")), (p, None))
            continue
        got = members.get(str(a.get("principalId") or "").lower())
        if got is None:
            unread.append(a)
            continue
        for m in got:
            if not str(m.get("@odata.type") or "").endswith(".group"):
                out.setdefault(str(m.get("id")), (m, p))
    return out, unread


def _eligible_note(snap) -> str:
    """The PIM-eligible tenant-wide Global Administrators, in words, or why they are not
    known. A group that is eligible counts once: its members are not expanded."""
    if "role_eligibility" in snap.gaps:
        return f"PIM-eligible assignments could not be read ({snap.gaps['role_eligibility']})"
    if "role_eligibility" not in snap.rows:
        return "PIM-eligible assignments were not read"
    k = len({str(a.get("principalId")) for a in snap.rows["role_eligibility"]
             if a.get("roleDefinitionId") == GLOBAL_ADMIN
             and (a.get("directoryScopeId") or "/") == "/"})
    return (f"{k} more principal(s) are PIM-eligible for it, counted apart" if k else
            "no principal is PIM-eligible for it")


def _ga_count(snap, tenant) -> List[_Row]:
    held, unread = _holders(snap)
    note = _eligible_note(snap)
    if not held and not unread:
        return [("WARN", tenant, f"No active Global Administrator assignment was visible; "
                                 f"{note}")]
    n = len(held)
    groups = len(unread)
    if n > MAX_GLOBAL_ADMINS:
        return [("FAIL", tenant, f"{n} active Global Administrator(s); Microsoft recommends "
                                 f"fewer than five ({note})")]
    if groups:
        return [("WARN", tenant, f"NOT EVALUATED — {n} principal(s) hold Global "
                                 f"Administrator, and {groups} group(s) hold it whose members "
                                 f"could not be read, so the number could be higher than five")]
    return [("PASS", tenant, f"{n} active Global Administrator(s); Microsoft recommends "
                             f"fewer than five ({note})")]


def _ga_kind(snap, tenant) -> List[_Row]:
    out, unsure = [], []
    held, unread = _holders(snap)
    for pid, (p, via) in sorted(held.items()):
        kind = str(p.get("@odata.type") or "").rsplit(".", 1)[-1]
        name = p.get("userPrincipalName") or p.get("displayName") or pid
        through = (f" through group {via.get('displayName') or via.get('id')}" if via else "")
        if kind == "servicePrincipal":
            out.append(("FAIL", pid, f"Service principal {name} holds Global "
                                     f"Administrator{through}"))
        elif "#EXT#" in str(p.get("userPrincipalName") or ""):
            out.append(("FAIL", pid, f"Guest user {name} holds Global Administrator{through}"))
        elif not kind:
            unsure.append(("WARN", pid, f"NOT EVALUATED — Graph did not report who holds "
                                        f"Global Administrator as {pid}"))
    for a in unread:
        p = a.get("principal") or {}
        unsure.append(("WARN", a.get("principalId", "?"),
                       f"NOT EVALUATED — group {p.get('displayName') or a.get('principalId')} "
                       f"holds Global Administrator, and its members (which can include "
                       f"guests and service principals) could not be read"))
    if out or unsure:
        return out + unsure
    if not _global_admins(snap):
        return [("INFO", tenant, "No active Global Administrator assignment was visible")]
    return [("PASS", tenant, "Every Global Administrator is a member user, directly or "
                             "through a group")]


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


def long_lived_secrets(app) -> List[Tuple[dict, int]]:
    """Each client secret on an app registration valid for more than MAX_SECRET_DAYS, with
    its validity in days (AZ-ENT-07, and a takeover route of path #3)."""
    out = []
    for cred in app.get("passwordCredentials") or []:
        start, end = _parse(cred.get("startDateTime")), _parse(cred.get("endDateTime"))
        if start and end and (end - start).days > MAX_SECRET_DAYS:
            out.append((cred, (end - start).days))
    return out


def undated_secrets(app) -> List[dict]:
    """The client secrets whose validity cannot be computed: Graph reported no start or
    no end date. They were skipped, so an app whose only secret had no end date passed
    AZ-ENT-07 (quality review 2026-11-20, #71)."""
    return [cred for cred in app.get("passwordCredentials") or []
            if not (_parse(cred.get("startDateTime")) and _parse(cred.get("endDateTime")))]


def _secrets(snap, tenant) -> List[_Row]:
    apps = snap.rows.get("applications", [])
    out = [("FAIL", app.get("appId") or app.get("id", "?"),
            f"Client secret '{cred.get('displayName') or cred.get('keyId')}' "
            f"on {app.get('displayName', '?')} is valid for {days} days")
           for app in apps for cred, days in long_lived_secrets(app)]
    out += [("WARN", app.get("appId") or app.get("id", "?"),
             f"NOT EVALUATED — Graph did not report the start or end date of client secret "
             f"'{cred.get('displayName') or cred.get('keyId')}' on "
             f"{app.get('displayName', '?')}, so how long it is valid is not established")
            for app in apps for cred in undated_secrets(app)]
    if out:
        return out
    if not apps:
        return [("INFO", tenant, "No app registrations in the tenant")]
    return [("PASS", tenant, f"No client secret on the {len(apps)} app registration(s) is "
                             f"valid for more than {MAX_SECRET_DAYS} days")]


def _escalating(snap, tenant) -> List[_Row]:
    out = [("FAIL", g.get("principalId", "?"),
            f"Service principal {g.get('principalDisplayName', '?')} holds "
            f"{g['permission']}, which can make it Global Administrator")
           for g in escalating_grants(snap)]
    return out or [("PASS", tenant, "No service principal holds a Graph permission that "
                                    "can make it Global Administrator")]


def _admin_mfa(snap, tenant) -> List[_Row]:
    regs = snap.rows.get("registration", [])
    out = [("FAIL", r.get("id", "?"), f"Administrator {r.get('userPrincipalName', '?')} "
                                      f"has no MFA method registered")
           for r in regs if r.get("isAdmin") is True and r.get("isMfaRegistered") is False]
    out += [("WARN", r.get("id", "?"), f"NOT EVALUATED — Graph did not report whether "
                                       f"administrator {r.get('userPrincipalName', '?')} has "
                                       f"an MFA method registered")
            for r in regs if r.get("isAdmin") is True and r.get("isMfaRegistered") is None]
    if out:
        return out
    if not regs:
        return [("INFO", tenant, "No user registration details were returned")]
    return [("PASS", tenant, "Every administrator has an MFA method registered")]


def _member_mfa(snap, tenant) -> List[_Row]:
    """Member users who are not administrators (those are AZ-ENT-09's) and have no MFA
    method registered. Guests register in their home tenant, so they are not counted."""
    regs = [r for r in snap.rows.get("registration", []) if r.get("isAdmin") is not True]
    members = [r for r in regs if str(r.get("userType") or "").lower() == "member"]
    out = [("FAIL", r.get("id", "?"), f"Member user {r.get('userPrincipalName', '?')} has "
                                      f"no MFA method registered")
           for r in members if r.get("isMfaRegistered") is False]
    out += [("WARN", r.get("id", "?"), f"NOT EVALUATED — Graph did not report whether "
                                       f"{r.get('userPrincipalName', '?')} has an MFA method "
                                       f"registered")
            for r in members if r.get("isMfaRegistered") is None]
    unknown = [r for r in regs if not r.get("userType")]
    out += [("WARN", r.get("id", "?"), f"NOT EVALUATED — Graph did not report whether "
                                       f"{r.get('userPrincipalName', '?')} is a member or a "
                                       f"guest")
            for r in unknown if r.get("isMfaRegistered") is not True]
    if out:
        return out
    if not members:
        return [("INFO", tenant, "No member user who is not an administrator was returned "
                                 "in the registration details")]
    return [("PASS", tenant, f"Every one of {len(members)} member user(s) who is not an "
                             f"administrator has an MFA method registered")]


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
    "AZ-ENT-10": (("registration",), _member_mfa),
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
