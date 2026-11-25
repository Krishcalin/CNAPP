#!/usr/bin/env python3
"""aws_cis_foundations.py — the CIS AWS Foundations Benchmark v7.0.0 controls that
MonitorCloud did not already hold.

WHAT THIS MODULE IS FOR. `engine/aws_cis_foundations_map.py` maps all 70 recommendations
in v7.0.0 against the catalogue. Fifty-one were already decided by checks that existed —
Foundations is the benchmark this product has always been built around — and nineteen were
not. Those nineteen are declared here.

Most of them are new because the RECOMMENDATION is new. v7.0.0 adds a whole Organizations
subsection (2.1.1–2.1.6), a cross-service resource-policy control, access logging on
managed HTTP front ends, VPC endpoints, and SMB. The rest are older recommendations this
product had simply never reached: log-file validation, the support role, MFA Delete.

ELEVEN OF THE NINETEEN ANSWER A **MANUAL** RECOMMENDATION. That is the interesting number
in this batch. The benchmark marks a recommendation Manual when it does not believe a
single API read settles it, and an auditor working the document by hand pays for each one
in console time. Where the control plane does in fact answer the question — and for
centralized root access, the security contact, delegated administration and MFA Delete it
answers it outright — automating it is worth more than automating an Automated one.

WHAT IS **NOT** HERE, AND WHY THAT MATTERS MORE THAN WHAT IS. Nothing in this module
invents a check for a recommendation the control plane cannot decide. 2.1.4 asks whether an
OU tree is structured by environment and sensitivity; ORG-04 decides the readable half (an
account in no OU at all) and the mapping records it as PARTIAL rather than claiming the
judgement. 2.2 asks whether contact details are current; ACCT-01 decides POPULATED and says
so. A check that quietly narrows its control and then reports PASS is worse than no check,
because it converts an open question into a false answer.

ORGANIZATIONS READS ARE GLOBAL AND USUALLY DENIED. Only the management account can read the
organisation, so six of these nineteen return "not evaluated" in every member account. That
is a coverage statement, not a pass — the distinction `_check_organizations` is careful
about, for the same reason CREDEXP-00 exists.

ON THE SOURCE DOCUMENT. CIS Benchmarks may not be redistributed, so the PDF is not in this
repository and no title, rationale, audit, impact or remediation prose is copied from it.
What is cited is the recommendation NUMBER, which is a reference; every description below
is written from the underlying AWS behaviour.

Pure. No boto3, no network, no I/O. The scanner passes in what it already fetched.
"""
from __future__ import annotations

import re
from typing import Dict, List, Mapping, Optional, Sequence

from engine import aws_checkdef as _cd
from engine.aws_checkdef import CheckDef as _C, Perm as _P

__all__ = [
    # 2.1 Organizations
    "central_root_access", "authorization_guardrails", "management_account_workloads",
    "accounts_outside_an_ou", "delegated_policy_admin", "delegated_service_admins",
    # 2.2 / 2.3 account contacts
    "contact_details", "security_contact",
    # IAM
    "root_mfa_is_virtual", "user_attached_policies", "support_role",
    "federated_human_access", "cloudshell_access",
    # compute / storage / logging / network
    "instance_without_role", "bucket_mfa_delete", "trail_log_validation",
    "trail_bucket_access_logging", "peering_route_scope", "vpc_endpoint_usage",
    "CHECKS", "ROOT_MFA_VIRTUAL_ARN", "REMOTE_ADMIN_PORTS",
]

#: A virtual MFA device's serial number IS an ARN in the account's own IAM namespace; a
#: hardware device's serial is the vendor's, and never matches this. That asymmetry is the
#: whole of 2.6's audit, and it is why the control is decidable at all.
ROOT_MFA_VIRTUAL_ARN = re.compile(r"^arn:aws[a-z\-]*:iam::\d+:mfa/", re.I)

#: The AWS-managed policy that grants unrestricted CloudShell, which carries file upload
#: and download and therefore a data path out of the account.
_CLOUDSHELL_POLICY = "AWSCloudShellFullAccess"

#: The AWS-managed policy 2.15 asks for a role to carry.
_SUPPORT_POLICY = "AWSSupportAccess"

#: Ports 6.1.2, 6.2, 6.3 and 6.4 call remote server administration, kept here so the
#: Foundations meaning of the phrase is written down once.
REMOTE_ADMIN_PORTS = (22, 3389, 445)

#: The policy AWS attaches to every root and OU by default. It allows every action, so an
#: account whose entire inherited policy set is this one is governed by nothing — which is
#: the state 2.1.2 is about, and the state that most looks compliant from a console.
_FULL_ACCESS = "p-FullAWSAccess"


def _unknown(reason: str) -> dict:
    """A read that did not happen. NOT a pass, and never rendered as one."""
    return {"applicable": False, "unknown": True, "reason": reason, "statement": ""}


def _ok() -> dict:
    return {"applicable": True, "unknown": False, "failed": False, "statement": ""}


def _fail(statement: str, **extra) -> dict:
    d = {"applicable": True, "unknown": False, "failed": True, "statement": statement}
    d.update(extra)
    return d


# ══════════════════════════════════════════════════════════════════════════════
# 2.1 Organizations — new in v7.0.0
# ══════════════════════════════════════════════════════════════════════════════
def central_root_access(features: Optional[Sequence[str]],
                        org_available: bool = True) -> dict:
    """ORG-01 / 2.1.1 — member-account root credentials are not centrally managed.

    ``features`` is what ``iam:ListOrganizationsFeatures`` returned. Two features matter
    and they are NOT the same thing: ``RootCredentialsManagement`` removes the root
    password and keys from member accounts, and ``RootSessions`` lets the management
    account take a scoped root action when one is genuinely required. Enabling the second
    without the first leaves every member root credential exactly where it was, so this
    reports them separately rather than as one boolean."""
    if not org_available:
        return _unknown("this account is not in an AWS Organization, so there is no "
                        "central root management to enable")
    if features is None:
        return _unknown("iam:ListOrganizationsFeatures could not be read")
    have = {str(f) for f in features}
    missing = [f for f in ("RootCredentialsManagement", "RootSessions") if f not in have]
    if not missing:
        return _ok()
    if "RootCredentialsManagement" not in have:
        return _fail(
            "Root credentials are still present in every member account. Each one is a "
            "standing credential that no SCP can restrict. Its MFA and password policy "
            "are set in each account separately. Nothing in the organisation can list "
            "or rotate it centrally. Central management removes the credential instead "
            "of protecting it", missing=missing)
    return _fail(
        "Root credentials are centrally managed, but privileged root sessions are not "
        "enabled. So there is no supported way to do the few actions that still require "
        "root. Operators will then want to restore a root password to do them",
        missing=missing)


def authorization_guardrails(account_policies: Optional[Mapping[str, Sequence[str]]],
                             org_available: bool = True) -> dict:
    """ORG-02 / 2.1.2 — an account sits under no restrictive authorization policy.

    ``account_policies`` maps account id -> the policy ids that reach it, service-control
    and resource-control alike.

    THE FAILURE IS "ONLY FullAWSAccess", NOT "NO POLICY". Organizations attaches
    ``p-FullAWSAccess`` to every root, OU and account and does not let you detach the last
    policy, so *every* account always has one attached. An audit that checks for the
    presence of an SCP therefore passes universally and measures nothing — which is the
    trap this control is worth automating to avoid."""
    if not org_available:
        return _unknown("this account is not in an AWS Organization, so service-control "
                        "and resource-control policies do not apply")
    if account_policies is None:
        return _unknown("the organisation's policy attachments could not be read")
    bare = sorted(a for a, pols in account_policies.items()
                  if not [p for p in pols if p != _FULL_ACCESS])
    if not bare:
        return _ok()
    return _fail(
        f"{len(bare)} account(s) inherit no authorization policy other than the default "
        f"FullAWSAccess. So nothing in the organisation limits what any principal in "
        f"them may do. In the console these accounts look governed, because a policy "
        f"IS attached. But that policy restricts nothing at all",
        accounts=bare)


def management_account_workloads(is_management: Optional[bool],
                                 workloads: Optional[Mapping[str, int]] = None) -> dict:
    """ORG-03 / 2.1.3 — the management account is running workloads.

    ``is_management`` is None when the organisation could not be read.

    DECIDABLE ONLY FROM INSIDE THE MANAGEMENT ACCOUNT, which is the opposite of the usual
    Organizations problem: the other five controls here need the management account's
    *permissions*, this one needs to BE it. Scanning a member account tells you nothing
    about what the management account runs, and returning a pass in that case would be
    inventing evidence."""
    if is_management is None:
        return _unknown("the organisation could not be read, so which account is the "
                        "management account is unknown")
    if not is_management:
        return _unknown("this is a member account. Whether the management account runs "
                        "workloads can only be decided by scanning it")
    counts = {k: int(v) for k, v in (workloads or {}).items() if v}
    if not counts:
        return _ok()
    detail = ", ".join(f"{n} {k}" for k, n in sorted(counts.items()))
    return _fail(
        f"The management account is running workloads ({detail}). An attacker who takes "
        f"over this one account takes over the whole organisation. This account can create and "
        f"detach policies for every member, and no service-control policy applies to it. "
        f"Every workload here is one more way to reach this account",
        workloads=counts)


def accounts_outside_an_ou(root_accounts: Optional[Sequence[str]],
                           ou_count: Optional[int] = None,
                           org_available: bool = True) -> dict:
    """ORG-04 / 2.1.4 — accounts parented directly to the organisation root.

    WHAT THIS DELIBERATELY DOES NOT DECIDE. The recommendation asks that OUs be structured
    by environment and sensitivity. Whether ``ou-prod-1`` means production is a judgement
    about a name, and this function does not make it — a check that scored OU names would
    be scoring a naming convention and calling it a control.

    What it does decide is objective and is the precondition for all of it: an account
    parented to the root is in no OU, so no OU-scoped guardrail can ever reach it, and
    every policy meant for its tier has to be attached to it by hand."""
    if not org_available:
        return _unknown("this account is not in an AWS Organization")
    if root_accounts is None:
        return _unknown("the organisation's account tree could not be read")
    stray = sorted(root_accounts)
    if not stray:
        return _ok()
    return _fail(
        f"{len(stray)} account(s) sit directly under the organisation root, not in "
        f"an organizational unit. So no service-control policy attached to an OU reaches "
        f"them. Every restriction meant for their tier has to be attached to each account "
        f"separately. This step is often missed when an account is added quickly"
        + (f". The organisation has {ou_count} OU(s)" if ou_count is not None else ""),
        accounts=stray)


def delegated_policy_admin(delegated: Optional[Sequence[Mapping]],
                           resource_policy: Optional[str] = None,
                           org_available: bool = True) -> dict:
    """ORG-05 / 2.1.5 — Organizations policy administration is not delegated.

    Delegation is expressed as an Organizations *resource policy* naming a member account,
    so ``resource_policy`` being absent is the finding. ``delegated`` is the delegated-
    administrator list, carried so the message can say whether ANY delegation exists."""
    if not org_available:
        return _unknown("this account is not in an AWS Organization")
    if resource_policy is None and delegated is None:
        return _unknown("the organisation's delegation configuration could not be read")
    if resource_policy:
        return _ok()
    n = len(delegated or [])
    return _fail(
        "No Organizations resource policy delegates policy administration. So creating, "
        "attaching or detaching a service-control policy can only be done from the "
        "management account. Routine governance work must then be done while signed in "
        "to the account from which an attacker can reach the most in the organisation"
        + (f". {n} account(s) are delegated administrators for other services" if n
           else ""),
        delegated_count=n)


def delegated_service_admins(trusted_services: Optional[Sequence[str]],
                             delegated_services: Optional[Sequence[str]] = None,
                             org_available: bool = True) -> dict:
    """ORG-06 / 2.1.6 — an Organizations-integrated service has no delegated administrator.

    The recommendation is open-ended: it names one service as an example and asks the
    reader to repeat the audit for every other integrated service in use. So this reports
    the services that HAVE trusted access enabled and no delegated administrator, naming
    them, rather than reducing an open-ended question to a single number."""
    if not org_available:
        return _unknown("this account is not in an AWS Organization")
    if trusted_services is None:
        return _unknown("organizations:ListAWSServiceAccessForOrganization could not "
                        "be read")
    have = {str(s) for s in (delegated_services or [])}
    missing = sorted(str(s) for s in trusted_services if str(s) not in have)
    if not missing:
        return _ok()
    shown = ", ".join(missing[:6]) + (" …" if len(missing) > 6 else "")
    return _fail(
        f"{len(missing)} service(s) with organisation-wide trusted access have no "
        f"delegated administrator ({shown}). So to administer each one, people must sign "
        f"in to the management account. Delegation moves that daily work into an "
        f"account that a service-control policy can actually limit",
        services=missing)


# ══════════════════════════════════════════════════════════════════════════════
# 2.2 / 2.3 — account contacts
# ══════════════════════════════════════════════════════════════════════════════
_CONTACT_FIELDS = ("FullName", "AddressLine1", "City", "PostalCode", "CountryCode",
                   "PhoneNumber")


def contact_details(contact: Optional[Mapping]) -> dict:
    """ACCT-01 / 2.2 — the account's primary contact information is incomplete.

    DECIDES "POPULATED", NOT "CURRENT". The recommendation asks for details that are
    current; no API returns when a field was last verified, or whether the number still
    reaches a person. Reporting a fully populated record as compliant would be answering
    an easier question than the one asked, so the finding says which half was checked."""
    if contact is None:
        return _unknown("account:GetContactInformation could not be read")
    missing = [f for f in _CONTACT_FIELDS if not str(contact.get(f) or "").strip()]
    if not missing:
        return _ok()
    return _fail(
        f"The account's primary contact record is missing {', '.join(missing)}. AWS uses "
        f"it to contact an owner about suspected compromise, service disruption and "
        f"account recovery. An incomplete record fails at the time it is needed. Note that "
        f"only completeness is checked here. Whether the details are still CURRENT is "
        f"not readable from any API",
        missing=missing)


def security_contact(contact: Optional[Mapping], readable: bool = True) -> dict:
    """ACCT-02 / 2.3 — no SECURITY alternate contact is registered.

    ``readable=False`` distinguishes "the call failed" from "the call succeeded and the
    contact is not set", which the AWS API itself conflates by raising
    ResourceNotFoundException for the second."""
    if not readable:
        return _unknown("account:GetAlternateContact could not be read")
    if contact and str(contact.get("EmailAddress") or "").strip():
        return _ok()
    return _fail(
        "No SECURITY alternate contact is registered on this account. It is the address "
        "AWS uses to report abuse that comes from the account, exposed credentials it "
        "has detected, and security bulletins that need action. Without it, those notices "
        "go to the root email. That is typically one person's mailbox, and often nobody "
        "is monitoring it")


# ══════════════════════════════════════════════════════════════════════════════
# IAM
# ══════════════════════════════════════════════════════════════════════════════
def root_mfa_is_virtual(root_serial: Optional[str], mfa_enabled: bool = True) -> dict:
    """IAM-11 / 2.6 — root MFA is a virtual device rather than a hardware one.

    SEPARATE FROM IAM-01 ON PURPOSE. IAM-01 fires when root has no MFA at all, which is a
    CRITICAL. This fires when root has MFA and it is virtual, which is a MEDIUM. Merging
    them would either inflate "virtual MFA" to critical or deflate "no MFA" to medium, and
    both are wrong. If MFA is off entirely this returns silent, because IAM-01 has already
    said the more important thing."""
    if not mfa_enabled:
        return _unknown("root has no MFA device at all — IAM-01 reports that, and it is "
                        "the more serious finding")
    if root_serial is None:
        return _unknown("the root MFA device serial could not be read")
    if not ROOT_MFA_VIRTUAL_ARN.match(str(root_serial)):
        return _ok()
    return _fail(
        "The root user's MFA is a virtual device. It is an authenticator app whose seed is "
        "stored on a phone. That phone is itself protected by a password and a cloud "
        "backup. So the second factor can be stolen by phishing, restored onto an "
        "attacker's device, or lost with the phone. A hardware key cannot be copied. A "
        "person who has been tricked by an attacker cannot hand it over")


def user_attached_policies(user: str,
                           attached: Optional[Sequence[str]],
                           inline: Optional[Sequence[str]]) -> dict:
    """IAM-12 / 2.13 — an IAM user carries permissions that do not come from a group.

    WHY THIS IS A GOVERNANCE FINDING AND NOT AN ACCESS ONE, and therefore LOW. Whether the
    permissions are excessive is IAMPE's question and it asks it directly. This one is
    about where they are ATTACHED: permissions granted per-user are invisible in every
    group-based review, cannot be revoked by removing someone from a group, and are the
    ones that survive a leaver process."""
    if attached is None and inline is None:
        return _unknown(f"the policies attached to {user} could not be read")
    names = sorted([*(attached or []), *(inline or [])])
    if not names:
        return _ok()
    shown = ", ".join(names[:5]) + (" …" if len(names) > 5 else "")
    return _fail(
        f"IAM user {user} holds {len(names)} policy/policies directly, not through "
        f"a group ({shown}). Direct grants do not appear in a group-membership review. "
        f"They are not removed when the user is taken out of a group. Over time they "
        f"become different from the access of the users this user is supposed to match",
        policies=names)


def support_role(entities: Optional[Mapping]) -> dict:
    """IAM-13 / 2.15 — no principal can raise an AWS Support case.

    ``entities`` is what ``iam:ListEntitiesForPolicy`` returned for AWSSupportAccess, or
    None if the read failed. Roles, users and groups all count: the control asks that
    somebody be able to open a case without being an administrator, and any of the three
    satisfies that."""
    if entities is None:
        return _unknown(f"iam:ListEntitiesForPolicy could not be read for "
                        f"{_SUPPORT_POLICY}")
    n = (len(entities.get("PolicyRoles") or [])
         + len(entities.get("PolicyUsers") or [])
         + len(entities.get("PolicyGroups") or []))
    if n:
        return _ok()
    return _fail(
        f"No role, user or group has the {_SUPPORT_POLICY} policy. So only an "
        f"administrator can raise a support case. During an incident this is a problem. "
        f"The people handling the incident are the people who most need to open a case. "
        f"Giving them administrator access to open one turns one incident into two")


def federated_human_access(console_users: Optional[Sequence[str]],
                           identity_sources: Optional[Sequence[str]]) -> dict:
    """IAM-14 / 2.19 — human sign-in still goes through IAM users.

    SCOPED TO USERS WITH A CONSOLE PASSWORD, which is the whole design of this check. An
    IAM user with no password is a service account: it is not a human bypassing
    federation, and failing it would push an operator toward a migration that improves
    nothing and breaks a running integration. The recommendation is about people."""
    if console_users is None:
        return _unknown("the credential report could not be read, so console users could "
                        "not be listed")
    users = sorted(console_users)
    if not users:
        return _ok()
    srcs = sorted(identity_sources or [])
    shown = ", ".join(users[:5]) + (" …" if len(users) > 5 else "")
    where = (f"An identity source is already configured ({', '.join(srcs)}). These "
             f"users are a parallel path around it"
             if srcs else
             "No IAM Identity Center instance, SAML provider or OIDC provider is "
             "configured. So each of these is a local credential with its own "
             "password, its own MFA state and its own lifecycle")
    return _fail(
        f"{len(users)} IAM user(s) can sign in to the console with a password ({shown}). "
        f"{where}. A person who leaves the company is removed from the directory, but "
        f"keeps access here until somebody remembers this account exists",
        users=users, sources=srcs)


def cloudshell_access(entities: Optional[Mapping]) -> dict:
    """IAM-15 / 2.20 — AWSCloudShellFullAccess is broadly attached.

    CloudShell full access includes file upload and download, so it is a bidirectional
    data path between a workstation and the account that no VPC control, endpoint policy
    or flow log sees."""
    if entities is None:
        return _unknown(f"iam:ListEntitiesForPolicy could not be read for "
                        f"{_CLOUDSHELL_POLICY}")
    names = sorted(
        [str(r.get("RoleName")) for r in (entities.get("PolicyRoles") or [])]
        + [str(u.get("UserName")) for u in (entities.get("PolicyUsers") or [])]
        + [str(g.get("GroupName")) for g in (entities.get("PolicyGroups") or [])])
    if not names:
        return _ok()
    shown = ", ".join(names[:6]) + (" …" if len(names) > 6 else "")
    return _fail(
        f"{_CLOUDSHELL_POLICY} is attached to {len(names)} principal(s) ({shown}). The "
        f"policy includes CloudShell's file upload and download actions. Together they "
        f"let files move in both directions between an operator's workstation and this "
        f"account. This path leaves no VPC flow log, goes through no endpoint policy, and is "
        f"recorded only in CloudTrail",
        principals=names)


# ══════════════════════════════════════════════════════════════════════════════
# compute / storage / logging / network
# ══════════════════════════════════════════════════════════════════════════════
def instance_without_role(instance: Mapping) -> dict:
    """EC2-18 / 2.16 — a running instance has no instance profile.

    WHAT IT CANNOT SEE, stated because the gap matters. An instance with no role either
    needs no AWS access — fine — or is reaching AWS with a static key that was baked into
    the AMI, dropped in user data, or written to disk by a configuration tool. This check
    cannot tell those two apart; EC2-07 finds keys in user data, and neither sees a key on
    the filesystem. The finding therefore reports the absence, not the conclusion."""
    if (instance.get("IamInstanceProfile") or {}).get("Arn"):
        return _ok()
    iid = instance.get("InstanceId", "?")
    return _fail(
        f"Instance {iid} has no IAM instance profile. If it calls any AWS API, it uses "
        f"a long-lived access key. Someone had to put that key on the host, and it must "
        f"be rotated by hand. A key on an instance also remains after the instance is "
        f"gone, in the AMI and in every snapshot taken of it. An instance role issues "
        f"credentials that rotate automatically and cannot leave the instance")


def bucket_mfa_delete(bucket: str, versioning: Optional[Mapping]) -> dict:
    """S3-11 / 3.1.2 — MFA Delete is not enabled on a bucket.

    STATES THE PRECONDITION RATHER THAN FAILING PAST IT. MFA Delete is a property of
    versioning: on an unversioned bucket it cannot be set at all, so "enable MFA Delete" is
    not actionable and the finding says the actionable thing instead — enable versioning
    first. Emitting the same message for both states would send an operator to a console
    page where the option is greyed out."""
    if versioning is None:
        return _unknown(f"s3:GetBucketVersioning could not be read for {bucket}")
    status = str(versioning.get("Status") or "")
    if str(versioning.get("MFADelete") or "") == "Enabled":
        return _ok()
    if status != "Enabled":
        return _fail(
            f"Bucket {bucket} has no MFA Delete, and cannot have it. Versioning is "
            f"{status or 'not enabled'}, and MFA Delete is a versioning property. Without "
            f"versioning, a delete is final, and the control this recommendation asks for "
            f"cannot be set. To fix this, enable versioning first",
            versioning=False)
    return _fail(
        f"Bucket {bucket} is versioned but MFA Delete is off. So any principal with "
        f"s3:DeleteObjectVersion can permanently remove object versions. With "
        f"s3:PutBucketVersioning, it can also suspend versioning first. MFA Delete requires "
        f"the root user's physical second factor for those two operations. An attacker "
        f"holding a stolen role cannot provide that factor",
        versioning=True)


def trail_log_validation(trail: Mapping) -> dict:
    """LOG-11 / 4.2 — CloudTrail log file validation is disabled.

    Validation makes CloudTrail write a signed digest for each delivered file. Without it
    a log file can be altered or removed from its bucket and nothing distinguishes the
    result from a period with no activity — which is exactly the state an intruder wants
    the record left in."""
    if trail.get("LogFileValidationEnabled"):
        return _ok()
    name = trail.get("Name") or trail.get("TrailARN") or "?"
    return _fail(
        f"Trail {name} has log file validation disabled. So CloudTrail publishes no signed "
        f"digest of the files it delivers. An edited or deleted log file then looks the "
        f"same as an hour with no activity. The audit trail cannot be shown to be "
        f"complete. A complete trail is what makes the logs evidence, not only monitoring "
        f"data")


def trail_bucket_access_logging(trail_name: str, bucket: Optional[str],
                                logging_cfg: Optional[Mapping]) -> dict:
    """LOG-12 / 4.4 — the CloudTrail bucket does not record who reads it.

    SCOPED TO THE TRAIL'S OWN BUCKET, which is the difference between this and S3-05.
    S3-05 warns about access logging on every bucket as general hygiene and never fails.
    This one fails, because the bucket in question holds the record of everything anyone
    did in the account, and reads of it are the reads most worth having a record of."""
    if not bucket:
        return _unknown(f"trail {trail_name} does not name an S3 bucket")
    if logging_cfg is None:
        return _unknown(f"s3:GetBucketLogging could not be read for {bucket}")
    if (logging_cfg.get("LoggingEnabled") or {}).get("TargetBucket"):
        return _ok()
    return _fail(
        f"The CloudTrail bucket {bucket} (trail {trail_name}) has S3 server access logging "
        f"disabled. So there is no record of who read or downloaded the audit logs. "
        f"An intruder reads the trail to learn what was recorded about them and to "
        f"decide what to remove. It is the one access to this bucket that leaves no "
        f"trace unless this logging is on")


def peering_route_scope(route_table: Mapping,
                        peering_cidrs: Optional[Mapping[str, str]] = None) -> dict:
    """VPC-07 / 6.6 — a peering route carries an entire peer CIDR.

    ``peering_cidrs`` maps pcx-id -> the peer's CIDR, used only to make the message
    concrete; the finding does not depend on it.

    WHAT "LEAST ACCESS" MEANS HERE, since the phrase is doing real work. A peering
    connection is not a firewall: every route pointed at it makes the whole of that
    destination prefix reachable, subject only to security groups at the far end. A /16
    route says "any host in the peer VPC", and the usual intent was "the three subnets
    running the shared service"."""
    routes = route_table.get("Routes") or []
    wide = []
    for r in routes:
        pcx = r.get("VpcPeeringConnectionId")
        if not pcx or str(r.get("State") or "active") != "active":
            continue
        dest = r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock")
        if not dest:
            continue
        try:
            prefix = int(str(dest).rsplit("/", 1)[1])
        except (IndexError, ValueError):
            continue
        is_v6 = ":" in str(dest)
        # /16 or wider on IPv4, /56 or wider on IPv6 — the sizes AWS hands out for a
        # whole VPC, as opposed to the /24-ish a single subnet occupies.
        if (is_v6 and prefix <= 56) or (not is_v6 and prefix <= 16):
            wide.append((str(dest), str(pcx)))
    if not wide:
        return _ok()
    rtb = route_table.get("RouteTableId", "?")
    shown = ", ".join(f"{d} via {p}" for d, p in wide[:4])
    return _fail(
        f"Route table {rtb} sends whole-VPC prefixes across peering connections "
        f"({shown}). A peering route is not filtered. Everything in that prefix becomes "
        f"reachable. Only the security groups on the other side then decide who answers. "
        f"If you route only the subnets that host the shared service, the rest of the "
        f"peer VPC has no route and cannot be reached",
        routes=wide)


def vpc_endpoint_usage(vpc_id: str, endpoint_count: int,
                       has_internet_path: bool) -> dict:
    """VPC-08 / 6.8 — a VPC reaches AWS services over the public path.

    BOTH CONDITIONS ARE REQUIRED, and the second is what keeps this from being noise. A
    VPC with no internet gateway and no NAT is not sending anything over the public
    network regardless of its endpoint list — its instances either use endpoints or have
    no AWS connectivity at all. Failing it would produce an unfixable finding on every
    isolated VPC in the estate."""
    if not has_internet_path:
        return _ok()
    if endpoint_count:
        return _ok()
    return _fail(
        f"VPC {vpc_id} has a path to the internet and no VPC endpoints. So every call its "
        f"workloads make to S3, DynamoDB, KMS, Secrets Manager or any other AWS service "
        f"leaves through the gateway. It crosses the public network to reach an AWS "
        f"endpoint. An interface or gateway endpoint keeps that traffic on the AWS "
        f"network. It also lets an endpoint policy restrict which resources can be "
        f"reached at all. That second part is a security control, not only a routing one")


# ══════════════════════════════════════════════════════════════════════════════
# the declarations
# ══════════════════════════════════════════════════════════════════════════════
CHECKS = _cd.register(
    # ── 2.1 Organizations ────────────────────────────────────────────────────
    _C(id="ORG-01", section="ORGANIZATIONS", severity="HIGH",
       compliance={"CIS": "2.1.1", "PCI-DSS": "8.2.2", "HIPAA": "164.312(a)(1)",
                   "SOC2": "CC6.1", "NIST": "AC-6(5)"},
       remediation=(
           "Enable centralized root access from the management account: "
           "aws iam enable-organizations-root-credentials-management ; then "
           "aws iam enable-organizations-root-sessions to keep a supported way to do the "
           "few actions that still require root. Confirm with "
           "aws iam list-organizations-features . The control is to remove the "
           "credential. Protecting a credential that still exists in 300 accounts is not "
           "the control"),
       risk=("Every member account in an AWS Organization is created with its own root "
             "user. No service-control policy applies to that credential. It has its own "
             "password and its own MFA state. It is not listed in any central inventory. "
             "The organisation controls no mechanism that can rotate it. Centralized root "
             "access removes the password and access keys from member accounts "
             "completely. After that, there is no credential to protect, to steal by "
             "phishing, or to forget. Root sessions then give a narrow, logged, "
             "time-limited way to do the few operations that really require root."),
       impact=("Every member account keeps a permanent privileged credential. No "
               "organisation-level control can restrict, monitor or rotate it."),
       steps=("Sign in to the management account and confirm the organisation has all "
              "features enabled: aws organizations describe-organization",
              "Enable centralized management: aws iam "
              "enable-organizations-root-credentials-management",
              "Enable privileged sessions so that real root tasks are still possible: aws iam "
              "enable-organizations-root-sessions",
              "Verify both are listed: aws iam list-organizations-features"),
       permissions=(_P("iam:ListOrganizationsFeatures",
                       "reads which organisation-wide root credential features are "
                       "enabled; without it ORG-01 cannot tell centralized root "
                       "management from a member account that simply denied the call"),)),

    _C(id="ORG-02", section="ORGANIZATIONS", severity="HIGH",
       compliance={"CIS": "2.1.2", "PCI-DSS": "7.2.1", "HIPAA": "164.312(a)(1)",
                   "SOC2": "CC6.3", "NIST": "AC-3"},
       remediation=(
           "Attach a restrictive service-control policy to the OU or account: "
           "aws organizations create-policy --type SERVICE_CONTROL_POLICY --name "
           "baseline-guardrails --content file://scp.json , then "
           "aws organizations attach-policy --policy-id <POLICY_ID> --target-id "
           "<OU_OR_ACCOUNT_ID> . List the policies that really apply to an account with "
           "aws organizations list-policies-for-target --target-id <ACCOUNT_ID> --filter "
           "SERVICE_CONTROL_POLICY . FullAWSAccess alone is not a restriction"),
       risk=("AWS Organizations attaches the FullAWSAccess policy to every root, "
             "organizational unit and account. It does not allow the last policy to be "
             "detached. So every account always has a service-control policy attached. "
             "An audit that only checks that one is present always passes and measures "
             "nothing. An account whose whole inherited policy set is FullAWSAccess is "
             "governed by no organisational control at all. Nothing stops a principal "
             "there from disabling CloudTrail, leaving the approved regions, or removing "
             "the account from the organisation."),
       impact=("Nothing at the organisation level limits what principals in the account "
               "may do. This includes disabling the controls that would report it."),
       steps=("List the policies that actually reach each account: aws organizations "
              "list-policies-for-target --target-id <ACCOUNT_ID> --filter "
              "SERVICE_CONTROL_POLICY",
              "Write a baseline policy that denies leaving the approved regions, changing "
              "CloudTrail and using root. Then create it: aws organizations create-policy --type "
              "SERVICE_CONTROL_POLICY --name baseline-guardrails --content file://scp.json",
              "Attach it to the OU rather than to each account: aws organizations "
              "attach-policy --policy-id <POLICY_ID> --target-id <OU_ID>",
              "List the target's policies again. Confirm that a policy other than "
              "FullAWSAccess is now returned"),
       permissions=(_P("organizations:ListPolicies",
                       "enumerates the service-control and resource-control policies in "
                       "the organisation, which is the set ORG-02 tests each account "
                       "against"),
                    _P("organizations:ListPoliciesForTarget",
                       "returns the policies that actually reach a given account, which "
                       "is the only way to tell an inherited guardrail from an attached "
                       "one that restricts nothing"),
                    _P("organizations:ListAccounts",
                       "enumerates the accounts in the organisation so ORG-02 reports "
                       "which ones are ungoverned rather than only that some are"))),

    _C(id="ORG-03", section="ORGANIZATIONS", severity="MEDIUM",
       compliance={"CIS": "2.1.3", "PCI-DSS": "7.2.1", "HIPAA": "164.312(a)(1)",
                   "SOC2": "CC6.1", "NIST": "AC-6"},
       remediation=(
           "Move the workloads out of the management account into a member account. "
           "Create one with aws organizations create-account --email <EMAIL> "
           "--account-name <NAME> , move the resources, and keep the management "
           "account for organisation administration only. First list what is there: "
           "aws ec2 describe-instances --query 'Reservations[].Instances[].InstanceId' "
           "and aws lambda list-functions --query 'Functions[].FunctionName'"),
       risk=("The management account can create, attach and detach policies for every "
             "member account, close accounts, and change the organisation's structure. No "
             "service-control policy applies to it. So the usual organisational "
             "restrictions do not limit a principal that gets access to it. If this one "
             "account is compromised, every other account is compromised. Any workload "
             "running there gives an attacker more ways into it. An exploitable instance, "
             "an over-permissive Lambda execution role or a public bucket in the "
             "management account is not an incident that stays in one account."),
       impact=("If a workload in the management account is compromised, the attacker can "
               "go directly to control of every account in the organisation."),
       steps=("List the workload resources that are now in the management account "
              "(instances, functions, databases, buckets holding application data)",
              "Create or choose a member account to host them: aws organizations "
              "create-account --email <EMAIL> --account-name <NAME>",
              "Migrate the workloads, then remove the originals from the management "
              "account",
              "Re-run the scan against the management account and confirm ORG-03 passes"),
       permissions=(_P("organizations:DescribeOrganization",
                       "returns the management account id, which is the only way to know "
                       "whether the account being scanned is the management account at "
                       "all"),)),

    _C(id="ORG-04", section="ORGANIZATIONS", severity="LOW",
       compliance={"CIS": "2.1.4", "PCI-DSS": "7.2.1", "HIPAA": "164.312(a)(1)",
                   "SOC2": "CC6.3", "NIST": "AC-3"},
       remediation=(
           "Create organizational units that match environment and sensitivity. Move the "
           "accounts that are in no OU into them: aws organizations create-organizational-unit "
           "--parent-id <ROOT_ID> --name Production , then "
           "aws organizations move-account --account-id <ACCOUNT_ID> --source-parent-id "
           "<ROOT_ID> --destination-parent-id <OU_ID> . Attach the tier's restrictive "
           "policies to the OU, not to each account"),
       risk=("An account attached directly to the organisation root is in no "
             "organizational unit. So no service-control policy attached to an OU can "
             "apply to it. Every restriction meant for its tier must be attached to that "
             "account separately. People skip that step when an account is created "
             "quickly or by a different team. The result is an account that every "
             "inventory shows as part of the organisation, but that is governed like a "
             "standalone account. Note that this check decides only whether accounts are "
             "in an OU. Whether the OU structure really matches environment and "
             "sensitivity is a judgement about names. No API can decide it."),
       impact=("Restrictions attached to OUs do not apply to the account. Its governance "
               "depends on somebody remembering to attach policies by hand."),
       steps=("List what is directly under the root: aws organizations "
              "list-accounts-for-parent --parent-id <ROOT_ID>",
              "Create OUs for the environment and sensitivity tiers you actually operate: "
              "aws organizations create-organizational-unit --parent-id <ROOT_ID> --name "
              "<TIER>",
              "Move each account that is in no OU: aws organizations move-account --account-id "
              "<ACCOUNT_ID> --source-parent-id <ROOT_ID> --destination-parent-id <OU_ID>",
              "Confirm the tier's policies now reach it: aws organizations "
              "list-policies-for-target --target-id <ACCOUNT_ID> --filter "
              "SERVICE_CONTROL_POLICY"),
       permissions=(_P("organizations:ListRoots",
                       "returns the organisation root id, which is the parent every "
                       "ungoverned account is attached to and the anchor for the whole "
                       "OU walk"),
                    _P("organizations:ListAccountsForParent",
                       "lists the accounts attached directly to the root, which is "
                       "exactly the finding ORG-04 reports"),
                    _P("organizations:ListOrganizationalUnitsForParent",
                       "counts the OUs that do exist, so the finding can say whether the "
                       "organisation has no structure at all or a structure some accounts "
                       "are missing from"))),

    _C(id="ORG-05", section="ORGANIZATIONS", severity="LOW",
       compliance={"CIS": "2.1.5", "PCI-DSS": "7.2.1", "HIPAA": "164.308(a)(3)(ii)(A)",
                   "SOC2": "CC6.3", "NIST": "AC-6(5)"},
       remediation=(
           "Delegate policy administration to a dedicated member account with an "
           "Organizations resource policy: aws organizations put-resource-policy "
           "--content file://delegation.json , naming the member account and the "
           "organizations: policy actions it may perform. Verify with "
           "aws organizations describe-resource-policy"),
       risk=("Without a delegation resource policy, every routine governance action can "
             "only be done while signed in to the management account. Examples are "
             "creating a service-control policy, attaching one to an OU, and reviewing "
             "what applies to an account. From the management account an attacker can "
             "reach more than from any other account in the organisation. The effect is "
             "that people work in it regularly for ordinary tasks. Sessions there become "
             "normal. Monitoring of them becomes a source of unimportant alerts. The "
             "separation between organisation administration and organisation governance "
             "is lost."),
       impact=("Routine policy work must be done from the management account. Sign-in to "
               "the highest-privilege account in the organisation becomes a normal event."),
       steps=("Choose or create a member account to own policy administration",
              "Write a delegation policy that names that account and the organizations: "
              "actions it may perform",
              "Apply it: aws organizations put-resource-policy --content "
              "file://delegation.json",
              "Confirm it is in place: aws organizations describe-resource-policy"),
       permissions=(_P("organizations:DescribeResourcePolicy",
                       "returns the delegation policy, which is the mechanism that moves "
                       "policy administration off the management account and the only "
                       "place that delegation is recorded"),
                    _P("organizations:ListDelegatedAdministrators",
                       "lists accounts already delegated for other services, so the "
                       "finding can say whether delegation is unused entirely or merely "
                       "unused for policy administration"))),

    _C(id="ORG-06", section="ORGANIZATIONS", severity="LOW",
       compliance={"CIS": "2.1.6", "PCI-DSS": "7.2.1", "HIPAA": "164.308(a)(3)(ii)(A)",
                   "SOC2": "CC6.3", "NIST": "AC-6"},
       remediation=(
           "Register a delegated administrator for each integrated service in use, for "
           "example: aws organizations register-delegated-administrator --account-id "
           "<MEMBER_ACCOUNT_ID> --service-principal cloudtrail.amazonaws.com . List what "
           "has trusted access with aws organizations "
           "list-aws-service-access-for-organization and what is already delegated with "
           "aws organizations list-delegated-administrators"),
       risk=("A service with organisation-wide trusted access but no delegated "
             "administrator can only be administered from the management account. In "
             "practice, the team that runs CloudTrail, GuardDuty, Security Hub or Config "
             "for the organisation is given access to the account that controls every "
             "other account. They get it to do work that is not organisation "
             "administration. Delegation moves that work into a member account. There, a "
             "service-control policy can limit it, and a compromise stays in that "
             "account."),
       impact=("To operate organisation-wide services, people need access to the "
               "management account. More people can reach it, for more reasons."),
       steps=("List the services with trusted access: aws organizations "
              "list-aws-service-access-for-organization",
              "List the ones already delegated: aws organizations "
              "list-delegated-administrators",
              "For each service in use with no delegated administrator, register one: aws "
              "organizations register-delegated-administrator --account-id <ACCOUNT_ID> "
              "--service-principal <SERVICE_PRINCIPAL>",
              "Confirm the service now appears against the delegated account"),
       permissions=(_P("organizations:ListAWSServiceAccessForOrganization",
                       "lists the services granted organisation-wide trusted access, "
                       "which is the set the recommendation asks to be delegated"),
                    _P("organizations:ListDelegatedServicesForAccount",
                       "returns the services a member account already administers, "
                       "without which ORG-06 would report every trusted service as "
                       "undelegated"))),

    # ── 2.2 / 2.3 account contacts ───────────────────────────────────────────
    _C(id="ACCT-01", section="ORGANIZATIONS", severity="LOW",
       compliance={"CIS": "2.2", "PCI-DSS": "12.5.1", "HIPAA": "164.308(a)(2)",
                   "SOC2": "CC2.2", "NIST": "CM-8"},
       remediation=(
           "Fill in the account's primary contact record: aws account "
           "put-contact-information --contact-information "
           "'{\"FullName\":\"<NAME>\",\"AddressLine1\":\"<ADDRESS>\",\"City\":\"<CITY>\","
           "\"PostalCode\":\"<POSTCODE>\",\"CountryCode\":\"<CC>\","
           "\"PhoneNumber\":\"<PHONE>\"}' . Read it back with "
           "aws account get-contact-information"),
       risk=("AWS uses the primary contact record to reach an account owner about "
             "suspected compromise, service disruption, billing enforcement and account "
             "recovery. An incomplete record fails at the time it is needed, and it "
             "fails without any warning. Nothing in the console warns that a missing "
             "phone number means a recovery request cannot be verified. This check "
             "decides completeness only. It does not decide whether the details are "
             "still current: whether the named person still works here, or whether the "
             "phone number still works. No API exposes that, and it is not claimed."),
       impact=("AWS cannot reach an owner about compromise or recovery. Account ownership "
               "is not recorded in any authoritative place."),
       steps=("Read the current record: aws account get-contact-information",
              "Fill in every field. Where possible, name a role or team, not one "
              "person: aws account put-contact-information --contact-information "
              "'{...}'",
              "Add a calendar reminder to check the details again, because this check "
              "can measure completeness only"),
       permissions=(_P("account:GetContactInformation",
                       "reads the account's primary contact record; without it ACCT-01 "
                       "cannot distinguish an unpopulated record from an unreadable one"),)),

    _C(id="ACCT-02", section="ORGANIZATIONS", severity="MEDIUM",
       compliance={"CIS": "2.3", "PCI-DSS": "12.10.1", "HIPAA": "164.308(a)(6)(ii)",
                   "SOC2": "CC7.3", "NIST": "SI-4"},
       remediation=(
           "Register a security contact that someone monitors. A team distribution list "
           "is better than one person: aws account put-alternate-contact "
           "--alternate-contact-type SECURITY --email-address <TEAM_EMAIL> --name "
           "<TEAM_NAME> --title 'Security Team' --phone-number <PHONE> . Verify with "
           "aws account get-alternate-contact --alternate-contact-type SECURITY"),
       risk=("The SECURITY alternate contact is the address AWS uses to report abuse "
             "that comes from the account, credentials it has found exposed in public "
             "repositories, and security bulletins that require action. With no alternate "
             "contact set, those notices go to the root user's email address. That is "
             "typically one person's mailbox. It was often created when the account was "
             "opened, and frequently nobody monitors it now. The worst possible result is "
             "that AWS detects a leaked key and the notice reaches nobody who reads it. "
             "Setting this control costs one API call."),
       impact=("AWS security notices about this account go to an address nobody is "
               "monitoring. This includes exposed credentials that AWS has detected."),
       steps=("Check the current setting: aws account get-alternate-contact "
              "--alternate-contact-type SECURITY",
              "Set a monitored team address: aws account put-alternate-contact "
              "--alternate-contact-type SECURITY --email-address <TEAM_EMAIL> --name "
              "<TEAM_NAME> --title 'Security Team' --phone-number <PHONE>",
              "Confirm that someone monitors the mailbox and that it sends to an on-call "
              "rota, not to a folder"),
       permissions=(_P("account:GetAlternateContact",
                       "reads the SECURITY alternate contact; the API raises "
                       "ResourceNotFound when none is set, so the read is also how "
                       "ACCT-02 tells 'not set' from 'not permitted'"),)),

    # ── IAM ──────────────────────────────────────────────────────────────────
    _C(id="IAM-11", section="IAM", severity="MEDIUM",
       compliance={"CIS": "2.6", "PCI-DSS": "8.4.1", "HIPAA": "164.312(d)",
                   "SOC2": "CC6.1", "NIST": "IA-2(1)"},
       remediation=(
           "Replace the root user's virtual MFA with a hardware device. Confirm what is "
           "registered: aws iam list-virtual-mfa-devices --assignment-status Assigned "
           "(the SerialNumber of a virtual device is an arn:aws:iam:: ARN. The "
           "SerialNumber of a hardware device is not). Then register the hardware key in "
           "the console under Security credentials. Deregister the virtual device only "
           "after you confirm that the hardware key works"),
       risk=("A virtual MFA device is a shared secret held in an authenticator app. That "
             "app is on a phone protected by a screen lock. In most configurations it is "
             "backed up to a cloud account. So anyone who compromises that cloud account "
             "can restore the second factor onto another device. A relay site can also "
             "steal it by phishing in real time. A hardware security key cannot be copied "
             "and cannot be restored on another device. It is bound to the origin it was "
             "registered against, so it does not authenticate to a phishing proxy. No "
             "policy can restrict the root user's credential, so for the root user that "
             "difference is the whole control."),
       impact=("The root user's second factor can be stolen by phishing or restored onto "
               "an attacker's device. No policy can then restrict what the attacker does."),
       steps=("Confirm the root device is virtual: aws iam list-virtual-mfa-devices "
              "--assignment-status Assigned and look for a SerialNumber ending in "
              ":mfa/root-account-mfa-device",
              "Obtain a FIDO2 security key and register it on the root user in the "
              "console under My Security Credentials",
              "Test a root sign-in with the hardware key before removing anything",
              "Deregister the virtual device after the hardware key is proven to work"),
       permissions=(_P("iam:ListVirtualMFADevices",
                       "returns the assigned virtual MFA devices; the presence of the "
                       "root user in that list is precisely what distinguishes a virtual "
                       "root factor from a hardware one"),)),

    _C(id="IAM-12", section="IAM", severity="LOW",
       compliance={"CIS": "2.13", "PCI-DSS": "7.2.2", "HIPAA": "164.308(a)(4)(ii)(B)",
                   "SOC2": "CC6.3", "NIST": "AC-6"},
       remediation=(
           "Move the permissions to a group and detach them from the user: "
           "aws iam add-user-to-group --group-name <GROUP> --user-name <USER> ; "
           "aws iam detach-user-policy --user-name <USER> --policy-arn <POLICY_ARN> ; "
           "for inline policies aws iam delete-user-policy --user-name <USER> "
           "--policy-name <NAME> . Confirm with aws iam list-attached-user-policies "
           "--user-name <USER>"),
       risk=("Permissions attached directly to a user do not appear in any group-based "
             "access review. They are not removed when the user is taken out of a group. "
             "Over time they become different from the permissions of the users who are "
             "supposed to have the same access. The practical result appears during a "
             "leaver or role-change process. Removing someone from every group looks like "
             "removing their access, but the direct grants remain. This is a governance "
             "finding, not an access finding. Whether the permissions themselves are "
             "excessive is a separate question. The privilege-escalation checks answer it "
             "directly, which is why this is rated LOW."),
       impact=("Access reviews and leaver processes that work through group membership "
               "miss these grants without any warning."),
       steps=("List what the user holds directly: aws iam list-attached-user-policies "
              "--user-name <USER> and aws iam list-user-policies --user-name <USER>",
              "Create or identify a group that represents the user's actual role and "
              "attach the policy there: aws iam attach-group-policy --group-name <GROUP> "
              "--policy-arn <POLICY_ARN>",
              "Add the user to the group: aws iam add-user-to-group --group-name <GROUP> "
              "--user-name <USER>",
              "Detach the direct grants. List again to confirm that nothing remains"),
       permissions=(_P("iam:ListAttachedUserPolicies",
                       "returns the managed policies attached straight to a user, which "
                       "is half of what 2.13 asks about and is invisible from group "
                       "membership alone"),
                    _P("iam:ListUserPolicies",
                       "returns inline user policies, the half that no policy-ARN "
                       "inventory can find because an inline policy has no ARN"))),

    _C(id="IAM-13", section="IAM", severity="LOW",
       compliance={"CIS": "2.15", "PCI-DSS": "12.10.1", "HIPAA": "164.308(a)(6)(ii)",
                   "SOC2": "CC7.3", "NIST": "AC-6"},
       remediation=(
           "Create a role that can open support cases and nothing else: "
           "aws iam create-role --role-name AWSSupportRole --assume-role-policy-document "
           "file://trust.json ; aws iam attach-role-policy --role-name AWSSupportRole "
           "--policy-arn arn:aws:iam::aws:policy/AWSSupportAccess . Verify with "
           "aws iam list-entities-for-policy --policy-arn "
           "arn:aws:iam::aws:policy/AWSSupportAccess"),
       risk=("When nobody holds AWSSupportAccess, only an administrator can open a "
             "support case. This limit causes the most trouble during an incident. The "
             "people who handle the incident are the people who most need a case open "
             "with AWS. The only way to let them open one is to grant administrator "
             "access when there is little time. The policy itself is narrow. It permits "
             "support case operations and nothing else. So the role is a real "
             "least-privilege way to make escalation to AWS possible without giving "
             "anyone wider access."),
       impact=("To open a support case during an incident, somebody must be granted "
               "administrator access."),
       steps=("Check whether anything holds the policy: aws iam list-entities-for-policy "
              "--policy-arn arn:aws:iam::aws:policy/AWSSupportAccess",
              "Create a role trusted by the responders who need it: aws iam create-role "
              "--role-name AWSSupportRole --assume-role-policy-document file://trust.json",
              "Attach the managed policy: aws iam attach-role-policy --role-name "
              "AWSSupportRole --policy-arn arn:aws:iam::aws:policy/AWSSupportAccess",
              "Confirm the role now appears in list-entities-for-policy"),
       permissions=(_P("iam:ListEntitiesForPolicy",
                       "returns the roles, users and groups carrying a managed policy; "
                       "it is how IAM-13 and IAM-15 decide whether AWSSupportAccess and "
                       "AWSCloudShellFullAccess are held, and by whom"),)),

    _C(id="IAM-14", section="IAM", severity="MEDIUM",
       compliance={"CIS": "2.19", "PCI-DSS": "8.2.1", "HIPAA": "164.312(a)(2)(i)",
                   "SOC2": "CC6.1", "NIST": "IA-2"},
       remediation=(
           "Move human sign-in to IAM Identity Center or an existing federation, then "
           "remove the console passwords: aws sso-admin list-instances to find or confirm "
           "an Identity Center instance, and aws iam delete-login-profile --user-name "
           "<USER> after the person can sign in through the directory. Do not change "
           "service users that have no password. This control is not about them"),
       risk=("An IAM user with a console password is a local credential. It has its own "
             "password, its own MFA state and its own lifecycle. The corporate directory "
             "governs none of them. When someone leaves, they are disabled in the "
             "directory, and this account keeps working until somebody remembers it "
             "exists. With federation, the directory is the single place where access is "
             "both granted and revoked. Joiner, mover and leaver processes then apply to "
             "AWS automatically. This check covers only users that have a console "
             "password, and this is intended. An IAM user without one is a service "
             "account, not a person bypassing federation. Failing it would push operators "
             "toward a migration that improves nothing."),
       impact=("Human access to AWS continues after the person is removed from the "
               "corporate directory, because it does not depend on the directory."),
       steps=("List the users with console passwords from the credential report: aws iam "
              "generate-credential-report then aws iam get-credential-report",
              "Confirm or create an identity source: aws sso-admin list-instances , or "
              "aws iam list-saml-providers",
              "Migrate each person to a permission set or federated role, and verify they "
              "can sign in that way",
              "Remove the console password: aws iam delete-login-profile --user-name <USER>"),
       permissions=(_P("iam:ListSAMLProviders",
                       "shows whether SAML federation is configured, which decides "
                       "whether IAM-14 reports console users as a parallel path around "
                       "an existing identity source or as the only path there is"),
                    _P("iam:ListOpenIDConnectProviders",
                       "the OIDC half of the same question; an estate federating through "
                       "OIDC has an identity source that a SAML-only read would miss"),
                    _P("sso:ListInstances",
                       "reports whether IAM Identity Center is in use, the most common "
                       "identity source of the three and the one AWS now recommends"))),

    _C(id="IAM-15", section="IAM", severity="MEDIUM",
       compliance={"CIS": "2.20", "PCI-DSS": "7.2.2", "HIPAA": "164.312(a)(1)",
                   "SOC2": "CC6.3", "NIST": "AC-6(1)"},
       remediation=(
           "Detach AWSCloudShellFullAccess and grant only the CloudShell actions actually "
           "needed: aws iam detach-role-policy --role-name <ROLE> --policy-arn "
           "arn:aws:iam::aws:policy/AWSCloudShellFullAccess (or detach-user-policy / "
           "detach-group-policy). Where CloudShell is required without file transfer, "
           "attach a custom policy that denies cloudshell:GetFileDownloadUrls and "
           "cloudshell:GetFileUploadUrls"),
       risk=("AWSCloudShellFullAccess grants every CloudShell action. Two of them, "
             "GetFileUploadUrls and GetFileDownloadUrls, together make a two-way file "
             "transfer channel between an operator's workstation and the AWS "
             "environment. That channel does not go through a VPC, so it appears in no "
             "flow log. No VPC endpoint policy applies to it. It is recorded only in "
             "CloudTrail, where it looks like ordinary console activity. A principal "
             "with this policy and read access to sensitive data has a way to send data "
             "out that none of the network controls in the account can see or stop."),
       impact=("Holders get a two-way file transfer path in and out of the account that "
               "no network control sees."),
       steps=("List who holds it: aws iam list-entities-for-policy --policy-arn "
              "arn:aws:iam::aws:policy/AWSCloudShellFullAccess",
              "For each principal that does not need CloudShell, detach it: aws iam "
              "detach-role-policy --role-name <ROLE> --policy-arn "
              "arn:aws:iam::aws:policy/AWSCloudShellFullAccess",
              "For those that do, replace it with a policy that denies "
              "cloudshell:GetFileUploadUrls and cloudshell:GetFileDownloadUrls",
              "Re-run list-entities-for-policy and confirm the remaining holders are "
              "intended"),
       permissions=(_P("iam:ListEntitiesForPolicy",
                       "returns who holds AWSCloudShellFullAccess. Declared here as well "
                       "as on IAM-13 on purpose: the ledger is read by someone deciding "
                       "one grant at a time, and a check whose action is only declared "
                       "elsewhere looks like it needs nothing"),)),

    # ── compute / storage / logging / network ────────────────────────────────
    _C(id="EC2-18", section="EC2", severity="MEDIUM",
       compliance={"CIS": "2.16", "PCI-DSS": "8.6.1", "HIPAA": "164.312(a)(2)(i)",
                   "SOC2": "CC6.1", "NIST": "IA-5"},
       remediation=(
           "Attach an instance profile so the instance gets rotating credentials instead "
           "of a static key: aws ec2 associate-iam-instance-profile --instance-id "
           "<INSTANCE_ID> --iam-instance-profile Name=<PROFILE_NAME> . Then remove any "
           "static key from the host and its AMI, and deactivate it: aws iam "
           "update-access-key --user-name <USER> --access-key-id <KEY_ID> --status "
           "Inactive"),
       risk=("An EC2 instance that has no instance profile but still calls AWS APIs is "
             "using a long-lived access key. That key had to be put on the host in some "
             "way: built into the AMI, passed through user data, or written by a "
             "configuration tool. Such a key does not rotate. Any process or person on "
             "the instance can read it. It exists longer than the instance: it stays in "
             "the AMI it was built into and in every snapshot taken from that volume. An "
             "instance role issues short-lived credentials that AWS rotates automatically "
             "and that cannot be exported off the instance. This check reports that a "
             "profile is absent, not that a key is present. EC2-07 finds keys in user "
             "data, and neither check can see a key written to the filesystem."),
       impact=("Any AWS access this instance has uses a static credential. It does not "
               "rotate and it remains in every image taken of the host."),
       steps=("Find out whether the instance calls AWS APIs at all. If it does not, no "
              "profile is needed and the finding can be accepted",
              "Create a least-privilege role for what it does call, and an instance "
              "profile for it: aws iam create-instance-profile --instance-profile-name "
              "<PROFILE_NAME>",
              "Attach it: aws ec2 associate-iam-instance-profile --instance-id "
              "<INSTANCE_ID> --iam-instance-profile Name=<PROFILE_NAME>",
              "Remove the static key from the host, rebuild the AMI without it, and "
              "deactivate the key in IAM"),
       permissions=(_P("ec2:DescribeInstances",
                       "returns each instance's IamInstanceProfile, which is the whole "
                       "of what 2.16 asks; without it EC2-18 cannot tell an instance "
                       "with no role from an instance that was not listed"),)),

    _C(id="S3-11", section="S3", severity="LOW",
       compliance={"CIS": "3.1.2", "PCI-DSS": "10.3.2", "HIPAA": "164.312(c)(1)",
                   "SOC2": "CC6.1", "NIST": "CP-9"},
       remediation=(
           "Enable versioning and MFA Delete together. MFA Delete requires root "
           "credentials and an MFA code, so this cannot be done with a role: "
           "aws s3api put-bucket-versioning --bucket <BUCKET> --versioning-configuration "
           "Status=Enabled,MFADelete=Enabled --mfa '<MFA_SERIAL> <CODE>' . Verify with "
           "aws s3api get-bucket-versioning --bucket <BUCKET>"),
       risk=("Without MFA Delete, any principal holding s3:DeleteObjectVersion can "
             "permanently remove individual object versions. A principal holding "
             "s3:PutBucketVersioning can suspend versioning first and then delete freely. "
             "Both are ordinary permissions that a compromised application role could "
             "plausibly have. MFA Delete requires the root user's physical second factor "
             "for exactly those two operations. An attacker who holds a stolen role "
             "credential cannot meet that requirement. This is a rare case where a "
             "bucket setting protects against an attacker who is already authenticated, "
             "not against one who is unauthenticated."),
       impact=("Object versions and the versioning setting itself can be destroyed by any "
               "principal with routine S3 write permissions."),
       steps=("Confirm versioning state: aws s3api get-bucket-versioning --bucket <BUCKET>",
              "Enable versioning first if it is off, since MFA Delete depends on it",
              "Using ROOT credentials and an MFA code, enable MFA Delete: aws s3api "
              "put-bucket-versioning --bucket <BUCKET> --versioning-configuration "
              "Status=Enabled,MFADelete=Enabled --mfa '<MFA_SERIAL> <CODE>'",
              "Re-read the configuration and confirm MFADelete is Enabled"),
       permissions=(_P("s3:GetBucketVersioning",
                       "returns MFADelete alongside the versioning Status in one call, "
                       "which is why S3-11 can state the precondition rather than "
                       "advising an operator to enable a setting the console greys out"),)),

    _C(id="LOG-11", section="LOGGING", severity="MEDIUM",
       compliance={"CIS": "4.2", "PCI-DSS": "10.3.2", "HIPAA": "164.312(c)(1)",
                   "SOC2": "CC7.2", "NIST": "AU-9"},
       remediation=(
           "Turn on log file validation for the trail: aws cloudtrail update-trail --name "
           "<TRAIL_NAME> --enable-log-file-validation . Confirm with aws cloudtrail "
           "get-trail-status --name <TRAIL_NAME> and validate a range later with "
           "aws cloudtrail validate-logs --trail-arn <TRAIL_ARN> --start-time <TIME>"),
       risk=("Log file validation makes CloudTrail write a signed digest file for each "
             "hour of delivered logs. Each digest is hash-chained to the previous one. "
             "Without it, a log file that has been altered or removed from the bucket "
             "looks the same as an hour in which nothing happened. There is no record of "
             "what should have been there. An intruder wants to leave the audit trail in "
             "exactly that state. Validation is also what separates an audit trail that "
             "can be used as evidence from one that only describes activity. Enabling it "
             "costs nothing and is a single API call."),
       impact=("Deletion or alteration of CloudTrail log files cannot be detected, so the "
               "audit record cannot be shown to be complete."),
       steps=("Identify trails without validation: aws cloudtrail describe-trails --query "
              "'trailList[?LogFileValidationEnabled==`false`].Name'",
              "Enable it: aws cloudtrail update-trail --name <TRAIL_NAME> "
              "--enable-log-file-validation",
              "Confirm digest files begin appearing under the CloudTrail-Digest prefix in "
              "the bucket",
              "Check one period as a sample: aws cloudtrail validate-logs --trail-arn <TRAIL_ARN> "
              "--start-time <TIME>"),
       permissions=(_P("cloudtrail:DescribeTrails",
                       "returns LogFileValidationEnabled on each trail, and the bucket "
                       "name LOG-12 then resolves; both controls are decided from this "
                       "one listing"),)),

    _C(id="LOG-12", section="LOGGING", severity="MEDIUM",
       compliance={"CIS": "4.4", "PCI-DSS": "10.3.1", "HIPAA": "164.312(b)",
                   "SOC2": "CC7.2", "NIST": "AU-9"},
       remediation=(
           "Enable S3 server access logging on the trail's bucket. Send the access logs to "
           "a DIFFERENT bucket, so that a person who can reach the originals cannot edit them: "
           "aws s3api put-bucket-logging --bucket <TRAIL_BUCKET> "
           "--bucket-logging-status '{\"LoggingEnabled\":{\"TargetBucket\":"
           "\"<LOG_BUCKET>\",\"TargetPrefix\":\"cloudtrail-access/\"}}' . Verify with "
           "aws s3api get-bucket-logging --bucket <TRAIL_BUCKET>"),
       risk=("The bucket holding CloudTrail logs contains the record of everything anyone "
             "did in the account. An intruder reads it to learn what was recorded about "
             "them, and then decides what to remove or what to do next. A GetObject "
             "against that bucket is not itself a management event. So without S3 server "
             "access logging it leaves no record at all. Enabling access logging on this "
             "one bucket makes reads of the audit trail into evidence themselves. The "
             "target must be a different bucket. If it is not, an attacker who can reach "
             "the logs can also edit the record that shows they reached them."),
       impact=("Reads and downloads of the CloudTrail logs are not recorded, so nobody "
               "can see an intruder studying the audit trail."),
       steps=("Find the trail's bucket: aws cloudtrail describe-trails --query "
              "'trailList[].[Name,S3BucketName]'",
              "Check the current setting: aws s3api get-bucket-logging --bucket "
              "<TRAIL_BUCKET>",
              "Enable logging to a separate bucket: aws s3api put-bucket-logging --bucket "
              "<TRAIL_BUCKET> --bucket-logging-status '{...}'",
              "Confirm access log objects begin arriving under the chosen prefix"),
       permissions=(_P("s3:GetBucketLogging",
                       "reads whether server access logging is configured on the "
                       "CloudTrail bucket specifically; the trail's own APIs do not "
                       "report anything about the bucket's settings"),)),

    _C(id="VPC-07", section="VPC", severity="MEDIUM",
       compliance={"CIS": "6.6", "PCI-DSS": "1.3.1", "HIPAA": "164.312(e)(1)",
                   "SOC2": "CC6.6", "NIST": "SC-7"},
       remediation=(
           "Replace the whole-VPC route with routes to the specific subnets that host the "
           "shared service: aws ec2 delete-route --route-table-id <RTB_ID> "
           "--destination-cidr-block <WIDE_CIDR> , then aws ec2 create-route "
           "--route-table-id <RTB_ID> --destination-cidr-block <SUBNET_CIDR> "
           "--vpc-peering-connection-id <PCX_ID> for each one. Review what is there with "
           "aws ec2 describe-route-tables --route-table-ids <RTB_ID>"),
       risk=("A VPC peering connection does no filtering of its own. Whatever a route "
             "points at it becomes reachable. The security groups on the other side are "
             "the only remaining control over which hosts answer. So a route for the "
             "peer's entire VPC CIDR makes every host in that VPC reachable from this "
             "one. The intent is almost always a specific shared service in a few "
             "subnets. In practice, after a compromise on either side of the peering, the "
             "attacker can scan the whole of the other side. Neither team's security "
             "group review shows the exposure, because the route is in a table nobody "
             "thinks of as a firewall."),
       impact=("Every host in the peer VPC is reachable across the peering connection, "
               "not only the intended service."),
       steps=("List the peering routes: aws ec2 describe-route-tables --route-table-ids "
              "<RTB_ID>",
              "Identify the subnets that actually host the shared service on the far side",
              "Delete the wide route: aws ec2 delete-route --route-table-id <RTB_ID> "
              "--destination-cidr-block <WIDE_CIDR>",
              "Add specific routes: aws ec2 create-route --route-table-id <RTB_ID> "
              "--destination-cidr-block <SUBNET_CIDR> --vpc-peering-connection-id "
              "<PCX_ID>"),
       permissions=(_P("ec2:DescribeVpcPeeringConnections",
                       "resolves each peering connection so the finding can name the peer "
                       "CIDR a route exposes rather than only the route's destination"),)),

    _C(id="VPC-08", section="VPC", severity="LOW",
       compliance={"CIS": "6.8", "PCI-DSS": "1.3.1", "HIPAA": "164.312(e)(1)",
                   "SOC2": "CC6.6", "NIST": "SC-7"},
       remediation=(
           "Create endpoints for the services the VPC actually uses. Gateway endpoints are "
           "free: aws ec2 create-vpc-endpoint --vpc-id <VPC_ID> --service-name "
           "com.amazonaws.<REGION>.s3 --route-table-ids <RTB_ID> . Interface endpoints "
           "cover the rest: aws ec2 create-vpc-endpoint --vpc-id <VPC_ID> "
           "--vpc-endpoint-type Interface --service-name com.amazonaws.<REGION>.kms "
           "--subnet-ids <SUBNETS> --security-group-ids <SG>"),
       risk=("Without VPC endpoints, every call a workload makes to S3, DynamoDB, KMS, "
             "Secrets Manager or any other AWS service leaves the VPC through its internet "
             "gateway or NAT and reaches AWS over the public network. This has two "
             "results. First, the traffic is exposed to anything on that path. Second, "
             "there is no endpoint policy, so nothing limits WHICH buckets, keys or "
             "secrets the workload may reach. The second result concerns a security "
             "control, not a routing preference. An endpoint policy is the only mechanism "
             "that can say 'this VPC may reach these buckets and no others', "
             "independently of what the instance's role permits."),
       impact=("AWS service traffic crosses the public network and cannot be restricted "
               "to specific resources by an endpoint policy."),
       steps=("List the VPC's endpoints: aws ec2 describe-vpc-endpoints --filters "
              "Name=vpc-id,Values=<VPC_ID>",
              "Identify the AWS services the workloads in the VPC actually call",
              "Create gateway endpoints for S3 and DynamoDB first. They are free and "
              "cover the highest-volume traffic",
              "Add interface endpoints for the remaining services, then attach endpoint "
              "policies restricting which resources may be reached"),
       permissions=(_P("ec2:DescribeVpcEndpoints",
                       "lists the endpoints attached to each VPC, which is the whole of "
                       "what 6.8 asks and is not derivable from route tables alone"),)),
)
